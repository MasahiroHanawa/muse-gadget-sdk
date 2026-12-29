# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""When a connected gadget looks for a nearer access point (main/wifi_roam.h)."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from host_sanitizers import sanitizer_flags

ROOT = Path(__file__).resolve().parents[1]
CODE = r"""
#include <stdio.h>
#include <stdlib.h>
#include "wifi_roam.h"
#define CHECK(c) do { if (!(c)) { printf("line %d: %s\n", __LINE__, #c); exit(1); } } while (0)
#define S 1000000LL
int main(void) {
    wifi_roam_t r;
    wifi_roam_reset(&r);
    /* One dip, or no reading, never scans. */
    CHECK(!wifi_roam_due(&r, -90, false, 1 * S));
    CHECK(!wifi_roam_due(&r, -60, false, 2 * S));
    CHECK(!wifi_roam_due(&r, -90, false, 3 * S));
    CHECK(!wifi_roam_due(&r, 0, false, 4 * S));
    CHECK(!wifi_roam_due(&r, -90, false, 5 * S));
    CHECK(wifi_roam_due(&r, -90, false, 6 * S));
    /* Nothing found: 15, 30, 60, 60 s with the screen on. */
    int64_t now = 6 * S, waits[] = {15, 30, 60, 60};
    for (int i = 0; i < 4; i++) {
        wifi_roam_none(&r, false, now);
        CHECK(!wifi_roam_due(&r, -90, false, now + waits[i] * S - 1));
        now += waits[i] * S;
        CHECK(wifi_roam_due(&r, -90, false, now));
    }
    /* A wake ends the wait; a good signal starts it all over. */
    wifi_roam_none(&r, true, now);
    CHECK(!wifi_roam_due(&r, -90, false, now + S));
    wifi_roam_wake(&r);
    CHECK(wifi_roam_due(&r, -90, false, now + S));
    CHECK(!wifi_roam_due(&r, -50, false, now + 2 * S) && r.weak == 0);
    /* Busy: held, then at once. */
    for (int i = 0; i < 9; i++) CHECK(!wifi_roam_due(&r, -80, true, now + (3 + i) * S));
    CHECK(wifi_roam_due(&r, -80, false, now + 12 * S));
    /* Asleep it backs off to 5 minutes. */
    for (int i = 0; i < 9; i++) wifi_roam_none(&r, true, now);
    CHECK(r.next_us == now + 300 * S);
    CHECK(wifi_roam_better(-84, -53, false) && !wifi_roam_better(-73, -66, false) && !wifi_roam_better(-90, -78, false));
    /* A smaller gain only during a call, on a link that weak, and never to a weak one. */
    CHECK(wifi_roam_better(-76, -70, true) && !wifi_roam_better(-76, -70, false) && !wifi_roam_better(-76, -72, true));
    CHECK(!wifi_roam_better(-75, -69, true) && wifi_roam_better(-75, -67, true) && !wifi_roam_better(-90, -78, true));
    /* During a call: 2 s after a look that found none on a link that weak, else 5 s and three weak looks. */
    now += 1000 * S;
    wifi_roam_live_looked(&r, false, -76, now);
    CHECK(!wifi_roam_due(&r, -80, false, now + 2 * S - 1) && wifi_roam_due(&r, -80, false, now + 2 * S));
    int rssi[] = {-75, 0, -90};
    for (int i = 0; i < 3; i++) {
        wifi_roam_live_looked(&r, i == 2, rssi[i], now);
        CHECK(r.weak == 0 && !wifi_roam_due(&r, -80, false, now + 3 * S) && !wifi_roam_due(&r, -80, false, now + 4 * S));
        CHECK(!wifi_roam_due(&r, -80, false, now + 5 * S - 1) && wifi_roam_due(&r, -80, false, now + 5 * S));
    }
    // A call's audio away for 3 s: the router is asked, then every 3 s; a good signal between doesn't hurry it.
    wifi_roam_t q = {0};
    CHECK(!wifi_roam_stalled(&q, 0, false, S) && !wifi_roam_stalled(&q, 2999, false, S));
    CHECK(!wifi_roam_stalled(&q, 3000, true, S) && wifi_roam_stalled(&q, 3000, false, S));
    wifi_roam_reset(&q);
    CHECK(!wifi_roam_stalled(&q, 9000, false, 4 * S - 1) && wifi_roam_stalled(&q, 9000, false, 4 * S));
    // One look during a call: the known channels only, but 1, 6 and 11 too at
    // the first look and one in WIFI_ROAM_SWEEP_LOOKS after it.
    uint8_t ch[WIFI_ROAM_LOOK_CHANNELS];
    unsigned looks = 0;
    for (int i = 0; i < 3; i++) {   // none known: always those three
        CHECK(wifi_roam_channels(0, &looks, ch) == 3 && ch[0] == 1 && ch[1] == 6 && ch[2] == 11);
    }
    looks = 0;
    for (int i = 0; i < 9; i++) {
        int n = wifi_roam_channels(1u << 1, &looks, ch);
        if (i % WIFI_ROAM_SWEEP_LOOKS == 0) CHECK(n == 3 && ch[0] == 6 && ch[1] == 11 && ch[2] == 1);
        else CHECK(n == 1 && ch[0] == 1);
    }
    // Whatever is known, every known channel and 1, 6 and 11 come within eight looks, none twice in one.
    for (uint32_t known = 0; known < 1u << 14; known += 2) {
        uint32_t heard = 0;
        looks = 0;
        for (int i = 0; i < 8; i++) {
            uint32_t one = 0;
            int n = wifi_roam_channels(known, &looks, ch);
            CHECK(n >= 1 && n <= WIFI_ROAM_LOOK_CHANNELS);
            for (int j = 0; j < n; j++) {
                CHECK(ch[j] >= 1 && ch[j] <= 13 && !(one >> ch[j] & 1));
                one |= 1u << ch[j];
            }
            heard |= one;
        }
        CHECK(heard == (known | 1u << 1 | 1u << 6 | 1u << 11));
    }
    return 0;
}
"""


class WifiRoam(unittest.TestCase):
    def test_when_it_scans_and_what_it_moves_to(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, exe = Path(tmp) / "roam.c", Path(tmp) / "roam"
            src.write_text(CODE)
            built = subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=c11", "-Wall", "-Wextra", "-Werror",
                                    *sanitizer_flags(), "-I", str(ROOT / "main"), str(src), "-o", str(exe)],
                                   capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
