/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// When a connected gadget should look for a nearer access point of the
// network it's on (a mesh, a repeater): carried to another room, the station
// keeps its first access point until the link dies, and at -80 dBm a call's
// audio stalls for seconds first. Muse's keeper asks once a second; no IDF
// here, so tests/test_wifi_roam.py runs it on the host.

#pragma once

#include <stdbool.h>
#include <stdint.h>

#define WIFI_ROAM_WEAK_RSSI   (-72)   // weaker than this, look around
#define WIFI_ROAM_MIN_RSSI    (-75)   // never move to one weaker (app.c's WIFI_QUICK_MIN_RSSI: a direct join)
#define WIFI_ROAM_MARGIN_DB   8       // nor to one not clearly stronger: no hopping between two alike
#define WIFI_ROAM_LOST_RSSI   (-76)   // during a call, this or weaker loses its audio: the two below
#define WIFI_ROAM_LOST_MARGIN_DB 5    // a smaller gain is worth the move then
#define WIFI_ROAM_WEAK_TICKS  3       // weak this many looks in a row, not one dip
#define WIFI_ROAM_WAIT_MIN_US (15LL * 1000 * 1000)       // after a look that found none, doubling
#define WIFI_ROAM_WAIT_MAX_US (60LL * 1000 * 1000)       // screen on
#define WIFI_ROAM_WAIT_LIVE_US (5LL * 1000 * 1000)       // during a call: a weak link stalls it within seconds
#define WIFI_ROAM_WAIT_LOST_US (2LL * 1000 * 1000)       // and at WIFI_ROAM_LOST_RSSI, after a look that found none
#define WIFI_ROAM_LOOK_CHANNELS 3     // a look during a call takes the radio at most this many times, 0.1 s or so each
#define WIFI_ROAM_SWEEP_LOOKS 3       // one look in this many during a call goes beyond the known channels
#define WIFI_ROAM_WAIT_ASLEEP_US (5LL * 60 * 1000 * 1000)   // screen off: a scan costs battery

#define WIFI_ROAM_STALL_MS    3000    // a call's audio away this long: does the access point still reach the router?
#define WIFI_ROAM_WAIT_STALL_US (3LL * 1000 * 1000)      // before asking that again

typedef struct {
    int weak;          // looks in a row that read a weak signal
    int64_t next_us;   // no scan before this
    int64_t wait_us;   // the wait after the next scan that finds none
    int64_t stall_us;  // the router isn't asked again before this
} wifi_roam_t;

// Another network, or a good signal: start over.
static inline void wifi_roam_reset(wifi_roam_t *r) {
    r->weak = 0;
    r->next_us = 0;
    r->wait_us = WIFI_ROAM_WAIT_MIN_US;
}

// The screen came on or a press asked for Wi-Fi: a wait from before is over.
static inline void wifi_roam_wake(wifi_roam_t *r) {
    r->next_us = 0;
    r->wait_us = WIFI_ROAM_WAIT_MIN_US;
}

// One look at the signal (dBm; 0: unknown). True: scan now. busy: a turn, a
// call, a scan or setup has the radio, so nothing moves; the looks still
// count, so it scans as soon as that's over.
static inline bool wifi_roam_due(wifi_roam_t *r, int rssi, bool busy, int64_t now_us) {
    if (rssi >= 0) return false;
    if (rssi >= WIFI_ROAM_WEAK_RSSI) {
        wifi_roam_reset(r);
        return false;
    }
    if (r->weak < WIFI_ROAM_WEAK_TICKS) r->weak++;
    return r->weak >= WIFI_ROAM_WEAK_TICKS && !busy && now_us >= r->next_us;
}

// A scan found nothing worth moving to (or couldn't run, or the move failed).
static inline void wifi_roam_none(wifi_roam_t *r, bool asleep, int64_t now_us) {
    int64_t max = asleep ? WIFI_ROAM_WAIT_ASLEEP_US : WIFI_ROAM_WAIT_MAX_US;
    if (r->wait_us < WIFI_ROAM_WAIT_MIN_US) r->wait_us = WIFI_ROAM_WAIT_MIN_US;
    int64_t wait = r->wait_us < max ? r->wait_us : max;
    r->next_us = now_us + wait;
    r->wait_us = wait * 2 < max ? wait * 2 : max;
}

// A look during a call is over; rssi: the link's now (0: unknown). Lost and
// not moved, it looks again soon, without counting weak looks afresh. After a
// move always the longer wait, so two alike never trade the call back and forth.
static inline void wifi_roam_live_looked(wifi_roam_t *r, bool moved, int rssi, int64_t now_us) {
    bool lost = !moved && rssi < 0 && rssi <= WIFI_ROAM_LOST_RSSI;
    wifi_roam_reset(r);
    if (lost) r->weak = WIFI_ROAM_WEAK_TICKS;
    r->next_us = now_us + (lost ? WIFI_ROAM_WAIT_LOST_US : WIFI_ROAM_WAIT_LIVE_US);
}

// Whether to ask the router now: nothing of a call's audio for quiet_ms, on a
// link that may well read strong (its access point has lost the way on, say).
static inline bool wifi_roam_stalled(wifi_roam_t *r, uint32_t quiet_ms, bool busy, int64_t now_us) {
    if (quiet_ms < WIFI_ROAM_STALL_MS || busy || now_us < r->stall_us) return false;
    r->stall_us = now_us + WIFI_ROAM_WAIT_STALL_US;
    return true;
}

// Whether an access point heard at `other` is worth leaving one at `mine` for.
// live: during a call.
static inline bool wifi_roam_better(int mine, int other, bool live) {
    int margin = live && mine <= WIFI_ROAM_LOST_RSSI ? WIFI_ROAM_LOST_MARGIN_DB : WIFI_ROAM_MARGIN_DB;
    return other >= WIFI_ROAM_MIN_RSSI && other >= mine + margin;
}

// The channels of one look during a call. Mostly only those the network is
// known on (bit n: channel n, 1 to 13): each other one takes the radio from the
// call for nothing if no access point is there. The first look, and one in
// WIFI_ROAM_SWEEP_LOOKS after it, takes 1, 6 and 11 too, where one not heard
// yet may well be. At most WIFI_ROAM_LOOK_CHANNELS; more known ones take
// turns. *looks: 0 at first. Returns how many.
static inline int wifi_roam_channels(uint32_t known, unsigned *looks, uint8_t out[WIFI_ROAM_LOOK_CHANNELS]) {
    static const uint8_t usual[] = { 1, 6, 11 };
    uint8_t kept[13];
    int nkept = 0, n = 0;
    unsigned look = (*looks)++;
    bool others = false;
    for (int i = 0; i < 3; i++) others |= !(known >> usual[i] & 1);
    for (uint8_t ch = 1; ch <= 13; ch++) {
        if (known >> ch & 1) kept[nkept++] = ch;
    }
    if (others && (nkept == 0 || look % WIFI_ROAM_SWEEP_LOOKS == 0)) {
        for (int i = 0; i < 3; i++) {
            if (!(known >> usual[i] & 1)) out[n++] = usual[i];
        }
        look = 0;
    } else if (others) {
        look -= look / WIFI_ROAM_SWEEP_LOOKS + 1;   // the sweeps don't count: every known one gets its turn
    }
    for (int i = 0; i < nkept && n < WIFI_ROAM_LOOK_CHANNELS; i++) {
        out[n++] = kept[(look * WIFI_ROAM_LOOK_CHANNELS + (unsigned)i) % (unsigned)nkept];
    }
    return n;
}

// Where a move goes, and for which connection (wifi_mgr.c's s_link_gen).
typedef struct {
    uint8_t bssid[6];
    uint8_t channel;
    unsigned gen;
} wifi_hop_t;
// NONE: it never left. DROPPED: the link is down, and reconnecting as after
// any drop unless something else took it.
typedef enum { WIFI_MOVE_NONE, WIFI_MOVE_DONE, WIFI_MOVE_DROPPED } wifi_move_t;
