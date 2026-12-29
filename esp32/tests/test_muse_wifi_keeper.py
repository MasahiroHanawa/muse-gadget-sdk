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

"""Run the production keeper through Wi-Fi stop/resume transitions on the host."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))   # its helpers, also when run from esp32/ as tests.<module>
from test_link_ota import function_source

ROOT = Path(__file__).resolve().parents[1]


class MuseWifiKeeper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        out = Path(cls.tmp.name)
        glue = (ROOT / "main/muse_glue.c").read_text()
        wifi = (ROOT / "main/wifi_mgr.c").read_text()
        constants = glue[glue.index("#define CONNECT_TIMEOUT_MS"):glue.index("_Static_assert")]
        code = r'''
#define CONFIG_HOMEHUB_WIFI_SSID ""
#define WIFI_OVERRIDE (CONFIG_HOMEHUB_WIFI_SSID[0] != '\0')
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <setjmp.h>
#include <string.h>
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#define pdFALSE 0
#define pdTRUE 1
#define pdMS_TO_TICKS(x) (x)
#define portMAX_DELAY -1
#define BIT_LINK 1
#define BIT_MUSE 2
#define KEEP_BLE 1
#define KEEP_SAVE 2
#define KEEP_FORGET 4
#define KEEP_RELOAD 8
#define KEEP_WIFI 16
#define KEEP_PROXY 32
#define KEEP_JOIN 64
#define STACK_MONITOR_INIT 0
#define BIT_CONNECTED 1
#define BIT_GOT_IP 2
typedef int stack_monitor_t;
typedef void *TimerHandle_t;
enum { APP_WIFI_JOINED, APP_WIFI_NOT_NEARBY, APP_WIFI_FAILED, APP_WIFI_BUSY };
typedef int app_wifi_join_t;
static int s_ready, s_events;
static uint32_t s_creds_gen;
static bool s_inited = true;
/* wifi_mgr's reconnect generations: a reconnect armed in this one goes ahead. */
static atomic_uint s_link_gen = 1, s_kept_gen, s_armed_gen;
static atomic_bool s_connect_pending, s_reconnect_waits;
typedef void *SemaphoreHandle_t;
static SemaphoreHandle_t s_reconnect_mutex;
static int xSemaphoreTake(SemaphoreHandle_t m, int w) { (void)m; (void)w; return pdTRUE; }
static int xSemaphoreGive(SemaphoreHandle_t m) { (void)m; return pdTRUE; }
static atomic_bool s_sta_idle;
static bool wifi_on, connected, timer_pending, gate_busy;
static bool s_unsaved, s_away, s_nap, s_chosen, s_joining, s_linked, s_editing;
static char s_ssid[33], s_want[33], s_fail[40];
static TimerHandle_t s_reconnect_timer = (void *)1;
static int disconnects, connects, joins;
static bool joined_first;   /* the last join was of the network just chosen */
static jmp_buf tick_end;
typedef struct {
    bool on, saved, connected, timer, nap, busy;
} tick_t;
static tick_t ticks[8];
static unsigned nticks, at;
static bool quiet_ticks;   /* the later ticks are only time passing */

static void xEventGroupWaitBits(int a, int b, int c, int d, int e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
}
static void load_creds(void) {}
static void reload_creds(uint32_t *g) { (void)g; }
static bool config_setup_complete(void) { return false; }
static bool config_is_provisioned(void) { return true; }
static bool muse_settings_ble_on(void) { return false; }
static void muse_settings_set_ble_on(bool b) { (void)b; }
static bool muse_settings_wifi_on(void) { return wifi_on; }
static void app_ble_companion_set(bool b) { (void)b; }
static bool none_nearby_lately(void) { return false; }
static bool wifi_mgr_is_connected(void) { return connected; }
static int xTimerStop(TimerHandle_t t, int w) {
    (void)t; (void)w; timer_pending = false; return 1;
}
/* No scan runs here: a reconnect that came due during one would wait (re-armed). */
static atomic_bool s_scanning;
static int xTimerChangePeriod(TimerHandle_t t, int p, int w) {
    (void)t; (void)p; (void)w; timer_pending = true; return 1;
}
static void esp_wifi_disconnect(void) { disconnects++; connected = false; }
static void xEventGroupClearBits(int a, int b) { (void)a; (void)b; }
static void esp_wifi_connect(void) { connects++; }
''' + function_source(wifi, "static unsigned new_link_gen(") + "\n" + function_source(wifi, "void wifi_mgr_disconnect(") + "\n" + function_source(
            wifi, "static void reconnect_timer_cb("
        ) + r'''
static bool app_wifi_nap(void) {
    if (gate_busy) return false;
    wifi_mgr_disconnect(); return true;
}
static bool muse_state_asleep(void) { return false; }
static int64_t esp_timer_get_time(void) { return (at + 10LL) * 1000000; }
static app_wifi_join_t app_wifi_join_saved(int timeout, bool first) {
    (void)timeout; joined_first = first;
    if (gate_busy) return APP_WIFI_BUSY;
    joins++;
    // join_saved_networks cancels wifi_mgr's reconnects before scanning.
    wifi_mgr_disconnect();
    connected = true;
    return APP_WIFI_JOINED;
}
typedef struct { int type; } network_proxy_config_t;
typedef struct { unsigned char ssid[33]; } wifi_ap_record_t;
#define ESP_OK 0
#define portENTER_CRITICAL(p) ((void)(p))
#define portEXIT_CRITICAL(p) ((void)(p))
static int s_lock, s_proxy_result, s_saved_count = 1;
static bool s_proxy_pending, proxy_write_ok = true, proxy_read_ok = true;
static char s_proxy_ssid[33] = "Office", ap_ssid[33] = "Office";
static network_proxy_config_t s_proxy_next = {2}, active_proxy;
static struct { char ssid[33]; network_proxy_config_t proxy; bool hidden, forgotten; } s_saved[1] = {{"Office", {0}, false, false}};
static bool wifi_known_set_proxy(const char *ssid, const network_proxy_config_t *p) { (void)ssid; (void)p; return proxy_write_ok; }
static bool wifi_known_get_proxy(const char *ssid, network_proxy_config_t *p) { (void)ssid; *p = s_proxy_next; return proxy_read_ok; }
static int trial_ends;   /* a person's proxy change ends a Wi-Fi trial (wifi_known.h) */
static bool wifi_known_trial_end(void) { trial_ends++; return true; }
static bool network_proxy_equal(const network_proxy_config_t *a, const network_proxy_config_t *b) { return a->type == b->type; }
static void network_proxy_wipe(void *p, unsigned n) { memset(p, 0, n); }
static void network_proxy_set_active(const network_proxy_config_t *p) { active_proxy = *p; }
static int esp_wifi_sta_get_ap_info(wifi_ap_record_t *ap) { strcpy((char *)ap->ssid, ap_ssid); return ESP_OK; }
static void set_fail(const char *s) { (void)s; }
static struct { char ssid[33]; } s_aps[1];
static int s_ap_count;
static uint32_t kicked;
static void keeper_kick(uint32_t bits) { kicked |= bits; }
#undef strlcpy
#define strlcpy(d, s, n) ((size_t)snprintf((d), (n), "%s", (s)))
#define MUSE_WIFI_SAVED_MAX 1
#define MUSE_SSID_MAX 32
#define MUSE_PASS_MAX 64
static char s_pass[MUSE_PASS_MAX + 1];
static unsigned s_edit_setup_gen, setup_gen;
static int creds_saves, forgets;
static bool gate_held;
static bool app_setup_gate_try(void) { if (gate_busy || gate_held) return false; return gate_held = true; }
static void app_setup_gate_give(void) { assert(gate_held); gate_held = false; }
static unsigned app_setup_generation(void) { return setup_gen; }
static char stored[128];   /* what was written to the saved networks, in order */
static bool choose_ok = true;
static void app_wifi_set_credentials(const char *ssid, const char *pass, bool hidden) {
    (void)hidden; creds_saves++;
    snprintf(stored + strlen(stored), sizeof(stored) - strlen(stored), "set %s %s;", ssid, pass);
}
static bool app_wifi_choose(const char *ssid) {
    assert(gate_held);
    if (choose_ok) snprintf(stored + strlen(stored), sizeof(stored) - strlen(stored), "choose %s;", ssid);
    return choose_ok;
}
static bool app_wifi_forget(const char *ssid) { (void)ssid; forgets++; return true; }
static bool wifi_mgr_cached_scan_has(const char *ssid) { (void)ssid; return false; }
static void stack_monitor_poll(stack_monitor_t *s) { (void)s; }
/* Moving to a nearer access point (roam_poll): the signal, what the scan finds, and whether a turn has the radio. */
#include "wifi_roam.h"
#include <stdatomic.h>
#define CONFIG_MUSE_VOICE_SESSION 1
#define CONFIG_MUSE_REALTIME_VOICE 1
static atomic_uint s_call_ask;
static int rssi_now, roam_scans, looks, hops;
static void (*after_scan)(void);   /* what happens while it looks */
static bool nearer_ap, voice_busy;
static bool muse_voice_wifi_busy(void) { return voice_busy; }
static int link_moves;
static void muse_chat_link_moved(void) { link_moves++; }
static int lan_moves;
static void muse_lan_audio_moved(void) { lan_moves++; }   /* its mDNS name goes up again */
static void wifi_mgr_log_signal(void) {}
static int wifi_mgr_rssi(void) { return connected ? rssi_now : 0; }
static void scanned(void) { if (after_scan) after_scan(); }
static bool wifi_mgr_look(wifi_hop_t *to) { to->gen = s_link_gen; roam_scans++; scanned(); return nearer_ap; }
static bool wifi_mgr_look_in_call(wifi_hop_t *to) { to->gen = s_link_gen; looks++; scanned(); return nearer_ap; }
static uint32_t quiet_ms; static int stall_looks;
static uint32_t muse_voice_call_quiet_ms(void) { return quiet_ms; }
static void audio_back(void) { quiet_ms = 40; }
static bool wifi_mgr_look_past_stall(wifi_hop_t *to) { to->gen = s_link_gen; stall_looks++; scanned(); return nearer_ap; }
static bool app_wifi_idle(void) { return !gate_busy; }
static bool move_fails;
static wifi_move_t app_wifi_roam(bool (*look)(wifi_hop_t *), bool (*still)(void)) {
    wifi_hop_t to;
    if (gate_busy || !still() || !look(&to) || !still()) return WIFI_MOVE_NONE;
    if (move_fails) { connected = false; return WIFI_MOVE_DROPPED; }
    hops++;
    return WIFI_MOVE_DONE;
}
static const char *on_ssid = "s";   /* the network in use; ticks save "s" */
static bool wifi_mgr_connected_ssid(char *ssid, size_t cap) { strlcpy(ssid, on_ssid, cap); return connected; }
static int64_t joined_at = 1;
static int64_t wifi_mgr_connected_at_us(void) { return joined_at; }
static void joins_again(void) { joined_at++; }
static void wifi_goes_off(void) { wifi_on = false; }
static void editing_begins(void) { s_editing = true; }
static void asked_again(void) { atomic_store(&s_call_ask, 8); }
static void weak_link(int n, bool voice) {
    for (int i = 0; i < n; i++) ticks[i] = (tick_t){ .on = true, .saved = true, .connected = true };
    nticks = n; rssi_now = -84; nearer_ap = quiet_ticks = true; voice_busy = voice;
}
static void call_asks(void) { atomic_store(&s_call_ask, 7); }
static void apply_tick(void) {
    tick_t *t = &ticks[at];
    wifi_on = t->on; s_ssid[0] = t->saved ? 's' : '\0';
    connected = t->connected; timer_pending = t->timer;
    s_nap = t->nap; gate_busy = t->busy;
    if (t->timer || t->connected) s_kept_gen = s_armed_gen = s_link_gen;   /* armed in the current generation */
}
static void xTaskNotifyWait(int a, unsigned b, uint32_t *pending, int wait) {
    (void)a; (void)b; (void)wait;
    // A scheduled callback runs after the keeper has observed this tick.
    if (timer_pending) {
        timer_pending = false;
        reconnect_timer_cb(s_reconnect_timer);
    }
    if (++at == nticks) longjmp(tick_end, 1);
    apply_tick();
    *pending = (quiet_ticks ? 0 : KEEP_WIFI) | kicked;
    kicked = 0;
}
''' + constants + "\n".join(function_source(glue, f) for f in (
            "static bool seen_in_scan_locked(", "static void op_wifi_set(", "static void op_wifi_join(",
            "static void op_wifi_forget(")) + function_source(glue, "static bool save_saved(") + function_source(glue, "static void save_proxy(") + function_source(glue, "static bool roam_still(") + function_source(glue, "static wifi_move_t roam_move(") + function_source(glue, "static bool look_past_stall(") + function_source(glue, "static void roam_poll(") + function_source(glue, "static void keeper_task(") + r'''
static void run(void) {
    apply_tick();
    if (!setjmp(tick_end)) keeper_task(NULL);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    switch (atoi(argv[1])) {
    case 0: // OFF with no IP must still cancel the old retry.
        ticks[0] = (tick_t){ .saved = true, .timer = true };
        nticks = 1; run();
        assert(disconnects == 1 && connects == 0 && joins == 0);
        break;
    case 1: // Forgetting the last network while disconnected has the same rule.
        ticks[0] = (tick_t){ .on = true, .timer = true };
        nticks = 1; run();
        assert(disconnects == 1 && connects == 0 && joins == 0);
        break;
    case 2: // Stable OFF must not call the driver every keeper tick.
        ticks[0] = ticks[1] = ticks[2] = (tick_t){ .saved = true };
        nticks = 3; run();
        assert(disconnects == 1 && connects == 0 && joins == 0);
        break;
    case 3: // An association that finishes late while OFF is disconnected too.
        ticks[0] = (tick_t){ .saved = true };
        ticks[1] = (tick_t){ .saved = true, .connected = true };
        nticks = 2; run();
        assert(disconnects == 2 && !connected && connects == 0);
        break;
    case 4: // ON again rejoins; the next OFF transition cancels a new retry.
        ticks[0] = (tick_t){ .saved = true, .timer = true };
        ticks[1] = (tick_t){ .on = true, .saved = true };
        ticks[2] = (tick_t){ .saved = true, .timer = true };
        nticks = 3; run();
        assert(disconnects == 3 && connects == 0 && joins == 1);
        break;
    case 5: // A connected ON network needs no stop or reconnect.
        ticks[0] = ticks[1] = (tick_t){ .on = true, .saved = true, .connected = true };
        nticks = 2; run();
        assert(disconnects == 0 && connects == 0 && joins == 0 && connected);
        break;
    case 6: // Nap still stops once; a wake resumes the normal join path.
        ticks[0] = (tick_t){ .on = true, .saved = true, .timer = true, .nap = true };
        ticks[1] = (tick_t){ .on = true, .saved = true, .nap = true };
        ticks[2] = (tick_t){ .on = true, .saved = true };
        nticks = 3; run();
        assert(disconnects == 2 && connects == 0 && joins == 1 && connected);
        break;
    case 7: // OFF retries cancellation once the setup operation releases the gate.
        ticks[0] = (tick_t){ .on = true, .saved = true, .busy = true };
        ticks[1] = (tick_t){ .saved = true, .busy = true };
        ticks[2] = (tick_t){ .saved = true, .timer = true };
        nticks = 3; run();
        assert(disconnects == 1 && connects == 0 && joins == 0);
        break;
    case 8: // An initial provisioning join must not be disconnected while busy.
        ticks[0] = (tick_t){ .saved = true, .busy = true };
        nticks = 1; run();
        assert(disconnects == 0 && connects == 0 && joins == 0);
        break;
    case 9: { // Only a durably saved active-network proxy restarts the connection.
        connected = true; s_proxy_pending = true;
        int64_t next = 99; save_proxy(&next);
        assert(disconnects == 1 && next == 0 && active_proxy.type == 2);
        assert(!s_proxy_pending && s_proxy_result == 0 && s_saved[0].proxy.type == 2 && s_proxy_next.type == 0);
        assert(trial_ends == 1);   // the person's change, ended first: a revert never undoes it
        break;
    }
    case 10: { // Failed persistence/readback keeps the working connection intact.
        connected = true; s_proxy_pending = true; proxy_read_ok = false;
        int64_t next = 99; save_proxy(&next);
        assert(disconnects == 0 && next == 99 && active_proxy.type == 0);
        assert(!s_proxy_pending && s_proxy_result == -2 && s_proxy_next.type == 0);
        assert(trial_ends == 1);   // the person's change ended the trial before it was written
        break;
    }
    case 11: { // Editing another network never interrupts the active one.
        connected = true; strcpy(ap_ssid, "Home"); s_proxy_pending = true;
        int64_t next = 99; save_proxy(&next);
        assert(disconnects == 0 && next == 99 && active_proxy.type == 0);
        assert(!s_proxy_pending && s_proxy_result == 0 && s_saved[0].proxy.type == 2);
        break;
    }
    case 12: { // Wi-Fi changes made before the pairing changed hands are dropped, under the gate.
        s_editing = true; s_edit_setup_gen = 1; setup_gen = 2; s_saved[0].forgotten = true; strcpy(s_ssid, "Home");
        int64_t next = 99;
        assert(save_saved(KEEP_SAVE | KEEP_FORGET, &next));
        assert(creds_saves == 0 && forgets == 0 && !gate_held && !s_editing && next == 99);
        break;
    }
    case 13: { // A busy gate writes nothing; the changes stay pending for the next pass.
        s_editing = true; gate_busy = true; strcpy(s_ssid, "Home");
        int64_t next = 99;
        assert(!save_saved(KEEP_SAVE, &next));
        assert(creds_saves == 0 && s_editing);
        break;
    }
    case 14: { // Changes made under the current setup are written.
        s_editing = true; s_edit_setup_gen = setup_gen = 3; s_saved[0].forgotten = true; strcpy(s_ssid, "Home");
        int64_t next = 99;
        s_unsaved = true;
        assert(save_saved(KEEP_SAVE | KEEP_FORGET, &next));
        assert(creds_saves == 1 && forgets == 1 && !gate_held && !s_editing);
        break;
    }
    case 15: // A weak link with a nearer access point: one look, one move that keeps the address, no join.
        weak_link(6, false); run();
        assert(roam_scans == 1 && !looks && hops == 1 && link_moves == 1 && lan_moves == 1 && !joins && connected);
        break;
    case 16: // The same during a turn or a call: a look on a few channels.
        weak_link(6, true); run();
        assert(!roam_scans && looks == 1 && hops == 1 && link_moves == 1 && lan_moves == 1 && !joins && connected);
        break;
    case 17: // Nothing nearer: the link stays, and no scan every second.
        weak_link(6, false); nearer_ap = false; run();
        assert(roam_scans == 1 && !joins && !hops && !link_moves && connected);
        break;
    case 18: // The move fails: its reconnect is wifi_mgr's, no word of a move.
        weak_link(3, false); move_fails = true; run();
        assert(roam_scans == 1 && !joins && !hops && !link_moves);
        break;
    case 19: // A call about to start on a weak link: looks everywhere and moves at once, though the call has the radio.
        weak_link(2, true); call_asks(); run();
        assert(roam_scans == 1 && !looks && hops == 1 && !joins && !atomic_load(&s_call_ask));
        break;
    case 20: // The same with nothing nearer: the call goes on where it is.
        weak_link(2, true); nearer_ap = false; call_asks(); run();
        assert(roam_scans == 1 && !hops && !atomic_load(&s_call_ask));
        break;
    case 21: // The link is good by the time the ask is read (a move just ended): no look, the call goes on.
        weak_link(2, true); rssi_now = -66; call_asks(); run();
        assert(!roam_scans && !hops && !atomic_load(&s_call_ask));
        break;
    case 22: // Another call asked meanwhile: this pass doesn't take its ask.
        weak_link(1, true); after_scan = asked_again; call_asks(); run();
        assert(roam_scans == 1 && atomic_load(&s_call_ask) == 8);
        break;
    case 23: // Wi-Fi turned off or its settings opened while it looked: no move, with a turn on or not.
        weak_link(6, true); after_scan = wifi_goes_off; run();
        assert(looks && !hops && !joins && !link_moves);
        break;
    case 24:
        weak_link(6, false); after_scan = editing_begins; run();
        assert(roam_scans == 1 && !hops && !joins);
        break;
    case 25: // Setup has the operation gate: no look.
        weak_link(6, true);
        for (int i = 0; i < 6; i++) ticks[i].busy = true;
        run();
        assert(!looks && !hops && !joins);
        break;
    case 26: // On a saved network that isn't the first: the move stays on it.
        weak_link(6, false); on_ssid = "other"; run();
        assert(roam_scans == 1 && hops == 1 && !joins && connected);
        break;
    case 27: // Reconnected since the last look: its wait is over, so another once it's weak 3 times again.
        weak_link(8, false); nearer_ap = false; after_scan = joins_again; run();
        assert(roam_scans == 2);
        break;
    case 40: // A call on a good link hears nothing: the router is asked, and it moves off if that's silent.
        weak_link(3, true); rssi_now = -60; quiet_ms = 5000; run();
        assert(stall_looks == 1 && !looks && !roam_scans && hops == 1 && link_moves == 1 && lan_moves == 1 && !joins);
        break;
    case 41: // It answers: the link stays, asked again 3 s on, not every second.
        weak_link(6, true); rssi_now = -60; quiet_ms = 5000; nearer_ap = false; run();
        assert(stall_looks == 2 && !looks && !hops && !joins && connected);
        break;
    case 42: // Audio comes, or no call is on: it isn't asked.
        weak_link(3, true); rssi_now = -60; quiet_ms = 200; run();
        assert(!stall_looks && !hops);
        break;
    case 44: // Audio comes back during the look: it stays where it is.
        weak_link(3, true); rssi_now = -60; quiet_ms = 5000; after_scan = audio_back; run();
        assert(stall_looks == 1 && !hops && !link_moves && connected);
        break;
    case 43:
        weak_link(3, false); rssi_now = -60; quiet_ms = 5000; run();
        assert(!stall_looks && !hops);
        break;
    case 30: { // A saved network tapped before its new password is written: the password is written, then it's joined.
        op_wifi_set("Office", "new-pass");
        op_wifi_join("Office");
        assert(kicked == (KEEP_SAVE | KEEP_JOIN) && !strcmp(s_pass, "new-pass"));
        int64_t next = 99;
        gate_busy = true;
        assert(!save_saved(kicked, &next) && !stored[0] && s_editing && s_want[0]);   // kept for the next pass
        gate_busy = false;
        assert(save_saved(kicked, &next));
        assert(!strcmp(stored, "set Office new-pass;choose Office;") && s_chosen && !s_want[0]);
        break;
    }
    case 31: { // Tapping the network in use, or one a join under way has just reached, keeps the connection.
        connected = true; s_creds_gen = 5;
        op_wifi_join("Office");
        int64_t next = 99;
        assert(save_saved(kicked, &next));
        assert(!stored[0] && s_creds_gen == 5 && !s_chosen && !disconnects);
        break;
    }
    case 32: { // Another one is moved first and joined; one that can't be joined as saved leaves the connection.
        connected = true; strcpy(ap_ssid, "Home"); s_creds_gen = 5; choose_ok = false;
        int64_t next = 99;
        op_wifi_join("Office");
        assert(save_saved(kicked, &next));
        assert(s_creds_gen == 5 && !s_chosen && !disconnects);
        choose_ok = true;
        op_wifi_join("Office");
        assert(save_saved(kicked, &next));
        assert(!strcmp(stored, "choose Office;") && s_creds_gen == 6 && s_chosen && creds_saves == 0);
        break;
    }
    case 33: { // Not a saved one, or one forgotten, or given a new password, since: no join of its own.
        op_wifi_join("Elsewhere");
        assert(!kicked && !s_want[0] && !s_editing);
        op_wifi_join("Office");
        op_wifi_set("Office", "new-pass");
        assert(!s_want[0]);
        op_wifi_join("Office");
        op_wifi_forget("Office");
        assert(!s_want[0]);
        kicked = 0;
        op_wifi_join("Office");
        assert(!kicked && !s_want[0]);
        break;
    }
    case 34: { // A choice made before the pairing changed hands is dropped.
        op_wifi_join("Office");
        setup_gen++;
        int64_t next = 99;
        assert(save_saved(kicked, &next));
        assert(!stored[0] && !s_chosen && !s_want[0]);
        break;
    }
    case 35: { // A password set after the keeper woke for a join is written with it, and not again by its own wake.
        op_wifi_join("Office");
        uint32_t woke = kicked;
        op_wifi_set("Office", "new-pass");
        int64_t next = 99;
        assert(save_saved(woke, &next));
        assert(!strcmp(stored, "set Office new-pass;"));
        assert(save_saved(KEEP_SAVE, &next) && creds_saves == 1);
        break;
    }
    case 36: { // Through the keeper: on another network, a tap leaves it and joins the one chosen.
        strcpy(ap_ssid, "Home");
        ticks[0] = ticks[1] = (tick_t){ .on = true, .saved = true, .connected = true };
        ticks[2] = (tick_t){ .on = true, .saved = true };
        nticks = 3;
        op_wifi_join("Office");
        run();
        assert(!strcmp(stored, "choose Office;") && creds_saves == 0);
        assert(joins == 1 && joined_first && connected);
        break;
    }
    default: return 2;
    }
    return 0;
}
'''
        source = out / "keeper.c"
        source.write_text(code)
        cls.binary = out / "keeper"
        command = [*shlex.split(os.environ.get("CC", "cc")), "-std=c11", "-Wall",
                   "-Wextra", "-Werror", "-Wno-unused-parameter", "-I", str(out), "-I", str(ROOT / "main"),
                   str(source), "-o", str(cls.binary)]
        compiled = subprocess.run(command, capture_output=True, text=True)
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)

    def run_case(self, case):
        result = subprocess.run([str(self.binary), str(case)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_off_cancels_pending_reconnect_without_ip(self):
        self.run_case(0)

    def test_no_saved_network_cancels_pending_reconnect(self):
        self.run_case(1)

    def test_stable_off_stops_only_once(self):
        self.run_case(2)

    def test_late_association_while_off_is_disconnected(self):
        self.run_case(3)

    def test_on_rejoins_and_next_off_cancels_again(self):
        self.run_case(4)

    def test_connected_on_is_unchanged(self):
        self.run_case(5)

    def test_nap_and_wake_still_work(self):
        self.run_case(6)

    def test_off_cancellation_retries_after_setup_releases_gate(self):
        self.run_case(7)

    def test_off_does_not_interrupt_setup_while_gate_is_busy(self):
        self.run_case(8)

    def test_saved_active_proxy_restarts_only_after_readback(self):
        self.run_case(9)

    def test_failed_proxy_save_keeps_working_connection(self):
        self.run_case(10)

    def test_another_networks_proxy_keeps_active_connection(self):
        self.run_case(11)

    def test_wifi_changes_from_before_a_reset_are_dropped(self):
        for case in (12, 13, 14):
            with self.subTest(case=case):
                self.run_case(case)

    def test_a_weak_link_moves_to_a_nearer_access_point_between_turns(self):
        for case in range(15, 28):
            with self.subTest(case=case):
                self.run_case(case)

    def test_a_stalled_call_asks_the_router_whatever_the_signal(self):
        for case in range(40, 45):
            with self.subTest(case=case):
                self.run_case(case)

    def test_joining_a_saved_network(self):
        for case in (30, 31, 32, 33, 34, 35, 36):
            with self.subTest(case=case):
                self.run_case(case)


if __name__ == "__main__":
    unittest.main()
