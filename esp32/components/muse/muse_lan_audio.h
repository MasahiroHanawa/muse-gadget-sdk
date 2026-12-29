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

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sdkconfig.h"

/*
 * Muse's voice to a browser on the same network (CONFIG_MUSE_LAN_AUDIO, an
 * experiment for listening on earphones). Settings > Sound > Earphones (or
 * the USB console's lan.audio=1 / 0) turns a small HTTP server on or off,
 * kept across restarts. It's up only while the gadget is a station with an
 * address. The page's link holds a random key after its '#', which a browser
 * never sends: the page proves it has the key (HMAC-SHA256 over a nonce of the
 * gadget's), and the gadget proves it back before the page moves to its name.
 * The key is kept until New link or an owner change. The sound itself isn't
 * encrypted. lan.audio=both keeps the gadget's speaker on beside it until the
 * next restart; lan.audio? never prints the key.
 *
 * Off, New link and an owner change cut the listener at once: nothing queued
 * goes out after the call returns. Only what the network stack already took does.
 */
#define MUSE_LAN_AUDIO_URL_MAX 80

#if CONFIG_MUSE_LAN_AUDIO
/* At boot, once NVS is up and before anything that can call the rest: starts
 * the server if it was left on. Until then (SAFE mode too) the rest do nothing. */
void muse_lan_audio_init(void);
bool muse_lan_audio_on(void);
bool muse_lan_audio_set_on(bool on);          /* false: not started, or not saved */
bool muse_lan_audio_new_link(void);           /* the old link is dead either way; false: no new one saved yet (tried again) */
/* The last change couldn't be saved: a restart may bring back what was saved before it. */
bool muse_lan_audio_unsaved(void);
bool muse_lan_audio_url(char *out, size_t cap);   /* with the key; false: no Wi-Fi address or key yet */
bool muse_lan_audio_listening(void);          /* a browser is connected */
/* The gadget changes hands (any task): off, the listener cut, the key gone. The caller erases NVS. */
void muse_lan_audio_forget(void);
/* What the speaker is about to play, 16 kHz mono; muted: the user's own mute, nobody hears it. Never waits on the
 * network. True: a browser has it, so the gadget's own speaker stays silent for it. */
bool muse_lan_audio_push(const int16_t *mono, size_t frames, bool muted);
/* A sound was cut off: the listener drops what it holds. */
void muse_lan_audio_flush(void);
bool muse_lan_audio_mutes_speaker(void);
/* The station moved to another access point and kept its address. mDNS took the leave for a drop and waits for an
 * address event that won't come: its name goes up again. */
void muse_lan_audio_moved(void);
/* The console's lan.audio words; false: not one of them. */
bool muse_lan_audio_console(const char *line);
#else
static inline void muse_lan_audio_init(void) {}
static inline bool muse_lan_audio_push(const int16_t *mono, size_t frames, bool muted)
{
    (void)mono;
    (void)frames;
    (void)muted;
    return false;
}
static inline void muse_lan_audio_flush(void) {}
static inline bool muse_lan_audio_mutes_speaker(void) { return false; }
static inline void muse_lan_audio_moved(void) {}
static inline bool muse_lan_audio_console(const char *line) { (void)line; return false; }
#endif
