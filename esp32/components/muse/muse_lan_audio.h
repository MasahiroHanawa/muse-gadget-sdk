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
 * experiment for listening on earphones): off at every boot. The USB
 * console's lan.audio=1 starts a small HTTP server and prints the page's
 * address, which holds a random key; whoever has the address hears what the
 * speaker plays. lan.audio=both keeps the gadget's speaker on beside it,
 * lan.audio=0 stops it, lan.audio? reports.
 */
#if CONFIG_MUSE_LAN_AUDIO
/* What the speaker is about to play, 16 kHz mono. Never waits on the network. */
void muse_lan_audio_push(const int16_t *mono, size_t frames);
/* A sound was cut off: the listener drops what it holds. */
void muse_lan_audio_flush(void);
/* A browser is listening, so the gadget's own speaker stays silent. */
bool muse_lan_audio_mutes_speaker(void);
/* The console's lan.audio words; false: not one of them. */
bool muse_lan_audio_console(const char *line);
#else
static inline void muse_lan_audio_push(const int16_t *mono, size_t frames) { (void)mono; (void)frames; }
static inline void muse_lan_audio_flush(void) {}
static inline bool muse_lan_audio_mutes_speaker(void) { return false; }
static inline bool muse_lan_audio_console(const char *line) { (void)line; return false; }
#endif
