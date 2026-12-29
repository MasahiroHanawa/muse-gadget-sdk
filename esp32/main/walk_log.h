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


// The newest log lines about Wi-Fi, calls and presses, kept in PSRAM for the
// USB console's log.dump: what happened while the gadget was carried off the
// cable. RAM only, gone at a restart, never in a bug report (that's
// diagnostic_log.h, which keeps calls out on purpose).

#pragma once

// CONFIG_MUSE_WALK_TEST only.
void walk_log_start(void);
void walk_log_clear(void);  // at a change of owner
void walk_log_dump(void);   // to the console, between @log.begin and @log.end
