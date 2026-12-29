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


#include "walk_log.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "log_tee.h"

#define RING_BYTES (64 * 1024)
#define LINE_BYTES 256

static char *s_ring;
static uint32_t s_total;   // bytes ever written; the ring holds the last RING_BYTES
static SemaphoreHandle_t s_lock;
static atomic_bool s_on;   // both are there, and lines come in

static atomic_uint s_gen;   // counts the clears: no line from before one lands after it, and a dump ends there

static bool wanted(uint32_t *token) {
    *token = atomic_load(&s_gen);
    return true;
}

static bool keep(const char *line) {
    static const char *const tags[] = { "link.wifi:", "link.muse:", "wifi:", "muse_call:", "muse_chat_session:",
                                        "muse_input:", "muse_voice:", "muse_battery:", "muse_lan_audio:",
                                        "muse_wake:" };
    const char *tag = strstr(line, ") ");
    if (!tag) return false;
    for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); i++) {
        if (strncmp(tag + 2, tags[i], strlen(tags[i])) == 0) return true;
    }
    return false;
}

static void put(const char *p, size_t n) {
    while (n) {
        size_t at = s_total % RING_BYTES, run = RING_BYTES - at < n ? RING_BYTES - at : n;
        memcpy(s_ring + at, p, run);
        s_total += run;
        p += run;
        n -= run;
    }
}

static void line(const char *text, size_t len, size_t full, uint32_t token) {
    (void)full;
    if (!atomic_load(&s_on) || !keep(text) || xSemaphoreTake(s_lock, 0) != pdTRUE) return;   // never waits: a line is lost to a dump
    if (token == atomic_load(&s_gen)) {
        put(text, len);
        if (len && text[len - 1] != '\n') put("\n", 1);
    }
    xSemaphoreGive(s_lock);
}

void walk_log_start(void) {
    static const log_tee_sink_t sink = { .line_bytes = LINE_BYTES, .wanted = wanted, .line = line };
    if (atomic_load(&s_on)) return;
    s_lock = xSemaphoreCreateMutex();
    s_ring = heap_caps_malloc(RING_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (s_lock && s_ring && log_tee_add(&sink)) {
        atomic_store(&s_on, true);
        return;
    }
    if (s_lock) vSemaphoreDelete(s_lock);
    heap_caps_free(s_ring);
    s_lock = NULL;
    s_ring = NULL;
    printf("@log no room\n");
}

void walk_log_clear(void) {
    if (!atomic_load(&s_on)) return;
    atomic_fetch_add(&s_gen, 1);
    if (xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return;
    memset(s_ring, 0, RING_BYTES);
    s_total = 0;
    xSemaphoreGive(s_lock);
}

void walk_log_dump(void) {
    if (!atomic_load(&s_on) || xSemaphoreTake(s_lock, portMAX_DELAY) != pdTRUE) return;
    unsigned gen = atomic_load(&s_gen);
    uint32_t from = s_total > RING_BYTES ? s_total - RING_BYTES : 0;
    printf("@log.begin %u\n", (unsigned)(s_total - from));
    while (from != s_total && gen == atomic_load(&s_gen)) {
        size_t at = from % RING_BYTES, n = RING_BYTES - at;
        if (n > s_total - from) n = s_total - from;
        if (n > 1024) n = 1024;
        fwrite(s_ring + at, 1, n, stdout);
        fflush(stdout);
        from += n;
        vTaskDelay(1);
    }
    printf("\n@log.end\n");
    fflush(stdout);
    xSemaphoreGive(s_lock);
}
