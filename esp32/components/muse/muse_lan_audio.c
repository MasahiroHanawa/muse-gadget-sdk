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

#include "muse_lan_audio.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mdns.h"
#include "nvs.h"

#include "secure_random.h"

static const char *TAG = "muse_lan_audio";

#define PORT 7780
#define SLOT_FRAMES 320            /* 20 ms at 16 kHz */
#define SLOTS 40                   /* 0.8 s: past it the oldest goes, so a stall never grows the delay */
#define REQUEST_MS 150             /* a connection has this long to ask, or it's closed */
#define KEEPALIVE_US 1000000
#define STATS_US 5000000
#define KEY_CHARS 32
#define NVS_NS "lan_audio"         /* an owner change erases it (muse_owner_keys.h keeps none of it) */

enum { PKT_PCM, PKT_FLUSH, PKT_KEEPALIVE };

/* On the wire as it is (little-endian), then `frames` samples. */
typedef struct {
    uint16_t magic;
    uint16_t type;
    uint32_t ms;                   /* the gadget's clock when the speaker got it */
    uint16_t frames;
    uint16_t dropped;              /* slots lost so far, wraps */
} pkt_head_t;
_Static_assert(sizeof(pkt_head_t) == 12, "the page reads 12 bytes");

typedef struct {
    pkt_head_t h;
    int16_t pcm[SLOT_FRAMES];
} slot_t;

static slot_t *s_ring;
static unsigned s_head, s_count;   /* under s_lock */
static uint16_t s_dropped;
static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static atomic_bool s_on, s_both, s_listening, s_new_key;
static char s_key[KEY_CHARS + 1];   /* written by the server task alone, under s_lock */

extern const char muse_lan_audio_page_start[] asm("_binary_muse_lan_audio_html_start");
extern const char muse_lan_audio_page_end[] asm("_binary_muse_lan_audio_html_end");

static void put(uint16_t type, const int16_t *pcm, size_t n)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);   /* held only for a copy */
    if (type == PKT_FLUSH) {
        s_count = 0;
    }
    if (s_count == SLOTS) {
        s_head = (s_head + 1) % SLOTS;
        s_count--;
        s_dropped++;
    }
    slot_t *s = &s_ring[(s_head + s_count) % SLOTS];
    s->h = (pkt_head_t){ .magic = 0x4d55, .type = type, .ms = (uint32_t)(esp_timer_get_time() / 1000),
                         .frames = (uint16_t)n, .dropped = s_dropped };
    if (n) {
        memcpy(s->pcm, pcm, n * sizeof(int16_t));
    }
    s_count++;
    xSemaphoreGive(s_lock);
    xTaskNotifyGive(s_task);
}

void muse_lan_audio_push(const int16_t *mono, size_t frames)
{
    while (frames && atomic_load(&s_listening)) {
        size_t n = frames > SLOT_FRAMES ? SLOT_FRAMES : frames;
        put(PKT_PCM, mono, n);
        mono += n;
        frames -= n;
    }
}

void muse_lan_audio_flush(void)
{
    if (atomic_load(&s_listening)) {
        put(PKT_FLUSH, NULL, 0);
    }
}

bool muse_lan_audio_mutes_speaker(void)
{
    return atomic_load(&s_listening) && !atomic_load(&s_both);
}

static bool take(slot_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool got = s_count > 0;
    if (got) {
        const slot_t *s = &s_ring[s_head];
        out->h = s->h;
        memcpy(out->pcm, s->pcm, s->h.frames * sizeof(int16_t));
        s_head = (s_head + 1) % SLOTS;
        s_count--;
    }
    xSemaphoreGive(s_lock);
    return got;
}

static bool send_all(int sock, const void *data, size_t len)
{
    const char *p = data;
    while (len) {
        int n = send(sock, p, len, 0);   /* SO_SNDTIMEO bounds it */
        if (n <= 0) {
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

/* A key of its own, or the one kept. False with the radio off, when
 * secure_random() refuses: asked again. */
static bool have_key(void)
{
    bool fresh = atomic_load(&s_new_key);
    if (s_key[0] && !fresh) {
        return true;
    }
    uint8_t raw[KEY_CHARS / 2];
    if (!secure_random(raw, sizeof(raw))) {
        return false;
    }
    char key[KEY_CHARS + 1];
    for (size_t i = 0; i < sizeof(raw); i++) {
        snprintf(key + 2 * i, 3, "%02x", raw[i]);
    }
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, "key", key);
        err = err == ESP_OK ? nvs_commit(h) : err;
        nvs_close(h);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "the new link isn't saved: %s", esp_err_to_name(err));
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memcpy(s_key, key, sizeof(key));
    xSemaphoreGive(s_lock);
    atomic_store(&s_new_key, false);
    return true;
}

/* The gadget's name on whatever network it's on, up while the server is: its
 * address changes with the network (a phone's hotspot), the name doesn't. */
static char s_host[24];

static void name_up(void)
{
    if (s_host[0]) {
        return;
    }
    esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "no .local name: %s", esp_err_to_name(err));   /* the address still works */
        return;
    }
    uint8_t m[6] = { 0 };
    esp_read_mac(m, ESP_MAC_WIFI_STA);
    char host[16];
    snprintf(host, sizeof(host), "muse-%02x%02x%02x", m[3], m[4], m[5]);
    err = mdns_hostname_set(host);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "no .local name: %s", esp_err_to_name(err));
        mdns_free();
        return;
    }
    snprintf(s_host, sizeof(s_host), "%s.local", host);
    ESP_LOGI(TAG, "named %s", s_host);
}

static void name_down(void)
{
    if (s_host[0]) {
        mdns_free();
        s_host[0] = '\0';
    }
}

static int listen_socket(void)
{
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(s, 2) != 0) {
        ESP_LOGE(TAG, "can't listen on port %d: errno %d", PORT, errno);
        close(s);
        return -1;
    }
    return s;
}

/* Takes one connection and answers it. Returns its socket when it asked for
 * the sound, else -1. */
static int serve(int lsock)
{
    int sock = accept(lsock, NULL, NULL);
    if (sock < 0) {
        return -1;
    }
    struct timeval tx = { .tv_sec = 2 };
    int one = 1;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tx, sizeof(tx));
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    char req[1024];
    size_t have = 0;
    int64_t until = esp_timer_get_time() + REQUEST_MS * 1000;
    bool whole = false;
    while (!whole && have < sizeof(req) - 1) {
        int64_t left = until - esp_timer_get_time();
        if (left <= 0) {
            break;
        }
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(sock, &rd);
        struct timeval tv = { .tv_usec = (suseconds_t)left };
        if (select(sock + 1, &rd, NULL, NULL, &tv) <= 0) {
            break;
        }
        int n = recv(sock, req + have, sizeof(req) - 1 - have, 0);
        if (n <= 0) {
            break;
        }
        have += (size_t)n;
        req[have] = '\0';
        whole = strstr(req, "\r\n\r\n") != NULL;
    }
    size_t key = strlen(s_key);
    unsigned diff = !whole || have < 5 + key + 1 || memcmp(req, "GET /", 5) != 0;
    for (size_t i = 0; !diff && i < key; i++) {
        diff |= (unsigned)(req[5 + i] ^ s_key[i]);
    }
    const char *rest = req + 5 + key;
    if (!diff && !strncmp(rest, "/s ", 3)) {
        static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                 "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
        if (send_all(sock, ok, sizeof(ok) - 1)) {
            return sock;
        }
    } else if (!diff && !strncmp(rest, "/h ", 3)) {
        /* The name, for the page; open to its other address, so a page there can try it (it knows the key). */
        char ok[192];
        int n = snprintf(ok, sizeof(ok), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\n"
                         "Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n%s", s_host);
        send_all(sock, ok, (size_t)n);
    } else if (!diff && *rest == ' ') {
        static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                                 "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n";
        if (send_all(sock, ok, sizeof(ok) - 1)) {
            send_all(sock, muse_lan_audio_page_start, (size_t)(muse_lan_audio_page_end - muse_lan_audio_page_start));
        }
    } else {
        static const char no[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(sock, no, sizeof(no) - 1);
    }
    shutdown(sock, SHUT_WR);
    close(sock);
    return -1;
}

static void hang_up(int *sock, const char *why)
{
    if (*sock >= 0) {
        atomic_store(&s_listening, false);   /* the gadget's speaker plays again */
        close(*sock);
        *sock = -1;
        ESP_LOGI(TAG, "listener gone: %s", why);
    }
}

static bool readable(int sock, int wait_ms)
{
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(sock, &rd);
    struct timeval tv = { .tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000 };
    return select(sock + 1, &rd, NULL, NULL, &tv) > 0;
}

/* Never ends and never maps flash: its stack is in PSRAM (its NVS write is
 * fine there: the option needs code running from PSRAM). */
static void server_task(void *arg)
{
    slot_t *out = arg;
    int lsock = -1, sock = -1;
    int64_t sent_at = 0, stats_at = 0;
    unsigned sent = 0, slowest_ms = 0;
    uint16_t dropped_then = 0;
    for (;;) {
        if (!atomic_load(&s_on)) {
            hang_up(&sock, "turned off");
            if (lsock >= 0) {
                close(lsock);
                lsock = -1;
            }
            name_down();
            ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
            continue;
        }
        if (atomic_load(&s_new_key)) {
            hang_up(&sock, "a new link");
        }
        if (!have_key()) {
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        if (lsock < 0 && (lsock = listen_socket()) < 0) {
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        name_up();
        if (sock >= 0) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100));
        }
        if (readable(lsock, sock >= 0 ? 0 : 500)) {
            int got = serve(lsock);
            if (got >= 0) {
                hang_up(&sock, "another took its place");
                sock = got;
                xSemaphoreTake(s_lock, portMAX_DELAY);
                s_count = 0;
                dropped_then = s_dropped;
                xSemaphoreGive(s_lock);
                sent = slowest_ms = 0;
                sent_at = stats_at = esp_timer_get_time();
                atomic_store(&s_listening, true);
                ESP_LOGI(TAG, "a browser is listening");
            }
        }
        if (sock < 0) {
            continue;
        }
        bool ok = true;
        while (ok && take(out)) {
            int64_t t = esp_timer_get_time();
            ok = send_all(sock, out, sizeof(out->h) + out->h.frames * sizeof(int16_t));
            sent_at = esp_timer_get_time();
            unsigned ms = (unsigned)((sent_at - t) / 1000);
            slowest_ms = ms > slowest_ms ? ms : slowest_ms;
            sent++;
        }
        int64_t now = esp_timer_get_time();
        if (ok && now - sent_at > KEEPALIVE_US) {
            pkt_head_t h = { .magic = 0x4d55, .type = PKT_KEEPALIVE, .ms = (uint32_t)(now / 1000), .dropped = s_dropped };
            ok = send_all(sock, &h, sizeof(h));
            sent_at = now;
        }
        if (!ok) {
            hang_up(&sock, "the connection ended");
            continue;
        }
        if (now - stats_at > STATS_US) {
            if (sent) {
                ESP_LOGI(TAG, "%u packets, %u dropped, slowest send %u ms, internal RAM %u (lowest %u)", sent,
                         (unsigned)(uint16_t)(s_dropped - dropped_then), slowest_ms,
                         (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                         (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
            }
            stats_at = now;
            sent = slowest_ms = 0;
            dropped_then = s_dropped;
        }
    }
}

static bool start(void)
{
    if (s_task) {
        return true;
    }
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
    }
    if (!s_ring) {
        s_ring = heap_caps_malloc((SLOTS + 1) * sizeof(slot_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    return s_lock && s_ring &&
           xTaskCreatePinnedToCoreWithCaps(server_task, "lan_audio", 6144, &s_ring[SLOTS], 5, &s_task, 0,
                                           MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) == pdPASS;
}

static void turn(bool on)
{
    if (on && !start()) {
        ESP_LOGE(TAG, "no memory to start");
        return;
    }
    atomic_store(&s_on, on);
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

void muse_lan_audio_init(void)
{
    uint8_t on = 0;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return;   /* never turned on */
    }
    size_t n = sizeof(s_key);
    if (nvs_get_str(h, "key", s_key, &n) != ESP_OK || n != sizeof(s_key)) {
        s_key[0] = '\0';
    }
    nvs_get_u8(h, "on", &on);
    nvs_close(h);
    if (on) {
        turn(true);
    }
}

bool muse_lan_audio_on(void)
{
    return atomic_load(&s_on);
}

void muse_lan_audio_set_on(bool on)
{
    turn(on);
    on = atomic_load(&s_on);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_u8(h, "on", on) == ESP_OK) {
            nvs_commit(h);
        }
        nvs_close(h);
    }
}

void muse_lan_audio_new_link(void)
{
    if (atomic_load(&s_on)) {
        atomic_store(&s_new_key, true);
        xTaskNotifyGive(s_task);
    }
}

bool muse_lan_audio_listening(void)
{
    return atomic_load(&s_listening);
}

bool muse_lan_audio_url(char *out, size_t cap)
{
    esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    esp_netif_ip_info_t ip = { 0 };
    if (!s_lock || atomic_load(&s_new_key) || !sta || esp_netif_get_ip_info(sta, &ip) != ESP_OK || !ip.ip.addr) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = s_key[0] != '\0';
    snprintf(out, cap, "http://" IPSTR ":%d/%s", IP2STR(&ip.ip), PORT, s_key);
    xSemaphoreGive(s_lock);
    return ok;
}

bool muse_lan_audio_console(const char *line)
{
    if (!strcmp(line, "lan.audio=1") || !strcmp(line, "lan.audio=both")) {
        atomic_store(&s_both, line[10] == 'b');
        muse_lan_audio_set_on(true);
    } else if (!strcmp(line, "lan.audio=0")) {
        muse_lan_audio_set_on(false);
    } else if (strcmp(line, "lan.audio?") != 0) {
        return false;
    }
    char url[MUSE_LAN_AUDIO_URL_MAX];
    if (!atomic_load(&s_on)) {
        printf("@lan.audio off\n");
    } else if (!muse_lan_audio_url(url, sizeof(url))) {
        printf("@lan.audio on, no address yet\n");
    } else {
        printf("@lan.audio %s%s%s\n", url, atomic_load(&s_both) ? " (speaker too)" : "",
               atomic_load(&s_listening) ? " (listening)" : "");
    }
    fflush(stdout);
    return true;
}
