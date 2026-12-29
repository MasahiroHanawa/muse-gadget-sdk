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
#include <stdlib.h>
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
#include "psa/crypto.h"

#include "secure_random.h"

static const char *TAG = "muse_lan_audio";

#define PORT 7780
#define SLOT_FRAMES 320            /* 20 ms at 16 kHz */
#define SLOTS 40                   /* 0.8 s: past it the oldest goes, so a stall never grows the delay */
#define ASKERS 3                   /* connections being answered at once; more wait in the backlog */
#define ASK_US 2000000             /* each has this long, answer included */
#define STALL_US 2000000           /* a listener that takes nothing this long is gone */
#define NONCE_MS 30000
#define KEEPALIVE_US 1000000
#define STATS_US 5000000
#define KEY_CHARS 32
#define MAC_CHARS 64
#define NVS_NS "lan_audio"         /* an owner change erases it (muse_owner_keys.h keeps none of it) */

/* On the wire as it is (little-endian), then `frames` samples; none: a keepalive. */
typedef struct {
    uint16_t magic;
    uint16_t cut;                  /* counts sounds cut off: a new value, and the page drops what it holds */
    uint32_t ms;                   /* the gadget's clock when the speaker got it */
    uint16_t frames;
    uint16_t dropped;              /* slots lost so far, wraps */
} pkt_head_t;
_Static_assert(sizeof(pkt_head_t) == 12, "the page reads 12 bytes");

typedef struct {
    pkt_head_t h;
    int16_t pcm[SLOT_FRAMES];
} slot_t;

/* A connection until it's answered. */
typedef struct {
    int sock;                      /* -1: free */
    int64_t until;
    size_t have, at;               /* read of req; sent of the answer */
    bool answering, stream;
    const char *body;
    size_t head_len, body_len;
    char page[KEY_CHARS + 1];      /* the page's own id, from a request that proved the key */
    unsigned gen;                  /* s_gen as it was proved */
    char head[384];
    char req[1024];
} asker_t;

/* The server task's memory: one block in PSRAM. */
typedef struct {
    slot_t ring[SLOTS];
    slot_t out;
    asker_t askers[ASKERS];
} mem_t;

static mem_t *s_mem;
static TaskHandle_t s_task;
static SemaphoreHandle_t s_lock;   /* short: a copy, never a wait */
static SemaphoreHandle_t s_cfg;    /* whoever changes on, the key or their saved copies */
static atomic_bool s_ready, s_on, s_both, s_unsaved, s_forgot, s_moved;
/* Under s_lock. */
static unsigned s_head, s_count, s_gen;   /* gen: moves as a listener starts or is cut */
static uint16_t s_dropped, s_cuts;
static bool s_listening;
static char s_key[KEY_CHARS + 1];  /* only ever a saved one */

extern const char muse_lan_audio_page_start[] asm("_binary_muse_lan_audio_html_start");
extern const char muse_lan_audio_page_end[] asm("_binary_muse_lan_audio_html_end");

static void lock(void) { xSemaphoreTake(s_lock, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGive(s_lock); }

static void wake(void)
{
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

/* With s_lock. */
static void put(const int16_t *pcm, size_t n)
{
    if (s_count == SLOTS) {
        s_head = (s_head + 1) % SLOTS;
        s_count--;
        s_dropped++;
    }
    slot_t *s = &s_mem->ring[(s_head + s_count) % SLOTS];
    s->h = (pkt_head_t){ .magic = 0x4d55, .cut = s_cuts, .ms = (uint32_t)(esp_timer_get_time() / 1000),
                         .frames = (uint16_t)n, .dropped = s_dropped };
    if (n) {
        memcpy(s->pcm, pcm, n * sizeof(int16_t));
    }
    s_count++;
}

bool muse_lan_audio_push(const int16_t *mono, size_t frames, bool muted)
{
    static atomic_bool was_muted;
    if (atomic_exchange(&was_muted, muted) != muted && muted) {
        muse_lan_audio_flush();   /* what it already holds goes quiet too */
    }
    if (!atomic_load(&s_ready)) {
        return false;
    }
    lock();
    bool has = s_listening;
    while (has && !muted && frames) {
        size_t n = frames > SLOT_FRAMES ? SLOT_FRAMES : frames;
        put(mono, n);
        mono += n;
        frames -= n;
    }
    unlock();
    if (has) {
        wake();
    }
    return has && !atomic_load(&s_both);
}

void muse_lan_audio_flush(void)
{
    if (!atomic_load(&s_ready)) {
        return;
    }
    lock();
    bool has = s_listening;
    if (has) {
        s_count = 0;
        s_cuts++;       /* every later packet says so: a dropped one loses nothing */
        put(NULL, 0);
    }
    unlock();
    if (has) {
        wake();
    }
}

bool muse_lan_audio_listening(void)
{
    if (!atomic_load(&s_ready)) {
        return false;
    }
    lock();
    bool has = s_listening;
    unlock();
    return has;
}

bool muse_lan_audio_mutes_speaker(void)
{
    return muse_lan_audio_listening() && !atomic_load(&s_both);
}

/* The listener's next packet; false: none, or it isn't the listener any more (*mine false). */
static bool take(slot_t *out, unsigned gen, bool *mine)
{
    lock();
    *mine = s_listening && s_gen == gen;
    bool got = *mine && s_count > 0;
    if (got) {
        const slot_t *s = &s_mem->ring[s_head];
        out->h = s->h;
        memcpy(out->pcm, s->pcm, s->h.frames * sizeof(int16_t));
        s_head = (s_head + 1) % SLOTS;
        s_count--;
    }
    unlock();
    return got;
}

/* Nobody listens from here on, nor does a proof already taken count. */
static void cut(bool key_too)
{
    lock();
    s_listening = false;
    s_count = 0;
    s_gen++;
    if (key_too) {
        memset(s_key, 0, sizeof(s_key));
    }
    unlock();
    wake();
}

/* With s_cfg. */
static bool save(const char *key, int on)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = key ? nvs_set_str(h, "key", key) : ESP_OK;
        err = err == ESP_OK && on >= 0 ? nvs_set_u8(h, "on", (uint8_t)on) : err;
        err = err == ESP_OK ? nvs_commit(h) : err;
        nvs_close(h);
    }
    atomic_store(&s_unsaved, err != ESP_OK);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "%s isn't saved: %s", key ? "the new link" : "on or off", esp_err_to_name(err));
    }
    return err == ESP_OK;
}

static void hex(char *out, const uint8_t *in, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        snprintf(out + 2 * i, 3, "%02x", in[i]);
    }
}

/* With s_cfg: a key, once it's saved. False with the radio off, when
 * secure_random() refuses, or with NVS failing: the server asks again. */
static bool make_key(void)
{
    uint8_t raw[KEY_CHARS / 2];
    char key[KEY_CHARS + 1];
    if (!secure_random(raw, sizeof(raw))) {
        return false;
    }
    hex(key, raw, sizeof(raw));
    if (!save(key, -1)) {
        return false;
    }
    lock();
    memcpy(s_key, key, sizeof(key));
    unlock();
    return true;
}

static bool key_copy(char *key)
{
    lock();
    memcpy(key, s_key, sizeof(s_key));
    unlock();
    return key[0] != '\0';
}

static bool have_key(void)
{
    char key[KEY_CHARS + 1];
    if (key_copy(key)) {
        return true;
    }
    xSemaphoreTake(s_cfg, portMAX_DELAY);
    bool ok = atomic_load(&s_on) && (key_copy(key) || make_key());
    xSemaphoreGive(s_cfg);
    return ok;
}

/* HMAC-SHA256 of what, then a and b, as hex. */
static bool mac(char out[MAC_CHARS + 1], const void *key, size_t klen, char what, const char *a, const char *b)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_key_id_t id = 0;
    char text[1 + 2 * KEY_CHARS + 1];
    int n = snprintf(text, sizeof(text), "%c%s%s", what, a, b);
    uint8_t raw[MAC_CHARS / 2];
    size_t len = 0;
    if (n < 0 || n >= (int)sizeof(text) || psa_crypto_init() != PSA_SUCCESS ||
        psa_import_key(&attr, key, klen, &id) != PSA_SUCCESS) {
        return false;
    }
    bool ok = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), (const uint8_t *)text, (size_t)n, raw, sizeof(raw),
                              &len) == PSA_SUCCESS && len == sizeof(raw);
    psa_destroy_key(id);
    if (ok) {
        hex(out, raw, sizeof(raw));
    }
    return ok;
}

static bool same(const char *a, const char *b, size_t n)
{
    unsigned diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (unsigned)(a[i] ^ b[i]);   /* all of it, wherever it differs */
    }
    return !diff;
}

/* A nonce is the time it was made and a MAC of it under this boot's secret, so
 * nobody asking for many pushes out another's. One that worked works once. It
 * carries the time's low 32 bits; the MAC is of all of it, which never wraps. */
static uint8_t s_boot[32];
static bool s_boot_set;
static int64_t s_nonce_last, s_nonce_used[8];
static int64_t s_nonce_floor;   /* the newest one forgotten: none up to it works */

static bool nonce_make(char out[KEY_CHARS + 1], int64_t ms)
{
    char at[17], tag[MAC_CHARS + 1];
    snprintf(at, sizeof(at), "%016llx", (unsigned long long)ms);
    if (!mac(tag, s_boot, sizeof(s_boot), 'n', at, "")) {
        return false;
    }
    snprintf(out, KEY_CHARS + 1, "%s%.24s", at + 8, tag);
    return true;
}

static bool nonce_ok(const char *nonce, int64_t now, int64_t *ms)
{
    char at[9], want[KEY_CHARS + 1];
    snprintf(at, sizeof(at), "%.8s", nonce);
    /* (+ 1000: asks in one millisecond are numbered ahead of the clock) */
    uint32_t age = (uint32_t)(now + 1000) - (uint32_t)strtoul(at, NULL, 16);
    *ms = now + 1000 - age;
    if (age > NONCE_MS + 1000 || *ms <= s_nonce_floor || !nonce_make(want, *ms) || !same(nonce, want, KEY_CHARS)) {
        return false;
    }
    for (size_t i = 0; i < sizeof(s_nonce_used) / sizeof(s_nonce_used[0]); i++) {
        if (s_nonce_used[i] == *ms) {
            return false;
        }
    }
    return true;
}

/* It worked: in the oldest one's place, which the floor then keeps out. */
static void nonce_use(int64_t ms)
{
    size_t oldest = 0;
    for (size_t i = 1; i < sizeof(s_nonce_used) / sizeof(s_nonce_used[0]); i++) {
        if (s_nonce_used[i] < s_nonce_used[oldest]) {
            oldest = i;
        }
    }
    s_nonce_floor = s_nonce_used[oldest];
    s_nonce_used[oldest] = ms;
}

/* The gadget's name on whatever network it's on, up while the server is: its
 * address changes with the network (a phone's hotspot), the name doesn't. */
static char s_host[24];

static void name_up(void)
{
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

/* The station's address, 0 without one: down, asleep, or the setup hotspot's turn. */
static uint32_t station(void)
{
    esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    esp_netif_ip_info_t ip = { 0 };
    return sta && esp_netif_is_netif_up(sta) && esp_netif_get_ip_info(sta, &ip) == ESP_OK ? ip.ip.addr : 0;
}

static void unblock(int sock)
{
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
}

static int listen_socket(uint32_t addr)
{
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = addr };
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(s, 2) != 0) {
        ESP_LOGE(TAG, "can't listen on port %d: errno %d", PORT, errno);
        close(s);
        return -1;
    }
    unblock(s);
    return s;
}

/* Pages whose place another took: each stays away until its user presses Listen again (a new id). */
static char s_displaced[4][KEY_CHARS + 1];
static unsigned s_displaced_at;

static bool is_hex(const char *p, size_t n)
{
    return strspn(p, "0123456789abcdef") >= n;
}

/* "GET /<what>/<page's id>/<nonce>/<mac> ", proved with the key; *key: what it was proved with. */
static bool proved(asker_t *a, char what, char *nonce, char *key)
{
    const char *p = a->req + 5;   /* past "GET /" */
    if (p[0] != what || p[1] != '/') {
        return false;
    }
    p += 2;
    const char *n = p + KEY_CHARS + 1, *m = n + KEY_CHARS + 1;
    if (!is_hex(p, KEY_CHARS) || p[KEY_CHARS] != '/' || !is_hex(n, KEY_CHARS) || n[KEY_CHARS] != '/' ||
        !is_hex(m, MAC_CHARS) || m[MAC_CHARS] != ' ') {
        return false;
    }
    snprintf(a->page, sizeof(a->page), "%.*s", KEY_CHARS, p);
    snprintf(nonce, KEY_CHARS + 1, "%.*s", KEY_CHARS, n);
    lock();
    a->gen = s_gen;   /* with the key: one replaced meanwhile moves it */
    memcpy(key, s_key, sizeof(s_key));
    unlock();
    char want[MAC_CHARS + 1];
    int64_t ms;
    if (!key[0] || !nonce_ok(nonce, esp_timer_get_time() / 1000, &ms) ||
        !mac(want, key, KEY_CHARS, what, nonce, a->page) || !same(m, want, MAC_CHARS)) {
        return false;
    }
    nonce_use(ms);
    return true;
}

static void answer(asker_t *a, const char *status, const char *type, const char *text)
{
    a->head_len = (size_t)snprintf(a->head, sizeof(a->head),
                                   "HTTP/1.1 %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\n"
                                   "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n%s"
                                   "Connection: close\r\n\r\n%s", status, type,
                                   /* The page at the address asks these of the name, another origin. */
                                   a->stream || a->body ? "" : "Access-Control-Allow-Origin: *\r\n", text);
    a->answering = true;
}

/* A whole request (or as much as came): what to say to it. */
static void decide(asker_t *a)
{
    char nonce[KEY_CHARS + 1], key[KEY_CHARS + 1], text[24 + 1 + MAC_CHARS + 1] = "";
    const char *q = a->req;
    if (!strncmp(q, "GET / ", 6)) {   /* the page holds nothing secret */
        a->body = muse_lan_audio_page_start;
        a->body_len = (size_t)(muse_lan_audio_page_end - muse_lan_audio_page_start);
        answer(a, "200 OK", "text/html; charset=utf-8", "");
    } else if (!strncmp(q, "GET /n ", 7)) {
        int64_t ms = esp_timer_get_time() / 1000;
        ms = ms > s_nonce_last ? ms : s_nonce_last + 1;
        s_nonce_last = ms;
        bool ok = nonce_make(nonce, ms);
        answer(a, ok ? "200 OK" : "503 Service Unavailable", "text/plain", ok ? nonce : "");
    } else if (!strncmp(q, "GET /s/", 7) && proved(a, 's', nonce, key)) {
        for (size_t i = 0; i < sizeof(s_displaced) / sizeof(s_displaced[0]); i++) {
            if (!strcmp(s_displaced[i], a->page)) {
                answer(a, "409 Conflict", "text/plain", "");
                return;
            }
        }
        a->stream = true;
        answer(a, "200 OK", "application/octet-stream", "");
    } else if (!strncmp(q, "GET /h/", 7) && proved(a, 'h', nonce, key)) {
        char back[MAC_CHARS + 1];   /* that this is the gadget, before the page moves here */
        bool ok = mac(back, key, KEY_CHARS, 'H', nonce, a->page);
        if (ok) {
            snprintf(text, sizeof(text), "%s %s", s_host, back);
        }
        answer(a, ok ? "200 OK" : "503 Service Unavailable", "text/plain", text);
    } else {
        bool asks = !strncmp(q, "GET /s/", 7) || !strncmp(q, "GET /h/", 7);
        answer(a, asks ? "403 Forbidden" : "404 Not Found", "text/plain", "");
    }
}

static void let_go(asker_t *a)
{
    if (a->sock >= 0) {
        close(a->sock);
        a->sock = -1;
    }
}

/* Reads or writes what it can now. True: its answer went whole. */
static bool step(asker_t *a, int64_t now)
{
    if (now > a->until) {
        let_go(a);
        return false;
    }
    if (!a->answering) {
        int n = recv(a->sock, a->req + a->have, sizeof(a->req) - 1 - a->have, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return false;
        }
        if (n <= 0) {
            let_go(a);
            return false;
        }
        a->have += (size_t)n;
        a->req[a->have] = '\0';
        if (!strstr(a->req, "\r\n\r\n") && a->have < sizeof(a->req) - 1) {
            return false;
        }
        decide(a);
    }
    while (a->at < a->head_len + a->body_len) {
        bool in_head = a->at < a->head_len;
        const char *p = in_head ? a->head + a->at : a->body + (a->at - a->head_len);
        size_t left = in_head ? a->head_len - a->at : a->head_len + a->body_len - a->at;
        int n = send(a->sock, p, left, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return false;
        }
        if (n <= 0) {
            let_go(a);
            return false;
        }
        a->at += (size_t)n;
    }
    return true;
}

static void admit(int lsock, asker_t *askers, int64_t now)
{
    for (int i = 0; i < ASKERS; i++) {
        asker_t *a = &askers[i];
        if (a->sock >= 0) {
            continue;
        }
        int sock = accept(lsock, NULL, NULL);
        if (sock < 0) {
            return;
        }
        int one = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        unblock(sock);
        memset(a, 0, sizeof(*a));
        a->sock = sock;
        a->until = now + ASK_US;
    }
}

typedef struct {
    int sock;                      /* -1: nobody */
    unsigned gen;
    char page[KEY_CHARS + 1];
    size_t at, len;                /* of the packet going out */
    int64_t sent_at, stats_at;
    unsigned sent, slowest_ms;
    uint16_t dropped;
} listener_t;

static void hang_up(listener_t *l, const char *why)
{
    if (l->sock < 0) {
        return;
    }
    lock();
    if (s_listening && s_gen == l->gen) {
        s_listening = false;       /* the gadget's speaker plays again */
        s_count = 0;
    }
    unlock();
    close(l->sock);
    l->sock = -1;
    ESP_LOGI(TAG, "listener gone: %s", why);
}

/* The asker listens from here on. Another in its place goes, with no moment
 * between them when nobody listens (the speaker would play). */
static void adopt(listener_t *l, asker_t *a, int64_t now)
{
    lock();
    bool good = a->gen == s_gen || (l->sock >= 0 && l->gen == s_gen && a->gen + 1 == s_gen);   /* (the one before it came in meanwhile) */
    if (good) {
        s_listening = true;
        s_count = 0;
        s_gen++;
    }
    unsigned gen = s_gen;
    uint16_t dropped = s_dropped;
    unlock();
    if (!good) {   /* cut since it proved the key */
        let_go(a);
        return;
    }
    if (l->sock >= 0) {
        if (strcmp(l->page, a->page)) {   /* (the same page is only coming back) */
            memcpy(s_displaced[s_displaced_at++ % 4], l->page, sizeof(l->page));
        }
        close(l->sock);
        ESP_LOGI(TAG, "listener gone: another took its place");
    }
    *l = (listener_t){ .sock = a->sock, .gen = gen, .sent_at = now, .stats_at = now, .dropped = dropped };
    memcpy(l->page, a->page, sizeof(l->page));
    a->sock = -1;
    ESP_LOGI(TAG, "a browser is listening");
}

/* Sends what the socket takes now. */
static void feed(listener_t *l, slot_t *out)
{
    for (int i = 0; i < SLOTS; i++) {
        bool mine;
        int64_t now = esp_timer_get_time();
        if (l->at == l->len) {
            l->at = l->len = 0;
            if (take(out, l->gen, &mine)) {
                l->len = sizeof(out->h) + out->h.frames * sizeof(int16_t);
            } else if (mine && now - l->sent_at > KEEPALIVE_US) {
                lock();
                out->h = (pkt_head_t){ .magic = 0x4d55, .cut = s_cuts, .ms = (uint32_t)(now / 1000),
                                       .dropped = s_dropped };
                unlock();
                l->len = sizeof(out->h);
            }
        } else {
            lock();
            mine = s_listening && s_gen == l->gen;
            unlock();
        }
        if (!mine) {
            hang_up(l, "cut off");
            return;
        }
        if (!l->len) {
            break;
        }
        int n = send(l->sock, (const char *)out + l->at, l->len - l->at, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (now - l->sent_at > STALL_US + KEEPALIVE_US) {
                hang_up(l, "it takes nothing");
                return;
            }
            break;
        }
        if (n <= 0) {
            hang_up(l, "the connection ended");
            return;
        }
        unsigned ms = (unsigned)((uint32_t)(now / 1000) - out->h.ms);
        l->slowest_ms = ms > l->slowest_ms ? ms : l->slowest_ms;
        l->sent_at = now;
        l->at += (size_t)n;
        l->sent += l->at == l->len;
    }
    /* It never says anything: a read that isn't "nothing yet" is its end. */
    char c;
    int n = recv(l->sock, &c, 1, 0);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
        hang_up(l, "it left");
        return;
    }
    int64_t now = esp_timer_get_time();
    if (now - l->stats_at > STATS_US) {
        lock();
        uint16_t dropped = s_dropped;
        unlock();
        if (l->sent) {
            ESP_LOGI(TAG, "%u packets, %u dropped, longest wait %u ms, internal RAM %u (lowest %u)", l->sent,
                     (unsigned)(uint16_t)(dropped - l->dropped), l->slowest_ms,
                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                     (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
        }
        l->stats_at = now;
        l->sent = l->slowest_ms = 0;
        l->dropped = dropped;
    }
}

static void down(int *lsock, listener_t *l, asker_t *askers, const char *why)
{
    hang_up(l, why);
    for (int i = 0; i < ASKERS; i++) {
        let_go(&askers[i]);
    }
    if (*lsock >= 0) {
        close(*lsock);
        *lsock = -1;
        name_down();
    }
}

/* Never ends and never maps flash: its stack is in PSRAM (its NVS write is
 * fine there: the option needs code running from PSRAM). No call in it waits
 * on a peer. */
static void server_task(void *arg)
{
    mem_t *mem = arg;
    int lsock = -1;
    uint32_t bound = 0;
    listener_t l = { .sock = -1 };
    for (;;) {
        if (!atomic_load(&s_on)) {
            down(&lsock, &l, mem->askers, "turned off");
            ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
            continue;
        }
        uint32_t addr = station();
        if (addr != bound || !addr) {
            down(&lsock, &l, mem->askers, "Wi-Fi changed");
            bound = addr;
        }
        if (!addr) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000));
            continue;
        }
        if (!s_boot_set) {
            s_boot_set = secure_random(s_boot, sizeof(s_boot));
        }
        if (!s_boot_set || !have_key() || (lsock < 0 && (lsock = listen_socket(addr)) < 0)) {
            hang_up(&l, "no link");
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        bool moved = atomic_exchange(&s_moved, false);
        if (!s_host[0]) {
            name_up();
        } else if (moved) {
            esp_err_t err = mdns_netif_action(esp_netif_get_handle_from_ifkey("WIFI_STA_DEF"), MDNS_EVENT_ENABLE_IP4);
            ESP_LOGI(TAG, "%s named again after a move: %s", s_host, esp_err_to_name(err));
        }
        int64_t now = esp_timer_get_time();
        admit(lsock, mem->askers, now);
        bool busy = false;
        for (int i = 0; i < ASKERS; i++) {
            asker_t *a = &mem->askers[i];
            if (a->sock < 0) {
                continue;
            }
            if (step(a, now)) {
                if (a->stream) {
                    adopt(&l, a, now);
                } else {
                    shutdown(a->sock, SHUT_WR);
                    let_go(a);
                }
            }
            busy |= a->sock >= 0;
        }
        if (l.sock >= 0) {
            feed(&l, &mem->out);
        }
        /* A push wakes it; a socket doesn't, so it looks again soon enough for one. */
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(busy || (l.sock >= 0 && l.at < l.len) ? 10 : l.sock >= 0 ? 50 : 200));
    }
}

/* With s_cfg. */
static bool start(void)
{
    if (s_task) {
        return true;
    }
    if (!s_mem) {
        s_mem = heap_caps_calloc(1, sizeof(*s_mem), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        for (int i = 0; s_mem && i < ASKERS; i++) {
            s_mem->askers[i].sock = -1;
        }
    }
    TaskHandle_t task = NULL;
    if (!s_mem || xTaskCreatePinnedToCoreWithCaps(server_task, "lan_audio", 6144, s_mem, 5, &task, 0,
                                                  MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
        ESP_LOGE(TAG, "no memory to start");
        return false;
    }
    s_task = task;
    return true;
}

/* With s_cfg. */
static bool turn(bool on)
{
    if (on && !start()) {
        return false;
    }
    atomic_store(&s_on, on);
    if (on) {
        wake();
    } else {
        cut(false);
    }
    return true;
}

void muse_lan_audio_init(void)
{
    if (atomic_load(&s_ready)) {
        return;
    }
    s_lock = xSemaphoreCreateMutex();
    s_cfg = xSemaphoreCreateMutex();
    if (!s_lock || !s_cfg) {
        return;
    }
    xSemaphoreTake(s_cfg, portMAX_DELAY);
    uint8_t on = 0;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {   /* else never turned on */
        size_t n = sizeof(s_key);
        if (nvs_get_str(h, "key", s_key, &n) != ESP_OK || n != sizeof(s_key)) {
            memset(s_key, 0, sizeof(s_key));
        }
        nvs_get_u8(h, "on", &on);
        nvs_close(h);
    }
    atomic_store(&s_ready, true);
    if (on) {
        turn(true);
    }
    xSemaphoreGive(s_cfg);
    if (atomic_load(&s_forgot)) {
        muse_lan_audio_forget();   /* what was read may be the last owner's */
    }
}

void muse_lan_audio_moved(void)
{
    atomic_store(&s_moved, true);
    if (atomic_load(&s_on)) {
        wake();
    }
}

bool muse_lan_audio_on(void)
{
    return atomic_load(&s_on);
}

bool muse_lan_audio_unsaved(void)
{
    return atomic_load(&s_unsaved);
}

bool muse_lan_audio_set_on(bool on)
{
    if (!atomic_load(&s_ready)) {
        return false;
    }
    xSemaphoreTake(s_cfg, portMAX_DELAY);
    bool ok = turn(on) && save(NULL, on);
    xSemaphoreGive(s_cfg);
    return ok;
}

bool muse_lan_audio_new_link(void)
{
    if (!atomic_load(&s_ready) || !atomic_load(&s_on)) {
        return false;
    }
    xSemaphoreTake(s_cfg, portMAX_DELAY);
    cut(true);
    bool ok = make_key();
    xSemaphoreGive(s_cfg);
    return ok;
}

void muse_lan_audio_forget(void)
{
    atomic_store(&s_forgot, true);   /* for an init still to come */
    if (!atomic_load(&s_ready)) {
        return;
    }
    xSemaphoreTake(s_cfg, portMAX_DELAY);   /* a write under way ends first: the caller's erase takes it */
    turn(false);
    cut(true);
    atomic_store(&s_both, false);
    atomic_store(&s_unsaved, false);
    xSemaphoreGive(s_cfg);
}

bool muse_lan_audio_url(char *out, size_t cap)
{
    char key[KEY_CHARS + 1];
    uint32_t addr = station();
    if (!atomic_load(&s_ready) || !addr || !key_copy(key)) {
        return false;
    }
    esp_ip4_addr_t ip = { .addr = addr };
    snprintf(out, cap, "http://" IPSTR ":%d/#%s", IP2STR(&ip), PORT, key);
    return true;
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
    /* The link isn't here: consoles are logged and shared. */
    char url[MUSE_LAN_AUDIO_URL_MAX];
    printf("@lan.audio %s%s%s%s\n", !atomic_load(&s_on) ? "off"
                                  : muse_lan_audio_url(url, sizeof(url)) ? "on, its link is in Settings > Sound > Earphones"
                                  : "on, no Wi-Fi address yet",
           atomic_load(&s_both) ? " (speaker too)" : "", muse_lan_audio_listening() ? " (listening)" : "",
           muse_lan_audio_unsaved() ? " (not saved)" : "");
    fflush(stdout);
    return true;
}
