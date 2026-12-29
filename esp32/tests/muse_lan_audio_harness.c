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

/* muse_lan_audio.c on the host: its server on a thread and real sockets on
 * 127.0.0.1, driven by a line at a time from a file the test writes
 * (test_muse_lan_audio.py). Each line is answered with one. */
#include <assert.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "muse_lan_audio.h"
#include "muse_lan_audio_fakes.h"
#undef bind

const char page_start[] asm("_binary_muse_lan_audio_html_start") = "<page>";
extern const char page_end[] asm("_binary_muse_lan_audio_html_end");
asm(".globl _binary_muse_lan_audio_html_end\n"
    ".set _binary_muse_lan_audio_html_end, _binary_muse_lan_audio_html_start + 6\n");

/* ---- time, tasks ---- */
static _Atomic int64_t s_later_ms;   /* the clock, moved on */
int64_t esp_timer_get_time(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000 + s_later_ms * 1000;
}
SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    pthread_mutex_t *m = malloc(sizeof(*m));
    pthread_mutex_init(m, NULL);
    return m;
}
static int s_wake[2], s_tasks;
void xTaskNotifyGive(TaskHandle_t t) { (void)t; (void)!write(s_wake[1], "x", 1); }
uint32_t ulTaskNotifyTake(int clear, uint32_t ms)
{
    (void)clear;
    struct pollfd p = { .fd = s_wake[0], .events = POLLIN };
    char buf[256];
    return poll(&p, 1, ms == portMAX_DELAY ? -1 : (int)ms) > 0 ? (uint32_t)read(s_wake[0], buf, sizeof(buf)) : 0;
}
void vTaskDelay(uint32_t ms) { usleep((ms > 100 ? 100 : ms) * 1000); }   /* its waits to try again, shorter */
typedef struct { void (*fn)(void *); void *arg; } run_t;
static void *run_task(void *p) { run_t r = *(run_t *)p; free(p); r.fn(r.arg); return NULL; }
int xTaskCreatePinnedToCoreWithCaps(void (*fn)(void *), const char *name, int stack, void *arg, int prio,
                                    TaskHandle_t *out, int core, int caps)
{
    (void)name; (void)stack; (void)prio; (void)core; (void)caps;
    __atomic_add_fetch(&s_tasks, 1, __ATOMIC_SEQ_CST);
    run_t *r = malloc(sizeof(*r));
    *r = (run_t){ fn, arg };
    pthread_t t;
    *out = r;
    return !pthread_create(&t, NULL, run_task, r);
}

/* ---- the network ---- */
static volatile bool s_wifi = true;
static volatile int s_port;
static int s_netif;
int fake_bind(int s, const struct sockaddr *a, socklen_t n)
{
    struct sockaddr_in in;
    memcpy(&in, a, sizeof(in));
    assert(in.sin_addr.s_addr == htonl(INADDR_LOOPBACK));   /* the station's address, never any */
    in.sin_port = 0;
    int e = bind(s, (struct sockaddr *)&in, n);
    getsockname(s, (struct sockaddr *)&in, &n);
    s_port = ntohs(in.sin_port);
    return e;
}
esp_err_t esp_read_mac(uint8_t *mac, int type) { (void)type; memcpy(mac, "\1\2\3\xaa\xbb\xcc", 6); return ESP_OK; }
esp_netif_t *esp_netif_get_handle_from_ifkey(const char *key) { (void)key; return &s_netif; }
bool esp_netif_is_netif_up(esp_netif_t *n) { (void)n; return s_wifi; }
esp_err_t esp_netif_get_ip_info(esp_netif_t *n, esp_netif_ip_info_t *out)
{
    (void)n;
    out->ip.addr = htonl(INADDR_LOOPBACK);
    return ESP_OK;
}
static volatile int s_named;   /* as the library: a leave takes the name down, only an address event or this puts it up */
esp_err_t mdns_init(void) { return ESP_OK; }
esp_err_t mdns_netif_action(esp_netif_t *n, int action)
{
    assert(n == &s_netif && action == MDNS_EVENT_ENABLE_IP4);
    s_named = 1;
    return ESP_OK;
}
esp_err_t mdns_hostname_set(const char *name) { (void)name; s_named = 1; return ESP_OK; }
void mdns_free(void) { s_named = 0; }

/* ---- NVS, randomness ---- */
static char s_key_saved[64];
static int s_on_saved = -1;
static volatile bool s_nvs_fails;
esp_err_t nvs_open(const char *ns, int mode, nvs_handle_t *h) { (void)ns; (void)mode; *h = 1; return ESP_OK; }
esp_err_t nvs_get_str(nvs_handle_t h, const char *k, char *out, size_t *n)
{
    (void)h; (void)k;
    if (!s_key_saved[0] || *n < strlen(s_key_saved) + 1) return ESP_FAIL;
    *n = strlen(s_key_saved) + 1;
    memcpy(out, s_key_saved, *n);
    return ESP_OK;
}
esp_err_t nvs_set_str(nvs_handle_t h, const char *k, const char *v)
{
    (void)h; (void)k;
    if (s_nvs_fails) return ESP_FAIL;
    snprintf(s_key_saved, sizeof(s_key_saved), "%s", v);
    return ESP_OK;
}
esp_err_t nvs_get_u8(nvs_handle_t h, const char *k, uint8_t *v)
{
    (void)h; (void)k;
    if (s_on_saved < 0) return ESP_FAIL;
    *v = (uint8_t)s_on_saved;
    return ESP_OK;
}
esp_err_t nvs_set_u8(nvs_handle_t h, const char *k, uint8_t v)
{
    (void)h; (void)k;
    if (s_nvs_fails) return ESP_FAIL;
    s_on_saved = v;
    return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h) { (void)h; return s_nvs_fails ? ESP_FAIL : ESP_OK; }
void nvs_close(nvs_handle_t h) { (void)h; }
bool secure_random(void *out, size_t n)
{
    FILE *f = fopen("/dev/urandom", "rb");
    bool ok = f && fread(out, 1, n, f) == n;
    if (f) fclose(f);
    return ok;
}

/* ---- HMAC-SHA256: the test checks it against hashlib by using it ---- */
static uint32_t rr(uint32_t x, int n) { return x >> n | x << (32 - n); }
static void sha256(const uint8_t *m, size_t n, uint8_t out[32])
{
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,
        0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
        0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
        0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,
        0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
    uint32_t h[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    uint8_t b[512] = { 0 };
    size_t len = (n + 72) / 64 * 64;
    assert(len <= sizeof(b));
    memcpy(b, m, n);
    b[n] = 0x80;
    for (int i = 0; i < 4; i++) b[len - 1 - i] = (uint8_t)(n * 8 >> (8 * i));
    for (size_t o = 0; o < len; o += 64) {
        uint32_t w[64], v[8];
        for (int i = 0; i < 64; i++) {
            const uint8_t *p = b + o + 4 * i;
            w[i] = i < 16 ? (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]
                          : w[i-16] + w[i-7] + (rr(w[i-15],7) ^ rr(w[i-15],18) ^ w[i-15] >> 3) +
                            (rr(w[i-2],17) ^ rr(w[i-2],19) ^ w[i-2] >> 10);
        }
        memcpy(v, h, sizeof(v));
        for (int i = 0; i < 64; i++) {
            uint32_t x = v[7] + (rr(v[4],6) ^ rr(v[4],11) ^ rr(v[4],25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
            uint32_t y = (rr(v[0],2) ^ rr(v[0],13) ^ rr(v[0],22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            memmove(v + 1, v, 7 * sizeof(*v));
            v[4] += x;
            v[0] = x + y;
        }
        for (int i = 0; i < 8; i++) h[i] += v[i];
    }
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
}
static uint8_t s_mac_key[64];   /* the server task's alone */
static size_t s_mac_klen;
psa_status_t psa_import_key(const psa_key_attributes_t *a, const void *key, size_t n, psa_key_id_t *id)
{
    (void)a;
    memcpy(s_mac_key, key, s_mac_klen = n);
    *id = 1;
    return PSA_SUCCESS;
}
psa_status_t psa_mac_compute(psa_key_id_t id, int alg, const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *len)
{
    (void)id; (void)alg; (void)cap;
    uint8_t b[64 + 256] = { 0 };
    memcpy(b, s_mac_key, s_mac_klen);
    for (int i = 0; i < 64; i++) b[i] ^= 0x36;
    memcpy(b + 64, in, n);
    uint8_t d[32];
    sha256(b, 64 + n, d);
    for (int i = 0; i < 64; i++) b[i] ^= 0x36 ^ 0x5c;
    memcpy(b + 64, d, 32);
    sha256(b, 96, out);
    *len = 32;
    return PSA_SUCCESS;
}

/* ---- the test's words ---- */
static void *turn_on(void *arg) { (void)arg; muse_lan_audio_set_on(true); return NULL; }

int main(int argc, char **argv)
{
    assert(argc == 2 && !pipe(s_wake));
    signal(SIGPIPE, SIG_IGN);
    int c = socket(AF_INET, SOCK_STREAM, 0);   /* the test's own line in */
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[1])),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    assert(!connect(c, (struct sockaddr *)&a, sizeof(a)));
    FILE *in = fdopen(c, "r"), *out = fdopen(dup(c), "w");
    char line[256];
    while (fgets(line, sizeof(line), in)) {
        line[strcspn(line, "\n")] = '\0';
        int n = 0, m = 0;
        char url[MUSE_LAN_AUDIO_URL_MAX] = "";
        long long later;
        if (!strcmp(line, "init")) muse_lan_audio_init();
        else if (!strcmp(line, "on")) n = muse_lan_audio_set_on(true);
        else if (!strcmp(line, "off")) n = muse_lan_audio_set_on(false);
        else if (!strcmp(line, "on by many")) {
            pthread_t t[8];
            for (int i = 0; i < 8; i++) pthread_create(&t[i], NULL, turn_on, NULL);
            for (int i = 0; i < 8; i++) pthread_join(t[i], NULL);
            n = __atomic_load_n(&s_tasks, __ATOMIC_SEQ_CST);
        } else if (!strcmp(line, "new")) n = muse_lan_audio_new_link();
        else if (!strcmp(line, "forget")) muse_lan_audio_forget();
        else if (!strcmp(line, "named")) n = s_named;
        else if (!strcmp(line, "move")) { s_named = 0; muse_lan_audio_moved(); }
        else if (!strcmp(line, "flush")) muse_lan_audio_flush();
        else if (!strcmp(line, "listening")) n = muse_lan_audio_listening();
        else if (!strcmp(line, "unsaved")) n = muse_lan_audio_unsaved();
        else if (!strcmp(line, "is on")) n = muse_lan_audio_on();
        else if (!strcmp(line, "saved on")) n = s_on_saved;
        else if (!strcmp(line, "url")) n = muse_lan_audio_url(url, sizeof(url)) ? s_port : 0;
        else if (sscanf(line, "wifi %d", &n) == 1) s_wifi = n;
        else if (sscanf(line, "later %lld", &later) == 1) s_later_ms += later;
        else if (sscanf(line, "nvs fails %d", &n) == 1) s_nvs_fails = n;
        else if (sscanf(line, "say %d %d", &n, &m) == 2) {   /* a chunk of one value, muted or not */
            int16_t pcm[320];
            for (int i = 0; i < 320; i++) pcm[i] = (int16_t)n;
            n = muse_lan_audio_push(pcm, 320, m);
        } else if (!strncmp(line, "console ", 8)) n = muse_lan_audio_console(line + 8);
        else assert(!"an unknown word");
        fprintf(out, "%d %s\n", n, url);
        fflush(out);
    }
    return 0;
}
