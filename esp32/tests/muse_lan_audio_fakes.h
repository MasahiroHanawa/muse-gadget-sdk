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

/* What muse_lan_audio.c takes from ESP-IDF, on threads and the host's own sockets. */
#pragma once

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL (-1)
static inline const char *esp_err_to_name(esp_err_t e) { return e ? "failed" : "ok"; }
static inline void fake_log(const char *tag, const char *fmt, ...) { (void)tag; (void)fmt; }
#define ESP_LOGE fake_log
#define ESP_LOGW fake_log
#define ESP_LOGI fake_log

#define pdTRUE 1
#define pdPASS 1
#define portMAX_DELAY 0xffffffffu
#define pdMS_TO_TICKS(ms) (ms)
typedef pthread_mutex_t *SemaphoreHandle_t;
typedef void *TaskHandle_t;
SemaphoreHandle_t xSemaphoreCreateMutex(void);
static inline int xSemaphoreTake(SemaphoreHandle_t m, uint32_t t) { (void)t; return !pthread_mutex_lock(m); }
static inline int xSemaphoreGive(SemaphoreHandle_t m) { return !pthread_mutex_unlock(m); }
void xTaskNotifyGive(TaskHandle_t t);
uint32_t ulTaskNotifyTake(int clear, uint32_t ms);
void vTaskDelay(uint32_t ms);
int xTaskCreatePinnedToCoreWithCaps(void (*fn)(void *), const char *name, int stack, void *arg, int prio,
                                    TaskHandle_t *out, int core, int caps);

#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
#define MALLOC_CAP_INTERNAL 4
static inline void *heap_caps_calloc(size_t n, size_t size, int caps) { (void)caps; return calloc(n, size); }
static inline size_t heap_caps_get_free_size(int caps) { (void)caps; return 0; }
static inline size_t heap_caps_get_minimum_free_size(int caps) { (void)caps; return 0; }

int64_t esp_timer_get_time(void);
#define ESP_MAC_WIFI_STA 0
esp_err_t esp_read_mac(uint8_t *mac, int type);
typedef struct { uint32_t addr; } esp_ip4_addr_t;
typedef struct { esp_ip4_addr_t ip; } esp_netif_ip_info_t;
typedef int esp_netif_t;
esp_netif_t *esp_netif_get_handle_from_ifkey(const char *key);
bool esp_netif_is_netif_up(esp_netif_t *n);
esp_err_t esp_netif_get_ip_info(esp_netif_t *n, esp_netif_ip_info_t *out);
#define IPSTR "%d.%d.%d.%d"
#define IP2STR(a) (int)((a)->addr & 255), (int)((a)->addr >> 8 & 255), (int)((a)->addr >> 16 & 255), (int)((a)->addr >> 24)
esp_err_t mdns_init(void);
esp_err_t mdns_hostname_set(const char *name);
void mdns_free(void);
#define MDNS_EVENT_ENABLE_IP4 2
esp_err_t mdns_netif_action(esp_netif_t *n, int action);

typedef int nvs_handle_t;
#define NVS_READONLY 0
#define NVS_READWRITE 1
esp_err_t nvs_open(const char *ns, int mode, nvs_handle_t *h);
esp_err_t nvs_get_str(nvs_handle_t h, const char *k, char *out, size_t *n);
esp_err_t nvs_set_str(nvs_handle_t h, const char *k, const char *v);
esp_err_t nvs_get_u8(nvs_handle_t h, const char *k, uint8_t *v);
esp_err_t nvs_set_u8(nvs_handle_t h, const char *k, uint8_t v);
esp_err_t nvs_commit(nvs_handle_t h);
void nvs_close(nvs_handle_t h);
bool secure_random(void *out, size_t n);

typedef int psa_status_t;
typedef int psa_key_id_t;
typedef int psa_key_attributes_t;
#define PSA_SUCCESS 0
#define PSA_KEY_ATTRIBUTES_INIT 0
#define PSA_KEY_TYPE_HMAC 1
#define PSA_KEY_USAGE_SIGN_MESSAGE 1
#define PSA_ALG_SHA_256 1
#define PSA_ALG_HMAC(x) (x)
#define psa_set_key_type(a, x) ((void)(a))
#define psa_set_key_usage_flags(a, x) ((void)(a))
#define psa_set_key_algorithm(a, x) ((void)(a))
static inline psa_status_t psa_crypto_init(void) { return PSA_SUCCESS; }
psa_status_t psa_import_key(const psa_key_attributes_t *a, const void *key, size_t n, psa_key_id_t *id);
psa_status_t psa_mac_compute(psa_key_id_t id, int alg, const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *len);
static inline void psa_destroy_key(psa_key_id_t id) { (void)id; }

/* Any free port, which the test asks for. */
int fake_bind(int s, const struct sockaddr *a, socklen_t n);
#define bind fake_bind
