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

#include "wifi_gateway.h"

#include <string.h>

#include "esp_netif_net_stack.h"
#include "lwip/dhcp.h"
#include "lwip/etharp.h"
#include "lwip/netif.h"

// lwIP's ARP table is the TCP/IP task's: each runs there.
typedef struct {
    esp_netif_t *netif;
    wifi_gateway_t gw;
    bool fresh;
    bool found;
} gateway_op_t;

static bool find(struct netif *n, uint32_t ip, uint8_t mac[6]) {
    ip4_addr_t addr = { .addr = ip };
    struct eth_addr *eth;
    const ip4_addr_t *at;
    if (etharp_find_addr(n, &addr, &eth, &at) < 0) return false;
    memcpy(mac, eth->addr, 6);
    return true;
}

static esp_err_t do_read(void *ctx) {
    gateway_op_t *op = ctx;
    struct netif *n = esp_netif_get_netif_impl(op->netif);
    if (!n || ip4_addr_isany(netif_ip4_gw(n))) return ESP_FAIL;
    op->gw.ip = netif_ip4_gw(n)->addr;
    op->found = find(n, op->gw.ip, op->gw.mac);
    if (!op->found) etharp_request(n, netif_ip4_gw(n));
    return ESP_OK;
}

static esp_err_t do_ask(void *ctx) {
    gateway_op_t *op = ctx;
    struct netif *n = esp_netif_get_netif_impl(op->netif);
    if (!n) return ESP_FAIL;
    ip4_addr_t addr = { .addr = op->gw.ip };
    if (op->fresh) etharp_cleanup_netif(n);
    etharp_request(n, &addr);
    return ESP_OK;
}

static esp_err_t do_answer(void *ctx) {
    gateway_op_t *op = ctx;
    struct netif *n = esp_netif_get_netif_impl(op->netif);
    op->found = n && find(n, op->gw.ip, op->gw.mac);
    return ESP_OK;
}

bool wifi_gateway_read(esp_netif_t *netif, wifi_gateway_t *gw) {
    gateway_op_t op = { .netif = netif };
    if (esp_netif_tcpip_exec(do_read, &op) != ESP_OK || !op.found) return false;
    *gw = op.gw;
    return true;
}

void wifi_gateway_ask(esp_netif_t *netif, const wifi_gateway_t *gw, bool fresh) {
    gateway_op_t op = { .netif = netif, .gw = *gw, .fresh = fresh };
    esp_netif_tcpip_exec(do_ask, &op);
}

bool wifi_gateway_answer(esp_netif_t *netif, const wifi_gateway_t *gw, uint8_t mac[6]) {
    gateway_op_t op = { .netif = netif, .gw = *gw };
    if (esp_netif_tcpip_exec(do_answer, &op) != ESP_OK || !op.found) return false;
    memcpy(mac, op.gw.mac, 6);
    return true;
}

static esp_err_t do_confirm(void *ctx) {
    struct netif *n = esp_netif_get_netif_impl(ctx);
    if (n) dhcp_network_changed_link_up(n);
    return ESP_OK;
}

void wifi_gateway_confirm_address(esp_netif_t *netif) {
    esp_netif_tcpip_exec(do_confirm, netif);
}
