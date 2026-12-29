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

// Whether the router behind a new access point is the one the address came
// from (wifi_mgr.c's hop_to(), which keeps that address): the same gateway
// address answering ARP from the same hardware address. Another router under
// the same network name may even use the same gateway address.

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_netif.h"

typedef struct {
    uint32_t ip;      // network order
    uint8_t mac[6];
} wifi_gateway_t;

// The gateway in use and its hardware address as last heard. False when
// either isn't known (asked for, then: a later call may have it).
bool wifi_gateway_read(esp_netif_t *netif, wifi_gateway_t *gw);
// Asks for gw's hardware address over the air. fresh: forgets every
// neighbour's first, so only an answer from here on counts.
void wifi_gateway_ask(esp_netif_t *netif, const wifi_gateway_t *gw, bool fresh);
// Whether it has answered since, and from which hardware address.
bool wifi_gateway_answer(esp_netif_t *netif, const wifi_gateway_t *gw, uint8_t mac[6]);
// After a move: asks the DHCP server to confirm the address in use, as RFC
// 2131 3.2 has it for a client that may have changed networks. One that
// refuses it, or another network's offer, gets a new one; meanwhile, and with
// no answer, it stays. Nothing with an address set by hand.
void wifi_gateway_confirm_address(esp_netif_t *netif);
