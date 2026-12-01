/* w5100s.h - WIZnet W5100S MACRAW link driver for wolfIP
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 *
 * wolfIP is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfIP is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */
#ifndef WOLFIP_W5100S_H
#define WOLFIP_W5100S_H

#include <stdint.h>
#include "wolfip.h"

/* Board glue. xfer() clocks len bytes with CS already asserted; tx == NULL
 * sends zeros and rx == NULL discards the bytes read. reset() may be NULL
 * when RSTn is not wired (a software reset is always issued). */
struct w5100s_bus {
    void (*cs)(void *ctx, int assert);
    void (*xfer)(void *ctx, const uint8_t *tx, uint8_t *rx, uint32_t len);
    void (*reset)(void *ctx, int assert);
    void (*delay_ms)(void *ctx, uint32_t ms);
    void *ctx;
};

/* Let the chip drop frames not addressed to its MAC or broadcast. Off by
 * default: wolfIP filters on ingress and multicast then still arrives. */
#define W5100S_FLAG_MAC_FILTER  0x01U

#define W5100S_ERR_ARG      (-1)
#define W5100S_ERR_RESET    (-2)
#define W5100S_ERR_VERSION  (-3)
#define W5100S_ERR_BUS      (-4)
#define W5100S_ERR_OPEN     (-5)

struct w5100s_stats {
    uint32_t rx_frames;
    uint32_t rx_dropped;
    uint32_t rx_resync;
    uint32_t tx_frames;
    uint32_t tx_busy;
};

/* Reset the chip, open socket 0 in MACRAW mode and fill in ll (mac, ifname,
 * poll, send). Returns 0 or a W5100S_ERR_ code. */
int w5100s_init(struct wolfIP_ll_dev *ll, const struct w5100s_bus *bus,
        const uint8_t *mac, uint32_t flags);

/* VERR as read by the last w5100s_init(). */
uint8_t w5100s_version(void);

/* PHYSR: bit 0 link, bit 1 speed (1 = 10M), bit 2 duplex (1 = half). */
uint8_t w5100s_phy_status(void);
int w5100s_link_up(void);

void w5100s_get_stats(struct w5100s_stats *st);

#endif /* WOLFIP_W5100S_H */
