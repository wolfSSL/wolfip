/* w5100s.c - WIZnet W5100S MACRAW link driver for wolfIP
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
 *
 * The W5100S hardwired TCP/IP engine is not used. Socket 0 is opened in
 * MACRAW mode with all 8 KB of RX and TX buffer, so the chip is a plain
 * Ethernet MAC + PHY behind SPI and wolfIP is the stack.
 */
#include <stdint.h>
#include <string.h>

#include "w5100s.h"

/* SPI frame: opcode, 16-bit address (high byte first), then data. The
 * address auto-increments, so one frame carries a whole burst. */
#define W5100S_OP_READ          0x0FU
#define W5100S_OP_WRITE         0xF0U

/* Common registers. */
#define W5100S_MR               0x0000U
#define W5100S_SHAR             0x0009U
#define W5100S_IMR              0x0016U
#define W5100S_RMSR             0x001AU
#define W5100S_TMSR             0x001BU
#define W5100S_PHYSR            0x003CU
#define W5100S_VERR             0x0080U

#define W5100S_MR_RST           0x80U
#define W5100S_MSR_S0_8K        0x03U
#define W5100S_PHYSR_LINK       0x01U
#define W5100S_VERSION          0x51U

/* Socket 0 registers. */
#define W5100S_S0_MR            0x0400U
#define W5100S_S0_CR            0x0401U
#define W5100S_S0_IR            0x0402U
#define W5100S_S0_SR            0x0403U
#define W5100S_S0_TX_FSR        0x0420U
#define W5100S_S0_TX_WR         0x0424U
#define W5100S_S0_RX_RSR        0x0426U
#define W5100S_S0_RX_RD         0x0428U

#define W5100S_SN_MR_MACRAW     0x04U
#define W5100S_SN_MR_MF         0x40U
#define W5100S_SN_CR_OPEN       0x01U
#define W5100S_SN_CR_CLOSE      0x10U
#define W5100S_SN_CR_SEND       0x20U
#define W5100S_SN_CR_RECV       0x40U
#define W5100S_SN_SR_MACRAW     0x42U

#define W5100S_TX_BASE          0x4000U
#define W5100S_RX_BASE          0x6000U
#define W5100S_BUF_SIZE         0x2000U
#define W5100S_BUF_MASK         (W5100S_BUF_SIZE - 1U)

/* Each received frame is stored behind a 2-byte big-endian length that
 * counts itself. */
#define W5100S_RX_HDR_LEN       2U
#define W5100S_ETH_MIN          60U
#define W5100S_ETH_MAX          1514U

#define W5100S_CMD_SPINS        1000U
#define W5100S_TX_DONE_SPINS    200U
#define W5100S_STABLE_READS     4U
#define W5100S_RESET_PULSE_MS   2U
#define W5100S_RESET_WAIT_MS    70U

static struct w5100s_bus w5100s_bus;
static struct w5100s_stats w5100s_st;
static uint8_t w5100s_s0_mr;
static uint8_t w5100s_verr;
static uint8_t w5100s_tx_pending;
static uint8_t w5100s_rx_dirty;
/* The host is the only writer of S0_RX_RD and S0_TX_WR, so both are kept
 * here instead of being read back for every frame. */
static uint16_t w5100s_rx_rd;
static uint16_t w5100s_tx_wr;
static uint16_t w5100s_rx_avail;

static void w5100s_read(uint16_t addr, uint8_t *buf, uint32_t len)
{
    uint8_t hdr[3];

    hdr[0] = W5100S_OP_READ;
    hdr[1] = (uint8_t)(addr >> 8);
    hdr[2] = (uint8_t)addr;
    w5100s_bus.cs(w5100s_bus.ctx, 1);
    w5100s_bus.xfer(w5100s_bus.ctx, hdr, NULL, sizeof(hdr));
    w5100s_bus.xfer(w5100s_bus.ctx, NULL, buf, len);
    w5100s_bus.cs(w5100s_bus.ctx, 0);
}

static void w5100s_write(uint16_t addr, const uint8_t *buf, uint32_t len)
{
    uint8_t hdr[3];

    hdr[0] = W5100S_OP_WRITE;
    hdr[1] = (uint8_t)(addr >> 8);
    hdr[2] = (uint8_t)addr;
    w5100s_bus.cs(w5100s_bus.ctx, 1);
    w5100s_bus.xfer(w5100s_bus.ctx, hdr, NULL, sizeof(hdr));
    w5100s_bus.xfer(w5100s_bus.ctx, buf, NULL, len);
    w5100s_bus.cs(w5100s_bus.ctx, 0);
}

static uint8_t w5100s_read8(uint16_t addr)
{
    uint8_t v;

    w5100s_read(addr, &v, sizeof(v));
    return v;
}

static void w5100s_write8(uint16_t addr, uint8_t v)
{
    w5100s_write(addr, &v, sizeof(v));
}

static uint16_t w5100s_read16(uint16_t addr)
{
    uint8_t b[2];

    w5100s_read(addr, b, sizeof(b));
    return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

static void w5100s_write16(uint16_t addr, uint16_t v)
{
    uint8_t b[2];

    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
    w5100s_write(addr, b, sizeof(b));
}

/* RX_RSR and TX_FSR change underneath the host; take the value only once
 * two consecutive reads agree. */
static uint16_t w5100s_read16_stable(uint16_t addr)
{
    uint16_t a;
    uint16_t b;
    uint32_t i;

    a = w5100s_read16(addr);
    for (i = 0; i < W5100S_STABLE_READS; i++) {
        b = w5100s_read16(addr);
        if (a == b)
            break;
        a = b;
    }
    return a;
}

static int w5100s_command(uint8_t cmd)
{
    uint32_t i;

    w5100s_write8(W5100S_S0_CR, cmd);
    for (i = 0; i < W5100S_CMD_SPINS; i++) {
        if (w5100s_read8(W5100S_S0_CR) == 0U)
            return 0;
    }
    return -1;
}

static void w5100s_buf_read(uint16_t base, uint16_t ptr, uint8_t *dst,
        uint32_t len)
{
    uint32_t off = (uint32_t)ptr & W5100S_BUF_MASK;
    uint32_t first = W5100S_BUF_SIZE - off;

    if (first > len)
        first = len;
    w5100s_read((uint16_t)(base + off), dst, first);
    if (first < len)
        w5100s_read(base, dst + first, len - first);
}

static void w5100s_buf_write(uint16_t base, uint16_t ptr, const uint8_t *src,
        uint32_t len)
{
    uint32_t off = (uint32_t)ptr & W5100S_BUF_MASK;
    uint32_t first = W5100S_BUF_SIZE - off;

    if (first > len)
        first = len;
    w5100s_write((uint16_t)(base + off), src, first);
    if (first < len)
        w5100s_write(base, src + first, len - first);
}

static int w5100s_open(void)
{
    w5100s_write8(W5100S_S0_MR, w5100s_s0_mr);
    if (w5100s_command(W5100S_SN_CR_OPEN) != 0)
        return -1;
    if (w5100s_read8(W5100S_S0_SR) != W5100S_SN_SR_MACRAW)
        return -1;
    w5100s_rx_rd = w5100s_read16(W5100S_S0_RX_RD);
    w5100s_tx_wr = w5100s_read16(W5100S_S0_TX_WR);
    w5100s_rx_avail = 0;
    w5100s_rx_dirty = 0;
    w5100s_tx_pending = 0;
    return 0;
}

/* The RX ring lost framing: closing and reopening the socket is the only
 * way to rewind its pointers. */
static void w5100s_resync(void)
{
    w5100s_st.rx_resync++;
    (void)w5100s_command(W5100S_SN_CR_CLOSE);
    (void)w5100s_open();
}

/* Hand the consumed part of the RX ring back to the chip. */
static void w5100s_rx_commit(void)
{
    if (w5100s_rx_dirty != 0U) {
        w5100s_write16(W5100S_S0_RX_RD, w5100s_rx_rd);
        (void)w5100s_command(W5100S_SN_CR_RECV);
        w5100s_rx_dirty = 0;
    }
}

static int w5100s_poll(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    uint8_t hdr[W5100S_RX_HDR_LEN];
    uint32_t total;
    uint32_t flen;
    int ret;

    (void)ll;
    /* One read of S0_RX_RSR covers every frame already in the ring. */
    if (w5100s_rx_avail <= W5100S_RX_HDR_LEN) {
        w5100s_rx_commit();
        if (w5100s_read16(W5100S_S0_RX_RSR) == 0U)
            return 0;
        w5100s_rx_avail = w5100s_read16_stable(W5100S_S0_RX_RSR);
        if (w5100s_rx_avail <= W5100S_RX_HDR_LEN)
            return 0;
    }

    w5100s_buf_read(W5100S_RX_BASE, w5100s_rx_rd, hdr, sizeof(hdr));
    total = ((uint32_t)hdr[0] << 8) | hdr[1];
    if (total <= W5100S_RX_HDR_LEN || total > w5100s_rx_avail ||
            (total - W5100S_RX_HDR_LEN) > W5100S_ETH_MAX) {
        w5100s_resync();
        return -1;
    }
    flen = total - W5100S_RX_HDR_LEN;
    if (flen <= len) {
        w5100s_buf_read(W5100S_RX_BASE,
                (uint16_t)(w5100s_rx_rd + W5100S_RX_HDR_LEN),
                (uint8_t *)buf, flen);
        w5100s_st.rx_frames++;
        ret = (int)flen;
    }
    else {
        w5100s_st.rx_dropped++;
        ret = -1;
    }
    /* Consume the frame even when it was dropped, or the ring wedges. */
    w5100s_rx_rd = (uint16_t)(w5100s_rx_rd + total);
    w5100s_rx_avail = (uint16_t)(w5100s_rx_avail - total);
    w5100s_rx_dirty = 1;
    if (w5100s_rx_avail <= W5100S_RX_HDR_LEN)
        w5100s_rx_commit();
    return ret;
}

/* One frame is in flight at a time, so the previous SEND has left the chip
 * once the whole TX buffer is free again. Returns 1 when it has. */
static int w5100s_tx_done(void)
{
    uint32_t i;

    for (i = 0; i < W5100S_TX_DONE_SPINS; i++) {
        if (w5100s_read16(W5100S_S0_TX_FSR) == W5100S_BUF_SIZE) {
            w5100s_tx_pending = 0;
            return 1;
        }
    }
    return 0;
}

static int w5100s_send(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    static const uint8_t pad[W5100S_ETH_MIN];
    uint32_t flen;

    (void)ll;
    if (buf == NULL || len == 0U || len > W5100S_ETH_MAX)
        return -1;
    if (w5100s_tx_pending != 0U && w5100s_tx_done() == 0) {
        w5100s_st.tx_busy++;
        return -WOLFIP_EAGAIN;
    }
    flen = (len < W5100S_ETH_MIN) ? W5100S_ETH_MIN : len;
    w5100s_buf_write(W5100S_TX_BASE, w5100s_tx_wr, (const uint8_t *)buf,
            len);
    if (flen > len) {
        w5100s_buf_write(W5100S_TX_BASE, (uint16_t)(w5100s_tx_wr + len), pad,
                flen - len);
    }
    w5100s_tx_wr = (uint16_t)(w5100s_tx_wr + flen);
    w5100s_write16(W5100S_S0_TX_WR, w5100s_tx_wr);
    /* Set first: a SEND that was issued but not acknowledged in time is
     * still a frame in flight. */
    w5100s_tx_pending = 1;
    if (w5100s_command(W5100S_SN_CR_SEND) != 0)
        return -1;
    w5100s_st.tx_frames++;
    return (int)len;
}

int w5100s_init(struct wolfIP_ll_dev *ll, const struct w5100s_bus *bus,
        const uint8_t *mac, uint32_t flags)
{
    uint8_t chk[6];
    uint32_t i;

    if (ll == NULL || bus == NULL || mac == NULL || bus->cs == NULL ||
            bus->xfer == NULL || bus->delay_ms == NULL)
        return W5100S_ERR_ARG;
    w5100s_bus = *bus;
    memset(&w5100s_st, 0, sizeof(w5100s_st));

    if (w5100s_bus.reset != NULL) {
        w5100s_bus.reset(w5100s_bus.ctx, 1);
        w5100s_bus.delay_ms(w5100s_bus.ctx, W5100S_RESET_PULSE_MS);
        w5100s_bus.reset(w5100s_bus.ctx, 0);
    }
    w5100s_bus.delay_ms(w5100s_bus.ctx, W5100S_RESET_WAIT_MS);

    w5100s_write8(W5100S_MR, W5100S_MR_RST);
    for (i = 0; i < W5100S_RESET_WAIT_MS; i++) {
        if ((w5100s_read8(W5100S_MR) & W5100S_MR_RST) == 0U)
            break;
        w5100s_bus.delay_ms(w5100s_bus.ctx, 1);
    }
    if (i == W5100S_RESET_WAIT_MS)
        return W5100S_ERR_RESET;

    w5100s_verr = w5100s_read8(W5100S_VERR);
    if (w5100s_verr != W5100S_VERSION)
        return W5100S_ERR_VERSION;

    w5100s_write(W5100S_SHAR, mac, sizeof(chk));
    w5100s_read(W5100S_SHAR, chk, sizeof(chk));
    if (memcmp(chk, mac, sizeof(chk)) != 0)
        return W5100S_ERR_BUS;

    w5100s_write8(W5100S_IMR, 0);
    w5100s_write8(W5100S_RMSR, W5100S_MSR_S0_8K);
    w5100s_write8(W5100S_TMSR, W5100S_MSR_S0_8K);

    w5100s_s0_mr = W5100S_SN_MR_MACRAW;
    if ((flags & W5100S_FLAG_MAC_FILTER) != 0U)
        w5100s_s0_mr |= W5100S_SN_MR_MF;
    if (w5100s_open() != 0)
        return W5100S_ERR_OPEN;

    memcpy(ll->mac, mac, sizeof(ll->mac));
    strncpy(ll->ifname, "eth0", sizeof(ll->ifname) - 1);
    ll->ifname[sizeof(ll->ifname) - 1] = '\0';
    ll->poll = w5100s_poll;
    ll->send = w5100s_send;
    return 0;
}

uint8_t w5100s_version(void)
{
    return w5100s_verr;
}

uint8_t w5100s_phy_status(void)
{
    return w5100s_read8(W5100S_PHYSR);
}

int w5100s_link_up(void)
{
    return (w5100s_phy_status() & W5100S_PHYSR_LINK) != 0U;
}

void w5100s_get_stats(struct w5100s_stats *st)
{
    if (st != NULL)
        *st = w5100s_st;
}
