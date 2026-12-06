/* unit_macsec.c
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
#ifndef WOLFIP_ENABLE_MACSEC
#define WOLFIP_ENABLE_MACSEC 1
#endif
#undef  WOLFIP_VLAN
#define WOLFIP_VLAN 1
#undef  WOLFIP_MAX_INTERFACES
#define WOLFIP_MAX_INTERFACES 5
#undef  WOLFIP_ENABLE_LOOPBACK
#define WOLFIP_ENABLE_LOOPBACK 0
#undef  CONFIG_IPFILTER
#define CONFIG_IPFILTER 1
#undef  WOLFIP_RAWSOCKETS
#define WOLFIP_RAWSOCKETS 1
#ifndef WOLFIP_ESP
#define WOLFIP_ESP
#endif
#ifndef WOLFSSL_WOLFIP
#define WOLFSSL_WOLFIP
#endif

#include "check.h"
#include "../../../config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../wolfip.c"

uint32_t wolfIP_getrandom(void)
{
    return (uint32_t)random();
}

#define T_IF        0U
#define T_IP        0x0A000001U /* 10.0.0.1 */
#define T_PEER_IP   0x0A000002U /* 10.0.0.2 */
#define T_VLAN_IP   0x0A006401U /* 10.0.100.1 */
#define T_VID       100U
#define T_CAP       (LINK_MTU + 64)

static const uint8_t t_mac[6]       = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t t_peer_mac[6]  = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t t_sci[8]       = { 0x02, 0, 0, 0, 0, 0x01, 0, 1 };
static const uint8_t t_peer_sci[8]  = { 0x02, 0, 0, 0, 0, 0x02, 0, 1 };
static const uint8_t t_other_sci[8] = { 0x02, 0, 0, 0, 0, 0x03, 0, 1 };
static const uint8_t t_sak[16] = {
    0xad, 0x7a, 0x2b, 0xd0, 0x3e, 0xac, 0x83, 0x5a,
    0x6f, 0x62, 0x0f, 0xdc, 0xb5, 0x06, 0xb3, 0x45
};

static struct wolfIP t_s;
static struct macsec_tx_sc t_tx;
static struct macsec_rx_sc t_rx[2];
static struct macsec_tx_sc t_peer_tx;
static struct macsec_rx_sc t_peer_rx;

static uint8_t  t_sent[T_CAP];
static uint32_t t_sent_len;
static int      t_sent_count;
static int      t_send_ret;
static uint8_t  t_poll_frame[T_CAP];
static uint32_t t_poll_len;
static uint16_t t_filt_types[4];
static uint8_t  t_filt_dst[6];
static int      t_filt_count;

static int t_mock_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev;
    ck_assert_uint_le(len, sizeof(t_sent));
    memcpy(t_sent, frame, len);
    t_sent_len = len;
    t_sent_count++;
    return t_send_ret;
}

/* Hands t_poll_frame to the stack once, cut to the buffer like a TAP read. */
static int t_mock_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    uint32_t n = t_poll_len < len ? t_poll_len : len;

    (void)dev;
    memcpy(frame, t_poll_frame, n);
    t_poll_len = 0;
    return (int)n;
}

static int t_filter(void *arg, const struct wolfIP_filter_event *ev)
{
    (void)arg;
    if (ev->reason == WOLFIP_FILT_RECEIVING && t_filt_count < 4) {
        t_filt_types[t_filt_count++] = ee16(ev->meta.eth_type);
        memcpy(t_filt_dst, ev->meta.dst_mac, 6);
    }
    return 0;
}

static void t_keys(struct macsec_tx_sc *tx, const uint8_t *sci,
                   uint8_t include_sci)
{
    macsec_tx_sc_free(tx);
    ck_assert_int_eq(macsec_tx_sc_set_key(tx, t_sak, sizeof(t_sak), sci, 0,
                                          1, 0, include_sci, 1), 0);
}

static void t_rx_keys(struct macsec_rx_sc *rx, const uint8_t *sci)
{
    macsec_rx_sc_free(rx);
    ck_assert_int_eq(macsec_rx_sc_set_key(rx, t_sak, sizeof(t_sak), sci, 0,
                                          1, 0, 0), 0);
}

/* Stack on T_IF with keys for one peer; the peer's own SecY is t_peer_*. */
static void t_setup(uint32_t flags)
{
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&t_s);
    ll = wolfIP_ll_at(&t_s, T_IF);
    memcpy(ll->mac, t_mac, 6);
    ll->send = t_mock_send;
    ll->poll = NULL;
    wolfIP_ipconfig_set(&t_s, T_IP, 0xFFFFFF00U, 0);
    t_keys(&t_tx, t_sci, 1);
    t_rx_keys(&t_rx[0], t_peer_sci);
    t_keys(&t_peer_tx, t_peer_sci, 1);
    t_rx_keys(&t_peer_rx, t_sci);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 1, flags),
                     0);
    t_sent_len = 0;
    t_sent_count = 0;
    t_send_ret = 0;
}

static void t_teardown(void)
{
    macsec_tx_sc_free(&t_tx);
    macsec_rx_sc_free(&t_rx[0]);
    macsec_rx_sc_free(&t_rx[1]);
    macsec_tx_sc_free(&t_peer_tx);
    macsec_rx_sc_free(&t_peer_rx);
}

/* ARP request from the peer for tip, optionally 802.1Q-tagged. */
static uint32_t t_arp_request(uint8_t *f, ip4 tip, int tagged)
{
    struct arp_packet arp;
    uint32_t off = 0;

    memset(&arp, 0, sizeof(arp));
    memset(arp.eth.dst, 0xFF, 6);
    memcpy(arp.eth.src, t_peer_mac, 6);
    arp.eth.type = ee16(ETH_TYPE_ARP);
    arp.htype = ee16(1);
    arp.ptype = ee16(0x0800);
    arp.hlen = 6;
    arp.plen = 4;
    arp.opcode = ee16(ARP_REQUEST);
    memcpy(arp.sma, t_peer_mac, 6);
    arp.sip = ee32(tagged ? T_VLAN_IP + 1 : T_PEER_IP);
    arp.tip = ee32(tip);
    memcpy(f, &arp, 12);
    if (tagged) {
        f[12] = 0x81;
        f[13] = 0x00;
        f[14] = 0x00;
        f[15] = (uint8_t)T_VID;
        off = WOLFIP_VLAN_TAG_LEN;
    }
    memcpy(f + 12 + off, (uint8_t *)&arp + 12, sizeof(arp) - 12);
    return (uint32_t)sizeof(arp) + off;
}

static uint32_t t_peer_protect(const uint8_t *plain, uint32_t len,
                               uint8_t *out)
{
    size_t out_len = 0;

    ck_assert_int_eq(macsec_tx(&t_peer_tx, plain, plain + 6, plain + 12,
                               len - 12, out, T_CAP, &out_len), 0);
    return (uint32_t)out_len;
}

/* Validate the last frame the stack sent; msdu starts at its EtherType. */
static int t_peer_validate(uint8_t *msdu, size_t *msdu_len)
{
    return macsec_rx(&t_peer_rx, t_sent, t_sent_len, msdu, T_CAP, msdu_len);
}

static struct wolfIP_macsec_stats t_stats(void)
{
    struct wolfIP_macsec_stats st;

    ck_assert_int_eq(wolfIP_macsec_get_stats(&t_s, T_IF, &st), 0);
    return st;
}

static uint32_t t_ipv4_frame(uint8_t *f)
{
    uint32_t i;

    memcpy(f, t_peer_mac, 6);
    memcpy(f + 6, t_mac, 6);
    f[12] = 0x08;
    f[13] = 0x00;
    for (i = 14; i < 80; i++)
        f[i] = (uint8_t)i;
    return 80;
}

/* A sent frame is protected; attaching again clears the counters. */
START_TEST(test_tx_protects_frame)
{
    uint8_t f[T_CAP], msdu[T_CAP];
    size_t msdu_len = 0;
    uint32_t len;

    t_setup(0);
    len = t_ipv4_frame(f);
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len), 0);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_uint_eq(t_sent[12], 0x88);
    ck_assert_uint_eq(t_sent[13], 0xE5);
    ck_assert_uint_eq(t_sent_len, len + WOLFIP_MACSEC_OVERHEAD);
    ck_assert_int_eq(t_peer_validate(msdu, &msdu_len), MACSEC_RX_OK);
    ck_assert_uint_eq(msdu_len, len - 12);
    ck_assert_mem_eq(msdu, f + 12, len - 12);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 1);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 1, 0), 0);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 0);
    t_teardown();
}
END_TEST

START_TEST(test_tx_eapol_bypasses)
{
    uint8_t f[T_CAP];
    uint32_t len;

    t_setup(0);
    len = t_ipv4_frame(f);
    f[12] = 0x88;
    f[13] = 0x8E;
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len), 0);
    ck_assert_uint_eq(t_sent_len, len);
    ck_assert_mem_eq(t_sent, f, len);
    ck_assert_uint_eq(t_stats().out_pkts_untagged, 1);
    t_teardown();
}
END_TEST

START_TEST(test_tx_without_sa_drops)
{
    uint8_t f[T_CAP];
    uint32_t len;

    t_setup(0);
    ck_assert_int_eq(macsec_tx_sc_set_active(&t_tx, 0, 0), 0);
    len = t_ipv4_frame(f);
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len), 0);
    ck_assert_int_eq(t_sent_count, 0);
    ck_assert_uint_eq(t_stats().out_pkts_dropped, 1);
    t_teardown();
}
END_TEST

START_TEST(test_tx_oversize_dropped)
{
    uint8_t f[T_CAP];
    uint32_t mtu = 0;

    t_setup(0);
    ck_assert_int_eq(wolfIP_mtu_get(&t_s, T_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, (LINK_MTU < ETH_HEADER_LEN + IP_MTU_MAX
                            ? LINK_MTU : ETH_HEADER_LEN + IP_MTU_MAX)
                           - WOLFIP_MACSEC_OVERHEAD);
    memset(f, 0, sizeof(f));
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, mtu + 1), 0);
    ck_assert_int_eq(t_sent_count, 0);
    ck_assert_uint_eq(t_stats().out_pkts_dropped, 1);
    t_ipv4_frame(f);
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, mtu), 0);
    ck_assert_uint_le(t_sent_len, ETH_HEADER_LEN + IP_MTU_MAX);
    t_teardown();
}
END_TEST

/* Full-size datagram queued before attach: dropped, and the next one sent. */
START_TEST(test_tx_queued_oversize_dropped)
{
    static uint8_t payload[IP_MTU_MAX - IP_HEADER_LEN - UDP_HEADER_LEN];
    struct wolfIP_sockaddr_in sin;
    int sd;

    t_setup(0);
    ck_assert_int_eq(wolfIP_macsec_detach(&t_s, T_IF), 0);
    arp_store_neighbor(&t_s, T_IF, T_PEER_IP, t_peer_mac);
    sd = wolfIP_sock_socket(&t_s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(9);
    sin.sin_addr.s_addr = ee32(T_PEER_IP);
    ck_assert_int_eq(wolfIP_sock_sendto(&t_s, sd, payload, sizeof(payload), 0,
                                        (struct wolfIP_sockaddr *)&sin,
                                        sizeof(sin)), (int)sizeof(payload));
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 1, 0), 0);
    (void)wolfIP_poll(&t_s, 1);
    ck_assert_int_eq(t_sent_count, 0);
    ck_assert_uint_eq(t_stats().out_pkts_dropped, 1);
    ck_assert_int_eq(wolfIP_sock_sendto(&t_s, sd, payload, 64, 0,
                                        (struct wolfIP_sockaddr *)&sin,
                                        sizeof(sin)), 64);
    (void)wolfIP_poll(&t_s, 2);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 1);
    t_teardown();
}
END_TEST

/* ESP output leaves a MACsec port protected; a full IP MTU packet is dropped
 * once wrapped, one sized by wolfIP_ip_mtu_to() is protected. */
START_TEST(test_tx_esp_protected)
{
    static const uint8_t spi[4] = { 0x01, 0x02, 0x03, 0x04 };
    uint8_t f[T_CAP], msdu[T_CAP];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)f;
    size_t msdu_len = 0;
    uint16_t len;

    t_setup(0);
    ck_assert_int_eq(wolfIP_esp_init(), 0);
    ck_assert_int_eq(wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi, T_IP,
                     T_PEER_IP, (uint8_t *)t_sak, sizeof(t_sak),
                     ESP_AUTH_SHA256_RFC4868, (uint8_t *)t_sak, sizeof(t_sak),
                     ESP_ICVLEN_HMAC_128), 0);
    t_ipv4_frame(f);
    memset(f + ETH_HEADER_LEN, 0, IP_HEADER_LEN);
    ip->ver_ihl = 0x45;
    ip->len = ee16(IP_HEADER_LEN + 16);
    ip->ttl = 64;
    ip->proto = WI_IPPROTO_UDP;
    ip->src = ee32(T_IP);
    ip->dst = ee32(T_PEER_IP);
    ck_assert_int_eq(esp_send(&t_s, wolfIP_ll_at(&t_s, T_IF), ip,
                              IP_HEADER_LEN + 16), 0);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 1);
    ck_assert_int_eq(t_peer_validate(msdu, &msdu_len), MACSEC_RX_OK);
    ck_assert_uint_eq(msdu[2 + 9], 50); /* IP protocol ESP */

    /* A full IP MTU packet no longer fits once ESP wraps it. */
    t_ipv4_frame(f);
    memset(f + ETH_HEADER_LEN, 0, IP_HEADER_LEN);
    ip->ver_ihl = 0x45;
    ip->len = ee16(wolfIP_ip_mtu(&t_s, T_IF));
    ip->ttl = 64;
    ip->proto = WI_IPPROTO_UDP;
    ip->src = ee32(T_IP);
    ip->dst = ee32(T_PEER_IP);
    ck_assert_int_eq(esp_send(&t_s, wolfIP_ll_at(&t_s, T_IF), ip,
                              (uint16_t)wolfIP_ip_mtu(&t_s, T_IF)), 0);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_uint_eq(t_stats().out_pkts_dropped, 1);

    len = (uint16_t)wolfIP_ip_mtu_to(&t_s, T_IF, T_IP, T_PEER_IP);
    ip->len = ee16(len);
    ck_assert_int_eq(esp_send(&t_s, wolfIP_ll_at(&t_s, T_IF), ip, len), 0);
    ck_assert_int_eq(t_sent_count, 2);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 2);
    ck_assert_uint_eq(t_stats().out_pkts_dropped, 1);
    t_teardown();
}
END_TEST

/* A driver error is returned and counted neither as protected nor EAPOL. */
START_TEST(test_tx_driver_error_not_counted)
{
    uint8_t f[T_CAP];
    uint32_t len;

    t_setup(0);
    t_send_ret = -WOLFIP_EAGAIN;
    len = t_ipv4_frame(f);
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len),
                     -WOLFIP_EAGAIN);
    ck_assert_uint_eq(t_stats().out_pkts_protected, 0);
    f[12] = 0x88;
    f[13] = 0x8E;
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len),
                     -WOLFIP_EAGAIN);
    ck_assert_uint_eq(t_stats().out_pkts_untagged, 0);
    t_teardown();
}
END_TEST

START_TEST(test_rx_protected_arp_answered)
{
    uint8_t plain[T_CAP], wire[T_CAP], msdu[T_CAP];
    size_t msdu_len = 0;
    uint32_t len;

    t_setup(0);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_int_eq(t_peer_validate(msdu, &msdu_len), MACSEC_RX_OK);
    ck_assert_uint_eq(msdu[0], 0x08);
    ck_assert_uint_eq(msdu[1], 0x06);
    t_teardown();
}
END_TEST

/* A full-size protected frame from the driver is not cut to the frame MTU. */
START_TEST(test_rx_full_frame_polled)
{
    uint8_t plain[T_CAP];
    uint32_t mtu = 0;

    t_setup(0);
    wolfIP_ll_at(&t_s, T_IF)->poll = t_mock_poll;
    ck_assert_int_eq(wolfIP_mtu_get(&t_s, T_IF, &mtu), 0);
    t_ipv4_frame(plain);
    memset(plain + 80, 0xA5, mtu - 80);
    t_poll_len = t_peer_protect(plain, mtu, t_poll_frame);
    ck_assert_uint_eq(t_poll_len, mtu + WOLFIP_MACSEC_OVERHEAD);
    poll_devices(&t_s);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);
    ck_assert_uint_eq(t_stats().in_pkts_not_valid, 0);
    t_teardown();
}
END_TEST

START_TEST(test_rx_tampered_dropped)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wire[len - 1] ^= 0x01;
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_not_valid, 1);
    ck_assert_int_eq(t_sent_count, 0);
    t_teardown();
}
END_TEST

START_TEST(test_rx_replay_dropped)
{
    uint8_t plain[T_CAP], wire[T_CAP], copy[T_CAP];
    uint32_t len;

    t_setup(0);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    memcpy(copy, wire, len);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    wolfIP_recv_ex(&t_s, T_IF, copy, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);
    ck_assert_uint_eq(t_stats().in_pkts_late, 1);
    ck_assert_int_eq(t_sent_count, 1);
    t_teardown();
}
END_TEST

START_TEST(test_rx_bad_tag_dropped)
{
    uint8_t f[T_CAP];

    t_setup(0);
    t_ipv4_frame(f);
    f[12] = 0x88;
    f[13] = 0xE5;
    f[14] = 0x80;  /* version bit set */
    wolfIP_recv_ex(&t_s, T_IF, f, 80);
    ck_assert_uint_eq(t_stats().in_pkts_bad_tag, 1);
    t_teardown();
}
END_TEST

START_TEST(test_rx_unknown_sci_dropped)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    t_keys(&t_peer_tx, t_other_sci, 1);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_no_sa, 1);
    ck_assert_int_eq(t_sent_count, 0);
    t_teardown();
}
END_TEST

/* SecTAG SCI picks rx[1]; without an SCI, the source MAC does. */
START_TEST(test_rx_selects_channel)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    t_rx_keys(&t_rx[0], t_other_sci);
    t_rx_keys(&t_rx[1], t_peer_sci);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 2, 0), 0);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);

    t_keys(&t_peer_tx, t_peer_sci, 0);
    t_rx_keys(&t_rx[1], t_peer_sci);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 2);
    ck_assert_int_eq(t_sent_count, 2);
    t_teardown();
}
END_TEST

/* One channel takes a SecTAG without an SCI whatever its source MAC. */
START_TEST(test_rx_single_channel_without_sci)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    t_keys(&t_peer_tx, t_other_sci, 0);
    t_rx_keys(&t_rx[0], t_other_sci);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);
    ck_assert_int_eq(t_sent_count, 1);
    t_teardown();
}
END_TEST

/* The peer's SCI has a channel, but not under the AN it sends on. */
START_TEST(test_rx_uninstalled_an_dropped)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    ck_assert_int_eq(macsec_tx_sc_set_key(&t_peer_tx, t_sak, sizeof(t_sak),
                                          t_peer_sci, 1, 1, 0, 1, 1), 0);
    ck_assert_int_eq(macsec_tx_sc_set_active(&t_peer_tx, 1, 1), 0);
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_no_sa, 1);
    ck_assert_int_eq(t_sent_count, 0);
    t_teardown();
}
END_TEST

/* A valid frame whose secure data is too short for an EtherType. */
START_TEST(test_rx_short_frame_dropped)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    t_ipv4_frame(plain);
    len = t_peer_protect(plain, ETH_HEADER_LEN - 1, wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 0);
    ck_assert_uint_eq(t_stats().in_pkts_bad_tag, 1);
    t_teardown();
}
END_TEST

/* The eth filter sees the protected frame, then the recovered broadcast ARP. */
START_TEST(test_rx_filter_sees_both)
{
    uint8_t plain[T_CAP], wire[T_CAP];
    uint32_t len;

    t_setup(0);
    t_filt_count = 0;
    wolfIP_filter_set_callback(t_filter, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));
    len = t_peer_protect(plain, t_arp_request(plain, T_IP, 0), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    wolfIP_filter_set_callback(NULL, NULL);
    ck_assert_int_eq(t_filt_count, 2);
    ck_assert_uint_eq(t_filt_types[0], MACSEC_ETHERTYPE);
    ck_assert_uint_eq(t_filt_types[1], ETH_TYPE_ARP);
    ck_assert_mem_eq(t_filt_dst, "\xff\xff\xff\xff\xff\xff", 6);
    t_teardown();
}
END_TEST

START_TEST(test_rx_unprotected_dropped)
{
    uint8_t plain[T_CAP];

    t_setup(0);
    wolfIP_recv_ex(&t_s, T_IF, plain, t_arp_request(plain, T_IP, 0));
    ck_assert_uint_eq(t_stats().in_pkts_no_tag, 1);
    ck_assert_int_eq(t_sent_count, 0);
    t_teardown();
}
END_TEST

START_TEST(test_rx_unprotected_accepted)
{
    uint8_t plain[T_CAP], msdu[T_CAP];
    size_t msdu_len = 0;

    t_setup(WOLFIP_MACSEC_ACCEPT_UNPROTECTED);
    wolfIP_recv_ex(&t_s, T_IF, plain, t_arp_request(plain, T_IP, 0));
    ck_assert_uint_eq(t_stats().in_pkts_untagged, 1);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_int_eq(t_peer_validate(msdu, &msdu_len), MACSEC_RX_OK);
    t_teardown();
}
END_TEST

START_TEST(test_rx_eapol_bypasses)
{
    uint8_t f[T_CAP];

    t_setup(0);
    t_ipv4_frame(f);
    f[12] = 0x88;
    f[13] = 0x8E;
    wolfIP_recv_ex(&t_s, T_IF, f, 80);
    ck_assert_uint_eq(t_stats().in_pkts_untagged, 1);
    ck_assert_uint_eq(t_stats().in_pkts_no_tag, 0);
    t_teardown();
}
END_TEST

/* The 802.1Q tag travels inside the protected data in both directions, and
 * the VLAN itself cannot take a SecY. */
START_TEST(test_vlan_over_macsec)
{
    uint8_t plain[T_CAP], wire[T_CAP], msdu[T_CAP];
    size_t msdu_len = 0;
    unsigned int vidx = 0;
    uint32_t len;

    t_setup(0);
    ck_assert_int_eq(wolfIP_vlan_create(&t_s, T_IF, T_VID, 0, 0, &vidx), 0);
    wolfIP_ipconfig_set_ex(&t_s, vidx, T_VLAN_IP, 0xFFFFFF00U, 0);
    len = t_peer_protect(plain, t_arp_request(plain, T_VLAN_IP, 1), wire);
    wolfIP_recv_ex(&t_s, T_IF, wire, len);
    ck_assert_uint_eq(t_stats().in_pkts_ok, 1);
    ck_assert_int_eq(t_sent_count, 1);
    ck_assert_uint_eq(t_sent[12], 0x88);
    ck_assert_uint_eq(t_sent[13], 0xE5);
    ck_assert_int_eq(t_peer_validate(msdu, &msdu_len), MACSEC_RX_OK);
    ck_assert_uint_eq(msdu[0], 0x81);
    ck_assert_uint_eq(msdu[1], 0x00);
    ck_assert_uint_eq(msdu[3], T_VID);
    ck_assert_uint_eq(msdu[4], 0x08);
    ck_assert_uint_eq(msdu[5], 0x06);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, vidx, &t_tx, t_rx, 1, 0),
                     -WOLFIP_EINVAL);
    t_teardown();
}
END_TEST

START_TEST(test_attach_rejects_bad_args)
{
    t_setup(0);
    ck_assert_int_eq(wolfIP_macsec_attach(NULL, T_IF, &t_tx, t_rx, 1, 0),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, WOLFIP_MAX_INTERFACES, &t_tx,
                                          t_rx, 1, 0), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, NULL, t_rx, 1, 0),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 0, 0),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, t_rx, 1, 0x80),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF, &t_tx, NULL, 1, 0),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF + 1, &t_tx, t_rx, 1, 0),
                     -WOLFIP_EINVAL);
    wolfIP_ll_at(&t_s, T_IF + 1)->send = t_mock_send;
    wolfIP_ll_at(&t_s, T_IF + 1)->non_ethernet = 1;
    ck_assert_int_eq(wolfIP_macsec_attach(&t_s, T_IF + 1, &t_tx, t_rx, 1, 0),
                     -WOLFIP_EINVAL);
    t_teardown();
}
END_TEST

START_TEST(test_detach_restores_plain_link)
{
    uint8_t f[T_CAP];
    struct wolfIP_macsec_stats st;
    uint32_t len, mtu = 0;

    t_setup(0);
    ck_assert_int_eq(wolfIP_macsec_detach(&t_s, T_IF), 0);
    ck_assert_int_eq(wolfIP_macsec_detach(&t_s, T_IF), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_macsec_get_stats(&t_s, T_IF, &st),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_mtu_get(&t_s, T_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, LINK_MTU);
    len = t_ipv4_frame(f);
    ck_assert_int_eq(wolfIP_ll_send_frame(&t_s, T_IF, f, len), 0);
    ck_assert_uint_eq(t_sent_len, len);
    ck_assert_mem_eq(t_sent, f, len);
    t_teardown();
}
END_TEST

static Suite *macsec_suite(void)
{
    Suite *s = suite_create("MACsec");
    TCase *tc;

    tc = tcase_create("tx");
    tcase_add_test(tc, test_tx_protects_frame);
    tcase_add_test(tc, test_tx_eapol_bypasses);
    tcase_add_test(tc, test_tx_without_sa_drops);
    tcase_add_test(tc, test_tx_oversize_dropped);
    tcase_add_test(tc, test_tx_queued_oversize_dropped);
    tcase_add_test(tc, test_tx_esp_protected);
    tcase_add_test(tc, test_tx_driver_error_not_counted);
    suite_add_tcase(s, tc);

    tc = tcase_create("rx");
    tcase_add_test(tc, test_rx_protected_arp_answered);
    tcase_add_test(tc, test_rx_full_frame_polled);
    tcase_add_test(tc, test_rx_tampered_dropped);
    tcase_add_test(tc, test_rx_replay_dropped);
    tcase_add_test(tc, test_rx_bad_tag_dropped);
    tcase_add_test(tc, test_rx_unknown_sci_dropped);
    tcase_add_test(tc, test_rx_selects_channel);
    tcase_add_test(tc, test_rx_single_channel_without_sci);
    tcase_add_test(tc, test_rx_uninstalled_an_dropped);
    tcase_add_test(tc, test_rx_short_frame_dropped);
    tcase_add_test(tc, test_rx_filter_sees_both);
    tcase_add_test(tc, test_rx_unprotected_dropped);
    tcase_add_test(tc, test_rx_unprotected_accepted);
    tcase_add_test(tc, test_rx_eapol_bypasses);
    suite_add_tcase(s, tc);

    tc = tcase_create("port");
    tcase_add_test(tc, test_vlan_over_macsec);
    tcase_add_test(tc, test_attach_rejects_bad_args);
    tcase_add_test(tc, test_detach_restores_plain_link);
    suite_add_tcase(s, tc);

    return s;
}

int main(void)
{
    int      nfailed;
    Suite   *s  = macsec_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    nfailed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (nfailed == 0) ? 0 : 1;
}
