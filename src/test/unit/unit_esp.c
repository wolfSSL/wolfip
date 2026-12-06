/* unit_esp.c
 *
 * Copyright (C) 2024 wolfSSL Inc.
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
#ifndef WOLFIP_ESP
#define WOLFIP_ESP
#endif
#ifndef WOLFSSL_WOLFIP
#define WOLFSSL_WOLFIP
#endif
#undef  WOLFIP_MAX_INTERFACES
#define WOLFIP_MAX_INTERFACES 2
#undef  WOLFIP_ENABLE_LOOPBACK
#define WOLFIP_ENABLE_LOOPBACK 0
#undef  WOLFIP_ENABLE_FORWARDING
#define WOLFIP_ENABLE_FORWARDING 1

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

/* Test key material */
/* AES-128 encryption key (16 bytes). */
static uint8_t k_aes128[16] = {
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
};

/* AES-256 encryption key (32 bytes). */
static uint8_t k_aes256[32] = {
    0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
    0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
    0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
    0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB
};

/* AES-256 key + 4-byte GCM salt (36 bytes total). */
static uint8_t k_aes256_gcm[36] = {
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xDE, 0xAD, 0xBE, 0xEF   /* 4-byte salt */
};

/* HMAC authentication key (16 bytes). */
static uint8_t k_auth16[16] = {
    0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD,
    0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD
};

/* Oversized auth key (one byte over ESP_MAX_KEY_LEN=32, triggers -1). */
static uint8_t k_auth_too_big[33] = { 0 };

/* A fixed SPI used for round-trip tests (in and out SAs share it so
 * the SPI embedded in the wrapped packet matches the inbound SA lookup). */
static uint8_t spi_rt[4]  = { 0xAB, 0xCD, 0xEF, 0x01 };

/* Additional SPIs for SA-pool tests. */
static uint8_t spi_a[4]   = { 0x11, 0x22, 0x33, 0x44 };
static uint8_t spi_b[4]   = { 0x55, 0x66, 0x77, 0x88 };
static uint8_t spi_c[4]   = { 0x99, 0xAA, 0xBB, 0xCC };
static uint8_t spi_d[4]   = { 0xFF, 0xEE, 0xDD, 0xCC }; /* overflows pool */
static uint8_t spi_zero[4] = { 0x00, 0x00, 0x00, 0x00 };

/* Test IP addresses. */
#define T_SRC  "192.168.1.1"
#define T_DST  "192.168.1.2"
#define T_MISC "192.168.1.9"

/*
 * builds a minimal IPv4 packet (with Ethernet frame header).
 */
static uint32_t build_ip_packet(uint8_t *buf, size_t buf_size,
                                uint8_t proto,
                                const uint8_t *payload, uint16_t plen)
{
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint16_t ip_len   = (uint16_t)(IP_HEADER_LEN + plen);
    uint32_t frame_len = ETH_HEADER_LEN + ip_len;

    ck_assert_uint_le(frame_len + 128U, buf_size);
    memset(buf, 0, frame_len + 128U);

    /* Ethernet header: set EtherType = IPv4. */
    ip->eth.type = ee16(0x0800U);

    /* IPv4 header. */
    ip->ver_ihl   = 0x45U;
    ip->tos       = 0U;
    ip->len       = ee16(ip_len);
    ip->id        = 0U;
    ip->flags_fo  = 0U;
    ip->ttl       = 64U;
    ip->proto     = proto;
    ip->csum      = 0U;
    /* ip->src / ip->dst are in network byte order in the raw packet.
     * atoip4() returns a "logical" host-byte-order value; ee32() converts
     * it to the wire representation. */
    ip->src       = ee32(atoip4(T_SRC));
    ip->dst       = ee32(atoip4(T_DST));
    iphdr_set_checksum(ip);

    if (payload != NULL && plen > 0U) {
        memcpy(ip->data, payload, plen);
    }

    return frame_len;
}

static uint32_t build_udp_ip_packet(uint8_t *buf, size_t buf_size,
                                    uint32_t src_ip, uint32_t dst_ip,
                                    uint16_t src_port, uint16_t dst_port,
                                    const uint8_t *payload, uint16_t payload_len)
{
    struct wolfIP_ip_packet *ip;
    struct wolfIP_udp_datagram *udp;
    uint32_t frame_len;
    uint16_t udp_len = (uint16_t)(UDP_HEADER_LEN + payload_len);

    frame_len = build_ip_packet(buf, buf_size, WI_IPPROTO_UDP, NULL, udp_len);
    ip = (struct wolfIP_ip_packet *)buf;
    udp = (struct wolfIP_udp_datagram *)ip;

    ip->src = ee32(src_ip);
    ip->dst = ee32(dst_ip);
    udp->src_port = ee16(src_port);
    udp->dst_port = ee16(dst_port);
    udp->len = ee16(udp_len);
    udp->csum = 0;
    if (payload_len > 0U) {
        memcpy(udp->data, payload, payload_len);
    }
    ip->csum = 0;
    iphdr_set_checksum(ip);

    return frame_len;
}

static void esp_setup(void)
{
    int ret = wolfIP_esp_init();
    ck_assert_int_eq(ret, 0);
}

static void esp_add_cbc_test_sas(void)
{
    int ret;

    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
}

/* Creating an HMAC-only SA with valid params must succeed. */
START_TEST(test_sa_hmac_good)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_a,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868,
                                 (uint8_t *)k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
}
END_TEST

START_TEST(test_sa_hmac_bad)
{
    int ret;
    esp_setup();

    /* everything good but spi */
    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_zero,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868,
                                 (uint8_t *)k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);

    /* auth with wrong icv len */
    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_a,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868,
                                 (uint8_t *)k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128 + 1);
    ck_assert_int_eq(ret, -1);

    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_a,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868,
                                 (uint8_t *)k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128 - 1);
    ck_assert_int_eq(ret, -1);

    /* null auth is not ok for auth only */
    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_a,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_NONE, NULL, 0, 0);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* Creating a CBC+HMAC SA with valid params must succeed. */
START_TEST(test_sa_cbc_hmac_good)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* null auth is ok */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_NONE, NULL, 0, 0);
    ck_assert_int_eq(ret, 0);
}
END_TEST

START_TEST(test_sa_cbc_hmac_bad)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_zero,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_NONE, NULL, 0, 0);
    ck_assert_int_eq(ret, -1);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128 - 1);
    ck_assert_int_eq(ret, -1);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128) - 1,
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);

    /* null encrypt is not ok with cbc-hmac */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     NULL, 0,
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* AES key length not in {16, 24, 32} must be rejected. */
START_TEST(test_sa_cbc_bad_enc_key_len)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, 15U, /* invalid */
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* auth_key_len > ESP_MAX_KEY_LEN (32) must be rejected. */
START_TEST(test_sa_cbc_bad_auth_key_len)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth_too_big,
                                     sizeof(k_auth_too_big), /* 33 > 32 */
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* GCM SA creation with a valid key+salt length must succeed. */
START_TEST(test_sa_gcm_good)
{
    int ret;
    esp_setup();
    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_a,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);
}
END_TEST

/* GCM SA with a key length that is not (AES_N_KEY_SIZE + 4) must be
 * rejected. */
START_TEST(test_sa_gcm_bad_key_len)
{
    int ret;
    esp_setup();
    /* 33 is not 20, 28, or 36 */
    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_a,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm, 33U);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* The inbound pool holds WOLFIP_ESP_NUM_SA (2) entries; a 3rd must fail. */
START_TEST(test_sa_pool_exhaustion)
{
    int ret;
    esp_setup();

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_b,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* Pool is now full; the 3rd SA must be refused. */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_c,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* Deleting a specific SA by SPI frees its slot for reuse. */
START_TEST(test_sa_del_frees_slot)
{
    int ret;
    esp_setup();

    /* Fill the inbound pool. */
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a, atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_b, atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_c, atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);

    /* Delete one entry and verify the slot is reusable. */
    wolfIP_esp_sa_del(1, (uint8_t *)spi_b);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_d,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
}
END_TEST

/* wolfIP_esp_sa_del_all clears every entry in both directions. */
START_TEST(test_sa_del_all)
{
    int ret;
    esp_setup();

    /* Fill both inbound and outbound pools. */
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a, atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);
    wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_a, atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);

    wolfIP_esp_sa_del_all();

    /* After del_all both directions must have free slots for two new SAs. */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_a, atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_b, atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
}
END_TEST

/*
 * replay window (esp_replay_check)
 * valid initial window: [1 .. 32]  (seq=0 is always invalid per RFC 4303)
 * */

/* seq=0 must always be rejected (RFC 4303 §3.4.3). */
START_TEST(test_replay_seq_zero_rejected)
{
    replay_t r;
    esp_replay_init(r);
    ck_assert_int_ne(esp_replay_check(&r, 0U), 0);
}
END_TEST

/* First valid packet at the low edge of the initial window (seq=1). */
START_TEST(test_replay_first_packet_accepted)
{
    replay_t r;
    esp_replay_init(r); /* hi_seq=64, seq_low=1 */
    ck_assert_int_eq(esp_replay_check(&r, 1U), 0);
}
END_TEST

/* A sequence number inside the window received a second time must be
 * rejected (duplicate / replay). */
START_TEST(test_replay_duplicate_rejected)
{
    replay_t r;
    esp_replay_init(r);
    ck_assert_int_eq(esp_replay_check(&r, 5U), 0);
    esp_replay_commit(&r, 5U);                       /* ICV passed */
    ck_assert_int_ne(esp_replay_check(&r, 5U), 0);   /* second time: replayed */
}
END_TEST

/* Multiple distinct in-window sequences must all be accepted once. */
START_TEST(test_replay_multiple_in_window)
{
    replay_t r;
    uint32_t i;
    esp_replay_init(r); /* window [1..64] */
    for (i = 1U; i <= 31U; i++) {
        ck_assert_int_eq(esp_replay_check(&r, i), 0);
        esp_replay_commit(&r, i);
    }
}
END_TEST

/* A sequence number strictly below the current window must be rejected. */
START_TEST(test_replay_below_window_rejected)
{
    replay_t r;
    esp_replay_init(r);
    /* Advance the window by receiving a high sequence number. */
    ck_assert_int_eq(esp_replay_check(&r, 100U), 0);
    esp_replay_commit(&r, 100U);                     /* hi_seq=100, seq_low=37 */
    /* seq=1 is now below the window floor. */
    ck_assert_int_ne(esp_replay_check(&r, 1U), 0);
}
END_TEST

/* A sequence number above hi_seq advances the window. */
START_TEST(test_replay_advance_hi_seq)
{
    replay_t r;
    esp_replay_init(r); /* hi_seq=64 */
    ck_assert_int_eq(esp_replay_check(&r, 65U), 0);
    esp_replay_commit(&r, 65U);
    ck_assert_uint_eq(r.hi_seq, 65U);
}
END_TEST

/* The newly advanced hi_seq must be marked as seen immediately. */
START_TEST(test_replay_advanced_hi_seq_duplicate_rejected)
{
    replay_t r;
    esp_replay_init(r); /* hi_seq=64 */
    ck_assert_int_eq(esp_replay_check(&r, 65U), 0);
    esp_replay_commit(&r, 65U);
    ck_assert_int_ne(esp_replay_check(&r, 65U), 0);
}
END_TEST

/* A corrupted low hi_seq should not underflow the window floor. */
START_TEST(test_replay_low_hi_seq_accepts_seq_one)
{
    replay_t r;
    esp_replay_init(r);
    r.hi_seq = 1U;
    r.bitmap = 0U;
    ck_assert_int_eq(esp_replay_check(&r, 1U), 0);
}
END_TEST

/* A jump larger than the window width resets the bitmap. */
START_TEST(test_replay_jump_resets_bitmap)
{
    replay_t r;
    esp_replay_init(r);
    /* Accept some sequences so the bitmap has bits set. */
    ck_assert_int_eq(esp_replay_check(&r, 1U), 0);
    esp_replay_commit(&r, 1U);
    ck_assert_int_eq(esp_replay_check(&r, 2U), 0);
    esp_replay_commit(&r, 2U);
    /* Jump more than ESP_REPLAY_WIN (64) ahead. */
    ck_assert_int_eq(esp_replay_check(&r, 1000U), 0);
    esp_replay_commit(&r, 1000U);
    ck_assert_uint_eq(r.hi_seq, 1000U);
    /* seq=1 is now far outside the window. */
    ck_assert_int_ne(esp_replay_check(&r, 1U), 0);
}
END_TEST

/* Sequence numbers that were inside the window before a large jump fall
 * outside after it and must be rejected. */
START_TEST(test_replay_old_seqs_after_jump)
{
    replay_t r;
    esp_replay_init(r);
    ck_assert_int_eq(esp_replay_check(&r, 10U), 0);
    esp_replay_commit(&r, 10U);
    ck_assert_int_eq(esp_replay_check(&r, 500U), 0);
    esp_replay_commit(&r, 500U); /* jump > 64 */
    /* 10 is now well below the new window floor (500-63=437). */
    ck_assert_int_ne(esp_replay_check(&r, 10U), 0);
}
END_TEST

/* RFC 4303 s3.4.3: the replay window must not be updated until after
 * ICV verification succeeds.  esp_replay_check must be read-only;
 * esp_replay_commit updates the window after ICV passes. */
START_TEST(test_regression_replay_window_not_updated_before_icv)
{
    replay_t r;
    replay_t saved;

    esp_replay_init(r);

    /* Accept a few packets to establish window state */
    ck_assert_int_eq(esp_replay_check(&r, 1U), 0);
    esp_replay_commit(&r, 1U);
    ck_assert_int_eq(esp_replay_check(&r, 2U), 0);
    esp_replay_commit(&r, 2U);

    /* Save the replay state before the "unverified" packet arrives */
    memcpy(&saved, &r, sizeof(r));

    /* Simulate receiving seq=10. This should only CHECK, not UPDATE.
     * In the real flow, ICV verification would follow and might fail. */
    ck_assert_int_eq(esp_replay_check(&r, 10U), 0);

    /* esp_replay_check is now read-only (correct behavior), so the
     * replay state must be unchanged. */
    ck_assert_uint_eq(r.bitmap, saved.bitmap);
    ck_assert_uint_eq(r.hi_seq, saved.hi_seq);
}
END_TEST

/* The transmitted sequence number must never be allowed to overflow. */
START_TEST(test_replay_overflow)
{
    static uint8_t  buf[LINK_MTU + 256];
    uint8_t         ref[64];
    uint32_t        frame_len, i;
    uint16_t        ip_len;
    int             ret;
    wolfIP_esp_sa * esp_sa = NULL;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    ret = wolfIP_esp_sa_new_gcm(0, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(0, (uint8_t *)spi_rt);
    ck_assert_ptr_nonnull(esp_sa);

    /* Set oseq to 10 before overflow. */
    esp_sa->replay.oseq = (ESP_MAX_32_SEQ - 10);

    /* all of these should be ok. */
    for (i = 0; i < 10; ++i) {
        frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                    ref, sizeof(ref));
        ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

        ret = esp_transport_wrap(ip, &ip_len);
        ck_assert_int_eq(ret, 0);
    }

    /* all of these should be rejected, oseq overflow is detected. */
    for (i = 0; i < 10; ++i) {
        frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                    ref, sizeof(ref));
        ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

        ret = esp_transport_wrap(ip, &ip_len);
        ck_assert_int_eq(ret, -1);
    }
}
END_TEST

/* The sequence number must only be committed after aead verify.
 * Send a plausible junk ESP packet for a real RFC4543 SA, and check the
 * inbound replay state is not mutated after verify failure. */
START_TEST(test_replay_aead_verify)
{
    static uint8_t  buf[LINK_MTU + 256];
    uint8_t         ref[64];
    uint32_t        frame_len, i;
    int             ret;
    wolfIP_esp_sa * esp_sa = NULL;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xffU);

    /* fake ESP packet with enough data to get through early processing, but
     * eventually fail during GMAC verify. */
    memcpy(ref, spi_rt, sizeof(spi_rt));
    /* max sequence number */
    ref[4] = 0xff; ref[5] = 0xff; ref[6] = 0xff; ref[7] = 0xff;

    esp_setup();

    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(1, (uint8_t *)spi_rt);
    ck_assert_ptr_nonnull(esp_sa);
    /* sanity check esp_replay_init */
    ck_assert_uint_eq(esp_sa->replay.hi_seq, ESP_REPLAY_WIN);
    ck_assert_uint_eq(esp_sa->replay.bitmap, 0U);

    /* should fail to unwrap. */
    frame_len = build_ip_packet(buf, sizeof(buf), 0x32U, ref, sizeof(ref));
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);

    /* the hi seq and bitmap should be unchanged. */
    ck_assert_uint_eq(esp_sa->replay.hi_seq, ESP_REPLAY_WIN);
    ck_assert_uint_eq(esp_sa->replay.bitmap, 0U);
}
END_TEST

/* RFC 4303 s3.4.3: anti-replay must not be enabled for SAs without
 * integrity. For a cipher-only SA (icv_len == 0) unwrap must neither
 * consult nor update the replay window: even a window state that would
 * reject the incoming seq must not drop the packet. */
START_TEST(test_unwrap_cipher_only_sa_skips_replay_window)
{
    static uint8_t  buf[LINK_MTU + 256];
    uint8_t         ref[64];
    uint32_t        frame_len;
    uint16_t        ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    wolfIP_esp_sa * esp_sa = NULL;
    int             ret;
    uint32_t        i;

    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }

    esp_setup();

    /* Cipher-only SAs: no integrity, icv_len == 0. */
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_NONE, NULL, 0, 0);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_NONE, NULL, 0, 0);
    ck_assert_int_eq(ret, 0);

    esp_sa = esp_sa_get(1, (uint8_t *)spi_rt);
    ck_assert_ptr_nonnull(esp_sa);

    /* Poison the inbound window: with hi_seq = 1000 the seq about to
     * arrive (1) is below the window floor, so a replay check would
     * reject it. */
    esp_sa->replay.hi_seq = 1000U;

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    /* Unwrap must succeed despite the poisoned window: no integrity
     * means no anti-replay (RFC 4303 s3.4.3). */
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    /* The window must be left untouched (no commit for ICV-less SAs). */
    ck_assert_uint_eq(esp_sa->replay.hi_seq, 1000U);
    ck_assert_uint_eq(esp_sa->replay.bitmap, 0U);
}
END_TEST

/*
 * esp_transport_unwrap error paths
 */
/* Frame shorter than ETH + IP header must be rejected immediately. */
START_TEST(test_unwrap_frame_too_small)
{
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN];
    uint32_t frame_len = ETH_HEADER_LEN + IP_HEADER_LEN;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    esp_setup();
    memset(buf, 0, sizeof(buf));
    ip->ver_ihl = 0x45U;
    ip->proto   = 0x32U; /* ESP */

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* Frame with ESP header but no room for even SPI+SEQ must be rejected. */
START_TEST(test_unwrap_esp_header_too_small)
{
    /* Just ETH + IP + 4 bytes (only SPI, no SEQ). */
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + 4];
    uint32_t frame_len = sizeof(buf);
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    esp_setup();
    memset(buf, 0, sizeof(buf));
    ip->ver_ihl = 0x45U;
    ip->proto   = 0x32U;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* An ESP packet whose SPI is not in the SA list must be dropped. */
START_TEST(test_unwrap_unknown_spi)
{
    uint8_t buf[LINK_MTU + 128];
    uint8_t payload[ESP_SPI_LEN + ESP_SEQ_LEN + 32]; /* some bytes */
    uint8_t unknown_spi[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    uint32_t frame_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    esp_setup(); /* no SAs configured */
    frame_len = build_ip_packet(buf, sizeof(buf), 0x32U,
                                payload, sizeof(payload));
    /* Overwrite the first 4 bytes (SPI field) with an unknown value. */
    memcpy(ip->data, unknown_spi, 4U);

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* A packet whose total length is below the minimum required by its SA
 * (SPI+SEQ+IV+pad_len+nxt_hdr+ICV) must be rejected. */
START_TEST(test_unwrap_below_min_len)
{
    uint8_t buf[LINK_MTU + 128];
    /* 8 bytes: SPI + SEQ only, not enough for AES-CBC's IV, trailer, ICV. */
    uint8_t short_esp[8] = { 0xAB, 0xCD, 0xEF, 0x01, /* SPI = spi_rt */
                              0x00, 0x00, 0x00, 0x01  /* seq = 1     */ };
    uint32_t frame_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    esp_setup();
    /* Register an inbound CBC+HMAC SA with this SPI. */
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                               atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);

    frame_len = build_ip_packet(buf, sizeof(buf), 0x32U,
                                short_esp, sizeof(short_esp));
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* A packet whose pad_len value is too big must be rejected. */
START_TEST(test_unwrap_pad_too_big)
{
    uint8_t buf[LINK_MTU + 128];
    uint32_t frame_len;
    uint8_t ref[64];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;
    uint32_t i = 0;
    uint16_t ip_len;
    uint8_t * pad_len = NULL;
    wolfIP_esp_sa * esp_sa = NULL;
    uint8_t * icv = NULL;

    /* Fill reference payload with a known pattern. */
    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }
    esp_setup();

    /* Outbound SA: hmac integrity protects packets sent to T_DST.
     * esp_transport_wrap looks up by ip->dst == ee32(out_sa.dst). */
    ret = wolfIP_esp_sa_new_hmac(0, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(0, (uint8_t *)spi_rt);
    ck_assert_ptr_nonnull(esp_sa);

    /* Inbound SA: hmac verifies packets carrying spi_rt. */
    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* Build a plaintext IPv4/UDP packet. */
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    /* --- Wrap --- */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);

    pad_len = ip->data + ip_len - IP_HEADER_LEN - ESP_ICVLEN_HMAC_128
            - ESP_NEXT_HEADER_LEN - ESP_PADDING_LEN;
    /* The correct pad_len for this payload (64 bytes) and SA is 0x02 (2 bytes).
     *
     * The total esp packet len was:
     *   ESP_SPI_LEN + ESP_SEQ_LEN + iv_len + payload_len + pad_len +
     *   ESP_PADDING_LEN + ESP_NEXT_HEADER_LEN + esp_sa->icv_len
     * which is
     *   4 + 4 + 0 + 64 + 2 + 1 + 1 + 16 = 92
     *
     * Set an incorrect large pad_len value of 0x43 that will be
     * larger than the esp packet size could allow.
     *
     * A pad_len of 0x43 (67) will result in a minimum length of
     *   4 + 4 + 0 + 67 + 1 + 1 + 16 = 93
     * */
    *pad_len = 0x43;
    /* recalculate the icv so we pass the unwrap icv check. */
    icv = ip->data + ip_len - IP_HEADER_LEN - ESP_ICVLEN_HMAC_128;
    ret = esp_calc_icv_hmac(icv, esp_sa, ip->data, ip_len - IP_HEADER_LEN);
    ck_assert_int_eq(ret, 0);

    /* esp_send normally fixes these up; we must do it manually. */
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;
    ip->proto   = 0x32U; /* IP proto = ESP */
    ip->len     = ee16(ip_len);
    ip->csum    = 0U;
    iphdr_set_checksum(ip);

    /* unwrap should fail with:
     *  "error: esp pad_len: got esp_len 92, expected >= 93" */
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

START_TEST(test_unwrap_invalid_pad_pattern)
{
    uint8_t buf[LINK_MTU + 128];
    uint32_t frame_len;
    uint8_t ref[64];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;
    uint32_t i = 0;
    uint16_t ip_len;
    uint8_t *pad_len = NULL;
    uint8_t *padding = NULL;
    wolfIP_esp_sa *esp_sa = NULL;
    uint8_t *icv = NULL;

    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }
    esp_setup();

    ret = wolfIP_esp_sa_new_hmac(0, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(0, (uint8_t *)spi_rt);
    ck_assert_ptr_nonnull(esp_sa);

    ret = wolfIP_esp_sa_new_hmac(1, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);

    pad_len = ip->data + ip_len - IP_HEADER_LEN - ESP_ICVLEN_HMAC_128
            - ESP_NEXT_HEADER_LEN - ESP_PADDING_LEN;
    ck_assert_uint_eq(*pad_len, 2U);
    padding = pad_len - *pad_len;
    padding[0] ^= 0x7FU;

    icv = ip->data + ip_len - IP_HEADER_LEN - ESP_ICVLEN_HMAC_128;
    ret = esp_calc_icv_hmac(icv, esp_sa, ip->data, ip_len - IP_HEADER_LEN);
    ck_assert_int_eq(ret, 0);

    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;
    ip->proto = 0x32U;
    ip->len = ee16(ip_len);
    ip->csum = 0U;
    iphdr_set_checksum(ip);

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/*
 * test esp ip src/dst filtering
 *
 * This tests 4 scenarios:
 *   1. misc src, dst address that does not match the SA triplet.
 *   2. wildcard dst ip in outbound SA only, with misc dst address.
 *   3. wildcard dst ip in both in/out SAs, with misc dst address.
 *   4. wildcard src ip in both in/out SAs, with misc src address.
 * */
/* Unwrap must scope the ESP payload to the declared IP total length, not
 * the frame length: trailing L2 bytes after the datagram must not shift
 * the ICV window. */
START_TEST(test_unwrap_trailing_frame_bytes_ignored)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint32_t wrapped_len;
    uint32_t padded_len;
    int ret;
    uint32_t i;

    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }

    esp_setup();
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    wrapped_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    /* Append trailing L2 bytes after the datagram and pass the padded
     * length, as a driver with FCS/DMA slack would. */
    memset(buf + wrapped_len, 0x5A, 12);
    padded_len = wrapped_len + 12;

    ret = esp_transport_unwrap(ip, &padded_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(ip->proto, WI_IPPROTO_UDP);
    ck_assert_mem_eq(ip->data, ref, sizeof(ref));
    /* The dispatched length must exclude the trailing bytes. */
    ck_assert_uint_eq(padded_len, (uint32_t)(ETH_HEADER_LEN + ee16(ip->len)));
}
END_TEST

START_TEST(test_unwrap_ip_filtering)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t        ref[64];
    uint32_t       frame_len;
    uint16_t       ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint8_t        restored_proto;
    int            ret;
    uint32_t       i;

    /* Fill reference payload with a known pattern. */
    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }

    esp_setup();

    /*
     * 0th Scenario:
     * do quick sanity check that wrap/unwrap works.
     * */
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_DST),
                                    4321, 1234, ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);
    /* wrap */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;
    /* unwrap */
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);
    restored_proto = ip->proto;
    ck_assert_uint_eq(restored_proto, WI_IPPROTO_UDP);
    /* The udp payload must match the original plaintext exactly. */
    ck_assert_mem_eq(ip->data + UDP_HEADER_LEN, ref, sizeof(ref));

    /*
     * 1st Scenario:
     * misc src, dst address that do not match the SA triplet
     * */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_MISC), atoip4(T_DST),
                                    4321, 1234, ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    /* wrap fails */
    ck_assert_int_eq(ret, 1);

    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_MISC),
                                    4321, 1234, ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    /* wrap fails */
    ck_assert_int_eq(ret, 1);

    /*
     * 2nd Scenario:
     * wildcard dst ip in outbound SA only, with misc dst address.
     * */
    wolfIP_esp_sa_del_all();
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), 0,
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    /* Build a plaintext IPv4/UDP packet to MISC address. */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_MISC),
                                    4321, 1234, ref, sizeof(ref));

    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    /* wrap succeeds because it can wildcard. */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;
    /* but unwrap does not have wildcard and fails to match triplet */
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);

    /*
     * 3rd Scenario:
     * wildcard dst ip in both in/out SAs, with misc dst address.
     * */
    wolfIP_esp_sa_del_all();
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), 0,
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), 0,
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* Build a plaintext IPv4/UDP packet to MISC. */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_MISC),
                                    4321, 1234, ref, sizeof(ref));

    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    /* now wrap and unwrap succeeds because dst can wildcard match */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    /*
     * 4th Scenario:
     * wildcard src ip in both in/out SAs, with misc src address.
     * */
    wolfIP_esp_sa_del_all();
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     0, atoip4(T_DST),
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     0, atoip4(T_DST),
                                     k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* Build a plaintext IPv4/UDP packet from MISC. */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_MISC),atoip4(T_DST),
                                    4321, 1234, ref, sizeof(ref));

    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    /* now wrap and unwrap succeeds because src can wildcard match */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);
}
END_TEST

/*
 * full enc/dec round-trips
 * */
/* Internal helper shared by all CBC+HMAC round-trip cases. */
static void do_roundtrip_cbc_hmac(uint8_t *enc_key, uint8_t enc_key_len,
                                  esp_auth_t auth,
                                  uint8_t *auth_key, uint8_t auth_key_len,
                                  uint8_t icv_len)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint8_t restored_proto;
    int ret;
    uint32_t i;

    /* Fill reference payload with a known pattern. */
    for (i = 0U; i < sizeof(ref); i++) {
        ref[i] = (uint8_t)(i & 0xFFU);
    }

    esp_setup();

    /* Outbound SA: encrypts packets sent to T_DST.
     * esp_transport_wrap looks up by ip->dst == ee32(out_sa.dst). */
    ret = wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     enc_key, enc_key_len,
                                     auth, auth_key, auth_key_len,
                                     icv_len);
    ck_assert_int_eq(ret, 0);

    /* Inbound SA: decrypts packets carrying spi_rt. */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     enc_key, enc_key_len,
                                     auth, auth_key, auth_key_len,
                                     icv_len);
    ck_assert_int_eq(ret, 0);

    /* Build a plaintext IPv4/UDP packet. */
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    /* --- Wrap --- */
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len   = (uint32_t)ip_len + ETH_HEADER_LEN;

    /* --- Unwrap --- */
    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    /* The inner protocol must be restored. */
    restored_proto = ip->proto;
    ck_assert_uint_eq(restored_proto, WI_IPPROTO_UDP);

    /* The payload must match the original plaintext exactly. */
    ck_assert_mem_eq(ip->data, ref, sizeof(ref));
}

START_TEST(test_roundtrip_aes128_cbc_sha256_128)
{
    do_roundtrip_cbc_hmac(k_aes128, sizeof(k_aes128),
                          ESP_AUTH_SHA256_RFC4868,
                          k_auth16, sizeof(k_auth16),
                          ESP_ICVLEN_HMAC_128);
}
END_TEST

START_TEST(test_roundtrip_aes128_cbc_sha256_96)
{
    do_roundtrip_cbc_hmac(k_aes128, sizeof(k_aes128),
                          ESP_AUTH_SHA256_RFC4868,
                          k_auth16, sizeof(k_auth16),
                          ESP_ICVLEN_HMAC_96);
}
END_TEST

START_TEST(test_roundtrip_aes128_cbc_sha1)
{
    do_roundtrip_cbc_hmac(k_aes128, sizeof(k_aes128),
                          ESP_AUTH_SHA1_RFC2404,
                          k_auth16, sizeof(k_auth16),
                          ESP_ICVLEN_HMAC_96);
}
END_TEST

#ifndef HAVE_FIPS
START_TEST(test_roundtrip_aes128_cbc_md5)
{
    do_roundtrip_cbc_hmac(k_aes128, sizeof(k_aes128),
                          ESP_AUTH_MD5_RFC2403,
                          k_auth16, sizeof(k_auth16),
                          ESP_ICVLEN_HMAC_96);
}
END_TEST
#endif

START_TEST(test_roundtrip_aes256_cbc_sha256_128)
{
    do_roundtrip_cbc_hmac(k_aes256, sizeof(k_aes256),
                          ESP_AUTH_SHA256_RFC4868,
                          k_auth16, sizeof(k_auth16),
                          ESP_ICVLEN_HMAC_128);
}
END_TEST

#ifndef NO_DES3
/* 3DES-CBC + HMAC-SHA256 round-trip. */
START_TEST(test_roundtrip_des3_sha256)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    /* 3DES key is always 24 bytes. */
    static uint8_t k_des3[24] = {
        0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
        0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
        0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE
    };
    uint32_t frame_len, i;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    ret = wolfIP_esp_sa_new_des3_hmac(0, (uint8_t *)spi_rt,
                                      atoip4(T_SRC), atoip4(T_DST),
                                      (uint8_t *)k_des3,
                                      ESP_AUTH_SHA256_RFC4868,
                                      (uint8_t *)k_auth16, sizeof(k_auth16),
                                      ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_des3_hmac(1, (uint8_t *)spi_rt,
                                      atoip4(T_SRC), atoip4(T_DST),
                                      (uint8_t *)k_des3,
                                      ESP_AUTH_SHA256_RFC4868,
                                      (uint8_t *)k_auth16, sizeof(k_auth16),
                                      ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    ck_assert_uint_eq(ip->proto, WI_IPPROTO_UDP);
    ck_assert_mem_eq(ip->data, ref, sizeof(ref));
}
END_TEST
#endif /* !NO_DES3 */

#if defined(WOLFSSL_AESGCM_STREAM)
/* AES-GCM (RFC 4106) round-trip. */
START_TEST(test_roundtrip_aes_gcm_rfc4106)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len, i;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    /* Both SAs share the same key+salt so GCM enc/dec succeeds. */
    ret = wolfIP_esp_sa_new_gcm(0, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4106,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4106,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    ck_assert_uint_eq(ip->proto, WI_IPPROTO_UDP);
    ck_assert_mem_eq(ip->data, ref, sizeof(ref));
}
END_TEST
#endif /* WOLFSSL_AESGCM_STREAM */

/* AES-GMAC (RFC 4543) round-trip: auth-only, no encryption. */
START_TEST(test_roundtrip_aes_gmac_rfc4543)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len, i;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    ret = wolfIP_esp_sa_new_gcm(0, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, 0);

    /* GMAC is auth-only: payload must be byte-for-byte identical. */
    ck_assert_uint_eq(ip->proto, WI_IPPROTO_UDP);
    ck_assert_mem_eq(ip->data, ref, sizeof(ref));
}
END_TEST

/*
 * icv tamper detection
 *
 * after a successful wrap, flip a byte in the ICV; the subsequent unwrap
 * must fail.
 * */
/* helper: wrap a packet with CBC+SHA256-128, flip the last ICV byte. */
static void do_icv_tamper(void)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len, esp_len, i;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                               atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                               atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    /* esp_len = ip_len - IP_HEADER_LEN.  The ICV occupies the last
     * ESP_ICVLEN_HMAC_128 (16) bytes of ip->data[0..esp_len-1]. */
    esp_len = ip_len - IP_HEADER_LEN;
    ip->data[esp_len - 1U] ^= 0xFFU; /* corrupt last ICV byte */

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1); /* must be rejected */
}

START_TEST(test_icv_tamper_cbc_sha256)
{
    do_icv_tamper();
}
END_TEST

/* Tampering with a ciphertext byte (not the ICV) must also be caught by
 * the HMAC check: the MAC covers the encrypted payload. */
START_TEST(test_ciphertext_tamper_cbc_sha256)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[64];
    uint32_t frame_len, i;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    /* Byte offset into ip->data[] where ciphertext starts:
     * SPI(4) + SEQ(4) + IV(16) = 24.  Any index >= 24 and before the
     * ICV is encrypted payload. */
    uint32_t ct_offset = ESP_SPI_LEN + ESP_SEQ_LEN + ESP_CBC_RFC3602_IV_LEN;
    int ret;

    for (i = 0U; i < sizeof(ref); i++) ref[i] = (uint8_t)(i & 0xFFU);

    esp_setup();

    wolfIP_esp_sa_new_cbc_hmac(0, (uint8_t *)spi_rt,
                               atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);
    wolfIP_esp_sa_new_cbc_hmac(1, (uint8_t *)spi_rt,
                               atoip4(T_SRC), atoip4(T_DST),
                               (uint8_t *)k_aes128, sizeof(k_aes128),
                               ESP_AUTH_SHA256_RFC4868,
                               (uint8_t *)k_auth16, sizeof(k_auth16),
                               ESP_ICVLEN_HMAC_128);

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    ip->data[ct_offset] ^= 0x01U; /* single bit flip in ciphertext */

    ret = esp_transport_unwrap(ip, &frame_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/*
 * no matching outbound SA (esp_transport_wrap returns 1)
 *
 * When no outbound SA matches ip->dst, wrap must return 1 (caller should
 * send plaintext). */
START_TEST(test_wrap_no_matching_sa)
{
    static uint8_t buf[LINK_MTU + 256];
    uint8_t ref[32];
    uint32_t frame_len;
    uint16_t ip_len;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    int ret;

    memset(ref, 0xABU, sizeof(ref));
    esp_setup(); /* no SAs configured */

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                ref, sizeof(ref));
    ip_len    = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    /* 1 = "no policy found, send plaintext" */
    ck_assert_int_eq(ret, 1);
}
END_TEST

START_TEST(test_wrap_rejects_ip_len_below_header)
{
    static uint8_t buf[70000];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint16_t ip_len = (uint16_t)(IP_HEADER_LEN - 1U);
    int ret;

    memset(buf, 0, sizeof(buf));
    esp_setup();

    ret = wolfIP_esp_sa_new_hmac(0, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16, sizeof(k_auth16),
                                 ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    ip->dst = ee32(atoip4(T_DST));
    ip->src = ee32(atoip4(T_SRC));
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(ip_len);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/*
 * esp_transport_wrap must honour the actual IHL for packets carrying IP
 * options (IHL > 5), e.g. the Router-Alert option emitted by
 * igmp_send_report (ver_ihl = 0x46). rfc4303 sec 3.1.1 inserts the ESP
 * header after the IP header AND its options, so option bytes must stay in
 * the clear in front of the ESP header and must not be counted as payload.
 *
 * Regression for the IP_HEADER_LEN=20 constant: with the bug the SPI is
 * written over the option bytes at ip->data[0] and the 4 option bytes are
 * dragged into the (over-counted) ESP payload.
 */
START_TEST(test_wrap_preserves_ip_options)
{
    static uint8_t buf[LINK_MTU + 256];
    /* IPv4 Router-Alert option (type 0x94, len 4). */
    static const uint8_t opt[4] = { 0x94, 0x04, 0x00, 0x00 };
    uint8_t ref[32];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint16_t ip_len;
    uint16_t orig_ip_len;
    uint32_t i;
    int ret;

    for (i = 0U; i < sizeof(ref); i++)
        ref[i] = (uint8_t)(0x40U + (i & 0x3FU));

    esp_setup();

    /* HMAC-only outbound SA so the wrapped layout stays in cleartext and is
     * inspectable (iv_len == 0, no encryption). */
    ret = wolfIP_esp_sa_new_hmac(0, (uint8_t *)spi_rt,
                                 atoip4(T_SRC), atoip4(T_DST),
                                 ESP_AUTH_SHA256_RFC4868, k_auth16,
                                 sizeof(k_auth16), ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* Build an IHL=6 packet by hand: 20-byte header + 4 option bytes. */
    memset(buf, 0, sizeof(buf));
    ip->eth.type = ee16(0x0800U);
    ip->ver_ihl  = 0x46U; /* IPv4, 24-byte header */
    ip->tos      = 0U;
    orig_ip_len  = (uint16_t)(IP_HEADER_LEN + sizeof(opt) + sizeof(ref));
    ip->len      = ee16(orig_ip_len);
    ip->ttl      = 64U;
    ip->proto    = WI_IPPROTO_UDP;
    ip->src      = ee32(atoip4(T_SRC));
    ip->dst      = ee32(atoip4(T_DST));
    memcpy(ip->data, opt, sizeof(opt));
    memcpy(ip->data + sizeof(opt), ref, sizeof(ref));
    ip->csum = 0U;
    iphdr_set_checksum(ip);

    ip_len = orig_ip_len;
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);

    /* IHL must be unchanged: the IP header (incl. options) is preserved. */
    ck_assert_uint_eq(ip->ver_ihl, 0x46U);

    /* Option bytes must remain in the clear, in front of the ESP header. */
    ck_assert_mem_eq(ip->data, opt, sizeof(opt));

    /* The ESP SPI must follow the options, not overwrite them. */
    ck_assert_mem_eq(ip->data + sizeof(opt), spi_rt, ESP_SPI_LEN);

    /* ip->len / *ip_len must be measured from the real header length. */
    ck_assert_uint_eq((uint16_t)(ip_len - (IP_HEADER_LEN + sizeof(opt))),
                      (uint16_t)(ee16(ip->len) - (IP_HEADER_LEN + sizeof(opt))));
    ck_assert_uint_eq(ee16(ip->len), ip_len);
}
END_TEST

START_TEST(test_ip_recv_esp_transport_delivers_udp_payload)
{
    static uint8_t buf[LINK_MTU + 256];
    struct wolfIP s;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[] = { 'e', 's', 'p', '!' };
    uint8_t rxbuf[sizeof(payload)] = {0};
    uint32_t frame_len;
    uint16_t ip_len;
    int udp_sd;
    int ret;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    wolfIP_ipconfig_set(&s, atoip4(T_DST), 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(atoip4(T_DST));
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    frame_len = build_udp_ip_packet(buf, sizeof(buf), atoip4(T_SRC), atoip4(T_DST),
                                    4321, 1234, payload, sizeof(payload));
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    ip_recv(&s, 0, ip, frame_len);

    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, payload, sizeof(payload));
}
END_TEST

START_TEST(test_ip_recv_esp_transport_unwrap_failure_drops_packet)
{
    static uint8_t buf[LINK_MTU + 256];
    struct wolfIP s;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[] = { 'b', 'a', 'd', '!' };
    uint8_t rxbuf[sizeof(payload)] = {0};
    uint32_t frame_len;
    uint16_t ip_len;
    uint32_t esp_len;
    int udp_sd;
    int ret;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    wolfIP_ipconfig_set(&s, atoip4(T_DST), 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(atoip4(T_DST));
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    frame_len = build_udp_ip_packet(buf, sizeof(buf), atoip4(T_SRC), atoip4(T_DST),
                                    4321, 1234, payload, sizeof(payload));
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    esp_len = frame_len - ETH_HEADER_LEN - IP_HEADER_LEN;
    ip->data[esp_len - 1U] ^= 0xFFU;

    ip_recv(&s, 0, ip, frame_len);

    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

/* F-5784: an ESP packet whose outer IPv4 header carries options (IHL>5) must
 * still be unwrapped and delivered. ip_recv used to dispatch ESP before the
 * IP option-strip, so esp_transport_unwrap read the SPI from the option bytes,
 * the SA lookup failed, and every IHL>5 ESP packet was silently dropped. */
START_TEST(test_ip_recv_esp_transport_with_ip_options_delivers_payload)
{
    static uint8_t buf[LINK_MTU + 256];
    struct wolfIP s;
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[] = { 'o', 'p', 't', '!' };
    uint8_t rxbuf[sizeof(payload)] = {0};
    uint32_t frame_len;
    uint16_t ip_len;
    uint32_t esp_payload_len;
    uint8_t *opt;
    int udp_sd;
    int ret;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    wolfIP_ipconfig_set(&s, atoip4(T_DST), 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(atoip4(T_DST));
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    frame_len = build_udp_ip_packet(buf, sizeof(buf), atoip4(T_SRC), atoip4(T_DST),
                                    4321, 1234, payload, sizeof(payload));
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);

    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    frame_len = (uint32_t)ip_len + ETH_HEADER_LEN;

    /* Splice a 4-byte Router-Alert option into the outer IP header so it
     * becomes IHL=6, shifting the ESP header off its default offset. */
    esp_payload_len = frame_len - (ETH_HEADER_LEN + IP_HEADER_LEN);
    opt = buf + ETH_HEADER_LEN + IP_HEADER_LEN;
    memmove(opt + 4U, opt, esp_payload_len);
    opt[0] = 0x94U; opt[1] = 0x04U; opt[2] = 0x00U; opt[3] = 0x00U;
    ip->ver_ihl = 0x46U;
    ip->len = ee16((uint16_t)(ee16(ip->len) + 4U));
    ip->csum = 0;
    iphdr_set_checksum(ip);
    frame_len += 4U;

    ip_recv(&s, 0, ip, frame_len);

    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, payload, sizeof(payload));
}
END_TEST

/* Mock send that captures the last frame sent.
 * Used by tests that exercise the full TX path (tcp_send_empty_immediate). */
static uint8_t esp_test_last_frame[LINK_MTU];
static uint32_t esp_test_last_frame_size;

static int esp_test_mock_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev;
    memcpy(esp_test_last_frame, frame, len);
    esp_test_last_frame_size = len;
    return 0;
}

/* Seed an ARP neighbor entry so tcp_send_empty_immediate can resolve
 * the destination MAC without a pending ARP exchange. */
static void esp_test_seed_arp(struct wolfIP *s, unsigned int if_idx, ip4 ip)
{
    static const uint8_t fake_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    s->arp.neighbors[0].ip = ip;
    s->arp.neighbors[0].if_idx = (uint8_t)if_idx;
    s->arp.neighbors[0].ts = s->last_tick;
    memcpy(s->arp.neighbors[0].mac, fake_mac, 6);
}

/* Wraps a UDP packet of ip_len bytes from T_SRC to T_DST, returns its length
 * after esp_transport_wrap(). */
static uint32_t esp_test_wrapped_len(uint32_t ip_len)
{
    static uint8_t buf[LINK_MTU + 256];
    static uint8_t payload[LINK_MTU];
    uint32_t frame_len;
    uint16_t len;

    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP, payload,
                                (uint16_t)(ip_len - IP_HEADER_LEN));
    len = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ck_assert_int_eq(esp_transport_wrap((struct wolfIP_ip_packet *)buf, &len),
                     0);
    return len;
}

/* esp_ip_mtu() is the largest packet that fits once wrapped, with a CBC SA
 * (block padding) and a GMAC SA (4-byte alignment). */
START_TEST(test_esp_ip_mtu_largest_wrapped_fit)
{
    uint32_t mtu;

    esp_setup();
    esp_add_cbc_test_sas();
    mtu = esp_ip_mtu(atoip4(T_SRC), atoip4(T_DST), IP_MTU_MAX);
    ck_assert_uint_le(esp_test_wrapped_len(mtu), IP_MTU_MAX);
    ck_assert_uint_gt(esp_test_wrapped_len(mtu + 1), IP_MTU_MAX);

    esp_setup();
    ck_assert_int_eq(wolfIP_esp_sa_new_gcm(0, (uint8_t *)spi_rt,
                     atoip4(T_SRC), atoip4(T_DST), ESP_ENC_GCM_RFC4543,
                     (uint8_t *)k_aes256_gcm, sizeof(k_aes256_gcm)), 0);
    mtu = esp_ip_mtu(atoip4(T_SRC), atoip4(T_DST), IP_MTU_MAX);
    ck_assert_uint_le(esp_test_wrapped_len(mtu), IP_MTU_MAX);
    ck_assert_uint_gt(esp_test_wrapped_len(mtu + 1), IP_MTU_MAX);
}
END_TEST

/* An SA to T_DST caps the TCP MSS and UDP and ICMP sendto at the ESP-aware IP
 * MTU, one byte more fails; a non-ethernet link keeps its full IP MTU. */
START_TEST(test_socket_mtu_reserves_esp_overhead)
{
    static uint8_t payload[LINK_MTU];
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint32_t ip_mtu;
    uint32_t max_udp;
    int udp_sd;
    int icmp_sd;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    wolfIP_ipconfig_set(&s, atoip4(T_SRC), 0xFFFFFF00U, 0);
    wolfIP_ll_at(&s, 0)->send = esp_test_mock_send;
    ip_mtu = esp_ip_mtu(atoip4(T_SRC), atoip4(T_DST), wolfIP_ip_mtu(&s, 0));
    ck_assert_uint_lt(ip_mtu, wolfIP_ip_mtu(&s, 0));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->S = &s;
    ts->proto = WI_IPPROTO_TCP;
    ts->local_ip = atoip4(T_SRC);
    ts->remote_ip = atoip4(T_DST);
    ck_assert_uint_eq(wolfIP_socket_tcp_mss(ts),
                      ip_mtu - IP_HEADER_LEN - TCP_HEADER_LEN);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
                                WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(atoip4(T_DST));
    max_udp = ip_mtu - IP_HEADER_LEN - UDP_HEADER_LEN;
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, max_udp + 1, 0,
                     (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -1);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, max_udp, 0,
                     (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
                     (int)max_udp);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
                                 WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    payload[0] = ICMP_ECHO_REQUEST;
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload,
                     ip_mtu - IP_HEADER_LEN + 1, 0,
                     (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
                     -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload,
                     ip_mtu - IP_HEADER_LEN, 0,
                     (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
                     (int)(ip_mtu - IP_HEADER_LEN));

    wolfIP_ll_at(&s, 0)->non_ethernet = 1;
    ck_assert_uint_eq(wolfIP_ip_mtu_to(&s, 0, atoip4(T_SRC), atoip4(T_DST)),
                      wolfIP_ip_mtu(&s, 0));
}
END_TEST

/* Regression: tcp_send_empty_immediate must ESP-wrap outbound frames when
 * an outbound SA exists.  Without the fix the fallback path calls
 * wolfIP_ll_send_frame directly, leaking plaintext TCP ACKs. */
START_TEST(test_tcp_ack_esp_wrapped_when_txfifo_full)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;

    /* Stack + ESP init */
    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();

    /* Configure interface 0 with the SA's local address */
    wolfIP_ipconfig_set(&s, atoip4(T_SRC), 0xFFFFFF00U, 0);

    /* Wire up the mock link-layer device */
    ll = wolfIP_ll_at(&s, 0);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x55}, 6);
    ll->send = esp_test_mock_send;
    ll->poll = NULL;

    /* Seed ARP so the immediate-send path can resolve the peer MAC */
    esp_test_seed_arp(&s, 0, atoip4(T_DST));

    /* Set up an ESTABLISHED TCP socket whose addresses match the SA */
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->S = &s;
    ts->proto = WI_IPPROTO_TCP;
    ts->if_idx = 0;
    ts->local_ip = atoip4(T_SRC);
    ts->remote_ip = atoip4(T_DST);
    ts->src_port = 5000;
    ts->dst_port = 80;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.ack = 2000;
    ts->sock.tcp.snd_una = 1000;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Fill the TX FIFO until it cannot accept another segment, so that
     * tcp_send_empty() is forced into the tcp_send_empty_immediate() fallback */
    {
        uint8_t fill[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 4];
        struct wolfIP_tcp_seg *fill_seg = (struct wolfIP_tcp_seg *)fill;
        uint32_t fill_len = sizeof(fill);

        memset(fill, 0, sizeof(fill));
        fill_seg->ip.len = ee16((uint16_t)(IP_HEADER_LEN + TCP_HEADER_LEN + 4));
        fill_seg->hlen = TCP_HEADER_LEN << 2;
        fill_seg->flags = TCP_FLAG_ACK;
        fill_seg->seq = ee32(ts->sock.tcp.seq);
        fill_seg->ack = ee32(ts->sock.tcp.ack);
        fill_seg->src_port = ee16(ts->src_port);
        fill_seg->dst_port = ee16(ts->dst_port);

        while (fifo_push(&ts->sock.tcp.txbuf, fill_seg, fill_len) == 0)
            ;  /* keep pushing until FIFO is full */
    }

    /* Clear the capture buffer */
    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));

    /* Send a pure ACK, FIFO is full, so this must go through
     * tcp_send_empty_immediate(). */
    tcp_send_ack(ts);

    /* A frame must have been sent */
    ck_assert_uint_gt(esp_test_last_frame_size, 0);

    /* The IP protocol in the sent frame must be ESP (50 / 0x32),
     * NOT plaintext TCP (6). */
    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
}
END_TEST

/* Regression: tcp_send_zero_wnd_probe must ESP-wrap outbound frames when
 * an outbound SA exists.  Without the fix the probe (which carries 1 byte
 * of application payload) is sent in plaintext via wolfIP_ll_send_frame. */
START_TEST(test_tcp_zero_wnd_probe_esp_wrapped)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    wolfIP_ipconfig_set(&s, atoip4(T_SRC), 0xFFFFFF00U, 0);

    ll = wolfIP_ll_at(&s, 0);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x55}, 6);
    ll->send = esp_test_mock_send;
    ll->poll = NULL;

    esp_test_seed_arp(&s, 0, atoip4(T_DST));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->S = &s;
    ts->proto = WI_IPPROTO_TCP;
    ts->if_idx = 0;
    ts->local_ip = atoip4(T_SRC);
    ts->remote_ip = atoip4(T_DST);
    ts->src_port = 5000;
    ts->dst_port = 80;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.ack = 2000;
    ts->sock.tcp.snd_una = 1000;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Enqueue one segment with 4 bytes of payload so the probe has
     * data to pick from. */
    {
        uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 4];
        struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
        uint32_t frame_len = sizeof(buf);

        memset(buf, 0, sizeof(buf));
        seg->ip.len = ee16((uint16_t)(IP_HEADER_LEN + TCP_HEADER_LEN + 4));
        seg->hlen = TCP_HEADER_LEN << 2;
        seg->flags = TCP_FLAG_ACK;
        seg->seq = ee32(ts->sock.tcp.seq);
        seg->ack = ee32(ts->sock.tcp.ack);
        seg->src_port = ee16(ts->src_port);
        seg->dst_port = ee16(ts->dst_port);
        /* Application payload byte that must NOT appear in plaintext */
        seg->data[0] = 0x42;
        ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, seg, frame_len), 0);
    }

    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));

    /* Call the zero-window probe directly */
    tcp_send_zero_wnd_probe(ts);

    ck_assert_uint_gt(esp_test_last_frame_size, 0);

    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
}
END_TEST

/* Regression: tcp_send_reset_reply must ESP-wrap RST segments when the
 * destination has a matching outbound ESP SA.  Without the fix the RST is
 * sent in plaintext via wolfIP_ll_send_frame. */
START_TEST(test_tcp_reset_reply_esp_wrapped)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;
    struct wolfIP_tcp_seg in_seg;
    union transport_pseudo_header ph;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();
    /* Our IP is T_SRC so the RST reply (T_SRC->T_DST) matches the
     * outbound SA direction. */
    wolfIP_ipconfig_set(&s, atoip4(T_SRC), 0xFFFFFF00U, 0);

    ll = wolfIP_ll_at(&s, 0);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x55}, 6);
    ll->send = esp_test_mock_send;
    ll->poll = NULL;

    /* Build an inbound SYN from T_DST destined to T_SRC (our IP) on
     * a port with no listener -- this will trigger a RST reply back
     * toward T_DST, which has a matching outbound ESP SA. */
    memset(&in_seg, 0, sizeof(in_seg));
    memcpy(in_seg.ip.eth.dst, ll->mac, 6);
    memcpy(in_seg.ip.eth.src, (uint8_t[]){0xAA,0xBB,0xCC,0xDD,0xEE,0xFF}, 6);
    in_seg.ip.eth.type = ee16(0x0800);
    in_seg.ip.ver_ihl = 0x45;
    in_seg.ip.ttl = 64;
    in_seg.ip.proto = WI_IPPROTO_TCP;
    in_seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    in_seg.ip.src = ee32(atoip4(T_DST));
    in_seg.ip.dst = ee32(atoip4(T_SRC));
    in_seg.ip.csum = 0;
    iphdr_set_checksum(&in_seg.ip);

    in_seg.src_port = ee16(40000);
    in_seg.dst_port = ee16(9999);  /* no listener */
    in_seg.seq = ee32(1);
    in_seg.hlen = TCP_HEADER_LEN << 2;
    in_seg.flags = TCP_FLAG_SYN;
    in_seg.win = ee16(65535);
    memset(&ph, 0, sizeof(ph));
    ph.ph.src = in_seg.ip.src;
    ph.ph.dst = in_seg.ip.dst;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(TCP_HEADER_LEN);
    in_seg.csum = ee16(transport_checksum(&ph, &in_seg.src_port));

    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));

    tcp_send_reset_reply(&s, 0, &in_seg);

    ck_assert_uint_gt(esp_test_last_frame_size, 0);

    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
}
END_TEST

/* Regression: wolfIP_forward_packet must ESP-wrap forwarded IP packets when
 * the outbound interface has an ESP SA configured.  Without the fix the
 * forwarding path calls wolfIP_ll_send_frame directly, sending full forwarded
 * payload in plaintext. */
START_TEST(test_forward_packet_esp_wrapped)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    uint8_t payload[] = { 'f', 'w', 'd', '!' };
    uint8_t buf[LINK_MTU];
    uint32_t frame_len;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();

    /* Interface 0: ingress (source side) */
    wolfIP_ipconfig_set(&s, atoip4("192.168.0.1"), 0xFFFFFF00U, 0);

    /* Interface 1: egress -- its IP matches the SA's source address so
     * esp_send will find the outbound SA. */
    ll = wolfIP_ll_at(&s, 1);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x66}, 6);
    ll->send = esp_test_mock_send;
    ll->poll = NULL;
    wolfIP_ipconfig_set_ex(&s, 1, atoip4(T_SRC), 0xFFFFFF00U, 0);

    /* Build a UDP packet from T_SRC -> T_DST that will be "forwarded" */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_DST),
                                    1234, 5678, payload, sizeof(payload));

    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));

    /* Forward the packet out interface 1 */
    wolfIP_forward_packet(&s, 1, (struct wolfIP_ip_packet *)buf, frame_len,
                          peer_mac, 0);

    ck_assert_uint_gt(esp_test_last_frame_size, 0);

    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
}
END_TEST

/* Same contract as the echo-reply path: a forwarded datagram is
 * encapsulated at its declared IP length; trailing L2 bytes beyond the
 * datagram must not become ESP payload. */
START_TEST(test_forward_packet_esp_wraps_ip_length_not_frame_length)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    uint8_t payload[] = { 'f', 'w', 'd', '!' };
    uint8_t buf[LINK_MTU + 64];
    uint32_t frame_len;

    wolfIP_init(&s);
    esp_setup();
    esp_add_cbc_test_sas();

    wolfIP_ipconfig_set(&s, atoip4("192.168.0.1"), 0xFFFFFF00U, 0);
    ll = wolfIP_ll_at(&s, 1);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x66}, 6);
    ll->send = esp_test_mock_send;
    ll->poll = NULL;
    wolfIP_ipconfig_set_ex(&s, 1, atoip4(T_SRC), 0xFFFFFF00U, 0);

    /* UDP packet: declared IP total = 20 + 8 + 4 = 32. Append 10
     * trailing L2 bytes and forward with the padded frame length. */
    frame_len = build_udp_ip_packet(buf, sizeof(buf),
                                    atoip4(T_SRC), atoip4(T_DST),
                                    1234, 5678, payload, sizeof(payload));
    memset(buf + frame_len, 0x5A, 10);
    frame_len += 10;

    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));
    wolfIP_forward_packet(&s, 1, (struct wolfIP_ip_packet *)buf, frame_len,
                          peer_mac, 0);

    ck_assert_uint_gt(esp_test_last_frame_size, 0);
    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
    /* Outer IP total = 32 (declared) + 4 (SPI) + 4 (SEQ) + 16 (IV) +
     * 2 (padding) + 1 (pad len) + 1 (next header) + 16 (ICV). */
    ck_assert_uint_eq(ee16(sent_ip->len), 76);
}
END_TEST

/* ESP state persistence callbacks: the application can restore and flush
 * the volatile per-SA sequence/replay state across restarts. */
static uint8_t state_test_spi[ESP_SPI_LEN] = {0xDE, 0xAD, 0xBE, 0xEF};
static uint8_t state_fresh_spi[ESP_SPI_LEN] = {0x11, 0x22, 0x33, 0x44};
static int     state_read_calls = 0;
static int     state_write_calls = 0;
static uint32_t state_last_oseq = 0;

static int state_test_read_cb(const uint8_t *spi, uint32_t *oseq,
                              uint32_t *hi_seq, uint64_t *bitmap)
{
    state_read_calls++;
    if (memcmp(spi, state_test_spi, ESP_SPI_LEN) == 0) {
        *oseq   = 42;
        *hi_seq = 43;
        *bitmap = 1;
    }
    return 0;
}

static int state_test_write_cb(const uint8_t *spi, uint32_t oseq,
                               uint32_t hi_seq, uint64_t bitmap)
{
    state_write_calls++;
    if (memcmp(spi, state_test_spi, ESP_SPI_LEN) == 0) {
        state_last_oseq = oseq;
    }
    (void)hi_seq;
    (void)bitmap;
    return 0;
}

static uint32_t
state_test_wire_seq(const struct wolfIP_ip_packet *ip)
{
    uint32_t seq = 0;
    memcpy(&seq, ip->data + ESP_SPI_LEN, sizeof(seq));
    return ee32(seq);
}

/* A read callback that fails (non-zero) must leave the SA fresh, even
 * when it scribbled the out parameters before failing (corrupt NVM or
 * version-mismatch path). */
static uint8_t state_fail_spi[ESP_SPI_LEN] = {0x99, 0x88, 0x77, 0x66};

static int state_fail_read_cb(const uint8_t *spi, uint32_t *oseq,
                              uint32_t *hi_seq, uint64_t *bitmap)
{
    if (memcmp(spi, state_fail_spi, ESP_SPI_LEN) == 0) {
        *oseq   = 0xDEADBEEFU;
        *hi_seq = 0;
        *bitmap = 0xFFFFFFFFU;
        return -1;
    }
    return 0;
}

START_TEST(test_esp_state_restore_failed_read_keeps_fresh_state)
{
    static uint8_t buf[LINK_MTU + 256];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint16_t ip_len;
    uint32_t frame_len;
    int ret;

    esp_setup();
    ret = wolfIP_esp_state_set_cbs(NULL, state_fail_read_cb);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(0, state_fail_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);

    /* The failed read must not have taken effect: outbound starts from
     * the fresh oseq 0, so the first wire seq is 1. */
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                (const uint8_t *)"abcd", 4);
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(state_test_wire_seq(ip), 1U);

    wolfIP_esp_sa_del_all();
    ret = wolfIP_esp_state_set_cbs(NULL, NULL);
    ck_assert_int_eq(ret, 0);
}
END_TEST

/* F-11440: the persistence callbacks must carry the full 64-bit replay
 * bitmap. The old uint32_t callback types truncated bits 32..63 on save
 * and reconstituted only the lower half on restore, so a duplicate in
 * the upper half of the window was accepted after a restore. */
static uint8_t  state_64bit_spi[ESP_SPI_LEN] = {0x55, 0x44, 0x33, 0x22};
static uint32_t state64_oseq   = 0;
static uint32_t state64_hi_seq = 0;
static uint64_t state64_bitmap = 0;

static int state64_read_cb(const uint8_t *spi, uint32_t *oseq,
                           uint32_t *hi_seq, uint64_t *bitmap)
{
    if (memcmp(spi, state_64bit_spi, ESP_SPI_LEN) == 0) {
        *oseq   = state64_oseq;
        *hi_seq = state64_hi_seq;
        *bitmap = state64_bitmap;
        return 0;
    }
    return -1; /* unknown SPI: start fresh */
}

static int state64_write_cb(const uint8_t *spi, uint32_t oseq,
                            uint32_t hi_seq, uint64_t bitmap)
{
    if (memcmp(spi, state_64bit_spi, ESP_SPI_LEN) == 0) {
        state64_oseq   = oseq;
        state64_hi_seq = hi_seq;
        state64_bitmap = bitmap;
    }
    return 0;
}

START_TEST(test_esp_state_persistence_keeps_64bit_bitmap)
{
    int ret;
    wolfIP_esp_sa *esp_sa;

    esp_setup();
    state64_oseq = 0;
    state64_hi_seq = 0;
    state64_bitmap = 0;

    ret = wolfIP_esp_state_set_cbs(state64_write_cb, state64_read_cb);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_cbc_hmac(1, state_64bit_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(1, state_64bit_spi);
    ck_assert_ptr_nonnull(esp_sa);

    /* A window with a set bit in the upper half of the bitmap:
     * hi_seq 100, seq 60 already accepted (bit 100-60 = 40). */
    esp_sa->replay.oseq   = 7;
    esp_sa->replay.hi_seq = 100;
    esp_sa->replay.bitmap = (1ULL << 40) | 1ULL;

    /* SA deletion is a save event: the write callback must receive the
     * full 64-bit bitmap. */
    wolfIP_esp_sa_del(1, state_64bit_spi);
    ck_assert_uint_eq(state64_bitmap, (1ULL << 40) | 1ULL);
    ck_assert_uint_eq(state64_hi_seq, 100U);
    ck_assert_uint_eq(state64_oseq, 7U);

    /* Recreating the SA must restore the full window, upper half
     * included. */
    ret = wolfIP_esp_sa_new_cbc_hmac(1, state_64bit_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    esp_sa = esp_sa_get(1, state_64bit_spi);
    ck_assert_ptr_nonnull(esp_sa);
    ck_assert_uint_eq(esp_sa->replay.bitmap, (1ULL << 40) | 1ULL);
    ck_assert_uint_eq(esp_sa->replay.hi_seq, 100U);
    ck_assert_uint_eq(esp_sa->replay.oseq, 7U);

    /* The restored window must actually reject the upper-half duplicate
     * (seq 60) and still accept new sequences. */
    ck_assert_int_ne(esp_replay_check(&esp_sa->replay, 60U), 0);
    ck_assert_int_eq(esp_replay_check(&esp_sa->replay, 101U), 0);

    wolfIP_esp_sa_del_all();
    wolfIP_esp_state_set_cbs(NULL, NULL);
}
END_TEST

/* F-11436: the GCM constructor is the only SA constructor with a
 * fallible step (pre-iv RNG) after the slot is filled. Its restore must
 * run on the success path only; on the RNG failure path the SA is wiped
 * and -1 returned, without querying the read callback with the wiped
 * zero SPI. This test pins the success path: a GCM SA recreated with a
 * known SPI picks up its persisted window. */
static uint8_t  state_gcm_spi[ESP_SPI_LEN] = {0x11, 0x22, 0x33, 0x44};
static uint32_t state_gcm_oseq   = 0;
static uint32_t state_gcm_hi_seq = 0;
static uint64_t state_gcm_bitmap = 0;
static int      state_gcm_read_calls = 0;

static int state_gcm_read_cb(const uint8_t *spi, uint32_t *oseq,
                             uint32_t *hi_seq, uint64_t *bitmap)
{
    state_gcm_read_calls++;
    if (memcmp(spi, state_gcm_spi, ESP_SPI_LEN) == 0) {
        *oseq   = state_gcm_oseq;
        *hi_seq = state_gcm_hi_seq;
        *bitmap = state_gcm_bitmap;
        return 0;
    }
    return -1; /* unknown SPI: start fresh */
}

static int state_gcm_write_cb(const uint8_t *spi, uint32_t oseq,
                              uint32_t hi_seq, uint64_t bitmap)
{
    if (memcmp(spi, state_gcm_spi, ESP_SPI_LEN) == 0) {
        state_gcm_oseq   = oseq;
        state_gcm_hi_seq = hi_seq;
        state_gcm_bitmap = bitmap;
    }
    return 0;
}

START_TEST(test_esp_state_restore_gcm)
{
    int ret;
    wolfIP_esp_sa *esp_sa;

    esp_setup();
    state_gcm_oseq   = 5;
    state_gcm_hi_seq = 40;
    state_gcm_bitmap = (1ULL << 10) | 1ULL;
    state_gcm_read_calls = 0;

    ret = wolfIP_esp_state_set_cbs(state_gcm_write_cb, state_gcm_read_cb);
    ck_assert_int_eq(ret, 0);

    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)state_gcm_spi,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4543,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(state_gcm_read_calls, 1);
    esp_sa = esp_sa_get(1, (uint8_t *)state_gcm_spi);
    ck_assert_ptr_nonnull(esp_sa);
    ck_assert_uint_eq(esp_sa->replay.oseq, 5U);
    ck_assert_uint_eq(esp_sa->replay.hi_seq, 40U);
    ck_assert_uint_eq(esp_sa->replay.bitmap, (1ULL << 10) | 1ULL);

    /* The restored window rejects the duplicate (seq 30, bit 10) and
     * accepts a new sequence (41). */
    ck_assert_int_ne(esp_replay_check(&esp_sa->replay, 30U), 0);
    ck_assert_int_eq(esp_replay_check(&esp_sa->replay, 41U), 0);

    wolfIP_esp_sa_del_all();
    ret = wolfIP_esp_state_set_cbs(NULL, NULL);
    ck_assert_int_eq(ret, 0);
}
END_TEST

START_TEST(test_esp_state_persistence_callbacks)
{
    static uint8_t buf[LINK_MTU + 256];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint16_t ip_len;
    uint32_t frame_len;
    int ret;

    esp_setup();
    state_read_calls = 0;
    state_write_calls = 0;
    state_last_oseq = 0;

    ret = wolfIP_esp_state_set_cbs(state_test_write_cb, state_test_read_cb);
    ck_assert_int_eq(ret, 0);

    /* Creating an SA with a known SPI must invoke the read callback and
     * restore the persisted outbound sequence. */
    ret = wolfIP_esp_sa_new_cbc_hmac(0, state_test_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(state_read_calls, 1);

    /* The next outbound packet must carry restored oseq + 1, and the
     * write callback must see the advanced sequence. */
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                (const uint8_t *)"abcd", 4);
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(state_test_wire_seq(ip), 43U);
    ck_assert_uint_eq(state_last_oseq, 43U);
    ck_assert_int_eq(state_write_calls, 1);

    /* Deleting the SA must flush the final state once more. */
    wolfIP_esp_sa_del(0, state_test_spi);
    ck_assert_uint_eq(state_last_oseq, 43U);
    ck_assert_int_eq(state_write_calls, 2);

    /* An SA with an unknown SPI starts fresh (oseq 0 -> first seq 1). */
    ret = wolfIP_esp_sa_new_cbc_hmac(0, state_fresh_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(state_read_calls, 2);
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                (const uint8_t *)"wxyz", 4);
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(state_test_wire_seq(ip), 1U);

    /* sa_del_all flushes every live SA before wiping. */
    wolfIP_esp_sa_del_all();
    ck_assert_int_eq(state_write_calls, 4);

    /* No callbacks registered: creation and wrap still work. */
    ret = wolfIP_esp_state_set_cbs(NULL, NULL);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_cbc_hmac(0, state_test_spi,
                                     atoip4(T_SRC), atoip4(T_DST),
                                     (uint8_t *)k_aes128, sizeof(k_aes128),
                                     ESP_AUTH_SHA256_RFC4868,
                                     (uint8_t *)k_auth16, sizeof(k_auth16),
                                     ESP_ICVLEN_HMAC_128);
    ck_assert_int_eq(ret, 0);
    frame_len = build_ip_packet(buf, sizeof(buf), WI_IPPROTO_UDP,
                                (const uint8_t *)"qrst", 4);
    ip_len = (uint16_t)(frame_len - ETH_HEADER_LEN);
    ret = esp_transport_wrap(ip, &ip_len);
    ck_assert_int_eq(ret, 0);
}
END_TEST

#if defined(WOLFSSL_AESGCM_STREAM)
/* The echo reply must be encapsulated at its declared IP length, not the
 * received frame length: trailing L2 bytes are not part of the datagram. */
START_TEST(test_icmp_echo_reply_esp_wraps_ip_length_not_frame_length)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet *sent_ip;
    struct wolfIP_ip_packet *ip;
    struct wolfIP_icmp_packet *icmp;
    uint8_t buf[LINK_MTU];
    uint32_t frame_len;
    int ret;

    wolfIP_init(&s);
    esp_setup();

    ret = wolfIP_esp_sa_new_gcm(0, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4106,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_esp_sa_new_gcm(1, (uint8_t *)spi_rt,
                                atoip4(T_SRC), atoip4(T_DST),
                                ESP_ENC_GCM_RFC4106,
                                (uint8_t *)k_aes256_gcm,
                                sizeof(k_aes256_gcm));
    ck_assert_int_eq(ret, 0);

    /* Interface 0 is local (T_SRC) and captures the reply. */
    ll = wolfIP_ll_at(&s, 0);
    ck_assert_ptr_nonnull(ll);
    memcpy(ll->mac, (uint8_t[]){0x00,0x11,0x22,0x33,0x44,0x55}, 6);
    ll->send = esp_test_mock_send;
    wolfIP_ipconfig_set(&s, atoip4(T_SRC), 0xFFFFFF00U, 0);

    /* Echo request T_DST -> T_SRC: declared IP length is header + ICMP
     * header only (28); the frame carries 16 trailing bytes beyond the
     * datagram. */
    memset(buf, 0, sizeof(buf));
    ip = (struct wolfIP_ip_packet *)buf;
    memcpy(ip->eth.dst, ll->mac, 6);
    ip->eth.type = ee16(0x0800U);
    ip->ver_ihl  = 0x45U;
    ip->len      = ee16(IP_HEADER_LEN + 8);
    ip->ttl      = 64U;
    ip->proto    = WI_IPPROTO_ICMP;
    ip->src      = ee32(atoip4(T_DST));
    ip->dst      = ee32(atoip4(T_SRC));
    iphdr_set_checksum(ip);
    icmp = (struct wolfIP_icmp_packet *)buf;
    icmp->type = ICMP_ECHO_REQUEST;
    icmp->code = 0;
    icmp->csum = ee16(icmp_checksum(icmp, 8));
    memset(buf + ETH_HEADER_LEN + IP_HEADER_LEN + 8, 0xA5, 16);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + 16);

    esp_test_last_frame_size = 0;
    memset(esp_test_last_frame, 0, sizeof(esp_test_last_frame));
    wolfIP_recv_ex(&s, 0, buf, frame_len);

    ck_assert_uint_gt(esp_test_last_frame_size, 0);
    sent_ip = (struct wolfIP_ip_packet *)esp_test_last_frame;
    ck_assert_uint_eq(sent_ip->proto, 0x32);
    /* Outer IP total = 20 (header) + 4 (SPI) + 4 (SEQ) + 8 (IV) + 8
     * (payload) + 2 (alignment) + 1 (pad len) + 1 (next header) + 16
     * (ICV). The 16 trailing frame bytes must not be counted. */
    ck_assert_uint_eq(ee16(sent_ip->len), 64);
}
END_TEST
#endif /* WOLFSSL_AESGCM_STREAM */

static Suite *esp_suite(void)
{
    Suite *s;
    TCase *tc;

    s = suite_create("ESP");

    /* SA management */
    tc = tcase_create("sa_management");
    tcase_add_test(tc, test_sa_hmac_good);
    tcase_add_test(tc, test_sa_hmac_bad);
    tcase_add_test(tc, test_sa_cbc_hmac_good);
    tcase_add_test(tc, test_sa_cbc_hmac_bad);
    tcase_add_test(tc, test_sa_cbc_bad_enc_key_len);
    tcase_add_test(tc, test_sa_cbc_bad_auth_key_len);
    tcase_add_test(tc, test_sa_gcm_good);
    tcase_add_test(tc, test_sa_gcm_bad_key_len);
    tcase_add_test(tc, test_sa_pool_exhaustion);
    tcase_add_test(tc, test_sa_del_frees_slot);
    tcase_add_test(tc, test_sa_del_all);
    tcase_add_test(tc, test_esp_state_persistence_callbacks);
    tcase_add_test(tc, test_esp_state_restore_failed_read_keeps_fresh_state);
    tcase_add_test(tc, test_esp_state_persistence_keeps_64bit_bitmap);
    tcase_add_test(tc, test_esp_state_restore_gcm);
    suite_add_tcase(s, tc);

    /* Replay window */
    tc = tcase_create("replay_window");
    tcase_add_test(tc, test_replay_seq_zero_rejected);
    tcase_add_test(tc, test_replay_first_packet_accepted);
    tcase_add_test(tc, test_replay_duplicate_rejected);
    tcase_add_test(tc, test_replay_multiple_in_window);
    tcase_add_test(tc, test_replay_below_window_rejected);
    tcase_add_test(tc, test_replay_advance_hi_seq);
    tcase_add_test(tc, test_replay_advanced_hi_seq_duplicate_rejected);
    tcase_add_test(tc, test_replay_low_hi_seq_accepts_seq_one);
    tcase_add_test(tc, test_replay_jump_resets_bitmap);
    tcase_add_test(tc, test_replay_old_seqs_after_jump);
    tcase_add_test(tc, test_replay_overflow);
    tcase_add_test(tc, test_replay_aead_verify);
    tcase_add_test(tc, test_regression_replay_window_not_updated_before_icv);
    tcase_add_test(tc, test_unwrap_cipher_only_sa_skips_replay_window);
    suite_add_tcase(s, tc);

    /* Unwrap error paths */
    tc = tcase_create("unwrap_errors");
    tcase_add_test(tc, test_unwrap_frame_too_small);
    tcase_add_test(tc, test_unwrap_esp_header_too_small);
    tcase_add_test(tc, test_unwrap_unknown_spi);
    tcase_add_test(tc, test_unwrap_below_min_len);
    tcase_add_test(tc, test_unwrap_pad_too_big);
    tcase_add_test(tc, test_unwrap_invalid_pad_pattern);
    tcase_add_test(tc, test_unwrap_trailing_frame_bytes_ignored);
    tcase_add_test(tc, test_unwrap_ip_filtering);
    suite_add_tcase(s, tc);

    /* Crypto round-trips */
    tc = tcase_create("roundtrip");
    tcase_set_timeout(tc, 30);
    tcase_add_test(tc, test_roundtrip_aes128_cbc_sha256_128);
    tcase_add_test(tc, test_roundtrip_aes128_cbc_sha256_96);
    tcase_add_test(tc, test_roundtrip_aes128_cbc_sha1);
    /* run this test only if the build is not in FIPS mode, since md5 is not approved. */
#ifndef HAVE_FIPS
    tcase_add_test(tc, test_roundtrip_aes128_cbc_md5);
#endif
    tcase_add_test(tc, test_roundtrip_aes256_cbc_sha256_128);
#ifndef NO_DES3
    tcase_add_test(tc, test_roundtrip_des3_sha256);
#endif
#if defined(WOLFSSL_AESGCM_STREAM)
    tcase_add_test(tc, test_roundtrip_aes_gcm_rfc4106);
#endif
    tcase_add_test(tc, test_roundtrip_aes_gmac_rfc4543);
    suite_add_tcase(s, tc);

    /* ICV / ciphertext integrity */
    tc = tcase_create("integrity");
    tcase_add_test(tc, test_icv_tamper_cbc_sha256);
    tcase_add_test(tc, test_ciphertext_tamper_cbc_sha256);
    suite_add_tcase(s, tc);

    tc = tcase_create("ip_recv");
    tcase_add_test(tc, test_ip_recv_esp_transport_delivers_udp_payload);
    tcase_add_test(tc, test_ip_recv_esp_transport_unwrap_failure_drops_packet);
    tcase_add_test(tc, test_ip_recv_esp_transport_with_ip_options_delivers_payload);
    suite_add_tcase(s, tc);

    /* No-SA outbound path */
    tc = tcase_create("no_sa");
    tcase_add_test(tc, test_wrap_no_matching_sa);
    tcase_add_test(tc, test_wrap_rejects_ip_len_below_header);
    tcase_add_test(tc, test_wrap_preserves_ip_options);
    suite_add_tcase(s, tc);

    /* Datagram sizing with an outbound SA */
    tc = tcase_create("mtu");
    tcase_add_test(tc, test_esp_ip_mtu_largest_wrapped_fit);
    tcase_add_test(tc, test_socket_mtu_reserves_esp_overhead);
    suite_add_tcase(s, tc);

    /* TCP immediate-send ESP regression */
    tc = tcase_create("tcp_immediate_esp");
    tcase_add_test(tc, test_tcp_ack_esp_wrapped_when_txfifo_full);
    tcase_add_test(tc, test_tcp_zero_wnd_probe_esp_wrapped);
    tcase_add_test(tc, test_tcp_reset_reply_esp_wrapped);
    tcase_add_test(tc, test_forward_packet_esp_wrapped);
    tcase_add_test(tc, test_forward_packet_esp_wraps_ip_length_not_frame_length);
#if defined(WOLFSSL_AESGCM_STREAM)
    tcase_add_test(tc, test_icmp_echo_reply_esp_wraps_ip_length_not_frame_length);
#endif
    suite_add_tcase(s, tc);

    return s;
}

int main(void)
{
    int      nfailed;
    Suite   *s  = esp_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    nfailed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (nfailed == 0) ? 0 : 1;
}
