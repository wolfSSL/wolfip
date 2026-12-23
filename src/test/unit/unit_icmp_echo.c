/* unit_icmp_echo.c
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

/* Builds the stack with the WOLFIP_ENABLE_ICMP_ECHO value given on the
 * command line and checks that an echo request is answered only when it is
 * enabled, that a dropped request never reaches an ICMP socket, and that
 * echo replies are still delivered. */
#include <stdio.h>
#include "../../../config.h"
#include "../../wolfip.c"

static int sent_frames;
static int echo_frames;
static uint8_t last_frame[LINK_MTU];
static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        failures++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

uint32_t wolfIP_getrandom(void)
{
    return 0x12345678U;
}

static int echo_send(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    (void)ll;
    sent_frames++;
    memcpy(last_frame, buf, len < sizeof(last_frame) ? len : sizeof(last_frame));
    return (int)len;
}

static int echo_poll(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    (void)ll;
    (void)buf;
    (void)len;
    return 0;
}

static struct wolfIP s;
static unsigned int if_idx;

static void setup(void)
{
    struct wolfIP_ll_dev *ll;

    if_idx = 0;
#if WOLFIP_ENABLE_LOOPBACK
    if_idx = 1;
#endif
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    ll = wolfIP_getdev_ex(&s, if_idx);
    CHECK(ll != NULL);
    if (ll == NULL)
        return;
    memset(ll, 0, sizeof(*ll));
    ll->mac[0] = 0x02;
    ll->mac[5] = 0x01;
    ll->poll = echo_poll;
    ll->send = echo_send;
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
}

static void icmp4_in(uint8_t type)
{
    struct wolfIP_icmp_packet icmp;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.ttl = 64;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = type;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    icmp_input(&s, if_idx, (struct wolfIP_ip_packet *)&icmp,
        (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN));
}

static void test_icmp4(void)
{
    uint8_t buf[64];
    int sd;

    setup();
    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    CHECK(sd >= 0);
    sent_frames = 0;
    icmp4_in(ICMP_ECHO_REQUEST);
    CHECK((sent_frames > 0) == (WOLFIP_ENABLE_ICMP_ECHO != 0));
#if WOLFIP_ENABLE_ICMP_ECHO
    CHECK(last_frame[ETH_HEADER_LEN + IP_HEADER_LEN] == ICMP_ECHO_REPLY);
#else
    /* a dropped request is not handed to the socket instead */
    CHECK(wolfIP_sock_recvfrom(&s, sd, buf, sizeof(buf), 0, NULL, NULL) <= 0);
#endif
    echo_frames = sent_frames;
    /* while DHCP runs a request is not answered but goes to the socket,
     * unless echo is off */
    s.dhcp_state = DHCP_REQUEST_SENT;
    sent_frames = 0;
    icmp4_in(ICMP_ECHO_REQUEST);
    CHECK(sent_frames == 0);
    CHECK((wolfIP_sock_recvfrom(&s, sd, buf, sizeof(buf), 0, NULL, NULL) > 0)
          == (WOLFIP_ENABLE_ICMP_ECHO != 0));
    s.dhcp_state = DHCP_OFF;
    /* replies to the device's own pings still arrive */
    icmp4_in(ICMP_ECHO_REPLY);
    CHECK(wolfIP_sock_recvfrom(&s, sd, buf, sizeof(buf), 0, NULL, NULL) > 0);
    printf("icmp echo v4: WOLFIP_ENABLE_ICMP_ECHO=%d, %d frame(s) sent\n",
        WOLFIP_ENABLE_ICMP_ECHO, echo_frames);
}

#if WOLFIP_IPV6
static void test_icmp6(void)
{
    uint8_t frame[LINK_MTU];
    struct wolfIP_icmp6_packet *icmp = (struct wolfIP_icmp6_packet *)frame;
    struct wolfIP_ll_dev *ll;
    union transport6_pseudo_header ph;
    uint16_t upper_len = 8;
    ip6 ours;
    ip6 peer;

    setup();
    ll = wolfIP_getdev_ex(&s, if_idx);
    CHECK(atoip6("2001:db8::1", &ours) == 0);
    CHECK(atoip6("2001:db8::2", &peer) == 0);
    CHECK(wolfIP_ifaddr_add6(&s, if_idx, &ours, 64) == 0);

    memset(frame, 0, sizeof(frame));
    memcpy(icmp->ip6.eth.dst, ll->mac, 6);
    icmp->ip6.eth.src[0] = 0x02;
    icmp->ip6.eth.src[5] = 0x02;
    icmp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&icmp->ip6, 0, 0);
    icmp->ip6.payload_len = ee16(upper_len);
    icmp->ip6.next_hdr = IP6_NEXTHDR_ICMPV6;
    icmp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&icmp->ip6, &peer);
    ip6_hdr_set_dst(&icmp->ip6, &ours);
    icmp->type = ICMP6_ECHO_REQUEST;
    icmp->data[1] = 1;
    transport6_pseudo_header_init(&ph, &peer, &ours, upper_len,
        IP6_NEXTHDR_ICMPV6);
    icmp->csum = ee16(transport6_checksum(&ph, &icmp->type));

    sent_frames = 0;
    wolfIP_recv_ex(&s, if_idx, frame,
        (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN + upper_len));
    CHECK((sent_frames > 0) == (WOLFIP_ENABLE_ICMP_ECHO != 0));
#if WOLFIP_ENABLE_ICMP_ECHO
    CHECK(last_frame[ETH_HEADER_LEN + IP6_HEADER_LEN] == ICMP6_ECHO_REPLY);
#endif
    printf("icmp echo v6: WOLFIP_ENABLE_ICMP_ECHO=%d, %d frame(s) sent\n",
        WOLFIP_ENABLE_ICMP_ECHO, sent_frames);
}
#endif

int main(void)
{
    test_icmp4();
#if WOLFIP_IPV6
    test_icmp6();
#endif
    if (failures != 0)
        return 1;
    return 0;
}
