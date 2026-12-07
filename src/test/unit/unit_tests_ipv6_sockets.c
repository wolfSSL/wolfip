/* unit_tests_ipv6_sockets.c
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

#if WOLFIP_IPV6

/* =========================================================================
 * Environment note
 * =========================================================================
 * The AF_INET6 socket surface: creation, bind, the names reported back, and
 * IPV6_V6ONLY. Everything here is about how a socket is addressed and
 * described, not about moving packets - the data paths are covered
 * separately.
 *
 * The design being pinned down is RFC 3493 dual-stack. An AF_INET6 socket
 * carries two identities at once: what the application asked for, which
 * decides how addresses are rendered back to it, and what the packets will
 * be, which is decided by the address itself. A v4-mapped address
 * (::ffff:a.b.c.d) is IPv4 on the wire and is deliberately routed through
 * the existing IPv4 code, so the tests below check the reported address
 * rather than assuming the two are the same thing.
 */

#define S6_TEST_GLOBAL "2001:db8:5::1"
#define S6_TEST_OTHER  "2001:db8:5::2"

static void sock6_setup(struct wolfIP *s)
{
    ip6 a;

    wolfIP_init(s);
    mock_link_init(s);
    wolfIP_ipconfig_set_ex(s, TEST_PRIMARY_IF, atoip4("192.168.10.2"),
                           atoip4("255.255.255.0"), atoip4("192.168.10.1"));
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &a), 0);
    ck_assert_int_eq(wolfIP_ifaddr_add6(s, TEST_PRIMARY_IF, &a, 64), 0);
}

static void sock6_addr(struct wolfIP_sockaddr_in6 *sin6, const char *addr,
                       uint16_t port)
{
    ip6 a;

    memset(sin6, 0, sizeof(*sin6));
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = ee16(port);
    if (addr == NULL) {
        ip6_set_unspecified(&a);
    } else {
        ck_assert_int_eq(atoip6(addr, &a), 0);
    }
    memcpy(&sin6->sin6_addr, a.addr, 16);
}

/* =========================================================================
 * 1. Creation
 * ========================================================================= */

START_TEST(test_sock6_stream_and_dgram_are_created)
{
    struct wolfIP s;
    int tcp_fd;
    int udp_fd;

    sock6_setup(&s);
    tcp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(tcp_fd, 0);
    udp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(udp_fd, 0);
    /* Both come out of the same pools as their AF_INET counterparts, so an
     * AF_INET socket must still be creatable alongside them. */
    ck_assert_int_ge(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0), 0);
    ck_assert_int_ge(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0), 0);
}
END_TEST

/* ICMP and ICMPv6 are different protocols with different numbers. Pairing a
 * family with the other one's protocol would create a socket that could
 * never match anything on receive, so it is refused at creation. */
START_TEST(test_sock6_icmpv6_socket_requires_the_icmpv6_protocol)
{
    struct wolfIP s;

    sock6_setup(&s);
    ck_assert_int_ge(wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                                        WI_IPPROTO_ICMPV6), 0);
    ck_assert_int_lt(wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                                        WI_IPPROTO_ICMP), 0);
    ck_assert_int_ge(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
                                        WI_IPPROTO_ICMP), 0);
    ck_assert_int_lt(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
                                        WI_IPPROTO_ICMPV6), 0);
}
END_TEST

/* =========================================================================
 * 2. bind and getsockname
 * ========================================================================= */

START_TEST(test_sock6_bind_and_getsockname_roundtrip)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    struct wolfIP_sockaddr_in6 got;
    socklen_t len = sizeof(got);
    ip6 expect;
    int fd;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    sock6_addr(&sin6, S6_TEST_GLOBAL, 5000);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);

    memset(&got, 0, sizeof(got));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, fd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_eq(got.sin6_family, AF_INET6);
    ck_assert_uint_eq(ee16(got.sin6_port), 5000);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &expect), 0);
    ck_assert_int_eq(memcmp(&got.sin6_addr, expect.addr, 16), 0);
}
END_TEST

/* bind() to port 0 on an IPv6 address allocates an ephemeral port, as the
 * IPv4 path does, instead of listening on reserved port 0. */
START_TEST(test_sock6_bind_port_zero_allocates_ephemeral_port)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    struct wolfIP_sockaddr_in6 got;
    socklen_t len;
    int tfd, ufd;

    sock6_setup(&s);
    tfd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ufd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(tfd, 0);
    ck_assert_int_ge(ufd, 0);

    sock6_addr(&sin6, S6_TEST_GLOBAL, 0);
    ck_assert_int_eq(wolfIP_sock_bind(&s, tfd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, tfd, 1), 0);
    memset(&got, 0, sizeof(got));
    len = sizeof(got);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, tfd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_ge(ee16(got.sin6_port), 1024);

    ck_assert_int_eq(wolfIP_sock_bind(&s, ufd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
    memset(&got, 0, sizeof(got));
    len = sizeof(got);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, ufd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_ge(ee16(got.sin6_port), 1024);
}
END_TEST

/* An address that is not configured on any interface cannot be bound, the
 * same rule the IPv4 path applies. */
START_TEST(test_sock6_bind_to_a_foreign_address_is_refused)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    int fd;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&sin6, S6_TEST_OTHER, 5000);
    ck_assert_int_lt(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
}
END_TEST

/* The wildcard binds without choosing a family, so the socket is still
 * dual-stack afterwards and reports :: back. */
START_TEST(test_sock6_wildcard_bind_reports_the_unspecified_address)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    struct wolfIP_sockaddr_in6 got;
    socklen_t len = sizeof(got);
    ip6 reported;
    int fd;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&sin6, NULL, 5001);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);

    memset(&got, 0, sizeof(got));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, fd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_eq(got.sin6_family, AF_INET6);
    ck_assert_uint_eq(ee16(got.sin6_port), 5001);
    memcpy(reported.addr, &got.sin6_addr, 16);
    /* Either the unspecified address or the v4-mapped form of the address
     * the wildcard resolved to; what must not happen is a bare IPv4
     * address leaking out of an AF_INET6 socket. */
    ck_assert(ip6_is_unspecified(&reported) || ip6_is_v4mapped(&reported));
}
END_TEST

/* A v4-mapped bind is IPv4 on the wire, and the address comes back in the
 * mapped form the application handed in rather than as a bare IPv4
 * address (RFC 3493 section 3.7). */
START_TEST(test_sock6_v4_mapped_bind_is_reported_as_mapped)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    struct wolfIP_sockaddr_in6 got;
    socklen_t len = sizeof(got);
    ip6 mapped;
    ip6 reported;
    int fd;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    ip6_set_v4mapped(&mapped, atoip4("192.168.10.2"));
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = ee16(5002);
    memcpy(&sin6.sin6_addr, mapped.addr, 16);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);

    memset(&got, 0, sizeof(got));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, fd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_eq(got.sin6_family, AF_INET6);
    memcpy(reported.addr, &got.sin6_addr, 16);
    ck_assert_int_eq(ip6_is_v4mapped(&reported), 1);
    ck_assert_uint_eq(ip6_get_v4mapped(&reported), atoip4("192.168.10.2"));
}
END_TEST

/* An AF_INET socket must be entirely unaffected: it still reports a
 * sockaddr_in, not a sockaddr_in6. */
START_TEST(test_sock6_af_inet_socket_still_reports_sockaddr_in)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_sockaddr_in got;
    socklen_t len = sizeof(got);
    int fd;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5003);
    sin.sin_addr.s_addr = ee32(atoip4("192.168.10.2"));
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin,
                                      sizeof(sin)), 0);

    memset(&got, 0, sizeof(got));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, fd,
                                             (struct wolfIP_sockaddr *)&got,
                                             &len), 0);
    ck_assert_uint_eq(got.sin_family, AF_INET);
    ck_assert_uint_eq(ee16(got.sin_port), 5003);
    ck_assert_uint_eq(ee32(got.sin_addr.s_addr), atoip4("192.168.10.2"));
}
END_TEST

/* An AF_INET socket and an AF_INET6 socket bound to a real IPv6 address are
 * in different address spaces and may share a port. */
START_TEST(test_sock6_ipv4_and_ipv6_sockets_coexist_on_one_port)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_sockaddr_in6 sin6;
    int fd4;
    int fd6;

    sock6_setup(&s);
    fd4 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    fd6 = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd4, 0);
    ck_assert_int_ge(fd6, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5004);
    sin.sin_addr.s_addr = ee32(atoip4("192.168.10.2"));
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd4, (struct wolfIP_sockaddr *)&sin,
                                      sizeof(sin)), 0);

    sock6_addr(&sin6, S6_TEST_GLOBAL, 5004);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd6, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
}
END_TEST

/* Two IPv6 sockets on the same address and port do still collide. */
START_TEST(test_sock6_duplicate_ipv6_bind_is_refused)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    int a;
    int b;

    sock6_setup(&s);
    a = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    b = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(a, 0);
    ck_assert_int_ge(b, 0);

    sock6_addr(&sin6, S6_TEST_GLOBAL, 5005);
    ck_assert_int_eq(wolfIP_sock_bind(&s, a, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
    ck_assert_int_lt(wolfIP_sock_bind(&s, b, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
}
END_TEST

/* =========================================================================
 * 3. IPV6_V6ONLY
 * ========================================================================= */

/* setsockopt returns 0 for options it does not implement, so an option that
 * was merely accepted would be indistinguishable from one that works. This
 * checks it is genuinely stored and reported. */
START_TEST(test_sock6_v6only_is_stored_and_reported)
{
    struct wolfIP s;
    int fd;
    int on = 1;
    int value = -1;
    socklen_t len = sizeof(value);

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    /* Off by default: a fresh AF_INET6 socket is dual-stack. */
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, fd, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &value, &len), 0);
    ck_assert_int_eq(value, 0);

    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, fd, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);
    value = -1;
    len = sizeof(value);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, fd, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &value, &len), 0);
    ck_assert_int_eq(value, 1);
}
END_TEST

/* The option belongs to AF_INET6 sockets, and only before they are bound. */
START_TEST(test_sock6_v6only_is_refused_where_it_has_no_meaning)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    int fd4;
    int fd6;
    int on = 1;
    int value = 0;
    socklen_t len = sizeof(value);

    sock6_setup(&s);
    fd4 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd4, 0);
    ck_assert_int_lt(wolfIP_sock_setsockopt(&s, fd4, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);
    ck_assert_int_lt(wolfIP_sock_getsockopt(&s, fd4, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &value, &len), 0);

    /* After a bind the socket has already committed to an address, so
     * changing the option would contradict it. */
    fd6 = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd6, 0);
    sock6_addr(&sin6, S6_TEST_GLOBAL, 5006);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd6, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
    ck_assert_int_lt(wolfIP_sock_setsockopt(&s, fd6, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);
}
END_TEST

/* With the option set, a v4-mapped address is not an acceptable local
 * address: the socket has declared it speaks IPv6 only. */
START_TEST(test_sock6_v6only_socket_rejects_a_v4_mapped_bind)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 sin6;
    ip6 mapped;
    int fd;
    int on = 1;

    sock6_setup(&s);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, fd, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);

    ip6_set_v4mapped(&mapped, atoip4("192.168.10.2"));
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = ee16(5007);
    memcpy(&sin6.sin6_addr, mapped.addr, 16);
    ck_assert_int_lt(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);

    /* A real IPv6 address is of course still fine. */
    sock6_addr(&sin6, S6_TEST_GLOBAL, 5007);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin6,
                                      sizeof(sin6)), 0);
}
END_TEST


/* =========================================================================
 * 4. UDP over IPv6
 * ========================================================================= */

#define S6_PEER "2001:db8:5::9"

/* Bring the interface's IPv6 address out of TENTATIVE so it can be used as
 * a source, and make the peer reachable without waiting for Neighbor
 * Discovery - address resolution is exercised separately. */
static void sock6_ready(struct wolfIP *s, uint64_t *now)
{
    const uint8_t peer_mac[6] = {0x02, 0xEE, 0x00, 0x00, 0x00, 0x01};
    struct wolfIP_ifaddr_slot *slot;
    ip6 peer;
    unsigned int i;

    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        slot = &s->ifaddr[i];
        if (slot->used && (slot->info.family == AF_INET6))
            slot->info.state = WOLFIP_IFADDR_PREFERRED;
    }
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(s, TEST_PRIMARY_IF, &peer,
                                             peer_mac), 0);
    *now += 100;
    wolfIP_poll(s, *now);
}

/* Deliver a UDP datagram over IPv6 to the stack, built the way a peer would
 * send it: real checksum, real header, through the ingress path. */
static void sock6_deliver_udp_on(struct wolfIP *s, unsigned int if_idx,
                                 const char *src_str,
                                 const ip6 *dst, uint16_t sport, uint16_t dport,
                                 const void *payload, uint16_t payload_len)
{
    uint8_t frame[LINK_MTU];
    struct wolfIP_udp6_datagram *udp = (struct wolfIP_udp6_datagram *)frame;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    union transport6_pseudo_header ph;
    uint16_t udp_len = (uint16_t)(UDP_HEADER_LEN + payload_len);
    ip6 src;

    ck_assert_ptr_nonnull(ll);
    ck_assert_int_eq(atoip6(src_str, &src), 0);
    memset(frame, 0, sizeof(frame));
    memcpy(udp->ip6.eth.dst, ll->mac, 6);
    memset(udp->ip6.eth.src, 0x22, 6);
    udp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&udp->ip6, 0, 0);
    udp->ip6.payload_len = ee16(udp_len);
    udp->ip6.next_hdr = IP6_NEXTHDR_UDP;
    udp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&udp->ip6, &src);
    ip6_hdr_set_dst(&udp->ip6, dst);
    udp->src_port = ee16(sport);
    udp->dst_port = ee16(dport);
    udp->len = ee16(udp_len);
    udp->csum = 0;
    if (payload_len > 0)
        memcpy(udp->data, payload, payload_len);
    transport6_pseudo_header_init(&ph, &src, dst, udp_len, IP6_NEXTHDR_UDP);
    udp->csum = ee16(transport6_checksum(&ph, &udp->src_port));
    if (udp->csum == 0)
        udp->csum = 0xFFFFu;
    wolfIP_recv_ex(s, if_idx, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + udp_len);
}

static void sock6_deliver_udp(struct wolfIP *s, const char *src_str,
                              const ip6 *dst, uint16_t sport, uint16_t dport,
                              const void *payload, uint16_t payload_len)
{
    sock6_deliver_udp_on(s, TEST_PRIMARY_IF, src_str, dst, sport, dport,
                         payload, payload_len);
}

START_TEST(test_sock6_udp_sendto_emits_an_ipv6_datagram)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_udp6_datagram *sent;
    uint8_t staged[LINK_MTU + ETH_HEADER_LEN];
    uint64_t now = 0;
    ip6 got_src;
    ip6 got_dst;
    ip6 expect_dst;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    sock6_addr(&dst, S6_PEER, 7777);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "hello", 5, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 5);
    now += 100;
    wolfIP_poll(&s, now);

    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                 UDP_HEADER_LEN + 5));
    memcpy(staged, last_frame_sent, last_frame_sent_size);
    sent = (struct wolfIP_udp6_datagram *)staged;
    ck_assert_uint_eq(ee16(sent->ip6.eth.type), ETH_TYPE_IPV6);
    ck_assert_uint_eq(ip6_hdr_version(&sent->ip6), 6);
    ck_assert_uint_eq(sent->ip6.next_hdr, IP6_NEXTHDR_UDP);
    ck_assert_uint_eq(ee16(sent->dst_port), 7777);
    ck_assert_uint_eq(ee16(sent->len), UDP_HEADER_LEN + 5);
    ck_assert_int_eq(memcmp(sent->data, "hello", 5), 0);

    ip6_hdr_get_src(&sent->ip6, &got_src);
    ip6_hdr_get_dst(&sent->ip6, &got_dst);
    ck_assert_int_eq(atoip6(S6_PEER, &expect_dst), 0);
    ck_assert_int_eq(ip6_cmp(&got_dst, &expect_dst), 0);
    /* Source selection must have picked one of our own addresses. */
    ck_assert_int_eq(ip6_is_unspecified(&got_src), 0);

    /* RFC 8200 section 8.1: a zero UDP checksum is not permitted over
     * IPv6, unlike IPv4 where it means "not computed". */
    ck_assert_uint_ne(sent->csum, 0);
}
END_TEST

START_TEST(test_sock6_udp_recvfrom_reports_an_ipv6_peer)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    ip6 expect;
    ip6 got;
    int fd;
    int rc;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 7000);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 6000, 7000, "abcd", 4);

    rc = wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0,
                              (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_eq(rc, 4);
    ck_assert_int_eq(memcmp(buf, "abcd", 4), 0);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
    ck_assert_uint_eq(ee16(from.sin6_port), 6000);
    memcpy(got.addr, &from.sin6_addr, 16);
    ck_assert_int_eq(atoip6(S6_PEER, &expect), 0);
    ck_assert_int_eq(ip6_cmp(&got, &expect), 0);
}
END_TEST

/* A datagram addressed to a port nobody holds, or to an address that is not
 * ours, must not be delivered. */
START_TEST(test_sock6_udp_unmatched_datagram_is_not_delivered)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    ip6 elsewhere;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 7001);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_TEST_OTHER, &elsewhere), 0);

    /* Right address, wrong port. */
    sock6_deliver_udp(&s, S6_PEER, &local, 6000, 7999, "x", 1);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
    /* Right port, an address that is not ours. */
    sock6_deliver_udp(&s, S6_PEER, &elsewhere, 6000, 7001, "x", 1);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST

/* A wildcard bind takes datagrams addressed to any of our addresses, the
 * same rule the IPv4 path applies. */
START_TEST(test_sock6_udp_wildcard_bind_receives_any_local_address)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, NULL, 7002);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 6000, 7002, "wild", 4);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 4);
}
END_TEST

/* An AF_INET socket must never be handed an IPv6 datagram: it has no way to
 * report the peer to its application. */
START_TEST(test_sock6_udp_af_inet_socket_never_receives_ipv6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(7003);
    sin.sin_addr.s_addr = ee32(IPADDR_ANY);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin,
                                      sizeof(sin)), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 6000, 7003, "no", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST

/* A connected socket filters by peer; an unconnected one takes anything. */
START_TEST(test_sock6_udp_connected_socket_filters_by_peer)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 peer;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&peer, S6_PEER, 6000);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&peer,
                                         sizeof(peer)), 0);
    /* connect() picks the source and the ephemeral port at first send. */
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "q", 1, 0, NULL, 0), 1);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    /* From the connected peer: delivered. */
    sock6_deliver_udp(&s, S6_PEER, &local, 6000,
                      s.udpsockets[SOCKET_UNMARK(fd)].src_port, "yes", 3);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 3);
    /* From somebody else: refused. */
    sock6_deliver_udp(&s, S6_TEST_OTHER, &local, 6000,
                      s.udpsockets[SOCKET_UNMARK(fd)].src_port, "no", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST

/* A connected AF_INET6 socket whose peer is IPv6 has no IPv4 peer to compare
 * against, so the IPv4 demux must not deliver any IPv4 datagram to it: the
 * mirror of the peer_is_v6 guard in udp6_try_recv. Without it, remote_ip == 0
 * (no IPv4 peer) matched every IPv4 source on the connected port. */
START_TEST(test_sock6_udp_connected_v6_peer_rejects_ipv4)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t other_ip = 0x0A000002U;

    sock6_setup(&s);
    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 6989;
    ts->local_ip = local_ip;
    ts->dst_port = 6969;
    ts->remote_ip = 0;
    ts->peer_is_v6 = 1;
    ts->sock.udp.connected = 1;

    /* An IPv4 datagram from a foreign host on the connected port: refused. */
    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.src = ee32(other_ip);
    udp->ip.dst = ee32(local_ip);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->src_port = ee16(6969);
    udp->dst_port = ee16(6989);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
                 (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

/* A connected AF_INET6 socket whose peer is v4-mapped sends as IPv4, and a
 * connected sendto ignores dest_addr: the IPv4 body must use the stored peer,
 * not re-parse a sockaddr_in6 (sin6_flowinfo would read as the IPv4 address,
 * sending to an attacker-chosen host). */
START_TEST(test_sock6_udp_connected_v4mapped_sendto_ignores_sockaddr_in6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 peer;
    struct wolfIP_sockaddr_in6 dst6;
    struct wolfIP_udp_datagram *sent;
    uint8_t staged[LINK_MTU + ETH_HEADER_LEN];
    const uint8_t peer_mac[6] = {0x02, 0xDD, 0, 0, 0, 1};
    ip6 mapped;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    /* Connect to a v4-mapped peer: the socket sends as IPv4. */
    memset(&peer, 0, sizeof(peer));
    peer.sin6_family = AF_INET6;
    peer.sin6_port = ee16(7000);
    ip6_set_v4mapped(&mapped, atoip4("192.168.10.5"));
    memcpy(&peer.sin6_addr, mapped.addr, 16);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&peer,
                                         sizeof(peer)), 0);

    /* A connected sendto with a sockaddr_in6 whose flowinfo is a bogus v4
     * address: the stored peer must win, not the flowinfo. */
    memset(&dst6, 0, sizeof(dst6));
    dst6.sin6_family = AF_INET6;
    dst6.sin6_port = ee16(7001);
    dst6.sin6_flowinfo = ee32(atoip4("192.168.10.6"));

    /* The IPv4 peer has to be resolvable, or the datagram waits for ARP. */
    arp_store_neighbor(&s, TEST_PRIMARY_IF, atoip4("192.168.10.5"),
                       (uint8_t *)peer_mac);

    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "hi", 2, 0,
                                        (struct wolfIP_sockaddr *)&dst6,
                                        sizeof(dst6)), 2);
    now += 100;
    wolfIP_poll(&s, now);

    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN +
                                 UDP_HEADER_LEN + 2));
    memcpy(staged, last_frame_sent, last_frame_sent_size);
    sent = (struct wolfIP_udp_datagram *)staged;
    ck_assert_uint_eq(ee16(sent->ip.eth.type), ETH_TYPE_IP);
    ck_assert_uint_eq(ee32(sent->ip.dst), atoip4("192.168.10.5"));
    ck_assert_uint_eq(ee16(sent->dst_port), 7000);
}
END_TEST

#ifdef IP_MULTICAST
/* An IPv6-connected socket that joined an IPv4 multicast group must still
 * take no IPv4 traffic: the group-membership match bypasses bound_match and
 * peer_match, so the peer_is_v6 filter has to be re-asserted in the
 * multicast branch. RFC 3493 s5.3. */
START_TEST(test_sock6_udp_v6_peer_joined_v4_mcast_rejects_ipv4)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t mcast_group = 0xE0000001U;

    sock6_setup(&s);
    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 6989;
    ts->local_ip = 0;
    ts->dst_port = 0;
    ts->remote_ip = 0;
    ts->peer_is_v6 = 1;
    ts->sock.udp.connected = 1;
    /* Joined an IPv4 group: setsockopt allows it on an IPv6 socket. */
    ts->sock.udp.mcast[0].group = mcast_group;
    ts->sock.udp.mcast[0].if_idx = TEST_PRIMARY_IF;

    /* An IPv4 multicast datagram to the joined group: refused. */
    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.src = ee32(0x0A000002U);
    udp->ip.dst = ee32(mcast_group);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->src_port = ee16(6969);
    udp->dst_port = ee16(6989);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
                 (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

/* An unconnected socket that joined an IPv4 group must keep receiving it
 * even after an IPv6 sendto() set peer_is_v6: the flag is just the last
 * destination on an unconnected socket, and the multicast arm must gate the
 * peer_is_v6 filter on connected, mirroring peer_match. */
START_TEST(test_sock6_udp_unconnected_v6_sendto_keeps_v4_mcast)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t mcast_group = 0xE0000001U;

    sock6_setup(&s);
    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 6989;
    ts->local_ip = 0;
    ts->dst_port = 0;
    ts->remote_ip = 0;
    ts->peer_is_v6 = 1; /* last sendto() went to an IPv6 destination */
    ts->sock.udp.connected = 0;
    /* Joined an IPv4 group: setsockopt allows it on an IPv6 socket. */
    ts->sock.udp.mcast[0].group = mcast_group;
    ts->sock.udp.mcast[0].if_idx = TEST_PRIMARY_IF;

    /* An IPv4 multicast datagram to the joined group: accepted. */
    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.src = ee32(0x0A000002U);
    udp->ip.dst = ee32(mcast_group);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->src_port = ee16(6969);
    udp->dst_port = ee16(6989);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
                 (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST
#endif /* IP_MULTICAST */

/* IPv6 routers do not fragment and this stack does not fragment at the
 * source, so an oversized datagram is refused at sendto rather than
 * truncated on the way out. */
START_TEST(test_sock6_udp_oversize_datagram_is_refused)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    static uint8_t big[LINK_MTU];
    uint64_t now = 0;
    uint32_t mtu;
    uint32_t max_payload;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 7777);

    mtu = wolfIP_ip_mtu(&s, TEST_PRIMARY_IF);
    if (mtu < IP6_MIN_MTU)
        mtu = IP6_MIN_MTU;
    max_payload = mtu - IP6_HEADER_LEN - UDP_HEADER_LEN;
    ck_assert_uint_lt(max_payload, sizeof(big));

    memset(big, 0x5A, sizeof(big));
    /* Exactly at the limit still goes. */
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, big, max_payload, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), (int)max_payload);
    /* One byte more does not. */
    ck_assert_int_lt(wolfIP_sock_sendto(&s, fd, big, max_payload + 1, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 0);
}
END_TEST

/* An unresolved neighbour holds the datagram rather than dropping it, and a
 * Neighbor Solicitation goes out for it. Once the advertisement arrives the
 * queued datagram is sent. */
START_TEST(test_sock6_udp_unresolved_neighbour_holds_the_datagram)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    const uint8_t peer_mac[6] = {0x02, 0xEE, 0x00, 0x00, 0x00, 0x02};
    struct wolfIP_ifaddr_slot *slot;
    uint64_t now = 0;
    unsigned int i;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    /* Deliberately no neighbour entry this time. */
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        slot = &s.ifaddr[i];
        if (slot->used && (slot->info.family == AF_INET6))
            slot->info.state = WOLFIP_IFADDR_PREFERRED;
    }
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 7777);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "held", 4, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 4);
    now += 100;
    wolfIP_poll(&s, now);

    /* What went out is a solicitation, not the datagram. */
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP6_HEADER_LEN],
                      ICMP6_NEIGHBOR_SOLICIT);

    /* Answer it, and the held datagram follows. */
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_PRIMARY_IF, &peer,
                                             peer_mac), 0);
    mock_link_capture_reset();
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                 UDP_HEADER_LEN + 4));
    ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP6_HEADER_LEN +
                                      UDP_HEADER_LEN], 'h');
}
END_TEST

/* A datagram whose checksum does not verify is dropped. RFC 8200 s8.1 also
 * forbids the zero checksum that IPv4 allows, so that is refused too. */
START_TEST(test_sock6_udp_bad_checksum_is_dropped)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint8_t frame[LINK_MTU];
    struct wolfIP_udp6_datagram *udp = (struct wolfIP_udp6_datagram *)frame;
    struct wolfIP_ll_dev *ll;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 local;
    ip6 src;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 7004);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &src), 0);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    /* Deliberately wrong checksum. */
    memset(frame, 0, sizeof(frame));
    memcpy(udp->ip6.eth.dst, ll->mac, 6);
    udp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&udp->ip6, 0, 0);
    udp->ip6.payload_len = ee16(UDP_HEADER_LEN + 2);
    udp->ip6.next_hdr = IP6_NEXTHDR_UDP;
    udp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&udp->ip6, &src);
    ip6_hdr_set_dst(&udp->ip6, &local);
    udp->src_port = ee16(6000);
    udp->dst_port = ee16(7004);
    udp->len = ee16(UDP_HEADER_LEN + 2);
    udp->csum = 0xDEAD;
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                              UDP_HEADER_LEN + 2));
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    /* And a zero checksum, which IPv4 would have accepted as "not
     * computed" but IPv6 does not permit at all. */
    udp->csum = 0;
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                              UDP_HEADER_LEN + 2));
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST


/* =========================================================================
 * 5. TCP over IPv6
 * ========================================================================= */

/* The segment the stack last transmitted, re-based so the IPv6 accessors
 * line up. Returns NULL when nothing was sent. */
static struct wolfIP_tcp6_seg *sock6_last_tcp(uint8_t *staging)
{
    if (last_frame_sent_size < (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                          TCP_HEADER_LEN))
        return NULL;
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    return (struct wolfIP_tcp6_seg *)staging;
}

/* Inject a TCP segment over IPv6, built the way a peer would send it. */
static void sock6_deliver_tcp_on(struct wolfIP *s, unsigned int if_idx,
                                 const ip6 *src, const ip6 *dst,
                                 uint16_t sport, uint16_t dport, uint32_t seq,
                                 uint32_t ack, uint8_t flags,
                                 const void *payload, uint16_t payload_len)
{
    uint8_t frame[LINK_MTU];
    struct wolfIP_tcp6_seg *tcp = (struct wolfIP_tcp6_seg *)frame;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    union transport6_pseudo_header ph;
    uint16_t seg_len = (uint16_t)(TCP_HEADER_LEN + payload_len);

    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(tcp->ip6.eth.dst, ll->mac, 6);
    memset(tcp->ip6.eth.src, 0x22, 6);
    tcp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&tcp->ip6, 0, 0);
    tcp->ip6.payload_len = ee16(seg_len);
    tcp->ip6.next_hdr = IP6_NEXTHDR_TCP;
    tcp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&tcp->ip6, src);
    ip6_hdr_set_dst(&tcp->ip6, dst);
    tcp->src_port = ee16(sport);
    tcp->dst_port = ee16(dport);
    tcp->seq = ee32(seq);
    tcp->ack = ee32(ack);
    tcp->hlen = (uint8_t)(TCP_HEADER_LEN << 2);
    tcp->flags = flags;
    tcp->win = ee16(8192);
    tcp->csum = 0;
    tcp->urg = 0;
    if (payload_len > 0)
        memcpy(tcp->data, payload, payload_len);
    transport6_pseudo_header_init(&ph, src, dst, seg_len, IP6_NEXTHDR_TCP);
    tcp->csum = ee16(transport6_checksum(&ph, &tcp->src_port));
    wolfIP_recv_ex(s, if_idx, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + seg_len);
}

static void sock6_deliver_tcp(struct wolfIP *s, const ip6 *src, const ip6 *dst,
                              uint16_t sport, uint16_t dport, uint32_t seq,
                              uint32_t ack, uint8_t flags,
                              const void *payload, uint16_t payload_len)
{
    sock6_deliver_tcp_on(s, TEST_PRIMARY_IF, src, dst, sport, dport, seq, ack,
                         flags, payload, payload_len);
}

/* A full active open: connect emits a SYN over IPv6, the SYN-ACK is
 * answered, and the socket reaches ESTABLISHED. */
START_TEST(test_sock6_tcp_connect_completes_the_handshake)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 got;
    uint32_t peer_seq = 0x11223344;
    uint32_t our_isn;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 80);

    mock_link_capture_reset();
    /* connect reports "in progress", as the IPv4 arm does. */
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    now += 100;
    wolfIP_poll(&s, now);

    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(ee16(seg->ip6.eth.type), ETH_TYPE_IPV6);
    ck_assert_uint_eq(seg->ip6.next_hdr, IP6_NEXTHDR_TCP);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_SYN, TCP_FLAG_SYN);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_ACK, 0);
    ck_assert_uint_eq(ee16(seg->dst_port), 80);
    ip6_hdr_get_dst(&seg->ip6, &got);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
    our_isn = ee32(seg->seq);

    /* Answer it. */
    ip6_hdr_get_src(&seg->ip6, &local);
    sock6_deliver_tcp(&s, &peer, &local, 80,
                      s.tcpsockets[SOCKET_UNMARK(fd)].src_port,
                      peer_seq, our_isn + 1,
                      TCP_FLAG_SYN | TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);

    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_ESTABLISHED);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);
}
END_TEST

/* connect() with a v4-mapped address on an ESTABLISHED AF_INET6 TCP socket
 * must be idempotent: the state guard runs before the IPv6 peer state is
 * cleared, so the live connection keeps its IPv6 framing and peer. */
START_TEST(test_sock6_tcp_established_connect_mapped_keeps_v6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 mapped;
    uint32_t peer_seq = 0x11223344;
    uint32_t our_isn;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 80);

    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    now += 100;
    wolfIP_poll(&s, now);

    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    our_isn = ee32(seg->seq);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ip6_hdr_get_src(&seg->ip6, &local);
    sock6_deliver_tcp(&s, &peer, &local, 80,
                      s.tcpsockets[SOCKET_UNMARK(fd)].src_port,
                      peer_seq, our_isn + 1,
                      TCP_FLAG_SYN | TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_ESTABLISHED);
    ck_assert_uint_eq(s.tcpsockets[SOCKET_UNMARK(fd)].peer_is_v6, 1);

    /* A v4-mapped connect on the live connection: idempotent, framing kept. */
    ip6_set_v4mapped(&mapped, atoip4("192.168.10.1"));
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = ee16(9501);
    memcpy(&dst.sin6_addr, mapped.addr, 16);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);
    ck_assert_uint_eq(s.tcpsockets[SOCKET_UNMARK(fd)].peer_is_v6, 1);
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_ESTABLISHED);
}
END_TEST

/* Data in both directions over an established IPv6 connection. */
START_TEST(test_sock6_tcp_carries_data_both_ways)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    uint32_t peer_seq = 0x55667788;
    uint32_t our_isn;
    uint16_t sport;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 80);
    mock_link_capture_reset();
    (void)wolfIP_sock_connect(&s, fd, (struct wolfIP_sockaddr *)&dst,
                              sizeof(dst));
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    our_isn = ee32(seg->seq);
    ip6_hdr_get_src(&seg->ip6, &local);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    sport = s.tcpsockets[SOCKET_UNMARK(fd)].src_port;
    sock6_deliver_tcp(&s, &peer, &local, 80, sport, peer_seq, our_isn + 1,
                      TCP_FLAG_SYN | TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_ESTABLISHED);

    /* Outbound. */
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_send(&s, fd, "ping6", 5, 0), 5);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(seg->ip6.next_hdr, IP6_NEXTHDR_TCP);
    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                 TCP_HEADER_LEN + 5));
    ck_assert_int_eq(memcmp(seg->data, "ping6", 5), 0);

    /* Inbound. */
    sock6_deliver_tcp(&s, &peer, &local, 80, sport, peer_seq + 1,
                      our_isn + 1 + 5, TCP_FLAG_ACK, "pong6", 5);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(wolfIP_sock_recv(&s, fd, buf, sizeof(buf), 0), 5);
    ck_assert_int_eq(memcmp(buf, "pong6", 5), 0);
}
END_TEST

/* A listening AF_INET6 socket accepts an IPv6 connection and reports the
 * peer as a sockaddr_in6. */
START_TEST(test_sock6_tcp_listener_accepts_an_ipv6_connection)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 got;
    int listen_fd;
    int conn_fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    listen_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8080);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 40000, 8080, 0x99aabbcc, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);

    /* The SYN-ACK goes out over IPv6, from the address that was addressed. */
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(seg->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK),
                      TCP_FLAG_SYN | TCP_FLAG_ACK);
    ip6_hdr_get_src(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &local), 0);
    /* Complete the handshake so the connection is ESTABLISHED before accept(). */
    sock6_deliver_tcp(&s, &peer, &local, 40000, 8080, 0x99aabbcc + 1,
                      ee32(seg->seq) + 1, TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);

    conn_fd = wolfIP_sock_accept(&s, listen_fd,
                                 (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_ge(conn_fd, 0);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
    ck_assert_uint_eq(ee16(from.sin6_port), 40000);
    memcpy(got.addr, &from.sin6_addr, 16);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
}
END_TEST

/* accept() on an AF_INET6 listener reports a sockaddr_in6; a buffer sized for
 * sockaddr_in must be rejected before the connection is consumed, so a repeat
 * accept() with a correctly-sized buffer still hands it over. */
START_TEST(test_sock6_tcp_accept_short_addrlen_keeps_the_connection)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    socklen_t fromlen;
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    int listen_fd;
    int conn_fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    listen_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8080);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_tcp(&s, &peer, &local, 40000, 8080, 0x99aabbcc, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    /* Complete the handshake so the connection is ESTABLISHED before accept(). */
    sock6_deliver_tcp(&s, &peer, &local, 40000, 8080, 0x99aabbcc + 1,
                      ee32(seg->seq) + 1, TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);

    /* A sockaddr_in-sized buffer is too small for the sockaddr_in6 the
     * listener reports: reject without consuming the connection. */
    fromlen = sizeof(struct wolfIP_sockaddr_in);
    conn_fd = wolfIP_sock_accept(&s, listen_fd,
                                 (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_eq(conn_fd, -WOLFIP_EINVAL);
    /* The connection survived: the listener still holds it. */
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(listen_fd)].sock.tcp.state,
                     TCP_ESTABLISHED);

    /* A correctly-sized buffer still hands the connection over. */
    fromlen = sizeof(from);
    conn_fd = wolfIP_sock_accept(&s, listen_fd,
                                 (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_ge(conn_fd, 0);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
    ck_assert_uint_eq(ee16(from.sin6_port), 40000);
}
END_TEST

/* The IPv6 header is 20 bytes larger, so the MSS derived from the same link
 * MTU must be 20 bytes smaller. */
START_TEST(test_sock6_tcp_mss_accounts_for_the_40_byte_header)
{
    struct wolfIP s;
    struct tsocket *t4;
    struct tsocket *t6;
    uint64_t now = 0;
    int fd4;
    int fd6;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd4 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    fd6 = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd4, 0);
    ck_assert_int_ge(fd6, 0);
    t4 = &s.tcpsockets[SOCKET_UNMARK(fd4)];
    t6 = &s.tcpsockets[SOCKET_UNMARK(fd6)];
    t4->if_idx = TEST_PRIMARY_IF;
    t6->if_idx = TEST_PRIMARY_IF;
    /* peer_is_v6 is what selects the header size, and it is set once the
     * destination is known. */
    t6->peer_is_v6 = 1;

    ck_assert_uint_gt(wolfIP_socket_tcp_mss(t4), 0);
    ck_assert_uint_eq(wolfIP_socket_tcp_mss(t4) - wolfIP_socket_tcp_mss(t6),
                      IP6_HEADER_LEN - IP_HEADER_LEN);
}
END_TEST

/* A segment to a port nobody holds is answered with a reset, so the peer
 * learns at once rather than retrying. */
START_TEST(test_sock6_tcp_segment_to_a_dead_port_is_reset)
{
    struct wolfIP s;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 got;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 40001, 9999, 0x1000, 0,
                      TCP_FLAG_SYN, NULL, 0);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_RST, TCP_FLAG_RST);
    ck_assert_uint_eq(ee16(seg->dst_port), 40001);
    /* Source and destination swapped: the reply comes from the address
     * that was addressed. */
    ip6_hdr_get_src(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &local), 0);
    ip6_hdr_get_dst(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);

    /* A reset is never answered with a reset. */
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 40001, 9999, 0x1000, 0,
                      TCP_FLAG_RST, NULL, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* A segment with a broken checksum is dropped rather than answered. */
START_TEST(test_sock6_tcp_bad_checksum_is_dropped)
{
    struct wolfIP s;
    uint8_t frame[LINK_MTU];
    struct wolfIP_tcp6_seg *tcp = (struct wolfIP_tcp6_seg *)frame;
    struct wolfIP_ll_dev *ll;
    uint64_t now = 0;
    ip6 peer;
    ip6 local;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    memset(frame, 0, sizeof(frame));
    memcpy(tcp->ip6.eth.dst, ll->mac, 6);
    tcp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&tcp->ip6, 0, 0);
    tcp->ip6.payload_len = ee16(TCP_HEADER_LEN);
    tcp->ip6.next_hdr = IP6_NEXTHDR_TCP;
    tcp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&tcp->ip6, &peer);
    ip6_hdr_set_dst(&tcp->ip6, &local);
    tcp->src_port = ee16(40002);
    tcp->dst_port = ee16(9999);
    tcp->hlen = (uint8_t)(TCP_HEADER_LEN << 2);
    tcp->flags = TCP_FLAG_SYN;
    tcp->csum = 0xBEEF;

    mock_link_capture_reset();
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                              TCP_HEADER_LEN));
    /* No reset: a segment that fails the checksum was never received. */
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* An AF_INET listener must never accept an IPv6 SYN. */
START_TEST(test_sock6_tcp_af_inet_listener_ignores_ipv6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(8081);
    sin.sin_addr.s_addr = ee32(IPADDR_ANY);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&sin,
                                      sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, fd, 1), 0);

    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_tcp(&s, &peer, &local, 40003, 8081, 0x2000, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    /* Not accepted: the listener is still in LISTEN. */
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_LISTEN);
}
END_TEST


/* =========================================================================
 * 6. ICMPv6: error messages (RFC 4443) and sockets
 * ========================================================================= */

/* Deliver an ICMPv6 message of a given type and code, with a correct
 * checksum, through the real ingress path. */
static void sock6_deliver_icmp6_body_on(struct wolfIP *s, unsigned int if_idx,
                                        const ip6 *src,
                                        const ip6 *dst, const uint8_t *body,
                                        uint16_t body_len)
{
    uint8_t frame[LINK_MTU];
    struct wolfIP_icmp6_packet *icmp = (struct wolfIP_icmp6_packet *)frame;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    union transport6_pseudo_header ph;

    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(icmp->ip6.eth.dst, ll->mac, 6);
    memset(icmp->ip6.eth.src, 0x22, 6);
    icmp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&icmp->ip6, 0, 0);
    icmp->ip6.payload_len = ee16(body_len);
    icmp->ip6.next_hdr = IP6_NEXTHDR_ICMPV6;
    icmp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&icmp->ip6, src);
    ip6_hdr_set_dst(&icmp->ip6, dst);
    memcpy(&icmp->type, body, body_len);
    icmp->csum = 0;
    transport6_pseudo_header_init(&ph, src, dst, body_len,
                                  IP6_NEXTHDR_ICMPV6);
    icmp->csum = ee16(transport6_checksum(&ph, &icmp->type));
    wolfIP_recv_ex(s, if_idx, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + body_len);
}

static void sock6_deliver_icmp6_body(struct wolfIP *s, const ip6 *src,
                                     const ip6 *dst, const uint8_t *body,
                                     uint16_t body_len)
{
    sock6_deliver_icmp6_body_on(s, TEST_PRIMARY_IF, src, dst, body, body_len);
}

/* A bare ICMPv6 message: type, code and an empty type-specific word. */
static void sock6_deliver_icmp6_msg_on(struct wolfIP *s, unsigned int if_idx,
                                       const ip6 *src, const ip6 *dst,
                                       uint8_t type, uint8_t code)
{
    uint8_t body[16];

    memset(body, 0, sizeof(body));
    body[0] = type;
    body[1] = code;
    sock6_deliver_icmp6_body_on(s, if_idx, src, dst, body, sizeof(body));
}

static void sock6_deliver_icmp6_msg(struct wolfIP *s, const ip6 *src,
                                    const ip6 *dst, uint8_t type, uint8_t code)
{
    sock6_deliver_icmp6_msg_on(s, TEST_PRIMARY_IF, src, dst, type, code);
}

/* An ICMPv6 Packet Too Big quoting a segment of an established connection,
 * delivered through the ingress path. */
static void sock6_deliver_ptb(struct wolfIP *s, const ip6 *router,
                              const ip6 *local, const ip6 *peer,
                              uint16_t local_port, uint16_t peer_port,
                              uint32_t mtu)
{
    uint8_t body[8 + IP6_HEADER_LEN + 8];
    uint8_t *q = &body[8];

    memset(body, 0, sizeof(body));
    body[0] = ICMP6_PACKET_TOO_BIG;
    body[4] = (uint8_t)(mtu >> 24);
    body[5] = (uint8_t)(mtu >> 16);
    body[6] = (uint8_t)(mtu >> 8);
    body[7] = (uint8_t)mtu;
    q[0] = 0x60;
    q[4] = 0;
    q[5] = 8;
    q[6] = IP6_NEXTHDR_TCP;
    q[7] = 64;
    memcpy(&q[8], local->addr, 16);
    memcpy(&q[24], peer->addr, 16);
    q[40] = (uint8_t)(local_port >> 8);
    q[41] = (uint8_t)local_port;
    q[42] = (uint8_t)(peer_port >> 8);
    q[43] = (uint8_t)peer_port;
    sock6_deliver_icmp6_body(s, router, local, body, sizeof(body));
}

/* RFC 4443 section 2.4 (d): an ICMPv6 error is passed to the upper layer, and
 * RFC 8201 has TCP lower its segment size on Packet Too Big, as the IPv4
 * Fragmentation Needed arm does. Without it a path narrower than the link
 * drops every full-size segment for good. The reported MTU is never taken
 * below the IPv6 minimum of 1280. */
START_TEST(test_sock6_tcp_packet_too_big_lowers_peer_mss)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_tcp6_seg *seg;
    struct tsocket *t;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 other;
    uint32_t our_isn;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    t = &s.tcpsockets[SOCKET_UNMARK(fd)];
    sock6_addr(&dst, S6_PEER, 80);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6("2001:db8:5::77", &other), 0);

    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    our_isn = ee32(seg->seq);
    ip6_hdr_get_src(&seg->ip6, &local);
    sock6_deliver_tcp(&s, &peer, &local, 80, t->src_port, 0x11223344,
                      our_isn + 1, TCP_FLAG_SYN | TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(t->sock.tcp.state, TCP_ESTABLISHED);
    t->sock.tcp.peer_mss = 1440;

    /* A report about some other connection changes nothing. */
    sock6_deliver_ptb(&s, &other, &local, &peer, t->src_port, 81, 1400);
    ck_assert_uint_eq(t->sock.tcp.peer_mss, 1440);

    /* 1400 - 40 (IPv6) - 20 (TCP). */
    sock6_deliver_ptb(&s, &other, &local, &peer, t->src_port, 80, 1400);
    ck_assert_uint_eq(t->sock.tcp.peer_mss, 1340);

    /* A larger MTU never raises it again. */
    sock6_deliver_ptb(&s, &other, &local, &peer, t->src_port, 80, 1480);
    ck_assert_uint_eq(t->sock.tcp.peer_mss, 1340);

    /* Below the IPv6 minimum link MTU the estimate stops at 1280. */
    sock6_deliver_ptb(&s, &other, &local, &peer, t->src_port, 80, 600);
    ck_assert_uint_eq(t->sock.tcp.peer_mss, 1280 - 60);
}
END_TEST

/* An Echo Request or Reply with a chosen identifier and sequence. */
static void sock6_deliver_icmp6_echo(struct wolfIP *s, const ip6 *src,
                                     const ip6 *dst, uint8_t type,
                                     uint16_t id, uint16_t seq)
{
    uint8_t body[12];

    memset(body, 0, sizeof(body));
    body[0] = type;
    body[4] = (uint8_t)(id >> 8);
    body[5] = (uint8_t)(id & 0xFF);
    body[6] = (uint8_t)(seq >> 8);
    body[7] = (uint8_t)(seq & 0xFF);
    sock6_deliver_icmp6_body(s, src, dst, body, sizeof(body));
}

/* Deliver an arbitrary IPv6 packet with a chosen next header, for driving
 * the error paths. Returns the frame length used. */
static uint32_t sock6_deliver_raw6(struct wolfIP *s, const ip6 *src,
                                   const ip6 *dst, uint8_t next_hdr,
                                   const void *payload, uint16_t payload_len)
{
    uint8_t frame[LINK_MTU];
    struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, TEST_PRIMARY_IF);
    uint32_t frame_len;

    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    if (ip6_is_multicast(dst))
        ip6_mcast_to_eth(dst, pkt->eth.dst);
    else
        memcpy(pkt->eth.dst, ll->mac, 6);
    memset(pkt->eth.src, 0x22, 6);
    pkt->eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(pkt, 0, 0);
    pkt->payload_len = ee16(payload_len);
    pkt->next_hdr = next_hdr;
    pkt->hop_limit = 64;
    ip6_hdr_set_src(pkt, src);
    ip6_hdr_set_dst(pkt, dst);
    if (payload_len > 0)
        memcpy(pkt->data, payload, payload_len);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + payload_len;
    wolfIP_recv_ex(s, TEST_PRIMARY_IF, frame, frame_len);
    return frame_len;
}

/* The error the stack last emitted, restaged so the accessors line up. */
static struct wolfIP_icmp6_packet *sock6_last_icmp6(uint8_t *staging)
{
    if (last_frame_sent_size < (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN + 4))
        return NULL;
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    return (struct wolfIP_icmp6_packet *)staging;
}

/* A datagram to a port nobody holds draws Destination Unreachable code 4,
 * which is the error UDP actually needs (RFC 4443 section 3.1). */
START_TEST(test_icmp6_udp_port_unreachable)
{
    struct wolfIP s;
    struct wolfIP_icmp6_packet *err;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    ip6 got;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    mock_link_capture_reset();
    sock6_deliver_udp(&s, S6_PEER, &local, 6000, 7100, "x", 1);

    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);
    ck_assert_uint_eq(err->ip6.next_hdr, IP6_NEXTHDR_ICMPV6);
    ck_assert_uint_eq(err->type, ICMP6_DEST_UNREACH);
    ck_assert_uint_eq(err->code, ICMP6_DST_PORT_UNREACH);
    /* The four type-specific octets are unused and must be zero. */
    ck_assert_uint_eq(err->data[0], 0);
    ck_assert_uint_eq(err->data[1], 0);
    ck_assert_uint_eq(err->data[2], 0);
    ck_assert_uint_eq(err->data[3], 0);
    /* Sourced from the address that was addressed, sent to the sender. */
    ip6_hdr_get_src(&err->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &local), 0);
    ip6_hdr_get_dst(&err->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
    /* The offending datagram is quoted after the 8-byte ICMPv6 header. */
    ck_assert_uint_eq(err->data[4] >> 4, 6);
}
END_TEST

/* An unrecognised Next Header draws Parameter Problem code 1, with the
 * pointer at the Next Header field - octet 6 of the IPv6 header (RFC 4443
 * section 3.4). */
START_TEST(test_icmp6_parameter_problem_points_at_the_bad_octet)
{
    struct wolfIP s;
    struct wolfIP_icmp6_packet *err;
    uint8_t staging[LINK_MTU];
    uint8_t body[8];
    uint64_t now = 0;
    uint32_t pointer;
    ip6 local;
    ip6 peer;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    memset(body, 0xAB, sizeof(body));
    mock_link_capture_reset();
    /* 253 is reserved for experimentation (RFC 3692) and is not a protocol
     * this stack knows. */
    (void)sock6_deliver_raw6(&s, &peer, &local, 253, body, sizeof(body));

    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);
    ck_assert_uint_eq(err->type, ICMP6_PARAM_PROBLEM);
    ck_assert_uint_eq(err->code, ICMP6_PARAM_NEXTHDR);
    pointer = ((uint32_t)err->data[0] << 24) | ((uint32_t)err->data[1] << 16) |
              ((uint32_t)err->data[2] << 8) | err->data[3];
    ck_assert_uint_eq(pointer, 6);
}
END_TEST

/* RFC 4443 section 2.4 (e.1): never in response to another error message,
 * or two nodes sustain the exchange forever. */
START_TEST(test_icmp6_error_is_not_sent_in_response_to_an_error)
{
    struct wolfIP s;
    uint8_t body[16];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    /* An ICMPv6 error carrying an unroutable inner packet. Delivered by
     * hand rather than through icmp6_input(), because what is being pinned
     * down is the generator's own rule. */
    memset(body, 0, sizeof(body));
    body[0] = ICMP6_DEST_UNREACH;
    body[1] = ICMP6_DST_NO_ROUTE;
    mock_link_capture_reset();
    {
        uint8_t frame[LINK_MTU];
        struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;

        memset(frame, 0, sizeof(frame));
        ip6_hdr_set_vtf(pkt, 0, 0);
        pkt->payload_len = ee16(sizeof(body));
        pkt->next_hdr = IP6_NEXTHDR_ICMPV6;
        pkt->hop_limit = 64;
        ip6_hdr_set_src(pkt, &peer);
        ip6_hdr_set_dst(pkt, &local);
        memcpy(pkt->data, body, sizeof(body));
        icmp6_send_error(&s, TEST_PRIMARY_IF, pkt,
                         (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                    sizeof(body)),
                         ICMP6_DEST_UNREACH, ICMP6_DST_PORT_UNREACH, 0);
    }
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* An informational ICMPv6 message is not an error, so it may provoke
     * one - otherwise nothing addressed by ping could ever be reported. */
    {
        uint8_t frame[LINK_MTU];
        struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;

        memset(frame, 0, sizeof(frame));
        ip6_hdr_set_vtf(pkt, 0, 0);
        pkt->payload_len = ee16(sizeof(body));
        pkt->next_hdr = IP6_NEXTHDR_ICMPV6;
        pkt->hop_limit = 64;
        ip6_hdr_set_src(pkt, &peer);
        ip6_hdr_set_dst(pkt, &local);
        pkt->data[0] = ICMP6_ECHO_REQUEST;
        mock_link_capture_reset();
        icmp6_send_error(&s, TEST_PRIMARY_IF, pkt,
                         (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                    sizeof(body)),
                         ICMP6_DEST_UNREACH, ICMP6_DST_ADDR_UNREACH, 0);
    }
    ck_assert_uint_gt(last_frame_sent_size, 0);
}
END_TEST

/* RFC 4443 section 2.4 (e.2)/(e.3): no error for a multicast destination,
 * except Packet Too Big and Parameter Problem code 2. This is the rule that
 * stops multicast amplification. And (e.5): no error to a source that does
 * not name a single node. */
START_TEST(test_icmp6_error_suppression_rules)
{
    struct wolfIP s;
    uint8_t frame[LINK_MTU];
    struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;
    uint64_t now = 0;
    uint32_t flen = (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN + 8);
    ip6 local;
    ip6 peer;
    ip6 group;
    ip6 unspec;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ip6_set_all_nodes(&group);
    ip6_set_unspecified(&unspec);

    memset(frame, 0, sizeof(frame));
    ip6_hdr_set_vtf(pkt, 0, 0);
    pkt->payload_len = ee16(8);
    pkt->next_hdr = IP6_NEXTHDR_UDP;
    pkt->hop_limit = 64;

    /* Multicast destination: suppressed. */
    ip6_hdr_set_src(pkt, &peer);
    ip6_hdr_set_dst(pkt, &group);
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_DEST_UNREACH,
                     ICMP6_DST_PORT_UNREACH, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* ...but Packet Too Big is allowed, or multicast path MTU discovery
     * could not work. */
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_PACKET_TOO_BIG, 0,
                     1280);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    /* ...and so is Parameter Problem code 2, which reports an option the
     * sender has to hear about. */
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_PARAM_PROBLEM,
                     ICMP6_PARAM_OPTION, 40);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    /* Parameter Problem code 1 to a multicast destination is not. */
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_PARAM_PROBLEM,
                     ICMP6_PARAM_NEXTHDR, 6);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* A multicast source names no single node, so there is nobody to tell. */
    ip6_hdr_set_src(pkt, &group);
    ip6_hdr_set_dst(pkt, &local);
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_DEST_UNREACH,
                     ICMP6_DST_PORT_UNREACH, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* Neither does the unspecified address. */
    ip6_hdr_set_src(pkt, &unspec);
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_DEST_UNREACH,
                     ICMP6_DST_PORT_UNREACH, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* RFC 4443 section 2.4 (c): as much of the offending packet as fits without
 * the whole message exceeding the minimum IPv6 MTU. Unlike ICMPv4's fixed 8
 * bytes, this is deliberately as much as possible. */
START_TEST(test_icmp6_error_quotes_as_much_as_fits_in_min_mtu)
{
    struct wolfIP s;
    struct wolfIP_icmp6_packet *err;
    static uint8_t staging[LINK_MTU];
    static uint8_t big[LINK_MTU];
    uint8_t frame[LINK_MTU];
    struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;
    uint64_t now = 0;
    uint16_t body_len = 1200;
    uint32_t flen;
    ip6 local;
    ip6 peer;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    memset(big, 0x7E, sizeof(big));
    memset(frame, 0, sizeof(frame));
    ip6_hdr_set_vtf(pkt, 0, 0);
    pkt->payload_len = ee16(body_len);
    pkt->next_hdr = IP6_NEXTHDR_UDP;
    pkt->hop_limit = 64;
    ip6_hdr_set_src(pkt, &peer);
    ip6_hdr_set_dst(pkt, &local);
    memcpy(pkt->data, big, body_len);
    flen = (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + body_len;

    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_DEST_UNREACH,
                     ICMP6_DST_PORT_UNREACH, 0);
    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);

    /* The whole datagram, our own IPv6 header included, is capped at 1280. */
    ck_assert_uint_le(last_frame_sent_size - ETH_HEADER_LEN, IP6_MIN_MTU);
    /* And it is the cap that bound it, not the offending packet: the
     * quotation had more to give. */
    ck_assert_uint_eq(last_frame_sent_size - ETH_HEADER_LEN, IP6_MIN_MTU);
    ck_assert_uint_eq(ee16(err->ip6.payload_len),
                      IP6_MIN_MTU - IP6_HEADER_LEN);

    /* A short offending packet is quoted whole, with no padding. */
    pkt->payload_len = ee16(8);
    flen = (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN + 8);
    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_DEST_UNREACH,
                     ICMP6_DST_PORT_UNREACH, 0);
    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);
    ck_assert_uint_eq(ee16(err->ip6.payload_len),
                      ICMP6_ECHO_MIN_LEN + IP6_HEADER_LEN + 8);
}
END_TEST

/* Packet Too Big carries the MTU in the type-specific word - the only path
 * MTU signal IPv6 has, since routers never fragment (RFC 4443 s3.2). Time
 * Exceeded carries a zero one (RFC 4443 s3.3). Both are generated by a
 * router; this stack does not forward IPv6 yet, so what is pinned here is
 * the message itself. */
START_TEST(test_icmp6_packet_too_big_and_time_exceeded_wire_format)
{
    struct wolfIP s;
    struct wolfIP_icmp6_packet *err;
    uint8_t staging[LINK_MTU];
    uint8_t frame[LINK_MTU];
    struct wolfIP_ip6_packet *pkt = (struct wolfIP_ip6_packet *)frame;
    uint64_t now = 0;
    uint32_t flen = (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN + 8);
    uint32_t word;
    ip6 local;
    ip6 peer;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    memset(frame, 0, sizeof(frame));
    ip6_hdr_set_vtf(pkt, 0, 0);
    pkt->payload_len = ee16(8);
    pkt->next_hdr = IP6_NEXTHDR_UDP;
    pkt->hop_limit = 64;
    ip6_hdr_set_src(pkt, &peer);
    ip6_hdr_set_dst(pkt, &local);

    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_PACKET_TOO_BIG, 0,
                     IP6_MIN_MTU);
    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);
    ck_assert_uint_eq(err->type, ICMP6_PACKET_TOO_BIG);
    ck_assert_uint_eq(err->code, 0);
    word = ((uint32_t)err->data[0] << 24) | ((uint32_t)err->data[1] << 16) |
           ((uint32_t)err->data[2] << 8) | err->data[3];
    ck_assert_uint_eq(word, IP6_MIN_MTU);

    mock_link_capture_reset();
    icmp6_send_error(&s, TEST_PRIMARY_IF, pkt, flen, ICMP6_TIME_EXCEEDED,
                     ICMP6_TIME_HOP_LIMIT, 0);
    err = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(err);
    ck_assert_uint_eq(err->type, ICMP6_TIME_EXCEEDED);
    ck_assert_uint_eq(err->code, ICMP6_TIME_HOP_LIMIT);
    word = ((uint32_t)err->data[0] << 24) | ((uint32_t)err->data[1] << 16) |
           ((uint32_t)err->data[2] << 8) | err->data[3];
    ck_assert_uint_eq(word, 0);
}
END_TEST

/* RFC 4443 section 2.4 (b): an unknown informational message is silently
 * discarded; an unknown error message is passed to the upper layer. */
START_TEST(test_icmp6_unknown_types_follow_the_error_split)
{
    struct wolfIP s;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);

    /* Type 200: informational, unknown. Discarded, and nothing is sent
     * back - a node that cannot interpret it has nothing to say. */
    mock_link_capture_reset();
    sock6_deliver_icmp6_msg(&s, &peer, &local, 200, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    /* Type 100: an error, unknown. Must reach the application. */
    mock_link_capture_reset();
    sock6_deliver_icmp6_msg(&s, &peer, &local, 100, 0);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 0);
    ck_assert_uint_eq(buf[0], 100);
    /* And it must not have provoked a reply of its own. */
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* An ICMPv6 socket sends an Echo Request and reads the Reply, with the peer
 * reported as a sockaddr_in6. */
START_TEST(test_icmp6_socket_echo_roundtrip)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    struct wolfIP_icmp6_packet *sent;
    uint8_t staging[LINK_MTU];
    uint8_t req[12];
    uint8_t buf[64];
    uint64_t now = 0;
    uint16_t sock_id;
    ip6 local;
    ip6 peer;
    ip6 got;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);

    memset(req, 0, sizeof(req));
    req[0] = ICMP6_ECHO_REQUEST;
    req[1] = 0;
    /* identifier 0xBEEF, sequence 1 */
    req[4] = 0xBE; req[5] = 0xEF;
    req[6] = 0x00; req[7] = 0x01;
    memcpy(req + 8, "abcd", 4);

    sock6_addr(&dst, S6_PEER, 0);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, req, sizeof(req), 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), (int)sizeof(req));
    now += 100;
    wolfIP_poll(&s, now);

    sent = sock6_last_icmp6(staging);
    ck_assert_ptr_nonnull(sent);
    ck_assert_uint_eq(sent->ip6.next_hdr, IP6_NEXTHDR_ICMPV6);
    ck_assert_uint_eq(sent->type, ICMP6_ECHO_REQUEST);
    ck_assert_uint_eq(ee16(sent->ip6.payload_len), sizeof(req));
    /* The stack computes the checksum: it covers the pseudo-header, so the
     * application cannot have done it before source selection. */
    ck_assert_uint_ne(sent->csum, 0);
    ip6_hdr_get_dst(&sent->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
    /* The identifier belongs to the socket, not to the application: an
     * unclaimed socket is given a free one and it is stamped into the
     * request, whatever the application wrote there. Same as the IPv4 ICMP
     * socket, which calls icmp_set_echo_id() unconditionally - and what
     * makes the identifier usable for demultiplexing replies at all. */
    sock_id = s.icmpsockets[SOCKET_UNMARK(fd)].src_port;
    ck_assert_uint_ne(sock_id, 0);
    ck_assert_uint_eq((unsigned)((sent->data[0] << 8) | sent->data[1]),
                      sock_id);

    /* A reply carrying the identifier the application asked for, which the
     * socket does not own, is not this socket's. */
    if (sock_id != 0xBEEF) {
        sock6_deliver_icmp6_echo(&s, &peer, &local, ICMP6_ECHO_REPLY,
                                 0xBEEF, 1);
        ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0,
                                              NULL, NULL), -WOLFIP_EAGAIN);
    }

    /* Answer it with the identifier that went out. */
    sock6_deliver_icmp6_echo(&s, &peer, &local, ICMP6_ECHO_REPLY, sock_id, 1);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          &fromlen), 0);
    ck_assert_uint_eq(buf[0], ICMP6_ECHO_REPLY);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
    memcpy(got.addr, &from.sin6_addr, 16);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
}
END_TEST

/* A reply carrying somebody else's identifier belongs to somebody else. */
START_TEST(test_icmp6_socket_filters_on_the_echo_identifier)
{
    struct wolfIP s;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);
    s.icmpsockets[SOCKET_UNMARK(fd)].src_port = 0x1234;

    sock6_deliver_icmp6_echo(&s, &peer, &local, ICMP6_ECHO_REPLY, 0x9999, 1);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    sock6_deliver_icmp6_echo(&s, &peer, &local, ICMP6_ECHO_REPLY, 0x1234, 1);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 0);
    ck_assert_uint_eq(buf[0], ICMP6_ECHO_REPLY);
}
END_TEST

/* An error message reaches the socket whatever identifier it carries: an
 * error quotes the packet that caused it and has no identifier of its own,
 * so filtering on one would hide exactly the reports worth having. */
START_TEST(test_icmp6_socket_receives_errors_regardless_of_identifier)
{
    struct wolfIP s;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);
    s.icmpsockets[SOCKET_UNMARK(fd)].src_port = 0x1234;

    mock_link_capture_reset();
    sock6_deliver_icmp6_msg(&s, &peer, &local, ICMP6_DEST_UNREACH,
                            ICMP6_DST_PORT_UNREACH);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 0);
    ck_assert_uint_eq(buf[0], ICMP6_DEST_UNREACH);
    ck_assert_uint_eq(buf[1], ICMP6_DST_PORT_UNREACH);
}
END_TEST

/* An AF_INET ICMP socket must never be handed an ICMPv6 message: the two
 * are different protocols with different type numbering. */
START_TEST(test_icmp6_af_inet_icmp_socket_never_receives_icmpv6)
{
    struct wolfIP s;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_ge(fd, 0);

    sock6_deliver_icmp6_echo(&s, &peer, &local, ICMP6_ECHO_REPLY, 0, 1);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST


/* =========================================================================
 * 7. Dual stack: v4-mapped addresses on an AF_INET6 socket
 * ========================================================================= */

/* The framing is decided by the destination, not by the socket domain: a
 * v4-mapped destination goes out as a 20-byte IPv4 header, not a 40-byte
 * IPv6 one. The pending requirement calls this the central correctness risk
 * of the dual-stack design, and it is - the two differ only in a header the
 * application never sees. */
START_TEST(test_sock6_v4_mapped_destination_is_framed_as_ipv4)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_ip_packet *sent;
    uint8_t staging[LINK_MTU];
    const uint8_t peer_mac[6] = {0x02, 0xDD, 0, 0, 0, 1};
    uint64_t now = 0;
    ip6 mapped;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    /* The IPv4 peer has to be resolvable, or the datagram waits for ARP. */
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_PRIMARY_IF, NULL, NULL),
                     -WOLFIP_EINVAL);
    arp_store_neighbor(&s, TEST_PRIMARY_IF, atoip4("192.168.10.1"),
                       (uint8_t *)peer_mac);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    ip6_set_v4mapped(&mapped, atoip4("192.168.10.1"));
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = ee16(9100);
    memcpy(&dst.sin6_addr, mapped.addr, 16);

    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "v4", 2, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 2);
    now += 100;
    wolfIP_poll(&s, now);

    /* An IPv4 frame: 20-byte header, IPv4 ethertype, IPv4 addresses. */
    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN +
                                 UDP_HEADER_LEN + 2));
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    sent = (struct wolfIP_ip_packet *)staging;
    ck_assert_uint_eq(ee16(sent->eth.type), ETH_TYPE_IP);
    ck_assert_uint_eq(sent->ver_ihl >> 4, 4);
    ck_assert_uint_eq(ee32(sent->dst), atoip4("192.168.10.1"));
}
END_TEST

/* The same socket reports that peer back as ::ffff:a.b.c.d, because an
 * AF_INET6 application parses one address type. A sockaddr_in here would be
 * read as a sockaddr_in6 whose family and port lined up and whose address
 * did not. */
START_TEST(test_sock6_v4_mapped_peer_is_reported_as_mapped)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    uint8_t frame[LINK_MTU];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)frame;
    struct wolfIP_ll_dev *ll;
    union transport_pseudo_header ph;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 reported;
    uint16_t udp_len = UDP_HEADER_LEN + 3;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    /* The dual-stack wildcard: :: binds the IPv4 wildcard too. */
    sock6_addr(&bind_addr, NULL, 9200);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(udp->ip.eth.dst, ll->mac, 6);
    udp->ip.eth.type = ee16(ETH_TYPE_IP);
    udp->ip.ver_ihl = 0x45;
    udp->ip.len = ee16(IP_HEADER_LEN + udp_len);
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.src = ee32(atoip4("192.168.10.1"));
    udp->ip.dst = ee32(atoip4("192.168.10.2"));
    iphdr_set_checksum(&udp->ip);
    udp->src_port = ee16(6100);
    udp->dst_port = ee16(9200);
    udp->len = ee16(udp_len);
    udp->csum = 0;
    memcpy(udp->data, "abc", 3);
    ph.ph.src = udp->ip.src;
    ph.ph.dst = udp->ip.dst;
    ph.ph.zero = 0;
    ph.ph.proto = WI_IPPROTO_UDP;
    ph.ph.len = udp->len;
    udp->csum = ee16(transport_checksum(&ph, &udp->src_port));
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN) + udp_len);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          &fromlen), 3);
    ck_assert_int_eq(memcmp(buf, "abc", 3), 0);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
    ck_assert_uint_eq(fromlen, sizeof(struct wolfIP_sockaddr_in6));
    ck_assert_uint_eq(ee16(from.sin6_port), 6100);
    memcpy(reported.addr, &from.sin6_addr, 16);
    ck_assert_int_eq(ip6_is_v4mapped(&reported), 1);
    ck_assert_uint_eq(ip6_get_v4mapped(&reported), atoip4("192.168.10.1"));
}
END_TEST

/* IPV6_V6ONLY means what it says: a v4-mapped destination is refused, not
 * quietly sent as IPv4. */
START_TEST(test_sock6_v6only_socket_rejects_a_v4_mapped_destination)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    uint64_t now = 0;
    ip6 mapped;
    int fd;
    int on = 1;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, fd, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);

    ip6_set_v4mapped(&mapped, atoip4("192.168.10.1"));
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = ee16(9300);
    memcpy(&dst.sin6_addr, mapped.addr, 16);

    ck_assert_int_lt(wolfIP_sock_sendto(&s, fd, "no", 2, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 0);
    ck_assert_int_lt(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);

    /* A real IPv6 destination is of course still fine. */
    sock6_addr(&dst, S6_PEER, 9300);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "ok", 2, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 2);
}
END_TEST


/* =========================================================================
 * 8. Family confusion on paths shared with IPv4
 * ========================================================================= */

/* An IPv6 segment that reaches one of the in-loop reset sites must draw an
 * IPv6 reset. The shared state machine sees a segment pointer aliased 20
 * bytes into the frame, whose `ip` member overlaps the IPv6 addresses, so
 * building an IPv4 reset from it would emit a frame whose destination MAC
 * and IPv4 addresses are bytes the sender chose. */
START_TEST(test_sock6_tcp_listener_reset_is_framed_as_ipv6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    ip6 got;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8100);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, fd, 1), 0);

    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    /* An ACK with no SYN to a listening port: RFC 9293 3.10.7.2 says reset,
     * and this is the site that reaches tcp_send_reset_reply() from inside
     * the socket loop. */
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 41000, 8100, 0x3000, 0x4000,
                      TCP_FLAG_ACK, NULL, 0);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    seg = (struct wolfIP_tcp6_seg *)staging;
    ck_assert_uint_eq(ee16(seg->ip6.eth.type), ETH_TYPE_IPV6);
    ck_assert_uint_eq(ip6_hdr_version(&seg->ip6), 6);
    ck_assert_uint_eq(seg->ip6.next_hdr, IP6_NEXTHDR_TCP);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_RST, TCP_FLAG_RST);
    ip6_hdr_get_dst(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
    ip6_hdr_get_src(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &local), 0);
}
END_TEST

/* The same for an unacceptable ACK in SYN_SENT, which is the second
 * in-loop reset site. */
START_TEST(test_sock6_tcp_syn_sent_reset_is_framed_as_ipv6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    uint16_t sport;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&dst, S6_PEER, 80);
    (void)wolfIP_sock_connect(&s, fd, (struct wolfIP_sockaddr *)&dst,
                              sizeof(dst));
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_SYN_SENT);
    sport = s.tcpsockets[SOCKET_UNMARK(fd)].src_port;
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ip6_copy(&local, &s.tcpsockets[SOCKET_UNMARK(fd)].local_ip6);

    /* An ACK the socket never sent anything to justify. */
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 80, sport, 0x9000, 0xDEADBEEF,
                      TCP_FLAG_ACK, NULL, 0);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    seg = (struct wolfIP_tcp6_seg *)staging;
    ck_assert_uint_eq(ee16(seg->ip6.eth.type), ETH_TYPE_IPV6);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_RST, TCP_FLAG_RST);
}
END_TEST

/* A full timer heap leaves the SYN with no retransmit timer: the IPv6 connect
 * arm must roll back to CLOSED with the SYN dequeued, as the IPv4 arm does,
 * rather than park the socket in SYN_SENT where every later connect() reports
 * EAGAIN forever. */
START_TEST(test_sock6_tcp_connect_timer_heap_full_rolls_back)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_timer t = {0};
    struct tsocket *ts;
    uint64_t now = 0;
    int fd;
    int i;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(fd)];
    t.cb = tcp_rto_cb;
    for (i = 0; i < MAX_TIMERS; i++) {
        t.arg = (void *)(intptr_t)i;
        t.expires = s.last_tick + 100000 + i;
        if (timers_binheap_insert(&s.timers, t) < 0)
            break;
    }
    sock6_addr(&dst, S6_PEER, 80);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSED);
    ck_assert_uint_eq(fifo_len(&ts->sock.tcp.txbuf), 0);
}
END_TEST

/* An explicitly bound source port is kept by connect(), whatever its value.
 * The IPv4 arm never touches a bound port; the IPv6 arm must not shift a
 * privileged one up by 1024 either. */
START_TEST(test_sock6_tcp_connect_keeps_bound_low_port)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind6;
    struct wolfIP_sockaddr_in6 dst;
    struct tsocket *ts;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(fd)];
    sock6_addr(&bind6, NULL, 600);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd, (struct wolfIP_sockaddr *)&bind6,
                                      sizeof(bind6)), 0);
    sock6_addr(&dst, S6_PEER, 80);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    ck_assert_uint_eq(ts->src_port, 600);
}
END_TEST

/* IPV6_V6ONLY has to hold on the receive path too. A socket that asked for
 * IPv6 only must not be handed IPv4 datagrams, and must not reserve the
 * IPv4 port either - it does not occupy that address space. */
START_TEST(test_sock6_v6only_wildcard_receives_no_ipv4)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind6;
    struct wolfIP_sockaddr_in sin4;
    uint8_t frame[LINK_MTU];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)frame;
    struct wolfIP_ll_dev *ll;
    union transport_pseudo_header ph;
    uint8_t buf[32];
    uint64_t now = 0;
    uint16_t udp_len = UDP_HEADER_LEN + 2;
    int fd6;
    int fd4;
    int on = 1;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd6 = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd6, 0);
    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, fd6, WOLFIP_SOL_IPV6,
                                            WOLFIP_IPV6_V6ONLY, &on,
                                            sizeof(on)), 0);
    sock6_addr(&bind6, NULL, 9400);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd6,
                                      (struct wolfIP_sockaddr *)&bind6,
                                      sizeof(bind6)), 0);

    /* The IPv4 wildcard on the same port is still free, because the
     * IPv6-only socket does not occupy it. */
    fd4 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd4, 0);
    memset(&sin4, 0, sizeof(sin4));
    sin4.sin_family = AF_INET;
    sin4.sin_port = ee16(9400);
    sin4.sin_addr.s_addr = ee32(IPADDR_ANY);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd4,
                                      (struct wolfIP_sockaddr *)&sin4,
                                      sizeof(sin4)), 0);

    /* An IPv4 datagram to that port belongs to the AF_INET socket alone. */
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(udp->ip.eth.dst, ll->mac, 6);
    udp->ip.eth.type = ee16(ETH_TYPE_IP);
    udp->ip.ver_ihl = 0x45;
    udp->ip.len = ee16(IP_HEADER_LEN + udp_len);
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.src = ee32(atoip4("192.168.10.1"));
    udp->ip.dst = ee32(atoip4("192.168.10.2"));
    iphdr_set_checksum(&udp->ip);
    udp->src_port = ee16(6200);
    udp->dst_port = ee16(9400);
    udp->len = ee16(udp_len);
    udp->csum = 0;
    memcpy(udp->data, "v4", 2);
    ph.ph.src = udp->ip.src;
    ph.ph.dst = udp->ip.dst;
    ph.ph.zero = 0;
    ph.ph.proto = WI_IPPROTO_UDP;
    ph.ph.len = udp->len;
    udp->csum = ee16(transport_checksum(&ph, &udp->src_port));
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN) + udp_len);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd6, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd4, buf, sizeof(buf), 0, NULL,
                                          NULL), 2);

    /* ...and IPv6 still reaches the IPv6-only socket. */
    {
        ip6 local6;

        ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local6), 0);
        sock6_deliver_udp(&s, S6_PEER, &local6, 6200, 9400, "v6", 2);
        ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd6, buf, sizeof(buf), 0,
                                              NULL, NULL), 2);
    }
}
END_TEST

/* ICMP and ICMPv6 are different protocols sharing one socket pool. An
 * AF_INET6 socket must never be handed an ICMPv4 message - the converse of
 * test_icmp6_af_inet_icmp_socket_never_receives_icmpv6. */
START_TEST(test_icmp6_socket_never_receives_icmpv4)
{
    struct wolfIP s;
    uint8_t frame[LINK_MTU];
    struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)frame;
    struct wolfIP_ll_dev *ll;
    uint8_t buf[64];
    uint64_t now = 0;
    uint32_t total_len = (uint32_t)IP_HEADER_LEN + 8u;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(icmp->ip.eth.dst, ll->mac, 6);
    icmp->ip.eth.type = ee16(ETH_TYPE_IP);
    icmp->ip.ver_ihl = 0x45;
    icmp->ip.len = ee16((uint16_t)total_len);
    icmp->ip.ttl = 64;
    icmp->ip.proto = WI_IPPROTO_ICMP;
    icmp->ip.src = ee32(atoip4("192.168.10.1"));
    icmp->ip.dst = ee32(atoip4("192.168.10.2"));
    iphdr_set_checksum(&icmp->ip);
    icmp->type = ICMP_ECHO_REPLY;
    icmp->code = 0;
    icmp->csum = 0;
    icmp->csum = ee16(icmp_checksum(icmp, (uint16_t)(total_len - IP_HEADER_LEN)));
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)ETH_HEADER_LEN + total_len);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST


/* =========================================================================
 * 9. Stale family state when a dual-stack socket changes peer
 * ========================================================================= */

/* Re-connecting from an IPv6 peer to a v4-mapped one must move the socket
 * back to IPv4. The mapped arm builds a sockaddr_in and recurses, and if it
 * leaves peer_is_v6 set the next send goes out over IPv6 to the address the
 * socket used to be connected to. */
START_TEST(test_sock6_reconnect_to_mapped_peer_clears_ipv6_state)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_ip_packet *sent;
    uint8_t staging[LINK_MTU];
    const uint8_t peer_mac[6] = {0x02, 0xDD, 0, 0, 0, 2};
    uint64_t now = 0;
    ip6 mapped;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    arp_store_neighbor(&s, TEST_PRIMARY_IF, atoip4("192.168.10.1"),
                       (uint8_t *)peer_mac);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    /* First an IPv6 peer. */
    sock6_addr(&dst, S6_PEER, 9500);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);
    ck_assert_uint_eq(s.udpsockets[SOCKET_UNMARK(fd)].peer_is_v6, 1);

    /* Then a v4-mapped one on the same socket. */
    ip6_set_v4mapped(&mapped, atoip4("192.168.10.1"));
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = ee16(9501);
    memcpy(&dst.sin6_addr, mapped.addr, 16);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);
    ck_assert_uint_eq(s.udpsockets[SOCKET_UNMARK(fd)].peer_is_v6, 0);

    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_send(&s, fd, "m", 1, 0), 1);
    now += 100;
    wolfIP_poll(&s, now);

    /* It must leave as IPv4, addressed to the new peer. */
    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN +
                                 UDP_HEADER_LEN + 1));
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    sent = (struct wolfIP_ip_packet *)staging;
    ck_assert_uint_eq(ee16(sent->eth.type), ETH_TYPE_IP);
    ck_assert_uint_eq(ee32(sent->dst), atoip4("192.168.10.1"));
}
END_TEST

/* A connected socket filters by peer. One connected to an IPv4 peer has no
 * IPv6 peer to compare against, so it must reject IPv6 datagrams outright
 * rather than treating "no IPv6 peer" as "any IPv6 peer". */
START_TEST(test_sock6_socket_connected_to_v4_peer_rejects_ipv6)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 mapped;
    ip6 local;
    uint16_t sport;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    ip6_set_v4mapped(&mapped, atoip4("192.168.10.1"));
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = ee16(9600);
    memcpy(&dst.sin6_addr, mapped.addr, 16);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), 0);
    /* The ephemeral source port is assigned on the first send, not by
     * connect(), so send once to give the socket an identity to match. */
    ck_assert_int_eq(wolfIP_sock_send(&s, fd, "q", 1, 0), 1);
    sport = s.udpsockets[SOCKET_UNMARK(fd)].src_port;
    ck_assert_uint_ne(sport, 0);

    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 9600, sport, "no", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);
}
END_TEST

/* A datagram addressed to a multicast group reaches every host on the link.
 * Without group membership there is nothing that says this socket wanted
 * it, so it must not be delivered - the IPv4 path requires mcast_is_joined()
 * and tcp6_input() drops multicast outright. */
START_TEST(test_sock6_udp_multicast_destination_is_not_delivered)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint8_t buf[32];
    uint64_t now = 0;
    ip6 group;
    ip6 local;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, NULL, 9700);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    /* all-nodes, which every interface is implicitly a member of, and an
     * arbitrary group nobody asked for. Neither carries UDP for us. */
    ip6_set_all_nodes(&group);
    sock6_deliver_udp(&s, S6_PEER, &group, 6300, 9700, "mc", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    ck_assert_int_eq(atoip6("ff02::1234", &group), 0);
    sock6_deliver_udp(&s, S6_PEER, &group, 6300, 9700, "mc", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    /* A unicast datagram to one of our own addresses still arrives. */
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 6300, 9700, "uc", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 2);
}
END_TEST

/* =========================================================================
 * 12. Review findings
 * ========================================================================= */

/* A stray ACK to a listening port is reset (RFC 9293 3.10.7.2) unless one of
 * the listener's own accepted children already owns that connection. The
 * ownership test used to compare the IPv4 address fields, which for an IPv6
 * connection are IPADDR_ANY both in the flow and on the socket: every child
 * on the port therefore matched whatever its peer, and a stray ACK from a
 * stranger was silently swallowed instead of reset. */
START_TEST(test_sock6_tcp_listener_resets_stray_ack_from_another_peer)
{
    const uint8_t peer2_mac[6] = {0x02, 0xEE, 0x00, 0x00, 0x00, 0x02};
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    struct wolfIP_tcp6_seg *seg;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 peer2;
    ip6 local;
    ip6 got;
    int listen_fd;
    int conn_fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6("2001:db8:5::a", &peer2), 0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_PRIMARY_IF, &peer2,
                                             peer2_mac), 0);

    listen_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8200);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    /* Complete a connection from S6_PEER:41100 so the listener has a child
     * holding exactly the port pair the stray ACK below will carry. */
    sock6_deliver_tcp(&s, &peer, &local, 41100, 8200, 0x3000, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(seg->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK),
                      TCP_FLAG_SYN | TCP_FLAG_ACK);
    /* Complete the handshake so the connection is ESTABLISHED before accept(). */
    sock6_deliver_tcp(&s, &peer, &local, 41100, 8200, 0x3001,
                      ee32(seg->seq) + 1, TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    conn_fd = wolfIP_sock_accept(&s, listen_fd,
                                 (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_ge(conn_fd, 0);
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(conn_fd)].sock.tcp.state,
                     TCP_ESTABLISHED);
    /* Let the child flush any handshake ACK it owes, so the reset below is
     * the last frame on the wire. */
    now += 100;
    wolfIP_poll(&s, now);

    /* Same ports, different peer: nothing here owns that connection, so the
     * listener must reset it. */
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer2, &local, 41100, 8200, 0x7000, 0x8000,
                      TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    ck_assert_uint_eq(ee16(seg->ip6.eth.type), ETH_TYPE_IPV6);
    ck_assert_uint_eq(seg->flags & TCP_FLAG_RST, TCP_FLAG_RST);
    ip6_hdr_get_dst(&seg->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer2), 0);

    /* The child's own peer is a different matter: that connection is owned,
     * and the listener stays quiet. */
    mock_link_capture_reset();
    sock6_deliver_tcp(&s, &peer, &local, 41100, 8200, 0x3001,
                      ee32(seg->ack), TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    seg = sock6_last_tcp(staging);
    if (seg != NULL)
        ck_assert_uint_eq(seg->flags & TCP_FLAG_RST, 0);
}
END_TEST

/* An incoming IPv6 SYN records the peer on the listening socket itself.
 * Reverting that socket to LISTEN has to undo it: the family belongs to the
 * connection, not to the listener, and a dual-stack listener left flagged
 * IPv6 framed the next connection's SYN-ACK as IPv6 and aimed it at the
 * previous peer. */
START_TEST(test_sock6_tcp_listener_revert_clears_the_ipv6_peer)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    struct wolfIP_tcp_seg *seg4;
    struct wolfIP_tcp6_seg *seg;
    uint8_t frame[LINK_MTU];
    uint8_t staging[LINK_MTU];
    struct wolfIP_tcp_seg *syn4 = (struct wolfIP_tcp_seg *)frame;
    union transport_pseudo_header ph;
    struct wolfIP_ll_dev *ll;
    const struct tsocket *listener;
    uint64_t now = 0;
    ip6 peer;
    ip6 local;
    int listen_fd;
    int conn_fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    /* A wildcard AF_INET6 bind, so the listener is dual-stack. */
    listen_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    sock6_addr(&bind_addr, NULL, 8201);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    sock6_deliver_tcp(&s, &peer, &local, 41200, 8201, 0x5000, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    /* Complete the handshake so accept() has an ESTABLISHED connection. */
    seg = sock6_last_tcp(staging);
    ck_assert_ptr_nonnull(seg);
    sock6_deliver_tcp(&s, &peer, &local, 41200, 8201, 0x5001,
                      ee32(seg->seq) + 1, TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    conn_fd = wolfIP_sock_accept(&s, listen_fd,
                                 (struct wolfIP_sockaddr *)&from, &fromlen);
    ck_assert_int_ge(conn_fd, 0);

    /* accept() hands the connection to the child and reverts the listener:
     * no peer of any family may survive that. */
    listener = &s.tcpsockets[SOCKET_UNMARK(listen_fd)];
    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);
    ck_assert_uint_eq(listener->peer_is_v6, 0);
    ck_assert_int_eq(ip6_is_unspecified(&listener->remote_ip6), 1);
    ck_assert_uint_eq(listener->remote_ip, 0);

    /* The consequence that matters: an IPv4 connection to the same
     * dual-stack listener is answered over IPv4. */
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(syn4->ip.eth.dst, ll->mac, 6);
    memset(syn4->ip.eth.src, 0x22, 6);
    syn4->ip.eth.type = ee16(ETH_TYPE_IP);
    syn4->ip.ver_ihl = 0x45;
    syn4->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    syn4->ip.ttl = 64;
    syn4->ip.proto = WI_IPPROTO_TCP;
    syn4->ip.src = ee32(atoip4("192.168.10.1"));
    syn4->ip.dst = ee32(atoip4("192.168.10.2"));
    iphdr_set_checksum(&syn4->ip);
    syn4->src_port = ee16(41201);
    syn4->dst_port = ee16(8201);
    syn4->seq = ee32(0x6000);
    syn4->ack = 0;
    syn4->hlen = (uint8_t)(TCP_HEADER_LEN << 2);
    syn4->flags = TCP_FLAG_SYN;
    syn4->win = ee16(8192);
    syn4->csum = 0;
    ph.ph.src = syn4->ip.src;
    ph.ph.dst = syn4->ip.dst;
    ph.ph.zero = 0;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(TCP_HEADER_LEN);
    syn4->csum = ee16(transport_checksum(&ph, &syn4->src_port));

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    now += 100;
    wolfIP_poll(&s, now);

    /* The SYN-ACK waits on ARP for the IPv4 peer: answer it, then let the
     * queued segment go out so the frame under test is the SYN-ACK itself. */
    {
        uint8_t arp_frame[sizeof(struct arp_packet)];
        struct arp_packet *arp = (struct arp_packet *)arp_frame;
        const uint8_t v4_mac[6] = {0x02, 0xEE, 0x00, 0x00, 0x00, 0x04};

        memset(arp_frame, 0, sizeof(arp_frame));
        memcpy(arp->eth.dst, ll->mac, 6);
        memcpy(arp->eth.src, v4_mac, 6);
        arp->eth.type = ee16(ETH_TYPE_ARP);
        arp->htype = ee16(1);
        arp->ptype = ee16(0x0800);
        arp->hlen = 6;
        arp->plen = 4;
        arp->opcode = ee16(ARP_REPLY);
        memcpy(arp->sma, v4_mac, 6);
        arp->sip = ee32(atoip4("192.168.10.1"));
        memcpy(arp->tma, ll->mac, 6);
        arp->tip = ee32(atoip4("192.168.10.2"));
        mock_link_capture_reset();
        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, arp_frame, sizeof(arp_frame));
        now += 100;
        wolfIP_poll(&s, now);
    }

    ck_assert_uint_gt(last_frame_sent_size, 0);
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    seg = (struct wolfIP_tcp6_seg *)staging;
    ck_assert_uint_eq(ee16(seg->ip6.eth.type), ETH_TYPE_IP);
    seg4 = (struct wolfIP_tcp_seg *)staging;
    ck_assert_uint_eq(seg4->ip.proto, WI_IPPROTO_TCP);
    ck_assert_uint_eq(seg4->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK),
                      TCP_FLAG_SYN | TCP_FLAG_ACK);
    ck_assert_uint_eq(ee32(seg4->ip.dst), atoip4("192.168.10.1"));
}
END_TEST

/* An address buffer with no length to go with it is caller error, and the
 * IPv4 arm has always rejected it. The IPv6 dispatch used to run first, so
 * the same call reached udp6_recvfrom()/icmp6_recvfrom(), whose own size
 * check is skipped when addrlen is NULL - a 28-byte sockaddr_in6 written
 * into a buffer of unknown size. */
START_TEST(test_sock6_recvfrom_rejects_an_address_with_no_length)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 local;
    int udp_fd;
    int icmp_fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    udp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(udp_fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 9800);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    sock6_deliver_udp(&s, S6_PEER, &local, 6400, 9800, "v6", 2);

    memset(&from, 0, sizeof(from));
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          NULL), -WOLFIP_EINVAL);
    /* Nothing was written, and the datagram is still there to be read
     * properly. */
    ck_assert_uint_eq(from.sin6_family, 0);
    fromlen = sizeof(from);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          &fromlen), 2);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);

    /* The ICMPv6 arm dispatches the same way and needs the same guard. */
    icmp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                                 WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(icmp_fd, 0);
    sock6_deliver_icmp6_msg(&s, &local, &local, 100, 0);

    memset(&from, 0, sizeof(from));
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, icmp_fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          NULL), -WOLFIP_EINVAL);
    ck_assert_uint_eq(from.sin6_family, 0);
    fromlen = sizeof(from);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, icmp_fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          &fromlen), 0);
    ck_assert_uint_eq(from.sin6_family, AF_INET6);
}
END_TEST

/* A UDP datagram whose Length field runs past the IPv6 Payload Length is
 * not delivered. The checksum covers the Upper-Layer Packet Length, which
 * RFC 8200 section 8.1 takes from the IPv6 header; a larger UDP Length used
 * to pass the frame-length bound alone and hand the application trailing
 * bytes no checksum had ever covered. */
START_TEST(test_sock6_udp_length_past_the_payload_is_dropped)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_ll_dev *ll;
    union transport6_pseudo_header ph;
    uint8_t frame[LINK_MTU];
    struct wolfIP_udp6_datagram *udp = (struct wolfIP_udp6_datagram *)frame;
    uint8_t buf[64];
    uint64_t now = 0;
    uint16_t honest_len = (uint16_t)(UDP_HEADER_LEN + 2u);
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 9900);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(frame, 0, sizeof(frame));
    memcpy(udp->ip6.eth.dst, ll->mac, 6);
    memset(udp->ip6.eth.src, 0x22, 6);
    udp->ip6.eth.type = ee16(ETH_TYPE_IPV6);
    ip6_hdr_set_vtf(&udp->ip6, 0, 0);
    /* The IPv6 header declares two payload bytes and the checksum covers
     * exactly those, so the sender controls a valid checksum. */
    udp->ip6.payload_len = ee16(honest_len);
    udp->ip6.next_hdr = IP6_NEXTHDR_UDP;
    udp->ip6.hop_limit = 64;
    ip6_hdr_set_src(&udp->ip6, &peer);
    ip6_hdr_set_dst(&udp->ip6, &local);
    udp->src_port = ee16(6500);
    udp->dst_port = ee16(9900);
    /* ...but the UDP header claims 40 more bytes, which sit in the frame
     * unchecked. */
    udp->len = ee16((uint16_t)(honest_len + 40u));
    udp->csum = 0;
    memcpy(udp->data, "ok", 2);
    memset(udp->data + 2, 0x41, 40);
    transport6_pseudo_header_init(&ph, &peer, &local, honest_len,
                                  IP6_NEXTHDR_UDP);
    udp->csum = ee16(transport6_checksum(&ph, &udp->src_port));
    if (udp->csum == 0)
        udp->csum = 0xFFFFu;
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN) + honest_len +
                   40u);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), -WOLFIP_EAGAIN);

    /* The honest datagram, with the two lengths agreeing, still arrives. */
    sock6_deliver_udp(&s, S6_PEER, &local, 6500, 9900, "ok", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0, NULL,
                                          NULL), 2);
}
END_TEST

/* An automatic source port has to avoid the ports already in use, the way
 * the IPv4 allocator does: one unchecked draw can hand two sockets the same
 * local endpoint and match one flow to both. */
START_TEST(test_sock6_auto_source_port_avoids_one_in_use)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint64_t now = 0;
    uint16_t taken;
    ip6 local;
    int held;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);

    held = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(held, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 20000);
    ck_assert_int_eq(wolfIP_sock_bind(&s, held,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    taken = s.udpsockets[SOCKET_UNMARK(held)].src_port;
    ck_assert_uint_eq(taken, 20000);

    /* The predicate the allocator is built on: it sees the bound socket... */
    ck_assert_int_eq(port_in_use6(s.udpsockets, MAX_UDPSOCKETS, NULL, &local,
                                  taken), 1);
    ck_assert_int_eq(port_in_use6(s.udpsockets, MAX_UDPSOCKETS, NULL, &local,
                                  (uint16_t)(taken + 1)), 0);

    /* ...and an automatically allocated one, which never bound and so is
     * invisible to the bind-time check. */
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    {
        struct wolfIP_sockaddr_in6 dst;

        sock6_addr(&dst, S6_PEER, 7000);
        ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "x", 1, 0,
                                            (struct wolfIP_sockaddr *)&dst,
                                            sizeof(dst)), 1);
    }
    {
        uint16_t got = s.udpsockets[SOCKET_UNMARK(fd)].src_port;

        ck_assert_uint_ne(got, 0);
        ck_assert_uint_ne(got, taken);
        ck_assert_int_eq(port_in_use6(s.udpsockets, MAX_UDPSOCKETS, NULL,
                                      &local, got), 1);
        /* Whatever the draw, the allocator never returns a port in use. */
        ck_assert_int_eq(port_in_use6(s.udpsockets, MAX_UDPSOCKETS,
                                      &s.udpsockets[SOCKET_UNMARK(fd)],
                                      &local, got), 0);
    }

    /* Two ICMPv6 sockets get distinct Echo identifiers for the same reason:
     * the identifier is what demultiplexes replies. */
    {
        struct wolfIP_sockaddr_in6 dst;
        uint8_t req[12];
        int a;
        int b;

        memset(req, 0, sizeof(req));
        req[0] = ICMP6_ECHO_REQUEST;
        sock6_addr(&dst, S6_PEER, 0);
        a = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                               WI_IPPROTO_ICMPV6);
        b = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                               WI_IPPROTO_ICMPV6);
        ck_assert_int_ge(a, 0);
        ck_assert_int_ge(b, 0);
        ck_assert_int_eq(wolfIP_sock_sendto(&s, a, req, sizeof(req), 0,
                                            (struct wolfIP_sockaddr *)&dst,
                                            sizeof(dst)), (int)sizeof(req));
        ck_assert_int_eq(wolfIP_sock_sendto(&s, b, req, sizeof(req), 0,
                                            (struct wolfIP_sockaddr *)&dst,
                                            sizeof(dst)), (int)sizeof(req));
        ck_assert_uint_ne(s.icmpsockets[SOCKET_UNMARK(a)].src_port, 0);
        ck_assert_uint_ne(s.icmpsockets[SOCKET_UNMARK(a)].src_port,
                          s.icmpsockets[SOCKET_UNMARK(b)].src_port);
    }
}
END_TEST

/* A listener bound to one IPv6 address must not answer for another. The
 * check was gated on the IPv4 bound_local_ip, which sock_bind6() leaves at
 * IPADDR_ANY by design, so it was skipped entirely for an IPv6 listener and
 * a non-SYN segment for any of our addresses matched. */
START_TEST(test_sock6_specific_listener_ignores_another_local_address)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct tsocket *listener;
    uint64_t now = 0;
    ip6 bound;
    ip6 other;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    /* A second address of ours on the same interface. */
    ck_assert_int_eq(atoip6(S6_TEST_OTHER, &other), 0);
    ck_assert_int_eq(wolfIP_ifaddr_add6(&s, TEST_PRIMARY_IF, &other, 64), 0);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &bound), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8300);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, fd, 1), 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(fd)];

    /* A bare ACK to the listening port, but addressed to the address the
     * listener did not bind. It is not this listener's business: its
     * bookkeeping must be left alone. */
    listener->last_pkt_ttl = 0;
    sock6_deliver_tcp(&s, &peer, &other, 42000, 8300, 0x1000, 0x2000,
                      TCP_FLAG_ACK, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_uint_eq(listener->last_pkt_ttl, 0);
    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);

    /* A SYN to the bound address does reach it. */
    sock6_deliver_tcp(&s, &peer, &bound, 42000, 8300, 0x1000, 0,
                      TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_uint_ne(listener->last_pkt_ttl, 0);
}
END_TEST

/* A link-local address identifies an endpoint only together with the link it
 * is on (RFC 4007 section 6), and the same one may legitimately exist on
 * another interface. TCP and the ICMPv6 socket used to match the address
 * alone, so a socket scoped to one interface answered traffic that arrived
 * on another. UDP already applied the ingress check; this pins all three. */
START_TEST(test_sock6_link_local_bind_ignores_another_interface)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    struct wolfIP_ll_dev *ll2;
    struct tsocket *listener;
    uint8_t buf[64];
    uint64_t now = 0;
    ip6 ll6;
    ip6 peer;
    int tcp_fd;
    int udp_fd;
    int icmp_fd;

    sock6_setup(&s);
    /* The same link-local address on both interfaces, which wolfIP allows
     * precisely because the zone tells them apart. */
    ck_assert_int_eq(atoip6("fe80::1234", &ll6), 0);
    ck_assert_int_eq(wolfIP_ifaddr_add6(&s, TEST_PRIMARY_IF, &ll6, 64), 0);
    ll2 = wolfIP_getdev_ex(&s, TEST_SECOND_IF);
    ck_assert_ptr_nonnull(ll2);
    mock_link_init_idx(&s, TEST_SECOND_IF, NULL);
    ck_assert_int_eq(wolfIP_ifaddr_add6(&s, TEST_SECOND_IF, &ll6, 64), 0);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    /* All three sockets bind that address, which scopes them to the
     * interface it was found on: the primary. */
    sock6_addr(&bind_addr, "fe80::1234", 8400);
    /* The zone is not optional for a link-local bind: it is what says which
     * of the two identical addresses is meant (RFC 4007 section 6). */
    bind_addr.sin6_scope_id = TEST_PRIMARY_IF;
    tcp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(tcp_fd, 0);
    ck_assert_int_eq(wolfIP_sock_bind(&s, tcp_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, tcp_fd, 1), 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(tcp_fd)];
    ck_assert_uint_eq(listener->if_idx, TEST_PRIMARY_IF);

    udp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(udp_fd, 0);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    icmp_fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                                 WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(icmp_fd, 0);
    ck_assert_int_eq(wolfIP_sock_bind(&s, icmp_fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_uint_eq(s.icmpsockets[SOCKET_UNMARK(icmp_fd)].if_idx,
                      TEST_PRIMARY_IF);

    /* A SYN for that address arriving on the *other* interface is not for
     * this listener: the zones differ. */
    sock6_deliver_tcp_on(&s, TEST_SECOND_IF, &peer, &ll6, 43000, 8400,
                         0x1000, 0, TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);

    /* Same for a datagram... */
    sock6_deliver_udp_on(&s, TEST_SECOND_IF, S6_PEER, &ll6, 6600, 8400,
                         "no", 2);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_fd, buf, sizeof(buf), 0,
                                          NULL, NULL), -WOLFIP_EAGAIN);

    /* ...and for an ICMPv6 message. */
    sock6_deliver_icmp6_msg_on(&s, TEST_SECOND_IF, &peer, &ll6, 100, 0);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, icmp_fd, buf, sizeof(buf), 0,
                                          NULL, NULL), -WOLFIP_EAGAIN);

    /* On the interface they are actually scoped to, all three arrive. */
    sock6_deliver_tcp_on(&s, TEST_PRIMARY_IF, &peer, &ll6, 43000, 8400,
                         0x1000, 0, TCP_FLAG_SYN, NULL, 0);
    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_int_eq(listener->sock.tcp.state, TCP_SYN_RCVD);

    sock6_deliver_udp_on(&s, TEST_PRIMARY_IF, S6_PEER, &ll6, 6600, 8400,
                         "yes", 3);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_fd, buf, sizeof(buf), 0,
                                          NULL, NULL), 3);

    sock6_deliver_icmp6_msg_on(&s, TEST_PRIMARY_IF, &peer, &ll6, 100, 0);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, icmp_fd, buf, sizeof(buf), 0,
                                          NULL, NULL), 0);
}
END_TEST

/* The packet filter's metadata is IPv4-shaped, and the IPv6 receive path
 * hands the shared TCP code a segment pointer aliased 20 bytes into the
 * frame. Notifying the filter from there read the ports 20 bytes past the
 * TCP header and presented the IPv6 addresses as an IPv4 header - or, on a
 * minimal frame, silently skipped the dispatch because the length guard
 * failed. The transmit path already declines for the same reason. */
START_TEST(test_sock6_tcp_receive_does_not_reach_the_ipv4_filter)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint64_t now = 0;
    ip6 local;
    ip6 peer;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, 8500);
    ck_assert_int_eq(wolfIP_sock_bind(&s, fd,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, fd, 1), 0);

    filter_cb_calls = 0;
    memset(&filter_last_event, 0, sizeof(filter_last_event));
    wolfIP_filter_set_callback(test_filter_cb, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));

    /* A segment long enough that the length guard inside the filter helper
     * passes. A minimal one is a weaker case: the guard fails on the short
     * aliased length and the dispatch is skipped, which hides the defect
     * rather than showing it. */
    {
        uint8_t payload[40];

        memset(payload, 0x5A, sizeof(payload));
        sock6_deliver_tcp(&s, &peer, &local, 44000, 8500, 0x1000, 0,
                          TCP_FLAG_SYN, payload, sizeof(payload));
    }
    now += 100;
    wolfIP_poll(&s, now);

    /* The link-layer notification still fires - an Ethernet frame is one
     * whatever it carries - but nothing presented fabricated IPv4/TCP
     * metadata for the IPv6 segment inside it. */
    ck_assert_int_eq(filter_cb_calls, 1);
    ck_assert_uint_eq(filter_last_event.meta.ip_proto,
                      WOLFIP_FILTER_PROTO_ETH);

    /* The handshake still ran: declining to filter is not declining to
     * receive. */
    ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(fd)].sock.tcp.state,
                     TCP_SYN_RCVD);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
}
END_TEST

/* An explicit bind must not land on a port a connected socket was already
 * given automatically. The conflict test only looked at sockets that had
 * themselves bound, and a socket that got its port from sendto() has no
 * bind to show for it. */
START_TEST(test_sock6_bind_refuses_a_port_already_auto_assigned)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_sockaddr_in6 bind_addr;
    uint64_t now = 0;
    uint16_t taken;
    int sender;
    int other;

    sock6_setup(&s);
    sock6_ready(&s, &now);

    sender = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(sender, 0);
    sock6_addr(&dst, S6_PEER, 7200);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sender, "x", 1, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 1);
    taken = s.udpsockets[SOCKET_UNMARK(sender)].src_port;
    ck_assert_uint_ne(taken, 0);
    ck_assert_uint_eq(s.udpsockets[SOCKET_UNMARK(sender)].bound_v6, 0);

    /* That endpoint is occupied, bind or no bind. */
    other = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(other, 0);
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, taken);
    ck_assert_int_lt(wolfIP_sock_bind(&s, other,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);

    /* A different port is still free. */
    sock6_addr(&bind_addr, S6_TEST_GLOBAL, (uint16_t)(taken + 1));
    ck_assert_int_eq(wolfIP_sock_bind(&s, other,
                                      (struct wolfIP_sockaddr *)&bind_addr,
                                      sizeof(bind_addr)), 0);
}
END_TEST

/* A link-local destination names a peer only together with its link (RFC
 * 4007 sections 6-7). sin6_scope_id was parsed for bind() and dropped for
 * connect() and sendto(), so an outbound datagram to fe80::1 went out over
 * whichever interface routing happened to pick first. */
START_TEST(test_sock6_sendto_honours_the_destination_scope)
{
    const uint8_t peer_mac[6] = {0x02, 0xEE, 0x00, 0x00, 0x00, 0x07};
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    uint64_t now = 0;
    ip6 ll_peer;
    ip6 second_ll;
    int fd;

    sock6_setup(&s);
    /* A second interface with IPv6 of its own, and the peer reachable only
     * there. */
    mock_link_init_idx(&s, TEST_SECOND_IF, NULL);
    ck_assert_int_eq(atoip6("fe80::2222", &second_ll), 0);
    ck_assert_int_eq(wolfIP_ifaddr_add6(&s, TEST_SECOND_IF, &second_ll, 64),
                     0);
    sock6_ready(&s, &now);
    {
        unsigned int i;

        for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
            if (s.ifaddr[i].used &&
                    (s.ifaddr[i].info.family == AF_INET6))
                s.ifaddr[i].info.state = WOLFIP_IFADDR_PREFERRED;
        }
    }
    ck_assert_int_eq(atoip6("fe80::9999", &ll_peer), 0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_SECOND_IF, &ll_peer,
                                             peer_mac), 0);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    sock6_addr(&dst, "fe80::9999", 7300);
    dst.sin6_scope_id = TEST_SECOND_IF;
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "zz", 2, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 2);
    now += 100;
    wolfIP_poll(&s, now);

    /* The zone decided the egress interface, not the routing table's first
     * IPv6-capable guess. */
    ck_assert_uint_eq(s.udpsockets[SOCKET_UNMARK(fd)].if_idx, TEST_SECOND_IF);
}
END_TEST

/* The sendto destination is for this datagram only: the socket's peer is set
 * by connect() alone, and the receive path filters replies against the peer.
 * Saving a sendto destination as the peer made a ping to a second host
 * swallow the first host's replies, because the filter compared against the
 * last destination rather than a connected peer. */
START_TEST(test_icmp6_socket_ping_a_then_b_keeps_a_replies)
{
    const uint8_t mac_a[6] = {0x02, 0xAA, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0xBB, 0x00, 0x00, 0x00, 0x01};
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_sockaddr_in6 from;
    socklen_t fromlen = sizeof(from);
    uint8_t req[12];
    uint8_t buf[64];
    uint64_t now = 0;
    uint16_t sock_id;
    ip6 local;
    ip6 a;
    ip6 b;
    ip6 got;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_TEST_GLOBAL, &local), 0);
    ck_assert_int_eq(atoip6("2001:db8:5::10", &a), 0);
    ck_assert_int_eq(atoip6("2001:db8:5::11", &b), 0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_PRIMARY_IF, &a, mac_a),
                     0);
    ck_assert_int_eq(wolfIP_nd6_neighbor_add(&s, TEST_PRIMARY_IF, &b, mac_b),
                     0);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);

    memset(req, 0, sizeof(req));
    req[0] = ICMP6_ECHO_REQUEST;
    req[6] = 0x00; req[7] = 0x01; /* sequence 1 */

    /* Ping A. */
    sock6_addr(&dst, "2001:db8:5::10", 0);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, req, sizeof(req), 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), (int)sizeof(req));
    now += 100;
    wolfIP_poll(&s, now);

    /* Ping B. The sendto destination must not become the socket's peer. */
    sock6_addr(&dst, "2001:db8:5::11", 0);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, req, sizeof(req), 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), (int)sizeof(req));
    now += 100;
    wolfIP_poll(&s, now);

    sock_id = s.icmpsockets[SOCKET_UNMARK(fd)].src_port;
    ck_assert_uint_ne(sock_id, 0);

    /* A's reply arrives after B was pinged. It must still be delivered:
     * matching is by the Echo identifier, and the peer filter applies only
     * to the connected peer. */
    sock6_deliver_icmp6_echo(&s, &a, &local, ICMP6_ECHO_REPLY, sock_id, 1);
    ck_assert_int_gt(wolfIP_sock_recvfrom(&s, fd, buf, sizeof(buf), 0,
                                          (struct wolfIP_sockaddr *)&from,
                                          &fromlen), 0);
    ck_assert_uint_eq(buf[0], ICMP6_ECHO_REPLY);
    memcpy(got.addr, &from.sin6_addr, 16);
    ck_assert_int_eq(ip6_cmp(&got, &a), 0);
}
END_TEST

/* A plain send on an unconnected ICMPv6 socket has no destination: the peer
 * is set by connect() alone, so there is nowhere for the datagram to go. */
START_TEST(test_icmp6_socket_plain_send_requires_connect)
{
    struct wolfIP s;
    uint8_t req[12];
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM,
                            WI_IPPROTO_ICMPV6);
    ck_assert_int_ge(fd, 0);
    memset(req, 0, sizeof(req));
    req[0] = ICMP6_ECHO_REQUEST;
    ck_assert_int_eq(wolfIP_sock_send(&s, fd, req, sizeof(req), 0), -1);
}
END_TEST

/* A destination with no route drops the datagram at flush time: holding it
 * would pin the head of the queue for ever and stop every later datagram,
 * even ones to a neighbour that is perfectly resolvable. The datagram is
 * locally originated, so there is no remote sender to notify - it is
 * dropped, not reported. */
START_TEST(test_sock6_udp_no_route_drops_and_drains_the_queue)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    struct wolfIP_udp6_datagram *sent;
    uint8_t staging[LINK_MTU];
    uint64_t now = 0;
    ip6 peer;
    ip6 got;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);
    ck_assert_int_eq(atoip6(S6_PEER, &peer), 0);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);

    /* Outside our /64 and no default router: no route. */
    sock6_addr(&dst, "2001:db8:9::1", 9999);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "x", 1, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 1);

    mock_link_capture_reset();
    now += 100;
    wolfIP_poll(&s, now);

    /* Nothing went out: the datagram was dropped, not held. */
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* The queue is drained: a datagram to a resolvable neighbour goes out.
     * Before the fix it would have sat behind the held one and never left. */
    sock6_addr(&dst, S6_PEER, 9999);
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, fd, "y", 1, 0,
                                        (struct wolfIP_sockaddr *)&dst,
                                        sizeof(dst)), 1);
    now += 100;
    wolfIP_poll(&s, now);

    ck_assert_uint_eq(last_frame_sent_size,
                      (uint32_t)(ETH_HEADER_LEN + IP6_HEADER_LEN +
                                 UDP_HEADER_LEN + 1));
    memcpy(staging, last_frame_sent, last_frame_sent_size);
    sent = (struct wolfIP_udp6_datagram *)staging;
    ck_assert_uint_eq(ip6_hdr_version(&sent->ip6), 6);
    ck_assert_uint_eq(sent->ip6.next_hdr, IP6_NEXTHDR_UDP);
    ip6_hdr_get_dst(&sent->ip6, &got);
    ck_assert_int_eq(ip6_cmp(&got, &peer), 0);
}
END_TEST

/* A TCP connection whose destination has no route is aborted rather than
 * pinning the head of the segment queue: the SYN can never leave, so the
 * connection is released. */
START_TEST(test_sock6_tcp_no_route_aborts_the_connection)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in6 dst;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);

    /* In progress, like every non-blocking connect. */
    sock6_addr(&dst, "2001:db8:9::1", 80);
    ck_assert_int_eq(wolfIP_sock_connect(&s, fd,
                                         (struct wolfIP_sockaddr *)&dst,
                                         sizeof(dst)), -WOLFIP_EAGAIN);
    now += 100;
    wolfIP_poll(&s, now);

    /* The socket is closed: the connection is gone, the queue released. */
    ck_assert_uint_eq(s.tcpsockets[SOCKET_UNMARK(fd)].proto, 0);
}
END_TEST

/* Aborting a synchronized connection sends a reset first. When the peer has
 * no route that reset can never leave either, and it must not re-enter the
 * abort from tcp6_send_seg: the socket is still synchronized at that point,
 * so the abort would send another reset, and so on until the stack ran out. */
START_TEST(test_sock6_tcp_no_route_abort_of_established_does_not_recurse)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(fd)];
    ts->if_idx = TEST_PRIMARY_IF;
    ts->peer_is_v6 = 1;
    ts->src_port = 40000;
    ts->dst_port = 80;
    ck_assert_int_eq(atoip6("2001:db8:9::1", &ts->remote_ip6), 0);
    ts->sock.tcp.state = TCP_ESTABLISHED;

    ck_assert_int_eq(wolfIP_sock_abort(&s, fd), 0);
    ck_assert_uint_eq(ts->proto, 0);
}
END_TEST

/* Abort of a TIME_WAIT socket with an ACK to send and no route: slot freed. */
START_TEST(test_sock6_tcp_no_route_abort_of_time_wait_does_not_recurse)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(fd)];
    ts->if_idx = TEST_PRIMARY_IF;
    ts->peer_is_v6 = 1;
    ts->src_port = 40000;
    ts->dst_port = 80;
    ck_assert_int_eq(atoip6("2001:db8:9::1", &ts->remote_ip6), 0);
    ts->sock.tcp.state = TCP_TIME_WAIT;
    ts->sock.tcp.ack_retry_pending = 1;

    ck_assert_int_eq(wolfIP_sock_abort(&s, fd), 0);
    ck_assert_uint_eq(ts->proto, 0);
}
END_TEST

/* Queued ACK of a TIME_WAIT socket flushed with no route: slot freed. */
START_TEST(test_sock6_tcp_no_route_flush_in_time_wait_aborts)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint64_t now = 0;
    int fd;

    sock6_setup(&s);
    sock6_ready(&s, &now);

    fd = wolfIP_sock_socket(&s, AF_INET6, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(fd)];
    ts->if_idx = TEST_PRIMARY_IF;
    ts->peer_is_v6 = 1;
    ts->src_port = 40000;
    ts->dst_port = 80;
    ck_assert_int_eq(atoip6("2001:db8:9::1", &ts->remote_ip6), 0);
    ts->sock.tcp.state = TCP_TIME_WAIT;
    tcp_send_ack(ts);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.tcp.txbuf));

    now += 100;
    wolfIP_poll(&s, now);
    ck_assert_uint_eq(ts->proto, 0);
}
END_TEST

#endif /* WOLFIP_IPV6 */
