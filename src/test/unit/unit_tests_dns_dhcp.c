/* unit_tests_dns_dhcp.c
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

static uint64_t find_timer_expiry(const struct wolfIP *s, uint32_t timer_id)
{
    uint32_t i;

    for (i = 0; i < s->timers.size; i++) {
        if (s->timers.timers[i].id == timer_id)
            return s->timers.timers[i].expires;
    }
    return 0;
}

static void build_dhcp_ack_msg(struct dhcp_msg *msg, uint32_t server_ip, uint32_t mask,
        uint32_t router_ip, uint32_t dns_ip)
{
    struct dhcp_option *opt;

    memset(msg, 0, sizeof(*msg));
    msg->op = BOOT_REPLY;
    msg->hlen = 6;
    msg->magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg->options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (server_ip >> 24) & 0xFF;
    opt->data[1] = (server_ip >> 16) & 0xFF;
    opt->data[2] = (server_ip >> 8) & 0xFF;
    opt->data[3] = (server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = (mask >> 24) & 0xFF;
    opt->data[1] = (mask >> 16) & 0xFF;
    opt->data[2] = (mask >> 8) & 0xFF;
    opt->data[3] = (mask >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_ROUTER;
    opt->len = 4;
    opt->data[0] = (router_ip >> 24) & 0xFF;
    opt->data[1] = (router_ip >> 16) & 0xFF;
    opt->data[2] = (router_ip >> 8) & 0xFF;
    opt->data[3] = (router_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_DNS;
    opt->len = 4;
    opt->data[0] = (dns_ip >> 24) & 0xFF;
    opt->data[1] = (dns_ip >> 16) & 0xFF;
    opt->data[2] = (dns_ip >> 8) & 0xFF;
    opt->data[3] = (dns_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    /* The IP-address-lease-time option (51) is mandatory in a DHCPACK. */
    opt->code = DHCP_OPTION_LEASE_TIME;
    opt->len = 4;
    opt->data[0] = 0;
    opt->data[1] = 0;
    opt->data[2] = 0;
    opt->data[3] = 120;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;
}

START_TEST(test_dhcp_option_u32_macros_round_trip_wire_order)
{
    struct PACKED {
        struct dhcp_option opt;
        uint8_t data[4];
    } opt_buf;
    struct dhcp_option *opt = &opt_buf.opt;
    uint32_t value = 0x0A000001U;

    memset(&opt_buf, 0, sizeof(opt_buf));
    opt->len = 4;

    DHCP_OPT_u32_to_data(opt, value);

    ck_assert_uint_eq(opt->data[0], 0x0AU);
    ck_assert_uint_eq(opt->data[1], 0x00U);
    ck_assert_uint_eq(opt->data[2], 0x00U);
    ck_assert_uint_eq(opt->data[3], 0x01U);
    ck_assert_uint_eq(DHCP_OPT_data_to_u32(opt), value);
}
END_TEST

START_TEST(test_wolfip_static_instance_apis)
{
    struct wolfIP *s = NULL;

    wolfIP_init_static(NULL);
    wolfIP_init_static(&s);
    ck_assert_ptr_nonnull(s);
    ck_assert_uint_gt(wolfIP_instance_size(), 0U);
}
END_TEST
START_TEST(test_dhcp_parse_offer_and_ack)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;
    uint32_t server_ip = 0x0A000001U;
    uint32_t router_ip = 0x0A000002U;
    uint32_t dns_ip = 0x08080808U;
    uint32_t mask = 0xFFFFFF00U;
    uint32_t lease_s = 120U;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.yiaddr = ee32(offer_ip);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (server_ip >> 24) & 0xFF;
    opt->data[1] = (server_ip >> 16) & 0xFF;
    opt->data[2] = (server_ip >> 8) & 0xFF;
    opt->data[3] = (server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = (mask >> 24) & 0xFF;
    opt->data[1] = (mask >> 16) & 0xFF;
    opt->data[2] = (mask >> 8) & 0xFF;
    opt->data[3] = (mask >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), 0);
    ck_assert_uint_eq(s.dhcp_ip, offer_ip);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
    /* The offered netmask is stashed; the interface is committed at the ACK. */
    ck_assert_uint_eq(s.dhcp_offered_mask, mask);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
    s.last_tick = 1000U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (server_ip >> 24) & 0xFF;
    opt->data[1] = (server_ip >> 16) & 0xFF;
    opt->data[2] = (server_ip >> 8) & 0xFF;
    opt->data[3] = (server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = (mask >> 24) & 0xFF;
    opt->data[1] = (mask >> 16) & 0xFF;
    opt->data[2] = (mask >> 8) & 0xFF;
    opt->data[3] = (mask >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_DNS;
    opt->len = 4;
    opt->data[0] = (dns_ip >> 24) & 0xFF;
    opt->data[1] = (dns_ip >> 16) & 0xFF;
    opt->data[2] = (dns_ip >> 8) & 0xFF;
    opt->data[3] = (dns_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_ROUTER;
    opt->len = 4;
    opt->data[0] = (router_ip >> 24) & 0xFF;
    opt->data[1] = (router_ip >> 16) & 0xFF;
    opt->data[2] = (router_ip >> 8) & 0xFF;
    opt->data[3] = (router_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_LEASE_TIME;
    opt->len = 4;
    opt->data[0] = (lease_s >> 24) & 0xFF;
    opt->data[1] = (lease_s >> 16) & 0xFF;
    opt->data[2] = (lease_s >> 8) & 0xFF;
    opt->data[3] = (lease_s >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_OFFER_IP;
    opt->len = 4;
    opt->data[0] = (offer_ip >> 24) & 0xFF;
    opt->data[1] = (offer_ip >> 16) & 0xFF;
    opt->data[2] = (offer_ip >> 8) & 0xFF;
    opt->data[3] = (offer_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), 0);
    /* ACK -> DAD (RFC 4331); complete the probes to reach BOUND. */
    dhcp_test_complete_dad(&s);
    ck_assert_uint_eq(primary->ip, offer_ip);
    ck_assert_uint_eq(primary->mask, mask);
    ck_assert_uint_eq(primary->gw, router_ip);
    ck_assert_uint_eq(s.dns_server, dns_ip);
    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_renew_at);
}
END_TEST

START_TEST(test_dhcp_lease_ip_sane_rejects_bad_mask_and_network_addr)
{
    /* Usable host addresses must be accepted. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0xC0A80105U, 0xFFFFFF00U), 1);
    /* A non-contiguous mask must be rejected: the old
     * (ip | mask) == 0xFFFFFFFF check could not see it, and a
     * malformed mask must not be installed on the interface. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0xC0A80105U, 0xFF00FF00U), 0);
    /* A network address (all-zero host portion) is not a usable
     * host on a conventional prefix. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0xC0A80100U, 0xFFFFFF00U), 0);
    /* The subnet broadcast stays rejected. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0xC0A801FFU, 0xFFFFFF00U), 0);
    /* /31 (RFC 3021 point-to-point): both addresses are usable
     * host addresses; the old broadcast check rejected the second. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0x0A000000U, 0xFFFFFFFEU), 1);
    ck_assert_int_eq(dhcp_lease_ip_sane(0x0A000001U, 0xFFFFFFFEU), 1);
    /* /32: the address is the host; the old check rejected every
     * /32 lease. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0x0A000007U, 0xFFFFFFFFU), 1);
    /* The existing rejections stay: zero, limited broadcast,
     * multicast. */
    ck_assert_int_eq(dhcp_lease_ip_sane(0U, 0xFFFFFF00U), 0);
    ck_assert_int_eq(dhcp_lease_ip_sane(0xFFFFFFFFU, 0xFFFFFF00U), 0);
    ck_assert_int_eq(dhcp_lease_ip_sane(0xE0000001U, 0xFFFFFF00U), 0);
}
END_TEST

START_TEST(test_dhcp_long_lease_renewal_checkpoint_rearm)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    uint32_t server_ip = 0x0A000001U;
    uint32_t offer_ip = 0xC0A80164U;
    uint32_t mask = 0xFFFFFF00U;
    uint32_t lease_s = 5184000U; /* 60 days: default T1 (50%) exceeds the
                                  * timer heap's 2^31 tick horizon */

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000U;
    s.dhcp_xid = 0x1234U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(offer_ip);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, server_ip);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, mask);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;
    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), 0);

    /* ACK with the long lease and no renew/rebind options: the client
     * defaults give T1 = 50% of the lease, beyond the 32-bit horizon. */
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(offer_ip);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, server_ip);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, mask);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_LEASE_TIME;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, lease_s);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;
    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), 0);

    /* Bug precondition: T1 sits beyond the 32-bit tick horizon. */
    ck_assert_uint_gt(s.dhcp_renew_at - s.last_tick, (uint64_t)INT32_MAX);

    dhcp_test_complete_dad(&s);
    ck_assert_int_eq(s.dhcp_state, DHCP_BOUND);
    /* The heap compares deadlines in the 32-bit tick domain, so the long
     * T1 reads as already due and fires during the final DAD poll. The
     * callback must re-arm a bounded checkpoint instead of leaving the
     * lease timers disarmed. */
    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer),
                      s.last_tick + (uint64_t)INT32_MAX);

    /* The checkpoint re-arms itself until T1 becomes representable, then
     * the renewal starts exactly at T1. */
    s.last_tick = find_timer_expiry(&s, s.dhcp_timer);
    handle_timers(&s, s.last_tick);
    ck_assert_int_eq(s.dhcp_state, DHCP_BOUND);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_renew_at);
    s.last_tick = s.dhcp_renew_at;
    handle_timers(&s, s.last_tick);
    ck_assert_int_eq(s.dhcp_state, DHCP_RENEWING);
}
END_TEST

START_TEST(test_dhcp_parse_offer_reject_does_not_commit_server_id)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    uint32_t server_ip = 0x0A000001U;

    wolfIP_init(&s);
    s.last_tick = 1000U;
    s.dhcp_xid = 0x1234U;
    s.dhcp_state = DHCP_DISCOVER_SENT;

    /* OFFER with a server ID but a network-broadcast yiaddr: the parse
     * must reject the message without committing the server identifier
     * to the stack state. */
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0xC0A80100U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, server_ip);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0xFFFFFF00U);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;
    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), -1);
    ck_assert_uint_eq(s.dhcp_server_ip, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
}
END_TEST

START_TEST(test_dhcp_dad_conflict_waits_10s_before_rediscover)
{
    struct wolfIP s;
    uint8_t frame[sizeof(struct arp_packet)];
    struct arp_packet *arp = (struct arp_packet *)frame;
    struct wolfIP_udp_datagram *udp;
    struct dhcp_msg *msg;
    struct dhcp_option *opt;
    const uint8_t att_mac[6] = {0x66, 0x55, 0x44, 0x33, 0x22, 0x11};
    uint32_t client_ip = 0x0A000064U;
    uint32_t server_ip = 0x0A000001U;
    uint64_t t0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    ck_assert_int_eq(dhcp_client_init(&s), 0);

    /* The ACK offered client_ip; DAD is probing it. */
    s.dhcp_ip = client_ip;
    s.dhcp_server_ip = server_ip;
    s.dhcp_state = DHCP_DAD;
    s.dhcp_dad_if = WOLFIP_PRIMARY_IF_IDX;

    /* A foreign host claims the candidate address during DAD: an ARP
     * request carrying the candidate as sender IP. */
    memset(frame, 0, sizeof(frame));
    memset(arp->eth.dst, 0xFF, 6);
    memcpy(arp->eth.src, att_mac, 6);
    arp->eth.type = ee16(ETH_TYPE_ARP);
    arp->htype  = ee16(1);
    arp->ptype  = ee16(0x0800);
    arp->hlen   = 6;
    arp->plen   = 4;
    arp->opcode = ee16(ARP_REQUEST);
    memcpy(arp->sma, att_mac, 6);
    arp->sip = ee32(client_ip);
    memset(arp->tma, 0xFF, 6);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, sizeof(frame));

    /* RFC 2131 4.4.2: the DECLINE goes out immediately, but the
     * re-DISCOVER waits 10 s so the server can stop leasing the
     * address. */
    t0 = s.last_tick;
    wolfIP_poll(&s, t0);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), t0 + 10000U);
    udp = (struct wolfIP_udp_datagram *)last_frame_sent;
    msg = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(msg->op, BOOT_REQUEST);
    opt = (struct dhcp_option *)msg->options;
    ck_assert_uint_eq(opt->code, DHCP_OPTION_MSG_TYPE);
    ck_assert_uint_eq(opt->data[0], DHCP_DECLINE);

    /* The wait is not over: nothing re-enters discovery. */
    wolfIP_poll(&s, t0 + 9999U);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);

    /* After the wait, the DISCOVER goes out. */
    wolfIP_poll(&s, t0 + 10000U);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    udp = (struct wolfIP_udp_datagram *)last_frame_sent;
    msg = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(msg->op, BOOT_REQUEST);
    opt = (struct dhcp_option *)msg->options;
    ck_assert_uint_eq(opt->code, DHCP_OPTION_MSG_TYPE);
    ck_assert_uint_eq(opt->data[0], DHCP_DISCOVER);
}
END_TEST

START_TEST(test_dhcp_schedule_lease_timer_defaults_t1_t2)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.last_tick = 1000U;

    dhcp_schedule_lease_timer(&s, 120U, 0, 0);

    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    ck_assert_uint_ge(s.dhcp_renew_at, 58000U);
    ck_assert_uint_le(s.dhcp_renew_at, 64000U);
    ck_assert_uint_ge(s.dhcp_rebind_at, 103000U);
    ck_assert_uint_le(s.dhcp_rebind_at, 109000U);
    ck_assert_uint_eq(s.dhcp_lease_expires, 121000U);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_renew_at);
}
END_TEST

START_TEST(test_dhcp_schedule_lease_timer_small_lease_clamps_t1_t2)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.last_tick = 1000U;

    dhcp_schedule_lease_timer(&s, 1U, 0, 0);

    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    ck_assert_uint_eq(s.dhcp_renew_at, 2000U);
    ck_assert_uint_eq(s.dhcp_rebind_at, 2000U);
    ck_assert_uint_eq(s.dhcp_lease_expires, 2000U);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_renew_at);
}
END_TEST

START_TEST(test_dhcp_parse_offer_defaults_mask_when_missing)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;
    uint32_t server_ip = 0x0A000001U;
    uint32_t mask = 0xFFFFFF00U;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.yiaddr = ee32(offer_ip);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (server_ip >> 24) & 0xFF;
    opt->data[1] = (server_ip >> 16) & 0xFF;
    opt->data[2] = (server_ip >> 8) & 0xFF;
    opt->data[3] = (server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), 0);
    ck_assert_uint_eq(s.dhcp_ip, offer_ip);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
    /* Default 24-bit netmask stashed for the ACK; interface untouched. */
    ck_assert_uint_eq(s.dhcp_offered_mask, mask);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
}
END_TEST

START_TEST(test_sock_recvfrom_tcp_states)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t buf[4];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];

    ts->sock.tcp.state = TCP_SYN_SENT;
    ret = wolfIP_sock_recvfrom(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);

    ts->sock.tcp.state = TCP_CLOSE_WAIT;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);
    ret = wolfIP_sock_recvfrom(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, 0);

    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->events = 0;
    ret = wolfIP_sock_recvfrom(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);

    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);
    ck_assert_int_eq(queue_insert(&ts->sock.tcp.rxbuf, payload, 0, sizeof(payload)), 0);
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ret = wolfIP_sock_recvfrom(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, sizeof(payload));
    ck_assert_mem_eq(buf, payload, sizeof(payload));

    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);
    ck_assert_int_eq(queue_insert(&ts->sock.tcp.rxbuf, payload, 0, sizeof(payload)), 0);
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ret = wolfIP_sock_recvfrom(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, sizeof(payload));
    ck_assert_mem_eq(buf, payload, sizeof(payload));
}
END_TEST

START_TEST(test_sock_opts_unknown_level)
{
    struct wolfIP s;
    int udp_sd;
    int value = 1;
    socklen_t len = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, udp_sd, 0xFFFF, 0, &value, len), 0);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, udp_sd, 0xFFFF, 0, &value, &len), 0);
}
END_TEST

START_TEST(test_sock_opts_sol_ip_unknown_optname)
{
    struct wolfIP s;
    int udp_sd;
    int value = 1;
    socklen_t len = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, udp_sd, WOLFIP_SOL_IP, 0xFFFF, &value, len), 0);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, udp_sd, WOLFIP_SOL_IP, 0xFFFF, &value, &len), 0);
}
END_TEST

START_TEST(test_sock_accept_wrong_state)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_SYN_SENT;

    ck_assert_int_eq(wolfIP_sock_accept(&s, tcp_sd, NULL, NULL), -1);
}
END_TEST
START_TEST(test_sock_opts_and_names)
{
    struct wolfIP s;
    int udp_sd;
    int tcp_sd;
    int enable = 1;
    int ttl = 0;
    socklen_t optlen;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_sockaddr_in peer;
    socklen_t sin_len = sizeof(sin);
    socklen_t peer_len = sizeof(peer);
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, udp_sd, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL,
            &enable, sizeof(enable)), 0);
    s.udpsockets[SOCKET_UNMARK(udp_sd)].last_pkt_ttl = 42;
    ck_assert_int_eq(wolfIP_sock_get_recv_ttl(&s, udp_sd, &ttl), 1);
    ck_assert_int_eq(ttl, 42);

    optlen = sizeof(ttl);
    ttl = 0;
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, udp_sd, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL,
            &ttl, &optlen), 0);
    ck_assert_int_eq(ttl, 1);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(local_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    memset(&sin, 0, sizeof(sin));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, &sin_len), 0);
    ck_assert_uint_eq(sin.sin_port, ee16(1234));
    ck_assert_uint_eq(sin.sin_addr.s_addr, ee32(local_ip));

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->src_port = 4321;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->dst_port = 2222;

    memset(&sin, 0, sizeof(sin));
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, &sin_len), 0);
    ck_assert_uint_eq(sin.sin_port, ee16(4321));
    ck_assert_uint_eq(sin.sin_addr.s_addr, ee32(local_ip));

    memset(&peer, 0, sizeof(peer));
    ck_assert_int_eq(wolfIP_sock_getpeername(&s, tcp_sd, (struct wolfIP_sockaddr *)&peer, &peer_len), 0);
    ck_assert_uint_eq(peer.sin_port, ee16(2222));
    ck_assert_uint_eq(peer.sin_addr.s_addr, ee32(remote_ip));
}
END_TEST

START_TEST(test_sock_get_recv_ttl_disabled)
{
    struct wolfIP s;
    int udp_sd;
    int ttl = 123;
    socklen_t len = sizeof(ttl);

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_get_recv_ttl(&s, udp_sd, &ttl), 0);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, udp_sd, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL, &ttl, &len), 0);
    ck_assert_int_eq(ttl, 0);
}
END_TEST

START_TEST(test_sock_get_recv_ttl_null)
{
    struct wolfIP s;
    int udp_sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    s.udpsockets[SOCKET_UNMARK(udp_sd)].recv_ttl = 1;
    s.udpsockets[SOCKET_UNMARK(udp_sd)].last_pkt_ttl = 99;

    ck_assert_int_eq(wolfIP_sock_get_recv_ttl(&s, udp_sd, NULL), 1);
}
END_TEST

START_TEST(test_sock_connect_tcp_states)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(80);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ts->sock.tcp.state = TCP_SYN_SENT;
    ck_assert_int_eq(wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EAGAIN);

    ts->sock.tcp.state = TCP_ESTABLISHED;
    ck_assert_int_eq(wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
}
END_TEST

START_TEST(test_sock_listen_errors)
{
    struct wolfIP s;
    int udp_sd;
    int tcp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, udp_sd, 1), -1);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ck_assert_int_eq(wolfIP_sock_listen(&s, tcp_sd, 1), -1);

    ts->sock.tcp.state = TCP_CLOSED;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    filter_block_reason = WOLFIP_FILT_LISTENING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_LISTENING));
    ck_assert_int_eq(wolfIP_sock_listen(&s, tcp_sd, 1), -1);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSED);
    /* A rejected listen() must not leave the listener role behind: the
     * descriptor would otherwise refuse send/recv after a later connect(). */
    ck_assert_uint_eq(ts->sock.tcp.is_listener, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
}
END_TEST

START_TEST(test_sock_getpeername_errors)
{
    struct wolfIP s;
    int tcp_sd;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t len = 1;

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getpeername(&s, -1, (struct wolfIP_sockaddr *)&sin, &len), -WOLFIP_EINVAL);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ck_assert_int_eq(wolfIP_sock_getpeername(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, &len), -1);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ck_assert_int_eq(wolfIP_sock_getpeername(&s, tcp_sd, NULL, &len), -1);
    ck_assert_int_eq(wolfIP_sock_getpeername(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, &len), -1);
    ck_assert_int_eq(wolfIP_sock_getpeername(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, NULL), -1);
}
END_TEST

START_TEST(test_sock_getsockname_errors)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t len = 1;

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getsockname(&s, -1, (struct wolfIP_sockaddr *)&sin, &len), -WOLFIP_EINVAL);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, &len), -1);
}
END_TEST

START_TEST(test_sock_getsockname_null_addr)
{
    struct wolfIP s;
    int tcp_sd;
    socklen_t len = sizeof(struct wolfIP_sockaddr_in);

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, tcp_sd, NULL, &len), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_sock_getsockname_invalid_socket_ids)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    socklen_t len = sizeof(sin);

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getsockname(&s, MARK_TCP_SOCKET | MAX_TCPSOCKETS,
            (struct wolfIP_sockaddr *)&sin, &len), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, MARK_UDP_SOCKET | MAX_UDPSOCKETS,
            (struct wolfIP_sockaddr *)&sin, &len), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_getsockname(&s, MARK_ICMP_SOCKET | MAX_ICMPSOCKETS,
            (struct wolfIP_sockaddr *)&sin, &len), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_sock_getsockname_icmp_success)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t len = sizeof(sin);
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->src_port = 7;
    ts->local_ip = 0x0A000001U;

    ck_assert_int_eq(wolfIP_sock_getsockname(&s, icmp_sd, (struct wolfIP_sockaddr *)&sin, &len), 0);
    ck_assert_uint_eq(sin.sin_family, AF_INET);
    ck_assert_uint_eq(sin.sin_port, ee16(7));
    ck_assert_uint_eq(sin.sin_addr.s_addr, ee32(0x0A000001U));
}
END_TEST

START_TEST(test_sock_socket_udp_protocol_zero)
{
    struct wolfIP s;
    int udp_sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_gt(udp_sd, 0);
}
END_TEST

START_TEST(test_sock_socket_full_tables)
{
    struct wolfIP s;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);

    for (i = 0; i < MAX_TCPSOCKETS; i++)
        s.tcpsockets[i].proto = WI_IPPROTO_TCP;
    ck_assert_int_eq(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP), -1);

    for (i = 0; i < MAX_UDPSOCKETS; i++)
        s.udpsockets[i].proto = WI_IPPROTO_UDP;
    ck_assert_int_eq(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP), -1);

    for (i = 0; i < MAX_ICMPSOCKETS; i++)
        s.icmpsockets[i].proto = WI_IPPROTO_ICMP;
    ck_assert_int_eq(wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP), -1);
}
END_TEST

START_TEST(test_register_callback_variants)
{
    struct wolfIP s;
    int tcp_sd;
    int udp_sd;
    int icmp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    wolfIP_register_callback(&s, -1, test_socket_cb, NULL);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    wolfIP_register_callback(&s, tcp_sd, test_socket_cb, NULL);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ck_assert_ptr_eq(ts->callback, test_socket_cb);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ck_assert_ptr_eq(ts->callback, test_socket_cb);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    wolfIP_register_callback(&s, icmp_sd, test_socket_cb, NULL);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ck_assert_ptr_eq(ts->callback, test_socket_cb);

    wolfIP_register_callback(&s, MARK_TCP_SOCKET | MAX_TCPSOCKETS, test_socket_cb, NULL);
    wolfIP_register_callback(&s, MARK_UDP_SOCKET | MAX_UDPSOCKETS, test_socket_cb, NULL);
    wolfIP_register_callback(&s, MARK_ICMP_SOCKET | MAX_ICMPSOCKETS, test_socket_cb, NULL);
}
END_TEST

static int test_eapol_cb(void *ctx, unsigned int if_idx,
                         const uint8_t *frame, uint32_t len)
{
    (void)ctx; (void)if_idx; (void)frame; (void)len;
    return 0;
}

START_TEST(test_register_eapol_handler)
{
    struct wolfIP s;
    int           sentinel = 0xA5;

    wolfIP_init(&s);

    /* NULL stack is a no-op (must not crash). */
    wolfIP_register_eapol_handler(NULL, test_eapol_cb, &sentinel);

    /* Register: handler + ctx stored. */
    wolfIP_register_eapol_handler(&s, test_eapol_cb, &sentinel);
    ck_assert_ptr_eq((void *)s.eapol_handler, (void *)test_eapol_cb);
    ck_assert_ptr_eq(s.eapol_handler_ctx,     &sentinel);

    /* Unregister: passing NULL handler clears it. */
    wolfIP_register_eapol_handler(&s, NULL, NULL);
    ck_assert_ptr_eq((void *)s.eapol_handler, NULL);
    ck_assert_ptr_eq(s.eapol_handler_ctx,     NULL);
}
END_TEST

/* The generic link-layer hook next to it in wolfip.h. The demux table
 * behind it is not written yet, so it registers nothing and says so; what
 * matters is that it is defined at all, because a declaration with no
 * definition turned an ordinary call into a link error. */
START_TEST(test_register_l2_handler_reports_not_implemented)
{
    struct wolfIP s;
    const uint8_t macs[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};
    int sentinel = 0x5A;

    wolfIP_init(&s);
    ck_assert_int_eq(wolfIP_register_l2_handler(&s, 0x86DD, test_eapol_cb,
                                                &sentinel, macs, 1),
                     -WOLFIP_ENOSYS);
    /* Same answer for the unregister form and for a NULL stack: nothing is
     * stored either way, so no argument makes it succeed. */
    ck_assert_int_eq(wolfIP_register_l2_handler(&s, 0x86DD, NULL, NULL,
                                                NULL, 0),
                     -WOLFIP_ENOSYS);
    ck_assert_int_eq(wolfIP_register_l2_handler(NULL, 0x86DD, NULL, NULL,
                                                NULL, 0),
                     -WOLFIP_ENOSYS);
    /* And it must not have quietly claimed the EAPOL slot on the way. */
    ck_assert_ptr_eq((void *)s.eapol_handler, NULL);
}
END_TEST

static struct {
    int          called;
    unsigned int if_idx;
    uint32_t     len;
    uint8_t      buf[64];
} g_eapol_cap;

static int test_eapol_capture_cb(void *ctx, unsigned int if_idx,
                                 const uint8_t *frame, uint32_t len)
{
    (void)ctx;
    g_eapol_cap.called++;
    g_eapol_cap.if_idx = if_idx;
    g_eapol_cap.len = len;
    if (len <= sizeof(g_eapol_cap.buf))
        memcpy(g_eapol_cap.buf, frame, len);
    return 0;
}

START_TEST(test_eapol_handler_dispatch)
{
    struct wolfIP s;
    static const struct wolfIP_wifi_ops dummy_ops; /* non-NULL: marks a Wi-Fi if */
    uint8_t frame[32];
    static const uint8_t payload[] =
        { 0x01, 0x00, 0x00, 0x05, 0xDE, 0xAD, 0xBE, 0xEF };
    const uint32_t flen = ETH_HEADER_LEN + (uint32_t)sizeof(payload);

    wolfIP_init(&s);
    /* The 0x888E demux only fires on a Wi-Fi interface (wifi_ops != NULL). */
    s.ll_dev[TEST_PRIMARY_IF].wifi_ops = &dummy_ops;

    /* dst = our MAC, src = AP, ethertype 0x888E, then the EAPOL payload. */
    memcpy(&frame[0], s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memset(&frame[6], 0x22, 6);
    frame[12] = 0x88;
    frame[13] = 0x8E;
    memcpy(&frame[ETH_HEADER_LEN], payload, sizeof(payload));

    /* Registered handler: receives the payload with the Ethernet header
     * stripped, and IP/ARP processing is skipped (recv_on returns early). */
    memset(&g_eapol_cap, 0, sizeof(g_eapol_cap));
    wolfIP_register_eapol_handler(&s, test_eapol_capture_cb, NULL);
    wolfIP_recv(&s, frame, flen);
    ck_assert_int_eq(g_eapol_cap.called, 1);
    ck_assert_int_eq((int)g_eapol_cap.len, (int)sizeof(payload));
    ck_assert_mem_eq(g_eapol_cap.buf, payload, sizeof(payload));

    /* No handler registered: a 0x888E frame is dropped, not dispatched. */
    wolfIP_register_eapol_handler(&s, NULL, NULL);
    memset(&g_eapol_cap, 0, sizeof(g_eapol_cap));
    wolfIP_recv(&s, frame, flen);
    ck_assert_int_eq(g_eapol_cap.called, 0);
}
END_TEST

START_TEST(test_sock_connect_udp_bound_ip_not_local)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->bound_local_ip = 0x0A0000FEU;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_connect(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_sock_connect_udp_bound_ip_success)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    ip4 local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->bound_local_ip = local_ip;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_uint_eq(ts->local_ip, local_ip);
    ck_assert_uint_eq(ts->if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_sock_connect_udp_primary_fallback)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_SECOND_IF].ip = IPADDR_ANY;
    s.ipconf[TEST_SECOND_IF].gw = 0xC0A801FEU;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0xC0A80199U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_uint_eq(ts->local_ip, primary_ip);
}
END_TEST

START_TEST(test_sock_connect_icmp_primary_fallback)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_SECOND_IF].ip = IPADDR_ANY;
    s.ipconf[TEST_SECOND_IF].gw = 0xC0A801FEU;

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->local_ip = 0;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = 0;
    sin.sin_addr.s_addr = ee32(0xC0A80199U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, icmp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_uint_eq(ts->local_ip, primary_ip);
}
END_TEST

START_TEST(test_sock_connect_tcp_filter_drop)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_CONNECTING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_CONNECTING));

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_CLOSED;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -1);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSED);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
}
END_TEST

START_TEST(test_dhcp_send_request_rejects_null_stack)
{
    ck_assert_int_eq(dhcp_send_request(NULL), -1);
}
END_TEST

START_TEST(test_dhcp_send_request_renewing_sets_ciaddr_and_rebind_deadline)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct ipconf *primary;
    struct pkt_desc *desc;
    struct wolfIP_udp_datagram *udp;
    struct dhcp_msg *req;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    primary->ip = 0x0A000064U;
    primary->mask = 0xFFFFFF00U;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_ip = primary->ip;
    s.dhcp_state = DHCP_RENEWING;
    s.dhcp_rebind_at = 1500U;
    s.last_tick = 1000U;

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    ck_assert_int_eq(dhcp_send_request(&s), 0);
    ck_assert_uint_eq(ts->remote_ip, s.dhcp_server_ip);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_rebind_at);

    desc = fifo_peek(&ts->sock.udp.txbuf);
    ck_assert_ptr_nonnull(desc);
    udp = (struct wolfIP_udp_datagram *)(ts->txmem + desc->pos + sizeof(*desc));
    req = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(req->ciaddr, ee32(primary->ip));
}
END_TEST

START_TEST(test_dhcp_send_request_rebinding_broadcasts_to_lease_expiry)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct ipconf *primary;
    struct pkt_desc *desc;
    struct wolfIP_udp_datagram *udp;
    struct dhcp_msg *req;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    primary->ip = 0x0A000064U;
    primary->mask = 0xFFFFFF00U;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_ip = primary->ip;
    s.dhcp_state = DHCP_REBINDING;
    s.dhcp_lease_expires = 1300U;
    s.last_tick = 1000U;

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    ck_assert_int_eq(dhcp_send_request(&s), 0);
    ck_assert_uint_eq(ts->remote_ip, 0xFFFFFFFFU);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.dhcp_lease_expires);

    desc = fifo_peek(&ts->sock.udp.txbuf);
    ck_assert_ptr_nonnull(desc);
    udp = (struct wolfIP_udp_datagram *)(ts->txmem + desc->pos + sizeof(*desc));
    req = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(req->ciaddr, ee32(primary->ip));
}
END_TEST

START_TEST(test_dhcp_send_request_send_failure_retries_next_tick)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct ipconf *primary;
    uint8_t tiny[2];

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    primary->ip = 0x0A000064U;
    primary->mask = 0xFFFFFF00U;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_ip = primary->ip;
    s.dhcp_xid = 1U;
    s.dhcp_state = DHCP_REQUEST_SENT;
    s.last_tick = 1000U;

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    ck_assert_int_eq(dhcp_send_request(&s), -WOLFIP_EAGAIN);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.txbuf), NULL);
    ck_assert_uint_eq(ts->local_ip, 0U);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.last_tick + 1U);
}
END_TEST

START_TEST(test_dhcp_send_discover_send_failure_retries_next_tick)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t tiny[2];

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_xid = 1U;
    s.last_tick = 1000U;

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    ck_assert_int_eq(dhcp_send_discover(&s), -WOLFIP_EAGAIN);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.txbuf), NULL);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.last_tick + 1U);
}
END_TEST

START_TEST(test_dhcp_messages_set_secs_from_process_start)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_udp_datagram *udp;
    struct dhcp_msg *msg;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_xid = 1U;
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.dhcp_start_tick = 1000U;
    s.last_tick = 3500U;
    ck_assert_int_eq(dhcp_send_discover(&s), 0);

    desc = fifo_peek(&ts->sock.udp.txbuf);
    ck_assert_ptr_nonnull(desc);
    udp = (struct wolfIP_udp_datagram *)(ts->txmem + desc->pos + sizeof(*desc));
    msg = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(ee16(msg->secs), 2U);

    ck_assert_ptr_nonnull(fifo_pop(&ts->sock.udp.txbuf));
    s.dhcp_state = DHCP_REQUEST_SENT;
    s.last_tick = 4200U;
    ck_assert_int_eq(dhcp_send_request(&s), 0);

    desc = fifo_peek(&ts->sock.udp.txbuf);
    ck_assert_ptr_nonnull(desc);
    udp = (struct wolfIP_udp_datagram *)(ts->txmem + desc->pos + sizeof(*desc));
    msg = (struct dhcp_msg *)udp->data;
    ck_assert_uint_eq(ee16(msg->secs), 3U);
}
END_TEST

START_TEST(test_dhcp_discover_first_retry_delay_rfc2131)
{
    struct wolfIP s;
    uint64_t delay;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_xid = 1U;
    s.last_tick = 1000U;
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);

    ck_assert_int_eq(dhcp_send_discover(&s), 0);
    ck_assert_int_ne(s.dhcp_timer, NO_TIMER);
    delay = find_timer_expiry(&s, s.dhcp_timer) - s.last_tick;
    /* RFC 2131 §4.1 (10 Mb/s Ethernet example): first retransmission
     * at 4 s, randomized uniformly by plus or minus 1 s. */
    ck_assert_uint_ge(delay, 3000U);
    ck_assert_uint_le(delay, 5000U);
}
END_TEST

/* A configured discover base smaller than the jitter half-window must not
 * underflow the centered jitter window (which would schedule the retry
 * far in the future). */
START_TEST(test_dhcp_discover_retry_delay_small_base_no_underflow)
{
    struct wolfIP s;
    uint64_t delay;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Default base: 4 s ± 1 s window. */
    delay = dhcp_discover_retry_delay(&s, 4000U);
    ck_assert_uint_ge(delay, 3000U);
    ck_assert_uint_le(delay, 5000U);

    /* Base below the jitter half-window stays bounded. */
    delay = dhcp_discover_retry_delay(&s, 200U);
    ck_assert_uint_le(delay, 2000U);
}
END_TEST

/* RFC 2131 4.4.1: a discovering client has no IP address and cannot
 * receive a unicast reply, so DHCPDISCOVER must carry the BROADCAST bit
 * (bit 15 of the flags field) so the server broadcasts the DHCPOFFER. */
START_TEST(test_dhcp_discover_sets_broadcast_flag)
{
    struct wolfIP s;
    struct dhcp_msg *msg;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_xid = 1U;
    s.last_tick = 1000U;
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);

    last_frame_sent_size = 0;
    ck_assert_int_eq(dhcp_send_discover(&s), 0);
    (void)wolfIP_poll(&s, 10);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    msg = (struct dhcp_msg *)(last_frame_sent +
            ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN);
    ck_assert_uint_eq(msg->flags, ee16(0x8000));
}
END_TEST

/* RFC 2131 4.4.1: the BROADCAST bit is set only while the client has no
 * bound IP (the initial DHCPREQUEST). In RENEWING and REBINDING the client
 * holds a bound IP and expects a unicast reply, so the bit stays clear. */
START_TEST(test_dhcp_request_broadcast_flag_by_state)
{
    struct wolfIP s;
    struct dhcp_msg *msg;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 1U;
    s.last_tick = 1000U;
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_server_ip = 0x0A000064U;
    s.dhcp_ip = 0x0A000065U;

    /* Pre-seed ARP for the renewal server so the RENEWING unicast flushes
     * (otherwise the frame waits on ARP and the capture stays stale). */
    s.arp.neighbors[0].ip = 0x0A000064U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memset(s.arp.neighbors[0].mac, 0x02, 6);

    /* Initial REQUEST (no bound IP): BROADCAST bit set. */
    s.dhcp_state = DHCP_REQUEST_SENT;
    last_frame_sent_size = 0;
    ck_assert_int_eq(dhcp_send_request(&s), 0);
    (void)wolfIP_poll(&s, 10);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    msg = (struct dhcp_msg *)(last_frame_sent +
            ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN);
    ck_assert_uint_eq(msg->flags, ee16(0x8000));

    /* RENEWING (bound IP): BROADCAST bit clear. */
    s.dhcp_state = DHCP_RENEWING;
    last_frame_sent_size = 0;
    ck_assert_int_eq(dhcp_send_request(&s), 0);
    (void)wolfIP_poll(&s, 10);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    msg = (struct dhcp_msg *)(last_frame_sent +
            ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN);
    ck_assert_uint_eq(msg->flags, 0);

    /* REBINDING (bound IP): BROADCAST bit clear. */
    s.dhcp_state = DHCP_REBINDING;
    last_frame_sent_size = 0;
    ck_assert_int_eq(dhcp_send_request(&s), 0);
    (void)wolfIP_poll(&s, 10);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    msg = (struct dhcp_msg *)(last_frame_sent +
            ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN);
    ck_assert_uint_eq(msg->flags, 0);
}
END_TEST


/* Atomicity: a rejected DHCPACK must not leave a partial network
 * configuration behind. This ACK carries valid IP/mask/gw/DNS options
 * (all different from the live values) but omits the mandatory
 * lease-time option (51), so dhcp_parse_ack() rejects it. The live
 * ipconf and dns_server must be left exactly as they were. Pre-fix, the
 * inline option writes committed the new values before the lease-time
 * check failed, so the rejected ACK corrupted the running config. */
START_TEST(test_dhcp_parse_ack_reject_preserves_config)
{
    struct wolfIP s;
    struct ipconf *primary;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    uint32_t ip_before, mask_before, gw_before, dns_before, srv_before;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0x0A000064U);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    /* Live configuration to preserve. */
    ip_before = primary->ip;          /* 0x0A000001 */
    mask_before = primary->mask;      /* 0xFFFFFF00 */
    gw_before = primary->gw;          /* 0x0A000064 */
    s.dns_server = 0x08080808U;
    dns_before = s.dns_server;
    s.dhcp_server_ip = 0x0A000064U;
    srv_before = s.dhcp_server_ip;
    s.dhcp_xid = 0x12345678U;

    /* Build an ACK offering DIFFERENT config values, with a matching
     * server-id (so the identity check passes) but no lease time. */
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.xid = ee32(0x12345678U);
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE; opt->len = 1; opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID; opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0x0A000064U);
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_OFFER_IP; opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0x0A0000AAU);   /* != ip_before */
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK; opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0xFFFFFE00U);   /* != mask_before */
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_ROUTER; opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0x0A000099U);   /* != gw_before */
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_DNS; opt->len = 4;
    DHCP_OPT_u32_to_data(opt, 0x01010101U);   /* != dns_before */
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END; opt->len = 0;

    /* No lease time -> rejected. */
    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), -1);

    /* Live config must be untouched. */
    ck_assert_uint_eq(primary->ip, ip_before);
    ck_assert_uint_eq(primary->mask, mask_before);
    ck_assert_uint_eq(primary->gw, gw_before);
    ck_assert_uint_eq(s.dns_server, dns_before);
    ck_assert_uint_eq(s.dhcp_server_ip, srv_before);
}
END_TEST


START_TEST(test_sock_connect_tcp_src_port_low)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_CLOSED;
    ts->src_port = 1;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EAGAIN);
    ck_assert_uint_eq(ts->src_port, 1);
}
END_TEST

START_TEST(test_sock_connect_tcp_initial_seq_randomized)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_CLOSED;
    ts->src_port = 23456;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5555);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            -WOLFIP_EAGAIN);
    ck_assert_uint_ne(ts->sock.tcp.seq, 0U);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, ts->sock.tcp.seq);
}
END_TEST

START_TEST(test_sock_sendto_more_error_paths)
{
    struct wolfIP s;
    int tcp_sd;
    int udp_sd;
    int icmp_sd;
    struct tsocket *ts;
    /* Zero-initialized: this error-path test passes &sin into sendto without
     * filling it, which newer clang flags under -Wuninitialized-const-pointer. */
    struct wolfIP_sockaddr_in sin = {0};
    uint8_t buf[64];
    uint8_t tiny[128];
    uint8_t tiny_udp[32];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, tiny, sizeof(tiny));
    ret = wolfIP_sock_sendto(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny_udp, sizeof(tiny_udp));
    ret = wolfIP_sock_sendto(&s, udp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_int_eq(ret, -1);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ret = wolfIP_sock_sendto(&s, icmp_sd, NULL, 0, 0, (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, -1);
}
END_TEST

START_TEST(test_sock_sendto_udp_no_dest)
{
    struct wolfIP s;
    int udp_sd;
    uint8_t buf[4] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, buf, sizeof(buf), 0, NULL, 0), -1);
}
END_TEST

START_TEST(test_sock_sendto_udp_addrlen_short)
{
    struct wolfIP s;
    int udp_sd;
    uint8_t buf[4] = {0};
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, 1), -1);
}
END_TEST

START_TEST(test_sock_sendto_udp_len_too_large)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t buf[WI_IP_MTU] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, buf,
            (size_t)(WI_IP_MTU - IP_HEADER_LEN - UDP_HEADER_LEN + 1), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -1);
}
END_TEST

START_TEST(test_sock_sendto_udp_fifo_full)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t tiny[2];
    uint8_t buf[4] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_sendto_icmp_len_invalid)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t buf[ICMP_HEADER_LEN - 1] = {0};
    uint8_t bigbuf[WI_IP_MTU] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EINVAL);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, bigbuf,
            (size_t)(WI_IP_MTU - IP_HEADER_LEN + 1), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_sock_sendto_icmp_fifo_full)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t tiny[2];
    uint8_t buf[ICMP_HEADER_LEN] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_sendto_icmp_addrlen_short)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t buf[ICMP_HEADER_LEN] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, 1), -1);
}
END_TEST

START_TEST(test_sock_sendto_icmp_remote_zero)
{
    struct wolfIP s;
    int icmp_sd;
    uint8_t buf[ICMP_HEADER_LEN] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, buf, sizeof(buf), 0, NULL, 0), -1);
}
END_TEST

START_TEST(test_sock_sendto_tcp_txbuf_full)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    uint8_t buf[8] = {0};
    uint8_t tiny[16];

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);
    fifo_init(&ts->sock.tcp.txbuf, tiny, sizeof(tiny));

    ck_assert_int_eq(wolfIP_sock_sendto(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0), -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_sendto_tcp_partial_send_only)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    size_t seg_payload = TCP_MSS - TCP_OPTIONS_LEN;
    size_t payload_len = seg_payload;
    uint8_t buf[seg_payload * 2];
    size_t required = sizeof(struct pkt_desc) + sizeof(struct wolfIP_tcp_seg) +
        TCP_OPTIONS_LEN + payload_len;
    /* Provide a small alignment cushion so one segment fits but two do not. */
    uint8_t txbuf[required + 8];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);
    fifo_init(&ts->sock.tcp.txbuf, txbuf, sizeof(txbuf));

    memset(buf, 0xAB, sizeof(buf));
    /* Expect a partial send because the tx buffer fits only one segment
     * (includes full TCP/IP header size and alignment padding). */
    ret = wolfIP_sock_sendto(&s, tcp_sd, buf, sizeof(buf), 0, NULL, 0);
    ck_assert_msg(ret > 0, "expected partial send, got %d", ret);
}
END_TEST

START_TEST(test_sock_sendto_udp_fifo_push_fails_returns_eagain)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    uint8_t txbuf[4096];
    enum { UDP_PAYLOAD_LEN =
        (WI_IP_MTU - IP_HEADER_LEN - UDP_HEADER_LEN) > 1000
            ? 1000
            : (WI_IP_MTU - IP_HEADER_LEN - UDP_HEADER_LEN)
    };
    uint8_t payload[UDP_PAYLOAD_LEN];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->dst_port = 4321;
    ts->remote_ip = 0x0A000002U;
    ts->local_ip = 0x0A000001U;

    fifo_init(&ts->sock.udp.txbuf, txbuf, sizeof(txbuf));
    ts->sock.udp.txbuf.head = 100;
    ts->sock.udp.txbuf.tail = 100 + UDP_PAYLOAD_LEN;
    ts->sock.udp.txbuf.h_wrap = 3000;

    memset(payload, 0xEE, sizeof(payload));
    ret = wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0, NULL, 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_sendto_icmp_fifo_push_fails_returns_eagain)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    uint8_t txbuf[4096];
    enum { ICMP_PAYLOAD_LEN =
        (WI_IP_MTU - IP_HEADER_LEN) > 1000
            ? 1000
            : (WI_IP_MTU - IP_HEADER_LEN)
    };
    uint8_t payload[ICMP_PAYLOAD_LEN];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->remote_ip = 0x0A000002U;

    fifo_init(&ts->sock.udp.txbuf, txbuf, sizeof(txbuf));
    ts->sock.udp.txbuf.head = 100;
    ts->sock.udp.txbuf.tail = 100 + ICMP_PAYLOAD_LEN;
    ts->sock.udp.txbuf.h_wrap = 3000;

    memset(payload, 0xEE, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    ret = wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0, NULL, 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_recvfrom_icmp_paths)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct {
        struct wolfIP_icmp_packet icmp;
        uint8_t payload[2];
    } icmp_frame;
    struct pkt_desc *desc;
    uint8_t rxbuf[ICMP_HEADER_LEN + 2];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    fifo_init(&ts->sock.udp.rxbuf, ts->rxmem, RXBUF_SIZE);

    ret = wolfIP_sock_recvfrom(&s, icmp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);

    memset(&icmp_frame, 0, sizeof(icmp_frame));
    icmp_frame.icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN + sizeof(icmp_frame.payload));
    icmp_frame.icmp.type = ICMP_ECHO_REPLY;
    icmp_frame.icmp.code = 0;
    {
        uint8_t *payload = ((uint8_t *)&icmp_frame.icmp.type) + ICMP_HEADER_LEN;
        payload[0] = 0xAA;
        payload[1] = 0xBB;
    }
    ck_assert_int_eq(fifo_push(&ts->sock.udp.rxbuf, &icmp_frame, sizeof(icmp_frame)), 0);
    desc = fifo_peek(&ts->sock.udp.rxbuf);
    ck_assert_ptr_nonnull(desc);

    ret = wolfIP_sock_recvfrom(&s, icmp_sd, rxbuf, (size_t)(ICMP_HEADER_LEN - 1), 0, NULL, NULL);
    ck_assert_int_eq(ret, -1);

    ret = wolfIP_sock_recvfrom(&s, icmp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

#ifdef DEBUG_UDP
START_TEST(test_wolfip_print_udp_short_len_no_oob)
{
    struct wolfIP_udp_datagram udp;

    memset(&udp, 0, sizeof(udp));
    udp.len = ee16(4); /* Invalid: shorter than UDP header. */
    wolfIP_print_udp(&udp);
}
END_TEST
#endif

START_TEST(test_sock_recvfrom_icmp_readable_stays_when_queue_nonempty)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct {
        struct wolfIP_icmp_packet icmp;
        uint8_t payload[2];
    } icmp_frame;
    uint8_t rxbuf[ICMP_HEADER_LEN + 2];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    fifo_init(&ts->sock.udp.rxbuf, ts->rxmem, RXBUF_SIZE);

    memset(&icmp_frame, 0, sizeof(icmp_frame));
    icmp_frame.icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN + sizeof(icmp_frame.payload));
    icmp_frame.icmp.type = ICMP_ECHO_REPLY;
    icmp_frame.icmp.code = 0;
    icmp_frame.payload[0] = 0xAA;
    icmp_frame.payload[1] = 0xBB;
    ck_assert_int_eq(fifo_push(&ts->sock.udp.rxbuf, &icmp_frame, sizeof(icmp_frame)), 0);
    ck_assert_int_eq(fifo_push(&ts->sock.udp.rxbuf, &icmp_frame, sizeof(icmp_frame)), 0);

    ts->events |= CB_EVENT_READABLE;
    ret = wolfIP_sock_recvfrom(&s, icmp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, ICMP_HEADER_LEN + 2);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
    ck_assert_uint_ne(ts->events & CB_EVENT_READABLE, 0U);
}
END_TEST

START_TEST(test_sock_recvfrom_udp_short_addrlen)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = 1;
    uint8_t buf[8];

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_sock_recvfrom_icmp_short_addrlen)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = 1;
    uint8_t buf[8];

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, icmp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EINVAL);
}
END_TEST

/* F-5495: a NULL receive buffer with a nonzero length must be rejected instead
 * of being copied into. With a datagram already queued, the prior code reached
 * memcpy(buf=NULL, ...) and crashed. */
START_TEST(test_sock_recvfrom_null_buf_rejected)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    uint8_t payload[4] = { 1, 2, 3, 4 };

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->src_port = ee16(4444);

    /* Queue a datagram so the recvfrom path would otherwise reach the copy. */
    enqueue_udp_rx(ts, payload, sizeof(payload), 5555);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_sd, NULL, 64, 0, NULL, NULL),
                     -WOLFIP_EINVAL);
    /* Rejected before any dequeue: the datagram is still queued. */
    ck_assert_uint_gt(fifo_len(&ts->sock.udp.rxbuf), 0U);
}
END_TEST

START_TEST(test_sock_recvfrom_udp_fifo_alignment)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in from;
    socklen_t from_len;
    uint8_t buf[16];
    uint8_t payload1[3] = {0xA1, 0xA2, 0xA3};
    uint8_t payload2[5] = {0xB1, 0xB2, 0xB3, 0xB4, 0xB5};
    uint8_t payload3[7] = {0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7};
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->src_port = 1234;

    enqueue_udp_rx(ts, payload1, sizeof(payload1), 1111);
    enqueue_udp_rx(ts, payload2, sizeof(payload2), 2222);
    enqueue_udp_rx(ts, payload3, sizeof(payload3), 3333);

    memset(buf, 0, sizeof(buf));
    ret = wolfIP_sock_recv(&s, udp_sd, buf, sizeof(buf), 0);
    ck_assert_int_eq(ret, (int)sizeof(payload1));
    ck_assert_mem_eq(buf, payload1, sizeof(payload1));

    memset(&from, 0, sizeof(from));
    from_len = sizeof(from);
    memset(buf, 0, sizeof(buf));
    ret = wolfIP_sock_recvfrom(&s, udp_sd, buf, sizeof(buf), 0,
            (struct wolfIP_sockaddr *)&from, &from_len);
    ck_assert_int_eq(ret, (int)sizeof(payload2));
    ck_assert_mem_eq(buf, payload2, sizeof(payload2));
    ck_assert_uint_eq(from.sin_port, ee16(2222));
    ck_assert_uint_eq(from_len, sizeof(from));

    memset(buf, 0, sizeof(buf));
    ret = wolfIP_sock_recv(&s, udp_sd, buf, sizeof(buf), 0);
    ck_assert_int_eq(ret, (int)sizeof(payload3));
    ck_assert_mem_eq(buf, payload3, sizeof(payload3));

    ret = wolfIP_sock_recv(&s, udp_sd, buf, sizeof(buf), 0);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_sock_recvfrom_udp_payload_too_long)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[16] = {0};
    uint8_t rxbuf[4];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    inject_udp_datagram(&s, TEST_PRIMARY_IF, 0x0A000002U, 0x0A000001U, 4321, 1234,
            payload, sizeof(payload));

    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EINVAL);
    ck_assert_ptr_eq(fifo_peek(&s.udpsockets[SOCKET_UNMARK(udp_sd)].sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_sock_recvfrom_udp_readable_stays_when_queue_nonempty)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    uint8_t payload1[2] = {0xAA, 0xBB};
    uint8_t payload2[2] = {0xCC, 0xDD};
    uint8_t buf[4];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->src_port = 1234;

    enqueue_udp_rx(ts, payload1, sizeof(payload1), 1111);
    enqueue_udp_rx(ts, payload2, sizeof(payload2), 2222);
    ts->events |= CB_EVENT_READABLE;

    memset(buf, 0, sizeof(buf));
    ret = wolfIP_sock_recvfrom(&s, udp_sd, buf, sizeof(buf), 0, NULL, NULL);
    ck_assert_int_eq(ret, (int)sizeof(payload1));
    ck_assert_mem_eq(buf, payload1, sizeof(payload1));
    ck_assert_uint_ne(ts->events & CB_EVENT_READABLE, 0U);
}
END_TEST

START_TEST(test_sock_recvfrom_icmp_payload_too_long)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint8_t rxbuf[4];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN + 8);
    fifo_push(&ts->sock.udp.rxbuf, &icmp, sizeof(icmp));

    ret = wolfIP_sock_recvfrom(&s, icmp_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -1);
}
END_TEST

START_TEST(test_icmp_input_echo_reply_queues)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = ee16(0x1234);

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(ts->remote_ip);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 55;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REPLY;
    icmp_set_echo_id(&icmp, ts->src_port);
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    /* The reply is destined to a configured local IP (10.0.0.1). */
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
    ck_assert_uint_eq(ts->last_pkt_ttl, 55);
}
END_TEST

/* F-5733: icmp_input must only deliver an ECHO_REPLY that is actually addressed
 * to one of our configured local IPs, mirroring the ECHO_REQUEST guard. A
 * forged reply to a non-local dst (matching only a wildcard local_ip==0 socket
 * by a guessed echo id) must be dropped. */
START_TEST(test_icmp_input_echo_reply_wrong_dst_dropped)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->local_ip = 0;                 /* wildcard: per-socket dst check skipped */
    ts->remote_ip = 0;                /* accept from any source */
    ts->src_port = ee16(0x1234);      /* echo id the attacker guesses */
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    /* Forged reply addressed to an IP that is NOT one of ours: must be dropped
     * before reaching the socket. */
    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000099U);  /* not a configured local IP */
    icmp.ip.ttl = 55;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REPLY;
    icmp_set_echo_id(&icmp, ts->src_port);
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    /* The same reply addressed to our configured local IP is delivered. */
    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);  /* configured local IP */
    icmp.ip.ttl = 55;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REPLY;
    icmp_set_echo_id(&icmp, ts->src_port);
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST

/* sendto() rewrites local_ip to the egress interface's address on every
 * send; ingress matching must use the bound address (wildcard here),
 * otherwise a reply to an earlier ping on the other interface is dropped. */
START_TEST(test_icmp_input_echo_reply_after_second_if_sendto_delivered)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_icmp_packet icmp;
    uint8_t peer_mac[6] = {0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    uint32_t frame_len;
    uint8_t payload[ICMP_HEADER_LEN] = {0, 0, 0, 0, 0, 0, 0, 1};

    setup_stack_with_two_ifaces(&s, 0x0a000001U, 0x0a000101U);
    s.arp.neighbors[0].ip = 0x0a000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));
    s.arp.neighbors[1].ip = 0x0a000102U;
    s.arp.neighbors[1].if_idx = TEST_SECOND_IF;
    memcpy(s.arp.neighbors[1].mac, peer_mac, sizeof(peer_mac));

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];

    /* Ping through the primary, then through the secondary: the second
     * send rewrites local_ip to the secondary's address. */
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0a000002U);
    ck_assert_int_ge(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                                        (const struct wolfIP_sockaddr *)&sin,
                                        sizeof(sin)), 0);
    ck_assert_uint_eq(ts->local_ip, 0x0a000001U);
    ck_assert_uint_ne(ts->src_port, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0a000102U);
    ck_assert_int_ge(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                                        (const struct wolfIP_sockaddr *)&sin,
                                        sizeof(sin)), 0);
    ck_assert_uint_eq(ts->local_ip, 0x0a000101U);

    /* The reply to the first ping is addressed to the primary's address:
     * a wildcard-bound socket must receive it. */
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);
    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0a000002U);
    icmp.ip.dst = ee32(0x0a000001U);
    icmp.ip.ttl = 55;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REPLY;
    icmp_set_echo_id(&icmp, ts->src_port);
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST

START_TEST(test_icmp_input_echo_request_reply_sent)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    struct wolfIP_icmp_packet *reply;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.ttl = 1;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    reply = (struct wolfIP_icmp_packet *)last_frame_sent;
    ck_assert_uint_eq(reply->type, ICMP_ECHO_REPLY);
    ck_assert_uint_eq(reply->ip.ttl, 64);
}
END_TEST

START_TEST(test_icmp_input_echo_reply_sets_df)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    struct wolfIP_icmp_packet *reply;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.ttl = 1;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.flags_fo = 0;
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    reply = (struct wolfIP_icmp_packet *)last_frame_sent;
    ck_assert_uint_eq(reply->type, ICMP_ECHO_REPLY);
    ck_assert_uint_eq(ee16(reply->ip.flags_fo) & 0x4000U, 0x4000U);
}
END_TEST

START_TEST(test_icmp_echo_reply_code_zeroed)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    struct wolfIP_icmp_packet *reply;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    /* a non-zero code on the request is malformed per RFC 792, but the
     * reply must not propagate it - echo reply code is always 0 */
    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.ttl = 64;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.code = 5;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    reply = (struct wolfIP_icmp_packet *)last_frame_sent;
    ck_assert_uint_eq(reply->type, ICMP_ECHO_REPLY);
    ck_assert_uint_eq(reply->code, 0U);
    /* reply checksum must cover the corrected type/code pair */
    ck_assert_uint_eq(icmp_checksum(reply, ICMP_HEADER_LEN), 0U);
}
END_TEST

START_TEST(test_icmp_input_echo_request_bad_checksum_dropped)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.ttl = 64;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    icmp.csum ^= ee16(0x0001);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_icmp_input_echo_request_odd_len_reply_checksum)
{
    struct wolfIP s;
    uint8_t frame[sizeof(struct wolfIP_icmp_packet) + 1];
    struct wolfIP_ip_packet *ip;
    struct wolfIP_icmp_packet *icmp;
    struct wolfIP_icmp_packet *reply;
    uint32_t frame_len;
    uint16_t icmp_len;
    uint32_t sum;
    uint16_t word;
    uint32_t i;
    const uint8_t *ptr;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(frame, 0, sizeof(frame));
    ip   = (struct wolfIP_ip_packet  *)frame;
    icmp = (struct wolfIP_icmp_packet *)frame;

    icmp_len = ICMP_HEADER_LEN + 1;

    ip->src     = ee32(0x0A000002U);
    ip->dst     = ee32(0x0A000001U);
    ip->ttl     = 64;
    ip->len     = ee16(IP_HEADER_LEN + icmp_len);
    icmp->type  = ICMP_ECHO_REQUEST;
    icmp->code  = 0;
    icmp->csum  = 0;
    ((uint8_t *)&icmp->type)[ICMP_HEADER_LEN] = 0xAB;
    icmp->csum  = ee16(icmp_checksum(icmp, icmp_len));

    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + icmp_len);
    icmp_input(&s, TEST_PRIMARY_IF, ip, frame_len);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    reply = (struct wolfIP_icmp_packet *)last_frame_sent;
    ck_assert_uint_eq(reply->type, ICMP_ECHO_REPLY);

    ptr = (const uint8_t *)(&reply->type);
    sum = 0;
    for (i = 0; i < (uint32_t)(icmp_len & ~1u); i += 2) {
        memcpy(&word, ptr + i, sizeof(word));
        sum += ee16(word);
    }
    if (icmp_len & 0x01) {
        uint16_t spare = 0;
        spare |= ptr[icmp_len - 1] << 8;
        sum += spare;
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    ck_assert_uint_eq(sum, 0xFFFFU);
}
END_TEST

START_TEST(test_icmp_input_echo_request_dhcp_running_no_reply)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_DISCOVER_SENT;
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_icmp_input_echo_request_broadcast_no_reply)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0xFFFFFFFFU);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_icmp_input_echo_request_directed_broadcast_no_reply)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_state = DHCP_OFF;
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A0000FFU);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

/* Coverage: icmp_input must NOT reply to echo requests with multicast dst. */
START_TEST(test_icmp_input_echo_request_multicast_no_reply)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_state = DHCP_OFF;
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0xE0000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_icmp_input_echo_request_filter_drop)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_icmp_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_icmp_mask(0);
}
END_TEST

START_TEST(test_icmp_input_echo_request_ip_filter_drop)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_ip_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_ip_mask(0);
}
END_TEST

START_TEST(test_icmp_input_echo_request_eth_filter_drop)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_icmp_input_filter_drop_receiving)
{
    struct wolfIP s;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    filter_block_reason = WOLFIP_FILT_RECEIVING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_icmp_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));
    last_frame_sent_size = 0;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.csum = ee16(icmp_checksum(&icmp, ICMP_HEADER_LEN));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_icmp_mask(0);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_keeps_established_tcp_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_frag_needed_reduces_tcp_peer_mss)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;
    uint16_t next_hop_mtu;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->sock.tcp.peer_mss = 1200U;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_FRAG_NEEDED;
    next_hop_mtu = ee16(576U);
    memcpy(&icmp.unused[2], &next_hop_mtu, sizeof(next_hop_mtu));

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->sock.tcp.peer_mss, 536U);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_frag_needed_below_floor_preserves_peer_mss)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;
    uint16_t next_hop_mtu;
    static const uint16_t below_floor[] = { 0U, 41U, 67U, 68U, 575U };
    size_t i;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    for (i = 0; i < sizeof(below_floor) / sizeof(below_floor[0]); i++) {
        ts->sock.tcp.peer_mss = 1460U;

        memset(&icmp, 0, sizeof(icmp));
        icmp.ip.src = ee32(0x0A0000FEU);
        icmp.ip.dst = ee32(ts->local_ip);
        icmp.ip.ttl = 64;
        icmp.ip.proto = WI_IPPROTO_ICMP;
        icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
        icmp.type = ICMP_DEST_UNREACH;
        icmp.code = ICMP_FRAG_NEEDED;
        next_hop_mtu = ee16(below_floor[i]);
        memcpy(&icmp.unused[2], &next_hop_mtu, sizeof(next_hop_mtu));

        orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
        orig->ip.ver_ihl = 0x45;
        orig->ip.proto = WI_IPPROTO_TCP;
        orig->ip.src = ee32(ts->local_ip);
        orig->ip.dst = ee32(ts->remote_ip);
        orig->ip.len = ee16(IP_HEADER_LEN + 8U);
        orig->src_port = ee16(ts->src_port);
        orig->dst_port = ee16(ts->dst_port);

        icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                    ICMP_DEST_UNREACH_SIZE));

        icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

        ck_assert_uint_eq(ts->sock.tcp.peer_mss, 1460U);
    }
}
END_TEST

/* Regression: the PMTU peer_mss guard is monotonic-decrease (never
 * increase). A spoofed FRAG_NEEDED advertising a LARGER next-hop MTU must
 * not re-inflate peer_mss back up after a legitimate prior PMTU reduction.
 * This pins the `new_mss < peer_mss` direction: deleting/inverting that
 * clause lets a forged message restore peer_mss to the local MSS, cancelling
 * the reduction and re-creating a Path-MTU black hole (DF is set). */
START_TEST(test_icmp_input_dest_unreach_frag_needed_larger_mtu_does_not_raise_peer_mss)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;
    uint16_t next_hop_mtu;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    /* Simulate a prior legitimate PMTU reduction. */
    ts->sock.tcp.peer_mss = 536U;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_FRAG_NEEDED;
    /* Large next-hop MTU: derived MSS (1460) is ABOVE the current 536. */
    next_hop_mtu = ee16(1500U);
    memcpy(&icmp.unused[2], &next_hop_mtu, sizeof(next_hop_mtu));

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    /* peer_mss must be unchanged: the guard never raises it. */
    ck_assert_uint_eq(ts->sock.tcp.peer_mss, 536U);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_closes_syn_sent_tcp_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, 0U);
}
END_TEST

/* A passive listener lives in SYN_RCVD (is_listener=1). A hard ICMP error must
 * abort only the half-open connection and revert the socket to LISTEN, not
 * destroy the listening endpoint. */
START_TEST(test_icmp_input_dest_unreach_port_unreach_reverts_syn_rcvd_listener)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_RCVD;
    ts->sock.tcp.is_listener = 1;
    ts->sock.tcp.snd_una = 100; /* in-flight SYN-ACK occupies snd_una */
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);
    /* Embedded SEQ must lie in [snd_una, snd_una+1): the SYN-ACK sequence. */
    orig->seq = ee32(100);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    /* The listener reverts to LISTEN and stays a usable TCP socket; it is not
     * destroyed (proto kept, state LISTEN, is_listener set). */
    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_uint_eq(ts->sock.tcp.state, TCP_LISTEN);
    ck_assert_uint_eq(ts->sock.tcp.is_listener, 1);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_quoted_ip_options_keep_established_tcp_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t packet[sizeof(struct wolfIP_icmp_dest_unreachable_packet) + 4];
    struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)packet;
    struct wolfIP_ip_wire *orig_ip;
    uint8_t *orig_tcp;
    uint16_t port;
    uint32_t icmp_body_len;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(packet, 0, sizeof(packet));
    icmp_body_len = ICMP_HEADER_LEN + 24U + 8U;
    icmp->ip.src = ee32(0x0A0000FEU);
    icmp->ip.dst = ee32(ts->local_ip);
    icmp->ip.ttl = 64;
    icmp->ip.proto = WI_IPPROTO_ICMP;
    icmp->ip.len = ee16(IP_HEADER_LEN + icmp_body_len);
    icmp->type = ICMP_DEST_UNREACH;
    icmp->code = ICMP_PORT_UNREACH;

    orig_ip = (struct wolfIP_ip_wire *)(packet + sizeof(struct wolfIP_icmp_packet));
    orig_ip->ver_ihl = 0x46;
    orig_ip->proto = WI_IPPROTO_TCP;
    orig_ip->src = ee32(ts->local_ip);
    orig_ip->dst = ee32(ts->remote_ip);
    orig_ip->len = ee16(24U + 8U);
    memset(orig_ip->data, 0xAB, 4);

    orig_tcp = ((uint8_t *)orig_ip) + 24U;
    port = ee16(ts->src_port);
    memcpy(orig_tcp, &port, sizeof(port));
    port = ee16(ts->dst_port);
    memcpy(orig_tcp + sizeof(port), &port, sizeof(port));

    icmp->csum = ee16(icmp_checksum(icmp, icmp_body_len));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + icmp_body_len);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_mismatched_orig_src_ip_ignored)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(0x0A000099U);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_SENT);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_mismatched_orig_dst_ip_ignored)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(0x0A0000AAU);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_SENT);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_mismatched_orig_src_port_ignored)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16((uint16_t)(ts->src_port + 1U));
    orig->dst_port = ee16(ts->dst_port);

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_SENT);
}
END_TEST

START_TEST(test_icmp_input_dest_unreach_port_unreachable_mismatched_orig_dst_port_ignored)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_dest_unreachable_packet icmp;
    struct wolfIP_tcp_wire_prefix *orig;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.src = ee32(0x0A0000FEU);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;

    orig = (struct wolfIP_tcp_wire_prefix *)icmp.orig_packet;
    orig->ip.ver_ihl = 0x45;
    orig->ip.proto = WI_IPPROTO_TCP;
    orig->ip.src = ee32(ts->local_ip);
    orig->ip.dst = ee32(ts->remote_ip);
    orig->ip.len = ee16(IP_HEADER_LEN + 8U);
    orig->src_port = ee16(ts->src_port);
    orig->dst_port = ee16((uint16_t)(ts->dst_port + 1U));

    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                ICMP_DEST_UNREACH_SIZE));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);

    ck_assert_uint_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_SENT);
}
END_TEST

START_TEST(test_dns_send_query_errors)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0;
    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), -101);

    s.dns_server = 0x08080808U;
    s.dns_id = 123;
    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), -16);
}
END_TEST

START_TEST(test_dns_schedule_timer_initial_jitter_and_cancel)
{
    struct wolfIP s;
    uint32_t timer_id;

    wolfIP_init(&s);
    s.last_tick = 100U;
    s.dns_retry_count = 0;
    test_rand_override_enabled = 1;
    test_rand_override_value = 390U;

    dns_schedule_timer(&s);
    ck_assert_int_ne(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dns_timer), 2490U);

    timer_id = s.dns_timer;
    dns_cancel_timer(&s);
    ck_assert_int_eq(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, timer_id), 0U);

    s.dns_retry_count = 1;
    dns_schedule_timer(&s);
    ck_assert_int_ne(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dns_timer), 4100U);

    test_rand_override_enabled = 0;
}
END_TEST

/* RFC 1035 s4.2.1: the first retransmission must not fire before 2 s. */
START_TEST(test_dns_schedule_timer_initial_not_below_2s)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.last_tick = 100U;
    s.dns_retry_count = 0;
    test_rand_override_enabled = 1;
    test_rand_override_value = 0U;

    dns_schedule_timer(&s);
    ck_assert_int_ne(s.dns_timer, NO_TIMER);
    ck_assert_uint_ge(find_timer_expiry(&s, s.dns_timer), 100U + 2000U);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_schedule_timer_caps_retry_shift)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.last_tick = 100U;
    /* The largest shift reachable: the single increment site caps the
     * count at DNS_QUERY_RETRIES. */
    s.dns_retry_count = DNS_QUERY_RETRIES;

    dns_schedule_timer(&s);
    ck_assert_int_ne(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dns_timer),
            100U + (DNS_QUERY_TIMEOUT << DNS_QUERY_RETRIES));
}
END_TEST

START_TEST(test_dns_send_query_schedules_timeout)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    test_rand_override_enabled = 1;
    test_rand_override_value = 390U;

    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ck_assert_uint_ne(id, 0U);
    ck_assert_uint_eq(s.dns_id, id);
    ck_assert_int_ne(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dns_timer), 2490U);
    test_rand_override_enabled = 0;
}
END_TEST

/* When the timer heap is full, dns_send_query must abort the armed query
 * (clearing dns_id) and return an error: a failed timeout insert would
 * leave the DNS busy guard (dns_id != 0) set with no timer to clear it,
 * wedging the resolver for every later lookup. */
START_TEST(test_dns_send_query_timer_heap_full_aborts)
{
    struct wolfIP s;
    struct wolfIP_timer t;
    uint16_t id = 0;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;

    /* Fill the timer heap so the DNS timeout insert fails. */
    for (i = 0; i < MAX_TIMERS; i++) {
        t.expires = s.last_tick + 1000U + (uint64_t)i;
        t.arg = NULL;
        t.cb = NULL;
        (void)timers_binheap_insert(&s.timers, t);
    }

    /* The query must abort (dns_id cleared) rather than wedge the resolver. */
    ck_assert_int_ne(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ck_assert_uint_eq(s.dns_id, 0U);
    ck_assert_uint_eq(s.dns_timer, NO_TIMER);
}
END_TEST

START_TEST(test_dns_send_query_send_failure_clears_outstanding_state)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint16_t id = 0;
    uint8_t tiny[2];

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;

    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), -WOLFIP_EAGAIN);
    ck_assert_uint_eq(id, 0U);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.txbuf), NULL);
    ck_assert_int_eq(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(s.dns_id, 0U);
    ck_assert_uint_eq(s.dns_retry_count, 0U);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_uint_eq(s.dns_query_len, 0U);
}
END_TEST

START_TEST(test_dns_resend_query_uses_stored_query_buffer)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint16_t id = 0;
    uint32_t tx_before;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    test_rand_override_enabled = 1;
    test_rand_override_value = 1U;

    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];
    tx_before = fifo_len(&ts->sock.udp.txbuf);
    ck_assert_uint_gt(s.dns_query_len, 0U);
    ck_assert_int_gt(dns_resend_query(&s), 0);
    ck_assert_uint_gt(fifo_len(&ts->sock.udp.txbuf), tx_before);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_resend_query_fails_without_valid_socket)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    test_rand_override_enabled = 1;
    test_rand_override_value = 2U;

    /* Seed a cached query, then invalidate the socket so resend must reject it. */
    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ck_assert_uint_gt(s.dns_query_len, 0U);
    s.dns_udp_sd = 0;
    ck_assert_int_eq(dns_resend_query(&s), -1);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_resend_query_fails_without_cached_query_buffer)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    test_rand_override_enabled = 1;
    test_rand_override_value = 3U;

    /* A live DNS socket alone is not enough; resend needs a cached query payload as well. */
    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    s.dns_query_len = 0U;
    ck_assert_int_eq(dns_resend_query(&s), -1);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_resend_query_fails_with_null_stack)
{
    ck_assert_int_eq(dns_resend_query(NULL), -1);
}
END_TEST

START_TEST(test_dns_abort_query_clears_timer_and_query_state)
{
    struct wolfIP s;
    uint32_t timer_id;

    wolfIP_init(&s);
    s.last_tick = 100U;
    s.dns_id = 0x1234U;
    s.dns_retry_count = 2U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_query_len = 32U;
    s.dns_lookup_cb = test_dns_lookup_cb;
    s.dns_ptr_cb = test_dns_ptr_cb;
    test_rand_override_enabled = 1;
    test_rand_override_value = 0U;

    dns_schedule_timer(&s);
    timer_id = s.dns_timer;
    ck_assert_int_ne(timer_id, NO_TIMER);

    dns_abort_query(&s);
    ck_assert_int_eq(s.dns_timer, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, timer_id), 0U);
    ck_assert_uint_eq(s.dns_id, 0U);
    ck_assert_uint_eq(s.dns_retry_count, 0U);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_uint_eq(s.dns_query_len, 0U);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);
    ck_assert_ptr_eq(s.dns_ptr_cb, NULL);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_timeout_retries_then_aborts_and_allows_new_query)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint16_t id1 = 0;
    uint16_t id2 = 0;
    uint32_t tx_before;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    test_rand_override_enabled = 1;
    test_rand_override_value = 1U;

    ck_assert_int_eq(dns_send_query(&s, "example.com", &id1, DNS_A), 0);
    ck_assert_uint_ne(id1, 0U);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];
    tx_before = fifo_len(&ts->sock.udp.txbuf);

    ck_assert_int_eq(dns_send_query(&s, "example.net", &id2, DNS_A), -16);

    for (i = 0; i < DNS_QUERY_RETRIES; i++) {
        dns_timeout_cb(&s);
        ck_assert_uint_gt(fifo_len(&ts->sock.udp.txbuf), tx_before);
        tx_before = fifo_len(&ts->sock.udp.txbuf);
    }

    dns_timeout_cb(&s);
    ck_assert_uint_eq(s.dns_id, 0U);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);

    ck_assert_int_eq(dns_send_query(&s, "example.net", &id2, DNS_A), 0);
    ck_assert_uint_ne(id2, 0U);
    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_dns_send_query_invalid_name)
{
    struct wolfIP s;
    uint16_t id = 0;
    char name[260];
    size_t pos = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.dns_id = 0;

    memset(name, 'a', 64);
    name[64] = '.';
    memcpy(name + 65, "com", 3);
    name[68] = 0;
    ck_assert_int_eq(dns_send_query(&s, name, &id, DNS_A), -22);
    /* The failed encode must not leave the resolver armed. */
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_uint_eq(id, DNS_ID_NONE);

    memset(name, 'a', sizeof(name));
    pos = 0;
    memset(name + pos, 'a', 63);
    pos += 63;
    name[pos++] = '.';
    memset(name + pos, 'b', 63);
    pos += 63;
    name[pos++] = '.';
    memset(name + pos, 'c', 63);
    pos += 63;
    name[pos++] = '.';
    memset(name + pos, 'd', 63);
    pos += 63;
    name[pos] = 0;
    ck_assert_int_eq(dns_send_query(&s, name, &id, DNS_A), -22);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_uint_eq(id, DNS_ID_NONE);

    /* A subsequent lookup must not be blocked by the failed ones. */
    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);
    ck_assert_uint_ne(s.dns_id, 0);
    dns_abort_query(&s);
    ck_assert_uint_eq(s.dns_id, 0);
}
END_TEST

/* A zero-length label is the wire-format root terminator (RFC 1035
 * §3.1); it is only legal at the end of the name. Leading or interior
 * dots must be rejected, while the trailing-dot FQDN presentation form
 * stays valid. */
START_TEST(test_dns_send_query_rejects_empty_labels)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;

    /* Leading dot. */
    ck_assert_int_eq(dns_send_query(&s, ".com", &id, DNS_A), -22);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_uint_eq(id, DNS_ID_NONE);

    /* Interior dot. */
    ck_assert_int_eq(dns_send_query(&s, "a..com", &id, DNS_A), -22);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_uint_eq(id, DNS_ID_NONE);

    /* Trailing root dot: valid FQDN presentation form. */
    ck_assert_int_eq(dns_send_query(&s, "example.com.", &id, DNS_A), 0);
    ck_assert_uint_ne(s.dns_id, 0);
    dns_abort_query(&s);
    ck_assert_uint_eq(s.dns_id, 0);
}
END_TEST

/* RFC 1035 §3.1: an encoded name, including the root terminator, is at most
 * 255 octets. 63+63+63+61 chars plus 3 dots encodes to 255 and is accepted;
 * one more char encodes to 256 and must be rejected with state rolled back. */
START_TEST(test_dns_send_query_rejects_256_octet_encoded_name)
{
    struct wolfIP s;
    uint16_t id = 0;
    char name[256];
    size_t labels[4] = { 63, 63, 63, 61 };
    size_t pos = 0;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;

    for (i = 0; i < 4; i++) {
        memset(name + pos, 'a', labels[i]);
        pos += labels[i];
        if (i < 3)
            name[pos++] = '.';
    }
    name[pos] = '\0';
    ck_assert_uint_eq(strlen(name), 253);
    ck_assert_int_eq(dns_send_query(&s, name, &id, DNS_A), 0);
    ck_assert_uint_eq(s.dns_query_len,
            sizeof(struct dns_header) + 255 + sizeof(struct dns_question));
    dns_abort_query(&s);

    /* Last label one char longer: 256 octets encoded. */
    name[pos++] = 'a';
    name[pos] = '\0';
    ck_assert_uint_eq(strlen(name), 254);
    ck_assert_int_eq(dns_send_query(&s, name, &id, DNS_A), -22);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_uint_eq(id, DNS_ID_NONE);
}
END_TEST

/* RFC 1035 §3.4.1: A RDATA is exactly a 32-bit address. An A RR whose
 * RDLENGTH is not 4 is malformed and must not be accepted as the answer;
 * the query stays outstanding for the retry/timeout path. */
START_TEST(test_dns_callback_rejects_a_record_with_wrong_rdlength)
{
    struct wolfIP s;
    uint8_t response[192];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_a_com, (int)sizeof(dns_qname_a_com),
            DNS_A);
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = (int)sizeof(struct dns_header);
    response[pos++] = 1; response[pos++] = 'a';
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += (int)sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(5);  /* malformed: A RDATA is exactly 4 bytes */
    pos += (int)sizeof(struct dns_rr);
    response[pos++] = 0x0A;
    response[pos++] = 0x00;
    response[pos++] = 0x00;
    response[pos++] = 0x02;
    response[pos++] = 0x55;  /* trailing junk beyond the 4-byte address */

    enqueue_udp_rx(ts, response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    /* Not delivered as an answer, and the query not retired. */
    ck_assert_uint_eq(dns_lookup_ip, 0);
    ck_assert_int_ne(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_uint_ne(s.dns_id, 0);
    dns_abort_query(&s);
}
END_TEST

/* RFC 2132 §9.3: option 52 (Overload) marks the reply's sname (value
 * bit 2) and/or file (value bit 1) fields as carrying additional
 * options. The option stream continues into those fields after the
 * standard options field is exhausted, each with its own bounds, so an
 * OFFER whose server identifier is overloaded must still be accepted. */
START_TEST(test_dhcp_parse_offer_option_overload)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *field_opt;
    uint8_t *opt;
    uint32_t opt_len;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;

    /* --- Scenario 1: overload = sname (value 2) ---
     * Options field: OFFER, mask, overload, END; the server id is held
     * in the sname field, a separate option list (RFC 2132 sec.9.3). */
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = DHCP_OPTION_SUBNET_MASK; opt[1] = 4;
    opt[2] = 0xFF; opt[3] = 0xFF; opt[4] = 0xFF; opt[5] = 0x00;
    opt += 6;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 2;
    opt += 3;
    *opt++ = DHCP_OPTION_END;
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    field_opt = (struct dhcp_option *)msg.sname;
    field_opt->code = DHCP_OPTION_SERVER_ID;
    field_opt->len = 4;
    field_opt->data[0] = 0x0A; field_opt->data[1] = 0x00;
    field_opt->data[2] = 0x00; field_opt->data[3] = 0x64;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000064U);
    ck_assert_uint_eq(s.dhcp_ip, 0x0A00000AU);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
    ck_assert_uint_eq(s.ipconf[TEST_PRIMARY_IF].mask, 0xFFFFFF00U);

    /* --- Scenario 2: overload = file (value 1) --- */
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 1;
    opt += 3;
    *opt++ = DHCP_OPTION_END;
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    field_opt = (struct dhcp_option *)msg.file;
    field_opt->code = DHCP_OPTION_SERVER_ID;
    field_opt->len = 4;
    field_opt->data[0] = 0x0A; field_opt->data[1] = 0x00;
    field_opt->data[2] = 0x00; field_opt->data[3] = 0x64;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000064U);

    /* --- Scenario 3: overload = both (value 3): the option lists run
     * options (terminated by END) -> file -> sname (RFC 2131
     * sec.4.4.1); the mask is in sname, the server id in file. */
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 3;
    opt += 3;
    *opt++ = DHCP_OPTION_END;
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    field_opt = (struct dhcp_option *)msg.sname;
    field_opt->code = DHCP_OPTION_SUBNET_MASK;
    field_opt->len = 4;
    field_opt->data[0] = 0xFF; field_opt->data[1] = 0xFF;
    field_opt->data[2] = 0xFF; field_opt->data[3] = 0x00;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    /* sname is now the last scanned region (RFC 2131 sec.4.4.1), so its
     * option list must carry the terminating end option. */
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;
    field_opt = (struct dhcp_option *)msg.file;
    field_opt->code = DHCP_OPTION_SERVER_ID;
    field_opt->len = 4;
    field_opt->data[0] = 0x0A; field_opt->data[1] = 0x00;
    field_opt->data[2] = 0x00; field_opt->data[3] = 0x64;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000064U);
    ck_assert_uint_eq(s.dhcp_offered_mask, 0xFFFFFF00U);

    /* --- Scenario 4: overload = both, the same option code present in
     * both overloaded fields. RFC 2131 sec.4.4.1 interprets the file
     * field before the sname field, and the offer parser is last-wins,
     * so the sname value must be the one kept (the old sname-first scan
     * let the file value win). --- */
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 3;
    opt += 3;
    *opt++ = DHCP_OPTION_END;
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    field_opt = (struct dhcp_option *)msg.file;
    field_opt->code = DHCP_OPTION_SUBNET_MASK;
    field_opt->len = 4;
    field_opt->data[0] = 0xFF; field_opt->data[1] = 0xFF;
    field_opt->data[2] = 0xFF; field_opt->data[3] = 0x00;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;
    field_opt = (struct dhcp_option *)msg.sname;
    field_opt->code = DHCP_OPTION_SERVER_ID;
    field_opt->len = 4;
    field_opt->data[0] = 0x0A; field_opt->data[1] = 0x00;
    field_opt->data[2] = 0x00; field_opt->data[3] = 0x64;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_SUBNET_MASK;
    field_opt->len = 4;
    field_opt->data[0] = 0xFF; field_opt->data[1] = 0xFF;
    field_opt->data[2] = 0xFF; field_opt->data[3] = 0xF0;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000064U);
    /* sname is scanned after file: its mask is the last one seen and
     * must be the one kept. */
    ck_assert_uint_eq(s.dhcp_offered_mask, 0xFFFFFFF0U);
}
END_TEST

/* F-11441: an option whose header or data crosses a field boundary is
 * malformed, not a continuation of the option stream. RFC 2132
 * sec.3.2 makes the end option the terminator of each field's valid
 * information and sec.9.3 has the client interpret the overloaded
 * fields only after concluding interpretation of the standard option
 * fields - each field is a separate option list. Strict parsing must
 * reject the split in each boundary shape; nothing may be committed.
 * (The earlier reading that treated the fields as one continuous byte
 * stream misread sec.9.3 and let a hostile server assemble arbitrary
 * option bytes out of the field boundary.) */
START_TEST(test_dhcp_parse_offer_option_split_across_region_boundary_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    uint8_t *opt;
    uint8_t *sn;
    uint8_t *fl;
    uint32_t opt_len;
    int ret;

    /* --- Scenario 1: the server id's code byte is the last byte of
     * the options field; its length and data continue in sname. --- */
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 2;
    opt += 3;
    *opt++ = DHCP_OPTION_SERVER_ID;  /* last byte of the options field */
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    sn = (uint8_t *)msg.sname;
    sn[0] = 4; /* length continues in sname */
    sn[1] = 0x0A; sn[2] = 0x00; sn[3] = 0x00; sn[4] = 0x64;
    sn[5] = DHCP_OPTION_END;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, -1);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);

    /* --- Scenario 2: code + length are the last two bytes of the
     * options field; the four data bytes split 2 + 2 into sname. --- */
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 2;
    opt += 3;
    *opt++ = DHCP_OPTION_SERVER_ID;
    *opt++ = 4; /* last two bytes of the options field */
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    sn = (uint8_t *)msg.sname;
    sn[0] = 0x0A; sn[1] = 0x00; /* first half of the data */
    sn[2] = 0x00; sn[3] = 0x64; /* second half */
    sn[4] = DHCP_OPTION_END;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, -1);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);

    /* --- Scenario 3: overload = both; the server id starts at the
     * end of sname (pads precede it) and its data runs into file. --- */
    memset(&s, 0, sizeof(s));
    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 3;
    opt += 3;
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    sn = (uint8_t *)msg.sname;
    fl = (uint8_t *)msg.file;
    sn[60] = DHCP_OPTION_SERVER_ID; sn[61] = 4;
    sn[62] = 0x0A; sn[63] = 0x00; /* data starts in sname */
    fl[0] = 0x00; fl[1] = 0x64;   /* ...and ends in file */
    fl[2] = DHCP_OPTION_END;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, -1);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);
}
END_TEST

/* F-11442: the main options field must be terminated by the end option
 * (RFC 2132 sec.3.2). An end option found later in an overloaded field
 * must not satisfy the main field's terminator: a main field that runs
 * out before its end option is malformed and must be rejected in strict
 * parsing, even if the remaining fields are well formed. */
START_TEST(test_dhcp_parse_offer_main_field_without_end_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    uint8_t *opt;
    uint8_t *sn;
    uint32_t opt_len;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 2;
    opt += 3;
    opt[0] = DHCP_OPTION_SERVER_ID; opt[1] = 4;
    opt[2] = 0x0A; opt[3] = 0x00; opt[4] = 0x00; opt[5] = 0x64;
    opt += 6;
    /* No END in the main options field. */
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    sn = (uint8_t *)msg.sname;
    sn[0] = DHCP_OPTION_END; /* the only END, in the overloaded field */

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, -1);
}
END_TEST

/* F-11442: a conforming overloaded OFFER - main field terminated by
 * its end option, the server id in the sname field's own option list -
 * must be accepted: after the main field's end option the stream
 * continues into the overloaded fields and the final field's end
 * option terminates it. */
START_TEST(test_dhcp_parse_offer_compliant_overloaded_offer_accepted)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *field_opt;
    uint8_t *opt;
    uint32_t opt_len;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_xid = 0x1234;
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(0x0A00000AU);
    opt = (uint8_t *)msg.options;
    opt[0] = DHCP_OPTION_MSG_TYPE; opt[1] = 1; opt[2] = DHCP_OFFER;
    opt += 3;
    opt[0] = DHCP_OPTION_SUBNET_MASK; opt[1] = 4;
    opt[2] = 0xFF; opt[3] = 0xFF; opt[4] = 0xFF; opt[5] = 0x00;
    opt += 6;
    opt[0] = 52 /* DHCP_OPTION_OVERLOAD */; opt[1] = 1; opt[2] = 2;
    opt += 3;
    *opt++ = DHCP_OPTION_END; /* main field properly terminated */
    opt_len = (uint32_t)(opt - (uint8_t *)msg.options);
    field_opt = (struct dhcp_option *)msg.sname;
    field_opt->code = DHCP_OPTION_SERVER_ID;
    field_opt->len = 4;
    field_opt->data[0] = 0x0A; field_opt->data[1] = 0x00;
    field_opt->data[2] = 0x00; field_opt->data[3] = 0x64;
    field_opt = (struct dhcp_option *)((uint8_t *)field_opt + 6);
    field_opt->code = DHCP_OPTION_END;
    field_opt->len = 0;

    ret = dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + opt_len);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000064U);
    ck_assert_uint_eq(s.dhcp_ip, 0x0A00000AU);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
}
END_TEST
START_TEST(test_fifo_push_and_pop) {
    struct fifo f;
    struct pkt_desc *desc, *desc2;
    uint8_t data[] = {1, 2, 3, 4, 5};

    fifo_init(&f, mem, memsz);

    ck_assert_int_eq(fifo_space(&f), memsz);
    /* Push one payload and verify descriptors reflect its size. */
    ck_assert_int_eq(fifo_push(&f, data, sizeof(data)), 0);

    /* Peek should return the current head descriptor without consuming data. */
    desc = fifo_peek(&f);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->len, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data));
    desc2 = fifo_peek(&f);
    ck_assert_ptr_nonnull(desc2);
    ck_assert_ptr_eq(desc, desc2);
    ck_assert_int_eq(fifo_len(&f), desc->len + sizeof(struct pkt_desc));


    /* Pop should consume the packet and restore full space. */
    desc = fifo_pop(&f);
    ck_assert_int_eq(fifo_space(&f), memsz);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->len, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data));
    ck_assert_ptr_eq(fifo_peek(&f), NULL);
}
END_TEST

START_TEST(test_sock_accept_success)
{
    struct wolfIP s;
    int listen_sd;
    int new_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = sizeof(sin);
    struct tsocket *listen_ts;
    struct tsocket *new_ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);

    inject_tcp_syn(&s, TEST_PRIMARY_IF, 0x0A000001U, 1234);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EAGAIN);
    new_ts = parked_child(&s, listen_sd);
    ck_assert_ptr_nonnull(new_ts);
    /* After accept(), socket stays in SYN_RCVD until final ACK completes
     * the three-way handshake (SYN-ACK retransmission fix). */
    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_SYN_RCVD);
    listen_ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ck_assert_int_eq(listen_ts->sock.tcp.state, TCP_LISTEN);

    new_sd = accept_after_handshake(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen);
    ck_assert_int_eq(SOCKET_UNMARK(new_sd), (int)(new_ts - s.tcpsockets));
    ck_assert_uint_eq(sin.sin_port, ee16(new_ts->dst_port));
}
END_TEST

START_TEST(test_sock_accept_ack_with_payload_completes_handshake)
{
    struct wolfIP s;
    int listen_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = sizeof(sin);
    struct tsocket *new_ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t out[4] = {0};
    uint32_t base_seq;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000A1U;
    uint16_t local_port = 1234;
    uint16_t remote_port = 40000;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);

    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EAGAIN);
    new_ts = parked_child(&s, listen_sd);
    ck_assert_ptr_nonnull(new_ts);
    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_SYN_RCVD);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(remote_ip);
    seg->ip.dst = ee32(local_ip);
    seg->src_port = ee16(remote_port);
    seg->dst_port = ee16(local_port);
    base_seq = new_ts->sock.tcp.ack;
    seg->seq = ee32(base_seq);
    /* The client's ACK is at the server's snd.nxt: ISN+1. */
    seg->ack = ee32(tcp_seq_inc(new_ts->sock.tcp.snd_una, 1));
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = TCP_FLAG_ACK;
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));

    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(queue_pop(&new_ts->sock.tcp.rxbuf, out, sizeof(out)), (int)sizeof(out));
    ck_assert_mem_eq(out, payload, sizeof(payload));
    ck_assert_uint_eq(new_ts->sock.tcp.ack, tcp_seq_inc(base_seq, sizeof(payload)));
}
END_TEST

START_TEST(test_sock_accept_ack_at_snd_nxt_completes_handshake)
{
    struct wolfIP s;
    int listen_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = sizeof(sin);
    struct tsocket *new_ts;
    struct wolfIP_tcp_seg ackseg;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000A1U;
    uint16_t local_port = 1234;
    uint16_t remote_port = 40000;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);

    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EAGAIN);
    new_ts = parked_child(&s, listen_sd);
    ck_assert_ptr_nonnull(new_ts);
    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_SYN_RCVD);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ip.ver_ihl = 0x45;
    ackseg.ip.ttl = 64;
    ackseg.ip.proto = WI_IPPROTO_TCP;
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    ackseg.ip.src = ee32(remote_ip);
    ackseg.ip.dst = ee32(local_ip);
    ackseg.src_port = ee16(remote_port);
    ackseg.dst_port = ee16(local_port);
    ackseg.seq = ee32(new_ts->sock.tcp.ack);
    /* The client's final ACK is at the server's snd.nxt: ISN+1. */
    ackseg.ack = ee32(tcp_seq_inc(new_ts->sock.tcp.snd_una, 1));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    fix_tcp_checksums(&ackseg);

    tcp_input(&s, TEST_PRIMARY_IF, &ackseg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_ESTABLISHED);
}
END_TEST

START_TEST(test_sock_accept_ack_psh_with_payload_completes_handshake)
{
    struct wolfIP s;
    int listen_sd;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = sizeof(sin);
    struct tsocket *new_ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {9, 8, 7, 6};
    uint8_t out[4] = {0};
    uint32_t base_seq;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000A1U;
    uint16_t local_port = 1234;
    uint16_t remote_port = 40000;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);

    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen), -WOLFIP_EAGAIN);
    new_ts = parked_child(&s, listen_sd);
    ck_assert_ptr_nonnull(new_ts);
    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_SYN_RCVD);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(remote_ip);
    seg->ip.dst = ee32(local_ip);
    seg->src_port = ee16(remote_port);
    seg->dst_port = ee16(local_port);
    base_seq = new_ts->sock.tcp.ack;
    seg->seq = ee32(base_seq);
    /* The client's ACK is at the server's snd.nxt: ISN+1. */
    seg->ack = ee32(tcp_seq_inc(new_ts->sock.tcp.snd_una, 1));
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = (TCP_FLAG_ACK | TCP_FLAG_PSH);
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));

    ck_assert_int_eq(new_ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(queue_pop(&new_ts->sock.tcp.rxbuf, out, sizeof(out)), (int)sizeof(out));
    ck_assert_mem_eq(out, payload, sizeof(payload));
    ck_assert_uint_eq(new_ts->sock.tcp.ack, tcp_seq_inc(base_seq, sizeof(payload)));
}
END_TEST

START_TEST(test_sock_accept_filtered_out)
{
    struct wolfIP s;
    int listen_sd;
    int new_sd;
    int i;
    struct wolfIP_sockaddr_in sin;
    socklen_t alen = sizeof(sin);
    struct tsocket *listen_ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);
    wolfIP_register_callback(&s, listen_sd, test_socket_cb, NULL);

    filter_block_reason = WOLFIP_FILT_ACCEPTING;
    filter_block_calls = 0;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_ACCEPTING));

    socket_cb_calls = 0;
    inject_tcp_syn(&s, TEST_PRIMARY_IF, 0x0A000001U, 1234);
    new_sd = wolfIP_sock_accept(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, &alen);
    ck_assert_int_eq(new_sd, -1);
    ck_assert_int_gt(filter_block_calls, 0);

    listen_ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ck_assert_int_eq(listen_ts->sock.tcp.state, TCP_LISTEN);
    /* The aborted clone takes the plain teardown path: the listener's
     * callback must not be deferred as a CB_EVENT_CLOSED for a
     * descriptor accept() never returned. */
    wolfIP_poll(&s, 1000);
    ck_assert_int_eq(socket_cb_calls, 0);
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        ck_assert_uint_eq(s.tcpsockets[i].close_notify_pending, 0);
    }
    ck_assert_ptr_eq(listen_ts->callback, test_socket_cb);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST
START_TEST(test_tcp_handshake_and_fin_close_wait)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000A1U;
    uint16_t local_port = 8080;
    uint16_t remote_port = 40000;
    uint32_t server_seq;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, sd, 1), 0);

    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);
    ck_assert_uint_eq(ts->remote_ip, remote_ip);
    ck_assert_uint_eq(ts->dst_port, remote_port);

    server_seq = ts->sock.tcp.seq;
    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port, 2, server_seq + 1, TCP_FLAG_ACK);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port, 2, server_seq + 1, TCP_FLAG_FIN | TCP_FLAG_ACK);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSE_WAIT);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
}
END_TEST

START_TEST(test_poll_tcp_ack_only_skips_send)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 10;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.ack = 10;
    ts->sock.tcp.rto = 100;
    /* Ensure send window allows processing of the queued ACK-only segment. */
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 0, TCP_FLAG_ACK), 0);
    (void)wolfIP_poll(&s, 2000);

    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_poll_tcp_send_on_arp_hit)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xef};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 10;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.rto = 100;
    /* Ensure send window allows emitting the queued data segment. */
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_poll_tcp_arp_request_on_miss)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 10;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.rto = 100;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    (void)wolfIP_poll(&s, 2000);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x06);
}
END_TEST
START_TEST(test_tcp_rto_cb_resets_flags_and_arms_timer)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.rto_backoff = 0;
    ts->sock.tcp.cwnd = TCP_MSS * 2;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;

    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, PKT_FLAG_SENT);
    ck_assert_uint_gt(ts->sock.tcp.rto_backoff, 0);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_no_pending_resets_backoff)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto_backoff = 3;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 0);
}
END_TEST

START_TEST(test_tcp_rto_cb_skips_unsent_desc)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg tcp;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto_backoff = 7;

    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    memset(&tcp, 0, sizeof(tcp));
    fifo_push(&ts->sock.tcp.txbuf, &tcp, sizeof(tcp));
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);

    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 0);
}
END_TEST

START_TEST(test_tcp_rto_cb_non_tcp_noop)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_UDP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto_backoff = 5;

    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 5);
}
END_TEST

START_TEST(test_tcp_rto_cb_non_established_noop)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSED;
    ts->sock.tcp.rto_backoff = 2;

    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 2);
}
END_TEST

START_TEST(test_tcp_rto_cb_syn_sent_requeues_syn_and_arms_timer)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.rto = 100;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_uint_eq(seg->flags, TCP_FLAG_SYN);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

/* RFC 9293 §3.5: the R2 retransmission timeout for SYN segments defaults
 * to 3 minutes, so an unanswered active-open SYN must not be abandoned
 * before 180 s have elapsed. */
START_TEST(test_tcp_syn_retransmit_duration_meets_rfc9293_r2)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint64_t expiry = 0;
    int found = 0;
    int iterations = 0;
    int i;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.rto = TCP_RTO_MIN_MS;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* The first SYN went out at t=0 with the control RTO armed. */
    s.last_tick = 0;
    tcp_ctrl_rto_start(ts, 0);

    /* No answer ever arrives: drive the retransmission timer until the
     * stack gives up. */
    while (ts->sock.tcp.state == TCP_SYN_SENT && iterations < 64) {
        expiry = 0;
        found = 0;
        for (i = 0; i < (int)s.timers.size; i++) {
            if (s.timers.timers[i].id == ts->sock.tcp.tmr_rto) {
                expiry = s.timers.timers[i].expires;
                found = 1;
                break;
            }
        }
        ck_assert_int_eq(found, 1);
        s.last_tick = expiry;
        tcp_rto_cb(ts);
        iterations++;
    }

    ck_assert_int_ne(ts->sock.tcp.state, TCP_SYN_SENT);
    ck_assert_uint_ge(s.last_tick, 180000);
}
END_TEST

START_TEST(test_tcp_input_synack_cancels_control_rto)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg synack;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.ctrl_rto_retries = 3;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->src_port = 2222;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    tmr.arg = ts;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    memset(&synack, 0, sizeof(synack));
    synack.ip.ttl = 64;
    synack.ip.src = ee32(0x0A000002U);
    synack.ip.dst = ee32(0x0A000001U);
    synack.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    synack.src_port = ee16(5001);
    synack.dst_port = ee16(ts->src_port);
    synack.seq = ee32(1000);
    synack.ack = ee32(ts->sock.tcp.seq + 1);
    synack.hlen = TCP_HEADER_LEN << 2;
    synack.flags = (TCP_FLAG_SYN | TCP_FLAG_ACK);
    synack.win = ee16(65535);
    fix_tcp_checksums(&synack);

    tcp_input(&s, TEST_PRIMARY_IF, &synack,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    /* Handshake RTO is control-plane; stop it once established. */
    ck_assert_uint_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
}
END_TEST

START_TEST(test_tcp_rto_cb_last_ack_requeues_finack_and_arms_timer)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.rto = 100;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_uint_eq(seg->flags, (TCP_FLAG_FIN | TCP_FLAG_ACK));
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_last_ack_full_txbuf_keeps_retry_budget)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_retries = 2;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ts->sock.tcp.txbuf.head = 0;
    ts->sock.tcp.txbuf.tail = 0;
    ts->sock.tcp.txbuf.h_wrap = ts->sock.tcp.txbuf.size;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 2);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, ts->sock.tcp.tmr_rto), 1400U);
}
END_TEST

/* CLOSE_WAIT carries outbound data (peer half-closed, we still send). The RTO
 * must retransmit a lost payload segment, not skip the state. */
START_TEST(test_tcp_rto_cb_close_wait_retransmits_data)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSE_WAIT;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

/* LAST_ACK with payload still in flight: the control RTO armed by close() must
 * yield to the data path, which retransmits the data. The FIN is re-queued only
 * once the data drains (covered by the drained LAST_ACK tests). */
START_TEST(test_tcp_rto_cb_last_ack_with_data_retransmits_data)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    /* close() armed the control RTO over the data timer. */
    s.last_tick = 1000;
    ck_assert_int_eq(tcp_ctrl_rto_start(ts, 1000), 0);

    /* The control timeout has already expired: it yields to the data path and
     * the outstanding payload is retransmitted now, not after a second RTO. */
    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
}
END_TEST

/* LAST_ACK mirrors FIN_WAIT_1: control RTO only after the payload drains. */
START_TEST(test_tcp_ctrl_state_needs_rto_last_ack_waits_for_payload_drain)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ts->sock.tcp.bytes_in_flight = 1;
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 0);

    ts->sock.tcp.bytes_in_flight = 0;
    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 0);

    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 1);
}
END_TEST

START_TEST(test_tcp_ctrl_state_needs_rto_fin_wait_1_waits_for_payload_drain)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ts->sock.tcp.bytes_in_flight = 1;
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 0);

    ts->sock.tcp.bytes_in_flight = 0;
    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 0);

    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ck_assert_int_eq(tcp_ctrl_state_needs_rto(ts), 1);
}
END_TEST

START_TEST(test_tcp_rto_cb_fin_wait_1_with_data_uses_data_recovery)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.rto_backoff = 0;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_fin_wait_1_no_data_requeues_finack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.rto = 100;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.bytes_in_flight = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_uint_eq(seg->flags, (TCP_FLAG_FIN | TCP_FLAG_ACK));
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_fin_wait_1_no_data_full_txbuf_keeps_retry_budget)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_retries = 2;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.bytes_in_flight = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ts->sock.tcp.txbuf.head = 0;
    ts->sock.tcp.txbuf.tail = 0;
    ts->sock.tcp.txbuf.h_wrap = ts->sock.tcp.txbuf.size;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 2);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(find_timer_expiry(&s, ts->sock.tcp.tmr_rto), 1400U);
}
END_TEST

START_TEST(test_tcp_ack_fin_wait_1_ack_of_fin_moves_to_fin_wait_2_and_arms_timeout)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg ackseg;
    struct wolfIP_timer tmr;
    uint64_t timeout_at;

    wolfIP_init(&s);
    s.last_tick = 1000U;
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.last = 100;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = 2;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 200;
    tmr.arg = ts;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(101);
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    tcp_ack(ts, &ackseg);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.fin_wait_2_timeout_active, 1);
    timeout_at = find_timer_expiry(&s, ts->sock.tcp.tmr_rto);
    ck_assert_uint_eq(timeout_at, s.last_tick + TCP_FIN_WAIT_2_TIMEOUT_MS);

    (void)wolfIP_poll(&s, timeout_at);

    ck_assert_int_eq(ts->proto, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_ack_closing_ack_of_fin_arms_time_wait)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg ackseg;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    /* Simultaneous close: we sent FIN (last=100), peer sent FIN too,
     * tcp_input moved us to CLOSING. Now peer's ACK of our FIN arrives. */
    ts->sock.tcp.state = TCP_CLOSING;
    ts->sock.tcp.last = 100;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = 2;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 200;
    tmr.arg = ts;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(101); /* acknowledges our FIN at seq 100 */
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    tcp_ack(ts, &ackseg);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.time_wait_timeout_active, 1);
    ck_assert_uint_eq(find_timer_expiry(&s, ts->sock.tcp.tmr_rto),
            s.last_tick + TCP_TIME_WAIT_TIMEOUT_MS);
}
END_TEST

/* CLOSING with the data fully drained: the control RTO must keep
 * retransmitting the FIN, same handling as FIN_WAIT_1. */
START_TEST(test_tcp_rto_cb_closing_no_data_requeues_finack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.bytes_in_flight = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_uint_eq(seg->flags, (TCP_FLAG_FIN | TCP_FLAG_ACK));
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

/* CLOSING with the control retry budget exhausted: give up and reclaim
 * the socket slot instead of pinning it forever. */
START_TEST(test_tcp_rto_cb_closing_ctrl_maxretries_closes_socket)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = TCP_CTRL_RTO_MAXRTX;
    ts->sock.tcp.bytes_in_flight = 0;

    tcp_rto_cb(ts);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

/* CLOSING with payload still in flight: the control RTO must yield to the
 * data path, which retransmits the outstanding data. */
START_TEST(test_tcp_rto_cb_closing_with_data_retransmits_data)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

/* CLOSING: once the peer's ACK drains the last outstanding data byte, the
 * control RTO takes over again so the unacked FIN keeps being retransmitted.
 */
START_TEST(test_tcp_ack_closing_data_drained_rearms_ctrl_rto)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg ackseg;

    wolfIP_init(&s);
    s.last_tick = 1000U;
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    /* FIN at seq 100 (last=100); one data byte at seq 99 still unacked. */
    ts->sock.tcp.last = 100;
    ts->sock.tcp.snd_una = 99;
    ts->sock.tcp.seq = 99;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;
    ts->sock.tcp.seq = 101;

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(100); /* acks the data byte, not the FIN at 101 */
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    tcp_ack(ts, &ackseg);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSING);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_control_retry_cap_closes_socket)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = TCP_CTRL_RTO_MAXRTX;

    tcp_rto_cb(ts);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

START_TEST(test_tcp_rto_cb_cancels_existing_timer)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.tmr_rto = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    tcp_rto_cb(ts);
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_clears_sack_and_marks_lowest_only)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc1;
    struct pkt_desc *desc2;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 8;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.peer_sack_count = 1;
    ts->sock.tcp.peer_sack[0].left = 101;
    ts->sock.tcp.peer_sack[0].right = 102;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ts->sock.tcp.seq = 101;
    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc1 = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc1);
    desc2 = fifo_next(&ts->sock.tcp.txbuf, desc1);
    ck_assert_ptr_nonnull(desc2);
    ck_assert_ptr_ne(desc2, desc1);

    desc1->flags |= PKT_FLAG_SENT;
    desc2->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
    ck_assert_int_eq(desc1->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc1->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_int_ne(desc2->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_eq(desc2->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_uint_eq(ts->sock.tcp.cwnd, TCP_MSS);
    ck_assert_uint_eq(ts->sock.tcp.ssthresh, TCP_MSS * 2);
}
END_TEST

START_TEST(test_tcp_rto_cb_ssthresh_uses_inflight_not_cwnd)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = TCP_MSS * 10;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.cwnd, TCP_MSS);
    ck_assert_uint_eq(ts->sock.tcp.ssthresh, TCP_MSS * 5);
}
END_TEST

START_TEST(test_tcp_rto_cb_ssthresh_floor_two_mss)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.snd_una = 101;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.cwnd, TCP_MSS);
    ck_assert_uint_eq(ts->sock.tcp.ssthresh, TCP_MSS * 2);
}
END_TEST

START_TEST(test_tcp_rto_cb_fallback_marks_lowest_sent_when_no_snd_una_cover)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.snd_una = 50;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    s.last_tick = 1000;
    tcp_rto_cb(ts);

    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 50U);
    ck_assert_uint_eq(ts->sock.tcp.cwnd, TCP_MSS);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_poll_udp_send_on_arp_hit)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t peer_mac[6] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05};
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ret = wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, (int)sizeof(payload));

    (void)wolfIP_poll(&s, 2000);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

START_TEST(test_poll_udp_send_on_arp_miss_requests_arp_and_retains_queue)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {1, 2, 3, 4};
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ret = wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ts->if_idx = TEST_PRIMARY_IF;
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));

    (void)wolfIP_poll(&s, 2000);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x06);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));
}
END_TEST

START_TEST(test_poll_icmp_send_on_arp_hit)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 1];
    uint8_t peer_mac[6] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x06};
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    ret = wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, (int)sizeof(payload));

    (void)wolfIP_poll(&s, 100);
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

START_TEST(test_poll_icmp_send_on_arp_miss_requests_arp_and_retains_queue)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 1];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    ret = wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ts->if_idx = TEST_PRIMARY_IF;
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));

    (void)wolfIP_poll(&s, 2000);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x06);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));
}
END_TEST

START_TEST(test_dhcp_timer_cb_paths)
{
    struct wolfIP s;
    struct ipconf *primary;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1;

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.dhcp_timeout_count = 0;
    ret = dhcp_send_discover(&s);
    ck_assert_int_eq(ret, 0);
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_timeout_count, 1);

    s.dhcp_timeout_count = DHCP_DISCOVER_RETRIES;
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);

    s.dhcp_state = DHCP_REQUEST_SENT;
    s.dhcp_timeout_count = 0;
    ret = dhcp_send_request(&s);
    ck_assert_int_eq(ret, 0);
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_timeout_count, 1);

    primary->ip = 0x0A000064U;
    primary->mask = 0xFFFFFF00U;
    s.dhcp_ip = primary->ip;
    s.dhcp_server_ip = 0x0A000001U;
    s.last_tick = 1000U;
    s.dhcp_state = DHCP_BOUND;
    last_frame_sent_size = 0;
    dhcp_timer_cb(&s);
    (void)wolfIP_poll(&s, s.last_tick);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_int_eq(s.dhcp_state, DHCP_RENEWING);
}
END_TEST

/* RFC 2131 §4.1: DHCPDISCOVER retransmissions must back off exponentially
 * (doubling each attempt) instead of repeating on a fixed ~2s cadence.
 * dhcp_timer_cb() reschedules using the current dhcp_timeout_count, so drive it
 * at successive counts and capture the scheduled delay; with the fixed-interval
 * scheme all three are equal, which the growth assertions below reject. */
START_TEST(test_dhcp_discover_retransmit_backoff)
{
    struct wolfIP s;
    uint64_t delay0, delay1, delay2;
    const uint64_t now = 100000U;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1;

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 0;
    dhcp_timer_cb(&s);
    ck_assert_uint_eq(s.dhcp_timeout_count, 1U); /* retransmit queued */
    delay0 = find_timer_expiry(&s, s.dhcp_timer) - now;

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 1;
    dhcp_timer_cb(&s);
    delay1 = find_timer_expiry(&s, s.dhcp_timer) - now;

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 2;
    dhcp_timer_cb(&s);
    delay2 = find_timer_expiry(&s, s.dhcp_timer) - now;

    /* Fixed-cadence (current) scheme makes all three equal. */
    ck_assert_uint_gt(delay1, delay0);
    ck_assert_uint_gt(delay2, delay1);
    /* The test RNG is deterministic, so the jitter is identical on every call
     * and cancels in the deltas: exponential backoff means each step is twice
     * the previous one. */
    ck_assert_uint_eq(delay2 - delay1, 2U * (delay1 - delay0));
}
END_TEST

/* Same exponential-backoff requirement for DHCPREQUEST retransmissions, which
 * are scheduled through dhcp_schedule_retry_timer() rather than inline. */
START_TEST(test_dhcp_request_retransmit_backoff)
{
    struct wolfIP s;
    uint64_t delay0, delay1, delay2;
    const uint64_t now = 100000U;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1;

    s.dhcp_state = DHCP_REQUEST_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 0;
    dhcp_timer_cb(&s);
    ck_assert_uint_eq(s.dhcp_timeout_count, 1U); /* retransmit queued */
    delay0 = find_timer_expiry(&s, s.dhcp_timer) - now;

    s.dhcp_state = DHCP_REQUEST_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 1;
    dhcp_timer_cb(&s);
    delay1 = find_timer_expiry(&s, s.dhcp_timer) - now;

    s.dhcp_state = DHCP_REQUEST_SENT;
    s.last_tick = now;
    s.dhcp_timeout_count = 2;
    dhcp_timer_cb(&s);
    delay2 = find_timer_expiry(&s, s.dhcp_timer) - now;

    ck_assert_uint_gt(delay1, delay0);
    ck_assert_uint_gt(delay2, delay1);
    ck_assert_uint_eq(delay2 - delay1, 2U * (delay1 - delay0));
}
END_TEST

/* RFC 2131: in RENEWING/REBINDING a DHCPREQUEST with no response is
 * retransmitted after one-half the remaining time (to T2 / to lease expiry),
 * floored at 60 s. The pure delay function is pinned here, including the
 * floor and the cap at the remaining time (a retry must never land past the
 * deadline, where the state transition fires). */
START_TEST(test_dhcp_renew_rebind_delay_ms)
{
    /* one-half remaining, above the 60 s floor */
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(200000), 100000);
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(120000), 60000); /* exactly the floor */
    /* half below the floor -> floored to 60 s */
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(100000), 60000);
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(90000), 60000);
    /* remaining at/below the floor -> capped at remaining */
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(60000), 60000);
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(30000), 30000);
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(1000), 1000);
    /* zero remaining -> 1 ms, never an indefinite/past-now schedule */
    ck_assert_uint_eq(dhcp_renew_rebind_delay_ms(0), 1);
}
END_TEST

/* The RENEWING/REBINDING scheduler must place the retry at
 * last_tick + max(60 s, remaining/2), capped at the deadline. */
START_TEST(test_dhcp_schedule_renew_rebind_retry)
{
    struct wolfIP s;
    const uint64_t now = 100000U;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* remaining 200 s -> half = 100 s (above the floor) */
    s.last_tick = now;
    dhcp_schedule_renew_rebind_retry(&s, now + 200000);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer) - now, 100000);

    /* remaining 100 s -> half = 50 s, floored to 60 s */
    s.last_tick = now;
    dhcp_schedule_renew_rebind_retry(&s, now + 100000);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer) - now, 60000);

    /* remaining 30 s -> floored to 60 s, capped to 30 s (the deadline) */
    s.last_tick = now;
    dhcp_schedule_renew_rebind_retry(&s, now + 30000);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer) - now, 30000);
}
END_TEST

/* End-to-end: a RENEWING DHCPREQUEST with no response must be retransmitted
 * at one-half the remaining time to T2 (RFC 2131), not on the generic 2 s
 * exponential backoff. With T2 200 s out the retry lands at +100 s. Pre-fix
 * this scheduled ~2 s (the backoff), so this assertion fails without the fix. */
START_TEST(test_dhcp_renewing_retry_half_remaining_to_t2)
{
    struct wolfIP s;
    const uint64_t now = 100000U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1;
    s.dhcp_server_ip = 0x0A000064U; /* on-link, so the renewal unicast routes */

    s.dhcp_state = DHCP_RENEWING;
    s.last_tick = now;
    s.dhcp_timeout_count = 0;
    s.dhcp_rebind_at = now + 200000; /* T2 is 200 s ahead */
    dhcp_timer_cb(&s);

    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer) - now, 100000);
}
END_TEST

/* End-to-end: a REBINDING DHCPREQUEST with no response must be retransmitted
 * at one-half the remaining lease time (RFC 2131). With the lease 200 s from
 * expiry the retry lands at +100 s. Pre-fix this scheduled ~2 s backoff. */
START_TEST(test_dhcp_rebinding_retry_half_remaining_to_lease)
{
    struct wolfIP s;
    const uint64_t now = 100000U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1;
    s.dhcp_server_ip = 0x0A000064U;

    s.dhcp_state = DHCP_REBINDING;
    s.last_tick = now;
    s.dhcp_timeout_count = 0;
    s.dhcp_lease_expires = now + 200000; /* lease expires in 200 s */
    dhcp_timer_cb(&s);

    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer) - now, 100000);
}
END_TEST

START_TEST(test_regression_dhcp_lease_expiry_deconfigures_address)
{
    struct wolfIP s;
    struct ipconf *primary;
    uint32_t stale_timeout_count;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1U;

    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0x0A000001U);
    s.dhcp_ip = primary->ip;
    s.dhcp_server_ip = 0x0A000001U;
    s.last_tick = 1000U;
    s.dhcp_lease_expires = s.last_tick;
    s.dhcp_timeout_count = 3U;
    stale_timeout_count = s.dhcp_timeout_count;

    s.dhcp_state = DHCP_BOUND;
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_uint_eq(primary->gw, 0U);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);
    ck_assert_uint_ne(stale_timeout_count, 0U);
    ck_assert_uint_eq(s.dhcp_timeout_count, 0U);
    ck_assert_uint_ne(s.dhcp_timer, NO_TIMER);

    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0x0A000001U);
    s.dhcp_ip = primary->ip;
    s.dhcp_server_ip = 0x0A000001U;
    s.last_tick = 2000U;
    s.dhcp_lease_expires = s.last_tick;
    s.dhcp_timeout_count = 2U;

    s.dhcp_state = DHCP_REBINDING;
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_uint_eq(primary->gw, 0U);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);
    ck_assert_uint_eq(s.dhcp_timeout_count, 0U);
    ck_assert_uint_ne(s.dhcp_timer, NO_TIMER);
}
END_TEST

/* Regression: when DHCP_REQUEST_SENT retries are exhausted, the offered IP
 * (applied during dhcp_parse_offer) must be deconfigured before transitioning
 * to DHCP_OFF.  Without the fix the device keeps using an unconfirmed IP. */
START_TEST(test_dhcp_request_retry_exhaustion_deconfigures_lease)
{
    struct wolfIP s;
    struct ipconf *primary;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    s.dhcp_xid = 1U;

    /* Simulate state after dhcp_parse_offer applied the offered IP */
    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0x0A000001U);
    s.dhcp_ip = primary->ip;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_state = DHCP_REQUEST_SENT;
    s.dhcp_timeout_count = DHCP_REQUEST_RETRIES; /* exhausted */

    dhcp_timer_cb(&s);

    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
    /* The unconfirmed IP must have been removed */
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_uint_eq(s.dhcp_server_ip, 0U);
}
END_TEST

START_TEST(test_dhcp_timer_cb_send_failure_does_not_consume_retry_budget)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t tiny[2];

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_xid = 1U;
    s.last_tick = 1000U;

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];
    fifo_init(&ts->sock.udp.txbuf, tiny, sizeof(tiny));

    s.dhcp_state = DHCP_DISCOVER_SENT;
    s.dhcp_timeout_count = 0;
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_timeout_count, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.last_tick + 1U);

    s.dhcp_state = DHCP_REQUEST_SENT;
    s.dhcp_timeout_count = 0;
    dhcp_timer_cb(&s);
    ck_assert_int_eq(s.dhcp_timeout_count, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
    ck_assert_uint_eq(find_timer_expiry(&s, s.dhcp_timer), s.last_tick + 1U);
}
END_TEST

START_TEST(test_dhcp_client_init_and_bound)
{
    struct wolfIP s;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_BOUND;
    ret = dhcp_client_init(&s);
    ck_assert_int_eq(ret, -1);

    s.dhcp_state = DHCP_OFF;
    ret = dhcp_client_init(&s);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(dhcp_bound(&s), 0);
    ck_assert_int_eq(dhcp_client_is_running(&s), 1);
}
END_TEST

START_TEST(test_dhcp_client_init_bind_failure_closes_socket)
{
    struct wolfIP s;
    unsigned int i;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    filter_block_reason = WOLFIP_FILT_BINDING;
    filter_block_calls = 0;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_BINDING));

    ret = dhcp_client_init(&s);
    ck_assert_int_eq(ret, -1);
    ck_assert_int_eq(s.dhcp_udp_sd, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
    ck_assert_int_gt(filter_block_calls, 0);
    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        ck_assert_int_eq(s.udpsockets[i].proto, 0);
        ck_assert_uint_eq(s.udpsockets[i].src_port, 0U);
    }

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
}
END_TEST

START_TEST(test_sock_close_udp_icmp)
{
    struct wolfIP s;
    int udp_sd;
    int icmp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->src_port = 1234;
    ck_assert_int_eq(wolfIP_sock_close(&s, udp_sd), 0);
    ck_assert_int_eq(ts->proto, 0);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->src_port = 1;
    ck_assert_int_eq(wolfIP_sock_close(&s, icmp_sd), 0);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

START_TEST(test_sock_close_invalid_fds)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_close(&s, -1), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_close(&s, MARK_TCP_SOCKET | MAX_TCPSOCKETS), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_close(&s, MARK_UDP_SOCKET | MAX_UDPSOCKETS), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_close(&s, MARK_ICMP_SOCKET | MAX_ICMPSOCKETS), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_sock_close(&s, 1), -1);
}
END_TEST

START_TEST(test_sock_close_tcp_fin_wait_1)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_FIN_WAIT_1;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);
}
END_TEST

START_TEST(test_sock_close_tcp_established_full_txbuf_preserves_state)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ts->sock.tcp.txbuf.head = 0;
    ts->sock.tcp.txbuf.tail = 0;
    ts->sock.tcp.txbuf.h_wrap = ts->sock.tcp.txbuf.size;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), -WOLFIP_EAGAIN);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_sock_close_tcp_close_wait_full_txbuf_preserves_state)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_CLOSE_WAIT;
    ts->src_port = 12345;
    ts->dst_port = 5001;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ts->sock.tcp.txbuf.head = 0;
    ts->sock.tcp.txbuf.tail = 0;
    ts->sock.tcp.txbuf.h_wrap = ts->sock.tcp.txbuf.size;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), -WOLFIP_EAGAIN);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSE_WAIT);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_sock_close_tcp_fin_wait_1_repeated_close_keeps_fin_wait_2_path)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg ackseg;
    struct wolfIP_timer tmr;
    int sd;
    uint64_t timeout_at;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000U;

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.last = 100;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = 2;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 200;
    tmr.arg = ts;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(101);
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    tcp_ack(ts, &ackseg);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
    ck_assert_uint_eq(ts->sock.tcp.fin_wait_2_timeout_active, 1);
    timeout_at = find_timer_expiry(&s, ts->sock.tcp.tmr_rto);
    ck_assert_uint_eq(timeout_at, s.last_tick + TCP_FIN_WAIT_2_TIMEOUT_MS);

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.fin_wait_2_timeout_active, 1);
    ck_assert_uint_eq(find_timer_expiry(&s, ts->sock.tcp.tmr_rto), timeout_at);
}
END_TEST

START_TEST(test_sock_close_tcp_other_state_closes)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_SYN_SENT;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

START_TEST(test_sock_close_tcp_cancels_rto_timer)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;
    int sd;
    uint32_t rto_id;
    uint32_t i;
    int found = 0;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.ctrl_rto_active = 1;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 1234;
    rto_id = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(rto_id, NO_TIMER);
    ts->sock.tcp.tmr_rto = rto_id;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->proto, 0);
    /* Eager cancel removes the RTO timer physically; it must no longer be
     * present in the heap. */
    for (i = 0; i < s.timers.size; i++) {
        if (s.timers.timers[i].id == rto_id)
            found = 1;
    }
    ck_assert_int_eq(found, 0);
}
END_TEST

START_TEST(test_sock_close_tcp_closed_releases_slot)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_CLOSED;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

/* Closing a never-connected TCP socket returns its pool slot, so repeated
 * socket()/close() cycles do not exhaust the pool. */
START_TEST(test_sock_close_tcp_closed_frees_pool_slot)
{
    struct wolfIP s;
    int sd;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
        ck_assert_int_gt(sd, 0);
        ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(sd)].sock.tcp.state, TCP_CLOSED);
        ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
        ck_assert_int_eq(s.tcpsockets[SOCKET_UNMARK(sd)].proto, 0);
    }

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
}
END_TEST

/* An app-initiated close of a slot holding a deferred CB_EVENT_CLOSED reaps it
 * without dispatching the callback. */
START_TEST(test_sock_close_tcp_closed_reaps_deferred_notify)
{
    struct wolfIP s;
    struct tsocket *ts;
    int sd;
    int callback_arg = 0;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    wolfIP_register_callback(&s, sd, test_socket_cb, &callback_arg);

    /* Involuntary teardown from the RX path defers one final CB_EVENT_CLOSED. */
    close_socket(ts);
    ck_assert_uint_eq(ts->close_notify_pending, 1);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSED);
    ck_assert_int_ne(ts->proto, 0);

    socket_cb_calls = 0;
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->proto, 0);
    ck_assert_uint_eq(ts->close_notify_pending, 0);

    (void)wolfIP_poll(&s, 1);
    ck_assert_int_eq(socket_cb_calls, 0);
}
END_TEST
START_TEST(test_fifo_push_and_pop_multiple) {
    struct fifo f;
    uint8_t data[] = {1, 2, 3, 4, 5};
    uint8_t data2[] = {6, 7, 8, 9, 10};
    struct pkt_desc *desc;

    fifo_init(&f, mem, memsz);
    ck_assert_int_eq(fifo_space(&f), memsz);

    // Test push
    ck_assert_int_eq(fifo_push(&f, data, sizeof(data)), 0);
    ck_assert_int_eq(fifo_len(&f), sizeof(data) + sizeof(struct pkt_desc));
    ck_assert_int_eq(fifo_space(&f), f.size - (sizeof(data) + sizeof(struct pkt_desc)));
    ck_assert_int_eq(fifo_push(&f, data2, sizeof(data2)), 0);

    // Test pop
    desc = fifo_pop(&f);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->len, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data));

    desc = fifo_pop(&f);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->len, sizeof(data2));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data2, sizeof(data2));
}
END_TEST

START_TEST(test_dhcp_poll_offer_and_ack)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    msg.yiaddr = ee32(0x0A000064U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = 0x0A;
    opt->data[1] = 0x00;
    opt->data[2] = 0x00;
    opt->data[3] = 0x01;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = 0xFF;
    opt->data[1] = 0xFF;
    opt->data[2] = 0xFF;
    opt->data[3] = 0x00;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);
    s.dhcp_state = DHCP_DISCOVER_SENT;
    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = 0x0A;
    opt->data[1] = 0x00;
    opt->data[2] = 0x00;
    opt->data[3] = 0x01;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = 0xFF;
    opt->data[1] = 0xFF;
    opt->data[2] = 0xFF;
    opt->data[3] = 0x00;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_ROUTER;
    opt->len = 4;
    opt->data[0] = 0x0A;
    opt->data[1] = 0x00;
    opt->data[2] = 0x00;
    opt->data[3] = 0x01;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_DNS;
    opt->len = 4;
    opt->data[0] = 0x08;
    opt->data[1] = 0x08;
    opt->data[2] = 0x08;
    opt->data[3] = 0x08;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_LEASE_TIME; /* mandatory in a DHCPACK */
    opt->len = 4;
    opt->data[0] = 0x00;
    opt->data[1] = 0x00;
    opt->data[2] = 0x00;
    opt->data[3] = 0x78; /* 120 s */
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    msg.yiaddr = ee32(0x0A000064U);
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);
    s.dhcp_state = DHCP_REQUEST_SENT;
    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);
    ck_assert_int_eq(ret, 0);
    /* ACK -> DAD (RFC 4331); complete the probes to reach BOUND. */
    dhcp_test_complete_dad(&s);
}
END_TEST

START_TEST(test_dhcp_poll_renewing_ack_binds_client)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct tsocket *ts;
    struct ipconf *primary;
    uint32_t server_ip = 0x0A000001U;
    uint32_t client_ip = 0x0A000064U;
    uint32_t router_ip = 0x0A000002U;
    uint32_t dns_ip = 0x08080808U;
    uint32_t mask = 0xFFFFFF00U;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    /* Simulate a renewing client that already owns an address and receives a valid ACK. */
    s.last_tick = 1000U;
    s.dhcp_state = DHCP_RENEWING;
    s.dhcp_xid = 0x12345678U;
    s.dhcp_server_ip = server_ip;
    primary->ip = client_ip;
    build_dhcp_ack_msg(&msg, server_ip, mask, router_ip, dns_ip);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(client_ip);
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);

    /* The poll dispatcher should route renewing traffic through ACK parsing
     * to DAD (RFC 4331); complete the probes to reach BOUND. */
    ck_assert_int_eq(ret, 0);
    dhcp_test_complete_dad(&s);
    ck_assert_uint_eq(primary->ip, client_ip);
    ck_assert_uint_eq(primary->mask, mask);
    ck_assert_uint_eq(primary->gw, router_ip);
    ck_assert_uint_eq(s.dns_server, dns_ip);
}
END_TEST

START_TEST(test_dhcp_poll_rebinding_ack_binds_client)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct tsocket *ts;
    struct ipconf *primary;
    uint32_t server_ip = 0x0A000001U;
    uint32_t client_ip = 0x0A000064U;
    uint32_t router_ip = 0x0A000002U;
    uint32_t dns_ip = 0x08080808U;
    uint32_t mask = 0xFFFFFF00U;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    /* Rebinding uses the same ACK branch, but arrives after the server-specific renew phase. */
    s.last_tick = 1000U;
    s.dhcp_state = DHCP_REBINDING;
    s.dhcp_xid = 0xABCDEF01U;
    s.dhcp_server_ip = server_ip;
    primary->ip = client_ip;
    build_dhcp_ack_msg(&msg, server_ip, mask, router_ip, dns_ip);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(client_ip);
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);

    /* Rebinding ACKs should also drive the client through DAD (RFC 4331)
     * back to BOUND with refreshed config. */
    ck_assert_int_eq(ret, 0);
    dhcp_test_complete_dad(&s);
    ck_assert_uint_eq(primary->ip, client_ip);
    ck_assert_uint_eq(primary->mask, mask);
    ck_assert_uint_eq(primary->gw, router_ip);
    ck_assert_uint_eq(s.dns_server, dns_ip);
}
END_TEST

/* A rebind request is a broadcast: a server other than the one committed
 * during the OFFER phase may legitimately reconfirm the in-use address.
 * The server-ID identity check must not reject that ACK, or the skip-DAD
 * rebind path is unreachable for exactly the peers rebind exists for. */
START_TEST(test_dhcp_poll_rebinding_ack_foreign_server_binds_client)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct tsocket *ts;
    struct ipconf *primary;
    uint32_t old_server_ip = 0x0A000001U;
    uint32_t new_server_ip = 0x0A000002U;
    uint32_t client_ip = 0x0A000064U;
    uint32_t router_ip = 0x0A000002U;
    uint32_t dns_ip = 0x08080808U;
    uint32_t mask = 0xFFFFFF00U;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    s.last_tick = 1000U;
    s.dhcp_state = DHCP_REBINDING;
    s.dhcp_xid = 0x12345678U;
    s.dhcp_server_ip = old_server_ip;
    primary->ip = client_ip;
    build_dhcp_ack_msg(&msg, new_server_ip, mask, router_ip, dns_ip);
    msg.xid = ee32(s.dhcp_xid);
    msg.yiaddr = ee32(client_ip);
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);

    /* Same-address reconfirmation from the new server: skip DAD and bind,
     * committing the responding server. */
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_eq(s.dhcp_state, DHCP_BOUND);
    ck_assert_uint_eq(primary->ip, client_ip);
    ck_assert_uint_eq(s.dhcp_server_ip, new_server_ip);
}
END_TEST

/* The mirror of the foreign-server ACK: while REBINDING a NAK from any
 * server must deconfigure and restart discovery, not be silently ignored
 * (RFC 2131 4.4.5). */
START_TEST(test_dhcp_poll_rebinding_nak_foreign_server_restarts_discovery)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    struct ipconf *primary;
    uint32_t old_server_ip = 0x0A000001U;
    uint32_t new_server_ip = 0x0A000002U;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    s.last_tick = 1000U;
    s.dhcp_state = DHCP_REBINDING;
    s.dhcp_xid = 0x12345678U;
    s.dhcp_server_ip = old_server_ip;
    primary->ip = 0x0A000064U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_NAK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (new_server_ip >> 24) & 0xFF;
    opt->data[1] = (new_server_ip >> 16) & 0xFF;
    opt->data[2] = (new_server_ip >> 8) & 0xFF;
    opt->data[3] = (new_server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);

    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
}
END_TEST

/* A DHCPNAK without a server identifier is not a rebind answer, in any
 * state: the presence check stays unconditional, REBINDING only waives
 * the equality comparison. */
START_TEST(test_dhcp_poll_rebinding_nak_without_server_id_ignored)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    struct ipconf *primary;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    s.last_tick = 1000U;
    s.dhcp_state = DHCP_REBINDING;
    s.dhcp_xid = 0x12345678U;
    s.dhcp_server_ip = 0x0A000001U;
    primary->ip = 0x0A000064U;
    primary->mask = 0xFFFFFF00U;

    /* NAK with no option 54 at all. */
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_NAK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);

    /* The lease survives: the NAK was not from a server. */
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_REBINDING);
    ck_assert_uint_eq(primary->ip, 0x0A000064U);
    ck_assert_uint_eq(primary->mask, 0xFFFFFF00U);
}
END_TEST

START_TEST(test_regression_dhcp_nak_deconfigures_address_during_renew_and_rebind)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    struct ipconf *primary;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];
    s.dhcp_xid = 0x12345678U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(s.dhcp_xid);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_NAK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);

    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0x0A000001U);
    s.dhcp_state = DHCP_RENEWING;
    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_uint_eq(primary->gw, 0U);

    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0x0A000001U);
    s.dhcp_state = DHCP_REBINDING;
    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    ret = dhcp_poll(&s);
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(s.dhcp_state, DHCP_DISCOVER_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_uint_eq(primary->mask, 0U);
    ck_assert_uint_eq(primary->gw, 0U);
}
END_TEST

START_TEST(test_dns_callback_ptr_response)
{
    struct wolfIP s;
    uint8_t response[192];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const char *ptr_name = "1.0.0.10.in-addr.arpa";
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_a_com, (int)sizeof(dns_qname_a_com),
            DNS_PTR);
    s.dns_ptr_cb = test_dns_ptr_cb;
    s.dns_lookup_cb = NULL;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 1; response[pos++] = 'a';
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_PTR);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_PTR);
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16((uint16_t)(strlen(ptr_name) + 2));
    pos += sizeof(struct dns_rr);
    response[pos++] = (uint8_t)strlen(ptr_name);
    memcpy(&response[pos], ptr_name, strlen(ptr_name));
    pos += (int)strlen(ptr_name);
    response[pos++] = 0;

    enqueue_udp_rx(ts, response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
}
END_TEST
START_TEST(test_tcp_syn_sent_to_established)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000B1U;
    uint16_t remote_port = 12345;
    uint32_t client_seq;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(remote_port);
    sin.sin_addr.s_addr = ee32(remote_ip);

    ck_assert_int_eq(wolfIP_sock_connect(&s, sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EAGAIN);
    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_SENT);
    ck_assert_uint_eq(ts->remote_ip, remote_ip);
    ck_assert_uint_eq(ts->dst_port, remote_port);

    client_seq = ts->sock.tcp.seq;
    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, ts->src_port,
            100, client_seq + 1, (TCP_FLAG_SYN | TCP_FLAG_ACK));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(ts->sock.tcp.ack, 101);
}
END_TEST

START_TEST(test_udp_try_recv_short_frame)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(&udp, 0, sizeof(udp));
    udp.ip.dst = ee32(local_ip);
    udp.dst_port = ee16(1234);
    udp.len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, &udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_udp_try_recv_filter_drop)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    filter_block_reason = WOLFIP_FILT_RECEIVING;
    filter_block_calls = 0;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_udp_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));

    memset(&udp, 0, sizeof(udp));
    udp.ip.dst = ee32(local_ip);
    udp.ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp.dst_port = ee16(1234);
    udp.len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, &udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    ck_assert_int_gt(filter_block_calls, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_udp_mask(0);
}
END_TEST

START_TEST(test_udp_try_recv_conf_null)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t dst_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.if_count = 0;

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = dst_ip;
    ts->remote_ip = 0;

    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.dst = ee32(dst_ip);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    /* With no configured interfaces no destination is local, so the
     * datagram is dropped even though the socket's manually set local_ip
     * matches the destination (RFC 1122: a host consumes only traffic
     * addressed to its own addresses). */
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_udp_try_recv_remote_ip_matches_local_ip)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;
    ts->remote_ip = local_ip;
    /* The intent here is "verify the peer filter on a connected UDP
     * socket". Since the POSIX-correct delivery path only enforces
     * remote_ip/dst_port match when the socket has been connected,
     * flip the flag manually (mirroring what wolfIP_sock_connect does)
     * so the assertion below keeps testing the filter and not the
     * unconnected (any-peer) path. */
    ts->sock.udp.connected = 1;

    memset(&udp, 0, sizeof(udp));
    udp.ip.dst = ee32(local_ip);
    udp.ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp.dst_port = ee16(1234);
    udp.len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, &udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

/* Regression: an unconnected UDP socket must accept datagrams from
 * any source, even after sendto() set the socket's dst_port to
 * something specific. Prior wolfIP behaviour conflated "destination
 * of last send" with "RX filter" and rejected the reply with ICMP
 * port-unreachable when the peer answered from a different port -
 * which is exactly what RFC 1350 TFTP does on the first DATA/OACK. */
START_TEST(test_udp_try_recv_unconnected_accepts_any_peer_port)
{
    struct wolfIP s;
    struct tsocket *ts;
    /* Back the datagram with a real buffer that fits the full
     * ETH+IP+UDP+payload frame; the delivery path memcpys frame_len
     * bytes into the socket's rxbuf and would otherwise read past a
     * bare struct wolfIP_udp_datagram. */
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t peer_ip  = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 6989;
    ts->local_ip = local_ip;
    /* Mirror what sendto(peer_ip:6969) leaves behind: dst_port and
     * remote_ip set, but the socket is NOT connected. */
    ts->dst_port = 6969;
    ts->remote_ip = peer_ip;
    ck_assert_uint_eq(ts->sock.udp.connected, 0U);

    /* Peer replies from a *different* source port (TFTP TID change). */
    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.src = ee32(peer_ip);
    udp->ip.dst = ee32(local_ip);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->src_port = ee16(57722);
    udp->dst_port = ee16(6989);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
        (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST

/* Companion regression: a CONNECTED UDP socket must continue to filter
 * out datagrams from any peer other than the one it was connected to.
 * If this contract regresses, applications that use connect() for UDP
 * (e.g. DNS clients tied to a single resolver) would start delivering
 * forged responses from arbitrary sources. */
START_TEST(test_udp_try_recv_connected_filters_peer_port)
{
    struct wolfIP s;
    struct tsocket *ts;
    /* Sized to hold the full frame so the accepted-peer assertion at
     * the end does not memcpy past the stack buffer. */
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t peer_ip  = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 6989;
    ts->local_ip = local_ip;
    ts->dst_port = 6969;
    ts->remote_ip = peer_ip;
    ts->sock.udp.connected = 1;

    /* Same peer IP but a foreign source port (53000) must be rejected. */
    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.src = ee32(peer_ip);
    udp->ip.dst = ee32(local_ip);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->src_port = ee16(53000);
    udp->dst_port = ee16(6989);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
        (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    /* The connected peer (peer_ip:6969) must still be accepted. */
    udp->src_port = ee16(6969);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
        (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST

/* Regression: wolfIP_sock_connect() must flip the UDP socket into the
 * "connected" state so the RX filter starts honouring dst_port /
 * remote_ip. Pin the public-API path so a future refactor that forgot
 * to flip the flag would surface here. */
START_TEST(test_udp_sock_connect_sets_connected_flag)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in remote;
    struct tsocket *ts;
    int fd;
    int rc;
    uint32_t local_ip = 0x0A000001U;
    uint32_t peer_ip  = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(fd)];
    ck_assert_uint_eq(ts->sock.udp.connected, 0U);

    memset(&remote, 0, sizeof(remote));
    remote.sin_family = AF_INET;
    remote.sin_port = ee16(6969);
    remote.sin_addr.s_addr = ee32(peer_ip);
    rc = wolfIP_sock_connect(&s, fd, (struct wolfIP_sockaddr *)&remote,
        sizeof(remote));
    ck_assert_int_eq(rc, 0);
    ck_assert_uint_eq(ts->sock.udp.connected, 1U);
    ck_assert_uint_eq(ts->dst_port, 6969U);
    ck_assert_uint_eq(ts->remote_ip, peer_ip);

    wolfIP_sock_close(&s, fd);
}
END_TEST

/* Regression: wolfIP_sock_connect() must NOT leave the UDP socket
 * half-connected when validation (e.g. bound_local_ip not bound to
 * any current interface) fails. Otherwise the peer RX filter would
 * activate against the failed-connect peer and drop legitimate
 * datagrams arriving on an unconnected socket. */
START_TEST(test_udp_sock_connect_failed_validation_leaves_socket_unconnected)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in bind_addr;
    struct wolfIP_sockaddr_in remote;
    struct tsocket *ts;
    int fd;
    int rc;
    uint32_t local_ip = 0x0A000001U;
    uint32_t bogus_ip = 0xC0A80001U; /* 192.168.0.1, not configured */
    uint32_t peer_ip  = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(fd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(fd)];

    /* Pin a bound_local_ip that is *not* configured on any interface
     * so the bound_match check inside connect() must fail. */
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = ee16(1234);
    bind_addr.sin_addr.s_addr = ee32(bogus_ip);
    /* Force bound_local_ip without going through bind() (which would
     * reject the unknown address); we want to specifically exercise
     * the post-bind connect() validation path. */
    ts->bound_local_ip = bogus_ip;
    ts->src_port = 1234;

    memset(&remote, 0, sizeof(remote));
    remote.sin_family = AF_INET;
    remote.sin_port = ee16(6969);
    remote.sin_addr.s_addr = ee32(peer_ip);
    rc = wolfIP_sock_connect(&s, fd, (struct wolfIP_sockaddr *)&remote,
        sizeof(remote));
    ck_assert_int_eq(rc, -WOLFIP_EINVAL);
    /* None of the persistent state should reflect the attempted peer. */
    ck_assert_uint_eq(ts->sock.udp.connected, 0U);
    ck_assert_uint_eq(ts->dst_port, 0U);
    ck_assert_uint_eq(ts->remote_ip, 0U);

    wolfIP_sock_close(&s, fd);
}
END_TEST

START_TEST(test_udp_try_recv_dhcp_running_local_zero)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_DISCOVER_SENT;
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = 0;
    /* F-10280: the local_ip==0 relaxation is scoped to the DHCP client
     * socket, so this socket must be the DHCP socket to receive before it
     * owns an address. */
    s.dhcp_udp_sd = (int)(MARK_UDP_SOCKET | (uint32_t)(ts - s.udpsockets));

    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.dst = ee32(local_ip);
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    udp_try_recv(&s, TEST_PRIMARY_IF, udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
}
END_TEST

START_TEST(test_udp_try_recv_short_expected_len)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(&udp, 0, sizeof(udp));
    udp.ip.dst = ee32(local_ip);
    udp.ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 10);
    udp.dst_port = ee16(1234);
    udp.len = ee16(UDP_HEADER_LEN + 10);
    udp_try_recv(&s, TEST_PRIMARY_IF, &udp, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_udp_try_recv_len_below_header_rejected)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;
    uint32_t local_ip = 0x0A000001U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(&udp, 0, sizeof(udp));
    udp.ip.dst = ee32(local_ip);
    udp.ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
    udp.dst_port = ee16(1234);
    udp.len = ee16(UDP_HEADER_LEN - 1);

    udp_try_recv(&s, TEST_PRIMARY_IF, &udp,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN));

    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_udp_try_recv_unmatched_port_sends_icmp_unreachable)
{
    struct wolfIP s;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    struct wolfIP_icmp_dest_unreachable_packet *icmp;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;
    uint8_t src_mac[6] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    memset(udp_buf, 0, sizeof(udp_buf));
    memcpy(udp->ip.eth.src, src_mac, sizeof(src_mac));
    memcpy(udp->ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    udp->ip.eth.type = ee16(ETH_TYPE_IP);
    udp->ip.ver_ihl = 0x45;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->ip.src = ee32(remote_ip);
    udp->ip.dst = ee32(local_ip);
    udp->src_port = ee16(4321);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    memcpy(udp->data, "test", 4);
    fix_udp_checksums(udp);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));

    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE));
    icmp = (struct wolfIP_icmp_dest_unreachable_packet *)last_frame_sent;
    ck_assert_uint_eq(icmp->type, 3U);
    ck_assert_uint_eq(icmp->code, 3U);
    ck_assert_mem_eq(icmp->unused, "\x00\x00\x00\x00", sizeof(icmp->unused));
    ck_assert_mem_eq(icmp->ip.eth.dst, src_mac, 6);
    ck_assert_mem_eq(icmp->ip.eth.src, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    ck_assert_uint_eq(ee32(icmp->ip.src), local_ip);
    ck_assert_uint_eq(ee32(icmp->ip.dst), remote_ip);
    ck_assert_mem_eq(icmp->orig_packet, ((uint8_t *)udp) + ETH_HEADER_LEN,
            TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT);
}
END_TEST

START_TEST(test_udp_try_recv_unmatched_nonlocal_dst_does_not_send_icmp)
{
    struct wolfIP s;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.ver_ihl = 0x45;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->ip.src = ee32(remote_ip);
    udp->ip.dst = ee32(0x0A0000FEU);
    udp->src_port = ee16(4321);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    memcpy(udp->data, "test", 4);
    fix_udp_checksums(udp);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4));

    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_udp_try_recv_full_fifo_drop_does_not_set_readable_or_send_icmp)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;
    uint8_t src_mac[6] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25};
    uint32_t frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    uint32_t head_before;
    uint32_t tail_before;
    uint32_t h_wrap_before;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(udp_buf, 0, sizeof(udp_buf));
    memcpy(udp->ip.eth.src, src_mac, sizeof(src_mac));
    memcpy(udp->ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    udp->ip.eth.type = ee16(ETH_TYPE_IP);
    udp->ip.ver_ihl = 0x45;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->ip.src = ee32(remote_ip);
    udp->ip.dst = ee32(local_ip);
    udp->src_port = ee16(4321);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4);
    memcpy(udp->data, "test", 4);
    fix_udp_checksums(udp);

    /* Mirror the FIFO's canonical full state: head == tail with wrap set. */
    ts->sock.udp.rxbuf.head = 0;
    ts->sock.udp.rxbuf.tail = 0;
    ts->sock.udp.rxbuf.h_wrap = ts->sock.udp.rxbuf.size;
    ck_assert_int_eq(fifo_can_push_len(&ts->sock.udp.rxbuf, frame_len), 0);

    head_before = ts->sock.udp.rxbuf.head;
    tail_before = ts->sock.udp.rxbuf.tail;
    h_wrap_before = ts->sock.udp.rxbuf.h_wrap;
    ts->events = 0;

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    udp_try_recv(&s, TEST_PRIMARY_IF, udp, frame_len);

    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0U);
    ck_assert_uint_eq(ts->sock.udp.rxbuf.head, head_before);
    ck_assert_uint_eq(ts->sock.udp.rxbuf.tail, tail_before);
    ck_assert_uint_eq(ts->sock.udp.rxbuf.h_wrap, h_wrap_before);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_dns_callback_bad_flags)
{
    struct wolfIP s;
    uint8_t response[32];
    struct dns_header *hdr = (struct dns_header *)response;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_id = 0x1234;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = 0;

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, sizeof(response), DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0x1234);
}
END_TEST

START_TEST(test_dns_callback_truncated_response_aborts_query)
{
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0x0A, 0x00, 0x00, 0x42};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_example_com,
                  (int)sizeof(dns_qname_example_com), DNS_A);
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8300);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 7; memcpy(&response[pos], "example", 7); pos += 7;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(28);              /* AAAA: unusable for this A query */
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);
}
END_TEST

/* F-4946: a second DNS API call while a query is in-flight must not touch the
 * shared callback/type state. Before the fix, nslookup/wolfIP_dns_ptr_lookup
 * overwrote dns_lookup_cb/dns_ptr_cb/dns_query_type before dns_send_query's
 * busy-guard ran, so the in-flight query's response invoked the wrong handler
 * (A->A hijack) or stalled the resolver (A->PTR flip). */
START_TEST(test_dns_inflight_query_state_not_clobbered_by_second_call)
{
    struct wolfIP s;
    uint16_t id1 = 0, id2 = 0, id3 = 0;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0x01, 0x02, 0x03, 0x04};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;

    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    dns_lookup_evil_calls = 0;

    /* First lookup goes out: dns_id armed, target callback recorded. */
    ck_assert_int_eq(nslookup(&s, "target.com", &id1, test_dns_lookup_cb), 0);
    ck_assert_uint_ne(id1, 0U);
    ck_assert_uint_eq(s.dns_id, id1);
    ck_assert_ptr_eq(s.dns_lookup_cb, test_dns_lookup_cb);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);

    /* A->A arm: a second nslookup while in-flight must be rejected as busy
     * without replacing the recorded callback. */
    ck_assert_int_eq(nslookup(&s, "evil.com", &id2, test_dns_lookup_evil_cb), -16);
    ck_assert_uint_eq(s.dns_id, id1);
    ck_assert_ptr_eq(s.dns_lookup_cb, test_dns_lookup_cb);
    ck_assert_ptr_eq(s.dns_ptr_cb, NULL);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);

    /* A->PTR arm: a PTR lookup while in-flight must not NULL the A callback or
     * flip the query type. */
    ck_assert_int_eq(wolfIP_dns_ptr_lookup(&s, 0x08080808U, &id3,
            test_dns_ptr_cb), -16);
    ck_assert_uint_eq(s.dns_id, id1);
    ck_assert_ptr_eq(s.dns_lookup_cb, test_dns_lookup_cb);
    ck_assert_ptr_eq(s.dns_ptr_cb, NULL);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);

    /* The response to the original (still in-flight) query must reach the
     * original handler, never the rejected second call's handler. */
    memset(response, 0, sizeof(response));
    hdr->id = ee16(id1);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 6; memcpy(&response[pos], "target", 6); pos += 6;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(DNS_CLASS_IN);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(DNS_CLASS_IN);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 1);
    ck_assert_uint_eq(dns_lookup_ip, 0x01020304U);
    ck_assert_int_eq(dns_lookup_evil_calls, 0);
    ck_assert_uint_eq(s.dns_id, 0U);
}
END_TEST

/*
 * Helper that writes the bytes of a fake DNS reply into buf and returns
 * how many bytes it wrote.
 * */
static int build_dns_a_response_for_question(uint8_t *buf, size_t buf_sz,
                                             uint16_t id,
                                             const uint8_t *qname, int qname_len,
                                             uint16_t qtype, uint16_t qclass,
                                             uint16_t qdcount,
                                             const uint8_t *ip_bytes)
{
    struct dns_header *hdr = (struct dns_header *)buf;
    struct dns_question *q;
    struct dns_rr *rr;
    int pos;
    int qname_off;

    memset(buf, 0, buf_sz);
    hdr->id      = ee16(id);
    hdr->flags   = ee16(DNS_FLAGS_RESPONSE_RD);   /* QR|RD, RCODE 0, TC clear */
    hdr->qdcount = ee16(qdcount);
    hdr->ancount = ee16(1);
    pos = (int)sizeof(struct dns_header);
    qname_off = pos;

    memcpy(buf + pos, qname, (size_t)qname_len);
    pos += qname_len;
    if (qdcount != 0) {
        q = (struct dns_question *)(buf + pos);
        q->qtype  = ee16(qtype);
        q->qclass = ee16(qclass);
        pos += (int)sizeof(struct dns_question);
        buf[pos++] = DNS_COMPRESSION_PTR_VALUE;
        buf[pos++] = (uint8_t)qname_off;
    }

    rr = (struct dns_rr *)(buf + pos);
    rr->type     = ee16(DNS_A);
    rr->class    = ee16(DNS_CLASS_IN);
    rr->ttl      = ee32(60);
    rr->rdlength = ee16(DNS_IPV4_RDATA_LEN);
    pos += (int)sizeof(struct dns_rr);
    memcpy(buf + pos, ip_bytes, DNS_IPV4_RDATA_LEN);
    pos += DNS_IPV4_RDATA_LEN;

    ck_assert_uint_le((size_t)pos, buf_sz);
    return pos;
}

/* RFC 1035 s7.3: matching the header ID is only the *preliminary* check. The
 * resolver must then "verify that the question section corresponds to the
 * information currently desired".
 * Dropping the mismatch must not cancel the query. Aborting on an unmatched
 * response would let one spoofed packet deny the lookup, so the resolver has
 * to stay armed for the legitimate answer still in flight. */
START_TEST(test_dns_callback_mismatched_question_name_rejected)
{
    struct wolfIP s;
    uint16_t id = 0;
    uint8_t response[128];
    int len;
    static const uint8_t qname_evil[]   = {4,'e','v','i','l',3,'c','o','m',0};
    static const uint8_t qname_target[] = {6,'t','a','r','g','e','t',3,'c','o','m',0};
    static const uint8_t evil_ip[DNS_IPV4_RDATA_LEN] = {0x06, 0x06, 0x06, 0x06};
    static const uint8_t good_ip[DNS_IPV4_RDATA_LEN] = {0x01, 0x02, 0x03, 0x04};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;

    /* Real query: "target.com" IN A. dns_send_query() stores it in
     * s->dns_query_buf, which is the reference the response must match. */
    ck_assert_int_eq(nslookup(&s, "target.com", &id, test_dns_lookup_cb), 0);
    ck_assert_uint_ne(id, 0U);

    /* Well-formed, right ID, RCODE 0, one A/IN answer but the question is
     * for a name this resolver never queried. */
    len = build_dns_a_response_for_question(response, sizeof(response), id,
            qname_evil, (int)sizeof(qname_evil), DNS_A, DNS_CLASS_IN, 1,
            evil_ip);
    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)len, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    /* Still armed for the real answer. */
    ck_assert_uint_eq(s.dns_id, id);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);
    ck_assert_ptr_eq(s.dns_lookup_cb, test_dns_lookup_cb);

    /* The response that does match the outstanding question still resolves. */
    len = build_dns_a_response_for_question(response, sizeof(response), id,
            qname_target, (int)sizeof(qname_target), DNS_A, DNS_CLASS_IN, 1,
            good_ip);
    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)len, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 1);
    ck_assert_uint_eq(dns_lookup_ip, 0x01020304U);
    ck_assert_uint_eq(s.dns_id, 0U);
}
END_TEST

/* Similar test to the one above but it's reached through
 * QTYPE and QCLASS instead of the name. */
START_TEST(test_dns_callback_mismatched_question_type_class_rejected)
{
    struct wolfIP s;
    uint16_t id = 0;
    uint8_t response[128];
    int len;
    static const uint8_t qname_target[] = {6,'t','a','r','g','e','t',3,'c','o','m',0};
    static const uint8_t evil_ip[DNS_IPV4_RDATA_LEN] = {0x06, 0x06, 0x06, 0x06};
    const uint16_t dns_class_ch = 0x0003;   /* CHAOS, RFC 1035 s3.2.4 */

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;

    ck_assert_int_eq(nslookup(&s, "target.com", &id, test_dns_lookup_cb), 0);

    /* Right name, but with wrong QTYPE. */
    len = build_dns_a_response_for_question(response, sizeof(response), id,
            qname_target, (int)sizeof(qname_target), DNS_PTR, DNS_CLASS_IN, 1,
            evil_ip);
    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)len, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(s.dns_id, id);

    /* Right name and QTYPE but with wrong QCLASS. */
    len = build_dns_a_response_for_question(response, sizeof(response), id,
            qname_target, (int)sizeof(qname_target), DNS_A, dns_class_ch, 1,
            evil_ip);
    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)len, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, id);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);
}
END_TEST

/* Part of the same checks as above, in this case the skip loop is driven
 * by the response's qdcount, so a response can declare qdcount == 0,
 * place its answers directly after the header and skip the question
 * section altogether. */
START_TEST(test_dns_callback_missing_question_section_rejected)
{
    struct wolfIP s;
    uint16_t id = 0;
    uint8_t response[128];
    int len;
    static const uint8_t qname_target[] = {6,'t','a','r','g','e','t',3,'c','o','m',0};
    static const uint8_t evil_ip[DNS_IPV4_RDATA_LEN] = {0x06, 0x06, 0x06, 0x06};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;

    ck_assert_int_eq(nslookup(&s, "target.com", &id, test_dns_lookup_cb), 0);

    /* qdcount == 0 so no question at all, answer RR owner name is the queried
     * name so only the question-count check can reject this. */
    len = build_dns_a_response_for_question(response, sizeof(response), id,
            qname_target, (int)sizeof(qname_target), DNS_A, DNS_CLASS_IN, 0,
            evil_ip);
    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
            (uint16_t)len, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, id);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);
}
END_TEST

/* RFC 5452 s9.2: the resolver must randomise the query source port, so that an
 * off-path attacker has to guess the port and the 16-bit ID to have a forged
 * reply accepted. */
START_TEST(test_dns_query_source_port_rotates_between_queries)
{
    struct wolfIP s;
    uint16_t id = 0;
    uint8_t response[128];
    int len;
    unsigned int i, j;
    uint16_t ports[4];
    static const uint32_t rand_per_query[4] = {0x2000U, 0x3000U, 0x4000U, 0x5000U};
    static const uint8_t qname_target[] = {6,'t','a','r','g','e','t',3,'c','o','m',0};
    static const uint8_t good_ip[DNS_IPV4_RDATA_LEN] = {0x01, 0x02, 0x03, 0x04};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;
    s.last_tick = 100U;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    test_rand_override_enabled = 1;

    for (i = 0; i < 4; i++) {
        /* Low 16 bits are >= 1024 and distinct, so each query gets its own
         * candidate ID and its own candidate source port. */
        test_rand_override_value = rand_per_query[i];

        ck_assert_int_eq(nslookup(&s, "target.com", &id, test_dns_lookup_cb), 0);
        /* Re-read the socket every round: a fix is free to close and reopen it,
         * which may land the DNS socket on a different table slot. */
        ck_assert_int_gt(s.dns_udp_sd, 0);
        ports[i] = s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)].src_port;

        /* Complete the lookup the way the real resolver does, so the next
         * iteration starts from an idle resolver rather than a hand-cleared
         * one. dns_callback() calls dns_abort_query() on success. */
        len = build_dns_a_response_for_question(response, sizeof(response), id,
                qname_target, (int)sizeof(qname_target), DNS_A, DNS_CLASS_IN, 1,
                good_ip);
        enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response,
                (uint16_t)len, DNS_PORT);
        dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

        ck_assert_int_eq(dns_lookup_calls, (int)i + 1);
        ck_assert_uint_eq(dns_lookup_ip, 0x01020304U);
        ck_assert_uint_eq(s.dns_id, 0U);
    }

    /* Each query must leave from a port of its own. */
    for (i = 0; i < 4; i++) {
        ck_assert_uint_ge(ports[i], 1024U);
        for (j = 0; j < i; j++)
            ck_assert_uint_ne(ports[i], ports[j]);
    }

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_regression_dns_callback_high_bit_octet_ip_no_ub)
{
    /* The dns_callback() A-record reassembly used to compute
     *     ip = (buf[pos+3] & 0xFF) | ... | ((buf[pos+0] & 0xFF) << 24);
     * with buf typed as char (signed by default). For the high-bit
     * case (top octet >= 0x80) the int-typed (... & 0xFF) << 24
     * produces a value that is not representable in int, which is
     * undefined behavior per ISO C11 6.5.7p4. Under -fsanitize=undefined
     * (make unit-ubsan) that shift trips a runtime error; this test
     * pins the contract that high-bit IPs both (a) do not invoke UB
     * and (b) are delivered to dns_lookup_cb byte-for-byte intact. */
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0xC8, 0x0A, 0x14, 0x1E}; /* 200.10.20.30 */

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_example_com,
            (int)sizeof(dns_qname_example_com), DNS_A);
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 7; memcpy(&response[pos], "example", 7); pos += 7;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    ck_assert_int_eq(dns_lookup_calls, 1);
    ck_assert_uint_eq(dns_lookup_ip, 0xC80A141EU);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);
}
END_TEST

START_TEST(test_dns_callback_bad_name)
{
    struct wolfIP s;
    uint8_t response[64];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_id = 0x1234;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(0);
    pos = sizeof(struct dns_header);
    response[pos++] = 60;
    memset(&response[pos], 'a', 5);
    pos += 5;

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0);
}
END_TEST

START_TEST(test_dns_callback_short_header_ignored)
{
    struct wolfIP s;
    uint8_t response[10];
    struct dns_header *hdr = (struct dns_header *)response;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_id = 0x1234;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = 0;

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, sizeof(response), DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0x1234);
}
END_TEST

START_TEST(test_dns_callback_wrong_id_ignored)
{
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0x0A, 0x00, 0x00, 0x42};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_id = 0x1234;
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(0x4321);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 7; memcpy(&response[pos], "example", 7); pos += 7;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, 0x1234);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);
}
END_TEST

START_TEST(test_dns_callback_non_in_a_answer_ignored)
{
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0x0A, 0x00, 0x00, 0x42};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_example_com,
            (int)sizeof(dns_qname_example_com), DNS_A);
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 7; memcpy(&response[pos], "example", 7); pos += 7;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(3);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, 0x1234);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_A);
}
END_TEST

START_TEST(test_dns_callback_non_in_ptr_answer_ignored)
{
    struct wolfIP s;
    uint8_t response[192];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;
    const char *ptr_name = "1.0.0.10.in-addr.arpa";
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_a_com, (int)sizeof(dns_qname_a_com),
            DNS_PTR);
    s.dns_ptr_cb = test_dns_ptr_cb;
    s.dns_lookup_cb = NULL;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 1; response[pos++] = 'a';
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_PTR);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    response[pos++] = 0xC0;
    response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(response + pos);
    rr->type = ee16(DNS_PTR);
    rr->class = ee16(3);
    rr->ttl = ee32(60);
    rr->rdlength = ee16((uint16_t)(strlen(ptr_name) + 2));
    pos += sizeof(struct dns_rr);
    response[pos++] = (uint8_t)strlen(ptr_name);
    memcpy(&response[pos], ptr_name, strlen(ptr_name));
    pos += (int)strlen(ptr_name);
    response[pos++] = 0;

    enqueue_udp_rx(ts, response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0x1234);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_PTR);
}
END_TEST

START_TEST(test_dns_callback_malformed_compressed_name_aborts_query)
{
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_a, (int)sizeof(dns_qname_a), DNS_A);
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 1;
    response[pos++] = 'a';
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);

    /* Truncate the compressed owner name so dns_skip_name() hits the abort path. */
    response[pos++] = 0xC0;

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    /* Malformed compressed names must abort the active query and suppress callbacks. */
    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);
}
END_TEST

START_TEST(test_dns_callback_abort_clears_query_state)
{
    struct wolfIP s;
    uint8_t bad_response[64];
    uint8_t good_response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)bad_response;
    struct dns_header *good_hdr = (struct dns_header *)good_response;
    struct dns_question *q;
    struct dns_rr *rr;
    const uint8_t ip_bytes[4] = {0x0A, 0x00, 0x00, 0x42};

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_id = 0x1234;
    s.dns_lookup_cb = test_dns_lookup_cb;
    dns_lookup_calls = 0;
    dns_lookup_ip = 0;
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(bad_response, 0, sizeof(bad_response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(0);
    pos = sizeof(struct dns_header);
    bad_response[pos++] = 60;
    memset(&bad_response[pos], 'a', 5);
    pos += 5;

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], bad_response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0);

    memset(good_response, 0, sizeof(good_response));
    good_hdr->id = 0;
    good_hdr->flags = ee16(0x8100);
    good_hdr->qdcount = ee16(1);
    good_hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    good_response[pos++] = 7; memcpy(&good_response[pos], "example", 7); pos += 7;
    good_response[pos++] = 3; memcpy(&good_response[pos], "com", 3); pos += 3;
    good_response[pos++] = 0;
    q = (struct dns_question *)(good_response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);
    good_response[pos++] = 0xC0;
    good_response[pos++] = (uint8_t)sizeof(struct dns_header);
    rr = (struct dns_rr *)(good_response + pos);
    rr->type = ee16(DNS_A);
    rr->class = ee16(1);
    rr->ttl = ee32(60);
    rr->rdlength = ee16(4);
    pos += sizeof(struct dns_rr);
    memcpy(&good_response[pos], ip_bytes, sizeof(ip_bytes));
    pos += sizeof(ip_bytes);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], good_response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_int_eq(dns_lookup_calls, 0);
    ck_assert_uint_eq(dns_lookup_ip, 0U);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
    ck_assert_ptr_eq(s.dns_lookup_cb, NULL);
}
END_TEST
