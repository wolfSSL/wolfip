/* unit_tests_tcp_ack.c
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

START_TEST(test_dns_abort_query_null_noop)
{
    dns_abort_query(NULL);
}
END_TEST


START_TEST(test_tcp_input_ttl_zero_local_ack_still_processes)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf;
    struct wolfIP_tcp_seg *queued;
    struct wolfIP_tcp_seg ackseg;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 5678;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf, 0, sizeof(segbuf));
    queued = &segbuf.seg;
    queued->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    queued->hlen = TCP_HEADER_LEN << 2;
    queued->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf, sizeof(segbuf)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ip.ver_ihl = 0x45;
    ackseg.ip.ttl = 0;
    ackseg.ip.proto = WI_IPPROTO_TCP;
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    ackseg.ip.src = ee32(ts->remote_ip);
    ackseg.ip.dst = ee32(ts->local_ip);
    ackseg.src_port = ee16(ts->dst_port);
    ackseg.dst_port = ee16(ts->src_port);
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(101);
    ackseg.win = ee16(32);
    fix_tcp_checksums(&ackseg);

    tcp_input(&s, TEST_PRIMARY_IF, &ackseg,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_uint_eq(last_frame_sent_size, 0U);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 101U);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0U);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
}
END_TEST

START_TEST(test_tcp_rst_closes_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000C1U;
    uint16_t local_port = 2222;
    uint16_t remote_port = 3333;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 10;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = local_port;
    ts->dst_port = remote_port;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port,
            ts->sock.tcp.ack, 0, TCP_FLAG_RST);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST

START_TEST(test_tcp_rst_ignored_in_listen)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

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

    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A0000A1U, 0x0A000001U, 40000, 1234, 1, 0, TCP_FLAG_RST);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_LISTEN);
    ck_assert_int_eq(ts->proto, WI_IPPROTO_TCP);
}
END_TEST

START_TEST(test_tcp_rst_syn_rcvd_returns_to_listen)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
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
    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port, ts->sock.tcp.ack, 0, TCP_FLAG_RST);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_LISTEN);
    ck_assert_uint_eq(ts->remote_ip, IPADDR_ANY);
    ck_assert_uint_eq(ts->dst_port, 0);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_2_fin_sets_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    uint32_t seq = 111;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ts->src_port = 1234;
    ts->dst_port = 2222;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.ack = seq;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    memset(&seg, 0, sizeof(seg));
    seg.ip.ver_ihl = 0x45;
    seg.ip.ttl = 64;
    seg.ip.proto = WI_IPPROTO_TCP;
    seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg.ip.src = ee32(ts->remote_ip);
    seg.ip.dst = ee32(ts->local_ip);
    seg.dst_port = ee16(ts->src_port);
    seg.src_port = ee16(ts->dst_port);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_FIN | TCP_FLAG_ACK;
    seg.seq = ee32(seq);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);
    ck_assert_uint_eq(ts->sock.tcp.ack, seq + 1);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_2_fin_out_of_order_no_transition)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    uint32_t ack = 100;
    uint32_t seq = 111;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ts->sock.tcp.ack = ack;
    ts->src_port = 1234;
    ts->dst_port = 2222;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    memset(&seg, 0, sizeof(seg));
    seg.ip.ver_ihl = 0x45;
    seg.ip.ttl = 64;
    seg.ip.proto = WI_IPPROTO_TCP;
    seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg.ip.src = ee32(ts->remote_ip);
    seg.ip.dst = ee32(ts->local_ip);
    seg.dst_port = ee16(ts->src_port);
    seg.src_port = ee16(ts->dst_port);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_FIN;
    seg.seq = ee32(seq);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, 0);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_2_ack_with_payload_receives)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 1];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t out = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = tcp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ts->sock.tcp.ack = 50;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.snd_una = 10;
    ts->src_port = 1234;
    ts->dst_port = 2222;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->seq = ee32(50);
    seg->ack = ee32(10);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = TCP_FLAG_ACK;
    seg->data[0] = TCP_OPTION_EOO;
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 1));
    ck_assert_uint_eq(ts->sock.tcp.ack, 51);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, CB_EVENT_READABLE);
    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, &out, sizeof(out)), 1);
    ck_assert_uint_eq(out, TCP_OPTION_EOO);
}
END_TEST

START_TEST(test_dns_callback_bad_rr_rdlen)
{
    struct wolfIP s;
    uint8_t response[128];
    int pos;
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    struct dns_rr *rr;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x0A000001U;
    arm_dns_query(&s, 0x1234, dns_qname_a, (int)sizeof(dns_qname_a), DNS_A);
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);

    memset(response, 0, sizeof(response));
    hdr->id = ee16(s.dns_id);
    hdr->flags = ee16(0x8100);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(1);
    pos = sizeof(struct dns_header);
    response[pos++] = 1; response[pos++] = 'a';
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
    rr->rdlength = ee16(64);
    pos += sizeof(struct dns_rr);

    enqueue_udp_rx(&s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)], response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);
    ck_assert_uint_eq(s.dns_id, 0);
}
END_TEST

START_TEST(test_dhcp_parse_offer_no_match)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_REQUEST;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_invalid)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_short_len_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN - 1), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_truncated_option_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 4;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 2), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_len_lt_four_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 2;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_ignores_short_unknown_option)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;
    uint32_t server_ip = 0x0A000001U;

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
    opt->code = 61; /* Client identifier (unused by parser) */
    opt->len = 1;
    opt->data[0] = 0x01;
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

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 14), 0);
    ck_assert_uint_eq(s.dhcp_ip, offer_ip);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
}
END_TEST

START_TEST(test_dhcp_parse_offer_ignores_zero_len_unknown_option)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;
    uint32_t server_ip = 0x0A000001U;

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
    opt->code = 61; /* Client identifier (unused by parser) */
    opt->len = 0;
    opt = (struct dhcp_option *)((uint8_t *)opt + 2);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 4;
    opt->data[0] = (server_ip >> 24) & 0xFF;
    opt->data[1] = (server_ip >> 16) & 0xFF;
    opt->data[2] = (server_ip >> 8) & 0xFF;
    opt->data[3] = (server_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 13), 0);
    ck_assert_uint_eq(s.dhcp_ip, offer_ip);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
}
END_TEST

START_TEST(test_dhcp_parse_offer_missing_server_id_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    s.dhcp_server_ip = 0x0A000001U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.yiaddr = ee32(offer_ip);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 4), -1);
    ck_assert_uint_eq(s.dhcp_server_ip, 0x0A000001U);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_int_ne(s.dhcp_state, DHCP_REQUEST_SENT);
}
END_TEST

START_TEST(test_dhcp_parse_offer_missing_end_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 3), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_msg_type_len_ne_1_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 2;
    opt->data[0] = DHCP_OFFER;
    opt->data[1] = 0;
    opt = (struct dhcp_option *)((uint8_t *)opt + 4);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_truncated_option_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 2), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_msg_type_len_ne_1_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 2;
    opt->data[0] = DHCP_ACK;
    opt->data[1] = 0;
    opt = (struct dhcp_option *)((uint8_t *)opt + 4);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_len_lt_four_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 2;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_ignores_short_unknown_option)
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
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = 61; /* Client identifier (unused by parser) */
    opt->len = 1;
    opt->data[0] = 0x01;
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
    opt->code = DHCP_OPTION_OFFER_IP;
    opt->len = 4;
    opt->data[0] = (offer_ip >> 24) & 0xFF;
    opt->data[1] = (offer_ip >> 16) & 0xFF;
    opt->data[2] = (offer_ip >> 8) & 0xFF;
    opt->data[3] = (offer_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_LEASE_TIME; /* mandatory in a DHCPACK */
    opt->len = 4;
    opt->data[0] = 0; opt->data[1] = 0; opt->data[2] = 0; opt->data[3] = 120;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 32), 0);
    ck_assert_uint_eq(primary->ip, offer_ip);
    ck_assert_uint_eq(primary->mask, mask);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
}
END_TEST

START_TEST(test_dhcp_parse_ack_ignores_zero_len_unknown_option)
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
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = 61; /* Client identifier (unused by parser) */
    opt->len = 0;
    opt = (struct dhcp_option *)((uint8_t *)opt + 2);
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
    opt->code = DHCP_OPTION_OFFER_IP;
    opt->len = 4;
    opt->data[0] = (offer_ip >> 24) & 0xFF;
    opt->data[1] = (offer_ip >> 16) & 0xFF;
    opt->data[2] = (offer_ip >> 8) & 0xFF;
    opt->data[3] = (offer_ip >> 0) & 0xFF;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_LEASE_TIME; /* mandatory in a DHCPACK */
    opt->len = 4;
    opt->data[0] = 0; opt->data[1] = 0; opt->data[2] = 0; opt->data[3] = 120;
    opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 31), 0);
    ck_assert_uint_eq(primary->ip, offer_ip);
    ck_assert_uint_eq(primary->mask, mask);
    ck_assert_uint_eq(s.dhcp_server_ip, server_ip);
}
END_TEST

START_TEST(test_dhcp_parse_ack_missing_server_id_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;
    uint32_t offer_ip = 0x0A000064U;
    uint32_t mask = 0xFFFFFF00U;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_server_ip = 0x0A000001U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 4;
    opt->data[0] = (mask >> 24) & 0xFF;
    opt->data[1] = (mask >> 16) & 0xFF;
    opt->data[2] = (mask >> 8) & 0xFF;
    opt->data[3] = (mask >> 0) & 0xFF;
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

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 16), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_missing_end_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 3), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_rejects_mismatched_xid)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_xid = 0x12345678U;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(0x87654321U);
    msg.yiaddr = ee32(0x0A000064U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), -1);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
}
END_TEST

START_TEST(test_dhcp_parse_ack_rejects_mismatched_xid)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_xid = 0x12345678U;
    s.dhcp_ip = 0x0A000064U;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_state = DHCP_REQUEST_SENT;

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(0x87654321U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), -1);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
}
END_TEST

START_TEST(test_dhcp_parse_offer_rejects_boot_request_op)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct ipconf *primary;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REQUEST;
    msg.magic = ee32(DHCP_MAGIC);
    msg.yiaddr = ee32(0x0A000064U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), -1);
    ck_assert_uint_eq(s.dhcp_ip, 0U);
    ck_assert_uint_eq(primary->ip, 0U);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
}
END_TEST

START_TEST(test_dhcp_parse_ack_rejects_boot_request_op)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct ipconf *primary;

    wolfIP_init(&s);
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);
    s.dhcp_ip = 0x0A000064U;
    s.dhcp_server_ip = 0x0A000001U;
    s.dhcp_state = DHCP_REQUEST_SENT;

    build_dhcp_ack_msg(&msg, 0x0A000001U, 0xFFFFFF00U, 0x0A000002U, 0x08080808U);
    msg.op = BOOT_REQUEST;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), -1);
    ck_assert_int_eq(s.dhcp_state, DHCP_REQUEST_SENT);
    ck_assert_uint_eq(primary->ip, 0U);
}
END_TEST

START_TEST(test_dhcp_parse_offer_bad_magic_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = 0;
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, sizeof(msg)), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_bad_magic_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = 0;
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, sizeof(msg)), -1);
}
END_TEST

START_TEST(test_dhcp_parse_offer_zero_len_option_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_OFFER;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SERVER_ID;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_offer(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_parse_ack_zero_len_option_rejected)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;

    wolfIP_init(&s);
    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REPLY;
    msg.magic = ee32(DHCP_MAGIC);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_ACK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_SUBNET_MASK;
    opt->len = 0;

    ck_assert_int_eq(dhcp_parse_ack(&s, &msg, DHCP_HEADER_LEN + 5), -1);
}
END_TEST

START_TEST(test_dhcp_poll_no_data_and_wrong_state)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);

    s.dhcp_state = DHCP_OFF;
    ck_assert_int_eq(dhcp_poll(&s), -1);
}
END_TEST
START_TEST(test_tcp_fin_wait_1_to_closing)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000D1U;
    uint16_t local_port = 4444;
    uint16_t remote_port = 5555;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.ack = 9;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = local_port;
    ts->dst_port = remote_port;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port,
            9, 0, TCP_FLAG_FIN | TCP_FLAG_ACK);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSING);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
}
END_TEST

START_TEST(test_dhcp_callback_null_and_off_state)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    dhcp_callback(0, 0, NULL);

    s.dhcp_state = DHCP_OFF;
    s.dhcp_udp_sd = 0;
    dhcp_callback(0, 0, &s);
    ck_assert_int_eq(s.dhcp_state, DHCP_OFF);
}
END_TEST

#if WOLFIP_ENABLE_FORWARDING
START_TEST(test_forward_prepare_paths)
{
    struct wolfIP s;
    uint8_t mac[6] = {0};
    int broadcast = 0;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ret = wolfIP_forward_prepare(&s, TEST_LOOPBACK_IF, 0x0A000002U, mac, &broadcast);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq(broadcast, 0);

    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0xFFFFFFFFU, mac, &broadcast);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq(broadcast, 1);

    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A0000FFU, mac, &broadcast);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq(broadcast, 1);

    last_frame_sent_size = 0;
    s.last_tick = 2000;
    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A000002U, mac, &broadcast);
    ck_assert_int_eq(ret, 0);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);
    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A000002U, mac, &broadcast);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq(broadcast, 0);
    ck_assert_mem_eq(mac, "\x01\x02\x03\x04\x05\x06", 6);
}
END_TEST

START_TEST(test_forward_prepare_null_args)
{
    struct wolfIP s;
    uint8_t mac[6];
    int broadcast = 0;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A000002U, NULL, &broadcast);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A000002U, mac, NULL);
    ck_assert_int_eq(ret, 0);
    ret = wolfIP_forward_prepare(&s, TEST_PRIMARY_IF, 0x0A000002U, NULL, NULL);
    ck_assert_int_eq(ret, 0);
}
END_TEST

START_TEST(test_forward_prepare_loopback_no_ll)
{
    struct wolfIP s;
    uint8_t mac[6] = {0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    int broadcast = 1;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.if_count = 0;

    ck_assert_int_eq(wolfIP_forward_prepare(&s, TEST_LOOPBACK_IF, 0x0A000002U, mac, &broadcast), 1);
    ck_assert_int_eq(broadcast, 0);
    ck_assert_mem_eq(mac, "\xaa\xbb\xcc\xdd\xee\xff", 6);
}
END_TEST

START_TEST(test_forward_packet_invalid_if)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct wolfIP_ip_packet *ip = &tcp->ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_TCP;
    ip->len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    wolfIP_forward_packet(&s, s.if_count + 1, ip, (uint32_t)sizeof(buf), NULL, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_select_nexthop_variants)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 dest = 0x0A0000A1U;

    memset(&s, 0, sizeof(s));
    ck_assert_uint_eq(wolfIP_select_nexthop_ex(NULL, NULL, dest), dest);
    ck_assert_uint_eq(wolfIP_select_nexthop_ex(&s, &if_idx, 0xFFFFFFFFU), 0xFFFFFFFFU);

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFFFFFF00U, 0x0A0000FEU);
    if_idx = TEST_PRIMARY_IF;
    ck_assert_uint_eq(wolfIP_select_nexthop_ex(&s, &if_idx, 0x0A000099U), 0x0A000099U);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
    if_idx = TEST_PRIMARY_IF;
    ck_assert_uint_eq(wolfIP_select_nexthop_ex(&s, &if_idx, 0x0A010101U), 0x0A0000FEU);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);

    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFFFFFF00U, IPADDR_ANY);
    if_idx = TEST_PRIMARY_IF;
    ck_assert_uint_eq(wolfIP_select_nexthop_ex(&s, &if_idx, 0x0A010101U), 0x0A010101U);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_route_for_ip_variants)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_PRIMARY_IF].gw = 0x0A0000FEU;
    s.ipconf[TEST_SECOND_IF].gw = 0;

    ck_assert_uint_eq(wolfIP_route_for_ip(&s, IPADDR_ANY), TEST_PRIMARY_IF);
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0xFFFFFFFFU), TEST_PRIMARY_IF);
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0x0A000055U), TEST_PRIMARY_IF);
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0xC0A80122U), TEST_SECOND_IF);
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0x0B000001U), TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_route_for_ip_dest_matches_iface_ip)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    ck_assert_uint_eq(wolfIP_route_for_ip(&s, primary_ip), TEST_PRIMARY_IF);
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, secondary_ip), TEST_SECOND_IF);
}
END_TEST

START_TEST(test_route_for_ip_matches_exact_ip_when_mask_is_zero)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_SECOND_IF].mask = 0U;

    ck_assert_uint_eq(wolfIP_route_for_ip(&s, secondary_ip), TEST_SECOND_IF);
}
END_TEST

START_TEST(test_route_for_ip_skips_noncontiguous_connected_mask)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFF00FF00U, 0x0A0000FEU);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0xC0A801FEU);
    ck_assert_int_eq(wolfIP_route_add(&s, TEST_SECOND_IF, 0x0A010200U, 24U, 0xC0A801FEU), 0);

    ck_assert_int_eq(wolfIP_route_lookup(&s, 0x0A010203U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(nexthop, 0xC0A801FEU);
}
END_TEST

START_TEST(test_route_for_ip_gw_and_nonloop_fallback)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_PRIMARY_IF].ip = IPADDR_ANY;
    s.ipconf[TEST_PRIMARY_IF].gw = 0;
    s.ipconf[TEST_SECOND_IF].gw = 0xC0A801FEU;

    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0x0B000001U), TEST_SECOND_IF);

    s.ipconf[TEST_SECOND_IF].gw = IPADDR_ANY;
    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0x0B000001U), TEST_SECOND_IF);
}
END_TEST

START_TEST(test_route_for_ip_no_primary_index)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.if_count = 1;
    s.ipconf[0].ip = 0x0A000001U;
    s.ipconf[0].mask = 0xFFFFFF00U;

    ck_assert_uint_eq(wolfIP_route_for_ip(&s, 0x0A000055U), 0U);
}
END_TEST

START_TEST(test_route_for_ip_null_stack)
{
    ck_assert_uint_eq(wolfIP_route_for_ip(NULL, 0x0A000001U), 0U);
}
END_TEST

START_TEST(test_inline_ip_helpers)
{
    char buf[20];

    ck_assert_uint_eq(atou("1234"), 1234U);
    ck_assert_uint_eq(atou("12x"), 12U);
    ck_assert_uint_eq(atou(""), 0U);

    ck_assert_uint_eq(atoip4("10.0.1.2"), 0x0A000102U);
    ck_assert_uint_eq(atoip4("192.168"), 0xC0A80000U);

    iptoa(0x010C7B00U, buf);
    ck_assert_str_eq(buf, "1.12.123.0");
}
END_TEST

START_TEST(test_forward_interface_variants)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    unsigned int out_if;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    out_if = wolfIP_forward_interface(&s, TEST_PRIMARY_IF, 0xC0A80199U);
    ck_assert_uint_eq(out_if, TEST_SECOND_IF);

    out_if = wolfIP_forward_interface(&s, TEST_PRIMARY_IF, secondary_ip);
    ck_assert_int_eq((int)out_if, -1);

    s.if_count = 1;
    ck_assert_int_eq(wolfIP_forward_interface(&s, TEST_PRIMARY_IF, 0x0A000099U), -1);
}
END_TEST

START_TEST(test_forward_interface_skips_ipaddr_any)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    s.ipconf[TEST_SECOND_IF].ip = IPADDR_ANY;
    s.ipconf[TEST_SECOND_IF].mask = 0xFFFFFF00U;

    ck_assert_int_eq((int)wolfIP_forward_interface(&s, TEST_PRIMARY_IF, 0xC0A80199U), -1);
}
END_TEST

START_TEST(test_forward_interface_dest_is_local_ip)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    unsigned int out_if;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    out_if = wolfIP_forward_interface(&s, TEST_PRIMARY_IF, secondary_ip);
    ck_assert_int_eq((int)out_if, -1);
}
END_TEST

START_TEST(test_forward_interface_short_circuit_cases)
{
    struct wolfIP s;

    ck_assert_int_eq(wolfIP_forward_interface(NULL, 0, 0x0A000001U), -1);

    wolfIP_init(&s);
    s.if_count = 1;
    ck_assert_int_eq(wolfIP_forward_interface(&s, 0, 0x0A000001U), -1);
}
END_TEST

START_TEST(test_ip_recv_forward_ttl_exceeded)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->ttl = 1;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + 8);
    /* Legitimate in-subnet host source (not the router's own IP, which is
     * now dropped as a spoof on the forward path - see F-5697). */
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0xC0A80155U);
    fix_ip_checksum(ip);

    ip_recv(&s, TEST_PRIMARY_IF, ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8));
    ck_assert_uint_gt(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_ip_recv_udp_with_ip_options_delivers_payload)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t frame[ETH_HEADER_LEN + IP_HEADER_LEN + 4 + UDP_HEADER_LEN + 4];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)frame;
    uint8_t *udp_hdr = frame + ETH_HEADER_LEN + IP_HEADER_LEN + 4;
    uint16_t udp_len = UDP_HEADER_LEN + 4;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(frame, 0, sizeof(frame));
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->eth.type = ee16(ETH_TYPE_IP);
    ip->ver_ihl = 0x46;
    ip->ttl = 64;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + 4 + udp_len);
    ip->src = ee32(remote_ip);
    ip->dst = ee32(local_ip);
    ip->data[0] = 1;
    ip->data[1] = 1;
    ip->data[2] = 1;
    ip->data[3] = 0;

    ((uint16_t *)udp_hdr)[0] = ee16(4321);
    ((uint16_t *)udp_hdr)[1] = ee16(1234);
    ((uint16_t *)udp_hdr)[2] = ee16(udp_len);
    memcpy(udp_hdr + UDP_HEADER_LEN, "opt!", 4);

    fix_udp_checksum_raw(ip, udp_hdr, udp_len);
    fix_ip_checksum_with_hlen(ip, (uint16_t)(IP_HEADER_LEN + 4));

    ip_recv(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(frame));

    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.rxbuf));
    ck_assert_int_ne((ts->events & CB_EVENT_READABLE), 0);
}
END_TEST

START_TEST(test_ip_recv_fragmented_udp_dropped)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t frame[ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)frame;
    uint8_t *udp_hdr = frame + ETH_HEADER_LEN + IP_HEADER_LEN;
    uint16_t udp_len = UDP_HEADER_LEN + 4;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(frame, 0, sizeof(frame));
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->eth.type = ee16(ETH_TYPE_IP);
    ip->ver_ihl = 0x45;
    ip->ttl = 64;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + udp_len);
    ip->flags_fo = ee16(0x2000U); /* MF=1, offset=0 */
    ip->src = ee32(remote_ip);
    ip->dst = ee32(local_ip);

    ((uint16_t *)udp_hdr)[0] = ee16(4321);
    ((uint16_t *)udp_hdr)[1] = ee16(1234);
    ((uint16_t *)udp_hdr)[2] = ee16(udp_len);
    memcpy(udp_hdr + UDP_HEADER_LEN, "frag", 4);

    fix_udp_checksum_raw(ip, udp_hdr, udp_len);
    fix_ip_checksum(ip);

    ip_recv(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(frame));

    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0);
}
END_TEST

START_TEST(test_ip_recv_fragmented_udp_dropped_offset_only)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t frame[ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)frame;
    uint8_t *udp_hdr = frame + ETH_HEADER_LEN + IP_HEADER_LEN;
    uint16_t udp_len = UDP_HEADER_LEN + 4;
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(frame, 0, sizeof(frame));
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->eth.type = ee16(ETH_TYPE_IP);
    ip->ver_ihl = 0x45;
    ip->ttl = 64;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + udp_len);
    ip->flags_fo = ee16(0x0001U); /* MF=0, offset=1 (byte offset 8) */
    ip->src = ee32(remote_ip);
    ip->dst = ee32(local_ip);

    ((uint16_t *)udp_hdr)[0] = ee16(4321);
    ((uint16_t *)udp_hdr)[1] = ee16(1234);
    ((uint16_t *)udp_hdr)[2] = ee16(udp_len);
    memcpy(udp_hdr + UDP_HEADER_LEN, "frag", 4);

    fix_udp_checksum_raw(ip, udp_hdr, udp_len);
    fix_ip_checksum(ip);

    ip_recv(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(frame));

    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0);
}
END_TEST

START_TEST(test_ip_recv_forward_arp_queue_and_flush)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    struct arp_packet arp_reply;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    ip4 dest_ip = 0xC0A80155U;
    uint8_t dest_mac[6] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15};

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    wolfIP_filter_set_callback(NULL, NULL);
    s.last_tick = 2000;
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    ip.eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip.eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip.ver_ihl = 0x45;
    ip.ttl = 2;
    ip.proto = WI_IPPROTO_TCP;
    ip.len = ee16(IP_HEADER_LEN);
    /* Legitimate in-subnet host source (not the router's own IP, which is
     * now dropped as a spoof on the forward path - see F-5697). */
    ip.src = ee32(0x0A000002U);
    ip.dst = ee32(dest_ip);
    fix_ip_checksum(&ip);

    ip_recv(&s, TEST_PRIMARY_IF, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[0].dest, dest_ip);
    ck_assert_uint_eq(s.arp_pending[0].if_idx, TEST_SECOND_IF);
    ck_assert_uint_gt(s.arp_pending[0].len, 0);

    memset(&arp_reply, 0, sizeof(arp_reply));
    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(dest_ip);
    memcpy(arp_reply.sma, dest_mac, 6);
    arp_recv(&s, TEST_SECOND_IF, &arp_reply, sizeof(arp_reply));
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_flush_pending_ttl_expired)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    struct arp_packet arp_reply;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    ip4 dest_ip = 0xC0A80166U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    wolfIP_filter_set_callback(NULL, NULL);
    s.last_tick = 2000;
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    ip.ver_ihl = 0x45;
    ip.ttl = 1;
    ip.proto = WI_IPPROTO_TCP;
    ip.len = ee16(IP_HEADER_LEN);
    ip.src = ee32(primary_ip);
    ip.dst = ee32(dest_ip);

    arp_queue_packet(&s, TEST_SECOND_IF, dest_ip, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[0].dest, dest_ip);

    /* The store (and thus the flush) now requires a pending request we sent. */
    arp_pending_record(&s, TEST_SECOND_IF, dest_ip);

    memset(&arp_reply, 0, sizeof(arp_reply));
    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(dest_ip);
    memcpy(arp_reply.sma, "\x66\x55\x44\x33\x22\x11", 6); /* unicast sender */
    arp_recv(&s, TEST_SECOND_IF, &arp_reply, sizeof(arp_reply));
    ck_assert_uint_eq(last_frame_sent_size, 0);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_queue_packet_invalid_args)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp_pending[0].dest = 0x0A000002U;
    arp_queue_packet(NULL, TEST_PRIMARY_IF, 0x0A000002U, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A000002U);

    arp_queue_packet(&s, TEST_PRIMARY_IF, 0x0A000003U, &ip, 0);
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A000002U);
}
END_TEST

START_TEST(test_arp_queue_packet_reuses_existing_slot)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    const ip4 dest_ip = 0x0A0000A1U;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp_pending[0].dest = dest_ip;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = 4;

    arp_queue_packet(&s, TEST_PRIMARY_IF, dest_ip, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[0].dest, dest_ip);
    ck_assert_uint_eq(s.arp_pending[0].if_idx, TEST_PRIMARY_IF);
    ck_assert_uint_gt(s.arp_pending[0].len, 0U);
}
END_TEST

START_TEST(test_arp_queue_packet_same_dest_different_if)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    const ip4 dest_ip = 0x0A0000A1U;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp_pending[0].dest = dest_ip;
    s.arp_pending[0].if_idx = TEST_SECOND_IF;

    arp_queue_packet(&s, TEST_PRIMARY_IF, dest_ip, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[1].dest, dest_ip);
    ck_assert_uint_eq(s.arp_pending[1].if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_arp_queue_packet_uses_empty_slot)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    const ip4 dest_ip = 0x0A0000A2U;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp_pending[0].dest = 0x0A0000B1U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[1].dest = IPADDR_ANY;

    arp_queue_packet(&s, TEST_PRIMARY_IF, dest_ip, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(s.arp_pending[1].dest, dest_ip);
}
END_TEST

START_TEST(test_arp_queue_packet_drops_oversize_len)
{
    struct wolfIP s;
    uint8_t ip_buf[LINK_MTU];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    uint32_t len = LINK_MTU + 16;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(ip_buf, 0, sizeof(ip_buf));

    arp_queue_packet(&s, TEST_PRIMARY_IF, 0x0A0000A3U, ip, len);
    ck_assert_uint_eq(s.arp_pending[0].len, 0U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_queue_packet_full_drops_new_dest)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        s.arp_pending[i].dest = (ip4)(0x0A000100U + (uint32_t)i);
        s.arp_pending[i].if_idx = TEST_PRIMARY_IF;
        s.arp_pending[i].len = 1;
    }

    /* Queue full with distinct destinations: a new destination is dropped,
     * not queued into slot 0 (clobbering it would silently lose the oldest
     * pending frame for an unrelated destination, F-4057). Upstream
     * retransmits the dropped frame. */
    arp_queue_packet(&s, TEST_PRIMARY_IF, 0x0A0000C1U, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++)
        ck_assert_uint_ne(s.arp_pending[i].dest, 0x0A0000C1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A000100U);
}
END_TEST

START_TEST(test_arp_flush_pending_no_neighbor)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp_pending[0].dest = 0x0A0000A1U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN);
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A0000A1U);
}
END_TEST

START_TEST(test_arp_flush_pending_len_zero_clears)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A1U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = 0;

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_flush_pending_null_stack)
{
    arp_flush_pending(NULL, TEST_PRIMARY_IF, 0x0A0000A1U);
}
END_TEST

START_TEST(test_arp_flush_pending_skips_non_matching)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A2U;
    s.arp_pending[0].if_idx = TEST_SECOND_IF;
    s.arp_pending[0].len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN);
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A0000A2U);
}
END_TEST

START_TEST(test_arp_flush_pending_same_dest_if_idx_mismatch)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));
    ip.ttl = 64;

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A1U;
    s.arp_pending[0].if_idx = TEST_SECOND_IF;
    s.arp_pending[0].len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN);
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(s.arp_pending[0].len, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
}
END_TEST

START_TEST(test_arp_flush_pending_truncates_len)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));
    ip.ttl = 64;

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A1U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = LINK_MTU + 8;
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_flush_pending_processes_matching_entry)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));
    ip.ttl = 64;

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A1U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN);
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));
    last_frame_sent_size = 0;

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_flush_pending_match_condition_false)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));
    ip.ttl = 64;

    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        s.arp_pending[i].dest = IPADDR_ANY;
        s.arp_pending[i].if_idx = 0;
        s.arp_pending[i].len = 0;
    }

    s.arp.neighbors[0].ip = 0x0A0000A2U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x0A0000A2U;
    s.arp_pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp_pending[0].len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN);
    memcpy(s.arp_pending[0].frame, &ip, sizeof(ip));

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000A2U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_queue_and_flush_matching_entry)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(&ip, 0, sizeof(ip));
    ip.ttl = 64;

    arp_queue_packet(&s, TEST_PRIMARY_IF, 0x0A0000B1U, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));

    s.arp.neighbors[0].ip = 0x0A0000B1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    arp_flush_pending(&s, TEST_PRIMARY_IF, 0x0A0000B1U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_flush_pending_loopback_match)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = 0x7F000001U;
    s.arp.neighbors[0].if_idx = TEST_LOOPBACK_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    s.arp_pending[0].dest = 0x7F000001U;
    s.arp_pending[0].if_idx = TEST_LOOPBACK_IF;
    s.arp_pending[0].len = 0;

    arp_flush_pending(&s, TEST_LOOPBACK_IF, 0x7F000001U);
    ck_assert_uint_eq(s.arp_pending[0].dest, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_store_neighbor_updates_existing)
{
    struct wolfIP s;
    uint8_t old_mac[6] = {0, 1, 2, 3, 4, 5};
    uint8_t new_mac[6] = {6, 7, 8, 9, 10, 11};

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, old_mac, 6);

    arp_store_neighbor(&s, TEST_PRIMARY_IF, 0x0A0000A1U, new_mac);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, new_mac, 6);
}
END_TEST

START_TEST(test_arp_recv_reply_updates_existing_no_duplicate)
{
    struct wolfIP s;
    struct arp_packet pkt;
    uint8_t old_mac[6] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05};
    uint8_t new_mac[6] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15};
    ip4 ip = 0x0A0000A1U;
    int i;
    int count = 0;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, old_mac, 6);
    s.arp.neighbors[0].ts = 10;

    s.arp.pending[0].ip = ip;
    s.arp.pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp.pending[0].ts = 50;

    s.last_tick = 100;

    memset(&pkt, 0, sizeof(pkt));
    pkt.htype = ee16(1);
    pkt.ptype = ee16(0x0800);
    pkt.hlen = 6;
    pkt.plen = 4;
    pkt.opcode = ee16(ARP_REPLY);
    pkt.sip = ee32(ip);
    memcpy(pkt.sma, new_mac, 6);

    arp_recv(&s, TEST_PRIMARY_IF, &pkt, (int)sizeof(pkt));

    for (i = 0; i < MAX_NEIGHBORS; i++) {
        if (s.arp.neighbors[i].ip == ip &&
            s.arp.neighbors[i].if_idx == TEST_PRIMARY_IF)
            count++;
    }
    ck_assert_int_eq(count, 1);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, new_mac, 6);
    ck_assert_uint_eq(s.arp.neighbors[0].ts, s.last_tick);
}
END_TEST

START_TEST(test_arp_store_neighbor_empty_slot)
{
    struct wolfIP s;
    uint8_t mac[6] = {1, 2, 3, 4, 5, 6};

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(s.arp.neighbors, 0, sizeof(s.arp.neighbors));

    arp_store_neighbor(&s, TEST_PRIMARY_IF, 0x0A0000A1U, mac);
    ck_assert_uint_eq(s.arp.neighbors[0].ip, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp.neighbors[0].if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_arp_store_neighbor_same_ip_diff_if)
{
    struct wolfIP s;
    uint8_t mac0[6] = {1, 2, 3, 4, 5, 6};
    uint8_t mac1[6] = {6, 7, 8, 9, 10, 11};

    wolfIP_init(&s);
    mock_link_init(&s);
    memset(s.arp.neighbors, 0, sizeof(s.arp.neighbors));

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
    memcpy(s.arp.neighbors[0].mac, mac0, 6);

    arp_store_neighbor(&s, TEST_PRIMARY_IF, 0x0A0000A1U, mac1);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, mac0, 6);
    ck_assert_uint_eq(s.arp.neighbors[1].ip, 0x0A0000A1U);
    ck_assert_uint_eq(s.arp.neighbors[1].if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_arp_pending_record_prefers_empty_slot)
{
    struct wolfIP s;
    ip4 ip1 = 0x0A000001U;
    ip4 ip2 = 0x0A000002U;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000;

    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        s.arp.pending[i].ip = IPADDR_ANY;
        s.arp.pending[i].if_idx = 0;
        s.arp.pending[i].ts = 0;
    }

    s.arp.pending[0].ip = ip1;
    s.arp.pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp.pending[0].ts = 900;

    arp_pending_record(&s, TEST_PRIMARY_IF, ip2);

    ck_assert_uint_eq(s.arp.pending[0].ip, ip1);
    ck_assert_uint_eq(s.arp.pending[1].ip, ip2);
    ck_assert_uint_eq(s.arp.pending[1].if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_arp_pending_match_and_clear_time_goes_back)
{
    struct wolfIP s;
    ip4 ip = 0x0A000001U;
    int matched;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.last_tick = 1000;
    s.arp.pending[0].ip = ip;
    s.arp.pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp.pending[0].ts = 2000;

    matched = arp_pending_match_and_clear(&s, TEST_PRIMARY_IF, ip);
    ck_assert_int_eq(matched, 1);
    ck_assert_uint_eq(s.arp.pending[0].ip, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_store_neighbor_no_space)
{
    struct wolfIP s;
    uint8_t mac[6] = {0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C};
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Fill the table with distinct ages; slot 0 is the least recently used. */
    for (i = 0; i < MAX_NEIGHBORS; i++) {
        s.arp.neighbors[i].ip = (ip4)(0x0A000100U + (uint32_t)i);
        s.arp.neighbors[i].if_idx = TEST_PRIMARY_IF;
        memcpy(s.arp.neighbors[i].mac, "\x00\x00\x00\x00\x00\x00", 6);
        s.arp.neighbors[i].ts = 1000U + (uint64_t)i * 1000U;
    }
    s.last_tick = 50000U;

    arp_store_neighbor(&s, TEST_PRIMARY_IF, 0x0A0000A1U, mac);

    /* A full table evicts the least recently used entry and installs the
     * new neighbor in its place — MAX_NEIGHBORS is a working-set size, not
     * a ceiling (F-6212). */
    ck_assert_uint_eq(s.arp.neighbors[0].ip, 0x0A0000A1U);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, mac, 6);
    ck_assert_uint_eq(s.arp.neighbors[0].ts, s.last_tick);
    /* The rest of the working set survives. */
    for (i = 1; i < MAX_NEIGHBORS; i++)
        ck_assert_uint_eq(s.arp.neighbors[i].ip, (ip4)(0x0A000100U + (uint32_t)i));
}
END_TEST

/* Full table + a solicited reply: the reply still installs, evicting the
 * least recently used entry (the F-6212 flood lockout, end to end). */
START_TEST(test_arp_full_table_solicited_reply_installs_via_eviction)
{
    struct wolfIP s;
    struct arp_packet arp_reply;
    struct wolfIP_ll_dev *ll;
    ip4 legit_ip = 0x0A0000FEU;
    uint8_t legit_mac[6] = {0x02, 0xCA, 0xFE, 0xBA, 0xBE, 0x01};
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);

    for (i = 0; i < MAX_NEIGHBORS; i++) {
        s.arp.neighbors[i].ip = (ip4)(0x0A000100U + (uint32_t)i);
        s.arp.neighbors[i].if_idx = TEST_PRIMARY_IF;
        memcpy(s.arp.neighbors[i].mac, "\x00\x00\x00\x00\x00\x00", 6);
        s.arp.neighbors[i].ts = 1000U + (uint64_t)i * 1000U;
    }
    s.last_tick = 50000U;
    ck_assert_int_lt(arp_neighbor_index(&s, TEST_PRIMARY_IF, legit_ip), 0);

    /* We asked for legit_ip and the owner answers. */
    arp_pending_record(&s, TEST_PRIMARY_IF, legit_ip);

    memset(&arp_reply, 0, sizeof(arp_reply));
    memcpy(arp_reply.eth.dst, ll->mac, 6);
    memcpy(arp_reply.eth.src, legit_mac, 6);
    arp_reply.eth.type = ee16(ETH_TYPE_ARP);
    arp_reply.htype    = ee16(1);
    arp_reply.ptype    = ee16(0x0800);
    arp_reply.hlen     = 6;
    arp_reply.plen     = 4;
    arp_reply.opcode   = ee16(ARP_REPLY);
    memcpy(arp_reply.sma, legit_mac, 6);
    arp_reply.sip      = ee32(legit_ip);
    arp_reply.tip      = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_reply, sizeof(arp_reply));

    /* Installed with the owner's MAC, evicting slot 0 (oldest). */
    ck_assert_int_gt(arp_neighbor_index(&s, TEST_PRIMARY_IF, legit_ip), -1);
    ck_assert_uint_eq(s.arp.neighbors[0].ip, legit_ip);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, legit_mac, 6);
    for (i = 1; i < MAX_NEIGHBORS; i++)
        ck_assert_uint_eq(s.arp.neighbors[i].ip, (ip4)(0x0A000100U + (uint32_t)i));
}
END_TEST

/* Use-based aging: a successful lookup refreshes the entry's timestamp, so
 * a live conversation never ages out even past ARP_AGING_TIMEOUT_MS since
 * the original install. */
START_TEST(test_arp_lookup_refreshes_ts_use_based_aging)
{
    struct wolfIP s;
    uint8_t mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};
    ip4 ip = 0x0A000020U;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, mac, 6);
    s.arp.neighbors[0].ts = 0;

    /* Lookup just inside the aging window: alive, ts refreshed. */
    s.last_tick = ARP_AGING_TIMEOUT_MS - 1;
    ck_assert_int_gt(arp_neighbor_index(&s, TEST_PRIMARY_IF, ip), -1);
    ck_assert_uint_eq(s.arp.neighbors[0].ts, s.last_tick);

    /* Far past the original install's timeout, but within the window of
     * the refresh: still alive. Without the refresh it would be gone. */
    s.last_tick = (ARP_AGING_TIMEOUT_MS - 1) + (ARP_AGING_TIMEOUT_MS - 1);
    ck_assert_int_gt(arp_neighbor_index(&s, TEST_PRIMARY_IF, ip), -1);
}
END_TEST

/* Exact aging boundary (F-2320): age == ARP_AGING_TIMEOUT_MS is still
 * live; age == ARP_AGING_TIMEOUT_MS + 1 evicts. Two entries so the
 * boundary lookup on the first does not refresh the second. */
START_TEST(test_arp_aging_exact_boundary)
{
    struct wolfIP s;
    uint8_t mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02};
    ip4 ip_live  = 0x0A000030U;
    ip4 ip_dead  = 0x0A000031U;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = ip_live;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, mac, 6);
    s.arp.neighbors[0].ts = 0;
    s.arp.neighbors[1].ip = ip_dead;
    s.arp.neighbors[1].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[1].mac, mac, 6);
    s.arp.neighbors[1].ts = 0;

    /* age == ARP_AGING_TIMEOUT_MS: not greater, still live. */
    s.last_tick = ARP_AGING_TIMEOUT_MS;
    ck_assert_int_gt(arp_neighbor_index(&s, TEST_PRIMARY_IF, ip_live), -1);

    /* age == ARP_AGING_TIMEOUT_MS + 1: evicted and cleared. */
    s.last_tick = ARP_AGING_TIMEOUT_MS + 1;
    ck_assert_int_lt(arp_neighbor_index(&s, TEST_PRIMARY_IF, ip_dead), 0);
    ck_assert_uint_eq(s.arp.neighbors[1].ip, IPADDR_ANY);
    ck_assert_uint_eq(s.arp.neighbors[1].ts, 0);
}
END_TEST

START_TEST(test_arp_store_neighbor_null_stack)
{
    uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
    arp_store_neighbor(NULL, TEST_PRIMARY_IF, 0x0A0000A1U, mac);
}
END_TEST

START_TEST(test_arp_lookup_if_idx_mismatch)
{
    struct wolfIP s;
    uint8_t mac[6] = {0};
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = 0x0A0000A1U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, "\x01\x02\x03\x04\x05\x06", 6);

    ret = arp_lookup(&s, TEST_SECOND_IF, 0x0A0000A1U, mac);
    ck_assert_int_eq(ret, -1);
}
END_TEST

START_TEST(test_arp_request_missing_conf)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.if_count = 0;
    last_frame_sent_size = 0;

    arp_request(&s, TEST_PRIMARY_IF, 0x0A000002U);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_request_null_stack)
{
    arp_request(NULL, TEST_PRIMARY_IF, 0x0A000002U);
}
END_TEST

START_TEST(test_arp_recv_request_other_ip_no_reply)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(0x0A000002U);
    memcpy(arp_req.sma, "\x01\x02\x03\x04\x05\x06", 6);
    arp_req.tip = ee32(0x0A000099U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_recv_null_stack)
{
    struct arp_packet arp_req;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(NULL, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
}
END_TEST

START_TEST(test_arp_recv_request_no_send_fn)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.ll_dev[TEST_PRIMARY_IF].send = NULL;
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(0x0A000002U);
    memcpy(arp_req.sma, "\x01\x02\x03\x04\x05\x06", 6);
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_recv_request_sends_reply)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(0x0A000002U);
    memcpy(arp_req.sma, "\x66\x55\x44\x33\x22\x11", 6); /* unicast sender */
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, sizeof(struct arp_packet));
}
END_TEST

START_TEST(test_arp_recv_request_does_not_store_self_neighbor)
{
    struct wolfIP s;
    struct arp_packet arp_req;
    const ip4 local_ip = 0x0A000001U;
    const ip4 sender_ip = 0x0A000002U;
    const uint8_t sender_mac[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    int i;
    int sender_count = 0;
    int self_count = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);

    s.last_tick = 1000;
    arp_pending_record(&s, TEST_PRIMARY_IF, sender_ip);

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(sender_ip);
    memcpy(arp_req.sma, sender_mac, sizeof(sender_mac));
    arp_req.tip = ee32(local_ip);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));

    for (i = 0; i < MAX_NEIGHBORS; i++) {
        if (s.arp.neighbors[i].if_idx != TEST_PRIMARY_IF)
            continue;
        if (s.arp.neighbors[i].ip == sender_ip)
            sender_count++;
        if (s.arp.neighbors[i].ip == local_ip)
            self_count++;
    }

    /* A REQUEST must never populate the cache: not our own IP (self), and
     * -- even with an outstanding pending request -- not the sender either,
     * since a spoofed sender IP/MAC could otherwise poison it (CWE-290). */
    ck_assert_int_eq(sender_count, 0);
    ck_assert_int_eq(self_count, 0);
}
END_TEST

/* Regression: a same-LAN attacker that floods the ARP cache by sending
 * MAX_NEIGHBORS ARP requests from distinct sender IP/MAC pairs targeting our
 * IP must not lock out legitimate ARP replies for outstanding requests.
 * arp_store_neighbor's silent-drop-when-full behaviour, combined with
 * unconditional sender caching from the request branch of arp_recv, lets a
 * flood deny resolution of any new peer until ARP_AGING_TIMEOUT_MS elapses. */
START_TEST(test_arp_request_flood_does_not_lock_out_legit_reply)
{
    struct wolfIP s;
    struct arp_packet arp_pkt;
    struct wolfIP_ll_dev *ll;
    struct ipconf *conf;
    const ip4 our_ip = 0x0A000001U;
    const ip4 legit_ip = 0x0A0000FEU;
    const uint8_t legit_mac[6] = {0x02, 0xCA, 0xFE, 0xBA, 0xBE, 0x01};
    uint8_t mac_out[6];
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, our_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    conf = wolfIP_ipconf_at(&s, TEST_PRIMARY_IF);
    s.last_tick = 1000;

    /* Attacker floods MAX_NEIGHBORS ARP requests from distinct sender
     * IP/MAC pairs, all targeting our IP. Each one passes the
     * broadcast/multicast/zero/own-IP filter and so reaches
     * arp_store_neighbor unconditionally. */
    for (i = 0; i < MAX_NEIGHBORS; i++) {
        uint8_t fake_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00,
                               (uint8_t)(0x10 + i)};
        ip4 fake_ip = (ip4)(0x0A000010U + (uint32_t)i);

        memset(&arp_pkt, 0, sizeof(arp_pkt));
        memcpy(arp_pkt.eth.dst, ll->mac, 6);
        memcpy(arp_pkt.eth.src, fake_mac, 6);
        arp_pkt.eth.type = ee16(ETH_TYPE_ARP);
        arp_pkt.htype = ee16(1);
        arp_pkt.ptype = ee16(0x0800);
        arp_pkt.hlen = 6;
        arp_pkt.plen = 4;
        arp_pkt.opcode = ee16(ARP_REQUEST);
        memcpy(arp_pkt.sma, fake_mac, 6);
        arp_pkt.sip = ee32(fake_ip);
        memset(arp_pkt.tma, 0, 6);
        arp_pkt.tip = ee32(conf->ip);

        s.last_tick += 1;
        arp_recv(&s, TEST_PRIMARY_IF, &arp_pkt, sizeof(arp_pkt));
    }

    /* Stack issues a legitimate ARP request for legit_ip and then receives
     * the matching reply. Caching this reply must succeed even with the
     * neighbor table full of attacker-driven entries. */
    s.last_tick += 1;
    arp_pending_record(&s, TEST_PRIMARY_IF, legit_ip);

    memset(&arp_pkt, 0, sizeof(arp_pkt));
    memcpy(arp_pkt.eth.dst, ll->mac, 6);
    memcpy(arp_pkt.eth.src, legit_mac, 6);
    arp_pkt.eth.type = ee16(ETH_TYPE_ARP);
    arp_pkt.htype = ee16(1);
    arp_pkt.ptype = ee16(0x0800);
    arp_pkt.hlen = 6;
    arp_pkt.plen = 4;
    arp_pkt.opcode = ee16(ARP_REPLY);
    memcpy(arp_pkt.sma, legit_mac, 6);
    arp_pkt.sip = ee32(legit_ip);
    memcpy(arp_pkt.tma, ll->mac, 6);
    arp_pkt.tip = ee32(conf->ip);

    s.last_tick += 1;
    arp_recv(&s, TEST_PRIMARY_IF, &arp_pkt, sizeof(arp_pkt));

    ck_assert_int_eq(arp_lookup(&s, TEST_PRIMARY_IF, legit_ip, mac_out), 0);
    ck_assert_mem_eq(mac_out, legit_mac, 6);
}
END_TEST

START_TEST(test_send_ttl_exceeded_filter_drop)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_icmp_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, ip);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_icmp_mask(0);
}
END_TEST

START_TEST(test_send_ttl_exceeded_ip_filter_drop)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 8];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_ip_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    wolfIP_filter_set_icmp_mask(0);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, ip);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_ip_mask(0);
}
END_TEST

START_TEST(test_send_ttl_exceeded_eth_filter_drop)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 8];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    wolfIP_filter_set_icmp_mask(0);
    wolfIP_filter_set_ip_mask(0);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, ip);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

/* Regression: wolfIP_send_ttl_exceeded must include the full original IP
 * header (including options) plus 8 bytes of transport data per RFC 792.
 * With IHL=6 (24-byte header), 24+8=32 bytes must be copied, not 28. */
START_TEST(test_send_ttl_exceeded_includes_full_ip_header_with_options)
{
    struct wolfIP s;
    /* Original packet: IHL=6 (24-byte IP header) + 8 bytes of UDP ports */
    uint8_t orig_buf[ETH_HEADER_LEN + 24 + 8];
    struct wolfIP_ip_packet *orig = (struct wolfIP_ip_packet *)orig_buf;
    struct wolfIP_icmp_ttl_exceeded_packet *icmp_out;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(orig_buf, 0, sizeof(orig_buf));
    memcpy(orig->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    orig->ver_ihl = 0x46;  /* IHL=6, 24-byte header */
    orig->len = ee16(24 + 8);
    orig->ttl = 1;
    orig->proto = WI_IPPROTO_UDP;
    orig->src = ee32(0x0A000002U);
    orig->dst = ee32(0x0A000003U);
    /* Fill IP option area with a recognizable pattern */
    ((uint8_t *)orig)[ETH_HEADER_LEN + IP_HEADER_LEN] = 0x01;  /* NOP */
    ((uint8_t *)orig)[ETH_HEADER_LEN + IP_HEADER_LEN + 1] = 0x01;
    ((uint8_t *)orig)[ETH_HEADER_LEN + IP_HEADER_LEN + 2] = 0x01;
    ((uint8_t *)orig)[ETH_HEADER_LEN + IP_HEADER_LEN + 3] = 0x00;  /* EOO */
    /* Fill transport data (UDP src/dst ports) with recognizable bytes */
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 0] = 0xAA;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 1] = 0xBB;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 2] = 0xCC;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 3] = 0xDD;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 4] = 0x11;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 5] = 0x22;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 6] = 0x33;
    ((uint8_t *)orig)[ETH_HEADER_LEN + 24 + 7] = 0x44;

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, orig);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    icmp_out = (struct wolfIP_icmp_ttl_exceeded_packet *)last_frame_sent;

    /* Verify all 8 bytes of transport data are present (bytes 24-31) */
    ck_assert_uint_eq(icmp_out->orig_packet[24], 0xAA);
    ck_assert_uint_eq(icmp_out->orig_packet[25], 0xBB);
    ck_assert_uint_eq(icmp_out->orig_packet[26], 0xCC);
    ck_assert_uint_eq(icmp_out->orig_packet[27], 0xDD);
    ck_assert_uint_eq(icmp_out->orig_packet[28], 0x11);
    ck_assert_uint_eq(icmp_out->orig_packet[29], 0x22);
    ck_assert_uint_eq(icmp_out->orig_packet[30], 0x33);
    ck_assert_uint_eq(icmp_out->orig_packet[31], 0x44);
}
END_TEST

START_TEST(test_send_ttl_exceeded_no_send)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.ll_dev[TEST_PRIMARY_IF].send = NULL;
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    memcpy(ip.eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip.src = ee32(0x0A000002U);
    ip.dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, &ip);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_send_ttl_exceeded_non_ethernet_skips_eth_filter)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    wolfIP_filter_set_icmp_mask(0);
    wolfIP_filter_set_ip_mask(0);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->len = ee16(IP_HEADER_LEN); /* header-only datagram */
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, ip);
    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(IP_HEADER_LEN + 8 + IP_HEADER_LEN));

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_send_ttl_exceeded_sets_df)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    struct wolfIP_icmp_ttl_exceeded_packet *reply;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->src = ee32(0x0A000002U);
    ip->dst = ee32(0x0A000001U);

    wolfIP_send_ttl_exceeded(&s, TEST_PRIMARY_IF, ip);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    reply = (struct wolfIP_icmp_ttl_exceeded_packet *)last_frame_sent;
    ck_assert_uint_eq(ee16(reply->ip.flags_fo) & 0x4000U, 0x4000U);
}
END_TEST

#if WOLFIP_ENABLE_FORWARDING
START_TEST(test_wolfip_forward_ttl_exceeded_truncated_header_no_send)
{
    struct wolfIP s;
    /* The on-wire frame is shorter than the full IP header: dropped in
     * validation, no Time Exceeded can be originated without the quoted
     * header. Build the header in a full-sized buffer (the field writes
     * need the whole header), then pass only the truncated length. */
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->ttl = 1;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN);
    ip->src = ee32(0x0A000099U);
    ip->dst = ee32(0xC0A80199U);
    fix_ip_checksum(ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)(ETH_HEADER_LEN + 10));
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_regression_forward_ttl_exceeded_options_header_only_quotes_full_header)
{
    struct wolfIP s;
    /* IHL=10 (40-byte IP header), no transport bytes after it. */
    uint8_t ip_buf[ETH_HEADER_LEN + 40];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x4A;          /* IHL=10, 40-byte header */
    ip->ttl = 1;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(40);          /* IP datagram length: header only */
    ip->src = ee32(0x0A000099U); /* primary's subnet, passes RPF */
    ip->dst = ee32(0xC0A80199U); /* secondary's subnet, triggers forwarding */
    /* Fill the 20 option bytes (IP header offsets 20..39) with NOPs so the
     * checksum covers a well-formed options area. */
    memset(((uint8_t *)ip) + ETH_HEADER_LEN + IP_HEADER_LEN, 0x01, 20);
    fix_ip_checksum_with_hlen(ip, 40);

    /* Header-only datagram: Time Exceeded quotes the full 40-byte header. */
    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(ip_buf));
    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + 40));
    ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN],
            ICMP_TTL_EXCEEDED);
    ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN + 8],
            0x4A); /* quoted version/IHL */
}
END_TEST
#endif

START_TEST(test_arp_request_filter_drop)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.last_tick = 2000;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    arp_request(&s, TEST_PRIMARY_IF, 0x0A000002U);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_arp_request_invalid_interface)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    arp_request(&s, WOLFIP_MAX_INTERFACES, 0x0A000002U);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* Regression: ARP reply handler must reject sender IPs that are broadcast,
 * multicast, zero, or the device's own address -- same validation the request
 * handler already applies.  Without the check, an attacker can poison the
 * cache by sending a reply with sip set to the victim's own IP. */
START_TEST(test_arp_reply_rejects_invalid_sender_ip)
{
    struct wolfIP s;
    struct arp_packet arp_rep;
    struct wolfIP_ll_dev *ll;
    const ip4 local_ip = 0x0A000001U;
    static const uint8_t attacker_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    /* IPs that must never be cached */
    const ip4 bad_ips[] = {
        IPADDR_ANY,         /* 0.0.0.0 */
        local_ip,           /* own IP */
        0xFFFFFFFFU,        /* broadcast */
        0xE0000001U,        /* multicast 224.0.0.1 */
    };
    int k;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);

    for (k = 0; k < (int)(sizeof(bad_ips)/sizeof(bad_ips[0])); k++) {
        memset(&arp_rep, 0, sizeof(arp_rep));
        memcpy(arp_rep.eth.dst, ll->mac, 6);
        memcpy(arp_rep.eth.src, attacker_mac, 6);
        arp_rep.eth.type = ee16(ETH_TYPE_ARP);
        arp_rep.htype = ee16(1);
        arp_rep.ptype = ee16(0x0800);
        arp_rep.hlen = 6;
        arp_rep.plen = 4;
        arp_rep.opcode = ee16(ARP_REPLY);
        memcpy(arp_rep.sma, attacker_mac, 6);
        arp_rep.sip = ee32(bad_ips[k]);
        memcpy(arp_rep.tma, ll->mac, 6);
        arp_rep.tip = ee32(local_ip);

        arp_recv(&s, TEST_PRIMARY_IF, &arp_rep, sizeof(arp_rep));

        ck_assert_int_lt(arp_neighbor_index(&s, TEST_PRIMARY_IF, bad_ips[k]), 0);
    }
}
END_TEST

START_TEST(test_arp_reply_filter_drop)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(0x0A000002U);
    memcpy(arp_req.sma, "\x01\x02\x03\x04\x05\x06", 6);
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_arp_request_no_send_fn)
{
    struct wolfIP s;
    ip4 target_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 2000;
    s.ll_dev[TEST_PRIMARY_IF].send = NULL;
    last_frame_sent_size = 0;

    arp_request(&s, TEST_PRIMARY_IF, target_ip);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_recv_invalid_iface)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.if_count = 0;
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_recv_filter_drop)
{
    struct wolfIP s;
    struct arp_packet arp_req;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    last_frame_sent_size = 0;

    memset(&arp_req, 0, sizeof(arp_req));
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(0x0A000002U);
    memcpy(arp_req.sma, "\x01\x02\x03\x04\x05\x06", 6);
    arp_req.tip = ee32(0x0A000001U);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_wolfip_if_for_local_ip_paths)
{
    struct wolfIP s;
    int found = 1;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    ck_assert_uint_eq(wolfIP_if_for_local_ip(NULL, primary_ip, &found), 0U);
    ck_assert_int_eq(found, 0);

    wolfIP_init(&s);
    s.if_count = 0;
    found = 1;
    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, primary_ip, &found), 0U);
    ck_assert_int_eq(found, 0);

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    found = 0;
    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, IPADDR_ANY, &found), TEST_PRIMARY_IF);

    found = 0;
    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, secondary_ip, &found), TEST_SECOND_IF);
    ck_assert_int_eq(found, 1);

    found = 1;
    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, 0x0B000001U, &found), TEST_PRIMARY_IF);
    ck_assert_int_eq(found, 0);
}
END_TEST

START_TEST(test_wolfip_if_for_local_ip_null_found)
{
    struct wolfIP s;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, secondary_ip, NULL), TEST_SECOND_IF);
}
END_TEST

START_TEST(test_wolfip_socket_if_idx_invalid)
{
    struct tsocket t;
    struct wolfIP s;

    ck_assert_uint_eq(wolfIP_socket_if_idx(NULL), 0U);

    memset(&t, 0, sizeof(t));
    ck_assert_uint_eq(wolfIP_socket_if_idx(&t), 0U);

    wolfIP_init(&s);
    memset(&t, 0, sizeof(t));
    t.S = &s;
    t.if_idx = (uint8_t)(s.if_count + 1);
    ck_assert_uint_eq(wolfIP_socket_if_idx(&t), 0U);
}
END_TEST

START_TEST(test_icmp_try_recv_mismatch_paths)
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
    /* Bound to a specific address: the address filter applies to the bind
     * claim, not the per-send egress address in local_ip. */
    ts->local_ip = 0x0A000001U;
    ts->bound_local_ip = 0x0A000001U;
    ts->bound = 1;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = ee16(0x1234);

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.src = ee32(ts->remote_ip);
    icmp.ip.dst = ee32(0x0A000003U);
    icmp_set_echo_id(&icmp, ts->src_port);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    icmp.ip.dst = ee32(ts->local_ip);
    icmp_set_echo_id(&icmp, ee16(0x9999));
    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    icmp_set_echo_id(&icmp, ts->src_port);
    icmp.ip.src = ee32(0x0A000099U);
    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    icmp.ip.src = ee32(ts->remote_ip);
    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len - 1);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_icmp_try_recv_mismatch_local_ip)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = icmp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    /* Bound to a specific address: the address filter now applies to the
     * bind claim, not the per-send egress address in local_ip. */
    ts->local_ip = 0x0A000001U;
    ts->bound_local_ip = 0x0A000001U;
    ts->bound = 1;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000099U);
    icmp_set_echo_id(&icmp, 0);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_icmp_try_recv_mismatch_src_port)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = icmp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->local_ip = 0;
    ts->src_port = 1234;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.src = ee32(0x0A000002U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp_set_echo_id(&icmp, ee16(4321));
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_icmp_try_recv_mismatch_remote_ip)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = icmp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->remote_ip = 0x0A000002U;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.src = ee32(0x0A000099U);
    icmp.ip.dst = ee32(0x0A000001U);
    icmp_set_echo_id(&icmp, 0);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_icmp_try_recv_full_fifo_does_not_signal_readable)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_icmp_packet icmp;
    uint32_t frame_len;
    uint32_t fifo_used;
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = icmp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 0x1234U;
    ts->last_pkt_ttl = 77U;
    ts->events = 0U;

    memset(&icmp, 0, sizeof(icmp));
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp.ip.src = ee32(ts->remote_ip);
    icmp.ip.dst = ee32(ts->local_ip);
    icmp.ip.ttl = 29U;
    icmp.type = ICMP_ECHO_REPLY;
    icmp_set_echo_id(&icmp, ts->src_port);
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    while (fifo_can_push_len(&ts->sock.udp.rxbuf, frame_len)) {
        ret = fifo_push(&ts->sock.udp.rxbuf, &icmp, frame_len);
        ck_assert_int_eq(ret, 0);
    }

    fifo_used = fifo_len(&ts->sock.udp.rxbuf);
    ck_assert_uint_gt(fifo_used, 0U);
    ck_assert_int_eq(fifo_can_push_len(&ts->sock.udp.rxbuf, frame_len), 0);

    icmp.ip.ttl = 42U;
    icmp_try_recv(&s, TEST_PRIMARY_IF, &icmp, frame_len);

    ck_assert_uint_eq(fifo_len(&ts->sock.udp.rxbuf), fifo_used);
    ck_assert_uint_eq(ts->last_pkt_ttl, 77U);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0U);
}
END_TEST

START_TEST(test_wolfip_recv_on_not_for_us)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    uint8_t other_mac[6] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15};

    wolfIP_init(&s);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    ip.eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip.eth.dst, other_mac, 6);
    memcpy(ip.eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip.ver_ihl = 0x45;

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_wolfip_recv_on_filter_drop_eth)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    filter_block_reason = WOLFIP_FILT_RECEIVING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    ip.eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip.eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip.ver_ihl = 0x45;

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

#if WOLFIP_ENABLE_FORWARDING
START_TEST(test_wolfip_recv_on_forward_ttl_exceeded)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 8];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->ttl = 1;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN);
    ip->src = ee32(0x0A000099U);
    ip->dst = ee32(0xC0A80199U);
    fix_ip_checksum(ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(ip_buf));
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(((struct wolfIP_icmp_ttl_exceeded_packet *)last_frame_sent)->type, ICMP_TTL_EXCEEDED);
}
END_TEST

START_TEST(test_wolfip_recv_on_forward_arp_queue)
{
    struct wolfIP s;
    struct wolfIP_ip_packet ip;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    int found = 0;
    int i;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    s.last_tick = 2000;
    last_frame_sent_size = 0;

    memset(&ip, 0, sizeof(ip));
    ip.eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip.eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip.ver_ihl = 0x45;
    ip.ttl = 4;
    ip.proto = WI_IPPROTO_UDP;
    ip.len = ee16(IP_HEADER_LEN);
    ip.src = ee32(0x0A000099U);
    ip.dst = ee32(0xC0A80199U);
    fix_ip_checksum(&ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, &ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_gt(last_frame_sent_size, 0);
    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        if (s.arp_pending[i].dest == ee32(ip.dst)) {
            found = 1;
            ck_assert_uint_eq(s.arp_pending[i].if_idx, TEST_SECOND_IF);
            break;
        }
    }
    ck_assert_int_eq(found, 1);
}
END_TEST

START_TEST(test_wolfip_recv_on_forward_arp_hit_sends)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 8];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    arp_store_neighbor(&s, TEST_SECOND_IF, 0xC0A80199U, mac);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->ttl = 4;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN);
    ip->src = ee32(0x0A000099U);
    ip->dst = ee32(0xC0A80199U);
    fix_ip_checksum(ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN));
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(((struct wolfIP_ip_packet *)last_frame_sent)->ttl, 3);
}
END_TEST

START_TEST(test_wolfip_forward_non_ethernet_in_to_ethernet_out)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)ip_buf;
    struct wolfIP_ip_packet *ip = &udp->ip;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;
    uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;
    arp_store_neighbor(&s, TEST_SECOND_IF, 0xC0A80199U, mac);
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->ver_ihl = 0x45;
    ip->ttl = 4;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
    ip->src = ee32(0x0A000099U);
    ip->dst = ee32(0xC0A80199U);
    udp->src_port = ee16(1234);
    udp->dst_port = ee16(5678);
    udp->len = ee16(UDP_HEADER_LEN);
    fix_ip_checksum(ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(ip_buf));
    ck_assert_uint_eq(last_frame_sent_size, (uint32_t)sizeof(ip_buf));
    ck_assert_uint_eq(((struct wolfIP_eth_frame *)last_frame_sent)->type, ee16(ETH_TYPE_IP));
    ck_assert_mem_eq(((struct wolfIP_eth_frame *)last_frame_sent)->src,
                     s.ll_dev[TEST_SECOND_IF].mac, 6);
    ck_assert_uint_eq(((struct wolfIP_ip_packet *)last_frame_sent)->ttl, 3);
}
END_TEST

START_TEST(test_wolfip_forward_ethernet_in_to_non_ethernet_out)
{
    struct wolfIP s;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)ip_buf;
    struct wolfIP_ip_packet *ip = &udp->ip;
    ip4 primary_ip = 0x0A000001U;
    ip4 secondary_ip = 0xC0A80101U;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);
    mock_link_init(&s);
    s.ll_dev[TEST_SECOND_IF].non_ethernet = 1;
    last_frame_sent_size = 0;

    memset(ip_buf, 0, sizeof(ip_buf));
    ip->eth.type = ee16(ETH_TYPE_IP);
    memcpy(ip->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(ip->eth.src, "\x01\x02\x03\x04\x05\x06", 6);
    ip->ver_ihl = 0x45;
    ip->ttl = 4;
    ip->proto = WI_IPPROTO_UDP;
    ip->len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
    ip->src = ee32(0x0A000099U);
    ip->dst = ee32(0xC0A80199U);
    udp->src_port = ee16(1234);
    udp->dst_port = ee16(5678);
    udp->len = ee16(UDP_HEADER_LEN);
    fix_ip_checksum(ip);

    wolfIP_recv_on(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(ip_buf));
    ck_assert_uint_eq(last_frame_sent_size, (uint32_t)(sizeof(ip_buf) - ETH_HEADER_LEN));
    ck_assert_uint_eq(last_frame_sent[0], 0x45);
    ck_assert_uint_eq(last_frame_sent[8], 3);
}
END_TEST
#endif

START_TEST(test_forward_packet_no_send)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct wolfIP_ip_packet *ip = &tcp->ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.ll_dev[TEST_PRIMARY_IF].send = NULL;

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_TCP;
    ip->len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), NULL, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_forward_packet_filter_drop)
{
    struct wolfIP s;
    uint8_t buf[64];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    filter_block_reason = WOLFIP_FILT_SENDING;

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_TCP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), NULL, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST

START_TEST(test_forward_packet_send_paths)
{
    struct wolfIP s;
    uint8_t buf[64];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint8_t mac[6] = {0x01,0x02,0x03,0x04,0x05,0x06};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_filter_set_callback(NULL, NULL);

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_TCP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), mac, 0);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_UDP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), mac, 1);
    ck_assert_uint_gt(last_frame_sent_size, 0);

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_ICMP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), mac, 0);
    ck_assert_uint_gt(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_ll_send_frame_non_ethernet_strips)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN];

    wolfIP_init(&s);
    mock_link_init(&s);
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;

    memset(buf, 0, sizeof(buf));
    buf[ETH_HEADER_LEN] = 0x45;
    last_frame_sent_size = 0;

    wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, buf, (uint32_t)sizeof(buf));
    ck_assert_uint_eq(last_frame_sent_size, (uint32_t)(sizeof(buf) - ETH_HEADER_LEN));
    ck_assert_mem_eq(last_frame_sent, buf + ETH_HEADER_LEN, sizeof(buf) - ETH_HEADER_LEN);
}
END_TEST

START_TEST(test_ll_send_frame_non_ethernet_short_len)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN];

    wolfIP_init(&s);
    mock_link_init(&s);
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;

    last_frame_sent_size = 0;
    wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, buf, (uint32_t)sizeof(buf));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_ll_send_frame_drops_oversize)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + 32];

    wolfIP_init(&s);
    mock_link_init(&s);
    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF,
            (uint32_t)(sizeof(buf) - 1U)), 0);

    memset(buf, 0, sizeof(buf));
    last_frame_sent_size = 0;

    wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, buf, (uint32_t)sizeof(buf));
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_ll_helpers_invalid_inputs)
{
    struct wolfIP s;
    uint8_t buf[4] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);
    last_frame_sent_size = 0;

    ck_assert_int_eq(wolfIP_ll_is_non_ethernet(NULL, 0), 0);
    ck_assert_int_eq(wolfIP_ll_is_non_ethernet(&s, s.if_count), 0);

    wolfIP_ll_send_frame(NULL, 0, buf, (uint32_t)sizeof(buf));
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_ll_send_frame(&s, s.if_count, buf, (uint32_t)sizeof(buf));
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_non_ethernet_recv_oversize_dropped)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet tmp;
    uint8_t *ip_hdr;
    uint8_t buf[LINK_MTU];
    uint32_t local_ip = 0x0A000001U;
    uint32_t src_ip = 0x0A0000A1U;
    uint32_t dst_ip = local_ip;
    struct {
        uint16_t src_port;
        uint16_t dst_port;
        uint16_t len;
        uint16_t csum;
    } PACKED udp_hdr;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    ll->non_ethernet = 1;

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(buf, 0, sizeof(buf));
    memset(&tmp, 0, sizeof(tmp));
    tmp.ver_ihl = 0x45;
    tmp.ttl = 64;
    tmp.proto = WI_IPPROTO_UDP;
    tmp.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
    tmp.src = ee32(src_ip);
    tmp.dst = ee32(dst_ip);
    iphdr_set_checksum(&tmp);
    ip_hdr = ((uint8_t *)&tmp) + ETH_HEADER_LEN;
    memcpy(buf, ip_hdr, IP_HEADER_LEN);
    udp_hdr.src_port = ee16(1111);
    udp_hdr.dst_port = ee16(1234);
    udp_hdr.len = ee16(UDP_HEADER_LEN);
    udp_hdr.csum = 0;
    memcpy(buf + IP_HEADER_LEN, &udp_hdr, sizeof(udp_hdr));

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, buf, (uint32_t)(LINK_MTU - ETH_HEADER_LEN + 1));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_non_ethernet_recv_wrapper_delivers_udp_and_skips_eth_filter)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_sockaddr_in from;
    uint8_t raw[IP_HEADER_LEN + UDP_HEADER_LEN + 4];
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + sizeof(payload)];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint8_t rxbuf[sizeof(payload)];
    socklen_t from_len = sizeof(from);
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    ll->non_ethernet = 1;

    filter_block_reason = WOLFIP_FILT_RECEIVING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];

    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.ver_ihl = 0x45;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + sizeof(payload));
    udp->ip.src = ee32(0x0A000002U);
    udp->ip.dst = ee32(0x0A000001U);
    udp->src_port = ee16(5678);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + sizeof(payload));
    memcpy(udp->data, payload, sizeof(payload));
    fix_udp_checksums(udp);
    memcpy(raw, udp_buf + ETH_HEADER_LEN, sizeof(raw));

    wolfIP_recv(&s, raw, (uint32_t)sizeof(raw));

    memset(&from, 0, sizeof(from));
    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0,
            (struct wolfIP_sockaddr *)&from, &from_len);
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, payload, sizeof(payload));
    ck_assert_uint_eq(from.sin_addr.s_addr, ee32(0x0A000002U));
    ck_assert_uint_eq(from.sin_port, ee16(5678));
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_non_ethernet_recv_ex_wrapper_delivers_udp_on_second_if)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_sockaddr_in from;
    uint8_t raw[IP_HEADER_LEN + UDP_HEADER_LEN + 4];
    uint8_t payload[4] = {9, 8, 7, 6};
    uint8_t udp_buf[sizeof(struct wolfIP_udp_datagram) + sizeof(payload)];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)udp_buf;
    uint8_t rxbuf[sizeof(payload)];
    socklen_t from_len = sizeof(from);
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, NULL);
    s.ipconf[TEST_SECOND_IF].ip = 0x0A000101U;
    s.ipconf[TEST_SECOND_IF].mask = 0xFFFFFF00U;

    ll = wolfIP_getdev_ex(&s, TEST_SECOND_IF);
    ck_assert_ptr_nonnull(ll);
    ll->non_ethernet = 1;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(2345);
    sin.sin_addr.s_addr = ee32(0x0A000101U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, udp_sd,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);

    memset(udp_buf, 0, sizeof(udp_buf));
    udp->ip.ver_ihl = 0x45;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + sizeof(payload));
    udp->ip.src = ee32(0x0A000102U);
    udp->ip.dst = ee32(0x0A000101U);
    udp->src_port = ee16(6789);
    udp->dst_port = ee16(2345);
    udp->len = ee16(UDP_HEADER_LEN + sizeof(payload));
    memcpy(udp->data, payload, sizeof(payload));
    fix_udp_checksums(udp);
    memcpy(raw, udp_buf + ETH_HEADER_LEN, sizeof(raw));

    wolfIP_recv_ex(&s, TEST_SECOND_IF, raw, (uint32_t)sizeof(raw));

    memset(&from, 0, sizeof(from));
    ret = wolfIP_sock_recvfrom(&s, udp_sd, rxbuf, sizeof(rxbuf), 0,
            (struct wolfIP_sockaddr *)&from, &from_len);
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, payload, sizeof(payload));
    ck_assert_uint_eq(from.sin_addr.s_addr, ee32(0x0A000102U));
    ck_assert_uint_eq(from.sin_port, ee16(6789));
}
END_TEST

START_TEST(test_forward_packet_filter_drop_udp_icmp)
{
    struct wolfIP s;
    uint8_t buf[64];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));
    filter_block_reason = WOLFIP_FILT_SENDING;

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_UDP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), NULL, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    memset(ip, 0, sizeof(buf));
    ip->proto = WI_IPPROTO_ICMP;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), NULL, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST
#endif

START_TEST(test_forward_packet_ip_filter_drop)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint8_t mac[6] = {0x01,0x02,0x03,0x04,0x05,0x06};

    wolfIP_init(&s);
    mock_link_init(&s);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_ip_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    memset(ip, 0, sizeof(buf));
    ip->proto = 0x00;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), mac, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_ip_mask(0);
}
END_TEST

START_TEST(test_forward_packet_eth_filter_drop)
{
    struct wolfIP s;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
    uint8_t mac[6] = {0x01,0x02,0x03,0x04,0x05,0x06};

    wolfIP_init(&s);
    mock_link_init(&s);
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    memset(ip, 0, sizeof(buf));
    ip->proto = 0x00;
    last_frame_sent_size = 0;
    wolfIP_forward_packet(&s, TEST_PRIMARY_IF, ip, (uint32_t)sizeof(buf), mac, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST
START_TEST(test_tcp_last_ack_closes_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000E1U;
    uint16_t local_port = 6666;
    uint16_t remote_port = 7777;
    uint32_t ctrl_rto_id;
    uint32_t i;
    int found = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.last = 9;
    ts->sock.tcp.seq = 9;
    ts->sock.tcp.fin_sent = 1;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = local_port;
    ts->dst_port = remote_port;
    ts->sock.tcp.ack = 10;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    ts->sock.tcp.ctrl_rto_active = 1;
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 12345;
    ctrl_rto_id = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ctrl_rto_id, NO_TIMER);
    ts->sock.tcp.tmr_rto = ctrl_rto_id;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port,
            10, 10, TCP_FLAG_ACK);
    ck_assert_int_eq(ts->proto, 0);
    /* Eager cancel removes the control RTO timer physically; it must no
     * longer be present in the heap. */
    for (i = 0; i < s.timers.size; i++) {
        if (s.timers.timers[i].id == ctrl_rto_id)
            found = 1;
    }
    ck_assert_int_eq(found, 0);
}
END_TEST

/* LAST_ACK final ACK must deliver CB_EVENT_CLOSED to a registered callback so a
 * caller blocked on the socket close (e.g. the FreeRTOS BSD close()) is woken.
 * Delivery + teardown are deferred from the RX path to wolfIP_poll() Step 3 so
 * the callback runs on a shallow stack (a callback that reaches into the C
 * library from deep in packet processing overflowed the poll task stack). */
START_TEST(test_tcp_last_ack_closes_socket_delivers_closed_event)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000E3U;
    uint16_t local_port = 6668;
    uint16_t remote_port = 7779;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.last = 9;
    ts->sock.tcp.seq = 9;
    ts->sock.tcp.fin_sent = 1;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = local_port;
    ts->dst_port = remote_port;
    ts->sock.tcp.ack = 10;
    ts->callback = test_socket_cb;
    ts->callback_arg = NULL;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    socket_cb_calls = 0;
    socket_cb_last_fd = -1;
    socket_cb_last_events = 0;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port,
            10, 10, TCP_FLAG_ACK);

    /* RX path moved it to TCP_CLOSED and queued CB_EVENT_CLOSED, but deferred
     * the callback + teardown: the socket still exists and the callback has not
     * fired yet. */
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSED);
    ck_assert_int_ne(ts->proto, 0);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
    ck_assert_int_eq(socket_cb_calls, 0);

    /* poll Step 3 delivers CB_EVENT_CLOSED on a shallow stack, then reaps. */
    (void)wolfIP_poll(&s, 1);

    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, 0 | MARK_TCP_SOCKET);
    ck_assert_uint_eq(socket_cb_last_events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
    ck_assert_int_eq(ts->proto, 0);  /* torn down after the event was delivered */
}
END_TEST

/* F-8523: the post-callback reap in handle_socket_callbacks must not destroy
 * a socket that the close callback closed and re-created in the same slot.
 * The reap historically keyed on the slot's TCP_CLOSED state, which a fresh
 * socket has by design, so it must be gated on the slot still holding the
 * dispatched socket (same callback pair). */
static int test_f8523_recreated_fd;
static void test_f8523_close_recreate_cb(int fd, uint16_t events, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    (void)events;
    /* Close the socket (frees its slot) and create a fresh one in its place. */
    (void)wolfIP_sock_close(s, fd);
    test_f8523_recreated_fd = wolfIP_sock_socket(s, AF_INET, IPSTACK_SOCK_STREAM, 0);
}

START_TEST(test_handle_socket_callbacks_keeps_recreated_socket)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    uint16_t local_port = 6669;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    /* Put slot 0 in the RX-deferred close state: TCP_CLOSED with a pending
     * CB_EVENT_CLOSED and an armed callback, no close_notify_pending. */
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSED;
    ts->local_ip = local_ip;
    ts->src_port = local_port;
    ts->callback = test_f8523_close_recreate_cb;
    ts->callback_arg = &s;
    ts->events = CB_EVENT_CLOSED;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    test_f8523_recreated_fd = -1;

    /* poll Step 3 dispatches the deferred CB_EVENT_CLOSED; the callback closes
     * the socket and re-creates a fresh one in the same slot. */
    (void)wolfIP_poll(&s, 1);

    /* The callback ran and created a fresh socket. */
    ck_assert_int_ge(test_f8523_recreated_fd, 0);
    /* The fresh socket must have survived the dispatcher's post-callback reap. */
    ck_assert_uint_eq(s.tcpsockets[SOCKET_UNMARK(test_f8523_recreated_fd)].proto,
            (uint8_t)WI_IPPROTO_TCP);
}
END_TEST

START_TEST(test_tcp_last_ack_partial_ack_keeps_socket_and_timer)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000E2U;
    uint16_t local_port = 6667;
    uint16_t remote_port = 7778;
    uint32_t ctrl_rto_id;
    uint32_t i;
    int found_active = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.snd_una = 9;
    ts->sock.tcp.last = 9;
    ts->sock.tcp.seq = 9;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = local_port;
    ts->dst_port = remote_port;
    ts->sock.tcp.ack = 10;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    ts->sock.tcp.ctrl_rto_active = 1;
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 12345;
    ctrl_rto_id = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ctrl_rto_id, NO_TIMER);
    ts->sock.tcp.tmr_rto = ctrl_rto_id;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, remote_ip, local_ip, remote_port, local_port,
            10, 9, TCP_FLAG_ACK);

    ck_assert_int_eq(ts->proto, WI_IPPROTO_TCP);
    ck_assert_uint_eq(ts->sock.tcp.state, TCP_LAST_ACK);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 1);
    ck_assert_uint_eq(ts->sock.tcp.tmr_rto, ctrl_rto_id);
    for (i = 0; i < s.timers.size; i++) {
        if (s.timers.timers[i].id == ctrl_rto_id) {
            found_active = 1;
            ck_assert_uint_eq(s.timers.timers[i].expires, 12345);
            break;
        }
    }
    ck_assert_int_eq(found_active, 1);
}
END_TEST
START_TEST(test_fifo_pop_success) {
    struct fifo f;
    uint8_t data[] = {1, 2, 3, 4};
    struct pkt_desc *desc;
    fifo_init(&f, mem, memsz);
    fifo_push(&f, data, sizeof(data)); // Add data to FIFO

    desc = fifo_pop(&f);
    ck_assert_ptr_nonnull(desc); // Ensure we got a valid descriptor
    ck_assert_int_eq(desc->len, sizeof(data)); // Check length
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data)); // Check data
}

START_TEST(test_fifo_pop_empty) {
    struct fifo f;
    struct pkt_desc *desc;
    fifo_init(&f, mem, memsz);

    desc = fifo_pop(&f);
    ck_assert_ptr_eq(desc, NULL); // Ensure pop returns NULL on empty FIFO
}

START_TEST(test_fifo_push_full) {
    struct fifo f;
    uint8_t data[8 * 1024] = {1, 2, 3, 4};
    int ret;
    fifo_init(&f, mem, memsz);
    fifo_push(&f, data, sizeof(data)); // Add data to FIFO

    ret = fifo_push(&f, data, sizeof(data));
    ck_assert_int_eq(ret, -1); // Ensure push returns -1 when FIFO is full
}
END_TEST

START_TEST(test_fifo_can_push_len_null_and_oversized)
{
    struct fifo f;
    uint8_t data[64];

    ck_assert_int_eq(fifo_can_push_len(NULL, 1), 0);
    fifo_init(&f, data, sizeof(data));
    ck_assert_int_eq(fifo_can_push_len(&f, (uint32_t)(sizeof(data) - sizeof(struct pkt_desc) + 1)), 0);
}
END_TEST

START_TEST(test_fifo_can_push_len_head_tail_equal_with_wrap)
{
    struct fifo f;
    uint8_t data[64];

    fifo_init(&f, data, sizeof(data));
    f.head = 8;
    f.tail = 8;
    f.h_wrap = 32;

    ck_assert_int_eq(fifo_can_push_len(&f, 1), 0);
}
END_TEST

START_TEST(test_fifo_can_push_len_wrap_tail_too_small_rejects)
{
    struct fifo f;
    uint8_t data[64];

    fifo_init(&f, data, sizeof(data));
    f.head = 60;
    f.tail = 8;
    f.h_wrap = 0;

    ck_assert_int_eq(fifo_can_push_len(&f, 1), 0);
}
END_TEST

START_TEST(test_fifo_can_push_len_wrap_to_zero_then_accepts)
{
    struct fifo f;
    uint8_t data[64];

    fifo_init(&f, data, sizeof(data));
    f.head = 60;
    f.tail = 40;
    f.h_wrap = 0;

    ck_assert_int_eq(fifo_can_push_len(&f, 1), 1);
}
END_TEST

START_TEST(test_fifo_can_push_len_head_at_wrap_boundary)
{
    struct fifo f;
    uint8_t data[64];

    fifo_init(&f, data, sizeof(data));
    f.head = 32;
    f.tail = 48;
    f.h_wrap = 32;
    ck_assert_int_eq(fifo_can_push_len(&f, 0), 1);

    f.tail = 12;
    ck_assert_int_eq(fifo_can_push_len(&f, 1), 0);
}
END_TEST

START_TEST(test_tcp_process_ts_uses_ecr)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(1000);
    opt->ecr = ee32(900);
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    s.last_tick = 1000;
    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), 0);
    ck_assert_uint_eq(ts->sock.tcp.rtt, 100);
    ck_assert_uint_eq(ts->sock.tcp.rto, TCP_RTO_MIN_MS);
    ck_assert_uint_eq(ts->sock.tcp.rto_initialized, 1);
}
END_TEST

START_TEST(test_tcp_rto_update_second_sample_rfc6298)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    tcp_rto_update_from_sample(ts, 2000);
    ck_assert_uint_eq(ts->sock.tcp.rtt, 2000);
    ck_assert_uint_eq(ts->sock.tcp.rto, 6000);

    tcp_rto_update_from_sample(ts, 1000);
    ck_assert_uint_eq(ts->sock.tcp.rtt, 1875);
    ck_assert_uint_eq(ts->sock.tcp.rto, 5875);
}
END_TEST

START_TEST(test_tcp_process_ts_nop_then_ts)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 1];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN + 1) << 2;
    tcp->data[0] = TCP_OPTION_NOP;
    opt = (struct tcp_opt_ts *)&tcp->data[1];
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(100);
    opt->ecr = ee32(50);
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    s.last_tick = 120;
    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), 0);
}
END_TEST

START_TEST(test_tcp_process_ts_skips_unknown_option)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 4];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN + 4) << 2;
    tcp->data[0] = 0x22;
    tcp->data[1] = 4;
    tcp->data[2] = 0;
    tcp->data[3] = 0;
    opt = (struct tcp_opt_ts *)&tcp->data[4];
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(200);
    opt->ecr = ee32(100);
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    s.last_tick = 250;
    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), 0);
}
END_TEST

START_TEST(test_tcp_process_ts_no_ecr)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(100);
    opt->ecr = 0;
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), -1);
}
END_TEST

START_TEST(test_tcp_process_ts_future_ecr_rejected)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(1000);
    /* ECR in the future of the local clock: the guard must reject it
     * before the sample is computed, or (last_tick - ecr) underflows
     * into a huge RTT sample that wrecks the RTO. */
    opt->ecr = ee32(5000);
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    s.last_tick = 1000;
    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), -1);
    /* No sample taken: RTO state is untouched. */
    ck_assert_uint_eq(ts->sock.tcp.rto_initialized, 0);
    ck_assert_uint_eq(ts->sock.tcp.rtt, 0);
    ck_assert_uint_eq(ts->sock.tcp.rto, 0);
}
END_TEST

START_TEST(test_tcp_process_ts_ooo_segment_keeps_recent)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.ack = 1000;     /* RCV.NXT == Last.ACK.sent (host order) */
    ts->sock.tcp.last_ts = ee32(100);
    ts->sock.tcp.ts_recent_valid = 1; /* TS.Recent (stored network order) */

    memset(buf, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    /* Out-of-order segment (SEQ above the left edge): RFC 7323 4.3
     * rule (2) - TS.Recent must NOT be replaced. */
    tcp->seq = ee32(1100);
    opt->val = ee32(5000);
    tcp_process_ts(ts, tcp, sizeof(buf));
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(100));

    /* In-order segment (SEQ == RCV.NXT) with a newer TSval: replace. */
    tcp->seq = ee32(1000);
    opt->val = ee32(200);
    tcp_process_ts(ts, tcp, sizeof(buf));
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(200));

    /* Retransmission with an older TSval: never roll back. */
    opt->val = ee32(150);
    tcp_process_ts(ts, tcp, sizeof(buf));
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(200));
}
END_TEST

/* The TS.Recent freshness test must compare both operands in
 * the same byte-order domain. po.ts_val is host order while last_ts is
 * stored in wire order (it is emitted verbatim as ECR); the old
 * comparison swapped only the incoming value, so it ordered byte-swapped
 * numbers. With TS.Recent = 1, TSval 256 is newer in host order (and
 * tcp_paws_check accepts it), but 0x00010000 < 0x01000000 in the
 * swapped domain, so the stale TS.Recent was kept; and with TS.Recent
 * = 256 the swapped comparison even rolled it back to 1. */
START_TEST(test_tcp_process_ts_recent_compare_host_order)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.ack = 1000;     /* RCV.NXT == Last.ACK.sent (host order) */
    ts->sock.tcp.last_ts = ee32(1);
    ts->sock.tcp.ts_recent_valid = 1;

    memset(buf, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    /* In-order segment with TSval 256 > TS.Recent 1: advance. */
    tcp->seq = ee32(1000);
    opt->val = ee32(256);
    tcp_process_ts(ts, tcp, sizeof(buf));
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(256));

    /* Mirror image: TS.Recent 256, incoming TSval 1 is older in host
     * order and must not roll TS.Recent back. */
    tcp->seq = ee32(1000);
    opt->val = ee32(1);
    tcp_process_ts(ts, tcp, sizeof(buf));
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(256));
}
END_TEST

START_TEST(test_tcp_input_paws_ooo_does_not_poison_hole_fill)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 10];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)seg->data;
    uint32_t frame_len;
    uint8_t out[32];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 1000;
    ts->sock.tcp.seq = 1;
    ts->sock.tcp.snd_una = 1;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.last_ts = ee32(100);
    ts->sock.tcp.ts_recent_valid = 1;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->if_idx = TEST_PRIMARY_IF;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 1000);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN +
            TCP_HEADER_LEN + TCP_OPTIONS_LEN + 10);

    /* Out-of-order segment: seq 1010 (above RCV.NXT 1000), 10 bytes,
     * TSval 5000. */
    memset(seg_buf, 0, sizeof(seg_buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.ttl = 64;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + TCP_OPTIONS_LEN + 10);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->src_port = ee16(ts->dst_port);
    seg->dst_port = ee16(ts->src_port);
    seg->seq = ee32(1010);
    seg->ack = ee32(ts->sock.tcp.snd_una);
    seg->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    seg->flags = TCP_FLAG_ACK;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(5000);
    opt->ecr = 0;
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;
    memcpy(seg->data + TCP_OPTIONS_LEN, "ABCDEFGHIJ", 10);
    fix_tcp_checksums(seg);
    tcp_input(&s, TEST_PRIMARY_IF, seg, frame_len);
    /* OOO: cached above the hole; TS.Recent must not be poisoned. */
    ck_assert_uint_eq(ts->sock.tcp.ack, 1000);
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(100));

    /* The in-order hole-filling segment carries a LOWER TSval than the
     * OOO one. If TS.Recent had been advanced to 5000 by the OOO
     * segment, tcp_paws_check would drop this segment and the hole
     * could never fill. */
    memset(seg_buf, 0, sizeof(seg_buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.ttl = 64;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + TCP_OPTIONS_LEN + 10);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->src_port = ee16(ts->dst_port);
    seg->dst_port = ee16(ts->src_port);
    seg->seq = ee32(1000);
    seg->ack = ee32(ts->sock.tcp.snd_una);
    seg->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    seg->flags = TCP_FLAG_ACK;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(200);
    opt->ecr = 0;
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;
    memcpy(seg->data + TCP_OPTIONS_LEN, "0123456789", 10);
    fix_tcp_checksums(seg);
    tcp_input(&s, TEST_PRIMARY_IF, seg, frame_len);
    ck_assert_uint_eq(ts->sock.tcp.ack, 1020);
    ck_assert_uint_eq(ts->sock.tcp.last_ts, ee32(200));
    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)), 20);
    ck_assert_mem_eq(out, "0123456789ABCDEFGHIJ", 20);
}
END_TEST

START_TEST(test_tcp_process_ts_updates_rtt_when_set)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *opt = (struct tcp_opt_ts *)tcp->data;
    uint32_t old_rtt;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.rtt = 10;
    old_rtt = ts->sock.tcp.rtt;

    memset(tcp, 0, sizeof(buf));
    tcp->hlen = (TCP_HEADER_LEN + TCP_OPTIONS_LEN) << 2;
    opt->opt = TCP_OPTION_TS;
    opt->len = TCP_OPTION_TS_LEN;
    opt->val = ee32(100);
    opt->ecr = ee32(90);
    opt->pad = TCP_OPTION_NOP;
    opt->eoo = TCP_OPTION_EOO;

    s.last_tick = 120;
    ck_assert_int_eq(tcp_process_ts(ts, tcp, sizeof(buf)), 0);
    ck_assert_uint_ne(ts->sock.tcp.rtt, old_rtt);
}
END_TEST

START_TEST(test_tcp_send_syn_advertises_sack_permitted)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *syn;
    int off;

    wolfIP_init(&s);
    ts = tcp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->dst_port = 4321;

    tcp_send_syn(ts, TCP_FLAG_SYN);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    syn = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    off = tcp_option_find(syn, TCP_OPTION_SACK_PERMITTED);
    ck_assert_int_ge(off, 0);
    ck_assert_uint_eq(syn->data[off + 1], TCP_OPTION_SACK_PERMITTED_LEN);
}
END_TEST

START_TEST(test_tcp_build_ack_options_does_not_write_past_returned_len)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t opts[TCP_MAX_OPTIONS_LEN];
    uint8_t len;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.sack_permitted = 0;
    ts->sock.tcp.rx_sack_count = 0;

    memset(opts, 0xCC, sizeof(opts));
    len = tcp_build_ack_options(ts, opts, sizeof(opts));
    ck_assert_uint_eq(len, TCP_OPTION_TS_LEN + 2); /* TS + 2-byte NOP pad */
    ck_assert_uint_eq((uint8_t)(len % 4), 0);
    ck_assert_uint_eq(opts[len], 0xCC);
}
END_TEST

START_TEST(test_tcp_build_ack_options_omits_ts_when_not_negotiated)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t opts[TCP_MAX_OPTIONS_LEN];
    uint8_t len;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.ts_enabled = 0;
    ts->sock.tcp.sack_permitted = 0;
    ts->sock.tcp.rx_sack_count = 0;

    memset(opts, 0xCC, sizeof(opts));
    len = tcp_build_ack_options(ts, opts, sizeof(opts));
    ck_assert_uint_eq(len, 0);
    ck_assert_uint_eq(opts[0], 0xCC);
}
END_TEST

START_TEST(test_tcp_sort_sack_blocks_swaps_out_of_order)
{
    struct tcp_sack_block blocks[3];

    blocks[0].left = 30; blocks[0].right = 40;
    blocks[1].left = 10; blocks[1].right = 20;
    blocks[2].left = 25; blocks[2].right = 26;

    tcp_sort_sack_blocks(blocks, 3);
    ck_assert_uint_eq(blocks[0].left, 10);
    ck_assert_uint_eq(blocks[1].left, 25);
    ck_assert_uint_eq(blocks[2].left, 30);
}
END_TEST

START_TEST(test_tcp_sort_sack_blocks_wrap_order)
{
    struct tcp_sack_block blocks[2];

    blocks[0].left = 0x00000010U;
    blocks[0].right = 0x00000020U;
    blocks[1].left = 0xFFFFFFF0U;
    blocks[1].right = 0xFFFFFFF8U;

    tcp_sort_sack_blocks(blocks, 2);
    ck_assert_uint_eq(blocks[0].left, 0xFFFFFFF0U);
    ck_assert_uint_eq(blocks[1].left, 0x00000010U);
}
END_TEST

START_TEST(test_tcp_merge_sack_blocks_adjacent_and_disjoint)
{
    struct tcp_sack_block blocks[3];
    uint8_t merged;

    blocks[0].left = 30; blocks[0].right = 35;
    blocks[1].left = 20; blocks[1].right = 30;
    blocks[2].left = 40; blocks[2].right = 45;

    merged = tcp_merge_sack_blocks(blocks, 3);
    ck_assert_uint_eq(merged, 2);
    ck_assert_uint_eq(blocks[0].left, 20);
    ck_assert_uint_eq(blocks[0].right, 35);
    ck_assert_uint_eq(blocks[1].left, 40);
    ck_assert_uint_eq(blocks[1].right, 45);
}
END_TEST

START_TEST(test_tcp_merge_sack_blocks_wrap_order)
{
    struct tcp_sack_block blocks[2];
    uint8_t merged;

    blocks[0].left = 0x00000010U;
    blocks[0].right = 0x00000020U;
    blocks[1].left = 0xFFFFFFF0U;
    blocks[1].right = 0xFFFFFFF8U;

    merged = tcp_merge_sack_blocks(blocks, 2);
    ck_assert_uint_eq(merged, 2U);
    ck_assert_uint_eq(blocks[0].left, 0xFFFFFFF0U);
    ck_assert_uint_eq(blocks[1].left, 0x00000010U);
}
END_TEST

START_TEST(test_tcp_recv_tracks_holes_and_sack_blocks)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf_ooo[sizeof(struct wolfIP_tcp_seg) + 1];
    uint8_t seg_buf_in[sizeof(struct wolfIP_tcp_seg) + 1];
    struct wolfIP_tcp_seg *seg_ooo = (struct wolfIP_tcp_seg *)seg_buf_ooo;
    struct wolfIP_tcp_seg *seg_in = (struct wolfIP_tcp_seg *)seg_buf_in;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *ackseg;
    uint8_t out[2];

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg_ooo, 0, sizeof(seg_buf_ooo));
    seg_ooo->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg_ooo->hlen = TCP_HEADER_LEN << 2;
    seg_ooo->seq = ee32(101);
    seg_ooo->data[0] = 'b';
    tcp_recv(ts, seg_ooo);
    ck_assert_uint_eq(ts->sock.tcp.ack, 100);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 1);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].left, 101);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].right, 102);

    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ackseg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_int_ge(tcp_option_find(ackseg, TCP_OPTION_SACK), 0);

    (void)fifo_pop(&ts->sock.tcp.txbuf);

    memset(seg_in, 0, sizeof(seg_buf_in));
    seg_in->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg_in->hlen = TCP_HEADER_LEN << 2;
    seg_in->seq = ee32(100);
    seg_in->data[0] = 'a';
    tcp_recv(ts, seg_in);
    ck_assert_uint_eq(ts->sock.tcp.ack, 102);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 0);

    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)), 2);
    ck_assert_mem_eq(out, "ab", 2);
}
END_TEST

/* In-order 100 then 101 before a flush: the FIFO holds one ACK. */
START_TEST(test_tcp_recv_in_order_acks_coalesce)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + 1];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    uint32_t used;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg, 0, sizeof(seg_buf));
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(100);
    tcp_recv(ts, seg);
    used = fifo_len(&ts->sock.tcp.txbuf);
    ck_assert_uint_gt(used, 0);

    seg->seq = ee32(101);
    tcp_recv(ts, seg);
    ck_assert_uint_eq(ts->sock.tcp.ack, 102);
    ck_assert_uint_eq(fifo_len(&ts->sock.tcp.txbuf), used);
}
END_TEST

/* OOO 101, OOO 102, then 100 before a flush: each adds an ACK to the FIFO. */
START_TEST(test_tcp_recv_sack_acks_not_coalesced)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + 1];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    uint32_t used;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg, 0, sizeof(seg_buf));
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(101);
    tcp_recv(ts, seg);
    used = fifo_len(&ts->sock.tcp.txbuf);
    ck_assert_uint_gt(used, 0);

    seg->seq = ee32(102);
    tcp_recv(ts, seg);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 1);
    ck_assert_uint_gt(fifo_len(&ts->sock.tcp.txbuf), used);
    used = fifo_len(&ts->sock.tcp.txbuf);

    seg->seq = ee32(100);
    tcp_recv(ts, seg);
    ck_assert_uint_eq(ts->sock.tcp.ack, 103);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 0);
    ck_assert_uint_gt(fifo_len(&ts->sock.tcp.txbuf), used);
}
END_TEST

/* Two in-order MSS, then a read that opens the window: the queued ACK, already
 * at the two-advance cap, still takes the window update. */
START_TEST(test_tcp_window_update_ack_coalesces)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + TCP_MSS_MAX];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    struct wolfIP_tcp_seg *queued;
    uint8_t data[2 * TCP_MSS_MAX];
    uint16_t win;
    uint32_t used;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.peer_mss = TCP_DEFAULT_MSS;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg, 0, sizeof(seg_buf));
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + TCP_MSS_MAX);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(100);
    tcp_recv(ts, seg);
    used = fifo_len(&ts->sock.tcp.txbuf);
    seg->seq = ee32(100 + TCP_MSS_MAX);
    tcp_recv(ts, seg);
    ck_assert_uint_eq(fifo_len(&ts->sock.tcp.txbuf), used);
    queued = (struct wolfIP_tcp_seg *)(ts->txmem +
            fifo_peek(&ts->sock.tcp.txbuf)->pos + sizeof(struct pkt_desc));
    win = queued->win;

    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, data, sizeof(data)),
                     2 * TCP_MSS_MAX);
    tcp_send_ack(ts);
    ck_assert_uint_eq(fifo_len(&ts->sock.tcp.txbuf), used);
    ck_assert_uint_ne(queued->win, win);
}
END_TEST

/* Scale 4, ack 20 behind: window 100 -> 102, rcv_edge moves to the new edge;
 * same ack leaves the window alone; a sum past 0xFFFF clamps. */
START_TEST(test_tcp_win_at_ack_scaled_keeps_right_edge)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.ack = 1000;
    ts->sock.tcp.ws_enabled = 1;
    ts->sock.tcp.rcv_wscale = 4;
    ts->sock.tcp.rcv_edge_valid = 1;
    ts->sock.tcp.rcv_edge = 1000 + (100U << 4);

    ck_assert_uint_eq(tcp_win_at_ack(ts, 980, 100), 102);
    ck_assert_uint_eq(ts->sock.tcp.rcv_edge, 980 + (102U << 4));
    ck_assert_uint_eq(tcp_win_at_ack(ts, 1000, 100), 100);
    ck_assert_uint_eq(tcp_win_at_ack(ts, 980, 0xFFFF), 0xFFFF);
}
END_TEST

/* Two uncacheable OOO segments before a flush: each adds a duplicate ACK. */
START_TEST(test_tcp_recv_dup_acks_not_coalesced)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + TCP_MSS_MAX + 1];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    uint32_t used;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg, 0, sizeof(seg_buf));
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + TCP_MSS_MAX + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(2000);
    tcp_recv(ts, seg);
    used = fifo_len(&ts->sock.tcp.txbuf);
    ck_assert_uint_gt(used, 0);

    tcp_recv(ts, seg);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 0);
    ck_assert_uint_gt(fifo_len(&ts->sock.tcp.txbuf), used);
}
END_TEST

START_TEST(test_tcp_rebuild_rx_sack_right_edge_wraps)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[8] = {0};

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;

    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 0xFFFFFFFCU, 8), 0);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 1);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].left, 0xFFFFFFFCU);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].right, 4U);
}
END_TEST

/* F-5481: RFC 2018 sec.4 (2) - the first SACK block MUST describe the segment
 * that triggered the ACK. Store three disjoint islands so descending-sequence
 * order would put the most recently received (lowest) island last; the rebuild
 * must instead promote the triggering segment's block to rx_sack[0]. */
START_TEST(test_tcp_rebuild_rx_sack_triggering_block_first)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[16] = {0};

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;

    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 300, 10), 0);
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 400, 10), 0);
    /* This is the freshest segment and the lowest sequence: under a plain
     * descending sort it would be reported last and dropped first on
     * option-space truncation. */
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 200, 10), 0);

    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 3);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].left, 200);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].right, 210);
    /* Remaining islands keep descending order behind the required first block. */
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[1].left, 400);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[2].left, 300);

    /* Closing holes advances the cumulative ACK (the RFC exemption), so the
     * consume path reports remaining islands in plain descending order. */
    ts->sock.tcp.ack = 200;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 200);
    tcp_consume_ooo(ts);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 2);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].left, 400);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[1].left, 300);
}
END_TEST

/* A segment that cannot be cached (OOO table full) must not be SACKed: the
 * sender would mark it received and wait for an RTO to resend it. */
START_TEST(test_tcp_recv_ooo_table_full_does_not_sack_discarded_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_buf[sizeof(struct wolfIP_tcp_seg) + 1];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)seg_buf;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *ackseg;
    uint32_t seqs[5] = {110, 120, 130, 140, 150};
    uint32_t left, right;
    int off, i, nblk;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    for (i = 0; i < 5; i++) {
        memset(seg, 0, sizeof(seg_buf));
        seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
        seg->hlen = TCP_HEADER_LEN << 2;
        seg->seq = ee32(seqs[i]);
        seg->data[0] = 'x';
        tcp_recv(ts, seg);
        if (i < 4)
            (void)fifo_pop(&ts->sock.tcp.txbuf);
    }
    /* The fifth island did not fit the 4-slot OOO table. */
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ackseg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    off = tcp_option_find(ackseg, TCP_OPTION_SACK);
    ck_assert_int_ge(off, 0);
    nblk = (ackseg->data[off + 1] - 2) / 8;
    for (i = 0; i < nblk; i++) {
        memcpy(&left, ackseg->data + off + 2 + 8 * i, sizeof(left));
        memcpy(&right, ackseg->data + off + 6 + 8 * i, sizeof(right));
        ck_assert(!(ee32(left) <= 150 && ee32(right) > 150));
    }

    /* The discarded segment is not retained for later ACKs either. */
    for (i = 0; i < ts->sock.tcp.rx_sack_count; i++)
        ck_assert_uint_ne(ts->sock.tcp.rx_sack[i].left, 150);
}
END_TEST

START_TEST(test_tcp_consume_ooo_wrap_trim_and_promote)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t out[8];
    uint8_t payload[8] = { 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 2;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 2);

    ts->sock.tcp.ooo[0].used = 1;
    ts->sock.tcp.ooo[0].seq = 0xFFFFFFFCU;
    ts->sock.tcp.ooo[0].len = 8;
    memcpy(ts->sock.tcp.ooo[0].data, payload, sizeof(payload));

    tcp_consume_ooo(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack, 4U);
    ck_assert_int_eq(ts->sock.tcp.ooo[0].used, 0);
    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)), 2);
    ck_assert_mem_eq(out, payload + 6, 2);
}
END_TEST

START_TEST(test_tcp_consume_ooo_wrap_drop_fully_acked)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[8] = {0};

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 4;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 4);

    ts->sock.tcp.ooo[0].used = 1;
    ts->sock.tcp.ooo[0].seq = 0xFFFFFFFCU;
    ts->sock.tcp.ooo[0].len = 8;
    memcpy(ts->sock.tcp.ooo[0].data, payload, sizeof(payload));

    tcp_consume_ooo(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack, 4U);
    ck_assert_int_eq(ts->sock.tcp.ooo[0].used, 0);
    ck_assert_int_eq(ts->sock.tcp.ooo[0].len, 0);
}
END_TEST

/* F-4949: overlapping out-of-order segments with distinct (seq,len) must not
 * each consume a slot, or an attacker (or a peer re-segmenting retransmissions)
 * could exhaust the OOO cache and get all later legitimate OOO data dropped. */
START_TEST(test_tcp_store_ooo_overlap_does_not_exhaust_cache)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[100] = {0};
    int i, used;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 1000;

    /* Four overlapping segments covering essentially the same bytes. */
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 1100, 100), 0);
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 1101, 100), 0);
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 1200, 100), 0);
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 1201, 100), 0);

    used = 0;
    for (i = 0; i < TCP_OOO_MAX_SEGS; i++)
        if (ts->sock.tcp.ooo[i].used)
            used++;
    /* The overlapping cluster must leave free slots for real OOO data. */
    ck_assert_int_lt(used, TCP_OOO_MAX_SEGS);

    /* Legitimate non-overlapping OOO segments are still accepted (not dropped
     * by a cache exhausted with overlapping junk). */
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 2000, 100), 0);
    ck_assert_int_eq(tcp_store_ooo_segment(ts, payload, 2200, 100), 0);
}
END_TEST

START_TEST(test_tcp_ack_sack_early_retransmit_before_three_dupack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf1;
    struct tcp_seg_buf segbuf2;
    struct wolfIP_tcp_seg *seg1;
    struct wolfIP_tcp_seg *seg2;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg) + 12];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc;
    uint32_t left, right;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.seq = 102;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf1, 0, sizeof(segbuf1));
    seg1 = &segbuf1.seg;
    seg1->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg1->hlen = TCP_HEADER_LEN << 2;
    seg1->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf1, sizeof(segbuf1)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&segbuf2, 0, sizeof(segbuf2));
    seg2 = &segbuf2.seg;
    seg2->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg2->hlen = TCP_HEADER_LEN << 2;
    seg2->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf2, sizeof(segbuf2)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(100);
    ackseg->hlen = (TCP_HEADER_LEN + 12) << 2;
    ackseg->flags = TCP_FLAG_ACK;
    ackseg->data[0] = TCP_OPTION_NOP;
    ackseg->data[1] = TCP_OPTION_NOP;
    ackseg->data[2] = TCP_OPTION_SACK;
    ackseg->data[3] = 10;
    left = ee32(101);
    right = ee32(102);
    memcpy(&ackseg->data[4], &left, sizeof(left));
    memcpy(&ackseg->data[8], &right, sizeof(right));

    tcp_ack(ts, ackseg);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_uint_eq(ts->sock.tcp.dup_acks, 1);

    tcp_ack(ts, ackseg);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_uint_eq(ts->sock.tcp.dup_acks, 2);
}
END_TEST

/* A zero-length (pure-ACK) descriptor parked between two data descriptors
 * must not strand the second: an ACK covering both marks both data
 * descriptors ACKED, and the cleanup must reclaim all three, not stop at
 * the parked zero-length one (which would block the marking scan, which
 * only walks SENT descriptors, for every later segment). */
START_TEST(test_tcp_ack_reclaims_data_acked_behind_pure_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf1;
    struct tcp_seg_buf segbuf2;
    struct tcp_seg_buf segbuf3;
    struct wolfIP_tcp_seg *seg1;
    struct wolfIP_tcp_seg *seg2;
    struct wolfIP_tcp_seg *seg3;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg)];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 102;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* data1: 1 byte at seq 100. */
    memset(&segbuf1, 0, sizeof(segbuf1));
    seg1 = &segbuf1.seg;
    seg1->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg1->hlen = TCP_HEADER_LEN << 2;
    seg1->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf1,
            sizeof(segbuf1)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    /* pure ACK: zero length at seq 101. */
    memset(&segbuf2, 0, sizeof(segbuf2));
    seg2 = &segbuf2.seg;
    seg2->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg2->hlen = TCP_HEADER_LEN << 2;
    seg2->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf2,
            sizeof(segbuf2)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    /* data2: 1 byte at seq 101. */
    memset(&segbuf3, 0, sizeof(segbuf3));
    seg3 = &segbuf3.seg;
    seg3->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg3->hlen = TCP_HEADER_LEN << 2;
    seg3->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf3,
            sizeof(segbuf3)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    /* One ACK covering everything: ack = 102. */
    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(102);
    ackseg->hlen = TCP_HEADER_LEN << 2;
    ackseg->flags = TCP_FLAG_ACK;

    tcp_ack(ts, ackseg);

    /* All three descriptors reclaimed: the ACKED data2 behind the parked
     * pure ACK included. */
    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 102);
}
END_TEST

/* F-13765: a forward ACK that fully acknowledges a segment whose
 * PKT_FLAG_SENT was cleared by the retransmit marker advances
 * snd_una, but the marking loop counts zero descriptors, so the
 * ack_count gate sends it into the duplicate-ACK arm. RFC 5681 s2:
 * a duplicate ACK must not advance SND.UNA, so dup_acks must stay 0. */
START_TEST(test_tcp_ack_forward_ack_after_retransmit_not_duplicate)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf1;
    struct tcp_seg_buf segbuf2;
    struct wolfIP_tcp_seg *seg1;
    struct wolfIP_tcp_seg *seg2;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg)];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 102;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf1, 0, sizeof(segbuf1));
    seg1 = &segbuf1.seg;
    seg1->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg1->hlen = TCP_HEADER_LEN << 2;
    seg1->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf1, sizeof(segbuf1)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&segbuf2, 0, sizeof(segbuf2));
    seg2 = &segbuf2.seg;
    seg2->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg2->hlen = TCP_HEADER_LEN << 2;
    seg2->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf2, sizeof(segbuf2)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    /* Drive the head segment into the retransmit state the marker
     * leaves it in: PKT_FLAG_SENT cleared, PKT_FLAG_RETRANS set. */
    ck_assert_int_eq(tcp_mark_unsacked_for_retransmit(ts, 100), 1);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);

    /* Pure ACK (no data, unchanged window) that fully acknowledges
     * the retransmitted head segment: snd_una moves 100 -> 101. */
    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(101);
    ackseg->hlen = TCP_HEADER_LEN << 2;
    ackseg->flags = TCP_FLAG_ACK;

    tcp_ack(ts, ackseg);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 101);
    /* The ACK advanced snd_una, so it is not a duplicate. */
    ck_assert_uint_eq(ts->sock.tcp.dup_acks, 0);
}
END_TEST

START_TEST(test_tcp_input_listen_syn_without_sack_disables_sack)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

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

    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ts->sock.tcp.sack_permitted = 1;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A0000A1U, 0x0A000001U, 40000, 1234, 1, 0, TCP_FLAG_SYN);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);
    ck_assert_uint_eq(ts->sock.tcp.sack_permitted, 0);
}
END_TEST

START_TEST(test_tcp_input_listen_syn_arms_control_rto)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    s.last_tick = 777;

    listen_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(listen_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_sd, 1), 0);

    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A0000A1U, 0x0A000001U, 40000, 1234, 1, 0, TCP_FLAG_SYN);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 1);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);
}
END_TEST

/* Regression: when a SYN arrives at a LISTEN socket, the SYN-ACK must be
 * sent immediately as part of the LISTEN->SYN_RCVD transition, not deferred
 * until accept() or the ctrl_rto timer fires (up to 1 second later). */
START_TEST(test_tcp_input_listen_syn_sends_synack_immediately)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;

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

    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];

    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A0000A1U, 0x0A000001U,
                       40000, 1234, 1, 0, TCP_FLAG_SYN);

    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);

    /* A SYN-ACK must have been queued in the TX FIFO immediately */
    ck_assert(!fifo_is_empty(&ts->sock.tcp.txbuf));
    {
        struct pkt_desc *desc = fifo_peek(&ts->sock.tcp.txbuf);
        struct wolfIP_tcp_seg *seg;
        ck_assert_ptr_nonnull(desc);
        seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
        ck_assert_uint_eq(seg->flags, (TCP_FLAG_SYN | TCP_FLAG_ACK));
    }
}
END_TEST

START_TEST(test_tcp_input_syn_sent_synack_without_sack_disables_sack)
{
    struct wolfIP s;
    struct tsocket *ts;
    int tcp_sd;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
    wolfIP_filter_set_tcp_mask(0);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.sack_offer = 1;
    ts->sock.tcp.sack_permitted = 1;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A000002U, 0x0A000001U, 4321, 1234, 10, 101, (TCP_FLAG_SYN | TCP_FLAG_ACK));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(ts->sock.tcp.sack_permitted, 0);
}
END_TEST

START_TEST(test_tcp_recv_partial_hole_fill_consumes_stored_ooo)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t seg_ooo_buf[sizeof(struct wolfIP_tcp_seg) + 10];
    uint8_t seg_in_buf[sizeof(struct wolfIP_tcp_seg) + 5];
    struct wolfIP_tcp_seg *seg_ooo = (struct wolfIP_tcp_seg *)seg_ooo_buf;
    struct wolfIP_tcp_seg *seg_in = (struct wolfIP_tcp_seg *)seg_in_buf;
    uint8_t out[16];

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.ack = 100;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 100);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(seg_ooo, 0, sizeof(seg_ooo_buf));
    seg_ooo->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 10);
    seg_ooo->hlen = TCP_HEADER_LEN << 2;
    seg_ooo->seq = ee32(105);
    memcpy(seg_ooo->data, "FGHIJKLMNO", 10);
    tcp_recv(ts, seg_ooo);
    ck_assert_uint_eq(ts->sock.tcp.ack, 100);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 1);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].left, 105);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack[0].right, 115);

    memset(seg_in, 0, sizeof(seg_in_buf));
    seg_in->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 5);
    seg_in->hlen = TCP_HEADER_LEN << 2;
    seg_in->seq = ee32(100);
    memcpy(seg_in->data, "ABCDE", 5);
    tcp_recv(ts, seg_in);
    ck_assert_uint_eq(ts->sock.tcp.ack, 115);
    ck_assert_uint_eq(ts->sock.tcp.rx_sack_count, 0);

    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)), 15);
    ck_assert_mem_eq(out, "ABCDEFGHIJKLMNO", 15);
}
END_TEST

START_TEST(test_tcp_ack_ignores_sack_when_not_negotiated)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf1;
    struct tcp_seg_buf segbuf2;
    struct wolfIP_tcp_seg *seg1;
    struct wolfIP_tcp_seg *seg2;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg) + 12];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc;
    uint32_t left, right;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 0;
    ts->sock.tcp.seq = 102;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf1, 0, sizeof(segbuf1));
    seg1 = &segbuf1.seg;
    seg1->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg1->hlen = TCP_HEADER_LEN << 2;
    seg1->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf1, sizeof(segbuf1)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&segbuf2, 0, sizeof(segbuf2));
    seg2 = &segbuf2.seg;
    seg2->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg2->hlen = TCP_HEADER_LEN << 2;
    seg2->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf2, sizeof(segbuf2)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(100);
    ackseg->hlen = (TCP_HEADER_LEN + 12) << 2;
    ackseg->flags = TCP_FLAG_ACK;
    ackseg->data[0] = TCP_OPTION_NOP;
    ackseg->data[1] = TCP_OPTION_NOP;
    ackseg->data[2] = TCP_OPTION_SACK;
    ackseg->data[3] = 10;
    left = ee32(101);
    right = ee32(102);
    memcpy(&ackseg->data[4], &left, sizeof(left));
    memcpy(&ackseg->data[8], &right, sizeof(right));

    tcp_ack(ts, ackseg);
    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_uint_eq(ts->sock.tcp.dup_acks, 1);
}
END_TEST

START_TEST(test_tcp_ack_malformed_sack_does_not_early_retransmit)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf;
    struct wolfIP_tcp_seg *seg;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg) + 12];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf, 0, sizeof(segbuf));
    seg = &segbuf.seg;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf, sizeof(segbuf)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(100);
    ackseg->hlen = (TCP_HEADER_LEN + 12) << 2;
    ackseg->flags = TCP_FLAG_ACK;
    ackseg->data[0] = TCP_OPTION_NOP;
    ackseg->data[1] = TCP_OPTION_NOP;
    ackseg->data[2] = TCP_OPTION_SACK;
    ackseg->data[3] = 11; /* malformed length */
    ackseg->data[4] = 0;

    tcp_ack(ts, ackseg);
    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_uint_eq(ts->sock.tcp.dup_acks, 1);
}
END_TEST

START_TEST(test_tcp_ack_early_retransmit_once_per_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf1;
    struct tcp_seg_buf segbuf2;
    struct wolfIP_tcp_seg *seg1;
    struct wolfIP_tcp_seg *seg2;
    uint8_t ackbuf[sizeof(struct wolfIP_tcp_seg) + 12];
    struct wolfIP_tcp_seg *ackseg = (struct wolfIP_tcp_seg *)ackbuf;
    struct pkt_desc *desc1, *desc2;
    uint32_t left, right;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.seq = 102;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 2;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf1, 0, sizeof(segbuf1));
    seg1 = &segbuf1.seg;
    seg1->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg1->hlen = TCP_HEADER_LEN << 2;
    seg1->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf1, sizeof(segbuf1)), 0);
    desc1 = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc1);
    desc1->flags |= PKT_FLAG_SENT;

    memset(&segbuf2, 0, sizeof(segbuf2));
    seg2 = &segbuf2.seg;
    seg2->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg2->hlen = TCP_HEADER_LEN << 2;
    seg2->seq = ee32(101);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf2, sizeof(segbuf2)), 0);
    desc2 = fifo_next(&ts->sock.tcp.txbuf, desc1);
    ck_assert_ptr_nonnull(desc2);
    desc2->flags |= PKT_FLAG_SENT;

    memset(ackbuf, 0, sizeof(ackbuf));
    ackseg->ack = ee32(100);
    ackseg->hlen = (TCP_HEADER_LEN + 12) << 2;
    ackseg->flags = TCP_FLAG_ACK;
    ackseg->data[0] = TCP_OPTION_NOP;
    ackseg->data[1] = TCP_OPTION_NOP;
    ackseg->data[2] = TCP_OPTION_SACK;
    ackseg->data[3] = 10;
    left = ee32(101);
    right = ee32(102);
    memcpy(&ackseg->data[4], &left, sizeof(left));
    memcpy(&ackseg->data[8], &right, sizeof(right));

    tcp_ack(ts, ackseg);
    ck_assert_int_ne(desc1->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc2->flags & PKT_FLAG_SENT, 0);

    tcp_ack(ts, ackseg);
    ck_assert_int_eq(desc1->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc2->flags & PKT_FLAG_SENT, 0);

    desc1->flags |= PKT_FLAG_SENT; /* emulate transmit loop sending it again */
    tcp_ack(ts, ackseg);
    ck_assert_int_eq(desc1->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc2->flags & PKT_FLAG_SENT, 0);
}
END_TEST

START_TEST(test_tcp_ack_no_sack_requires_three_dupacks)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf;
    struct wolfIP_tcp_seg *seg;
    struct wolfIP_tcp_seg ackseg;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 0;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf, 0, sizeof(segbuf));
    seg = &segbuf.seg;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf, sizeof(segbuf)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ack = ee32(100);
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;

    tcp_ack(ts, &ackseg);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    tcp_ack(ts, &ackseg);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    tcp_ack(ts, &ackseg);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
}
END_TEST

START_TEST(test_tcp_ack_no_sack_three_dupacks_with_zero_rwnd_triggers_retransmit)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf;
    struct wolfIP_tcp_seg *seg;
    struct wolfIP_tcp_seg ackseg;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.sack_permitted = 0;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&segbuf, 0, sizeof(segbuf));
    seg = &segbuf.seg;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 1);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->seq = ee32(100);
    ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, &segbuf, sizeof(segbuf)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ack = ee32(100);
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;

    tcp_ack(ts, &ackseg);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    tcp_ack(ts, &ackseg);
    ck_assert_int_ne(desc->flags & PKT_FLAG_SENT, 0);
    tcp_ack(ts, &ackseg);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
}
END_TEST
