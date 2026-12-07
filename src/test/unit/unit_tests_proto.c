/* unit_tests_proto.c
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

START_TEST(test_tcp_input_fin_wait_1_fin_with_payload_returns)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {1,2,3,4};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.ack = 104;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.ttl = 64;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = (TCP_FLAG_FIN | TCP_FLAG_ACK);
    seg->seq = ee32(100);
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSING);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_1_fin_out_of_order_no_transition)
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
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.ack = ack;
    ts->src_port = 1234;
    ts->dst_port = 4321;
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

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, 0);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_1_fin_payload_out_of_order_no_transition)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint32_t ack = 100;
    uint32_t seq = 200;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.ack = ack;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.ttl = 64;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = (TCP_FLAG_FIN | TCP_FLAG_ACK);
    seg->seq = ee32(seq);
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, 0);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0U);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_1_fin_payload_ack_mismatch_no_transition)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint32_t ack = 100;
    uint32_t seq = 100;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.ack = ack;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = (TCP_FLAG_FIN | TCP_FLAG_ACK);
    seg->seq = ee32(seq);
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, 0);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0U);
}
END_TEST

START_TEST(test_tcp_input_header_len_below_min_dropped)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint32_t ack = 100;
    uint32_t seq = 100;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = ack;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->seq = ee32(seq);
    seg->ack = ee32(ack);
    seg->flags = TCP_FLAG_ACK;
    seg->hlen = 0; /* invalid: data offset below minimum */
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));

    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0U);
}
END_TEST

/* Data offset (60 bytes) larger than the IP payload (20 bytes): the segment is
 * malformed and must be dropped before ACK/SACK processing, which would
 * otherwise parse option bytes lying beyond the received frame. */
START_TEST(test_tcp_input_data_offset_exceeds_ip_len_dropped)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 40];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint32_t left = ee32(102);
    uint32_t right = ee32(104);
    uint32_t seq = 100;
    uint32_t ack = 100;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = seq;
    ts->sock.tcp.snd_una = ack;
    ts->sock.tcp.seq = ack + 10;
    ts->sock.tcp.bytes_in_flight = 10;
    ts->sock.tcp.sack_permitted = 1;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 1000;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->seq = ee32(seq);
    seg->ack = ee32(ack);
    seg->flags = TCP_FLAG_ACK;
    seg->hlen = 0xF0; /* 60-byte header, but ip.len covers only 20 bytes */
    seg->win = ee16(5);
    /* Well-formed SACK option lying past the received frame. */
    seg->data[0] = TCP_OPTION_NOP;
    seg->data[1] = TCP_OPTION_NOP;
    seg->data[2] = TCP_OPTION_SACK;
    seg->data[3] = 10;
    memcpy(&seg->data[4], &left, sizeof(left));
    memcpy(&seg->data[8], &right, sizeof(right));
    fix_tcp_checksums(seg);

    last_frame_sent_size = 0;
    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_uint_eq(last_frame_sent_size, 0);
    ck_assert_uint_eq(ts->sock.tcp.peer_rwnd, 1000U);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, ack);
    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
}
END_TEST

START_TEST(test_tcp_input_listen_data_offset_exceeds_ip_len_dropped)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 40];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LISTEN;
    ts->src_port = 1234;
    ts->local_ip = 0x0A000001U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg->ip.src = ee32(0x0A000002U);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(4321);
    seg->seq = ee32(100);
    seg->flags = TCP_FLAG_SYN;
    seg->hlen = 0xF0;
    seg->data[0] = TCP_OPTION_MSS;
    seg->data[1] = TCP_OPTION_MSS_LEN;
    seg->data[2] = 0x02;
    seg->data[3] = 0x00;
    fix_tcp_checksums(seg);

    last_frame_sent_size = 0;
    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_int_eq(ts->sock.tcp.state, TCP_LISTEN);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_2_fin_with_payload_queues)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {9, 8, 7, 6};
    uint8_t out[4] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = tcp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.snd_una = 100;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.ttl = 64;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->seq = ee32(100);
    seg->ack = ee32(100);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = TCP_FLAG_FIN | TCP_FLAG_ACK;
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));
    ck_assert_int_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)), (int)sizeof(payload));
    ck_assert_mem_eq(out, payload, sizeof(payload));
    ck_assert_uint_eq(ts->sock.tcp.ack, 105);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, CB_EVENT_CLOSED);
}
END_TEST

START_TEST(test_tcp_input_fin_wait_2_fin_payload_ack_mismatch_no_transition)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {9, 8, 7, 6};
    uint32_t ack = 100;
    uint32_t seq = 101;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = tcp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.ack = ack;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->seq = ee32(seq);
    seg->ack = ee32(ack);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = TCP_FLAG_FIN;
    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + sizeof(payload)));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);
    ck_assert_uint_eq(ts->sock.tcp.ack, ack);
    ck_assert_uint_eq(ts->events & CB_EVENT_CLOSED, 0);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0U);
}
END_TEST

START_TEST(test_tcp_input_time_wait_retransmitted_fin_acks)
{
    /* RFC 9293 §3.10.7.4 step 9: a TCP in TIME-WAIT must ACK retransmitted
     * FINs from the peer (and restart the 2 MSL timer) so the peer can complete
     * its close. wolfIP's tcp_input dispatch chain has no TIME_WAIT branch, so
     * a matched-but-unhandled retransmitted FIN is silently dropped; leaving
     * the peer to retransmit until its own retry limit and abort. This test
     * pins the contract: a retransmitted FIN arriving in TIME_WAIT produces an
     * outgoing ACK acknowledging the FIN. */
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg fin_retx;
    struct wolfIP_tcp_seg *queued;
    struct pkt_desc *desc;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_TIME_WAIT;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    /* Peer FIN had seq=100; we already advanced rcv_nxt past it. */
    ts->sock.tcp.ack = 101;
    ts->sock.tcp.seq = 200;
    ts->sock.tcp.snd_una = 200;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    memset(&fin_retx, 0, sizeof(fin_retx));
    fin_retx.ip.ver_ihl = 0x45;
    fin_retx.ip.ttl = 64;
    fin_retx.ip.proto = WI_IPPROTO_TCP;
    fin_retx.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    fin_retx.ip.src = ee32(remote_ip);
    fin_retx.ip.dst = ee32(local_ip);
    fin_retx.dst_port = ee16(ts->src_port);
    fin_retx.src_port = ee16(ts->dst_port);
    fin_retx.seq = ee32(100);
    fin_retx.ack = ee32(ts->sock.tcp.seq);
    fin_retx.hlen = TCP_HEADER_LEN << 2;
    fin_retx.flags = TCP_FLAG_FIN | TCP_FLAG_ACK;
    fin_retx.win = ee16(65535);
    fix_tcp_checksums(&fin_retx);

    tcp_input(&s, TEST_PRIMARY_IF, &fin_retx,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    /* Socket must remain in TIME_WAIT; only the close timer should govern
     * its exit, never an unhandled retransmit. */
    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);

    /* An ACK must have been queued for transmission. tcp_send_ack pushes
     * onto the socket's TX FIFO; the main loop drains it later, so we
     * inspect the FIFO directly here. */
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    queued = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    ck_assert_uint_eq(queued->flags & TCP_FLAG_ACK, TCP_FLAG_ACK);
    ck_assert_uint_eq(queued->flags & TCP_FLAG_RST, 0U);
    ck_assert_uint_eq(ee32(queued->ack), ts->sock.tcp.ack);
}
END_TEST

START_TEST(test_socket_from_fd_invalid)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_ptr_eq(wolfIP_socket_from_fd(NULL, 1), NULL);
    ck_assert_ptr_eq(wolfIP_socket_from_fd(&s, -1), NULL);
    ck_assert_ptr_eq(wolfIP_socket_from_fd(&s, MARK_TCP_SOCKET | MAX_TCPSOCKETS), NULL);
    ck_assert_ptr_eq(wolfIP_socket_from_fd(&s, MARK_UDP_SOCKET | MAX_UDPSOCKETS), NULL);
    ck_assert_ptr_eq(wolfIP_socket_from_fd(&s, MARK_ICMP_SOCKET | MAX_ICMPSOCKETS), NULL);
}
END_TEST

START_TEST(test_socket_from_fd_valid)
{
    struct wolfIP s;
    int tcp_sd;
    int udp_sd;
    int icmp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(tcp_sd, 0);
    ck_assert_int_gt(udp_sd, 0);
    ck_assert_int_gt(icmp_sd, 0);

    ts = wolfIP_socket_from_fd(&s, tcp_sd);
    ck_assert_ptr_eq(ts, &s.tcpsockets[SOCKET_UNMARK(tcp_sd)]);
    ts = wolfIP_socket_from_fd(&s, udp_sd);
    ck_assert_ptr_eq(ts, &s.udpsockets[SOCKET_UNMARK(udp_sd)]);
    ts = wolfIP_socket_from_fd(&s, icmp_sd);
    ck_assert_ptr_eq(ts, &s.icmpsockets[SOCKET_UNMARK(icmp_sd)]);
}
END_TEST

START_TEST(test_tcp_input_syn_rcvd_ack_wrong_flags)
{
    struct wolfIP s;
    int listen_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_tcp_seg ackseg;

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
    ts = &s.tcpsockets[SOCKET_UNMARK(listen_sd)];
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ip.ver_ihl = 0x45;
    ackseg.ip.ttl = 64;
    ackseg.ip.proto = WI_IPPROTO_TCP;
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    ackseg.ip.src = ee32(ts->remote_ip);
    ackseg.ip.dst = ee32(ts->local_ip);
    ackseg.dst_port = ee16(ts->src_port);
    ackseg.src_port = ee16(ts->dst_port);
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = (TCP_FLAG_ACK | TCP_FLAG_PSH);
    fix_tcp_checksums(&ackseg);
    tcp_input(&s, TEST_PRIMARY_IF, &ackseg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);
}
END_TEST

START_TEST(test_tcp_input_established_ack_only_returns)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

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
    seg.flags = TCP_FLAG_ACK;
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg, (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
}
END_TEST

START_TEST(test_tcp_input_close_wait_processes_ack)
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

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSE_WAIT;
    ts->src_port = 1234;
    ts->dst_port = 4321;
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
    ackseg.ip.ttl = 64;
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

    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSE_WAIT);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 101U);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0U);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
}
END_TEST

START_TEST(test_tcp_input_closing_processes_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct tcp_seg_buf segbuf;
    struct wolfIP_tcp_seg *queued;
    struct wolfIP_tcp_seg ackseg;
    struct pkt_desc *desc;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->sock.tcp.last = 100;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 101;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.ctrl_rto_active = 1;
    ts->sock.tcp.ctrl_rto_retries = 2;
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

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 200;
    tmr.arg = ts;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.ip.ver_ihl = 0x45;
    ackseg.ip.ttl = 64;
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

    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, 101U);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0U);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
    ck_assert_uint_eq(ts->sock.tcp.time_wait_timeout_active, 1U);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_active, 0U);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0U);
}
END_TEST

START_TEST(test_tcp_sock_close_state_transitions)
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
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);

    ts->sock.tcp.state = TCP_CLOSE_WAIT;
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_LAST_ACK);

    ts->sock.tcp.state = TCP_FIN_WAIT_2;
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_FIN_WAIT_2);

    ts->sock.tcp.state = TCP_CLOSING;
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSING);

    ts->sock.tcp.state = TCP_LISTEN;
    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_int_eq(ts->proto, 0);
}
END_TEST
START_TEST(test_fifo_push_wrap) {
    struct fifo f;
    uint8_t buffer[100];
    uint8_t data[] = {1, 2, 3, 4};
    int ret;
    struct pkt_desc *desc;
    fifo_init(&f, buffer, sizeof(buffer));
    fifo_push(&f, data, sizeof(data)); // Add data to FIFO

    // Pop the data to make space
    desc = fifo_pop(&f);
    ck_assert_ptr_nonnull(desc);

    // Push data to wrap around the buffer
    ret = fifo_push(&f, data, sizeof(data));
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(desc->len, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data));
}
END_TEST

START_TEST(test_fifo_push_wrap_multiple) {
    struct fifo f;
    uint8_t data[] = {1, 2, 3, 4};
    uint8_t data2[] = {5, 6, 7, 8, 9};
    int ret;
    struct pkt_desc *desc;
    fifo_init(&f, mem, memsz);
    fifo_push(&f, data, sizeof(data)); // Add data to FIFO

    // Pop the data to make space
    desc = fifo_pop(&f);
    ck_assert_ptr_nonnull(desc);

    // Push data to wrap around the buffer
    ret = fifo_push(&f, data, sizeof(data));
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(desc->len, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)f.data + desc->pos + sizeof(struct pkt_desc), data, sizeof(data));

    // Push more data to wrap around the buffer
    ret = fifo_push(&f, data2, sizeof(data2));
    ck_assert_int_eq(ret, 0);
    ck_assert_int_eq(fifo_len(&f), sizeof(data2) + sizeof(data) + 2 * sizeof(struct pkt_desc));
}
END_TEST

START_TEST(test_fifo_push_wrap_tail_equals_needed)
{
    struct fifo f;
    uint8_t buffer[64];
    uint8_t payload[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};
    uint32_t needed = (uint32_t)(sizeof(struct pkt_desc) + sizeof(payload));
    struct pkt_desc *desc;

    fifo_init(&f, buffer, sizeof(buffer));
    f.head = 60;
    f.tail = needed;
    f.h_wrap = 0;

    ck_assert_int_eq(fifo_push(&f, payload, sizeof(payload)), 0);
    ck_assert_uint_eq(f.h_wrap, 60U);
    ck_assert_uint_eq(f.head, needed);

    desc = (struct pkt_desc *)buffer;
    ck_assert_uint_eq(desc->pos, 0U);
    ck_assert_uint_eq(desc->len, sizeof(payload));
}
END_TEST

START_TEST(test_fifo_can_push_len_wrap_tail_equals_needed)
{
    struct fifo f;
    uint8_t buffer[64];
    uint32_t len = 8U;
    uint32_t needed = (uint32_t)(sizeof(struct pkt_desc) + len);

    fifo_init(&f, buffer, sizeof(buffer));
    f.head = 60;
    f.tail = needed;
    f.h_wrap = 0;

    ck_assert_int_eq(fifo_can_push_len(&f, len), 1);
}
END_TEST

START_TEST(test_fifo_space_wrap_sets_hwrap)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 64;
    uint8_t *buf = malloc(total);
    uint32_t space;
    uint32_t expected;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    f.head = (uint32_t)(total - 8);
    f.tail = (uint32_t)(sizeof(struct pkt_desc) + LINK_MTU + 8);
    f.h_wrap = 0;

    space = fifo_space(&f);
    expected = (uint32_t)total - (f.head - f.tail);
    ck_assert_uint_eq(f.h_wrap, 0);
    ck_assert_uint_eq(space, expected);

    free(buf);
}
END_TEST

START_TEST(test_fifo_space_wrap_returns_zero)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 32;
    uint8_t *buf = malloc(total);
    uint32_t space;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    f.head = (uint32_t)(total - 8);
    f.tail = 8;
    f.h_wrap = 0;

    space = fifo_space(&f);
    ck_assert_uint_eq(space, (uint32_t)total - (f.head - f.tail));
    ck_assert_uint_eq(f.h_wrap, 0);

    free(buf);
}
END_TEST

START_TEST(test_fifo_peek_wrap_to_start)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 8;
    uint8_t *buf = malloc(total);
    struct pkt_desc *desc;
    struct pkt_desc *peeked;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    f.head = 8;
    f.tail = 4;
    f.h_wrap = 8;

    desc = (struct pkt_desc *)buf;
    memset(desc, 0, sizeof(*desc));
    desc->len = 1;
    desc->pos = 0;

    /* When tail crosses h_wrap, peek should wrap to the start and return
     * the first descriptor at offset 0. */
    peeked = fifo_peek(&f);
    ck_assert_ptr_eq(peeked, desc);

    free(buf);
}
END_TEST

START_TEST(test_fifo_len_with_hwrap)
{
    struct fifo f;
    uint8_t buf[256];

    fifo_init(&f, buf, sizeof(buf));
    f.head = 64;
    f.tail = 128;
    f.h_wrap = 200;

    ck_assert_uint_eq(fifo_len(&f), f.h_wrap - f.tail + f.head);
}
END_TEST

START_TEST(test_fifo_peek_aligns_tail)
{
    struct fifo f;
    uint8_t buf[64];
    struct pkt_desc *desc;
    struct pkt_desc *peeked;

    fifo_init(&f, buf, sizeof(buf));
    f.tail = 2;
    f.head = 16;
    desc = (struct pkt_desc *)(buf + 4);
    memset(desc, 0, sizeof(*desc));
    desc->len = 1;
    desc->pos = 4;

    /* Peek aligns tail to 4-byte boundary before reading the descriptor. */
    peeked = fifo_peek(&f);
    ck_assert_ptr_eq(peeked, desc);
    ck_assert_uint_eq(f.tail, 4);
}
END_TEST

START_TEST(test_fifo_next_wraps_to_start)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 8;
    uint8_t *buf = malloc(total);
    struct pkt_desc *desc;
    struct pkt_desc *next;
    uint32_t h_wrap = 64;
    uint32_t len;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    desc = (struct pkt_desc *)buf;
    memset(desc, 0, sizeof(*desc));
    desc->pos = 0;
    len = h_wrap - desc->pos;
    desc->len = len - sizeof(struct pkt_desc);
    f.head = 128;
    f.h_wrap = h_wrap;

    next = fifo_next(&f, desc);
    ck_assert_ptr_eq(next, (struct pkt_desc *)buf);

    free(buf);
}
END_TEST

START_TEST(test_fifo_space_head_lt_tail)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 128;
    uint8_t *buf = malloc(total);
    uint32_t space;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    f.head = 50;
    f.tail = 200;
    f.h_wrap = 0;

    space = fifo_space(&f);
    ck_assert_uint_eq(space, f.tail - f.head);

    free(buf);
}
END_TEST

START_TEST(test_fifo_space_with_hwrap)
{
    struct fifo f;
    uint8_t buf[512];
    uint32_t space;

    fifo_init(&f, buf, sizeof(buf));
    f.head = 50;
    f.tail = 200;
    f.h_wrap = 300;

    space = fifo_space(&f);
    ck_assert_uint_eq(space, f.tail - f.head);
}
END_TEST

START_TEST(test_fifo_space_hwrap_head_hits_wrap)
{
    struct fifo f;
    uint8_t buf[512];
    uint32_t space;

    fifo_init(&f, buf, sizeof(buf));
    f.head = 300;
    f.tail = 200;
    f.h_wrap = 300;

    space = fifo_space(&f);
    ck_assert_uint_eq(space, 0);
}
END_TEST

START_TEST(test_fifo_space_hwrap_head_ge_tail_returns_zero)
{
    struct fifo f;
    uint8_t buf[512];
    uint32_t space;

    fifo_init(&f, buf, sizeof(buf));
    f.head = 220;
    f.tail = 200;
    f.h_wrap = 300;

    space = fifo_space(&f);
    ck_assert_uint_eq(space, 0);
}
END_TEST

START_TEST(test_fifo_push_no_contiguous_space_even_with_space)
{
    struct fifo f;
    uint8_t buf[4096];
    uint8_t payload[1592];
    int ret;

    fifo_init(&f, buf, sizeof(buf));
    f.head = 2506;
    f.tail = 1500;
    f.h_wrap = 0;

    memset(payload, 0xCD, sizeof(payload));
    ret = fifo_push(&f, payload, sizeof(payload));
    ck_assert_int_eq(ret, -1);
    ck_assert_uint_eq(f.h_wrap, 0);
}
END_TEST

START_TEST(test_fifo_next_hits_hwrap)
{
    struct fifo f;
    uint8_t buf[256];
    struct pkt_desc *desc;
    struct pkt_desc *next;
    uint32_t pos = 20;
    uint32_t h_wrap = 64;
    uint32_t len;

    fifo_init(&f, buf, sizeof(buf));
    f.head = 120;
    f.h_wrap = h_wrap;

    desc = (struct pkt_desc *)(buf + pos);
    memset(desc, 0, sizeof(*desc));
    len = h_wrap - pos;
    if (len < sizeof(struct pkt_desc))
        len = sizeof(struct pkt_desc);
    desc->len = len - sizeof(struct pkt_desc);
    while ((desc->pos + sizeof(struct pkt_desc) + desc->len) % 4)
        desc->len++;
    desc->pos = pos;

    next = fifo_next(&f, desc);
    ck_assert_ptr_eq(next, (struct pkt_desc *)buf);
}
END_TEST

START_TEST(test_fifo_next_aligned_len_exceeds_size_returns_null)
{
    struct fifo f;
    uint8_t buf[128];
    struct pkt_desc *desc;
    struct pkt_desc *next;
    uint32_t sz = (uint32_t)(sizeof(struct pkt_desc) + 1U);
    uint32_t pos = 1U;
    uint32_t adv;

    fifo_init(&f, buf, sz);
    f.head = 8;
    f.h_wrap = 0;

    desc = (struct pkt_desc *)(buf + pos);
    memset(desc, 0, sizeof(*desc));
    desc->pos = pos;
    desc->len = 1U; /* accepted by precheck: <= f.size - sizeof(pkt_desc). */

    adv = (uint32_t)(sizeof(struct pkt_desc) + desc->len);
    while ((pos + adv) % 4U)
        adv++;
    ck_assert_uint_gt(adv, (f.size - pos));

    /* Alignment padding would make traversal exceed queue bounds. */
    next = fifo_next(&f, desc);
    ck_assert_ptr_null(next);
}
END_TEST

START_TEST(test_fifo_len_tail_gt_head_no_hwrap)
{
    struct fifo f;
    uint8_t buf[256];

    fifo_init(&f, buf, sizeof(buf));
    f.head = 20;
    f.tail = 100;
    f.h_wrap = 0;

    ck_assert_uint_eq(fifo_len(&f), f.size - (f.tail - f.head));
}
END_TEST

START_TEST(test_fifo_pop_wrap_to_start)
{
    struct fifo f;
    size_t total = sizeof(struct pkt_desc) + LINK_MTU + 8;
    uint8_t *buf = malloc(total);
    struct pkt_desc *desc;
    struct pkt_desc *popped;

    ck_assert_ptr_nonnull(buf);
    fifo_init(&f, buf, (uint32_t)total);
    f.head = 8;
    f.tail = 4;
    f.h_wrap = 8;

    desc = (struct pkt_desc *)buf;
    memset(desc, 0, sizeof(*desc));
    desc->len = 1;
    desc->pos = 0;

    /* Pop should wrap to start and return the descriptor at offset 0. */
    popped = fifo_pop(&f);
    ck_assert_ptr_eq(popped, desc);

    free(buf);
}
END_TEST

START_TEST(test_fifo_next_success) {
    struct fifo f;
    uint8_t data1[] = {1, 2, 3, 4};
    uint8_t data2[] = {5, 6, 7, 8, 9};
    struct pkt_desc *desc;
    struct pkt_desc *next_desc;

    fifo_init(&f, mem, memsz);

    // Add two packets to the FIFO
    fifo_push(&f, data1, sizeof(data1));
    fifo_push(&f, data2, sizeof(data2));
    ck_assert_int_eq(fifo_len(&f), sizeof(data1) + sizeof(data2) + 2 * sizeof(struct pkt_desc));

    // Get the first packet descriptor
    desc = fifo_peek(&f);
    ck_assert_ptr_nonnull(desc);

    // Get the next packet descriptor using fifo_next
    next_desc = fifo_next(&f, desc);
    ck_assert_ptr_nonnull(next_desc); // Ensure next descriptor is valid
    ck_assert_int_eq(next_desc->len, sizeof(data2)); // Check length of next packet
}

START_TEST(test_fifo_next_empty_fifo) {
    struct fifo f;
    struct pkt_desc *desc;
    struct pkt_desc *next_desc;
    fifo_init(&f, mem, memsz);

    // Start with an empty FIFO
    desc = NULL;
    next_desc = fifo_next(&f, desc);
    ck_assert_ptr_eq(next_desc, NULL); // Ensure next returns NULL on empty FIFO
}

START_TEST(test_fifo_next_end_of_fifo) {
    struct fifo f;
    uint8_t data[] = {1, 2, 3, 4};
    struct pkt_desc *desc;
    struct pkt_desc *next_desc;

    fifo_init(&f, mem, memsz);
    fifo_push(&f, data, sizeof(data));

    desc = fifo_peek(&f); // Get first packet
    fifo_pop(&f); // Simulate removing the packet
    next_desc = fifo_next(&f, desc);
    ck_assert_ptr_eq(next_desc, NULL); // Should return NULL as there are no more packets
}
END_TEST
START_TEST(test_queue_init) {
    struct queue q;
    queue_init(&q, mem, memsz, 0x12345678);
    ck_assert_int_eq(q.size, memsz);
    ck_assert_ptr_eq(q.data, mem);
    ck_assert_int_eq(q.head, 0);
    ck_assert_int_eq(q.tail, 0);
    ck_assert_int_eq(q.seq_base, 0x12345678);

}
END_TEST

START_TEST(test_queue_space_empty) {
    struct queue q;

    queue_init(&q, mem, memsz, 0x12345678);
    ck_assert_int_eq(queue_space(&q), memsz - 1);  // Reserve one byte to disambiguate full/empty

}
END_TEST

START_TEST(test_queue_len_empty) {
    struct queue q;

    queue_init(&q, mem, memsz, 0x12345678);
    ck_assert_int_eq(queue_len(&q), 0);  // No bytes should be in use

}
END_TEST

START_TEST(test_queue_partial_fill) {
    struct queue q;
    queue_init(&q, mem, memsz, 0x12345678);
    q.head = 256;  // Simulate adding 256 bytes of data
    ck_assert_int_eq(queue_space(&q), memsz - 257);
    ck_assert_int_eq(queue_len(&q), 256);

}
END_TEST

START_TEST(test_queue_wrap_around) {
    struct queue q;
    queue_init(&q, mem, memsz, 0x12345678);
    q.head = 800;
    q.tail = 200;  // Head has wrapped around, so 600 bytes are filled
    ck_assert_int_eq(queue_space(&q), q.size - 601);
    ck_assert_int_eq(queue_len(&q), 600);  // 600 bytes filled
}
END_TEST

START_TEST(test_queue_insert_empty) {
    struct queue q;
    uint8_t data[] = {1, 2, 3, 4};
    int res;
    queue_init(&q, mem, memsz, 0x12345678);

    res = queue_insert(&q, data, 0, sizeof(data));
    ck_assert_int_eq(res, 0);
    ck_assert_int_eq(queue_len(&q), sizeof(data));
    ck_assert_int_eq(q.head, sizeof(data));
    ck_assert_mem_eq((const uint8_t *)q.data, data, sizeof(data));
}
END_TEST

START_TEST(test_queue_insert_sequential) {
    struct queue q;
    uint8_t data1[] = {1, 2};
    uint8_t data2[] = {3, 4};
    int res1;
    int res2;
    queue_init(&q, mem, memsz, 0x12345678);

    res1 = queue_insert(&q, data1, 0, sizeof(data1));
    res2 = queue_insert(&q, data2, 2, sizeof(data2));
    ck_assert_int_eq(res1, 0);
    ck_assert_int_eq(res2, 0);
    ck_assert_int_eq(queue_len(&q), sizeof(data1) + sizeof(data2));
    ck_assert_mem_eq((const uint8_t *)q.data, data1, sizeof(data1));
    ck_assert_mem_eq((uint8_t *)q.data + 2, data2, sizeof(data2));
}
END_TEST

START_TEST(test_queue_insert_negative_diff)
{
    struct queue q;
    uint8_t mem[32];
    uint8_t data[4] = {1, 2, 3, 4};

    queue_init(&q, mem, sizeof(mem), 100);
    ck_assert_int_eq(queue_insert(&q, data, 100, sizeof(data)), 0);
    ck_assert_int_eq(queue_insert(&q, data, 90, sizeof(data)), -1);
}
END_TEST

START_TEST(test_queue_insert_wraparound_contiguous_and_old_rejected)
{
    struct queue q;
    uint8_t mem[64];
    uint8_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t out[32];
    uint32_t next_seq;

    queue_init(&q, mem, sizeof(mem), 0xFFFFFFFCU);
    ck_assert_int_eq(queue_insert(&q, data, 0xFFFFFFFCU, sizeof(data)), 0);
    next_seq = 0xFFFFFFFCU + (uint32_t)sizeof(data);
    ck_assert_int_eq(queue_insert(&q, data, next_seq, sizeof(data)), 0);
    ck_assert_int_eq(queue_len(&q), (int)(sizeof(data) * 2));

    /* A sequence behind base after wrap must not be accepted. */
    ck_assert_int_eq(queue_insert(&q, data, 0xFFFFFFF0U, sizeof(data)), -1);
    ck_assert_int_eq(queue_pop(&q, out, sizeof(out)), (int)(sizeof(data) * 2));
}
END_TEST

START_TEST(test_queue_insert_pos_gt_size)
{
    struct queue q;
    uint8_t mem[16];
    uint8_t data[4] = {1, 2, 3, 4};

    queue_init(&q, mem, sizeof(mem), 0);
    ck_assert_int_eq(queue_insert(&q, data, 0, sizeof(data)), 0);
    ck_assert_int_eq(queue_insert(&q, data, 32, sizeof(data)), -1);
}
END_TEST

START_TEST(test_queue_insert_ancient_data)
{
    struct queue q;
    uint8_t mem[32];
    uint8_t data[8] = {0};
    uint8_t out[4];

    queue_init(&q, mem, sizeof(mem), 0);
    ck_assert_int_eq(queue_insert(&q, data, 0, sizeof(data)), 0);
    ck_assert_int_eq(queue_pop(&q, out, sizeof(out)), (int)sizeof(out));
    ck_assert_int_eq(queue_insert(&q, data, 5, sizeof(data)), 0);
}
END_TEST

START_TEST(test_queue_insert_wrap)
{
    struct queue q;
    uint8_t mem[16];
    uint8_t first[12];
    uint8_t second[3];
    uint8_t out[16];

    memset(first, 0xAB, sizeof(first));
    memset(second, 0xCD, sizeof(second));
    queue_init(&q, mem, sizeof(mem), 0);
    ck_assert_int_eq(queue_insert(&q, first, 0, sizeof(first)), 0);
    ck_assert_int_eq(queue_pop(&q, out, 10), 10);
    ck_assert_int_eq(queue_insert(&q, second, 12, sizeof(second)), 0);
    ck_assert_uint_eq(queue_len(&q), 5);
    ck_assert_int_eq(queue_pop(&q, out, 2), 2);
    ck_assert_mem_eq(out, first + 10, 2);
    ck_assert_int_eq(queue_pop(&q, out, 3), 3);
    ck_assert_mem_eq(out, second, 3);
}
END_TEST

START_TEST(test_queue_space_wrap)
{
    struct queue q;
    uint8_t mem[16];

    queue_init(&q, mem, sizeof(mem), 0);
    q.head = 4;
    q.tail = 12;
    ck_assert_uint_eq(queue_space(&q), (q.tail - q.head) - 1);
}
END_TEST

START_TEST(test_queue_full_state_not_empty_and_drains_data)
{
    struct queue q;
    uint8_t mem[16];
    uint8_t data[15];
    uint8_t out[15];
    int i;

    for (i = 0; i < (int)sizeof(data); i++)
        data[i] = (uint8_t)(i + 1);
    queue_init(&q, mem, sizeof(mem), 1000);
    ck_assert_int_eq(queue_insert(&q, data, 1000, sizeof(data)), 0);
    ck_assert_uint_eq(queue_len(&q), sizeof(data));
    ck_assert_uint_eq(queue_space(&q), 0);
    ck_assert_int_eq(queue_pop(&q, out, sizeof(out)), (int)sizeof(out));
    ck_assert_mem_eq(out, data, sizeof(data));
    ck_assert_uint_eq(queue_len(&q), 0);
    ck_assert_uint_eq(queue_space(&q), sizeof(mem) - 1);
}
END_TEST

START_TEST(test_poll_tcp_residual_window_gates_data_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xef};
    struct pkt_desc *desc;
    struct pkt_desc *sent_desc;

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = 32;
    ts->sock.tcp.peer_rwnd = 20;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Keep 12 bytes in-flight, then queue 16 new bytes. Residual window is 8. */
    ck_assert_int_eq(enqueue_tcp_tx(ts, 12, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    sent_desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(sent_desc);
    sent_desc->flags |= PKT_FLAG_SENT;
    ts->sock.tcp.bytes_in_flight = 12;

    ts->sock.tcp.seq = 12;
    ck_assert_int_eq(enqueue_tcp_tx(ts, 16, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_next(&ts->sock.tcp.txbuf, sent_desc);
    ck_assert_ptr_nonnull(desc);

    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_eq(last_frame_sent_size, 0);
    ck_assert_ptr_eq(fifo_next(&ts->sock.tcp.txbuf, sent_desc), desc);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
}
END_TEST

START_TEST(test_poll_tcp_residual_window_allows_exact_fit)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *sent_desc;
    struct pkt_desc *data_desc;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf0};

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = 32;
    ts->sock.tcp.peer_rwnd = 20;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Keep 4 bytes in-flight, then queue 16 bytes: exact residual-window fit. */
    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    sent_desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(sent_desc);
    sent_desc->flags |= PKT_FLAG_SENT;
    ts->sock.tcp.bytes_in_flight = 4;

    ts->sock.tcp.seq = 4;
    ck_assert_int_eq(enqueue_tcp_tx(ts, 16, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    data_desc = fifo_next(&ts->sock.tcp.txbuf, sent_desc);
    ck_assert_ptr_nonnull(data_desc);

    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_int_ne(data_desc->flags & PKT_FLAG_SENT, 0);
}
END_TEST

START_TEST(test_poll_tcp_zero_window_arms_persist)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf1};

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 8, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_eq(last_frame_sent_size, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_persist_start_stops_when_window_reopens_or_no_unsent_payload)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 8, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    /* Baseline: zero peer window plus unsent payload arms persist probing. */
    tcp_persist_start(ts, 1000);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);

    /* Reopening the advertised window should tear persist state back down. */
    ts->sock.tcp.persist_backoff = 3;
    ts->sock.tcp.peer_rwnd = 32;
    tcp_persist_start(ts, 1100);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_backoff, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);

    /* Closing the window again with the same queued data should re-arm persist. */
    ts->sock.tcp.peer_rwnd = 0;
    tcp_persist_start(ts, 1200);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);

    /* Once the queued segment is no longer unsent payload, the guard must stop probing. */
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;
    ts->sock.tcp.persist_backoff = 5;
    tcp_persist_start(ts, 1300);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_backoff, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* A persist arm that cannot take a timer slot must not leave the active
 * flag set: with no timer behind it the probe would never fire and the
 * sender would stall on a zero-window peer (F-14171). */
START_TEST(test_tcp_persist_start_no_active_flag_when_timer_heap_full)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer dummy;
    uint32_t i;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    ck_assert_int_eq(enqueue_tcp_tx(ts, 8, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    /* Fill the timer heap so the persist arm cannot take a slot. */
    memset(&dummy, 0, sizeof(dummy));
    for (i = 0; i < MAX_TIMERS; i++) {
        dummy.expires = 1000000U + i;
        ck_assert_int_ne(timers_binheap_insert(&s.timers, dummy), NO_TIMER);
    }

    tcp_persist_start(ts, 1000);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* RFC 6298 5.7: if a control timeout (SYN retransmit) occurred while the
 * base RTO was below 3 s, the base must be reinitialized to 3 s when the
 * control sequence completes (F-8566). */
START_TEST(test_tcp_ctrl_rto_stop_resets_base_rto_after_control_timeout)
{
    struct wolfIP s;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.tmr_rto = NO_TIMER;

    ts->sock.tcp.rto = 1000;
    ts->sock.tcp.ctrl_rto_retries = 2;
    tcp_ctrl_rto_stop(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto, 3000U);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0);

    /* Without a control timeout the base RTO is left untouched. */
    ts->sock.tcp.rto = 1000;
    tcp_ctrl_rto_stop(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto, 1000U);
}
END_TEST

START_TEST(test_tcp_persist_helpers_ignore_non_tcp_and_null_inputs)
{
    struct wolfIP s;
    struct tsocket ts;

    wolfIP_init(&s);
    memset(&ts, 0, sizeof(ts));
    ts.S = &s;
    ts.proto = WI_IPPROTO_UDP;
    ts.sock.tcp.persist_active = 1;
    ts.sock.tcp.persist_backoff = 3;
    ts.sock.tcp.tmr_persist = 77;

    ck_assert_int_eq(tcp_has_pending_unsent_payload(NULL), 0);
    tcp_persist_stop(NULL);
    tcp_persist_start(NULL, 1);
    tcp_persist_stop(&ts);
    ck_assert_uint_eq(ts.sock.tcp.persist_active, 1);
    ck_assert_uint_eq(ts.sock.tcp.persist_backoff, 3);
    ck_assert_int_eq(ts.sock.tcp.tmr_persist, 77);
    tcp_persist_start(&ts, 100);
    ck_assert_uint_eq(ts.sock.tcp.persist_active, 1);
    ck_assert_uint_eq(ts.sock.tcp.persist_backoff, 3);
    ck_assert_int_eq(ts.sock.tcp.tmr_persist, 77);
}
END_TEST

START_TEST(test_tcp_has_pending_unsent_payload_ignores_zero_ip_len_ack_only_desc)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 0, TCP_FLAG_ACK), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    seg->ip.len = 0;

    ck_assert_int_eq(tcp_has_pending_unsent_payload(ts), 0);
}
END_TEST

START_TEST(test_tcp_zero_wnd_probe_rejects_invalid_inputs_and_empty_payload)
{
    struct wolfIP s;
    struct tsocket ts;

    wolfIP_init(&s);
    memset(&ts, 0, sizeof(ts));
    ts.S = &s;
    ts.proto = WI_IPPROTO_UDP;
    fifo_init(&ts.sock.tcp.txbuf, ts.txmem, TXBUF_SIZE);

    ck_assert_int_eq(tcp_send_zero_wnd_probe(NULL), -1);
    ck_assert_int_eq(tcp_send_zero_wnd_probe(&ts), -1);

    ts.proto = WI_IPPROTO_TCP;
    ck_assert_int_eq(tcp_send_zero_wnd_probe(&ts), -1);
}
END_TEST

START_TEST(test_tcp_zero_wnd_probe_skips_ack_only_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *ack_desc;
    struct pkt_desc *data_desc;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x46};
    uint8_t payload[4] = {0x51, 0x52, 0x53, 0x54};
    struct wolfIP_tcp_seg *tcp;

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 20;
    ts->sock.tcp.snd_una = 20;
    ts->sock.tcp.ack = 30;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 0, TCP_FLAG_ACK), 0);
    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ack_desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(ack_desc);
    ((struct wolfIP_tcp_seg *)(ts->txmem + ack_desc->pos + sizeof(*ack_desc)))->ip.len = 0;
    data_desc = fifo_next(&ts->sock.tcp.txbuf, ack_desc);
    ck_assert_ptr_nonnull(data_desc);
    ((struct wolfIP_tcp_seg *)(ts->txmem + data_desc->pos + sizeof(*data_desc)))->ip.len = 0;
    ck_assert_int_eq(tcp_send_zero_wnd_probe(ts), 0);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), 20U);
    ck_assert_uint_eq(tcp->data[0], payload[0]);
}
END_TEST

START_TEST(test_tcp_persist_cb_sends_one_byte_probe)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    struct wolfIP_ip_packet *ip;
    struct wolfIP_tcp_seg *tcp;
    uint32_t ip_len;
    uint32_t tcp_hlen;
    uint8_t payload[8] = {0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c};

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 13;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload), (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    ip = (struct wolfIP_ip_packet *)last_frame_sent;
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ip_len = ee16(ip->len);
    tcp_hlen = (uint32_t)(tcp->hlen >> 2);
    ck_assert_uint_eq(ip_len - (IP_HEADER_LEN + tcp_hlen), 1U);
    ck_assert_uint_eq(ee32(tcp->seq), ts->sock.tcp.snd_una);
    ck_assert_uint_eq(tcp->data[0], 0x18U);
    ck_assert_uint_eq(tcp->flags & TCP_FLAG_ACK, TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* Regression: zero-window probes must include the TCP timestamp option when
 * ts_enabled is set, per RFC 7323 section 3.2.  Without the fix the probe buffer
 * has no room for options and the timestamp is omitted. */
START_TEST(test_tcp_zero_wnd_probe_includes_timestamp_when_enabled)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    struct wolfIP_tcp_seg *tcp;
    uint8_t payload[4] = {0x42, 0x43, 0x44, 0x45};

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.ts_enabled = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload), TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_int_ge(tcp_option_find(tcp, TCP_OPTION_TS), 0);
}
END_TEST

/* FIN_WAIT_1 with window-blocked queued data: the persist probe must fire,
 * as it does in ESTABLISHED, so a silent peer cannot pin the socket. */
START_TEST(test_tcp_persist_cb_fin_wait_1_sends_probe)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    struct wolfIP_tcp_seg *tcp;
    uint8_t payload[4] = {0x15, 0x16, 0x17, 0x18};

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
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), ts->sock.tcp.snd_una);
    ck_assert_uint_eq(tcp->data[0], 0x15U);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* LAST_ACK with a sub-segment peer window: the head segment does not fit,
 * so the probe must fire even though the window is non-zero. */
START_TEST(test_tcp_persist_cb_last_ack_subsegment_window_sends_probe)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    struct wolfIP_tcp_seg *tcp;
    uint8_t payload[8] = {0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c};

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
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 2;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), ts->sock.tcp.snd_una);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
}
END_TEST

/* CLOSING (FIN_WAIT_1 that received the peer's FIN) keeps window-blocked
 * payload pinned: the data RTO is idle with nothing in flight and the
 * control RTO yields while payload is queued, so persist is the only
 * recovery path and must accept the state. */
START_TEST(test_tcp_persist_cb_closing_sends_probe)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    struct wolfIP_tcp_seg *tcp;
    uint8_t payload[8] = {0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), ts->sock.tcp.snd_una);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
}
END_TEST

/* The teardown retry budget must cover CLOSING as well: a silent peer
 * must not be able to pin a closing socket past the unanswered-probe
 * budget. */
START_TEST(test_tcp_persist_cb_closing_gives_up_after_maxrtx)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[4] = {0x25, 0x26, 0x27, 0x28};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_CLOSING;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.persist_retries = TCP_PERSIST_MAXRTX - 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_int_eq(ts->proto, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
}
END_TEST

/* Probes sent while ESTABLISHED must not consume the teardown budget:
 * close() starts a fresh give-up window, otherwise a socket that probed
 * near the limit before close() is released after one teardown probe and
 * its queued data is discarded. */
START_TEST(test_tcp_persist_close_resets_retry_budget)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xf2};
    uint8_t payload[8] = {0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.persist_retries = TCP_PERSIST_MAXRTX - 2;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    s.last_tick = 500;
    ck_assert_int_eq(wolfIP_sock_close(&s, tcp_sd), 0);
    ck_assert_uint_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);

    /* Two unanswered teardown probes must not exhaust a fresh budget. */
    s.last_tick = 600;
    tcp_persist_cb(ts);
    s.last_tick = 700;
    tcp_persist_cb(ts);

    ck_assert_int_ne(ts->proto, 0);
    ck_assert_uint_eq(ts->sock.tcp.state, TCP_FIN_WAIT_1);
}
END_TEST

/* A non-zero peer window smaller than the head segment must still arm the
 * persist timer (the old peer_rwnd == 0 gate missed this case). */
START_TEST(test_tcp_persist_start_armed_for_subsegment_window)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[8] = {0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c};

    wolfIP_init(&s);
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.peer_rwnd = 2;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    s.last_tick = 500;
    tcp_persist_start(ts, s.last_tick);

    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* A sub-segment peer window (non-zero, smaller than the head segment) must
 * not cancel an armed persist timer on the next ordinary poll: the queue
 * is still window-blocked, so the probe deadline must survive until it
 * fires. */
START_TEST(test_tcp_persist_survives_poll_with_subsegment_window)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[8] = {0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 2;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    s.last_tick = 500;
    tcp_persist_start(ts, s.last_tick);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);

    (void)wolfIP_poll(&s, 100);

    ck_assert_uint_eq(ts->sock.tcp.persist_active, 1);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

/* Teardown states must not be pinnable by a silent peer: after the probe
 * budget runs out without any acknowledgment, release the socket. */
START_TEST(test_tcp_persist_cb_fin_wait_1_gives_up_after_maxrtx)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[4] = {0x15, 0x16, 0x17, 0x18};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_FIN_WAIT_1;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.persist_retries = TCP_PERSIST_MAXRTX - 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);

    s.last_tick = 500;
    tcp_persist_cb(ts);

    ck_assert_int_eq(ts->proto, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
}
END_TEST

/* Any forward acknowledgment resets the unanswered-probe counter so a slow
 * but live peer is not given up on. */
START_TEST(test_tcp_ack_forward_progress_resets_persist_retries)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg ackseg;
    struct pkt_desc *desc;

    wolfIP_init(&s);
    s.last_tick = 1000U;
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 999;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.bytes_in_flight = 1;
    ts->sock.tcp.persist_retries = 5;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 1, TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&ackseg, 0, sizeof(ackseg));
    ackseg.hlen = TCP_HEADER_LEN << 2;
    ackseg.flags = TCP_FLAG_ACK;
    ackseg.ack = ee32(1000);
    ackseg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);

    tcp_ack(ts, &ackseg);

    ck_assert_uint_eq(ts->sock.tcp.persist_retries, 0);
}
END_TEST

START_TEST(test_tcp_zero_wnd_probe_selects_middle_byte_at_snd_una)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x45};
    uint8_t payload[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    struct wolfIP_tcp_seg *tcp;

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.snd_una = 103;
    ts->sock.tcp.ack = 20;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* snd_una points into the middle of this payload, so the probe must reuse that byte. */
    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ck_assert_int_eq(tcp_send_zero_wnd_probe(ts), 0);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), 103U);
    ck_assert_uint_eq(tcp->data[0], payload[3]);
}
END_TEST

START_TEST(test_tcp_initial_cwnd_caps_to_iw10_and_half_rwnd)
{
    ck_assert_uint_eq(tcp_initial_cwnd(65535U, 1460U), 14600U);
    ck_assert_uint_eq(tcp_initial_cwnd(4000U, 1460U), 2920U);
    ck_assert_uint_eq(tcp_initial_cwnd(0U, 1460U), 2920U);
}
END_TEST

START_TEST(test_tcp_persist_probe_byte_matches_snd_una_offset)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x44};
    uint8_t payload[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    struct wolfIP_tcp_seg *tcp;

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
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.snd_una = 103;
    ts->sock.tcp.ack = 20;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = 0;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload), (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    s.last_tick = 1000;
    tcp_persist_cb(ts);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    tcp = (struct wolfIP_tcp_seg *)last_frame_sent;
    ck_assert_uint_eq(ee32(tcp->seq), 103U);
    ck_assert_uint_eq(tcp->data[0], payload[3]);
}
END_TEST

START_TEST(test_tcp_zero_wnd_probe_arp_miss_requests_resolution)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct arp_packet *arp;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t payload[4] = {0x21, 0x22, 0x23, 0x24};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    s.last_tick = 1000;
    last_frame_sent_size = 0;

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->src_port = 1111;
    ts->dst_port = 2222;
    ts->sock.tcp.seq = 10;
    ts->sock.tcp.snd_una = 10;
    ts->sock.tcp.ack = 20;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* With no ARP cache entry for the peer, probing should trigger resolution instead of send. */
    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    ck_assert_int_eq(tcp_send_zero_wnd_probe(ts), -1);

    ck_assert_uint_eq(last_frame_sent_size, sizeof(struct arp_packet));
    arp = (struct arp_packet *)last_frame_sent;
    ck_assert_int_eq(arp->opcode, ee16(ARP_REQUEST));
    ck_assert_int_eq(arp->tip, ee32(remote_ip));
}
END_TEST

START_TEST(test_tcp_rto_cb_marks_snd_una_payload_for_retransmit)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_timer tmr;
    uint32_t smss;
    uint8_t payload[4] = {0x31, 0x32, 0x33, 0x34};

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.rto_backoff = 1;
    ts->sock.tcp.bytes_in_flight = sizeof(payload);
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.ssthresh = TCP_MSS * 8;
    ts->sock.tcp.peer_sack_count = 2;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Seed one sent payload segment so data-RTO has a retransmission candidate. */
    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    /* This callback should discard stale SACK state and retransmit from snd_una. */
    s.last_tick = 500;
    tcp_rto_cb(ts);

    smss = tcp_cc_mss(ts);
    /* RTO recovery should restart from one MSS and leave the segment pending retransmit. */
    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
    ck_assert_int_eq(desc->flags & PKT_FLAG_SENT, 0);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 2);
    ck_assert_uint_eq(ts->sock.tcp.cwnd, smss);
    ck_assert_uint_eq(ts->sock.tcp.ssthresh, 2 * smss);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_rto_cb_clears_bookkeeping_when_no_payload_pending)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.rto_backoff = 3;
    ts->sock.tcp.bytes_in_flight = 64;
    ts->sock.tcp.peer_sack_count = 1;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    /* If bookkeeping says bytes are in flight but no payload is queued, recover by clearing state. */
    tcp_rto_cb(ts);

    /* No retransmission should be armed in this recovery-only path. */
    ck_assert_uint_eq(ts->sock.tcp.peer_sack_count, 0);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_rto, NO_TIMER);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_ESTABLISHED);
    ck_assert_int_ne(ts->events & CB_EVENT_WRITABLE, 0);
}
END_TEST

START_TEST(test_tcp_rto_cb_does_not_signal_writable_for_zero_ip_len_ack_only_desc)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_tcp_seg *seg;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.snd_una = 100;
    ts->sock.tcp.seq = 100;
    ts->sock.tcp.rto_backoff = 3;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 0, TCP_FLAG_ACK), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    seg = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
    seg->ip.len = 0;
    seg->seq = ee32(100);

    tcp_rto_cb(ts);
    ck_assert_uint_eq(ts->sock.tcp.rto_backoff, 0);
    ck_assert_int_eq(ts->events & CB_EVENT_WRITABLE, 0);
}
END_TEST
START_TEST(test_tcp_rto_cb_closes_socket_when_backoff_exhausted)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    struct wolfIP_timer tmr;
    uint8_t payload[4] = {0x41, 0x42, 0x43, 0x44};

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.seq = 200;
    ts->sock.tcp.snd_una = 200;
    ts->sock.tcp.rto = 100;
    ts->sock.tcp.rto_backoff = TCP_RTO_MAX_BACKOFF;
    ts->sock.tcp.bytes_in_flight = sizeof(payload);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Present one outstanding payload so the callback takes the data-RTO close path. */
    ck_assert_int_eq(enqueue_tcp_tx_with_payload(ts, payload, sizeof(payload),
            (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_rto = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_rto, NO_TIMER);

    /* Once data-RTO backoff is exhausted, the callback should abandon the TCP socket. */
    tcp_rto_cb(ts);

    /* close_socket() zeros the descriptor, so the original TCP identity should be gone. */
    ck_assert_int_eq(ts->proto, 0);
    ck_assert_int_eq(ts->sock.tcp.state, 0);
    ck_assert_ptr_eq(ts->S, NULL);
}
END_TEST

START_TEST(test_tcp_input_window_reopen_stops_persist)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    struct wolfIP_timer tmr;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.persist_active = 1;
    ts->src_port = 2222;
    ts->dst_port = 3333;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_persist = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);

    memset(&seg, 0, sizeof(seg));
    seg.ip.ver_ihl = 0x45;
    seg.ip.proto = WI_IPPROTO_TCP;
    seg.ip.ttl = 64;
    seg.ip.src = ee32(remote_ip);
    seg.ip.dst = ee32(local_ip);
    seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg.src_port = ee16(ts->dst_port);
    seg.dst_port = ee16(ts->src_port);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_ACK;
    seg.win = ee16(16);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_uint_gt(ts->sock.tcp.peer_rwnd, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_persist_cb_stops_when_state_invalid)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_SYN_SENT;
    ts->sock.tcp.persist_active = 1;
    ts->sock.tcp.persist_backoff = 4;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_persist = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);

    tcp_persist_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_backoff, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

START_TEST(test_tcp_persist_cb_stops_when_window_reopens)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.peer_rwnd = 64;
    ts->sock.tcp.persist_active = 1;
    ts->sock.tcp.persist_backoff = 2;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 100;
    ts->sock.tcp.tmr_persist = timers_binheap_insert(&s.timers, tmr);
    ck_assert_int_ne(ts->sock.tcp.tmr_persist, NO_TIMER);

    tcp_persist_cb(ts);

    ck_assert_uint_eq(ts->sock.tcp.persist_active, 0);
    ck_assert_uint_eq(ts->sock.tcp.persist_backoff, 0);
    ck_assert_int_eq(ts->sock.tcp.tmr_persist, NO_TIMER);
}
END_TEST

START_TEST(test_queue_insert_len_gt_size)
{
    struct queue q;
    uint8_t mem[8];
    uint8_t data[16] = {0};

    queue_init(&q, mem, sizeof(mem), 0);
    ck_assert_int_eq(queue_insert(&q, data, 0, sizeof(data)), -1);
}
END_TEST

START_TEST(test_queue_pop) {
    struct queue q;
    uint8_t data[] = {5, 6, 7, 8};
    uint8_t out[4];
    int len;
    queue_init(&q, mem, memsz, 0x12345678);

    queue_insert(&q, data, 0, sizeof(data));
    len = queue_pop(&q, out, sizeof(out));
    ck_assert_int_eq(len, sizeof(out));
    ck_assert_mem_eq(out, data, sizeof(data));
    ck_assert_int_eq(queue_len(&q), 0);
    ck_assert_int_eq(q.tail, 4);
}
END_TEST

START_TEST(test_queue_pop_wraparound) {
    struct queue q;
    struct {
        uint8_t buf[8];
        uint8_t guard[4];
    } storage;
    uint8_t data[] = {9, 10, 11, 12};
    uint8_t expected_guard[] = {0xEE, 0xEE, 0xEE, 0xEE};
    uint8_t out[4];
    int len;
    memset(&storage, 0, sizeof(storage));
    memset(storage.guard, 0xEE, sizeof(storage.guard));
    queue_init(&q, storage.buf, sizeof(storage.buf), 0x12345678);

    /* Manually set a wrapped queue state: tail near end, head near start. */
    q.tail = 6;
    q.head = 2;
    storage.buf[6] = data[0];
    storage.buf[7] = data[1];
    storage.buf[0] = data[2];
    storage.buf[1] = data[3];
    len = queue_pop(&q, out, sizeof(out));
    ck_assert_int_eq(len, sizeof(out));
    ck_assert_mem_eq(out, data, sizeof(data));
    ck_assert_int_eq(queue_len(&q), 0);
    ck_assert_mem_eq(storage.guard, expected_guard, sizeof(expected_guard));
}
END_TEST


/* Utils */
START_TEST(test_insert_timer) {
    struct wolfIP_timer tmr1 = { .expires = 100 };
    struct wolfIP_timer tmr2 = { .expires = 50 };
    struct wolfIP_timer tmr3 = { .expires = 200 };
    int id1;
    int id2;
    int id3;

    reset_heap();

    id1 = timers_binheap_insert(&heap, tmr1);
    id2 = timers_binheap_insert(&heap, tmr2);
    id3 = timers_binheap_insert(&heap, tmr3);

    ck_assert_int_eq(heap.size, 3);
    ck_assert_int_lt(heap.timers[0].expires, heap.timers[1].expires);
    ck_assert_int_lt(heap.timers[0].expires, heap.timers[2].expires);
    ck_assert_int_ne(id1, id2);
    ck_assert_int_ne(id2, id3);
}
END_TEST

START_TEST(test_timer_insert_skips_zero_head)
{
    struct timers_binheap local = {0};
    struct wolfIP_timer tmr = {0};

    local.size = 1;
    local.timers[0].expires = 0;
    local.timers[0].id = 99;

    tmr.expires = 10;
    tmr.cb = test_timer_cb;

    timers_binheap_insert(&local, tmr);
    ck_assert_uint_eq(local.size, 1);
    ck_assert_uint_eq(local.timers[0].expires, 10);
}
END_TEST

START_TEST(test_timer_cancel_existing_and_missing)
{
    struct timers_binheap local = {0};
    struct wolfIP_timer tmr = {0};
    uint32_t id;

    tmr.expires = 5;
    tmr.cb = test_timer_cb;
    id = timers_binheap_insert(&local, tmr);
    ck_assert_uint_eq(local.timers[0].expires, 5);

    timer_binheap_cancel(&local, id);
    /* Eager cancel removes the slot physically; the heap is empty. */
    ck_assert_uint_eq(local.size, 0);

    timer_binheap_cancel(&local, id + 1);
    /* Cancelling a missing id is a no-op. */
    ck_assert_uint_eq(local.size, 0);
}
END_TEST

START_TEST(test_pop_timer) {
    struct wolfIP_timer tmr1 = { .expires = 300 };
    struct wolfIP_timer tmr2 = { .expires = 100 };
    struct wolfIP_timer tmr3 = { .expires = 200 };
    struct wolfIP_timer popped;

    reset_heap();

    timers_binheap_insert(&heap, tmr1);
    timers_binheap_insert(&heap, tmr2);
    timers_binheap_insert(&heap, tmr3);

    popped = timers_binheap_pop(&heap);
    ck_assert_int_eq(popped.expires, 100);
    ck_assert_int_eq(heap.size, 2);
    ck_assert_int_lt(heap.timers[0].expires, heap.timers[1].expires);
}
END_TEST

START_TEST(test_is_timer_expired) {
    struct wolfIP_timer tmr = { .expires = 150 };

    reset_heap();
    timers_binheap_insert(&heap, tmr);

    ck_assert_int_eq(is_timer_expired(&heap, 100), 0);
    ck_assert_int_eq(is_timer_expired(&heap, 150), 1);
    ck_assert_int_eq(is_timer_expired(&heap, 200), 1);
}
END_TEST

START_TEST(test_cancel_timer) {
    struct wolfIP_timer tmr1 = { .expires = 100 };
    struct wolfIP_timer tmr2 = { .expires = 200 };
    int id1;
    int id2;
    struct wolfIP_timer popped;

    reset_heap();

    id1 = timers_binheap_insert(&heap, tmr1);
    id2 = timers_binheap_insert(&heap, tmr2);
    (void)id2;

    timer_binheap_cancel(&heap, id1);
    /* Eager cancel removes tmr1 physically; only tmr2 remains. */
    ck_assert_int_eq(heap.size, 1);
    ck_assert_int_eq(heap.timers[0].expires, 200);

    popped = timers_binheap_pop(&heap);
    ck_assert_int_eq(popped.expires, 200);  // Only tmr2 should remain
    ck_assert_int_eq(heap.size, 0);
}
END_TEST

/* F-9808: the timer heap must not clog with lazy-cancelled dead slots. The
 * TCP TX path re-arms the data RTO on every segment of a multi-segment send
 * (cancel the old RTO, insert a new one). Pre-fix, each cancel left a dead
 * slot (expires==0) that still counted toward size and broke the min-heap
 * invariant, so enough re-arms filled the heap and made
 * timers_binheap_insert return NO_TIMER, silently dropping control-state RTO
 * arms. Eager cancel removes the slot physically, so the size tracks live
 * timers and the heap stays usable. */
START_TEST(test_timer_heap_no_dead_slot_accumulation)
{
    struct timers_binheap local = {0};
    struct wolfIP_timer tmr = {0};
    int id;
    int i;

    tmr.expires = 100;
    tmr.cb = test_timer_cb;

    /* Many RTO re-arms: insert then cancel, over and over - the exact
     * pattern a multi-segment send drives through the shared heap. */
    for (i = 0; i < (MAX_TIMERS * 2); i++) {
        id = timers_binheap_insert(&local, tmr);
        ck_assert_int_ne(id, NO_TIMER);
        timer_binheap_cancel(&local, id);
    }

    /* The heap must not be clogged with dead slots: it is empty, and a
     * fresh insert still succeeds (pre-fix it returned NO_TIMER). */
    ck_assert_uint_eq(local.size, 0);
    id = timers_binheap_insert(&local, tmr);
    ck_assert_int_ne(id, NO_TIMER);
}
END_TEST

START_TEST(test_timer_pop_skips_zero_expires)
{
    struct timers_binheap h;
    struct wolfIP_timer tmr1 = { .expires = 50 };
    struct wolfIP_timer tmr2 = { .expires = 10 };
    struct wolfIP_timer popped;

    memset(&h, 0, sizeof(h));
    tmr1.id = timers_binheap_insert(&h, tmr1);
    tmr2.id = timers_binheap_insert(&h, tmr2);
    timer_binheap_cancel(&h, tmr2.id);

    /* Eager cancel removed tmr2 physically: the pop returns the live
     * timer, never a zero slot. */
    popped = timers_binheap_pop(&h);
    ck_assert_uint_ne(popped.expires, 0);
    ck_assert_uint_eq(popped.expires, 50);
}
END_TEST

START_TEST(test_timer_pop_reorders_heap)
{
    struct timers_binheap h;
    struct wolfIP_timer t1 = { .expires = 30 };
    struct wolfIP_timer t2 = { .expires = 20 };
    struct wolfIP_timer t3 = { .expires = 10 };
    struct wolfIP_timer popped;

    memset(&h, 0, sizeof(h));
    timers_binheap_insert(&h, t1);
    timers_binheap_insert(&h, t2);
    timers_binheap_insert(&h, t3);

    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 10);
}
END_TEST

START_TEST(test_timer_pop_right_child_swap)
{
    struct timers_binheap h;
    struct wolfIP_timer popped;

    memset(&h, 0, sizeof(h));
    h.size = 4;
    h.timers[0].expires = 10;
    h.timers[1].expires = 40;
    h.timers[2].expires = 20;
    h.timers[3].expires = 30;

    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 10);
    ck_assert_uint_eq(h.size, 3);
    ck_assert_uint_eq(h.timers[0].expires, 20);
}
END_TEST

START_TEST(test_timer_pop_break_when_root_small)
{
    struct timers_binheap h;
    struct wolfIP_timer popped;

    memset(&h, 0, sizeof(h));
    h.size = 4;
    h.timers[0].expires = 10;
    h.timers[1].expires = 20;
    h.timers[2].expires = 30;
    h.timers[3].expires = 15;

    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 10);
    ck_assert_uint_eq(h.size, 3);
    ck_assert_uint_eq(h.timers[0].expires, 15);
}
END_TEST

START_TEST(test_is_timer_expired_skips_zero_head)
{
    struct timers_binheap h;

    memset(&h, 0, sizeof(h));
    h.size = 2;
    h.timers[0].expires = 0;
    h.timers[1].expires = 50;

    /* The tombstone head is drained; the live timer survives. */
    ck_assert_int_eq(is_timer_expired(&h, 10), 0);
    ck_assert_uint_eq(h.size, 1);
    ck_assert_uint_eq(h.timers[0].expires, 50);
}
END_TEST

/* Regression: when consecutive pops drain a run of cancelled timers
 * (expires==0), the sift-down cursor must start at the root each time.
 * Without the reset the cursor stays at a leaf position from the previous
 * sift-down, so the replacement element at index 0 is never sifted down,
 * breaking the min-heap invariant.  Each pop removes exactly one root. */
START_TEST(test_timer_pop_siftdown_resets_after_cancelled)
{
    struct timers_binheap h;
    struct wolfIP_timer popped;
    int id1, id2;

    memset(&h, 0, sizeof(h));

    /* Insert five timers: [10, 20, 50, 100, 200] */
    id1 = timers_binheap_insert(&h, (struct wolfIP_timer){ .expires = 10 });
    id2 = timers_binheap_insert(&h, (struct wolfIP_timer){ .expires = 20 });
    timers_binheap_insert(&h, (struct wolfIP_timer){ .expires = 50 });
    timers_binheap_insert(&h, (struct wolfIP_timer){ .expires = 100 });
    timers_binheap_insert(&h, (struct wolfIP_timer){ .expires = 200 });

    /* Cancel the two smallest (eager: slots removed physically) */
    timer_binheap_cancel(&h, id1);
    timer_binheap_cancel(&h, id2);

    /* Pops return the live timers in order -- verifies the heap
     * invariant held through the eager removals. */
    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 50);
    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 100);
    popped = timers_binheap_pop(&h);
    ck_assert_uint_eq(popped.expires, 200);
    ck_assert_uint_eq(h.size, 0);
}
END_TEST

/* Regression: tcp_send_reset_reply must set the DF bit on outbound RST
 * segments, consistent with the normal TCP output path.  Without DF, the
 * sequential IP ID is observable and exploitable for idle-scan attacks. */
START_TEST(test_tcp_reset_reply_sets_df_bit)
{
    struct wolfIP s;
    struct wolfIP_tcp_seg in_seg;
    union transport_pseudo_header ph;
    struct wolfIP_ip_packet *sent_ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    memset(&in_seg, 0, sizeof(in_seg));
    {
        struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
        memcpy(in_seg.ip.eth.dst, ll->mac, 6);
    }
    memcpy(in_seg.ip.eth.src, "\xAA\xBB\xCC\xDD\xEE\xFF", 6);
    in_seg.ip.eth.type = ee16(0x0800);
    in_seg.ip.ver_ihl = 0x45;
    in_seg.ip.ttl = 64;
    in_seg.ip.proto = WI_IPPROTO_TCP;
    in_seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    in_seg.ip.src = ee32(0x0A000002U);
    in_seg.ip.dst = ee32(0x0A000001U);
    in_seg.ip.csum = 0;
    iphdr_set_checksum(&in_seg.ip);
    in_seg.src_port = ee16(40000);
    in_seg.dst_port = ee16(9999);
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

    tcp_send_reset_reply(&s, TEST_PRIMARY_IF, &in_seg);

    ck_assert_uint_gt(last_frame_sent_size, 0);
    sent_ip = (struct wolfIP_ip_packet *)last_frame_sent;
    ck_assert_uint_eq(sent_ip->flags_fo, ee16(0x4000U));
}
END_TEST

/* Regression: ipcounter must be seeded with a random value at init so that
 * IP identification fields on non-DF packets (UDP, ICMP) are not trivially
 * predictable starting from zero. */
START_TEST(test_ipcounter_seeded_at_init)
{
    struct wolfIP s;

    wolfIP_init(&s);
    ck_assert_uint_ne(s.ipcounter, 0);
}
END_TEST

/* Arp suite */
START_TEST(test_arp_request_basic)
{
    struct wolfIP s;
    struct arp_packet *arp;
    uint32_t target_ip = 0xC0A80002; /* 192.168.0.2 */

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000;
    arp_request(&s, TEST_PRIMARY_IF, target_ip);
    ck_assert_int_eq(last_frame_sent_size, sizeof(struct arp_packet));
    arp = (struct arp_packet *)last_frame_sent;
    ck_assert_mem_eq(arp->eth.dst, "\xff\xff\xff\xff\xff\xff", 6);
    ck_assert_mem_eq(arp->eth.src, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    ck_assert_int_eq(arp->eth.type, ee16(0x0806));
    ck_assert_int_eq(arp->htype, ee16(1));
    ck_assert_int_eq(arp->ptype, ee16(0x0800));
    ck_assert_int_eq(arp->hlen, 6);
    ck_assert_int_eq(arp->plen, 4);
    ck_assert_int_eq(arp->opcode, ee16(ARP_REQUEST));
    ck_assert_mem_eq(arp->sma, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    ck_assert_int_eq(arp->sip, ee32(s.ipconf[TEST_PRIMARY_IF].ip));
    ck_assert_mem_eq(arp->tma, "\x00\x00\x00\x00\x00\x00", 6);
    ck_assert_int_eq(arp->tip, ee32(target_ip));
}
END_TEST

START_TEST(test_arp_request_throttle)
{
    struct wolfIP s;
    uint32_t target_ip = 0xC0A80002; /*192.168.0.2*/

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000;
    s.arp.last_arp[TEST_PRIMARY_IF] = 880;
    s.arp.pending[0].ip = target_ip;
    s.arp.pending[0].if_idx = TEST_PRIMARY_IF;
    s.arp.pending[0].ts = 879;
    last_frame_sent_size = 0;
    arp_request(&s, TEST_PRIMARY_IF, target_ip);
    ck_assert_int_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_arp_request_target_ip) {
    struct wolfIP s;
    uint32_t target_ip = 0xC0A80002;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.last_tick = 1000;
    arp_request(&s, TEST_PRIMARY_IF, target_ip);
    ck_assert_int_eq(((struct arp_packet *)(last_frame_sent))->tip, ee32(target_ip));
}
END_TEST

START_TEST(test_arp_request_handling) {
    struct arp_packet arp_req;
    struct arp_packet *arp_reply;
    uint32_t req_ip = 0xC0A80002; // 192.168.0.2
    uint32_t device_ip = 0xC0A80001; // 192.168.0.1
    uint8_t req_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    uint8_t mac[6] = {0};
    struct wolfIP s;

    memset(&arp_req, 0, sizeof(arp_req));
    wolfIP_init(&s);
    mock_link_init(&s);
    s.ipconf[TEST_PRIMARY_IF].ip = device_ip;

    /* Prepare ARP request */
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(req_ip);
    memcpy(arp_req.sma, req_mac, 6);
    arp_req.tip = ee32(device_ip);

    /* Even with an outstanding ARP request for req_ip, the request handler
     * must not learn the sender: only a REPLY may populate the cache,
     * otherwise a spoofed sender IP/MAC could poison it (CWE-290). */
    s.last_tick = 1000;
    arp_pending_record(&s, TEST_PRIMARY_IF, req_ip);

    /* Call arp_recv with the ARP request */
    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));
    wolfIP_poll(&s, 1000);
    wolfIP_poll(&s, 1001);
    wolfIP_poll(&s, 1002);

    /* ARP table must NOT have been populated from the request */
    ck_assert_int_eq(arp_lookup(&s, TEST_PRIMARY_IF, req_ip, mac), -1);

    /* Check if an ARP reply was generated */
    arp_reply = (struct arp_packet *)last_frame_sent;
    ck_assert_int_eq(last_frame_sent_size, sizeof(struct arp_packet));
    ck_assert_int_eq(arp_reply->opcode, ee16(ARP_REPLY));
    ck_assert_mem_eq(arp_reply->sma, s.ll_dev[TEST_PRIMARY_IF].mac, 6);     // source MAC
    ck_assert_int_eq(arp_reply->sip, ee32(device_ip));     // source IP
    ck_assert_mem_eq(arp_reply->tma, req_mac, 6);          // target MAC
    ck_assert_int_eq(arp_reply->tip, ee32(req_ip));        // target IP
}
END_TEST

START_TEST(test_arp_reply_handling) {
    struct arp_packet arp_reply;
    uint32_t reply_ip = 0xC0A80003; // 192.168.0.3
    uint8_t reply_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    struct wolfIP s;

    memset(&arp_reply, 0, sizeof(arp_reply));
    wolfIP_init(&s);
    mock_link_init(&s);

    /* Prepare ARP reply */
    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(reply_ip);
    memcpy(arp_reply.sma, reply_mac, 6);

    /* Installs only in answer to a request we sent (pending-only gate). */
    arp_pending_record(&s, TEST_PRIMARY_IF, reply_ip);

    /* Call arp_recv with the ARP reply */
    arp_recv(&s, TEST_PRIMARY_IF, &arp_reply, sizeof(arp_reply));

    /* Check if ARP table updated with reply IP and MAC */
    ck_assert_int_eq(s.arp.neighbors[0].ip, reply_ip);
    ck_assert_mem_eq(s.arp.neighbors[0].mac, reply_mac, 6);
}
END_TEST

START_TEST(test_arp_reply_unsolicited_does_not_overwrite_existing)
{
    struct arp_packet arp_reply;
    uint32_t reply_ip = 0xC0A80003; /* 192.168.0.3 */
    uint8_t reply_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    uint8_t existing_mac[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    struct wolfIP s;

    memset(&arp_reply, 0, sizeof(arp_reply));
    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = reply_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, existing_mac, 6);

    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(reply_ip);
    memcpy(arp_reply.sma, reply_mac, 6);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_reply, sizeof(arp_reply));

    ck_assert_mem_eq(s.arp.neighbors[0].mac, existing_mac, 6);
}
END_TEST

START_TEST(test_arp_reply_with_pending_request_updates)
{
    struct arp_packet arp_reply;
    uint32_t reply_ip = 0xC0A80003; /* 192.168.0.3 */
    uint8_t old_mac[6] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15};
    /* Sender MAC must be unicast (group bit 0) or arp_recv drops the frame */
    uint8_t new_mac[6] = {0x20, 0x22, 0x23, 0x24, 0x25, 0x26};
    struct wolfIP s;

    memset(&arp_reply, 0, sizeof(arp_reply));
    wolfIP_init(&s);
    mock_link_init(&s);

    s.arp.neighbors[0].ip = reply_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, old_mac, 6);

    s.last_tick = 1000;
    s.arp.last_arp[TEST_PRIMARY_IF] = 0;
    arp_request(&s, TEST_PRIMARY_IF, reply_ip);

    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(reply_ip);
    memcpy(arp_reply.sma, new_mac, 6);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_reply, sizeof(arp_reply));

    ck_assert_mem_eq(s.arp.neighbors[0].mac, new_mac, 6);
}
END_TEST

START_TEST(test_arp_request_refreshes_existing_entry)
{
    struct arp_packet arp_req;
    uint32_t req_ip = 0xC0A80002; /* 192.168.0.2 */
    uint32_t device_ip = 0xC0A80001; /* 192.168.0.1 */
    uint8_t existing_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    uint8_t req_mac[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    struct wolfIP s;

    memset(&arp_req, 0, sizeof(arp_req));
    wolfIP_init(&s);
    mock_link_init(&s);
    s.ipconf[TEST_PRIMARY_IF].ip = device_ip;
    s.last_tick = 42;

    s.arp.neighbors[0].ip = req_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, existing_mac, 6);
    s.arp.neighbors[0].ts = 10;

    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(req_ip);
    memcpy(arp_req.sma, req_mac, 6);
    arp_req.tip = ee32(device_ip);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));

    ck_assert_mem_eq(s.arp.neighbors[0].mac, existing_mac, 6);
    ck_assert_uint_eq(s.arp.neighbors[0].ts, 10);
}
END_TEST

START_TEST(test_arp_request_refreshes_timestamp_on_same_mac)
{
    struct arp_packet arp_req;
    uint32_t req_ip = 0xC0A80002; /* 192.168.0.2 */
    uint32_t device_ip = 0xC0A80001; /* 192.168.0.1 */
    uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    struct wolfIP s;

    memset(&arp_req, 0, sizeof(arp_req));
    wolfIP_init(&s);
    mock_link_init(&s);
    s.ipconf[TEST_PRIMARY_IF].ip = device_ip;

    s.arp.neighbors[0].ip = req_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, mac, 6);
    s.arp.neighbors[0].ts = 10;
    s.last_tick = 42;

    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    arp_req.sip = ee32(req_ip);
    memcpy(arp_req.sma, mac, 6);
    arp_req.tip = ee32(device_ip);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_req, sizeof(arp_req));

    ck_assert_mem_eq(s.arp.neighbors[0].mac, mac, 6);
    ck_assert_uint_eq(s.arp.neighbors[0].ts, s.last_tick);
}
END_TEST

START_TEST(test_arp_lookup_success) {
    uint8_t found_mac[6];
    uint32_t ip = 0xC0A80002;
    const uint8_t mock_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    struct wolfIP s;
    int result;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Add a known IP-MAC pair */
    s.arp.neighbors[0].ip = ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, mock_mac, 6);

    /* Test arp_lookup */
    result = arp_lookup(&s, TEST_PRIMARY_IF, ip, found_mac);
    ck_assert_int_eq(result, 0);
    ck_assert_mem_eq(found_mac, mock_mac, 6);
}
END_TEST

START_TEST(test_arp_lookup_failure) {
    uint8_t found_mac[6];
    uint32_t ip = 0xC0A80004;
    struct wolfIP s;
    int result;
    uint8_t zero_mac[6] = {0, 0, 0, 0, 0, 0};

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Ensure arp_lookup fails for unknown IP */
    result = arp_lookup(&s, TEST_PRIMARY_IF, ip, found_mac);
    ck_assert_int_eq(result, -1);
    ck_assert_mem_eq(found_mac, zero_mac, 6);
}
END_TEST

START_TEST(test_arp_lookup_expired_entry_rejected)
{
    uint8_t found_mac[6];
    uint32_t ip = 0xC0A80002;
    const uint8_t mock_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    struct wolfIP s;
    int result;

    wolfIP_init(&s);
    mock_link_init(&s);

    s.last_tick = 200000U;
    s.arp.neighbors[0].ip = ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    s.arp.neighbors[0].ts = 0;
    memcpy(s.arp.neighbors[0].mac, mock_mac, 6);

    result = arp_lookup(&s, TEST_PRIMARY_IF, ip, found_mac);
    ck_assert_int_eq(result, -1);
    ck_assert_uint_eq(s.arp.neighbors[0].ip, IPADDR_ANY);
}
END_TEST

START_TEST(test_arp_reply_updates_expired_entry)
{
    struct arp_packet arp_reply;
    uint32_t reply_ip = 0xC0A80003; /* 192.168.0.3 */
    uint8_t old_mac[6] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15};
    /* Sender MAC must be unicast (group bit 0) or arp_recv drops the frame */
    uint8_t new_mac[6] = {0x20, 0x22, 0x23, 0x24, 0x25, 0x26};
    struct wolfIP s;

    memset(&arp_reply, 0, sizeof(arp_reply));
    wolfIP_init(&s);
    mock_link_init(&s);

    s.last_tick = 200000U;
    s.arp.neighbors[0].ip = reply_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    s.arp.neighbors[0].ts = 0;
    memcpy(s.arp.neighbors[0].mac, old_mac, 6);

    /* The update happens only in answer to a request we sent. */
    arp_pending_record(&s, TEST_PRIMARY_IF, reply_ip);

    arp_reply.htype = ee16(1);
    arp_reply.ptype = ee16(0x0800);
    arp_reply.hlen = 6;
    arp_reply.plen = 4;
    arp_reply.opcode = ee16(ARP_REPLY);
    arp_reply.sip = ee32(reply_ip);
    memcpy(arp_reply.sma, new_mac, 6);

    arp_recv(&s, TEST_PRIMARY_IF, &arp_reply, sizeof(arp_reply));

    ck_assert_mem_eq(s.arp.neighbors[0].mac, new_mac, 6);
}
END_TEST

START_TEST(test_wolfip_getdev_ex_api)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll_def;
    wolfIP_init(&s);
    ll_def = wolfIP_getdev(&s);
    ck_assert_ptr_nonnull(ll_def);
    ck_assert_uint_eq(ll_def->mtu, LINK_MTU);
    ck_assert_ptr_eq(ll_def, wolfIP_getdev_ex(&s, TEST_PRIMARY_IF));
#if WOLFIP_ENABLE_LOOPBACK
    ck_assert_ptr_ne(ll_def, wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF));
    ck_assert_uint_eq(wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF)->mtu, LINK_MTU);
#endif
    ck_assert_ptr_null(wolfIP_getdev_ex(&s, WOLFIP_MAX_INTERFACES));
}
END_TEST

START_TEST(test_wolfip_ll_at_and_ipconf_at_invalid)
{
    struct wolfIP s;

    wolfIP_init(&s);

    ck_assert_ptr_eq(wolfIP_ll_at(NULL, 0), NULL);
    ck_assert_ptr_eq(wolfIP_ll_at(&s, s.if_count), NULL);
    ck_assert_ptr_eq(wolfIP_ipconf_at(NULL, 0), NULL);
    ck_assert_ptr_eq(wolfIP_ipconf_at(&s, s.if_count), NULL);
}
END_TEST

START_TEST(test_wolfip_ll_frame_mtu_enforces_minimum)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev(&s);
    ck_assert_ptr_nonnull(ll);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, LINK_MTU_MIN - 1U), 0);
    ck_assert_uint_eq(wolfIP_ll_frame_mtu(ll), LINK_MTU_MIN);
}
END_TEST

START_TEST(test_transport_capacity_helpers_cover_guard_paths)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct tsocket ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    ck_assert_int_eq(tx_has_writable_space(NULL), 0);

    memset(&ts, 0, sizeof(ts));
    ts.proto = WI_IPPROTO_ICMP;
    fifo_init(&ts.sock.udp.txbuf, ts.txmem, TXBUF_SIZE);
    ck_assert_int_ne(tx_has_writable_space(&ts), 0);
    ts.proto = 0;
    ck_assert_int_eq(tx_has_writable_space(&ts), 0);

    ck_assert_uint_eq(wolfIP_ll_frame_mtu(NULL), LINK_MTU);
    ll->mtu = 0;
    ck_assert_uint_eq(wolfIP_ll_frame_mtu(ll), LINK_MTU);
    ll->mtu = LINK_MTU + 128U;
    ck_assert_uint_eq(wolfIP_ll_frame_mtu(ll), LINK_MTU);
    ll->mtu = 1U;
    ck_assert_uint_eq(wolfIP_ll_frame_mtu(ll), LINK_MTU_MIN);

    ck_assert_uint_eq(wolfIP_socket_ip_mtu(NULL), 0U);
    ck_assert_uint_eq(wolfIP_socket_tcp_mss(NULL), 0U);
    ck_assert_uint_eq(tcp_cc_mss(NULL), TCP_MSS_MAX);
    ck_assert_uint_eq(tcp_tx_payload_cap(NULL), 0U);

    memset(&ts, 0, sizeof(ts));
    ts.proto = WI_IPPROTO_TCP;
    ck_assert_uint_eq(wolfIP_socket_ip_mtu(&ts), 0U);
    ck_assert_uint_eq(wolfIP_socket_tcp_mss(&ts), 0U);
    ck_assert_uint_eq(tcp_cc_mss(&ts), TCP_MSS_MAX);
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), 0U);

    ts.S = &s;
    ts.if_idx = TEST_PRIMARY_IF;
    ll->mtu = LINK_MTU;
    ts.sock.tcp.peer_mss = 1000U;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), 1000U);
    ts.proto = WI_IPPROTO_UDP;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), wolfIP_socket_tcp_mss(&ts) - TCP_OPTIONS_LEN);
    ts.proto = WI_IPPROTO_TCP;
    ts.sock.tcp.peer_mss = 0U;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), wolfIP_socket_tcp_mss(&ts) - TCP_OPTIONS_LEN);
    ll->mtu = ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + TCP_OPTIONS_LEN;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), 0U);
}
END_TEST

/* RFC 6691 section 2: the peer's MSS excludes TCP options, so the sender must
 * shrink the data length by the options it adds (the 12-byte timestamp). */
START_TEST(test_tcp_tx_payload_cap_subtracts_ts_option_from_peer_mss)
{
    struct wolfIP s;
    struct tsocket ts;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    ll->mtu = LINK_MTU;

    memset(&ts, 0, sizeof(ts));
    ts.proto = WI_IPPROTO_TCP;
    ts.S = &s;
    ts.if_idx = TEST_PRIMARY_IF;

    ts.sock.tcp.peer_mss = 1400U;
    ts.sock.tcp.ts_enabled = 0;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), 1400U);
    ts.sock.tcp.ts_enabled = 1;
    ck_assert_uint_eq(tcp_tx_payload_cap(&ts), 1400U - TCP_OPTIONS_LEN);

    /* PPPoE-style peer MSS 1452: options + payload must stay within it. */
    ts.sock.tcp.peer_mss = 1452U;
    ck_assert_uint_le(tcp_tx_payload_cap(&ts) + TCP_OPTIONS_LEN, 1452U);
}
END_TEST

START_TEST(test_tx_has_writable_space_icmp_accepts_minimal_packet)
{
    struct tsocket ts;

    memset(&ts, 0, sizeof(ts));
    ts.proto = WI_IPPROTO_ICMP;
    fifo_init(&ts.sock.udp.txbuf, ts.txmem, TXBUF_SIZE);

    /* Exact room for one descriptor plus the minimal queued ICMP frame. */
    ts.sock.udp.txbuf.size =
        (uint32_t)(sizeof(struct pkt_desc) + sizeof(struct wolfIP_icmp_packet));

    ck_assert_int_ne(tx_has_writable_space(&ts), 0);
}
END_TEST

START_TEST(test_wolfip_if_for_local_ip_single_interface_falls_back_to_zero)
{
    struct wolfIP s;
    int found = 7;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.if_count = 1;

    ck_assert_uint_eq(wolfIP_if_for_local_ip(&s, IPADDR_ANY, &found), 0U);
    ck_assert_int_eq(found, 0);
}
END_TEST

START_TEST(test_wolfip_mtu_set_get_api)
{
    struct wolfIP s;
    uint32_t mtu = 0;

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_mtu_set(NULL, TEST_PRIMARY_IF, 128U), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_mtu_set(&s, WOLFIP_MAX_INTERFACES, 128U), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_mtu_get(NULL, TEST_PRIMARY_IF, &mtu), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_mtu_get(&s, WOLFIP_MAX_INTERFACES, &mtu), -WOLFIP_EINVAL);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, NULL), -WOLFIP_EINVAL);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, 256U), 0);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, 256U);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, LINK_MTU_MIN - 1U), 0);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, LINK_MTU_MIN);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, LINK_MTU + 1U), 0);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, LINK_MTU);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, 0), 0);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, LINK_MTU);
}
END_TEST

START_TEST(test_ip_is_local_conf_variants)
{
    struct ipconf conf;
    ip4 addr = 0x0A000001U;

    ck_assert_int_eq(ip_is_local_conf(NULL, addr), 0);

    memset(&conf, 0, sizeof(conf));
    conf.ip = addr;
    conf.mask = 0;
    ck_assert_int_eq(ip_is_local_conf(&conf, addr), 1);
}
END_TEST

START_TEST(test_wolfip_ip_is_multicast_variants)
{
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xE0000001U), 1);  /* 224.0.0.1 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xE1000001U), 1);  /* 225.0.0.1 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xEF000001U), 1);  /* 239.0.0.1 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xEFFFFFFFU), 1);  /* 239.255.255.255 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xDFFFFFFFU), 0);  /* 223.255.255.255 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0xF0000000U), 0);  /* 240.0.0.0 */
    ck_assert_int_eq(wolfIP_ip_is_multicast(0x0A000001U), 0);  /* 10.0.0.1 */
}
END_TEST

START_TEST(test_wolfip_ip_is_broadcast_variants)
{
    struct wolfIP s;

    ck_assert_int_eq(wolfIP_ip_is_broadcast(NULL, 0xFFFFFFFFU), 1);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(NULL, 0x0A000001U), 0);

    setup_stack_with_two_ifaces(&s, 0x0A000001U, 0xC0A80101U);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A0000FFU), 1);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0xC0A801FFU), 1);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A000001U), 0);
}
END_TEST

START_TEST(test_wolfip_ip_is_broadcast_skips_unsuitable_configs)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.if_count = 2;
    s.ipconf[0].ip = 0x0A000001U;
    s.ipconf[0].mask = 0xFFFFFFFFU;
    s.ipconf[1].ip = IPADDR_ANY;
    s.ipconf[1].mask = 0xFFFFFF00U;

    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A0000FFU), 0);
}
END_TEST

START_TEST(test_wolfip_ip_is_broadcast_skips_zero_mask)
{
    struct wolfIP s;

    wolfIP_init(&s);
    s.if_count = 1;
    s.ipconf[0].ip = 0x0A000001U;
    s.ipconf[0].mask = 0U;

    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0xFFFFFFFFU), 1);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A0000FFU), 0);
}
END_TEST

START_TEST(test_wolfip_ip_is_broadcast_skips_slash31)
{
    struct wolfIP s;

    /* RFC 3021: both addresses of a /31 are hosts, none is a broadcast. */
    wolfIP_init(&s);
    s.if_count = 1;
    s.ipconf[0].ip = 0x0A000000U;
    s.ipconf[0].mask = 0xFFFFFFFEU;
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A000000U), 0);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A000001U), 0);

    s.ipconf[0].ip = 0x0A000001U;
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A000000U), 0);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0x0A000001U), 0);
    ck_assert_int_eq(wolfIP_ip_is_broadcast(&s, 0xFFFFFFFFU), 1);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_wolfip_loopback_defaults)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    struct wolfIP_ll_dev *hw;
    ip4 ip = 0, mask = 0, gw = 0;

    wolfIP_init(&s);

    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);
    ck_assert_ptr_nonnull(loop->send);
    ck_assert_ptr_eq(loop->poll, wolfIP_loopback_poll);
    ck_assert_uint_eq(loop->mac[0], 0x02);

    wolfIP_ipconfig_get_ex(&s, TEST_LOOPBACK_IF, &ip, &mask, &gw);
    ck_assert_uint_eq(ip, 0x7F000001U);
    ck_assert_uint_eq(mask, 0xFF000000U);
    ck_assert_uint_eq(gw, 0U);

    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0x0A0000FEU);
    wolfIP_ipconfig_get_ex(&s, TEST_PRIMARY_IF, &ip, &mask, &gw);
    ck_assert_uint_eq(ip, 0x0A000001U);
    ck_assert_uint_eq(mask, 0xFFFFFF00U);
    ck_assert_uint_eq(gw, 0x0A0000FEU);

    hw = wolfIP_getdev(&s);
    ck_assert_ptr_eq(hw, wolfIP_getdev_ex(&s, TEST_PRIMARY_IF));
}
END_TEST

START_TEST(test_wolfip_loopback_send_paths)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    ck_assert_int_eq(wolfIP_loopback_send(NULL, frame, sizeof(frame)), -1);
    ck_assert_int_eq(wolfIP_loopback_send(loop, NULL, sizeof(frame)), -1);
    /* Fill the queue, each slot enqueue returns the byte count. */
    for (unsigned int i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                         (int)sizeof(frame));
    }
    /* Next send must return -WOLFIP_EAGAIN because the queue is full. */
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                     -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_wolfip_loopback_poll_paths)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t tx[16];
    uint8_t rx[16];

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    memset(tx, 0x5A, sizeof(tx));
    memset(rx, 0, sizeof(rx));

    ck_assert_int_eq(wolfIP_loopback_poll(NULL, rx, sizeof(rx)), 0);
    ck_assert_int_eq(wolfIP_loopback_poll(loop, NULL, sizeof(rx)), 0);
    ck_assert_int_eq(wolfIP_loopback_poll(loop, rx, sizeof(rx)), 0);

    ck_assert_int_eq(wolfIP_loopback_send(loop, tx, sizeof(tx)), (int)sizeof(tx));
    ck_assert_int_eq(wolfIP_loopback_poll(loop, rx, sizeof(rx)), (int)sizeof(rx));
    ck_assert_mem_eq(rx, tx, sizeof(tx));
    ck_assert_int_eq(wolfIP_loopback_poll(loop, rx, sizeof(rx)), 0);
}
END_TEST

START_TEST(test_wolfip_loopback_poll_keeps_pending_on_short_buffer)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t tx[16];
    uint8_t rx[16];

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    memset(tx, 0xC3, sizeof(tx));
    memset(rx, 0, sizeof(rx));

    ck_assert_int_eq(wolfIP_loopback_send(loop, tx, sizeof(tx)), (int)sizeof(tx));
    ck_assert_int_eq(wolfIP_loopback_poll(loop, rx, sizeof(rx) - 1U), 0);
    ck_assert_int_eq(wolfIP_loopback_poll(loop, rx, sizeof(rx)), (int)sizeof(rx));
    ck_assert_mem_eq(rx, tx, sizeof(tx));
}
END_TEST

START_TEST(test_wolfip_loopback_send_drops_oversize)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[LINK_MTU + 8];

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    memset(frame, 0xAB, sizeof(frame));
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, (uint32_t)sizeof(frame)), 0);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_LOOPBACK_IF, LINK_MTU_MIN - 1U), 0);
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, (uint32_t)sizeof(frame)), 0);
}
END_TEST

START_TEST(test_wolfip_loopback_send_queue_full_returns_eagain)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};
    uint8_t rx[IP_MTU_MAX];

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    /* Fill the queue completely. */
    for (unsigned int i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        frame[0] = (uint8_t)i;
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                         (int)sizeof(frame));
    }

    /* Queue-full must return -WOLFIP_EAGAIN, not 0. */
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                     -WOLFIP_EAGAIN);

    /* Drain one slot and verify we can enqueue again. */
    ck_assert_int_gt(wolfIP_loopback_poll(loop, rx, sizeof(rx)), 0);
    frame[0] = 0xFF;
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                     (int)sizeof(frame));

    /* Queue is full again — must get -WOLFIP_EAGAIN once more. */
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                     -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_wolfip_loopback_send_rejects_null_args)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[4] = {0};

    wolfIP_init(&s);
    mock_link_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    ck_assert_int_eq(wolfIP_loopback_send(NULL, frame, sizeof(frame)), -1);
    ck_assert_int_eq(wolfIP_loopback_send(loop, NULL, sizeof(frame)), -1);
}
END_TEST
#endif

START_TEST(test_wolfip_send_port_unreachable_ignores_missing_link_sender)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_ip_packet orig;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    memset(&orig, 0, sizeof(orig));
    last_frame_sent_size = 0;

    wolfIP_send_port_unreachable(&s, WOLFIP_MAX_INTERFACES, &orig);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    ll->send = NULL;
    wolfIP_send_port_unreachable(&s, TEST_PRIMARY_IF, &orig);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_wolfip_send_port_unreachable_non_ethernet_skips_eth_filter)
{
    struct wolfIP s;
    uint8_t orig_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *orig = (struct wolfIP_ip_packet *)orig_buf;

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

    memset(orig_buf, 0, sizeof(orig_buf));
    orig->ver_ihl = 0x45;
    orig->len = ee16(TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT);
    orig->src = ee32(0x0A000002U);

    wolfIP_send_port_unreachable(&s, TEST_PRIMARY_IF, orig);
    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(IP_HEADER_LEN + ICMP_DEST_UNREACH_SIZE));

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
}
END_TEST

START_TEST(test_wolfip_send_port_unreachable_sets_df)
{
    struct wolfIP s;
    uint8_t orig_buf[ETH_HEADER_LEN + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT];
    struct wolfIP_ip_packet *orig = (struct wolfIP_ip_packet *)orig_buf;
    struct wolfIP_icmp_dest_unreachable_packet *reply;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    memset(orig_buf, 0, sizeof(orig_buf));
    orig->ver_ihl = 0x45;
    orig->src = ee32(0x0A000002U);
    orig->dst = ee32(0x0A000001U);

    wolfIP_send_port_unreachable(&s, TEST_PRIMARY_IF, orig);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    reply = (struct wolfIP_icmp_dest_unreachable_packet *)last_frame_sent;
    ck_assert_uint_eq(ee16(reply->ip.flags_fo) & 0x4000U, 0x4000U);
}
END_TEST

START_TEST(test_wolfip_send_port_unreachable_quotes_no_more_than_datagram)
{
    struct wolfIP s;
    uint8_t orig_buf[ETH_HEADER_LEN + 24];
    struct wolfIP_ip_packet *orig = (struct wolfIP_ip_packet *)orig_buf;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    memset(orig_buf, 0, sizeof(orig_buf));
    orig->ver_ihl = 0x45;
    orig->len = ee16(24); /* 20-byte IP header + 4-byte UDP header */
    orig->src = ee32(0x0A000002U);
    orig->dst = ee32(0x0A000001U);

    wolfIP_send_port_unreachable(&s, TEST_PRIMARY_IF, orig);
    /* The quoted part is the 24-byte datagram, not the usual ihl + 8:
     * the frame is ETH + 20 + 8 + 24. */
    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + 24));
}
END_TEST

START_TEST(test_tcp_adv_win_clamps_and_applies_window_scale)
{
    struct tsocket ts;
    uint32_t space;

    memset(&ts, 0, sizeof(ts));
    queue_init(&ts.sock.tcp.rxbuf, ts.rxmem, RXBUF_SIZE, 0);
    ts.sock.tcp.rxbuf.size = 70000U;
    ts.sock.tcp.ws_enabled = 1;
    ts.sock.tcp.rcv_wscale = 1;
    space = queue_space((struct queue *)&ts.sock.tcp.rxbuf);

    ck_assert_uint_eq(tcp_adv_win(&ts, 0), 0xFFFFU);
    ck_assert_uint_eq(tcp_adv_win(&ts, 1), (uint16_t)(space >> 1));
}
END_TEST

/* RFC 9293 3.8.6.2.2 (MUST-39): after the receive buffer filled up and a zero
 * window was advertised, small application reads must not reopen the window
 * (SWS avoidance); only once min(RCV.BUFF/2, MSS) is free does it advance. */
START_TEST(test_tcp_recv_sws_avoidance_holds_window_edge)
{
    struct wolfIP s;
    struct tsocket *ts;
    static uint8_t data[RXBUF_SIZE];
    uint8_t rd[2048];
    uint32_t thresh;
    ip4 local_ip = 0x0A000001U;
    ip4 remote_ip = 0x0A0000A1U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->local_ip = local_ip;
    ts->remote_ip = remote_ip;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->sock.tcp.ack = 1000;
    ts->sock.tcp.seq = 2000;
    ts->sock.tcp.snd_una = 2000;
    ts->sock.tcp.peer_mss = 1460;
    ts->sock.tcp.tmr_rto = NO_TIMER;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);

    /* Peer fills the whole receive buffer; we advertise a zero window. */
    memset(data, 0x5a, sizeof(data));
    ck_assert_int_eq(queue_insert(&ts->sock.tcp.rxbuf, data,
        ts->sock.tcp.ack, RXBUF_SIZE - 1), 0);
    ts->sock.tcp.ack += RXBUF_SIZE - 1;
    ck_assert_uint_eq(tcp_adv_win(ts, 1), 0U);

    thresh = RXBUF_SIZE / 2;
    if (thresh > 1460U)
        thresh = 1460U;

    /* A 1-byte read frees no useful space: no window update. */
    ck_assert_int_eq(wolfIP_sock_recv(&s, MARK_TCP_SOCKET | 0, rd, 1, 0), 1);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.tcp.txbuf), NULL);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 0U);
    ck_assert_uint_eq(tcp_adv_win(ts, 1), 0U);

    /* Reading up to the threshold reopens the window. */
    ck_assert_int_eq(wolfIP_sock_recv(&s, MARK_TCP_SOCKET | 0, rd,
        thresh - 1, 0), (int)(thresh - 1));
    ck_assert(fifo_peek(&ts->sock.tcp.txbuf) != NULL ||
              ts->sock.tcp.ack_retry_pending);
    ck_assert_uint_eq(tcp_adv_win(ts, 1), thresh);
}
END_TEST

/* RFC 9293 3.8.6 (SHLD-14): a receiver SHOULD NOT shrink the window. With a
 * non-zero window scale, accepting a number of bytes that is not a multiple of
 * 2^shift must not make the rounded advertised window pull the right edge left. */
START_TEST(test_tcp_adv_win_scaled_right_edge_does_not_shrink)
{
    struct tsocket ts;
    static uint8_t data[8];
    uint32_t edge;

    memset(&ts, 0, sizeof(ts));
    ts.sock.tcp.state = TCP_ESTABLISHED;
    ts.sock.tcp.ack = 1000;
    ts.sock.tcp.peer_mss = 1460;
    ts.sock.tcp.ws_enabled = 1;
    ts.sock.tcp.rcv_wscale = 2;
    queue_init(&ts.sock.tcp.rxbuf, ts.rxmem, RXBUF_SIZE, ts.sock.tcp.ack);

    (void)tcp_adv_win(&ts, 1);
    edge = ts.sock.tcp.rcv_edge;

    memset(data, 0x5a, sizeof(data));
    ck_assert_int_eq(queue_insert(&ts.sock.tcp.rxbuf, data, ts.sock.tcp.ack, 1), 0);
    ts.sock.tcp.ack += 1;
    (void)tcp_adv_win(&ts, 1);
    ck_assert(!tcp_seq_lt(ts.sock.tcp.rcv_edge, edge));
    edge = ts.sock.tcp.rcv_edge;

    ck_assert_int_eq(queue_insert(&ts.sock.tcp.rxbuf, data, ts.sock.tcp.ack, 3), 0);
    ts.sock.tcp.ack += 3;
    (void)tcp_adv_win(&ts, 1);
    ck_assert(!tcp_seq_lt(ts.sock.tcp.rcv_edge, edge));
}
END_TEST

START_TEST(test_tcp_segment_acceptable_zero_window_and_overlap_cases)
{
    struct tsocket ts;
    struct wolfIP_tcp_seg seg;
    uint32_t wnd;

    memset(&ts, 0, sizeof(ts));
    memset(&seg, 0, sizeof(seg));
    queue_init(&ts.sock.tcp.rxbuf, ts.rxmem, RXBUF_SIZE, 100U);
    ts.sock.tcp.ack = 100U;

    ts.sock.tcp.rxbuf.size = 0U;
    seg.seq = ee32(100U);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 0U), 1);
    seg.seq = ee32(101U);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 0U), 0);
    seg.seq = ee32(100U);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 1U), 0);

    ts.sock.tcp.rxbuf.size = RXBUF_SIZE;
    wnd = queue_space((struct queue *)&ts.sock.tcp.rxbuf);
    ts.sock.tcp.ack = 100U;
    seg.seq = ee32(100U + wnd - 1U);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 2U), 1);
    seg.seq = ee32(99U);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 2U), 1);
    seg.seq = ee32(100U + wnd);
    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 2U), 0);
}
END_TEST

START_TEST(test_tcp_segment_acceptable_counts_syn_in_segment_length)
{
    struct tsocket ts;
    struct wolfIP_tcp_seg seg;

    memset(&ts, 0, sizeof(ts));
    memset(&seg, 0, sizeof(seg));
    queue_init(&ts.sock.tcp.rxbuf, ts.rxmem, RXBUF_SIZE, 100U);
    ts.sock.tcp.ack = 100U;

    ts.sock.tcp.rxbuf.size = RXBUF_SIZE;
    seg.seq = ee32(99U);
    seg.flags = TCP_FLAG_SYN | TCP_FLAG_FIN;

    ck_assert_int_eq(tcp_segment_acceptable(&ts, &seg, 0U), 1);
}
END_TEST

START_TEST(test_wolfip_ipconfig_ex_per_interface)
{
    struct wolfIP s;
    ip4 base_ip = 0x0A000001;
    ip4 base_mask = 0xFFFFFF00;
    ip4 base_gw = 0x0A0000FE;
    ip4 iface_ip = 0x0A000201;
    ip4 iface_mask = 0xFFFF0000;
    ip4 iface_gw = 0x0A0002FE;
    ip4 out_ip = 0, out_mask = 0, out_gw = 0;
    ip4 def_ip = 0, def_mask = 0, def_gw = 0;

    wolfIP_init(&s);
    wolfIP_ipconfig_set(&s, base_ip, base_mask, base_gw);

    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, iface_ip, iface_mask, iface_gw);
    wolfIP_ipconfig_get_ex(&s, TEST_SECOND_IF, &out_ip, &out_mask, &out_gw);

    ck_assert_uint_eq(out_ip, iface_ip);
    ck_assert_uint_eq(out_mask, iface_mask);
    ck_assert_uint_eq(out_gw, iface_gw);

    wolfIP_ipconfig_get(&s, &def_ip, &def_mask, &def_gw);
    ck_assert_uint_eq(def_ip, base_ip);
    ck_assert_uint_eq(def_mask, base_mask);
    ck_assert_uint_eq(def_gw, base_gw);

    wolfIP_ipconfig_set_ex(&s, WOLFIP_MAX_INTERFACES, 0xDEADBEEF, 0xFFFFFFFF, 0x01010101);
    ck_assert_uint_eq(s.ipconf[TEST_SECOND_IF].ip, iface_ip);
    ck_assert_uint_eq(s.ipconf[TEST_SECOND_IF].mask, iface_mask);
    ck_assert_uint_eq(s.ipconf[TEST_SECOND_IF].gw, iface_gw);

    wolfIP_ipconfig_get_ex(&s, TEST_SECOND_IF, NULL, NULL, NULL);
}
END_TEST

START_TEST(test_wolfip_route_lookup_directed_broadcast_uses_owning_interface)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0);

    /* Directed broadcast of the secondary subnet leaves via the secondary. */
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0xC0A801FFU, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(nexthop, 0xC0A801FFU);

    /* Primary subnet broadcast and limited broadcast keep the primary. */
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0x0A0000FFU, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0xFFFFFFFFU, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
}
END_TEST

#if WOLFIP_ENABLE_FORWARDING
START_TEST(test_wolfip_route_table_longest_prefix_match)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFF000000U, 0x0A0000FEU);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0xC0A801FEU);

    ck_assert_int_eq(wolfIP_route_add(&s, TEST_PRIMARY_IF, 0x0A000000U, 8U, 0x0A0000FEU), 0);
    ck_assert_int_eq(wolfIP_route_add(&s, TEST_SECOND_IF, 0x0A010200U, 24U, 0xC0A801FEU), 0);
    ck_assert_uint_eq(wolfIP_route_count(&s), 2U);

    ck_assert_int_eq(wolfIP_route_lookup(&s, 0x0A010203U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(nexthop, 0xC0A801FEU);
}
END_TEST

START_TEST(test_wolfip_route_table_default_route_delete_and_fallback)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFFFFFF00U, 0x0A0000FEU);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0xC0A801FEU);

    ck_assert_int_eq(wolfIP_route_add(&s, TEST_SECOND_IF, 0U, 0U, 0xC0A801FEU), 0);
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0x08080808U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(nexthop, 0xC0A801FEU);

    ck_assert_int_eq(wolfIP_route_delete(&s, TEST_SECOND_IF, 0U, 0U), 0);
    ck_assert_uint_eq(wolfIP_route_count(&s), 0U);
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0x08080808U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
    ck_assert_uint_eq(nexthop, 0x0A0000FEU);
}
END_TEST

START_TEST(test_wolfip_route_table_update_replaces_gateway_without_duplication)
{
    struct wolfIP s;
    struct wolfIP_route_info info;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFFFFFF00U, 0x0A0000FEU);

    ck_assert_int_eq(wolfIP_route_add(&s, TEST_PRIMARY_IF, 0xAC100000U, 12U, 0x0A0000FEU), 0);
    ck_assert_int_eq(wolfIP_route_add(&s, TEST_PRIMARY_IF, 0xAC100000U, 12U, 0x0A0000FDU), 0);
    ck_assert_uint_eq(wolfIP_route_count(&s), 1U);
    ck_assert_int_eq(wolfIP_route_get(&s, 0U, &info), 0);
    ck_assert_uint_eq(info.gateway, 0x0A0000FDU);

    ck_assert_int_eq(wolfIP_route_lookup(&s, 0xAC100123U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
    ck_assert_uint_eq(nexthop, 0x0A0000FDU);
}
END_TEST

START_TEST(test_wolfip_route_table_connected_subnet_beats_broader_static_route)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0xC0A80101U, 0xFFFFFF00U, 0xC0A801FEU);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0x0A000001U, 0xFF000000U, 0x0A0000FEU);

    ck_assert_int_eq(wolfIP_route_add(&s, TEST_SECOND_IF, 0xC0A80000U, 16U, 0x0A0000FEU), 0);
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0xC0A80163U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_PRIMARY_IF);
    ck_assert_uint_eq(nexthop, 0xC0A80163U);
}
END_TEST

/* A static route with the same prefix length as a connected subnet must lose
 * to it even when it is the very first route ever added and sits on a lower
 * interface index. */
START_TEST(test_wolfip_route_table_connected_subnet_beats_equal_prefix_first_static_route)
{
    struct wolfIP s;
    unsigned int if_idx = 0U;
    ip4 nexthop = 0U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set_ex(&s, TEST_PRIMARY_IF, 0x0A000001U, 0xFF000000U, 0x0A0000FEU);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0xC0A801FEU);

    ck_assert_int_eq(wolfIP_route_add(&s, TEST_PRIMARY_IF, 0xC0A80100U, 24U, 0x0A0000FEU), 0);
    ck_assert_int_eq(wolfIP_route_lookup(&s, 0xC0A80163U, &if_idx, &nexthop), 0);
    ck_assert_uint_eq(if_idx, TEST_SECOND_IF);
    ck_assert_uint_eq(nexthop, 0xC0A80163U);
}
END_TEST
#endif

START_TEST(test_wolfip_dns_server_get_returns_value_and_validates_args)
{
    struct wolfIP s;
    ip4 dns = 0xDEADBEEFU;

    wolfIP_init(&s);

    /* NULL stack -> EINVAL, output is untouched. */
    ck_assert_int_eq(wolfIP_dns_server_get(NULL, &dns), -WOLFIP_EINVAL);
    ck_assert_uint_eq(dns, 0xDEADBEEFU);

    /* NULL out pointer -> EINVAL. */
    ck_assert_int_eq(wolfIP_dns_server_get(&s, NULL), -WOLFIP_EINVAL);

    /* Fresh stack: DNS server is zero by default. */
    dns = 0xDEADBEEFU;
    ck_assert_int_eq(wolfIP_dns_server_get(&s, &dns), 0);
    ck_assert_uint_eq(dns, 0U);

    /* After a value has been stashed (DHCP would do this), the getter
     * faithfully returns it. */
    s.dns_server = 0x08080808U;
    ck_assert_int_eq(wolfIP_dns_server_get(&s, &dns), 0);
    ck_assert_uint_eq(dns, 0x08080808U);
}
END_TEST

START_TEST(test_wolfip_recv_ex_multi_interface_arp_reply)
{
    struct wolfIP s;
    struct arp_packet arp_req;
    struct arp_packet *arp_reply;
    uint8_t requester_mac[6] = {0x10, 0x22, 0x33, 0x44, 0x55, 0x66};
    uint8_t iface1_mac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

    memset(&arp_req, 0, sizeof(arp_req));
    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    memset(arp_req.eth.dst, 0xFF, sizeof(arp_req.eth.dst));
    memcpy(arp_req.eth.src, requester_mac, 6);
    arp_req.eth.type = ee16(ETH_TYPE_ARP);
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(ETH_TYPE_IP);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.htype = ee16(1);
    arp_req.ptype = ee16(0x0800);
    arp_req.hlen = 6;
    arp_req.plen = 4;
    arp_req.opcode = ee16(ARP_REQUEST);
    memcpy(arp_req.sma, requester_mac, 6);
    arp_req.sip = ee32(0xC0A80164);
    memset(arp_req.tma, 0, sizeof(arp_req.tma));
    arp_req.tip = ee32(0xC0A80101);

    wolfIP_recv_ex(&s, TEST_SECOND_IF, &arp_req, sizeof(arp_req));

    ck_assert_uint_eq(last_frame_sent_size, sizeof(struct arp_packet));
    arp_reply = (struct arp_packet *)last_frame_sent;
    ck_assert_uint_eq(arp_reply->opcode, ee16(ARP_REPLY));
    ck_assert_mem_eq(arp_reply->eth.src, iface1_mac, 6);
    ck_assert_mem_eq(arp_reply->sma, iface1_mac, 6);
    ck_assert_uint_eq(arp_reply->sip, ee32(s.ipconf[TEST_SECOND_IF].ip));
}
END_TEST

/* Regression: wolfIP_recv_on must reject buffers shorter than ETH_HEADER_LEN
 * before any read of eth->dst/eth->src/eth->type.  Without the guard, the
 * eth-receiving filter callback (and the unicast/broadcast memcmp + eth->type
 * comparison) read past the end of the caller-supplied buffer.  The public
 * wolfIP_recv_ex contract documents no minimum length, so a driver port that
 * forwards a runt frame trips an OOB read on s's working buffer. */
START_TEST(test_wolfip_recv_ex_runt_eth_frame_drops_before_filter)
{
    struct wolfIP s;
    uint8_t *runt = malloc(ETH_HEADER_LEN - 1);
    ck_assert_ptr_nonnull(runt);
    memset(runt, 0, ETH_HEADER_LEN - 1);

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    filter_cb_calls = 0;
    memset(&filter_last_event, 0, sizeof(filter_last_event));
    wolfIP_filter_set_callback(test_filter_cb, NULL);
    wolfIP_filter_set_eth_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_RECEIVING));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, runt, 0);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, runt, 1);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, runt, ETH_HEADER_LEN - 1);

    ck_assert_int_eq(filter_cb_calls, 0);
    ck_assert_uint_eq(last_frame_sent_size, 0);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_eth_mask(0);
    free(runt);
}
END_TEST

START_TEST(test_wolfip_forwarding_basic)
{
    struct wolfIP s;
    uint8_t frame_buf[64];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    struct wolfIP_ip_packet *fwd;
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    uint8_t next_hop_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    uint32_t dest_ip = 0xC0A80164; /* 192.168.1.100 */
    uint8_t initial_ttl = 2;
    uint16_t orig_csum;
    uint16_t expected_csum;

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);
    s.arp.neighbors[0].ip = dest_ip;
    s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
    memcpy(s.arp.neighbors[0].mac, next_hop_mac, 6);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = initial_ttl;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN);
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(dest_ip);
    frame->csum = 0;
    iphdr_set_checksum(frame);
    orig_csum = ee16(frame->csum);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, ETH_HEADER_LEN + IP_HEADER_LEN);

    ck_assert_uint_eq(last_frame_sent_size, sizeof(struct wolfIP_ip_packet));
    fwd = (struct wolfIP_ip_packet *)last_frame_sent;
    ck_assert_mem_eq(fwd->eth.dst, next_hop_mac, 6);
    ck_assert_mem_eq(fwd->eth.src, s.ll_dev[TEST_SECOND_IF].mac, 6);
    ck_assert_uint_eq(fwd->ttl, (uint8_t)(initial_ttl - 1));
    {
        uint32_t sum = orig_csum + 0x0100;
        sum = (sum & 0xFFFF) + (sum >> 16);
        expected_csum = (uint16_t)sum;
        if (expected_csum == 0)
            expected_csum = 0xFFFF;
    }
    ck_assert_uint_eq(ee16(fwd->csum), expected_csum);
}
END_TEST

/* A router must NOT relay transit IP fragments: reassembly is not
 * implemented, and relaying a fragment set lets it bypass the L4 filters
 * (RFC 1858). Every fragment is dropped at arrival, before the forwarding
 * decision. */
START_TEST(test_ip_recv_forwarding_drops_transit_fragments)
{
    struct wolfIP s;
    uint8_t frame_buf[64];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    uint32_t dest_ip = 0xC0A80164; /* 192.168.1.100 */
    uint8_t initial_ttl = 64;

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

    /* First fragment: MF set, offset zero, 8 bytes of payload. */
    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = initial_ttl;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + 8);
    frame->flags_fo = ee16(0x2000U); /* MF=1, offset=0 */
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(dest_ip);
    frame->csum = 0;
    iphdr_set_checksum(frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
            ETH_HEADER_LEN + IP_HEADER_LEN + 8);

    /* Dropped at arrival: nothing relayed, nothing delivered. */
    ck_assert_uint_eq(last_frame_sent_size, 0);

    /* Non-first fragment: MF clear, offset non-zero. Same path. */
    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = initial_ttl;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + 8);
    frame->flags_fo = ee16(0x0001U); /* MF=0, offset=1 (8 bytes) */
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(dest_ip);
    frame->csum = 0;
    iphdr_set_checksum(frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
            ETH_HEADER_LEN + IP_HEADER_LEN + 8);

    /* Dropped at arrival: nothing relayed, nothing delivered. */
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

/* Locally addressed fragments are still dropped: reassembly is not
 * implemented (F-1326), and the fix must not start delivering partial
 * datagrams to local sockets. */
START_TEST(test_ip_recv_forwarding_drops_local_fragment)
{
    struct wolfIP s;
    uint8_t frame_buf[64];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, NULL);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 64;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + 8);
    frame->flags_fo = ee16(0x2000U); /* MF=1, offset=0 */
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(0xC0A80001); /* our own interface 0 address */
    frame->csum = 0;
    iphdr_set_checksum(frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
            ETH_HEADER_LEN + IP_HEADER_LEN + 8);

    /* Dropped: neither forwarded nor delivered. */
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_wolfip_forwarding_ttl_expired)
{
    struct wolfIP s;
    uint8_t frame_buf[64];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    struct wolfIP_icmp_ttl_exceeded_packet *icmp;
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC};
    uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};
    uint32_t dest_ip = 0xC0A80110;

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 1;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN);
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(dest_ip);
    frame->csum = 0;
    iphdr_set_checksum(frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, ETH_HEADER_LEN + IP_HEADER_LEN + 8);

    /* The quote is the declared total length (20), below the 28-byte
     * default. */
    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + ee16(frame->len)));
    icmp = (struct wolfIP_icmp_ttl_exceeded_packet *)last_frame_sent;
    ck_assert_uint_eq(icmp->type, ICMP_TTL_EXCEEDED);
    ck_assert_uint_eq(icmp->code, 0);
    ck_assert_mem_eq(icmp->unused, "\x00\x00\x00\x00", sizeof(icmp->unused));
    ck_assert_mem_eq(icmp->ip.eth.dst, src_mac, 6);
    ck_assert_mem_eq(icmp->ip.eth.src, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    ck_assert_uint_eq(icmp->ip.ttl, 64);
    ck_assert_uint_eq(ee16(icmp->ip.len),
            (uint16_t)(IP_HEADER_LEN + 8 + ee16(frame->len)));
    ck_assert_uint_eq(ee32(icmp->ip.src), s.ipconf[TEST_PRIMARY_IF].ip);
    ck_assert_uint_eq(ee32(icmp->ip.dst), ee32(frame->src));
    ck_assert_mem_eq(icmp->orig_packet,
            ((uint8_t *)frame) + ETH_HEADER_LEN,
            ee16(frame->len) < TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT ?
            ee16(frame->len) : TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT);
    ck_assert_uint_eq(frame->ttl, 1); /* original packet should remain unchanged */
}
END_TEST

/* Regression: an ICMP error message MUST NOT trigger another ICMP error
 * (RFC 1812 sec 4.3.2.7, RFC 1122 sec 3.2.2). When forwarding an ICMP error
 * datagram (type 3, 4, 5, 11, 12) whose TTL has reached 1, wolfIP must
 * silently drop it instead of emitting a Time Exceeded reply to the source. */
START_TEST(test_regression_forwarding_no_ttl_exceeded_for_icmp_error)
{
    struct wolfIP s;
    uint8_t frame_buf[64];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC};
    uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};
    uint32_t dest_ip = 0xC0A80110;
    /* The ICMP error types that must not provoke a Time Exceeded reply. */
    uint8_t icmp_error_types[5] = {ICMP_DEST_UNREACH, 4 /* Source Quench */,
            5 /* Redirect */, ICMP_TTL_EXCEEDED, 12 /* Parameter Problem */};
    unsigned int t;

    for (t = 0; t < 5; t++) {
        wolfIP_init(&s);
        mock_link_init(&s);
        mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
        wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
        wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(frame->eth.src, src_mac, 6);
        frame->eth.type = ee16(ETH_TYPE_IP);
        frame->ver_ihl = 0x45;
        frame->ttl = 1;
        frame->proto = WI_IPPROTO_ICMP;
        frame->len = ee16(IP_HEADER_LEN + 8);
        frame->src = ee32(0xC0A800AA);
        frame->dst = ee32(dest_ip);
        /* Embedded ICMP message: type is the first byte of the IP payload. */
        frame->data[0] = icmp_error_types[t];
        frame->csum = 0;
        iphdr_set_checksum(frame);

        memset(last_frame_sent, 0, sizeof(last_frame_sent));
        last_frame_sent_size = 0;

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                ETH_HEADER_LEN + IP_HEADER_LEN + 8);

        /* No Time Exceeded (or any other frame) may be emitted. */
        ck_assert_uint_eq(last_frame_sent_size, 0);
    }

    /* Positive control: a non-error ICMP message (Echo Request, type 8) is a
     * query, not an error, so a TTL-expired forward of it must STILL produce a
     * Time Exceeded. This guards against an over-broad fix that suppresses the
     * reply for every ICMP packet rather than only ICMP error messages. */
    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);
    wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101, 0xFFFFFF00, 0);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, src_mac, 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 1;
    frame->proto = WI_IPPROTO_ICMP;
    frame->len = ee16(IP_HEADER_LEN + 8);
    frame->src = ee32(0xC0A800AA);
    frame->dst = ee32(dest_ip);
    frame->data[0] = ICMP_ECHO_REQUEST;
    frame->csum = 0;
    iphdr_set_checksum(frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
            ETH_HEADER_LEN + IP_HEADER_LEN + 8);

    ck_assert_uint_eq(last_frame_sent_size,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_TTL_EXCEEDED_SIZE));
    ck_assert_uint_eq(
            ((struct wolfIP_icmp_ttl_exceeded_packet *)last_frame_sent)->type,
            ICMP_TTL_EXCEEDED);
}
END_TEST

START_TEST(test_loopback_dest_not_forwarded)
{
    struct wolfIP s;
    struct wolfIP_ip_packet frame;
    uint8_t src_mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, NULL);
    wolfIP_ipconfig_set(&s, 0xC0A80001, 0xFFFFFF00, 0);

    memset(&frame, 0, sizeof(frame));
    memcpy(frame.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame.eth.src, src_mac, 6);
    frame.eth.type = ee16(ETH_TYPE_IP);
    frame.ver_ihl = 0x45;
    frame.ttl = 64;
    frame.proto = WI_IPPROTO_UDP;
    frame.len = ee16(IP_HEADER_LEN);
    frame.src = ee32(0x0A000002U);
    frame.dst = ee32(0x7F000001U);
    frame.csum = 0;
    iphdr_set_checksum(&frame);

    memset(last_frame_sent, 0, sizeof(last_frame_sent));
    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, &frame, sizeof(frame));

    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_regression_forwarding_rpf_drops_spoofed_source)
{
    /* 127/8 is intentionally absent here, since ip_recv drops it earlier via the
     * martian-source guard pinned by
     * test_regression_loopback_source_dropped_on_non_loopback_iface, so it
     * never reaches the forwarding-RPF path this test is meant to pin. */
    static const ip4 spoofed_sources[] = {
        0xA9FE0001U, /* 169.254.0.1; link-local */
        0xC0A80132U  /* 192.168.1.50; in TEST_SECOND_IF's subnet, wrong ingress */
    };
    unsigned int i;
    uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    uint8_t next_hop_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    uint32_t dest_ip = 0xC0A80164U; /* 192.168.1.100; on TEST_SECOND_IF */

    for (i = 0; i < sizeof(spoofed_sources) / sizeof(spoofed_sources[0]); i++) {
        struct wolfIP s;
        uint8_t frame_buf[64];
        struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;

        wolfIP_init(&s);
        mock_link_init(&s);
        mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
        wolfIP_ipconfig_set(&s, 0xC0A80001U, 0xFFFFFF00U, 0);
        wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0);
        s.arp.neighbors[0].ip = dest_ip;
        s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
        memcpy(s.arp.neighbors[0].mac, next_hop_mac, 6);

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(frame->eth.src, src_mac, 6);
        frame->eth.type = ee16(ETH_TYPE_IP);
        frame->ver_ihl = 0x45;
        frame->ttl = 64;
        frame->proto = WI_IPPROTO_UDP;
        frame->len = ee16(IP_HEADER_LEN);
        frame->src = ee32(spoofed_sources[i]);
        frame->dst = ee32(dest_ip);
        frame->csum = 0;
        iphdr_set_checksum(frame);

        memset(last_frame_sent, 0, sizeof(last_frame_sent));
        last_frame_sent_size = 0;

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                       ETH_HEADER_LEN + IP_HEADER_LEN);

        ck_assert_uint_eq(last_frame_sent_size, 0);
    }
}
END_TEST

START_TEST(test_regression_forwarding_drops_source_routed_packet)
{
    static const uint8_t opt_types[] = { 0x83U, 0x89U }; /* LSRR, SSRR */
    static const uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    static const uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    static const uint8_t next_hop_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    static const uint32_t dest_ip = 0xC0A80164U; /* 192.168.1.100 on TEST_SECOND_IF */
    unsigned int i;

    for (i = 0; i < sizeof(opt_types) / sizeof(opt_types[0]); i++) {
        struct wolfIP s;
        uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 4];
        struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
        uint8_t *opts = frame_buf + ETH_HEADER_LEN + IP_HEADER_LEN;

        wolfIP_init(&s);
        mock_link_init(&s);
        mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
        wolfIP_ipconfig_set(&s, 0xC0A80001U, 0xFFFFFF00U, 0);
        wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0);
        s.arp.neighbors[0].ip = dest_ip;
        s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
        memcpy(s.arp.neighbors[0].mac, next_hop_mac, 6);

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(frame->eth.src, src_mac, 6);
        frame->eth.type = ee16(ETH_TYPE_IP);
        frame->ver_ihl = 0x46; /* IHL=6, 24-byte header */
        frame->ttl = 64;
        frame->proto = WI_IPPROTO_UDP;
        frame->len = ee16(IP_HEADER_LEN + 4);
        frame->src = ee32(0xC0A800AAU); /* in TEST_PRIMARY_IF subnet, passes RPF */
        frame->dst = ee32(dest_ip);

        opts[0] = opt_types[i];
        opts[1] = 3;     /* option length */
        opts[2] = 4;     /* pointer (RFC 791) */
        opts[3] = 0x00;  /* end-of-options padding */
        fix_ip_checksum_with_hlen(frame, (uint16_t)(IP_HEADER_LEN + 4));

        memset(last_frame_sent, 0, sizeof(last_frame_sent));
        last_frame_sent_size = 0;

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                       (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 4));

        ck_assert_uint_eq(last_frame_sent_size, 0);
    }
}
END_TEST

/* A source route hidden behind an option with an illegal length byte (< 2) must
 * still be caught, so the packet is never relayed with its options intact. The
 * router answers the source with a Parameter Problem pointing at the
 * malformed option (RFC 1122 3.2.2.4) instead of a silent drop. */
START_TEST(test_regression_forwarding_drops_source_route_behind_undersized_option)
{
    static const uint8_t opt_types[] = { 0x83U, 0x89U }; /* LSRR, SSRR */
    static const uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    static const uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    static const uint8_t next_hop_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    static const uint32_t dest_ip = 0xC0A80164U; /* 192.168.1.100 on TEST_SECOND_IF */
    static const uint32_t src_ip = 0xC0A800AAU; /* in TEST_PRIMARY_IF subnet, passes RPF */
    unsigned int i;

    for (i = 0; i < sizeof(opt_types) / sizeof(opt_types[0]); i++) {
        struct wolfIP s;
        uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 12];
        struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
        uint8_t *opts = frame_buf + ETH_HEADER_LEN + IP_HEADER_LEN;

        wolfIP_init(&s);
        mock_link_init(&s);
        mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
        wolfIP_ipconfig_set(&s, 0xC0A80001U, 0xFFFFFF00U, 0);
        wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0);
        s.arp.neighbors[0].ip = dest_ip;
        s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
        memcpy(s.arp.neighbors[0].mac, next_hop_mac, 6);

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(frame->eth.src, src_mac, 6);
        frame->eth.type = ee16(ETH_TYPE_IP);
        frame->ver_ihl = 0x48; /* IHL=8, 32-byte header */
        frame->ttl = 64;
        frame->proto = WI_IPPROTO_UDP;
        frame->len = ee16(IP_HEADER_LEN + 12);
        frame->src = ee32(src_ip);
        frame->dst = ee32(dest_ip);

        opts[0]  = 0x44;          /* Timestamp */
        opts[1]  = 1;             /* illegal: an option is at least type + length */
        opts[2]  = opt_types[i];  /* source route hidden behind the stub */
        opts[3]  = 7;             /* type + length + pointer + one route entry */
        opts[4]  = 4;             /* pointer (RFC 791) */
        opts[5]  = 192; opts[6] = 168; opts[7] = 1; opts[8] = 200;
        opts[9]  = 0x00;          /* end-of-options padding */
        opts[10] = 0x00;
        opts[11] = 0x00;
        fix_ip_checksum_with_hlen(frame, (uint16_t)(IP_HEADER_LEN + 12));

        memset(last_frame_sent, 0, sizeof(last_frame_sent));
        last_frame_sent_size = 0;

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                       (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 12));

        /* Never relayed: the single frame out is the Parameter Problem reply
         * to the datagram's source, not a copy of the datagram. */
        ck_assert_uint_eq(last_frame_sent_size,
                (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + 32));
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 9], WI_IPPROTO_ICMP);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN],
                ICMP_PARAM_PROBLEM);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN + 1], 0);
        /* Pointer: the malformed option type byte, offset 20 from the IP
         * header start. */
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN + 4],
                IP_HEADER_LEN);
        /* Addressed to the datagram's source. */
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 16], (src_ip >> 24) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 17], (src_ip >> 16) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 18], (src_ip >> 8) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 19], src_ip & 0xFF);
    }
}
END_TEST

/* A malformed source-route option (LSRR/SSRR with an illegal length byte)
 * must be reported with a Parameter Problem on the transit path, not silently
 * dropped by the source-route policy. The source-route drop only applies to
 * well-formed source routes; a malformed option is malformed regardless of
 * type, so the length is validated before the type is acted on. */
START_TEST(test_regression_forwarding_malformed_source_route_param_problem)
{
    static const uint8_t opt_types[] = { 0x83U, 0x89U }; /* LSRR, SSRR */
    static const uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    static const uint8_t iface1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    static const uint8_t next_hop_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    static const uint32_t dest_ip = 0xC0A80164U; /* 192.168.1.100 on TEST_SECOND_IF */
    static const uint32_t src_ip = 0xC0A800AAU; /* in TEST_PRIMARY_IF subnet, passes RPF */
    unsigned int i;

    for (i = 0; i < sizeof(opt_types) / sizeof(opt_types[0]); i++) {
        struct wolfIP s;
        uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 12];
        struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
        uint8_t *opts = frame_buf + ETH_HEADER_LEN + IP_HEADER_LEN;

        wolfIP_init(&s);
        mock_link_init(&s);
        mock_link_init_idx(&s, TEST_SECOND_IF, iface1_mac);
        wolfIP_ipconfig_set(&s, 0xC0A80001U, 0xFFFFFF00U, 0);
        wolfIP_ipconfig_set_ex(&s, TEST_SECOND_IF, 0xC0A80101U, 0xFFFFFF00U, 0);
        s.arp.neighbors[0].ip = dest_ip;
        s.arp.neighbors[0].if_idx = TEST_SECOND_IF;
        memcpy(s.arp.neighbors[0].mac, next_hop_mac, 6);

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(frame->eth.src, src_mac, 6);
        frame->eth.type = ee16(ETH_TYPE_IP);
        frame->ver_ihl = 0x48; /* IHL=8, 32-byte header */
        frame->ttl = 64;
        frame->proto = WI_IPPROTO_UDP;
        frame->len = ee16(IP_HEADER_LEN + 12);
        frame->src = ee32(src_ip);
        frame->dst = ee32(dest_ip);

        /* A source-route option with an illegal length byte (< 2): the type
         * says LSRR/SSRR but the option is malformed. */
        opts[0]  = opt_types[i]; /* LSRR or SSRR */
        opts[1]  = 1;            /* illegal: an option is at least type + length */
        opts[2]  = 0x00;         /* end-of-options padding */
        opts[3]  = 0x00;
        opts[4]  = 0x00;
        opts[5]  = 0x00;
        opts[6]  = 0x00;
        opts[7]  = 0x00;
        opts[8]  = 0x00;
        opts[9]  = 0x00;
        opts[10] = 0x00;
        opts[11] = 0x00;
        fix_ip_checksum_with_hlen(frame, (uint16_t)(IP_HEADER_LEN + 12));

        memset(last_frame_sent, 0, sizeof(last_frame_sent));
        last_frame_sent_size = 0;

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                       (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 12));

        /* The malformed source route is reported with a Parameter Problem,
         * not silently dropped by the source-route policy. */
        ck_assert_uint_eq(last_frame_sent_size,
                (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + 8 + 32));
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 9], WI_IPPROTO_ICMP);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN],
                ICMP_PARAM_PROBLEM);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN + 1], 0);
        /* Pointer: the malformed source-route type byte, offset 20 from the
         * IP header start. */
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + IP_HEADER_LEN + 4],
                IP_HEADER_LEN);
        /* Addressed to the datagram's source. */
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 16], (src_ip >> 24) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 17], (src_ip >> 16) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 18], (src_ip >> 8) & 0xFF);
        ck_assert_uint_eq(last_frame_sent[ETH_HEADER_LEN + 19], src_ip & 0xFF);
    }
}
END_TEST

START_TEST(test_regression_loopback_source_dropped_on_non_loopback_iface)
{
    static const ip4 spoofed_loopback_sources[] = {
        0x7F000001U, /* 127.0.0.1 */
        0x7F0000FEU, /* 127.0.0.254 */
        0x7FFFFFFEU  /* 127.255.255.254 (high end of 127/8) */
    };
    static const uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    static const uint32_t local_ip = 0x0A000001U; /* 10.0.0.1 */
    static const uint16_t local_port = 1234;
    unsigned int i;

    for (i = 0; i < sizeof(spoofed_loopback_sources) /
                    sizeof(spoofed_loopback_sources[0]); i++) {
        struct wolfIP s;
        struct tsocket *ts;
        uint8_t frame_buf[sizeof(struct wolfIP_udp_datagram)];
        struct wolfIP_udp_datagram *udp =
                (struct wolfIP_udp_datagram *)frame_buf;
        uint32_t frame_len =
                (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN);

        wolfIP_init(&s);
        mock_link_init(&s);
        s.dhcp_state = DHCP_OFF;
        wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

        ts = udp_new_socket(&s);
        ck_assert_ptr_nonnull(ts);
        ts->src_port = local_port;
        ts->local_ip = local_ip;

        memset(frame_buf, 0, sizeof(frame_buf));
        memcpy(udp->ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
        memcpy(udp->ip.eth.src, src_mac, 6);
        udp->ip.eth.type = ee16(ETH_TYPE_IP);
        udp->ip.ver_ihl = 0x45;
        udp->ip.ttl = 64;
        udp->ip.proto = WI_IPPROTO_UDP;
        udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
        udp->ip.src = ee32(spoofed_loopback_sources[i]);
        udp->ip.dst = ee32(local_ip);
        udp->ip.csum = 0;
        iphdr_set_checksum(&udp->ip);
        udp->src_port = ee16(9999);
        udp->dst_port = ee16(local_port);
        udp->len = ee16(UDP_HEADER_LEN);
        udp->csum = 0; /* RFC 768: zero csum skips verification */

        wolfIP_recv_ex(&s, TEST_PRIMARY_IF, udp, frame_len);

        /* The spoofed-loopback datagram
         * must not surface to recvfrom. */
        ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    }
}
END_TEST

START_TEST(test_regression_icmp_echo_request_non_local_dst_no_reply)
{
    /* RFC 1122 section 3.2.2.6: ICMP echo replies are only for requests destined to
     * the responding host. Without a destination check in icmp_input, an
     * L2-adjacent attacker can frame eth.dst = wolfIP's MAC, ip.src = victim_A,
     * ip.dst = victim_B (neither owned by wolfIP, neither broadcast nor
     * multicast). wolfIP would swap src/dst and emit an echo reply with
     * ip.src = victim_B back at the original eth.src; turning the stack into
     * a small reflector with attacker-controllable source IP. tcp_input and
     * udp_try_recv already enforce destination-matching; this pins the
     * equivalent for the ICMP echo path. */
    struct wolfIP s;
    uint8_t frame_buf[sizeof(struct wolfIP_icmp_packet)];
    struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)frame_buf;
    static const uint8_t src_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    static const uint32_t local_ip   = 0x0A000001U; /* 10.0.0.1 */
    static const uint32_t spoofed_src = 0xC0000201U; /* 192.0.2.1 (TEST-NET-1) */
    static const uint32_t spoofed_dst = 0xC6336401U; /* 198.51.100.1 (TEST-NET-2) */
    uint32_t frame_len =
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(icmp->ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(icmp->ip.eth.src, src_mac, 6);
    icmp->ip.eth.type = ee16(ETH_TYPE_IP);
    icmp->ip.ver_ihl = 0x45;
    icmp->ip.ttl = 64;
    icmp->ip.proto = WI_IPPROTO_ICMP;
    icmp->ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN);
    icmp->ip.src = ee32(spoofed_src);
    icmp->ip.dst = ee32(spoofed_dst);
    icmp->ip.csum = 0;
    iphdr_set_checksum(&icmp->ip);
    icmp->type = ICMP_ECHO_REQUEST;
    icmp->code = 0;
    icmp->csum = 0;
    icmp->csum = ee16(icmp_checksum(icmp, ICMP_HEADER_LEN));

    last_frame_sent_size = 0;

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame_buf, frame_len);

    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

/* wolfSSL IO glue tests */
START_TEST(test_wolfssl_io_ctx_registers_callbacks)
{
    struct wolfIP s;
    WOLFSSL_CTX ctx;

    memset(&ctx, 0, sizeof(ctx));
    reset_wolfssl_io_state();
    wolfSSL_SetIO_wolfIP_CTX(&ctx, &s);

    ck_assert_ptr_eq(g_ctx_recv_cb, wolfIP_io_recv);
    ck_assert_ptr_eq(g_ctx_send_cb, wolfIP_io_send);
    ck_assert_ptr_eq(g_last_ctx, &ctx);
    ck_assert_ptr_eq(wolfIP_lookup_stack(&ctx), &s);
}
END_TEST

START_TEST(test_wolfssl_io_setio_success)
{
    struct wolfIP s;
    WOLFSSL_CTX ctx;
    WOLFSSL ssl;
    int ret;
    struct wolfip_io_desc *desc;

    memset(&ctx, 0, sizeof(ctx));
    memset(&ssl, 0, sizeof(ssl));
    ssl.ctx = &ctx;

    reset_wolfssl_io_state();
    wolfSSL_SetIO_wolfIP_CTX(&ctx, &s);
    ret = wolfSSL_SetIO_wolfIP(&ssl, 7);
    ck_assert_int_eq(ret, 0);
    ck_assert_ptr_nonnull(ssl.rctx);
    ck_assert_ptr_eq(ssl.rctx, ssl.wctx);
    ck_assert_ptr_eq(g_last_read_ctx, ssl.rctx);
    ck_assert_ptr_eq(g_last_write_ctx, ssl.wctx);
    desc = (struct wolfip_io_desc *)ssl.rctx;
    ck_assert_int_eq(desc->fd, 7);
    ck_assert_ptr_eq(desc->stack, &s);
}
END_TEST

START_TEST(test_wolfssl_io_setio_invalid_ssl)
{
    reset_wolfssl_io_state();
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(NULL, 1), -1);
}
END_TEST

START_TEST(test_wolfssl_io_setio_invalid_ctx)
{
    WOLFSSL ssl;
    memset(&ssl, 0, sizeof(ssl));
    reset_wolfssl_io_state();
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&ssl, 1), -1);
}
END_TEST

START_TEST(test_wolfssl_io_setio_invalid_fd)
{
    struct wolfIP s;
    WOLFSSL_CTX ctx;
    WOLFSSL ssl;

    memset(&ctx, 0, sizeof(ctx));
    memset(&ssl, 0, sizeof(ssl));
    ssl.ctx = &ctx;
    reset_wolfssl_io_state();
    wolfSSL_SetIO_wolfIP_CTX(&ctx, &s);
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&ssl, -1), -1);
}
END_TEST

START_TEST(test_wolfssl_io_setio_no_stack)
{
    WOLFSSL_CTX ctx;
    WOLFSSL ssl;

    memset(&ctx, 0, sizeof(ctx));
    memset(&ssl, 0, sizeof(ssl));
    ssl.ctx = &ctx;
    reset_wolfssl_io_state();
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&ssl, 4), WOLFSSL_CBIO_ERR_GENERAL);
}
END_TEST

/* Regression for F-5781: io_descs[] slots must be released on teardown, or the
 * static pool is exhausted after MAX_WOLFIP_CTX sessions and every later TLS
 * handshake fails (unauthenticated DoS). */
START_TEST(test_wolfssl_io_cleanup_frees_slot)
{
    struct wolfIP s;
    WOLFSSL_CTX ctx;
    WOLFSSL ssl[MAX_WOLFIP_CTX];
    WOLFSSL extra;
    int i;

    memset(&ctx, 0, sizeof(ctx));
    memset(ssl, 0, sizeof(ssl));
    memset(&extra, 0, sizeof(extra));
    reset_wolfssl_io_state();
    wolfSSL_SetIO_wolfIP_CTX(&ctx, &s);

    /* Fill every slot in the pool. */
    for (i = 0; i < MAX_WOLFIP_CTX; i++) {
        ssl[i].ctx = &ctx;
        ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&ssl[i], 10 + i), 0);
    }

    /* Pool exhausted: a new session cannot be set up. */
    extra.ctx = &ctx;
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&extra, 99), -1);

    /* Tearing down one session must release its slot and clear its IO ctx. */
    wolfSSL_CleanupIO_wolfIP(&ssl[0]);
    ck_assert_ptr_null(ssl[0].rctx);
    ck_assert_ptr_null(ssl[0].wctx);

    /* The freed slot is now reusable. */
    ck_assert_int_eq(wolfSSL_SetIO_wolfIP(&extra, 99), 0);
}
END_TEST

START_TEST(test_wolfssl_io_recv_behaviors)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[8];
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;

    reset_wolfssl_io_state();
    test_recv_ret = -WOLFIP_EAGAIN;
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_READ);

    /* -1 is the torn-down ("not established") case: it must be a fatal close,
     * not a retryable WANT_READ, or wolfSSL spins on a dead connection. */
    test_recv_ret = -1;
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_CONN_CLOSE);

    test_recv_ret = 0;
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_CONN_CLOSE);

    memset(test_recv_fill, 0, sizeof(test_recv_fill));
    test_recv_fill[0] = 0xA1;
    test_recv_fill[1] = 0xB2;
    test_recv_fill_len = 2;
    test_recv_ret = 2;
    memset(buf, 0, sizeof(buf));
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, 2);
    ck_assert_int_eq((unsigned char)buf[0], 0xA1);
    ck_assert_int_eq((unsigned char)buf[1], 0xB2);
}
END_TEST

START_TEST(test_wolfssl_io_recv_invalid_desc)
{
    char buf[4];
    int ret;

    reset_wolfssl_io_state();
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), NULL);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_GENERAL);
}
END_TEST

START_TEST(test_wolfssl_io_recv_fragmented_sequence)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[4];
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    reset_wolfssl_io_state();

    test_recv_fill[0] = 0xAA;
    test_recv_fill_len = 1;
    test_recv_ret = 1;
    memset(buf, 0, sizeof(buf));
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq((unsigned char)buf[0], 0xAA);

    test_recv_fill[0] = 0xBB;
    test_recv_fill_len = 1;
    test_recv_ret = 1;
    ret = wolfIP_io_recv(NULL, buf + 1, (int)(sizeof(buf) - 1), &desc);
    ck_assert_int_eq(ret, 1);
    ck_assert_int_eq((unsigned char)buf[1], 0xBB);
}
END_TEST

START_TEST(test_wolfssl_io_recv_respects_buffer_size)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[2];
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    reset_wolfssl_io_state();

    test_recv_fill[0] = 0x11;
    test_recv_fill[1] = 0x22;
    test_recv_fill[2] = 0x33;
    test_recv_fill_len = 3;
    test_recv_ret = 2;
    memset(buf, 0, sizeof(buf));
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, 2);
    ck_assert_int_eq((unsigned char)buf[0], 0x11);
    ck_assert_int_eq((unsigned char)buf[1], 0x22);
}
END_TEST

START_TEST(test_wolfssl_io_recv_want_read_keeps_buffer)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[3] = {0x5A, 0x5A, 0x5A};
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    reset_wolfssl_io_state();

    test_recv_ret = -WOLFIP_EAGAIN;
    ret = wolfIP_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_READ);
    ck_assert_mem_eq(buf, "\x5A\x5A\x5A", 3);
}
END_TEST

START_TEST(test_wolfssl_io_recv_alternating_eagain_short_reads)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[6];
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    reset_wolfssl_io_state();

    test_recv_fill[0] = 0x01;
    test_recv_fill[1] = 0x02;
    test_recv_fill[2] = 0x03;
    test_recv_fill[3] = 0x04;
    test_recv_fill[4] = 0x05;
    test_recv_fill[5] = 0x06;
    test_recv_steps_len = 5;
    test_recv_steps[0] = -WOLFIP_EAGAIN;
    test_recv_steps[1] = 2;
    test_recv_steps[2] = -WOLFIP_EAGAIN;
    test_recv_steps[3] = 2;
    test_recv_steps[4] = 2;

    memset(buf, 0, sizeof(buf));
    ret = wolfIP_io_recv(NULL, buf, 2, &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_READ);

    ret = wolfIP_io_recv(NULL, buf, 2, &desc);
    ck_assert_int_eq(ret, 2);
    ck_assert_int_eq((unsigned char)buf[0], 0x01);
    ck_assert_int_eq((unsigned char)buf[1], 0x02);

    ret = wolfIP_io_recv(NULL, buf + 2, 2, &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_READ);

    ret = wolfIP_io_recv(NULL, buf + 2, 2, &desc);
    ck_assert_int_eq(ret, 2);
    ck_assert_int_eq((unsigned char)buf[2], 0x03);
    ck_assert_int_eq((unsigned char)buf[3], 0x04);

    ret = wolfIP_io_recv(NULL, buf + 4, 2, &desc);
    ck_assert_int_eq(ret, 2);
    ck_assert_int_eq((unsigned char)buf[4], 0x05);
    ck_assert_int_eq((unsigned char)buf[5], 0x06);
}
END_TEST

START_TEST(test_wolfssl_io_send_behaviors)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;

    reset_wolfssl_io_state();
    test_send_ret = -WOLFIP_EAGAIN;
    ret = wolfIP_io_send(NULL, buf, 4, &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_WRITE);

    /* -1 is the torn-down ("not established") case: it must be a fatal close,
     * not a retryable WANT_WRITE, or wolfSSL spins on a dead connection. */
    test_send_ret = -1;
    ret = wolfIP_io_send(NULL, buf, 4, &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_CONN_CLOSE);

    test_send_ret = 0;
    ret = wolfIP_io_send(NULL, buf, 4, &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_CONN_CLOSE);

    test_send_capture_len = 4;
    test_send_ret = 4;
    memset(test_send_capture, 0, sizeof(test_send_capture));
    ret = wolfIP_io_send(NULL, buf, 4, &desc);
    ck_assert_int_eq(ret, 4);
    ck_assert_int_eq(test_send_last_len, 4);
    ck_assert_mem_eq(test_send_capture, buf, 4);
}
END_TEST

START_TEST(test_wolfssl_io_send_want_write_keeps_buffer)
{
    struct wolfIP s;
    struct wolfip_io_desc desc;
    char buf[3] = {0x6B, 0x6B, 0x6B};
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    reset_wolfssl_io_state();

    test_send_ret = -WOLFIP_EAGAIN;
    ret = wolfIP_io_send(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_WANT_WRITE);
    ck_assert_mem_eq(buf, "\x6B\x6B\x6B", 3);
}
END_TEST

START_TEST(test_wolfssl_io_send_invalid_desc)
{
    char buf[4] = {0};
    int ret;

    reset_wolfssl_io_state();
    ret = wolfIP_io_send(NULL, buf, sizeof(buf), NULL);
    ck_assert_int_eq(ret, WOLFSSL_CBIO_ERR_GENERAL);
}
END_TEST

START_TEST(test_wolfssh_io_send_behaviors)
{
    struct wolfIP s;
    struct wolfssh_io_desc desc;
    char buf[4] = {0x11, 0x22, 0x33, 0x44};
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    desc.fd = 4;
    desc.in_use = 1;

    reset_wolfssh_io_state();
    test_send_ret = -WOLFIP_EAGAIN;
    ret = wolfssh_io_send(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_WANT_WRITE);

    /* -1 is the torn-down ("not established", peer RST) case from
     * wolfIP_sock_sendto: it must be a fatal close, not a retryable
     * WANT_WRITE, or wolfSSH spins on a dead connection and never frees the
     * io_desc slot (unauthenticated DoS). */
    test_send_ret = -1;
    ret = wolfssh_io_send(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_CONN_CLOSE);

    test_send_ret = 0;
    ret = wolfssh_io_send(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_CONN_CLOSE);

    test_send_ret = 4;
    ret = wolfssh_io_send(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, 4);
}
END_TEST

START_TEST(test_wolfssh_io_recv_behaviors)
{
    struct wolfIP s;
    struct wolfssh_io_desc desc;
    char buf[4];
    int ret;

    memset(&desc, 0, sizeof(desc));
    desc.stack = &s;
    desc.fd = 4;
    desc.in_use = 1;

    reset_wolfssh_io_state();
    test_recv_ret = -WOLFIP_EAGAIN;
    ret = wolfssh_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_WANT_READ);

    /* -1 is the torn-down ("not established", peer RST) case from
     * wolfIP_sock_recvfrom: it must be a fatal close, not a retryable
     * WANT_READ, or wolfSSH spins on a dead connection and the SSH handshake
     * state machine is wedged in KEY_EXCHANGE forever (unauthenticated DoS). */
    test_recv_ret = -1;
    ret = wolfssh_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_CONN_CLOSE);

    test_recv_ret = 0;
    ret = wolfssh_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, WS_CBIO_ERR_CONN_CLOSE);

    test_recv_ret = 4;
    ret = wolfssh_io_recv(NULL, buf, sizeof(buf), &desc);
    ck_assert_int_eq(ret, 4);
}
END_TEST

START_TEST(test_tcp_listen_rejects_wrong_interface)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80001U;
    const ip4 secondary_ip = 0xC0A80101U;
    const uint16_t listen_port = 12345;
    int listen_fd;
    struct wolfIP_sockaddr_in addr;
    struct tsocket *listener;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    listen_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(listen_fd)];

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(listen_port);
    addr.sin_addr.s_addr = ee32(primary_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd, (struct wolfIP_sockaddr *)&addr, sizeof(addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    inject_tcp_syn(&s, TEST_SECOND_IF, secondary_ip, listen_port);

    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);
    ck_assert_int_eq(listener->events & CB_EVENT_READABLE, 0);
}
END_TEST

START_TEST(test_tcp_listen_accepts_bound_interface)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80002U;
    const ip4 secondary_ip = 0xC0A80101U;
    const uint16_t listen_port = 23456;
    int listen_fd;
    struct wolfIP_sockaddr_in addr;
    struct tsocket *listener;
    struct tsocket *client;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    listen_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(listen_fd)];

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(listen_port);
    addr.sin_addr.s_addr = ee32(secondary_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd, (struct wolfIP_sockaddr *)&addr, sizeof(addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    inject_tcp_syn(&s, TEST_SECOND_IF, secondary_ip, listen_port);

    ck_assert_int_eq(listener->sock.tcp.state, TCP_SYN_RCVD);
    ck_assert_uint_eq(listener->local_ip, secondary_ip);
    ck_assert_uint_eq(listener->if_idx, TEST_SECOND_IF);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_fd, NULL, NULL), -WOLFIP_EAGAIN);
    client = parked_child(&s, listen_fd);
    ck_assert_ptr_nonnull(client);
    ck_assert_uint_eq(client->local_ip, secondary_ip);
    ck_assert_uint_eq(client->bound_local_ip, secondary_ip);
    /* After accept(), socket stays in SYN_RCVD until final ACK. */
    ck_assert_int_eq(client->sock.tcp.state, TCP_SYN_RCVD);
}
END_TEST

/* F-10281: a listener bound to a specific local address must only match
 * segments addressed to that address. The SYN path already validates
 * bound_local_ip, but a non-SYN segment for the same port and a different
 * local address on the same host overwrites the listener's
 * if_idx/last_pkt_ttl/peer_rwnd and sets matched (suppressing the RFC 793
 * unmatched RST) before any address validation. A segment for the bound
 * address must still match, so the check is not over-restricting. */
START_TEST(test_tcp_listen_requires_matching_local_ip)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80002U;
    const ip4 secondary_ip = 0xC0A80101U;
    const uint16_t listen_port = 23456;
    int listen_fd;
    struct wolfIP_sockaddr_in addr;
    struct tsocket *listener;
    uint8_t ttl_before;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    listen_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(listen_fd)];

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(listen_port);
    addr.sin_addr.s_addr = ee32(secondary_ip);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd, (struct wolfIP_sockaddr *)&addr, sizeof(addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);
    ck_assert_uint_eq(listener->bound_local_ip, secondary_ip);
    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);
    ttl_before = listener->last_pkt_ttl;

    /* (1) A non-SYN segment for the same port but a different local address
     * must not mutate the listener's bookkeeping. */
    inject_tcp_segment(&s, TEST_PRIMARY_IF, 0x0A0000A1U, primary_ip, 40000,
                       listen_port, 100, 0, 0);
    ck_assert_uint_eq(listener->last_pkt_ttl, ttl_before);

    /* (2) A SYN for the bound address still matches (not over-restricted). */
    inject_tcp_segment(&s, TEST_SECOND_IF, 0x0A0000A2U, secondary_ip, 40000,
                       listen_port, 200, 0, TCP_FLAG_SYN);
    ck_assert_uint_eq(listener->last_pkt_ttl, 64);
}
END_TEST

START_TEST(test_tcp_listen_accepts_any_interface)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80005U;
    const ip4 secondary_ip = 0xC0A80105U;
    const uint16_t listen_port = 34567;
    int listen_fd;
    struct wolfIP_sockaddr_in addr;
    struct tsocket *listener;
    struct tsocket *client;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    listen_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(listen_fd, 0);
    listener = &s.tcpsockets[SOCKET_UNMARK(listen_fd)];

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(listen_port);
    addr.sin_addr.s_addr = ee32(IPADDR_ANY);
    ck_assert_int_eq(wolfIP_sock_bind(&s, listen_fd, (struct wolfIP_sockaddr *)&addr, sizeof(addr)), 0);
    ck_assert_int_eq(wolfIP_sock_listen(&s, listen_fd, 1), 0);

    inject_tcp_syn(&s, TEST_SECOND_IF, secondary_ip, listen_port);

    ck_assert_int_eq(listener->sock.tcp.state, TCP_SYN_RCVD);
    ck_assert_uint_eq(listener->local_ip, secondary_ip);
    ck_assert_uint_eq(listener->if_idx, TEST_SECOND_IF);

    ck_assert_int_eq(wolfIP_sock_accept(&s, listen_fd, NULL, NULL), -WOLFIP_EAGAIN);
    client = parked_child(&s, listen_fd);
    ck_assert_ptr_nonnull(client);
    ck_assert_uint_eq(client->local_ip, secondary_ip);
    /* After accept(), socket stays in SYN_RCVD until final ACK. */
    ck_assert_int_eq(client->sock.tcp.state, TCP_SYN_RCVD);
}
END_TEST

START_TEST(test_sock_connect_selects_local_ip_multi_if)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80009U;
    const ip4 secondary_ip = 0xC0A80109U;
    const ip4 remote_primary = 0xC0A800AAU;
    const ip4 remote_secondary = 0xC0A801A1U;
    int udp_fd;
    int tcp_fd;
    struct wolfIP_sockaddr_in dst;
    struct tsocket *ts;
    int ret;

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    udp_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(udp_fd, 0);
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = ee16(5555);
    dst.sin_addr.s_addr = ee32(remote_secondary);
    ck_assert_int_eq(wolfIP_sock_connect(&s, udp_fd, (struct wolfIP_sockaddr *)&dst, sizeof(dst)), 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_fd)];
    ck_assert_uint_eq(ts->local_ip, secondary_ip);
    ck_assert_uint_eq(ts->if_idx, TEST_SECOND_IF);

    tcp_fd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    ck_assert_int_ge(tcp_fd, 0);
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = ee16(8080);
    dst.sin_addr.s_addr = ee32(remote_primary);
    ret = wolfIP_sock_connect(&s, tcp_fd, (struct wolfIP_sockaddr *)&dst, sizeof(dst));
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_fd)];
    ck_assert_uint_eq(ts->local_ip, primary_ip);
    ck_assert_uint_eq(ts->if_idx, TEST_PRIMARY_IF);
}
END_TEST


// Test for `transport_checksum` calculation
START_TEST(test_transport_checksum) {
    union transport_pseudo_header ph;
    struct wolfIP_tcp_seg tcp_data;
    uint16_t checksum;
    memset(&ph, 0, sizeof(ph));
    memset(&tcp_data, 0, sizeof(tcp_data));

    // Set up pseudo-header values for test
    ph.ph.src = 0xc0a80101; // 192.168.1.1
    ph.ph.dst = 0xc0a80102; // 192.168.1.2
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(20); // TCP header length (without options)

    // Test with a simple TCP header with src/dst ports and no data
    tcp_data.src_port = ee16(12345);
    tcp_data.dst_port = ee16(80);
    tcp_data.seq = ee32(1);
    tcp_data.ack = ee32(0);
    tcp_data.hlen = 5; // offset=5 (20 bytes)
    tcp_data.flags = TCP_FLAG_SYN; // SYN
    tcp_data.win = ee16(65535);

    checksum = transport_checksum(&ph, &tcp_data.src_port);
    ck_assert_msg(checksum != 0, "Transport checksum should not be zero");
}
END_TEST

// Test for `iphdr_set_checksum` calculation
START_TEST(test_iphdr_set_checksum) {
    struct wolfIP_ip_packet ip;
    memset(&ip, 0, sizeof(ip));

    ip.ver_ihl = 0x45;
    ip.tos = 0;
    ip.len = ee16(20);
    ip.id = ee16(1);
    ip.flags_fo = 0;
    ip.ttl = 64;
    ip.proto = WI_IPPROTO_TCP;
    ip.src = ee32(0xc0a80101); // 192.168.1.1
    ip.dst = ee32(0xc0a80102); // 192.168.1.2

    iphdr_set_checksum(&ip);
    ck_assert_msg(ip.csum != 0, "IP header checksum should not be zero");
}
END_TEST

/* F-5490: iphdr_set_checksum must produce a valid checksum regardless of any
 * stale value already in ip->csum, and must be idempotent under repeated calls
 * (the setter clears the field itself rather than relying on the caller). */
START_TEST(test_iphdr_set_checksum_idempotent_with_stale_csum) {
    struct wolfIP_ip_packet ip;
    memset(&ip, 0, sizeof(ip));

    ip.ver_ihl = 0x45;
    ip.tos = 0;
    ip.len = ee16(20);
    ip.id = ee16(1);
    ip.flags_fo = 0;
    ip.ttl = 64;
    ip.proto = WI_IPPROTO_TCP;
    ip.src = ee32(0xc0a80101);
    ip.dst = ee32(0xc0a80102);
    ip.csum = ee16(0xBEEF); /* stale, nonzero checksum left by the caller */

    iphdr_set_checksum(&ip);
    ck_assert_int_eq(iphdr_verify_checksum(&ip), 0);

    /* Running it again over the now-populated header must still verify. */
    iphdr_set_checksum(&ip);
    ck_assert_int_eq(iphdr_verify_checksum(&ip), 0);
}
END_TEST

/* Independent RFC 1071 checksum: 16-bit big-endian words summed one byte
 * pair at a time, an odd last byte padded with zero. Returns the checksum
 * as the 16-bit value of the field in network byte order. */
static uint16_t csum_ref_rfc1071(const uint8_t *p, uint32_t len)
{
    uint32_t sum = 0;
    uint32_t i;

    for (i = 0; i + 1U < len; i += 2U)
        sum += ((uint32_t)p[i] << 8) | p[i + 1U];
    if ((len & 1U) != 0U)
        sum += (uint32_t)p[len - 1U] << 8;
    while ((sum >> 16) != 0U)
        sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)~sum;
}

#define CSUM_REF_MAX_LEN    1600U

static void csum_ref_fill(uint8_t *buf, uint32_t len, uint32_t seed)
{
    uint32_t i;

    for (i = 0; i < len; i++) {
        seed = seed * 1103515245U + 12345U;
        buf[i] = (uint8_t)(seed >> 16);
    }
}

/* csum_add() sums host-order 32-bit words; check it against the byte-wise
 * reference for every length up to a full frame at every alignment, with
 * random data and with all-ones data (the most carries). */
START_TEST(test_csum_add_matches_rfc1071_reference)
{
    static uint8_t buf[CSUM_REF_MAX_LEN + 4U];
    uint32_t pattern;
    uint32_t off;
    uint32_t len;
    uint16_t got;
    uint16_t want;

    for (pattern = 0; pattern < 2U; pattern++) {
        if (pattern == 0U)
            csum_ref_fill(buf, sizeof(buf), 0x1234U);
        else
            memset(buf, 0xFF, sizeof(buf));
        for (off = 0; off < 4U; off++) {
            for (len = 0; len <= CSUM_REF_MAX_LEN; len++) {
                got = csum_fold(csum_add(0, buf + off, len));
                want = csum_ref_rfc1071(buf + off, len);
                ck_assert_msg(got == want,
                    "pattern %u off %u len %u: 0x%04x, want 0x%04x",
                    (unsigned)pattern, (unsigned)off, (unsigned)len,
                    (unsigned)got, (unsigned)want);
            }
        }
    }
}
END_TEST

/* A sum built from two csum_add() calls, the first of even length (as
 * transport_checksum() adds the pseudo header and then the segment), equals
 * the checksum of the whole buffer. */
START_TEST(test_csum_add_split_matches_rfc1071_reference)
{
    static uint8_t buf[CSUM_REF_MAX_LEN + 4U];
    static const uint32_t lens[] = { 1U, 2U, 3U, 12U, 13U, 33U, 64U, 65U,
                                     577U, 1499U, 1500U, CSUM_REF_MAX_LEN };
    uint32_t off;
    uint32_t i;
    uint32_t k;
    uint16_t got;
    uint16_t want;

    csum_ref_fill(buf, sizeof(buf), 0xBEEFU);
    for (off = 0; off < 4U; off++) {
        for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
            want = csum_ref_rfc1071(buf + off, lens[i]);
            for (k = 0; k <= lens[i]; k += 2U) {
                got = csum_fold(csum_add(csum_add(0, buf + off, k),
                                         buf + off + k, lens[i] - k));
                ck_assert_msg(got == want,
                    "off %u len %u split %u: 0x%04x, want 0x%04x",
                    (unsigned)off, (unsigned)lens[i], (unsigned)k,
                    (unsigned)got, (unsigned)want);
            }
        }
    }
}
END_TEST

/* Known IPv4 header: 45 00 00 73 00 00 40 00 40 11 .. .. c0 a8 00 01
 * c0 a8 00 c7 has the checksum b8 61. */
START_TEST(test_iphdr_set_checksum_known_vector)
{
    static const uint8_t hdr[IP_HEADER_LEN] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0xAB, 0xCD, 0xC0, 0xA8, 0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7
    };
    struct wolfIP_ip_packet ip;
    const uint8_t *csum;

    memset(&ip, 0, sizeof(ip));
    memcpy(&ip.ver_ihl, hdr, sizeof(hdr));
    iphdr_set_checksum(&ip);
    csum = (const uint8_t *)&ip.csum;
    ck_assert_uint_eq(csum[0], 0xB8);
    ck_assert_uint_eq(csum[1], 0x61);
    ck_assert_int_eq(iphdr_verify_checksum(&ip), 0);
}
END_TEST

/* UDP datagrams with odd and even payload lengths: transport_checksum()
 * over the pseudo header and the datagram matches the reference over the
 * same bytes laid out in order, and verifies once stored. */
START_TEST(test_transport_checksum_matches_rfc1071_reference)
{
    static const uint32_t payload_lens[] = { 0U, 1U, 2U, 3U, 7U, 100U,
                                             1471U, 1472U };
    uint8_t dgram[UDP_HEADER_LEN + 1472U];
    uint8_t whole[12U + sizeof(dgram)];
    union transport_pseudo_header ph;
    uint32_t i;
    uint32_t len;
    uint16_t got;
    uint16_t want;

    for (i = 0; i < sizeof(payload_lens) / sizeof(payload_lens[0]); i++) {
        len = UDP_HEADER_LEN + payload_lens[i];
        csum_ref_fill(dgram, sizeof(dgram), 0x5A5AU + i);
        dgram[4] = (uint8_t)(len >> 8);     /* UDP length */
        dgram[5] = (uint8_t)len;
        dgram[6] = 0;                       /* checksum field */
        dgram[7] = 0;

        memset(&ph, 0, sizeof(ph));
        ph.ph.src = ee32(0xC0A80101U);
        ph.ph.dst = ee32(0xC0A80102U);
        ph.ph.proto = WI_IPPROTO_UDP;
        ph.ph.len = ee16((uint16_t)len);

        memcpy(whole, ph.buf, sizeof(ph.buf));
        memcpy(whole + sizeof(ph.buf), dgram, len);
        want = csum_ref_rfc1071(whole, (uint32_t)sizeof(ph.buf) + len);
        got = transport_checksum(&ph, dgram);
        ck_assert_msg(got == want, "payload %u: 0x%04x, want 0x%04x",
                      (unsigned)payload_lens[i], (unsigned)got,
                      (unsigned)want);

        dgram[6] = (uint8_t)(got >> 8);
        dgram[7] = (uint8_t)got;
        ck_assert_int_eq(transport_verify_checksum(&ph, dgram), 0);
    }
}
END_TEST

// Test for `eth_output_add_header` to add Ethernet headers
START_TEST(test_eth_output_add_header) {
    struct wolfIP_eth_frame eth_frame;
    struct wolfIP S;
    uint8_t test_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&S);
    memset(&eth_frame, 0, sizeof(eth_frame));

    ll = wolfIP_getdev_ex(&S, TEST_PRIMARY_IF);
    memcpy(ll->mac, test_mac, 6);

    eth_output_add_header(&S, TEST_PRIMARY_IF, NULL, &eth_frame, ETH_TYPE_IP);

    ck_assert_mem_eq(eth_frame.dst, "\xff\xff\xff\xff\xff\xff", 6);  // Broadcast
    ck_assert_mem_eq(eth_frame.src, test_mac, 6);
    ck_assert_uint_eq(eth_frame.type, ee16(ETH_TYPE_IP));
}
END_TEST

START_TEST(test_eth_output_add_header_invalid_if)
{
    struct wolfIP_eth_frame eth_frame;
    struct wolfIP S;
    int ret;

    wolfIP_init(&S);
    memset(&eth_frame, 0, sizeof(eth_frame));

    ret = eth_output_add_header(&S, WOLFIP_MAX_INTERFACES, NULL, &eth_frame, ETH_TYPE_IP);
    ck_assert_int_eq(ret, -1);
}
END_TEST

// Test for `ip_output_add_header` to set up IP headers and calculate checksums
START_TEST(test_ip_output_add_header) {
    struct tsocket t;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 40];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    struct wolfIP S;
    int result;
    struct wolfIP_tcp_seg *tcp;

    memset(&t, 0, sizeof(t));
    memset(ip_buf, 0, sizeof(ip_buf));
    wolfIP_init(&S);

    // Setup socket and IP stack parameters
    t.local_ip = 0xc0a80101;   // 192.168.1.1
    t.remote_ip = 0xc0a80102;  // 192.168.1.2
    t.S = &S;

    // Run the function for a TCP packet
    result = ip_output_add_header(&t, ip, WI_IPPROTO_TCP, t.local_ip,
            t.remote_ip, 40);
    ck_assert_int_eq(result, 0);

    // Validate IP header fields
    ck_assert_uint_eq(ip->ver_ihl, 0x45);
    ck_assert_uint_eq(ip->ttl, 64);
    ck_assert_uint_eq(ip->proto, WI_IPPROTO_TCP);
    ck_assert_uint_eq(ip->src, ee32(t.local_ip));
    ck_assert_uint_eq(ip->dst, ee32(t.remote_ip));
    ck_assert_uint_eq(ip->flags_fo, ee16(0x4000));
    ck_assert_msg(ip->csum != 0, "IP header checksum should not be zero");

    // Check the pseudo-header checksum calculation for TCP segment
    tcp = (struct wolfIP_tcp_seg *)ip;
    ck_assert_msg(tcp->csum != 0, "TCP checksum should not be zero");
}
END_TEST

START_TEST(test_ip_output_add_header_icmp)
{
    struct tsocket t;
    uint8_t ip_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 8];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    struct wolfIP S;
    int result;
    struct wolfIP_icmp_packet *icmp;

    memset(&t, 0, sizeof(t));
    memset(ip_buf, 0, sizeof(ip_buf));
    wolfIP_init(&S);

    t.local_ip = 0xc0a80101;
    t.remote_ip = 0xc0a80102;
    t.S = &S;
    t.if_idx = TEST_PRIMARY_IF;
    mock_link_init(&S);

    result = ip_output_add_header(&t, ip, WI_IPPROTO_ICMP, t.local_ip,
            t.remote_ip, IP_HEADER_LEN + ICMP_HEADER_LEN);
    ck_assert_int_eq(result, 0);

    icmp = (struct wolfIP_icmp_packet *)ip;
    ck_assert_msg(icmp->csum != 0, "ICMP checksum should not be zero");
}
END_TEST

START_TEST(test_icmp_socket_send_recv)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 4];
    uint32_t local_ip = 0x0A000001U;
    uint32_t remote_ip = 0x0A000002U;
    struct tsocket *ts;
    struct wolfIP_icmp_packet *sent_pkt;
    uint8_t reply_buf[sizeof(struct wolfIP_icmp_packet) + sizeof(payload)];
    struct wolfIP_icmp_packet *reply = (struct wolfIP_icmp_packet *)reply_buf;
    uint8_t peer_mac[6] = {0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    uint8_t rxbuf[sizeof(payload)];
    struct wolfIP_sockaddr_in from;
    socklen_t from_len = sizeof(from);
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, sizeof(peer_mac));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(sd)];
    ck_assert_uint_gt(fifo_space(&ts->sock.udp.txbuf), (uint32_t)sizeof(payload));
    fifo_init(&ts->sock.udp.txbuf, ts->txmem, TXBUF_SIZE);
    fifo_init(&ts->sock.udp.rxbuf, ts->rxmem, RXBUF_SIZE);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(remote_ip);

    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    payload[1] = 0;
    payload[ICMP_HEADER_LEN] = 'P';
    payload[ICMP_HEADER_LEN + 1] = 'I';
    payload[ICMP_HEADER_LEN + 2] = 'N';
    payload[ICMP_HEADER_LEN + 3] = 'G';

    ret = wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ts = &s.icmpsockets[SOCKET_UNMARK(sd)];
    ck_assert_uint_eq(ts->if_idx, TEST_PRIMARY_IF);

    {
        struct pkt_desc *desc = fifo_peek(&ts->sock.udp.txbuf);
        ck_assert_ptr_nonnull(desc);
        sent_pkt = (struct wolfIP_icmp_packet *)(ts->txmem + desc->pos + sizeof(*desc));
        ck_assert_uint_eq(sent_pkt->type, ICMP_ECHO_REQUEST);
        ck_assert_uint_eq(icmp_echo_id(sent_pkt), ts->src_port);
        fifo_pop(&ts->sock.udp.txbuf);
    }

    memset(reply, 0, sizeof(reply_buf));
    memcpy(reply->ip.eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(reply->ip.eth.src, peer_mac, 6);
    reply->ip.eth.type = ee16(ETH_TYPE_IP);
    reply->ip.ver_ihl = 0x45;
    reply->ip.ttl = 64;
    reply->ip.proto = WI_IPPROTO_ICMP;
    reply->ip.len = ee16(IP_HEADER_LEN + sizeof(payload));
    reply->ip.src = ee32(remote_ip);
    reply->ip.dst = ee32(local_ip);
    reply->type = ICMP_ECHO_REPLY;
    reply->code = 0;
    icmp_set_echo_id(reply, ts->src_port);
    {
        uint16_t seq = ee16(1);
        memcpy(reply->unused + sizeof(uint16_t), &seq, sizeof(seq));
    }
    memcpy(((uint8_t *)&reply->type) + ICMP_HEADER_LEN,
            payload + ICMP_HEADER_LEN,
            sizeof(payload) - ICMP_HEADER_LEN);
    reply->csum = 0;
    reply->csum = ee16(icmp_checksum(reply, sizeof(payload)));
    reply->ip.csum = 0;
    iphdr_set_checksum(&reply->ip);

    wolfIP_recv(&s, reply, ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));

    memset(&from, 0, sizeof(from));
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
            (struct wolfIP_sockaddr *)&from, &from_len);
    ck_assert_int_eq(ret, (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, &reply->type, sizeof(payload));
    ck_assert_uint_eq(from.sin_addr.s_addr, ee32(remote_ip));
    ck_assert_uint_eq(from_len, sizeof(from));

    /* Ensure the packet was removed from the queue */
    memset(rxbuf, 0, sizeof(rxbuf));
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
            NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_icmp_sendto_respects_bound_local_ip_interface)
{
    struct wolfIP s;
    const ip4 primary_ip = 0xC0A80009U;
    const ip4 secondary_ip = 0xC0A80109U;
    const ip4 remote_secondary = 0xC0A801A1U;
    int sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN] = {0};

    setup_stack_with_two_ifaces(&s, primary_ip, secondary_ip);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(sd)];
    fifo_init(&ts->sock.udp.txbuf, ts->txmem, TXBUF_SIZE);
    ts->bound_local_ip = primary_ip;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(remote_secondary);

    payload[0] = ICMP_ECHO_REQUEST;

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    ck_assert_uint_eq(ts->local_ip, primary_ip);
    ck_assert_uint_eq(ts->if_idx, TEST_PRIMARY_IF);
}
END_TEST

START_TEST(test_icmp_sendto_respects_mtu_api)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t small_payload[30] = {0};
    uint8_t large_payload[31] = {0};
    struct tsocket *ts;
    uint32_t mtu = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, 64U), 0);
    ck_assert_int_eq(wolfIP_mtu_get(&s, TEST_PRIMARY_IF, &mtu), 0);
    ck_assert_uint_eq(mtu, 64U);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(sd)];
    fifo_init(&ts->sock.udp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    small_payload[0] = ICMP_ECHO_REQUEST;
    large_payload[0] = ICMP_ECHO_REQUEST;

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, small_payload, sizeof(small_payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(small_payload));
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));

    fifo_init(&ts->sock.udp.txbuf, ts->txmem, TXBUF_SIZE);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, large_payload, sizeof(large_payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), -WOLFIP_EINVAL);
    ck_assert_ptr_null(fifo_peek(&ts->sock.udp.txbuf));
}
END_TEST

START_TEST(test_regression_snd_una_initialized_on_syn_rcvd)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    struct tsocket *ts;
    ip4 local_ip  = 0x0A000001U;
    uint16_t local_port = 8080;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port   = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    wolfIP_sock_bind(&s, sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    wolfIP_sock_listen(&s, sd, 1);

    /* inject_tcp_syn uses a deterministic PRNG seed so seq is reproducible */
    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);

    ts = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ck_assert_int_eq(ts->sock.tcp.state, TCP_SYN_RCVD);

    /* snd_una must equal the ISN that was placed in seq, not 0 */
    ck_assert_uint_eq(ts->sock.tcp.snd_una, ts->sock.tcp.seq);

    /* The wrap-aware ordering invariant: snd_una <= seq */
    ck_assert_int_eq(tcp_seq_leq(ts->sock.tcp.snd_una, ts->sock.tcp.seq), 1);
}
END_TEST

START_TEST(test_regression_duplicate_syn_rejected_on_established)
{
    struct wolfIP s;
    int sd, sd2;
    struct wolfIP_sockaddr_in sin;
    struct tsocket *listener, *established;
    ip4 local_ip   = 0x0A000001U;
    ip4 remote_ip  = 0x0A0000A1U; /* hardcoded in inject_tcp_syn */
    uint16_t local_port  = 8080;
    uint16_t remote_port = 40000; /* hardcoded in inject_tcp_syn */

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    /* Create a listening socket that must stay in LISTEN throughout */
    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port   = ee16(local_port);
    sin.sin_addr.s_addr = ee32(local_ip);
    wolfIP_sock_bind(&s, sd, (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    wolfIP_sock_listen(&s, sd, 4);
    listener = &s.tcpsockets[SOCKET_UNMARK(sd)];
    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);

    /* Allocate a second socket slot and wire it as ESTABLISHED with the
     * same 4-tuple that inject_tcp_syn will use.  This simulates a live
     * connection that was established by a previous handshake. */
    sd2 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(sd2, 0);
    established = &s.tcpsockets[SOCKET_UNMARK(sd2)];
    established->sock.tcp.state   = TCP_ESTABLISHED;
    established->local_ip         = local_ip;
    established->remote_ip        = remote_ip;
    established->if_idx           = TEST_PRIMARY_IF;
    established->src_port         = local_port;
    established->dst_port         = remote_port;
    established->sock.tcp.seq     = 1000;
    established->sock.tcp.snd_una = 1000;
    established->sock.tcp.ack     = 2;
    established->sock.tcp.cwnd    = TCP_MSS;
    established->sock.tcp.peer_rwnd = TCP_MSS;
    queue_init(&established->sock.tcp.rxbuf, established->rxmem, RXBUF_SIZE, 0);
    fifo_init(&established->sock.tcp.txbuf, established->txmem, TXBUF_SIZE);

    /* Send a SYN whose tuple matches the established connection above.
     * Without the fix (da5c792): listener → TCP_SYN_RCVD.
     * With the fix:              listener stays in TCP_LISTEN. */
    inject_tcp_syn(&s, TEST_PRIMARY_IF, local_ip, local_port);

    ck_assert_int_eq(listener->sock.tcp.state, TCP_LISTEN);
}
END_TEST


START_TEST(test_regression_timer_heap_insert_bounded_by_max_timers)
{
    struct timers_binheap h;
    struct wolfIP_timer anchor, tmr;
    int id;
    int i;

    memset(&h, 0, sizeof(h));

    memset(&anchor, 0, sizeof(anchor));
    anchor.expires = 50;
    anchor.cb      = test_timer_cb;
    anchor.arg     = NULL;
    timers_binheap_insert(&h, anchor);
    ck_assert_uint_eq(h.size, 1);

    for (i = 0; i < MAX_TIMERS + 4; i++) {
        memset(&tmr, 0, sizeof(tmr));
        tmr.expires = 1000;
        tmr.cb      = test_timer_cb;
        tmr.arg     = NULL;
        id = timers_binheap_insert(&h, tmr);

        ck_assert_uint_le(h.size, (uint32_t)MAX_TIMERS);

        timer_binheap_cancel(&h, id);
    }

    timers_binheap_pop(&h);
    memset(&tmr, 0, sizeof(tmr));
    tmr.expires = 300;
    tmr.cb      = test_timer_cb;
    tmr.arg     = NULL;
    id = timers_binheap_insert(&h, tmr);
    ck_assert_int_ne(id, 0);
    ck_assert_uint_le(h.size, (uint32_t)MAX_TIMERS);
}
END_TEST

START_TEST(test_regression_icmp_inflated_ip_len)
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
    icmp.ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN + 256);
    icmp.type   = ICMP_ECHO_REQUEST;
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_regression_udp_inflated_udp_len)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_udp_datagram) + 4];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    memset(buf, 0, sizeof(buf));
    udp->ip.dst     = ee32(local_ip);
    udp->ip.ver_ihl = 0x45;
    udp->ip.proto   = WI_IPPROTO_UDP;
    udp->ip.len  = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + 4);
    udp->dst_port = ee16(1234);
    udp->len = ee16(UDP_HEADER_LEN + 4096);
    udp->csum = 0xFFFFU;
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN + 4);

    udp_try_recv(&s, TEST_PRIMARY_IF, udp, frame_len);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_regression_udp_len_exceeds_ip_len_dropped)
{
    /* Pin RFC 768 + RFC 791: UDP's declared length must lie within the IP
     * packet's declared length (udp.len <= ip.len - IP_HEADER_LEN). When the
     * Ethernet frame is padded to the 60-byte minimum, an attacker can declare
     * ip.len = 28 (no UDP payload), udp.len = 16 (claims 8 bytes), csum = 0
     * (skipped). The frame_len-bounded checks all pass (frame_len(60) >=
     * ETH+ip.len(42); udp.len(16) <= frame_len-ETH-IP(26)), but those 8 bytes
     * lie *beyond* the IP packet's declared end. Without the ip.len-bounded
     * cross-check, the FIFO accepts the frame and recvfrom delivers data that
     * was never inside the IP datagram. */
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[60 - ETH_HEADER_LEN]; /* udp_try_recv operates after eth */
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)buf;
    uint32_t local_ip = 0x0A000001U;
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dhcp_state = DHCP_OFF;
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = local_ip;

    /* Fill the post-IP region with attacker-chosen bytes; the test asserts
     * none of these reach the FIFO. */
    memset(buf, 0xAB, sizeof(buf));
    memset(buf, 0, sizeof(struct wolfIP_udp_datagram));
    udp->ip.src     = ee32(0x0A000002U);
    udp->ip.dst     = ee32(local_ip);
    udp->ip.ver_ihl = 0x45;
    udp->ip.proto   = WI_IPPROTO_UDP;
    udp->ip.ttl     = 64;
    /* IP says: 20 (header) + 8 (UDP header) + 0 (no payload). */
    udp->ip.len  = ee16(IP_HEADER_LEN + UDP_HEADER_LEN);
    udp->src_port = ee16(9999);
    udp->dst_port = ee16(1234);
    /* UDP claims: 8 (header) + 8 (payload); overruns the IP packet. */
    udp->len = ee16(UDP_HEADER_LEN + 8);
    udp->csum = 0; /* skipped per RFC 768, so no checksum guard fires */
    /* L2 frame padded to the 60-byte Ethernet minimum. */
    frame_len = 60;

    udp_try_recv(&s, TEST_PRIMARY_IF, udp, frame_len);
    /* The FIFO must be empty: a UDP datagram that overruns its IP packet's
     * declared length is malformed and must not surface to recvfrom. */
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
}
END_TEST

START_TEST(test_regression_udp_len_below_header_discards_and_unblocks)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_udp_datagram) + 64];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)buf;
    uint8_t rxbuf[64];
    int sd, ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = 0x0A000001U;

    /* Compute the socket descriptor from the slot index */
    sd = (int)(MARK_UDP_SOCKET | (uint32_t)(ts - s.udpsockets));

    /* Inject a malformed UDP packet with udp->len < UDP_HEADER_LEN (8).
     * Push directly into the socket rxbuf to bypass ingress filtering,
     * simulating a crafted packet that reaches recvfrom. */
    memset(buf, 0, sizeof(buf));
    udp->src_port = ee16(9999);
    udp->dst_port = ee16(1234);
    udp->len = ee16(4); /* invalid length: 4 < UDP_HEADER_LEN(8) */
    ret = fifo_push(&ts->sock.udp.rxbuf, udp, sizeof(struct wolfIP_udp_datagram));
    ck_assert_int_eq(ret, 0);

    /* recvfrom must return EINVAL and discard the malformed packet */
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EINVAL);

    /* FIFO must be empty: the malformed packet was popped, not left behind */
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    /* A subsequent recvfrom must return EAGAIN, not the same error again */
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_regression_udp_payload_exceeds_buffer_discards_and_unblocks)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[32];
    uint8_t rxbuf[8]; /* smaller than payload */
    int sd, ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = udp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = 0x0A000001U;

    sd = (int)(MARK_UDP_SOCKET | (uint32_t)(ts - s.udpsockets));

    /* Inject a valid UDP packet whose payload exceeds the caller's buffer. */
    memset(payload, 0xAB, sizeof(payload));
    enqueue_udp_rx(ts, payload, sizeof(payload), 9999);

    /* recvfrom with a too-small buffer must discard the packet and return EINVAL */
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EINVAL);

    /* FIFO must be empty: packet was popped, not left to block subsequent reads */
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);

    /* A subsequent recvfrom must return EAGAIN, not the same error again */
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_regression_icmp_payload_exceeds_buffer_discards_and_unblocks)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_icmp_packet) + 32];
    struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)buf;
    uint8_t rxbuf[8];
    int sd, ret;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = icmp_new_socket(&s);
    ck_assert_ptr_nonnull(ts);
    ts->src_port = 1234;
    ts->local_ip = 0x0A000001U;

    sd = (int)(MARK_ICMP_SOCKET | (uint32_t)(ts - s.icmpsockets));

    memset(buf, 0, sizeof(buf));
    icmp->ip.len = ee16(IP_HEADER_LEN + ICMP_HEADER_LEN + 32);
    icmp->type = ICMP_ECHO_REPLY;
    ret = fifo_push(&ts->sock.udp.rxbuf, icmp,
            sizeof(struct wolfIP_icmp_packet) + 32);
    ck_assert_int_eq(ret, 0);
    ts->events |= CB_EVENT_READABLE;

    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -1);
    ck_assert_ptr_eq(fifo_peek(&ts->sock.udp.rxbuf), NULL);
    ck_assert_uint_eq(ts->events & CB_EVENT_READABLE, 0U);

    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
}
END_TEST

/* F-10280: while the DHCP client is running, the local_ip==0 relaxation in
 * udp_try_recv must apply only to the DHCP client socket. A connected app
 * socket created before the interface owns an address (local_ip==0) must
 * still enforce peer matching, so a datagram from a non-connected peer is
 * not delivered to it; the DHCP socket itself must still receive datagrams
 * from any source. Socket fields are host order; wire fields are network
 * order (ee16/ee32), matching udp_try_recv's comparison convention. */
START_TEST(test_udp_dhcp_relaxation_scoped_to_dhcp_socket)
{
    struct wolfIP s;
    struct tsocket *app;
    struct tsocket *dhc;
    uint8_t buf[sizeof(struct wolfIP_udp_datagram) + 32];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)buf;
    uint8_t payload[8];
    uint16_t total;

    wolfIP_init(&s);
    mock_link_init(&s);
    /* No interface IP is configured: sockets created now carry local_ip 0.
     * The DHCP client is running. */
    s.dhcp_state = DHCP_RENEWING;

    /* App socket: connected to 10.0.0.2:9001, local port 9000. */
    app = udp_new_socket(&s);
    ck_assert_ptr_nonnull(app);
    app->src_port = 9000;
    app->local_ip = 0;
    app->remote_ip = 0x0A000002U;
    app->dst_port = 9001;
    app->sock.udp.connected = 1;

    /* DHCP client socket: unconnected, local port 68, local_ip 0. */
    dhc = udp_new_socket(&s);
    ck_assert_ptr_nonnull(dhc);
    dhc->src_port = 68;
    dhc->local_ip = 0;
    dhc->sock.udp.connected = 0;
    s.dhcp_udp_sd = (int)(MARK_UDP_SOCKET | (uint32_t)(dhc - s.udpsockets));

    memset(payload, 0x5A, sizeof(payload));
    total = UDP_HEADER_LEN + sizeof(payload);

    /* (1) Datagram to the app socket's port from a non-connected peer
     * (10.0.0.99:1234, not the connected 10.0.0.2:9001). peer_match must
     * reject it: the relaxation is scoped to the DHCP socket. */
    memset(buf, 0, sizeof(buf));
    udp->src_port = ee16(1234);
    udp->dst_port = ee16(9000);
    udp->len = ee16(total);
    udp->csum = 0; /* skip checksum validation */
    udp->ip.len = ee16(IP_HEADER_LEN + total);
    udp->ip.src = ee32(0x0A000099U);
    udp->ip.dst = ee32(0x0A000002U);
    memcpy(udp->data, payload, sizeof(payload));
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
                 (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + total));
    ck_assert_ptr_eq(fifo_peek(&app->sock.udp.rxbuf), NULL);

    /* (2) Datagram to the DHCP socket's port from any source: the relaxation
     * still applies to the DHCP socket, so it must be delivered. */
    memset(buf, 0, sizeof(buf));
    udp->src_port = ee16(67);
    udp->dst_port = ee16(68);
    udp->len = ee16(total);
    udp->csum = 0;
    udp->ip.len = ee16(IP_HEADER_LEN + total);
    udp->ip.src = ee32(0x0A000099U);
    udp->ip.dst = ee32(0xFFFFFF00U); /* broadcast */
    memcpy(udp->data, payload, sizeof(payload));
    udp_try_recv(&s, TEST_PRIMARY_IF, udp,
                 (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + total));
    ck_assert_ptr_nonnull(fifo_peek(&dhc->sock.udp.rxbuf));
}
END_TEST

START_TEST(test_regression_icmp_ip_len_below_header)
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
    icmp.ip.len = 0;
    icmp.type   = ICMP_ECHO_REQUEST;
    frame_len = (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + ICMP_HEADER_LEN);

    icmp_input(&s, TEST_PRIMARY_IF, (struct wolfIP_ip_packet *)&icmp, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST


START_TEST(test_regression_tcp_ip_len_below_ip_header)
{
    struct wolfIP s;
    struct wolfIP_tcp_seg seg;
    struct wolfIP_ll_dev *ll;
    static const uint8_t src_mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    uint32_t frame_len;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    memset(&seg, 0, sizeof(seg));
    memcpy(seg.ip.eth.dst, ll->mac, 6);
    memcpy(seg.ip.eth.src, src_mac, 6);
    seg.ip.eth.type = ee16(ETH_TYPE_IP);
    seg.ip.ver_ihl  = 0x45;
    seg.ip.ttl      = 64;
    seg.ip.proto    = WI_IPPROTO_TCP;
    seg.ip.src      = ee32(0x0A0000A1U);
    seg.ip.dst      = ee32(0x0A000001U);
    seg.ip.len      = ee16(2);
    seg.src_port    = ee16(40000);
    seg.dst_port    = ee16(80);
    seg.flags       = TCP_FLAG_SYN;
    seg.hlen        = TCP_HEADER_LEN << 2;
    seg.win         = ee16(65535);
    frame_len = (uint32_t)sizeof(struct wolfIP_tcp_seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg, frame_len);
    ck_assert_uint_eq(last_frame_sent_size, 0);
}
END_TEST


/* RFC 9293 §3.10.7.4: SYN on synchronized connection must not be silently
 * processed.  The implementation must either send a challenge ACK and drop
 * (RFC 5961) or send RST and abort (original RFC 793).  The current code
 * silently processes an in-window SYN as normal data on ESTABLISHED
 * connections, potentially corrupting connection state. */
START_TEST(test_regression_syn_on_established_not_silently_processed)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    uint32_t original_ack;
    uint32_t original_seq;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    /* Set up an ARP entry so the stack can send a reply frame */
    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    /* Wire up socket slot 0 as an ESTABLISHED connection */
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    original_ack = ts->sock.tcp.ack;
    original_seq = ts->sock.tcp.seq;

    /* Craft an in-window SYN segment (seq == rcv_nxt so it passes the
     * acceptability test and reaches the established-state handler). */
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
    seg.flags = TCP_FLAG_SYN;
    seg.seq = ee32(100); /* == ts->sock.tcp.ack, i.e. in-window */
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    /* tcp_send_ack enqueues into txbuf; flush it via wolfIP_poll */
    (void)wolfIP_poll(&s, 200);

    /* The SYN must NOT be silently accepted.  The connection state must not
     * have been corrupted by processing the SYN as data. Verify:
     * 1) The connection did not stay silently in ESTABLISHED with no reply
     *    (last_frame_sent_size > 0 means a challenge ACK or RST was sent).
     * 2) The ack/seq values were not altered by data processing. */
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack);
    ck_assert_uint_eq(ts->sock.tcp.seq, original_seq);
}
END_TEST

/* RFC 9293 §3.10.7.4: LAST-ACK is a synchronized state.  A SYN arriving
 * on a LAST_ACK socket must trigger a challenge ACK and be dropped, not
 * silently ignored or processed as a normal ACK. */
START_TEST(test_regression_syn_on_last_ack_not_silently_processed)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    uint32_t original_ack;
    uint32_t original_seq;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    ts->if_idx = TEST_PRIMARY_IF;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    original_ack = ts->sock.tcp.ack;
    original_seq = ts->sock.tcp.seq;

    /* In-window SYN+ACK: without the fix tcp_ack() would process this
     * as a normal acknowledgment in LAST_ACK. */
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
    seg.flags = TCP_FLAG_SYN | TCP_FLAG_ACK;
    seg.seq = ee32(100);
    seg.ack = ee32(ts->sock.tcp.seq);
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    (void)wolfIP_poll(&s, 200);

    /* The SYN must not be silently processed.  A challenge ACK must be
     * sent and the segment dropped without altering connection state. */
    ck_assert_uint_gt(last_frame_sent_size, 0);
    ck_assert_uint_eq(ts->sock.tcp.state, TCP_LAST_ACK);
    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack);
    ck_assert_uint_eq(ts->sock.tcp.seq, original_seq);
}
END_TEST

/* F/1774: even if the shared TCP TX FIFO is full of sent payload waiting for
 * ACK, the stack still needs to emit a pure ACK for newly received data. */
START_TEST(test_regression_full_txbuf_still_sends_pure_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    struct pkt_desc *desc;
    uint32_t original_ack;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 900;
    ts->sock.tcp.cwnd = TXBUF_SIZE;
    ts->sock.tcp.peer_rwnd = TXBUF_SIZE;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    while (enqueue_tcp_tx(ts, 16, (TCP_FLAG_ACK | TCP_FLAG_PSH)) == 0) {
    }
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    while (desc) {
        desc->flags |= PKT_FLAG_SENT;
        desc = fifo_next(&ts->sock.tcp.txbuf, desc);
    }

    original_ack = ts->sock.tcp.ack;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + 4);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = TCP_HEADER_LEN << 2;
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(original_ack);
    seg->ack = ee32(ts->sock.tcp.seq);
    seg->win = ee16(65535);
    memcpy(seg->data, (uint8_t[]){0xDE, 0xAD, 0xBE, 0xEF}, 4);
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 4));

    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack + 4);

    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_gt(last_frame_sent_size, 0);
}
END_TEST

START_TEST(test_regression_loopback_pure_ack_uses_deferred_buffer_until_poll)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    struct wolfIP_tcp_seg seg;
    uint32_t expected_pending_len;

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);
    ck_assert_ptr_eq(loop->send, wolfIP_loopback_send);
    last_frame_sent_size = 0;
    memset(last_frame_sent, 0, sizeof(last_frame_sent));

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 900;
    ts->sock.tcp.cwnd = TXBUF_SIZE;
    ts->sock.tcp.peer_rwnd = TXBUF_SIZE;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;
    memset(&seg, 0, sizeof(seg));
    seg.src_port = ee16(ts->src_port);
    seg.dst_port = ee16(ts->dst_port);
    seg.seq = ee32(ts->sock.tcp.seq);
    seg.ack = ee32(ts->sock.tcp.ack);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_ACK;
    expected_pending_len = (uint32_t)sizeof(seg) - ETH_HEADER_LEN;

    ck_assert_int_eq(tcp_send_empty_immediate(ts, &seg,
            (uint32_t)sizeof(seg)), 0);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
    ck_assert_uint_eq(s.loopback_count, 1U);
    ck_assert_uint_eq(s.loopback_pending_len[s.loopback_head],
                      expected_pending_len);

    (void)wolfIP_poll(&s, 200);
    ck_assert_uint_eq(s.loopback_count, 0U);
}
END_TEST

START_TEST(test_regression_loopback_pure_ack_drain_allows_next_send_cycle)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    struct wolfIP_tcp_seg seg;
    uint8_t rx[IP_MTU_MAX];
    uint32_t expected_pending_len = (uint32_t)sizeof(seg) - ETH_HEADER_LEN;

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 900;
    ts->sock.tcp.cwnd = TXBUF_SIZE;
    ts->sock.tcp.peer_rwnd = TXBUF_SIZE;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;
    memset(&seg, 0, sizeof(seg));
    seg.src_port = ee16(ts->src_port);
    seg.dst_port = ee16(ts->dst_port);
    seg.seq = ee32(ts->sock.tcp.seq);
    seg.ack = ee32(ts->sock.tcp.ack);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_ACK;

    ck_assert_int_eq(tcp_send_empty_immediate(ts, &seg, (uint32_t)sizeof(seg)), 0);
    ck_assert_uint_eq(s.loopback_count, 1U);
    ck_assert_uint_eq(s.loopback_pending_len[s.loopback_head],
                      expected_pending_len);

    ck_assert_int_eq(loop->poll(loop, rx, sizeof(rx)), (int)expected_pending_len);
    ck_assert_uint_eq(s.loopback_count, 0U);

    ck_assert_int_eq(tcp_send_empty_immediate(ts, &seg, (uint32_t)sizeof(seg)), 0);
    ck_assert_uint_eq(s.loopback_count, 1U);
    ck_assert_uint_eq(s.loopback_pending_len[s.loopback_head],
                      expected_pending_len);
}
END_TEST

START_TEST(test_regression_loopback_pure_ack_immediate_propagates_eagain_when_queue_full)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    struct wolfIP_tcp_seg seg;
    uint8_t frame[16] = {0};
    unsigned int i;

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    for (i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
                (int)sizeof(frame));
    }

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;

    memset(&seg, 0, sizeof(seg));
    seg.src_port = ee16(ts->src_port);
    seg.dst_port = ee16(ts->dst_port);
    seg.seq = ee32(ts->sock.tcp.seq);
    seg.ack = ee32(ts->sock.tcp.ack);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = TCP_FLAG_ACK;

    ck_assert_int_eq(tcp_send_empty_immediate(ts, &seg, (uint32_t)sizeof(seg)),
            -WOLFIP_EAGAIN);
    ck_assert_uint_eq(s.loopback_count, WOLFIP_LOOPBACK_QUEUE_DEPTH);
}
END_TEST

START_TEST(test_regression_loopback_udp_tx_backpressure_retries_after_queue_drain)
{
    struct wolfIP s;
    struct tsocket *tx;
    int tx_sd, rx_sd;
    struct wolfIP_sockaddr_in bind_addr, dst_addr;
    uint8_t payload = 0x5A;
    uint8_t rxbuf[4];
    int ret;
    int received = 0;
    uint64_t now = 200;
    unsigned int i;

    wolfIP_init(&s);

    rx_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_ge(rx_sd, 0);
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = ee16(7777);
    bind_addr.sin_addr.s_addr = ee32(0x7F000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, rx_sd,
            (struct wolfIP_sockaddr *)&bind_addr, sizeof(bind_addr)), 0);

    tx_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_ge(tx_sd, 0);
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = ee16(9999);
    bind_addr.sin_addr.s_addr = ee32(0x7F000001U);
    ck_assert_int_eq(wolfIP_sock_bind(&s, tx_sd,
            (struct wolfIP_sockaddr *)&bind_addr, sizeof(bind_addr)), 0);

    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sin_family = AF_INET;
    dst_addr.sin_port = ee16(7777);
    dst_addr.sin_addr.s_addr = ee32(0x7F000001U);

    for (i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH + 1U; i++) {
        payload = (uint8_t)i;
        ret = wolfIP_sock_sendto(&s, tx_sd, &payload, 1, 0,
                (const struct wolfIP_sockaddr *)&dst_addr, sizeof(dst_addr));
        ck_assert_int_eq(ret, 1);
    }

    tx = &s.udpsockets[SOCKET_UNMARK(tx_sd)];

    (void)wolfIP_poll(&s, now++);
    ck_assert_uint_eq(s.loopback_count, WOLFIP_LOOPBACK_QUEUE_DEPTH);
    ck_assert_ptr_nonnull(fifo_peek(&tx->sock.udp.txbuf));

    (void)wolfIP_poll(&s, now++);
    ck_assert_uint_ne((uint32_t)(tx->events & CB_EVENT_WRITABLE), 0U);
    (void)wolfIP_poll(&s, now++);
    ck_assert_ptr_null(fifo_peek(&tx->sock.udp.txbuf));

    for (;;) {
        ret = wolfIP_sock_recvfrom(&s, rx_sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
        if (ret <= 0)
            break;
        received++;
    }

    ck_assert_int_eq(ret, -WOLFIP_EAGAIN);
    ck_assert_int_eq(received, (int)(WOLFIP_LOOPBACK_QUEUE_DEPTH + 1U));
}
END_TEST

START_TEST(test_regression_ll_send_frame_returns_wolfip_error_codes)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;
    uint8_t frame[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN] = {0};
    uint32_t sent;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    ck_assert_int_eq(
        wolfIP_ll_send_frame(NULL, TEST_PRIMARY_IF, frame, sizeof(frame)),
        -WOLFIP_EINVAL);
    ck_assert_int_eq(
        wolfIP_ll_send_frame(&s, WOLFIP_MAX_INTERFACES, frame, sizeof(frame)),
        -WOLFIP_EINVAL);

    ll->send = NULL;
    ck_assert_int_eq(
        wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, frame, sizeof(frame)),
        -WOLFIP_EINVAL);

    ll->send = mock_send;
    sent = last_frame_sent_count;
    ck_assert_int_eq(
        wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, frame, LINK_MTU + 1U), 0);
    ck_assert_uint_eq(last_frame_sent_count, sent);

    ll->non_ethernet = 1;
    ck_assert_int_eq(
        wolfIP_ll_send_frame(&s, TEST_PRIMARY_IF, frame, ETH_HEADER_LEN),
        -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_regression_loopback_ack_retry_pending_requeued_on_poll)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};
    uint8_t rx[IP_MTU_MAX];
    unsigned int i;
    uint64_t now = 300;

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    for (i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
            (int)sizeof(frame));
    }

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;

    tcp_send_ack(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 1U);

    ck_assert_int_gt(loop->poll(loop, rx, sizeof(rx)), 0);

    loop->poll = mock_poll;
    (void)wolfIP_poll(&s, now);

    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 0U);
    ck_assert_uint_eq(s.loopback_count, WOLFIP_LOOPBACK_QUEUE_DEPTH);
}
END_TEST

/* F-10261: a pure ACK that takes the immediate path (TX FIFO saturated)
 * with an unresolved nexthop: the ARP miss must report -WOLFIP_EAGAIN so
 * the retry is scheduled instead of being lost; once the solicited reply
 * arrives, the next tcp_send_ack transmits and clears the flag. */
START_TEST(test_regression_pure_ack_arp_miss_schedules_retry)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    struct arp_packet reply;
    uint8_t payload[256];
    uint8_t mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};
    ip4 remote_ip = 0x0A000020U;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);
    s.last_tick = 5000;

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = remote_ip;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Saturate the shared data/control TX FIFO so tcp_send_empty() takes
     * the immediate pure-ACK path. Large pushes leave a small slack that
     * an ACK segment would still fit in, so top up with minimal pushes
     * until the FIFO is truly full. */
    memset(payload, 0, sizeof(payload));
    while (fifo_push(&ts->sock.tcp.txbuf, payload, sizeof(payload)) == 0)
        ;
    while (fifo_push(&ts->sock.tcp.txbuf, payload, 4) == 0)
        ;

    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    last_frame_sent_size = 0;

    /* ARP miss: no segment can go out, the request is sent instead, and
     * the pure-ACK retry must be scheduled (previously discarded). */
    tcp_send_ack(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 1U);
    ck_assert_uint_gt(last_frame_sent_size, 0U);

    /* The owner answers our request: the solicited reply installs the
     * entry, and the next tcp_send_ack transmits, clearing the flag. */
    memset(&reply, 0, sizeof(reply));
    memcpy(reply.eth.dst, ll->mac, 6);
    memcpy(reply.eth.src, mac, 6);
    reply.eth.type = ee16(ETH_TYPE_ARP);
    reply.htype = ee16(1);
    reply.ptype = ee16(0x0800);
    reply.hlen = 6;
    reply.plen = 4;
    reply.opcode = ee16(ARP_REPLY);
    memcpy(reply.sma, mac, 6);
    reply.sip = ee32(remote_ip);
    reply.tip = ee32(0x0A000001U);
    last_frame_sent_size = 0;
    arp_recv(&s, TEST_PRIMARY_IF, &reply, sizeof(reply));
    ck_assert_int_gt(arp_neighbor_index(&s, TEST_PRIMARY_IF, remote_ip), -1);

    tcp_send_ack(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 0U);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_regression_loopback_queue_full_pure_ack_backpressure_retry)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};
    uint8_t rx[IP_MTU_MAX];
    unsigned int i;
    uint64_t now = 350;

    wolfIP_init(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);

    for (i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
            (int)sizeof(frame));
    }

    ts = &s.tcpsockets[1];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 200;
    ts->sock.tcp.seq = 300;
    ts->src_port = 5000;
    ts->dst_port = 5001;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;

    /* Queue full -> pure ACK send must backpressure and mark retry pending. */
    tcp_send_ack(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 1U);
    ck_assert_uint_eq(s.loopback_count, WOLFIP_LOOPBACK_QUEUE_DEPTH);

    /* Free one slot, then poll should retry and enqueue the pending ACK. */
    ck_assert_int_gt(loop->poll(loop, rx, sizeof(rx)), 0);
    loop->poll = mock_poll;
    (void)wolfIP_poll(&s, now);

    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 0U);
    ck_assert_uint_eq(s.loopback_count, WOLFIP_LOOPBACK_QUEUE_DEPTH);
}
END_TEST

START_TEST(test_regression_tcp_tx_desc_payload_len_keeps_descriptor_layout_sanity)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc desc;
    struct wolfIP_tcp_seg seg;

    wolfIP_init(&s);
    mock_link_init(&s);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;

    memset(&desc, 0, sizeof(desc));
    memset(&seg, 0, sizeof(seg));
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.ip.len = 0;

    /* Short Ethernet-backed descriptors must not be treated as if desc->len
     * were already an IP length. */
    desc.len = IP_HEADER_LEN + TCP_HEADER_LEN + 4;
    ck_assert_uint_eq(tcp_tx_desc_ip_len(ts, &desc, &seg), 0U);
    ck_assert_uint_eq(tcp_tx_desc_payload_len(ts, &desc, &seg), 0U);

    /* Non-Ethernet links still use the same queued descriptor layout. */
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;
    ck_assert_uint_eq(tcp_tx_desc_ip_len(ts, &desc, &seg), 0U);
    ck_assert_uint_eq(tcp_tx_desc_payload_len(ts, &desc, &seg), 0U);

    /* Once the descriptor includes stored link headroom, both paths decode
     * the same IP and payload lengths. */
    desc.len = ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 4;
    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 0;
    ck_assert_uint_eq(tcp_tx_desc_ip_len(ts, &desc, &seg),
            IP_HEADER_LEN + TCP_HEADER_LEN + 4U);
    ck_assert_uint_eq(tcp_tx_desc_payload_len(ts, &desc, &seg), 4U);

    s.ll_dev[TEST_PRIMARY_IF].non_ethernet = 1;
    ck_assert_uint_eq(tcp_tx_desc_ip_len(ts, &desc, &seg),
            IP_HEADER_LEN + TCP_HEADER_LEN + 4U);
    ck_assert_uint_eq(tcp_tx_desc_payload_len(ts, &desc, &seg), 4U);
}
END_TEST


/* RFC 5681 §3.2: fast recovery deviates in multiple ways.
 * (a) ssthresh uses cwnd/2 instead of max(FlightSize/2, 2*SMSS)
 * (b) cwnd set to ssthresh + 1*SMSS instead of ssthresh + 3*SMSS
 * (c) no cwnd inflation by SMSS for each dup ACK beyond the 3rd
 * (d) no cwnd deflation to ssthresh on new-data ACK exiting recovery */
START_TEST(test_regression_fast_recovery_cwnd_ssthresh_rfc5681)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    struct pkt_desc *desc;
    uint32_t smss;
    uint32_t flight_size;
    uint32_t expected_ssthresh;
    uint32_t expected_cwnd;
    uint32_t cwnd_after_3rd;
    uint8_t txbuf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + TCP_MSS];
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;

    smss = tcp_cc_mss(ts);
    ck_assert_uint_gt(smss, 0);

    flight_size = 4 * smss;

    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.ack = 500;
    ts->sock.tcp.cwnd = 10 * smss;     /* App-limited: cwnd >> FlightSize */
    ts->sock.tcp.ssthresh = 20 * smss;
    ts->sock.tcp.peer_rwnd = 20 * smss;
    ts->sock.tcp.bytes_in_flight = flight_size;
    /* The peer has advertised this window since the handshake, so the
     * phase-1 ACKs repeat it rather than establish it. */
    ts->sock.tcp.last_peer_win = 65535;

    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Enqueue four full-sized sent segments so partial ACK handling can
     * advance cumulatively while still leaving data outstanding. */
    memset(txbuf, 0xAB, sizeof(txbuf));
    for (i = 0; i < 4; i++) {
        struct wolfIP_tcp_seg *out = (struct wolfIP_tcp_seg *)txbuf;
        uint32_t total_len = IP_HEADER_LEN + TCP_HEADER_LEN + smss;
        uint32_t frame_len = ETH_HEADER_LEN + total_len;
        memset(txbuf, 0, ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN);
        out->ip.len = ee16((uint16_t)total_len);
        out->hlen = TCP_HEADER_LEN << 2;
        out->flags = TCP_FLAG_ACK | TCP_FLAG_PSH;
        out->seq = ee32(ts->sock.tcp.snd_una + (i * smss));
        out->ack = ee32(ts->sock.tcp.ack);
        out->src_port = ee16(ts->src_port);
        out->dst_port = ee16(ts->dst_port);
        memset((uint8_t *)out->ip.data + TCP_HEADER_LEN, 0xAB, smss);
        ck_assert_int_eq(fifo_push(&ts->sock.tcp.txbuf, out, frame_len), 0);
    }
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    while (desc) {
        desc->flags |= PKT_FLAG_SENT;
        desc = fifo_next(&ts->sock.tcp.txbuf, desc);
        if (desc == fifo_peek(&ts->sock.tcp.txbuf))
            break;
    }
    ts->sock.tcp.seq = 1000 + flight_size;

    /* --- Phase 1: send 3 duplicate ACKs to enter fast recovery --- */
    for (i = 0; i < 3; i++) {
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
        seg.flags = TCP_FLAG_ACK;
        seg.seq = ee32(ts->sock.tcp.ack);
        seg.ack = ee32(1000);  /* == snd_una, no advance */
        seg.win = ee16(65535);
        fix_tcp_checksums(&seg);

        tcp_input(&s, TEST_PRIMARY_IF, &seg,
                  (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));
    }

    /* (a) ssthresh = max(FlightSize/2, 2*SMSS) = max(2*SMSS, 2*SMSS) = 2*SMSS
     *     Bug: max(cwnd/2, 2*SMSS) = max(5*SMSS, 2*SMSS) = 5*SMSS
     * (b) cwnd = ssthresh + 3*SMSS = 5*SMSS
     *     Bug: ssthresh + 1*SMSS = 6*SMSS */
    expected_ssthresh = 2 * smss;
    expected_cwnd = expected_ssthresh + 3 * smss;
    ck_assert_uint_eq(ts->sock.tcp.ssthresh, expected_ssthresh);
    ck_assert_uint_eq(ts->sock.tcp.cwnd, expected_cwnd);

    /* --- Phase 2: 4th dup ACK should inflate cwnd by SMSS (c) --- */
    cwnd_after_3rd = ts->sock.tcp.cwnd;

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
    seg.flags = TCP_FLAG_ACK;
    seg.seq = ee32(ts->sock.tcp.ack);
    seg.ack = ee32(1000);
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    /* (c) cwnd should be inflated by exactly SMSS, not recomputed */
    ck_assert_uint_eq(ts->sock.tcp.cwnd, cwnd_after_3rd + smss);

    /* Simulate the fast retransmit having been sent so a partial ACK can
     * acknowledge it and expose the next hole. */
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);
    desc->flags |= PKT_FLAG_SENT;
    desc->flags &= ~PKT_FLAG_RETRANS;
    desc->flags |= PKT_FLAG_WAS_RETRANS;

    /* --- Phase 3: a partial ACK should stay in recovery and mark the next
     * missing segment for retransmission. */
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
    seg.flags = TCP_FLAG_ACK;
    seg.seq = ee32(ts->sock.tcp.ack);
    seg.ack = ee32(1000 + smss);
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_uint_eq(ts->sock.tcp.snd_una, 1000 + smss);
    ck_assert_uint_eq(ts->sock.tcp.cwnd, cwnd_after_3rd + smss);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    ck_assert_uint_eq(ee32(((struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc)))->seq),
            1000 + smss);
    ck_assert_int_ne(desc->flags & PKT_FLAG_RETRANS, 0);

    /* Simulate the second retransmission being sent, then ACK all data that
     * was outstanding when recovery began. */
    desc->flags |= PKT_FLAG_SENT;
    desc->flags &= ~PKT_FLAG_RETRANS;
    desc->flags |= PKT_FLAG_WAS_RETRANS;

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
    seg.flags = TCP_FLAG_ACK;
    seg.seq = ee32(ts->sock.tcp.ack);
    seg.ack = ee32(1000 + flight_size);
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    ck_assert_uint_eq(ts->sock.tcp.cwnd, ts->sock.tcp.ssthresh);
}
END_TEST


/* RFC 7323 §3.2: when timestamps are negotiated, segments with
 * SEG.TSval < TS.Recent (stale timestamp) must be rejected (send ACK
 * and discard) to protect against wrapped sequence numbers (PAWS).
 * The current code accepts such segments, risking data corruption on
 * long-lived high-throughput connections. */
START_TEST(test_regression_paws_rejects_stale_timestamp)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *tsopt;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint32_t original_ack;
    uint32_t tcp_hlen = TCP_HEADER_LEN + TCP_OPTIONS_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(5000);
    ts->sock.tcp.ts_recent_valid = 1;  /* TS.Recent = 5000 */
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    original_ack = ts->sock.tcp.ack;

    /* Craft an in-window data segment with a stale timestamp (TSval=1000,
     * which is less than TS.Recent=5000).  This simulates an old duplicate
     * with a wrapped sequence number. */
    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + tcp_hlen + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = (uint8_t)(tcp_hlen << 2);
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(100);  /* == rcv_nxt, in-window */
    seg->ack = ee32(ts->sock.tcp.seq);
    seg->win = ee16(65535);

    /* Append timestamp option with stale TSval */
    tsopt = (struct tcp_opt_ts *)seg->data;
    tsopt->opt = TCP_OPTION_TS;
    tsopt->len = TCP_OPTION_TS_LEN;
    tsopt->val = ee32(1000);   /* SEG.TSval = 1000 < TS.Recent = 5000 */
    tsopt->ecr = ee32(500);
    tsopt->pad = TCP_OPTION_NOP;
    tsopt->eoo = TCP_OPTION_NOP;

    memcpy(seg->data + TCP_OPTIONS_LEN, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen + sizeof(payload)));

    (void)wolfIP_poll(&s, 200);

    /* PAWS: the stale-timestamp segment must be discarded without
     * advancing rcv_nxt (no data accepted into rxbuf). An ACK should
     * be sent in response. */
    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack);
    ck_assert_uint_gt(last_frame_sent_size, 0);
}
END_TEST

/* Build an ESTABLISHED socket and feed it one in-order peer segment that
 * carries TSval/TSecr and ACKs "ack". RFC 7323 section 4.1: TSecr may update
 * the RTT average only if SND.UNA is increased. */
static struct tsocket *rttm_setup(struct wolfIP *s, uint32_t tsecr,
        uint32_t ack, const uint8_t *payload, uint32_t plen)
{
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *tsopt;
    uint32_t tcp_hlen = TCP_HEADER_LEN + TCP_OPTIONS_LEN;

    wolfIP_init(s);
    mock_link_init(s);
    wolfIP_ipconfig_set(s, 0x0A000001U, 0xFFFFFF00U, 0);
    s->arp.neighbors[0].ip = 0x0A000002U;
    s->arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s->arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s->tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.rto = 200;
    ts->sock.tcp.cwnd = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    ts->sock.tcp.ts_enabled = 1;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    if (ack != 1000) {
        /* One 8-byte data segment in flight, sent at tick 90. */
        struct pkt_desc *d;
        ck_assert_int_eq(enqueue_tcp_tx(ts, 8, (TCP_FLAG_ACK | TCP_FLAG_PSH)), 0);
        ts->sock.tcp.seq = 1008;
        (void)wolfIP_poll(s, 90);
        d = fifo_peek(&ts->sock.tcp.txbuf);
        ck_assert_ptr_nonnull(d);
        ck_assert_int_ne(d->flags & PKT_FLAG_SENT, 0);
    }

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + tcp_hlen + plen);
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = (uint8_t)(tcp_hlen << 2);
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(100);
    seg->ack = ee32(ack);
    seg->win = ee16(65535);
    tsopt = (struct tcp_opt_ts *)seg->data;
    tsopt->opt = TCP_OPTION_TS;
    tsopt->len = TCP_OPTION_TS_LEN;
    tsopt->val = ee32(2000);
    tsopt->ecr = ee32(tsecr);
    tsopt->pad = TCP_OPTION_NOP;
    tsopt->eoo = TCP_OPTION_NOP;
    if (plen)
        memcpy(seg->data + TCP_OPTIONS_LEN, payload, plen);
    fix_tcp_checksums(seg);

    s->last_tick = 100;
    tcp_input(s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen + plen));
    return ts;
}

/* A peer data segment that does not advance SND.UNA must not feed the RTT
 * estimator: its TSecr echoes our last TSval and, after an idle gap, the
 * "sample" would include the gap. */
START_TEST(test_tcp_input_ts_no_rtt_sample_without_snd_una_advance)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t payload[4] = {1, 2, 3, 4};

    ts = rttm_setup(&s, 10, 1000, payload, sizeof(payload));

    ck_assert_uint_eq(ts->sock.tcp.snd_una, 1000);
    ck_assert_uint_eq(ts->sock.tcp.ack, 104); /* data was accepted */
    ck_assert_int_eq(ts->sock.tcp.rto_initialized, 0);
}
END_TEST

/* An ACK that advances SND.UNA yields exactly one RTT sample from TSecr. */
START_TEST(test_tcp_input_ts_single_rtt_sample_per_ack)
{
    struct wolfIP s;
    struct tsocket *ts;

    ts = rttm_setup(&s, 90, 1008, NULL, 0);

    ck_assert_uint_eq(ts->sock.tcp.snd_una, 1008);
    ck_assert_int_eq(ts->sock.tcp.rto_initialized, 1);
    /* One sample of 10 ms: SRTT = R, RTTVAR = R/2 (a second identical
     * sample would decay RTTVAR to 3R/8). */
    ck_assert_uint_eq(ts->sock.tcp.srtt, 10U << 3);
    ck_assert_uint_eq(ts->sock.tcp.rttvar, 10U << 1);
}
END_TEST

/* RFC 7323 §5.2: TSval ordering is modulo 2^32, so after wrap a low
 * TSval can still be newer than TS.Recent. PAWS must not reject such
 * segments just because the raw unsigned value is smaller. */
START_TEST(test_regression_paws_accepts_wrapped_newer_timestamp)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    struct tcp_opt_ts *tsopt;
    uint8_t payload[4] = {0xCA, 0xFE, 0xBA, 0xBE};
    uint8_t out[sizeof(payload)] = {0};
    uint32_t original_ack;
    uint32_t tcp_hlen = TCP_HEADER_LEN + TCP_OPTIONS_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(0xFFFFFFF0U);
    ts->sock.tcp.ts_recent_valid = 1;  /* TS.Recent just before wrap */
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    original_ack = ts->sock.tcp.ack;

    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + tcp_hlen + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = (uint8_t)(tcp_hlen << 2);
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(100);  /* == rcv_nxt, in-window */
    seg->ack = ee32(ts->sock.tcp.seq);
    seg->win = ee16(65535);

    tsopt = (struct tcp_opt_ts *)seg->data;
    tsopt->opt = TCP_OPTION_TS;
    tsopt->len = TCP_OPTION_TS_LEN;
    tsopt->val = ee32(0x00000010U);   /* Newer than 0xFFFFFFF0 modulo 2^32 */
    tsopt->ecr = ee32(500);
    tsopt->pad = TCP_OPTION_NOP;
    tsopt->eoo = TCP_OPTION_NOP;

    memcpy(seg->data + TCP_OPTIONS_LEN, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen + sizeof(payload)));

    (void)wolfIP_poll(&s, 200);

    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack + (uint32_t)sizeof(payload));
    ck_assert_uint_eq(queue_pop(&ts->sock.tcp.rxbuf, out, sizeof(out)),
                      (uint32_t)sizeof(payload));
    ck_assert_mem_eq(out, payload, sizeof(payload));
    ck_assert_uint_eq(ee32(ts->sock.tcp.last_ts), 0x00000010U);
}
END_TEST

/* RFC 7323 §3.2: once timestamps are negotiated, a non-RST segment that
 * arrives without a TSopt is silently dropped. */
START_TEST(test_regression_paws_drops_segment_without_timestamp_option)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint32_t original_ack;
    uint32_t tcp_hlen = TCP_HEADER_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;
    last_frame_sent_count = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(5000);
    ts->sock.tcp.ts_recent_valid = 1;  /* TS.Recent = 5000 */
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    original_ack = ts->sock.tcp.ack;

    /* In-window data segment carrying no options at all, so the header is
     * the bare 20 bytes and tcp_parse_options finds no TSopt. */
    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + tcp_hlen + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = (uint8_t)(tcp_hlen << 2);
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(100);  /* == rcv_nxt, in-window */
    seg->ack = ee32(ts->sock.tcp.seq);
    seg->win = ee16(65535);

    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen + sizeof(payload)));

    /* Dropped: rcv_nxt does not advance and no payload reaches the receive
     * queue.  Silently: nothing is transmitted in reply. */
    ck_assert_uint_eq(ts->sock.tcp.ack, original_ack);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0);
    ck_assert_uint_eq(last_frame_sent_count, 0);
}
END_TEST

/* RFC 7323 §5.3: PAWS verification takes precedence over the regular
 * segment acceptability test. A replayed segment that fails the sequence
 * test and omits the TSopt on a timestamp-synchronized connection is
 * dropped silently, without the ACK an unacceptable segment would
 * otherwise elicit. */
START_TEST(test_regression_paws_preempts_acceptability_for_replayed_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t buf[sizeof(struct wolfIP_tcp_seg) + 4];
    struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)buf;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint32_t tcp_hlen = TCP_HEADER_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;
    last_frame_sent_count = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(5000);
    ts->sock.tcp.ts_recent_valid = 1;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Replayed data behind rcv_nxt (fails the acceptability test) with no
     * TSopt (PAWS violation). */
    memset(buf, 0, sizeof(buf));
    seg->ip.ver_ihl = 0x45;
    seg->ip.ttl = 64;
    seg->ip.proto = WI_IPPROTO_TCP;
    seg->ip.len = ee16(IP_HEADER_LEN + tcp_hlen + sizeof(payload));
    seg->ip.src = ee32(ts->remote_ip);
    seg->ip.dst = ee32(ts->local_ip);
    seg->dst_port = ee16(ts->src_port);
    seg->src_port = ee16(ts->dst_port);
    seg->hlen = (uint8_t)(tcp_hlen << 2);
    seg->flags = TCP_FLAG_ACK;
    seg->seq = ee32(50);
    seg->ack = ee32(ts->sock.tcp.seq);
    seg->win = ee16(65535);

    memcpy(seg->data, payload, sizeof(payload));
    fix_tcp_checksums(seg);

    tcp_input(&s, TEST_PRIMARY_IF, seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen + sizeof(payload)));
    wolfIP_poll(&s, 1000);

    /* Dropped silently before the acceptability test runs: no reply frame,
     * no payload delivery. */
    ck_assert_uint_eq(ts->sock.tcp.ack, 100);
    ck_assert_uint_eq(queue_len(&ts->sock.tcp.rxbuf), 0);
    ck_assert_uint_eq(last_frame_sent_count, 0);
}
END_TEST

/* RFC 7323 §3.2: LAST_ACK is a synchronized state, so a final ACK that
 * arrives without a TSopt is silently dropped instead of closing the
 * connection. */
START_TEST(test_regression_paws_drops_last_ack_segment_without_timestamp_option)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;
    uint32_t tcp_hlen = TCP_HEADER_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;
    last_frame_sent_count = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.last = 999; /* FIN was at seq 999 */
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(5000);
    ts->sock.tcp.ts_recent_valid = 1;  /* TS.Recent = 5000 */
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* In-window ACK covering our FIN, carrying no options at all, so the
     * header is the bare 20 bytes and tcp_parse_options finds no TSopt. */
    memset(&seg, 0, sizeof(seg));
    seg.ip.ver_ihl = 0x45;
    seg.ip.ttl = 64;
    seg.ip.proto = WI_IPPROTO_TCP;
    seg.ip.len = ee16(IP_HEADER_LEN + tcp_hlen);
    seg.ip.src = ee32(ts->remote_ip);
    seg.ip.dst = ee32(ts->local_ip);
    seg.dst_port = ee16(ts->src_port);
    seg.src_port = ee16(ts->dst_port);
    seg.hlen = (uint8_t)(tcp_hlen << 2);
    seg.flags = TCP_FLAG_ACK;
    seg.seq = ee32(100);  /* == rcv_nxt, in-window */
    seg.ack = ee32(1001); /* ACKs the FIN */
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen));

    /* Dropped: the connection must not be torn down by a segment that
     * never passed PAWS.  Silently: nothing is queued or transmitted. */
    ck_assert_int_eq(ts->sock.tcp.state, TCP_LAST_ACK);
    ck_assert_ptr_null(fifo_peek(&ts->sock.tcp.txbuf));
    ck_assert_uint_eq(last_frame_sent_count, 0);
}
END_TEST

/* RFC 7323 §3.2: TIME_WAIT is a synchronized state, so a retransmitted FIN
 * that arrives without a TSopt is silently dropped instead of being
 * answered with an ACK. */
START_TEST(test_regression_paws_drops_time_wait_segment_without_timestamp_option)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg fin_retx;
    uint32_t tcp_hlen = TCP_HEADER_LEN;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    last_frame_sent_size = 0;
    last_frame_sent_count = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac,
           (uint8_t[]){0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, 6);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_TIME_WAIT;
    /* Peer FIN had seq=100; we already advanced rcv_nxt past it. */
    ts->sock.tcp.ack = 101;
    ts->sock.tcp.seq = 200;
    ts->sock.tcp.snd_una = 200;
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->sock.tcp.ts_enabled = 1;
    ts->sock.tcp.last_ts = ee32(5000);
    ts->sock.tcp.ts_recent_valid = 1;  /* TS.Recent = 5000 */
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    memset(&fin_retx, 0, sizeof(fin_retx));
    fin_retx.ip.ver_ihl = 0x45;
    fin_retx.ip.ttl = 64;
    fin_retx.ip.proto = WI_IPPROTO_TCP;
    fin_retx.ip.len = ee16(IP_HEADER_LEN + tcp_hlen);
    fin_retx.ip.src = ee32(ts->remote_ip);
    fin_retx.ip.dst = ee32(ts->local_ip);
    fin_retx.dst_port = ee16(ts->src_port);
    fin_retx.src_port = ee16(ts->dst_port);
    fin_retx.hlen = (uint8_t)(tcp_hlen << 2);
    fin_retx.flags = TCP_FLAG_FIN | TCP_FLAG_ACK;
    fin_retx.seq = ee32(100);
    fin_retx.ack = ee32(ts->sock.tcp.seq);
    fin_retx.win = ee16(65535);
    fix_tcp_checksums(&fin_retx);

    tcp_input(&s, TEST_PRIMARY_IF, &fin_retx,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_hlen));

    /* Dropped silently: no ACK is queued for a segment that never passed
     * PAWS.  The socket stays in TIME_WAIT under its own close timer. */
    ck_assert_int_eq(ts->sock.tcp.state, TCP_TIME_WAIT);
    ck_assert_ptr_null(fifo_peek(&ts->sock.tcp.txbuf));
    ck_assert_uint_eq(last_frame_sent_count, 0);
}
END_TEST


/* RFC 2131 s4.4.1: if the client receives a DHCPNAK, it must restart
 * the configuration process.  The current code silently ignores NAKs
 * during RENEWING/REBINDING because dhcp_parse_ack returns -1 and
 * dhcp_poll treats that as a no-op. */
START_TEST(test_regression_dhcp_nak_restarts_configuration)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    struct ipconf *primary;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0);

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    /* Simulate a RENEWING client that receives a DHCPNAK */
    s.dhcp_state = DHCP_RENEWING;
    s.dhcp_xid = 0x12345678U;
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    /* Build a minimal DHCPNAK message (type 6) */
    memset(&msg, 0, sizeof(msg));
    msg.op = 2; /* BOOT_REPLY */
    msg.hlen = 6;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(0x12345678U);
    memcpy(msg.chaddr, wolfIP_ll_at(&s, WOLFIP_PRIMARY_IF_IDX)->mac, 6);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = 6; /* DHCPNAK */
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    (void)dhcp_poll(&s);

    /* After receiving NAK, the client must not remain in RENEWING.
     * It should restart discovery (transition to DHCP_OFF or
     * DHCP_DISCOVER_SENT). */
    ck_assert_int_ne(s.dhcp_state, DHCP_RENEWING);
    ck_assert_int_ne(s.dhcp_state, DHCP_BOUND);
}
END_TEST

/* RFC 2131 s2: server-to-client DHCP messages use BOOT_REPLY.
 * A reflected or malformed BOOT_REQUEST must not be treated as a DHCPNAK. */
START_TEST(test_regression_dhcp_boot_request_nak_ignored)
{
    struct wolfIP s;
    struct dhcp_msg msg;
    struct dhcp_option *opt;
    struct tsocket *ts;
    struct ipconf *primary;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000064U, 0xFFFFFF00U, 0);

    s.dhcp_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dhcp_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dhcp_udp_sd)];

    s.dhcp_state = DHCP_RENEWING;
    s.dhcp_xid = 0x12345678U;
    primary = wolfIP_primary_ipconf(&s);
    ck_assert_ptr_nonnull(primary);

    memset(&msg, 0, sizeof(msg));
    msg.op = BOOT_REQUEST;
    msg.magic = ee32(DHCP_MAGIC);
    msg.xid = ee32(0x12345678U);
    opt = (struct dhcp_option *)msg.options;
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_NAK;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_END;

    enqueue_udp_rx(ts, &msg, sizeof(msg), DHCP_SERVER_PORT);
    (void)dhcp_poll(&s);

    ck_assert_int_eq(s.dhcp_state, DHCP_RENEWING);
    ck_assert_uint_eq(primary->ip, 0x0A000064U);
}
END_TEST

/* DNS response parser does not check the RCODE field.  An error response
 * such as NXDOMAIN (RCODE=3) passes the QR+RD check, the empty answer
 * section is silently skipped, and the query stays active until the
 * retry timer fires.  RFC 1035 s4.1.1: RCODE != 0 is an error. */
START_TEST(test_regression_dns_rcode_error_aborts_query)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint8_t response[64];
    struct dns_header *hdr = (struct dns_header *)response;
    struct dns_question *q;
    int pos;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;

    /* Set up an active DNS query */
    s.dns_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(s.dns_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(s.dns_udp_sd)];
    s.dns_id = 0xABCD;
    s.dns_query_type = DNS_QUERY_TYPE_A;
    s.dns_lookup_cb = test_dns_lookup_cb;

    /* Build a DNS response with RCODE=3 (NXDOMAIN).
     * flags = 0x8183: QR=1, RD=1, RA=1, RCODE=3
     * ancount=0 (no answers, as expected for NXDOMAIN). */
    memset(response, 0, sizeof(response));
    hdr->id = ee16(0xABCD);
    hdr->flags = ee16(0x8183);
    hdr->qdcount = ee16(1);
    hdr->ancount = ee16(0);
    pos = sizeof(struct dns_header);
    response[pos++] = 3; memcpy(&response[pos], "foo", 3); pos += 3;
    response[pos++] = 3; memcpy(&response[pos], "com", 3); pos += 3;
    response[pos++] = 0;
    q = (struct dns_question *)(response + pos);
    q->qtype = ee16(DNS_A);
    q->qclass = ee16(1);
    pos += sizeof(struct dns_question);

    enqueue_udp_rx(ts, response, (uint16_t)pos, DNS_PORT);
    dns_callback(s.dns_udp_sd, CB_EVENT_READABLE, &s);

    /* The query must be aborted after receiving an authoritative error,
     * not left active for the retry timer to fire. */
    ck_assert_uint_eq(s.dns_id, 0);
    ck_assert_int_eq(s.dns_query_type, DNS_QUERY_TYPE_NONE);
}
END_TEST


/* RFC 768: if the computed UDP checksum is zero, it must be transmitted
 * as 0xFFFF.  A zero checksum means "no checksum computed" and the
 * receiver would skip verification.  The current code stores the raw
 * transport_checksum result without zero-substitution. */
START_TEST(test_regression_udp_checksum_zero_substituted_with_ffff)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_udp_datagram udp;

    /* Craft a UDP datagram whose pseudo-header + data sums to 0xFFFF
     * in one's complement, causing transport_checksum to return 0.
     *
     * Pseudo-header: src=0, dst=0, proto=0x11, len=8
     *   sum = 0x0011 + 0x0008 = 0x0019
     * UDP header: src_port=0xFFDE, dst_port=0, udp_len=8, csum=0
     *   sum += 0xFFDE + 0 + 0x0008 = 0xFFE6
     * Total = 0x0019 + 0xFFE6 = 0xFFFF -> ~0xFFFF = 0 */

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0, 0, 0);

    /* Set up a UDP socket so ip_output_add_header can be called */
    ts = &s.udpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_UDP;
    ts->S = &s;
    ts->local_ip = 0;
    ts->remote_ip = 0;
    ts->if_idx = TEST_PRIMARY_IF;

    memset(&udp, 0, sizeof(udp));
    udp.src_port = ee16(0xFFDE);
    udp.dst_port = 0;
    udp.len = ee16(8);
    udp.csum = 0;

    ip_output_add_header(ts, (struct wolfIP_ip_packet *)&udp,
                         WI_IPPROTO_UDP, ts->local_ip, ts->remote_ip,
                         IP_HEADER_LEN + 8);

    /* The stored checksum must be 0xFFFF, not 0. */
    ck_assert_uint_ne(udp.csum, 0);
    ck_assert_uint_eq(ee16(udp.csum), 0xFFFF);
}
END_TEST


/* RFC 9293 s3.10.7.2: segment acceptability applies to all synchronized
 * states including LAST_ACK.  The current LAST_ACK handler processes ACKs
 * without checking tcp_segment_acceptable, so an out-of-window ACK could
 * close the connection. */
START_TEST(test_regression_last_ack_rejects_out_of_window_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg seg;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_PRIMARY_IF;
    ts->sock.tcp.state = TCP_LAST_ACK;
    ts->sock.tcp.ack = 100;
    ts->sock.tcp.seq = 1000;
    ts->sock.tcp.snd_una = 1000;
    ts->sock.tcp.last = 999; /* FIN was at seq 999 */
    ts->sock.tcp.cwnd = TCP_MSS;
    ts->sock.tcp.peer_rwnd = TCP_MSS;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x0A000001U;
    ts->remote_ip = 0x0A000002U;
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, ts->sock.tcp.ack);
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);

    /* Send an ACK with an out-of-window sequence number.
     * rcv_nxt = 100, window = RXBUF_SIZE (20480), so seq = 99999
     * is far outside the window. */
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
    seg.flags = TCP_FLAG_ACK;
    seg.seq = ee32(99999);
    seg.ack = ee32(1001); /* ACKs the FIN */
    seg.win = ee16(65535);
    fix_tcp_checksums(&seg);

    tcp_input(&s, TEST_PRIMARY_IF, &seg,
              (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN));

    /* The out-of-window segment must be rejected; connection must
     * remain in LAST_ACK, not transition to CLOSED. */
    ck_assert_int_eq(ts->sock.tcp.state, TCP_LAST_ACK);
}
END_TEST

/* dns_id is assigned from wolfIP_getrandom() which can truncate to 0.
 * Zero is the sentinel for "no query active," so a zero dns_id breaks
 * the re-entry guard, disables retransmission, and puts a predictable
 * transaction ID on the wire. */
START_TEST(test_regression_dns_id_never_zero)
{
    struct wolfIP s;
    uint16_t id = 0;

    wolfIP_init(&s);
    mock_link_init(&s);
    s.dns_server = 0x08080808U;

    /* Force wolfIP_getrandom to return 0 */
    test_rand_override_enabled = 1;
    test_rand_override_value = 0;

    ck_assert_int_eq(dns_send_query(&s, "example.com", &id, DNS_A), 0);

    /* dns_id must never be zero even when the RNG returns zero */
    ck_assert_uint_ne(s.dns_id, 0);
    ck_assert_uint_ne(id, 0);

    test_rand_override_enabled = 0;
}
END_TEST

START_TEST(test_raw_socket_recv_captures_ip_header)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[sizeof(struct wolfIP_ip_packet) + 8];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    struct wolfIP_sockaddr_in from;
    socklen_t from_len = sizeof(from);
    uint8_t rxbuf[64];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 32;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + sizeof(payload));
    frame->src = ee32(0x0A000002U);
    frame->dst = ee32(0x0A000001U);
    memcpy(frame->data, payload, sizeof(payload));
    frame->csum = 0;
    iphdr_set_checksum(frame);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));

    memset(rxbuf, 0, sizeof(rxbuf));
    memset(&from, 0, sizeof(from));
    from_len = sizeof(from);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                (struct wolfIP_sockaddr *)&from, &from_len),
            IP_HEADER_LEN + (int)sizeof(payload));
    ck_assert_mem_eq(rxbuf, ((uint8_t *)frame) + ETH_HEADER_LEN,
            IP_HEADER_LEN + sizeof(payload));
    ck_assert_uint_eq(ee32(from.sin_addr.s_addr), ee32(frame->src));
    ck_assert_uint_eq(from_len, sizeof(from));
}
END_TEST

/* F-5070: raw_try_recv must honour a raw socket's bound_local_ip and if_idx,
 * mirroring the TCP/UDP bind contract. A socket bound to one local IP/interface
 * must not receive protocol-matching traffic for other destinations or arriving
 * on other interfaces. The frame is rebuilt before every injection because the
 * unit build enables forwarding, which rewrites the buffer in place. */
#define RAW_BIND_FRAME_LEN (ETH_HEADER_LEN + IP_HEADER_LEN + 8)
static void raw_bind_build_frame(struct wolfIP *s, struct wolfIP_ip_packet *frame,
        size_t bufsz, uint32_t dst)
{
    static const uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    memset(frame, 0, bufsz);
    memcpy(frame->eth.dst, s->ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 32;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + (uint16_t)sizeof(payload));
    frame->src = ee32(0x0A000002U);
    frame->dst = ee32(dst);
    memcpy(frame->data, payload, sizeof(payload));
    iphdr_set_checksum(frame);
}

START_TEST(test_raw_socket_recv_honors_bound_local_ip_and_if)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *rs;
    uint8_t frame_buf[sizeof(struct wolfIP_ip_packet) + 8];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t rxbuf[64];
    const int delivered = IP_HEADER_LEN + 8;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    rs = &s.rawsockets[SOCKET_UNMARK(sd)];

    /* Bound to 10.0.0.1: a packet destined elsewhere must be filtered out. */
    rs->bound_local_ip = 0x0A000001U;
    rs->recv_if_idx = WOLFIP_RAWSOCK_ANY_IF;
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0A0000FEU);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                NULL, 0), -WOLFIP_EAGAIN);

    /* Same socket, packet destined to the bound IP: delivered. */
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0A000001U);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                NULL, 0), delivered);

    /* Catch-all destination but bound to a different interface: filtered. */
    rs->bound_local_ip = IPADDR_ANY;
    rs->recv_if_idx = (uint8_t)(TEST_PRIMARY_IF + 1U);
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0A000001U);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                NULL, 0), -WOLFIP_EAGAIN);

    /* recv_if_idx == ANY means "any interface": delivered on the arriving one. */
    rs->recv_if_idx = WOLFIP_RAWSOCK_ANY_IF;
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0A000001U);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                NULL, 0), delivered);
}
END_TEST

START_TEST(test_raw_socket_send_and_wildcard_bind_keep_any_if_recv)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *rs;
    struct wolfIP_sockaddr_in sin;
    uint8_t frame_buf[sizeof(struct wolfIP_ip_packet) + 8];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t rxbuf[64];
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    const int delivered = IP_HEADER_LEN + 8;

    setup_stack_with_two_ifaces(&s, 0x0A000001U, 0x0B000001U);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    rs = &s.rawsockets[SOCKET_UNMARK(sd)];

    /* Send one datagram to the second subnet: the egress route lands in
     * if_idx. That must not turn the socket into a single-interface
     * receiver. */
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0B000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload),
            0, (const struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    ck_assert_uint_eq(rs->if_idx, (uint8_t)TEST_SECOND_IF);

    /* A frame arriving on the primary interface is still delivered. */
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0A000001U);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
            NULL, 0), delivered);

    /* ...and one arriving on the second interface is delivered too. The
     * frame must carry the second interface's MAC as eth dst, or the L2
     * dispatch drops it before the raw tap. */
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0B000001U);
    memcpy(frame->eth.dst, s.ll_dev[TEST_SECOND_IF].mac, 6);
    wolfIP_recv_ex(&s, TEST_SECOND_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
            NULL, 0), delivered);

    /* A wildcard bind keeps reception on every interface, not just the
     * primary one. */
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(IPADDR_ANY);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
            (const struct wolfIP_sockaddr *)&sin, sizeof(sin)), 0);
    ck_assert_uint_eq(rs->recv_if_idx, WOLFIP_RAWSOCK_ANY_IF);
    raw_bind_build_frame(&s, frame, sizeof(frame_buf), 0x0B000001U);
    memcpy(frame->eth.dst, s.ll_dev[TEST_SECOND_IF].mac, 6);
    wolfIP_recv_ex(&s, TEST_SECOND_IF, frame, RAW_BIND_FRAME_LEN);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
            NULL, 0), delivered);
}
END_TEST

START_TEST(test_raw_socket_send_hdrincl_respected)
{
    struct wolfIP s;
    int sd;
    uint8_t ip_buf[sizeof(struct wolfIP_ip_packet) + 4];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)ip_buf;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    uint32_t dst_ip = 0x0A000002U;
    uint8_t nh_mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    int one = 1;
    uint8_t *wire_ip;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = dst_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, 6);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_ICMP);
    ck_assert_int_ge(sd, 0);
    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, sd, WOLFIP_SOL_IP,
                WOLFIP_IP_HDRINCL, &one, sizeof(one)), 0);

    memset(ip, 0, sizeof(ip_buf));
    ip->ver_ihl = 0x45;
    ip->ttl = 99;
    ip->proto = WI_IPPROTO_ICMP;
    ip->len = ee16(IP_HEADER_LEN + sizeof(payload));
    ip->src = ee32(0x0A000001U);
    ip->dst = ee32(dst_ip);
    memcpy(ip->data, payload, sizeof(payload));
    ip->csum = 0;
    iphdr_set_checksum(ip);
    wire_ip = ((uint8_t *)ip) + ETH_HEADER_LEN;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(dst_ip);

    last_frame_sent_size = 0;
    memset(last_frame_sent, 0, sizeof(last_frame_sent));

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, wire_ip,
                IP_HEADER_LEN + sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)(IP_HEADER_LEN + sizeof(payload)));
    wolfIP_poll(&s, 0);

    ck_assert_uint_eq(last_frame_sent_size,
                      ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));
    {
        struct wolfIP_ip_packet *sent = (struct wolfIP_ip_packet *)last_frame_sent;
        ck_assert_uint_eq(sent->ttl, 99);
        ck_assert_uint_eq(sent->proto, WI_IPPROTO_ICMP);
        ck_assert_uint_eq(sent->len, ee16(IP_HEADER_LEN + sizeof(payload)));
        ck_assert_uint_eq(sent->src, ip->src);
        ck_assert_uint_eq(sent->dst, ip->dst);
        ck_assert_mem_eq(sent->data, payload, sizeof(payload));
        ck_assert_mem_eq(sent->eth.dst, nh_mac, 6);
        ck_assert_mem_eq(sent->eth.src, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    }
}
END_TEST

START_TEST(test_raw_socket_send_builds_ip_header)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    struct wolfIP_sockaddr_in sin;
    uint32_t dst_ip = 0x0A00000BU;
    uint8_t nh_mac[6] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = dst_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, sizeof(nh_mac));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(dst_ip);

    last_frame_sent_size = 0;
    memset(last_frame_sent, 0, sizeof(last_frame_sent));

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    wolfIP_poll(&s, 0);

    ck_assert_uint_eq(last_frame_sent_size,
                      ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));
    {
        struct wolfIP_ip_packet *sent = (struct wolfIP_ip_packet *)last_frame_sent;
        ck_assert_uint_eq(sent->ver_ihl, 0x45);
        ck_assert_uint_eq(ee16(sent->len), IP_HEADER_LEN + sizeof(payload));
        ck_assert_uint_eq(sent->proto, WI_IPPROTO_UDP);
        ck_assert_uint_eq(sent->dst, ee32(dst_ip));
        ck_assert_uint_eq(sent->src, ee32(0x0A000001U));
        ck_assert_uint_ne(sent->csum, 0);
        ck_assert_mem_eq(sent->data, payload, sizeof(payload));
        ck_assert_mem_eq(sent->eth.dst, nh_mac, 6);
        ck_assert_mem_eq(sent->eth.src, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    }
}
END_TEST

START_TEST(test_regression_raw_socket_send_ip_id_network_byte_order)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    struct wolfIP_sockaddr_in sin;
    uint32_t dst_ip = 0x0A00000BU;
    uint8_t nh_mac[6] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26};
    uint16_t expected_id;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = dst_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, sizeof(nh_mac));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(dst_ip);

    last_frame_sent_size = 0;
    memset(last_frame_sent, 0, sizeof(last_frame_sent));

    expected_id = s.ipcounter;

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    wolfIP_poll(&s, 0);

    ck_assert_uint_eq(last_frame_sent_size,
                      ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));
    {
        struct wolfIP_ip_packet *sent = (struct wolfIP_ip_packet *)last_frame_sent;
        ck_assert_uint_eq(ee16(sent->id), expected_id);
    }
    ck_assert_uint_eq(s.ipcounter, (uint16_t)(expected_id + 1));
}
END_TEST

/* F-6209: a driver -WOLFIP_EAGAIN from the link-layer send must leave the
 * descriptor queued for retry on the next poll, not silently drop the frame
 * (flush_raw_tx used to pop unconditionally, unlike flush_datagram_tx). */
START_TEST(test_regression_raw_socket_tx_eagain_keeps_descriptor)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    struct wolfIP_sockaddr_in sin;
    uint32_t dst_ip = 0x0A00000CU;
    uint8_t nh_mac[6] = {0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = dst_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, sizeof(nh_mac));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(dst_ip);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));

    mock_link_capture_reset();
    mock_send_eagain_armed = 1;

    /* The driver reports backpressure: nothing goes on the wire, and the
     * descriptor must stay queued at the FIFO head for the next poll. */
    wolfIP_poll(&s, 0);
    ck_assert_uint_eq(mock_sent_frames_count, 0U);
    ck_assert_ptr_nonnull(fifo_peek(&s.rawsockets[SOCKET_UNMARK(sd)].txbuf));

    /* Next poll: the queued frame is retransmitted intact. */
    mock_link_capture_reset();
    wolfIP_poll(&s, 0);
    ck_assert_uint_eq(mock_sent_frames_count, 1U);
    ck_assert_uint_eq(last_frame_sent_size,
                      ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));
    {
        struct wolfIP_ip_packet *sent = (struct wolfIP_ip_packet *)last_frame_sent;
        ck_assert_mem_eq(sent->data, payload, sizeof(payload));
        ck_assert_mem_eq(sent->eth.dst, nh_mac, 6);
    }
}
END_TEST

/* F-14516: a raw sendto larger than the egress interface frame MTU must be
 * rejected at admission; otherwise wolfIP_ll_xmit() fails it forever and the
 * undeliverable descriptor wedges the raw TX FIFO. */
START_TEST(test_regression_raw_socket_sendto_checks_interface_mtu)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[1490];
    uint8_t small[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    struct wolfIP_sockaddr_in sin;
    uint32_t dst_ip = 0x0A00000CU;
    uint8_t nh_mac[6] = {0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    ck_assert_int_eq(wolfIP_mtu_set(&s, TEST_PRIMARY_IF, 1514), 0);

    s.arp.neighbors[0].ip = dst_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, sizeof(nh_mac));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(dst_ip);
    memset(payload, 0xA5, sizeof(payload));

    /* 14 + 20 + 1490 = 1524 > 1514: must not be admitted. */
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            -WOLFIP_EINVAL);

    /* A following small datagram still flows. */
    mock_link_capture_reset();
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, small, sizeof(small), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(small));
    wolfIP_poll(&s, 0);
    ck_assert_uint_eq(mock_sent_frames_count, 1U);
}
END_TEST

START_TEST(test_raw_socket_sendto_short_addrlen_returns_einval)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    socklen_t bad_len = (socklen_t)(sizeof(struct wolfIP_sockaddr_in) - 1);

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, bad_len),
            -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_raw_socket_sendto_wrong_family_returns_einval)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_PACKET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_raw_socket_sendto_payload_too_large_for_ip_header_returns_einval)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[LINK_MTU];
    size_t len = (size_t)(LINK_MTU - ETH_HEADER_LEN - IP_HEADER_LEN + 1);

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    memset(payload, 0xAA, len);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, len, 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_getsockopt_invalid_fd_returns_einval)
{
    struct wolfIP s;
    int value = 0;
    socklen_t optlen = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, -1, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL,
                &value, &optlen), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_getsockopt_invalid_raw_fd_returns_einval)
{
    struct wolfIP s;
    int value = 0;
    socklen_t optlen = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, MARK_RAW_SOCKET | WOLFIP_MAX_RAWSOCKETS,
                WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL, &value, &optlen), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_getsockopt_invalid_packet_fd_returns_einval)
{
    struct wolfIP s;
    int value = 0;
    socklen_t optlen = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, MARK_PACKET_SOCKET | WOLFIP_MAX_PACKETSOCKETS,
                WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL, &value, &optlen), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_getsockopt_unsupported_option_returns_einval)
{
    struct wolfIP s;
    int value = 0;
    socklen_t optlen = sizeof(value);
    int sd;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(sd, 0);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, sd, WOLFIP_SOL_IP, 0x1234,
                &value, &optlen), 0);
}
END_TEST

START_TEST(test_packet_socket_recv_frame)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + 6];
    struct wolfIP_eth_frame *frame = (struct wolfIP_eth_frame *)frame_buf;
    uint8_t payload[6] = {0, 1, 2, 3, 4, 5};
    struct wolfIP_sockaddr_ll sll;
    struct wolfIP_sockaddr_ll bind_sll;
    socklen_t sll_len = sizeof(sll);
    uint8_t rxbuf[sizeof(struct wolfIP_eth_frame) + sizeof(payload)];
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex = TEST_PRIMARY_IF;
    bind_sll.sll_halen = 6;
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->dst, ll->mac, 6);
    memcpy(frame->src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->type = ee16(ETH_TYPE_IP);
    memcpy(frame->data, payload, sizeof(payload));

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   (uint32_t)(ETH_HEADER_LEN + sizeof(payload)));

    memset(&sll, 0, sizeof(sll));
    sll_len = sizeof(sll);
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                (struct wolfIP_sockaddr *)&sll, &sll_len),
            (int)(ETH_HEADER_LEN + sizeof(payload)));
    ck_assert_mem_eq(rxbuf, frame, ETH_HEADER_LEN + sizeof(payload));
    ck_assert_uint_eq(sll.sll_family, AF_PACKET);
    ck_assert_uint_eq(sll.sll_protocol, frame->type);
    ck_assert_int_eq(sll.sll_ifindex, TEST_PRIMARY_IF);
    ck_assert_uint_eq(sll.sll_halen, 6);
    ck_assert_mem_eq(sll.sll_addr, frame->src, 6);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_send_frame)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    uint8_t frame_buf[ETH_HEADER_LEN + 8];
    struct wolfIP_eth_frame *ethf = (struct wolfIP_eth_frame *)frame_buf;
    struct wolfIP_ll_dev *ll;
    struct wolfIP_sockaddr_ll bind_sll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex = TEST_PRIMARY_IF;
    bind_sll.sll_halen = 6;
    memset(bind_sll.sll_addr, 0xFF, 6);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);
    sll.sll_ifindex = TEST_PRIMARY_IF;
    sll.sll_halen = 6;
    memset(sll.sll_addr, 0xFF, 6);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(ethf->dst, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(ethf->src, "\x00\x00\x00\x00\x00\x01", 6);
    ethf->type = ee16(ETH_TYPE_IP);
    memset(ethf->data, 0xAB, 8);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_buf, sizeof(frame_buf), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)),
            (int)sizeof(frame_buf));
    {
        struct packetsocket *ps = &s.packetsockets[SOCKET_UNMARK(sd)];
        struct pkt_desc *desc = fifo_peek(&ps->txbuf);
        if (desc) {
            struct wolfIP_eth_frame *queued =
                (struct wolfIP_eth_frame *)(ps->txmem + desc->pos + sizeof(*desc));
            ck_assert_uint_eq(desc->len, sizeof(frame_buf));
            ck_assert_mem_eq(queued->dst, "\xff\xff\xff\xff\xff\xff", 6);
            ck_assert_mem_eq(queued->src, ll->mac, 6);
            ck_assert_uint_eq(queued->type, ee16(ETH_TYPE_IP));
            ck_assert_mem_eq(queued->data, ethf->data, 8);
        }
        ck_assert_uint_eq(ps->if_idx, TEST_PRIMARY_IF);
    }
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

/* F-6209: same retry contract for packet sockets: a driver -WOLFIP_EAGAIN
 * must keep the frame queued, not drop it. */
START_TEST(test_regression_packet_socket_tx_eagain_keeps_descriptor)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    struct wolfIP_sockaddr_ll bind_sll;
    uint8_t frame_buf[ETH_HEADER_LEN + 8];
    struct wolfIP_eth_frame *ethf = (struct wolfIP_eth_frame *)frame_buf;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex = TEST_PRIMARY_IF;
    bind_sll.sll_halen = 6;
    memset(bind_sll.sll_addr, 0xFF, 6);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);
    sll.sll_ifindex = TEST_PRIMARY_IF;
    sll.sll_halen = 6;
    memset(sll.sll_addr, 0xFF, 6);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(ethf->dst, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(ethf->src, "\x00\x00\x00\x00\x00\x01", 6);
    ethf->type = ee16(ETH_TYPE_IP);
    memset(ethf->data, 0xCD, 8);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_buf, sizeof(frame_buf), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)),
            (int)sizeof(frame_buf));

    mock_link_capture_reset();
    mock_send_eagain_armed = 1;

    wolfIP_poll(&s, 0);
    ck_assert_uint_eq(mock_sent_frames_count, 0U);
    ck_assert_ptr_nonnull(
            fifo_peek(&s.packetsockets[SOCKET_UNMARK(sd)].txbuf));

    mock_link_capture_reset();
    wolfIP_poll(&s, 0);
    ck_assert_uint_eq(mock_sent_frames_count, 1U);
    ck_assert_uint_eq(last_frame_sent_size, sizeof(frame_buf));
    {
        struct wolfIP_eth_frame *sent = (struct wolfIP_eth_frame *)last_frame_sent;
        ck_assert_mem_eq(sent->data, ethf->data, 8);
    }
}
END_TEST

#if WOLFIP_PACKET_SOCKETS
/* F-4501: a SENDING-filter block must not desync the TX walk from fifo_pop().
 * Frame A (PKT_A_LEN) is blocked; frame B (PKT_B_LEN) is accepted. The filter
 * counts how many times each length reaches the SENDING hook: the bug walked
 * with fifo_next() but removed the tail with fifo_pop(), re-peeking and
 * re-sending B (B seen twice). The fix drops the blocked frame and sends B
 * exactly once. */
#define PKT_F4501_A_LEN ((uint32_t)(ETH_HEADER_LEN + 8))
#define PKT_F4501_B_LEN ((uint32_t)(ETH_HEADER_LEN + 16))
static int pkt_f4501_block_a_calls;
static int pkt_f4501_b_send_calls;
static int pkt_f4501_filter_cb(void *arg, const struct wolfIP_filter_event *event)
{
    (void)arg;
    if (event && event->reason == WOLFIP_FILT_SENDING) {
        if (event->length == PKT_F4501_A_LEN) {
            pkt_f4501_block_a_calls++;
            return 1; /* block frame A */
        }
        if (event->length == PKT_F4501_B_LEN)
            pkt_f4501_b_send_calls++;
    }
    return 0;
}

START_TEST(test_packet_socket_tx_filter_block_does_not_resend)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    struct wolfIP_sockaddr_ll bind_sll;
    uint8_t frame_a[PKT_F4501_A_LEN];
    uint8_t frame_b[PKT_F4501_B_LEN];
    struct wolfIP_eth_frame *eth_a = (struct wolfIP_eth_frame *)frame_a;
    struct wolfIP_eth_frame *eth_b = (struct wolfIP_eth_frame *)frame_b;
    struct packetsocket *ps;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex = TEST_PRIMARY_IF;
    bind_sll.sll_halen = 6;
    memset(bind_sll.sll_addr, 0xFF, 6);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);
    sll.sll_ifindex = TEST_PRIMARY_IF;
    sll.sll_halen = 6;
    memset(sll.sll_addr, 0xFF, 6);

    /* Queue [A, B]; A is shorter so the filter can tell them apart. */
    memset(frame_a, 0, sizeof(frame_a));
    memcpy(eth_a->dst, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(eth_a->src, "\x00\x00\x00\x00\x00\x01", 6);
    eth_a->type = ee16(ETH_TYPE_IP);
    memset(eth_a->data, 0xAA, sizeof(frame_a) - ETH_HEADER_LEN);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_a, sizeof(frame_a), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), (int)sizeof(frame_a));

    memset(frame_b, 0, sizeof(frame_b));
    memcpy(eth_b->dst, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(eth_b->src, "\x00\x00\x00\x00\x00\x02", 6);
    eth_b->type = ee16(ETH_TYPE_IP);
    memset(eth_b->data, 0xBB, sizeof(frame_b) - ETH_HEADER_LEN);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_b, sizeof(frame_b), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), (int)sizeof(frame_b));

    pkt_f4501_block_a_calls = 0;
    pkt_f4501_b_send_calls = 0;
    wolfIP_filter_set_callback(pkt_f4501_filter_cb, NULL);
    wolfIP_filter_set_mask(~0U);

    wolfIP_poll(&s, 1000);

    wolfIP_filter_set_callback(NULL, NULL);
    wolfIP_filter_set_mask(0);

    /* A was filtered (and dropped), B was sent exactly once - not twice. */
    ck_assert_int_ge(pkt_f4501_block_a_calls, 1);
    ck_assert_int_eq(pkt_f4501_b_send_calls, 1);
    /* Both descriptors are gone: the blocked one is dropped, not left behind. */
    ps = &s.packetsockets[SOCKET_UNMARK(sd)];
    ck_assert_ptr_eq(fifo_peek(&ps->txbuf), NULL);
}
END_TEST
#endif /* WOLFIP_PACKET_SOCKETS */

START_TEST(test_packet_socket_sendto_wrong_family_returns_einval)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    uint8_t frame_buf[ETH_HEADER_LEN + 8];

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_INET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);

    memset(frame_buf, 0xAB, sizeof(frame_buf));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_buf, sizeof(frame_buf), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)),
            -WOLFIP_EINVAL);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_setsockopt_rejected)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    int one = 1;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);
    ck_assert_int_eq(wolfIP_sock_setsockopt(&s, sd, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL,
                &one, sizeof(one)), -WOLFIP_EINVAL);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_getsockopt_rejected)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    int value = 0;
    socklen_t optlen = sizeof(value);

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);
    ck_assert_int_eq(wolfIP_sock_getsockopt(&s, sd, WOLFIP_SOL_IP, WOLFIP_IP_RECVTTL,
                &value, &optlen), -WOLFIP_EINVAL);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_recv_wrong_proto_ignored)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + 6];
    struct wolfIP_eth_frame *frame = (struct wolfIP_eth_frame *)frame_buf;
    struct wolfIP_ll_dev *ll;
    uint8_t rxbuf[64];

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_getdev_ex(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->dst, ll->mac, 6);
    memcpy(frame->src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->type = ee16(ETH_TYPE_ARP);
    memset(frame->data, 0xAA, 6);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, (uint32_t)(ETH_HEADER_LEN + 6));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EAGAIN);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_recv_other_interface_ignored)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + 6];
    struct wolfIP_eth_frame *frame = (struct wolfIP_eth_frame *)frame_buf;
    uint8_t rxbuf[64];
    uint8_t other_mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};

    wolfIP_init(&s);
    mock_link_init(&s);
    mock_link_init_idx(&s, TEST_SECOND_IF, other_mac);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    {
        struct wolfIP_sockaddr_ll bind_sll;
        memset(&bind_sll, 0, sizeof(bind_sll));
        bind_sll.sll_family = AF_PACKET;
        bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
        bind_sll.sll_ifindex = TEST_PRIMARY_IF;
        bind_sll.sll_halen = 6;
        ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                    (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);
    }

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->dst, other_mac, 6);
    memcpy(frame->src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->type = ee16(ETH_TYPE_IP);
    memset(frame->data, 0xBB, 6);

    wolfIP_recv_ex(&s, TEST_SECOND_IF, frame, (uint32_t)(ETH_HEADER_LEN + 6));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EAGAIN);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_raw_socket_recv_protocol_mismatch)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[sizeof(struct wolfIP_ip_packet) + 4];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t payload[4] = {9, 8, 7, 6};
    uint8_t rxbuf[32];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\x00", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 16;
    frame->proto = WI_IPPROTO_TCP;
    frame->len = ee16(IP_HEADER_LEN + sizeof(payload));
    frame->src = ee32(0x0A000010U);
    frame->dst = ee32(0x0A000001U);
    memcpy(frame->data, payload, sizeof(payload));
    frame->csum = 0;
    iphdr_set_checksum(frame);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
                   ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));

    memset(rxbuf, 0, sizeof(rxbuf));
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_raw_socket_close_clears_entry)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *rs;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    rs = &s.rawsockets[SOCKET_UNMARK(sd)];
    rs->used = 1;
    rs->events = CB_EVENT_READABLE;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_uint_eq(rs->used, 0);
    ck_assert_uint_eq(rs->events, 0);
}
END_TEST

START_TEST(test_raw_socket_recv_short_frame_ignored)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN - 1];
    uint8_t rxbuf[32];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(frame_buf, 0, sizeof(frame_buf));
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame_buf, (uint32_t)sizeof(frame_buf));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_raw_socket_recv_too_short_drop_returns_einval)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *rs;
    uint8_t pkt[IP_HEADER_LEN - 1];
    uint8_t rxbuf[32];

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    rs = &s.rawsockets[SOCKET_UNMARK(sd)];

    memset(pkt, 0, sizeof(pkt));
    ck_assert_int_eq(fifo_push(&rs->rxbuf, pkt, sizeof(pkt)), 0);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EINVAL);
    ck_assert_ptr_eq(fifo_peek(&rs->rxbuf), NULL);
}
END_TEST

START_TEST(test_raw_socket_recvfrom_null_addrlen_rejected)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[sizeof(struct wolfIP_ip_packet) + 4];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t payload[4] = {1, 2, 3, 4};
    struct wolfIP_sockaddr_in from;
    uint8_t rxbuf[32];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 32;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + sizeof(payload));
    frame->src = ee32(0x0A000002U);
    frame->dst = ee32(0x0A000001U);
    memcpy(frame->data, payload, sizeof(payload));
    frame->csum = 0;
    iphdr_set_checksum(frame);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                (struct wolfIP_sockaddr *)&from, NULL), -WOLFIP_EINVAL);
}
END_TEST

START_TEST(test_raw_socket_recv_uses_ip_total_length)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN + 6];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t payload[2] = {0xAB, 0xCD};
    uint8_t padding[4] = {0x99, 0x98, 0x97, 0x96};
    uint8_t rxbuf[64];
    int ret;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 32;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN + sizeof(payload));
    frame->src = ee32(0x0A000002U);
    frame->dst = ee32(0x0A000001U);
    memcpy(frame->data, payload, sizeof(payload));
    memcpy(frame->data + sizeof(payload), padding, sizeof(padding));
    frame->csum = 0;
    iphdr_set_checksum(frame);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame,
            ETH_HEADER_LEN + IP_HEADER_LEN + sizeof(payload) + sizeof(padding));

    memset(rxbuf, 0, sizeof(rxbuf));
    ret = wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL);
    ck_assert_int_eq(ret, (int)(IP_HEADER_LEN + sizeof(payload)));
    ck_assert_mem_eq(rxbuf, ((uint8_t *)frame) + ETH_HEADER_LEN,
            IP_HEADER_LEN + sizeof(payload));
}
END_TEST

START_TEST(test_raw_socket_recv_oversize_drops_frame)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *rs;
    uint8_t pkt[IP_HEADER_LEN + 8];
    uint8_t rxbuf[4];

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    rs = &s.rawsockets[SOCKET_UNMARK(sd)];

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45;
    ck_assert_int_eq(fifo_push(&rs->rxbuf, pkt, sizeof(pkt)), 0);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EINVAL);
    ck_assert_ptr_eq(fifo_peek(&rs->rxbuf), NULL);
}
END_TEST

START_TEST(test_udp_short_frame_does_not_overread)
{
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + IP_HEADER_LEN];
    struct wolfIP_ip_packet *frame = (struct wolfIP_ip_packet *)frame_buf;
    uint8_t rxbuf[16];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->eth.dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->eth.src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->eth.type = ee16(ETH_TYPE_IP);
    frame->ver_ihl = 0x45;
    frame->ttl = 64;
    frame->proto = WI_IPPROTO_UDP;
    frame->len = ee16(IP_HEADER_LEN);
    frame->src = ee32(0x0A000002U);
    frame->dst = ee32(0x0A000001U);
    frame->csum = 0;
    iphdr_set_checksum(frame);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, (uint32_t)sizeof(frame_buf));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EAGAIN);
}
END_TEST

START_TEST(test_packet_socket_recvfrom_null_addrlen_rejected)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    uint8_t frame_buf[ETH_HEADER_LEN + 4];
    struct wolfIP_eth_frame *frame = (struct wolfIP_eth_frame *)frame_buf;
    struct wolfIP_sockaddr_ll from;
    uint8_t rxbuf[32];

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(frame, 0, sizeof(frame_buf));
    memcpy(frame->dst, s.ll_dev[TEST_PRIMARY_IF].mac, 6);
    memcpy(frame->src, "\xaa\xbb\xcc\xdd\xee\xff", 6);
    frame->type = ee16(ETH_TYPE_IP);
    memset(frame->data, 0xAA, 4);

    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, (uint32_t)sizeof(frame_buf));

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0,
                (struct wolfIP_sockaddr *)&from, NULL), -WOLFIP_EINVAL);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_recv_oversize_drops_frame)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    struct packetsocket *ps;
    uint8_t record[1 + ETH_HEADER_LEN + 8];
    struct wolfIP_eth_frame *frame = (struct wolfIP_eth_frame *)(record + 1);
    uint8_t rxbuf[4];

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);
    ps = &s.packetsockets[SOCKET_UNMARK(sd)];

    memset(record, 0, sizeof(record));
    record[0] = (uint8_t)TEST_PRIMARY_IF;
    frame->type = ee16(ETH_TYPE_IP);
    ck_assert_int_eq(fifo_push(&ps->rxbuf, record, sizeof(record)), 0);

    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, sd, rxbuf, sizeof(rxbuf), 0, NULL, NULL),
            -WOLFIP_EINVAL);
    ck_assert_ptr_eq(fifo_peek(&ps->rxbuf), NULL);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_packet_socket_close_clears_entry)
{
#if WOLFIP_PACKET_SOCKETS
    struct wolfIP s;
    int sd;
    struct packetsocket *ps;

    wolfIP_init(&s);
    mock_link_init(&s);

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ETH_TYPE_IP);
    ck_assert_int_ge(sd, 0);
    ps = &s.packetsockets[SOCKET_UNMARK(sd)];
    ps->used = 1;
    ps->events = CB_EVENT_READABLE;

    ck_assert_int_eq(wolfIP_sock_close(&s, sd), 0);
    ck_assert_uint_eq(ps->used, 0);
    ck_assert_uint_eq(ps->events, 0);
#else
    ck_abort_msg("WOLFIP_PACKET_SOCKETS disabled");
#endif
}
END_TEST

START_TEST(test_arp_lookup_ex_basic)
{
#ifdef ETHERNET
    struct wolfIP s;
    uint8_t mac[6];

    wolfIP_init(&s);
    mock_link_init(&s);

    ck_assert_int_eq(wolfIP_arp_lookup_ex(&s, 0, ee32(0x0A000002U), mac), -1);

    s.arp.neighbors[0].ip = ee32(0x0A000002U);
    s.arp.neighbors[0].if_idx = 0;
    memcpy(s.arp.neighbors[0].mac, "\x10\x20\x30\x40\x50\x60", 6);
    ck_assert_int_eq(wolfIP_arp_lookup_ex(&s, 0, ee32(0x0A000002U), mac), 0);
    ck_assert_mem_eq(mac, "\x10\x20\x30\x40\x50\x60", 6);
#else
    ck_abort_msg("ETHERNET disabled");
#endif
}
END_TEST


/* ----------------------------------------------------------------------- */
