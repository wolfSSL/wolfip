/* unit_tests_poll_dispatcher.c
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
/* ------------------------------------------------------------------ */
/* Helper state local to this file                                     */
/* ------------------------------------------------------------------ */

static int poll_dispatcher_poll_calls;
static int poll_dispatcher_frames_left;
/* Custom poll callback that synthesises minimal non-Ethernet frames */
static int poll_noneth_frame_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev;
    (void)len;
    if (poll_dispatcher_frames_left <= 0)
        return 0;
    poll_dispatcher_frames_left--;
    poll_dispatcher_poll_calls++;
    /* Return a minimal payload of 1 byte so len > 0 */
    memset(frame, 0, 1);
    return 1;
}

/* Poll that always returns 0 (no data) */
static int poll_returns_zero(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev; (void)frame; (void)len;
    poll_dispatcher_poll_calls++;
    return 0;
}

/* Poll that returns negative (error) */
static int poll_returns_negative(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev; (void)frame; (void)len;
    poll_dispatcher_poll_calls++;
    return -1;
}

/* Timer that re-arms itself once */
static int poll_rearm_timer_count;
static struct wolfIP *poll_rearm_stack_ptr;
static void poll_rearm_timer_cb(void *arg)
{
    struct wolfIP_timer new_tmr;
    (void)arg;
    poll_rearm_timer_count++;
    if (poll_rearm_timer_count == 1 && poll_rearm_stack_ptr) {
        memset(&new_tmr, 0, sizeof(new_tmr));
        new_tmr.cb = test_timer_cb;
        new_tmr.expires = 50; /* already expired at t=100 */
        timers_binheap_insert(&poll_rearm_stack_ptr->timers, new_tmr);
    }
}

/* Timer that cancels the next head in the heap */
static int poll_cancel_next_count;
static struct wolfIP *poll_cancel_next_stack;
static int poll_cancel_next_handle;
static void poll_cancel_first_timer_cb(void *arg)
{
    (void)arg;
    poll_cancel_next_count++;
    if (poll_cancel_next_stack && poll_cancel_next_handle != NO_TIMER)
        timer_binheap_cancel(&poll_cancel_next_stack->timers, poll_cancel_next_handle);
}

/* EAGAIN-returning send mock */
static int eagain_send_count;
static int eagain_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev; (void)frame; (void)len;
    eagain_send_count++;
    return -WOLFIP_EAGAIN;
}

/* ------------------------------------------------------------------ */
/* Device-poll path tests                                              */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_device_poll_returns_zero_exits_loop)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    poll_dispatcher_poll_calls = 0;
    ll->poll = poll_returns_zero;
    ll->non_ethernet = 0;

    (void)wolfIP_poll(&s, 100);
    /* poll was called exactly once (returned 0, loop exits) */
    ck_assert_int_eq(poll_dispatcher_poll_calls, 1);
}
END_TEST

START_TEST(test_poll_device_poll_returns_negative_exits_loop)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    poll_dispatcher_poll_calls = 0;
    ll->poll = poll_returns_negative;
    ll->non_ethernet = 0;

    (void)wolfIP_poll(&s, 100);
    /* poll was called once, negative means len <= 0, loop exits */
    ck_assert_int_eq(poll_dispatcher_poll_calls, 1);
}
END_TEST

START_TEST(test_poll_device_non_ethernet_path_receives)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    /* Configure as non-ethernet device and give it one frame to deliver */
    ll->non_ethernet = 1;
    ll->mtu = 128;
    poll_dispatcher_poll_calls = 0;
    poll_dispatcher_frames_left = 1;
    ll->poll = poll_noneth_frame_poll;

    (void)wolfIP_poll(&s, 100);
    /* poll was called at least once (the frame was fetched) */
    ck_assert_int_ge(poll_dispatcher_poll_calls, 1);
}
END_TEST

START_TEST(test_poll_device_non_ethernet_minimum_mtu_clamped)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    ll->non_ethernet = 1;
    /* Set mtu to LINK_MTU_MIN (64); wolfIP_ll_frame_mtu returns 64.
     * frame_mtu - ETH_HEADER_LEN == 64-14 = 50 bytes of payload space.
     * The poll loop should proceed (not break) since 64 > ETH_HEADER_LEN. */
    ll->mtu = LINK_MTU_MIN;
    poll_dispatcher_poll_calls = 0;
    poll_dispatcher_frames_left = 1;
    ll->poll = poll_noneth_frame_poll;

    (void)wolfIP_poll(&s, 100);
    /* poll was called (frame fetched) because frame_mtu > ETH_HEADER_LEN */
    ck_assert_int_ge(poll_dispatcher_poll_calls, 1);
}
END_TEST

START_TEST(test_poll_device_budget_exhaustion_stops_at_budget)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    /* Give budget+5 frames; poll should consume exactly WOLFIP_POLL_BUDGET */
    poll_dispatcher_frames_left = WOLFIP_POLL_BUDGET + 5;
    poll_dispatcher_poll_calls = 0;
    ll->non_ethernet = 1;
    ll->mtu = 256;
    ll->poll = poll_noneth_frame_poll;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_le(poll_dispatcher_poll_calls, WOLFIP_POLL_BUDGET + 1);
    /* At least WOLFIP_POLL_BUDGET calls were made */
    ck_assert_int_ge(poll_dispatcher_poll_calls, WOLFIP_POLL_BUDGET);
}
END_TEST

START_TEST(test_poll_device_no_poll_callback_skipped)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);
    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);

    /* Remove poll callback entirely; wolfIP_poll should not crash */
    ll->poll = NULL;
    (void)wolfIP_poll(&s, 100);
    /* no assertion needed beyond "does not crash" */
    ck_assert_int_eq(0, 0);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Timer tests                                                         */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_timer_fires_multiple_in_one_tick)
{
    struct wolfIP s;
    struct wolfIP_timer tmr;
    int i;

    wolfIP_init(&s);
    mock_link_init(&s);
    timer_cb_calls = 0;

    for (i = 0; i < 5; i++) {
        memset(&tmr, 0, sizeof(tmr));
        tmr.cb = test_timer_cb;
        tmr.expires = (uint64_t)(50 + i * 10);
        timers_binheap_insert(&s.timers, tmr);
    }
    /* Poll at t=100: all 5 timers are expired */
    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(timer_cb_calls, 5);
    ck_assert_uint_eq(s.timers.size, 0U);
}
END_TEST

START_TEST(test_poll_timer_cancelled_tombstone_drained_before_live_timer)
{
    struct wolfIP s;
    struct wolfIP_timer tmr;
    int handle;

    wolfIP_init(&s);
    mock_link_init(&s);
    timer_cb_calls = 0;

    /* Insert one timer and cancel it immediately (eager: gone physically) */
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 50;
    handle = timers_binheap_insert(&s.timers, tmr);

    /* Cancel removes the slot */
    timer_binheap_cancel(&s.timers, handle);

    /* Insert a second live timer after the cancelled one */
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 60;
    timers_binheap_insert(&s.timers, tmr);

    /* Poll at t=100: the live timer is due and is consumed.
     * Verify poll does not crash and the heap is empty afterwards. */
    (void)wolfIP_poll(&s, 100);
    /* Heap must be empty after the timer fired */
    ck_assert_uint_eq(s.timers.size, 0U);
}
END_TEST

START_TEST(test_poll_timer_callback_rearms_itself)
{
    struct wolfIP s;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);
    timer_cb_calls = 0;
    poll_rearm_timer_count = 0;
    poll_rearm_stack_ptr = &s;

    /* Insert the rearm-on-first-fire timer */
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = poll_rearm_timer_cb;
    tmr.expires = 50;
    timers_binheap_insert(&s.timers, tmr);

    /* First poll fires the timer, which inserts another timer at t=50 */
    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(poll_rearm_timer_count, 1);
    /* The re-armed timer (expires=50, already expired) should also fire */
    ck_assert_int_eq(timer_cb_calls, 1);
    /* Total timers used = 0 now (heap should be empty) */
    ck_assert_uint_eq(s.timers.size, 0U);

    poll_rearm_stack_ptr = NULL;
}
END_TEST

START_TEST(test_poll_timer_callback_cancels_sibling)
{
    struct wolfIP s;
    struct wolfIP_timer tmr;

    wolfIP_init(&s);
    mock_link_init(&s);
    timer_cb_calls = 0;
    poll_cancel_next_count = 0;
    poll_cancel_next_stack = &s;

    /* Insert the sibling timer first so it gets a known handle */
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 60;
    poll_cancel_next_handle = timers_binheap_insert(&s.timers, tmr);

    /* Insert the canceller at lower expiry so it fires first */
    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = poll_cancel_first_timer_cb;
    tmr.expires = 30;
    timers_binheap_insert(&s.timers, tmr);

    /* At t=100 both are expired; canceller fires first and cancels sibling */
    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(poll_cancel_next_count, 1);
    /* The sibling was cancelled; timer_cb should NOT have fired */
    ck_assert_int_eq(timer_cb_calls, 0);

    poll_cancel_next_stack = NULL;
    poll_cancel_next_handle = NO_TIMER;
}
END_TEST

/* ------------------------------------------------------------------ */
/* Socket callback dispatch                                            */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_icmp_socket_callback_dispatched)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    wolfIP_register_callback(&s, icmp_sd, test_socket_cb, NULL);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    ts->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, icmp_sd);
    ck_assert_uint_eq(ts->events, 0U); /* cleared after dispatch */
}
END_TEST

START_TEST(test_poll_tcp_socket_callback_dispatched)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    ts->sock.tcp.state = TCP_ESTABLISHED;
    wolfIP_register_callback(&s, tcp_sd, test_socket_cb, NULL);
    ts->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, tcp_sd);
    ck_assert_uint_eq(ts->events, 0U);
}
END_TEST

START_TEST(test_poll_udp_socket_callback_dispatched)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->events = CB_EVENT_WRITABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, udp_sd);
    ck_assert_uint_eq(ts->events, 0U);
}
END_TEST

#if WOLFIP_RAWSOCKETS
START_TEST(test_poll_raw_socket_callback_dispatched)
{
    struct wolfIP s;
    int raw_sd;
    struct rawsocket *r;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;

    raw_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_ICMP);
    ck_assert_int_ge(raw_sd, 0);
    wolfIP_register_callback(&s, raw_sd, test_socket_cb, NULL);
    r = &s.rawsockets[SOCKET_UNMARK(raw_sd)];
    r->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, raw_sd);
    ck_assert_uint_eq(r->events, 0U);
}
END_TEST
#endif /* WOLFIP_RAWSOCKETS */

#if WOLFIP_PACKET_SOCKETS
START_TEST(test_poll_packet_socket_callback_dispatched)
{
    struct wolfIP s;
    int pkt_sd;
    struct packetsocket *p;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;

    pkt_sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(pkt_sd, 0);
    wolfIP_register_callback(&s, pkt_sd, test_socket_cb, NULL);
    p = &s.packetsockets[SOCKET_UNMARK(pkt_sd)];
    p->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, pkt_sd);
    ck_assert_uint_eq(p->events, 0U);
}
END_TEST
#endif /* WOLFIP_PACKET_SOCKETS */

/* F-10259: an event raised on a raw/packet socket slot while the callback is
 * still on the stack (callback closes the socket and re-opens a new one in
 * the same slot) must survive dispatch. The old loops cleared the events
 * field after the callback returned, wiping the new socket's event so a
 * consumer waiting on it never woke. */
static struct wolfIP *f10259_stack;
static int f10259_reentered;

#if WOLFIP_RAWSOCKETS
static int f10259_reopen_fd;
static void f10259_raw_reopen_cb(int sock_fd, uint16_t events, void *arg)
{
    (void)events;
    (void)arg;
    if (!f10259_reentered) {
        f10259_reentered = 1;
        wolfIP_sock_close(f10259_stack, sock_fd);
        f10259_reopen_fd = wolfIP_sock_socket(f10259_stack, AF_INET,
                IPSTACK_SOCK_RAW, WI_IPPROTO_ICMP);
        if (f10259_reopen_fd >= 0) {
            wolfIP_register_callback(f10259_stack, f10259_reopen_fd,
                    test_socket_cb, NULL);
            /* Event raised on the reused slot while the old callback is
             * still executing. */
            f10259_stack->rawsockets[SOCKET_UNMARK(f10259_reopen_fd)].events |=
                CB_EVENT_WRITABLE;
        }
    }
}
START_TEST(test_poll_raw_socket_callback_reraised_event_survives)
{
    struct wolfIP s;
    int raw_sd;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;
    f10259_stack = &s;
    f10259_reentered = 0;
    f10259_reopen_fd = -1;

    raw_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_ICMP);
    ck_assert_int_ge(raw_sd, 0);
    wolfIP_register_callback(&s, raw_sd, f10259_raw_reopen_cb, NULL);
    s.rawsockets[SOCKET_UNMARK(raw_sd)].events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    /* The reopened socket reuses slot 0; the event raised during dispatch
     * must not be wiped by the old iteration's clear. */
    ck_assert_int_ge(f10259_reopen_fd, 0);
    ck_assert_int_eq(SOCKET_UNMARK(f10259_reopen_fd), SOCKET_UNMARK(raw_sd));
    ck_assert(s.rawsockets[SOCKET_UNMARK(f10259_reopen_fd)].events &
              CB_EVENT_WRITABLE);

    /* Next poll: the reopened socket's own callback is woken by it. */
    socket_cb_calls = 0;
    (void)wolfIP_poll(&s, 200);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, f10259_reopen_fd);
}
END_TEST
#endif /* WOLFIP_RAWSOCKETS */

#if WOLFIP_PACKET_SOCKETS
static int f10259_pkt_reopen_fd;
static void f10259_pkt_reopen_cb(int sock_fd, uint16_t events, void *arg)
{
    (void)events;
    (void)arg;
    if (!f10259_reentered) {
        f10259_reentered = 1;
        wolfIP_sock_close(f10259_stack, sock_fd);
        f10259_pkt_reopen_fd = wolfIP_sock_socket(f10259_stack, AF_PACKET,
                IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
        if (f10259_pkt_reopen_fd >= 0) {
            wolfIP_register_callback(f10259_stack, f10259_pkt_reopen_fd,
                    test_socket_cb, NULL);
            f10259_stack->packetsockets[SOCKET_UNMARK(f10259_pkt_reopen_fd)].events |=
                CB_EVENT_WRITABLE;
        }
    }
}
START_TEST(test_poll_packet_socket_callback_reraised_event_survives)
{
    struct wolfIP s;
    int pkt_sd;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;
    socket_cb_last_fd = -1;
    f10259_stack = &s;
    f10259_reentered = 0;
    f10259_pkt_reopen_fd = -1;

    pkt_sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(pkt_sd, 0);
    wolfIP_register_callback(&s, pkt_sd, f10259_pkt_reopen_cb, NULL);
    s.packetsockets[SOCKET_UNMARK(pkt_sd)].events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_ge(f10259_pkt_reopen_fd, 0);
    ck_assert_int_eq(SOCKET_UNMARK(f10259_pkt_reopen_fd), SOCKET_UNMARK(pkt_sd));
    ck_assert(s.packetsockets[SOCKET_UNMARK(f10259_pkt_reopen_fd)].events &
              CB_EVENT_WRITABLE);

    socket_cb_calls = 0;
    (void)wolfIP_poll(&s, 200);
    ck_assert_int_eq(socket_cb_calls, 1);
    ck_assert_int_eq(socket_cb_last_fd, f10259_pkt_reopen_fd);
}
END_TEST
#endif /* WOLFIP_PACKET_SOCKETS */

/* ------------------------------------------------------------------ */
/* TCP TX loop                                                         */
/* ------------------------------------------------------------------ */

/* Helper: set up a minimal ESTABLISHED TCP socket */
static void setup_tcp_socket(struct wolfIP *s, struct tsocket *ts,
                              ip4 local_ip, ip4 remote_ip,
                              unsigned int if_idx)
{
    memset(ts, 0, sizeof(*ts));
    ts->proto   = WI_IPPROTO_TCP;
    ts->S       = s;
    ts->sock.tcp.state  = TCP_ESTABLISHED;
    ts->local_ip        = local_ip;
    ts->remote_ip       = remote_ip;
    ts->if_idx          = (uint8_t)if_idx;
    ts->src_port        = 9000;
    ts->dst_port        = 80;
    ts->sock.tcp.rto    = 100;
    ts->sock.tcp.cwnd   = TCP_MSS * 4;
    ts->sock.tcp.peer_rwnd = TCP_MSS * 4;
    fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
}

START_TEST(test_poll_tx_tcp_pkt_flag_sent_desc_skipped)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    /* Pre-populate ARP so send can proceed */
    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);

    /* Enqueue one segment and mark it PKT_FLAG_SENT */
    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    desc->flags |= PKT_FLAG_SENT;

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 200);

    /* The already-sent descriptor is skipped; nothing new sent */
    ck_assert_uint_eq(last_frame_sent_size, 0U);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.tcp.txbuf));
}
END_TEST

START_TEST(test_poll_tx_tcp_arp_miss_emits_arp_request)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A0000FEU; /* no ARP entry */

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);

    /* Use now >= 1000 to pass the ARP rate-limit check (last_arp + 1000 > now) */
    (void)wolfIP_poll(&s, 2000);

    /* An ARP request (EtherType 0x0806) should have been emitted */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x06);
    /* The queued segment is still pending */
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.tcp.txbuf));
}
END_TEST

START_TEST(test_poll_tx_tcp_filter_tcp_blocks_send)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    /* Block all SENDING events from the filter */
    filter_block_calls = 0;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    last_frame_sent_size = 0;

    (void)wolfIP_poll(&s, 200);

    /* Filter should have been invoked and blocked the send */
    ck_assert_int_ge(filter_block_calls, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST

START_TEST(test_poll_tx_tcp_send_eagain_breaks_loop)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *ll;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    eagain_send_count = 0;
    ll->send = eagain_send;

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);
    /* Add TX space so CB_EVENT_WRITABLE may be set */
    queue_init(&ts->sock.tcp.rxbuf, ts->rxmem, RXBUF_SIZE, 0);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);

    (void)wolfIP_poll(&s, 200);
    ck_assert_int_ge(eagain_send_count, 1);
    /* Descriptor remains in queue after EAGAIN */
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.tcp.txbuf));
}
END_TEST

START_TEST(test_poll_tx_tcp_zero_window_starts_persist)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x04};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);
    /* Force zero peer window */
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.cwnd      = TCP_MSS;

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    ck_assert_int_eq(ts->sock.tcp.persist_active, 0);

    (void)wolfIP_poll(&s, 200);
    /* Persist must have been started because window == 0 */
    ck_assert_int_eq(ts->sock.tcp.persist_active, 1);
}
END_TEST

/* Regression: tcp_persist_start() used to cancel and re-insert the persist
 * timer on every call, and flush_tcp_tx() calls it on every poll while the
 * peer window is zero. With a poll cadence shorter than TCP_PERSIST_MIN_MS
 * (the normal embedded main-loop pattern) the deadline was pushed forward
 * before it could expire, so tcp_persist_cb() never ran and no zero-window
 * probe was ever transmitted (RFC 9293 3.8.6.1: the probe is the only
 * recovery when the peer's window-reopening ACK is lost). */
START_TEST(test_poll_tx_tcp_zero_window_probe_fires_under_fast_poll)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg *probe;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x04};
    uint64_t now;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);
    /* Force zero peer window */
    ts->sock.tcp.peer_rwnd = 0;
    ts->sock.tcp.cwnd      = TCP_MSS;

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);

    mock_link_capture_reset();

    /* Poll every 100 ms (10x faster than TCP_PERSIST_MIN_MS) up to and
     * including the first persist deadline (200 + 1000 ms). */
    for (now = 200; now <= 1200; now += 100) {
        (void)wolfIP_poll(&s, now);
        if (now < 1200)
            ck_assert_uint_eq(last_frame_sent_count, 0U);
    }

    /* The probe fired: exactly one frame, the 1-byte zero-window probe
     * retransmitting from snd_una. Pre-fix nothing was ever transmitted. */
    ck_assert_uint_eq(last_frame_sent_count, 1U);
    ck_assert_int_eq(ts->sock.tcp.persist_backoff, 1);
    probe = (struct wolfIP_tcp_seg *)(last_frame_sent + ETH_HEADER_LEN +
            IP_HEADER_LEN);
    ck_assert_uint_eq(ee32(probe->seq), ts->sock.tcp.snd_una);
    /* Probe re-armed with backoff: next deadline 1200 + 1000 ms. */
    ck_assert_int_eq(ts->sock.tcp.persist_active, 1);
}
END_TEST

/* Leave ts with one 16-byte segment queued behind a 4-byte peer window and
 * one persist probe sent at the returned SND.UNA. */
static uint32_t setup_persist_probe_sent(struct wolfIP *s, struct tsocket **ts)
{
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x04};
    uint64_t now;

    wolfIP_init(s);
    mock_link_init(s);
    wolfIP_ipconfig_set(s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s->arp.neighbors[0].ip = remote_ip;
    s->arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s->arp.neighbors[0].mac, peer_mac, 6);

    *ts = &s->tcpsockets[0];
    setup_tcp_socket(s, *ts, local_ip, remote_ip, TEST_PRIMARY_IF);
    queue_init(&(*ts)->sock.tcp.rxbuf, (*ts)->rxmem, RXBUF_SIZE, 0);
    (*ts)->sock.tcp.peer_rwnd = 4;

    ck_assert_int_eq(enqueue_tcp_tx(*ts, 16, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    (*ts)->sock.tcp.seq += 16;

    for (now = 200; now <= 1200; now += 100)
        (void)wolfIP_poll(s, now);
    ck_assert_int_eq((*ts)->sock.tcp.persist_backoff, 1);
    return (*ts)->sock.tcp.snd_una;
}

/* The peer may accept the probe byte. Its ACK is then one past the queued,
 * unsent segment's start and must still advance SND.UNA and update the
 * window, or the connection never sends again. */
START_TEST(test_poll_tx_tcp_persist_probe_acked_resumes_send)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint32_t una = setup_persist_probe_sent(&s, &ts);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 1,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una + 1);
    ck_assert_uint_eq(ts->sock.tcp.peer_rwnd, 65535U);

    mock_link_capture_reset();
    (void)wolfIP_poll(&s, 1300);
    ck_assert_uint_eq(last_frame_sent_count, 1U);
    ck_assert_uint_eq(last_frame_sent_size, ETH_HEADER_LEN + IP_HEADER_LEN +
            TCP_HEADER_LEN + 16U);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 15U);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 16,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una + 16);
    ck_assert_uint_eq(ts->sock.tcp.bytes_in_flight, 0U);
    ck_assert_ptr_null(fifo_peek(&ts->sock.tcp.txbuf));
}
END_TEST

/* A probe permits an ACK of its one byte only, and only once. */
START_TEST(test_tcp_persist_probe_ack_allows_one_byte)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint32_t una = setup_persist_probe_sent(&s, &ts);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 2,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una);
    ck_assert_uint_eq(ts->sock.tcp.peer_rwnd, 4U);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 1,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una + 1);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 2,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una + 1);
}
END_TEST

/* The peer's FIN carries the ACK of the probe byte. */
START_TEST(test_tcp_persist_probe_ack_with_fin_enters_close_wait)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint32_t una = setup_persist_probe_sent(&s, &ts);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 1,
            TCP_FLAG_ACK | TCP_FLAG_FIN);
    ck_assert_int_eq(ts->sock.tcp.state, TCP_CLOSE_WAIT);
}
END_TEST

/* SND.NXT for an RST ignores the probe until it is acked: a zero-window peer
 * did not take the byte. A pure ACK must not go out below SND.UNA. */
START_TEST(test_tcp_persist_probe_seq_for_rst_and_pure_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint32_t una = setup_persist_probe_sent(&s, &ts);

    ck_assert_uint_eq(tcp_snd_nxt(ts), una);
    ck_assert_uint_eq(tcp_first_unsent_seq(ts), una);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 1,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(tcp_snd_nxt(ts), una + 1);
    ck_assert_uint_eq(tcp_first_unsent_seq(ts), una + 1);
}
END_TEST

/* A segment delivered entirely by probes leaves the queue, so the data behind
 * it can be sent. */
START_TEST(test_tcp_persist_probes_deliver_whole_segment)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_tcp_seg *seg = NULL;
    uint32_t una = setup_persist_probe_sent(&s, &ts);
    uint64_t now = 1200;
    uint32_t i;
    int polls;

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    ts->sock.tcp.seq += 4;

    for (i = 1; i <= 16; i++) {
        mock_link_capture_reset();
        inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
                ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + i,
                TCP_FLAG_ACK);
        ck_assert_uint_eq(ts->sock.tcp.snd_una, una + i);
        /* The injected ACK carries a full window: keep it closed until the
         * last byte, then open it for the second segment only. */
        ts->sock.tcp.peer_rwnd = (i < 16) ? 0 : 4;
        for (polls = 0; polls < 200 && last_frame_sent_count == 0; polls++) {
            now += 1000;
            (void)wolfIP_poll(&s, now);
        }
        ck_assert_uint_eq(last_frame_sent_count, 1U);
        seg = (struct wolfIP_tcp_seg *)last_frame_sent;
        /* Only the segment's last byte carries its PSH */
        if (i < 16)
            ck_assert_uint_eq(seg->flags & TCP_FLAG_PSH,
                    (i == 15) ? TCP_FLAG_PSH : 0U);
    }

    ck_assert_uint_eq(ee32(seg->seq), una + 16);
    ck_assert_uint_eq(last_frame_sent_size, ETH_HEADER_LEN + IP_HEADER_LEN +
            TCP_HEADER_LEN + 4U);
}
END_TEST

/* A probe the link did not take permits no ACK. */
START_TEST(test_tcp_persist_probe_send_failure_allows_no_ack)
{
    struct wolfIP s;
    struct tsocket *ts;
    uint32_t una = setup_persist_probe_sent(&s, &ts);

    ts->sock.tcp.persist_probe_sent = 0;
    mock_link_capture_reset();
    mock_send_eagain_armed = 1;
    tcp_persist_cb(ts);
    ck_assert_int_eq(mock_send_eagain_armed, 0);
    ck_assert_uint_eq(last_frame_sent_count, 0U);

    inject_tcp_segment(&s, TEST_PRIMARY_IF, ts->remote_ip, ts->local_ip,
            ts->dst_port, ts->src_port, ts->sock.tcp.ack, una + 1,
            TCP_FLAG_ACK);
    ck_assert_uint_eq(ts->sock.tcp.snd_una, una);
}
END_TEST

START_TEST(test_poll_tx_tcp_retransmit_replay)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct pkt_desc *desc;
    ip4 local_ip  = 0x0A000001U;
    ip4 remote_ip = 0x0A000002U;
    uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x05};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, local_ip, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = remote_ip;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, local_ip, remote_ip, TEST_PRIMARY_IF);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    ck_assert_ptr_nonnull(desc);
    /* Mark as retransmit */
    desc->flags |= PKT_FLAG_RETRANS;
    last_frame_sent_size = 0;

    (void)wolfIP_poll(&s, 200);
    /* Retransmit path was taken; frame was sent */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

/* ------------------------------------------------------------------ */
/* TCP TX loop – loopback path                                         */
/* ------------------------------------------------------------------ */

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_poll_tx_tcp_loopback_path)
{
    struct wolfIP s;
    struct tsocket *ts;
    ip4 loopback_ip = 0x7F000001U; /* 127.0.0.1 */

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_filter_set_callback(NULL, NULL);

    ts = &s.tcpsockets[0];
    setup_tcp_socket(&s, ts, loopback_ip, loopback_ip, TEST_LOOPBACK_IF);

    ck_assert_int_eq(enqueue_tcp_tx(ts, 4, TCP_FLAG_ACK | TCP_FLAG_PSH), 0);
    last_frame_sent_size = 0;

    (void)wolfIP_poll(&s, 200);
    /* On the loopback path, the MAC is filled from the loop device */
    /* The segment is either sent or retains; no crash expected */
    ck_assert_int_eq(0, 0);
}
END_TEST
#endif /* WOLFIP_ENABLE_LOOPBACK */

/* ------------------------------------------------------------------ */
/* UDP TX loop                                                         */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_tx_udp_sends_on_arp_hit)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint8_t peer_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5000);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 200);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

START_TEST(test_poll_tx_udp_filter_ip_blocks_send)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t peer_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x77};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    filter_block_calls = 0;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5001);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 200);

    ck_assert_int_ge(filter_block_calls, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST

START_TEST(test_poll_tx_udp_eagain_retains_queue)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_ll_dev *ll;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t peer_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x88};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    eagain_send_count = 0;
    ll->send = eagain_send;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5002);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    ts->if_idx = TEST_PRIMARY_IF;

    (void)wolfIP_poll(&s, 200);
    ck_assert_int_ge(eagain_send_count, 1);
    /* Descriptor must still be in queue */
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));

    ll->send = mock_send;
}
END_TEST

START_TEST(test_poll_tx_udp_drain_sets_writable)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[1400];
    uint8_t peer_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x99};
    int rc;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    memset(payload, 0xAB, sizeof(payload));
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5004);
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    /* Fill the UDP txbuf until sendto() reports the buffer full. */
    do {
        rc = wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    } while (rc > 0);
    ck_assert_int_eq(rc, -WOLFIP_EAGAIN);
    ts->if_idx = TEST_PRIMARY_IF;

    /* A blocked sendto() would now be waiting for CB_EVENT_WRITABLE. */
    ts->events = 0;

    /* Poll drains the queue over the wire (mock_send succeeds). */
    (void)wolfIP_poll(&s, 200);

    /* Draining freed txbuf space, so the drain must raise CB_EVENT_WRITABLE to
     * wake a blocked sender. Before the fix this bit was never set for
     * non-loopback UDP sockets and the sender deadlocked. */
    ck_assert_uint_ne((unsigned)(ts->events & CB_EVENT_WRITABLE), 0U);
}
END_TEST

START_TEST(test_poll_tx_icmp_drain_sets_writable)
{
    struct wolfIP s;
    int icmp_sd;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 56];
    uint8_t peer_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0xA3};
    int rc;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);

    /* Fill the ICMP txbuf until sendto() reports the buffer full. */
    do {
        rc = wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin));
    } while (rc > 0);
    ck_assert_int_eq(rc, -WOLFIP_EAGAIN);
    ts->if_idx = TEST_PRIMARY_IF;

    /* A blocked sendto() would now be waiting for CB_EVENT_WRITABLE. */
    ts->events = 0;

    /* Poll drains the queue over the wire (mock_send succeeds). */
    (void)wolfIP_poll(&s, 200);

    /* Draining freed txbuf space, so the drain must raise CB_EVENT_WRITABLE
     * to wake a blocked ICMP sender (F-11435). Before the fix the event was
     * raised for UDP only and an ICMP sender blocked on a full buffer stayed
     * blocked until some unrelated event reached the socket. */
    ck_assert_uint_ne((unsigned)(ts->events & CB_EVENT_WRITABLE), 0U);
}
END_TEST

START_TEST(test_poll_tx_udp_broadcast_sets_ff_mac)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {1, 2, 3, 4};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5003);
    /* Subnet-directed broadcast: 10.0.0.255 */
    sin.sin_addr.s_addr = ee32(0x0A0000FFU);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 200);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    /* Destination MAC should be FF:FF:FF:FF:FF:FF */
    ck_assert_uint_eq(last_frame_sent[0], 0xFF);
    ck_assert_uint_eq(last_frame_sent[1], 0xFF);
    ck_assert_uint_eq(last_frame_sent[2], 0xFF);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_poll_tx_udp_loopback_path_no_crash)
{
    struct wolfIP s;
    struct tsocket *t;
    struct wolfIP_sockaddr_in sin;
    int udp_sd;
    uint8_t payload[4] = {0x11, 0x22, 0x33, 0x44};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x7F000001U, 0xFF000000U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    t = &s.udpsockets[SOCKET_UNMARK(udp_sd)];

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(6000);
    sin.sin_addr.s_addr = ee32(0x7F000001U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    /* Force the socket to use the loopback interface */
    t->if_idx = TEST_LOOPBACK_IF;

    (void)wolfIP_poll(&s, 200);
    /* No crash expected; loopback MAC fill executed */
    ck_assert_int_eq(0, 0);
}
END_TEST
#endif /* WOLFIP_ENABLE_LOOPBACK */

/* ------------------------------------------------------------------ */
/* ICMP TX loop                                                        */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_tx_icmp_sends_on_arp_hit)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 4];
    uint8_t peer_mac[6] = {0xAA, 0x11, 0x22, 0x33, 0x44, 0x55};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 200);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

START_TEST(test_poll_tx_icmp_filter_blocks_send)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 4];
    uint8_t peer_mac[6] = {0xAA, 0x11, 0x22, 0x33, 0x44, 0x66};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    filter_block_calls = 0;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 200);

    ck_assert_int_ge(filter_block_calls, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST

START_TEST(test_poll_tx_icmp_eagain_retains_queue)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_ll_dev *ll;
    struct tsocket *ts;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 4];
    uint8_t peer_mac[6] = {0xAA, 0x11, 0x22, 0x33, 0x44, 0x77};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, peer_mac, 6);

    ll = wolfIP_ll_at(&s, TEST_PRIMARY_IF);
    ck_assert_ptr_nonnull(ll);
    eagain_send_count = 0;
    ll->send = eagain_send;

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    ts = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    ts->if_idx = TEST_PRIMARY_IF;

    (void)wolfIP_poll(&s, 200);
    ck_assert_int_ge(eagain_send_count, 1);
    ck_assert_ptr_nonnull(fifo_peek(&ts->sock.udp.txbuf));

    ll->send = mock_send;
}
END_TEST

START_TEST(test_poll_tx_icmp_broadcast_sets_ff_mac)
{
    struct wolfIP s;
    int icmp_sd;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[ICMP_HEADER_LEN + 4];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A0000FFU); /* .255 broadcast */
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 200);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[0], 0xFF);
    ck_assert_uint_eq(last_frame_sent[1], 0xFF);
    ck_assert_uint_eq(last_frame_sent[2], 0xFF);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_poll_tx_icmp_loopback_path_no_crash)
{
    struct wolfIP s;
    struct tsocket *t;
    struct wolfIP_sockaddr_in sin;
    int icmp_sd;
    uint8_t payload[ICMP_HEADER_LEN + 4];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x7F000001U, 0xFF000000U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    icmp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(icmp_sd, 0);
    t = &s.icmpsockets[SOCKET_UNMARK(icmp_sd)];
    memset(payload, 0, sizeof(payload));
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x7F000001U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, icmp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    t->if_idx = TEST_LOOPBACK_IF;

    (void)wolfIP_poll(&s, 200);
    ck_assert_int_eq(0, 0);
}
END_TEST
#endif /* WOLFIP_ENABLE_LOOPBACK */

/* ------------------------------------------------------------------ */
/* RAW TX loop                                                         */
/* ------------------------------------------------------------------ */

#if WOLFIP_RAWSOCKETS
START_TEST(test_poll_tx_raw_sends_on_arp_hit)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[8];
    struct wolfIP_sockaddr_in sin;
    uint8_t nh_mac[6] = {0x50, 0x51, 0x52, 0x53, 0x54, 0x55};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, 6);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    memset(payload, 0xCC, sizeof(payload));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 100);
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
}
END_TEST

START_TEST(test_poll_tx_raw_arp_miss_emits_request)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[8];
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A00FFFEU); /* no ARP entry */
    memset(payload, 0, sizeof(payload));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    /* Use now >= 1000 to pass the ARP rate-limit check */
    (void)wolfIP_poll(&s, 2000);
    /* ARP request must have been emitted */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x06);
}
END_TEST

START_TEST(test_poll_tx_raw_directed_broadcast_uses_bcast_mac)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[8];
    struct wolfIP_sockaddr_in sin;
    static const uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A0000FFU); /* subnet-directed broadcast */
    memset(payload, 0, sizeof(payload));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 2000);
    /* Must be sent as IPv4 to the broadcast MAC, not held for ARP. */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(last_frame_sent[12], 0x08);
    ck_assert_uint_eq(last_frame_sent[13], 0x00);
    ck_assert_int_eq(memcmp(last_frame_sent, bcast, 6), 0);
}
END_TEST

START_TEST(test_poll_tx_raw_dst_zero_skips_descriptor)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *r;
    struct wolfIP_ip_packet *ip_pkt;
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + 4];

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    r = &s.rawsockets[SOCKET_UNMARK(sd)];

    /* struct wolfIP_ip_packet already includes the Ethernet header at
     * offset 0; cast the whole buffer (do NOT advance by ETH_HEADER_LEN). */
    memset(buf, 0, sizeof(buf));
    ip_pkt = (struct wolfIP_ip_packet *)buf;
    ip_pkt->dst = 0; /* zero dst triggers skip */
    ip_pkt->src = ee32(0x0A000001U);
    ip_pkt->ver_ihl = 0x45;
    ip_pkt->proto = WI_IPPROTO_UDP;
    ip_pkt->len = ee16(IP_HEADER_LEN + 4);
    iphdr_set_checksum(ip_pkt);
    ck_assert_int_eq(fifo_push(&r->txbuf, buf, sizeof(buf)), 0);

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 100);
    /* Descriptor with dst==0 must have been silently discarded */
    ck_assert_ptr_eq(fifo_peek(&r->txbuf), NULL);
    ck_assert_uint_eq(last_frame_sent_size, 0U);
}
END_TEST

START_TEST(test_poll_tx_raw_filter_blocks_send)
{
    struct wolfIP s;
    int sd;
    uint8_t payload[8];
    struct wolfIP_sockaddr_in sin;
    uint8_t nh_mac[6] = {0x60, 0x61, 0x62, 0x63, 0x64, 0x65};

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);

    s.arp.neighbors[0].ip = 0x0A000002U;
    s.arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    memcpy(s.arp.neighbors[0].mac, nh_mac, 6);

    filter_block_calls = 0;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    memset(payload, 0, sizeof(payload));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 100);
    ck_assert_int_ge(filter_block_calls, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_poll_tx_raw_loopback_path)
{
    struct wolfIP s;
    int sd;
    struct rawsocket *r;
    uint8_t payload[8];
    struct wolfIP_sockaddr_in sin;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x7F000001U, 0xFF000000U, 0);
    wolfIP_filter_set_callback(NULL, NULL);

    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    r = &s.rawsockets[SOCKET_UNMARK(sd)];
    r->if_idx = TEST_LOOPBACK_IF;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x7F000001U);
    memset(payload, 0xAB, sizeof(payload));
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(0, 0);
}
END_TEST
#endif /* WOLFIP_ENABLE_LOOPBACK */

#endif /* WOLFIP_RAWSOCKETS */

/* ------------------------------------------------------------------ */
/* PACKET TX loop                                                      */
/* ------------------------------------------------------------------ */

#if WOLFIP_PACKET_SOCKETS
START_TEST(test_poll_tx_packet_sends_frame)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    uint8_t frame_buf[ETH_HEADER_LEN + 8];
    struct wolfIP_eth_frame *ethf = (struct wolfIP_eth_frame *)frame_buf;
    struct wolfIP_sockaddr_ll bind_sll;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family   = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex  = TEST_PRIMARY_IF;
    bind_sll.sll_halen    = 6;
    memset(bind_sll.sll_addr, 0xFF, 6);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);
    sll.sll_ifindex  = TEST_PRIMARY_IF;
    sll.sll_halen    = 6;
    memset(sll.sll_addr, 0xFF, 6);

    memset(frame_buf, 0, sizeof(frame_buf));
    memcpy(ethf->dst, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(ethf->src, "\x01\x02\x03\x04\x05\x06", 6);
    ethf->type = ee16(ETH_TYPE_IP);
    memset(ethf->data, 0x5A, 8);

    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame_buf, sizeof(frame_buf), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), (int)sizeof(frame_buf));

    (void)wolfIP_poll(&s, 100);
    ck_assert_uint_eq(last_frame_sent_size, sizeof(frame_buf));
}
END_TEST

START_TEST(test_poll_tx_packet_filter_blocks_advances_desc)
{
    struct wolfIP s;
    int sd;
    struct wolfIP_sockaddr_ll sll;
    uint8_t frame1[ETH_HEADER_LEN + 4];
    uint8_t frame2[ETH_HEADER_LEN + 4];
    struct wolfIP_eth_frame *ethf1 = (struct wolfIP_eth_frame *)frame1;
    struct wolfIP_eth_frame *ethf2 = (struct wolfIP_eth_frame *)frame2;
    struct wolfIP_sockaddr_ll bind_sll;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Block all SENDING events — packet socket loop calls fifo_next on block */
    filter_block_calls = 0;
    filter_block_reason = WOLFIP_FILT_SENDING;
    wolfIP_filter_set_callback(test_filter_cb_block, NULL);
    wolfIP_filter_set_mask(WOLFIP_FILT_MASK(WOLFIP_FILT_SENDING));

    sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW, ee16(ETH_TYPE_IP));
    ck_assert_int_ge(sd, 0);

    memset(&bind_sll, 0, sizeof(bind_sll));
    bind_sll.sll_family   = AF_PACKET;
    bind_sll.sll_protocol = ee16(ETH_TYPE_IP);
    bind_sll.sll_ifindex  = TEST_PRIMARY_IF;
    bind_sll.sll_halen    = 6;
    memset(bind_sll.sll_addr, 0xFF, 6);
    ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&bind_sll, sizeof(bind_sll)), 0);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = ee16(ETH_TYPE_IP);
    sll.sll_ifindex  = TEST_PRIMARY_IF;
    sll.sll_halen    = 6;
    memset(sll.sll_addr, 0xFF, 6);

    memset(frame1, 0, sizeof(frame1));
    memcpy(ethf1->dst, "\xff\xff\xff\xff\xff\xff", 6);
    ethf1->type = ee16(ETH_TYPE_IP);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame1, sizeof(frame1), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), (int)sizeof(frame1));

    memset(frame2, 0, sizeof(frame2));
    memcpy(ethf2->dst, "\xff\xff\xff\xff\xff\xff", 6);
    ethf2->type = ee16(ETH_TYPE_IP);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame2, sizeof(frame2), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), (int)sizeof(frame2));

    last_frame_sent_size = 0;
    (void)wolfIP_poll(&s, 100);

    /* Filter blocked both frames; calls should be > 0 */
    ck_assert_int_ge(filter_block_calls, 1);
    ck_assert_uint_eq(last_frame_sent_size, 0U);

    wolfIP_filter_set_callback(NULL, NULL);
}
END_TEST
#endif /* WOLFIP_PACKET_SOCKETS */

/* ------------------------------------------------------------------ */
/* Combined / integration tests                                        */
/* ------------------------------------------------------------------ */

START_TEST(test_poll_combined_timer_and_socket_cb_in_same_tick)
{
    struct wolfIP s;
    struct wolfIP_timer tmr;
    int udp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    timer_cb_calls = 0;
    socket_cb_calls = 0;

    memset(&tmr, 0, sizeof(tmr));
    tmr.cb = test_timer_cb;
    tmr.expires = 50;
    timers_binheap_insert(&s.timers, tmr);

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    ts->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(timer_cb_calls, 1);
    ck_assert_int_eq(socket_cb_calls, 1);
}
END_TEST

START_TEST(test_poll_no_timers_and_no_events_is_noop)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    /* Nothing armed: the idle maximum. */
    ck_assert_int_eq(wolfIP_poll(&s, 100), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_int_eq(wolfIP_poll(&s, 101), WOLFIP_POLL_MAX_WAIT_MS);
}
END_TEST

static void poll_neighbor_setup(struct wolfIP *s)
{
    uint8_t neighbor_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

    wolfIP_init(s);
    mock_link_init(s);
    mock_link_capture_reset();
    wolfIP_ipconfig_set(s, 0x0A000001U, 0xFFFFFF00U, 0);
    s->arp.neighbors[0].ip = 0x0A000002U;
    s->arp.neighbors[0].if_idx = TEST_PRIMARY_IF;
    s->arp.neighbors[0].ts = 1;
    memcpy(s->arp.neighbors[0].mac, neighbor_mac, 6);
    s->last_tick = 1;
}

START_TEST(test_poll_returns_ms_to_next_timer)
{
    struct wolfIP s;
    struct wolfIP_timer tmr = {0};

    wolfIP_init(&s);
    mock_link_init(&s);
    tmr.expires = 250;
    tmr.cb = test_timer_cb;
    timers_binheap_insert(&s.timers, tmr);
    timer_cb_calls = 0;
    ck_assert_int_eq(wolfIP_poll(&s, 200), 50);
    ck_assert_int_eq(timer_cb_calls, 0);
    ck_assert_int_eq(wolfIP_poll(&s, 250), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_int_eq(timer_cb_calls, 1);
}
END_TEST

START_TEST(test_poll_returns_zero_when_driver_defers_tx)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0};
    struct tsocket *ts;
    int udp_sd;

    poll_neighbor_setup(&s);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload),
            0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    mock_send_eagain_armed = 1;
    ck_assert_int_eq(wolfIP_poll(&s, 2), 0);
    ck_assert_uint_gt(fifo_len(&ts->sock.udp.txbuf), 0U);
    ck_assert_int_eq(wolfIP_poll(&s, 3), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_uint_eq(fifo_len(&ts->sock.udp.txbuf), 0U);
}
END_TEST

START_TEST(test_poll_returns_arp_retry_deadline)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0};
    int udp_sd;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000003U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload),
            0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    /* The request goes out at 2000; the next one is allowed at 3000. */
    ck_assert_int_eq(wolfIP_poll(&s, 2000), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_int_eq(wolfIP_poll(&s, 2500), 500);
}
END_TEST

static int endless_rx_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev;
    memset(frame, 0, len < 64U ? len : 64U);
    return 64;
}

START_TEST(test_poll_returns_zero_when_rx_budget_exhausted)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_getdev(&s)->poll = endless_rx_poll;
    ck_assert_int_eq(wolfIP_poll(&s, 1), 0);
}
END_TEST

START_TEST(test_poll_socket_events_pending_tcp)
{
    struct wolfIP s;
    struct tsocket *ts;
    int tcp_sd;

    wolfIP_init(&s);
    mock_link_init(&s);
    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    wolfIP_register_callback(&s, tcp_sd, test_socket_cb, NULL);

    /* handle_socket_callbacks() skips a closed socket without CLOSED. */
    ts->sock.tcp.state = TCP_CLOSED;
    ts->events = CB_EVENT_READABLE;
    ck_assert_int_eq(socket_events_pending(&s), 0);
    ts->events |= CB_EVENT_CLOSED;
    ck_assert_int_eq(socket_events_pending(&s), 1);
    ts->events = 0;
    ck_assert_int_eq(socket_events_pending(&s), 0);
    ts->close_notify_pending = 1;
    ck_assert_int_eq(socket_events_pending(&s), 1);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
static struct wolfIP *loopback_timer_stack;

static void loopback_send_from_timer(void *arg)
{
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};

    (void)arg;
    loop = wolfIP_getdev_ex(loopback_timer_stack, TEST_LOOPBACK_IF);
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
            (int)sizeof(frame));
}

START_TEST(test_poll_returns_zero_with_loopback_frame_queued)
{
    struct wolfIP s;
    struct wolfIP_timer tmr = {0};

    wolfIP_init(&s);
    mock_link_init(&s);
    loopback_timer_stack = &s;
    tmr.expires = 5;
    tmr.cb = loopback_send_from_timer;
    ck_assert_uint_ne(timers_binheap_insert(&s.timers, tmr), 0U);

    /* The timer runs after the loopback device was polled. */
    ck_assert_int_eq(wolfIP_poll(&s, 10), 0);
    ck_assert_uint_eq(s.loopback_count, 1U);
    ck_assert_int_eq(wolfIP_poll(&s, 10), WOLFIP_POLL_MAX_WAIT_MS);
}
END_TEST
#endif

START_TEST(test_poll_rebased_timer_stays_within_max_wait)
{
    struct wolfIP s;
    struct wolfIP_timer tmr = {0};
    const uint64_t base = 0x100000000ULL;

    wolfIP_init(&s);
    mock_link_init(&s);
    (void)wolfIP_poll(&s, base + 20000);
    tmr.expires = base + 25000;
    tmr.cb = test_timer_cb;
    ck_assert_uint_ne(timers_binheap_insert(&s.timers, tmr), 0U);

    /* The clock steps back: the timer is rebased to a 32-bit value. */
    ck_assert_int_eq(wolfIP_poll(&s, base + 10000), WOLFIP_POLL_MAX_WAIT_MS);
}
END_TEST

START_TEST(test_poll_by_rebased_deadline_keeps_earlier_one)
{
    struct wolfIP s;
    const uint64_t now = 0x100000000ULL + 10000;

    wolfIP_init(&s);
    s.poll_next_at = now + WOLFIP_POLL_MAX_WAIT_MS;
    wolfIP_poll_by(&s, now);
    /* A rebased timer 15 s ahead is smaller as a raw 64-bit value. */
    wolfIP_poll_by(&s, 25000);
    ck_assert_uint_eq(s.poll_next_at, now);
}
END_TEST

START_TEST(test_poll_returns_zero_while_flush_events_undelivered)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0};
    struct tsocket *ts;
    int udp_sd;

    poll_neighbor_setup(&s);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload),
            0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    ts->events = 0;
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    socket_cb_calls = 0;

    /* The flush drains the txbuf after callbacks ran: WRITABLE is pending. */
    ck_assert_int_eq(wolfIP_poll(&s, 2), 0);
    ck_assert_int_eq(socket_cb_calls, 0);
    ck_assert_uint_ne(ts->events & CB_EVENT_WRITABLE, 0U);
    ck_assert_int_eq(wolfIP_poll(&s, 2), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_int_eq(socket_cb_calls, 1);
}
END_TEST

static int wake_calls;
static struct wolfIP *wake_stack;
static int wake_udp_sd;

static void test_wake_cb(void *arg)
{
    ck_assert_ptr_eq(arg, wake_stack);
    wake_calls++;
}

static void test_wake_send_from_timer(void *arg)
{
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0};

    (void)arg;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(wake_stack, wake_udp_sd, payload,
            sizeof(payload), 0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
}

static void wake_setup(struct wolfIP *s)
{
    poll_neighbor_setup(s);
    wake_stack = s;
    wake_calls = 0;
    wolfIP_set_wake_cb(s, test_wake_cb, s);
}

START_TEST(test_wake_cb_on_socket_tx)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[4] = {0};
    int udp_sd;
    int tcp_sd;

    wake_setup(&s);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload),
            0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    ck_assert_int_eq(wake_calls, 1);

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    (void)wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin,
            sizeof(sin));
    ck_assert_int_eq(wake_calls, 2);

    /* Nothing queued: no wake. */
    ck_assert_int_eq(wolfIP_sock_recvfrom(&s, udp_sd, payload,
            sizeof(payload), 0, NULL, NULL), -WOLFIP_EAGAIN);
    ck_assert_int_eq(wake_calls, 2);

    wolfIP_set_wake_cb(&s, NULL, NULL);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload),
            0, (struct wolfIP_sockaddr *)&sin, sizeof(sin)),
            (int)sizeof(payload));
    ck_assert_int_eq(wake_calls, 2);
}
END_TEST

START_TEST(test_wake_cb_on_register_with_pending_events)
{
    struct wolfIP s;
    struct tsocket *ts;
    int udp_sd;

    wake_setup(&s);
    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];

    ts->events = 0;
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ck_assert_int_eq(wake_calls, 0);
    ts->events = CB_EVENT_READABLE;
    wolfIP_register_callback(&s, udp_sd, NULL, NULL);
    ck_assert_int_eq(wake_calls, 0);
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ck_assert_int_eq(wake_calls, 1);
}
END_TEST

START_TEST(test_wake_cb_on_recv_and_loopback_outside_poll)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[64] = {0};

    wake_setup(&s);
    wolfIP_recv(&s, frame, sizeof(frame));
    ck_assert_int_eq(wake_calls, 1);
    wolfIP_recv_ex(&s, TEST_PRIMARY_IF, frame, sizeof(frame));
    ck_assert_int_eq(wake_calls, 2);

    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);
    ck_assert_int_eq(wolfIP_loopback_send(loop, frame, 16), 16);
    ck_assert_int_eq(wake_calls, 3);
}
END_TEST

START_TEST(test_wake_cb_not_fired_inside_poll)
{
    struct wolfIP s;
    struct wolfIP_timer tmr = {0};
    struct tsocket *ts;

    wake_setup(&s);
    wake_udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM,
            WI_IPPROTO_UDP);
    ck_assert_int_gt(wake_udp_sd, 0);
    ts = &s.udpsockets[SOCKET_UNMARK(wake_udp_sd)];
    tmr.expires = 5;
    tmr.cb = test_wake_send_from_timer;
    timers_binheap_insert(&s.timers, tmr);

    ck_assert_int_eq(wolfIP_poll(&s, 10), WOLFIP_POLL_MAX_WAIT_MS);
    ck_assert_int_eq(wake_calls, 0);
    /* Queued during the poll, sent by the same poll. */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    ck_assert_uint_eq(fifo_len(&ts->sock.udp.txbuf), 0U);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_wake_cb_on_ack_retry)
{
    struct wolfIP s;
    struct tsocket *ts;
    struct wolfIP_ll_dev *loop;
    uint8_t frame[16] = {0};
    unsigned int i;

    wake_setup(&s);
    loop = wolfIP_getdev_ex(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(loop);
    for (i = 0; i < WOLFIP_LOOPBACK_QUEUE_DEPTH; i++) {
        ck_assert_int_eq(wolfIP_loopback_send(loop, frame, sizeof(frame)),
            (int)sizeof(frame));
    }

    /* No TX FIFO and a full loopback queue: the ACK is deferred. */
    ts = &s.tcpsockets[0];
    memset(ts, 0, sizeof(*ts));
    ts->proto = WI_IPPROTO_TCP;
    ts->S = &s;
    ts->if_idx = TEST_LOOPBACK_IF;
    ts->sock.tcp.state = TCP_ESTABLISHED;
    ts->src_port = 1234;
    ts->dst_port = 4321;
    ts->local_ip = 0x7F000001U;
    ts->remote_ip = 0x7F000001U;
    wake_calls = 0;
    tcp_send_ack(ts);
    ck_assert_uint_eq(ts->sock.tcp.ack_retry_pending, 1U);
    ck_assert_int_eq(wake_calls, 1);
}
END_TEST
#endif

START_TEST(test_wake_cb_on_accept_send_and_partial_read)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    struct tsocket *lsn;
    struct tsocket *ts;
    uint8_t buf[8] = {0};
    int fd;
    int acc;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, LLK_LOCAL_IP, LLK_NET_MASK, 0);
    wake_stack = &s;
    wolfIP_set_wake_cb(&s, test_wake_cb, &s);
    fd = llk_open_listener(&s);
    lsn = &s.tcpsockets[SOCKET_UNMARK(fd)];
    llk_keep_arp_fresh(&s, LLK_ATT_IP);
    llk_attacker_syn(&s, LLK_ATT_IP, 41000, 1, 0);
    llk_complete_handshake(&s, lsn, LLK_ATT_IP, 41000, 1);
    ck_assert_int_eq(lsn->sock.tcp.state, TCP_ESTABLISHED);

    wake_calls = 0;
    memset(&peer, 0, sizeof(peer));
    acc = wolfIP_sock_accept(&s, fd, (struct wolfIP_sockaddr *)&peer,
            &peer_len);
    ck_assert_int_ge(acc, 0);
    ck_assert_int_eq(wake_calls, 1);

    ck_assert_int_eq(wolfIP_sock_send(&s, acc, buf, sizeof(buf), 0),
            (int)sizeof(buf));
    ck_assert_int_eq(wake_calls, 2);

    /* A partial read re-raises READABLE for the callback. */
    ts = &s.tcpsockets[SOCKET_UNMARK(acc)];
    ck_assert_int_eq(queue_insert(&ts->sock.tcp.rxbuf, buf, ts->sock.tcp.ack,
            sizeof(buf)), 0);
    wolfIP_register_callback(&s, acc, test_socket_cb, NULL);
    ts->events = 0;
    /* A scaled window hides the 4-byte update, so no ACK wakes the poller. */
    ts->sock.tcp.ws_enabled = 1;
    ts->sock.tcp.rcv_wscale = 14;
    wake_calls = 0;
    ck_assert_int_eq(wolfIP_sock_recv(&s, acc, buf, 4, 0), 4);
    ck_assert_uint_ne(ts->events & CB_EVENT_READABLE, 0U);
    ck_assert_int_eq(wake_calls, 1);
}
END_TEST

START_TEST(test_wake_cb_on_icmp_raw_packet_sendto)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    uint8_t payload[8] = {0};
    int sd;

    wake_setup(&s);
    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_ICMP);
    ck_assert_int_gt(sd, 0);
    payload[0] = ICMP_ECHO_REQUEST;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    ck_assert_int_eq(wake_calls, 1);

#if WOLFIP_RAWSOCKETS
    sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_RAW, WI_IPPROTO_UDP);
    ck_assert_int_ge(sd, 0);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, payload, sizeof(payload), 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));
    ck_assert_int_eq(wake_calls, 2);
#endif

#if WOLFIP_PACKET_SOCKETS
    {
        struct wolfIP_sockaddr_ll sll;
        uint8_t frame[ETH_HEADER_LEN + 8] = {0};

        sd = wolfIP_sock_socket(&s, AF_PACKET, IPSTACK_SOCK_RAW,
                ee16(ETH_TYPE_IP));
        ck_assert_int_ge(sd, 0);
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = ee16(ETH_TYPE_IP);
        sll.sll_ifindex = TEST_PRIMARY_IF;
        sll.sll_halen = 6;
        memset(sll.sll_addr, 0xFF, 6);
        ck_assert_int_eq(wolfIP_sock_bind(&s, sd,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)), 0);
        ck_assert_int_eq(wolfIP_sock_sendto(&s, sd, frame, sizeof(frame), 0,
                (struct wolfIP_sockaddr *)&sll, sizeof(sll)),
                (int)sizeof(frame));
        ck_assert_int_eq(wake_calls, 3);
    }
#endif
}
END_TEST

START_TEST(test_wake_cb_starts_timers_armed_between_polls)
{
    struct wolfIP s;
    struct wolfIP_sockaddr_in sin;
    struct tsocket *ts;
    int tcp_sd;

    wake_setup(&s);
    ck_assert_int_eq(wolfIP_poll(&s, 1), WOLFIP_POLL_MAX_WAIT_MS);
    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(1234);
    sin.sin_addr.s_addr = ee32(0x0A000002U);
    mock_link_capture_reset();
    (void)wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin,
            sizeof(sin));

    /* Connect 900 ms into an idle sleep: the SYN leaves at 901. */
    (void)wolfIP_poll(&s, 901);
    ck_assert_uint_eq(last_frame_sent_count, 1U);
    (void)wolfIP_poll(&s, 900 + TCP_RTO_MIN_MS);
    ck_assert_uint_eq(last_frame_sent_count, 1U);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 0U);
    (void)wolfIP_poll(&s, 901 + TCP_RTO_MIN_MS);
    ck_assert_uint_eq(last_frame_sent_count, 2U);

    /* Without a wake callback the caller polls on its own schedule. */
    wolfIP_set_wake_cb(&s, NULL, NULL);
    ck_assert_int_eq(wolfIP_sock_close(&s, tcp_sd), 0);
    (void)wolfIP_poll(&s, 2000);
    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    (void)wolfIP_sock_connect(&s, tcp_sd, (struct wolfIP_sockaddr *)&sin,
            sizeof(sin));
    mock_link_capture_reset();
    (void)wolfIP_poll(&s, 2900);
    ck_assert_uint_eq(last_frame_sent_count, 1U);
    (void)wolfIP_poll(&s, 2000 + TCP_RTO_MIN_MS);
    ck_assert_uint_eq(last_frame_sent_count, 2U);
    ck_assert_uint_eq(ts->sock.tcp.ctrl_rto_retries, 1U);
}
END_TEST

static struct wolfIP *deferred_stack;
static int deferred_fired[3];
static int deferred_fired_n;

static void deferred_record_cb(void *arg)
{
    deferred_fired[deferred_fired_n++] = (int)(uintptr_t)arg;
}

static void deferred_arm_in_poll_cb(void *arg)
{
    struct wolfIP_timer tmr = {0};

    (void)arg;
    tmr.expires = deferred_stack->last_tick + 200;
    tmr.cb = deferred_record_cb;
    tmr.arg = (void *)1;
    ck_assert_uint_ne(timers_binheap_insert(&deferred_stack->timers, tmr), 0U);
}

START_TEST(test_wake_cb_deferred_timers_keep_heap_order)
{
    struct wolfIP s;
    struct wolfIP_timer tmr = {0};

    wake_setup(&s);
    deferred_stack = &s;
    deferred_fired_n = 0;
    tmr.expires = 1000;
    tmr.cb = deferred_arm_in_poll_cb;
    ck_assert_uint_ne(timers_binheap_insert(&s.timers, tmr), 0U);
    (void)wolfIP_poll(&s, 1000);

    /* Armed between polls: they start at 1150, after the one armed in poll. */
    tmr.cb = deferred_record_cb;
    tmr.expires = 1100;
    tmr.arg = (void *)2;
    ck_assert_uint_ne(timers_binheap_insert(&s.timers, tmr), 0U);
    tmr.expires = 1300;
    tmr.arg = (void *)3;
    ck_assert_uint_ne(timers_binheap_insert(&s.timers, tmr), 0U);

    ck_assert_int_eq(wolfIP_poll(&s, 1150), 50);
    ck_assert_int_eq(deferred_fired_n, 0);
    (void)wolfIP_poll(&s, 1200);
    ck_assert_int_eq(deferred_fired_n, 1);
    ck_assert_int_eq(deferred_fired[0], 1);
    (void)wolfIP_poll(&s, 1249);
    ck_assert_int_eq(deferred_fired_n, 1);
    (void)wolfIP_poll(&s, 1250);
    ck_assert_int_eq(deferred_fired_n, 2);
    ck_assert_int_eq(deferred_fired[1], 2);
    (void)wolfIP_poll(&s, 1450);
    ck_assert_int_eq(deferred_fired_n, 3);
    ck_assert_int_eq(deferred_fired[2], 3);
}
END_TEST

START_TEST(test_poll_last_tick_updated)
{
    struct wolfIP s;

    wolfIP_init(&s);
    mock_link_init(&s);

    (void)wolfIP_poll(&s, 12345ULL);
    ck_assert_uint_eq(s.last_tick, 12345ULL);
    (void)wolfIP_poll(&s, 99999ULL);
    ck_assert_uint_eq(s.last_tick, 99999ULL);
}
END_TEST

#if WOLFIP_ENABLE_LOOPBACK
START_TEST(test_poll_loopback_interface_iterated)
{
    struct wolfIP s;
    struct wolfIP_ll_dev *ll;

    wolfIP_init(&s);
    mock_link_init(&s);

    /* Attach a counter poll to the loopback device */
    ll = wolfIP_ll_at(&s, TEST_LOOPBACK_IF);
    ck_assert_ptr_nonnull(ll);

    poll_dispatcher_poll_calls = 0;
    ll->poll = poll_returns_zero;

    (void)wolfIP_poll(&s, 100);
    /* Loopback has its own poll; should have been called */
    ck_assert_int_ge(poll_dispatcher_poll_calls, 1);
}
END_TEST
#endif /* WOLFIP_ENABLE_LOOPBACK */

START_TEST(test_poll_multiple_udp_sockets_both_cbs_dispatched)
{
    struct wolfIP s;
    int udp_sd1, udp_sd2;
    struct tsocket *ts1, *ts2;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;

    udp_sd1 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd1, 0);
    wolfIP_register_callback(&s, udp_sd1, test_socket_cb, NULL);
    ts1 = &s.udpsockets[SOCKET_UNMARK(udp_sd1)];
    ts1->events = CB_EVENT_READABLE;

    udp_sd2 = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd2, 0);
    wolfIP_register_callback(&s, udp_sd2, test_socket_cb, NULL);
    ts2 = &s.udpsockets[SOCKET_UNMARK(udp_sd2)];
    ts2->events = CB_EVENT_WRITABLE;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 2);
}
END_TEST

START_TEST(test_poll_tcp_cb_not_dispatched_when_closed)
{
    struct wolfIP s;
    int tcp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;

    tcp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_STREAM, WI_IPPROTO_TCP);
    ck_assert_int_gt(tcp_sd, 0);
    ts = &s.tcpsockets[SOCKET_UNMARK(tcp_sd)];
    /* Leave state == TCP_CLOSED */
    ts->sock.tcp.state = TCP_CLOSED;
    wolfIP_register_callback(&s, tcp_sd, test_socket_cb, NULL);
    ts->events = CB_EVENT_READABLE;

    (void)wolfIP_poll(&s, 100);
    /* Callback must NOT fire for CLOSED state */
    ck_assert_int_eq(socket_cb_calls, 0);
}
END_TEST

START_TEST(test_poll_udp_cb_not_dispatched_without_events)
{
    struct wolfIP s;
    int udp_sd;
    struct tsocket *ts;

    wolfIP_init(&s);
    mock_link_init(&s);
    socket_cb_calls = 0;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);
    wolfIP_register_callback(&s, udp_sd, test_socket_cb, NULL);
    ts = &s.udpsockets[SOCKET_UNMARK(udp_sd)];
    /* No events set */
    ts->events = 0;

    (void)wolfIP_poll(&s, 100);
    ck_assert_int_eq(socket_cb_calls, 0);
}
END_TEST

#ifdef IP_MULTICAST
START_TEST(test_poll_tx_udp_multicast_arp_skipped_uses_mcast_mac)
{
    struct wolfIP s;
    int udp_sd;
    struct wolfIP_sockaddr_in sin;
    struct wolfIP_ip_mreq mreq;
    uint8_t payload[4] = {1, 2, 3, 4};
    int one = 1;

    wolfIP_init(&s);
    mock_link_init(&s);
    wolfIP_ipconfig_set(&s, 0x0A000001U, 0xFFFFFF00U, 0);
    wolfIP_filter_set_callback(NULL, NULL);
    last_frame_sent_size = 0;

    udp_sd = wolfIP_sock_socket(&s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    ck_assert_int_gt(udp_sd, 0);

    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = ee32(0xE0000001U); /* 224.0.0.1 */
    mreq.imr_interface.s_addr = ee32(0x0A000001U);
    (void)wolfIP_sock_setsockopt(&s, udp_sd, WOLFIP_SOL_IP,
            WOLFIP_IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    (void)wolfIP_sock_setsockopt(&s, udp_sd, WOLFIP_SOL_IP,
            WOLFIP_IP_MULTICAST_LOOP, &one, sizeof(one));

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(5500);
    sin.sin_addr.s_addr = ee32(0xE0000001U);
    ck_assert_int_eq(wolfIP_sock_sendto(&s, udp_sd, payload, sizeof(payload), 0,
                (struct wolfIP_sockaddr *)&sin, sizeof(sin)), (int)sizeof(payload));

    (void)wolfIP_poll(&s, 200);
    /* Frame sent (multicast MAC derived from IP, no ARP needed) */
    ck_assert_uint_gt(last_frame_sent_size, 0U);
    /* Destination MAC should be 01:00:5E:xx:xx:xx */
    ck_assert_uint_eq(last_frame_sent[0], 0x01);
    ck_assert_uint_eq(last_frame_sent[1], 0x00);
    ck_assert_uint_eq(last_frame_sent[2], 0x5E);
}
END_TEST
#endif /* IP_MULTICAST */
