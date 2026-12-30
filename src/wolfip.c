/* wolfip.c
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

#include <stdint.h>
#include <string.h>
#include <stddef.h>
#ifdef WOLF_POSIX
#include <unistd.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif
#include "wolfip.h"
/* WOLFIP_CONFIG names an alternative configuration header, so a port or a
 * test build can select one without editing the tree:
 *   -DWOLFIP_CONFIG='"myconfig.h"'
 */
#ifdef WOLFIP_CONFIG
#include WOLFIP_CONFIG
#else
#include "config.h"
#endif
/* Applies the IPv6 defaults on top of whichever configuration was used. */
#include "wolfip6_config.h"
#include "wolfip_zero.h"
#if WOLFIP_ENABLE_MACSEC
#ifndef ETHERNET
#error "WOLFIP_ENABLE_MACSEC requires ETHERNET"
#endif
#include "macsec_sa.h"
#if WOLFIP_MACSEC_OVERHEAD != MACSEC_SECTAG_MAX_LEN + MACSEC_ICV_LEN
#error "WOLFIP_MACSEC_OVERHEAD does not match the SecY sizes"
#endif
#endif

#ifndef LINK_MTU_MIN
#define LINK_MTU_MIN 64U
#endif

#ifndef WOLFIP_MAX_ROUTES
#define WOLFIP_MAX_ROUTES 16U
#endif

#ifndef WOLFIP_ENABLE_DHCP
#define WOLFIP_ENABLE_DHCP 1
#endif
#if WOLFIP_ENABLE_DHCP && defined(MAX_UDPSOCKETS) && (MAX_UDPSOCKETS < 1)
#error "WOLFIP_ENABLE_DHCP requires MAX_UDPSOCKETS >= 1"
#endif

#define WOLFIP_LOOPBACK_IP 0x7F000001U
#define WOLFIP_LOOPBACK_MASK 0xFF000000U
#if WOLFIP_ENABLE_LOOPBACK
#define WOLFIP_LOOPBACK_IF_IDX 0U
#define WOLFIP_PRIMARY_IF_IDX 1U
static inline int wolfIP_is_loopback_if(unsigned int if_idx)
{
    return if_idx == WOLFIP_LOOPBACK_IF_IDX;
}
#else
#define WOLFIP_LOOPBACK_IF_IDX 0U
#define WOLFIP_PRIMARY_IF_IDX 0U
static inline int wolfIP_is_loopback_if(unsigned int if_idx)
{
    (void)if_idx;
    return 0;
}
#endif

#define WOLFIP_CONTAINER_OF(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

#if WOLFIP_ENABLE_LOOPBACK
static int wolfIP_loopback_send(struct wolfIP_ll_dev *ll, void *buf, uint32_t len);
#endif
static void wolfIP_wake(struct wolfIP *s);
static void wolfIP_recv_on(struct wolfIP *s, unsigned int if_idx, void *buf, uint32_t len);

struct wolfIP_eth_frame;
struct wolfIP_ip_packet;
struct wolfIP_tcp_seg;
struct wolfIP_udp_datagram;
struct wolfIP_icmp_packet;

#ifdef IP_MULTICAST
#ifndef WOLFIP_UDP_MCAST_MEMBERSHIPS
#define WOLFIP_UDP_MCAST_MEMBERSHIPS 4
#endif
#define WOLFIP_MCAST_MEMBERSHIPS (MAX_UDPSOCKETS * WOLFIP_UDP_MCAST_MEMBERSHIPS)
/* Each membership can hold a query-response timer and a join-repeat timer.
 * An on-link querier can keep the former pending for up to ~53 minutes, so
 * they get slots of their own instead of competing with TCP, DHCP and DNS. */
#define WOLFIP_MCAST_TIMERS (WOLFIP_MCAST_MEMBERSHIPS * 2)
#else
#define WOLFIP_MCAST_TIMERS 0
#endif

/* Fixed size binary heap: each element is a timer. */
#if WOLFIP_IPV6
/* Neighbor Discovery drives duplicate address detection, router
 * solicitation retries and every cache expiry from a single periodic tick,
 * so it needs one slot rather than one per address. The spare few are for
 * the heap not to be exactly full when DHCP, DNS and TCP are all armed. */
#define MAX_TIMERS ((MAX_TCPSOCKETS * 3) + 4 + WOLFIP_MCAST_TIMERS)
#else
#define MAX_TIMERS ((MAX_TCPSOCKETS * 3) + WOLFIP_MCAST_TIMERS)
#endif

/* Constants */
#define ICMP_ECHO_REPLY 0
#define ICMP_ECHO_REQUEST 8
#define ICMP_TTL_EXCEEDED 11
#define ICMP_DEST_UNREACH 3
#define ICMP_PROT_UNREACH 2
#define ICMP_PORT_UNREACH 3
#define ICMP_FRAG_NEEDED 4
#define ICMP_PARAM_PROBLEM 12

#define WI_IPPROTO_ICMP 0x01
/* RFC 4443: ICMPv6 is protocol 58, not 1. The two are distinct protocols
 * with distinct type numbering, so nothing may treat them as one. */
#define WI_IPPROTO_ICMPV6 0x3A
#define WI_IPPROTO_IGMP 0x02
#define WI_IPPROTO_TCP 0x06
#define WI_IPPROTO_UDP 0x11
#define IPADDR_ANY 0x00000000

#define TCP_OPTION_MSS 0x02
#define TCP_OPTION_MSS_LEN 4
#define TCP_OPTION_WS 0x03
#define TCP_OPTION_WS_LEN 3
#define TCP_OPTION_SACK_PERMITTED 0x04
#define TCP_OPTION_SACK_PERMITTED_LEN 2
#define TCP_OPTION_SACK 0x05
#define TCP_OPTION_TS 0x08
#define TCP_OPTION_TS_LEN 10
#define TCP_OPTIONS_LEN 12
#define TCP_SYN_OPTIONS_LEN 20
#define TCP_MAX_OPTIONS_LEN 40
#define TCP_OPTION_NOP 0x01
#define TCP_OPTION_EOO 0x00

#define TCP_HEADER_LEN 20
#define IP_HEADER_LEN 20
#define UDP_HEADER_LEN 8
#define ICMP_HEADER_LEN 8
#define IGMPV3_REPORT_DST 0xE0000016U
#define IGMP_ALL_HOSTS 0xE0000001U
#define IGMP_TYPE_MEMBERSHIP_QUERY 0x11
#define IGMP_TYPE_V3_MEMBERSHIP_REPORT 0x22
#define IGMPV3_REC_MODE_IS_EXCLUDE 2
#define IGMPV3_REC_CHANGE_TO_INCLUDE 3
#define IGMP_HEADER_LEN 8
#define IGMPV3_QUERY_MIN_LEN 12
#define IGMPV3_REPORT_HEADER_LEN 8
#define IGMPV3_GROUP_RECORD_BASE_LEN 8
#define IGMP_UNSOLICITED_REPORT_MS 1000U
#define IP_OPTION_ROUTER_ALERT_LEN 4
#define ARP_HEADER_LEN 28

#ifdef ETHERNET
#define ETH_HEADER_LEN 14
#else
#define ETH_HEADER_LEN 0
#endif

/* The IPv6 header length, needed by the socket sizing helpers above the
 * point where src/wolfip6.c is included. Checked against IP6_HEADER_LEN
 * there so the two cannot drift. */
#define IP6_HEADER_LEN_PUB 40
#if WOLFIP_IPV6
#define TSOCKET_IS_V6(t) ((t)->peer_is_v6)
#define TSOCKET_IS_V6ONLY(t) (((t)->domain == AF_INET6) && (t)->v6only)
#define TSOCKET_BOUND_V6(t) ((t)->bound_v6)
#else
#define TSOCKET_IS_V6(t) (0)
#define TSOCKET_IS_V6ONLY(t) (0)
#define TSOCKET_BOUND_V6(t) (0)
#endif
#define ETH_TYPE_IP 0x0800
#define ETH_TYPE_ARP 0x0806
#define ETH_TYPE_EAPOL 0x888E
#if WOLFIP_IPV6
#define ETH_TYPE_IPV6 0x86DD
#endif
#if WOLFIP_VLAN
#define ETH_TYPE_VLAN_8021Q 0x8100
#define WOLFIP_VLAN_TAG_LEN 4
#define WOLFIP_VLAN_VID_MAX 4094
#define WOLFIP_VLAN_PCP_MAX 7
#endif

#define NO_TIMER 0

#define IP_MTU_MAX 1500U
#define WI_IP_STD_MTU IP_MTU_MAX
#define WI_IP_MTU WI_IP_STD_MTU
/* Maximum MSS based on standard MTU; prefer per-socket MSS where possible. */
#define TCP_MSS_MAX (WI_IP_STD_MTU - (IP_HEADER_LEN + TCP_HEADER_LEN))
/* Compatibility alias for legacy fixed-size uses. */
#define TCP_MSS TCP_MSS_MAX
#define TCP_DEFAULT_MSS 536U
/* Control-segment (SYN/SYN-ACK/FIN) retry budget. RFC 9293 §3.5 gives the
 * R2 retransmission timeout for SYN and FIN segments a 3-minute default,
 * so the retry schedule must accumulate at least 180 s: with the 1 s base
 * RTO and the 64 s backoff cap the arms are 1,2,4,8,16,32,64,64,64 = 255 s
 * before the 8th timeout gives up. */
#define TCP_CTRL_RTO_MAXRTX 8U
/* Zero-window probe budget for teardown states (FIN_WAIT_1, CLOSING,
 * LAST_ACK): with the 1 s base interval and 60 s backoff cap the arms are
 * 1,2,4,8,16,32,60,60 = 183 s before the socket is released, in the spirit
 * of the RFC 9293 R2 (3 min) teardown timeout. A forward ACK resets the
 * counter; a peer that keeps answering with a zero window still consumes
 * the budget - a deliberately finite patience, not infinite. */
#define TCP_PERSIST_MAXRTX 8U
/* SYN-ACK retries for a connection accept() holds back until it completes. */
#ifndef TCP_SYNACK_MAXRTX
#define TCP_SYNACK_MAXRTX 3U
#endif
#define TCP_RTO_MAX_BACKOFF 15U  /* Max retries before closing; also clamps shift */

#define TCP_RTO_MIN_MS 1000U
#define TCP_RTO_MAX_MS 60000U
#define TCP_RTO_G_MS 1U
/* RFC 6298 §5.5: maximum timer value G; caps the backed-off RTO. */
#define TCP_RTO_BACKOFF_MAX_MS 64000U
/* RFC 6298 §5.7: base RTO to reinitialize after a SYN timeout. */
#define TCP_RTO_SYN_INIT_MS 3000U
#define TCP_PERSIST_MIN_MS 1000U
#define TCP_PERSIST_MAX_MS 60000U
#ifndef TCP_FIN_WAIT_2_TIMEOUT_MS
#define TCP_FIN_WAIT_2_TIMEOUT_MS 60000U
#endif
#if TCP_FIN_WAIT_2_TIMEOUT_MS > 0x7FFFFFFFU
#error "TCP_FIN_WAIT_2_TIMEOUT_MS must not exceed 0x7FFFFFFF"
#endif
#ifndef TCP_TIME_WAIT_TIMEOUT_MS
#define TCP_TIME_WAIT_TIMEOUT_MS 60000U
#endif
/* A listener that completes the handshake without being accepted would be
 * pinned in ESTABLISHED forever (accept() only handles SYN_RCVD/LISTEN and
 * no other timer is armed): reclaim the port after this grace period. */
#ifndef TCP_PREACCEPT_TIMEOUT_MS
#define TCP_PREACCEPT_TIMEOUT_MS 5000U
#endif
/* Arbitrary upper limit to avoid monopolizing the CPU during poll loops. */
#ifndef WOLFIP_POLL_BUDGET
#define WOLFIP_POLL_BUDGET 128
#endif
#if WOLFIP_POLL_BUDGET < 1
#error "WOLFIP_POLL_BUDGET must be at least 1"
#endif

/* Macros */
#define IS_IP_BCAST(ip) ((ip) == 0xFFFFFFFFU)

#define PKT_FLAG_SENT    0x01U
#define PKT_FLAG_ACKED   0x02U
#define PKT_FLAG_FIN     0x04U
#define PKT_FLAG_RETRANS 0x08U
#define PKT_FLAG_WAS_RETRANS 0x10U

/* Ingress interface for a scoped (IPv6 link-local) datagram, carried in the
 * high bits of pkt_desc.flags so the descriptor stays 16 bytes. The low 5
 * bits are the PKT_FLAG_* lifecycle bits; bits 8-15 hold the interface index.
 * Zero for IPv4 and for any queue that carries no scoped IPv6 source. */
#define PKT_DESC_IFIDX_SHIFT 8
#define PKT_DESC_IFIDX_MASK  0xFFU
#define PKT_DESC_IFIDX(flags) \
    (((flags) >> PKT_DESC_IFIDX_SHIFT) & PKT_DESC_IFIDX_MASK)
#define PKT_DESC_SET_IFIDX(flags, ifidx) \
    (((flags) & ~((uint32_t)PKT_DESC_IFIDX_MASK << PKT_DESC_IFIDX_SHIFT)) \
     | ((((uint32_t)(ifidx)) & PKT_DESC_IFIDX_MASK) << PKT_DESC_IFIDX_SHIFT))

#define TX_WRITABLE_THRESHOLD 1

#define TCP_SACK_MAX_BLOCKS 4
#define TCP_OOO_MAX_SEGS 4

#define TCP_FLAG_FIN 0x01U
#define TCP_FLAG_SYN 0x02U
#define TCP_FLAG_RST 0x04U
#define TCP_FLAG_PSH 0x08U
#define TCP_FLAG_ACK 0x10U

/* Random number generator, provided by the user */
//extern uint32_t wolfIP_getrandom(void);

struct PACKED pkt_desc {
    uint32_t pos, len;
    uint32_t flags;
    uint32_t time_sent;
};

struct fifo {
    uint32_t head, tail, size, h_wrap;
    uint32_t last_pos;
    uint8_t last_valid;
    uint8_t *data;
};

static inline int fifo_is_empty(const struct fifo *f)
{
    return f->head == f->tail && f->h_wrap == 0;
}

static inline uint32_t fifo_align_head_pos(uint32_t head, uint32_t size)
{
    if (head % 4)
        head += 4 - (head % 4);
    if (head >= size)
        head = 0;
    return head;
}

static inline void fifo_align_tail(struct fifo *f)
{
    if (fifo_is_empty(f))
        return;
    if (f->tail % 4)
        f->tail += 4 - (f->tail % 4);
    if (f->h_wrap && f->tail >= f->h_wrap) {
        f->tail = 0;
        f->h_wrap = 0;
    }
    if (f->h_wrap && (f->tail < f->h_wrap) &&
            ((f->tail + sizeof(struct pkt_desc)) > f->h_wrap)) {
        f->tail = 0;
        f->h_wrap = 0;
    }
    if (f->size > 0 && f->tail >= f->size)
        f->tail %= f->size;
    if ((f->tail + sizeof(struct pkt_desc)) > f->size)
        f->tail = 0;
}

/* TCP TX is a circular buffer and contains an array of full packets */
/* TCP RX only contains application data */

/* FIFO functions
 * head: next empty slot
 * tail: oldest populated slot
 *
 * */

/* Initialize a FIFO */
static void fifo_init(struct fifo *f, uint8_t *data, uint32_t size)
{
    f->head = 0;
    f->tail = 0;
    f->h_wrap = 0;
    f->size = size;
    f->last_pos = 0;
    f->last_valid = 0;
    f->data = data;
}

/* Return the number of bytes available */
static uint32_t __attribute__((unused)) fifo_space(struct fifo *f)
{
    if (fifo_is_empty(f))
        return f->size;
    if (f->head == f->tail)
        return 0;
    if (f->h_wrap) {
        if (f->head < f->tail)
            return f->tail - f->head;
        return 0;
    }
    if (f->head >= f->tail)
        return f->size - (f->head - f->tail);
    return f->tail - f->head;
}

/* Check the descriptor of the next packet */
static struct pkt_desc *fifo_peek(struct fifo *f)
{
    if (fifo_is_empty(f))
        return NULL;
    /* Advance tail only to skip alignment/wrap padding, not real packet data.
     * This is safe because padding bytes are not part of any pkt_desc payload.
     * We do this right before reading the next descriptor so callers always
     * see a valid, aligned pkt_desc without dequeuing a packet. */
    fifo_align_tail(f);
    if (fifo_is_empty(f))
        return NULL;
    return (struct pkt_desc *)((uint8_t *)f->data + f->tail);
}

#if WOLFIP_IPV6
/* Return the descriptor of the frame most recently pushed (the tail), or
 * NULL when nothing has been pushed yet. fifo_peek() returns the head, so a
 * caller annotating the frame it just queued must reach the tail: the write
 * position fifo_push() records in last_pos. Used only by udp6_try_recv. */
static struct pkt_desc *fifo_last_desc(struct fifo *f)
{
    if (!f->last_valid)
        return NULL;
    return (struct pkt_desc *)((uint8_t *)f->data + f->last_pos);
}
#endif /* WOLFIP_IPV6 */

/* Continue reading starting from a descriptor returned by fifo_peek */
static struct pkt_desc *fifo_next(struct fifo *f, struct pkt_desc *desc)
{
    uint32_t len;
    uint32_t pos;
    uint32_t next_pos;
    uint32_t stop_pos;

    if (f == NULL || desc == NULL)
        return NULL;
    pos = (uint32_t)((uint8_t *)desc - (uint8_t *)f->data);
    if (pos >= f->size)
        return NULL;
    if (desc->len > (f->size - sizeof(struct pkt_desc)))
        return NULL;
    len = sizeof(struct pkt_desc) + desc->len;
    while ((pos + len) % 4)
        len++;
    if (len > (f->size - pos))
        return NULL;
    next_pos = pos + len;

    if (f->h_wrap && pos < f->h_wrap && next_pos >= f->h_wrap)
        next_pos = 0;
    else if (next_pos >= f->size)
        next_pos = 0;

    /* Descriptors are 4-byte aligned, but head may be left unaligned after
     * payload writes. Compare against the aligned insertion cursor to avoid
     * walking padding bytes as if they were packet descriptors. */
    stop_pos = fifo_align_head_pos(f->head, f->size);
    if (f->h_wrap && stop_pos == f->h_wrap)
        stop_pos = 0;

    if (next_pos == stop_pos)
        return NULL;
    return (struct pkt_desc *)((uint8_t *)f->data + next_pos);
}

/* Return the number of bytes used */
static uint32_t fifo_len(struct fifo *f)
{
    fifo_align_tail(f);
    if (fifo_is_empty(f))
        return 0;
    if (f->tail == f->head)
        return f->size;
    if (f->tail > f->head) {
        if (f->h_wrap > 0)
            return f->h_wrap - f->tail + f->head;
        else
            return f->size - (f->tail - f->head);
    } else {
        return f->head - f->tail;
    }
}

/* Insert data into the FIFO */
static int fifo_push(struct fifo *f, void *data, uint32_t len)
{
    struct pkt_desc desc;
    uint32_t needed = sizeof(struct pkt_desc) + len;
    uint32_t head = f->head;
    uint32_t tail = f->tail;
    uint32_t h_wrap = f->h_wrap;
    memset(&desc, 0, sizeof(struct pkt_desc));
    /* Ensure 4-byte alignment in the buffer */
    {
        uint32_t raw_head = head;
        head = fifo_align_head_pos(head, f->size);
        /* fifo_align_head_pos() wraps an unaligned head in {size-3,size-2,
         * size-1} to 0. If the FIFO is non-empty and not yet wrapped, that
         * wrap must be recorded in h_wrap: otherwise head==tail==0 &&
         * h_wrap==0 is indistinguishable from the empty state, the space test
         * below reports the whole buffer as free, and the push clobbers every
         * previously queued descriptor (or, when the write lands exactly on
         * tail, leaves a non-empty FIFO that reports as empty). */
        if (head == 0 && raw_head != 0 && h_wrap == 0 && !fifo_is_empty(f))
            h_wrap = raw_head;
    }
    {
        uint32_t space;
        if (head == tail && h_wrap == 0)
            space = f->size;
        else if (head == tail)
            space = 0;
        else if (h_wrap) {
            if (head < tail)
                space = tail - head;
            else
                space = 0;
        } else if (head >= tail)
            space = f->size - (head - tail);
        else
            space = tail - head;
        if (space < needed)
            return -1;
    }
    if (h_wrap && head == h_wrap)
        head = 0;
    if (h_wrap == 0 && head >= tail) {
        uint32_t end_space = f->size - head;
        if (end_space < needed) {
            if (tail < needed)
                return -1;
            h_wrap = head;
            head = 0;
        }
    }
    if (h_wrap) {
        if (head + needed > tail)
            return -1;
    } else {
        if (head + needed > f->size)
            return -1;
    }
    desc.pos = head;
    desc.len = len;
    memcpy((uint8_t *)f->data + head, &desc, sizeof(struct pkt_desc));
    head += sizeof(struct pkt_desc);
    memcpy((uint8_t *)f->data + head, data, len);
    head += len;
    if (head == f->size) {
        /* Preserve wrapped/non-empty state when write lands exactly at end. */
        head = 0;
        if (h_wrap == 0)
            h_wrap = f->size;
    }
    f->head = head;
    f->h_wrap = h_wrap;
    f->last_pos = desc.pos;
    f->last_valid = 1;
    return 0;
}

/* Check whether fifo_push() could accept a payload of length len.
 * This mirrors fifo_push() placement rules without mutating the queue. */
static int fifo_can_push_len(const struct fifo *fin, uint32_t len)
{
    uint32_t needed;
    uint32_t head, tail, h_wrap;

    if (!fin)
        return 0;
    needed = sizeof(struct pkt_desc) + len;
    if (needed > fin->size)
        return 0;
    {
        uint32_t raw_head = fin->head;
        head = fifo_align_head_pos(fin->head, fin->size);
        tail = fin->tail;
        h_wrap = fin->h_wrap;
        /* Mirror fifo_push(): record an alignment-induced head->0 wrap so the
         * capacity check agrees with the empty/full test rather than reporting
         * a nearly-full FIFO as fully free. */
        if (head == 0 && raw_head != 0 && h_wrap == 0 && !fifo_is_empty(fin))
            h_wrap = raw_head;
    }

    {
        uint32_t space;
        if (head == tail && h_wrap == 0)
            space = fin->size;
        else if (head == tail)
            space = 0;
        else if (h_wrap) {
            if (head < tail)
                space = tail - head;
            else
                space = 0;
        } else if (head >= tail)
            space = fin->size - (head - tail);
        else
            space = tail - head;
        if (space < needed)
            return 0;
    }

    if (h_wrap && head == h_wrap)
        head = 0;
    if (h_wrap == 0 && head >= tail) {
        uint32_t end_space = fin->size - head;
        if (end_space < needed) {
            if (tail < needed)
                return 0;
            h_wrap = head;
            head = 0;
        }
    }
    if (h_wrap) {
        if (head + needed > tail)
            return 0;
    } else {
        if (head + needed > fin->size)
            return 0;
    }
    return 1;
}

/* Return the largest payload that can be enqueued as one frame where
 * frame length is frame_base + payload (payload in [1, payload_cap]). */
static uint32_t fifo_max_push_payload(const struct fifo *f, uint32_t frame_base, uint32_t payload_cap)
{
    uint32_t lo, hi, best;

    if (!f || payload_cap == 0)
        return 0;
    lo = 1;
    hi = payload_cap;
    best = 0;
    while (lo <= hi) {
        uint32_t mid = lo + ((hi - lo) / 2);
        uint32_t frame_len = frame_base + mid;
        if (fifo_can_push_len(f, frame_len)) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return best;
}

/* Return the maximum number of descriptors that can be enqueued in a single
 * operation.
 *
 * guard budget for descriptor walks using fifo_next():
 * Base budget is the number of pkt_desc-sized slots in the buffer.
 * +2U gives headroom for wrap/alignment transitions, where fifo_next()
 * might need one extra step to cross the wrap boundary and one more to
 * hit the stop condition.
 */
static uint32_t fifo_desc_budget(const struct fifo *f)
{
    if (!f || f->size < sizeof(struct pkt_desc))
        return 1;
    return (f->size / sizeof(struct pkt_desc)) + 2U;
}

/* Grab the tail packet and advance the tail pointer */
static struct pkt_desc *fifo_pop(struct fifo *f)
{
    struct pkt_desc *desc;
    if (fifo_is_empty(f))
        return NULL;
    fifo_align_tail(f);
    if (fifo_is_empty(f))
        return NULL;
    desc = (struct pkt_desc *)((uint8_t *)f->data + f->tail);
    f->tail += sizeof(struct pkt_desc) + desc->len;
    if (f->h_wrap && f->tail >= f->h_wrap) {
        f->tail -= f->h_wrap;
        f->h_wrap = 0;
    }
    if (f->tail == f->head)
        f->h_wrap = 0;
    if (f->tail >= f->size)
        f->tail %= f->size;
    if (fifo_is_empty(f))
        f->last_valid = 0;
    return desc;
}

/* Simple queue structure for TCP RX, keeping only the data in the buffer */
struct queue {
    uint32_t seq_base, head, tail, size;
    uint8_t *data;
};

/* Initialize a queue */
/* head: next empty slot
 * tail: oldest populated slot
 */
static void queue_init(struct queue *q, uint8_t *data, uint32_t size, uint32_t seq_base)
{
    q->seq_base = seq_base;
    q->tail = 0;
    q->head = 0;
    q->size = size;
    q->data = data;
}

/* Return the number of bytes available */
static uint32_t queue_space(struct queue *q)
{
    if (q->size <= 1)
        return 0;
    if (q->head >= q->tail)
        return (q->size - (q->head - q->tail)) - 1;
    return (q->tail - q->head) - 1;
}

/* Return the number of bytes used */
static uint32_t queue_len(struct queue *q)
{
    if (q->size <= 1)
        return 0;
    return (q->size - 1) - queue_space(q);
}


/* Signed relative distance between two TCP sequence numbers: a - b.
 * Unsigned subtraction wraps modulo 2^32 (well-defined), and the cast to
 * int32_t gives a negative result when b is ahead of a in sequence space,
 * correctly handling wrap-around for gaps up to 2^31.
 * The no_sanitize attribute suppresses unsigned-integer-overflow since the
 * wrapping is intentional here. */
#ifdef __clang__
__attribute__((no_sanitize("unsigned-integer-overflow")))
#endif
static inline int32_t tcp_seq_diff(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b);
}


/* Insert data into the queue */
static int queue_insert(struct queue *q, void *data, uint32_t seq, uint32_t len)
{
    uint32_t q_len;
    int32_t rel;
    uint32_t first_chunk;
    if (q->size <= 1)
        return -1;
    if (len > (q->size - 1))
        return -1;
    if (len > queue_space(q))
        return -1;
    q_len = queue_len(q);
    if (q_len == 0) {
        q->tail = q->head = 0;
        memcpy(q->data, data, len);
        q->head = len;
        q->seq_base = seq;
    } else {
        /* Sequence arithmetic is modulo 2^32. Use signed relative distance
         * so contiguous inserts across wrap are accepted and old data behind
         * seq_base is rejected. */
        rel = tcp_seq_diff(seq, q->seq_base);
        if (rel < 0) {
            /* Old data that is behind the current receive base. */
            return -1;
        }
        if ((uint32_t)rel < q_len) {
            /* Duplicate/overlap with bytes already queued for the app. */
            return 0;
        }
        if ((uint32_t)rel > q_len) {
            /* Non-contiguous insert is not supported in the RX queue. */
            return -1;
        }
        /* Append at head and wrap when needed. */
        if (q->head + len > q->size) {
            first_chunk = q->size - q->head;
            memcpy((uint8_t *)q->data + q->head, data, first_chunk);
            memcpy((uint8_t *)q->data, (const uint8_t *)data + first_chunk, len - first_chunk);
        } else {
            memcpy((uint8_t *)q->data + q->head, data, len);
        }
        q->head = (q->head + len) % q->size;
    }
    return 0;
}

/* Grab the tail packet and advance the tail pointer */
static int queue_pop(struct queue *q, void *data, uint32_t len)
{
    uint32_t q_len = queue_len(q);
    uint32_t first_chunk;
    if (q_len == 0)
        return -WOLFIP_EAGAIN;
    if (len > q_len)
        len = q_len;
    if (q->tail + len > q->size) {
        first_chunk = q->size - q->tail;
        memcpy(data, (const uint8_t *)q->data + q->tail, first_chunk);
        memcpy((uint8_t *)data + first_chunk, (const uint8_t *)q->data, len - first_chunk);
    } else {
        memcpy(data, (const uint8_t *)q->data + q->tail, len);
    }
    q->tail += len;
    q->tail %= q->size;
    q->seq_base += len;
    return len;
}

/* ARP */

#define ARP_REQUEST 1
#define ARP_REPLY 2

#ifdef ETHERNET
/* Struct to contain an ethernet frame with its header */
struct PACKED wolfIP_eth_frame {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t type;
    uint8_t data[0];
};
#endif

/* Struct to contain a IPv4 packet with its header */
struct PACKED wolfIP_ip_packet {
#ifdef ETHERNET
    struct wolfIP_eth_frame eth;
#endif
    uint8_t ver_ihl, tos;
    uint16_t len, id, flags_fo;
    uint8_t ttl, proto;
    uint16_t csum;
    ip4 src, dst;
    uint8_t data[0];
};

/* ICMP quotes the original IP packet without the link-layer header. */
struct PACKED wolfIP_ip_wire {
    uint8_t ver_ihl, tos;
    uint16_t len, id, flags_fo;
    uint8_t ttl, proto;
    uint16_t csum;
    ip4 src, dst;
    uint8_t data[0];
};

/* Describe a TCP segment down to the datalink layer */
struct PACKED wolfIP_tcp_seg {
    struct wolfIP_ip_packet ip;
    uint16_t src_port, dst_port;
    uint32_t seq, ack;
    uint8_t hlen, flags;
    uint16_t win, csum, urg;
    uint8_t data[0];
};

struct PACKED wolfIP_tcp_wire_prefix {
    struct wolfIP_ip_wire ip;
    uint16_t src_port, dst_port;
    uint32_t seq;
};

struct PACKED tcp_opt_ts {
    /* Timestamp option (10 extra bytes) */
    uint8_t opt, len;
    uint32_t val, ecr;
    uint8_t  pad, eoo;
};

struct PACKED tcp_opt_mss {
    /* MSS option (4 extra bytes) */
    uint8_t opt, len;
    uint16_t mss;
};

struct PACKED tcp_opt_ws {
    /* Window Scale option (3 bytes) */
    uint8_t opt, len;
    uint8_t shift;
};

struct tcp_sack_block {
    uint32_t left, right;
};

struct tcp_ooo_seg {
    uint32_t seq, len;
    uint8_t used;
    uint8_t data[TCP_MSS_MAX];
};

/* UDP datagram */
struct PACKED wolfIP_udp_datagram {
    struct wolfIP_ip_packet ip;
    uint16_t src_port, dst_port, len, csum;
    uint8_t data[0];
};

/* For Checksums */
union transport_pseudo_header {
    struct PACKED ph {
        ip4 src, dst;
        uint8_t zero, proto;
        uint16_t len;
    } ph;
    uint16_t buf[6];
};

/* ICMP */

#define TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX (68) /* max IP header (60) + 8 bytes */
#define TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT (28) /* IHL=5: 20 + 8 */
#define ICMP_TTL_EXCEEDED_SIZE (8 + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT)
#define ICMP_DEST_UNREACH_SIZE (8 + TTL_EXCEEDED_ORIG_PACKET_SIZE_DEFAULT)

struct PACKED wolfIP_icmp_packet {
    struct wolfIP_ip_packet ip;
    uint8_t type, code;
    uint16_t csum;
    uint8_t unused[4];
};

struct PACKED wolfIP_icmp_ttl_exceeded_packet {
    struct wolfIP_ip_packet ip;
    uint8_t type, code;
    uint16_t csum;
    uint8_t unused[4];
    uint8_t orig_packet[TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX];
};

struct PACKED wolfIP_icmp_dest_unreachable_packet {
    struct wolfIP_ip_packet ip;
    uint8_t type, code;
    uint16_t csum;
    uint8_t unused[4];
    uint8_t orig_packet[TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX];
};

struct PACKED wolfIP_icmp_param_problem_packet {
    struct wolfIP_ip_packet ip;
    uint8_t type, code;
    uint16_t csum;
    uint8_t pointer; /* offending octet, offset from the IP header start */
    uint8_t reserved[3];
    uint8_t orig_packet[TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX];
};

#ifdef IP_MULTICAST
struct udp_mcast_join {
    ip4 group;
    uint8_t if_idx;
};

struct wolfIP_mcast_membership {
    ip4 group;
    uint8_t if_idx;
    uint8_t refs;
    /* RFC 3376 §5.2: a query response is deferred by a random delay rather
     * than sent synchronously. tmr_report is the pending report timer (or
     * NO_TIMER when none is scheduled); S is the owning stack, needed because
     * the timer callback only receives this membership as its argument. */
    uint32_t tmr_report;
    /* RFC 3376 §5.1: the unsolicited report sent on join is repeated once
     * after a random delay; tmr_unsol is that pending repeat, kept apart from
     * tmr_report so a join does not suppress a query response. */
    uint32_t tmr_unsol;
    /* Deadline each report is owed at, or 0 when none is owed. A full timer
     * heap leaves the deadline set with no timer behind it, and the poll loop
     * re-arms from it once a slot frees. */
    uint64_t report_at;
    uint64_t unsol_at;
    struct wolfIP *S;
};
#endif

static uint16_t icmp_echo_id(const struct wolfIP_icmp_packet *icmp)
{
    uint16_t net = 0;
    memcpy(&net, icmp->unused, sizeof(net));
    return ee16(net);
}

static void icmp_set_echo_id(struct wolfIP_icmp_packet *icmp, uint16_t id)
{
    uint16_t net = ee16(id);
    memcpy(icmp->unused, &net, sizeof(net));
}


#if CONFIG_IPFILTER
static wolfIP_filter_cb wolfip_filter_cb;
static void *wolfip_filter_arg;
static uint32_t wolfip_filter_mask;
static uint32_t wolfip_filter_mask_eth;
static uint32_t wolfip_filter_mask_ip;
static uint32_t wolfip_filter_mask_tcp;
static uint32_t wolfip_filter_mask_udp;
static uint32_t wolfip_filter_mask_icmp;
static int wolfip_filter_lock;
/* Set by the first explicit mask configuration (any value, including 0)
 * after the last uninstall; reset by uninstalling the callback. While
 * unset, dispatch consults the callback for every reason so a freshly
 * installed filter cannot fail open. */
static int wolfip_filter_mask_touched;

void wolfIP_filter_set_callback(wolfIP_filter_cb cb, void *arg)
{
    if (cb == NULL)
        wolfip_filter_mask_touched = 0;
    wolfip_filter_cb = cb;
    wolfip_filter_arg = arg;
}

void wolfIP_filter_set_mask(uint32_t mask)
{
    wolfip_filter_mask = mask;
    wolfip_filter_mask_touched = 1;
}

void wolfIP_filter_set_eth_mask(uint32_t mask)
{
    wolfip_filter_mask_eth = mask;
    wolfip_filter_mask_touched = 1;
}

void wolfIP_filter_set_ip_mask(uint32_t mask)
{
    wolfip_filter_mask_ip = mask;
    wolfip_filter_mask_touched = 1;
}

void wolfIP_filter_set_tcp_mask(uint32_t mask)
{
    wolfip_filter_mask_tcp = mask;
    wolfip_filter_mask_touched = 1;
}

void wolfIP_filter_set_udp_mask(uint32_t mask)
{
    wolfip_filter_mask_udp = mask;
    wolfip_filter_mask_touched = 1;
}

void wolfIP_filter_set_icmp_mask(uint32_t mask)
{
    wolfip_filter_mask_icmp = mask;
    wolfip_filter_mask_touched = 1;
}

uint32_t wolfIP_filter_get_mask(void)
{
    return wolfip_filter_mask;
}

static void wolfIP_filter_init_metadata(struct wolfIP_filter_metadata *meta)
{
    memset(meta, 0, sizeof(*meta));
}

static uint32_t wolfIP_filter_mask_for_proto(uint16_t proto)
{
    switch (proto) {
    case WOLFIP_FILTER_PROTO_ETH:
        return wolfip_filter_mask_eth ? wolfip_filter_mask_eth : wolfip_filter_mask;
    case WOLFIP_FILTER_PROTO_IP:
        return wolfip_filter_mask_ip ? wolfip_filter_mask_ip : wolfip_filter_mask;
    case WOLFIP_FILTER_PROTO_TCP:
        return wolfip_filter_mask_tcp ? wolfip_filter_mask_tcp : wolfip_filter_mask;
    case WOLFIP_FILTER_PROTO_UDP:
        return wolfip_filter_mask_udp ? wolfip_filter_mask_udp : wolfip_filter_mask;
    case WOLFIP_FILTER_PROTO_ICMP:
        return wolfip_filter_mask_icmp ? wolfip_filter_mask_icmp : wolfip_filter_mask;
    default:
        return wolfip_filter_mask;
    }
}

static int wolfIP_filter_dispatch(enum wolfIP_filter_reason reason,
                                  struct wolfIP *s, unsigned int if_idx,
                                  const void *buffer, uint32_t length,
                                  const struct wolfIP_filter_metadata *meta)
{
    struct wolfIP_filter_event event;
    int ret;
    uint32_t mask;

    if (!wolfip_filter_cb)
        return 0;
    if (!meta)
        mask = wolfip_filter_mask;
    else
        mask = wolfIP_filter_mask_for_proto(meta->ip_proto);
    if (!wolfip_filter_mask_touched)
        mask = ~0U;
    if ((mask & (1U << reason)) == 0)
        return 0;
    if (wolfip_filter_lock)
        return 0;

    event.reason = reason;
    event.stack = s;
    event.if_idx = if_idx;
    event.length = length;
    event.buffer = buffer;
    if (meta)
        event.meta = *meta;
    else
        wolfIP_filter_init_metadata(&event.meta);

    wolfip_filter_lock = 1;
    ret = wolfip_filter_cb(wolfip_filter_arg, &event);
    wolfip_filter_lock = 0;

    return ret;
}

#ifdef ETHERNET
static int wolfIP_filter_notify_eth(enum wolfIP_filter_reason reason,
                                    struct wolfIP *s, unsigned int if_idx,
                                    const struct wolfIP_eth_frame *eth, uint32_t len)
{
    struct wolfIP_filter_metadata meta;

    wolfIP_filter_init_metadata(&meta);
    memcpy(meta.src_mac, eth->src, sizeof(meta.src_mac));
    memcpy(meta.dst_mac, eth->dst, sizeof(meta.dst_mac));
    meta.eth_type = eth->type;
    meta.ip_proto = WOLFIP_FILTER_PROTO_ETH;

    return wolfIP_filter_dispatch(reason, s, if_idx, eth, len, &meta);
}
#else
#define wolfIP_filter_notify_eth(...) (0)
#endif

static void wolfIP_filter_fill_ip_metadata(struct wolfIP_filter_metadata *meta,
                                           const struct wolfIP_ip_packet *ip)
{
    meta->src_ip = ip->src;
    meta->dst_ip = ip->dst;
    meta->ip_proto = (ip->proto == WI_IPPROTO_TCP) ? WOLFIP_FILTER_PROTO_TCP :
        (ip->proto == WI_IPPROTO_UDP) ? WOLFIP_FILTER_PROTO_UDP :
        (ip->proto == WI_IPPROTO_ICMP) ? WOLFIP_FILTER_PROTO_ICMP :
        WOLFIP_FILTER_PROTO_IP;
#ifdef ETHERNET
    memcpy(meta->src_mac, ip->eth.src, sizeof(meta->src_mac));
    memcpy(meta->dst_mac, ip->eth.dst, sizeof(meta->dst_mac));
    meta->eth_type = ip->eth.type;
#endif
}

static int wolfIP_filter_notify_ip(enum wolfIP_filter_reason reason,
                                   struct wolfIP *s, unsigned int if_idx,
                                   const struct wolfIP_ip_packet *ip, uint32_t len)
{
    struct wolfIP_filter_metadata meta;

    wolfIP_filter_init_metadata(&meta);
    wolfIP_filter_fill_ip_metadata(&meta, ip);
    if (meta.ip_proto == WOLFIP_FILTER_PROTO_TCP ||
        meta.ip_proto == WOLFIP_FILTER_PROTO_UDP ||
        meta.ip_proto == WOLFIP_FILTER_PROTO_ICMP)
        meta.ip_proto = WOLFIP_FILTER_PROTO_IP;

    return wolfIP_filter_dispatch(reason, s, if_idx, ip, len, &meta);
}

static int wolfIP_filter_notify_tcp(enum wolfIP_filter_reason reason,
                                    struct wolfIP *s, unsigned int if_idx,
                                    const struct wolfIP_tcp_seg *tcp, uint32_t len,
                                    uint32_t ip_hlen)
{
    struct wolfIP_filter_metadata meta;
    const uint8_t *tp;
    uint16_t v;

    wolfIP_filter_init_metadata(&meta);
    wolfIP_filter_fill_ip_metadata(&meta, &tcp->ip);
    meta.ip_proto = WOLFIP_FILTER_PROTO_TCP;
    /* The transport header follows the IP header at its actual length
     * (ip_hlen), not at a fixed 20-byte offset: a forwarded datagram may
     * carry IP options (IHL > 5) that are not stripped before the filter
     * is notified, so reading the struct members would sample the option
     * bytes. The guard keeps a header-only or truncated datagram from
     * over-reading the received bytes. */
    if (len < (uint32_t)(ETH_HEADER_LEN + ip_hlen + TCP_HEADER_LEN))
        return 0;
    tp = (const uint8_t *)tcp + ETH_HEADER_LEN + ip_hlen;
    memcpy(&v, tp + 0, sizeof(v));
    meta.l4.tcp.src_port = v;
    memcpy(&v, tp + 2, sizeof(v));
    meta.l4.tcp.dst_port = v;
    meta.l4.tcp.flags = tp[13];

    return wolfIP_filter_dispatch(reason, s, if_idx, tcp, len, &meta);
}

static int wolfIP_filter_notify_udp(enum wolfIP_filter_reason reason,
                                    struct wolfIP *s, unsigned int if_idx,
                                    const struct wolfIP_udp_datagram *udp, uint32_t len,
                                    uint32_t ip_hlen)
{
    struct wolfIP_filter_metadata meta;
    const uint8_t *tp;
    uint16_t v;

    wolfIP_filter_init_metadata(&meta);
    wolfIP_filter_fill_ip_metadata(&meta, &udp->ip);
    meta.ip_proto = WOLFIP_FILTER_PROTO_UDP;
    if (len < (uint32_t)(ETH_HEADER_LEN + ip_hlen + UDP_HEADER_LEN))
        return 0;
    tp = (const uint8_t *)udp + ETH_HEADER_LEN + ip_hlen;
    memcpy(&v, tp + 0, sizeof(v));
    meta.l4.udp.src_port = v;
    memcpy(&v, tp + 2, sizeof(v));
    meta.l4.udp.dst_port = v;

    return wolfIP_filter_dispatch(reason, s, if_idx, udp, len, &meta);
}

static int wolfIP_filter_notify_icmp(enum wolfIP_filter_reason reason,
                                     struct wolfIP *s, unsigned int if_idx,
                                     const struct wolfIP_icmp_packet *icmp, uint32_t len,
                                     uint32_t ip_hlen)
{
    struct wolfIP_filter_metadata meta;
    const uint8_t *tp;

    wolfIP_filter_init_metadata(&meta);
    wolfIP_filter_fill_ip_metadata(&meta, &icmp->ip);
    meta.ip_proto = WOLFIP_FILTER_PROTO_ICMP;
    if (len < (uint32_t)(ETH_HEADER_LEN + ip_hlen + ICMP_HEADER_LEN))
        return 0;
    tp = (const uint8_t *)icmp + ETH_HEADER_LEN + ip_hlen;
    meta.l4.icmp.type = tp[0];
    meta.l4.icmp.code = tp[1];

    return wolfIP_filter_dispatch(reason, s, if_idx, icmp, len, &meta);
}

#else

#define wolfIP_filter_notify_eth(...) (0)
#define wolfIP_filter_notify_ip(...) (0)
#define wolfIP_filter_notify_tcp(...) (0)
#define wolfIP_filter_notify_udp(...) (0)
#define wolfIP_filter_notify_icmp(...) (0)

#endif /* CONFIG_IPFILTER */

/* DHCP */
#define BOOT_REQUEST 1
#define BOOT_REPLY   2

#define DHCP_DISCOVER 1
#define DHCP_OFFER 2
#define DHCP_REQUEST 3
#define DHCP_ACK 5
#define DHCP_NAK 6
#define DHCP_DECLINE 7

#define DHCP_MAGIC 0x63825363
#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DHCP_OPTION_MSG_TYPE 53
#define DHCP_OPTION_OVERLOAD 52
#define DHCP_OPTION_SUBNET_MASK 1
#define DHCP_OPTION_ROUTER 3
#define DHCP_OPTION_DNS 6
#define DHCP_OPTION_LEASE_TIME 51
#define DHCP_OPTION_SERVER_ID 54
#define DHCP_OPTION_PARAM_REQ 55
#define DHCP_OPTION_RENEWAL_TIME 58
#define DHCP_OPTION_REBIND_TIME 59
#define DHCP_OPTION_OFFER_IP 50
#define DHCP_OPTION_END 0xFF
/* RFC 2131 §4.1 (10 Mb/s Ethernet example): the first DHCPDISCOVER
 * retransmission is due 4 s after the initial send. */
#define DHCP_DISCOVER_TIMEOUT 4000
#define DHCP_DISCOVER_JITTER_MS 1000U /* uniform ±1 s */
#ifndef DHCP_DISCOVER_RETRIES
#define DHCP_DISCOVER_RETRIES 3
#endif
#define DHCP_REQUEST_TIMEOUT 2000
#ifndef DHCP_REQUEST_RETRIES
#define DHCP_REQUEST_RETRIES 3
#endif
/* RFC 2131 §4.1: retransmission delay doubles each attempt up to a 64s ceiling. */
#define DHCP_BACKOFF_MAX_MS 64000U

/* RFC 4331 / RFC 5227: probe the address after a DHCPACK before using it. */
#define DHCP_DAD_PROBES 3
#define DHCP_DAD_INTERVAL_MS 1000U
/* RFC 2131 4.4.2: after declining a conflicted address, wait 10 s
 * before sending a new DISCOVER so the server has time to process the
 * DECLINE and stop leasing the address. */
#define DHCP_DECLINE_WAIT_MS 10000U

enum dhcp_state {
    DHCP_OFF = 0,
    DHCP_DISCOVER_SENT,
    DHCP_REQUEST_SENT,
    DHCP_BOUND,
    DHCP_RENEWING,
    DHCP_REBINDING,
    DHCP_DAD, /* RFC 4331: probing the address received in a DHCPACK */
};

#define DHCP_IS_RUNNING(s) \
    ((s->dhcp_state != DHCP_OFF) && (s->dhcp_state != DHCP_BOUND))

struct PACKED dhcp_msg {
    uint8_t op, htype, hlen, hops;
    uint32_t xid;
    uint16_t secs, flags;
    uint32_t ciaddr, yiaddr, siaddr, giaddr;
    uint8_t chaddr[16], sname[64], file[128];
    uint32_t magic;
    uint8_t options[312];
};

#define DHCP_HEADER_LEN 240

struct PACKED dhcp_option {
    uint8_t code, len, data[0];
};

/* Sockets */

/* TCP socket */
enum tcp_state {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_SENT,
    TCP_SYN_RCVD,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSING,
    TCP_TIME_WAIT,
    TCP_CLOSE_WAIT,
    TCP_LAST_ACK
};

struct tcpsocket {
    enum tcp_state state;
    uint32_t last_ts, rtt, rto, cwnd, cwnd_count, ssthresh, tmr_rto, rto_backoff,
             tmr_persist, seq, ack, last, bytes_in_flight, snd_una,
             recovery_point;
    uint32_t srtt, rttvar;
    /* Time (ms, truncated) the last data segment was sent, for the RFC 5681
     * 4.1 restart window after an idle period. */
    uint32_t last_data_tx;
    uint32_t last_data_rx;
    uint32_t fin_wait_2_entry;
    uint32_t last_early_rexmit_ack;
    /* Right edge of the receive window last advertised (SWS avoidance). */
    uint32_t rcv_edge;
    uint8_t rcv_edge_valid;
    uint8_t rto_initialized;
    uint8_t dup_acks;
    uint8_t fast_recovery;
    uint8_t early_rexmit_done;
    uint8_t persist_backoff;
    uint8_t persist_active;
    uint8_t persist_probe_sent;
    uint8_t persist_retries;
    uint8_t ctrl_rto_retries;
    uint8_t ctrl_rto_active;
    /* Set when a FIN segment is handed to the driver. */
    uint8_t fin_sent;
    uint8_t fin_wait_2_timeout_active;
    uint8_t time_wait_timeout_active;
    uint8_t preaccept_timeout_active;
    uint8_t is_listener;
    uint8_t ack_retry_pending;
    /* Ack advances the last queued pure ACK covers. */
    uint8_t pending_ack_advances;
    /* Cloned by accept() but not handed out until its handshake completes. */
    uint8_t parked;
    uint8_t parent;
    uint16_t parent_gen;
    ip4 local_ip, remote_ip;
    uint32_t peer_rwnd;
    uint16_t peer_mss;
    /* Raw receive window advertised by the previously processed ACK; dup
     * ACK detection compares against it (RFC 5681 condition e). */
    uint16_t last_peer_win;
    uint8_t snd_wscale, rcv_wscale, ws_enabled, ws_offer;
    uint8_t ts_enabled, ts_offer;
    /* Set once the first peer timestamp has seeded TS.Recent; until then
     * last_ts is an uninitialized sentinel, not a timestamp. */
    uint8_t ts_recent_valid;
    uint8_t sack_offer, sack_permitted;
    uint8_t rx_sack_count, peer_sack_count;
    struct tcp_sack_block rx_sack[TCP_SACK_MAX_BLOCKS];
    struct tcp_sack_block peer_sack[TCP_SACK_MAX_BLOCKS];
    struct tcp_ooo_seg ooo[TCP_OOO_MAX_SEGS];
    struct fifo txbuf;
    struct queue rxbuf;
};

/* UDP socket */
struct udpsocket {
    struct fifo rxbuf, txbuf;
    /* POSIX UDP sockets are unconnected by default: sendto(addr) sets
     * only the destination of that datagram, not a persistent RX
     * filter. Only an explicit wolfIP_sock_connect() narrows incoming
     * delivery to a specific peer. udp_try_recv consults this flag
     * before honouring dst_port/remote_ip as match constraints. */
    uint8_t connected;
#ifdef IP_MULTICAST
    struct udp_mcast_join mcast[WOLFIP_UDP_MCAST_MEMBERSHIPS];
    uint8_t mcast_ttl;
    uint8_t mcast_loop;
    uint8_t mcast_if_set;
    uint8_t mcast_if_idx;
#endif
};

/* Generation of a socket slot, carried in bits 16-30 of its descriptors. */
struct sock_gen {
    uint16_t gen;
    uint8_t open;
};
#define SOCKET_GEN_SHIFT 16
#define SOCKET_GEN_MASK 0x7FFFU
#define SOCKET_GEN(fd) \
    ((uint16_t)(((unsigned int)(fd) >> SOCKET_GEN_SHIFT) & SOCKET_GEN_MASK))

struct tsocket {
    union tsocket_sock {
        struct tcpsocket tcp;
        struct udpsocket udp;
    } sock;
    uint16_t proto, events;
    ip4 local_ip, remote_ip;
    ip4 bound_local_ip;
    uint8_t bound; /* bound_local_ip is a bind claim, not just 0 */
    uint16_t src_port, dst_port;
    struct wolfIP *S;
#ifdef ETHERNET
    uint8_t nexthop_mac[6];
#endif
    uint8_t if_idx;
#if WOLFIP_IPV6
    /* IPv6 is additive rather than a replacement, because a dual-stack
     * socket needs both at once. `domain` is what the application asked for
     * and decides how addresses are rendered back to it; `peer_is_v6`
     * decides how packets are framed, and the two are not the same thing.
     * A v4-mapped destination on an AF_INET6 socket travels as IPv4 with a
     * 20-byte header (RFC 3493 section 3.7), so it keeps using local_ip and
     * remote_ip above and only its API representation differs. The v6
     * fields below are meaningful only when peer_is_v6 is set. */
    ip6 local_ip6, remote_ip6;
    ip6 bound_local_ip6;
    uint8_t domain;     /* AF_INET or AF_INET6 */
    uint8_t peer_is_v6; /* frame as IPv6 rather than IPv4 */
    uint8_t v6only;     /* IPV6_V6ONLY: refuse v4-mapped addresses */
    /* This socket's local binding lives in the IPv6 address space and not
     * the IPv4 one, so it neither reserves an IPv4 port nor collides with a
     * socket that does. Set by bind() and never inferred: peer_is_v6 is not
     * a substitute, because a dual-stack socket that reserved an IPv4 port
     * sets it later on its first IPv6 send. */
    uint8_t bound_v6;
    /* The zone the application named for a scoped destination, as the
     * interface index plus one; zero means it named none. A link-local
     * address identifies a peer only together with its link (RFC 4007
     * section 6), so without this a connect() or sendto() to fe80::1%eth1
     * would go out over whichever interface routing happened to pick. */
    uint8_t zone6_if;
#endif
    uint8_t tos; /* outgoing IPv4 TOS/DS field (setsockopt WOLFIP_IP_TOS) */
    uint8_t recv_ttl;
    uint8_t last_pkt_ttl;
    uint8_t close_notify_pending; /* slot reserved for a final CB_EVENT_CLOSED */
    uint8_t rxmem[RXBUF_SIZE];
    uint8_t txmem[TXBUF_SIZE];
    tsocket_cb callback;
    void *callback_arg;
};
static void close_socket(struct tsocket *ts);

#if WOLFIP_RAWSOCKETS
/* Ingress interface filter for raw sockets: WOLFIP_RAWSOCK_ANY_IF receives
 * on every interface, a concrete value restricts reception to that one.
 * Kept separate from if_idx, which is the egress route written by the
 * transmit paths (connect/sendto/flush). */
#define WOLFIP_RAWSOCK_ANY_IF 0xFF
struct rawsocket {
    struct fifo rxbuf;
    struct fifo txbuf;
    ip4 local_ip, remote_ip;
    ip4 bound_local_ip;
    struct wolfIP *S;
#ifdef ETHERNET
    uint8_t nexthop_mac[6];
#endif
    uint16_t protocol;
    uint8_t if_idx;
    uint8_t recv_if_idx;
    uint8_t dontroute;
    uint8_t ipheader_include;
    uint8_t recv_ttl;
    uint8_t last_pkt_ttl;
    uint8_t rxmem[RXBUF_SIZE];
    uint8_t txmem[TXBUF_SIZE];
    uint8_t used;
    uint16_t events;
    tsocket_cb callback;
    void *callback_arg;
};

#if WOLFIP_PACKET_SOCKETS
struct sock_ll {
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
};

struct packetsocket {
    struct fifo rxbuf;
    struct fifo txbuf;
    uint8_t rxmem[RXBUF_SIZE];
    uint8_t txmem[TXBUF_SIZE];
    struct sock_ll macs;
    struct wolfIP_sockaddr_ll bind_addr;
    uint16_t protocol;
    uint8_t if_idx;
    uint8_t used;
    uint16_t events;
    struct wolfIP *S;
    tsocket_cb callback;
    void *callback_arg;
};
#endif
#endif

#ifdef IP_MULTICAST
static void udp_mcast_drop_all(struct tsocket *ts);
#endif
static inline uint32_t tcp_seq_inc(uint32_t seq, uint32_t n);
static inline int tcp_seq_leq(uint32_t a, uint32_t b);
static inline int tcp_seq_lt(uint32_t a, uint32_t b);
static int ip_output_add_header(struct tsocket *t, struct wolfIP_ip_packet *ip,
                                uint8_t proto, ip4 src_ip, ip4 dst_ip, uint16_t len);

/* The addresses a received segment arrived with, lifted out of the IP header
 * so that the transport code does not have to know which one it was.
 *
 * The TCP state machine is entirely address-agnostic apart from socket
 * matching, so rather than a second copy of it for IPv6 the addresses are
 * passed in and the eight places that care read them from here. `hdr_len`
 * is the IP header that preceded the segment, and `transport_len` the TCP
 * header plus payload, which IPv4 derives from ip.len and IPv6 states
 * outright as the payload length. */
struct ip_flow {
    uint8_t is_v6;
    uint8_t ttl;            /* hop limit, for IPv6 */
    /* The interface the segment arrived on. Part of the flow because for a
     * scoped IPv6 address it is part of the destination's identity: the
     * same link-local address may sit on several interfaces and they are
     * different endpoints (RFC 4007 section 6). */
    uint8_t if_idx;
    uint16_t hdr_len;
    uint32_t transport_len;
    ip4 src, dst;
#if WOLFIP_IPV6
    ip6 src6, dst6;
#endif
};
static void tcp_input_flow(struct wolfIP *S, unsigned int if_idx,
                           struct wolfIP_tcp_seg *tcp, uint32_t frame_len,
                           const struct ip_flow *flow);
#if WOLFIP_IPV6
static int tcp6_send_seg(struct wolfIP *s, struct tsocket *t,
                         const void *v4frame, uint32_t frame_len);
#endif
static void tcp_persist_cb(void *arg);
static void tcp_persist_start(struct tsocket *t, uint64_t now);
static void tcp_persist_stop(struct tsocket *t);
static void tcp_rto_update_from_sample(struct tsocket *t, uint32_t sample_ms);
static void tcp_rto_cb(void *arg);
static void tcp_resync_inflight(struct wolfIP *s, struct tsocket *ts, uint64_t now);
static int tcp_ctrl_rto_start(struct tsocket *t, uint64_t now);
static void tcp_ctrl_rto_stop(struct tsocket *t);
static void tcp_ctrl_rto_give_up(struct tsocket *t);
static int tcp_fin_wait_2_timeout_start(struct tsocket *t, uint64_t now);
static void tcp_fin_wait_2_timeout_stop(struct tsocket *t);
static int tcp_preaccept_timeout_start(struct tsocket *t, uint64_t now);
static void tcp_preaccept_timeout_stop(struct tsocket *t);
static void tcp_listener_revert_to_listen(struct tsocket *t);
static void tcp_reclaim_if_full(struct wolfIP *s);
static void tcp_abort(struct tsocket *ts);
static int tcp_ctrl_state_needs_rto(const struct tsocket *t);
static int tcp_has_pending_unsent_payload(struct tsocket *t);
static uint32_t tcp_snd_nxt(struct tsocket *t);
static uint32_t tcp_first_unsent_seq(struct tsocket *ts);
static struct pkt_desc *tcp_find_pending_ack(struct tsocket *ts,
        struct pkt_desc *start);
static inline struct wolfIP_ll_dev *wolfIP_ll_at(struct wolfIP *s, unsigned int if_idx);
static int wolfIP_mask_prefix_len(uint32_t mask, uint8_t *prefix_len);
#if WOLFIP_ENABLE_FORWARDING
static int wolfIP_route_match_prefix(ip4 addr, ip4 prefix, uint8_t prefix_len);
static uint32_t wolfIP_prefix_mask(uint8_t prefix_len);
#endif
static int wolfIP_route_lookup_internal(struct wolfIP *s, ip4 dest,
                                        unsigned int *if_idx, ip4 *nexthop);
static inline unsigned int wolfIP_socket_if_idx(const struct tsocket *t);
#ifdef WOLFIP_ESP
static int esp_send(struct wolfIP *s, struct wolfIP_ll_dev *ll_dev,
                    const struct wolfIP_ip_packet *ip, uint16_t len);
static uint32_t esp_ip_mtu(ip4 src, ip4 dst, uint32_t ip_mtu);
#endif

#ifdef ETHERNET
struct PACKED arp_packet {
    struct wolfIP_eth_frame eth;
    uint16_t htype, ptype;
    uint8_t hlen, plen;
    uint16_t opcode;
    uint8_t sma[6];
    uint32_t sip;
    uint8_t tma[6];
    uint32_t tip;
};
struct arp_neighbor {
    ip4 ip;
    uint8_t mac[6];
    uint8_t if_idx;
    uint64_t ts;
};

/* Minimum spacing between ARP requests on one interface, whatever the target. */
#ifndef ARP_REQUEST_MIN_GAP_MS
#define ARP_REQUEST_MIN_GAP_MS 100U
#endif

#ifndef ARP_PENDING_TTL_MS
#define ARP_PENDING_TTL_MS 5000U
#endif

#ifndef ARP_AGING_TIMEOUT_MS
/* Typical values: 60s–300s. For low‑power/quiet networks, 120s is a common compromise. */
#define ARP_AGING_TIMEOUT_MS 120000U
#endif

/* Lightweight tracking for pending ARP requests (separate from queued packet data). */
struct arp_pending_req {
    ip4 ip;
    uint8_t if_idx;
    uint64_t ts;
};

#ifndef WOLFIP_ARP_PENDING_MAX
#define WOLFIP_ARP_PENDING_MAX 4
#endif

struct arp_pending_entry {
    ip4 dest;
    uint32_t len;
    uint8_t if_idx;
    uint8_t frame[LINK_MTU];
};

static int arp_lookup(struct wolfIP *s, unsigned int if_idx, ip4 ip, uint8_t *mac);
static void arp_request(struct wolfIP *s, unsigned int if_idx, ip4 tip);
static void arp_store_neighbor(struct wolfIP *s, unsigned int if_idx, ip4 ip,
                               const uint8_t *mac);
static int arp_neighbor_index(struct wolfIP *s, unsigned int if_idx, ip4 ip);
#if WOLFIP_ENABLE_FORWARDING
static void wolfIP_forward_packet(struct wolfIP *s, unsigned int out_if,
                                  struct wolfIP_ip_packet *ip, uint32_t len,
                                  const uint8_t *mac, int broadcast);
#endif

#endif

#if WOLFIP_IPV6
/* Neighbor Discovery data structures (RFC 4861 section 5.1). Defined here,
 * beside struct arp_neighbor, because struct wolfIP embeds them; the
 * implementation lives in src/wolfip6.c.
 *
 * Deliberately shaped like the ARP structures above: same fields where the
 * two protocols agree, plus the reachability state machine and the router
 * flag that ARP has no equivalent for. */
enum nd6_state {
    ND6_INCOMPLETE = 1, /* address resolution in flight, no MAC yet */
    ND6_REACHABLE,      /* confirmed reachable recently */
    ND6_STALE,          /* MAC known, reachability unconfirmed */
    ND6_DELAY,          /* waiting before probing */
    ND6_PROBE           /* unicast probes in flight */
};

struct nd6_neighbor {
    ip6 addr;
    uint8_t mac[6];
    uint8_t if_idx;
    uint8_t state;      /* enum nd6_state; 0 means the slot is free */
    uint8_t is_router;
    uint8_t probes;     /* solicitations sent in the current state */
    uint64_t ts;        /* last state change */
};

/* On-link prefix, from a Prefix Information option (RFC 4861 section 4.6.2). */
struct nd6_prefix {
    ip6 prefix;
    uint8_t prefix_len;
    uint8_t if_idx;
    uint8_t used;
    uint8_t onlink;     /* L flag */
    uint8_t autonomous; /* A flag: may be used to form an address */
    uint32_t valid_lifetime;
    uint32_t preferred_lifetime;
    uint64_t ts;
};

/* Default router (RFC 4861 section 6.3.4). */
struct nd6_router {
    ip6 addr;
    uint8_t if_idx;
    uint8_t used;
    uint16_t lifetime;  /* seconds; zero means "not a default router" */
    uint64_t ts;
};
#endif /* WOLFIP_IPV6 */

struct wolfIP;

struct wolfIP_timer {
    uint32_t id;
    uint8_t deferred;
    uint64_t expires;
    void *arg;
    void (*cb)(void *arg);
};

struct wolfIP_route_entry {
    ip4 prefix;
    ip4 gateway;
    uint32_t order;
    uint8_t prefix_len;
    uint8_t if_idx;
    uint8_t used;
};

/* Timer binary heap */
struct timers_binheap {
    struct wolfIP_timer timers[MAX_TIMERS];
    uint32_t size;
    uint8_t defer;
};

#if WOLFIP_ENABLE_MACSEC
struct wolfIP_macsec_port {
    struct wolfIP_macsec_stats stats;
    struct macsec_tx_sc *tx;
    struct macsec_rx_sc *rx;
    unsigned int rx_count;
    uint32_t flags;
};
#endif

/* The main wolfip stack context structure. */
struct wolfIP {
    struct wolfIP_ll_dev ll_dev[WOLFIP_MAX_INTERFACES];
    struct ipconf ipconf[WOLFIP_MAX_INTERFACES];
    unsigned int if_count;
    enum   dhcp_state dhcp_state; /* State machine for DHCP */
    uint32_t dhcp_xid;  /* DHCP transaction ID while DORA */
    int dhcp_udp_sd; /* DHCP socket descriptor. DHCP uses an UDP socket */
    uint32_t dhcp_timer; /* Timer for DHCP */
    uint32_t dhcp_timeout_count; /* DHCP timeout counter */
    uint8_t dhcp_dad_probes; /* DAD probes sent (0 = DAD inactive) */
    uint8_t dhcp_dad_if; /* Interface DAD probes on (valid in DHCP_DAD) */
    ip4 dhcp_server_ip; /* DHCP server IP */
    ip4 dhcp_ip; /* IP address assigned by DHCP */
    uint32_t dhcp_offered_mask; /* netmask from the accepted OFFER */
    uint64_t dhcp_renew_at; /* Renewal time (T1) */
    uint64_t dhcp_rebind_at; /* Rebind time (T2) */
    uint64_t dhcp_lease_expires; /* Lease expiration time */
    uint64_t dhcp_start_tick; /* Start time of current DHCP acquisition/renewal */
    ip4 dns_server;
    uint8_t dns_server_pinned; /* dns_server is configured out-of-band, not leased */
    uint16_t dns_id;
    int dns_udp_sd;
    uint32_t dns_timer;
    uint8_t dns_retry_count;
    uint8_t dns_query_type;
    uint16_t dns_query_len;
    uint8_t dns_query_buf[512];
    void (*dns_lookup_cb)(ip4 ip);
    void (*dns_ptr_cb)(const char *name);
    char dns_ptr_name[256];
    struct timers_binheap timers;
    struct tsocket tcpsockets[MAX_TCPSOCKETS];
    /* Zero-length (GNU extension) when MAX_UDPSOCKETS is 0. */
    struct tsocket udpsockets[MAX_UDPSOCKETS];
    struct tsocket icmpsockets[MAX_ICMPSOCKETS];
#if WOLFIP_RAWSOCKETS
    struct rawsocket rawsockets[WOLFIP_MAX_RAWSOCKETS];
#if WOLFIP_PACKET_SOCKETS
    struct packetsocket packetsockets[WOLFIP_MAX_PACKETSOCKETS];
#endif
#endif
    struct sock_gen tcp_gen[MAX_TCPSOCKETS];
    struct sock_gen udp_gen[MAX_UDPSOCKETS];
    struct sock_gen icmp_gen[MAX_ICMPSOCKETS];
#if WOLFIP_RAWSOCKETS
    struct sock_gen raw_gen[WOLFIP_MAX_RAWSOCKETS];
#if WOLFIP_PACKET_SOCKETS
    struct sock_gen packet_gen[WOLFIP_MAX_PACKETSOCKETS];
#endif
#endif
#ifdef IP_MULTICAST
    struct wolfIP_mcast_membership mcast[WOLFIP_MCAST_MEMBERSHIPS];
#endif
    uint16_t ipcounter;
    uint64_t last_tick;
    uint64_t poll_next_at;
    wolfIP_wake_cb wake_cb;
    void *wake_arg;
    uint8_t in_poll;
    /* Set by the first wolfIP_poll(). Tick comparisons wrap in 32 bits
     * (tick_expired()), so a deadline computed before the application has
     * handed the stack a single tick is expressed in a domain the tick
     * source may never visit: an app whose clock starts at the epoch in
     * milliseconds leaves last_tick + delay looking weeks into the future.
     * Timers are therefore armed only once the tick domain is known. */
    uint8_t tick_valid;
#if WOLFIP_IPV6
    /* RFC 4443 section 2.4(f): rate limit for the ICMPv6 errors this stack
     * originates (see icmp6_error_rate_ok in wolfip6.c). Token bucket:
     * icmp6_err_tokens refills one every ICMP6_ERR_REFILL_MS up to
     * ICMP6_ERR_BUCKET_MAX. */
    uint32_t icmp6_err_tokens;
    uint64_t icmp6_err_refill;
#endif
#if WOLFIP_ENABLE_FORWARDING
    uint32_t route_generation;
    struct wolfIP_route_entry routes[WOLFIP_MAX_ROUTES];
#endif
#if WOLFIP_IF_MULTICONF
    /* Additional interface addresses: IPv4 aliases and every IPv6 address.
     * The primary IPv4 address of each interface stays in ipconf[] and is
     * never duplicated here, so the two cannot drift apart. A flat pool
     * shared by all interfaces, so its size grows independently of
     * WOLFIP_MAX_INTERFACES. Compiled out entirely when the feature is off,
     * which is why struct wolfIP does not grow in the default build. */
    struct wolfIP_ifaddr_slot {
        uint8_t used;
        /* Duplicate address detection state, only meaningful while
         * info.state is WOLFIP_IFADDR_TENTATIVE (RFC 4862 section 5.4). */
        uint8_t dad_probes;   /* solicitations still to send */
        uint64_t dad_due;     /* when the next probe or the decision is due */
        /* When info.valid_lifetime/preferred_lifetime were last set, for a
         * SLAAC address. Both lifetimes count from here (RFC 4862 section
         * 5.5.3); a lifetime of zero means unlimited and is never aged, so
         * a manually added address is unaffected. */
        uint64_t lifetime_ts;
        struct wolfIP_ifaddr_info info;
    } ifaddr[WOLFIP_IFADDR_MAX];
#endif
#if WOLFIP_IPV6
    /* Neighbor Discovery state (RFC 4861 section 5.1): the neighbour cache,
     * the on-link prefix list and the default router list. The IPv6
     * counterpart of struct wolfIP_arp below, and deliberately shaped like
     * it. */
    struct wolfIP_nd6 {
        struct nd6_neighbor neighbors[WOLFIP_ND6_CACHE_SIZE];
        struct nd6_prefix prefixes[WOLFIP_ND6_PREFIX_MAX];
        struct nd6_router routers[WOLFIP_ND6_ROUTER_MAX];
        uint64_t rs_due[WOLFIP_MAX_INTERFACES];   /* next router solicitation */
        uint8_t rs_left[WOLFIP_MAX_INTERFACES];   /* solicitations remaining */
        uint8_t started[WOLFIP_MAX_INTERFACES];   /* wolfIP_ipv6_start() called */
        /* Interface identifier, low 64 bits of every address formed on the
         * interface. Cached because the link-local address and any address
         * SLAAC forms from an advertised prefix must share it, and because
         * the default source is a random draw that must not differ between
         * the two. `iid_valid` doubles as "has one been chosen yet": zero
         * until the first address is formed. Populated from
         * wolfIP_ipv6_set_iid() when the application supplies one, from the
         * MAC on a link that has one, and from wolfIP_getrandom()
         * otherwise. */
        uint8_t iid[WOLFIP_MAX_INTERFACES][8];
        uint8_t iid_valid[WOLFIP_MAX_INTERFACES];
        uint32_t tick_timer;
    } nd6;
#endif
#ifdef ETHERNET
    struct wolfIP_arp {
        uint64_t last_arp[WOLFIP_MAX_INTERFACES];
        struct arp_neighbor neighbors[MAX_NEIGHBORS];
        struct arp_pending_req pending[WOLFIP_ARP_PENDING_MAX];
    } arp;
    struct arp_pending_entry arp_pending[WOLFIP_ARP_PENDING_MAX];
#endif
#if WOLFIP_ENABLE_LOOPBACK
#ifndef WOLFIP_LOOPBACK_QUEUE_DEPTH
#define WOLFIP_LOOPBACK_QUEUE_DEPTH 4
#endif
    uint8_t loopback_buf[WOLFIP_LOOPBACK_QUEUE_DEPTH][IP_MTU_MAX];
    uint32_t loopback_pending_len[WOLFIP_LOOPBACK_QUEUE_DEPTH];
    uint32_t loopback_head;
    uint32_t loopback_tail;
    uint32_t loopback_count;
#endif
    /* Optional EAPOL (ethertype 0x888E) hook. NULL by default. When set,
     * inbound 0x888E frames on interfaces whose ll->wifi_ops != NULL are
     * routed here before IP/ARP dispatch. The supplicant module
     * (src/supplicant/) registers itself here via
     * wolfIP_register_eapol_handler(). */
    int (*eapol_handler)(void *ctx, unsigned int if_idx,
                         const uint8_t *frame, uint32_t len);
    void *eapol_handler_ctx;
#if WOLFIP_ENABLE_MACSEC
    struct wolfIP_macsec_port macsec[WOLFIP_MAX_INTERFACES];
    uint8_t macsec_tx_buf[LINK_MTU];
#endif
};

static inline int tx_has_writable_space(const struct tsocket *t)
{
    uint32_t min_len;

    if (!t)
        return 0;
    if (t->proto == WI_IPPROTO_TCP) {
        min_len = (uint32_t)(sizeof(struct wolfIP_tcp_seg) + TCP_OPTIONS_LEN + 1U);
        return fifo_can_push_len((const struct fifo *)&t->sock.tcp.txbuf, min_len);
    }
    if (t->proto == WI_IPPROTO_UDP) {
        min_len = (uint32_t)(sizeof(struct wolfIP_udp_datagram) + 1U);
        return fifo_can_push_len((const struct fifo *)&t->sock.udp.txbuf, min_len);
    }
    if (t->proto == WI_IPPROTO_ICMP) {
        min_len = (uint32_t)sizeof(struct wolfIP_icmp_packet);
        return fifo_can_push_len((const struct fifo *)&t->sock.udp.txbuf, min_len);
    }
    return 0;
}

/* Physical link frame size after applying default/min/max clamping. */
static inline uint32_t wolfIP_ll_link_mtu(const struct wolfIP_ll_dev *ll)
{
    uint32_t mtu;

    if (!ll || ll->mtu == 0)
        mtu = LINK_MTU;
    else
        mtu = ll->mtu;
    if (mtu > LINK_MTU)
        mtu = LINK_MTU;
    if (mtu < LINK_MTU_MIN)
        mtu = LINK_MTU_MIN;
    return mtu;
}

/* Effective link-layer frame budget for a frame handed to the interface. */
static inline uint32_t wolfIP_ll_frame_mtu(const struct wolfIP_ll_dev *ll)
{
    uint32_t mtu;

#if WOLFIP_VLAN
    if (ll && ll->vlan_active && ll->vlan_parent) {
        uint32_t pmtu = wolfIP_ll_frame_mtu(ll->vlan_parent);
        pmtu = (pmtu > WOLFIP_VLAN_TAG_LEN)
               ? (pmtu - WOLFIP_VLAN_TAG_LEN)
               : 0U;
        /* A non-zero ll->mtu (wolfIP_mtu_set) further lowers the sub-interface
         * MTU; it can never exceed what the parent can carry. */
        if (ll->mtu != 0 && ll->mtu < pmtu)
            pmtu = ll->mtu;
        return pmtu;
    }
#endif
    mtu = wolfIP_ll_link_mtu(ll);
#if WOLFIP_ENABLE_MACSEC
    if (ll && ll->macsec) {
        if (mtu > ETH_HEADER_LEN + IP_MTU_MAX)
            mtu = ETH_HEADER_LEN + IP_MTU_MAX;
        mtu = (mtu > WOLFIP_MACSEC_OVERHEAD)
              ? (mtu - WOLFIP_MACSEC_OVERHEAD)
              : 0U;
    }
#endif
    return mtu;
}

/* Per-interface wrapper around the clamped link-layer frame MTU helper. */
static inline uint32_t wolfIP_frame_mtu(struct wolfIP *s, unsigned int if_idx)
{
    return wolfIP_ll_frame_mtu(wolfIP_ll_at(s, if_idx));
}

/* IP MTU (header + payload) derived from the frame budget after removing
 * link overhead. Callers subtract IP_HEADER_LEN themselves to size a
 * payload. */
static inline uint32_t wolfIP_ip_mtu(struct wolfIP *s, unsigned int if_idx)
{
    uint32_t mtu = wolfIP_frame_mtu(s, if_idx);

    if (mtu <= ETH_HEADER_LEN)
        return 0;
    mtu -= ETH_HEADER_LEN;
    /* Frame MTU may exceed the IPv4 maximum (e.g. 1536-byte link frames),
     * but the IP MTU remains capped at the standard 1500 bytes. */
    if (mtu > IP_MTU_MAX)
        mtu = IP_MTU_MAX;
    return mtu;
}

/* IP MTU from src to dst, less the overhead of a matching outbound ESP SA. */
static inline uint32_t wolfIP_ip_mtu_to(struct wolfIP *s, unsigned int if_idx,
                                        ip4 src, ip4 dst)
{
    uint32_t mtu = wolfIP_ip_mtu(s, if_idx);
#ifdef WOLFIP_ESP
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);

    /* esp_send() leaves frames on non-ethernet links unwrapped. */
    if (ll != NULL && !ll->non_ethernet)
        mtu = esp_ip_mtu(src, dst, mtu);
#else
    (void)src;
    (void)dst;
#endif
    return mtu;
}

static inline uint32_t wolfIP_socket_ip_mtu(const struct tsocket *t)
{
    if (!t || !t->S)
        return 0;
#if WOLFIP_IPV6
    if (t->peer_is_v6)
        return wolfIP_ip_mtu(t->S, wolfIP_socket_if_idx(t));
#endif
    return wolfIP_ip_mtu_to(t->S, wolfIP_socket_if_idx(t), t->local_ip,
                            t->remote_ip);
}

/* The IP header this socket's segments carry: 20 bytes for IPv4, 40 for
 * IPv6 (RFC 8200 s3). Everything that sizes a segment goes through here, so
 * the twenty-byte difference is accounted for once. */
static inline uint32_t wolfIP_socket_ip_hdr_len(const struct tsocket *t)
{
#if WOLFIP_IPV6
    if (t && t->peer_is_v6)
        return IP6_HEADER_LEN_PUB;
#else
    (void)t;
#endif
    return IP_HEADER_LEN;
}

static inline uint32_t wolfIP_socket_tcp_mss(const struct tsocket *t)
{
    uint32_t ip_mtu = wolfIP_socket_ip_mtu(t);
    uint32_t hdr = wolfIP_socket_ip_hdr_len(t);

    if (ip_mtu <= (hdr + TCP_HEADER_LEN))
        return 0;
    return ip_mtu - (hdr + TCP_HEADER_LEN);
}

static inline uint32_t tcp_cc_mss(const struct tsocket *t)
{
    uint32_t mss = t ? wolfIP_socket_tcp_mss(t) : TCP_MSS_MAX;

    if (mss == 0)
        mss = TCP_MSS_MAX;
    return mss;
}

static inline uint32_t tcp_tx_payload_cap(const struct tsocket *t)
{
    uint32_t cap = wolfIP_socket_tcp_mss(t);

    if (cap > TCP_OPTIONS_LEN)
        cap -= TCP_OPTIONS_LEN;
    else
        cap = 0;

    if (t && t->proto == WI_IPPROTO_TCP) {
        uint32_t peer_mss = (uint32_t)t->sock.tcp.peer_mss;
        /* RFC 6691: the peer MSS excludes TCP options; the sender must
         * reduce the data length by the options it includes. */
        if (t->sock.tcp.ts_enabled && peer_mss > 0) {
            if (peer_mss > TCP_OPTIONS_LEN)
                peer_mss -= TCP_OPTIONS_LEN;
            else
                peer_mss = 1;
        }
        if (peer_mss > 0 && peer_mss < cap)
            cap = peer_mss;
    }
    return cap;
}

#if WOLFIP_ENABLE_LOOPBACK

static void wolfIP_notify_loopback_space_available(struct wolfIP *s)
{
    int i;

    if (!s)
        return;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];
        if (t->proto != WI_IPPROTO_TCP)
            continue;
        if (wolfIP_socket_if_idx(t) != WOLFIP_LOOPBACK_IF_IDX)
            continue;
        if (tx_has_writable_space(t))
            t->events |= CB_EVENT_WRITABLE;
    }
    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        struct tsocket *t = &s->udpsockets[i];
        if (t->proto != WI_IPPROTO_UDP)
            continue;
        if (wolfIP_socket_if_idx(t) != WOLFIP_LOOPBACK_IF_IDX)
            continue;
        if (tx_has_writable_space(t))
            t->events |= CB_EVENT_WRITABLE;
    }
    for (i = 0; i < MAX_ICMPSOCKETS; i++) {
        struct tsocket *t = &s->icmpsockets[i];
        if (t->proto != WI_IPPROTO_ICMP)
            continue;
        if (wolfIP_socket_if_idx(t) != WOLFIP_LOOPBACK_IF_IDX)
            continue;
        if (tx_has_writable_space(t))
            t->events |= CB_EVENT_WRITABLE;
    }
}

static int wolfIP_loopback_send(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    struct wolfIP *s;
    uint32_t slot;
    if (!ll || !buf)
        return -1;
    s = WOLFIP_CONTAINER_OF(ll, struct wolfIP, ll_dev);
    if (!s)
        return -1;
    if (len == 0 || len > IP_MTU_MAX)
        return 0;
    if (s->loopback_count >= WOLFIP_LOOPBACK_QUEUE_DEPTH)
        return -WOLFIP_EAGAIN; /* queue full, retry later */
    /* buf is the IP payload (ETH header already stripped by
     * wolfIP_ll_send_frame for non-ethernet devices).
     * Store as-is; wolfIP_poll will re-add the ETH prefix. */
    slot = s->loopback_tail;
    memcpy(s->loopback_buf[slot], buf, len);
    s->loopback_pending_len[slot] = len;
    s->loopback_tail = (slot + 1U) % WOLFIP_LOOPBACK_QUEUE_DEPTH;
    s->loopback_count++;
    wolfIP_wake(s);
    return (int)len;
}

static int wolfIP_loopback_poll(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    struct wolfIP *s;
    uint32_t slot;
    uint32_t pending;
    int queue_was_full;
    if (!ll || !buf)
        return 0;
    s = WOLFIP_CONTAINER_OF(ll, struct wolfIP, ll_dev);
    if (!s)
        return 0;
    if (s->loopback_count == 0)
        return 0;
    slot = s->loopback_head;
    pending = s->loopback_pending_len[slot];
    if (pending > len)
        return 0;
    queue_was_full = (s->loopback_count >= WOLFIP_LOOPBACK_QUEUE_DEPTH) ? 1 : 0;
    memcpy(buf, s->loopback_buf[slot], pending);
    s->loopback_pending_len[slot] = 0;
    s->loopback_head = (slot + 1U) % WOLFIP_LOOPBACK_QUEUE_DEPTH;
    s->loopback_count--;
    if (queue_was_full)
        wolfIP_notify_loopback_space_available(s);
    return (int)pending;
}
#endif

/* ***************************** */
/* Implementation */

static inline struct wolfIP_ll_dev *wolfIP_ll_at(struct wolfIP *s, unsigned int if_idx)
{
    if (!s || if_idx >= s->if_count)
        return NULL;
    return &s->ll_dev[if_idx];
}

static inline int wolfIP_ll_is_non_ethernet(struct wolfIP *s, unsigned int if_idx)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    return (ll && ll->non_ethernet) ? 1 : 0;
}

static void wolfIP_wake(struct wolfIP *s)
{
    if (s && s->wake_cb && !s->in_poll)
        s->wake_cb(s->wake_arg);
}

/* Lowers the deadline the current wolfIP_poll() returns, comparing in the
 * 32-bit domain tick_expired() uses, since rebased timers are 32-bit values. */
static void wolfIP_poll_by(struct wolfIP *s, uint64_t when)
{
    if ((int32_t)((uint32_t)when - (uint32_t)s->poll_next_at) < 0)
        s->poll_next_at = when;
}

#if WOLFIP_ENABLE_MACSEC
static int macsec_port_send(struct wolfIP *s, struct wolfIP_ll_dev *ll,
                            uint8_t *buf, uint32_t len)
{
    struct wolfIP_macsec_port *mp = ll->macsec;
    size_t out_len = 0;
    int ret;

    if (len < ETH_HEADER_LEN)
        return -WOLFIP_EINVAL;
    if (((struct wolfIP_eth_frame *)buf)->type == ee16(ETH_TYPE_EAPOL)) {
        ret = ll->send(ll, buf, len);
        if (ret >= 0)
            mp->stats.out_pkts_untagged++;
        return ret;
    }
    if (len > wolfIP_ll_frame_mtu(ll)
        || macsec_tx(mp->tx, buf, buf + MACSEC_MAC_LEN,
                     buf + MACSEC_ETH_ADDR_PAIR_LEN,
                     len - MACSEC_ETH_ADDR_PAIR_LEN, s->macsec_tx_buf,
                     sizeof(s->macsec_tx_buf), &out_len) != 0) {
        mp->stats.out_pkts_dropped++;
        return 0;
    }
    ret = ll->send(ll, s->macsec_tx_buf, (uint32_t)out_len);
    if (ret >= 0)
        mp->stats.out_pkts_protected++;
    return ret;
}
#endif

static inline int wolfIP_ll_phys_send(struct wolfIP *s,
                                      struct wolfIP_ll_dev *ll, void *buf,
                                      uint32_t len)
{
#if WOLFIP_ENABLE_MACSEC
    if (ll->macsec)
        return macsec_port_send(s, ll, (uint8_t *)buf, len);
#else
    (void)s;
#endif
    return ll->send(ll, buf, len);
}

static inline int wolfIP_ll_xmit(struct wolfIP *s, unsigned int if_idx,
                                 void *buf, uint32_t len)
{
    struct wolfIP_ll_dev *ll;
    uint32_t frame_mtu;
#if WOLFIP_ENABLE_MACSEC
    struct wolfIP_macsec_port *mp;
#endif

    if (!s)
        return -WOLFIP_EINVAL;
    ll = wolfIP_ll_at(s, if_idx);
    if (!ll)
        return -WOLFIP_EINVAL;
#if WOLFIP_VLAN
    /* A live VLAN sub-iface delegates transmission to its parent (its own
     * send callback is intentionally NULL), so validate the sub-iface state
     * instead of the (always-NULL) send pointer. For a physical interface
     * we still require a non-NULL send callback. Reject inconsistent state
     * (vlan_active=1 with no parent) before it reaches the send path below
     * where it would otherwise dereference a NULL function pointer. */
    if (ll->vlan_active) {
        if (!ll->vlan_parent)
            return -WOLFIP_EINVAL;
    } else if (!ll->send) {
        return -WOLFIP_EINVAL;
    }
#else
    if (!ll->send)
        return -WOLFIP_EINVAL;
#endif
    frame_mtu = wolfIP_ll_frame_mtu(ll);
    /* Report a drop as sent so a frame queued before the MTU shrank leaves. */
    if (len > frame_mtu) {
#if WOLFIP_ENABLE_MACSEC
        mp = ll->macsec;
#if WOLFIP_VLAN
        if (ll->vlan_active)
            mp = ll->vlan_parent->macsec;
#endif
        if (mp)
            mp->stats.out_pkts_dropped++;
#endif
        return 0;
    }
    if (ll->non_ethernet) {
        if (len <= ETH_HEADER_LEN)
            return -WOLFIP_EINVAL;
        return ll->send(ll, (uint8_t *)buf + ETH_HEADER_LEN, len - ETH_HEADER_LEN);
    }
#if WOLFIP_VLAN
    if (ll->vlan_active && ll->vlan_parent) {
        struct wolfIP_ll_dev *parent = ll->vlan_parent;
        uint32_t parent_mtu;
        uint16_t tpid, tci;
        uint8_t staging[LINK_MTU + WOLFIP_VLAN_TAG_LEN];
        if (len < (uint32_t)ETH_HEADER_LEN)
            return -WOLFIP_EINVAL;
        if (!parent->send)
            return -WOLFIP_EINVAL;
        parent_mtu = wolfIP_ll_frame_mtu(parent);
        if (len + WOLFIP_VLAN_TAG_LEN > parent_mtu)
            return -WOLFIP_EINVAL;
        memcpy(staging, buf, 12);                       /* dst+src MAC */
        tpid = ee16(ETH_TYPE_VLAN_8021Q);
        memcpy(staging + 12, &tpid, 2);
        tci = ee16((uint16_t)(((uint16_t)(ll->vlan_pcp & 0x7) << 13)
                              | ((uint16_t)(ll->vlan_dei & 0x1) << 12)
                              | (ll->vlan_vid & 0x0FFF)));
        memcpy(staging + 14, &tci, 2);
        memcpy(staging + 16, (uint8_t *)buf + 12, len - 12);
        return wolfIP_ll_phys_send(s, parent, staging,
                                   len + WOLFIP_VLAN_TAG_LEN);
    }
#endif
    return wolfIP_ll_phys_send(s, ll, buf, len);
}

static inline int wolfIP_ll_send_frame(struct wolfIP *s, unsigned int if_idx,
                                       void *buf, uint32_t len)
{
    int ret = wolfIP_ll_xmit(s, if_idx, buf, len);

    /* A driver that is out of TX buffers wants the frame retried soon. */
    if (ret == -WOLFIP_EAGAIN)
        wolfIP_poll_by(s, s->last_tick);
    return ret;
}

static inline struct ipconf *wolfIP_ipconf_at(struct wolfIP *s, unsigned int if_idx)
{
    if (!s || if_idx >= s->if_count)
        return NULL;
    return &s->ipconf[if_idx];
}

static inline struct ipconf *wolfIP_primary_ipconf(struct wolfIP *s)
{
    return wolfIP_ipconf_at(s, WOLFIP_PRIMARY_IF_IDX);
}

static int wolfIP_mask_prefix_len(uint32_t mask, uint8_t *prefix_len)
{
    uint8_t len = 0U;
    uint32_t seen_zero = 0U;
    unsigned int bit;

    if (!prefix_len)
        return -WOLFIP_EINVAL;

    for (bit = 0U; bit < 32U; bit++) {
        uint32_t test = 0x80000000U >> bit;

        if ((mask & test) != 0U) {
            if (seen_zero != 0U)
                return -WOLFIP_EINVAL;
            len++;
        } else {
            seen_zero = 1U;
        }
    }

    *prefix_len = len;
    return 0;
}

#if WOLFIP_ENABLE_FORWARDING
static uint32_t wolfIP_prefix_mask(uint8_t prefix_len)
{
    if (prefix_len == 0U)
        return 0U;
    if (prefix_len >= 32U)
        return 0xFFFFFFFFU;
    return 0xFFFFFFFFU << (32U - prefix_len);
}

static int wolfIP_route_match_prefix(ip4 addr, ip4 prefix, uint8_t prefix_len)
{
    uint32_t mask = wolfIP_prefix_mask(prefix_len);

    if (prefix_len == 0U)
        return 1;

    return ((addr & mask) == (prefix & mask)) ? 1 : 0;
}
#endif /* WOLFIP_ENABLE_FORWARDING */

static inline uint16_t ipcounter_next(struct wolfIP *s)
{
    uint16_t id = s->ipcounter;
    s->ipcounter = (uint16_t)(id + 1);
    return ee16(id);
}

static inline int ip_is_local_conf(const struct ipconf *conf, ip4 addr)
{
    if (!conf)
        return 0;
    if (conf->mask == 0)
        return conf->ip == addr;
    return ((addr & conf->mask) == (conf->ip & conf->mask));
}

static inline int wolfIP_ip_is_multicast(ip4 addr)
{
    return ((addr & 0xF0000000U) == 0xE0000000U);
}

static uint32_t get_be32(const uint8_t *p)
{
    uint32_t be;

    memcpy(&be, p, sizeof(be));
    return ee32(be);
}

/* A 32-bit word in host byte order from any alignment. Byte loads, not
 * memcpy: Thumb-1 GCC emits a library call for every 4-byte memcpy. A
 * macro, because at -Os GCC does not inline a helper used this often. */
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define CSUM_LOAD32(p) (((uint32_t)(p)[0] << 24) | \
                        ((uint32_t)(p)[1] << 16) | \
                        ((uint32_t)(p)[2] << 8) | (uint32_t)(p)[3])
#else
#define CSUM_LOAD32(p) ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) | \
                        ((uint32_t)(p)[2] << 16) | \
                        ((uint32_t)(p)[3] << 24))
#endif

/* Add len bytes at p to a running one's complement sum (RFC 1071). The data
 * is summed as 32-bit words in host byte order: the folded sum is the same
 * as one of 16-bit network order words, byte swapped (RFC 1071 2(B)), and
 * csum_fold() swaps it back. p need not be aligned. Only the last block
 * added to a sum may have an odd length; its last byte is padded with zero. */
static uint64_t csum_add(uint64_t sum, const uint8_t *p, uint32_t len)
{
    uint32_t w0, w1, w2, w3;
    uint16_t h;
    uint8_t tail[2];

    while (len >= 16U) {
        w0 = CSUM_LOAD32(p);
        w1 = CSUM_LOAD32(p + 4);
        w2 = CSUM_LOAD32(p + 8);
        w3 = CSUM_LOAD32(p + 12);
        sum += (uint64_t)w0 + w1 + w2 + w3;
        p += 16;
        len -= 16U;
    }
    while (len >= 4U) {
        w0 = CSUM_LOAD32(p);
        sum += w0;
        p += 4;
        len -= 4U;
    }
    if (len >= 2U) {
        memcpy(&h, p, sizeof(h));
        sum += h;
        p += 2;
        len -= 2U;
    }
    if (len != 0U) {
        tail[0] = p[0];
        tail[1] = 0U;
        memcpy(&h, tail, sizeof(h));
        sum += h;
    }
    return sum;
}

/* Fold a csum_add() sum to 16 bits and return its one's complement in host
 * byte order, as the checksum field takes it through ee16(). */
static uint16_t csum_fold(uint64_t sum)
{
    sum = (sum & 0xffffffffULL) + (sum >> 32);
    sum = (sum & 0xffffffffULL) + (sum >> 32);
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return ee16((uint16_t)~sum);
}

#ifdef IP_MULTICAST
static uint16_t ip_checksum_buf(const void *buf, uint16_t len)
{
    return csum_fold(csum_add(0, (const uint8_t *)buf, len));
}

static void put_be16(uint8_t *p, uint16_t v)
{
    uint16_t be = ee16(v);
    memcpy(p, &be, sizeof(be));
}

static void put_be32(uint8_t *p, uint32_t v)
{
    uint32_t be = ee32(v);
    memcpy(p, &be, sizeof(be));
}

static void mcast_ip_to_eth(ip4 group, uint8_t mac[6])
{
    mac[0] = 0x01;
    mac[1] = 0x00;
    mac[2] = 0x5e;
    mac[3] = (uint8_t)((group >> 16) & 0x7fU);
    mac[4] = (uint8_t)((group >> 8) & 0xffU);
    mac[5] = (uint8_t)(group & 0xffU);
}

static int eth_is_ipv4_multicast_mac(const uint8_t mac[6])
{
    return mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5e &&
           (mac[3] & 0x80U) == 0;
}

static struct wolfIP_mcast_membership *mcast_membership_find(struct wolfIP *s,
                                                            unsigned int if_idx,
                                                            ip4 group)
{
    unsigned int i;

    if (!s)
        return NULL;
    for (i = 0; i < WOLFIP_MCAST_MEMBERSHIPS; i++) {
        if (s->mcast[i].group == group && s->mcast[i].if_idx == if_idx &&
                s->mcast[i].refs != 0)
            return &s->mcast[i];
    }
    return NULL;
}

static int mcast_is_joined(struct wolfIP *s, unsigned int if_idx, ip4 group)
{
    return mcast_membership_find(s, if_idx, group) != NULL;
}

static int udp_socket_has_mcast(const struct tsocket *t, unsigned int if_idx, ip4 group)
{
    unsigned int i;

    if (!t)
        return 0;
    for (i = 0; i < WOLFIP_UDP_MCAST_MEMBERSHIPS; i++) {
        if (t->sock.udp.mcast[i].group == group &&
                t->sock.udp.mcast[i].if_idx == if_idx)
            return 1;
    }
    return 0;
}
#endif

static int wolfIP_ip_is_broadcast(const struct wolfIP *s, ip4 addr)
{
    unsigned int i;

    if (addr == 0xFFFFFFFFU)
        return 1;
    if (!s)
        return 0;

    for (i = 0; i < s->if_count; i++) {
        const struct ipconf *conf = &s->ipconf[i];
        ip4 directed_bcast;

        if (conf->ip == IPADDR_ANY)
            continue;
        /* /31 (RFC 3021) and /32 have no directed broadcast address. */
        if (conf->mask == 0 || conf->mask >= 0xFFFFFFFEU)
            continue;

        directed_bcast = (conf->ip & conf->mask) | (~conf->mask);
        if (addr == directed_bcast)
            return 1;
    }
    return 0;
}

#if WOLFIP_ENABLE_FORWARDING
static int wolfIP_forward_interface(struct wolfIP *s, unsigned int in_if, ip4 dest)
{
    int i;
    if (!s || s->if_count < 2)
        return -1;
    for (i = 0; i < (int)s->if_count; i++) {
        struct ipconf *conf = &s->ipconf[i];
        if (i == (int)in_if)
            continue;
        if (!conf || conf->ip == IPADDR_ANY)
            continue;
        if (dest == conf->ip)
            return -1;
        if (ip_is_local_conf(conf, dest)) {
            return i;
        }
    }
    return -1;
}
#endif

static int wolfIP_route_lookup_internal(struct wolfIP *s, ip4 dest,
                                        unsigned int *if_idx, ip4 *nexthop)
{
    unsigned int best_if = 0U;
    ip4 best_nexthop = dest;
    uint8_t best_prefix = 0U;
#if WOLFIP_ENABLE_FORWARDING
    uint32_t best_order = UINT32_MAX;
#endif
    int found = 0;
    unsigned int i;

    if (!s || s->if_count == 0U)
        return -WOLFIP_EINVAL;

    if (WOLFIP_PRIMARY_IF_IDX < s->if_count)
        best_if = WOLFIP_PRIMARY_IF_IDX;

    if (dest == IPADDR_ANY || wolfIP_ip_is_broadcast(s, dest)) {
        /* Limited broadcast keeps the primary; a subnet-directed broadcast
         * leaves via the interface that owns that subnet (primary wins a tie). */
        if (dest != IPADDR_ANY && dest != 0xFFFFFFFFU) {
            unsigned int owner = s->if_count;

            for (i = 0; i < s->if_count; i++) {
                const struct ipconf *conf = wolfIP_ipconf_at(s, i);

                if (!conf || conf->ip == IPADDR_ANY ||
                        conf->mask == 0 || conf->mask == 0xFFFFFFFFU)
                    continue;
                if (dest != ((conf->ip & conf->mask) | ~conf->mask))
                    continue;
                if (i == best_if) {
                    owner = i;
                    break;
                }
                if (owner == s->if_count)
                    owner = i;
            }
            if (owner < s->if_count)
                best_if = owner;
        }
        if (if_idx)
            *if_idx = best_if;
        if (nexthop)
            *nexthop = dest;
        return 0;
    }

    /* Score connected (on-link) subnets and static routes together under
     * one longest-prefix-match. The connected subnet must not short-
     * circuit, otherwise a more-specific static route on a different
     * iface (e.g. 10.1.2.0/24 -> if 2) can never override a less-
     * specific connected subnet (e.g. 10.0.0.0/8 -> if 1). */
    for (i = 0; i < s->if_count; i++) {
        const struct ipconf *conf = wolfIP_ipconf_at(s, i);
        uint8_t prefix_len;

        if (!conf || conf->ip == IPADDR_ANY)
            continue;

        /* Exact local-IP match always wins immediately (delivery to self). */
        if (conf->ip == dest) {
            if (if_idx)
                *if_idx = i;
            if (nexthop)
                *nexthop = dest;
            return 0;
        }

        if (!ip_is_local_conf(conf, dest))
            continue;

        if (wolfIP_mask_prefix_len(conf->mask, &prefix_len) < 0)
            continue;
        if (!found || prefix_len > best_prefix) {
            best_if = i;
            best_nexthop = dest;
            best_prefix = prefix_len;
#if WOLFIP_ENABLE_FORWARDING
            best_order = 0U;
#endif
            found = 1;
        }
    }

    #if WOLFIP_ENABLE_FORWARDING
    for (i = 0; i < WOLFIP_MAX_ROUTES; i++) {
        const struct wolfIP_route_entry *route = &s->routes[i];

        if (!route->used)
            continue;
        if (!wolfIP_route_match_prefix(dest, route->prefix, route->prefix_len))
            continue;

        if (!found ||
            route->prefix_len > best_prefix ||
            (route->prefix_len == best_prefix && route->order < best_order) ||
            (route->prefix_len == best_prefix && route->order == best_order &&
             route->if_idx < best_if)) {
            best_if = route->if_idx;
            best_nexthop = route->gateway != IPADDR_ANY ? route->gateway : dest;
            best_prefix = route->prefix_len;
            best_order = route->order;
            found = 1;
        }
    }
    #endif

    if (!found) {
        int has_gw_fallback = 0;
        int has_non_loop = 0;
        unsigned int gw_fallback = best_if;
        unsigned int first_non_loop = best_if;

        for (i = 0; i < s->if_count; i++) {
            const struct ipconf *conf = wolfIP_ipconf_at(s, i);

            if (!conf || (conf->ip == IPADDR_ANY && conf->gw == IPADDR_ANY))
                continue;
            if (!wolfIP_is_loopback_if(i) && !has_non_loop) {
                first_non_loop = i;
                has_non_loop = 1;
            }
            if (!wolfIP_is_loopback_if(i) && !has_gw_fallback &&
                conf->gw != IPADDR_ANY) {
                gw_fallback = i;
                has_gw_fallback = 1;
            }
        }

        if (has_gw_fallback) {
            const struct ipconf *conf = wolfIP_ipconf_at(s, gw_fallback);
            best_if = gw_fallback;
            best_nexthop = (conf && conf->gw != IPADDR_ANY) ? conf->gw : dest;
        } else if (has_non_loop) {
            best_if = first_non_loop;
            best_nexthop = dest;
        }
    }

    if (if_idx)
        *if_idx = best_if;
    if (nexthop)
        *nexthop = best_nexthop;
    return 0;
}

static unsigned int wolfIP_route_for_ip(struct wolfIP *s, ip4 dest)
{
    unsigned int if_idx = 0U;

    (void)wolfIP_route_lookup_internal(s, dest, &if_idx, NULL);
    return if_idx;
}

static ip4 wolfIP_select_nexthop_ex(struct wolfIP *s, unsigned int *if_idx, ip4 dest)
{
    unsigned int resolved_if = if_idx ? *if_idx : 0U;
    ip4 nexthop = dest;

    if (wolfIP_route_lookup_internal(s, dest, &resolved_if, &nexthop) == 0) {
        if (if_idx)
            *if_idx = resolved_if;
        return nexthop;
    }

    return dest;
}

static inline unsigned int wolfIP_socket_if_idx(const struct tsocket *t)
{
    if (!t || !t->S || t->if_idx >= t->S->if_count)
        return 0;
    return t->if_idx;
}

#if WOLFIP_RAWSOCKETS
static unsigned int wolfIP_if_for_local_ip(struct wolfIP *s, ip4 local_ip, int *found);
static unsigned int raw_route_for_ip(struct wolfIP *s, struct rawsocket *rs, ip4 dest, int dontroute)
{
    unsigned int if_idx = 0;
    int match = 0;
    if (!s)
        return 0;
    if (rs && rs->bound_local_ip != IPADDR_ANY) {
        if_idx = wolfIP_if_for_local_ip(s, rs->bound_local_ip, &match);
        if (match)
            return if_idx;
    }
    if (dontroute) {
        unsigned int i;
        for (i = 0; i < s->if_count; i++) {
            struct ipconf *conf = wolfIP_ipconf_at(s, i);
            if (!conf || conf->ip == IPADDR_ANY)
                continue;
            if (ip_is_local_conf(conf, dest))
                return i;
        }
    }
    (void)wolfIP_route_lookup_internal(s, dest, &if_idx, NULL);
    return if_idx;
}
#endif

#if CONFIG_IPFILTER
static int wolfIP_filter_notify_socket_event(
        enum wolfIP_filter_reason reason,
        struct wolfIP *s,
        struct tsocket *ts,
        ip4 local_ip,
        uint16_t local_port,
        ip4 remote_ip,
        uint16_t remote_port)
{
    struct wolfIP_filter_metadata meta;
    unsigned int if_idx = ts ? wolfIP_socket_if_idx(ts) : WOLFIP_PRIMARY_IF_IDX;

    wolfIP_filter_init_metadata(&meta);
    meta.src_ip = ee32(local_ip);
    meta.dst_ip = ee32(remote_ip);
    if (ts) {
        if (ts->proto == WI_IPPROTO_TCP) {
            meta.ip_proto = WOLFIP_FILTER_PROTO_TCP;
            meta.l4.tcp.src_port = ee16(local_port);
            meta.l4.tcp.dst_port = ee16(remote_port);
        } else if (ts->proto == WI_IPPROTO_UDP) {
            meta.ip_proto = WOLFIP_FILTER_PROTO_UDP;
            meta.l4.udp.src_port = ee16(local_port);
            meta.l4.udp.dst_port = ee16(remote_port);
        } else if (ts->proto == WI_IPPROTO_ICMP) {
            meta.ip_proto = WOLFIP_FILTER_PROTO_ICMP;
            meta.l4.icmp.type = 0;
            meta.l4.icmp.code = 0;
        } else
            meta.ip_proto = 0;
    }

    return wolfIP_filter_dispatch(reason, s, if_idx, NULL, 0, &meta);
}
#else
#define wolfIP_filter_notify_socket_event(...) (0)
#endif

static unsigned int wolfIP_if_for_local_ip(struct wolfIP *s, ip4 local_ip, int *found)
{
    unsigned int primary = 0;
    unsigned int i;
    if (found)
        *found = 0;
    if (!s || s->if_count == 0)
        return 0;
    if (WOLFIP_PRIMARY_IF_IDX < s->if_count)
        primary = WOLFIP_PRIMARY_IF_IDX;
    if (local_ip == IPADDR_ANY)
        return primary;
    /* Consults the alias list as well as the primary addresses. An alias
     * that did not resolve to its interface here would be decorative:
     * binding a socket to it would silently pick the wrong interface. */
    if (wolfIP_ifaddr_is_local4(s, local_ip, &i) && (i < s->if_count)) {
        if (found)
            *found = 1;
        return i;
    }
    return primary;
}

static uint16_t transport_checksum(union transport_pseudo_header *ph, void *_data);
static int transport_verify_checksum(union transport_pseudo_header *ph, void *data);
static void wolfIP_send_port_unreachable(struct wolfIP *s, unsigned int if_idx,
                                         struct wolfIP_ip_packet *orig);
#ifdef ETHERNET
static uint16_t icmp_checksum(struct wolfIP_icmp_packet *icmp, uint16_t len);
static void iphdr_set_checksum(struct wolfIP_ip_packet *ip);
static int eth_output_add_header(struct wolfIP *S, unsigned int if_idx,
                                 const uint8_t *dst, struct wolfIP_eth_frame *eth,
                                 uint16_t type);
#endif
#if WOLFIP_ENABLE_FORWARDING && defined(ETHERNET)
static void arp_request(struct wolfIP *s, unsigned int if_idx, ip4 tip);
static int arp_lookup(struct wolfIP *s, unsigned int if_idx, ip4 ip, uint8_t *mac);
#endif

#if WOLFIP_ENABLE_FORWARDING && defined(ETHERNET)
static void wolfIP_send_ttl_exceeded(struct wolfIP *s, unsigned int if_idx,
                                     struct wolfIP_ip_packet *orig)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct wolfIP_icmp_ttl_exceeded_packet icmp = {0};
    struct wolfIP_icmp_packet *icmp_pkt = (struct wolfIP_icmp_packet *)&icmp;
    uint32_t orig_ihl = (orig->ver_ihl & 0x0F) * 4;
    uint32_t orig_copy;
    uint32_t icmp_data_len;
#if !CONFIG_IPFILTER
    (void)icmp_pkt;
#endif
    if (!ll)
        return;
#if WOLFIP_VLAN
    /* Same interface-validity rule as wolfIP_ll_send_frame: an active VLAN
     * sub-iface has a NULL send and delegates to its parent. */
    if (ll->vlan_active) {
        if (!ll->vlan_parent)
            return;
    } else if (!ll->send) {
        return;
    }
#else
    if (!ll->send)
        return;
#endif
    if (orig_ihl < IP_HEADER_LEN)
        orig_ihl = IP_HEADER_LEN;
    /* RFC 1812 4.3.2.7 / RFC 1122 3.2.2: an ICMP error message MUST NOT be
     * originated in response to another ICMP error. If the packet whose TTL
     * expired is itself an ICMP error (type 3, 4, 5, 11, 12), drop silently.
     * The ICMP type byte only exists when the datagram carries an ICMP
     * payload (declared length beyond the IP header); a zero-payload ICMP
     * cannot be an error, so it is never suppressed. */
    if (orig->proto == WI_IPPROTO_ICMP && ee16(orig->len) > orig_ihl) {
        uint8_t orig_type = *(((uint8_t *)orig) + ETH_HEADER_LEN + orig_ihl);
        if (orig_type == ICMP_DEST_UNREACH || orig_type == ICMP_FRAG_NEEDED ||
            orig_type == 5 /* Redirect */ || orig_type == ICMP_TTL_EXCEEDED ||
            orig_type == 12 /* Parameter Problem */)
            return;
    }
    /* Quote the original header plus up to 8 payload bytes, or as much of
     * the datagram as exists. */
    {
        uint32_t orig_total = ee16(orig->len);
        if (orig_total < orig_ihl)
            orig_total = orig_ihl;
        orig_copy = orig_ihl + 8;
        if (orig_copy > orig_total)
            orig_copy = orig_total;
    }
    if (orig_copy > TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX)
        orig_copy = TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX;
    icmp_data_len = 8 + orig_copy; /* ICMP header (type+code+csum+unused) + quoted packet */
    icmp.type = ICMP_TTL_EXCEEDED;
    /* RFC 1812 4.3.2.5: the error carries the triggering packet's TOS. */
    icmp.ip.tos = orig->tos;
    memcpy(icmp.orig_packet, ((uint8_t *)orig) + ETH_HEADER_LEN, orig_copy);
    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                icmp_data_len));
    icmp.ip.ver_ihl = 0x45;
    icmp.ip.flags_fo = ee16(0x4000U);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.id = ipcounter_next(s);
    icmp.ip.len = ee16((uint16_t)(IP_HEADER_LEN + icmp_data_len));
    icmp.ip.src = ee32(wolfIP_ipconf_at(s, if_idx)->ip);
    icmp.ip.dst = orig->src;
    icmp.ip.csum = 0;
    iphdr_set_checksum(&icmp.ip);
    {
        uint32_t frame_len = ETH_HEADER_LEN + IP_HEADER_LEN + icmp_data_len;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            eth_output_add_header(s, if_idx, orig->eth.src, &icmp.ip.eth, ETH_TYPE_IP);
        }
        if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, if_idx, icmp_pkt,
                                             frame_len, IP_HEADER_LEN) != 0)
            return;
        if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip, frame_len) != 0)
            return;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip.eth, frame_len) != 0)
                return;
        }
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            int esp_err = esp_send(s, ll, &icmp.ip,
                                   (uint16_t)(frame_len - ETH_HEADER_LEN));

            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
        }
#else
        wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
#endif
    }
}
#elif WOLFIP_ENABLE_FORWARDING
static void wolfIP_send_ttl_exceeded(struct wolfIP *s, unsigned int if_idx,
                                     struct wolfIP_ip_packet *orig)
{
    (void)s;
    (void)if_idx;
    (void)orig;
}
#endif

#if WOLFIP_ENABLE_FORWARDING && defined(ETHERNET)
/* RFC 1122 3.2.2.4: a router that cannot forward a datagram because of a
 * malformed IP option (missing or too-short option length, or an option
 * running past the end of the header) answers the source with Parameter
 * Problem (type 12, code 0); the pointer octet marks the offending
 * option's type byte, offset from the IP header start. The reply goes out
 * the interface the datagram arrived on, addressed to its source. */
static void wolfIP_send_param_problem(struct wolfIP *s, unsigned int if_idx,
                                      struct wolfIP_ip_packet *orig,
                                      uint8_t pointer)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct wolfIP_icmp_param_problem_packet icmp = {0};
    struct wolfIP_icmp_packet *icmp_pkt = (struct wolfIP_icmp_packet *)&icmp;
    uint32_t orig_ihl = (orig->ver_ihl & 0x0F) * 4;
    uint32_t orig_total;
    uint32_t orig_copy;
    uint32_t icmp_data_len;
#if !CONFIG_IPFILTER
    (void)icmp_pkt;
#endif
    if (!ll)
        return;
#if WOLFIP_VLAN
    /* Same interface-validity rule as wolfIP_ll_send_frame: an active VLAN
     * sub-iface has a NULL send and delegates to its parent. */
    if (ll->vlan_active) {
        if (!ll->vlan_parent)
            return;
    } else if (!ll->send) {
        return;
    }
#else
    if (!ll->send)
        return;
#endif
    if (orig_ihl < IP_HEADER_LEN)
        orig_ihl = IP_HEADER_LEN;
    /* RFC 1812 4.3.2.7: an ICMP error MUST NOT be originated in response to
     * another ICMP error (type 3, 4, 5, 11, 12). A zero-payload ICMP cannot
     * be an error, so it is never suppressed. */
    if (orig->proto == WI_IPPROTO_ICMP && ee16(orig->len) > orig_ihl) {
        uint8_t orig_type = *(((uint8_t *)orig) + ETH_HEADER_LEN + orig_ihl);
        if (orig_type == ICMP_DEST_UNREACH || orig_type == ICMP_FRAG_NEEDED ||
            orig_type == 5 /* Redirect */ || orig_type == ICMP_TTL_EXCEEDED ||
            orig_type == ICMP_PARAM_PROBLEM)
            return;
    }
    /* Quote the original header plus up to 8 payload bytes, or as much of
     * the datagram as exists. */
    orig_total = ee16(orig->len);
    if (orig_total < orig_ihl)
        orig_total = orig_ihl;
    orig_copy = orig_ihl + 8;
    if (orig_copy > orig_total)
        orig_copy = orig_total;
    if (orig_copy > TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX)
        orig_copy = TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX;
    icmp_data_len = 8 + orig_copy; /* ICMP header + quoted packet */
    icmp.type = ICMP_PARAM_PROBLEM;
    icmp.pointer = pointer;
    /* RFC 1812 4.3.2.5: the error carries the triggering packet's TOS. */
    icmp.ip.tos = orig->tos;
    memcpy(icmp.orig_packet, ((uint8_t *)orig) + ETH_HEADER_LEN, orig_copy);
    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                icmp_data_len));
    icmp.ip.ver_ihl = 0x45;
    icmp.ip.flags_fo = ee16(0x4000U);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.id = ipcounter_next(s);
    icmp.ip.len = ee16((uint16_t)(IP_HEADER_LEN + icmp_data_len));
    icmp.ip.src = ee32(wolfIP_ipconf_at(s, if_idx)->ip);
    icmp.ip.dst = orig->src;
    icmp.ip.csum = 0;
    iphdr_set_checksum(&icmp.ip);
    {
        uint32_t frame_len = ETH_HEADER_LEN + IP_HEADER_LEN + icmp_data_len;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            eth_output_add_header(s, if_idx, orig->eth.src, &icmp.ip.eth, ETH_TYPE_IP);
        }
        if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, if_idx, icmp_pkt,
                                             frame_len, IP_HEADER_LEN) != 0)
            return;
        if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip, frame_len) != 0)
            return;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip.eth, frame_len) != 0)
                return;
        }
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            struct wolfIP_ll_dev *esp_ll = ll;
    #if WOLFIP_VLAN
            /* A VLAN sub-iface has no send function of its own; esp_send needs
             * the physical device's send path. */
            if (ll->vlan_active && ll->vlan_parent)
                esp_ll = ll->vlan_parent;
    #endif
            int esp_err = esp_send(s, esp_ll, &icmp.ip,
                                   (uint16_t)(frame_len - ETH_HEADER_LEN));
            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
        }
#else
        wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
#endif
    }
}
#elif WOLFIP_ENABLE_FORWARDING
static void wolfIP_send_param_problem(struct wolfIP *s, unsigned int if_idx,
                                      struct wolfIP_ip_packet *orig,
                                      uint8_t pointer)
{
    (void)s;
    (void)if_idx;
    (void)orig;
    (void)pointer;
}
#endif

#if WOLFIP_ENABLE_FORWARDING && defined(ETHERNET)
/* RFC 1812 4.3.2.4: a router that cannot relay a DF-set datagram because it
 * exceeds the egress MTU answers the source with Fragmentation Needed
 * (code 4); the 32-bit next-hop field after the checksum carries the MTU of
 * the egress link. The reply goes out the interface the datagram arrived on,
 * addressed to the datagram's source (the sender is attached to that link).
 */
static void wolfIP_send_frag_needed(struct wolfIP *s, unsigned int in_if,
                                    unsigned int out_if,
                                    struct wolfIP_ip_packet *orig)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, in_if);
    struct wolfIP_icmp_dest_unreachable_packet icmp = {0};
    struct wolfIP_icmp_packet *icmp_pkt = (struct wolfIP_icmp_packet *)&icmp;
    uint32_t orig_ihl = (orig->ver_ihl & 0x0F) * 4;
    uint32_t orig_total;
    uint32_t orig_copy;
    uint32_t icmp_data_len;
    uint32_t frame_len;
    uint16_t mtu_net;
#if !CONFIG_IPFILTER
    (void)icmp_pkt;
#endif
    if (!ll)
        return;
#if WOLFIP_VLAN
    /* Same interface-validity rule as wolfIP_ll_send_frame: an active VLAN
     * sub-iface has a NULL send and delegates to its parent. */
    if (ll->vlan_active) {
        if (!ll->vlan_parent)
            return;
    } else if (!ll->send) {
        return;
    }
#else
    if (!ll->send)
        return;
#endif
    if (orig_ihl < IP_HEADER_LEN)
        orig_ihl = IP_HEADER_LEN;
    /* RFC 1812 4.3.2.7: an ICMP error MUST NOT be originated in response to
     * another ICMP error (type 3, 4, 5, 11, 12). A zero-payload ICMP cannot
     * be an error, so it is never suppressed. */
    if (orig->proto == WI_IPPROTO_ICMP && ee16(orig->len) > orig_ihl) {
        uint8_t orig_type = *(((uint8_t *)orig) + ETH_HEADER_LEN + orig_ihl);
        if (orig_type == ICMP_DEST_UNREACH || orig_type == ICMP_FRAG_NEEDED ||
            orig_type == 5 /* Redirect */ || orig_type == ICMP_TTL_EXCEEDED ||
            orig_type == 12 /* Parameter Problem */)
            return;
    }
    /* Quote the original header plus up to 8 payload bytes, or as much of
     * the datagram as exists. */
    orig_total = ee16(orig->len);
    if (orig_total < orig_ihl)
        return; /* malformed: IP total length smaller than the header */
    orig_copy = orig_ihl + 8;
    if (orig_copy > orig_total)
        orig_copy = orig_total;
    if (orig_copy > TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX)
        orig_copy = TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX;
    icmp_data_len = 8 + orig_copy; /* ICMP header + quoted packet */
    /* Next-hop MTU: the IP MTU (max IP datagram size, header included) of
     * the egress link the datagram was to be relayed on (network order in
     * the field's two low bytes). Set before the checksum: the field lies
     * inside the ICMP checksummed range. */
    mtu_net = ee16((uint16_t)(wolfIP_frame_mtu(s, out_if) - ETH_HEADER_LEN));
    memcpy(&icmp.unused[2], &mtu_net, sizeof(mtu_net));
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_FRAG_NEEDED;
    /* RFC 1812 4.3.2.5: the error carries the triggering packet's TOS. */
    icmp.ip.tos = orig->tos;
    memcpy(icmp.orig_packet, ((uint8_t *)orig) + ETH_HEADER_LEN, orig_copy);
    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                icmp_data_len));
    icmp.ip.ver_ihl = 0x45;
    icmp.ip.flags_fo = ee16(0x4000U);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.id = ipcounter_next(s);
    icmp.ip.len = ee16((uint16_t)(IP_HEADER_LEN + icmp_data_len));
    icmp.ip.src = ee32(wolfIP_ipconf_at(s, in_if)->ip);
    icmp.ip.dst = orig->src;
    icmp.ip.csum = 0;
    iphdr_set_checksum(&icmp.ip);
    frame_len = ETH_HEADER_LEN + IP_HEADER_LEN + icmp_data_len;
    if (!wolfIP_ll_is_non_ethernet(s, in_if)) {
        eth_output_add_header(s, in_if, orig->eth.src, &icmp.ip.eth, ETH_TYPE_IP);
    }
    if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, in_if, icmp_pkt,
                    frame_len, IP_HEADER_LEN) != 0)
        return;
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, in_if, &icmp.ip, frame_len) != 0)
        return;
    if (!wolfIP_ll_is_non_ethernet(s, in_if)) {
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, in_if, &icmp.ip.eth, frame_len) != 0)
            return;
    }
#ifdef WOLFIP_ESP
    if (!wolfIP_ll_is_non_ethernet(s, in_if)) {
        struct wolfIP_ll_dev *esp_ll = ll;
        int esp_err = 0;
    #if WOLFIP_VLAN
        /* A VLAN sub-iface has no send function of its own; esp_send needs
         * the physical device's send path. */
        if (ll->vlan_active && ll->vlan_parent)
            esp_ll = ll->vlan_parent;
    #endif
        esp_err = esp_send(s, esp_ll, &icmp.ip,
                           (uint16_t)(frame_len - ETH_HEADER_LEN));

        switch (esp_err) {
        case 1: /* send plaintext */
            wolfIP_ll_send_frame(s, in_if, &icmp, frame_len);
        case 0: /* success */
            break;
        default: /* error */
            LOG("esp_send: %d\n", esp_err);
        }
    } else {
        wolfIP_ll_send_frame(s, in_if, &icmp, frame_len);
    }
#else
    wolfIP_ll_send_frame(s, in_if, &icmp, frame_len);
#endif
}
#elif WOLFIP_ENABLE_FORWARDING
static void wolfIP_send_frag_needed(struct wolfIP *s, unsigned int in_if,
                                    unsigned int out_if,
                                    struct wolfIP_ip_packet *orig)
{
    (void)s;
    (void)in_if;
    (void)out_if;
    (void)orig;
}
#endif

#ifdef ETHERNET
static void wolfIP_send_port_unreachable(struct wolfIP *s, unsigned int if_idx,
                                         struct wolfIP_ip_packet *orig)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct wolfIP_icmp_dest_unreachable_packet icmp = {0};
    struct wolfIP_icmp_packet *icmp_pkt = (struct wolfIP_icmp_packet *)&icmp;
    uint32_t orig_ihl = (orig->ver_ihl & 0x0F) * 4;
    uint32_t orig_total;
    uint32_t orig_copy;
    uint32_t icmp_data_len;
#if !CONFIG_IPFILTER
    (void)icmp_pkt;
#endif
    if (!ll)
        return;
#if WOLFIP_VLAN
    /* Same interface-validity rule as wolfIP_ll_send_frame: an active VLAN
     * sub-iface has a NULL send and delegates to its parent. */
    if (ll->vlan_active) {
        if (!ll->vlan_parent)
            return;
    } else if (!ll->send) {
        return;
    }
#else
    if (!ll->send)
        return;
#endif
    if (orig_ihl < IP_HEADER_LEN)
        orig_ihl = IP_HEADER_LEN;
    /* Quote the original header plus up to 8 payload bytes, or as much of
     * the datagram as exists (same clamp as the other ICMP error senders).
     */
    orig_total = ee16(orig->len);
    if (orig_total < orig_ihl)
        orig_total = orig_ihl;
    orig_copy = orig_ihl + 8;
    if (orig_copy > orig_total)
        orig_copy = orig_total;
    if (orig_copy > TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX)
        orig_copy = TTL_EXCEEDED_ORIG_PACKET_SIZE_MAX;
    icmp_data_len = 8 + orig_copy;
    icmp.type = ICMP_DEST_UNREACH;
    icmp.code = ICMP_PORT_UNREACH;
    /* RFC 1812 4.3.2.5: the error carries the triggering packet's TOS. */
    icmp.ip.tos = orig->tos;
    memcpy(icmp.orig_packet, ((uint8_t *)orig) + ETH_HEADER_LEN, orig_copy);
    icmp.csum = ee16(icmp_checksum((struct wolfIP_icmp_packet *)&icmp,
                icmp_data_len));
    icmp.ip.ver_ihl = 0x45;
    icmp.ip.flags_fo = ee16(0x4000U);
    icmp.ip.ttl = 64;
    icmp.ip.proto = WI_IPPROTO_ICMP;
    icmp.ip.id = ipcounter_next(s);
    icmp.ip.len = ee16((uint16_t)(IP_HEADER_LEN + icmp_data_len));
    icmp.ip.src = ee32(wolfIP_ipconf_at(s, if_idx)->ip);
    icmp.ip.dst = orig->src;
    icmp.ip.csum = 0;
    iphdr_set_checksum(&icmp.ip);
    {
        uint32_t frame_len = ETH_HEADER_LEN + IP_HEADER_LEN + icmp_data_len;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            eth_output_add_header(s, if_idx, orig->eth.src, &icmp.ip.eth, ETH_TYPE_IP);
        }
        if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, if_idx, icmp_pkt,
                                             frame_len, IP_HEADER_LEN) != 0)
            return;
        if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip, frame_len) != 0)
            return;
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &icmp.ip.eth, frame_len) != 0)
                return;
        }
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            int esp_err = esp_send(s, ll, &icmp.ip,
                                   (uint16_t)(frame_len - ETH_HEADER_LEN));
            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
        }
#else
        wolfIP_ll_send_frame(s, if_idx, &icmp, frame_len);
#endif
    }
}
#else
static void wolfIP_send_port_unreachable(struct wolfIP *s, unsigned int if_idx,
                                         struct wolfIP_ip_packet *orig)
{
    (void)s;
    (void)if_idx;
    (void)orig;
}
#endif

static struct sock_gen *sock_gen_slot(struct wolfIP *s, int mark, int idx)
{
    if (idx < 0)
        return NULL;
    if (mark == MARK_TCP_SOCKET)
        return (idx < MAX_TCPSOCKETS) ? &s->tcp_gen[idx] : NULL;
    if (mark == MARK_UDP_SOCKET)
        return (idx < MAX_UDPSOCKETS) ? &s->udp_gen[idx] : NULL;
    if (mark == MARK_ICMP_SOCKET)
        return (idx < MAX_ICMPSOCKETS) ? &s->icmp_gen[idx] : NULL;
#if WOLFIP_RAWSOCKETS
    if (mark == MARK_RAW_SOCKET)
        return (idx < WOLFIP_MAX_RAWSOCKETS) ? &s->raw_gen[idx] : NULL;
#if WOLFIP_PACKET_SOCKETS
    if (mark == MARK_PACKET_SOCKET)
        return (idx < WOLFIP_MAX_PACKETSOCKETS) ? &s->packet_gen[idx] : NULL;
#endif
#endif
    return NULL;
}

static struct sock_gen *sock_gen_of_fd(struct wolfIP *s, int fd)
{
    int mark;

    if (!s || fd < 0)
        return NULL;
    if (IS_SOCKET_TCP(fd))
        mark = MARK_TCP_SOCKET;
    else if (IS_SOCKET_UDP(fd))
        mark = MARK_UDP_SOCKET;
    else if (IS_SOCKET_ICMP(fd))
        mark = MARK_ICMP_SOCKET;
    else if (IS_SOCKET_RAW(fd))
        mark = MARK_RAW_SOCKET;
    else if (IS_SOCKET_PACKET(fd))
        mark = MARK_PACKET_SOCKET;
    else
        return NULL;
    return sock_gen_slot(s, mark, SOCKET_UNMARK(fd));
}

static void sock_gen_next(struct sock_gen *g)
{
    g->gen = (uint16_t)((g->gen + 1U) & SOCKET_GEN_MASK);
    g->open = 0;
}

static int sock_fd_make(struct wolfIP *s, int mark, int idx)
{
    struct sock_gen *g = sock_gen_slot(s, mark, idx);
    int gen = g ? g->gen : 0;

    return idx | mark | (gen << SOCKET_GEN_SHIFT);
}

/* A slot freed by the stack while its descriptor was still open gets a new
 * generation when it is handed out again. */
static int sock_fd_open(struct wolfIP *s, int mark, int idx)
{
    struct sock_gen *g = sock_gen_slot(s, mark, idx);

    if (g) {
        if (g->open)
            sock_gen_next(g);
        g->open = 1;
    }
    return sock_fd_make(s, mark, idx);
}

static int sock_fd_stale(struct wolfIP *s, int fd)
{
    struct sock_gen *g = sock_gen_of_fd(s, fd);

    return g && (g->gen != SOCKET_GEN(fd));
}

static void sock_fd_retire(struct wolfIP *s, int fd)
{
    struct sock_gen *g = sock_gen_of_fd(s, fd);

    if (g)
        sock_gen_next(g);
}

static struct tsocket *tcp_parked_parent(struct tsocket *t)
{
    struct wolfIP *s = t->S;
    struct tsocket *lsn;

    if (!t->sock.tcp.parked || t->sock.tcp.parent >= MAX_TCPSOCKETS)
        return NULL;
    lsn = &s->tcpsockets[t->sock.tcp.parent];
    if ((s->tcp_gen[t->sock.tcp.parent].gen != t->sock.tcp.parent_gen) ||
            (lsn->proto != WI_IPPROTO_TCP) || !lsn->sock.tcp.is_listener)
        return NULL;
    return lsn;
}

static struct tsocket *tcp_parked_ready(struct wolfIP *s, struct tsocket *lsn)
{
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];

        if ((t->proto == WI_IPPROTO_TCP) && (tcp_parked_parent(t) == lsn) &&
                (t->sock.tcp.state == TCP_ESTABLISHED ||
                 t->sock.tcp.state == TCP_CLOSE_WAIT))
            return t;
    }
    return NULL;
}

/* User Callbacks */
void wolfIP_register_callback(struct wolfIP *s, int sock_fd, tsocket_cb cb,
                              void *arg)
{
    struct tsocket *t;
    uint16_t pending = 0;
    if (!s)
        return;
    if (sock_fd < 0 || sock_fd_stale(s, sock_fd))
        return;
    if (IS_SOCKET_TCP(sock_fd)) {
        if (SOCKET_UNMARK(sock_fd) >= MAX_TCPSOCKETS)
            return;
        t = &s->tcpsockets[SOCKET_UNMARK(sock_fd)];
        t->callback = cb;
        t->callback_arg = arg;
        pending = t->events;
    } else if (IS_SOCKET_UDP(sock_fd)) {
        if (SOCKET_UNMARK(sock_fd) >= MAX_UDPSOCKETS)
            return;
        t = &s->udpsockets[SOCKET_UNMARK(sock_fd)];
        t->callback = cb;
        t->callback_arg = arg;
        pending = t->events;
    } else if (IS_SOCKET_ICMP(sock_fd)) {
        if (SOCKET_UNMARK(sock_fd) >= MAX_ICMPSOCKETS)
            return;
        t = &s->icmpsockets[SOCKET_UNMARK(sock_fd)];
        t->callback = cb;
        t->callback_arg = arg;
        pending = t->events;
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sock_fd)) {
        if (SOCKET_UNMARK(sock_fd) >= WOLFIP_MAX_RAWSOCKETS)
            return;
        s->rawsockets[SOCKET_UNMARK(sock_fd)].callback = cb;
        s->rawsockets[SOCKET_UNMARK(sock_fd)].callback_arg = arg;
        pending = s->rawsockets[SOCKET_UNMARK(sock_fd)].events;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    else if (IS_SOCKET_PACKET(sock_fd)) {
        if (SOCKET_UNMARK(sock_fd) >= WOLFIP_MAX_PACKETSOCKETS)
            return;
        s->packetsockets[SOCKET_UNMARK(sock_fd)].callback = cb;
        s->packetsockets[SOCKET_UNMARK(sock_fd)].callback_arg = arg;
        pending = s->packetsockets[SOCKET_UNMARK(sock_fd)].events;
    }
#endif
    /* Events raised while no callback was set are delivered by the next poll. */
    if (cb && pending)
        wolfIP_wake(s);
}

/* Timers */
/* Removes exactly one root entry. Drain sites pop in a loop that only
 * continues while the root is a tombstone (expires == 0), so a live
 * timer is never removed by a drain. */
static struct wolfIP_timer timers_binheap_pop(struct timers_binheap *heap)
{
    uint32_t i = 0;
    struct wolfIP_timer tmr = {0};
    tmr = heap->timers[0];
    heap->size--;
    heap->timers[0] = heap->timers[heap->size];
    while (2*i+1 < heap->size) {
        struct wolfIP_timer tmp;
        uint32_t j = 2*i+1;
        if (j+1 < heap->size && heap->timers[j+1].expires < heap->timers[j].expires) {
            j++;
        }
        if (heap->timers[i].expires <= heap->timers[j].expires) {
            break;
        }
        tmp = heap->timers[i];
        heap->timers[i] = heap->timers[j];
        heap->timers[j] = tmp;
        i = j;
    }
    return tmr;
}

static int timers_binheap_insert(struct timers_binheap *heap, struct wolfIP_timer tmr)
{
    static uint32_t timer_id = 1;
    int i;
    if (timer_id == 0)
        timer_id = 1;
    while (heap->size > 0 && heap->timers[0].expires == 0)
        timers_binheap_pop(heap);
    if (heap->size >= MAX_TIMERS)
        return 0; /* heap full */
    tmr.id = timer_id++;
    tmr.deferred = heap->defer;
    /* Insert at the end */
    heap->timers[heap->size] = tmr;
    heap->size++;
    i = heap->size - 1;
    while (i > 0 && heap->timers[i].expires < heap->timers[(i-1)/2].expires) {
        struct wolfIP_timer tmp = heap->timers[i];
        heap->timers[i] = heap->timers[(i-1)/2];
        heap->timers[(i-1)/2] = tmp;
        i = (i-1)/2;
    }
    return tmr.id;
}

/* The app tick source may be a 32-bit counter that the stack keeps
 * zero-extended in 64-bit fields. When the source wraps (or restarts from
 * a lower value), a plain 64-bit comparison against a pending deadline
 * stalls until the clock lapses the old value. Compare in the source's
 * 32-bit domain with a signed difference (RFC 1982, the same convention
 * as the tcp_seq_* helpers): for two values within half a counter period
 * (~24.8 days at a 1 ms tick) the sign of the modular difference is the
 * true temporal order, which is exact for a wrapping 32-bit source and
 * fine for any 64-bit source whose pending deadlines sit within half a
 * 32-bit period of now. */
static inline int tick_expired(uint64_t expires, uint64_t now)
{
    return (int32_t)((uint32_t)expires - (uint32_t)now) <= 0;
}

/* Move an absolute deadline from the old tick domain into the current
 * 32-bit source domain after a rollback. A deadline already due in the
 * new domain is clamped to fire on this poll (tick 1 when now == 0, since
 * expires == 0 is the heap's cancelled sentinel). */
static inline uint64_t tick_rebase(uint64_t abs, uint64_t now)
{
    uint32_t v = (uint32_t)abs;

    if (tick_expired(v, now))
        return (now != 0) ? now : 1;
    return v;
}

/* Rebase the pending timer heap after a tick-source rollback (see
 * wolfIP_poll). Every live timer expires strictly after s->last_tick, so
 * for a realistic wrap (old tick near 2^32, new tick small) the rebased
 * values land in [now, now + max delay] and preserve min-heap order - no
 * re-heapify needed. */
static void timers_heap_rebase(struct timers_binheap *heap, uint64_t now)
{
    uint32_t i;

    for (i = 0; i < heap->size; i++) {
        if (heap->timers[i].expires != 0)
            heap->timers[i].expires = tick_rebase(heap->timers[i].expires, now);
    }
}

static void timers_sift_down(struct timers_binheap *heap, uint32_t i)
{
    uint32_t n = heap->size;

    while (2 * i + 1 < n) {
        uint32_t j = 2 * i + 1;
        struct wolfIP_timer tmp;
        if (j + 1 < n && heap->timers[j + 1].expires < heap->timers[j].expires)
            j++;
        if (heap->timers[i].expires <= heap->timers[j].expires)
            break;
        tmp = heap->timers[i];
        heap->timers[i] = heap->timers[j];
        heap->timers[j] = tmp;
        i = j;
    }
}

/* With a wake callback the poll follows a call that armed a timer at once,
 * so start the timer at that poll rather than at the stale last_tick. */
static void timers_start_deferred(struct timers_binheap *heap, uint64_t delta)
{
    uint32_t i;
    int moved = 0;

    for (i = 0; i < heap->size; i++) {
        if (!heap->timers[i].deferred)
            continue;
        heap->timers[i].deferred = 0;
        if (heap->timers[i].expires != 0 && delta != 0) {
            heap->timers[i].expires += delta;
            moved = 1;
        }
    }
    if (!moved)
        return;
    for (i = heap->size / 2; i-- > 0; )
        timers_sift_down(heap, i);
}

/* Earliest pending expiry, or 0 when no timer is armed. */
static uint64_t timers_next_expiry(struct timers_binheap *heap)
{
    while (heap->size > 0 && heap->timers[0].expires == 0)
        timers_binheap_pop(heap);
    return (heap->size > 0) ? heap->timers[0].expires : 0;
}

static int is_timer_expired(struct timers_binheap *heap, uint64_t now)
{
    while (heap->size > 0 && heap->timers[0].expires == 0) {
        timers_binheap_pop(heap);
    }
    if (heap->size == 0) {
        return 0;
    }
    return tick_expired(heap->timers[0].expires, now);
}

/* Restore the min-heap property after the element at index i was replaced
 * (by the former last slot during a cancel). Sifts the element down toward
 * its children, then up toward its parent; whichever direction is needed is
 * taken and the other becomes a no-op. */
static void timers_heapify(struct timers_binheap *heap, uint32_t i)
{
    uint32_t n = heap->size;

    if (i >= n)
        return; /* the last slot was removed; nothing left to order */
    /* Sift down. */
    while (2 * i + 1 < n) {
        uint32_t j = 2 * i + 1;
        struct wolfIP_timer tmp;
        if (j + 1 < n && heap->timers[j + 1].expires < heap->timers[j].expires)
            j++;
        if (heap->timers[i].expires <= heap->timers[j].expires)
            break;
        tmp = heap->timers[i];
        heap->timers[i] = heap->timers[j];
        heap->timers[j] = tmp;
        i = j;
    }
    /* Sift up. */
    while (i > 0) {
        uint32_t p = (i - 1) / 2;
        struct wolfIP_timer tmp;
        if (heap->timers[i].expires >= heap->timers[p].expires)
            break;
        tmp = heap->timers[i];
        heap->timers[i] = heap->timers[p];
        heap->timers[p] = tmp;
        i = p;
    }
}

static void timer_binheap_cancel(struct timers_binheap *heap, uint32_t id)
{
    uint32_t i;
    for (i = 0; i < heap->size; i++) {
        if (heap->timers[i].id == id) {
            /* Remove the slot physically so heap->size tracks live timers.
             * The old lazy in-place expires==0 mark left a dead slot that
             * still counted toward size and broke the min-heap invariant
             * (a zeroed slot sorts below its parent). Only dead slots that
             * happened to sit at the root were ever popped, so the victim's
             * own multi-segment TX re-arms (which cancel and re-insert the
             * data RTO on every segment) accumulated dead slots until the
             * heap filled and timers_binheap_insert returned NO_TIMER,
             * silently dropping control-state RTO arms and sticking sockets
             * in SYN_RCVD/FIN_WAIT_2 until the socket table exhausted
             * (F-9808). */
            heap->timers[i] = heap->timers[heap->size - 1];
            heap->size--;
            timers_heapify(heap, i);
            break;
        }
    }
}

/* UDP */
static struct tsocket *udp_new_socket(struct wolfIP *s)
{
    struct tsocket *t;
    int i;

    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        t = &s->udpsockets[i];
        if (t->proto == 0) {
            t->proto = WI_IPPROTO_UDP;
            t->S = s;
            t->if_idx = 0;
            fifo_init(&t->sock.udp.rxbuf, t->rxmem, RXBUF_SIZE);
            fifo_init(&t->sock.udp.txbuf, t->txmem, TXBUF_SIZE);
#ifdef IP_MULTICAST
            t->sock.udp.mcast_ttl = 1;
            t->sock.udp.mcast_loop = 1;
#endif
            if (tx_has_writable_space(t))
                t->events |= CB_EVENT_WRITABLE;
            return t;
        }
    }
    return NULL;
}

static void udp_try_recv(struct wolfIP *s, unsigned int if_idx,
                         struct wolfIP_udp_datagram *udp, uint32_t frame_len)
{
    int i;
    int matched = 0;
    int dst_local = 0;
    int dst_local_ok;
    int dhcp_exchange;
    ip4 dst_ip;
    ip4 src_ip;

    /* validate minimum UDP datagram length */
    if (frame_len < sizeof(struct wolfIP_udp_datagram))
        return;

    /* validate frame length matches declared IP length before checksum */
    if (frame_len < (uint32_t)(ETH_HEADER_LEN + ee16(udp->ip.len)))
        return;

    /* validate minimum UDP length per RFC 768 */
    if (ee16(udp->len) < UDP_HEADER_LEN)
        return;

    /* validate UDP length field fits within the actual received buffer */
    if (ee16(udp->len) > frame_len - ETH_HEADER_LEN - IP_HEADER_LEN)
        return;

    /* RFC 768 / RFC 791: UDP's declared length must lie within the IP
     * packet's declared length. Without this guard, an L2-padded frame
     * (e.g. 60-byte Ethernet minimum) carrying ip.len < udp.len + IP_HEADER_LEN
     * passes every frame_len-bounded check and surfaces bytes from outside
     * the IP datagram to recvfrom. */
    if (ee16(udp->ip.len) < IP_HEADER_LEN ||
            ee16(udp->len) > (uint16_t)(ee16(udp->ip.len) - IP_HEADER_LEN))
        return;

    /* validate UDP checksum per RFC 1122 (only if non-zero) */
    if (udp->csum != 0) {
        union transport_pseudo_header ph;
        ph.ph.src = udp->ip.src;
        ph.ph.dst = udp->ip.dst;
        ph.ph.zero = 0;
        ph.ph.proto = 0x11; /* UDP */
        ph.ph.len = udp->len;
        if (transport_verify_checksum(&ph, (void *)&udp->src_port) != 0)
            return;
    }

    dst_ip = ee32(udp->ip.dst);
    src_ip = ee32(udp->ip.src);

    /* A host consumes only datagrams addressed to itself: one of its own
     * interface addresses, a broadcast, a multicast, or the pre-address
     * DHCP exchange (RFC 2131: OFFER/ACK may carry a unicast ip.dst the
     * client does not own yet). RFC 1122 requires silently dropping
     * everything else. Without this gate a wildcard (INADDR_ANY) bind
     * delivers third-party traffic in non-forwarding builds, where
     * ip_recv() compiles out its is_local check. */
    (void)wolfIP_if_for_local_ip(s, dst_ip, &dst_local);
    dst_local_ok = dst_local || dst_ip == IPADDR_ANY ||
            wolfIP_ip_is_broadcast(s, dst_ip) ||
            wolfIP_ip_is_multicast(dst_ip);
    /* The DHCP exception is only valid while the client is actively
     * exchanging (DHCP_IS_RUNNING excludes OFF and BOUND); with DHCP off a
     * 67->68 datagram to a third-party IP is dropped like any other. */
    dhcp_exchange = !dst_local_ok &&
            ee16(udp->src_port) == DHCP_SERVER_PORT &&
            ee16(udp->dst_port) == DHCP_CLIENT_PORT;
    if (!dst_local_ok && !(dhcp_exchange && DHCP_IS_RUNNING(s)))
        return;

    if (wolfIP_filter_notify_udp(WOLFIP_FILT_RECEIVING, s, if_idx, udp, frame_len,
                          IP_HEADER_LEN) != 0)
        return;
    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        struct tsocket *t = &s->udpsockets[i];
        /* Only connected UDP sockets restrict by the peer's
         * ip/port. Unconnected sockets (sendto-only or pure listeners)
         * must accept datagrams from any source, per POSIX. This is
         * required by protocols where the server's reply originates
         * from a different port than the one the request was sent to
         * (TFTP TID change, RFC 1350; certain DHCP relay setups). */
        /* A connected socket whose peer is IPv6 has no IPv4 peer to compare
         * against, so it takes no IPv4 datagram at all: the mirror of the
         * peer_is_v6 guard in udp6_try_recv. Without it, remote_ip == 0 (no
         * IPv4 peer) would match every IPv4 source on the connected port. */
        int peer_match = (t->sock.udp.connected == 0) ||
                (!TSOCKET_IS_V6(t) &&
                 (t->dst_port == 0 || t->dst_port == ee16(udp->src_port)) &&
                 (t->remote_ip == 0 || t->remote_ip == src_ip));
        /* The local_ip==0 relaxation exists so the DHCP client socket can
         * receive OFFER/ACK before it owns an address. It must apply only to
         * that socket: scoping it to s->dhcp_udp_sd keeps peer_match in force
         * for any other (e.g. connected) socket that still has no local
         * address while DHCP is running. */
        int is_dhcp = (s->dhcp_udp_sd > 0) &&
                (sock_fd_make(s, MARK_UDP_SOCKET, i) == s->dhcp_udp_sd);
        /* Ingress matching uses the bound address, not the egress address
         * selected into local_ip at bind time: a wildcard (INADDR_ANY)
         * bind must receive datagrams addressed to any local address
         * (POSIX), the same rule the TCP LISTEN match applies via
         * bound_local_ip. local_ip/if_idx stay egress-only. Liveness is
         * src_port != 0 (a bound slot), not local_ip != 0: a socket bound
         * before any interface had an address snapshots local_ip == 0 and
         * must still receive once the address arrives. */
        /* A socket that asked for IPv6 only takes no IPv4 traffic. A socket
         * bound to a specific IPv6 address does too: neither went through the
         * IPv4 bind path, so bound_local_ip == IPADDR_ANY means "no IPv4
         * identity", not a wildcard. This is the second lock on the same door,
         * because the cost of the first one being bypassed is delivering to an
         * application that declared it would not parse these addresses. */
        int bound_match = (t->src_port != 0) &&
                !TSOCKET_IS_V6ONLY(t) &&
                !TSOCKET_BOUND_V6(t) &&
                ((t->bound_local_ip == IPADDR_ANY) ||
                 (t->bound_local_ip == dst_ip));
        int addr_match;
        if (dhcp_exchange) {
            /* A third-party-addressed 67->68 datagram may only reach the
             * DHCP client's own socket; a wildcard bind on port 68 must
             * not receive it. (The gate above guarantees DHCP is running
             * when dhcp_exchange is set.) */
            addr_match = is_dhcp;
        } else {
            addr_match =
                    (((t->local_ip == 0) && DHCP_IS_RUNNING(s) && is_dhcp) ||
                     (bound_match && peer_match));
        }
#ifdef IP_MULTICAST
        if (wolfIP_ip_is_multicast(dst_ip)) {
            /* The group-membership match below bypasses bound_match and
             * peer_match, so the IPv6 filters have to be re-asserted here:
             * a v6only, IPv6-bound or IPv6-connected socket that joined an
             * IPv4 group (setsockopt allows it) must still take no IPv4
             * traffic. RFC 3493 s5.3. The peer_is_v6 filter only applies to
             * a connected socket, mirroring peer_match: on an unconnected
             * socket it is just the last sendto() destination, and a
             * listener that joined a group must keep receiving it. */
            addr_match = udp_socket_has_mcast(t, if_idx, dst_ip) &&
                         !TSOCKET_IS_V6ONLY(t) &&
                         !TSOCKET_BOUND_V6(t) &&
                         ((t->sock.udp.connected == 0) || !TSOCKET_IS_V6(t)) &&
                         (t->sock.udp.connected == 0 ||
                          t->remote_ip == 0 || t->remote_ip == src_ip ||
                          t->remote_ip == dst_ip);
        }
#endif
        if (t->src_port == ee16(udp->dst_port) && addr_match) {

            if (t->local_ip == 0)
                t->if_idx = (uint8_t)if_idx;

            /* A bound socket matched this datagram. If the RX FIFO is full,
             * drop silently instead of misreporting the port as closed.
             * (The frame_len vs declared UDP length bound is already
             * enforced by the unconditional guard before the socket loop.) */
            matched = 1;
            if (fifo_push(&t->sock.udp.rxbuf, udp, frame_len) == 0) {
                t->last_pkt_ttl = udp->ip.ttl;
                t->events |= CB_EVENT_READABLE;
            }
        }
    }
    if (!matched) {
        int dst_match = 0;

        if (dst_ip != IPADDR_ANY && src_ip != IPADDR_ANY &&
                !wolfIP_ip_is_broadcast(s, dst_ip) &&
                !wolfIP_ip_is_broadcast(s, src_ip) &&
                !wolfIP_ip_is_multicast(dst_ip) &&
                !wolfIP_ip_is_multicast(src_ip)) {
            (void)wolfIP_if_for_local_ip(s, dst_ip, &dst_match);
            if (dst_match)
                wolfIP_send_port_unreachable(s, if_idx, &udp->ip);
        }
    }
}

/* ICMP sockets reuse the UDP fifo bookkeeping */
static struct tsocket *icmp_new_socket(struct wolfIP *s)
{
    struct tsocket *t;
    int i;

    for (i = 0; i < MAX_ICMPSOCKETS; i++) {
        t = &s->icmpsockets[i];
        if (t->proto == 0) {
            t->proto = WI_IPPROTO_ICMP;
            t->S = s;
            t->if_idx = 0;
            fifo_init(&t->sock.udp.rxbuf, t->rxmem, RXBUF_SIZE);
            fifo_init(&t->sock.udp.txbuf, t->txmem, TXBUF_SIZE);
            if (tx_has_writable_space(t))
                t->events |= CB_EVENT_WRITABLE;
            return t;
        }
    }
    return NULL;
}

#if WOLFIP_RAWSOCKETS
static struct rawsocket *raw_new_socket(struct wolfIP *s, int protocol, int ipheader_include)
{
    int i;

    for (i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        struct rawsocket *r = &s->rawsockets[i];
        if (!r->used) {
            memset(r, 0, sizeof(struct rawsocket));
            r->used = 1;
            r->S = s;
            r->protocol = (uint16_t)protocol;
            r->ipheader_include = ipheader_include ? 1 : 0;
            r->recv_if_idx = WOLFIP_RAWSOCK_ANY_IF;
            fifo_init(&r->rxbuf, r->rxmem, RXBUF_SIZE);
            fifo_init(&r->txbuf, r->txmem, TXBUF_SIZE);
            r->events |= CB_EVENT_WRITABLE;
            return r;
        }
    }
    return NULL;
}
#endif

#if WOLFIP_PACKET_SOCKETS
static struct packetsocket *packet_new_socket(struct wolfIP *s, int protocol)
{
    int i;

    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        struct packetsocket *p = &s->packetsockets[i];
        if (!p->used) {
            memset(p, 0, sizeof(struct packetsocket));
            p->used = 1;
            p->protocol = (uint16_t)protocol;
            p->if_idx = 0;
            p->bind_addr.sll_family = AF_PACKET;
            p->bind_addr.sll_protocol = (uint16_t)protocol;
            p->bind_addr.sll_halen = 6;
            fifo_init(&p->rxbuf, p->rxmem, RXBUF_SIZE);
            fifo_init(&p->txbuf, p->txmem, TXBUF_SIZE);
            p->events |= CB_EVENT_WRITABLE;
            p->S = s;
            return p;
        }
    }
    return NULL;
}
#endif

static void icmp_try_recv(struct wolfIP *s, unsigned int if_idx,
                          struct wolfIP_icmp_packet *icmp, uint32_t frame_len)
{
    int i;
    ip4 src_ip = ee32(icmp->ip.src);
    ip4 dst_ip = ee32(icmp->ip.dst);
    uint16_t echo_id = icmp_echo_id(icmp);
    (void)if_idx;

    for (i = 0; i < MAX_ICMPSOCKETS; i++) {
        struct tsocket *t = &s->icmpsockets[i];
        if (t->proto != WI_IPPROTO_ICMP)
            continue;
#if WOLFIP_IPV6
        /* ICMP and ICMPv6 share this socket pool but are different
         * protocols with different type numbering, so an AF_INET6 socket
         * must never be handed an ICMPv4 message. Its local_ip is zero
         * unless it was bound through the IPv4 path, and a zero local_ip
         * matches everything below. */
        if (t->domain == AF_INET6)
            continue;
#endif
        /* Ingress matches the bound address, not the per-send egress
         * address in local_ip: a wildcard (or unbound) socket receives
         * replies to pings sent through any interface. */
        if (t->bound_local_ip != IPADDR_ANY && t->bound_local_ip != dst_ip)
            continue;
        if (t->src_port != 0 && t->src_port != echo_id)
            continue;
        if (t->remote_ip != 0 && t->remote_ip != src_ip)
            continue;
        if ((int)frame_len < ee16(icmp->ip.len) + ETH_HEADER_LEN)
            continue;
        if (fifo_push(&t->sock.udp.rxbuf, icmp, frame_len) == 0) {
            t->last_pkt_ttl = icmp->ip.ttl;
            t->events |= CB_EVENT_READABLE;
        }
    }
}

static void icmp_try_deliver_tcp_error(struct wolfIP *s,
                                       const struct wolfIP_icmp_packet *icmp)
{
    const struct wolfIP_ip_wire *orig_ip;
    const uint8_t *orig_tcp;
    uint16_t src_port, dst_port;
    uint32_t icmp_len;
    uint32_t avail;
    uint32_t orig_hlen;
    int i;

    if (!s || !icmp)
        return;
    if ((icmp->type != ICMP_DEST_UNREACH) && (icmp->type != ICMP_TTL_EXCEEDED))
        return;

    icmp_len = (uint32_t)(ee16(icmp->ip.len) - IP_HEADER_LEN);
    if (icmp_len <= ICMP_HEADER_LEN)
        return;
    avail = icmp_len - ICMP_HEADER_LEN;
    if (avail < IP_HEADER_LEN)
        return;

    orig_ip = (const struct wolfIP_ip_wire *)((const uint8_t *)icmp +
            sizeof(struct wolfIP_icmp_packet));
    orig_hlen = (uint32_t)((orig_ip->ver_ihl & 0x0FU) << 2);
    if (orig_hlen < IP_HEADER_LEN || orig_hlen > avail)
        return;
    if (orig_ip->proto != WI_IPPROTO_TCP)
        return;
    if (avail < (orig_hlen + 8U))
        return;

    orig_tcp = ((const uint8_t *)orig_ip) + orig_hlen;
    memcpy(&src_port, orig_tcp, sizeof(src_port));
    memcpy(&dst_port, orig_tcp + sizeof(src_port), sizeof(dst_port));
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];

        if (t->proto != WI_IPPROTO_TCP)
            continue;
        if (t->sock.tcp.state == TCP_CLOSED || t->sock.tcp.state == TCP_LISTEN)
            continue;
        if (t->local_ip != ee32(orig_ip->src) || t->remote_ip != ee32(orig_ip->dst))
            continue;
        if (t->src_port != ee16(src_port) || t->dst_port != ee16(dst_port))
            continue;

        if (icmp->type == ICMP_DEST_UNREACH) {
            if (icmp->code == ICMP_FRAG_NEEDED) {
                uint16_t next_hop_mtu = 0;

                memcpy(&next_hop_mtu, &icmp->unused[2], sizeof(next_hop_mtu));
                next_hop_mtu = ee16(next_hop_mtu);
                /* RFC 879 / RFC 9293 §3.7.1: IPv4 default MSS is 536; ignore
                 * any PTB whose next-hop MTU cannot accommodate it.  Rejecting
                 * (rather than clamping) sub-576 MTUs prevents a spoofed ICMP
                 * from dragging a SYN-negotiated peer_mss below 536. */
                if (next_hop_mtu >= (IP_HEADER_LEN + TCP_HEADER_LEN + TCP_DEFAULT_MSS)) {
                    uint16_t new_mss =
                        (uint16_t)(next_hop_mtu - (IP_HEADER_LEN + TCP_HEADER_LEN));

                    if (t->sock.tcp.peer_mss == 0 || new_mss < t->sock.tcp.peer_mss)
                        t->sock.tcp.peer_mss = new_mss;
                }
            } else if (icmp->code == ICMP_PROT_UNREACH ||
                    icmp->code == ICMP_PORT_UNREACH) {
                if (t->sock.tcp.state == TCP_SYN_SENT ||
                        t->sock.tcp.state == TCP_SYN_RCVD) {
                    uint32_t emb_seq, snd_nxt;

                    /* RFC 5927 4.1: only honour the error if the embedded
                     * SEG.SEQ lies within the send window [SND.UNA, SND.NXT).
                     * In SYN_SENT/SYN_RCVD the lone in-flight segment is the
                     * SYN(-ACK), occupying exactly snd_una (seq is not yet
                     * advanced here), so SND.NXT == snd_una + 1. */
                    memcpy(&emb_seq, orig_tcp + 4, sizeof(emb_seq));
                    emb_seq = ee32(emb_seq);
                    snd_nxt = tcp_seq_inc(t->sock.tcp.snd_una, 1);
                    if (tcp_seq_leq(t->sock.tcp.snd_una, emb_seq) &&
                            tcp_seq_lt(emb_seq, snd_nxt)) {
                        if (t->sock.tcp.state == TCP_SYN_RCVD &&
                                t->sock.tcp.is_listener) {
                            /* A passive listener transitions in place to
                             * SYN_RCVD; a hard ICMP error must abort only this
                             * half-open connection, not destroy the listening
                             * socket (RFC 1122 4.2.3.9). Mirror the RST and
                             * control-RTO give-up guards. */
                            tcp_listener_revert_to_listen(t);
                        } else {
                            close_socket(t);
                        }
                    }
                }
            }
        }
        break;
    }
}

#if WOLFIP_RAWSOCKETS
static void raw_try_recv(struct wolfIP *s, unsigned int if_idx, struct wolfIP_ip_packet *ip, uint32_t frame_len)
{
    uint32_t payload_len = frame_len;
    const uint8_t *packet = (const uint8_t *)ip;
    uint32_t ip_len;
#ifdef ETHERNET
    if (frame_len <= ETH_HEADER_LEN)
        return;
    payload_len -= ETH_HEADER_LEN;
    packet += ETH_HEADER_LEN;
#endif
    if (payload_len < IP_HEADER_LEN)
        return;
    ip_len = (uint32_t)ee16(ip->len);
    if (ip_len < IP_HEADER_LEN)
        return;
    if (ip_len > payload_len)
        return;
    payload_len = ip_len;
    for (int i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        struct rawsocket *r = &s->rawsockets[i];
        if (!r->used)
            continue;
        if (r->protocol != 0 && r->protocol != ip->proto)
            continue;
        /* Honour the bind contract, mirroring the TCP/UDP receive paths: a
         * socket bound to a specific local IP or interface must not capture
         * traffic for other destinations or arriving on other interfaces.
         * bound_local_ip == IPADDR_ANY / recv_if_idx == ANY mean "any".
         * recv_if_idx is the ingress bind; if_idx is the egress route and
         * must not restrict reception. */
        if (r->bound_local_ip != IPADDR_ANY && r->bound_local_ip != ee32(ip->dst))
            continue;
        if (r->recv_if_idx != WOLFIP_RAWSOCK_ANY_IF &&
                r->recv_if_idx != (uint8_t)if_idx)
            continue;
        if (fifo_push(&r->rxbuf, (void *)packet, payload_len) == 0) {
            r->last_pkt_ttl = ip->ttl;
            r->events |= CB_EVENT_READABLE;
        }
    }
}
#endif

#if WOLFIP_PACKET_SOCKETS
static void packet_try_recv(struct wolfIP *s, unsigned int if_idx, struct wolfIP_eth_frame *eth, uint32_t frame_len, int match_wildcard)
{
    uint16_t proto = eth->type;
    uint32_t record_len;
    uint8_t record[1 + LINK_MTU];
    int i;

    if (frame_len > LINK_MTU || frame_len == 0)
        return;
    record_len = frame_len + 1;
    record[0] = (uint8_t)if_idx;
    memcpy(record + 1, eth, frame_len);

    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        struct packetsocket *p = &s->packetsockets[i];
        if (!p->used)
            continue;
        if (p->protocol && p->protocol != proto)
            continue;
        if (match_wildcard) {
            /* Deliver to sockets bound to this interface, plus wildcard
             * (sll_ifindex == 0) and unbound (sll_ifindex < 0) listeners. */
            if ((p->bind_addr.sll_ifindex >= 0) &&
                    (unsigned int)p->bind_addr.sll_ifindex != if_idx &&
                    p->bind_addr.sll_ifindex != 0)
                continue;
        } else {
            /* Deliver only to sockets bound explicitly to this interface.
             * Used for the post-VLAN-demux pass so wildcard sockets, which
             * already saw the original tagged frame on the parent, are not
             * delivered the tag-stripped copy a second time. */
            if (p->bind_addr.sll_ifindex < 0 ||
                    (unsigned int)p->bind_addr.sll_ifindex != if_idx)
                continue;
        }
        if (fifo_space(&p->rxbuf) < record_len + sizeof(struct pkt_desc))
            continue;
        if (fifo_push(&p->rxbuf, record, record_len) == 0)
            p->events |= CB_EVENT_READABLE;
    }
}
#endif

/* TCP */
static uint32_t tcp_initial_cwnd(uint32_t peer_rwnd, uint32_t smss)
{
    uint32_t iw10 = smss * 10U;
    uint32_t rwnd_cap = peer_rwnd / 2U;
    uint32_t min_cwnd = smss * 2U;

    /* Intentional deviation from pure RFC 6928 IW10: cap the initial cwnd to
     * min(10*SMSS, max(2*SMSS, peer_rwnd/2)). This retains an IW10 upper bound
     * while avoiding a dead cwnd when the peer advertises a zero or tiny
     * receive window; actual sending remains separately bounded by peer_rwnd. */
    if (rwnd_cap < min_cwnd)
        rwnd_cap = min_cwnd;
    return (rwnd_cap < iw10) ? rwnd_cap : iw10;
}

static uint32_t tcp_initial_ssthresh(uint32_t peer_rwnd)
{
    return (peer_rwnd < TXBUF_SIZE) ? peer_rwnd : TXBUF_SIZE;
}

/* A free slot whose descriptor the application still holds is taken last. */
static int tcp_free_slot(struct wolfIP *s)
{
    int i;
    int held = -1;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        if (s->tcpsockets[i].proto != 0)
            continue;
        if (!s->tcp_gen[i].open)
            return i;
        if (held < 0)
            held = i;
    }
    return held;
}

static struct tsocket *tcp_new_socket(struct wolfIP *s)
{
    struct tsocket *t;
    int i;
    int pick;
    tcp_reclaim_if_full(s);
    pick = tcp_free_slot(s);
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        t = &s->tcpsockets[i];
        if (i == pick) {
            /* A descriptor still open on a slot the stack freed is stale now. */
            if (s->tcp_gen[i].open)
                sock_gen_next(&s->tcp_gen[i]);
            t->proto = WI_IPPROTO_TCP;
            t->S = s;
            /* A callback registered through a stale descriptor may sit in a free slot. */
            t->callback = NULL;
            t->callback_arg = NULL;
            t->events = 0;
            t->if_idx = 0;
            t->sock.tcp.state = TCP_CLOSED;
            t->sock.tcp.rto = TCP_RTO_MIN_MS;
            t->sock.tcp.rtt = 0;
            t->sock.tcp.srtt = 0;
            t->sock.tcp.rttvar = 0;
            t->sock.tcp.rto_initialized = 0;
            t->sock.tcp.rto_backoff = 0;
            t->sock.tcp.tmr_persist = NO_TIMER;
            t->sock.tcp.bytes_in_flight = 0;
            t->sock.tcp.snd_una = t->sock.tcp.seq;
            t->sock.tcp.recovery_point = t->sock.tcp.snd_una;
            t->sock.tcp.dup_acks = 0;
            t->sock.tcp.fast_recovery = 0;
            t->sock.tcp.early_rexmit_done = 0;
            t->sock.tcp.persist_backoff = 0;
            t->sock.tcp.persist_active = 0;
            t->sock.tcp.persist_probe_sent = 0;
            t->sock.tcp.ctrl_rto_retries = 0;
            t->sock.tcp.ctrl_rto_active = 0;
            t->sock.tcp.last_early_rexmit_ack = 0;
            t->sock.tcp.peer_rwnd = 0xFFFF;
            t->sock.tcp.cwnd = tcp_initial_cwnd(t->sock.tcp.peer_rwnd, tcp_cc_mss(t));
            t->sock.tcp.ssthresh = tcp_initial_ssthresh(t->sock.tcp.peer_rwnd);
            t->sock.tcp.peer_mss = TCP_DEFAULT_MSS;
            t->sock.tcp.snd_wscale = 0;
            t->sock.tcp.ws_enabled = 0;
            t->sock.tcp.ts_enabled = 0;
            t->sock.tcp.ts_recent_valid = 0;
            t->sock.tcp.sack_offer = 1;
            t->sock.tcp.sack_permitted = 0;
            t->sock.tcp.rx_sack_count = 0;
            t->sock.tcp.peer_sack_count = 0;
            memset(t->sock.tcp.ooo, 0, sizeof(t->sock.tcp.ooo));
            {
#if RXBUF_SIZE > 0xFFFF
                uint32_t space = RXBUF_SIZE;
                uint8_t shift = 0;
                while (shift < 14 && (space >> shift) > 0xFFFF)
                    shift++;
                t->sock.tcp.rcv_wscale = shift;
#else
                t->sock.tcp.rcv_wscale = 0;
#endif
            }
            /* We always include WS in the initial SYN (shift may be 0), so
             * mark that we offered it to accept the peer's WS in SYN-ACK. */
            t->sock.tcp.ws_offer = 1;
            t->sock.tcp.ts_offer = 1;

            queue_init(&t->sock.tcp.rxbuf, t->rxmem, RXBUF_SIZE, 0);
            fifo_init(&t->sock.tcp.txbuf, t->txmem, TXBUF_SIZE);
            return t;
        }
    }
    return NULL;
}

/* Receiver-side SWS avoidance (RFC 9293 3.8.6.2.2, MUST-39): the right window
 * edge advertised last is kept fixed as the application drains the receive
 * buffer, and only advances once min(RCV.BUFF/2, Eff.snd.MSS) bytes are free
 * beyond it. Only tracked in states that accept data. */
static int tcp_rcv_edge_tracked(const struct tsocket *t)
{
    return t->sock.tcp.state == TCP_ESTABLISHED ||
           t->sock.tcp.state == TCP_FIN_WAIT_1 ||
           t->sock.tcp.state == TCP_FIN_WAIT_2 ||
           t->sock.tcp.state == TCP_CLOSE_WAIT;
}

static uint16_t tcp_calc_win(const struct tsocket *t, uint8_t apply_wscale)
{
    uint32_t space = queue_space((struct queue *)&t->sock.tcp.rxbuf);
    uint8_t shift = (apply_wscale && t->sock.tcp.ws_enabled) ? t->sock.tcp.rcv_wscale : 0;
    uint32_t win;
    if (t->sock.tcp.rcv_edge_valid && tcp_rcv_edge_tracked(t)) {
        uint32_t held = t->sock.tcp.rcv_edge - t->sock.tcp.ack;
        if (held <= space) {
            uint32_t thresh = t->sock.tcp.rxbuf.size / 2;
            if (t->sock.tcp.peer_mss != 0 && t->sock.tcp.peer_mss < thresh)
                thresh = t->sock.tcp.peer_mss;
            if (space - held < thresh) {
                space = held;
                /* Round up to the scale granularity so the advertised right
                 * edge is not pulled left (RFC 9293 3.8.6, SHLD-14). */
                if (shift)
                    space = (space + (1U << shift) - 1U) & ~((1U << shift) - 1U);
            }
        }
    }
    win = space >> shift;
    if (win > 0xFFFF)
        win = 0xFFFF;
    return (uint16_t)win;
}

/* Window to put in an outgoing segment; records the advertised right edge. */
static uint16_t tcp_adv_win(struct tsocket *t, uint8_t apply_wscale)
{
    uint16_t win = tcp_calc_win(t, apply_wscale);
    uint8_t shift = (apply_wscale && t->sock.tcp.ws_enabled) ? t->sock.tcp.rcv_wscale : 0;
    t->sock.tcp.rcv_edge_valid = tcp_rcv_edge_tracked(t);
    t->sock.tcp.rcv_edge = t->sock.tcp.ack + ((uint32_t)win << shift);
    return win;
}

/* Window for a segment carrying an older ack: the right edge is kept, rounded
 * up to the scale unit as in tcp_calc_win, and recorded if it grew. */
static uint16_t tcp_win_at_ack(struct tsocket *t, uint32_t ack, uint16_t win)
{
    uint8_t shift = t->sock.tcp.ws_enabled ? t->sock.tcp.rcv_wscale : 0;
    uint32_t w = win;
    uint32_t edge;

    if (tcp_seq_lt(ack, t->sock.tcp.ack))
        w += (t->sock.tcp.ack - ack + (1U << shift) - 1U) >> shift;
    if (w > 0xFFFF)
        w = 0xFFFF;
    edge = ack + (w << shift);
    if (t->sock.tcp.rcv_edge_valid && tcp_seq_lt(t->sock.tcp.rcv_edge, edge))
        t->sock.tcp.rcv_edge = edge;
    return (uint16_t)w;
}

static int tcp_segment_acceptable(const struct tsocket *t,
        const struct wolfIP_tcp_seg *tcp, uint32_t tcplen)
{
    uint32_t rcv_nxt = t->sock.tcp.ack;
    uint32_t rcv_wnd = queue_space((struct queue *)&t->sock.tcp.rxbuf);
    uint32_t seg_seq = ee32(tcp->seq);
    uint32_t seg_len = tcplen +
        ((tcp->flags & TCP_FLAG_SYN) ? 1U : 0U) +
        ((tcp->flags & TCP_FLAG_FIN) ? 1U : 0U);

    if (seg_len == 0U) {
        if (rcv_wnd == 0U)
            return seg_seq == rcv_nxt;
        return tcp_seq_leq(rcv_nxt, seg_seq) &&
            tcp_seq_lt(seg_seq, tcp_seq_inc(rcv_nxt, rcv_wnd));
    }

    if (rcv_wnd == 0U)
        return 0;

    return ((tcp_seq_leq(rcv_nxt, seg_seq) &&
             tcp_seq_lt(seg_seq, tcp_seq_inc(rcv_nxt, rcv_wnd))) ||
            (tcp_seq_leq(rcv_nxt, tcp_seq_inc(seg_seq, seg_len - 1U)) &&
             tcp_seq_lt(tcp_seq_inc(seg_seq, seg_len - 1U),
                 tcp_seq_inc(rcv_nxt, rcv_wnd))));
}

struct tcp_parsed_opts {
    uint8_t mss_found;
    uint16_t mss;
    uint8_t ws_found, ws_shift;
    uint8_t sack_permitted;
    uint8_t sack_count;
    struct tcp_sack_block sack[TCP_SACK_MAX_BLOCKS];
    uint8_t ts_found;
    uint32_t ts_val, ts_ecr;
};

/* RFC 9293 3.1: the low nibble of the Data Offset byte is Rsrvd and MUST be
 * ignored by receivers. Mask it off before translating the 4-bit word count
 * into bytes. */
static inline uint32_t tcp_data_offset_bytes(uint8_t hlen)
{
    return (uint32_t)((hlen & 0xF0U) >> 2);
}

static void tcp_parse_options(const struct wolfIP_tcp_seg *tcp, uint32_t frame_len,
        struct tcp_parsed_opts *po)
{
    const uint8_t *opt = tcp->data;
    int claimed_opt_len = (int)tcp_data_offset_bytes(tcp->hlen) - TCP_HEADER_LEN;
    int available_bytes = (int)frame_len - (int)sizeof(struct wolfIP_tcp_seg);
    int opt_len;
    const uint8_t *opt_end;

    memset(po, 0, sizeof(*po));
    if (claimed_opt_len <= 0 || available_bytes <= 0)
        return;

    opt_len = (claimed_opt_len < available_bytes) ? claimed_opt_len : available_bytes;
    opt_end = opt + opt_len;

    while (opt < opt_end) {
        uint8_t kind = *opt;
        uint8_t olen;

        if (kind == TCP_OPTION_NOP) {
            opt++;
            continue;
        }
        if (kind == TCP_OPTION_EOO)
            break;
        if (opt + 2 > opt_end)
            break;

        olen = opt[1];
        if (olen < 2 || opt + olen > opt_end)
            break;

        if (kind == TCP_OPTION_WS && olen == TCP_OPTION_WS_LEN) {
            uint8_t shift = opt[2];
            if (shift > 14)
                shift = 14;
            po->ws_shift = shift;
            po->ws_found = 1;
        } else if (kind == TCP_OPTION_MSS && olen == TCP_OPTION_MSS_LEN) {
            uint16_t mss;
            memcpy(&mss, opt + 2, sizeof(mss));
            mss = ee16(mss);
            if (mss > 0) {
                /* Keep the advertised value as-is: it is the peer's
                 * commitment about what it will receive (RFC 9293 §3.7.1),
                 * and the effective send MSS must not exceed it. The 536
                 * default is applied by the caller only when no MSS option
                 * is present. */
                po->mss = mss;
                po->mss_found = 1;
            }
        } else if (kind == TCP_OPTION_SACK_PERMITTED &&
                olen == TCP_OPTION_SACK_PERMITTED_LEN) {
            po->sack_permitted = 1;
        } else if (kind == TCP_OPTION_SACK && olen >= 10 &&
                ((olen - 2) % 8) == 0) {
            int i;
            int blocks = (olen - 2) / 8;
            for (i = 0; i < blocks && po->sack_count < TCP_SACK_MAX_BLOCKS; i++) {
                uint32_t left, right;
                memcpy(&left, opt + 2 + (i * 8), sizeof(left));
                memcpy(&right, opt + 2 + (i * 8) + 4, sizeof(right));
                left = ee32(left);
                right = ee32(right);
                if (tcp_seq_lt(left, right)) {
                    po->sack[po->sack_count].left = left;
                    po->sack[po->sack_count].right = right;
                    po->sack_count++;
                }
            }
        } else if (kind == TCP_OPTION_TS && olen == TCP_OPTION_TS_LEN) {
            uint32_t val, ecr;
            memcpy(&val, opt + 2, sizeof(val));
            memcpy(&ecr, opt + 6, sizeof(ecr));
            po->ts_val = ee32(val);
            po->ts_ecr = ee32(ecr);
            po->ts_found = 1;
        }
        opt += olen;
    }
}

static void tcp_sort_sack_blocks(struct tcp_sack_block *blocks, uint8_t count)
{
    uint8_t i, j;
    /* Small fixed-size sort (n <= 4) to normalize interval order before merge. */
    for (i = 0; i < count; i++) {
        for (j = (uint8_t)(i + 1); j < count; j++) {
            if (tcp_seq_lt(blocks[j].left, blocks[i].left)) {
                struct tcp_sack_block tmp = blocks[i];
                blocks[i] = blocks[j];
                blocks[j] = tmp;
            }
        }
    }
}

static uint8_t tcp_merge_sack_blocks(struct tcp_sack_block *blocks, uint8_t count)
{
    uint8_t i, out = 0;
    if (count == 0)
        return 0;
    /* Convert arbitrary block order/shape into canonical non-overlapping ranges:
     * - overlap: merge into one range
     * - adjacency: merge into one range (continuous received bytes)
     * - gap: keep as separate ranges */
    tcp_sort_sack_blocks(blocks, count);
    for (i = 1; i < count; i++) {
        if (tcp_seq_lt(blocks[i].left, blocks[out].right)) {
            if (!tcp_seq_leq(blocks[i].right, blocks[out].right))
                blocks[out].right = blocks[i].right;
        } else if (blocks[i].left == blocks[out].right) {
            blocks[out].right = blocks[i].right;
        } else {
            out++;
            blocks[out] = blocks[i];
        }
    }
    return (uint8_t)(out + 1);
}

static void tcp_rebuild_rx_sack(struct tsocket *t, uint32_t trig_seq,
        uint32_t trig_len)
{
    struct tcp_sack_block blocks[TCP_OOO_MAX_SEGS + 1];
    uint8_t i, count = 0;

    /* RFC 2018 model:
     * - Cumulative ACK (RCV.NXT) reports the longest contiguous prefix.
     * - SACK blocks report additional non-contiguous data already received.
     *
     * We derive SACK state from the local out-of-order cache every time the
     * cache changes so ACK generation can advertise current "received islands"
     * without tracking a second independent data structure. */
    for (i = 0; i < TCP_OOO_MAX_SEGS; i++) {
        if (!t->sock.tcp.ooo[i].used || t->sock.tcp.ooo[i].len == 0)
            continue;
        blocks[count].left = t->sock.tcp.ooo[i].seq;
        blocks[count].right = tcp_seq_inc(t->sock.tcp.ooo[i].seq,
                t->sock.tcp.ooo[i].len);
        count++;
    }
    /* RFC 2018 sec.8: the triggering segment is reported even when it could not
     * be cached. If it is cached it lies inside a block above and merges away. */
    if (trig_len != 0U) {
        blocks[count].left = trig_seq;
        blocks[count].right = tcp_seq_inc(trig_seq, trig_len);
        count++;
    }
    count = tcp_merge_sack_blocks(blocks, count);
    t->sock.tcp.rx_sack_count = 0;
    while (count > 0 && t->sock.tcp.rx_sack_count < TCP_SACK_MAX_BLOCKS) {
        count--;
        t->sock.tcp.rx_sack[t->sock.tcp.rx_sack_count++] = blocks[count];
    }

    /* RFC 2018 sec.4 (2): the first SACK block MUST contain the segment that
     * triggered this ACK (unless that segment advanced the cumulative ACK, in
     * which case the caller passes trig_len == 0). The loop above leaves blocks
     * in descending-sequence order, so the triggering island can be anywhere;
     * move the merged block holding it to the front. This also guarantees it
     * survives truncation when the TCP option lacks room for every block. */
    if (trig_len != 0U) {
        for (i = 0; i < t->sock.tcp.rx_sack_count; i++) {
            struct tcp_sack_block *b = &t->sock.tcp.rx_sack[i];
            if (tcp_seq_leq(b->left, trig_seq) && tcp_seq_lt(trig_seq, b->right)) {
                struct tcp_sack_block first = t->sock.tcp.rx_sack[i];
                uint8_t j;
                for (j = i; j > 0; j--)
                    t->sock.tcp.rx_sack[j] = t->sock.tcp.rx_sack[j - 1];
                t->sock.tcp.rx_sack[0] = first;
                break;
            }
        }
    }
}

/* Nonzero when the OOO cache already holds every byte of [seq, seq + len). */
static int tcp_ooo_covered(const struct tsocket *t, uint32_t seq,
        uint32_t len)
{
    uint32_t end = tcp_seq_inc(seq, len);
    int progressed = 1;
    uint8_t i;

    while (progressed && tcp_seq_lt(seq, end)) {
        progressed = 0;
        for (i = 0; i < TCP_OOO_MAX_SEGS; i++) {
            const struct tcp_ooo_seg *o = &t->sock.tcp.ooo[i];
            uint32_t o_end = tcp_seq_inc(o->seq, o->len);
            if (o->used && tcp_seq_leq(o->seq, seq) &&
                    tcp_seq_lt(seq, o_end)) {
                seq = o_end;
                progressed = 1;
            }
        }
    }
    return !tcp_seq_lt(seq, end);
}

static int tcp_store_ooo_segment(struct tsocket *t, const uint8_t *data,
        uint32_t seq, uint32_t len)
{
    uint8_t i;
    int slot = -1;

    /* Store out-of-order payload exactly as received so it can be promoted when
     * holes close and reflected in outgoing SACK blocks.
     *
     * Policy here is intentionally simple (bounded cache, no complex reassembly):
     * - exact duplicate (same seq/len): refresh payload in-place
     * - first free slot: insert new OOO segment
     * - cache full: reject (caller still ACKs; peer will retransmit)
     *
     * SACK block generation is rebuilt from cache state after each update. */
    if (len == 0 || len > TCP_MSS_MAX)
        return -1;
    for (i = 0; i < TCP_OOO_MAX_SEGS; i++) {
        if (!t->sock.tcp.ooo[i].used) {
            if (slot < 0)
                slot = (int)i;
            continue;
        }
        /* Overlapping range (including an exact duplicate): coalesce into this
         * slot rather than consuming another. Otherwise an attacker injecting
         * distinct (seq,len) pairs over the same bytes - or a peer that
         * re-segments retransmissions - could occupy every slot with overlapping
         * data and starve later legitimate OOO segments. The union of the two
         * ranges is stored in place (incoming bytes win in the overlap) when it
         * fits one slot; if it would not fit, fall through and keep them as
         * separate slots (tcp_consume_ooo coalesces them on promotion). */
        {
            uint32_t cur_seq = t->sock.tcp.ooo[i].seq;
            uint32_t cur_len = t->sock.tcp.ooo[i].len;
            uint32_t end_new = tcp_seq_inc(seq, len);
            uint32_t end_cur = tcp_seq_inc(cur_seq, cur_len);
            if (tcp_seq_lt(seq, end_cur) && tcp_seq_lt(cur_seq, end_new)) {
                uint32_t u_start = tcp_seq_lt(seq, cur_seq) ? seq : cur_seq;
                uint32_t u_end = tcp_seq_lt(end_cur, end_new) ? end_new : end_cur;
                uint32_t u_len = (uint32_t)tcp_seq_diff(u_end, u_start);
                if (u_len <= TCP_MSS_MAX) {
                    uint8_t *buf = t->sock.tcp.ooo[i].data;
                    uint32_t cur_off = (uint32_t)tcp_seq_diff(cur_seq, u_start);
                    uint32_t new_off = (uint32_t)tcp_seq_diff(seq, u_start);
                    if (cur_off != 0)
                        memmove(buf + cur_off, buf, cur_len);
                    memcpy(buf + new_off, data, len);
                    t->sock.tcp.ooo[i].seq = u_start;
                    t->sock.tcp.ooo[i].len = u_len;
                    tcp_rebuild_rx_sack(t, u_start, u_len);
                    return 0;
                }
            }
        }
    }
    if (slot < 0)
        return -1;
    /* New out-of-order range. */
    t->sock.tcp.ooo[slot].used = 1;
    t->sock.tcp.ooo[slot].seq = seq;
    t->sock.tcp.ooo[slot].len = len;
    memcpy(t->sock.tcp.ooo[slot].data, data, len);
    tcp_rebuild_rx_sack(t, seq, len);
    return 0;
}

static void tcp_consume_ooo(struct tsocket *t)
{
    /* Promote out-of-order data into the in-order RX queue whenever holes close.
     *
     * Expected receiver behavior (RFC 793 + RFC 2018):
     * 1) ACK stays at first missing byte (RCV.NXT) until hole is filled.
     * 2) Once a segment starts at ACK, it becomes contiguous and ACK advances.
     * 3) Advancing ACK may make more cached OOO data contiguous; continue until
     *    no more progress is possible.
     *
     * This function applies that loop to a bounded OOO cache. */
    int progressed = 1;
    while (progressed) {
        uint8_t i;
        progressed = 0;
        for (i = 0; i < TCP_OOO_MAX_SEGS; i++) {
            if (!t->sock.tcp.ooo[i].used)
                continue;
            /* ACK may move while we consume entries. Re-normalize each cached
             * segment against current ACK:
             * - fully below ACK: drop (already cumulatively acknowledged),
             * - partially below ACK: trim prefix so segment starts at ACK,
             * - at ACK: eligible for immediate promotion. */
            if (tcp_seq_lt(t->sock.tcp.ooo[i].seq, t->sock.tcp.ack)) {
                uint32_t seg_end = tcp_seq_inc(t->sock.tcp.ooo[i].seq,
                        t->sock.tcp.ooo[i].len);
                if (tcp_seq_leq(seg_end, t->sock.tcp.ack)) {
                    /* Entire block is now behind cumulative ACK. */
                    t->sock.tcp.ooo[i].used = 0;
                    t->sock.tcp.ooo[i].len = 0;
                    progressed = 1;
                    break;
                } else {
                    /* Keep only the still-unacknowledged suffix. */
                    uint32_t trim = (uint32_t)tcp_seq_diff(t->sock.tcp.ack, t->sock.tcp.ooo[i].seq);
                    memmove(t->sock.tcp.ooo[i].data,
                            t->sock.tcp.ooo[i].data + trim,
                            t->sock.tcp.ooo[i].len - trim);
                    t->sock.tcp.ooo[i].seq = t->sock.tcp.ack;
                    t->sock.tcp.ooo[i].len -= trim;
                    progressed = 1;
                    break;
                }
            }
            /* Segment starts exactly at ACK: the hole in front of it is closed.
             * Move payload to RX queue, advance ACK by payload length, and loop
             * again to consume any newly contiguous cached segments. */
            if (t->sock.tcp.ooo[i].seq == t->sock.tcp.ack) {
                if (queue_insert(&t->sock.tcp.rxbuf, t->sock.tcp.ooo[i].data,
                            t->sock.tcp.ooo[i].seq, t->sock.tcp.ooo[i].len) == 0) {
                    t->sock.tcp.ack = tcp_seq_inc(t->sock.tcp.ack, t->sock.tcp.ooo[i].len);
                    t->sock.tcp.ooo[i].used = 0;
                    t->sock.tcp.ooo[i].len = 0;
                    progressed = 1;
                    break;
                }
            }
        }
    }
    /* Rebuild advertised SACK blocks from whatever OOO cache remains after
     * promotion. If all holes closed, this naturally drops SACK reporting.
     * Promotion advances the cumulative ACK, so RFC 2018's "first block holds
     * the triggering segment" rule does not apply here (trig_len == 0). */
    tcp_rebuild_rx_sack(t, 0, 0);
}

static uint8_t tcp_build_ack_options(struct tsocket *t, uint8_t *opt, uint8_t max_len)
{
    struct tcp_opt_ts *ts;
    uint8_t len = 0;

    if (t->sock.tcp.ts_enabled) {
        if (max_len < TCP_OPTION_TS_LEN)
            return 0;
        ts = (struct tcp_opt_ts *)opt;
        ts->opt = TCP_OPTION_TS;
        ts->len = TCP_OPTION_TS_LEN;
        ts->val = ee32(t->S->last_tick & 0xFFFFFFFFU);
        ts->ecr = t->sock.tcp.last_ts;
        len += TCP_OPTION_TS_LEN;
        opt += TCP_OPTION_TS_LEN;
    }

    /* SACK option is sent only after successful negotiation and only while we
     * still hold non-contiguous data above cumulative ACK. */
    if (t->sock.tcp.sack_permitted && t->sock.tcp.rx_sack_count > 0 &&
            max_len >= (uint8_t)(len + 10)) {
        uint8_t blocks = t->sock.tcp.rx_sack_count;
        uint8_t i;
        uint8_t fit = (uint8_t)((max_len - len - 2) / 8);
        if (blocks > fit)
            blocks = fit;
        if (blocks > 0) {
            opt[0] = TCP_OPTION_SACK;
            opt[1] = (uint8_t)(2 + blocks * 8);
            for (i = 0; i < blocks; i++) {
                uint32_t left = ee32(t->sock.tcp.rx_sack[i].left);
                uint32_t right = ee32(t->sock.tcp.rx_sack[i].right);
                memcpy(opt + 2 + i * 8, &left, sizeof(left));
                memcpy(opt + 2 + i * 8 + 4, &right, sizeof(right));
            }
            len = (uint8_t)(len + opt[1]);
            opt += opt[1];
        }
    }

    while ((len % 4) != 0 && len < max_len) {
        *opt++ = TCP_OPTION_NOP;
        len++;
    }
    return len;
}

static int tcp_send_empty_immediate(struct tsocket *t, struct wolfIP_tcp_seg *tcp,
        uint32_t frame_len)
{
    unsigned int tx_if;
    struct wolfIP_ll_dev *ll;

    if (!t || !tcp || frame_len < ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN)
        return -1;

    tx_if = wolfIP_socket_if_idx(t);
    ll = wolfIP_ll_at(t->S, tx_if);
    if (!ll)
        return -1;
#ifdef ETHERNET
    if (TSOCKET_IS_V6(t)) {
        /* Resolved through Neighbor Discovery at the point of transmit. */
    } else if (wolfIP_is_loopback_if(tx_if)) {
        if (t->local_ip == IPADDR_ANY || t->remote_ip == IPADDR_ANY)
            return -1;
        memcpy(t->nexthop_mac, ll->mac, 6);
    } else if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
        ip4 nexthop;

        nexthop = wolfIP_select_nexthop_ex(t->S, &tx_if, t->remote_ip);

        if (arp_lookup(t->S, tx_if, nexthop, t->nexthop_mac) < 0) {
            arp_request(t->S, tx_if, nexthop);
            /* The segment (a pure ACK here) is retryable once the request
             * resolves; report EAGAIN so the caller schedules the retry
             * instead of dropping the segment (F-10261). */
            return -WOLFIP_EAGAIN;
        }
    }
#endif

    tcp->ack = ee32(t->sock.tcp.ack);
    tcp->win = ee16(tcp_adv_win(t, 1));
#if WOLFIP_IPV6
    if (t->peer_is_v6)
        return tcp6_send_seg(t->S, t, tcp, frame_len);
#endif
    ip_output_add_header(t, (struct wolfIP_ip_packet *)tcp, WI_IPPROTO_TCP,
            t->local_ip, t->remote_ip,
            (uint16_t)(frame_len - ETH_HEADER_LEN));
#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(t->S, tx_if))
        eth_output_add_header(t->S, tx_if, t->nexthop_mac, &tcp->ip.eth, ETH_TYPE_IP);
#endif

    if (wolfIP_filter_notify_tcp(WOLFIP_FILT_SENDING, t->S, tx_if, tcp, frame_len,
                          IP_HEADER_LEN) != 0)
        return -1;
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, t->S, tx_if, &tcp->ip, frame_len) != 0)
        return -1;
#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, t->S, tx_if, &tcp->ip.eth, frame_len) != 0)
            return -1;
    }
#endif

    {
        int send_ret = 0;
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
            struct wolfIP_ll_dev *ll_esp = wolfIP_ll_at(t->S, tx_if);
            send_ret = esp_send(t->S, ll_esp, (struct wolfIP_ip_packet *)tcp,
                                (uint16_t)(frame_len - ETH_HEADER_LEN));

            switch (send_ret) {
            case 1: /* send plaintext */
                send_ret = wolfIP_ll_send_frame(t->S, tx_if, tcp, frame_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", send_ret);
            }
        } else {
            send_ret = wolfIP_ll_send_frame(t->S, tx_if, tcp, frame_len);
        }
#else
        send_ret = wolfIP_ll_send_frame(t->S, tx_if, tcp, frame_len);
#endif
        return (send_ret < 0) ? send_ret : 0;
    }
}

/* tcp must have room for sizeof(struct wolfIP_tcp_seg) + TCP_MAX_OPTIONS_LEN. */
static uint32_t tcp_build_empty(struct tsocket *t, struct wolfIP_tcp_seg *tcp,
        uint8_t flags)
{
    uint8_t opt_len;

    memset(tcp, 0, sizeof(struct wolfIP_tcp_seg) + TCP_MAX_OPTIONS_LEN);
    opt_len = tcp_build_ack_options(t, tcp->data, TCP_MAX_OPTIONS_LEN);
    tcp->src_port = ee16(t->src_port);
    tcp->dst_port = ee16(t->dst_port);
    tcp->seq = ee32(t->sock.tcp.seq);
    tcp->ack = ee32(t->sock.tcp.ack);
    tcp->hlen = ((20 + opt_len) << 2) & 0xF0;
    tcp->flags = flags;
    tcp->win = ee16(tcp_adv_win(t, 1));
    tcp->csum = 0;
    tcp->urg = 0;
    return sizeof(struct wolfIP_tcp_seg) + opt_len;
}

static int tcp_send_empty(struct tsocket *t, uint8_t flags)
{
    struct wolfIP_tcp_seg *tcp;
    uint8_t buffer[sizeof(struct wolfIP_tcp_seg) + TCP_MAX_OPTIONS_LEN];
    uint32_t frame_len;
    struct pkt_desc *pending = NULL;
    struct pkt_desc *scan;
    struct wolfIP_tcp_seg *queued;
    uint32_t guard = 0;
    uint32_t budget;

    if (!t)
        return -WOLFIP_EINVAL;
    tcp = (struct wolfIP_tcp_seg *)buffer;
    frame_len = tcp_build_empty(t, tcp, flags);
    if (flags == TCP_FLAG_ACK && t->sock.tcp.rx_sack_count == 0) {
        budget = fifo_desc_budget(&t->sock.tcp.txbuf);
        scan = tcp_find_pending_ack(t, fifo_peek(&t->sock.tcp.txbuf));
        while (scan && guard++ < budget) {
            pending = scan;
            scan = fifo_next(&t->sock.tcp.txbuf, scan);
            if (scan)
                scan = tcp_find_pending_ack(t, scan);
        }
    }
    /* The last queued pure ACK stands in for this one unless this is a
     * duplicate or that ACK already covers two ack advances. */
    if (pending) {
        queued = (struct wolfIP_tcp_seg *)(t->txmem + pending->pos +
                sizeof(*pending));
        if (queued->hlen == tcp->hlen &&
                (queued->ack != tcp->ack || queued->win != tcp->win) &&
                (queued->ack == tcp->ack ||
                 t->sock.tcp.pending_ack_advances < 2)) {
            if (queued->ack != tcp->ack)
                t->sock.tcp.pending_ack_advances++;
            queued->ack = tcp->ack;
            queued->win = tcp->win;
            wolfIP_wake(t->S);
            return 0;
        }
    }
    if (fifo_push(&t->sock.tcp.txbuf, tcp, frame_len) == 0) {
        if (flags == TCP_FLAG_ACK)
            t->sock.tcp.pending_ack_advances = 1;
        wolfIP_wake(t->S);
        return 0;
    }

    /* Pure ACKs have no retransmission path, so do not drop them when the
     * shared data/control TX FIFO is saturated by already queued payload. */
    if (flags == TCP_FLAG_ACK) {
        tcp->seq = ee32(tcp_first_unsent_seq(t));
        return tcp_send_empty_immediate(t, tcp, frame_len);
    }
    return -1;
}

/* Bypasses the TX FIFO, which the caller's teardown reinitialises. */
static int tcp_send_empty_now(struct tsocket *t, uint8_t flags, uint32_t seq)
{
    struct wolfIP_tcp_seg *tcp;
    uint8_t buffer[sizeof(struct wolfIP_tcp_seg) + TCP_MAX_OPTIONS_LEN];
    uint32_t frame_len;

    tcp = (struct wolfIP_tcp_seg *)buffer;
    frame_len = tcp_build_empty(t, tcp, flags);
    tcp->seq = ee32(seq);
    return tcp_send_empty_immediate(t, tcp, frame_len);
}

static int tcp_send_reset_now(struct tsocket *t)
{
    if (!t)
        return -WOLFIP_EINVAL;
    return tcp_send_empty_now(t, TCP_FLAG_RST | TCP_FLAG_ACK, tcp_snd_nxt(t));
}

static void tcp_send_ack(struct tsocket *t)
{
    int ret;

    if (!t)
        return;
    ret = tcp_send_empty(t, TCP_FLAG_ACK);
    if (ret == -WOLFIP_EAGAIN) {
        t->sock.tcp.ack_retry_pending = 1;
        wolfIP_wake(t->S);
    } else if (ret >= 0) {
        t->sock.tcp.ack_retry_pending = 0;
    }
}

static void tcp_send_reset_reply(struct wolfIP *s, unsigned int if_idx,
                                 const struct wolfIP_tcp_seg *in)
{
    uint8_t buffer[sizeof(struct wolfIP_tcp_seg) + sizeof(struct tcp_opt_ts)];
    struct wolfIP_tcp_seg *out = (struct wolfIP_tcp_seg *)buffer;
    union transport_pseudo_header ph;
    uint16_t ip_len;
    uint32_t tcp_hlen;
    uint32_t seg_ack;
    uint32_t opt_len;
    uint32_t out_len;
    uint8_t have_ts = 0;
    uint32_t in_tsval = 0;

    if (in->flags & TCP_FLAG_RST)
        return;

    ip_len = ee16(in->ip.len);
    tcp_hlen = tcp_data_offset_bytes(in->hlen);
    if (tcp_hlen < TCP_HEADER_LEN)
        return;
    if (ip_len < (uint16_t)(IP_HEADER_LEN + tcp_hlen))
        return;

    /* RFC 7323: when the segment that caused this RST carried a Timestamps
     * option, the RST SHOULD carry one too, with TSecr set to the incoming
     * TSval and TSval set to zero, so PAWS-aware peers can apply stricter
     * RST acceptance checks. (A RST we receive is never fed into PAWS state:
     * the RST handler consumes it before any timestamp processing.) */
    if (tcp_hlen > TCP_HEADER_LEN) {
        const uint8_t *opt = in->data;
        const uint8_t *opt_end = opt + (tcp_hlen - TCP_HEADER_LEN);
        while (opt < opt_end) {
            uint8_t kind = *opt;
            uint8_t olen;
            if (kind == TCP_OPTION_EOO)
                break;
            if (kind == TCP_OPTION_NOP) {
                opt++;
                continue;
            }
            if (opt + 2 > opt_end)
                break;
            olen = opt[1];
            if (olen < 2 || opt + olen > opt_end)
                break;
            if (kind == TCP_OPTION_TS && olen == TCP_OPTION_TS_LEN) {
                memcpy(&in_tsval, opt + 2, sizeof(in_tsval));
                in_tsval = ee32(in_tsval);
                have_ts = 1;
            }
            opt += olen;
        }
    }

    opt_len = have_ts ? (uint32_t)sizeof(struct tcp_opt_ts) : 0;
    out_len = sizeof(struct wolfIP_tcp_seg) + opt_len;

    memset(buffer, 0, sizeof(buffer));
    out->src_port = in->dst_port;
    out->dst_port = in->src_port;
    out->hlen = (uint8_t)((TCP_HEADER_LEN + opt_len) << 2);

    if (in->flags & TCP_FLAG_ACK) {
        out->seq = in->ack;
        out->flags = TCP_FLAG_RST;
    } else {
        seg_ack = ee32(in->seq);
        seg_ack = tcp_seq_inc(seg_ack, ip_len - (uint16_t)(IP_HEADER_LEN + tcp_hlen));
        if (in->flags & TCP_FLAG_SYN)
            seg_ack = tcp_seq_inc(seg_ack, 1);
        if (in->flags & TCP_FLAG_FIN)
            seg_ack = tcp_seq_inc(seg_ack, 1);
        out->ack = ee32(seg_ack);
        out->flags = TCP_FLAG_RST | TCP_FLAG_ACK;
    }

    if (have_ts) {
        struct tcp_opt_ts *ts = (struct tcp_opt_ts *)out->data;
        ts->opt = TCP_OPTION_TS;
        ts->len = TCP_OPTION_TS_LEN;
        ts->val = 0; /* TSval = 0 */
        ts->ecr = ee32(in_tsval); /* TSecr = incoming TSval */
        ts->pad = TCP_OPTION_NOP;
        ts->eoo = TCP_OPTION_EOO;
    }

    out->ip.src = in->ip.dst;
    out->ip.dst = in->ip.src;
    out->ip.ver_ihl = 0x45;
    out->ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN + opt_len);
    out->ip.flags_fo = ee16(0x4000U);
    out->ip.ttl = 64;
    out->ip.proto = WI_IPPROTO_TCP;
    out->ip.id = ipcounter_next(s);
    iphdr_set_checksum(&out->ip);

    memset(&ph, 0, sizeof(ph));
    ph.ph.src = out->ip.src;
    ph.ph.dst = out->ip.dst;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(TCP_HEADER_LEN + opt_len);
    out->csum = ee16(transport_checksum(&ph, &out->src_port));

#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
        if (eth_output_add_header(s, if_idx, in->ip.eth.src, &out->ip.eth, ETH_TYPE_IP) != 0)
            return;
    }
#endif
    if (wolfIP_filter_notify_tcp(WOLFIP_FILT_SENDING, s, if_idx, out, out_len,
                          IP_HEADER_LEN) != 0)
        return;
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, if_idx, &out->ip, out_len) != 0)
        return;
#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &out->ip.eth, out_len) != 0)
            return;
    }
#endif
    {
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            struct wolfIP_ll_dev *ll_esp = wolfIP_ll_at(s, if_idx);
            int esp_err = esp_send(s, ll_esp, &out->ip,
                                   (uint16_t)(out_len - ETH_HEADER_LEN));

            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, if_idx, &out->ip, out_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, if_idx, &out->ip, out_len);
        }
#else
        wolfIP_ll_send_frame(s, if_idx, &out->ip, out_len);
#endif
    }
}

static int tcp_send_finack(struct tsocket *t)
{
    if (tcp_send_empty(t, TCP_FLAG_FIN | TCP_FLAG_ACK) < 0)
        return -1;
    t->sock.tcp.last = t->sock.tcp.seq;
    return 0;
}

static int tcp_send_syn(struct tsocket *t, uint8_t flags)
{
    struct wolfIP_tcp_seg *tcp;
    struct tcp_opt_ts *ts;
    struct tcp_opt_mss *mss;
    struct tcp_opt_ws *ws;
    uint8_t *opt;
    uint8_t buffer[sizeof(struct wolfIP_tcp_seg) + TCP_MAX_OPTIONS_LEN];
    uint8_t include_ws = 0;
    uint8_t include_sack = 0;
    uint8_t include_ts = 0;
    uint8_t opt_len = 0;
    uint8_t max_opt_len = 0;
    uint32_t ip_mtu = wolfIP_socket_ip_mtu(t);
    tcp = (struct wolfIP_tcp_seg *)buffer;
    memset(tcp, 0, sizeof(buffer));
    if (flags & TCP_FLAG_SYN) {
        if ((flags & TCP_FLAG_ACK) != 0) {
            /* SYN-ACK: include WS only when enabled on this socket. */
            include_ws = t->sock.tcp.ws_enabled;
            include_sack = t->sock.tcp.sack_permitted;
            include_ts = t->sock.tcp.ts_enabled;
        } else {
            /* Initial SYN: always include WS to allow peer scaling. */
            include_ws = 1;
            include_sack = t->sock.tcp.sack_offer;
            include_ts = t->sock.tcp.ts_offer;
        }
    }
    if (ip_mtu > (IP_HEADER_LEN + TCP_HEADER_LEN)) {
        uint32_t opt_budget = ip_mtu - (IP_HEADER_LEN + TCP_HEADER_LEN);
        if (opt_budget > TCP_MAX_OPTIONS_LEN)
            opt_budget = TCP_MAX_OPTIONS_LEN;
        max_opt_len = (uint8_t)opt_budget;
    }
    tcp->src_port = ee16(t->src_port);
    tcp->dst_port = ee16(t->dst_port);
    tcp->seq = ee32(t->sock.tcp.seq);
    tcp->ack = ee32(t->sock.tcp.ack);
    tcp->flags = flags;
    tcp->win = ee16(tcp_adv_win(t, 0));
    tcp->csum = 0;
    tcp->urg = 0;
    opt = tcp->data;
    if (max_opt_len >= sizeof(*mss)) {
        mss = (struct tcp_opt_mss *)opt;
        mss->opt = TCP_OPTION_MSS;
        mss->len = TCP_OPTION_MSS_LEN;
        mss->mss = ee16((uint16_t)wolfIP_socket_tcp_mss(t));
        opt += sizeof(*mss);
        opt_len += sizeof(*mss);
    }
    if (include_ws &&
            ((uint8_t)((opt_len + sizeof(*ws) + 3U) & ~3U) <= max_opt_len)) {
        ws = (struct tcp_opt_ws *)opt;
        ws->opt = TCP_OPTION_WS;
        ws->len = TCP_OPTION_WS_LEN;
        ws->shift = t->sock.tcp.rcv_wscale;
        opt += sizeof(*ws);
        opt_len += sizeof(*ws);
    }
    if (include_sack &&
            ((uint8_t)((opt_len + TCP_OPTION_SACK_PERMITTED_LEN + 3U) & ~3U) <= max_opt_len)) {
        *opt++ = TCP_OPTION_SACK_PERMITTED;
        *opt++ = TCP_OPTION_SACK_PERMITTED_LEN;
        opt_len += TCP_OPTION_SACK_PERMITTED_LEN;
    }
    if (include_ts &&
            ((uint8_t)((opt_len + sizeof(*ts) + 3U) & ~3U) <= max_opt_len)) {
        ts = (struct tcp_opt_ts *)opt;
        ts->opt = TCP_OPTION_TS;
        ts->len = TCP_OPTION_TS_LEN;
        ts->val = ee32(t->S->last_tick & 0xFFFFFFFFU);
        ts->ecr = t->sock.tcp.last_ts;
        ts->pad = TCP_OPTION_NOP;
        ts->eoo = TCP_OPTION_NOP;
        opt += sizeof(*ts);
        opt_len += sizeof(*ts);
    }
    while ((opt_len % 4) != 0 && opt_len < max_opt_len) {
        *opt++ = TCP_OPTION_NOP;
        opt_len++;
    }
    tcp->hlen = ((20 + opt_len) << 2) & 0xF0;
    if (fifo_push(&t->sock.tcp.txbuf, tcp,
            sizeof(struct wolfIP_tcp_seg) + opt_len) < 0)
        return -1;
    wolfIP_wake(t->S);
    return 0;
}

/* Returns true when handshake/teardown control traffic is outstanding and
 * should be driven by control-RTO retransmission (SYN/SYN-ACK/FIN states). */
static int tcp_ctrl_state_needs_rto(const struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return 0;
    if ((t->sock.tcp.state == TCP_SYN_SENT) ||
            (t->sock.tcp.state == TCP_SYN_RCVD))
        return 1;
    /* In FIN_WAIT_1, CLOSING and LAST_ACK keep data-RTO active while payload
     * is still outstanding. Switch to control-RTO only after data is fully
     * drained and only the FIN/ACK teardown control traffic remains. */
    if (((t->sock.tcp.state == TCP_FIN_WAIT_1) ||
             (t->sock.tcp.state == TCP_CLOSING) ||
             (t->sock.tcp.state == TCP_LAST_ACK)) &&
            (t->sock.tcp.bytes_in_flight == 0) &&
            !tcp_has_pending_unsent_payload((struct tsocket *)t))
        return 1;
    return 0;
}

/* Stop control-RTO retransmission tracking for this socket and reset counters. */
static void tcp_ctrl_rto_stop(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    /* RFC 6298 §5.7: a control timeout (e.g. SYN retransmit) while the
     * base RTO was below 3 s means the first RTT estimate is stale; reset
     * the base to 3 s now that the control sequence is done and data may
     * flow. RTT sampling re-derives the RTO from there. */
    if (t->sock.tcp.ctrl_rto_retries > 0 &&
            t->sock.tcp.rto < TCP_RTO_SYN_INIT_MS) {
        t->sock.tcp.rto = TCP_RTO_SYN_INIT_MS;
    }
    t->sock.tcp.ctrl_rto_active = 0;
    t->sock.tcp.ctrl_rto_retries = 0;
}

/* RFC 6298 §5.5: the RTO is doubled per retransmission timeout but MUST be
 * capped at the maximum timer value G (64 s). */
static uint32_t tcp_backoff_rto_ms(uint32_t rto_ms, uint32_t retries)
{
    uint64_t rto = (uint64_t)rto_ms << retries;
    if (rto > TCP_RTO_BACKOFF_MAX_MS)
        rto = TCP_RTO_BACKOFF_MAX_MS;
    return (uint32_t)rto;
}

/* Arm/re-arm control-RTO timer using exponential backoff over the current base RTO.
 * This path is dedicated to SYN/SYN-ACK/FIN reliability (not data-loss recovery). */
static int tcp_ctrl_rto_start(struct tsocket *t, uint64_t now)
{
    struct wolfIP_timer tmr = {0};
    uint64_t shift_rto;
    if (!t || t->proto != WI_IPPROTO_TCP)
        return 0;
    /* The control RTO takes over the shared timer slot: tcp_rto_cb
     * dispatches on the timeout flags from that same slot, so every flag
     * it replaces must be cleared with the timer it armed. */
    t->sock.tcp.fin_wait_2_timeout_active = 0;
    t->sock.tcp.time_wait_timeout_active = 0;
    t->sock.tcp.preaccept_timeout_active = 0;
    /* Re-arms enter with the flag set by the prior arm: clear it up front
     * so a failed insert cannot leave it set with no timer behind it. */
    t->sock.tcp.ctrl_rto_active = 0;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    shift_rto = tcp_backoff_rto_ms(t->sock.tcp.rto, t->sock.tcp.ctrl_rto_retries);
    tmr.expires = now + shift_rto;
    tmr.arg = t;
    tmr.cb = tcp_rto_cb;
    t->sock.tcp.tmr_rto = timers_binheap_insert(&t->S->timers, tmr);
    /* Only mark the control RTO active when the timer actually took a slot:
     * an active flag with no timer behind it would never fire and would
     * suppress every other timeout until a later event cleared it. */
    if (t->sock.tcp.tmr_rto == NO_TIMER) {
        return -1;
    }
    t->sock.tcp.ctrl_rto_active = 1;
    return 0;
}

/* Same disposal the control-RTO retry budget uses when it runs out. */
static void tcp_ctrl_rto_give_up(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    tcp_ctrl_rto_stop(t);
    if (t->sock.tcp.is_listener && t->sock.tcp.state == TCP_SYN_RCVD) {
        tcp_listener_revert_to_listen(t);
    } else {
        t->sock.tcp.state = TCP_CLOSED;
        close_socket(t);
    }
}

static int tcp_close_timeout_start(struct tsocket *t, uint64_t now,
        uint32_t timeout_ms, uint8_t *active)
{
    struct wolfIP_timer tmr = {0};

    /* Cleared up front so a failed insert cannot leave it set. */
    *active = 0;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    tmr.expires = now + timeout_ms;
    tmr.arg = t;
    tmr.cb = tcp_rto_cb;
    t->sock.tcp.tmr_rto = timers_binheap_insert(&t->S->timers, tmr);
    if (t->sock.tcp.tmr_rto == NO_TIMER)
        return -1;
    *active = 1;
    return 0;
}

static int tcp_fin_wait_2_timeout_start(struct tsocket *t, uint64_t now)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return 0;
    return tcp_close_timeout_start(t, now, TCP_FIN_WAIT_2_TIMEOUT_MS,
            &t->sock.tcp.fin_wait_2_timeout_active);
}

static int tcp_time_wait_timeout_start(struct tsocket *t, uint64_t now)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return 0;
    return tcp_close_timeout_start(t, now, TCP_TIME_WAIT_TIMEOUT_MS,
            &t->sock.tcp.time_wait_timeout_active);
}

static int tcp_close_timeout_active(const struct tsocket *t)
{
    return t->sock.tcp.fin_wait_2_timeout_active ||
        t->sock.tcp.time_wait_timeout_active;
}

static void tcp_fin_wait_2_timeout_stop(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    t->sock.tcp.fin_wait_2_timeout_active = 0;
}

static int tcp_preaccept_timeout_start(struct tsocket *t, uint64_t now)
{
    struct wolfIP_timer tmr = {0};

    if (!t || t->proto != WI_IPPROTO_TCP)
        return 0;
    /* Cleared up front so a failed insert cannot leave it set. */
    t->sock.tcp.preaccept_timeout_active = 0;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    tmr.expires = now + TCP_PREACCEPT_TIMEOUT_MS;
    tmr.arg = t;
    tmr.cb = tcp_rto_cb;
    t->sock.tcp.tmr_rto = timers_binheap_insert(&t->S->timers, tmr);
    if (t->sock.tcp.tmr_rto == NO_TIMER)
        return -1;
    t->sock.tcp.preaccept_timeout_active = 1;
    return 0;
}

static void tcp_preaccept_timeout_stop(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (t->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
        t->sock.tcp.tmr_rto = NO_TIMER;
    }
    t->sock.tcp.preaccept_timeout_active = 0;
}

/* Revert a listening socket stuck in a half-open or established connection
 * state back to TCP_LISTEN, clearing the half-open 4-tuple so the port
 * accepts new connections again. Used by the control-RTO expiry, the
 * pre-accept fast-fail timeout, and the accept() recovery path. The socket
 * is reset to the same baseline as a freshly allocated TCP socket:
 * payload descriptors, queued RX data, out-of-order segments and CC state
 * of the dead connection must not leak into the next one (retransmitting
 * stale descriptors would carry dead seqs into the new ACK window). */
static void tcp_listener_revert_to_listen(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    tcp_persist_stop(t);
    tcp_preaccept_timeout_stop(t);
    memset(&t->sock.tcp, 0, sizeof(t->sock.tcp));
    /* A zeroed fifo/queue is not an empty one (size 0, NULL data): re-init
     * the buffer bookkeeping against the socket's storage. */
    fifo_init(&t->sock.tcp.txbuf, t->txmem, TXBUF_SIZE);
    queue_init(&t->sock.tcp.rxbuf, t->rxmem, RXBUF_SIZE, 0);
    t->sock.tcp.state = TCP_LISTEN;
    t->sock.tcp.is_listener = 1;
    t->sock.tcp.seq = wolfIP_getrandom();
    t->sock.tcp.rto = TCP_RTO_MIN_MS;
    t->sock.tcp.peer_rwnd = 0xFFFF;
    t->sock.tcp.cwnd = tcp_initial_cwnd(t->sock.tcp.peer_rwnd, tcp_cc_mss(t));
    t->sock.tcp.ssthresh = tcp_initial_ssthresh(t->sock.tcp.peer_rwnd);
    t->sock.tcp.peer_mss = TCP_DEFAULT_MSS;
    t->sock.tcp.sack_offer = 1;
    /* The receive-window scale we advertise is a property of the socket
     * (RXBUF_SIZE), not of the dead connection: restore it with the offer
     * flags so the baseline matches a freshly allocated socket
     * (tcp_new_socket). Without this the next connection on the port
     * advertises WS shift 0 and caps the receive window at 64KB when
     * RXBUF_SIZE > 0xFFFF. */
#if RXBUF_SIZE > 0xFFFF
    {
        uint32_t space = RXBUF_SIZE;
        uint8_t shift = 0;
        while (shift < 14 && (space >> shift) > 0xFFFF)
            shift++;
        t->sock.tcp.rcv_wscale = shift;
    }
#endif
    t->sock.tcp.ws_offer = 1;
    t->sock.tcp.ts_offer = 1;
    t->remote_ip = 0;
    t->dst_port = 0;
    t->events = 0;
#if WOLFIP_IPV6
    /* The family is a property of the connection, not of the listener: an
     * incoming IPv6 SYN sets peer_is_v6 and remote_ip6 on the listener
     * itself, and leaving them set here made a dual-stack AF_INET6 listener
     * frame the *next* connection's SYN-ACK as IPv6 and send it to the
     * previous peer. Drop the peer outright and put the local address back
     * to what the application bound, exactly as the IPv4 half does below. */
    t->peer_is_v6 = 0;
    ip6_set_unspecified(&t->remote_ip6);
    ip6_copy(&t->local_ip6, &t->bound_local_ip6);
#endif
    if (t->bound_local_ip != IPADDR_ANY) {
        int bound_match = 0;
        unsigned int bound_if = wolfIP_if_for_local_ip(
                t->S, t->bound_local_ip, &bound_match);
        t->if_idx = bound_match ? (uint8_t)bound_if : t->if_idx;
        t->local_ip = t->bound_local_ip;
    }
}

static uint32_t tcp_tx_desc_ip_len(const struct tsocket *t,
        const struct pkt_desc *desc, const struct wolfIP_tcp_seg *seg)
{
    uint32_t seg_ip_len;
    uint32_t seg_hdr_len;

    if (!t || !desc || !seg)
        return 0;
    seg_hdr_len = IP_HEADER_LEN + (uint32_t)(seg->hlen >> 2);
    seg_ip_len = ee16(seg->ip.len);
    if (seg_ip_len != 0)
        return seg_ip_len;
    if (desc->len < (ETH_HEADER_LEN + seg_hdr_len))
        return 0;
    return desc->len - ETH_HEADER_LEN;
}

static uint32_t tcp_tx_desc_payload_len(const struct tsocket *t,
        const struct pkt_desc *desc, const struct wolfIP_tcp_seg *seg)
{
    uint32_t seg_ip_len;
    uint32_t seg_hdr_len;

    if (!t || !desc || !seg)
        return 0;
    seg_ip_len = tcp_tx_desc_ip_len(t, desc, seg);
    seg_hdr_len = IP_HEADER_LEN + (uint32_t)(seg->hlen >> 2);
    if (seg_ip_len <= seg_hdr_len)
        return 0;
    return seg_ip_len - seg_hdr_len;
}

/* Payload of seg not yet acked: an acked persist probe or a partial ACK
 * leaves SND.UNA inside the segment. */
static uint32_t tcp_seg_unacked_len(const struct tsocket *t,
        const struct wolfIP_tcp_seg *seg, uint32_t seg_len)
{
    uint32_t seq = ee32(seg->seq);

    if (tcp_seq_lt(seq, t->sock.tcp.snd_una) &&
            tcp_seq_lt(t->sock.tcp.snd_una, tcp_seq_inc(seq, seg_len)))
        return seg_len - (t->sock.tcp.snd_una - seq);
    return seg_len;
}

/* Whether our FIN has gone out at least once. */
static int tcp_fin_on_wire(const struct tsocket *t)
{
    /* Both states are only entered once our FIN is acked. */
    if (t->sock.tcp.state == TCP_FIN_WAIT_2 ||
            t->sock.tcp.state == TCP_TIME_WAIT)
        return 1;
    return (t->sock.tcp.state == TCP_FIN_WAIT_1 ||
            t->sock.tcp.state == TCP_CLOSING ||
            t->sock.tcp.state == TCP_LAST_ACK) && t->sock.tcp.fin_sent;
}

/* SND.NXT as transmitted: seq runs ahead by queued data and never covers the
 * FIN, and a peer drops an RST below its RCV.NXT without a challenge ACK. */
static uint32_t tcp_snd_nxt(struct tsocket *t)
{
    struct pkt_desc *desc;
    uint32_t guard = 0;
    uint32_t budget;
    uint32_t snd_nxt;
    uint32_t fin_end;

    snd_nxt = t->sock.tcp.snd_una;
    if (t->sock.tcp.state == TCP_SYN_RCVD)
        return tcp_seq_inc(snd_nxt, 1);
    budget = fifo_desc_budget(&t->sock.tcp.txbuf);
    desc = fifo_peek(&t->sock.tcp.txbuf);
    while (desc && guard++ < budget) {
        struct wolfIP_tcp_seg *seg;
        uint32_t seg_end;

        seg = (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
        seg_end = tcp_seq_inc(ee32(seg->seq),
                tcp_tx_desc_payload_len(t, desc, seg));
        if (desc->flags & (PKT_FLAG_SENT | PKT_FLAG_ACKED | PKT_FLAG_RETRANS)) {
            if (tcp_seq_lt(snd_nxt, seg_end))
                snd_nxt = seg_end;
        }
        desc = fifo_next(&t->sock.tcp.txbuf, desc);
    }
    if (tcp_fin_on_wire(t)) {
        fin_end = tcp_seq_inc(t->sock.tcp.last, 1);
        if (tcp_seq_lt(snd_nxt, fin_end))
            snd_nxt = fin_end;
    }
    return snd_nxt;
}

/* Unacked payload of the oldest unsent data segment, 0 when none is queued.
 * ACKED descriptors are done (their cleanup pop runs later in the same
 * tcp_ack() pass), so they are not pending payload. */
static uint32_t tcp_head_unsent_seg_len(struct tsocket *t)
{
    struct pkt_desc *desc;
    uint32_t guard = 0;
    uint32_t budget;

    if (!t)
        return 0;
    budget = fifo_desc_budget(&t->sock.tcp.txbuf);
    desc = fifo_peek(&t->sock.tcp.txbuf);
    while (desc && guard++ < budget) {
        struct wolfIP_tcp_seg *seg;
        uint32_t seg_len;
        seg = (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
        seg_len = tcp_tx_desc_payload_len(t, desc, seg);
        if (seg_len > 0 && !(desc->flags & PKT_FLAG_SENT) &&
                !(desc->flags & PKT_FLAG_ACKED))
            return tcp_seg_unacked_len(t, seg, seg_len);
        desc = fifo_next(&t->sock.tcp.txbuf, desc);
    }
    return 0;
}

static int tcp_has_pending_unsent_payload(struct tsocket *t)
{
    return tcp_head_unsent_seg_len(t) > 0;
}

static uint32_t tcp_persist_interval_ms(const struct tsocket *t)
{
    uint64_t interval = (uint64_t)t->sock.tcp.rto << t->sock.tcp.persist_backoff;
    if (interval < TCP_PERSIST_MIN_MS)
        interval = TCP_PERSIST_MIN_MS;
    if (interval > TCP_PERSIST_MAX_MS)
        interval = TCP_PERSIST_MAX_MS;
    return (uint32_t)interval;
}

static void tcp_persist_stop(struct tsocket *t)
{
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (t->sock.tcp.tmr_persist != NO_TIMER) {
        timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_persist);
        t->sock.tcp.tmr_persist = NO_TIMER;
    }
    t->sock.tcp.persist_backoff = 0;
    t->sock.tcp.persist_active = 0;
    t->sock.tcp.persist_retries = 0;
}

static void tcp_persist_start(struct tsocket *t, uint64_t now)
{
    struct wolfIP_timer tmr = {0};
    uint32_t interval;
    uint32_t head_len;

    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    head_len = tcp_head_unsent_seg_len(t);
    /* Persist only probes a window-blocked queue: no pending payload, or a
     * peer window that already fits the head segment, means data flows. */
    if (head_len == 0 || head_len <= t->sock.tcp.peer_rwnd) {
        tcp_persist_stop(t);
        return;
    }
    if (t->sock.tcp.tmr_persist != NO_TIMER) {
        /* Already armed: keep the existing deadline. flush_tcp_tx() calls
         * this on every poll while the peer window is zero; re-arming here
         * would push the deadline past every poll cadence shorter than
         * TCP_PERSIST_MIN_MS so the probe would never fire. Only
         * tcp_persist_cb() re-arms, after a probe has been sent. */
        return;
    }
    interval = tcp_persist_interval_ms(t);
    tmr.expires = now + interval;
    tmr.arg = t;
    tmr.cb = tcp_persist_cb;
    t->sock.tcp.tmr_persist = timers_binheap_insert(&t->S->timers, tmr);
    /* Only mark persist active when the timer actually took a slot:
     * an active flag with no timer behind it would never fire and would
     * stall the sender on a zero-window peer until a later event cleared
     * it (same guard as the control RTO arm). */
    if (t->sock.tcp.tmr_persist == NO_TIMER) {
        return;
    }
    t->sock.tcp.persist_active = 1;
}

static int tcp_send_zero_wnd_probe(struct tsocket *t)
{
    struct pkt_desc *desc;
    uint32_t guard = 0;
    uint32_t budget;
    uint8_t probe_frame[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN +
                        TCP_MAX_OPTIONS_LEN + 1];
    struct wolfIP_tcp_seg *probe = (struct wolfIP_tcp_seg *)probe_frame;
    uint8_t probe_byte = 0;
    uint8_t probe_flags = TCP_FLAG_ACK;
    uint32_t probe_seq;
    uint32_t probe_off = 0;
    uint8_t opt_len;
    uint32_t frame_len;
    unsigned int tx_if;
    int send_ret = 0;
#ifdef ETHERNET
    ip4 nexthop;
#endif

    if (!t || t->proto != WI_IPPROTO_TCP)
        return -1;
    probe_seq = t->sock.tcp.snd_una;
    budget = fifo_desc_budget(&t->sock.tcp.txbuf);
    desc = fifo_peek(&t->sock.tcp.txbuf);
    while (desc && guard++ < budget) {
        struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
        uint32_t hdr_len = (uint32_t)(seg->hlen >> 2);
        uint32_t seg_len = tcp_tx_desc_payload_len(t, desc, seg);
        uint32_t seg_seq = ee32(seg->seq);
        const uint8_t *payload;
        if (seg_len == 0) {
            desc = fifo_next(&t->sock.tcp.txbuf, desc);
            continue;
        }
        payload = (const uint8_t *)seg->ip.data + hdr_len;
        if (tcp_seq_leq(seg_seq, t->sock.tcp.snd_una) &&
                tcp_seq_lt(t->sock.tcp.snd_una, tcp_seq_inc(seg_seq, seg_len))) {
            probe_seq = t->sock.tcp.snd_una;
            probe_off = probe_seq - seg_seq;
            probe_byte = payload[probe_off];
            if (probe_off + 1U == seg_len)
                probe_flags |= (uint8_t)(seg->flags & TCP_FLAG_PSH);
            break;
        }
        probe_seq = seg_seq;
        probe_off = 0;
        probe_byte = payload[probe_off];
        if (seg_len == 1U)
            probe_flags |= (uint8_t)(seg->flags & TCP_FLAG_PSH);
        break;
    }
    if (!desc)
        return -1;

    memset(probe, 0, sizeof(probe_frame));
    opt_len = tcp_build_ack_options(t, probe->data, TCP_MAX_OPTIONS_LEN);
    probe->src_port = ee16(t->src_port);
    probe->dst_port = ee16(t->dst_port);
    probe->seq = ee32(probe_seq);
    probe->ack = ee32(t->sock.tcp.ack);
    probe->hlen = ((20 + opt_len) << 2) & 0xF0;
    probe->flags = probe_flags;
    probe->win = ee16(tcp_adv_win(t, 1));
    probe->data[opt_len] = probe_byte;
    frame_len = ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + opt_len + 1;

    tx_if = wolfIP_socket_if_idx(t);
#if WOLFIP_IPV6
    if (t->peer_is_v6)
        return (tcp6_send_seg(t->S, t, probe, frame_len) == 0) ? 0 : -1;
#endif
#ifdef ETHERNET
    nexthop = wolfIP_select_nexthop_ex(t->S, &tx_if, t->remote_ip);
    if (wolfIP_is_loopback_if(tx_if)) {
        struct wolfIP_ll_dev *loop = wolfIP_ll_at(t->S, tx_if);
        if (loop)
            memcpy(t->nexthop_mac, loop->mac, 6);
    } else if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
        if (arp_lookup(t->S, tx_if, nexthop, t->nexthop_mac) < 0) {
            arp_request(t->S, tx_if, nexthop);
            return -1;
        }
    }
#endif
    ip_output_add_header(t, (struct wolfIP_ip_packet *)probe, WI_IPPROTO_TCP,
            t->local_ip, t->remote_ip,
            (uint16_t)(IP_HEADER_LEN + TCP_HEADER_LEN + opt_len + 1));
#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(t->S, tx_if))
        eth_output_add_header(t->S, tx_if, t->nexthop_mac, &probe->ip.eth, ETH_TYPE_IP);
#endif

    if (wolfIP_filter_notify_tcp(WOLFIP_FILT_SENDING, t->S, tx_if, probe, frame_len,
                          IP_HEADER_LEN) != 0)
        return -1;
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, t->S, tx_if, &probe->ip, frame_len) != 0)
        return -1;
#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, t->S, tx_if, &probe->ip.eth, frame_len) != 0)
            return -1;
    }
#endif
    {
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
            struct wolfIP_ll_dev *ll_esp = wolfIP_ll_at(t->S, tx_if);
            int esp_err = esp_send(t->S, ll_esp,
                                   (struct wolfIP_ip_packet *)probe,
                                   (uint16_t)(frame_len - ETH_HEADER_LEN));

            switch (esp_err) {
            case 1: /* send plaintext */
                send_ret = wolfIP_ll_send_frame(t->S, tx_if, probe, frame_len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
                return -1;
            }
        } else {
            send_ret = wolfIP_ll_send_frame(t->S, tx_if, probe, frame_len);
        }
#else
        send_ret = wolfIP_ll_send_frame(t->S, tx_if, probe, frame_len);
#endif
    }
    return (send_ret < 0) ? -1 : 0;
}

static void tcp_persist_cb(void *arg)
{
    struct tsocket *t = (struct tsocket *)arg;
    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (t->sock.tcp.state != TCP_ESTABLISHED &&
            t->sock.tcp.state != TCP_CLOSE_WAIT &&
            t->sock.tcp.state != TCP_FIN_WAIT_1 &&
            t->sock.tcp.state != TCP_LAST_ACK &&
            t->sock.tcp.state != TCP_CLOSING) {
        tcp_persist_stop(t);
        return;
    }
    if (t->sock.tcp.peer_rwnd >= tcp_head_unsent_seg_len(t)) {
        tcp_persist_stop(t);
        return;
    }
    if (tcp_send_zero_wnd_probe(t) == 0)
        t->sock.tcp.persist_probe_sent = 1;
    t->sock.tcp.persist_retries++;
    if ((t->sock.tcp.state == TCP_FIN_WAIT_1 ||
             t->sock.tcp.state == TCP_CLOSING ||
             t->sock.tcp.state == TCP_LAST_ACK) &&
            t->sock.tcp.persist_retries >= TCP_PERSIST_MAXRTX) {
        /* Teardown must not be pinnable by a silent peer: release the
         * socket once the unanswered-probe budget runs out. */
        tcp_ctrl_rto_give_up(t);
        return;
    }
    if (t->sock.tcp.persist_backoff < 10)
        t->sock.tcp.persist_backoff++;
    /* The timer that fired is out of the heap; drop the stale handle so
     * tcp_persist_start() re-arms instead of seeing it as armed. */
    t->sock.tcp.tmr_persist = NO_TIMER;
    tcp_persist_start(t, t->S->last_tick);
}

/* Increment a TCP sequence number (wraps at 2^32) */
static inline uint32_t tcp_seq_inc(uint32_t seq, uint32_t n)
{
    if (n > UINT32_MAX - seq)
        return n - (UINT32_MAX - seq) - 1;
    return seq + n;
}

/* Add a segment to the rx buffer for the application to consume */
/* `seg_len` is the payload length, passed in rather than derived from the
 * IP header: for an IPv6 segment this struct is a view onto the TCP header
 * alone and its `ip` member overlaps the IPv6 header, so ip.len is not the
 * segment's. tcp_input_flow() has already computed it from the flow. */
static void tcp_recv_len(struct tsocket *t, struct wolfIP_tcp_seg *seg,
                         uint32_t seg_len)
{
    /* RFC 9293 3.1: mask the reserved nibble before deriving header length so a
     * peer that sets reserved bits cannot shift our payload pointer/length. */
    uint32_t hdr_len = tcp_data_offset_bytes(seg->hlen);
    uint32_t seq = ee32(seg->seq);
    const uint8_t *payload = (uint8_t *)seg->ip.data + hdr_len;
    if ((t->sock.tcp.state != TCP_ESTABLISHED) &&
        (t->sock.tcp.state != TCP_CLOSE_WAIT) &&
        (t->sock.tcp.state != TCP_FIN_WAIT_1) &&
        (t->sock.tcp.state != TCP_FIN_WAIT_2)) {
        return;
    }
    if (seg_len == 0)
        return;
    if (tcp_seq_lt(seq, t->sock.tcp.ack)) {
        uint32_t consumed = (uint32_t)tcp_seq_diff(t->sock.tcp.ack, seq);
        /* Retransmitted/overlapping data below ACK is already delivered.
         * Trim it so only bytes above ACK participate in hole handling. */
        if (consumed >= seg_len) {
            tcp_send_ack(t);
            return;
        }
        seq = tcp_seq_inc(seq, consumed);
        payload += consumed;
        seg_len -= consumed;
    }
    if (seq == t->sock.tcp.ack) {
        if (queue_insert(&t->sock.tcp.rxbuf, (void *)payload, seq, seg_len) < 0) {
            /* Buffer full, dropped. This will send a duplicate ack. */
        } else {
            /* In-order segment: advance cumulative ACK, then repeatedly pull in
             * any cached OOO segments that now become contiguous. */
            t->sock.tcp.ack = tcp_seq_inc(seq, seg_len);
            tcp_consume_ooo(t);
            t->events |= CB_EVENT_READABLE;
            t->sock.tcp.last_data_rx = (uint32_t)t->S->last_tick;
        }
        tcp_send_ack(t);
    } else if (tcp_seq_lt(t->sock.tcp.ack, seq)) {
        int covered = tcp_ooo_covered(t, seq, seg_len);
        /* Hole detected: segment starts above ACK, so cache it as OOO and
         * immediately ACK with SACK blocks describing what we already have. */
        /* A segment that could not be cached is not SACKed: the sender
         * would treat it as received and skip fast retransmit for it. */
        if (tcp_store_ooo_segment(t, payload, seq, seg_len) == 0 && !covered)
            t->sock.tcp.last_data_rx = (uint32_t)t->S->last_tick;
        tcp_send_ack(t);
    }
}

static uint16_t transport_checksum(union transport_pseudo_header *ph, void *_data)
{
    uint64_t sum;

    sum = csum_add(0, (const uint8_t *)ph->buf, sizeof(ph->buf));
    sum = csum_add(sum, (const uint8_t *)_data, ee16(ph->ph.len));
    return csum_fold(sum);
}

static int transport_verify_checksum(union transport_pseudo_header *ph, void *data)
{
    return (transport_checksum(ph, data) == 0) ? 0 : -1;
}

static uint16_t icmp_checksum(struct wolfIP_icmp_packet *icmp, uint16_t len)
{
    return csum_fold(csum_add(0, (const uint8_t *)(&icmp->type), len));
}

static void iphdr_set_checksum(struct wolfIP_ip_packet *ip)
{
    uint32_t ip_hlen = (uint32_t)(ip->ver_ihl & 0x0fU) << 2;
    const uint8_t *ptr = (const uint8_t *)(&ip->ver_ihl);

    if (ip_hlen < IP_HEADER_LEN)
        ip_hlen = IP_HEADER_LEN;

    /* Zero the checksum field before summing (RFC 1071) so the result is
     * correct regardless of any stale value the caller left in ip->csum. This
     * makes the setter idempotent (set/verify always holds) and removes the
     * implicit "caller must clear csum first" precondition. */
    ip->csum = 0;
    ip->csum = ee16(csum_fold(csum_add(0, ptr, ip_hlen)));
}

static int iphdr_verify_checksum(struct wolfIP_ip_packet *ip)
{
    uint32_t ip_hlen;
    const uint8_t *ptr = (const uint8_t *)(&ip->ver_ihl);

    if ((ip->ver_ihl >> 4) != 4)
        return -1;
    ip_hlen = (uint32_t)(ip->ver_ihl & 0x0fU) << 2;
    if (ip_hlen < IP_HEADER_LEN)
        return -1;

    return (csum_fold(csum_add(0, ptr, ip_hlen)) == 0U) ? 0 : -1;
}

#ifdef ETHERNET
static int eth_output_add_header(struct wolfIP *S, unsigned int if_idx,
                                 const uint8_t *dst, struct wolfIP_eth_frame *eth,
        uint16_t type)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(S, if_idx);
    if (!ll)
        return -1;
    if (!dst) {
        /* Arp request, broadcast */
        memset(eth->dst, 0xff, 6);
    } else {
        /* Send to nexthop */
        memcpy(eth->dst, dst, 6);
    }
    memcpy(eth->src, ll->mac, 6);
    eth->type = ee16(type);
    return 0;
}
#endif

#ifdef IP_MULTICAST
static int igmp_send_report(struct wolfIP *s, unsigned int if_idx, ip4 group,
                            uint8_t record_type)
{
    uint8_t frame[ETH_HEADER_LEN + IP_HEADER_LEN + IP_OPTION_ROUTER_ALERT_LEN +
                  IGMPV3_REPORT_HEADER_LEN + IGMPV3_GROUP_RECORD_BASE_LEN];
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)frame;
    uint8_t *iph = frame + ETH_HEADER_LEN;
    uint8_t *igmp;
    struct ipconf *conf;
    uint16_t ip_hlen = IP_HEADER_LEN + IP_OPTION_ROUTER_ALERT_LEN;
    uint16_t igmp_len = IGMPV3_REPORT_HEADER_LEN + IGMPV3_GROUP_RECORD_BASE_LEN;
    uint16_t ip_len = ip_hlen + igmp_len;
    uint16_t id;
#ifdef ETHERNET
    uint8_t mac[6];
#endif

    if (!s || !wolfIP_ip_is_multicast(group))
        return -WOLFIP_EINVAL;
    conf = wolfIP_ipconf_at(s, if_idx);
    if (!conf || conf->ip == IPADDR_ANY)
        return -WOLFIP_EINVAL;
    memset(frame, 0, sizeof(frame));

    iph[0] = 0x46; /* IPv4, 24-byte header with Router Alert option. */
    iph[1] = 0;
    put_be16(iph + 2, ip_len);
    id = ipcounter_next(s);
    memcpy(iph + 4, &id, sizeof(id));
    put_be16(iph + 6, 0);
    iph[8] = 1;
    iph[9] = WI_IPPROTO_IGMP;
    put_be32(iph + 12, conf->ip);
    put_be32(iph + 16, IGMPV3_REPORT_DST);
    iph[20] = 0x94;
    iph[21] = IP_OPTION_ROUTER_ALERT_LEN;
    iph[22] = 0;
    iph[23] = 0;
    put_be16(iph + 10, ip_checksum_buf(iph, ip_hlen));

    igmp = iph + ip_hlen;
    igmp[0] = IGMP_TYPE_V3_MEMBERSHIP_REPORT;
    igmp[1] = 0;
    igmp[4] = 0;
    igmp[5] = 0;
    igmp[6] = 0;
    igmp[7] = 1;
    igmp[8] = record_type;
    igmp[9] = 0;
    igmp[10] = 0;
    igmp[11] = 0;
    put_be32(igmp + 12, group);
    put_be16(igmp + 2, ip_checksum_buf(igmp, igmp_len));

#ifdef ETHERNET
    if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
        mcast_ip_to_eth(IGMPV3_REPORT_DST, mac);
        eth_output_add_header(s, if_idx, mac, &ip->eth, ETH_TYPE_IP);
    }
#endif
#ifdef WOLFIP_ESP
    /* Mirror the ESP-encap pattern used elsewhere (icmp_input,
     * wolfIP_send_ttl_exceeded, wolfIP_poll): if an outbound SA matches the
     * report destination, esp_send wraps and transmits; otherwise it returns
     * 1 and we fall through to the plaintext send. In the common case no SA
     * is configured for 224.0.0.22 so the normal path is unchanged. */
    if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
        int esp_err = esp_send(s, ll, ip, ip_len);

        switch (esp_err) {
        case 1: /* send plaintext */
            return wolfIP_ll_send_frame(s, if_idx, frame, sizeof(frame));
        case 0: /* success */
            return 0;
        default: /* error */
            LOG("esp_send: %d\n", esp_err);
            return -1;
        }
    }
#endif
    return wolfIP_ll_send_frame(s, if_idx, frame, sizeof(frame));
}

/* RFC 3376 §4.1.1: decode the Max Resp Code byte of a query into a Maximum
 * Response Time in milliseconds. Values < 128 are a direct count of tenths of
 * a second (this also covers an IGMPv2 query, whose byte is the Max Resp Time
 * directly, and an IGMPv1 query, whose byte is 0). Values >= 128 carry a
 * floating-point mantissa/exponent: mant|0x10 shifted left by exp+3 tenths. */
static uint32_t igmp_max_resp_ms(uint8_t code)
{
    uint32_t tenths;

    if (code < 128) {
        tenths = code;
    } else {
        uint32_t mant = code & 0x0FU;
        uint32_t exp = (code >> 4) & 0x07U;
        tenths = (mant | 0x10U) << (exp + 3);
    }
    return tenths * 100U;
}

/* Arms a report timer for a membership at the given deadline, returning NO_TIMER when the heap is full. */
static uint32_t igmp_arm_report(struct wolfIP *s, struct wolfIP_mcast_membership *m,
                                uint64_t when, void (*cb)(void *))
{
    struct wolfIP_timer tmr = {0};

    tmr.expires = (when > s->last_tick) ? when : (s->last_tick + 1U);
    tmr.arg = m;
    tmr.cb = cb;
    return (uint32_t)timers_binheap_insert(&s->timers, tmr);
}

/* Timer callback: the random response delay for a membership has elapsed, so
 * emit the deferred Current-State Report. arg is the membership; it carries a
 * back-pointer to the owning stack because the timer API passes only one arg.
 * A membership released during the delay window (refs == 0) is skipped; its
 * timer is cancelled at drop time, so this is belt-and-suspenders. */
static void igmp_report_timer_cb(void *arg)
{
    struct wolfIP_mcast_membership *m = (struct wolfIP_mcast_membership *)arg;

    if (!m)
        return;
    m->tmr_report = NO_TIMER;
    m->report_at = 0;
    if (!m->S || m->refs == 0)
        return;
    (void)igmp_send_report(m->S, m->if_idx, m->group, IGMPV3_REC_MODE_IS_EXCLUDE);
}

static void igmp_unsolicited_timer_cb(void *arg)
{
    struct wolfIP_mcast_membership *m = (struct wolfIP_mcast_membership *)arg;

    if (!m)
        return;
    m->tmr_unsol = NO_TIMER;
    m->unsol_at = 0;
    if (!m->S || m->refs == 0)
        return;
    (void)igmp_send_report(m->S, m->if_idx, m->group, IGMPV3_REC_MODE_IS_EXCLUDE);
}

static void igmp_input(struct wolfIP *s, unsigned int if_idx,
                       struct wolfIP_ip_packet *ip, uint32_t frame_len)
{
    uint16_t ip_len;
    uint16_t igmp_len;
    uint8_t *igmp;
    ip4 group = IPADDR_ANY;
    unsigned int i;

    if (!s || frame_len < ETH_HEADER_LEN + IP_HEADER_LEN + IGMP_HEADER_LEN)
        return;
    ip_len = ee16(ip->len);
    if (ip_len < IP_HEADER_LEN + IGMP_HEADER_LEN ||
            frame_len < (uint32_t)(ETH_HEADER_LEN + ip_len))
        return;
    igmp_len = ip_len - IP_HEADER_LEN;
    igmp = ((uint8_t *)ip) + ETH_HEADER_LEN + IP_HEADER_LEN;
    if (ip_checksum_buf(igmp, igmp_len) != 0)
        return;
    if (igmp[0] != IGMP_TYPE_MEMBERSHIP_QUERY)
        return;
    /* RFC 3376 §4.1.1 / RFC 2236 §2: IGMP messages carry IP TTL 1 and are
     * link-local; a query with any other TTL transited a router and cannot be
     * a legitimate on-link query. Dropping it stops an off-link/spoofed query
     * from soliciting (and thereby disclosing) the host's membership reports. */
    if (ip->ttl != 1)
        return;
    /* RFC 2236 §2 (IGMPv2) and RFC 3376 §4.1 (IGMPv3) both place the Group
     * Address at offset 4 within the message. Read unconditionally so that
     * IGMPv1/v2 group-specific queries (8-byte messages) are not silently
     * treated as general queries. */
    group = get_be32(igmp + 4);
    if (group != IPADDR_ANY && !wolfIP_ip_is_multicast(group))
        return;
    /* RFC 3376 §4.1.2: a general query is addressed to all-hosts (224.0.0.1)
     * and a group-specific query to the group itself. Reject a query sent to
     * any other destination (e.g. our unicast address). */
    {
        ip4 dst = ee32(ip->dst);
        if (dst != IGMP_ALL_HOSTS && dst != group)
            return;
    }

    /* RFC 3376 §5.2: do not answer synchronously. Schedule a Current-State
     * Report after a delay drawn uniformly from (0, Max Resp Time], so many
     * hosts answering one query do not implode, and so an attacker spraying
     * queries cannot force one report per query out of a constrained host. */
    {
        uint32_t max_ms = igmp_max_resp_ms(igmp[1]);

        for (i = 0; i < WOLFIP_MCAST_MEMBERSHIPS; i++) {
            uint32_t delay;

            if (s->mcast[i].refs == 0 || s->mcast[i].if_idx != if_idx)
                continue;
            if (group != IPADDR_ANY && group != s->mcast[i].group)
                continue;
            /* §5.2 rule 1: a query arriving while a response is already pending
             * for this membership schedules nothing further. This coalesces a
             * query flood into a single deferred report per group, a response
             * still owed but not yet armed included. */
            if (s->mcast[i].tmr_report != NO_TIMER || s->mcast[i].report_at != 0)
                continue;
            /* Floor at 1 ms: a zero window (IGMPv1 query) still fires on the
             * next poll, and expires must stay non-zero because the timer heap
             * treats expires == 0 as a cancelled slot. */
            delay = max_ms ? (wolfIP_getrandom() % max_ms) + 1U : 1U;
            s->mcast[i].report_at = s->last_tick + delay;
            s->mcast[i].tmr_report = igmp_arm_report(s, &s->mcast[i],
                    s->mcast[i].report_at, igmp_report_timer_cb);
        }
    }
}

/* Re-arms the deferred query response and the join repeat report for any membership left owing one. */
static void igmp_timer_recover(struct wolfIP *s)
{
    unsigned int i;

    if (!s)
        return;
    for (i = 0; i < WOLFIP_MCAST_MEMBERSHIPS; i++) {
        struct wolfIP_mcast_membership *m = &s->mcast[i];

        if (m->refs == 0)
            continue;
        if (m->report_at != 0 && m->tmr_report == NO_TIMER)
            m->tmr_report = igmp_arm_report(s, m, m->report_at,
                                            igmp_report_timer_cb);
        if (m->unsol_at != 0 && m->tmr_unsol == NO_TIMER)
            m->tmr_unsol = igmp_arm_report(s, m, m->unsol_at,
                                           igmp_unsolicited_timer_cb);
    }
}
#endif

#ifdef  WOLFIP_ESP
#include "src/wolfesp.c"
#endif /* WOLFIP_ESP */

#if WOLFIP_ENABLE_FORWARDING
static int wolfIP_forward_prepare(struct wolfIP *s, unsigned int out_if,
                                  ip4 dest, uint8_t *mac, int *broadcast)
{
#ifdef ETHERNET
    if (!broadcast || !mac)
        return 0;
    if (wolfIP_ll_is_non_ethernet(s, out_if)) {
        *broadcast = 0;
        return 1;
    }
    if (wolfIP_is_loopback_if(out_if)) {
        struct wolfIP_ll_dev *loop = wolfIP_ll_at(s, out_if);
        if (loop)
            memcpy(mac, loop->mac, 6);
        *broadcast = 0;
        return 1;
    }
    if (wolfIP_ip_is_broadcast(s, dest)) {
        *broadcast = 1;
        return 1;
    }
    *broadcast = 0;
    if (arp_lookup(s, out_if, dest, mac) == 0)
        return 1;
    arp_request(s, out_if, dest);
    return 0;
#else
    (void)s;
    (void)out_if;
    (void)dest;
    (void)mac;
    (void)broadcast;
    return 0;
#endif
}

static void wolfIP_forward_packet(struct wolfIP *s, unsigned int out_if,
                                  struct wolfIP_ip_packet *ip, uint32_t len,
                                  const uint8_t *mac, int broadcast)
{
#ifdef ETHERNET
    int drop = 0;
    /* The forwarded datagram keeps its IP options (a router relays the
     * packet as-is; stripping them here would alter the relayed packet),
     * so the filter notify below must read the transport header at the
     * actual IHL, not a fixed 20-byte offset. */
    uint32_t ip_hlen = (uint32_t)(ip->ver_ihl & 0x0fU) << 2;

    if (ip_hlen < IP_HEADER_LEN)
        ip_hlen = IP_HEADER_LEN;
    if (!wolfIP_ll_is_non_ethernet(s, out_if)) {
        if (broadcast)
            eth_output_add_header(s, out_if, NULL, &ip->eth, ETH_TYPE_IP);
        else
            eth_output_add_header(s, out_if, mac, &ip->eth, ETH_TYPE_IP);
    }
    if (ip->proto == WI_IPPROTO_TCP)
        drop = wolfIP_filter_notify_tcp(WOLFIP_FILT_SENDING, s, out_if,
                                        (struct wolfIP_tcp_seg *)ip, len,
                                        ip_hlen);
    else if (ip->proto == WI_IPPROTO_UDP)
        drop = wolfIP_filter_notify_udp(WOLFIP_FILT_SENDING, s, out_if,
                                        (struct wolfIP_udp_datagram *)ip,
                                        len, ip_hlen);
    else if (ip->proto == WI_IPPROTO_ICMP)
        drop = wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, out_if,
                                         (struct wolfIP_icmp_packet *)ip,
                                         len, ip_hlen);
    if (drop != 0)
        return;
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, out_if, ip, len) != 0)
        return;
    if (!wolfIP_ll_is_non_ethernet(s, out_if)) {
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, out_if, &ip->eth, len) != 0)
            return;
    }
    {
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, out_if)) {
            struct wolfIP_ll_dev *ll_esp = wolfIP_ll_at(s, out_if);
            /* Encapsulate the datagram at its declared length; bytes past
             * the IP total length are L2 padding, not payload. */
            int esp_err = esp_send(s, ll_esp, ip, (uint16_t)ee16(ip->len));

            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, out_if, ip, len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, out_if, ip, len);
        }
#else
        wolfIP_ll_send_frame(s, out_if, ip, len);
#endif
    }
#else
    (void)s;
    (void)out_if;
    (void)ip;
    (void)len;
    (void)mac;
    (void)broadcast;
#endif
}
#endif

static int ip_output_add_header(struct tsocket *t, struct wolfIP_ip_packet *ip,
                                uint8_t proto, ip4 src_ip, ip4 dst_ip, uint16_t len)
{
    union transport_pseudo_header ph;
    memset(&ph, 0, sizeof(ph));
    memset(ip, 0, sizeof(struct wolfIP_ip_packet));
    ip->src = ee32(src_ip);
    ip->dst = ee32(dst_ip);
    ip->ver_ihl = 0x45;
    ip->tos = t->tos;
    ip->len = ee16(len);
    ip->flags_fo = (proto == WI_IPPROTO_TCP) ? ee16(0x4000U) : 0;
    ip->ttl = 64;
#ifdef IP_MULTICAST
    if (proto == WI_IPPROTO_UDP && wolfIP_ip_is_multicast(dst_ip))
        ip->ttl = t->sock.udp.mcast_ttl;
#endif
    ip->proto = proto;
    ip->id = ee16(t->S->ipcounter);
    t->S->ipcounter = (uint16_t)(t->S->ipcounter + 1);
    ip->csum = 0;
    iphdr_set_checksum(ip);

    ph.ph.src = ip->src;
    ph.ph.dst = ip->dst;
    ph.ph.zero = 0;
    ph.ph.proto = proto;
    ph.ph.len = ee16(len - IP_HEADER_LEN);
    if (proto == WI_IPPROTO_TCP) {
        struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)ip;
        tcp->csum = 0;
        tcp->csum = ee16(transport_checksum(&ph, &tcp->src_port));
    } else if (proto == WI_IPPROTO_UDP) {
        struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)ip;
        uint16_t udp_csum;
        udp->csum = 0;
        udp_csum = transport_checksum(&ph, &udp->src_port);
        /* RFC 768: a zero checksum means "no checksum computed," so
         * a computed zero must be transmitted as 0xFFFF. */
        udp->csum = ee16(udp_csum ? udp_csum : 0xFFFF);
    } else if (proto == WI_IPPROTO_ICMP) {
        struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)ip;
        icmp->csum = 0;
        icmp->csum = ee16(icmp_checksum(icmp, ee16(ph.ph.len)));
    }
    /* The link-layer header is added by the caller once the egress interface
     * and next-hop MAC are known. Datagram callers fill this in at enqueue
     * time so a queued frame keeps the destination it was sent to; TCP fills
     * it in per segment. */
    return 0;
}

#if WOLFIP_IPV6
/* IPv6 header encapsulation and parsing. Included here, rather than compiled
 * separately, because it needs struct wolfIP and the static checksum,
 * Ethernet and link-layer helpers above - the same arrangement as
 * src/wolfesp.c. Placed after ip_output_add_header() so every helper it uses
 * is already defined. */
#include "src/wolfip6.c"
#endif /* WOLFIP_IPV6 */

/* Parse the timestamp option and update TS.Recent. Returns 0 and fills *po
 * when the option is present, -1 otherwise. */
static int tcp_update_ts_recent(struct tsocket *t,
        const struct wolfIP_tcp_seg *tcp, uint32_t frame_len,
        struct tcp_parsed_opts *po)
{
    tcp_parse_options(tcp, frame_len, po);
    if (!po->ts_found)
        return -1;
    /* RFC 7323 section 4.3 rule (2): TS.Recent is replaced only when the
     * segment's TSval is not older than the stored one and the segment's
     * sequence is at or below the ACK field of the last segment we sent
     * (RCV.NXT here - this stack ACKs immediately, so no delayed-ACK skew).
     * An out-of-order segment (SEQ above the left edge) must not advance
     * TS.Recent: it would corrupt the TSecr echoed per rule (3) and make
     * tcp_paws_check drop the in-order segment that later fills the hole,
     * whose TSval is necessarily lower than the OOO segment's.
     * The first timestamp after negotiation seeds TS.Recent unconditionally:
     * until then there is no reference to compare against. A zeroed last_ts
     * is not a timestamp - treating it as one makes every segment whose
     * TSval sits in the upper half of the 32-bit space look "older" and
     * tcp_paws_check drops the whole data flow after the handshake.
     * last_ts is stored in wire order (it is emitted verbatim as ECR),
     * so compare in host order as tcp_paws_check does: byte-swapped
     * values are not ordered. */
    if (!t->sock.tcp.ts_recent_valid ||
            (!tcp_seq_lt(po->ts_val, ee32(t->sock.tcp.last_ts)) &&
             tcp_seq_leq(ee32(tcp->seq), t->sock.tcp.ack))) {
        t->sock.tcp.last_ts = ee32(po->ts_val);
        t->sock.tcp.ts_recent_valid = 1;
    }
    return 0;
}

/* Process timestamp option, calculate RTT. RFC 7323 section 4.1: the TSecr
 * RTT sample is valid only for an ACK that advances SND.UNA, so callers must
 * use it only from that path; tcp_update_ts_recent() alone is for the rest. */
static int tcp_process_ts(struct tsocket *t, const struct wolfIP_tcp_seg *tcp,
        uint32_t frame_len)
{
    struct tcp_parsed_opts po;
    uint32_t sample;

    if (!t->S)
        return -1;
    if (tcp_update_ts_recent(t, tcp, frame_len, &po) < 0)
        return -1;
    if (po.ts_ecr == 0)
        return -1; /* No echoed timestamp; fall back to coarse RTT. */
    if (po.ts_ecr > t->S->last_tick)
        return -1; /* Echoed timestamp in the future; ignore. */
    sample = (uint32_t)(t->S->last_tick - po.ts_ecr);
    tcp_rto_update_from_sample(t, sample);
    return 0;
}

#define TCP_PAWS_OK 0
#define TCP_PAWS_DROP 1
#define TCP_PAWS_ACK_DROP 2

/* RFC 7323 §3.2 PAWS: if timestamps were negotiated, reject segments
 * that omit the TSopt or carry a stale TSval. */
static int tcp_paws_check(const struct tsocket *t,
        const struct wolfIP_tcp_seg *tcp, uint32_t frame_len)
{
    struct tcp_parsed_opts po;

    if (!t->sock.tcp.ts_enabled || (tcp->flags & TCP_FLAG_RST))
        return TCP_PAWS_OK;
    tcp_parse_options(tcp, frame_len, &po);
    /* Once TSopt is negotiated the peer must carry it in every
     * non-RST segment, so one that arrives without it is
     * dropped silently. */
    if (!po.ts_found)
        return TCP_PAWS_DROP;
    /* Without a stored reference (no peer timestamp seen yet) there is
     * nothing to compare against: accept. */
    if (t->sock.tcp.ts_recent_valid &&
            tcp_seq_lt(po.ts_val, ee32(t->sock.tcp.last_ts)))
        return TCP_PAWS_ACK_DROP;
    return TCP_PAWS_OK;
}

/* Apply RFC6298-style implementation bounds to computed RTO (milliseconds). */
static uint32_t tcp_rto_clamp(uint32_t rto_ms)
{
    if (rto_ms < TCP_RTO_MIN_MS)
        return TCP_RTO_MIN_MS;
    if (rto_ms > TCP_RTO_MAX_MS)
        return TCP_RTO_MAX_MS;
    return rto_ms;
}

/* Update SRTT/RTTVAR/RTO from one RTT sample using RFC6298 fixed-point math.
 * Internal scaling:
 * - srtt   in ms*8
 * - rttvar in ms*4
 * Exposed t->sock.tcp.rtt/rto remain in milliseconds. */
static void tcp_rto_update_from_sample(struct tsocket *t, uint32_t sample_ms)
{
    uint32_t srtt_ms;
    uint32_t rto_ms;
    uint32_t err_ms;

    if (!t || t->proto != WI_IPPROTO_TCP)
        return;
    if (sample_ms == 0)
        sample_ms = 1;

    if (!t->sock.tcp.rto_initialized) {
        t->sock.tcp.srtt = sample_ms << 3;   /* SRTT in ms*8 */
        t->sock.tcp.rttvar = sample_ms << 1; /* RTTVAR in ms*4, initialized to R/2 */
        t->sock.tcp.rto_initialized = 1;
    } else {
        srtt_ms = t->sock.tcp.srtt >> 3;
        if (srtt_ms > sample_ms)
            err_ms = srtt_ms - sample_ms;
        else
            err_ms = sample_ms - srtt_ms;
        t->sock.tcp.rttvar = (3U * t->sock.tcp.rttvar + (err_ms << 2)) >> 2;
        t->sock.tcp.srtt = (7U * t->sock.tcp.srtt + (sample_ms << 3)) >> 3;
    }

    srtt_ms = t->sock.tcp.srtt >> 3;
    rto_ms = srtt_ms + ((t->sock.tcp.rttvar > TCP_RTO_G_MS) ? t->sock.tcp.rttvar : TCP_RTO_G_MS);
    t->sock.tcp.rtt = srtt_ms;
    t->sock.tcp.rto = tcp_rto_clamp(rto_ms);
}

/* Return true if a <= b
 * Take into account wrapping.
 */
static inline int tcp_seq_leq(uint32_t a, uint32_t b)
{
    if (a <= b)
        return (b - a) <= 0x80000000U;
    else
        return (a - b) >= 0x80000000U;
}

static inline int tcp_seq_lt(uint32_t a, uint32_t b)
{
    return (a != b) && tcp_seq_leq(a, b);
}

static int tcp_block_covers_seq(const struct tcp_sack_block *b, uint32_t start,
        uint32_t end)
{
    return tcp_seq_leq(b->left, start) && tcp_seq_leq(end, b->right);
}

static int tcp_is_range_sacked(struct tsocket *t, uint32_t start, uint32_t end)
{
    uint8_t i;
    for (i = 0; i < t->sock.tcp.peer_sack_count; i++) {
        if (tcp_block_covers_seq(&t->sock.tcp.peer_sack[i], start, end))
            return 1;
    }
    return 0;
}

static void tcp_process_sack(struct tsocket *t, const struct wolfIP_tcp_seg *tcp,
        uint32_t frame_len)
{
    struct tcp_parsed_opts po;
    struct tcp_sack_block blocks[TCP_SACK_MAX_BLOCKS];
    uint8_t i, out = 0;

    t->sock.tcp.peer_sack_count = 0;
    if (!t->sock.tcp.sack_permitted)
        return;
    tcp_parse_options(tcp, frame_len, &po);
    if (po.sack_count == 0)
        return;

    for (i = 0; i < po.sack_count && out < TCP_SACK_MAX_BLOCKS; i++) {
        uint32_t left = po.sack[i].left;
        uint32_t right = po.sack[i].right;

        if (!tcp_seq_lt(left, right))
            continue;
        if (tcp_seq_leq(right, t->sock.tcp.snd_una))
            continue;
        if (tcp_seq_leq(t->sock.tcp.seq, left))
            continue;
        if (tcp_seq_lt(left, t->sock.tcp.snd_una))
            left = t->sock.tcp.snd_una;
        if (tcp_seq_lt(t->sock.tcp.seq, right))
            right = t->sock.tcp.seq;
        if (!tcp_seq_lt(left, right))
            continue;
        blocks[out].left = left;
        blocks[out].right = right;
        out++;
    }
    out = tcp_merge_sack_blocks(blocks, out);
    for (i = 0; i < out; i++)
        t->sock.tcp.peer_sack[i] = blocks[i];
    t->sock.tcp.peer_sack_count = out;
}

static void tcp_rto_cb(void *arg);

static int tcp_mark_unsacked_for_retransmit(struct tsocket *t, uint32_t ack)
{
    struct pkt_desc *desc;
    struct pkt_desc *pending;
    uint32_t guard;
    uint32_t budget;
    int cover_found;
    int allow_rescan = 1;

    while (1) {
        desc = fifo_peek(&t->sock.tcp.txbuf);
        pending = NULL;
        guard = 0;
        budget = fifo_desc_budget(&t->sock.tcp.txbuf);
        cover_found = 0;

        while (desc) {
            struct wolfIP_tcp_seg *seg;
            uint32_t seg_len;
            uint32_t seg_start;
            uint32_t seg_end;

            if (guard++ >= budget)
                break;
            seg = (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
            seg_len = tcp_tx_desc_payload_len(t, desc, seg);
            if (seg_len == 0) {
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
                continue;
            }
            seg_start = ee32(seg->seq);
            seg_end = tcp_seq_inc(seg_start, seg_len);
            /* Retransmit even when ACK is in the middle of this segment.
             * Otherwise a lost tail fragment can stall forever while later
             * segments are repeatedly retransmitted. */
            if (tcp_seq_leq(seg_end, ack)) {
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
                continue;
            }
            if (tcp_is_range_sacked(t, seg_start, seg_end)) {
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
                continue;
            }
            if (tcp_seq_leq(seg_start, ack) && tcp_seq_lt(ack, seg_end)) {
                cover_found = 1;
                if (!(desc->flags & PKT_FLAG_SENT)) {
                    /* Hole-covering segment is already queued (or pending retransmit)
                     * but not sent yet: do not jump to newer sequence ranges. */
                    pending = desc;
                    break;
                }
            } else {
                /* Do not retransmit above snd_una/ack while the covering segment
                 * is unknown; this prevents getting stuck replaying later data. */
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
                continue;
            }
            if ((desc->flags & PKT_FLAG_RETRANS) && !(desc->flags & PKT_FLAG_SENT)) {
                /* A lower sequence is already queued for retransmission but not yet
                 * transmitted. Do not mark newer segments before that hole is sent. */
                pending = desc;
                break;
            }
            if (!(desc->flags & PKT_FLAG_SENT)) {
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
                continue;
            }
            /* FIFO order already tracks lowest in-flight sequence first.
             * Select first eligible unsacked segment and defer all others. */
            desc->flags &= ~PKT_FLAG_SENT;
            desc->flags |= PKT_FLAG_RETRANS;
            if (seg_len >= t->sock.tcp.bytes_in_flight)
                t->sock.tcp.bytes_in_flight = 0;
            else
                t->sock.tcp.bytes_in_flight -= seg_len;
            if (tx_has_writable_space(t))
                t->events |= CB_EVENT_WRITABLE;
            return 1;
        }
        if (pending) {
            if (tx_has_writable_space(t))
                t->events |= CB_EVENT_WRITABLE;
            return 1;
        }
        if (!cover_found && allow_rescan && t->sock.tcp.peer_sack_count > 0) {
            /* Scoreboard can become stale/reneged and mask the actual hole.
             * Drop peer SACK state once and rescan without SACK filtering. */
            t->sock.tcp.peer_sack_count = 0;
            allow_rescan = 0;
            continue;
        }
        return 0;
    }
}

/* Check whether the ack acknowledges something we have actually sent: seq
 * runs ahead of SND.NXT by queued data, so bound by the transmitted edge. */
static int tcp_ack_acceptable(struct tsocket *t, uint32_t ack)
{
    /* The persist probe sends the byte at SND.UNA without marking its
     * descriptor SENT, and the peer may accept it. */
    if (t->sock.tcp.persist_probe_sent &&
            ack == tcp_seq_inc(t->sock.tcp.snd_una, 1))
        return 1;
    return tcp_seq_leq(ack, tcp_snd_nxt(t));
}

/* Check whether the segment is entitled to update the peer receive window */
static int tcp_window_update_ok(struct tsocket *t,
        const struct wolfIP_tcp_seg *tcp, uint32_t tcplen)
{
    uint32_t seg_ack = ee32(tcp->ack);

    if (t->sock.tcp.state <= TCP_SYN_RCVD)
        return 1;
    if (!(tcp->flags & TCP_FLAG_ACK) || !tcp_segment_acceptable(t, tcp, tcplen))
        return 0;
    return tcp_seq_leq(t->sock.tcp.snd_una, seg_ack) &&
            tcp_ack_acceptable(t, seg_ack);
}

/* Persist probes can deliver a whole segment byte by byte. Retire it when the
 * ACK of a probe reaches its end: it was never SENT, so tcp_ack_len() would
 * leave it at the head of the queue. */
static void tcp_ack_probed_desc(struct tsocket *t, uint32_t ack)
{
    struct pkt_desc *desc = fifo_peek(&t->sock.tcp.txbuf);
    uint32_t budget = fifo_desc_budget(&t->sock.tcp.txbuf);
    uint32_t guard = 0;

    while (desc && guard++ < budget) {
        struct wolfIP_tcp_seg *seg =
            (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
        uint32_t seg_len = tcp_tx_desc_payload_len(t, desc, seg);

        if (seg_len > 0) {
            if (!(desc->flags & PKT_FLAG_SENT) &&
                    tcp_seq_inc(ee32(seg->seq), seg_len) == ack) {
                desc->flags &= ~PKT_FLAG_RETRANS;
                /* No usable time_sent: keep it out of the RTT samples. */
                desc->flags |= PKT_FLAG_ACKED | PKT_FLAG_WAS_RETRANS;
            }
            return;
        }
        desc = fifo_next(&t->sock.tcp.txbuf, desc);
    }
}

/* Receive an ack */
static void tcp_ack_len(struct tsocket *t, const struct wolfIP_tcp_seg *tcp,
                        uint32_t transport_len)
{
    uint32_t ack = ee32(tcp->ack);
    uint32_t fin_acked = tcp_seq_inc(t->sock.tcp.last, 1);
    struct pkt_desc *desc;
    int ack_count = 0;
    int ack_advanced = 0;
    int recovery_partial_ack = 0;
    int recovery_exit_ack = 0;
    uint32_t inflight_pre = t->sock.tcp.bytes_in_flight;

    /* Every caller presents an ACK-flagged segment, so each one is the new
     * "previously received ACK" for dup detection. */
    uint16_t adv_win = ee16(tcp->win);
    int win_changed = (adv_win != t->sock.tcp.last_peer_win);
    t->sock.tcp.last_peer_win = adv_win;

    if (t->sock.tcp.state == TCP_LAST_ACK && tcp_seq_leq(fin_acked, ack)) {
        tcp_ctrl_rto_stop(t);
        t->sock.tcp.state = TCP_CLOSED;
        /* The peer's final ACK tears the socket down here, deep in the RX
         * path, before wolfIP_poll() Step 3 dispatches socket callbacks.
         * Do NOT invoke the user callback from here: a callback that touches
         * the C library (e.g. the FreeRTOS BSD layer's printf -> malloc) adds
         * frames at the bottom of the RX call chain and overflows the poll
         * task stack. Instead defer CB_EVENT_CLOSED delivery and the final
         * close_socket() to Step 3, which dispatches from a shallow stack and
         * then reaps TCP_CLOSED sockets. A caller blocked on the socket close
         * (e.g. the FreeRTOS BSD close()) is woken from there. */
        if (t->callback)
            t->events |= CB_EVENT_CLOSED;
        else
            close_socket(t);
        return;
    }
    if (t->sock.tcp.state == TCP_FIN_WAIT_1 && tcp_seq_leq(fin_acked, ack)) {
        t->sock.tcp.state = TCP_FIN_WAIT_2;
        tcp_ctrl_rto_stop(t);
        t->sock.tcp.last_data_rx = (uint32_t)t->S->last_tick;
        t->sock.tcp.fin_wait_2_entry = (uint32_t)t->S->last_tick;
        if (tcp_fin_wait_2_timeout_start(t, t->S->last_tick) < 0) {
            /* Nothing would bound the wait: close now, deferred as above. */
            t->sock.tcp.state = TCP_CLOSED;
            if (t->callback)
                t->events |= CB_EVENT_CLOSED;
            else
                close_socket(t);
            return;
        }
    }
    if (t->sock.tcp.state == TCP_CLOSING && tcp_seq_leq(fin_acked, ack)) {
        t->sock.tcp.state = TCP_TIME_WAIT;
        tcp_ctrl_rto_stop(t);
        if (tcp_time_wait_timeout_start(t, t->S->last_tick) < 0) {
            tcp_abort(t);
            return;
        }
    }

    tcp_process_sack(t, tcp,
            (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + tcp_data_offset_bytes(tcp->hlen)));
    if (t->sock.tcp.persist_probe_sent &&
            ack == tcp_seq_inc(t->sock.tcp.snd_una, 1))
        tcp_ack_probed_desc(t, ack);
    desc = fifo_peek(&t->sock.tcp.txbuf);
    while ((desc) && (desc->flags & PKT_FLAG_SENT)) {
        struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
        /* ip.len is only set for IPv4 (ip_output_add_header); an IPv6 segment
         * is promoted on the wire and keeps ip.len == 0, so read the length
         * the way the send path does (desc->len fallback) or the subtraction
         * below wraps and a not-yet-acked segment reads as acked. */
        uint32_t seg_len = tcp_tx_desc_ip_len(t, desc, seg) -
                (IP_HEADER_LEN + (seg->hlen >> 2));
        if (seg_len == 0) {
            if (desc == fifo_peek(&t->sock.tcp.txbuf)) {
                /* fifo_pop() removes the oldest descriptor, which is the
                 * cursor: discard it and resume from the new head. */
                desc = fifo_pop(&t->sock.tcp.txbuf);
                (void)desc;
                desc = fifo_peek(&t->sock.tcp.txbuf);
            } else {
                /* A zero-length descriptor parked ahead of a newer one:
                 * leave it in place (popping would remove the newest
                 * descriptor, not this one) and advance the cursor. The
                 * cleanup drain below reclaims it. */
                desc = fifo_next(&t->sock.tcp.txbuf, desc);
            }
            continue;
        }
        if (tcp_seq_leq(ee32(seg->seq) + seg_len, ack)) {
            desc->flags |= PKT_FLAG_ACKED;
            desc->flags &= ~PKT_FLAG_SENT;
            desc->flags &= ~PKT_FLAG_RETRANS;
            desc = fifo_next(&t->sock.tcp.txbuf, desc);
            ack_count++;
        } else {
            break;
        }
    }
    if (t->sock.tcp.snd_una != ack &&
            tcp_seq_leq(t->sock.tcp.snd_una, ack) &&
            tcp_seq_leq(ack, t->sock.tcp.seq)) {
        uint32_t delta;
        uint32_t smss = tcp_cc_mss(t);
        if (ack >= t->sock.tcp.snd_una)
            delta = ack - t->sock.tcp.snd_una;
        else
            delta = ack + (UINT32_MAX - t->sock.tcp.snd_una) + 1;
        if (delta >= t->sock.tcp.bytes_in_flight)
            t->sock.tcp.bytes_in_flight = 0;
        else
            t->sock.tcp.bytes_in_flight -= delta;
        t->sock.tcp.snd_una = ack;
        t->sock.tcp.persist_probe_sent = 0;
        t->sock.tcp.dup_acks = 0;
        t->sock.tcp.early_rexmit_done = 0;
        t->sock.tcp.last_early_rexmit_ack = ack;
        t->sock.tcp.persist_retries = 0;
        /* Any forward ACK exits RTO recovery: clear exponential backoff and
         * stop the current RTO timer. If bytes remain in-flight and no new
         * send happens immediately, we must re-arm RTO here to avoid stalls. */
        t->sock.tcp.rto_backoff = 0;
        /* The close timeouts and the pre-accept fast-fail ride on tmr_rto with
         * their own semantics; a forward ACK must not cancel or re-arm them. */
        if (!tcp_close_timeout_active(t) &&
                !t->sock.tcp.preaccept_timeout_active &&
                t->sock.tcp.tmr_rto != NO_TIMER) {
            timer_binheap_cancel(&t->S->timers, t->sock.tcp.tmr_rto);
            t->sock.tcp.tmr_rto = NO_TIMER;
        }
        if (!tcp_close_timeout_active(t) &&
                !t->sock.tcp.preaccept_timeout_active &&
                t->sock.tcp.bytes_in_flight > 0) {
            struct wolfIP_timer new_tmr = { 0 };
            new_tmr.cb = tcp_rto_cb;
            new_tmr.expires = t->S->last_tick + t->sock.tcp.rto;
            new_tmr.arg = t;
            t->sock.tcp.tmr_rto = timers_binheap_insert(&t->S->timers, new_tmr);
        }
        if (!tcp_close_timeout_active(t) &&
                !t->sock.tcp.preaccept_timeout_active &&
                t->sock.tcp.bytes_in_flight == 0 &&
                !tcp_has_pending_unsent_payload(t) &&
                (t->sock.tcp.state == TCP_FIN_WAIT_1 ||
                 t->sock.tcp.state == TCP_CLOSING ||
                 t->sock.tcp.state == TCP_LAST_ACK) &&
                t->sock.tcp.tmr_rto == NO_TIMER) {
            /* Data fully drained but the FIN is still in flight: hand the RTO
             * back to the control path so the FIN keeps being retransmitted.
             * The !pending-unsent gate keeps it from taking over while data is
             * still queued: arming the control RTO there leaves ctrl_rto_active
             * set, and the data timer flush swaps in would then fire into a
             * bail in tcp_rto_cb, delaying the first data retransmit by an RTO. */
            if (tcp_ctrl_rto_start(t, t->S->last_tick) < 0)
                tcp_ctrl_rto_give_up(t);
        }
        if (t->sock.tcp.bytes_in_flight < inflight_pre) {
            t->events |= CB_EVENT_WRITABLE;
        }
        if (t->sock.tcp.fast_recovery) {
            if (tcp_seq_lt(ack, t->sock.tcp.recovery_point)) {
                recovery_partial_ack = 1;
                t->sock.tcp.dup_acks = 3;
                if (delta >= t->sock.tcp.cwnd)
                    t->sock.tcp.cwnd = smss;
                else
                    t->sock.tcp.cwnd -= delta;
                t->sock.tcp.cwnd += smss;
                if (t->sock.tcp.cwnd < t->sock.tcp.ssthresh + smss)
                    t->sock.tcp.cwnd = t->sock.tcp.ssthresh + smss;
                t->sock.tcp.cwnd_count = 0;
                (void)tcp_mark_unsacked_for_retransmit(t, ack);
            } else {
                recovery_exit_ack = 1;
                t->sock.tcp.fast_recovery = 0;
                t->sock.tcp.recovery_point = ack;
                t->sock.tcp.dup_acks = 0;
                t->sock.tcp.cwnd = t->sock.tcp.ssthresh;
                t->sock.tcp.cwnd_count = 0;
            }
        } else {
            t->sock.tcp.dup_acks = 0;
        }
        ack_advanced = 1;
    }
    {
        struct pkt_desc *fresh_desc = NULL;
        /* The IP datagram length, not just the TCP segment: tcp_process_ts
         * bounds option parsing against the full frame length (ETH + IP +
         * TCP), as the data path does. Omitting the IP header left the
         * timestamp option out of range and forced the coarse RTT sample. */
        uint32_t ack_ip_len = IP_HEADER_LEN + transport_len;
        uint32_t ack_hdr_len = tcp_data_offset_bytes(tcp->hlen);
        uint32_t ack_frame_len = 0;
        /* Reclaim descriptors the peer has already accounted for: ACKED
         * data and zero-length (pure-ACK) descriptors, which carry no
         * in-flight bytes. Runs on every ACK, not only when this segment
         * marked new descriptors: the marking scan above only walks SENT
         * descriptors, so an ACKED descriptor parked behind a zero-length
         * one would otherwise sit at the FIFO head forever, blocking the
         * scan (and retransmission) for every later segment. */
        desc = fifo_peek(&t->sock.tcp.txbuf);
        while (desc) {
            struct wolfIP_tcp_seg *seg =
                    (struct wolfIP_tcp_seg *)(t->txmem + desc->pos + sizeof(*desc));
            uint32_t seg_len =
                    tcp_tx_desc_ip_len(t, desc, seg) -
                    (IP_HEADER_LEN + (seg->hlen >> 2));
            if ((desc->flags & PKT_FLAG_ACKED) ||
                    ((desc->flags & PKT_FLAG_SENT) && (seg_len == 0))) {
                struct pkt_desc *popped = fifo_pop(&t->sock.tcp.txbuf);
                /* RTT sample source: only an ACKED (data) descriptor.
                 * A zero-length descriptor popped after it carries a
                 * later time_sent and would underestimate the RTT. */
                if (popped->flags & PKT_FLAG_ACKED)
                    fresh_desc = popped;
                desc = fifo_peek(&t->sock.tcp.txbuf);
            } else {
                break;
            }
        }
        if (fresh_desc) {
            /* Karn rule: ignore RTT samples for retransmitted segments. */
            if (!(fresh_desc->flags & PKT_FLAG_WAS_RETRANS)) {
                if (ack_ip_len >= ack_hdr_len)
                    ack_frame_len = ETH_HEADER_LEN + ack_ip_len;
                /* Prefer timestamp-based RTT sample from the incoming ACK. */
                if (ack_frame_len == 0 || tcp_process_ts(t, tcp, ack_frame_len) < 0) {
                    /* No usable TS echo; use coarse RTT sample from send timestamp.
                     * time_sent is stored modulo 2^32, so this subtraction remains
                     * correct across a single tick wrap as long as the RTT sample
                     * itself fits in 32 bits. */
                    if (t->S->last_tick >= fresh_desc->time_sent) {
                        uint32_t rtt = (uint32_t)(t->S->last_tick - fresh_desc->time_sent);
                        tcp_rto_update_from_sample(t, rtt);
                    }
                }
            }
            /* Grow cwnd only on forward ACK progress (never on duplicate ACKs),
             * and only if we were cwnd-limited. */
            {
                uint32_t smss = tcp_cc_mss(t);
                if (ack_advanced &&
                        !recovery_partial_ack &&
                        !recovery_exit_ack &&
                        ((t->sock.tcp.cwnd <= inflight_pre + smss) ||
                         (t->sock.tcp.cwnd <= 2 * smss))) {
                    if (t->sock.tcp.cwnd < t->sock.tcp.ssthresh) {
                        t->sock.tcp.cwnd += smss;
                    } else {
                        t->sock.tcp.cwnd_count += smss;
                        if (t->sock.tcp.cwnd_count >= t->sock.tcp.cwnd) {
                            t->sock.tcp.cwnd_count -= t->sock.tcp.cwnd;
                            t->sock.tcp.cwnd += smss;
                        }
                    }
                }
            }
            if (tx_has_writable_space(t))
                t->events |= CB_EVENT_WRITABLE;
        }
    }
    if (ack_count == 0) {
        /* Duplicate ack (no advance in snd_una). RFC 5681: only a segment
         * that carries no data and repeats the previously advertised
         * receive window counts as a duplicate ACK, so data-bearing
         * segments and window updates must not inflate the count or
         * trigger fast retransmit. */
        uint32_t ip_len = transport_len;
        uint32_t hdr_len = tcp_data_offset_bytes(tcp->hlen);
        /* RFC 5681 s2: a duplicate ACK equals the greatest ACK
         * received. A forward ACK is not a duplicate even when the
         * marking loop counted zero descriptors (retransmit-marked or
         * partially covered head descriptor); a stale one is not.
         * Both must stay out of the counter. */
        if (ack_advanced || ack != t->sock.tcp.snd_una)
            return;
        if (inflight_pre == 0)
            return;
        if (ip_len > hdr_len)
            return;
        if (win_changed)
            return;
        /* RFC 5681 s2: the SYN and FIN bits must both be off. */
        if (tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_FIN))
            return;
        if (t->sock.tcp.dup_acks < 255)
            t->sock.tcp.dup_acks++;
        if (t->sock.tcp.peer_sack_count > 0 &&
                t->sock.tcp.dup_acks >= 2 &&
                tcp_seq_lt(ack, t->sock.tcp.peer_sack[t->sock.tcp.peer_sack_count - 1].right) &&
                (!t->sock.tcp.early_rexmit_done ||
                 t->sock.tcp.last_early_rexmit_ack != ack)) {
            if (tcp_mark_unsacked_for_retransmit(t, ack)) {
                t->sock.tcp.early_rexmit_done = 1;
                t->sock.tcp.last_early_rexmit_ack = ack;
                return;
            }
        }
        if (t->sock.tcp.dup_acks < 3)
            return;
        if (t->sock.tcp.dup_acks == 3) {
            /* RFC 5681 §3.2 step 2-3: enter fast recovery */
            uint32_t smss = tcp_cc_mss(t);
            t->sock.tcp.ssthresh = inflight_pre / 2;
            if (t->sock.tcp.ssthresh < 2 * smss)
                t->sock.tcp.ssthresh = 2 * smss;
            t->sock.tcp.cwnd = t->sock.tcp.ssthresh + 3 * smss;
            t->sock.tcp.cwnd_count = 0;
            t->sock.tcp.fast_recovery = 1;
            t->sock.tcp.recovery_point = t->sock.tcp.seq;
            (void)tcp_mark_unsacked_for_retransmit(t, ack);
        } else {
            /* RFC 5681 §3.2 step 4: inflate cwnd by SMSS for each
             * additional duplicate ACK during fast recovery */
            t->sock.tcp.cwnd += tcp_cc_mss(t);
        }
    }

}


/* Preselect socket, parse options, manage handshakes, pass to application */
/* The eight places in the TCP state machine that care which addresses a
 * segment carried. Factored out so the machine itself stays one copy: each
 * asks a question about the socket and the flow, and the answer is family
 * specific but the question is not.
 *
 * A socket only ever matches a flow of its own family. A dual-stack socket
 * that has not yet chosen one (peer_is_v6 clear, no IPv4 peer either) is
 * matched by the IPv4 rules, because that is what an unbound or wildcard
 * socket has always been. */
/* Does the flow come from the socket's connected peer? */
static int tsocket_flow_peer_matches(const struct tsocket *t,
                                     const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        if (!TSOCKET_IS_V6(t))
            return 0;
        return (ip6_cmp(&t->remote_ip6, &flow->src6) == 0) ? 1 : 0;
    }
    if (TSOCKET_IS_V6(t))
        return 0;
#endif
    return (t->remote_ip == flow->src) ? 1 : 0;
}

/* A socket bound to a scoped IPv6 address belongs to one link. Traffic for
 * the identical address arriving on another interface is addressed to a
 * different endpoint and is not this socket's (RFC 4007 section 6). Only
 * link-local addresses are scoped here: every other unicast address is
 * unique across the host, so there is nothing to disambiguate. */
#if WOLFIP_IPV6
static int tsocket_flow_zone_matches(const struct tsocket *t,
                                     const struct ip_flow *flow)
{
    if (!flow->is_v6)
        return 1;
    /* Only a socket actually bound to a link-local address carries a zone.
     * A wildcard bind is not scoped to anything and takes traffic on any
     * interface, as it does in either family. */
    if (!t->bound_v6 || !ip6_is_link_local(&t->bound_local_ip6))
        return 1;
    return (t->if_idx == flow->if_idx) ? 1 : 0;
}
#endif

/* Is the flow's destination the socket's own address, or is the socket not
 * pinned to one? */
static int tsocket_flow_local_matches(const struct tsocket *t,
                                      const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        if (!TSOCKET_IS_V6(t))
            return 0;
        if (!tsocket_flow_zone_matches(t, flow))
            return 0;
        return (ip6_is_unspecified(&t->local_ip6) ||
                (ip6_cmp(&t->local_ip6, &flow->dst6) == 0)) ? 1 : 0;
    }
    if (TSOCKET_IS_V6(t))
        return 0;
#endif
    return ((t->local_ip == IPADDR_ANY) || (t->local_ip == flow->dst)) ? 1 : 0;
}

/* Exact identity, for the duplicate-connection check: not "is it acceptable"
 * but "is it the same local address". */
static int tsocket_flow_local_is(const struct tsocket *t,
                                 const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        if (!TSOCKET_IS_V6(t))
            return 0;
        return (ip6_cmp(&t->local_ip6, &flow->dst6) == 0) ? 1 : 0;
    }
    if (TSOCKET_IS_V6(t))
        return 0;
#endif
    return (t->local_ip == flow->dst) ? 1 : 0;
}

/* Is this stray ACK to a listening port already owned by one of its accepted
 * children? If so the listener must stay quiet and let the child handle it.
 *
 * The address comparison goes through the flow helpers rather than reading
 * t->local_ip/t->remote_ip directly: for an IPv6 flow those IPv4 fields are
 * IPADDR_ANY on both the socket and the flow, so comparing them matched every
 * IPv6 child on the port whatever its peer, and swallowed the RFC 9293 RST. */
static int tcp_listen_ack_matches_child_socket(struct wolfIP *S,
        const struct tsocket *listener, const struct wolfIP_tcp_seg *tcp,
        const struct ip_flow *flow)
{
    int i;
    uint16_t local_port = ee16(tcp->dst_port);
    uint16_t remote_port = ee16(tcp->src_port);

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        const struct tsocket *t = &S->tcpsockets[i];

        if (t == listener || t->proto == 0 || t->S == NULL)
            continue;
        if (t->sock.tcp.state <= TCP_LISTEN)
            continue;
        if (t->src_port != local_port || t->dst_port != remote_port)
            continue;
        if (!tsocket_flow_local_is(t, flow) || !tsocket_flow_peer_matches(t, flow))
            continue;
        return 1;
    }

    return 0;
}

/* Does the address the application bound to admit this flow? A wildcard
 * bind admits anything addressed to us; a specific bind admits only its own
 * address. An AF_INET socket never admits an IPv6 flow. */
static int tsocket_flow_bound_matches(const struct tsocket *t,
                                      const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        if (t->domain != AF_INET6)
            return 0;
        if (!tsocket_flow_zone_matches(t, flow))
            return 0;
        return (ip6_is_unspecified(&t->bound_local_ip6) ||
                (ip6_cmp(&t->bound_local_ip6, &flow->dst6) == 0)) ? 1 : 0;
    }
    /* An IPv6-only socket takes no IPv4 traffic, mapped or otherwise. A
     * socket bound to a specific IPv6 address does too: sock_bind6() leaves
     * bound_local_ip == IPADDR_ANY, which means "no IPv4 identity", not a
     * wildcard. */
    if ((t->domain == AF_INET6) && t->v6only)
        return 0;
    if (TSOCKET_BOUND_V6(t))
        return 0;
#endif
    return ((t->bound_local_ip == IPADDR_ANY) ||
            (t->bound_local_ip == flow->dst)) ? 1 : 0;
}

/* A listening socket is about to accept this flow: is its destination an
 * address of ours, and on which interface? */
static int tsocket_flow_accept_local(struct wolfIP *S, struct tsocket *t,
                                     const struct ip_flow *flow,
                                     unsigned int *if_idx, int *found)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        /* Scoped on the interface the SYN arrived over: asking about the
         * socket's own interface would answer "local" for a link-local
         * address that is local somewhere else. */
        *if_idx = wolfIP_if_for_local_ip6(S, flow->if_idx, &flow->dst6, found);
        if (*found) {
            ip6_copy(&t->local_ip6, &flow->dst6);
            t->peer_is_v6 = 1;
        }
        return 1;
    }
#endif
    *if_idx = wolfIP_if_for_local_ip(S, flow->dst, found);
    if (*found)
        t->local_ip = flow->dst;
    return 1;
}

/* Record the flow's source as this socket's peer. */
static void tsocket_flow_adopt_peer(struct tsocket *t,
                                    const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        ip6_copy(&t->remote_ip6, &flow->src6);
        t->peer_is_v6 = 1;
        return;
    }
#endif
    t->remote_ip = flow->src;
}

/* The IPv4 entry point. Keeps the original four-argument shape, because
 * the addresses are right there in the segment and every existing caller
 * has one; tcp_input_flow() is what the IPv6 path uses. */
static void tcp_input(struct wolfIP *S, unsigned int if_idx,
                      struct wolfIP_tcp_seg *tcp, uint32_t frame_len);

/* Reset in reply to a segment, in the family the segment arrived as.
 *
 * Every reset raised from tcp_input_flow() goes through here. The IPv4
 * builder must not be reached for an IPv6 flow: the segment pointer is
 * aliased 20 bytes into the frame, so its `ip` member overlaps the IPv6
 * addresses and the reset would be built from bytes the sender chose - its
 * IPv4 addresses, its declared length, and through in->ip.eth.src its
 * destination MAC. */
static void tcp_reset_reply_flow(struct wolfIP *S, unsigned int if_idx,
                                 const struct wolfIP_tcp_seg *tcp,
                                 const struct ip_flow *flow)
{
#if WOLFIP_IPV6
    if (flow->is_v6) {
        tcp6_send_reset_reply(S, if_idx, tcp, flow);
        return;
    }
#else
    (void)flow;
#endif
    tcp_send_reset_reply(S, if_idx, tcp);
}

/* Fill a flow from an IPv4 segment, which is what every existing caller
 * has. */
static void ip_flow_from_v4(struct ip_flow *flow, unsigned int if_idx,
                            const struct wolfIP_ip_packet *ip)
{
    memset(flow, 0, sizeof(*flow));
    flow->is_v6 = 0;
    flow->if_idx = (uint8_t)if_idx;
    flow->ttl = ip->ttl;
    flow->hdr_len = IP_HEADER_LEN;
    flow->src = ee32(ip->src);
    flow->dst = ee32(ip->dst);
    flow->transport_len = (ee16(ip->len) >= IP_HEADER_LEN) ?
            (uint32_t)(ee16(ip->len) - IP_HEADER_LEN) : 0;
}

/* The IPv4 entries. Both derive the length that the IPv6 callers pass in
 * explicitly from the header an IPv4 segment carries, so every existing
 * caller keeps the shape it had. */
static void tcp_recv(struct tsocket *t, struct wolfIP_tcp_seg *seg)
{
    uint32_t hdr_len = tcp_data_offset_bytes(seg->hlen);
    uint32_t ip_len = ee16(seg->ip.len);

    if (ip_len < (IP_HEADER_LEN + hdr_len))
        return;
    tcp_recv_len(t, seg, ip_len - (IP_HEADER_LEN + hdr_len));
}

static void tcp_ack(struct tsocket *t, const struct wolfIP_tcp_seg *tcp)
{
    uint16_t ip_len = ee16(tcp->ip.len);

    tcp_ack_len(t, tcp,
                (ip_len >= IP_HEADER_LEN) ?
                    (uint32_t)(ip_len - IP_HEADER_LEN) : 0u);
}

/* Record the arrival interface and TTL only for a segment that has passed
 * the acceptability checks of its state: the 4-tuple alone is not secret, so
 * an off-path segment must not steer the egress/MTU choice or the reported
 * received TTL. */
static void tcp_commit_rx_path(struct tsocket *t, unsigned int if_idx,
                               const struct ip_flow *flow)
{
    t->if_idx = (uint8_t)if_idx;
    t->last_pkt_ttl = flow->ttl;
}

/* A reset takes its source address from the destination of the segment it
 * answers, so it may only be sent when that destination is one of our own
 * unicast addresses: answering anything else would make the stack a
 * reflector, and the reset would carry a broadcast or forged source. */
static int tcp_reset_dst_is_local(struct wolfIP *S, unsigned int if_idx,
                                  const struct ip_flow *flow)
{
    int dst_match = 0;

#if WOLFIP_IPV6
    if (flow->is_v6) {
        (void)wolfIP_if_for_local_ip6(S, if_idx, &flow->dst6, &dst_match);
        return dst_match && !ip6_is_multicast(&flow->dst6);
    }
#else
    (void)if_idx;
#endif
    if ((flow->dst == IPADDR_ANY) ||
            wolfIP_ip_is_broadcast(S, flow->dst) ||
            wolfIP_ip_is_multicast(flow->dst))
        return 0;
    (void)wolfIP_if_for_local_ip(S, flow->dst, &dst_match);
    return dst_match;
}

static void tcp_input_flow(struct wolfIP *S, unsigned int if_idx,
                           struct wolfIP_tcp_seg *tcp, uint32_t frame_len,
                           const struct ip_flow *flow)
{
    int i;
    int matched = 0;

    /* validate minimum TCP segment length */
    if (frame_len < sizeof(struct wolfIP_tcp_seg))
        return;

    if (!flow->is_v6) {
        /* validate frame length matches declared IP length before checksum */
        uint16_t ip_len = ee16(tcp->ip.len);
        if (frame_len < (uint32_t)(ETH_HEADER_LEN + ip_len))
            return;

        /* validate ip.len covers at least the IP header before subtracting */
        if (ip_len < IP_HEADER_LEN)
            return;

        /* validate TCP checksum per RFC 793 */
        {
            union transport_pseudo_header ph;
            ph.ph.src = tcp->ip.src;
            ph.ph.dst = tcp->ip.dst;
            ph.ph.zero = 0;
            ph.ph.proto = 0x06; /* TCP */
            ph.ph.len = ee16(ee16(tcp->ip.len) - IP_HEADER_LEN);
            if (transport_verify_checksum(&ph, (void *)&tcp->src_port) != 0)
                return;
        }
    }
    /* The IPv6 caller has already checked its own length and checksum: the
     * pseudo-header differs, and it has to be done before the segment is
     * re-pointed for the shared code below. */

    /* IPv4 only. The IPv6 caller hands this code a segment pointer aliased
     * 20 bytes into the frame so the shared state machine can read the TCP
     * header through a struct wolfIP_tcp_seg; its `ip` member then overlays
     * the IPv6 addresses, and the header length in the flow is measured
     * from the real frame, not from the alias. Notifying the filter here
     * would hand it fabricated IPv4 addresses and read the ports 20 bytes
     * past the TCP header - or skip the dispatch outright on a minimal
     * frame, whose length fails the guard. The transmit path already
     * declines for the same reason: an IPv6 filter surface is its own piece
     * of work, and inventing one by pointing IPv4 metadata at a v6 packet
     * would be worse than not having it. */
    if (!flow->is_v6 &&
            wolfIP_filter_notify_tcp(WOLFIP_FILT_RECEIVING, S, if_idx, tcp,
                                     frame_len, flow->hdr_len) != 0)
        return;
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        uint32_t tcplen;
        uint32_t iplen;
        struct tsocket *t = &S->tcpsockets[i];
        if (t->proto == 0 || t->S == NULL)
            continue;
        /* RFC 9293 3.10.7.1: a socket in TCP_CLOSED holds no connection, so its
         * segments are discarded and only the unmatched path below answers. */
        if (t->sock.tcp.state == TCP_CLOSED)
            continue;
        if (t->src_port == ee16(tcp->dst_port)) {
            /* TCP segment sanity checks (the ip.len vs frame_len bound is
             * already enforced by the prologue above). */
            iplen = flow->transport_len + flow->hdr_len;
            if (t->sock.tcp.state > TCP_LISTEN) {
                if (t->dst_port != ee16(tcp->src_port)) {
                    /* Not the right socket */
                    continue;
                }
                if (!tsocket_flow_peer_matches(t, flow)) {
                    /* Not the right peer */
                    continue;
                }
                if (!tsocket_flow_local_matches(t, flow)) {
                    /* Not the right local endpoint */
                    continue;
                }
            } else {
                /* LISTEN: a specifically-bound listener (bound_local_ip !=
                 * 0.0.0.0) must only match segments addressed to its bound
                 * address; a wildcard listener accepts any local address.
                 * The SYN path already enforces this for SYNs, but without it
                 * here a non-SYN segment for a different local IP on the same
                 * host overwrites the listener's peer_rwnd
                 * and sets matched, which corrupts listener MTU/TTL
                 * bookkeeping and suppresses the RFC 793 unmatched RST.
                 * bound_local_ip (not local_ip) is the discriminator: a
                 * 0.0.0.0 bind leaves local_ip set to the interface/primary
                 * address as a default source.
                 *
                 * tsocket_flow_bound_matches() is asked unconditionally, as
                 * the SYN path does: it already admits a wildcard bind in
                 * either family, and gating it on bound_local_ip alone
                 * skipped it entirely for an IPv6 listener - sock_bind6()
                 * leaves the IPv4 field at IPADDR_ANY by design, so a
                 * listener bound to one IPv6 address matched non-SYN
                 * segments addressed to any of ours. */
                if (!tsocket_flow_bound_matches(t, flow)) {
                    /* Not the right local endpoint */
                    continue;
                }
            }
            matched = 1;
            /* Validate minimum TCP header length (data offset). */
            if (tcp_data_offset_bytes(tcp->hlen) < TCP_HEADER_LEN) {
                return; /* malformed: TCP header below minimum length */
            }
            /* Validate TCP header length fits in IP payload */
            if (iplen < (uint32_t)(flow->hdr_len + tcp_data_offset_bytes(tcp->hlen))) {
                return; /* malformed: TCP header exceeds IP length */
            }
            tcplen = iplen - (flow->hdr_len + tcp_data_offset_bytes(tcp->hlen));
            if (t->sock.tcp.state == TCP_LISTEN) {
                /* RFC 9293 3.10.7.2: reject ACK-bearing segments before SYN handling. */
                if (tcp->flags & TCP_FLAG_RST)
                    continue;
                if (tcp->flags & TCP_FLAG_ACK) {
                    if (!tcp_listen_ack_matches_child_socket(S, t, tcp, flow) &&
                            tcp_reset_dst_is_local(S, if_idx, flow))
                        tcp_reset_reply_flow(S, if_idx, tcp, flow);
                    continue;
                }
            }
            if (tcp->flags & TCP_FLAG_SYN) {
                struct tcp_parsed_opts po;
                tcp_parse_options(tcp, frame_len, &po);
                /* Window scale is negotiated only during SYN/SYN-ACK. */
                if (t->sock.tcp.state == TCP_LISTEN) {
                    /* Server side: enable if peer offered WS. */
                    t->sock.tcp.peer_mss = po.mss_found ? po.mss : TCP_DEFAULT_MSS;
                    t->sock.tcp.ws_enabled = po.ws_found ? 1 : 0;
                    t->sock.tcp.ts_enabled = po.ts_found ? 1 : 0;
                    if (po.ws_found)
                        t->sock.tcp.snd_wscale = po.ws_shift;
                    t->sock.tcp.sack_permitted =
                        (t->sock.tcp.sack_offer && po.sack_permitted) ? 1 : 0;
                    if (!po.ws_found)
                        t->sock.tcp.snd_wscale = 0;
                } else if (t->sock.tcp.state == TCP_SYN_SENT) {
                    /* Client side: only accept WS if we offered it. */
                    t->sock.tcp.peer_mss = po.mss_found ? po.mss : TCP_DEFAULT_MSS;
                    if (t->sock.tcp.ws_offer && po.ws_found) {
                        t->sock.tcp.ws_enabled = 1;
                        t->sock.tcp.snd_wscale = po.ws_shift;
                    } else {
                        t->sock.tcp.ws_enabled = 0;
                        t->sock.tcp.snd_wscale = 0;
                    }
                    t->sock.tcp.ts_enabled = (t->sock.tcp.ts_offer && po.ts_found) ? 1 : 0;
                    t->sock.tcp.sack_permitted =
                        (t->sock.tcp.sack_offer && po.sack_permitted) ? 1 : 0;
                }
            }
            if (!(tcp->flags & TCP_FLAG_RST) &&
                    tcp_window_update_ok(t, tcp, tcplen)) {
                uint32_t prev_peer_rwnd = t->sock.tcp.peer_rwnd;
                uint16_t raw_win = ee16(tcp->win);
                uint8_t ws_shift =
                    (t->sock.tcp.ws_enabled && !(tcp->flags & TCP_FLAG_SYN)) ?
                    t->sock.tcp.snd_wscale : 0;
                t->sock.tcp.peer_rwnd = (uint32_t)raw_win << ws_shift;
                if (t->sock.tcp.peer_rwnd > prev_peer_rwnd) {
                    /* Stop persist only when the window now fits the head
                     * segment: a sub-segment window leaves the queue
                     * window-blocked and the probe must keep running. */
                    if (t->sock.tcp.persist_active &&
                            tcp_head_unsent_seg_len(t) <= t->sock.tcp.peer_rwnd)
                        tcp_persist_stop(t);
                    t->events |= CB_EVENT_WRITABLE;
                }
            }
            /* Check if RST */
            if (tcp->flags & TCP_FLAG_RST) {
                uint32_t seg_seq = ee32(tcp->seq);
                uint32_t rcv_nxt = t->sock.tcp.ack;
                if (t->sock.tcp.state == TCP_LISTEN) {
                    /* RFC 793: ignore RSTs in LISTEN to keep the server open. */
                    continue;
                }
                if (t->sock.tcp.state == TCP_SYN_RCVD) {
                    /* RFC 9293: only accept RST if SEQ matches rcv_nxt */
                    if (seg_seq != rcv_nxt)
                        continue;
                    if (t->sock.tcp.is_listener) {
                        /* RST on a half-open connection of a listening socket:
                         * fall back to LISTEN to keep the server open.
                         * Drop the RST'd connection's parked SYN-ACK; it must
                         * not be retransmitted for the next connection (see
                         * the accept() revert for why). */
                        tcp_listener_revert_to_listen(t);
                        continue;
                    }
                    /* An accepted (cloned) connection has no listen role: a peer
                     * RST before the handshake completed must tear it down, not
                     * resurrect it as a phantom listener. Defer CB_EVENT_CLOSED
                     * delivery and the close_socket() to wolfIP_poll() Step 3
                     * (shallow stack) rather than invoking the callback from
                     * deep in the RX path, which can overflow the poll task
                     * stack; a consumer blocked on the new socket is woken from
                     * there. */
                    t->sock.tcp.state = TCP_CLOSED;
                    if (t->callback)
                        t->events |= CB_EVENT_CLOSED;
                    else
                        close_socket(t);
                    continue;
                }
                if (t->sock.tcp.state == TCP_SYN_SENT) {
                    /* RFC 9293: RST without ACK in SYN_SENT must be dropped.
                     * With ACK, validate SND.UNA < SEG.ACK <= SND.NXT. */
                    if (!(tcp->flags & TCP_FLAG_ACK))
                        continue;
                    {
                        uint32_t seg_ack = ee32(tcp->ack);
                        if (!tcp_seq_lt(t->sock.tcp.snd_una, seg_ack) ||
                            tcp_seq_lt(tcp_seq_inc(t->sock.tcp.seq, 1), seg_ack))
                            continue;
                    }
                    close_socket(t);
                    continue;
                }
                if (seg_seq != rcv_nxt) {
                    uint32_t rcv_wnd = queue_space((struct queue *)&t->sock.tcp.rxbuf);
                    if (rcv_wnd != 0) {
                        uint32_t wnd_end = tcp_seq_inc(rcv_nxt, rcv_wnd);
                        if (tcp_seq_leq(rcv_nxt, seg_seq) && tcp_seq_lt(seg_seq, wnd_end))
                            tcp_send_ack(t);
                    }
                    continue;
                }
                (void)wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_REMOTE_RESET, S, t,
                    t->local_ip, t->src_port, t->remote_ip, t->dst_port);
                if (t->sock.tcp.is_listener &&
                        (t->sock.tcp.state == TCP_ESTABLISHED ||
                         t->sock.tcp.state == TCP_CLOSE_WAIT)) {
                    /* Un-accepted connection: the socket is still the port. */
                    tcp_listener_revert_to_listen(t);
                    continue;
                }
                close_socket(t);
                continue;
            }

            /* RFC 9293 3.10.7.3: in SYN_SENT the ACK bit is examined
             * first, for every segment (SYN or not). An ACK number outside
             * (SND.UNA, SND.NXT] is unacceptable - in SYN_SENT that is any
             * value other than ISS+1 (no data rides on the SYN). A segment
             * carrying the ACK bit with such a number - a stray bare ACK,
             * or a SYN-ACK with a bad ACK - gets <SEQ=SEG.ACK><CTL=RST>
             * and is dropped. RST-bearing segments never reach here: the
             * RST handler above consumes them first, per the RFC's "unless
             * the RST bit is set" caveat. */
            if (t->sock.tcp.state == TCP_SYN_SENT &&
                    (tcp->flags & TCP_FLAG_ACK) &&
                    (!tcp_seq_lt(t->sock.tcp.snd_una, ee32(tcp->ack)) ||
                     tcp_seq_lt(tcp_seq_inc(t->sock.tcp.seq, 1),
                                ee32(tcp->ack)))) {
                tcp_reset_reply_flow(S, if_idx, tcp, flow);
                continue;
            }
            /* Check if SYN */
            if (tcp->flags & TCP_FLAG_SYN) {
                if (t->sock.tcp.state == TCP_LISTEN) {
                    ip4 syn_dst = flow->dst;
                    int dst_match = 0;
                    unsigned int dst_if = 0;
                    int dup_found = 0;

                    if (!flow->is_v6 && (syn_dst == IPADDR_ANY))
                        continue;
                    if (!tsocket_flow_bound_matches(t, flow))
                        continue;

                    /* Reject SYNs that match an already-active connection
                     * with the same 4-tuple (local_ip, local_port, remote_ip, remote_port).
                     */
                    for (int k = 0; k < MAX_TCPSOCKETS; k++) {
                        struct tsocket *tk = &S->tcpsockets[k];
                        if (tk == t)
                            continue;
                        if (tk->sock.tcp.state <= TCP_LISTEN ||
                            tk->sock.tcp.state == TCP_CLOSED)
                            continue;
                        if (tk->src_port == t->src_port &&
                            tk->dst_port == ee16(tcp->src_port) &&
                            tsocket_flow_peer_matches(tk, flow) &&
                            tsocket_flow_local_is(tk, flow)) {
                            dup_found = 1;
                            break;
                        }
                    }
                    if (dup_found)
                        continue;

                    if (!tsocket_flow_accept_local(S, t, flow, &dst_if, &dst_match))
                        continue;
                    if (!dst_match)
                        continue;

                    t->if_idx = (uint8_t)dst_if;
                    t->last_pkt_ttl = flow->ttl;
                    t->sock.tcp.state = TCP_SYN_RCVD;
                    t->sock.tcp.ack = tcp_seq_inc(ee32(tcp->seq), 1);
                    t->sock.tcp.seq = wolfIP_getrandom();
                    t->sock.tcp.snd_una = t->sock.tcp.seq;
                    t->dst_port = ee16(tcp->src_port);
                    tsocket_flow_adopt_peer(t, flow);
                    t->events |= CB_EVENT_READABLE; /* Keep flag until application calls accept */
                    tcp_process_ts(t, tcp, frame_len);
                    tcp_send_syn(t, TCP_FLAG_SYN | TCP_FLAG_ACK);
                    t->sock.tcp.ctrl_rto_retries = 0;
                    if (tcp_ctrl_rto_start(t, S->last_tick) < 0) {
                        /* No SYN-ACK retransmit is possible: free the port. */
                        tcp_listener_revert_to_listen(t);
                    }
                    break;
                } else if (t->sock.tcp.state == TCP_SYN_SENT) {
                    /* Only reached for a SYN-ACK whose ACK number was
                     * acceptable (the check above RSTs the bad ones). */
                    if (tcp->flags == (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                        /* RFC 5681 s3.1: after a lost SYN the initial
                         * window is one segment. */
                        int syn_lost = (t->sock.tcp.ctrl_rto_retries > 0);

                        tcp_commit_rx_path(t, if_idx, flow);
                        t->sock.tcp.state = TCP_ESTABLISHED;
                        tcp_ctrl_rto_stop(t);
                        t->sock.tcp.ack = tcp_seq_inc(ee32(tcp->seq), 1);
                        t->sock.tcp.seq = ee32(tcp->ack);
                        t->sock.tcp.snd_una = t->sock.tcp.seq;
                        t->sock.tcp.recovery_point = t->sock.tcp.snd_una;
                        t->sock.tcp.fast_recovery = 0;
                        t->sock.tcp.cwnd = syn_lost ? tcp_cc_mss(t) :
                            tcp_initial_cwnd(t->sock.tcp.peer_rwnd, tcp_cc_mss(t));
                        t->sock.tcp.ssthresh = tcp_initial_ssthresh(t->sock.tcp.peer_rwnd);
                        if (tx_has_writable_space(t))
                            t->events |= CB_EVENT_WRITABLE;
                        tcp_process_ts(t, tcp, frame_len);
                        tcp_send_ack(t);
                        /* The SYN-ACK is consumed: keep it out of the
                         * synchronized-state branch below, which would
                         * see its sequence as old and queue a redundant
                         * second ACK. */
                        continue;
                    }
                }
            }
            /* Check if final ACK to SYN-ACK (may include payload) */
            if (t->sock.tcp.state == TCP_SYN_RCVD) {
                if ((tcp->flags & TCP_FLAG_SYN) && !(tcp->flags & TCP_FLAG_ACK) &&
                        ee32(tcp->seq) == t->sock.tcp.ack - 1) {
                    /* Re-SYN from the holding 4-tuple: the peer retransmitted
                     * its original SYN (our SYN-ACK was lost or it is retrying).
                     * Retransmit the SYN-ACK instead of silently dropping the
                     * retransmission, so the half-open handshake can complete.
                     * The control RTO backoff keeps its own schedule: a re-SYN
                     * must not re-arm the retry budget, or an attacker could
                     * hold the listener in SYN_RCVD past the retry cap. */
                    (void)tcp_send_syn(t, TCP_FLAG_SYN | TCP_FLAG_ACK);
                    continue;
                }
                if (tcp->flags & TCP_FLAG_ACK)  {
                    uint32_t expected_ack = tcp_seq_inc(t->sock.tcp.snd_una, 1);
                    int syn_lost;
                    /* RFC 9293 section 3.10.7.4: the sequence acceptability
                     * test (Table 6) applies before the final-ACK transition.
                     * A segment that begins above RCV.NXT but inside the
                     * receive window (e.g. the peer's first data segment
                     * reordering ahead of its final ACK) is acceptable -
                     * ACK it and hold it for later processing (SHLD-31)
                     * instead of resetting the connection. */
                    if (!tcp_segment_acceptable(t, tcp, tcplen)) {
                        tcp_send_ack(t);
                        continue;
                    }
                    if (ee32(tcp->ack) != expected_ack) {
                        /* RFC 9293 section 3.10.7.4: acceptable sequence but
                         * unacceptable ACK in SYN_RCVD - send RST to peer. */
                        tcp_reset_reply_flow(S, if_idx, tcp, flow);
                        continue;
                    }
                    /* RFC 5681 s3.1: after a lost SYN/ACK the initial window
                     * is one segment. */
                    syn_lost = (t->sock.tcp.ctrl_rto_retries > 0);
                    tcp_commit_rx_path(t, if_idx, flow);
                    t->sock.tcp.state = TCP_ESTABLISHED;
                    tcp_ctrl_rto_stop(t);
                    if (t->sock.tcp.parked) {
                        struct tsocket *lsn = tcp_parked_parent(t);

                        if (tcp_preaccept_timeout_start(t, t->S->last_tick) < 0) {
                            tcp_abort(t);
                            continue;
                        }
                        if (lsn != NULL)
                            lsn->events |= CB_EVENT_READABLE;
                    }
                    if (t->sock.tcp.is_listener &&
                            tcp_preaccept_timeout_start(t, t->S->last_tick) < 0) {
                        /* Take the timeout's exit now rather than pin the port. */
                        tcp_listener_revert_to_listen(t);
                        continue;
                    }
                    /* t->sock.tcp.ack (RCV.NXT) is left as-is: when the
                     * accepted segment begins above RCV.NXT, tcp_recv caches
                     * it as OOO and advances RCV.NXT only once the hole is
                     * filled. */
                    t->sock.tcp.seq = ee32(tcp->ack);
                    t->sock.tcp.snd_una = t->sock.tcp.seq;
                    t->sock.tcp.cwnd = syn_lost ? tcp_cc_mss(t) :
                        tcp_initial_cwnd(t->sock.tcp.peer_rwnd, tcp_cc_mss(t));
                    t->sock.tcp.ssthresh = tcp_initial_ssthresh(t->sock.tcp.peer_rwnd);
                    if (tx_has_writable_space(t))
                        t->events |= CB_EVENT_WRITABLE;
                    if (tcplen > 0)
                        {
                            if (flow->is_v6)
                                tcp_recv_len(t, tcp, tcplen);
                            else
                                tcp_recv(t, tcp);
                        }
                    /* RFC 9293 section 3.10.7.4: process FIN if present in the
                     * same segment that completed the handshake. */
                    if (tcp->flags & TCP_FLAG_FIN) {
                        uint32_t fin_seq_end =
                            tcp_seq_inc(ee32(tcp->seq), tcplen);
                        if (t->sock.tcp.ack == fin_seq_end) {
                            t->sock.tcp.ack = tcp_seq_inc(fin_seq_end, 1);
                            t->sock.tcp.state = TCP_CLOSE_WAIT;
                            t->events |= CB_EVENT_READABLE;
                            tcp_send_ack(t);
                        } else {
                            /* FIN sits above a receive hole: the data was
                             * OOO-cached by tcp_recv; process the FIN once
                             * the hole fills. */
                            tcp_send_ack(t);
                        }
                    }
                }
            } else if (t->sock.tcp.state == TCP_TIME_WAIT) {
                /* RFC 9293 §3.10.7.4 step 9: in TIME-WAIT, the only legal
                 * response to a peer segment (notably a retransmitted FIN
                 * caused by our final ACK being lost) is to re-ACK so the
                 * peer can complete its close. RST and SYN are filtered out
                 * earlier in tcp_input. */
                {
                    int paws = tcp_paws_check(t, tcp, frame_len);
                    if (paws == TCP_PAWS_DROP)
                        continue;
                    tcp_send_ack(t);
                    if (paws == TCP_PAWS_OK && (tcp->flags & TCP_FLAG_ACK) &&
                            (tcp->flags & TCP_FLAG_FIN) &&
                            tcp_seq_inc(ee32(tcp->seq), tcplen + 1) ==
                            t->sock.tcp.ack &&
                            tcp_time_wait_timeout_start(t, S->last_tick) < 0)
                        tcp_abort(t);
                }
                continue;
            } else if (t->sock.tcp.state == TCP_LAST_ACK) {
                /* RFC 7323 §5.3: PAWS takes precedence over the regular
                 * acceptability test on synchronized connections. */
                {
                    int paws = tcp_paws_check(t, tcp, frame_len);
                    if (paws == TCP_PAWS_ACK_DROP)
                        tcp_send_ack(t);
                    if (paws != TCP_PAWS_OK)
                        continue;
                }
                /* RFC 9293 s3.10.7.2: segment acceptability applies
                 * to all synchronized states including LAST_ACK. */
                if (!tcp_segment_acceptable(t, tcp, tcplen)) {
                    tcp_send_ack(t);
                    continue;
                }
                /* RFC 9293 §3.10.7.4: if the SYN bit is set on a
                 * synchronized connection, send a challenge ACK and
                 * drop the segment (RFC 5961). */
                if (tcp->flags & TCP_FLAG_SYN) {
                    tcp_send_ack(t);
                    continue;
                }
                if (tcp->flags & TCP_FLAG_ACK) {
                    if (!tcp_ack_acceptable(t, ee32(tcp->ack))) {
                        tcp_send_ack(t);
                        continue;
                    }
                    tcp_commit_rx_path(t, if_idx, flow);
                    if (flow->is_v6)
                        tcp_ack_len(t, tcp, flow->transport_len);
                    else
                        tcp_ack(t, tcp);
                    /* tcp_ack may have closed the socket via close_socket();
                     * skip timestamp processing if socket was destroyed. */
                    if (t->sock.tcp.state != TCP_CLOSED) {
                        struct tcp_parsed_opts po;
                        (void)tcp_update_ts_recent(t, tcp, frame_len, &po);
                    }
                }
            }
            else if ((t->sock.tcp.state == TCP_ESTABLISHED) ||
                    (t->sock.tcp.state == TCP_CLOSE_WAIT) ||
                    (t->sock.tcp.state == TCP_FIN_WAIT_1) ||
                    (t->sock.tcp.state == TCP_FIN_WAIT_2) ||
                    (t->sock.tcp.state == TCP_CLOSING)) {
                /* RFC 7323 §5.3: PAWS takes precedence over the regular
                 * acceptability test on synchronized connections. */
                {
                    int paws = tcp_paws_check(t, tcp, frame_len);
                    if (paws == TCP_PAWS_ACK_DROP)
                        tcp_send_ack(t);
                    if (paws != TCP_PAWS_OK)
                        continue;
                }

                if (!tcp_segment_acceptable(t, tcp, tcplen)) {
                    tcp_send_ack(t);
                    continue;
                }

                /* RFC 9293 §3.10.7.4: if the SYN bit is set on a
                 * synchronized connection, send a challenge ACK and
                 * drop the segment (RFC 5961). */
                if (tcp->flags & TCP_FLAG_SYN) {
                    tcp_send_ack(t);
                    continue;
                }

                /* RFC 9293 §3.10.7.4 step 5: drop if ACK bit is off. */
                if (!(tcp->flags & TCP_FLAG_ACK))
                    continue;

                if (!tcp_ack_acceptable(t, ee32(tcp->ack))) {
                    tcp_send_ack(t);
                    continue;
                }

                tcp_commit_rx_path(t, if_idx, flow);
                if (flow->is_v6)
                    tcp_ack_len(t, tcp, flow->transport_len);
                else
                    tcp_ack(t, tcp);
                if (t->sock.tcp.state == TCP_CLOSED)
                    continue;
                {
                    struct tcp_parsed_opts po;
                    (void)tcp_update_ts_recent(t, tcp, frame_len, &po);
                }
                if (tcplen > 0) {
                    if ((t->sock.tcp.state == TCP_LAST_ACK) || (t->sock.tcp.state == TCP_CLOSING) ||
                        (t->sock.tcp.state == TCP_CLOSED))
                        return;
                    if (t->sock.tcp.state == TCP_CLOSE_WAIT) {
                        /* RFC 9293 section 3.10.7.4: the peer's FIN was
                         * already received, so segment text is ignored. */
                        tcp_send_ack(t);
                    } else {
                            if (flow->is_v6)
                                tcp_recv_len(t, tcp, tcplen);
                            else
                                tcp_recv(t, tcp);
                        }
                }
                if (tcp->flags & TCP_FLAG_FIN) {
                    uint32_t seq = ee32(tcp->seq);
                    uint32_t fin_seq_end = tcp_seq_inc(seq, tcplen);
                    int accept_fin = 1;
                    int transitioned = 0;

                    if ((tcplen == 0 && t->sock.tcp.ack != seq) ||
                        (tcplen > 0 && t->sock.tcp.ack != fin_seq_end)) {
                        accept_fin = 0;
                    }
                    if (accept_fin) {
                        if (t->sock.tcp.state == TCP_ESTABLISHED) {
                            t->sock.tcp.state = TCP_CLOSE_WAIT;
                            t->events &= ~CB_EVENT_READABLE;
                            (void)wolfIP_filter_notify_socket_event(
                                WOLFIP_FILT_CLOSE_WAIT, S, t,
                                t->local_ip, t->src_port, t->remote_ip, t->dst_port);
                            transitioned = 1;
                        } else if (t->sock.tcp.state == TCP_FIN_WAIT_1) {
                            t->sock.tcp.state = TCP_CLOSING;
                            transitioned = 1;
                        } else if (t->sock.tcp.state == TCP_FIN_WAIT_2) {
                            tcp_fin_wait_2_timeout_stop(t);
                            t->sock.tcp.state = TCP_TIME_WAIT;
                            transitioned = 1;
                        }
                        /* Only a state transition consumes the FIN's
                         * sequence number: a FIN that re-arrives in
                         * CLOSE_WAIT, CLOSING or TIME_WAIT is re-ACKed
                         * without advancing the receive ACK. */
                        if (transitioned) {
                            if (tcplen > 0) {
                                t->sock.tcp.ack = tcp_seq_inc(fin_seq_end, 1);
                            } else {
                                t->sock.tcp.ack = tcp_seq_inc(seq, 1);
                            }
                            t->events |= CB_EVENT_CLOSED | CB_EVENT_READABLE;
                        }
                        tcp_send_ack(t);
                        if (transitioned &&
                                t->sock.tcp.state == TCP_TIME_WAIT &&
                                tcp_time_wait_timeout_start(t,
                                        S->last_tick) < 0)
                            tcp_abort(t);
                    } else {
                        tcp_send_ack(t);
                    }
                }
            }
        }
    }
    if (!matched) {
        /* A segment to a port nobody holds is answered with a reset, but
         * only when the destination really is ours. */
        if (tcp_reset_dst_is_local(S, if_idx, flow))
            tcp_reset_reply_flow(S, if_idx, tcp, flow);
    }
}

static void tcp_input(struct wolfIP *S, unsigned int if_idx,
                      struct wolfIP_tcp_seg *tcp, uint32_t frame_len)
{
    struct ip_flow flow;

    if (frame_len < sizeof(struct wolfIP_tcp_seg))
        return;
    ip_flow_from_v4(&flow, if_idx, &tcp->ip);
    tcp_input_flow(S, if_idx, tcp, frame_len, &flow);
}

static void tcp_rto_cb(void *arg)
{
    struct tsocket *ts = (struct tsocket *)arg;
    struct pkt_desc *desc;
    struct pkt_desc *first_sent_payload_desc = NULL;
    struct wolfIP_timer tmr = { };
    struct wolfIP_timer *ptmr = NULL;
    int pending = 0;
    int cover_pending_unsent = 0;
    int first_sent_valid = 0;
    uint32_t guard = 0;
    uint32_t budget;
    uint32_t first_sent_seq = 0;
    uint32_t prev_in_flight;
    uint32_t idle;
    uint32_t age;
    uint32_t left;
    if (ts->proto != WI_IPPROTO_TCP)
        return;
    if (ts->sock.tcp.fin_wait_2_timeout_active) {
        if (ts->sock.tcp.state != TCP_FIN_WAIT_2) {
            tcp_fin_wait_2_timeout_stop(ts);
            return;
        }
        tcp_fin_wait_2_timeout_stop(ts);
        /* Peer data pushes the deadline back, at most to twice the timeout. */
        idle = (uint32_t)ts->S->last_tick - ts->sock.tcp.last_data_rx;
        age = (uint32_t)ts->S->last_tick - ts->sock.tcp.fin_wait_2_entry;
        if (idle < TCP_FIN_WAIT_2_TIMEOUT_MS &&
                age < 2U * TCP_FIN_WAIT_2_TIMEOUT_MS) {
            left = TCP_FIN_WAIT_2_TIMEOUT_MS - idle;
            if (left > 2U * TCP_FIN_WAIT_2_TIMEOUT_MS - age)
                left = 2U * TCP_FIN_WAIT_2_TIMEOUT_MS - age;
            if (tcp_close_timeout_start(ts, ts->S->last_tick, left,
                    &ts->sock.tcp.fin_wait_2_timeout_active) == 0)
                return;
        }
        ts->sock.tcp.state = TCP_CLOSED;
        close_socket(ts);
        return;
    }
    if (ts->sock.tcp.time_wait_timeout_active) {
        ts->sock.tcp.time_wait_timeout_active = 0;
        ts->sock.tcp.tmr_rto = NO_TIMER;
        if (ts->sock.tcp.state != TCP_TIME_WAIT)
            return;
        ts->sock.tcp.state = TCP_CLOSED;
        close_socket(ts);
        return;
    }
    if (ts->sock.tcp.preaccept_timeout_active) {
        if ((ts->sock.tcp.state != TCP_ESTABLISHED &&
             ts->sock.tcp.state != TCP_CLOSE_WAIT) ||
                (!ts->sock.tcp.is_listener && !ts->sock.tcp.parked)) {
            /* The socket left the pinned condition (accepted away, reset,
             * or closed): disarm quietly. */
            tcp_preaccept_timeout_stop(ts);
            return;
        }
        if (ts->sock.tcp.parked) {
            tcp_abort(ts);
            return;
        }
        /* Never accepted: reclaim the port. The peer may have nothing left to
         * send, so it would never draw the LISTEN RST; tell it now. */
        (void)tcp_send_reset_now(ts);
        tcp_listener_revert_to_listen(ts);
        return;
    }
    if (tcp_ctrl_state_needs_rto(ts) || ts->sock.tcp.ctrl_rto_active) {
        if (!tcp_ctrl_state_needs_rto(ts)) {
            /* Data is still outstanding (drain check failed): the control RTO
             * that close() armed over the data timer must yield. Stop it and
             * fall through to the data-loss recovery below, which retransmits
             * the outstanding payload now and re-arms the data RTO. The control
             * timeout has already expired, so re-arming here and returning would
             * delay the retransmit by a second RTO interval. */
            tcp_ctrl_rto_stop(ts);
        } else {
            if ((ts->sock.tcp.ctrl_rto_retries >= TCP_CTRL_RTO_MAXRTX) ||
                    (ts->sock.tcp.parked &&
                     ts->sock.tcp.ctrl_rto_retries >= TCP_SYNACK_MAXRTX)) {
                tcp_ctrl_rto_stop(ts);
                if (ts->sock.tcp.is_listener &&
                        ts->sock.tcp.state == TCP_SYN_RCVD) {
                    /* Revert listen socket back to LISTEN instead of
                     * destroying it, mirrors the accept() recovery path.
                     * The helper drains the parked SYN-ACK from the TX FIFO
                     * (see the accept() revert for why). */
                    tcp_listener_revert_to_listen(ts);
                } else {
                    ts->sock.tcp.state = TCP_CLOSED;
                    close_socket(ts);
                }
                return;
            }
            {
                int queued = 0;

                if (ts->sock.tcp.state == TCP_SYN_SENT) {
                    queued = (tcp_send_syn(ts, TCP_FLAG_SYN) == 0);
                } else if (ts->sock.tcp.state == TCP_SYN_RCVD) {
                    queued = (tcp_send_syn(ts, TCP_FLAG_SYN | TCP_FLAG_ACK) == 0);
                } else if (ts->sock.tcp.state == TCP_FIN_WAIT_1 ||
                        ts->sock.tcp.state == TCP_CLOSING ||
                        ts->sock.tcp.state == TCP_LAST_ACK) {
                    queued = (tcp_send_finack(ts) == 0);
                    if (queued)
                        ts->sock.tcp.ctrl_rto_retries++;
                    if (tcp_ctrl_rto_start(ts, ts->S->last_tick) < 0)
                        tcp_ctrl_rto_give_up(ts);
                    return;
                }
                if (queued)
                    ts->sock.tcp.ctrl_rto_retries++;
                if (tcp_ctrl_rto_start(ts, ts->S->last_tick) < 0)
                    tcp_ctrl_rto_give_up(ts);
                return;
            }
        }
    }
    if (ts->sock.tcp.state != TCP_ESTABLISHED &&
            ts->sock.tcp.state != TCP_FIN_WAIT_1 &&
            ts->sock.tcp.state != TCP_CLOSING &&
            ts->sock.tcp.state != TCP_CLOSE_WAIT &&
            ts->sock.tcp.state != TCP_LAST_ACK) {
        /* The fired timer's id is stale once the heap popped it: clear it so a
         * later tcp_resync_inflight() can re-arm the data RTO. */
        ts->sock.tcp.tmr_rto = NO_TIMER;
        return;
    }
    /* RFC 6675 / RFC 2018 guidance: after an RTO, SACK scoreboard must not be
     * trusted (receiver may renege). Fall back to cumulative-ACK driven
     * retransmission until forward ACK progress rebuilds SACK state. */
    ts->sock.tcp.peer_sack_count = 0;
    budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
    desc = fifo_peek(&ts->sock.tcp.txbuf);
    while (desc && guard++ < budget) {
        struct pkt_desc *next;
        if (desc->flags & PKT_FLAG_SENT) {
            struct wolfIP_tcp_seg *seg =
                (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
            uint32_t seg_len = tcp_tx_desc_payload_len(ts, desc, seg);
            uint32_t seg_start = ee32(seg->seq);
            uint32_t seg_end = tcp_seq_inc(seg_start, seg_len);

            if (seg_len > 0 && (!first_sent_valid || tcp_seq_lt(seg_start, first_sent_seq))) {
                first_sent_payload_desc = desc;
                first_sent_seq = seg_start;
                first_sent_valid = 1;
            }

            if (seg_len > 0 &&
                    tcp_seq_leq(seg_start, ts->sock.tcp.snd_una) &&
                    tcp_seq_lt(ts->sock.tcp.snd_una, seg_end) &&
                    !tcp_is_range_sacked(ts, seg_start, seg_end)) {
                desc->flags &= ~PKT_FLAG_SENT;
                desc->flags |= PKT_FLAG_RETRANS;
                pending++;
                break;
            }
        } else {
            struct wolfIP_tcp_seg *seg =
                (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
            uint32_t seg_len = tcp_tx_desc_payload_len(ts, desc, seg);
            uint32_t seg_start = ee32(seg->seq);
            uint32_t seg_end = tcp_seq_inc(seg_start, seg_len);
            if (seg_len > 0 &&
                    tcp_seq_leq(seg_start, ts->sock.tcp.snd_una) &&
                    tcp_seq_lt(ts->sock.tcp.snd_una, seg_end) &&
                    !tcp_is_range_sacked(ts, seg_start, seg_end)) {
                cover_pending_unsent = 1;
                break;
            }
        }
        next = fifo_next(&ts->sock.tcp.txbuf, desc);
        if (next == desc)
            break;
        desc = next;
    }
    if (!pending && first_sent_valid && first_sent_payload_desc) {
        first_sent_payload_desc->flags &= ~PKT_FLAG_SENT;
        first_sent_payload_desc->flags |= PKT_FLAG_RETRANS;
        /* Do not rewrite snd_una here: sender-side cumulative ACK state must
         * advance only via incoming ACKs. If scoreboard/bookkeeping drift left
         * no segment covering snd_una, retransmit the lowest sent payload and
         * rely on peer ACK to move snd_una forward. */
        pending = 1;
    }
    if (cover_pending_unsent) {
        if (tx_has_writable_space(ts))
            ts->events |= CB_EVENT_WRITABLE;
    }
    if (!pending && ts->sock.tcp.bytes_in_flight > 0) {
        /* Recovery for inconsistent bookkeeping: no SENT descriptors left but
         * bytes_in_flight is still non-zero, which can permanently block tx. */
        ts->sock.tcp.bytes_in_flight = 0;
        if (tx_has_writable_space(ts))
            ts->events |= CB_EVENT_WRITABLE;
    }
    if (pending) {
        prev_in_flight = ts->sock.tcp.bytes_in_flight;
        /* RTO implies all in-flight data is considered lost. */
        ts->sock.tcp.bytes_in_flight = 0;
    } else {
        prev_in_flight = 0;
    }

    if (ts->sock.tcp.tmr_rto != NO_TIMER) {
        timer_binheap_cancel(&ts->S->timers, ts->sock.tcp.tmr_rto);
        ts->sock.tcp.tmr_rto = NO_TIMER;
    }
    if (pending) {
        /* Check max retry limit and clamp to avoid undefined shift behavior */
        if (ts->sock.tcp.rto_backoff >= TCP_RTO_MAX_BACKOFF) {
            ts->sock.tcp.state = TCP_CLOSED;
            close_socket(ts);
            return;
        }
        ts->sock.tcp.rto_backoff++;
        {
            uint32_t smss = tcp_cc_mss(ts);
            ts->sock.tcp.cwnd = smss;
            ts->sock.tcp.ssthresh = prev_in_flight / 2;
            if (ts->sock.tcp.ssthresh < (2 * smss))
                ts->sock.tcp.ssthresh = 2 * smss;
        }
        ts->sock.tcp.fast_recovery = 0;
        ts->sock.tcp.recovery_point = ts->sock.tcp.snd_una;

        ptmr = &tmr;
        ptmr->expires = ts->S->last_tick +
                tcp_backoff_rto_ms(ts->sock.tcp.rto, ts->sock.tcp.rto_backoff);
        ptmr->arg = ts;
        ptmr->cb = tcp_rto_cb;
        ts->sock.tcp.tmr_rto = timers_binheap_insert(&ts->S->timers, *ptmr);
    } else {
        ts->sock.tcp.rto_backoff = 0;
    }
}

/* Recompute in-flight bytes from descriptor flags and keep RTO timer state coherent.
 * This prevents permanent backpressure when bookkeeping drifts from queue reality. */
static void tcp_resync_inflight(struct wolfIP *s, struct tsocket *ts, uint64_t now)
{
    struct pkt_desc *scan;
    uint32_t calc_in_flight = 0;
    int has_sent_payload = 0;
    uint32_t guard = 0;
    uint32_t budget;

    if (!s || !ts)
        return;
    if (tcp_ctrl_state_needs_rto(ts) || ts->sock.tcp.ctrl_rto_active)
        return;
    budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
    scan = fifo_peek(&ts->sock.tcp.txbuf);
    while (scan && guard++ < budget) {
        struct pkt_desc *next;
        if (scan->flags & PKT_FLAG_SENT) {
            struct wolfIP_tcp_seg *seg = (struct wolfIP_tcp_seg *)(ts->txmem + scan->pos + sizeof(*scan));
            uint32_t seg_len = tcp_tx_desc_ip_len(ts, scan, seg) -
                    (IP_HEADER_LEN + (seg->hlen >> 2));
            if (seg_len > 0) {
                calc_in_flight += tcp_seg_unacked_len(ts, seg, seg_len);
                has_sent_payload = 1;
            }
        }
        next = fifo_next(&ts->sock.tcp.txbuf, scan);
        if (next == scan)
            break;
        scan = next;
    }
    ts->sock.tcp.bytes_in_flight = calc_in_flight;
    /* The pre-accept fast-fail and the close timeouts ride on tmr_rto and
     * must survive a payload-less txbuf (an accepted handshake has nothing
     * in flight), so resync must not cancel or re-arm them. */
    if (!ts->sock.tcp.preaccept_timeout_active &&
            !tcp_close_timeout_active(ts)) {
        if (has_sent_payload && ts->sock.tcp.tmr_rto == NO_TIMER) {
            struct wolfIP_timer new_tmr = {};
            new_tmr.cb = tcp_rto_cb;
            new_tmr.expires = now + tcp_backoff_rto_ms(ts->sock.tcp.rto,
                    ts->sock.tcp.rto_backoff);
            new_tmr.arg = ts;
            ts->sock.tcp.tmr_rto = timers_binheap_insert(&s->timers, new_tmr);
        } else if (!has_sent_payload && ts->sock.tcp.tmr_rto != NO_TIMER) {
            timer_binheap_cancel(&s->timers, ts->sock.tcp.tmr_rto);
            ts->sock.tcp.tmr_rto = NO_TIMER;
        }
    }
}

/* If the head unsent descriptor is cwnd/rwnd gated, prefer any queued
 * retransmission descriptor so recovery traffic is not starved by newer data. */
static struct pkt_desc *tcp_find_pending_retrans(struct tsocket *ts, struct pkt_desc *start)
{
    struct pkt_desc *scan;
    uint32_t guard = 0;
    uint32_t budget;

    if (!ts || !start)
        return NULL;
    budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
    scan = start;
    while (scan && guard++ < budget) {
        if ((scan->flags & PKT_FLAG_RETRANS) && !(scan->flags & PKT_FLAG_SENT)) {
            struct wolfIP_tcp_seg *seg =
                (struct wolfIP_tcp_seg *)(ts->txmem + scan->pos + sizeof(*scan));
            uint32_t seg_len = tcp_tx_desc_ip_len(ts, scan, seg) -
                    (IP_HEADER_LEN + (seg->hlen >> 2));
            if (seg_len > 0)
                return scan;
        }
        scan = fifo_next(&ts->sock.tcp.txbuf, scan);
        if (!scan || scan == start)
            break;
    }
    return NULL;
}

/* First queued pure ACK (no payload, ACK flag, not yet sent) at or after
 * start. A window-blocked data segment must not hold these back. */
static struct pkt_desc *tcp_find_pending_ack(struct tsocket *ts, struct pkt_desc *start)
{
    struct pkt_desc *scan;
    uint32_t guard = 0;
    uint32_t budget;

    if (!ts || !start)
        return NULL;
    budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
    scan = start;
    while (scan && guard++ < budget) {
        if (!(scan->flags & PKT_FLAG_SENT)) {
            struct wolfIP_tcp_seg *seg =
                (struct wolfIP_tcp_seg *)(ts->txmem + scan->pos + sizeof(*scan));
            uint32_t seg_len = tcp_tx_desc_payload_len(ts, scan, seg);
            /* A pure ACK is exactly the ACK flag: FIN|ACK, SYN|ACK, RST|ACK
             * and PSH|ACK are control segments that must stay in order behind
             * the data, not jump ahead of it. */
            if (seg_len == 0 && seg->flags == TCP_FLAG_ACK)
                return scan;
        }
        scan = fifo_next(&ts->sock.tcp.txbuf, scan);
        if (!scan || scan == start)
            break;
    }
    return NULL;
}

/* Sequence of the first queued-but-unsent data byte, else the sequence after
 * any FIN we sent. A pure ACK sent ahead of queued data must carry this, not
 * SND.NXT (which counts the queued bytes), to stay inside the peer window. */
static uint32_t tcp_first_unsent_seq(struct tsocket *ts)
{
    struct pkt_desc *scan;
    struct pkt_desc *head;
    uint32_t guard = 0;
    uint32_t budget;

    if (!ts)
        return 0;
    budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
    head = fifo_peek(&ts->sock.tcp.txbuf);
    scan = head;
    while (scan && guard++ < budget) {
        struct wolfIP_tcp_seg *seg =
            (struct wolfIP_tcp_seg *)(ts->txmem + scan->pos + sizeof(*scan));
        uint32_t seg_len = tcp_tx_desc_payload_len(ts, scan, seg);
        /* A retransmit re-sends an old byte (its SENT flag was cleared when it
         * was marked for retransmission): it is not new unsent data, so skip it
         * and report the first truly-new byte. Otherwise a pure ACK sent while a
         * retransmit is still pending would carry the retransmit's old seq. */
        if (seg_len > 0 && !(scan->flags & PKT_FLAG_SENT) &&
                !(scan->flags & PKT_FLAG_RETRANS)) {
            uint32_t seq = ee32(seg->seq);
            /* An acked persist probe leaves SND.UNA inside this segment. */
            if (tcp_seq_lt(seq, ts->sock.tcp.snd_una))
                seq = ts->sock.tcp.snd_una;
            return seq;
        }
        scan = fifo_next(&ts->sock.tcp.txbuf, scan);
        if (!scan || scan == head)
            break;
    }
    if (tcp_fin_on_wire(ts))
        return tcp_seq_inc(ts->sock.tcp.last, 1);
    return ts->sock.tcp.seq;
}

static void close_socket(struct tsocket *ts)
{
    tsocket_cb cb;
    void *cb_arg;
    struct wolfIP *S;
    int notify;
    if (!ts)
        return;
    if (ts->proto == WI_IPPROTO_TCP) {
        tcp_persist_stop(ts);
        if (ts->sock.tcp.tmr_rto != NO_TIMER) {
            timer_binheap_cancel(&ts->S->timers, ts->sock.tcp.tmr_rto);
            ts->sock.tcp.tmr_rto = NO_TIMER;
        }
    }
#ifdef IP_MULTICAST
    if (ts->proto == WI_IPPROTO_UDP)
        udp_mcast_drop_all(ts);
#endif
    /* An armed callback on an involuntarily torn-down TCP socket (RST,
     * FIN_WAIT_2 / control RTO timeout, final ACK in LAST_ACK) is a waiter
     * blocked on CB_EVENT_CLOSED. Callbacks may only run from wolfIP_poll()
     * Step 3, so reserve the slot and defer one final CB_EVENT_CLOSED for the
     * dispatcher to deliver and reap. App-initiated closes disarm the callback
     * first, so they take the plain teardown path. */
    notify = (ts->proto == WI_IPPROTO_TCP) && (ts->callback != NULL);
    cb = ts->callback;
    cb_arg = ts->callback_arg;
    S = ts->S;
    memset(ts, 0, sizeof(struct tsocket));
    if (notify) {
        ts->S = S;
        ts->proto = WI_IPPROTO_TCP;
        ts->callback = cb;
        ts->callback_arg = cb_arg;
        ts->events = CB_EVENT_CLOSED;
        ts->close_notify_pending = 1;
    }
}

#if WOLFIP_RAWSOCKETS
static void close_rawsocket(struct rawsocket *rs)
{
    if (!rs)
        return;
    memset(rs, 0, sizeof(struct rawsocket));
}
#endif

#if WOLFIP_PACKET_SOCKETS
static void close_packetsocket(struct packetsocket *ps)
{
    if (!ps)
        return;
    memset(ps, 0, sizeof(struct packetsocket));
}
#endif

static struct tsocket *wolfIP_socket_from_fd(struct wolfIP *s, int sockfd)
{
    if (!s || sockfd < 0)
        return NULL;
    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return NULL;
        return &s->tcpsockets[SOCKET_UNMARK(sockfd)];
    } else if (IS_SOCKET_UDP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return NULL;
        return &s->udpsockets[SOCKET_UNMARK(sockfd)];
    } else if (IS_SOCKET_ICMP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return NULL;
        return &s->icmpsockets[SOCKET_UNMARK(sockfd)];
    }
    return NULL;
}

#if WOLFIP_RAWSOCKETS
static struct rawsocket *wolfIP_rawsocket_from_fd(struct wolfIP *s, int sockfd)
{
    if (!s || sockfd < 0 || !IS_SOCKET_RAW(sockfd))
        return NULL;
    if (SOCKET_UNMARK(sockfd) >= WOLFIP_MAX_RAWSOCKETS)
        return NULL;
    if (!s->rawsockets[SOCKET_UNMARK(sockfd)].used)
        return NULL;
    return &s->rawsockets[SOCKET_UNMARK(sockfd)];
}
#endif

#if WOLFIP_PACKET_SOCKETS
static struct packetsocket *wolfIP_packetsocket_from_fd(struct wolfIP *s, int sockfd)
{
    if (!s || sockfd < 0 || !IS_SOCKET_PACKET(sockfd))
        return NULL;
    if (SOCKET_UNMARK(sockfd) >= WOLFIP_MAX_PACKETSOCKETS)
        return NULL;
    if (!s->packetsockets[SOCKET_UNMARK(sockfd)].used)
        return NULL;
    return &s->packetsockets[SOCKET_UNMARK(sockfd)];
}
#endif


/* ---------------------------------------------------------------------- */
/* Per-interface address list                                             */
/* ---------------------------------------------------------------------- */

/* Prefix length to netmask. wolfIP_prefix_mask() does this already but is
 * compiled only with forwarding enabled, and this API is always present. */
static uint32_t ifaddr_plen_to_mask(uint8_t prefix_len)
{
    if (prefix_len == 0U)
        return 0U;
    if (prefix_len >= 32U)
        return 0xFFFFFFFFU;
    return 0xFFFFFFFFU << (32U - prefix_len);
}

static int ifaddr_if_valid(struct wolfIP *s, unsigned int if_idx)
{
    if (!s)
        return 0;
    if (if_idx >= WOLFIP_MAX_INTERFACES)
        return 0;
    return 1;
}

/* Number of pool entries of `family` belonging to an interface. */
static unsigned int ifaddr_pool_count(struct wolfIP *s, unsigned int if_idx,
                                      int family)
{
#if WOLFIP_IF_MULTICONF
    unsigned int n = 0;
    unsigned int i;

    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.if_idx != (uint8_t)if_idx)
            continue;
        if (s->ifaddr[i].info.family == (uint16_t)family)
            n++;
    }
    return n;
#else
    (void)s; (void)if_idx; (void)family;
    return 0;
#endif
}

/* Total addresses on an interface, both families, primary included. */
static unsigned int ifaddr_total(struct wolfIP *s, unsigned int if_idx)
{
    unsigned int n = 0;

    if (s->ipconf[if_idx].ip != IPADDR_ANY)
        n++;
    n += ifaddr_pool_count(s, if_idx, AF_INET);
    n += ifaddr_pool_count(s, if_idx, AF_INET6);
    return n;
}

unsigned int wolfIP_ifaddr_count(struct wolfIP *s, unsigned int if_idx,
                                 int family)
{
    unsigned int n;

    if (!ifaddr_if_valid(s, if_idx))
        return 0;
    if ((family != AF_INET) && (family != AF_INET6))
        return 0;
    n = ifaddr_pool_count(s, if_idx, family);
    if ((family == AF_INET) && (s->ipconf[if_idx].ip != IPADDR_ANY))
        n++;
    return n;
}

int wolfIP_ifaddr_get(struct wolfIP *s, unsigned int if_idx, int family,
                      unsigned int index, struct wolfIP_ifaddr_info *out)
{
#if WOLFIP_IF_MULTICONF
    unsigned int seen = 0;
    unsigned int i;
#endif

    if (!ifaddr_if_valid(s, if_idx) || !out)
        return -WOLFIP_EINVAL;
    if ((family != AF_INET) && (family != AF_INET6))
        return -WOLFIP_EINVAL;

    /* Index 0 of the IPv4 list is the primary, when there is one. */
    if ((family == AF_INET) && (s->ipconf[if_idx].ip != IPADDR_ANY)) {
        if (index == 0) {
            uint8_t plen = 0;

            memset(out, 0, sizeof(*out));
            out->family = AF_INET;
            out->if_idx = (uint8_t)if_idx;
            out->v4 = s->ipconf[if_idx].ip;
            if (wolfIP_mask_prefix_len(s->ipconf[if_idx].mask, &plen) != 0)
                plen = 0;
            out->prefix_len = plen;
            out->state = WOLFIP_IFADDR_PREFERRED;
            out->flags = WOLFIP_IFADDR_FLAG_PRIMARY;
            return 0;
        }
        index--;
    }

#if WOLFIP_IF_MULTICONF
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.if_idx != (uint8_t)if_idx)
            continue;
        if (s->ifaddr[i].info.family != (uint16_t)family)
            continue;
        if (seen == index) {
            memcpy(out, &s->ifaddr[i].info, sizeof(*out));
            return 0;
        }
        seen++;
    }
#endif
    return -WOLFIP_EINVAL;
}

int wolfIP_ifaddr_is_local4(struct wolfIP *s, ip4 addr, unsigned int *if_idx)
{
    unsigned int i;

    if (!s || (addr == IPADDR_ANY))
        return 0;
    for (i = 0; i < WOLFIP_MAX_INTERFACES; i++) {
        if (s->ipconf[i].ip == addr) {
            if (if_idx)
                *if_idx = i;
            return 1;
        }
    }
#if WOLFIP_IF_MULTICONF
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.family != AF_INET)
            continue;
        if (s->ifaddr[i].info.v4 == addr) {
            if (if_idx)
                *if_idx = s->ifaddr[i].info.if_idx;
            return 1;
        }
    }
#endif
    return 0;
}

#if WOLFIP_IF_MULTICONF
/* First unused pool slot, or -1. */
static int ifaddr_pool_alloc(struct wolfIP *s)
{
    unsigned int i;

    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            return (int)i;
    }
    return -1;
}
#endif

int wolfIP_ifaddr_add4(struct wolfIP *s, unsigned int if_idx, ip4 addr,
                       uint8_t prefix_len)
{
#if WOLFIP_IF_MULTICONF
    int slot;
#endif

    if (!ifaddr_if_valid(s, if_idx))
        return -WOLFIP_EINVAL;
    if ((addr == IPADDR_ANY) || (prefix_len > 32U))
        return -WOLFIP_EINVAL;
    /* An address may live on exactly one interface. */
    if (wolfIP_ifaddr_is_local4(s, addr, NULL))
        return -WOLFIP_EINVAL;
    if (ifaddr_total(s, if_idx) >= WOLFIP_IF_CONF_MAX)
        return -WOLFIP_ENOMEM;

    /* With no primary yet this becomes it, so a single-address build is
     * fully usable through this API alone. */
    if (s->ipconf[if_idx].ip == IPADDR_ANY) {
        s->ipconf[if_idx].ip = addr;
        s->ipconf[if_idx].mask = ifaddr_plen_to_mask(prefix_len);
        return 0;
    }
#if WOLFIP_IF_MULTICONF
    slot = ifaddr_pool_alloc(s);
    if (slot < 0)
        return -WOLFIP_ENOMEM;
    memset(&s->ifaddr[slot].info, 0, sizeof(s->ifaddr[slot].info));
    s->ifaddr[slot].info.family = AF_INET;
    s->ifaddr[slot].info.if_idx = (uint8_t)if_idx;
    s->ifaddr[slot].info.prefix_len = prefix_len;
    s->ifaddr[slot].info.state = WOLFIP_IFADDR_PREFERRED;
    s->ifaddr[slot].info.v4 = addr;
    s->ifaddr[slot].used = 1;
    return 0;
#else
    return -WOLFIP_ENOMEM;
#endif
}

int wolfIP_ifaddr_del4(struct wolfIP *s, unsigned int if_idx, ip4 addr)
{
#if WOLFIP_IF_MULTICONF
    unsigned int i;
#endif

    if (!ifaddr_if_valid(s, if_idx) || (addr == IPADDR_ANY))
        return -WOLFIP_EINVAL;

    if (s->ipconf[if_idx].ip == addr) {
#if WOLFIP_IF_MULTICONF
        /* Promote the first alias so the interface keeps a usable primary;
         * removing the primary must not strand the aliases. */
        for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
            if (!s->ifaddr[i].used)
                continue;
            if (s->ifaddr[i].info.if_idx != (uint8_t)if_idx)
                continue;
            if (s->ifaddr[i].info.family != AF_INET)
                continue;
            s->ipconf[if_idx].ip = s->ifaddr[i].info.v4;
            s->ipconf[if_idx].mask =
                ifaddr_plen_to_mask(s->ifaddr[i].info.prefix_len);
            s->ifaddr[i].used = 0;
            return 0;
        }
#endif
        s->ipconf[if_idx].ip = IPADDR_ANY;
        s->ipconf[if_idx].mask = 0;
        return 0;
    }
#if WOLFIP_IF_MULTICONF
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.if_idx != (uint8_t)if_idx)
            continue;
        if (s->ifaddr[i].info.family != AF_INET)
            continue;
        if (s->ifaddr[i].info.v4 == addr) {
            s->ifaddr[i].used = 0;
            return 0;
        }
    }
#endif
    return -WOLFIP_EINVAL;
}

int wolfIP_ifaddr_add6(struct wolfIP *s, unsigned int if_idx, const ip6 *addr,
                       uint8_t prefix_len)
{
#if WOLFIP_IPV6
    unsigned int i;
    int slot;
#endif

    if (!ifaddr_if_valid(s, if_idx) || !addr)
        return -WOLFIP_EINVAL;
    if (prefix_len > 128U)
        return -WOLFIP_EINVAL;
#if !WOLFIP_IPV6
    /* Nothing can hold a v6 address in this build, and saying so beats
     * appearing to succeed. Not EINVAL: the arguments were fine, the
     * feature is absent, and a caller that cannot tell those apart will
     * keep correcting a call that was never wrong. */
    return -WOLFIP_ENOSYS;
#else
    if (ip6_is_unspecified(addr) || ip6_is_multicast(addr))
        return -WOLFIP_EINVAL;
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.family != AF_INET6)
            continue;
        if (ip6_cmp(&s->ifaddr[i].info.v6, addr) == 0) {
            /* Link-local addresses are identified by {address, zone}. The
             * same numeric address on another interface is not a duplicate
             * (RFC 4007 section 5). Other unicast addresses remain unique
             * across this host. */
            if (!ip6_is_link_local(addr) ||
                    (s->ifaddr[i].info.if_idx == (uint8_t)if_idx))
                return -WOLFIP_EINVAL;
        }
    }
    /* WOLFIP_IP6_ADDR_MAX is the IPv6-specific per-interface limit the
     * configuration advertises; WOLFIP_IF_CONF_MAX below is the budget both
     * families share. Both apply, and a knob that silently did nothing was
     * worse than either. */
    if (wolfIP_ifaddr_count(s, if_idx, AF_INET6) >= WOLFIP_IP6_ADDR_MAX)
        return -WOLFIP_ENOMEM;
    if (ifaddr_total(s, if_idx) >= WOLFIP_IF_CONF_MAX)
        return -WOLFIP_ENOMEM;
    slot = ifaddr_pool_alloc(s);
    if (slot < 0)
        return -WOLFIP_ENOMEM;
    memset(&s->ifaddr[slot].info, 0, sizeof(s->ifaddr[slot].info));
    s->ifaddr[slot].info.family = AF_INET6;
    s->ifaddr[slot].info.if_idx = (uint8_t)if_idx;
    s->ifaddr[slot].info.prefix_len = prefix_len;
    s->ifaddr[slot].info.state = WOLFIP_IFADDR_PREFERRED;
    if (ip6_is_link_local(addr))
        s->ifaddr[slot].info.flags = WOLFIP_IFADDR_FLAG_LINKLOCAL;
    ip6_copy(&s->ifaddr[slot].info.v6, addr);
    s->ifaddr[slot].used = 1;
    return 0;
#endif
}

int wolfIP_ifaddr_del6(struct wolfIP *s, unsigned int if_idx, const ip6 *addr)
{
#if WOLFIP_IPV6
    unsigned int i;
#endif

    if (!ifaddr_if_valid(s, if_idx) || !addr)
        return -WOLFIP_EINVAL;
#if !WOLFIP_IPV6
    return -WOLFIP_ENOSYS;
#else
    for (i = 0; i < WOLFIP_IFADDR_MAX; i++) {
        if (!s->ifaddr[i].used)
            continue;
        if (s->ifaddr[i].info.if_idx != (uint8_t)if_idx)
            continue;
        if (s->ifaddr[i].info.family != AF_INET6)
            continue;
        if (ip6_cmp(&s->ifaddr[i].info.v6, addr) == 0) {
            s->ifaddr[i].used = 0;
            return 0;
        }
    }
    return -WOLFIP_EINVAL;
#endif
}

#if !WOLFIP_IPV6
/* The IPv6 entry points in a build without IPv6.
 *
 * They are declared in wolfip.h unconditionally, and have to be: wolfip.h is
 * included before config.h, so a header cannot see WOLFIP_IPV6 unless the
 * command line sets it, and hiding the declarations would mean an
 * application that includes wolfip.h normally sees a different API from the
 * one the library was built with. Declared without being defined, though,
 * they were a link error - the one failure mode that says nothing about
 * why, from a header that advertises the function.
 *
 * Defined here instead, returning -WOLFIP_ENOSYS. An application links
 * against either build of the library and finds out at run time which one
 * it got. The same arrangement as wolfIP_register_l2_handler() above, and as
 * wolfIP_ifaddr_add6()/del6(), so the whole IPv6 surface answers the same
 * way in a build that does not have it. */
int wolfIP_ipv6_start(struct wolfIP *s, unsigned int if_idx)
{
    (void)s;
    (void)if_idx;
    return -WOLFIP_ENOSYS;
}

int wolfIP_ipv6_stop(struct wolfIP *s, unsigned int if_idx)
{
    (void)s;
    (void)if_idx;
    return -WOLFIP_ENOSYS;
}

int wolfIP_ipv6_addr_add(struct wolfIP *s, unsigned int if_idx,
                         const ip6 *addr, uint8_t prefix_len)
{
    (void)s;
    (void)if_idx;
    (void)addr;
    (void)prefix_len;
    return -WOLFIP_ENOSYS;
}

int wolfIP_ipv6_set_iid(struct wolfIP *s, unsigned int if_idx,
                        const uint8_t *iid)
{
    (void)s;
    (void)if_idx;
    (void)iid;
    return -WOLFIP_ENOSYS;
}

int wolfIP_ipv6_get_iid(struct wolfIP *s, unsigned int if_idx, uint8_t *iid)
{
    (void)s;
    (void)if_idx;
    (void)iid;
    return -WOLFIP_ENOSYS;
}

int wolfIP_nd6_neighbor_add(struct wolfIP *s, unsigned int if_idx,
                            const ip6 *addr, const uint8_t *mac)
{
    (void)s;
    (void)if_idx;
    (void)addr;
    (void)mac;
    return -WOLFIP_ENOSYS;
}

int wolfIP_nd6_lookup(struct wolfIP *s, unsigned int if_idx, const ip6 *addr,
                      uint8_t *mac)
{
    (void)s;
    (void)if_idx;
    (void)addr;
    (void)mac;
    return -WOLFIP_ENOSYS;
}

int wolfIP_ipv6_nexthop(struct wolfIP *s, unsigned int if_idx, const ip6 *dst,
                        ip6 *nexthop)
{
    (void)s;
    (void)if_idx;
    (void)dst;
    (void)nexthop;
    return -WOLFIP_ENOSYS;
}
#endif /* !WOLFIP_IPV6 */

#if WOLFIP_IPV6
/* The socket's local address as an ip6, whatever it is holding. */
static void tsocket_local_ip6(const struct tsocket *t, ip6 *out)
{
    if (t->peer_is_v6)
        ip6_copy(out, &t->local_ip6);
    else
        ip6_set_v4mapped(out, t->local_ip);
}

static void tsocket_remote_ip6(const struct tsocket *t, ip6 *out)
{
    if (t->peer_is_v6)
        ip6_copy(out, &t->remote_ip6);
    else
        ip6_set_v4mapped(out, t->remote_ip);
}

#define TSOCKET_SET_DOMAIN(t, d) do { (t)->domain = (uint8_t)(d); } while (0)
#else
#define TSOCKET_SET_DOMAIN(t, d) do { (void)(t); (void)(d); } while (0)
#endif /* WOLFIP_IPV6 */

/* Report a socket's own or peer address, in the family the application
 * opened the socket with rather than the one the packets are using. An
 * AF_INET6 socket talking to an IPv4 peer is told ::ffff:a.b.c.d, because
 * that is the address type it is prepared to parse (RFC 3493 s3.7).
 *
 * `addrlen` is an input-only bound at both call sites, which is why it is
 * const: getsockname() and getpeername() here do not report back how much
 * they wrote. */
static int tsocket_getname(const struct tsocket *t, struct wolfIP_sockaddr *addr,
                           const socklen_t *addrlen, int peer)
{
    if (!addr)
        return -WOLFIP_EINVAL;
#if WOLFIP_IPV6
    if (t->domain == AF_INET6) {
        socklen_t len = sizeof(struct wolfIP_sockaddr_in6);
        ip6 a;

        if (addrlen && (*addrlen < len))
            return -1;
        if (peer)
            tsocket_remote_ip6(t, &a);
        else
            tsocket_local_ip6(t, &a);
        return sock_addr_from_ip6(addr, &len, &a,
                                  peer ? t->dst_port : t->src_port, t->if_idx);
    }
#endif
    {
        struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)addr;

        if (addrlen && (*addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -1;
        sin->sin_family = AF_INET;
        sin->sin_port = ee16(peer ? t->dst_port : t->src_port);
        sin->sin_addr.s_addr = ee32(peer ? t->remote_ip : t->local_ip);
        return 0;
    }
}

/* ICMP and ICMPv6 are different protocols with different numbers, and each
 * belongs to one family: SOCK_DGRAM/IPPROTO_ICMP on AF_INET, and
 * SOCK_DGRAM/IPPROTO_ICMPV6 on AF_INET6. Pairing them the other way round is
 * refused rather than quietly accepted, because the socket would then never
 * match anything on receive. */
static int icmp_protocol_matches_domain(int domain, int protocol)
{
#if WOLFIP_IPV6
    if (domain == AF_INET6)
        return (protocol == WI_IPPROTO_ICMPV6) ? 1 : 0;
#else
    (void)domain;
#endif
    return (protocol == WI_IPPROTO_ICMP) ? 1 : 0;
}

int wolfIP_sock_socket(struct wolfIP *s, int domain, int type, int protocol)
{
    struct tsocket *ts;
#if WOLFIP_RAWSOCKETS || WOLFIP_PACKET_SOCKETS
    int base_type = type;
#endif
    if (!s)
        return -WOLFIP_EINVAL;
#if WOLFIP_IPV6
    if ((domain != AF_INET) && (domain != AF_INET6))
        goto packet_try;
#else
    if (domain != AF_INET)
        goto packet_try;
#endif
    if (type == IPSTACK_SOCK_STREAM) {
        ts = tcp_new_socket(s);
        if (!ts)
            return -1;
        TSOCKET_SET_DOMAIN(ts, domain);
        return sock_fd_open(s, MARK_TCP_SOCKET, (int)(ts - s->tcpsockets));
    } else if (type == IPSTACK_SOCK_DGRAM) {
        if (protocol == 0 || protocol == WI_IPPROTO_UDP) {
            ts = udp_new_socket(s);
            if (!ts)
                return -1;
            TSOCKET_SET_DOMAIN(ts, domain);
            return sock_fd_open(s, MARK_UDP_SOCKET, (int)(ts - s->udpsockets));
        } else if (icmp_protocol_matches_domain(domain, protocol)) {
            ts = icmp_new_socket(s);
            if (!ts)
                return -1;
            TSOCKET_SET_DOMAIN(ts, domain);
            return sock_fd_open(s, MARK_ICMP_SOCKET, (int)(ts - s->icmpsockets));
        } else {
            return -1;
        }
    }
#if WOLFIP_RAWSOCKETS
    else if (base_type == IPSTACK_SOCK_RAW) {
        struct rawsocket *rs;
        int hdrincl = 0;
#ifdef IPPROTO_RAW
        if (protocol == IPPROTO_RAW)
            hdrincl = 1;
#endif
        rs = raw_new_socket(s, protocol, hdrincl);
        if (!rs)
            return -1;
        return sock_fd_open(s, MARK_RAW_SOCKET, (int)(rs - s->rawsockets));
    }
#endif
    return -1;

packet_try:
#if WOLFIP_PACKET_SOCKETS
    if (domain == AF_PACKET && base_type == IPSTACK_SOCK_RAW) {
        struct packetsocket *ps;
        ps = packet_new_socket(s, protocol);
        if (!ps)
            return -1;
        return sock_fd_open(s, MARK_PACKET_SOCKET, (int)(ps - s->packetsockets));
    }
#endif
    return -1;
}

/* Forward declaration: defined below, used by port_alloc_random. */
static int bind_port_in_use(const struct tsocket *arr, int n,
                            const struct tsocket *self,
                            ip4 new_local_ip, uint16_t new_port);

/* Pick a source port (or ICMP id) that no other socket in arr claims.
 * Start from a random value >= min_port, then walk forward on a
 * collision (wrapping to min_port) until every candidate in
 * min_port..65535 has been tried. local_ip may be IPADDR_ANY when the
 * route is not resolved yet; the check then compares ports only.
 * Returns 0 when the range holds no free port: a collided value would
 * break the "no other socket claims it" contract. */
static uint16_t port_alloc_random(const struct tsocket *arr, int n,
                                  const struct tsocket *self,
                                  ip4 local_ip, uint16_t min_port)
{
    uint16_t port;
    uint16_t scanned;
    uint16_t range;
    range = (uint16_t)(0x10000 - min_port);
    port = (uint16_t)(wolfIP_getrandom() & 0xFFFF);
    if (port < min_port)
        port = (uint16_t)(min_port + (port % range));
    scanned = 0;
    do {
        if (!bind_port_in_use(arr, n, self, local_ip, port))
            return port;
        port++;
        if (port < min_port)
            port = min_port;
        scanned++;
    } while (scanned < range);
    return 0;
}

int wolfIP_sock_connect(struct wolfIP *s, int sockfd, const struct wolfIP_sockaddr *addr,
                        socklen_t addrlen)
{
    struct tsocket *ts;
    const struct wolfIP_sockaddr_in *sin;
    unsigned int if_idx;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if ((!addr)|| (sockfd < 0))
        return -WOLFIP_EINVAL;
    if (!s)
        return -WOLFIP_EINVAL;
    sin = (const struct wolfIP_sockaddr_in *)addr;
#if WOLFIP_IPV6
    /* An AF_INET6 socket connecting to a real IPv6 address. A v4-mapped
     * destination is IPv4 on the wire and falls through to the code below
     * with an equivalent sockaddr_in, so there is one connect path per
     * family rather than per socket domain. */
    if (addr->sa_family == AF_INET6) {
        struct wolfIP_sockaddr_in sin4;
        ip6 dst6;
        uint16_t dport = 0;
        unsigned int scope6 = 0;

        ts = wolfIP_socket_from_fd(s, sockfd);
        if (!ts || (ts->domain != AF_INET6))
            return -WOLFIP_EINVAL;
        if (sock_addr_to_ip6(addr, addrlen, &dst6, &dport, &scope6) != 0)
            return -WOLFIP_EINVAL;
        /* Recorded before any routing decision: a scoped destination is
         * reached over the link the caller named, not the first one that
         * happens to carry IPv6. */
        ip6_set_zone(s, ts, &dst6, scope6);
        if (ts->v6only && !ip6_addr_is_wire_v6(&dst6))
            return -WOLFIP_EINVAL;
        if (ip6_addr_is_wire_v6(&dst6)) {
            if ((dport == 0) && !IS_SOCKET_ICMP(sockfd))
                return -WOLFIP_EINVAL;
            if (ip6_is_multicast(&dst6))
                return -WOLFIP_EINVAL;
            if (IS_SOCKET_UDP(sockfd)) {
                if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
                    return -WOLFIP_EINVAL;
                if (udp6_prepare_tx(s, ts, &dst6) != 0)
                    return -WOLFIP_EINVAL;
                ts->peer_is_v6 = 1;
                ip6_copy(&ts->remote_ip6, &dst6);
                ts->dst_port = dport;
                ts->sock.udp.connected = 1;
                return 0;
            }
            if (IS_SOCKET_TCP(sockfd)) {
                if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
                    return -WOLFIP_EINVAL;
                return tcp6_connect(s, ts, &dst6, dport);
            }
            if (IS_SOCKET_ICMP(sockfd)) {
                /* ICMPv6 has no ports, so connect() only fixes the peer. */
                if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
                    return -WOLFIP_EINVAL;
                ts->peer_is_v6 = 1;
                ip6_copy(&ts->remote_ip6, &dst6);
                return 0;
            }
            return -WOLFIP_EINVAL;
        }
        /* A live TCP connection is a single peer: connect() on an
         * ESTABLISHED/SYN_SENT socket is idempotent and must not move the
         * framing, so check the state before the IPv6 peer state goes away.
         * Mirrors tcp6_connect(), which guards state first. */
        if (IS_SOCKET_TCP(sockfd)) {
            if (ts->sock.tcp.state == TCP_ESTABLISHED)
                return 0;
            if (ts->sock.tcp.state == TCP_SYN_SENT)
                return -WOLFIP_EAGAIN;
            if (ts->sock.tcp.state != TCP_CLOSED)
                return -WOLFIP_EINVAL;
        }
        /* Moving to a v4-mapped peer moves the socket back to IPv4, so the
         * IPv6 peer state has to go with it: a socket left with peer_is_v6
         * set would take the IPv6 transmit path on its next send and address
         * it to whichever IPv6 peer it used to be connected to. The sendto
         * arm clears the same two fields for the same reason. */
        ts->peer_is_v6 = 0;
        ip6_set_unspecified(&ts->remote_ip6);
        memset(&sin4, 0, sizeof(sin4));
        sin4.sin_family = AF_INET;
        sin4.sin_port = ee16(dport);
        sin4.sin_addr.s_addr =
            ee32(ip6_is_v4mapped(&dst6) ? ip6_get_v4mapped(&dst6) : IPADDR_ANY);
        return wolfIP_sock_connect(s, sockfd,
                                   (struct wolfIP_sockaddr *)&sin4,
                                   sizeof(sin4));
    }
#endif
    if (IS_SOCKET_UDP(sockfd)) {
        struct ipconf *conf;
        uint16_t new_dst_port;
        ip4 new_remote_ip;
        uint8_t new_if_idx;
        ip4 new_local_ip;

        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        if (addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -WOLFIP_EINVAL;
        if (sin->sin_family != AF_INET)
            return -WOLFIP_EINVAL;

        /* Resolve everything into locals first; the socket's
         * dst_port/remote_ip/connected fields are observed by
         * udp_try_recv to gate the peer RX filter, so they must not
         * be left mutated if any validation below fails. */
        new_dst_port = ee16(sin->sin_port);
        new_remote_ip = ee32(sin->sin_addr.s_addr);
        if (ts->bound_local_ip != IPADDR_ANY) {
            int bound_match = 0;
            unsigned int bound_if = wolfIP_if_for_local_ip(s,
                    ts->bound_local_ip, &bound_match);
            if (!bound_match)
                return -WOLFIP_EINVAL;
            new_if_idx = (uint8_t)bound_if;
            new_local_ip = ts->bound_local_ip;
        } else {
            if_idx = wolfIP_route_for_ip(s, new_remote_ip);
            conf = wolfIP_ipconf_at(s, if_idx);
            new_if_idx = (uint8_t)if_idx;
            if (conf && conf->ip != IPADDR_ANY)
                new_local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                new_local_ip = (primary && primary->ip != IPADDR_ANY)
                        ? primary->ip : IPADDR_ANY;
            }
        }
        ts->dst_port = new_dst_port;
        ts->remote_ip = new_remote_ip;
        ts->if_idx = new_if_idx;
        ts->local_ip = new_local_ip;
        ts->sock.udp.connected = 1;
        return 0;
    } else if (IS_SOCKET_ICMP(sockfd)) {
        struct ipconf *conf;
        ip4 new_remote_ip;
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;

        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
        if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -WOLFIP_EINVAL;
        /* Resolve into a local first, as in the UDP branch above: a failed
         * bound-address check must not narrow the receive filter. */
        new_remote_ip = ee32(sin->sin_addr.s_addr);
        if (ts->bound_local_ip != IPADDR_ANY) {
            int bound_match = 0;
            unsigned int bound_if = wolfIP_if_for_local_ip(s, ts->bound_local_ip, &bound_match);
            if (!bound_match)
                return -WOLFIP_EINVAL;
            ts->remote_ip = new_remote_ip;
            ts->if_idx = (uint8_t)bound_if;
            ts->local_ip = ts->bound_local_ip;
        } else {
            ts->remote_ip = new_remote_ip;
            if_idx = wolfIP_route_for_ip(s, ts->remote_ip);
            conf = wolfIP_ipconf_at(s, if_idx);
            ts->if_idx = (uint8_t)if_idx;
            if (ts->local_ip == 0 && conf && conf->ip != IPADDR_ANY)
                ts->local_ip = conf->ip;
            else if (ts->local_ip == 0) {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    ts->local_ip = primary->ip;
            }
        }
        return 0;
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sockfd)) {
        unsigned int if_idx;
        struct ipconf *conf;
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -WOLFIP_EINVAL;
        rs->remote_ip = ee32(sin->sin_addr.s_addr);
        if_idx = raw_route_for_ip(s, rs, rs->remote_ip, rs->dontroute);
        rs->if_idx = (uint8_t)if_idx;
        if (!rs->ipheader_include) {
            conf = wolfIP_ipconf_at(s, if_idx);
            if (rs->bound_local_ip != IPADDR_ANY)
                rs->local_ip = rs->bound_local_ip;
            else if (conf && conf->ip != IPADDR_ANY)
                rs->local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    rs->local_ip = primary->ip;
            }
        }
        return 0;
    }
#endif

    if (!IS_SOCKET_TCP(sockfd))
        return -WOLFIP_EINVAL;
    if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
        return -WOLFIP_EINVAL;

    ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
    if (ts->sock.tcp.state == TCP_ESTABLISHED)
        return 0;
    if (ts->sock.tcp.state == TCP_SYN_SENT)
        return -WOLFIP_EAGAIN; /* Call again */
    if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
        return -WOLFIP_EINVAL;
    if (ts->sock.tcp.state == TCP_CLOSED) {
        struct ipconf *conf;
        ip4 new_remote_ip = ee32(sin->sin_addr.s_addr);
        uint8_t new_if_idx;
        ip4 new_local_ip;

        /* A TCP connection is a single peer: broadcast destinations get
         * answers from every host on the segment and multicast groups have
         * no single peer, so an active OPEN to either is invalid. Reject
         * before mutating the socket, mirroring the inbound SYN filter. */
        if (wolfIP_ip_is_broadcast(s, new_remote_ip) ||
                wolfIP_ip_is_multicast(new_remote_ip))
            return -WOLFIP_EINVAL;

        /* Resolve and validate the local binding into locals before mutating
         * the socket. A failed validation here must not leave the socket in
         * TCP_SYN_SENT (no SYN queued, no RTO timer), which would make every
         * later connect return EAGAIN forever. Mirrors the UDP arm above. */
        if (ts->bound_local_ip != IPADDR_ANY) {
            int bound_match = 0;
            unsigned int bound_if = wolfIP_if_for_local_ip(s, ts->bound_local_ip, &bound_match);
            if (!bound_match)
                return -WOLFIP_EINVAL;
            new_if_idx = (uint8_t)bound_if;
            new_local_ip = ts->bound_local_ip;
        } else {
            if_idx = wolfIP_route_for_ip(s, new_remote_ip);
            conf = wolfIP_ipconf_at(s, if_idx);
            new_if_idx = (uint8_t)if_idx;
            if (conf && conf->ip != IPADDR_ANY)
                new_local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    new_local_ip = primary->ip;
                else
                    new_local_ip = IPADDR_ANY;
            }
        }
        ts->sock.tcp.state = TCP_SYN_SENT;
        ts->remote_ip = new_remote_ip;
        ts->if_idx = new_if_idx;
        ts->local_ip = new_local_ip;
        if (!ts->src_port) {
            /* Check the collision against the bind claim, not the egress
             * address resolved above: a wildcard-bound socket owns the
             * port on every address. */
            ip4 claim = ts->bound ? ts->bound_local_ip : ts->local_ip;
            ts->src_port = port_alloc_random(s->tcpsockets, MAX_TCPSOCKETS,
                                             ts, claim, 1024);
            if (ts->src_port == 0) {
                ts->sock.tcp.state = TCP_CLOSED;
                return -WOLFIP_EAGAIN;
            }
        }
        ts->dst_port = ee16(sin->sin_port);
        ts->sock.tcp.seq = wolfIP_getrandom();
        ts->sock.tcp.snd_una = ts->sock.tcp.seq;
        if (wolfIP_filter_notify_socket_event(
                WOLFIP_FILT_CONNECTING, s, ts,
                ts->local_ip, ts->src_port, ts->remote_ip, ts->dst_port) != 0) {
            ts->sock.tcp.state = TCP_CLOSED;
            return -1;
        }
        ts->sock.tcp.ctrl_rto_retries = 0;
        if (tcp_send_syn(ts, TCP_FLAG_SYN) < 0) {
            ts->sock.tcp.state = TCP_CLOSED;
            return -WOLFIP_EAGAIN;
        }
        if (tcp_ctrl_rto_start(ts, s->last_tick) < 0) {
            fifo_init(&ts->sock.tcp.txbuf, ts->txmem, TXBUF_SIZE);
            ts->sock.tcp.state = TCP_CLOSED;
            return -WOLFIP_EAGAIN;
        }
        return -WOLFIP_EAGAIN;
    }
    return -WOLFIP_EINVAL;
}

/* Aborted accept clone: clear the listener's callback before teardown so
 * close_socket() takes the plain path instead of deferring a
 * CB_EVENT_CLOSED for a descriptor accept() never returned. */
static void abort_accept_clone(struct tsocket *ts)
{
    ts->callback = NULL;
    ts->callback_arg = NULL;
    close_socket(ts);
}

int wolfIP_sock_accept(struct wolfIP *s, int sockfd, struct wolfIP_sockaddr *addr, socklen_t *addrlen)
{
    struct tsocket *ts;
    struct tsocket *newts;
    socklen_t caller_len;

    if ((addr) && (!(addrlen) || (*addrlen < sizeof(struct wolfIP_sockaddr_in))))
        return -WOLFIP_EINVAL;

    if (sockfd < 0)
        return -WOLFIP_EINVAL;

    if (!s)
        return -WOLFIP_EINVAL;

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;

    /* The caller's buffer size is kept, because *addrlen is overwritten
     * below with what was actually written and the family-aware reporting
     * still has to check it will fit. An AF_INET6 listener reports a
     * sockaddr_in6, which is larger than the IPv4 answer written here. */
    caller_len = addrlen ? *addrlen : 0;
    if (addrlen)
        *addrlen = sizeof(struct wolfIP_sockaddr_in);

    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
#if WOLFIP_IPV6
        /* An AF_INET6 listener reports a sockaddr_in6, larger than the
         * sockaddr_in the entry check above allows. caller_len is the
         * caller's buffer size (*addrlen is overwritten above); validate it
         * here, before a child is dequeued, cloned, or SYN-ACKed, so a short
         * buffer fails without consuming the connection or reverting the
         * listener (which would wipe an in-flight handshake). */
        if (addr && ts->domain == AF_INET6 &&
                caller_len < (socklen_t)sizeof(struct wolfIP_sockaddr_in6))
            return -WOLFIP_EINVAL;
#endif
        newts = ts->sock.tcp.is_listener ? tcp_parked_ready(s, ts) : NULL;
        if (newts) {
            newts->sock.tcp.parked = 0;
            if (newts->sock.tcp.preaccept_timeout_active)
                tcp_preaccept_timeout_stop(newts);
            newts->callback = ts->callback;
            newts->callback_arg = ts->callback_arg;
            newts->events = 0;
            if ((queue_len(&newts->sock.tcp.rxbuf) > 0) ||
                    (newts->sock.tcp.state == TCP_CLOSE_WAIT))
                newts->events |= CB_EVENT_READABLE;
            if (tx_has_writable_space(newts))
                newts->events |= CB_EVENT_WRITABLE;
            /* The listener's READABLE is an edge: raise it again for what still waits. */
            if ((tcp_parked_ready(s, ts) != NULL) ||
                    (ts->sock.tcp.state == TCP_SYN_RCVD) ||
                    (ts->sock.tcp.state == TCP_ESTABLISHED) ||
                    (ts->sock.tcp.state == TCP_CLOSE_WAIT)) {
                ts->events |= CB_EVENT_READABLE;
                if (ts->callback)
                    wolfIP_wake(s);
            }
            if (addr) {
                /* Reported in the accepted socket's family, as in the
                 * SYN_RCVD path below. */
                if (tsocket_getname(newts, addr, &caller_len, 1) != 0) {
                    close_socket(newts);
                    tcp_listener_revert_to_listen(ts);
                    return -WOLFIP_EINVAL;
                }
            }
            if (addrlen) {
#if WOLFIP_IPV6
                *addrlen = (newts->domain == AF_INET6) ?
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in6) :
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in);
#else
                *addrlen = sizeof(struct wolfIP_sockaddr_in);
#endif
            }
            return sock_fd_open(s, MARK_TCP_SOCKET, (int)(newts - s->tcpsockets));
        }
        if (ts->sock.tcp.is_listener &&
                (ts->sock.tcp.state == TCP_ESTABLISHED ||
                 ts->sock.tcp.state == TCP_CLOSE_WAIT)) {
            /* The network task can consume SYN, final ACK and initial
             * application data in one poll step before the listening task
             * runs. Preserve that completed connection in a child socket,
             * including its queued data, and restore this descriptor as the
             * listener. A shallow struct copy alone is not enough: the FIFO
             * and queue carry pointers to their owning socket's storage.
             * A peer that also closed before accept() (CLOSE_WAIT) is handed
             * over the same way: the application reads the queued bytes and
             * then EOF, instead of accept() failing on a readable listener
             * and spinning the poll loop until the pre-accept timeout. */
            newts = tcp_new_socket(s);
            /* No slot yet: it waits on the listener, bounded by the pre-accept timeout. */
            if (!newts)
                return -WOLFIP_EAGAIN;
            tcp_preaccept_timeout_stop(ts);
            *newts = *ts;
            newts->sock.tcp.is_listener = 0;
            newts->sock.tcp.preaccept_timeout_active = 0;
            newts->sock.tcp.rxbuf.data = newts->rxmem;
            /* The timer ids belong to the listener: the revert below cancels
             * them, so the child must not keep a copy it could cancel or
             * restart later. tmr_rto is already stopped above. */
            newts->sock.tcp.tmr_rto = NO_TIMER;
            newts->sock.tcp.tmr_persist = NO_TIMER;
            /* A wildcard listener leaves bound_local_ip unset; the accepted
             * connection is bound to the address the SYN arrived on, as in
             * the SYN_RCVD clone path below. */
            newts->bound_local_ip = (ts->bound_local_ip != IPADDR_ANY) ?
                ts->bound_local_ip : ts->local_ip;
            /* The only retransmittable segment possible before accept is the
             * SYN-ACK, which the ESTABLISHED transition proves was
             * acknowledged: do not carry a stale queued copy into the
             * accepted stream. The FIFO can also hold a pure ACK for the
             * peer's early data or FIN that flush_tcp_tx() has not sent yet
             * (accept() from a socket callback runs before the flush), and
             * an ACK occupies no sequence space, so nothing would ever
             * retransmit it. Re-arm it on the child instead of leaving the
             * peer waiting for its own retransmission timer. */
            fifo_init(&newts->sock.tcp.txbuf, newts->txmem, TXBUF_SIZE);
            newts->sock.tcp.ack_retry_pending = 1;
            wolfIP_wake(s);
            /* Readiness follows the child's own buffers. The listener's
             * CB_EVENT_READABLE means "a connection is pending accept" and
             * would otherwise dispatch a read callback on an accepted socket
             * whose RX queue is empty. */
            newts->events = 0;
            if ((queue_len(&newts->sock.tcp.rxbuf) > 0) ||
                    (newts->sock.tcp.state == TCP_CLOSE_WAIT))
                newts->events |= CB_EVENT_READABLE;
            if (tx_has_writable_space(newts))
                newts->events |= CB_EVENT_WRITABLE;
            if (addr) {
                /* Reported in the accepted socket's family, as in the
                 * SYN_RCVD path below. */
                if (tsocket_getname(newts, addr, &caller_len, 1) != 0) {
                    close_socket(newts);
                    tcp_listener_revert_to_listen(ts);
                    return -WOLFIP_EINVAL;
                }
            }
            if (addrlen) {
#if WOLFIP_IPV6
                *addrlen = (newts->domain == AF_INET6) ?
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in6) :
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in);
#else
                *addrlen = sizeof(struct wolfIP_sockaddr_in);
#endif
            }
            tcp_listener_revert_to_listen(ts);
            if (wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_ACCEPTING, s, newts,
                    newts->local_ip, newts->src_port,
                    newts->remote_ip, newts->dst_port) != 0) {
                abort_accept_clone(newts);
                return -1;
            }
            return sock_fd_open(s, MARK_TCP_SOCKET, (int)(newts - s->tcpsockets));
        }
        if ((ts->sock.tcp.state != TCP_SYN_RCVD) && (ts->sock.tcp.state != TCP_LISTEN))
            return -1;

        if (ts->sock.tcp.state == TCP_SYN_RCVD) {
            /* With no free slot the listener completes the handshake itself. */
            newts = tcp_new_socket(s);
            if (!newts)
                return -WOLFIP_EAGAIN;
            newts->sock.tcp.parked = 1;
            newts->sock.tcp.parent = (uint8_t)SOCKET_UNMARK(sockfd);
            newts->sock.tcp.parent_gen = SOCKET_GEN(sockfd);
            newts->local_ip = ts->local_ip;
            newts->bound_local_ip = (ts->bound_local_ip != IPADDR_ANY) ? ts->bound_local_ip : ts->local_ip;
            newts->if_idx = ts->if_idx;
            newts->remote_ip = ts->remote_ip;
#if WOLFIP_IPV6
            /* The accepted socket inherits the listener's family, and for an
             * IPv6 connection the addresses the SYN arrived with, which the
             * listener recorded when it moved to SYN_RCVD. Without this the
             * clone would have no peer address and its first segment would
             * go nowhere. */
            newts->domain = ts->domain;
            newts->v6only = ts->v6only;
            newts->peer_is_v6 = ts->peer_is_v6;
            newts->bound_v6 = ts->bound_v6;
            ip6_copy(&newts->local_ip6, &ts->local_ip6);
            ip6_copy(&newts->remote_ip6, &ts->remote_ip6);
            ip6_copy(&newts->bound_local_ip6,
                     ip6_is_unspecified(&ts->bound_local_ip6) ?
                         &ts->local_ip6 : &ts->bound_local_ip6);
#endif
            newts->src_port = ts->src_port;
            newts->dst_port = ts->dst_port;
            newts->sock.tcp.ack = ts->sock.tcp.ack;
            newts->sock.tcp.seq = ts->sock.tcp.seq;
            newts->sock.tcp.snd_una = newts->sock.tcp.seq;
            newts->sock.tcp.recovery_point = newts->sock.tcp.snd_una;
            newts->sock.tcp.fast_recovery = 0;
            newts->sock.tcp.last_ts = ts->sock.tcp.last_ts;
            newts->sock.tcp.peer_rwnd = ts->sock.tcp.peer_rwnd;
            newts->sock.tcp.cwnd = tcp_initial_cwnd(newts->sock.tcp.peer_rwnd, tcp_cc_mss(newts));
            newts->sock.tcp.ssthresh = tcp_initial_ssthresh(newts->sock.tcp.peer_rwnd);
            newts->sock.tcp.peer_mss = ts->sock.tcp.peer_mss;
            newts->sock.tcp.snd_wscale = ts->sock.tcp.snd_wscale;
            newts->sock.tcp.rcv_wscale = ts->sock.tcp.rcv_wscale;
            newts->sock.tcp.ws_enabled = ts->sock.tcp.ws_enabled;
            newts->sock.tcp.ws_offer = ts->sock.tcp.ws_offer;
            newts->sock.tcp.ts_enabled = ts->sock.tcp.ts_enabled;
            newts->sock.tcp.ts_offer = ts->sock.tcp.ts_offer;
            newts->sock.tcp.ts_recent_valid = ts->sock.tcp.ts_recent_valid;
            newts->sock.tcp.sack_offer = ts->sock.tcp.sack_offer;
            newts->sock.tcp.sack_permitted = ts->sock.tcp.sack_permitted;
            newts->sock.tcp.state = TCP_SYN_RCVD;
            /* Send SYN-ACK to accept connection.
             * Send the syn-ack from the newly established socket:
             * the caller could still close the listening socket
             * while we're still accepting.
             */
            if (tcp_send_syn(newts, TCP_FLAG_SYN | TCP_FLAG_ACK) < 0) {
                abort_accept_clone(newts);
                return -WOLFIP_EAGAIN;
            }
            /* Keep seq at the ISN while in SYN_RCVD: control RTO
             * retransmits rebuild the SYN-ACK from seq, and a retransmitted
             * SYN-ACK must repeat the original ISN. The final ACK handler
             * advances seq to ISN+1 when the connection is established. */
            newts->sock.tcp.ctrl_rto_retries = 0;
            if (tcp_ctrl_rto_start(newts, s->last_tick) < 0) {
                close_socket(newts);
                return -WOLFIP_EAGAIN;
            }
            if (addr) {
                /* Reported in the accepted socket's family, so an AF_INET6
                 * listener hands back a sockaddr_in6 - including
                 * ::ffff:a.b.c.d for an IPv4 peer. */
                if (tsocket_getname(newts, addr, &caller_len, 1) != 0) {
                    close_socket(newts);
                    return -WOLFIP_EINVAL;
                }
            }
            if (addrlen) {
#if WOLFIP_IPV6
                *addrlen = (newts->domain == AF_INET6) ?
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in6) :
                        (socklen_t)sizeof(struct wolfIP_sockaddr_in);
#else
                *addrlen = sizeof(struct wolfIP_sockaddr_in);
#endif
            }
            /* The accepted connection owns the handshake now (its SYN-ACK
             * lives in the clone's TX FIFO). Revert the listener to the
             * fresh-socket baseline: the old partial reset (state, RTO,
             * TX FIFO, seq, bound address) left the dead connection's PAWS
             * state (last_ts/ts_enabled/ts_recent_valid), window scale,
             * MSS and stale peer identity on the port, so the next
             * connection inherited a stale TS.Recent and had its
             * timestamped traffic dropped by PAWS. */
            tcp_ctrl_rto_stop(ts);
            tcp_listener_revert_to_listen(ts);
            if (wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_ACCEPTING, s, newts,
                    newts->local_ip, newts->src_port, newts->remote_ip, newts->dst_port) != 0) {
                abort_accept_clone(newts);
                return -1;
            }
            /* Handed out by a later accept() once the handshake completes. */
            return -WOLFIP_EAGAIN;
        } else if (ts->sock.tcp.state == TCP_LISTEN) {
            return -WOLFIP_EAGAIN;
        }
    }
    return -WOLFIP_EINVAL;
}

int wolfIP_sock_sendto(struct wolfIP *s, int sockfd, const void *buf, size_t len, int flags,
        const struct wolfIP_sockaddr *dest_addr, socklen_t addrlen)
{
    uint8_t frame[LINK_MTU];
    struct tsocket *ts;
    struct wolfIP_tcp_seg *tcp;
    struct wolfIP_udp_datagram *udp;
    struct wolfIP_icmp_packet *icmp;
#if WOLFIP_RAWSOCKETS
    struct wolfIP_ip_packet *rip;
#endif
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    tcp = (struct wolfIP_tcp_seg *)frame;
    udp = (struct wolfIP_udp_datagram *)frame;
    icmp = (struct wolfIP_icmp_packet *)frame;
#if WOLFIP_RAWSOCKETS
    rip = (struct wolfIP_ip_packet *)frame;
#endif
    (void)flags;

    if (sockfd < 0)
        return -WOLFIP_EINVAL;

    if (!s)
        return -WOLFIP_EINVAL;

    if ((!buf) || (len == 0))
        return -1;

    if (IS_SOCKET_TCP(sockfd)) {
        size_t sent = 0;
        unsigned int push_iter = 0;
        uint32_t last_desc_pos = 0;
        int last_desc_valid = 0;
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;

        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        if (ts->sock.tcp.is_listener)
            return -1;
        if (ts->sock.tcp.state == TCP_SYN_SENT ||
                ts->sock.tcp.state == TCP_SYN_RCVD)
            return -WOLFIP_EAGAIN;
        if (ts->sock.tcp.state != TCP_ESTABLISHED &&
                ts->sock.tcp.state != TCP_CLOSE_WAIT)
            return -1;

        while (sent < len) {
            uint32_t payload_len;
            uint32_t payload_cap = (uint32_t)(len - sent);
            uint32_t opt_len = ts->sock.tcp.ts_enabled ? TCP_OPTIONS_LEN : 0;
            uint32_t frame_base = (uint32_t)(sizeof(struct wolfIP_tcp_seg) + opt_len);
            uint32_t tx_cap = tcp_tx_payload_cap(ts);
            push_iter++;
            if (payload_cap > tx_cap)
                payload_cap = tx_cap;
            payload_len = fifo_max_push_payload(&ts->sock.tcp.txbuf, frame_base, payload_cap);
            if (payload_len == 0) {
                break;
            }
            if (payload_len > tx_cap)
                payload_len = tx_cap;
            memset(tcp, 0, sizeof(struct wolfIP_tcp_seg));
            tcp->src_port = ee16(ts->src_port);
            tcp->dst_port = ee16(ts->dst_port);
            tcp->seq = ee32(ts->sock.tcp.seq);
            tcp->ack = ee32(ts->sock.tcp.ack);
            tcp->hlen = (uint8_t)((TCP_HEADER_LEN + opt_len) << 2);
            tcp->flags = TCP_FLAG_ACK;
            tcp->win = ee16(tcp_adv_win(ts, 1));
            tcp->csum = 0;
            tcp->urg = 0;
            if (ts->sock.tcp.ts_enabled) {
                struct tcp_opt_ts *tsopt = (struct tcp_opt_ts *)tcp->data;
                tsopt->opt = TCP_OPTION_TS;
                tsopt->len = TCP_OPTION_TS_LEN;
                tsopt->val = ee32(s->last_tick & 0xFFFFFFFF);
                tsopt->ecr = ts->sock.tcp.last_ts;
                tsopt->pad = 0x01;
                tsopt->eoo = 0x00;
            }
            memcpy((uint8_t *)tcp->data + opt_len, (const uint8_t *)buf + sent, payload_len);
            if (fifo_push(&ts->sock.tcp.txbuf, tcp,
                    sizeof(struct wolfIP_tcp_seg) + opt_len + payload_len) < 0) {
                break;
            }
            if (ts->sock.tcp.txbuf.last_valid) {
                last_desc_pos = ts->sock.tcp.txbuf.last_pos;
                last_desc_valid = 1;
            }
            sent += payload_len;
            ts->sock.tcp.seq += payload_len;
            if (push_iter > 256) {
                break;
            }
        }
        if (sent == 0) {
            return -WOLFIP_EAGAIN;
        } else {
            if (last_desc_valid) {
                struct pkt_desc *last_desc =
                    (struct pkt_desc *)(ts->sock.tcp.txbuf.data + last_desc_pos);
                struct wolfIP_tcp_seg *last_tcp =
                    (struct wolfIP_tcp_seg *)((uint8_t *)last_desc + sizeof(*last_desc));
                last_tcp->flags |= TCP_FLAG_PSH;
            }
            wolfIP_wake(s);
            return sent;
        }
    } else if (IS_SOCKET_UDP(sockfd)) {
        const struct wolfIP_sockaddr_in *sin = (const struct wolfIP_sockaddr_in *)dest_addr;
        unsigned int if_idx;
        struct ipconf *conf;
        uint16_t dst_port;
        ip4 remote_ip;
        ip4 src_ip = 0;
        uint32_t ip_mtu;
        uint32_t frame_len;
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;

        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        if ((ts->dst_port == 0) && (dest_addr == NULL))
            return -1;
#if WOLFIP_IPV6
        /* Which family this datagram travels as is decided by the
         * destination, not by the socket: a v4-mapped destination on an
         * AF_INET6 socket goes out as IPv4 (RFC 3493 s3.7) and falls
         * through to the code below unchanged. Only a real IPv6
         * destination takes the IPv6 path. A connected socket keeps the
         * peer connect() set - POSIX: a connected sendto ignores
         * dest_addr - so the destination is read only when not connected,
         * matching the IPv4 path's !connected guard below. */
        if (ts->domain == AF_INET6) {
            ip6 dst6;
            uint16_t dport = 0;

            if (ts->sock.udp.connected) {
                /* A connected socket keeps the peer connect() set: POSIX says
                 * a connected sendto ignores dest_addr, so the stored peer is
                 * the destination. Drop the alias so the IPv4 body below does
                 * not re-parse a sockaddr_in6 as a sockaddr_in (sin6_flowinfo
                 * would read as the IPv4 address). */
                sin = NULL;
            } else if (dest_addr) {
                unsigned int scope6 = 0;

                if (sock_addr_to_ip6(dest_addr, addrlen, &dst6, &dport,
                                     &scope6) != 0)
                    return -1;
                if (ts->v6only && !ip6_addr_is_wire_v6(&dst6))
                    return -1;
                if (ip6_addr_is_wire_v6(&dst6)) {
                    ip6_set_zone(s, ts, &dst6, scope6);
                    ts->peer_is_v6 = 1;
                    ip6_copy(&ts->remote_ip6, &dst6);
                    ts->dst_port = dport;
                } else {
                    ts->peer_is_v6 = 0;
                    ts->remote_ip = ip6_is_v4mapped(&dst6) ?
                            ip6_get_v4mapped(&dst6) : IPADDR_ANY;
                    ts->dst_port = dport;
                    /* The IPv4 body below re-reads the destination from
                     * `sin`, which here points at a sockaddr_in6: its port
                     * and address live at different offsets, so letting it
                     * re-parse would overwrite what was just decoded with
                     * whatever those bytes happen to be. The destination is
                     * already settled, so drop the pointer. */
                    sin = NULL;
                }
            }
            if (ts->peer_is_v6)
                return udp6_sendto(s, ts, frame, buf, len);
        }
#endif
        memset(udp, 0, sizeof(struct wolfIP_udp_datagram));
        /* Per-datagram addressing: an explicit sendto destination applies
         * to this datagram only. The connected peer and udp_try_recv's
         * filter are set only by connect(), and must survive this send
         * even when the validation below fails. */
        dst_port = ts->dst_port;
        remote_ip = ts->remote_ip;
        if (sin) {
            if (addrlen < sizeof(struct wolfIP_sockaddr_in))
                return -1;
            dst_port = ee16(sin->sin_port);
            remote_ip = ee32(sin->sin_addr.s_addr);
        }
        if ((dst_port == 0) || (remote_ip == 0))
            return -1;
        if (ts->src_port == 0) {
            ts->src_port = port_alloc_random(s->udpsockets, MAX_UDPSOCKETS,
                                             ts, IPADDR_ANY, 1024);
            if (ts->src_port == 0)
                return -WOLFIP_EAGAIN;
        }
        if_idx = wolfIP_route_for_ip(s, remote_ip);
#ifdef IP_MULTICAST
        if (wolfIP_ip_is_multicast(remote_ip) && ts->sock.udp.mcast_if_set)
            if_idx = ts->sock.udp.mcast_if_idx;
#endif
        conf = wolfIP_ipconf_at(s, if_idx);
        /* A socket bound to a specific address pins its source; a
         * wildcard (or unbound) socket sources each datagram from the
         * egress interface's address. local_ip stays egress-only;
         * ingress matching uses bound_local_ip. */
        if (ts->bound && ts->bound_local_ip != IPADDR_ANY)
            src_ip = ts->local_ip;
        if (src_ip == 0) {
            if (conf && conf->ip != IPADDR_ANY)
                src_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    src_ip = primary->ip;
                else
                    src_ip = IPADDR_ANY;
            }
        }
        /* Bind the socket's egress state once for any sendto (connected or
         * not): an unbound socket that sends to an explicit destination must
         * still get a local address + egress iface so replies are accepted
         * (udp_try_recv bound_match) and getsockname is sane. */
        if (ts->local_ip == 0)
            ts->local_ip = src_ip;
        ts->if_idx = (uint8_t)if_idx;
        ip_mtu = wolfIP_ip_mtu_to(s, if_idx, src_ip, remote_ip);
        if (ip_mtu <= (IP_HEADER_LEN + UDP_HEADER_LEN) ||
                len > ip_mtu - IP_HEADER_LEN - UDP_HEADER_LEN)
            return -1; /* Fragmentation not supported */
        frame_len = (uint32_t)sizeof(struct wolfIP_udp_datagram) + (uint32_t)len;
        if (!fifo_can_push_len(&ts->sock.udp.txbuf, frame_len)) {
            return -WOLFIP_EAGAIN;
        }

        udp->src_port = ee16(ts->src_port);
        udp->dst_port = ee16(dst_port);
        udp->len = ee16(len + UDP_HEADER_LEN);
        udp->csum = 0;
        memcpy(udp->data, buf, len);
        /* Pin the IP header to this datagram's destination/source; the
         * flush only adds the link-layer header. */
        ip_output_add_header(ts, &udp->ip, WI_IPPROTO_UDP, src_ip, remote_ip,
                (uint16_t)(frame_len - ETH_HEADER_LEN));
        if (fifo_push(&ts->sock.udp.txbuf, udp, frame_len) < 0)
            return -WOLFIP_EAGAIN;
        wolfIP_wake(s);
        if (sin && !ts->sock.udp.connected) {
            /* An unconnected socket adopts the explicit destination as
             * its last destination for subsequent plain sends (DHCP/DNS
             * rely on it). A connected socket's peer is set only by
             * connect() and survives a per-datagram sendto address. */
            ts->dst_port = dst_port;
            ts->remote_ip = remote_ip;
        }
        return len;
    } else if (IS_SOCKET_ICMP(sockfd)) {
        const struct wolfIP_sockaddr_in *sin = (const struct wolfIP_sockaddr_in *)dest_addr;
        unsigned int if_idx;
        struct ipconf *conf;
        uint32_t payload_len = (uint32_t)len;
        uint32_t ip_mtu;
        uint32_t frame_len;
        ip4 remote_ip;
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
#if WOLFIP_IPV6
        if (ts->domain == AF_INET6) {
            ip6 dst6;

            if (dest_addr) {
                unsigned int scope6 = 0;

                if (sock_addr_to_ip6(dest_addr, addrlen, &dst6, NULL,
                                     &scope6) != 0)
                    return -1;
                if (ts->v6only && !ip6_addr_is_wire_v6(&dst6))
                    return -1;
                if (!ip6_addr_is_wire_v6(&dst6)) {
                    /* A v4-mapped destination on an ICMPv6 socket would mean
                     * sending ICMPv4 from a socket the application opened for
                     * ICMPv6, which are different protocols with different
                     * type numbers. Refused rather than silently
                     * reinterpreted. */
                    return -WOLFIP_EINVAL;
                }
                /* Per-datagram addressing: the sendto destination is for
                 * this datagram only and must not become the socket's peer.
                 * The receive path filters replies against the peer, and a
                 * peer that follows sendto() would make a ping to a second
                 * host swallow the first host's replies. The peer is set
                 * by connect() alone, as on the IPv4 path. */
                ip6_set_zone(s, ts, &dst6, scope6);
                return icmp6_sendto(s, ts, frame, buf, len, &dst6);
            }
            /* Plain send: the connected peer, if there is one. */
            if (!ts->peer_is_v6)
                return -1;
            return icmp6_sendto(s, ts, frame, buf, len, &ts->remote_ip6);
        }
#endif
        /* Per-datagram addressing: an explicit sendto destination applies to
         * this datagram only. The connected peer and icmp_try_recv's source
         * filter are set only by connect(), and must survive this send even
         * when the validation below fails. */
        remote_ip = ts->remote_ip;
        if (sin) {
            if (addrlen < sizeof(struct wolfIP_sockaddr_in))
                return -1;
            remote_ip = ee32(sin->sin_addr.s_addr);
        }
        if (remote_ip == 0)
            return -1;
        if (ts->src_port == 0) {
            ts->src_port = port_alloc_random(s->icmpsockets, MAX_ICMPSOCKETS,
                                             ts, IPADDR_ANY, 1);
            if (ts->src_port == 0)
                return -WOLFIP_EAGAIN;
        }
        if (ts->bound_local_ip != IPADDR_ANY) {
            int bound_match = 0;
            unsigned int bound_if = wolfIP_if_for_local_ip(s, ts->bound_local_ip, &bound_match);
            if (!bound_match)
                return -WOLFIP_EINVAL;
            ts->if_idx = (uint8_t)bound_if;
            ts->local_ip = ts->bound_local_ip;
        } else {
            if_idx = wolfIP_route_for_ip(s, remote_ip);
            conf = wolfIP_ipconf_at(s, if_idx);
            ts->if_idx = (uint8_t)if_idx;
            if (conf && conf->ip != IPADDR_ANY)
                ts->local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    ts->local_ip = primary->ip;
            }
        }
        ip_mtu = wolfIP_ip_mtu_to(s, wolfIP_socket_if_idx(ts), ts->local_ip,
                                  remote_ip);
        if (ip_mtu <= IP_HEADER_LEN ||
                payload_len < ICMP_HEADER_LEN ||
                payload_len > (ip_mtu - IP_HEADER_LEN))
            return -WOLFIP_EINVAL;
        frame_len = (uint32_t)sizeof(struct wolfIP_ip_packet) + payload_len;
        if (!fifo_can_push_len(&ts->sock.udp.txbuf, frame_len)) {
            return -WOLFIP_EAGAIN;
        }
        if (sizeof(struct wolfIP_ip_packet) + payload_len > sizeof(frame))
            return -WOLFIP_EINVAL;
        memcpy(frame + sizeof(struct wolfIP_ip_packet), buf, payload_len);
        if (icmp->type == ICMP_ECHO_REQUEST)
            icmp_set_echo_id(icmp, ts->src_port);
        /* Pin the IP header and ICMP checksum to this datagram's
         * destination/source at enqueue time; the flush only adds the
         * link-layer header. */
        ip_output_add_header(ts, &icmp->ip, WI_IPPROTO_ICMP,
                ts->local_ip, remote_ip,
                (uint16_t)(frame_len - ETH_HEADER_LEN));
        if (fifo_push(&ts->sock.udp.txbuf, icmp, frame_len) < 0)
            return -WOLFIP_EAGAIN;
        wolfIP_wake(s);
        return (int)payload_len;
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sockfd)) {
        const struct wolfIP_sockaddr_in *sin = (const struct wolfIP_sockaddr_in *)dest_addr;
        struct rawsocket *rs;
        unsigned int if_idx;
        struct ipconf *conf;
        ip4 dst_ip = 0;
        int use_dontroute = 0;
        uint32_t total_len;

        rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        if (len == 0)
            return -WOLFIP_EINVAL;
        /* Reject payloads that cannot fit in a frame before narrowing len to
         * uint32_t below: a size_t len above the LINK_MTU-derived bound wraps
         * in the total_len computation, slips past the LINK_MTU guard, and
         * lets the payload memcpy overflow the fixed-size frame buffer. */
        if (len > (size_t)LINK_MTU)
            return -WOLFIP_EINVAL;
        if (sin) {
            if (addrlen < sizeof(struct wolfIP_sockaddr_in))
                return -WOLFIP_EINVAL;
            if (sin->sin_family != AF_INET)
                return -WOLFIP_EINVAL;
            dst_ip = ee32(sin->sin_addr.s_addr);
            rs->remote_ip = dst_ip;
        } else {
            dst_ip = rs->remote_ip;
        }
        use_dontroute = rs->dontroute;
#ifdef MSG_DONTROUTE
        if (flags & MSG_DONTROUTE)
            use_dontroute = 1;
#else
        (void)flags;
#endif

        total_len = ETH_HEADER_LEN + (uint32_t)len;
        if (!rs->ipheader_include)
            total_len += IP_HEADER_LEN;
        if (total_len > LINK_MTU)
            return -WOLFIP_EINVAL;

        if (rs->ipheader_include) {
            uint32_t ip_hlen;
            if (len < IP_HEADER_LEN)
                return -WOLFIP_EINVAL;
            /* The header is caller-supplied and its IHL is untrusted:
             * the checksum recompute below iterates IHL*4 bytes, so the
             * declared header length must fit in the supplied data. */
            if (((const uint8_t *)buf)[0] >> 4 != 4)
                return -WOLFIP_EINVAL;
            ip_hlen = (uint32_t)(((const uint8_t *)buf)[0] & 0x0fU) << 2;
            if (ip_hlen < IP_HEADER_LEN || ip_hlen > len)
                return -WOLFIP_EINVAL;
#ifdef ETHERNET
            memset(rip, 0, ETH_HEADER_LEN);
#endif
            memcpy(((uint8_t *)rip) + ETH_HEADER_LEN, buf, len);
            rip->ttl = ((const uint8_t *)buf)[8];
            total_len = (uint32_t)len + ETH_HEADER_LEN;
            if (dst_ip == 0)
                dst_ip = ee32(rip->dst);
            else {
                /* The override changes a field covered by the IPv4 header
                 * checksum, and the flush path trusts the caller's header
                 * as-is, so recompute it for the transmitted destination. */
                rip->dst = ee32(dst_ip);
                rip->csum = 0;
                iphdr_set_checksum(rip);
            }
            if (rs->remote_ip == 0 && dst_ip != 0)
                rs->remote_ip = dst_ip;
            rs->local_ip = ee32(rip->src);
        } else {
            ip4 src_ip = rs->local_ip;
            total_len = (uint32_t)len + IP_HEADER_LEN + ETH_HEADER_LEN;
            if (dst_ip == 0)
                return -WOLFIP_EINVAL;
            if_idx = raw_route_for_ip(s, rs, dst_ip, use_dontroute);
            conf = wolfIP_ipconf_at(s, if_idx);
            rs->if_idx = (uint8_t)if_idx;
            if (rs->bound_local_ip != IPADDR_ANY)
                src_ip = rs->bound_local_ip;
            else if (conf && conf->ip != IPADDR_ANY)
                src_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    src_ip = primary->ip;
            }
            rs->local_ip = src_ip;
            memset(rip, 0, sizeof(struct wolfIP_ip_packet));
            rip->ver_ihl = 0x45;
            rip->tos = 0;
            rip->len = ee16((uint16_t)(len + IP_HEADER_LEN));
            rip->id = ipcounter_next(s);
            rip->flags_fo = 0;
            rip->ttl = 64;
            rip->proto = (uint8_t)rs->protocol;
            rip->src = ee32(src_ip);
            rip->dst = ee32(dst_ip);
            rip->csum = 0;
            iphdr_set_checksum(rip);
            memcpy(rip->data, buf, len);
        }
        if (dst_ip == 0)
            return -WOLFIP_EINVAL;
        if_idx = raw_route_for_ip(s, rs, dst_ip, use_dontroute);
        rs->if_idx = (uint8_t)if_idx;
        /* wolfIP_ll_xmit() silently drops frames above the egress frame MTU. */
        if (total_len > wolfIP_frame_mtu(s, if_idx))
            return -WOLFIP_EINVAL;
        if (fifo_space(&rs->txbuf) < total_len)
            return -WOLFIP_EAGAIN;
        if (fifo_push(&rs->txbuf, rip, total_len) < 0)
            return -WOLFIP_EAGAIN;
        wolfIP_wake(s);
        return (int)len;
    }
#endif

#if WOLFIP_PACKET_SOCKETS
    else if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        const struct wolfIP_sockaddr_ll *sll = (const struct wolfIP_sockaddr_ll *)dest_addr;
        struct wolfIP_eth_frame *ethf;
        uint8_t pkt_frame[LINK_MTU];
        unsigned int tx_if = 0;
        uint16_t proto = 0;

        if (!ps)
            return -WOLFIP_EINVAL;
        if (len < ETH_HEADER_LEN || len > LINK_MTU)
            return -WOLFIP_EINVAL;
        if (dest_addr &&
                (addrlen < sizeof(struct wolfIP_sockaddr_ll) ||
                 sll->sll_family != AF_PACKET))
            return -WOLFIP_EINVAL;
        memcpy(pkt_frame, buf, len);
        ethf = (struct wolfIP_eth_frame *)pkt_frame;
        tx_if = ps->if_idx;
        proto = ps->protocol;
        if (sll) {
            if (sll->sll_ifindex >= 0 && (unsigned int)sll->sll_ifindex < s->if_count)
                tx_if = (unsigned int)sll->sll_ifindex;
            if (sll->sll_halen >= 6)
                memcpy(ethf->dst, sll->sll_addr, 6);
            if (sll->sll_protocol)
                proto = sll->sll_protocol;
        }
        if (tx_if >= s->if_count)
            tx_if = 0;
        if (len > wolfIP_frame_mtu(s, tx_if))
            return -WOLFIP_EINVAL;
        {
            struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, tx_if);
            if (ll)
                memcpy(ethf->src, ll->mac, 6);
        }
        if (proto)
            ethf->type = proto;
        ps->if_idx = (uint8_t)tx_if;
        if (fifo_space(&ps->txbuf) < len)
            return -WOLFIP_EAGAIN;
        if (fifo_push(&ps->txbuf, pkt_frame, (uint32_t)len) < 0)
            return -WOLFIP_EAGAIN;
        wolfIP_wake(s);
        return (int)len;
    }
#endif

    return -1;
}

int wolfIP_sock_send(struct wolfIP *s, int sockfd, const void *buf, size_t len, int flags)
{
    return wolfIP_sock_sendto(s, sockfd, buf, len, flags, NULL, 0);
}

int wolfIP_sock_write(struct wolfIP *s, int sockfd, const void *buf, size_t len)
{
    return wolfIP_sock_sendto(s, sockfd, buf, len, 0, NULL, 0);
}

int wolfIP_sock_recvfrom(struct wolfIP *s, int sockfd, void *buf, size_t len, int flags,
        struct wolfIP_sockaddr *src_addr, socklen_t *addrlen)
{
    uint32_t seg_len;
    struct pkt_desc *desc;
    struct wolfIP_udp_datagram *udp;
    struct wolfIP_icmp_packet *icmp;
    struct tsocket *ts;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    (void)flags;

    if (sockfd < 0)
        return -WOLFIP_EINVAL;

    if (!s)
        return -WOLFIP_EINVAL;

    /* A nonzero-length read needs a destination buffer: every socket family
     * below copies queued data into buf (queue_pop / memcpy). Reject a NULL
     * buffer here so caller misuse cannot dereference it. len == 0 (a probe)
     * stays allowed. */
    if (!buf && len > 0)
        return -WOLFIP_EINVAL;

    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        /* Pre-accept data queued on a listener belongs to the accepted socket. */
        if (ts->sock.tcp.is_listener)
            return -1;
        if (ts->sock.tcp.state == TCP_CLOSE_WAIT)
        {
            /* In close-wait, return 0 if the queue is empty */
            if (queue_len(&ts->sock.tcp.rxbuf) == 0)
                return 0;
            {
                uint16_t win_before = tcp_calc_win(ts, 1);
                int ret = queue_pop(&ts->sock.tcp.rxbuf, buf, len);
                if (ret > 0) {
                    uint16_t win_after = tcp_calc_win(ts, 1);
                    if (queue_len(&ts->sock.tcp.rxbuf) > 0) {
                        ts->events |= CB_EVENT_READABLE;
                        if (ts->callback)
                            wolfIP_wake(s);
                    }
                    if (win_after > win_before)
                        tcp_send_ack(ts);
                }
                return ret;
            }
        } else if (ts->sock.tcp.state == TCP_ESTABLISHED ||
                ts->sock.tcp.state == TCP_FIN_WAIT_1 ||
                ts->sock.tcp.state == TCP_FIN_WAIT_2) {
            uint16_t win_before = tcp_calc_win(ts, 1);
            int ret = queue_pop(&ts->sock.tcp.rxbuf, buf, len);
            if (ret > 0) {
                uint16_t win_after = tcp_calc_win(ts, 1);
                if (queue_len(&ts->sock.tcp.rxbuf) > 0) {
                    ts->events |= CB_EVENT_READABLE;
                    if (ts->callback)
                        wolfIP_wake(s);
                }
                if (win_after > win_before)
                    tcp_send_ack(ts);
            }
            return ret;
        } else if (ts->sock.tcp.state == TCP_CLOSED) {
            /* Torn-down stream (peer RST, abortive close, or reaped after
             * teardown): drain any bytes still queued, then report EOF (0)
             * instead of a bare -1. can_read() already advertises a CLOSED
             * socket as readable, and the FreeRTOS BSD recv() wrapper only
             * blocks while can_read()==0 -- so a -1 here surfaces as a
             * spurious "recv failed sock_err=1" rather than end-of-stream. */
            if (queue_len(&ts->sock.tcp.rxbuf) == 0)
                return 0;
            return queue_pop(&ts->sock.tcp.rxbuf, buf, len);
        } else if (ts->sock.tcp.state == TCP_SYN_SENT ||
                ts->sock.tcp.state == TCP_SYN_RCVD) {
            return -WOLFIP_EAGAIN;
        } else { /* closing with nothing left to read */
            return -1;
        }
    } else if (IS_SOCKET_UDP(sockfd)) {
        struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)src_addr;
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        /* An address buffer with no size to go with it is rejected before
         * anything is written into it. This has to precede the IPv6 dispatch
         * below: udp6_recvfrom()/icmp6_recvfrom() size their check off
         * *addrlen, so with addrlen NULL they would copy a 28-byte
         * sockaddr_in6 into a buffer of unknown size. */
        if (src_addr && !addrlen)
            return -WOLFIP_EINVAL;
#if WOLFIP_IPV6
        /* Dispatch on the family of the datagram at the head of the queue,
         * before the IPv4 arm below rewrites *addrlen: the whole packet is
         * queued, IP header included, so its version nibble is the answer,
         * and a dual-stack socket can be holding both kinds at once. */
        {
            struct pkt_desc *d6 = fifo_peek(&ts->sock.udp.rxbuf);

            if (d6 && ((*(const uint8_t *)(ts->rxmem + d6->pos + sizeof(*d6) +
                                           ETH_HEADER_LEN) >> 4) == 6))
                return udp6_recvfrom(s, ts, buf, len, src_addr, addrlen);
        }
#endif
        if (sin && *addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -WOLFIP_EINVAL;
#if WOLFIP_IPV6
        /* *addrlen is settled by the reporting code below, which knows the
         * socket's family; an AF_INET6 socket writes a larger address. */
        if (addrlen && (ts->domain != AF_INET6))
#else
        if (addrlen)
#endif
            *addrlen = sizeof(struct wolfIP_sockaddr_in);
        if (fifo_len(&ts->sock.udp.rxbuf) == 0)
            return -WOLFIP_EAGAIN;
        desc = fifo_peek(&ts->sock.udp.rxbuf);
        if (!desc)
            return -WOLFIP_EAGAIN;
        udp = (struct wolfIP_udp_datagram *)(ts->rxmem + desc->pos + sizeof(*desc));
        if (ee16(udp->len) < UDP_HEADER_LEN) {
            fifo_pop(&ts->sock.udp.rxbuf);
            return -WOLFIP_EINVAL;
        }
        if (ts->remote_ip == 0) {
            ip4 src_ip = ee32(udp->ip.src);
            if (src_ip != ts->local_ip)
                ts->remote_ip = src_ip;
        }
#if WOLFIP_IPV6
        if (src_addr && (ts->domain == AF_INET6)) {
            /* A dual-stack socket that received over IPv4 still reports a
             * sockaddr_in6, with the peer as ::ffff:a.b.c.d (RFC 3493
             * s3.7): an AF_INET6 application parses one address type, and
             * handing it a sockaddr_in here would be read as a
             * sockaddr_in6 whose family and port happened to line up and
             * whose address did not. */
            socklen_t want = sizeof(struct wolfIP_sockaddr_in6);
            ip6 mapped;

            if (addrlen && (*addrlen < want))
                return -WOLFIP_EINVAL;
            ip6_set_v4mapped(&mapped, ee32(udp->ip.src));
            if (sock_addr_from_ip6(src_addr, &want, &mapped,
                                   ee16(udp->src_port), ts->if_idx) != 0)
                return -WOLFIP_EINVAL;
            if (addrlen)
                *addrlen = want;
        } else
#endif
        if (sin) {
            sin->sin_family = AF_INET;
            sin->sin_port = udp->src_port;
            sin->sin_addr.s_addr = udp->ip.src;
        }
        seg_len = ee16(udp->len) - UDP_HEADER_LEN;
        if (seg_len > len) {
            fifo_pop(&ts->sock.udp.rxbuf);
            return -WOLFIP_EINVAL;
        }
        memcpy(buf, udp->data, seg_len);
        fifo_pop(&ts->sock.udp.rxbuf);
        return seg_len;
    } else if (IS_SOCKET_ICMP(sockfd)) {
        struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)src_addr;
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
        /* An address buffer with no size to go with it is rejected before
         * anything is written into it. This has to precede the IPv6 dispatch
         * below: udp6_recvfrom()/icmp6_recvfrom() size their check off
         * *addrlen, so with addrlen NULL they would copy a 28-byte
         * sockaddr_in6 into a buffer of unknown size. */
        if (src_addr && !addrlen)
            return -WOLFIP_EINVAL;
#if WOLFIP_IPV6
        /* Dispatched before the IPv4 arm rewrites *addrlen, and on the
         * family of the queued message rather than on the socket, for the
         * same reason as the UDP arm. */
        {
            struct pkt_desc *d6 = fifo_peek(&ts->sock.udp.rxbuf);

            if (d6 && ((*(const uint8_t *)(ts->rxmem + d6->pos + sizeof(*d6) +
                                           ETH_HEADER_LEN) >> 4) == 6))
                return icmp6_recvfrom(s, ts, buf, len, src_addr, addrlen);
        }
#endif
        if (sin && *addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -WOLFIP_EINVAL;
        if (addrlen)
            *addrlen = sizeof(struct wolfIP_sockaddr_in);
        desc = fifo_peek(&ts->sock.udp.rxbuf);
        if (!desc)
            return -WOLFIP_EAGAIN;
        icmp = (struct wolfIP_icmp_packet *)(ts->rxmem + desc->pos + sizeof(*desc));
        seg_len = ee16(icmp->ip.len) - IP_HEADER_LEN;
        if (seg_len > len) {
            fifo_pop(&ts->sock.udp.rxbuf);
            if (fifo_peek(&ts->sock.udp.rxbuf) == NULL)
                ts->events &= ~CB_EVENT_READABLE;
            return -1;
        }
        if (sin) {
            sin->sin_family = AF_INET;
            sin->sin_port = 0;
            sin->sin_addr.s_addr = icmp->ip.src;
        }
        memcpy(buf, &icmp->type, seg_len);
        fifo_pop(&ts->sock.udp.rxbuf);
        if (fifo_peek(&ts->sock.udp.rxbuf) == NULL)
            ts->events &= ~CB_EVENT_READABLE;
        return (int)seg_len;
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs;
        struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)src_addr;
        const uint8_t *pkt;
        ip4 src_ip;
        rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        if (sin && !addrlen)
            return -WOLFIP_EINVAL;
        if (sin && addrlen && *addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -WOLFIP_EINVAL;
        desc = fifo_peek(&rs->rxbuf);
        if (!desc)
            return -WOLFIP_EAGAIN;
        if (desc->len < IP_HEADER_LEN) {
            fifo_pop(&rs->rxbuf);
            return -WOLFIP_EINVAL;
        }
        if (desc->len > len) {
            fifo_pop(&rs->rxbuf);
            if (fifo_peek(&rs->rxbuf) == NULL)
                rs->events &= ~CB_EVENT_READABLE;
            return -WOLFIP_EINVAL;
        }
        pkt = rs->rxmem + desc->pos + sizeof(*desc);
        memcpy(&src_ip, pkt + 12, sizeof(src_ip));
        if (sin) {
            sin->sin_family = AF_INET;
            sin->sin_port = 0;
            sin->sin_addr.s_addr = src_ip;
            if (addrlen)
                *addrlen = sizeof(struct wolfIP_sockaddr_in);
        }
        memcpy(buf, pkt, desc->len);
        fifo_pop(&rs->rxbuf);
        if (fifo_peek(&rs->rxbuf) == NULL)
            rs->events &= ~CB_EVENT_READABLE;
        return (int)desc->len;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    else if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        struct wolfIP_sockaddr_ll *sll = (struct wolfIP_sockaddr_ll *)src_addr;
        struct wolfIP_eth_frame *ethf;
        uint8_t if_idx_byte;
        uint32_t frame_len;
        uint8_t *pkt;
        if (!ps)
            return -WOLFIP_EINVAL;
        if (sll && !addrlen)
            return -WOLFIP_EINVAL;
        if (sll && addrlen && *addrlen < sizeof(struct wolfIP_sockaddr_ll))
            return -WOLFIP_EINVAL;
        desc = fifo_peek(&ps->rxbuf);
        if (!desc)
            return -WOLFIP_EAGAIN;
        if (desc->len == 0)
            return -WOLFIP_EAGAIN;
        if (desc->len - 1 > len) {
            fifo_pop(&ps->rxbuf);
            if (fifo_peek(&ps->rxbuf) == NULL)
                ps->events &= ~CB_EVENT_READABLE;
            return -WOLFIP_EINVAL;
        }
        pkt = ps->rxmem + desc->pos + sizeof(*desc);
        if_idx_byte = pkt[0];
        ethf = (struct wolfIP_eth_frame *)(pkt + 1);
        frame_len = desc->len - 1;
        if (sll) {
            memset(sll, 0, sizeof(*sll));
            sll->sll_family = AF_PACKET;
            sll->sll_protocol = ethf->type;
            sll->sll_ifindex = if_idx_byte;
            sll->sll_hatype = 1;
            sll->sll_pkttype = 0;
            sll->sll_halen = 6;
            memcpy(sll->sll_addr, ethf->src, 6);
            if (addrlen)
                *addrlen = sizeof(struct wolfIP_sockaddr_ll);
        }
        memcpy(buf, ethf, frame_len);
        fifo_pop(&ps->rxbuf);
        if (fifo_peek(&ps->rxbuf) == NULL)
            ps->events &= ~CB_EVENT_READABLE;
        return (int)frame_len;
    }
#endif
    return -WOLFIP_EINVAL;
}

int wolfIP_sock_recv(struct wolfIP *s, int sockfd, void *buf, size_t len, int flags)
{
    return wolfIP_sock_recvfrom(s, sockfd, buf, len, flags, NULL, 0);
}

int wolfIP_sock_read(struct wolfIP *s, int sockfd, void *buf, size_t len)
{
    return wolfIP_sock_recvfrom(s, sockfd, buf, len, 0, NULL, 0);
}

#ifdef IP_MULTICAST
static int mcast_if_from_addr(struct wolfIP *s, ip4 if_addr, ip4 group,
                              unsigned int *if_idx)
{
    struct ipconf *conf;
    int found = 0;

    if (!s || !if_idx || !wolfIP_ip_is_multicast(group))
        return -WOLFIP_EINVAL;
    if (if_addr == IPADDR_ANY) {
        *if_idx = wolfIP_route_for_ip(s, group);
        conf = wolfIP_ipconf_at(s, *if_idx);
        /* Require a configured source IP so igmp_send_report can build a
         * valid report; otherwise the join would succeed locally but never
         * be announced on the wire. */
        if (conf && conf->ip != IPADDR_ANY)
            return 0;
        return -WOLFIP_EINVAL;
    }
    *if_idx = wolfIP_if_for_local_ip(s, if_addr, &found);
    return found ? 0 : -WOLFIP_EINVAL;
}

static int udp_mcast_join(struct wolfIP *s, struct tsocket *ts, ip4 group,
                          unsigned int if_idx)
{
    unsigned int i;
    unsigned int j;
    struct wolfIP_mcast_membership *m = NULL;

    if (!s || !ts || !wolfIP_ip_is_multicast(group) || if_idx >= s->if_count)
        return -WOLFIP_EINVAL;
    if (udp_socket_has_mcast(ts, if_idx, group))
        return -WOLFIP_EINVAL;
    for (i = 0; i < WOLFIP_UDP_MCAST_MEMBERSHIPS; i++) {
        if (ts->sock.udp.mcast[i].group == IPADDR_ANY)
            break;
    }
    if (i == WOLFIP_UDP_MCAST_MEMBERSHIPS)
        return -WOLFIP_ENOMEM;

    m = mcast_membership_find(s, if_idx, group);
    if (!m) {
        for (j = 0; j < WOLFIP_MCAST_MEMBERSHIPS; j++) {
            if (s->mcast[j].refs == 0) {
                m = &s->mcast[j];
                m->group = group;
                m->if_idx = (uint8_t)if_idx;
                m->tmr_report = NO_TIMER;
                m->tmr_unsol = NO_TIMER;
                m->report_at = 0;
                m->unsol_at = 0;
                m->S = s;
                break;
            }
        }
    }
    if (!m)
        return -WOLFIP_ENOMEM;

    ts->sock.udp.mcast[i].group = group;
    ts->sock.udp.mcast[i].if_idx = (uint8_t)if_idx;
    if (m->refs != 0xff)
        m->refs++;
    if (m->refs == 1) {
        (void)igmp_send_report(s, if_idx, group, IGMPV3_REC_MODE_IS_EXCLUDE);
        m->unsol_at = s->last_tick +
                (wolfIP_getrandom() % IGMP_UNSOLICITED_REPORT_MS) + 1U;
        m->tmr_unsol = igmp_arm_report(s, m, m->unsol_at,
                                       igmp_unsolicited_timer_cb);
        wolfIP_wake(s);
    }
    return 0;
}

static int udp_mcast_drop(struct wolfIP *s, struct tsocket *ts, ip4 group,
                          unsigned int if_idx)
{
    unsigned int i;
    struct wolfIP_mcast_membership *m;

    if (!s || !ts || !wolfIP_ip_is_multicast(group) || if_idx >= s->if_count)
        return -WOLFIP_EINVAL;
    for (i = 0; i < WOLFIP_UDP_MCAST_MEMBERSHIPS; i++) {
        if (ts->sock.udp.mcast[i].group == group &&
                ts->sock.udp.mcast[i].if_idx == if_idx)
            break;
    }
    if (i == WOLFIP_UDP_MCAST_MEMBERSHIPS)
        return -WOLFIP_EINVAL;
    ts->sock.udp.mcast[i].group = IPADDR_ANY;
    ts->sock.udp.mcast[i].if_idx = 0;

    m = mcast_membership_find(s, if_idx, group);
    if (m && m->refs > 0) {
        m->refs--;
        if (m->refs == 0) {
            /* Cancel any deferred query response before the slot is zeroed,
             * else its timer would fire into a freed membership. */
            if (m->tmr_report != NO_TIMER)
                timer_binheap_cancel(&s->timers, m->tmr_report);
            if (m->tmr_unsol != NO_TIMER)
                timer_binheap_cancel(&s->timers, m->tmr_unsol);
            (void)igmp_send_report(s, if_idx, group,
                                   IGMPV3_REC_CHANGE_TO_INCLUDE);
            memset(m, 0, sizeof(*m));
        }
    }
    return 0;
}

static void udp_mcast_drop_all(struct tsocket *ts)
{
    unsigned int i;

    if (!ts || !ts->S)
        return;
    for (i = 0; i < WOLFIP_UDP_MCAST_MEMBERSHIPS; i++) {
        if (ts->sock.udp.mcast[i].group != IPADDR_ANY) {
            (void)udp_mcast_drop(ts->S, ts, ts->sock.udp.mcast[i].group,
                                 ts->sock.udp.mcast[i].if_idx);
        }
    }
}
#endif

int wolfIP_sock_setsockopt(struct wolfIP *s, int sockfd, int level, int optname,
                           const void *optval, socklen_t optlen)
{
    struct tsocket *ts;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        int enable;
        if (!rs)
            return -WOLFIP_EINVAL;
        if (!optval || optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        memcpy(&enable, optval, sizeof(int));
        if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_RECVTTL) {
            rs->recv_ttl = enable ? 1 : 0;
            return 0;
        } else if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_HDRINCL) {
            rs->ipheader_include = enable ? 1 : 0;
            return 0;
        } else if (level == WOLFIP_SOL_SOCKET && optname == WOLFIP_SO_DONTROUTE) {
            rs->dontroute = enable ? 1 : 0;
            return 0;
        }
        return -WOLFIP_EINVAL;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    if (IS_SOCKET_PACKET(sockfd)) {
        (void)s;
        (void)level;
        (void)optname;
        (void)optval;
        (void)optlen;
        return -WOLFIP_EINVAL;
    }
#endif
    ts = wolfIP_socket_from_fd(s, sockfd);
    if (!ts)
        return -WOLFIP_EINVAL;
    if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_RECVTTL) {
        int enable;
        if (!optval || optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        memcpy(&enable, optval, sizeof(int));
        ts->recv_ttl = enable ? 1 : 0;
        return 0;
    }
    if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_TOS) {
        int tos;
        if (!optval || optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        memcpy(&tos, optval, sizeof(int));
        if (tos < 0 || tos > 255) {
            return -WOLFIP_EINVAL;
        }
        ts->tos = (uint8_t)tos;
        return 0;
    }
#if WOLFIP_IPV6
    if (level == WOLFIP_SOL_IPV6 && optname == WOLFIP_IPV6_V6ONLY) {
        int enable;

        /* This function returns 0 for options it does not implement, so an
         * unhandled IPV6_V6ONLY would look like it had been honoured
         * whatever the stack went on to do. It is stored, reported back by
         * getsockopt(), and enforced at bind() and connect(). */
        if (ts->domain != AF_INET6)
            return -WOLFIP_EINVAL;
        if (!optval || optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        memcpy(&enable, optval, sizeof(int));
        /* POSIX leaves the option settable only before the socket is bound;
         * changing it afterwards would contradict an address already
         * chosen. */
        if (ts->src_port != 0)
            return -WOLFIP_EINVAL;
        ts->v6only = enable ? 1 : 0;
        return 0;
    }
#endif
#ifdef IP_MULTICAST
    if (level == WOLFIP_SOL_IP && IS_SOCKET_UDP(sockfd)) {
        if (optname == WOLFIP_IP_ADD_MEMBERSHIP ||
                optname == WOLFIP_IP_DROP_MEMBERSHIP) {
            struct wolfIP_ip_mreq mreq;
            unsigned int if_idx;
            ip4 group;
            ip4 if_addr;
            int ret;

            /* Copy into an aligned local to avoid unaligned 32-bit loads on
             * strict-alignment targets when the caller's optval buffer is
             * not naturally aligned. */
            if (!optval || optlen < (socklen_t)sizeof(mreq))
                return -WOLFIP_EINVAL;
            memcpy(&mreq, optval, sizeof(mreq));
            group = ee32(mreq.imr_multiaddr.s_addr);
            if_addr = ee32(mreq.imr_interface.s_addr);
            ret = mcast_if_from_addr(s, if_addr, group, &if_idx);
            if (ret < 0)
                return ret;
            if (optname == WOLFIP_IP_ADD_MEMBERSHIP)
                return udp_mcast_join(s, ts, group, if_idx);
            return udp_mcast_drop(s, ts, group, if_idx);
        }
        if (optname == WOLFIP_IP_MULTICAST_IF) {
            struct wolfIP_mreq_addr addr;
            unsigned int if_idx;
            ip4 if_addr;
            int ret;

            if (!optval || optlen < (socklen_t)sizeof(addr))
                return -WOLFIP_EINVAL;
            memcpy(&addr, optval, sizeof(addr));
            if_addr = ee32(addr.s_addr);
            /* Linux IP_MULTICAST_IF with INADDR_ANY clears the pinned
             * interface and reverts to per-destination routing. */
            if (if_addr == IPADDR_ANY) {
                ts->sock.udp.mcast_if_set = 0;
                ts->sock.udp.mcast_if_idx = 0;
                return 0;
            }
            ret = mcast_if_from_addr(s, if_addr, IGMP_ALL_HOSTS, &if_idx);
            if (ret < 0)
                return ret;
            ts->sock.udp.mcast_if_idx = (uint8_t)if_idx;
            ts->sock.udp.mcast_if_set = 1;
            return 0;
        }
        if (optname == WOLFIP_IP_MULTICAST_TTL) {
            uint8_t ttl8;
            int ttl;

            if (!optval || optlen == 0)
                return -WOLFIP_EINVAL;
            if (optlen >= (socklen_t)sizeof(int)) {
                memcpy(&ttl, optval, sizeof(ttl));
                if (ttl < 0 || ttl > 255)
                    return -WOLFIP_EINVAL;
                ttl8 = (uint8_t)ttl;
            } else {
                memcpy(&ttl8, optval, sizeof(ttl8));
            }
            ts->sock.udp.mcast_ttl = ttl8;
            return 0;
        }
        if (optname == WOLFIP_IP_MULTICAST_LOOP) {
            uint8_t loop8;
            int loop;

            if (!optval || optlen == 0)
                return -WOLFIP_EINVAL;
            if (optlen >= (socklen_t)sizeof(int)) {
                memcpy(&loop, optval, sizeof(loop));
                loop8 = loop ? 1U : 0U;
            } else {
                memcpy(&loop8, optval, sizeof(loop8));
                loop8 = loop8 ? 1U : 0U;
            }
            ts->sock.udp.mcast_loop = loop8;
            return 0;
        }
    }
#endif
    return 0;
}

int wolfIP_sock_get_recv_ttl(struct wolfIP *s, int sockfd, int *ttl)
{
    struct tsocket *ts;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        if (!rs->recv_ttl)
            return 0;
        if (ttl)
            *ttl = rs->last_pkt_ttl;
        return 1;
    }
#endif
    ts = wolfIP_socket_from_fd(s, sockfd);
    if (!ts)
        return -WOLFIP_EINVAL;
    if (!ts->recv_ttl)
        return 0;
    if (ttl)
        *ttl = ts->last_pkt_ttl;
    return 1;
}

int wolfIP_sock_getsockopt(struct wolfIP *s, int sockfd, int level, int optname,
                           void *optval, socklen_t *optlen)
{
    struct tsocket *ts = NULL;
#if WOLFIP_RAWSOCKETS
    struct rawsocket *rs = NULL;
#endif
#if WOLFIP_PACKET_SOCKETS
    struct packetsocket *ps = NULL;
#endif

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if (sockfd < 0)
        return -WOLFIP_EINVAL;
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
    } else
#endif
#if WOLFIP_PACKET_SOCKETS
    if (IS_SOCKET_PACKET(sockfd)) {
        ps = wolfIP_packetsocket_from_fd(s, sockfd);
        if (!ps)
            return -WOLFIP_EINVAL;
    } else
#endif
    {
        ts = wolfIP_socket_from_fd(s, sockfd);
        if (!ts)
            return -WOLFIP_EINVAL;
    }

    if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_RECVTTL) {
        int value;
        if (!optval || !optlen || *optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        /* getsockopt reports whether TTL receipt is enabled; callers obtain
         * the last observed TTL via recvmsg control data or wolfIP_sock_get_recv_ttl(). */
#if WOLFIP_RAWSOCKETS
        if (rs) {
            value = rs->recv_ttl ? 1 : 0;
            memcpy(optval, &value, sizeof(int));
            *optlen = sizeof(int);
            return 0;
        }
#endif
#if WOLFIP_PACKET_SOCKETS
        if (ps)
            return -WOLFIP_EINVAL;
#endif
        if (ts) {
            value = ts->recv_ttl ? 1 : 0;
            memcpy(optval, &value, sizeof(int));
            *optlen = sizeof(int);
            return 0;
        }
        return 0;
    }
    if (level == WOLFIP_SOL_IP && optname == WOLFIP_IP_TOS) {
        int value;
        if (!optval || !optlen || *optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
#if WOLFIP_PACKET_SOCKETS
        if (ps)
            return -WOLFIP_EINVAL;
#endif
        if (ts) {
            value = ts->tos;
            memcpy(optval, &value, sizeof(int));
            *optlen = sizeof(int);
            return 0;
        }
        return -WOLFIP_EINVAL;
    }
#if WOLFIP_IPV6
    if (level == WOLFIP_SOL_IPV6 && optname == WOLFIP_IPV6_V6ONLY) {
        int value;

        if (!optval || !optlen || *optlen < (socklen_t)sizeof(int))
            return -WOLFIP_EINVAL;
        if (!ts || (ts->domain != AF_INET6))
            return -WOLFIP_EINVAL;
        value = ts->v6only ? 1 : 0;
        memcpy(optval, &value, sizeof(int));
        *optlen = sizeof(int);
        return 0;
    }
#endif
#ifdef IP_MULTICAST
    if (level == WOLFIP_SOL_IP && IS_SOCKET_UDP(sockfd)) {
        if (optname == WOLFIP_IP_MULTICAST_TTL ||
                optname == WOLFIP_IP_MULTICAST_LOOP) {
            int value;

            if (!optval || !optlen || *optlen < (socklen_t)sizeof(uint8_t))
                return -WOLFIP_EINVAL;
            value = (optname == WOLFIP_IP_MULTICAST_TTL) ?
                ts->sock.udp.mcast_ttl : ts->sock.udp.mcast_loop;
            /* Linux get_ip_sockopt writes IP_MULTICAST_TTL/LOOP as int when
             * the caller provided room for one and as a single byte when the
             * buffer is exactly sizeof(uint8_t) — keeps get/set symmetric
             * with setsockopt, which accepts either width. */
            if (*optlen >= (socklen_t)sizeof(value)) {
                memcpy(optval, &value, sizeof(value));
                *optlen = sizeof(value);
            } else {
                uint8_t value8 = (uint8_t)value;
                memcpy(optval, &value8, sizeof(value8));
                *optlen = sizeof(value8);
            }
            return 0;
        }
        if (optname == WOLFIP_IP_MULTICAST_IF) {
            struct wolfIP_mreq_addr addr;
            struct ipconf *conf;
            unsigned int if_idx;

            if (!optval || !optlen || *optlen < (socklen_t)sizeof(addr))
                return -WOLFIP_EINVAL;
            if_idx = ts->sock.udp.mcast_if_set ?
                ts->sock.udp.mcast_if_idx : wolfIP_socket_if_idx(ts);
            conf = wolfIP_ipconf_at(s, if_idx);
            addr.s_addr = ee32(conf ? conf->ip : IPADDR_ANY);
            memcpy(optval, &addr, sizeof(addr));
            *optlen = sizeof(addr);
            return 0;
        }
    }
#endif
    return 0;
}
/* Connections accept() never handed out die with their listener. */
static void tcp_drop_parked(struct wolfIP *s, int sockfd)
{
    struct tsocket *lsn;
    int i;

    if (!s || sockfd < 0 || !IS_SOCKET_TCP(sockfd) ||
            SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
        return;
    lsn = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
    if (!lsn->sock.tcp.is_listener)
        return;
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];

        if ((t->proto == WI_IPPROTO_TCP) && (tcp_parked_parent(t) == lsn))
            tcp_abort(t);
    }
}

static int sock_close(struct wolfIP *s, int sockfd)
{
    if (sockfd < 0)
        return -WOLFIP_EINVAL;
    if (!s)
        return -WOLFIP_EINVAL;
    if (IS_SOCKET_TCP(sockfd)) {
        struct tsocket *ts;
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        if (ts->sock.tcp.state == TCP_ESTABLISHED) {
            if (tcp_send_finack(ts) < 0)
                return -WOLFIP_EAGAIN;
            ts->sock.tcp.state = TCP_FIN_WAIT_1;
            ts->sock.tcp.ctrl_rto_retries = 0;
            /* Fresh teardown: probes sent while ESTABLISHED must not
             * consume the teardown give-up budget. */
            ts->sock.tcp.persist_retries = 0;
            ts->callback = NULL;
            ts->callback_arg = NULL;
            if (tcp_ctrl_rto_start(ts, s->last_tick) < 0) {
                /* No FIN retransmit is possible: release the socket. */
                ts->sock.tcp.state = TCP_CLOSED;
                close_socket(ts);
            }
            return 0;
        } else if (ts->sock.tcp.state == TCP_LISTEN) {
            ts->sock.tcp.state = TCP_CLOSED;
            (void)wolfIP_filter_notify_socket_event(
                WOLFIP_FILT_STOP_LISTENING, s, ts,
                ts->local_ip, ts->src_port, IPADDR_ANY, 0);
            ts->callback = NULL;
            ts->callback_arg = NULL;
            close_socket(ts);
            return 0;
        } else if (ts->sock.tcp.state == TCP_CLOSE_WAIT) {
            if (tcp_send_finack(ts) < 0)
                return -WOLFIP_EAGAIN;
            ts->sock.tcp.state = TCP_LAST_ACK;
            ts->sock.tcp.ctrl_rto_retries = 0;
            /* Fresh teardown: probes sent before close() must not consume
             * the teardown give-up budget. */
            ts->sock.tcp.persist_retries = 0;
            ts->callback = NULL;
            ts->callback_arg = NULL;
            if (tcp_ctrl_rto_start(ts, s->last_tick) < 0) {
                ts->sock.tcp.state = TCP_CLOSED;
                close_socket(ts);
            }
            return 0;
        } else if (ts->sock.tcp.state == TCP_FIN_WAIT_1 ||
                ts->sock.tcp.state == TCP_FIN_WAIT_2 ||
                ts->sock.tcp.state == TCP_CLOSING ||
                ts->sock.tcp.state == TCP_LAST_ACK ||
                ts->sock.tcp.state == TCP_TIME_WAIT) {
            /* Our FIN is out: the stack finishes the close on its own. */
            return 0;
        } else if (ts->sock.tcp.state != TCP_CLOSED) {
            ts->sock.tcp.state = TCP_CLOSED;
            (void)wolfIP_filter_notify_socket_event(
                WOLFIP_FILT_CLOSED, s, ts,
                ts->local_ip, ts->src_port, ts->remote_ip, ts->dst_port);
            ts->callback = NULL;
            ts->callback_arg = NULL;
            close_socket(ts);
            return 0;
        } else {
            /* Never connected and never listened: there is no connection to
             * tear down, but the slot must still be released or it is lost for
             * good -- tcp_new_socket() treats any proto != 0 slot as occupied.
             * The only filter event this socket can have emitted is BINDING,
             * so DISSOCIATE, not CLOSED, is the matching teardown.
             * TCP_CLOSED also covers a slot whose teardown close_socket()
             * deferred for a final CB_EVENT_CLOSED: disarming the callback
             * before the reap drops that event, which is what an app-initiated
             * close wants -- it may already have released callback_arg. */
            (void)wolfIP_filter_notify_socket_event(
                WOLFIP_FILT_DISSOCIATE, s, ts,
                ts->local_ip, ts->src_port, IPADDR_ANY, 0);
            ts->callback = NULL;
            ts->callback_arg = NULL;
            close_socket(ts);
            return 0;
        }
    } else if (IS_SOCKET_UDP(sockfd)) {
        struct tsocket *ts;
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        (void)wolfIP_filter_notify_socket_event(
            WOLFIP_FILT_DISSOCIATE, s, ts,
            ts->local_ip, ts->src_port, ts->remote_ip, ts->dst_port);
        close_socket(ts);
        return 0;
    } else if (IS_SOCKET_ICMP(sockfd)) {
        struct tsocket *ts;
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
        (void)wolfIP_filter_notify_socket_event(
            WOLFIP_FILT_DISSOCIATE, s, ts,
            ts->local_ip, ts->src_port, ts->remote_ip, 0);
        close_socket(ts);
        return 0;
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        close_rawsocket(rs);
        return 0;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    else if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        if (!ps)
            return -WOLFIP_EINVAL;
        close_packetsocket(ps);
        return 0;
    }
#endif
    else return -1;
    return 0;
}

int wolfIP_sock_close(struct wolfIP *s, int sockfd)
{
    int ret;

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    tcp_drop_parked(s, sockfd);
    ret = sock_close(s, sockfd);
    /* A socket still finishing its FIN exchange keeps its descriptor for
     * wolfIP_sock_abort(); the stack retires it when it frees the slot. */
    if ((ret == 0) && !(IS_SOCKET_TCP(sockfd) &&
            (s->tcpsockets[SOCKET_UNMARK(sockfd)].proto != 0)))
        sock_fd_retire(s, sockfd);
    return ret;
}

static void tcp_abort(struct tsocket *ts)
{
    uint32_t seq;

    switch (ts->sock.tcp.state) {
        case TCP_SYN_RCVD:
        case TCP_ESTABLISHED:
        case TCP_CLOSE_WAIT:
        case TCP_FIN_WAIT_1:
        case TCP_FIN_WAIT_2:
            (void)tcp_send_reset_now(ts);
            break;
        case TCP_TIME_WAIT:
            /* A queued ACK of the peer FIN would be dropped with the FIFO. */
            if (ts->sock.tcp.ack_retry_pending ||
                    tcp_find_pending_ack(ts, fifo_peek(&ts->sock.tcp.txbuf))) {
                seq = tcp_first_unsent_seq(ts);
                ts->sock.tcp.state = TCP_CLOSED;
                (void)tcp_send_empty_now(ts, TCP_FLAG_ACK, seq);
            }
            break;
        default:
            break;
    }
    ts->sock.tcp.state = TCP_CLOSED;
    (void)wolfIP_filter_notify_socket_event(
        WOLFIP_FILT_CLOSED, ts->S, ts,
        ts->local_ip, ts->src_port, ts->remote_ip, ts->dst_port);
    if (ts->sock.tcp.is_listener) {
        (void)wolfIP_filter_notify_socket_event(
            WOLFIP_FILT_STOP_LISTENING, ts->S, ts,
            ts->local_ip, ts->src_port, IPADDR_ANY, 0);
    }
    ts->callback = NULL;
    ts->callback_arg = NULL;
    close_socket(ts);
}

int wolfIP_sock_abort(struct wolfIP *s, int sockfd)
{
    struct tsocket *ts;

    if (!s || sockfd < 0 || !IS_SOCKET_TCP(sockfd))
        return -WOLFIP_EINVAL;
    if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
        return -WOLFIP_EINVAL;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
    if (ts->sock.tcp.state == TCP_LISTEN || ts->sock.tcp.state == TCP_CLOSED)
        return wolfIP_sock_close(s, sockfd);
    tcp_drop_parked(s, sockfd);
    tcp_abort(ts);
    sock_fd_retire(s, sockfd);
    return 0;
}

/* Order in which sockets the application has already closed, or never got,
 * give up their slot when the table is full; 0 never does. */
static int tcp_reclaim_rank(struct tsocket *t)
{
    if (t->sock.tcp.parked)
        return ((t->sock.tcp.state == TCP_SYN_RCVD) ||
                (tcp_parked_parent(t) == NULL)) ? 2 : 0;
    switch (t->sock.tcp.state) {
        case TCP_TIME_WAIT:
            return 4;
        case TCP_FIN_WAIT_2:
            return 3;
        case TCP_FIN_WAIT_1:
        case TCP_CLOSING:
        case TCP_LAST_ACK:
            return 1;
        default:
            return 0;
    }
}

static void tcp_reclaim_if_full(struct wolfIP *s)
{
    struct tsocket *victim = NULL;
    int best = 0;
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];
        int rank;

        if (t->proto == 0)
            return;
        rank = tcp_reclaim_rank(t);
        if (rank > best) {
            best = rank;
            victim = t;
        }
    }
    if (victim)
        tcp_abort(victim);
}

int wolfIP_sock_getsockname(struct wolfIP *s, int sockfd, struct wolfIP_sockaddr *addr,
                            const socklen_t *addrlen)
{
    struct tsocket *ts;
    struct wolfIP_sockaddr_in *sin;

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if ((!addr) || (sockfd < 0))
        return -WOLFIP_EINVAL;

    if (!s)
        return -WOLFIP_EINVAL;

    sin = (struct wolfIP_sockaddr_in *)addr;
    if (!sin || (addrlen && *addrlen < sizeof(struct wolfIP_sockaddr_in)))
        return -1;

    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        return tsocket_getname(ts, addr, addrlen, 0);
    } else if (IS_SOCKET_UDP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        return tsocket_getname(ts, addr, addrlen, 0);
    } else if (IS_SOCKET_ICMP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
        return tsocket_getname(ts, addr, addrlen, 0);
    }
#if WOLFIP_RAWSOCKETS
    else if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        sin->sin_family = AF_INET;
        sin->sin_port = 0;
        sin->sin_addr.s_addr = ee32(rs->local_ip);
        return 0;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    else if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        struct wolfIP_sockaddr_ll *sll = (struct wolfIP_sockaddr_ll *)addr;
        if (!ps || !sll || (addrlen && *addrlen < sizeof(struct wolfIP_sockaddr_ll)))
            return -WOLFIP_EINVAL;
        memcpy(sll, &ps->bind_addr, sizeof(*sll));
        return 0;
    }
#endif
    return -1;
}

int wolfIP_sock_can_read(struct wolfIP *s, int sockfd)
{
    struct tsocket *ts = wolfIP_socket_from_fd(s, sockfd);

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if (IS_SOCKET_TCP(sockfd)) {
        if (!ts)
            return -WOLFIP_EINVAL;
        /* A listener holding a pending connection is readable until the
         * application accepts it, whatever stage the handshake reached:
         * poll()/select() drivers learn about the connection only here, and
         * the SYN_RCVD window is too short to rely on. Only the states
         * accept() can hand off qualify - a listener closed while holding a
         * connection keeps is_listener set through FIN_WAIT_1/LAST_ACK and
         * friends, where accept() and recv() both fail. */
        if (ts->sock.tcp.is_listener &&
                (ts->sock.tcp.state == TCP_SYN_RCVD ||
                 ts->sock.tcp.state == TCP_ESTABLISHED ||
                 ts->sock.tcp.state == TCP_CLOSE_WAIT ||
                 tcp_parked_ready(s, ts)))
            return 1;
        if (queue_len(&ts->sock.tcp.rxbuf) > 0)
            return 1;
        if (ts->sock.tcp.state == TCP_CLOSE_WAIT || ts->sock.tcp.state == TCP_CLOSED)
            return 1;
        return 0;
    }
    if (IS_SOCKET_UDP(sockfd) || IS_SOCKET_ICMP(sockfd)) {
        if (!ts)
            return -WOLFIP_EINVAL;
        return fifo_len(&ts->sock.udp.rxbuf) > 0 ? 1 : 0;
    }
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        return fifo_len(&rs->rxbuf) > 0 ? 1 : 0;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        if (!ps)
            return -WOLFIP_EINVAL;
        return fifo_len(&ps->rxbuf) > 0 ? 1 : 0;
    }
#endif
    return -WOLFIP_EINVAL;
}

int wolfIP_sock_can_write(struct wolfIP *s, int sockfd)
{
    struct tsocket *ts = wolfIP_socket_from_fd(s, sockfd);

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if (IS_SOCKET_TCP(sockfd)) {
        if (!ts)
            return -WOLFIP_EINVAL;
        if (ts->sock.tcp.is_listener)
            return 1;
        if (ts->sock.tcp.state == TCP_SYN_SENT ||
                ts->sock.tcp.state == TCP_SYN_RCVD)
            return 0;
        /* Only ESTABLISHED and CLOSE_WAIT accept data from send(), so both
         * must reflect actual TX capacity; every other state keeps its
         * fixed readiness. */
        if (ts->sock.tcp.state != TCP_ESTABLISHED &&
                ts->sock.tcp.state != TCP_CLOSE_WAIT)
            return 1;
        return tx_has_writable_space(ts) ? 1 : 0;
    }
    if (IS_SOCKET_UDP(sockfd) || IS_SOCKET_ICMP(sockfd)) {
        if (!ts)
            return -WOLFIP_EINVAL;
        return tx_has_writable_space(ts) ? 1 : 0;
    }
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        return fifo_space(&rs->txbuf) > 0 ? 1 : 0;
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        if (!ps)
            return -WOLFIP_EINVAL;
        return fifo_space(&ps->txbuf) > 0 ? 1 : 0;
    }
#endif
    return -WOLFIP_EINVAL;
}

/* Return non-zero if any socket in arr[0..n] other than self already claims
 * (local_ip, port). IPADDR_ANY on either side overlaps with any specific
 * local address, matching POSIX EADDRINUSE semantics. */
static int bind_port_in_use(const struct tsocket *arr, int n,
                            const struct tsocket *self,
                            ip4 new_local_ip, uint16_t new_port)
{
    int i;
    if (new_port == 0)
        return 0;
    for (i = 0; i < n; i++) {
        const struct tsocket *tk = &arr[i];
        /* Compare the bind claim, not the resolved egress address: a
         * wildcard bind owns the port on every address; a never-bound
         * socket claims its resolved local_ip. */
        ip4 claim = tk->bound ? tk->bound_local_ip : tk->local_ip;
        if (tk == self)
            continue;
        if (tk->src_port != new_port)
            continue;
#if WOLFIP_IPV6
        /* A socket bound in the IPv6 address space holds no claim here, and
         * its local_ip of IPADDR_ANY would otherwise read as an IPv4
         * wildcard and block every IPv4 bind on the port. */
        if (tk->bound_v6)
            continue;
#endif
        if (claim != IPADDR_ANY && new_local_ip != IPADDR_ANY &&
            claim != new_local_ip)
            continue;
        return 1;
    }
    return 0;
}

#if WOLFIP_IPV6
/* The IPv6 half of the conflict check above. An AF_INET socket and an
 * AF_INET6 socket bound to a real IPv6 address occupy different address
 * spaces and may share a port, which is what
 * test_socket_ipv4_and_ipv6_sockets_coexist_on_one_port requires. Only two
 * sockets that are both framing as IPv6 can collide here; the dual-stack
 * wildcard case goes through the IPv4 path and is caught by
 * bind_port_in_use(). */
static int bind_port_in_use6(const struct tsocket *arr, int n,
                             const struct tsocket *self,
                             const ip6 *new_local, uint16_t new_port)
{
    int i;

    if (new_port == 0)
        return 0;
    for (i = 0; i < n; i++) {
        const struct tsocket *tk = &arr[i];
        /* A dual-stack socket bound to the wildcard through the IPv4 path
         * never set bound_v6 or peer_is_v6, yet it holds :: in the IPv6
         * space too: its bound_local_ip6 (the recorded ::) is the claim, so
         * it conflicts with a v6-only or address-specific bind on the port. */
        int dual_stack_wc = (tk->domain == AF_INET6) && (!tk->v6only) &&
                (tk->bound != 0) && ip6_is_unspecified(&tk->bound_local_ip6);

        if (tk == self)
            continue;
        if (tk->src_port != new_port)
            continue;
        /* A socket that never bound still occupies the port it was given
         * automatically by connect() or sendto(): checking bound_v6 alone
         * let an explicit bind land on top of a live connection's local
         * endpoint. Such a socket's address is in local_ip6, the bound
         * one's in bound_local_ip6. */
        if (!tk->bound_v6 && !TSOCKET_IS_V6(tk) && !dual_stack_wc)
            continue;
        {
            const ip6 *held = (tk->bound_v6 || dual_stack_wc) ?
                    &tk->bound_local_ip6 : &tk->local_ip6;

            if (!ip6_is_unspecified(held) && !ip6_is_unspecified(new_local) &&
                    (ip6_cmp(held, new_local) != 0))
                continue;
        }
        return 1;
    }
    return 0;
}

/* bind() for an AF_INET6 socket carrying a real IPv6 address.
 *
 * The v4-mapped and unspecified cases never reach here: the caller sends
 * them through the IPv4 path, which is right, because a socket bound to
 * ::ffff:a.b.c.d speaks IPv4 on the wire and a socket bound to :: has not
 * decided yet. Only an address that fixes the socket to IPv6 is handled
 * here, and doing so is what sets peer_is_v6. */
static int sock_bind6(struct wolfIP *s, int sockfd, struct tsocket *ts,
                      struct tsocket *arr, int arr_len,
                      const ip6 *addr, uint16_t port, unsigned int scope_id)
{
    unsigned int if_idx;
    int match = 0;

    (void)sockfd;
    if (ip6_is_unspecified(addr)) {
        /* The IPv6 wildcard, which only reaches here for an IPv6-only
         * socket: a dual-stack :: occupies the IPv4 space as well and is
         * bound through the IPv4 path instead. */
        if_idx = WOLFIP_PRIMARY_IF_IDX;
        match = 1;
    } else {
        if_idx = wolfIP_if_for_local_ip6(s, scope_id, addr, &match);
    }
    if (!match)
        return -1; /* not one of ours, or still tentative */
    /* Port 0 asks for an ephemeral port, as on the IPv4 path. */
    if (port == 0) {
        uint16_t scanned;
        port = (uint16_t)(wolfIP_getrandom() & 0xFFFF);
        if (port < 1024)
            port = (uint16_t)(1024 + (port % (0x10000 - 1024)));
        for (scanned = 0; scanned < (uint16_t)(0x10000 - 1024); scanned++) {
            if (!bind_port_in_use6(arr, arr_len, ts, addr, port))
                break;
            port++;
            if (port < 1024)
                port = 1024;
        }
        if (scanned == (uint16_t)(0x10000 - 1024))
            return -1;
    }
    if (bind_port_in_use6(arr, arr_len, ts, addr, port))
        return -1;
    ts->if_idx = (uint8_t)if_idx;
    ts->peer_is_v6 = 1;
    ts->bound_v6 = 1;
    ip6_copy(&ts->local_ip6, addr);
    ip6_copy(&ts->bound_local_ip6, addr);
    /* The IPv4 fields stay empty and must not be matched against: an
     * address of 0.0.0.0 here means "no IPv4 identity", not a wildcard. */
    ts->local_ip = IPADDR_ANY;
    ts->bound_local_ip = IPADDR_ANY;
    ts->src_port = port;
    return 0;
}
#endif /* WOLFIP_IPV6 */

int wolfIP_sock_bind(struct wolfIP *s, int sockfd, const struct wolfIP_sockaddr *addr,
                     socklen_t addrlen)
{
    struct tsocket *ts;
    ip4 bind_ip;
    struct ipconf *conf;
    const struct wolfIP_sockaddr_in *sin = (const struct wolfIP_sockaddr_in *)addr;
    int match = 0;
    unsigned int if_idx;
#if WOLFIP_PACKET_SOCKETS
    uint16_t sa_family;

    if (!addr || addrlen < sizeof(uint16_t))
        return -WOLFIP_EINVAL;
    sa_family = addr->sa_family;
#else
    if (!sin || addrlen < sizeof(struct wolfIP_sockaddr_in))
        return -WOLFIP_EINVAL;
#endif

    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if (sockfd < 0)
        return -WOLFIP_EINVAL;

    if (!s)
        return -WOLFIP_EINVAL;

#if WOLFIP_PACKET_SOCKETS
    if (IS_SOCKET_PACKET(sockfd)) {
        struct packetsocket *ps = wolfIP_packetsocket_from_fd(s, sockfd);
        const struct wolfIP_sockaddr_ll *sll = (const struct wolfIP_sockaddr_ll *)addr;
        struct wolfIP_ll_dev *ll;
        if (!ps || sa_family != AF_PACKET || addrlen < sizeof(struct wolfIP_sockaddr_ll))
            return -WOLFIP_EINVAL;
        if (sll->sll_ifindex < 0 || (unsigned int)sll->sll_ifindex >= s->if_count)
            return -WOLFIP_EINVAL;
        ps->if_idx = (uint8_t)sll->sll_ifindex;
        ps->protocol = sll->sll_protocol;
        memcpy(&ps->bind_addr, sll, sizeof(ps->bind_addr));
        ll = wolfIP_ll_at(s, ps->if_idx);
        if (ll)
            memcpy(ps->macs.src_mac, ll->mac, 6);
        if (ps->bind_addr.sll_halen == 0)
            ps->bind_addr.sll_halen = 6;
        return 0;
    }
#endif

#if WOLFIP_IPV6
    if (addr->sa_family == AF_INET6) {
        const struct wolfIP_sockaddr_in6 *sin6 =
            (const struct wolfIP_sockaddr_in6 *)addr;
        struct tsocket *arr = NULL;
        int arr_len = 0;
        ip6 a;
        uint16_t port = 0;

        if (sock_addr_to_ip6(addr, addrlen, &a, &port, NULL) != 0)
            return -WOLFIP_EINVAL;
        ts = wolfIP_socket_from_fd(s, sockfd);
        if (!ts || (ts->domain != AF_INET6))
            return -WOLFIP_EINVAL;
        if (IS_SOCKET_TCP(sockfd)) {
            if (ts->sock.tcp.state != TCP_CLOSED)
                return -1;
            arr = s->tcpsockets;
            arr_len = MAX_TCPSOCKETS;
        } else if (IS_SOCKET_UDP(sockfd)) {
            if (ts->src_port != 0)
                return -1;
            arr = s->udpsockets;
            arr_len = MAX_UDPSOCKETS;
        } else if (IS_SOCKET_ICMP(sockfd)) {
            arr = s->icmpsockets;
            arr_len = MAX_ICMPSOCKETS;
        } else {
            return -WOLFIP_EINVAL;
        }
        /* An IPv6-only socket never occupies the IPv4 address space, so
         * even the wildcard is bound natively: routing it through the IPv4
         * path would reserve the IPv4 port it has no claim on and leave it
         * matchable by the IPv4 receive path. */
        if (ip6_addr_is_wire_v6(&a) ||
                (ts->v6only && ip6_is_unspecified(&a)))
            return sock_bind6(s, sockfd, ts, arr, arr_len, &a, port,
                              sin6->sin6_scope_id);
        /* v4-mapped, or the wildcard which has not chosen a family yet.
         * Both are IPv4 on the wire, so they go through the IPv4 bind
         * unchanged - reusing its address validation, its port-conflict
         * check and its filter callback rather than growing a second copy
         * of all three. Only the recorded v6 identity differs. */
        if (ts->v6only && !ip6_is_unspecified(&a))
            return -1; /* IPV6_V6ONLY: a mapped address is not acceptable */
        {
            struct wolfIP_sockaddr_in sin4;
            int rc;

            /* A dual-stack :: also owns the IPv6 wildcard space: a v6only
             * or address-specific AF_INET6 socket on the same port is a
             * conflict the IPv4 check below cannot see. A v4-mapped bind is
             * IPv4-only and makes no such claim. */
            if (ip6_is_unspecified(&a) &&
                    bind_port_in_use6(arr, arr_len, ts, &a, port))
                return -1;

            memset(&sin4, 0, sizeof(sin4));
            sin4.sin_family = AF_INET;
            sin4.sin_port = ee16(port);
            sin4.sin_addr.s_addr =
                ee32(ip6_is_v4mapped(&a) ? ip6_get_v4mapped(&a) : IPADDR_ANY);
            rc = wolfIP_sock_bind(s, sockfd, (struct wolfIP_sockaddr *)&sin4,
                                  sizeof(sin4));
            if (rc == 0) {
                ip6_copy(&ts->bound_local_ip6, &a);
                ts->peer_is_v6 = 0;
            }
            return rc;
        }
    }
#endif

    if (!sin || addrlen < sizeof(struct wolfIP_sockaddr_in))
        return -WOLFIP_EINVAL;

    bind_ip = ee32(sin->sin_addr.s_addr);
    if_idx = wolfIP_if_for_local_ip(s, bind_ip, &match);
    conf = wolfIP_ipconf_at(s, if_idx);
    if ((bind_ip != IPADDR_ANY) && !match)
        return -1;

    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        if (ts->sock.tcp.state != TCP_CLOSED)
            return -1;
        if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -1;
        {
            ip4 prev_ip = ts->local_ip;
            uint16_t prev_port = ts->src_port;
            uint8_t prev_if_idx = ts->if_idx;
            uint16_t new_port = ee16(sin->sin_port);
            ts->if_idx = (uint8_t)if_idx;
            if (bind_ip != IPADDR_ANY)
                ts->local_ip = bind_ip;
            else if (conf && conf->ip != IPADDR_ANY)
                ts->local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    ts->local_ip = primary->ip;
                else
                    ts->local_ip = IPADDR_ANY;
            }
            /* Port 0 asks for an ephemeral port, as connect()/sendto() do. */
            if (new_port == 0) {
                new_port = port_alloc_random(s->tcpsockets, MAX_TCPSOCKETS, ts,
                                             bind_ip, 1024);
                if (new_port == 0) {
                    ts->local_ip = prev_ip;
                    ts->if_idx = prev_if_idx;
                    return -1;
                }
            }
            if (bind_port_in_use(s->tcpsockets, MAX_TCPSOCKETS, ts,
                                 bind_ip, new_port)) {
                ts->local_ip = prev_ip;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            if (wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_BINDING, s, ts,
                    ts->local_ip, new_port, IPADDR_ANY, 0) != 0) {
                ts->local_ip = prev_ip;
                ts->src_port = prev_port;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            ts->src_port = new_port;
        }
        ts->bound_local_ip = bind_ip;
        ts->bound = 1;
        return 0;
    } else if (IS_SOCKET_UDP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        if (ts->src_port != 0)
            return -1;
        if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -1;
        {
            ip4 prev_ip = ts->local_ip;
            uint16_t prev_port = ts->src_port;
            uint8_t prev_if_idx = ts->if_idx;
            uint16_t new_port = ee16(sin->sin_port);
            ts->if_idx = (uint8_t)if_idx;
            if (bind_ip != IPADDR_ANY)
                ts->local_ip = bind_ip;
            else if (conf && conf->ip != IPADDR_ANY)
                ts->local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    ts->local_ip = primary->ip;
                else
                    ts->local_ip = IPADDR_ANY;
            }
            /* Port 0 asks for an ephemeral port, as connect()/sendto() do. */
            if (new_port == 0) {
                new_port = port_alloc_random(s->udpsockets, MAX_UDPSOCKETS, ts,
                                             bind_ip, 1024);
                if (new_port == 0) {
                    ts->local_ip = prev_ip;
                    ts->if_idx = prev_if_idx;
                    return -1;
                }
            }
            if (bind_port_in_use(s->udpsockets, MAX_UDPSOCKETS, ts,
                                 bind_ip, new_port)) {
                ts->local_ip = prev_ip;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            /* Commit src_port only after the filter approves the bind (as the
             * TCP arm does): otherwise the socket is matchable by the ingress
             * path while the BINDING callback runs, and a callback that
             * re-enters wolfIP_poll would get a datagram delivered to it even
             * if the bind is ultimately rejected. */
            if (wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_BINDING, s, ts,
                    ts->local_ip, new_port, IPADDR_ANY, 0) != 0) {
                ts->local_ip = prev_ip;
                ts->src_port = prev_port;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            ts->src_port = new_port;
        }
        ts->bound_local_ip = bind_ip;
        ts->bound = 1;
        return 0;
    } else if (IS_SOCKET_ICMP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_ICMPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->icmpsockets[SOCKET_UNMARK(sockfd)];
        if (ts->src_port != 0)
            return -1;
        if ((sin->sin_family != AF_INET) || (addrlen < sizeof(struct wolfIP_sockaddr_in)))
            return -1;
        {
            ip4 prev_ip = ts->local_ip;
            uint16_t prev_id = ts->src_port;
            uint8_t prev_if_idx = ts->if_idx;
            uint16_t new_id = ee16(sin->sin_port);
            ts->if_idx = (uint8_t)if_idx;
            if (bind_ip != IPADDR_ANY)
                ts->local_ip = bind_ip;
            else if (conf && conf->ip != IPADDR_ANY)
                ts->local_ip = conf->ip;
            else {
                struct ipconf *primary = wolfIP_primary_ipconf(s);
                if (primary && primary->ip != IPADDR_ANY)
                    ts->local_ip = primary->ip;
                else
                    ts->local_ip = IPADDR_ANY;
            }
            if (bind_port_in_use(s->icmpsockets, MAX_ICMPSOCKETS, ts,
                                 bind_ip, new_id)) {
                ts->local_ip = prev_ip;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            /* Commit the echo id only after the filter approves (see the UDP
             * arm): keep the socket unmatchable by icmp_try_recv until then. */
            if (wolfIP_filter_notify_socket_event(
                    WOLFIP_FILT_BINDING, s, ts,
                    ts->local_ip, new_id, IPADDR_ANY, 0) != 0) {
                ts->local_ip = prev_ip;
                ts->src_port = prev_id;
                ts->if_idx = prev_if_idx;
                return -1;
            }
            ts->src_port = new_id;
        }
        ts->bound_local_ip = bind_ip;
        ts->bound = 1;
        return 0;
#if WOLFIP_RAWSOCKETS
    } else if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        if (!rs)
            return -WOLFIP_EINVAL;
        if (sin->sin_family != AF_INET)
            return -WOLFIP_EINVAL;
        if (bind_ip == IPADDR_ANY)
            rs->recv_if_idx = WOLFIP_RAWSOCK_ANY_IF;
        else
            rs->recv_if_idx = (uint8_t)if_idx;
        rs->bound_local_ip = bind_ip;
        if (bind_ip != IPADDR_ANY)
            rs->local_ip = bind_ip;
        else if (conf && conf->ip != IPADDR_ANY)
            rs->local_ip = conf->ip;
        else {
            struct ipconf *primary = wolfIP_primary_ipconf(s);
            if (primary && primary->ip != IPADDR_ANY)
                rs->local_ip = primary->ip;
        }
        return 0;
#endif
    } else return -1;

}

int wolfIP_sock_listen(struct wolfIP *s, int sockfd, int backlog)
{
    struct tsocket *ts;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    (void)backlog;
    if (sockfd < 0)
        return -WOLFIP_EINVAL;
    if (!s)
        return -WOLFIP_EINVAL;
    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
    } else
        return -1;

    if (ts->sock.tcp.state != TCP_CLOSED)
        return -1;
    ts->sock.tcp.state = TCP_LISTEN;
    ts->sock.tcp.is_listener = 1;
    if (wolfIP_filter_notify_socket_event(
            WOLFIP_FILT_LISTENING, s, ts,
            ts->local_ip, ts->src_port, IPADDR_ANY, 0) != 0) {
        ts->sock.tcp.state = TCP_CLOSED;
        ts->sock.tcp.is_listener = 0;
        return -1;
    }
    return 0;
}

int wolfIP_sock_getpeername(struct wolfIP *s, int sockfd, struct wolfIP_sockaddr *addr,
                            const socklen_t *addrlen)
{
    struct tsocket *ts;
    struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)addr;
    if (sock_fd_stale(s, sockfd))
        return -WOLFIP_EBADF;
    if (sockfd < 0)
        return -WOLFIP_EINVAL;
    if (!s)
        return -WOLFIP_EINVAL;
    if (IS_SOCKET_TCP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_TCPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->tcpsockets[SOCKET_UNMARK(sockfd)];
        /* -1 rather than -EINVAL for a missing buffer, which is what this
         * entry point has always returned for it. */
        if (!addr || !addrlen)
            return -1;
        return tsocket_getname(ts, addr, addrlen, 1);
    }
    if (IS_SOCKET_UDP(sockfd)) {
        if (SOCKET_UNMARK(sockfd) >= MAX_UDPSOCKETS)
            return -WOLFIP_EINVAL;
        ts = &s->udpsockets[SOCKET_UNMARK(sockfd)];
        /* An unconnected UDP socket has no peer: connect() is what
         * stores dst_port/remote_ip, so only report them when set. */
        if (ts->sock.udp.connected == 0)
            return -1;
        if (!sin || !addrlen || *addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -1;
        sin->sin_family = AF_INET;
        sin->sin_port = ee16(ts->dst_port);
        sin->sin_addr.s_addr = ee32(ts->remote_ip);
        return 0;
    }
#if WOLFIP_RAWSOCKETS
    if (IS_SOCKET_RAW(sockfd)) {
        struct rawsocket *rs = wolfIP_rawsocket_from_fd(s, sockfd);
        struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)addr;

        if (!rs)
            return -WOLFIP_EINVAL;
        if (!sin || !addrlen || *addrlen < sizeof(struct wolfIP_sockaddr_in))
            return -1;
        if (rs->remote_ip == 0)
            return -1;
        sin->sin_family = AF_INET;
        sin->sin_port = 0;
        sin->sin_addr.s_addr = ee32(rs->remote_ip);
        return 0;
    }
#endif
    return -1;
}


/* Reply to ICecho requests */
static void icmp_input(struct wolfIP *s, unsigned int if_idx, struct wolfIP_ip_packet *ip,
                       uint32_t len)
{
    struct wolfIP_icmp_packet *icmp = (struct wolfIP_icmp_packet *)ip;
    uint32_t tmp;

    /* validate minimum ICMP packet length */
    if (len < sizeof(struct wolfIP_icmp_packet))
        return;
    /* validate ip->len covers at least the IP and ICMP headers */
    if (ee16(ip->len) < IP_HEADER_LEN + ICMP_HEADER_LEN)
        return;
    /* validate ip->len doesn't exceed actual received data */
    if (len < (uint32_t)(ETH_HEADER_LEN + ee16(ip->len)))
        return;
    /* validate ICMP checksum before processing */
    if (icmp_checksum(icmp, (uint16_t)(ee16(ip->len) - IP_HEADER_LEN)) != 0)
        return;

    if (wolfIP_filter_notify_icmp(WOLFIP_FILT_RECEIVING, s, if_idx, icmp, len,
                          IP_HEADER_LEN) != 0)
        return;
    if (icmp->type == ICMP_ECHO_REPLY) {
        ip4 dst = ee32(ip->dst);
        int dst_match = 0;
        /* RFC 1122 §3.2.2.6: only accept an echo reply that is actually
         * addressed to one of our configured local IPs - the same guard the
         * ECHO_REQUEST path below applies. Without it, an L2-adjacent attacker
         * can address a frame to our MAC with an arbitrary ip.dst and a guessed
         * echo id and have a forged reply delivered to an application ICMP
         * socket (icmp_try_recv skips the per-socket dst check when the socket's
         * local_ip is 0, e.g. during/after DHCP). */
        if (wolfIP_ip_is_broadcast(s, dst) || wolfIP_ip_is_multicast(dst))
            return;
        (void)wolfIP_if_for_local_ip(s, dst, &dst_match);
        if (!dst_match)
            return;
        icmp_try_recv(s, if_idx, icmp, len);
        return;
    }
    if (!DHCP_IS_RUNNING(s) && (icmp->type == ICMP_ECHO_REQUEST)) {
        ip4 dst = ee32(ip->dst);
        int dst_match = 0;
        if (wolfIP_ip_is_broadcast(s, dst) || wolfIP_ip_is_multicast(dst))
            return;
        /* RFC 1122 §3.2.2.6: only reply to echo requests destined to one of
         * our configured local IPs. Without this, an L2-adjacent attacker
         * can address a frame to our MAC with arbitrary ip.src/ip.dst and
         * have us emit an echo reply with attacker-chosen ip.src — the
         * destination-matching mirrors what tcp_input and udp_try_recv do. */
        (void)wolfIP_if_for_local_ip(s, dst, &dst_match);
        if (!dst_match)
            return;
        icmp->type = ICMP_ECHO_REPLY;
        /* RFC 792: echo reply code is 0 (do not propagate the request's
         * code field) */
        icmp->code = 0;
        /* Recompute full ICMP checksum for portability */
        icmp->csum = 0;
        icmp->csum = ee16(icmp_checksum(icmp, ee16(ip->len) - IP_HEADER_LEN));
        tmp = ip->src;
        ip->src = ip->dst;
        ip->dst = tmp;
        ip->ttl = 64;
        ip->id = ipcounter_next(s);
        ip->flags_fo = ee16(0x4000U);
        ip->csum = 0;
        iphdr_set_checksum(ip);
#ifdef ETHERNET
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            eth_output_add_header(s, if_idx, ip->eth.src, &ip->eth, ETH_TYPE_IP);
        }
#endif
        if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, if_idx, icmp, len,
                          IP_HEADER_LEN) != 0)
            return;
        if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, if_idx, ip, len) != 0)
            return;
#ifdef ETHERNET
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &ip->eth, len) != 0)
                return;
        }
#endif
#ifdef WOLFIP_ESP
        if (!wolfIP_ll_is_non_ethernet(s, if_idx)) {
            struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
            /* Encapsulate the datagram at its declared length; bytes past
             * the IP total length are L2 padding, not payload. */
            int esp_err = esp_send(s, ll, ip, (uint16_t)ee16(ip->len));

            switch (esp_err) {
            case 1: /* send plaintext */
                wolfIP_ll_send_frame(s, if_idx, ip, len);
            case 0: /* success */
                break;
            default: /* error */
                LOG("esp_send: %d\n", esp_err);
            }
        } else {
            wolfIP_ll_send_frame(s, if_idx, ip, len);
        }
#else
        wolfIP_ll_send_frame(s, if_idx, ip, len);
#endif
        return;
    }
    /* Router Advertisement (9) / Router Solicitation (10) are intentionally
     * not handled: wolfIP documents a deliberate RFC 1256 deviation - no
     * router discovery, hosts use DHCP or a static gateway. See
     * docs/advanced_ipv4_howto.md (F-13190). */
    icmp_try_deliver_tcp_error(s, icmp);
    icmp_try_recv(s, if_idx, icmp, len);
}

/* Head of a UDP socket's RX queue, or NULL if empty. dispatch_events() clears
 * the READABLE event before invoking the callback and UDP recvfrom does not
 * raise it again, so the stack's own consumers drain the queue themselves. */
static struct pkt_desc *udp_rx_head(struct wolfIP *s, int sd)
{
    if (sd <= 0 || SOCKET_UNMARK(sd) >= MAX_UDPSOCKETS)
        return NULL;
    return fifo_peek(&s->udpsockets[SOCKET_UNMARK(sd)].sock.udp.rxbuf);
}

#if WOLFIP_ENABLE_DHCP
static int dhcp_send_discover(struct wolfIP *s);
static int dhcp_send_request(struct wolfIP *s);
#ifdef ETHERNET
static int dhcp_send_dad_probe(struct wolfIP *s);
static int dhcp_send_arp_announce(struct wolfIP *s);
static void dhcp_dad_conflict(struct wolfIP *s);
#endif
static void dhcp_timer_cb(void *arg);
static void dhcp_cancel_timer(struct wolfIP *s);
static void dhcp_deconfigure_lease(struct wolfIP *s);

/* Returns -1 when the shared timer heap had no slot for the DHCP timer. */
static int dhcp_schedule_timer_at(struct wolfIP *s, uint64_t when)
{
    struct wolfIP_timer tmr = { };

    if (!s)
        return -1;
    tmr.expires = (when > s->last_tick) ? when : (s->last_tick + 1U);
    tmr.arg = s;
    tmr.cb = dhcp_timer_cb;
    s->dhcp_timer = timers_binheap_insert(&s->timers, tmr);
    return (s->dhcp_timer == NO_TIMER) ? -1 : 0;
}

/* Exponential-backoff retransmission delay: double the base timeout for each
 * prior attempt (dhcp_timeout_count), saturating at DHCP_BACKOFF_MAX_MS.
 * Callers add their own jitter. The shift is clamped first because
 * renew/rebind do not cap dhcp_timeout_count, so it can grow past the point
 * of UB. */
static uint64_t dhcp_backoff_delay(const struct wolfIP *s, uint32_t base_ms)
{
    uint32_t count = s ? s->dhcp_timeout_count : 0;
    uint64_t delay;

    if (count > 16)
        count = 16;
    delay = (uint64_t)base_ms << count;
    if (delay > DHCP_BACKOFF_MAX_MS)
        delay = DHCP_BACKOFF_MAX_MS;
    return delay;
}

/* DHCPDISCOVER retry delay: the backoff base with the RFC's uniform
 * ±1 s jitter centered on it. When the configured base is smaller than
 * the jitter half-window the window is anchored at zero instead, so a
 * small base cannot underflow into a far-future retry. */
static uint64_t dhcp_discover_retry_delay(const struct wolfIP *s,
                                          uint32_t base_ms)
{
    uint64_t base = dhcp_backoff_delay(s, base_ms);
    uint64_t jitter = wolfIP_getrandom() % (2U * DHCP_DISCOVER_JITTER_MS + 1U);

    base = (base > DHCP_DISCOVER_JITTER_MS) ?
            base - DHCP_DISCOVER_JITTER_MS : 0U;
    return base + jitter;
}

static void dhcp_schedule_retry_timer(struct wolfIP *s, uint64_t deadline)
{
    uint64_t next;

    if (!s)
        return;
    next = s->last_tick + dhcp_backoff_delay(s, DHCP_REQUEST_TIMEOUT) +
            (wolfIP_getrandom() % 200U);
    if (deadline != 0 && next > deadline)
        next = deadline;
    dhcp_schedule_timer_at(s, next);
}

/* The timer heap compares deadlines in the tick source's 32-bit domain
 * (see tick_expired), so a deadline more than INT32_MAX ticks ahead is
 * misread as already due. Long DHCP deadlines stay full-width in the
 * lease absolutes and are driven by bounded checkpoints: return the
 * deadline when it is representable, else the farthest representable
 * point; the timer callback re-arms the next checkpoint until the
 * deadline itself is representable. */
static uint64_t dhcp_bounded_at(const struct wolfIP *s, uint64_t deadline)
{
    if (deadline > s->last_tick &&
        deadline - s->last_tick > (uint64_t)INT32_MAX)
        return s->last_tick + (uint64_t)INT32_MAX;
    return deadline;
}

/* RFC 2131 retransmission delay for RENEWING (to T2) and REBINDING (to
 * lease expiry): one-half the remaining time, floored at 60 s. Capped at
 * the remaining time so the retry never lands past the deadline - the
 * T2 / lease-expiry state transition (handled in the timer callback) must
 * still fire on time. */
static uint64_t dhcp_renew_rebind_delay_ms(uint64_t remaining_ms)
{
    uint64_t delay = remaining_ms / 2U;

    if (delay < 60000U)
        delay = 60000U;
    if (delay > remaining_ms)
        delay = remaining_ms;
    return (delay == 0) ? 1U : delay;
}

static void dhcp_schedule_renew_rebind_retry(struct wolfIP *s, uint64_t deadline)
{
    uint64_t remaining;

    if (!s || deadline == 0)
        return;
    remaining = (deadline > s->last_tick) ? (deadline - s->last_tick) : 0;
    dhcp_schedule_timer_at(s, dhcp_bounded_at(s,
            s->last_tick + dhcp_renew_rebind_delay_ms(remaining)));
}

static uint16_t dhcp_elapsed_secs(const struct wolfIP *s)
{
    uint64_t elapsed_ms;
    uint64_t elapsed_secs;

    if (!s)
        return 0;

    elapsed_ms = s->last_tick;
    if (s->last_tick >= s->dhcp_start_tick)
        elapsed_ms = s->last_tick - s->dhcp_start_tick;

    elapsed_secs = elapsed_ms / 1000U;
    if (elapsed_secs > UINT16_MAX)
        return UINT16_MAX;
    return (uint16_t)elapsed_secs;
}

static void dhcp_schedule_lease_timer(struct wolfIP *s,
                                      uint32_t lease_s,
                                      uint32_t renew_s,
                                      uint32_t rebind_s)
{
    uint64_t lease_ms;
    uint64_t renew_ms;
    uint64_t rebind_ms;

    if (!s || lease_s == 0)
        return;

    /* RFC 2131 3.2: the client's timers must satisfy T1 < T2 < lease.
     * Server-supplied timer options that violate the strict ordering are
     * replaced with the client defaults (T1 = 50% of the lease, T2 = 87.5%
     * of the lease) instead of being coerced into T1 == T2 or T2 == lease. */
    if (renew_s == 0U || rebind_s == 0U ||
        renew_s >= lease_s || rebind_s >= lease_s || rebind_s <= renew_s) {
        /* RFC 2131 4.4.5: the defaults carry random fuzz so that clients
         * booted together do not all reacquire at the same instant. */
        uint32_t fuzz = lease_s / 32U;
        renew_s  = lease_s / 2U;
        rebind_s = (uint32_t)(((uint64_t)lease_s * 7U) / 8U);
        if (fuzz > 0U) {
            renew_s  = renew_s - fuzz + (wolfIP_getrandom() % (2U * fuzz + 1U));
            rebind_s = rebind_s - fuzz + (wolfIP_getrandom() % (2U * fuzz + 1U));
        }
    }
    if (renew_s == 0U)
        renew_s = 1U;
    if (rebind_s <= renew_s)
        rebind_s = renew_s + 1U;
    if (rebind_s > lease_s)
        rebind_s = lease_s;

    lease_ms = (uint64_t)lease_s * 1000U;
    renew_ms = (uint64_t)renew_s * 1000U;
    rebind_ms = (uint64_t)rebind_s * 1000U;

    s->dhcp_renew_at = s->last_tick + renew_ms;
    s->dhcp_rebind_at = s->last_tick + rebind_ms;
    s->dhcp_lease_expires = s->last_tick + lease_ms;
    dhcp_schedule_timer_at(s, s->dhcp_renew_at);
}

static void dhcp_timer_cb(void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    int ret;
    LOG("dhcp timeout\n");
    if (!s)
        return;
    s->dhcp_timer = NO_TIMER;
    switch(s->dhcp_state) {
        case DHCP_DISCOVER_SENT:
            if (s->dhcp_timeout_count < DHCP_DISCOVER_RETRIES) {
                ret = dhcp_send_discover(s);
                if (ret >= 0)
                    s->dhcp_timeout_count++;
            } else
                s->dhcp_state = DHCP_OFF;
            break;
        case DHCP_REQUEST_SENT:
            if (s->dhcp_timeout_count < DHCP_REQUEST_RETRIES) {
                ret = dhcp_send_request(s);
                if (ret >= 0)
                    s->dhcp_timeout_count++;
            } else {
                dhcp_deconfigure_lease(s);
                s->dhcp_state = DHCP_OFF;
            }
            break;
        case DHCP_BOUND:
            if (s->dhcp_lease_expires != 0 && s->last_tick >= s->dhcp_lease_expires) {
                dhcp_cancel_timer(s);
                dhcp_deconfigure_lease(s);
                s->dhcp_state = DHCP_OFF;
                dhcp_send_discover(s);
                break;
            }
            if (s->dhcp_renew_at != 0 && s->last_tick < s->dhcp_renew_at) {
                /* A timer fired before the renewal deadline: either a
                 * bounded checkpoint for a deadline beyond the heap's
                 * 32-bit horizon, or a stale timer from an earlier lease
                 * cycle. Re-arm the nearest representable checkpoint so
                 * the renewal still reaches its deadline instead of
                 * leaving the lease timers disarmed. */
                dhcp_schedule_timer_at(s,
                        dhcp_bounded_at(s, s->dhcp_renew_at));
                break;
            }
            s->dhcp_state = DHCP_RENEWING;
            s->dhcp_start_tick = s->last_tick;
            s->dhcp_timeout_count = 0;
            /* RFC 2131: a renewal is a new transaction. Pick a fresh, random
             * transaction ID so an attacker who observed the initial (broadcast)
             * DORA xid cannot blindly forge a renewal DHCPACK for the lifetime
             * of the lease. Retransmissions within this cycle (and the
             * RENEWING->REBINDING continuation) keep this xid. */
            s->dhcp_xid = wolfIP_getrandom();
            ret = dhcp_send_request(s);
            if (ret >= 0)
                s->dhcp_timeout_count++;
            break;
        case DHCP_RENEWING:
            if (s->dhcp_rebind_at != 0 && s->last_tick >= s->dhcp_rebind_at) {
                s->dhcp_state = DHCP_REBINDING;
                s->dhcp_start_tick = s->last_tick;
                s->dhcp_timeout_count = 0;
            }
            ret = dhcp_send_request(s);
            if (ret >= 0)
                s->dhcp_timeout_count++;
            break;
        case DHCP_REBINDING:
            if (s->dhcp_lease_expires != 0 && s->last_tick >= s->dhcp_lease_expires) {
                dhcp_cancel_timer(s);
                dhcp_deconfigure_lease(s);
                s->dhcp_state = DHCP_OFF;
                dhcp_send_discover(s);
                break;
            }
            ret = dhcp_send_request(s);
            if (ret >= 0)
                s->dhcp_timeout_count++;
            break;
#ifdef ETHERNET
        case DHCP_DAD:
            if (s->dhcp_dad_probes < DHCP_DAD_PROBES) {
                if (dhcp_send_dad_probe(s) < 0) {
                    /* Probe could not be sent; retry on the next tick. */
                    dhcp_schedule_timer_at(s,
                            s->last_tick + 1);
                    break;
                }
                s->dhcp_dad_probes++;
                dhcp_schedule_timer_at(s,
                        s->last_tick + DHCP_DAD_INTERVAL_MS);
            } else {
                /* All probes unanswered: the address is ours. The lease
                 * timers were armed when the ACK was parsed. */
                s->dhcp_dad_probes = 0;
                s->dhcp_state = DHCP_BOUND;
                dhcp_schedule_timer_at(s, s->dhcp_renew_at);
                dhcp_send_arp_announce(s);
            }
            break;
#endif
        case DHCP_OFF:
            /* Only the post-DECLINE wait timer arms while OFF
             * (dhcp_dad_conflict); the NAK and lease-expiry restarts
             * call dhcp_send_discover directly. */
            dhcp_send_discover(s);
            break;
        default:
            break;
    }
}

static void dhcp_cancel_timer(struct wolfIP *s)
{
    s->dhcp_timeout_count = 0;
    if (s->dhcp_timer != NO_TIMER) {
        timer_binheap_cancel(&s->timers, s->dhcp_timer);
        s->dhcp_timer = NO_TIMER;
    }
    s->dhcp_renew_at = 0;
    s->dhcp_rebind_at = 0;
    s->dhcp_lease_expires = 0;
}

/* Re-arms the DHCP timer from the current state's own deadline when an active client has none. */
static void dhcp_timer_recover(struct wolfIP *s)
{
    if (!s || s->dhcp_state == DHCP_OFF || s->dhcp_timer != NO_TIMER)
        return;
    switch (s->dhcp_state) {
        case DHCP_DISCOVER_SENT:
            dhcp_schedule_timer_at(s, s->last_tick +
                    dhcp_discover_retry_delay(s, DHCP_DISCOVER_TIMEOUT));
            break;
        case DHCP_REQUEST_SENT:
            dhcp_schedule_retry_timer(s, 0);
            break;
        case DHCP_BOUND:
            if (s->dhcp_renew_at != 0)
                dhcp_schedule_timer_at(s, s->dhcp_renew_at);
            break;
        case DHCP_RENEWING:
            dhcp_schedule_renew_rebind_retry(s, s->dhcp_rebind_at);
            break;
        case DHCP_REBINDING:
            dhcp_schedule_renew_rebind_retry(s, s->dhcp_lease_expires);
            break;
#ifdef ETHERNET
        case DHCP_DAD:
            dhcp_schedule_timer_at(s, s->last_tick + DHCP_DAD_INTERVAL_MS);
            break;
#endif
        default:
            break;
    }
}

static void dhcp_deconfigure_lease(struct wolfIP *s)
{
    wolfIP_ipconfig_set(s, 0, 0, 0);
    s->dhcp_ip = 0;
    s->dhcp_server_ip = 0;
    if (!s->dns_server_pinned)
        s->dns_server = 0;
}

#define DHCP_OPT_data_to_u32(opt)                    \
   (((uint32_t)(opt)->data[0] << 24) |               \
    ((uint32_t)(opt)->data[1] << 16) |               \
    ((uint32_t)(opt)->data[2] << 8)  |               \
    ((uint32_t)(opt)->data[3] << 0))

#define DHCP_OPT_u32_to_data(opt, v)          \
    do {                                      \
        (opt)->data[0] = ((v) >> 24) & 0xFF;  \
        (opt)->data[1] = ((v) >> 16) & 0xFF;  \
        (opt)->data[2] = ((v) >>  8) & 0xFF;  \
        (opt)->data[3] = ((v) >>  0) & 0xFF;  \
    } while (0)

/* Default netmask (returned if the offer does not deliver one)
 * is stored in host order, matching DHCP_OPT_data_to_u32().
 */
#define DHCP_DEFAULT_24BIT_NETMASK (0xFFFFFF00u)

/* Iterator over a DHCP reply's option stream.
 *
 * RFC 2132 §9.3: option 52 (Overload) tells the client that the reply's
 * sname (value bit 2) and/or file (value bit 1) fields carry additional
 * options, interpreted after the standard options field is exhausted.
 * The stream is therefore scanned options -> file -> sname (RFC 2131
 * sec.4.4.1: the file field is interpreted next, followed by sname),
 * each region with its own bounds, and ends at option 255 or when the
 * last active region runs out. Non-overloaded sname/file fields hold
 * plain strings (TFTP server, bootfile) and are never scanned. */
struct dhcp_opt_stream {
    uint8_t *ptr;
    uint8_t *end;
    uint8_t *region_sname;
    uint8_t *region_sname_end;
    uint8_t *region_file;
    uint8_t *region_file_end;
    uint8_t region;  /* 0 options, 1 sname, 2 file */
    uint8_t overload;
    int strict;      /* -1 on malformed, or treat as end of stream */
};

static void dhcp_opt_stream_init(struct dhcp_opt_stream *st,
                                 struct dhcp_msg *msg, uint32_t msg_len,
                                 int strict)
{
    uint32_t opt_space = msg_len - DHCP_HEADER_LEN;
    if (opt_space > sizeof(msg->options))
        opt_space = sizeof(msg->options);
    st->ptr = (uint8_t *)msg->options;
    st->end = st->ptr + opt_space;
    st->region_sname = (uint8_t *)msg->sname;
    st->region_sname_end = st->region_sname + sizeof(msg->sname);
    st->region_file = (uint8_t *)msg->file;
    st->region_file_end = st->region_file + sizeof(msg->file);
    st->region = 0;
    st->overload = 0;
    st->strict = strict;
}

/* Advance the stream to the next region selected by option 52. Return 1
 * when a region was entered, 0 when no further region exists. */
static int dhcp_opt_stream_next_region(struct dhcp_opt_stream *st)
{
    if (st->region == 0) {
        if (st->overload & 1) {
            st->region = 2;
            st->ptr = st->region_file;
            st->end = st->region_file_end;
            return 1;
        }
        if (st->overload & 2) {
            st->region = 1;
            st->ptr = st->region_sname;
            st->end = st->region_sname_end;
            return 1;
        }
    }
    else if (st->region == 2) {
        if (st->overload & 2) {
            st->region = 1;
            st->ptr = st->region_sname;
            st->end = st->region_sname_end;
            return 1;
        }
    }
    return 0;
}

/* Return 1 with the out-params set to the next option (option 255 is
 * delivered as code 255, len 0), 0 at end of stream (option 255 consumed
 * or every active region exhausted without END), or -1 on malformed
 * options in strict mode (non-strict callers get 0 instead). */
static int dhcp_opt_stream_next(struct dhcp_opt_stream *st, uint8_t *code,
                                uint8_t *len, uint8_t **data)
{
    while (1) {
        uint8_t c;
        uint8_t l;
        if (st->ptr + 1 > st->end) {
            /* Field exhausted without an end option. */
            if (st->strict && st->region == 0) {
                /* RFC 2132 sec.3.2: the main options field must be
                 * terminated by the end option; an end option found
                 * later in an overloaded field must not satisfy the
                 * main field's terminator. */
                return -1;
            }
            goto region_end;
        }
        c = st->ptr[0];
        if (c == DHCP_OPTION_END) {
            uint8_t *end_pos = st->ptr;
            /* RFC 2132 sec.3.2: the end option marks the end of valid
             * information in this field. If option 52 selected further
             * overloaded fields, they are separate option lists
             * (sec.9.3): skip this field's trailing pads and continue;
             * only the final field's end option terminates the stream. */
            st->ptr = st->end;
            if (dhcp_opt_stream_next_region(st))
                continue;
            *code = c;
            *len = 0;
            *data = end_pos;
            return 1;
        }
        if (c == 0) { /* Pad */
            st->ptr++;
            continue;
        }
        if (st->ptr + 2 > st->end ||
            st->ptr + 2 + st->ptr[1] > st->end) {
            /* Option header or data runs past this field's end. RFC
             * 2132 sec.3.2: the end option marks the end of valid
             * information in the vendor field, and sec.9.3: the
             * overloaded fields are separate option lists interpreted
             * after the standard option fields - an option must not
             * span a field boundary. Strict: malformed; non-strict:
             * end of stream, as with other truncation. */
            if (st->strict)
                return -1;
            return 0;
        }
        l = st->ptr[1];
        if (st->region == 0 && c == DHCP_OPTION_OVERLOAD) {
            /* RFC 2132 §9.3: length 1, values 1 (file), 2 (sname), 3. */
            if (l != 1 || st->ptr[2] < 1 || st->ptr[2] > 3)
                goto region_end;
            st->overload = st->ptr[2];
        }
        *code = c;
        *len = l;
        /* Points at the option's code byte, so callers may cast it to
         * struct dhcp_option * (whose data[] member starts 2 bytes in). */
        *data = st->ptr;
        st->ptr += 2 + l;
        return 1;
region_end:
        /* Region exhausted without END: continue into the overloaded
         * fields (sname, then file) if option 52 selected them. */
        if (!dhcp_opt_stream_next_region(st)) {
            if (st->strict)
                return -1;
            return 0;
        }
    }
}

/* A lease address must be a usable unicast host address: not
 * 0.0.0.0, not the limited broadcast, not multicast, on a
 * contiguous mask, and not the network or broadcast address of
 * its own conventional subnet. /31 (RFC 3021) and /32 leases use
 * every address as a host address. */
static int dhcp_lease_ip_sane(uint32_t ip, uint32_t mask)
{
    uint8_t prefix_len;

    if (ip == 0U || ip == 0xFFFFFFFFU)
        return 0;
    if (wolfIP_ip_is_multicast(ip))
        return 0;
    if (wolfIP_mask_prefix_len(mask, &prefix_len) < 0)
        return 0;
    if (prefix_len < 31U) {
        if ((ip & ~mask) == 0U)
            return 0;
        if ((ip & ~mask) == ~mask)
            return 0;
    }
    return 1;
}

static int dhcp_parse_offer(struct wolfIP *s, struct dhcp_msg *msg, uint32_t msg_len)
{
    struct dhcp_opt_stream st;
    int saw_end = 0;
    int saw_server_id = 0;
    int msg_type = 0;
    uint32_t ip;
    uint32_t server_ip = 0;
    uint32_t netmask = DHCP_DEFAULT_24BIT_NETMASK;
    if (msg_len < DHCP_HEADER_LEN)
        return -1;
    if (msg->op != BOOT_REPLY)
        return -1;
    if (ee32(msg->magic) != DHCP_MAGIC)
        return -1;
    if (ee32(msg->xid) != s->dhcp_xid)
        return -1;
    /* RFC 2132: options are order-independent. Collect the fields in one
     * pass regardless of order and validate the message type and the
     * required options at the end of the stream. */
    dhcp_opt_stream_init(&st, msg, msg_len, 1);
    while (1) {
        uint8_t code;
        uint8_t len;
        uint8_t *data;
        int r = dhcp_opt_stream_next(&st, &code, &len, &data);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        if (code == DHCP_OPTION_END) {
            saw_end = 1;
            break;
        }
        if (code == DHCP_OPTION_MSG_TYPE) {
            if (len != 1)
                return -1;
            msg_type = data[2];
        }
        else if (code == DHCP_OPTION_SERVER_ID) {
            if (len < 4)
                return -1;
            server_ip =
                DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            saw_server_id = 1;
        }
        else if (code == DHCP_OPTION_SUBNET_MASK) {
            if (len < 4)
                return -1;
            netmask =
                DHCP_OPT_data_to_u32((struct dhcp_option *)data);
        }
    }
    if (!saw_end)
        return -1;
    if (msg_type != DHCP_OFFER)
        return -1;
    if (!saw_server_id)
        return -1;
    ip = ee32(msg->yiaddr);
    if (!dhcp_lease_ip_sane(ip, netmask))
        return -1;
    /* Stash the offer; the interface is not reconfigured
     * until the server's ACK confirms the lease. */
    s->dhcp_ip = ip;
    s->dhcp_offered_mask = netmask;
    s->dhcp_server_ip = server_ip;
    dhcp_cancel_timer(s);
    s->dhcp_state = DHCP_REQUEST_SENT;
    return 0;
}


/* Return the DHCP message type from a validated message, or -1 on error. */
static int dhcp_msg_type(struct wolfIP *s, struct dhcp_msg *msg, uint32_t msg_len)
{
    struct dhcp_opt_stream st;
    uint8_t code;
    uint8_t len;
    uint8_t *data;
    int msg_type = -1;
    int saw_server_id = 0;
    uint32_t server_id = 0;
    if (msg_len < DHCP_HEADER_LEN)
        return -1;
    if (ee32(msg->magic) != DHCP_MAGIC)
        return -1;
    if (ee32(msg->xid) != s->dhcp_xid)
        return -1;
    if (msg->op != BOOT_REPLY)
        return -1;
    /* Non-strict: a truncated option stream ends the scan instead of
     * failing the message. */
    dhcp_opt_stream_init(&st, msg, msg_len, 0);
    while (dhcp_opt_stream_next(&st, &code, &len, &data) == 1) {
        if (code == DHCP_OPTION_END)
            break;
        if (code == DHCP_OPTION_MSG_TYPE && len == 1) {
            msg_type = data[2];
        } else if (code == DHCP_OPTION_SERVER_ID && len >= 4) {
            server_id = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            saw_server_id = 1;
        }
    }
    /* A reply without a server identifier is not from a server in any
     * state (a DHCPNAK in particular must carry one, RFC 2131). While
     * REBINDING the request is a broadcast and any server may answer
     * (RFC 2131 4.3.5), so only the equality comparison is waived there. */
    if (s->dhcp_server_ip != 0 && !saw_server_id)
        return -1;
    if (s->dhcp_server_ip != 0 && s->dhcp_state != DHCP_REBINDING &&
        server_id != s->dhcp_server_ip)
        return -1;
    return msg_type;
}

static int dhcp_parse_ack(struct wolfIP *s, struct dhcp_msg *msg, uint32_t msg_len)
{
    struct dhcp_opt_stream st;
    int saw_end = 0;
    int saw_server_id = 0;
    int msg_type = 0;
    struct ipconf *primary = wolfIP_primary_ipconf(s);
    uint32_t lease_ip = 0;
    uint32_t lease_mask = 0;
    uint32_t lease_s = 0;
    uint32_t renew_s = 0;
    uint32_t rebind_s = 0;
    /* Candidate configuration values: the option stream is parsed into
     * these first and committed atomically only on full success, so a
     * rejected (malformed or incomplete) ACK never leaves a partial
     * network configuration behind. */
    uint32_t cand_ip = 0;
    uint32_t cand_mask = 0;
    uint32_t cand_gw = 0;
    uint32_t cand_dns = 0;
    uint32_t cand_server_ip = 0;
    int have_ip = 0;
    int have_mask = 0;
    int have_gw = 0;
    if (msg_len < DHCP_HEADER_LEN)
        return -1;
    if (msg->op != BOOT_REPLY)
        return -1;
    if (ee32(msg->magic) != DHCP_MAGIC)
        return -1;
    if (ee32(msg->xid) != s->dhcp_xid)
        return -1;
    /* RFC 2132: options are order-independent. Collect the fields in one
     * pass regardless of order and validate the message type and the
     * mandatory lease fields at the end of the stream. */
    dhcp_opt_stream_init(&st, msg, msg_len, 1);
    while (1) {
        uint8_t code;
        uint8_t len;
        uint8_t *data;
        int r = dhcp_opt_stream_next(&st, &code, &len, &data);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        if (code == DHCP_OPTION_END) {
            saw_end = 1;
            break;
        }
        if (code == DHCP_OPTION_MSG_TYPE) {
            if (len != 1)
                return -1;
            msg_type = data[2];
        }
        else if (code == DHCP_OPTION_SERVER_ID) {
            uint32_t val;
            if (len < 4)
                return -1;
            val = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            /* Reject ACK from a server other than the one we committed to
             * during the OFFER phase, wherever the option appears. While
             * REBINDING the request is a broadcast and any server may
             * reconfirm the in-use address (RFC 2131 4.3.5): accept a
             * foreign server ID there, the commit below records it. */
            if (s->dhcp_server_ip != 0 && val != s->dhcp_server_ip &&
                    s->dhcp_state != DHCP_REBINDING)
                return -1;
            cand_server_ip = val;
            saw_server_id = 1;
        }
        else if (code == DHCP_OPTION_OFFER_IP) {
            if (len < 4)
                return -1;
            cand_ip = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            have_ip = 1;
        }
        else if (primary && code == DHCP_OPTION_SUBNET_MASK) {
            if (len < 4)
                return -1;
            cand_mask = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            have_mask = 1;
        }
        else if (primary && code == DHCP_OPTION_ROUTER) {
            if (len < 4)
                return -1;
            cand_gw = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
            have_gw = 1;
        }
        else if ((code == DHCP_OPTION_DNS) && (s->dns_server == 0)) {
            if (len < 4)
                return -1;
            if (cand_dns == 0)
                cand_dns = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
        }
        else if (code == DHCP_OPTION_LEASE_TIME) {
            if (len < 4)
                return -1;
            lease_s = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
        }
        else if (code == DHCP_OPTION_RENEWAL_TIME) {
            if (len < 4)
                return -1;
            renew_s = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
        }
        else if (code == DHCP_OPTION_REBIND_TIME) {
            if (len < 4)
                return -1;
            rebind_s = DHCP_OPT_data_to_u32((struct dhcp_option *)data);
        }
    }
    if (!saw_end)
        return -1;
    if (msg_type != DHCP_ACK)
        return -1;
    /* The lease address is option 50 (the requested IP) when the
     * server echoes it, otherwise the yiaddr it committed; either
     * way it must be a usable unicast address before it is applied
     * to the interface. The netmask is the ACK's when it carries
     * one, else the interface's current mask, else the one
     * recorded during the OFFER phase. Both are effective values
     * computed here, never written until the commit below. */
    lease_ip = have_ip ? cand_ip : ee32(msg->yiaddr);
    lease_mask = have_mask ? cand_mask
                : ((primary && primary->mask != 0)
                   ? primary->mask : s->dhcp_offered_mask);
    /* RFC 2131: the IP-address-lease-time option (51) is mandatory
     * in a DHCPACK. lease_s is only ever set by that option (and a
     * short option already returns -1 above), so lease_s != 0 means
     * it was present with a valid nonzero duration. Without it the
     * lease would be bound with no expiry/renewal timer. */
    if (primary && saw_server_id && lease_s != 0 &&
        (lease_mask != 0) &&
        dhcp_lease_ip_sane(lease_ip, lease_mask)) {
        /* Renewal/rebind that re-confirms the address already in use:
         * RFC 5227 DAD guards a NEW address; the in-use one already
         * proved itself, so go straight to BOUND without re-probing. */
        int skip_dad = (lease_ip == primary->ip) &&
                ((s->dhcp_state == DHCP_RENEWING) ||
                 (s->dhcp_state == DHCP_REBINDING));
        /* Commit the validated configuration atomically. */
        s->dhcp_server_ip = cand_server_ip;
        primary->ip = lease_ip;
        primary->mask = lease_mask;
        if (have_gw)
            primary->gw = cand_gw;
        if (s->dns_server == 0 && cand_dns != 0)
            s->dns_server = cand_dns;
        dhcp_cancel_timer(s);
        s->dhcp_ip = primary->ip;
#ifdef ETHERNET
        if (skip_dad) {
            s->dhcp_state = DHCP_BOUND;
            dhcp_schedule_lease_timer(s, lease_s, renew_s, rebind_s);
        } else {
            /* RFC 5227: probe the address before using it. The
             * lease timers are armed now so they are in place when
             * the probes complete; the short DAD timer overrides
             * them until then. A conflicting answer is detected in
             * arp_recv (dhcp_dad_conflict). */
            s->dhcp_state = DHCP_DAD;
            s->dhcp_dad_probes = 0;
            s->dhcp_dad_if = WOLFIP_PRIMARY_IF_IDX;
            /* Arm the lease absolutes, then swap the renew timer for
             * the DAD timer: handle_timers() fires every expired
             * entry, so leaving both in the heap would double-fire
             * the renew. The absolutes survive; the DAD completion
             * re-arms the renew timer. */
            dhcp_schedule_lease_timer(s, lease_s, renew_s, rebind_s);
            timer_binheap_cancel(&s->timers, s->dhcp_timer);
            s->dhcp_timer = NO_TIMER;
            /* ll drivers return the frame length (>= 0) on
             * success, not 0; only count the probe when it
             * actually went out. */
            if (dhcp_send_dad_probe(s) >= 0)
                s->dhcp_dad_probes = 1;
            dhcp_schedule_timer_at(s,
                    s->last_tick + DHCP_DAD_INTERVAL_MS);
        }
#else
        s->dhcp_state = DHCP_BOUND;
        dhcp_schedule_lease_timer(s, lease_s, renew_s, rebind_s);
#endif
        return 0;
    }
    return -1;
}

static int dhcp_poll(struct wolfIP *s)
{
    struct wolfIP_sockaddr_in sin;
    socklen_t sl = sizeof(struct wolfIP_sockaddr_in);
    struct dhcp_msg msg;
    int len;
    memset(&msg, 0xBB, sizeof(msg));
    len = wolfIP_sock_recvfrom(s, s->dhcp_udp_sd, &msg, sizeof(struct dhcp_msg), 0,
                               (struct wolfIP_sockaddr *)&sin, &sl);
    if (len < 0)
        return -1;
    /* A reply must be addressed to this client's hardware address. The
     * client's MAC never changes mid-transaction, so a reply carrying any
     * other chaddr is not addressed to this client and is dropped. */
    {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
        if (!ll || msg.hlen != 6U ||
            memcmp(msg.chaddr, ll->mac, 6) != 0)
            return -1;
    }
    if ((s->dhcp_state == DHCP_DISCOVER_SENT) && (dhcp_parse_offer(s, &msg, (uint32_t)len) == 0))
        dhcp_send_request(s);
    else if (s->dhcp_state == DHCP_REQUEST_SENT ||
              s->dhcp_state == DHCP_RENEWING ||
              s->dhcp_state == DHCP_REBINDING) {
        /* RFC 2131 s4.4.1: if the client receives a DHCPNAK,
         * it must restart the configuration process. */
        if (dhcp_msg_type(s, &msg, (uint32_t)len) == DHCP_NAK) {
            dhcp_cancel_timer(s);
            dhcp_deconfigure_lease(s);
            s->dhcp_state = DHCP_OFF;
            dhcp_send_discover(s);
            return 0;
        }
        if (dhcp_parse_ack(s, &msg, (uint32_t)len) == 0) {
            struct ipconf *primary = wolfIP_primary_ipconf(s);
            LOG("DHCP configuration received.\n");
            if (primary) {
                LOG("IP Address: %u.%u.%u.%u\n", (unsigned int)((primary->ip >> 24) & 0xFF), (unsigned int)((primary->ip >> 16) & 0xFF), (unsigned int)((primary->ip >> 8) & 0xFF), (unsigned int)((primary->ip >> 0) & 0xFF));
                LOG("Subnet Mask: %u.%u.%u.%u\n", (unsigned int)((primary->mask >> 24) & 0xFF), (unsigned int)((primary->mask >> 16) & 0xFF), (unsigned int)((primary->mask >> 8) & 0xFF), (unsigned int)((primary->mask >> 0) & 0xFF));
                LOG("Gateway: %u.%u.%u.%u\n", (unsigned int)((primary->gw >> 24) & 0xFF), (unsigned int)((primary->gw >> 16) & 0xFF), (unsigned int)((primary->gw >> 8) & 0xFF), (unsigned int)((primary->gw >> 0) & 0xFF));
            }
            if (s->dns_server)
                LOG("DNS Server: %u.%u.%u.%u\n", (unsigned int)((s->dns_server >> 24) & 0xFF), (unsigned int)((s->dns_server >> 16) & 0xFF), (unsigned int)((s->dns_server >> 8) & 0xFF), (unsigned int)((s->dns_server >> 0) & 0xFF));
        }
    }
    return 0;
}

static int dhcp_send_request(struct wolfIP *s)
{

    struct dhcp_msg req;
    struct dhcp_option *opt = (struct dhcp_option *)(req.options);
    struct wolfIP_sockaddr_in sin;
    struct ipconf *primary;
    uint64_t retry_at = 0;
    int renewing = 0;
    int rebinding = 0;
    int ret;
    uint32_t opt_sz = 0;

    if (!s)
        return -1;

    primary = wolfIP_primary_ipconf(s);
    retry_at = s->last_tick + 1U;
    renewing = (s->dhcp_state == DHCP_RENEWING);
    rebinding = (s->dhcp_state == DHCP_REBINDING);

    /* Prepare DHCP request */
    memset(&req, 0, sizeof(struct dhcp_msg));
    req.op = BOOT_REQUEST;
    if (!renewing && !rebinding) {
        s->dhcp_state = DHCP_REQUEST_SENT;
        /* RFC 2131 4.4.1: with no bound IP the client cannot receive a
         * unicast reply, so set the BROADCAST bit and ask the server to
         * broadcast the DHCPACK. RENEWING/REBINDING hold a bound IP and
         * leave the bit clear for a unicast reply. */
        req.flags = ee16(0x8000);
    }
    req.htype = 1; /* Ethernet */
    req.hlen = 6; /* MAC */
    req.xid = ee32(s->dhcp_xid);
    req.secs = ee16(dhcp_elapsed_secs(s));
    req.magic = ee32(DHCP_MAGIC);
    if ((renewing || rebinding) && primary)
        req.ciaddr = ee32(primary->ip);
    {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
        if (ll)
            memcpy(req.chaddr, ll->mac, 6);
        else
            memset(req.chaddr, 0, 6);
    }

    /* Set options */
    memset(req.options, 0xFF, sizeof(req.options));
    opt->code = DHCP_OPTION_MSG_TYPE; /* DHCP message type */
    opt->len = 1;
    opt->data[0] = DHCP_REQUEST;
    opt_sz += 3;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = DHCP_OPTION_PARAM_REQ; /* Parameter request list */
    opt->len = 3;
    opt->data[0] = 1; /* Subnet mask */
    opt->data[1] = 3; /* Router */
    opt->data[2] = 6; /* DNS */
    opt_sz += 5;
    opt = (struct dhcp_option *)((uint8_t *)opt + 5);
    if (!renewing && !rebinding) {
        opt->code = DHCP_OPTION_SERVER_ID; /* Server ID */
        opt->len = 4;
        DHCP_OPT_u32_to_data(opt, s->dhcp_server_ip);
        opt_sz += 6;
        opt = (struct dhcp_option *)((uint8_t *)opt + 6);
        opt->code = DHCP_OPTION_OFFER_IP; /* Requested IP */
        opt->len = 4;
        DHCP_OPT_u32_to_data(opt, s->dhcp_ip);
        opt_sz += 6;
    }

    opt_sz++;
    memset(&sin, 0, sizeof(struct wolfIP_sockaddr_in));
    sin.sin_port = ee16(DHCP_SERVER_PORT);
    if (renewing)
        sin.sin_addr.s_addr = ee32(s->dhcp_server_ip);
    else
        sin.sin_addr.s_addr = ee32(0xFFFFFFFF); /* Broadcast */
    sin.sin_family = AF_INET;
    ret = wolfIP_sock_sendto(s, s->dhcp_udp_sd, &req, DHCP_HEADER_LEN + opt_sz, 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(struct wolfIP_sockaddr_in));
    if (!renewing && !rebinding) {
        /* Reset local_ip so DHCP ACK matches via DHCP_IS_RUNNING path in
         * udp_try_recv(). wolfIP_sock_sendto() sets local_ip from conf->ip
         * (the offered IP), but we haven't confirmed the lease yet. */
        s->udpsockets[SOCKET_UNMARK(s->dhcp_udp_sd)].local_ip = 0;
    }
    if (ret < 0) {
        /* Retry on the next tick after local backpressure instead of
         * waiting a full DHCP timeout for a request that never queued. */
        dhcp_schedule_timer_at(s, retry_at);
        return ret;
    }
    if (!renewing && !rebinding) {
        dhcp_schedule_retry_timer(s, 0);
    } else if (renewing) {
        dhcp_schedule_renew_rebind_retry(s, s->dhcp_rebind_at);
    } else {
        dhcp_schedule_renew_rebind_retry(s, s->dhcp_lease_expires);
    }
    return 0;
}

static void dhcp_callback(int sockfd, uint16_t ev, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    struct pkt_desc *head;
    (void)sockfd;
    (void)ev;
    if (!s)
        return;
    /* Keep reading while each pass consumes a datagram and more remain. */
    do {
        head = udp_rx_head(s, s->dhcp_udp_sd);
        dhcp_poll(s);
    } while (head && (udp_rx_head(s, s->dhcp_udp_sd) != NULL) &&
             (udp_rx_head(s, s->dhcp_udp_sd) != head));
}

static int dhcp_send_discover(struct wolfIP *s)
{
    struct dhcp_msg disc;
    struct dhcp_option *opt = (struct dhcp_option *)(disc.options);
    struct wolfIP_sockaddr_in sin;
    uint64_t retry_at;
    int ret;
    uint32_t opt_sz = 0;

    if (!s)
        return -1;

    retry_at = s->last_tick + 1U;
    if (s->dhcp_state == DHCP_OFF)
        s->dhcp_start_tick = s->last_tick;

    /* Prepare DHCP discover */
    memset(&disc, 0, sizeof(struct dhcp_msg));
    disc.op = BOOT_REQUEST;
    /* RFC 2131 4.4.1: a discovering client has no IP address and cannot
     * receive a unicast reply, so set the BROADCAST bit and ask the server
     * to broadcast the DHCPOFFER. */
    disc.flags = ee16(0x8000);
    disc.htype = 1; /* Ethernet */
    disc.hlen = 6; /* MAC */
    disc.xid = ee32(s->dhcp_xid);
    disc.secs = ee16(dhcp_elapsed_secs(s));
    disc.magic = ee32(DHCP_MAGIC);
    {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
        if (ll)
            memcpy(disc.chaddr, ll->mac, 6);
        else
            memset(disc.chaddr, 0, 6);
    }

    /* Set options */
    memset(disc.options, 0xFF, sizeof(disc.options));
    opt->code = DHCP_OPTION_MSG_TYPE; /* DHCP message type */
    opt->len = 1;
    opt->data[0] = DHCP_DISCOVER;
    opt_sz += 3;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    opt->code = 55; /* Parameter request list */
    opt->len = 3;
    opt->data[0] = 1; /* Subnet mask */
    opt->data[1] = 3; /* Router */
    opt->data[2] = 6; /* DNS */
    opt_sz += 5;
    opt_sz ++;

    memset(&sin, 0, sizeof(struct wolfIP_sockaddr_in));
    sin.sin_port = ee16(DHCP_SERVER_PORT);
    sin.sin_addr.s_addr = ee32(0xFFFFFFFF); /* Broadcast */
    sin.sin_family = AF_INET;
    ret = wolfIP_sock_sendto(s, s->dhcp_udp_sd, &disc, DHCP_HEADER_LEN + opt_sz, 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(struct wolfIP_sockaddr_in));
    if (ret < 0) {
        /* Enter discover-sent before retrying so dhcp_timer_cb() continues
         * DHCP startup after local backpressure. Retry on the next tick instead of
         * waiting a full discover timeout for a packet that never queued. */
        s->dhcp_state = DHCP_DISCOVER_SENT;
        dhcp_schedule_timer_at(s, retry_at);
        return ret;
    }
    /* RFC 2131 §4.1 (10 Mb/s Ethernet example): the first retransmission
     * is 4 s, randomized uniformly by plus or minus 1 s; the base doubles
     * per attempt. */
    dhcp_schedule_timer_at(s, s->last_tick +
            dhcp_discover_retry_delay(s, DHCP_DISCOVER_TIMEOUT));
    s->dhcp_state = DHCP_DISCOVER_SENT;
    return 0;
}

int dhcp_bound(struct wolfIP *s)
{
    if (!s)
        return 0;
    return (s->dhcp_state == DHCP_BOUND ||
            s->dhcp_state == DHCP_RENEWING ||
            s->dhcp_state == DHCP_REBINDING);
}

int dhcp_client_is_running(struct wolfIP *s)
{
    if (!s)
        return 0;
    return DHCP_IS_RUNNING(s);
}

int dhcp_client_init(struct wolfIP *s)
{
    struct wolfIP_sockaddr_in sin;
    if (!s)
        return -WOLFIP_EINVAL;
    if (s->dhcp_state != DHCP_OFF)
        return -1;
    s->dhcp_xid = wolfIP_getrandom();

    if (s->dhcp_udp_sd > 0) {
        wolfIP_sock_close(s, s->dhcp_udp_sd);
    }

    s->dhcp_udp_sd = wolfIP_sock_socket(s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
    if (s->dhcp_udp_sd < 0) {
        s->dhcp_state = DHCP_OFF;
        return -1;
    }
    memset(&sin, 0, sizeof(struct wolfIP_sockaddr_in));
    sin.sin_family = AF_INET;
    sin.sin_port = ee16(DHCP_CLIENT_PORT);
    if (wolfIP_sock_bind(s, s->dhcp_udp_sd, (struct wolfIP_sockaddr *)&sin,
                         sizeof(struct wolfIP_sockaddr_in)) < 0) {
        wolfIP_sock_close(s, s->dhcp_udp_sd);
        s->dhcp_udp_sd = 0;
        s->dhcp_state = DHCP_OFF;
        return -1;
    }
    wolfIP_register_callback(s, s->dhcp_udp_sd, dhcp_callback, s);
    return dhcp_send_discover(s);
}

#ifdef ETHERNET
/* RFC 2131 §4.4: DECLINE — sent when the client detects that the address
 * in a received DHCPACK is already in use on the link. Only sent from the
 * DAD conflict path, which is ethernet-only. */
static int dhcp_send_decline(struct wolfIP *s)
{
    struct dhcp_msg dec;
    struct dhcp_option *opt = (struct dhcp_option *)(dec.options);
    struct wolfIP_sockaddr_in sin;
    uint32_t opt_sz = 0;

    if (!s || s->dhcp_udp_sd <= 0)
        return -1;

    memset(&dec, 0, sizeof(struct dhcp_msg));
    dec.op = BOOT_REQUEST;
    dec.htype = 1; /* Ethernet */
    dec.hlen = 6; /* MAC */
    dec.xid = ee32(s->dhcp_xid);
    /* ciaddr stays 0.0.0.0: the client never bound the address. The
     * declined address is carried in option 50 (Requested IP). */
    dec.ciaddr = ee32(0);
    dec.secs = ee16(dhcp_elapsed_secs(s));
    dec.magic = ee32(DHCP_MAGIC);
    {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
        if (ll)
            memcpy(dec.chaddr, ll->mac, 6);
    }

    memset(dec.options, 0xFF, sizeof(dec.options));
    opt->code = DHCP_OPTION_MSG_TYPE;
    opt->len = 1;
    opt->data[0] = DHCP_DECLINE;
    opt_sz += 3;
    opt = (struct dhcp_option *)((uint8_t *)opt + 3);
    if (s->dhcp_server_ip != 0) {
        opt->code = DHCP_OPTION_SERVER_ID;
        opt->len = 4;
        DHCP_OPT_u32_to_data(opt, s->dhcp_server_ip);
        opt_sz += 6;
        opt = (struct dhcp_option *)((uint8_t *)opt + 6);
    }
    /* RFC 2131 §4.4: carry the declined address in option 50. */
    opt->code = DHCP_OPTION_OFFER_IP; /* Requested IP */
    opt->len = 4;
    DHCP_OPT_u32_to_data(opt, s->dhcp_ip);
    opt_sz += 6;
    opt_sz++; /* END marker */

    memset(&sin, 0, sizeof(struct wolfIP_sockaddr_in));
    sin.sin_port = ee16(DHCP_SERVER_PORT);
    sin.sin_addr.s_addr = ee32(0xFFFFFFFF); /* Broadcast */
    sin.sin_family = AF_INET;
    return wolfIP_sock_sendto(s, s->dhcp_udp_sd, &dec, DHCP_HEADER_LEN + opt_sz, 0,
            (struct wolfIP_sockaddr *)&sin, sizeof(struct wolfIP_sockaddr_in));
}

/* A DAD probe was answered by a host other than us: the address is in
 * use. RFC 4331: decline it and restart address configuration. Only
 * reachable from the arp_recv DAD hook, which is ethernet-only. */
static void dhcp_dad_conflict(struct wolfIP *s)
{
    /* Decline first: it carries the address, which deconfigure erases. */
    dhcp_send_decline(s);
    s->dhcp_dad_probes = 0;
    dhcp_cancel_timer(s);
    dhcp_deconfigure_lease(s);
    s->dhcp_state = DHCP_OFF;
    s->dhcp_timeout_count = 0;
    /* RFC 2131 4.4.2: the re-DISCOVER is deferred behind the 10 s
     * post-DECLINE wait; the timer callback drives it. */
    dhcp_schedule_timer_at(s, s->last_tick + DHCP_DECLINE_WAIT_MS);
}
#endif
#endif /* WOLFIP_ENABLE_DHCP */

/* ARP */
#ifdef ETHERNET

#if WOLFIP_ENABLE_FORWARDING
static void arp_queue_packet(struct wolfIP *s, unsigned int if_idx, ip4 dest,
        const struct wolfIP_ip_packet *ip, uint32_t len)
{
    int slot = -1;
    int i;

    if (!s || len == 0)
        return;
    if (len > wolfIP_frame_mtu(s, if_idx))
        return;

    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        if (s->arp_pending[i].dest == dest && s->arp_pending[i].if_idx == if_idx) {
            slot = i;
            break;
        }
        if (slot < 0 && s->arp_pending[i].dest == IPADDR_ANY)
            slot = i;
    }
    if (slot < 0)
        return; /* queue full: drop, upstream retransmits (F-4057) */

    memcpy(s->arp_pending[slot].frame, ip, len);
    s->arp_pending[slot].len = len;
    s->arp_pending[slot].dest = dest;
    s->arp_pending[slot].if_idx = (uint8_t)if_idx;
}

static void arp_flush_pending(struct wolfIP *s, unsigned int if_idx, ip4 ip)
{
    uint8_t mac[6];
    int i;

    if (!s)
        return;
    if (arp_lookup(s, if_idx, ip, mac) != 0)
        return;

    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        struct arp_pending_entry *pending = &s->arp_pending[i];
        if (pending->dest != ip || pending->if_idx != if_idx)
            continue;
        if (pending->len == 0) {
            pending->dest = IPADDR_ANY;
            continue;
        }
        if (pending->len > wolfIP_frame_mtu(s, if_idx)) {
            pending->dest = IPADDR_ANY;
            pending->len = 0;
            continue;
        }
        {
            struct wolfIP_ip_packet *pkt =
                (struct wolfIP_ip_packet *)pending->frame;

            if (pkt->ttl <= 1) {
                pending->dest = IPADDR_ANY;
                pending->len = 0;
                continue;
            }
            pkt->ttl--;
            pkt->csum = 0;
            iphdr_set_checksum(pkt);
            wolfIP_forward_packet(s, if_idx, pkt, pending->len, mac, 0);
        }
        pending->dest = IPADDR_ANY;
        pending->len = 0;
    }
}
#endif /* WOLFIP_ENABLE_FORWARDING */

static void arp_store_neighbor(struct wolfIP *s, unsigned int if_idx, ip4 ip,
                               const uint8_t *mac)
{
    int i;
    int slot = -1;
    if (!s)
        return;
    for (i = 0; i < MAX_NEIGHBORS; i++) {
        if (s->arp.neighbors[i].ip == ip && s->arp.neighbors[i].if_idx == if_idx) {
            slot = i;
            break;
        }
        if (slot < 0 && s->arp.neighbors[i].ip == IPADDR_ANY)
            slot = i;
    }
    if (slot < 0) {
        /* Table full: evict the least recently used entry. MAX_NEIGHBORS is
         * a working-set size, not a ceiling — a flood can churn the cache
         * but never lock out resolution of a live peer (F-6212). */
        uint64_t oldest_ts = s->arp.neighbors[0].ts;
        slot = 0;
        for (i = 1; i < MAX_NEIGHBORS; i++) {
            if (s->arp.neighbors[i].ts < oldest_ts) {
                oldest_ts = s->arp.neighbors[i].ts;
                slot = i;
            }
        }
    }
    s->arp.neighbors[slot].ip = ip;
    s->arp.neighbors[slot].if_idx = (uint8_t)if_idx;
    memcpy(s->arp.neighbors[slot].mac, mac, 6);
    s->arp.neighbors[slot].ts = s->last_tick;
#if WOLFIP_ENABLE_FORWARDING
    arp_flush_pending(s, if_idx, ip);
#endif
}

/* Lookup neighbor entry by IP/interface.
 * Returns the index, or -1 if not found.
 * If the entry has aged out, it is evicted and -1 is returned.
 * A successful lookup refreshes the timestamp (use-based aging): live
 * conversations never age out, dead entries reclaim at the timeout.
 */
static int arp_neighbor_index(struct wolfIP *s, unsigned int if_idx, ip4 ip)
{
    int i;
    if (!s)
        return -1;
    for (i = 0; i < MAX_NEIGHBORS; i++) {
        if (s->arp.neighbors[i].ip == ip && s->arp.neighbors[i].if_idx == if_idx) {
            if (s->last_tick >= s->arp.neighbors[i].ts &&
                    (s->last_tick - s->arp.neighbors[i].ts) > (uint64_t)ARP_AGING_TIMEOUT_MS) {
                s->arp.neighbors[i].ip = IPADDR_ANY;
                s->arp.neighbors[i].if_idx = 0;
                s->arp.neighbors[i].ts = 0;
                memset(s->arp.neighbors[i].mac, 0, 6);
                return -1;
            }
            s->arp.neighbors[i].ts = s->last_tick;
            return i;
        }
    }
    return -1;
}

/* Match a pending ARP request by IP/interface.
 * Returns 1 if found (and clears it), 0 otherwise.
 * Also expires stale pending entries.
 */
static int arp_pending_match_and_clear(struct wolfIP *s, unsigned int if_idx, ip4 ip)
{
    int i;
    uint64_t now;
    if (!s)
        return 0;
    now = s->last_tick;
    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        struct arp_pending_req *p = &s->arp.pending[i];
        if (p->ip == IPADDR_ANY)
            continue;
        if (now >= p->ts &&
                (now - p->ts) > (uint64_t)ARP_PENDING_TTL_MS) {
            p->ip = IPADDR_ANY;
            p->ts = 0;
            continue;
        }
        if (p->ip == ip && p->if_idx == (uint8_t)if_idx) {
            p->ip = IPADDR_ANY;
            p->ts = 0;
            return 1;
        }
    }
    return 0;
}

/* Record a pending ARP request for IP/interface.
 * Refreshes an existing entry, or uses the first empty slot,
 * otherwise replaces the oldest entry.
 */
static void arp_pending_record(struct wolfIP *s, unsigned int if_idx, ip4 ip)
{
    int i;
    int empty_slot = -1;
    int oldest_slot = 0;
    uint64_t oldest_ts = (uint64_t)-1;
    if (!s)
        return;
    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        struct arp_pending_req *p = &s->arp.pending[i];
        if (p->ip == ip && p->if_idx == (uint8_t)if_idx) {
            p->ts = s->last_tick;
            return;
        }
        if (p->ip == IPADDR_ANY && empty_slot < 0)
            empty_slot = i;
        if (p->ip != IPADDR_ANY && p->ts < oldest_ts) {
            oldest_ts = p->ts;
            oldest_slot = i;
        }
    }
    if (empty_slot >= 0)
        oldest_slot = empty_slot;
    s->arp.pending[oldest_slot].ip = ip;
    s->arp.pending[oldest_slot].if_idx = (uint8_t)if_idx;
    s->arp.pending[oldest_slot].ts = s->last_tick;
}

static void arp_request(struct wolfIP *s, unsigned int if_idx, ip4 tip)
{
    struct arp_packet arp;
    int i;
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct ipconf *conf;

    if (!ll || ll->non_ethernet)
        return;
    conf = wolfIP_ipconf_at(s, if_idx);
    if (!conf)
        return;

    /* Throttle per target (one request per second for each tip), plus a
     * short per-interface gap that bounds the aggregate rate. A single
     * per-interface window would let the first unresolvable neighbor in
     * transmit order win every window and starve all other targets.
     * last_arp == 0 means "never sent" (fresh boot, or a tick-source
     * restart that reset the limiter), so the first request is never held
     * back by the window. */
    if (s->arp.last_arp[if_idx] != 0 &&
            s->arp.last_arp[if_idx] + ARP_REQUEST_MIN_GAP_MS > s->last_tick) {
        wolfIP_poll_by(s, s->arp.last_arp[if_idx] + ARP_REQUEST_MIN_GAP_MS);
        return;
    }
    for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
        struct arp_pending_req *p = &s->arp.pending[i];
        if (p->ip == tip && p->if_idx == (uint8_t)if_idx &&
                s->last_tick >= p->ts && p->ts + 1000 > s->last_tick) {
            wolfIP_poll_by(s, p->ts + 1000);
            return;
        }
    }
    /* Do not evict a pending entry still inside its 1s window: that would
     * drop its throttle and let it be asked again after only the short
     * per-interface gap. Wait until some slot frees up instead. */
    {
        uint64_t next_free = (uint64_t)-1;
        for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
            struct arp_pending_req *p = &s->arp.pending[i];
            if (p->ip == IPADDR_ANY || s->last_tick < p->ts ||
                    p->ts + 1000 <= s->last_tick)
                break;
            if (p->ts + 1000 < next_free)
                next_free = p->ts + 1000;
        }
        if (i == WOLFIP_ARP_PENDING_MAX) {
            wolfIP_poll_by(s, next_free);
            return;
        }
    }
    /* Store tick+1 so a request sent at tick 0 is distinguishable from
     * "never sent" (last_arp == 0). */
    s->arp.last_arp[if_idx] = s->last_tick + 1;
    wolfIP_poll_by(s, s->arp.last_arp[if_idx] + 1000);
    memset(&arp, 0, sizeof(struct arp_packet));
    eth_output_add_header(s, if_idx, NULL, &arp.eth, ETH_TYPE_ARP);
    arp.htype = ee16(1); /* Ethernet */
    arp.ptype = ee16(0x0800);
    arp.hlen = 6;
    arp.plen = 4;
    arp.opcode = ee16(ARP_REQUEST);
    memcpy(arp.sma, ll->mac, 6);
    arp.sip = ee32(conf->ip);
    memset(arp.tma, 0, 6);
    arp.tip = ee32(tip);
    arp_pending_record(s, if_idx, tip);
    if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &arp.eth,
                                 sizeof(struct arp_packet)) != 0)
        return;
    wolfIP_ll_send_frame(s, if_idx, &arp, sizeof(struct arp_packet));
}

/* RFC 4331 §2.1 DAD probe: an ARP request with sip = 0.0.0.0 and tip =
 * the address being tested. A host that owns the address answers it; the
 * reply is detected in arp_recv (dhcp_dad_conflict). Deliberately bypasses
 * the 1 req/s rate limit: DAD is at most 3 probes per acquisition, one
 * per second, and must not starve behind ordinary traffic. */
#if WOLFIP_ENABLE_DHCP
static int dhcp_send_dad_probe(struct wolfIP *s)
{
    struct arp_packet arp;
    struct wolfIP_ll_dev *ll;
    struct ipconf *primary;

    ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
    if (!ll || ll->non_ethernet)
        return -1;
    primary = wolfIP_ipconf_at(s, WOLFIP_PRIMARY_IF_IDX);
    if (!primary || primary->ip == IPADDR_ANY)
        return -1;

    memset(&arp, 0, sizeof(arp));
    eth_output_add_header(s, WOLFIP_PRIMARY_IF_IDX, NULL, &arp.eth,
                          ETH_TYPE_ARP);
    arp.htype  = ee16(1); /* Ethernet */
    arp.ptype  = ee16(0x0800);
    arp.hlen   = 6;
    arp.plen   = 4;
    arp.opcode = ee16(ARP_REQUEST);
    memcpy(arp.sma, ll->mac, 6);
    arp.sip    = ee32(IPADDR_ANY); /* RFC 4331: sender IP is 0.0.0.0 */
    memset(arp.tma, 0, 6);
    arp.tip    = ee32(primary->ip);
    return wolfIP_ll_send_frame(s, WOLFIP_PRIMARY_IF_IDX, &arp,
                                sizeof(struct arp_packet));
}

/* RFC 2131 §3.2: once the leased address is verified, broadcast an ARP
 * reply (sender = target = our address) to clear stale cache entries for
 * it on the subnet. Best effort; a lost announcement is not retried. */
static int dhcp_send_arp_announce(struct wolfIP *s)
{
    struct arp_packet arp;
    struct wolfIP_ll_dev *ll;
    struct ipconf *primary;

    ll = wolfIP_ll_at(s, WOLFIP_PRIMARY_IF_IDX);
    if (!ll || ll->non_ethernet)
        return -1;
    primary = wolfIP_ipconf_at(s, WOLFIP_PRIMARY_IF_IDX);
    if (!primary || primary->ip == IPADDR_ANY)
        return -1;

    memset(&arp, 0, sizeof(arp));
    eth_output_add_header(s, WOLFIP_PRIMARY_IF_IDX, NULL, &arp.eth,
                          ETH_TYPE_ARP);
    arp.htype  = ee16(1); /* Ethernet */
    arp.ptype  = ee16(0x0800);
    arp.hlen   = 6;
    arp.plen   = 4;
    arp.opcode = ee16(ARP_REPLY);
    memcpy(arp.sma, ll->mac, 6);
    arp.sip    = ee32(primary->ip);
    memset(arp.tma, 0xFF, 6);
    arp.tip    = ee32(primary->ip);
    return wolfIP_ll_send_frame(s, WOLFIP_PRIMARY_IF_IDX, &arp,
                                sizeof(struct arp_packet));
}
#endif /* WOLFIP_ENABLE_DHCP */

/* True when the (network order) ARP target is the primary address of this
 * interface or, with WOLFIP_IF_MULTICONF, one of its IPv4 aliases. */
static int arp_tip_is_ours(struct wolfIP *s, unsigned int if_idx,
        const struct ipconf *conf, uint32_t tip)
{
    if (conf->ip != IPADDR_ANY && tip == ee32(conf->ip))
        return 1;
#if WOLFIP_IF_MULTICONF
    {
        unsigned int owner = 0;
        if (wolfIP_ifaddr_is_local4(s, ee32(tip), &owner) && owner == if_idx)
            return 1;
    }
#else
    (void)s;
    (void)if_idx;
#endif
    return 0;
}

static void arp_recv(struct wolfIP *s, unsigned int if_idx, void *buf, int len)
{
    struct arp_packet *arp = (struct arp_packet *)buf;
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct ipconf *conf;


    /* validate minimum ARP packet length */
    if (len < (int)sizeof(struct arp_packet))
        return;

    if (!ll || ll->non_ethernet)
        return;
    conf = wolfIP_ipconf_at(s, if_idx);
    if (!conf)
        return;
    /* Only process Ethernet/IPv4 ARP packets. */
    if (arp->htype != ee16(1) || arp->ptype != ee16(0x0800) ||
        arp->hlen != 6 || arp->plen != 4)
        return;

    /* Reject a broadcast/multicast sender MAC (group bit set): a group
     * address cannot identify the unicast host an entry would bind to. */
    if (arp->sma[0] & 0x01)
        return;

#if WOLFIP_ENABLE_DHCP
    /* RFC 4331/5227 DAD: on the probing interface, a request from a
     * foreign MAC that claims the candidate (sender IP, including a
     * gratuitous announcement with sip==tip) or probes for it is a
     * conflict - a host that owns the candidate may not answer our
     * probe (DAD evasion), but betrays itself by using/probing the IP. */
    if (arp->opcode == ee16(ARP_REQUEST) && s->dhcp_state == DHCP_DAD &&
            if_idx == s->dhcp_dad_if && memcmp(arp->sma, ll->mac, 6) != 0) {
        ip4 sip = ee32(arp->sip);
        ip4 tip = ee32(arp->tip);
        if (sip == s->dhcp_ip || (sip == IPADDR_ANY && tip == s->dhcp_ip)) {
            dhcp_dad_conflict(s);
            return;
        }
    }
#endif /* WOLFIP_ENABLE_DHCP */

    /* An unconfigured interface (no assigned address) must not answer
     * ARP requests: matching tip against a zero conf->ip would let a
     * request for 0.0.0.0 be answered by advertising 0.0.0.0. */
    if (arp->opcode == ee16(ARP_REQUEST) &&
            arp_tip_is_ours(s, if_idx, conf, arp->tip)) {
        uint32_t sender_ip = arp->sip;
        uint32_t target_ip = arp->tip;
        uint8_t sender_mac[6];
        memcpy(sender_mac, arp->sma, 6);
        arp->opcode = ee16(ARP_REPLY);
        memcpy(arp->tma, arp->sma, 6);
        memcpy(arp->sma, ll->mac, 6);
        arp->tip = arp->sip;
        arp->sip = target_ip;
        {
            ip4 sip = ee32(sender_ip);
            /* Validate sender IP before caching: reject broadcast,
             * multicast, zero, and our own address. */
            if (sip != IPADDR_ANY && sip != conf->ip &&
                    !wolfIP_ip_is_broadcast(s, sip) &&
                    !wolfIP_ip_is_multicast(sip)) {
                int idx = arp_neighbor_index(s, if_idx, sip);
                if (idx >= 0) {
                    if (memcmp(s->arp.neighbors[idx].mac, sender_mac, 6) == 0)
                        s->arp.neighbors[idx].ts = s->last_tick;
                }
            }
        }
        eth_output_add_header(s, if_idx, arp->tma, &arp->eth, ETH_TYPE_ARP);
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, if_idx, &arp->eth, len) != 0)
            return;
        wolfIP_ll_send_frame(s, if_idx, buf, (uint32_t)len);
    }
    else if (arp->opcode == ee16(ARP_REPLY)) {
        ip4 sip = ee32(arp->sip);
        int pending;
#if WOLFIP_ENABLE_DHCP
        /* RFC 4331 DAD: a reply on the probing interface claiming the
         * candidate is a conflict, unless it is our own MAC (looped probe).
         * Bound to the DAD interface + recorded candidate so a reply on
         * another (e.g. unconfigured) interface cannot force one. */
        if (s->dhcp_state == DHCP_DAD && if_idx == s->dhcp_dad_if &&
                sip == s->dhcp_ip) {
            if (memcmp(arp->sma, ll->mac, 6) != 0)
                dhcp_dad_conflict(s);
            return;
        }
#endif /* WOLFIP_ENABLE_DHCP */
        /* Validate sender IP: reject broadcast, multicast, zero, and
         * our own address -- same checks as the ARP request handler. */
        if (sip == IPADDR_ANY || sip == conf->ip ||
                wolfIP_ip_is_broadcast(s, sip) ||
                wolfIP_ip_is_multicast(sip))
            return;
        pending = arp_pending_match_and_clear(s, if_idx, sip);
        /* A neighbor entry is installed or updated only in answer to a
         * request we ourselves sent (pending match). Unsolicited replies —
         * GARP, pre-poisoning, first-install of a stranger — never touch
         * the table. */
        if (pending)
            arp_store_neighbor(s, if_idx, sip, arp->sma);
    }
}

static int arp_lookup(struct wolfIP *s, unsigned int if_idx, ip4 ip, uint8_t *mac)
{
    memset(mac, 0, 6);
    if (s) {
        int i = arp_neighbor_index(s, if_idx, ip);
        if (i >= 0) {
            memcpy(mac, s->arp.neighbors[i].mac, 6);
            return 0;
        }
    }
    return -1;
}

int wolfIP_arp_lookup_ex(struct wolfIP *s, unsigned int if_idx, ip4 ip, uint8_t *mac)
{
    if (!s || !mac)
        return -WOLFIP_EINVAL;
    return arp_lookup(s, if_idx, ip, mac);
}

#endif

int wolfIP_dns_server_get(struct wolfIP *s, ip4 *dns_server)
{
    if (!s || !dns_server)
        return -WOLFIP_EINVAL;

    *dns_server = s->dns_server;
    return 0;
}

/* Initialize the IP stack */
void wolfIP_init(struct wolfIP *s)
{
    unsigned int i;
    if (!s)
        return;
    memset(s, 0, sizeof(struct wolfIP));
    s->ipcounter = (uint16_t)(wolfIP_getrandom() & 0xFFFF);
    s->if_count = WOLFIP_MAX_INTERFACES;
    for (i = 0; i < s->if_count; i++) {
        s->ll_dev[i].mtu = LINK_MTU;
        s->ipconf[i].ll = wolfIP_ll_at(s, i);
    }
#if WOLFIP_IPV6
    /* Start the ICMPv6 error rate-limit bucket full: a fresh stack may burst
     * ICMP6_ERR_BUCKET_MAX errors before the refill throttles it. */
    s->icmp6_err_tokens = ICMP6_ERR_BUCKET_MAX;
#endif
#if WOLFIP_ENABLE_LOOPBACK
    if (s->if_count > WOLFIP_LOOPBACK_IF_IDX) {
        struct wolfIP_ll_dev *loop = wolfIP_ll_at(s, WOLFIP_LOOPBACK_IF_IDX);
        struct ipconf *loop_conf = wolfIP_ipconf_at(s, WOLFIP_LOOPBACK_IF_IDX);
        static const uint8_t loop_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
        if (loop) {
            memcpy(loop->mac, loop_mac, sizeof(loop_mac));
            strncpy(loop->ifname, "lo", sizeof(loop->ifname) - 1);
            loop->ifname[sizeof(loop->ifname) - 1] = '\0';
            loop->non_ethernet = 1;
            loop->mtu = LINK_MTU;
            loop->poll = wolfIP_loopback_poll;
            loop->send = wolfIP_loopback_send;
        }
        if (loop_conf) {
            loop_conf->ll = loop;
            loop_conf->ip = WOLFIP_LOOPBACK_IP;
            loop_conf->mask = WOLFIP_LOOPBACK_MASK;
            loop_conf->gw = IPADDR_ANY;
        }
    }
#endif
}

struct wolfIP_ll_dev *wolfIP_getdev(struct wolfIP *s)
{
    return wolfIP_getdev_ex(s, WOLFIP_PRIMARY_IF_IDX);
}

struct wolfIP_ll_dev *wolfIP_getdev_ex(struct wolfIP *s, unsigned int if_idx)
{
    return wolfIP_ll_at(s, if_idx);
}

#if WOLFIP_VLAN
int wolfIP_vlan_create(struct wolfIP *s, unsigned int parent_if_idx,
                       uint16_t vid, uint8_t pcp, uint8_t dei,
                       unsigned int *out_if_idx)
{
    struct wolfIP_ll_dev *parent;
    struct wolfIP_ll_dev *slot;
    unsigned int i;
    unsigned int new_idx;
    unsigned int vlan_count = 0;

    if (!s || !out_if_idx) return -WOLFIP_EINVAL;
    if (parent_if_idx >= s->if_count) return -WOLFIP_EINVAL;
    parent = &s->ll_dev[parent_if_idx];
    /* Parent must be a real, initialized Ethernet device:
     *   - not a VLAN sub-iface (would imply Q-in-Q, unsupported)
     *   - has a send callback (rejects uninitialized / deleted slots)
     *   - is an Ethernet device (rejects loopback / non-ethernet — VLAN
     *     is an IEEE 802.3 concept). */
    if (parent->vlan_parent != NULL || parent->vlan_active) return -WOLFIP_EINVAL;
    if (parent->send == NULL) return -WOLFIP_EINVAL;
    if (parent->non_ethernet) return -WOLFIP_EINVAL;
    if (vid > WOLFIP_VLAN_VID_MAX) return -WOLFIP_EINVAL;
    if (pcp > WOLFIP_VLAN_PCP_MAX) return -WOLFIP_EINVAL;
    if (dei > 1) return -WOLFIP_EINVAL;
    /* Reject duplicate VID on same parent and count active VLANs. */
    for (i = 0; i < s->if_count; i++) {
        if (s->ll_dev[i].vlan_active) {
            vlan_count++;
            if (s->ll_dev[i].vlan_parent == parent
                && s->ll_dev[i].vlan_vid == vid)
                return -WOLFIP_EINVAL;
        }
    }
    if (vlan_count >= WOLFIP_VLAN_MAX) return -WOLFIP_EINVAL;
    /* Find a free slot: a slot with no send/poll function and no vlan_active/parent.
     * Deleted VLAN slots and unused pre-allocated physical slots both qualify.
     * Skip the parent slot itself. */
    slot = NULL;
    new_idx = s->if_count;
    for (i = 0; i < s->if_count; i++) {
        struct wolfIP_ll_dev *cand = &s->ll_dev[i];
        if (cand == parent) continue;
        if (!cand->vlan_active && cand->vlan_parent == NULL
            && cand->send == NULL && cand->poll == NULL) {
            slot = cand;
            new_idx = i;
            break;
        }
    }
    if (!slot) return -WOLFIP_EINVAL;
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->mac, parent->mac, 6);
    /* Build "<parent>.<vid>" without depending on <stdio.h>. Truncate parent
     * name to leave 1 + up to 4 VID digits + NUL within ifname[16]. */
    {
        size_t pn = 0;
        size_t cap;
        unsigned int v;
        char *out = slot->ifname;
        cap = sizeof(slot->ifname);
        while (pn < cap - 7 && parent->ifname[pn] != '\0') {
            out[pn] = parent->ifname[pn];
            pn++;
        }
        out[pn++] = '.';
        v = (unsigned int)vid;
        if (v == 0) {
            out[pn++] = '0';
        } else {
            char digits[6];
            int nd = 0;
            while (v > 0 && nd < 6) {
                digits[nd++] = (char)('0' + (v % 10));
                v /= 10;
            }
            while (nd > 0)
                out[pn++] = digits[--nd];
        }
        out[pn] = '\0';
    }
    slot->non_ethernet = parent->non_ethernet;
    slot->mtu = 0; /* MTU derived dynamically from parent via wolfIP_ll_frame_mtu */
    slot->poll = NULL;
    slot->send = NULL;
    slot->priv = NULL;
    slot->vlan_parent = parent;
    slot->vlan_vid = vid;
    slot->vlan_pcp = pcp;
    slot->vlan_dei = dei;
    slot->vlan_active = 1;
    memset(&s->ipconf[new_idx], 0, sizeof(s->ipconf[new_idx]));
    s->ipconf[new_idx].ll = slot;
    *out_if_idx = new_idx;
    return 0;
}

int wolfIP_vlan_delete(struct wolfIP *s, unsigned int if_idx)
{
    struct wolfIP_ll_dev *slot;
    int i;
    if (!s) return -WOLFIP_EINVAL;
    if (if_idx >= s->if_count) return -WOLFIP_EINVAL;
    slot = &s->ll_dev[if_idx];
    if (!slot->vlan_active || !slot->vlan_parent) return -WOLFIP_EINVAL;
    /* Reject deletion while interface-dependent state still references this
     * index: wolfIP_vlan_create reuses the freed slot, so a surviving route,
     * multicast membership, or socket on this index would silently operate
     * through a newly created VLAN (wrong-VLAN traffic and membership
     * reports). The caller must release those dependencies first. */
#if WOLFIP_ENABLE_FORWARDING
    for (i = 0; i < (int)WOLFIP_MAX_ROUTES; i++) {
        if (s->routes[i].used && s->routes[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
#endif
#ifdef IP_MULTICAST
    for (i = 0; i < WOLFIP_MCAST_MEMBERSHIPS; i++) {
        if (s->mcast[i].refs != 0 && s->mcast[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
#endif
    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        if (s->tcpsockets[i].proto != 0 &&
                s->tcpsockets[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        if (s->udpsockets[i].proto != 0 &&
                s->udpsockets[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
    for (i = 0; i < MAX_ICMPSOCKETS; i++) {
        if (s->icmpsockets[i].proto != 0 &&
                s->icmpsockets[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
#if WOLFIP_RAWSOCKETS
    for (i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        if (s->rawsockets[i].used &&
                (s->rawsockets[i].recv_if_idx == (uint8_t)if_idx ||
                 s->rawsockets[i].if_idx == (uint8_t)if_idx))
            return -WOLFIP_EBUSY;
    }
#if WOLFIP_PACKET_SOCKETS
    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        if (s->packetsockets[i].used &&
                s->packetsockets[i].if_idx == (uint8_t)if_idx)
            return -WOLFIP_EBUSY;
    }
#endif
#endif
    /* Wipe the slot so it can be reused. s->if_count is not changed to avoid
     * renumbering active sub-ifaces. */
    memset(slot, 0, sizeof(*slot));
    memset(&s->ipconf[if_idx], 0, sizeof(s->ipconf[if_idx]));
    /* Purge ARP state tied to this slot. Neighbor entries are keyed only by
     * (ip, if_idx) with no VID, and wolfIP_vlan_create reuses the freed slot,
     * so without this a new VLAN on the same if_idx would silently inherit the
     * deleted VLAN's L2 mappings (and its queued/in-flight ARP state). */
    {
        int i;
        for (i = 0; i < MAX_NEIGHBORS; i++) {
            if (s->arp.neighbors[i].if_idx == (uint8_t)if_idx) {
                s->arp.neighbors[i].ip = IPADDR_ANY;
                s->arp.neighbors[i].if_idx = 0;
                s->arp.neighbors[i].ts = 0;
                memset(s->arp.neighbors[i].mac, 0, 6);
            }
        }
        for (i = 0; i < WOLFIP_ARP_PENDING_MAX; i++) {
            if (s->arp.pending[i].if_idx == (uint8_t)if_idx) {
                s->arp.pending[i].ip = IPADDR_ANY;
                s->arp.pending[i].if_idx = 0;
                s->arp.pending[i].ts = 0;
            }
            if (s->arp_pending[i].if_idx == (uint8_t)if_idx) {
                s->arp_pending[i].dest = IPADDR_ANY;
                s->arp_pending[i].len = 0;
                s->arp_pending[i].if_idx = 0;
            }
        }
        s->arp.last_arp[if_idx] = 0;
    }
#if WOLFIP_IF_MULTICONF
    /* Drop the IPv4 aliases and IPv6 addresses held on this slot, as the
     * primary address was just wiped above. Otherwise they would stay local
     * on the dead index and be inherited by the next VLAN created here. */
    {
        int i;
        for (i = 0; i < (int)WOLFIP_IFADDR_MAX; i++) {
            if (s->ifaddr[i].used &&
                    s->ifaddr[i].info.if_idx == (uint8_t)if_idx)
                s->ifaddr[i].used = 0;
        }
    }
#endif
#if WOLFIP_IPV6
    /* Same for Neighbor Discovery state keyed by this index. */
    {
        int i;
        for (i = 0; i < WOLFIP_ND6_CACHE_SIZE; i++) {
            if (s->nd6.neighbors[i].state != 0 &&
                    s->nd6.neighbors[i].if_idx == (uint8_t)if_idx)
                memset(&s->nd6.neighbors[i], 0, sizeof(s->nd6.neighbors[i]));
        }
        for (i = 0; i < WOLFIP_ND6_PREFIX_MAX; i++) {
            if (s->nd6.prefixes[i].used &&
                    s->nd6.prefixes[i].if_idx == (uint8_t)if_idx)
                s->nd6.prefixes[i].used = 0;
        }
        for (i = 0; i < WOLFIP_ND6_ROUTER_MAX; i++) {
            if (s->nd6.routers[i].used &&
                    s->nd6.routers[i].if_idx == (uint8_t)if_idx)
                s->nd6.routers[i].used = 0;
        }
        s->nd6.started[if_idx] = 0;
        s->nd6.rs_left[if_idx] = 0;
        s->nd6.rs_due[if_idx] = 0;
        s->nd6.iid_valid[if_idx] = 0;
        memset(s->nd6.iid[if_idx], 0, sizeof(s->nd6.iid[if_idx]));
    }
#endif
    return 0;
}

int wolfIP_vlan_get(struct wolfIP *s, unsigned int if_idx,
                    unsigned int *parent_if_idx, uint16_t *vid,
                    uint8_t *pcp, uint8_t *dei)
{
    struct wolfIP_ll_dev *slot;
    unsigned int i;
    unsigned int parent_idx = 0;
    int parent_found = 0;
    if (!s || !parent_if_idx || !vid || !pcp || !dei) return -WOLFIP_EINVAL;
    if (if_idx >= s->if_count) return -WOLFIP_EINVAL;
    slot = &s->ll_dev[if_idx];
    if (!slot->vlan_active || !slot->vlan_parent) return -WOLFIP_EINVAL;
    /* The parent pointer must resolve to a slot in s->ll_dev[]. If it
     * doesn't, the sub-interface state is inconsistent (programming error
     * or memory corruption); fail loudly rather than reporting parent 0. */
    for (i = 0; i < s->if_count; i++) {
        if (&s->ll_dev[i] == slot->vlan_parent) {
            parent_idx = i;
            parent_found = 1;
            break;
        }
    }
    if (!parent_found)
        return -WOLFIP_EINVAL;
    *parent_if_idx = parent_idx;
    *vid = slot->vlan_vid;
    *pcp = slot->vlan_pcp;
    *dei = slot->vlan_dei;
    return 0;
}
#endif /* WOLFIP_VLAN */

#if WOLFIP_ENABLE_MACSEC
int wolfIP_macsec_attach(struct wolfIP *s, unsigned int if_idx,
                         struct macsec_tx_sc *tx, struct macsec_rx_sc *rx,
                         unsigned int rx_count, uint32_t flags)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
    struct wolfIP_macsec_port *mp;

    if (!ll || !ll->send || !tx || !rx || rx_count == 0 || ll->non_ethernet
        || wolfIP_is_loopback_if(if_idx)
        || (flags & ~WOLFIP_MACSEC_ACCEPT_UNPROTECTED) != 0)
        return -WOLFIP_EINVAL;
#if WOLFIP_VLAN
    if (ll->vlan_active)
        return -WOLFIP_EINVAL;
#endif
    mp = &s->macsec[if_idx];
    memset(mp, 0, sizeof(*mp));
    mp->tx = tx;
    mp->rx = rx;
    mp->rx_count = rx_count;
    mp->flags = flags;
    ll->macsec = mp;
    return 0;
}

int wolfIP_macsec_detach(struct wolfIP *s, unsigned int if_idx)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);

    if (!ll || !ll->macsec)
        return -WOLFIP_EINVAL;
    memset(ll->macsec, 0, sizeof(*ll->macsec));
    ll->macsec = NULL;
    wolfIP_force_zero(s->macsec_tx_buf, sizeof(s->macsec_tx_buf));
    return 0;
}

int wolfIP_macsec_get_stats(struct wolfIP *s, unsigned int if_idx,
                            struct wolfIP_macsec_stats *stats)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);

    if (!ll || !ll->macsec || !stats)
        return -WOLFIP_EINVAL;
    memcpy(stats, &ll->macsec->stats, sizeof(*stats));
    return 0;
}
#endif /* WOLFIP_ENABLE_MACSEC */

int wolfIP_mtu_set(struct wolfIP *s, unsigned int if_idx, uint32_t mtu)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);

    if (!ll)
        return -WOLFIP_EINVAL;
    if (mtu == 0)
        ll->mtu = LINK_MTU;
    else if (mtu < LINK_MTU_MIN)
        ll->mtu = LINK_MTU_MIN;
    else if (mtu > LINK_MTU)
        ll->mtu = LINK_MTU;
    else
        ll->mtu = mtu;
    return 0;
}

int wolfIP_mtu_get(struct wolfIP *s, unsigned int if_idx, uint32_t *mtu)
{
    struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);

    if (!ll || !mtu)
        return -WOLFIP_EINVAL;
    *mtu = wolfIP_ll_frame_mtu(ll);
    return 0;
}

#ifndef WOLFIP_NOSTATIC
static struct wolfIP wolfIP_static;
void wolfIP_init_static(struct wolfIP **s)
{
    if (!s)
        return;
    wolfIP_init(&wolfIP_static);
    if (wolfIP_static.dns_server == 0) {
#ifdef WOLFIP_STATIC_DNS_IP
        wolfIP_static.dns_server = atoip4(WOLFIP_STATIC_DNS_IP);
        wolfIP_static.dns_server_pinned = 1;
#endif
    }
    *s = &wolfIP_static;
}
#endif

int wolfIP_register_eapol_handler(struct wolfIP *s,
                                  int (*handler)(void *ctx,
                                                 unsigned int if_idx,
                                                 const uint8_t *frame,
                                                 uint32_t len),
                                  void *ctx)
{
    if (s == NULL) {
        return -1;
    }
    s->eapol_handler     = handler;
    s->eapol_handler_ctx = ctx;
    return 0;
}

/* Generic link-layer protocol hook. Declared in wolfip.h as the contract a
 * third-party ring implementation needs; the demux table behind it does not
 * exist yet. Defined rather than left dangling so a consumer links and gets a
 * run-time answer instead of an undefined symbol, and reports "not
 * implemented" rather than a plausible failure such as a full table, which
 * would invite a retry. */
int wolfIP_register_l2_handler(struct wolfIP *s, uint16_t ethertype,
                               int (*handler)(void *ctx, unsigned int if_idx,
                                              const uint8_t *frame,
                                              uint32_t len),
                               void *ctx,
                               const uint8_t *accept_macs, unsigned int count)
{
    (void)s;
    (void)ethertype;
    (void)handler;
    (void)ctx;
    (void)accept_macs;
    (void)count;
    return -WOLFIP_ENOSYS;
}

size_t wolfIP_instance_size(void)
{
    return sizeof(struct wolfIP);
}

#if defined(DEBUG) || defined(DEBUG_ETH) || defined(DEBUG_IP) || defined(DEBUG_UDP)
#include "src/wolfip_debug.c"
#endif /* DEBUG || DEBUG_ETH || DEBUG_IP || DEBUG_UDP */

static inline void ip_recv(struct wolfIP *s, unsigned int if_idx,
                           struct wolfIP_ip_packet *ip, uint32_t len)
{
    uint8_t version;
    uint32_t ip_hlen;
    uint16_t bad_opt_off = 0; /* malformed option offset, 0 = none */
#if WOLFIP_ENABLE_FORWARDING
    unsigned int i;
#endif
    /* validate minimum packet length
     * (ethernet header + ip header, with no options) */
    if (len < sizeof(struct wolfIP_ip_packet))
        return;
    version = ip->ver_ihl >> 4;
    ip_hlen = (uint32_t)(ip->ver_ihl & 0x0fU) << 2;
    if (version != 4 || ip_hlen < IP_HEADER_LEN)
        return;
    if (len < (uint32_t)(ETH_HEADER_LEN + ip_hlen))
        return;
    if (ee16(ip->len) < ip_hlen)
        return;
    /* The declared total length cannot exceed the bytes actually received,
     * or the datagram would be relayed or delivered with a header claiming
     * more payload than exists on the wire. */
    if (ee16(ip->len) > len - ETH_HEADER_LEN)
        return;
    /* validate IP header checksum per RFC 1122 */
    if (iphdr_verify_checksum(ip) != 0)
        return;
    /* RFC 1122 §3.2.1.3: discard packets with non-unicast source addresses. */
    {
        ip4 src = ee32(ip->src);
        if (wolfIP_ip_is_broadcast(s, src) || wolfIP_ip_is_multicast(src))
            return;
        if (src == IPADDR_ANY && !DHCP_IS_RUNNING(s))
            return;
    }
    /* RFC 5735 §4 / RFC 6890: 127/8 is host loopback and must not appear
     * on the wire. Drop frames arriving on a non-loopback interface whose
     * source or destination is in 127/8; the symmetric source check is
     * what stops an off-link attacker from forging ip.src=127.0.0.1 to
     * impersonate locally-originated traffic to higher-layer code. */
    if (!wolfIP_is_loopback_if(if_idx)) {
        ip4 dest = ee32(ip->dst);
        ip4 src = ee32(ip->src);
        if ((dest & WOLFIP_LOOPBACK_MASK) ==
                (WOLFIP_LOOPBACK_IP & WOLFIP_LOOPBACK_MASK)) {
            return;
        }
        if ((src & WOLFIP_LOOPBACK_MASK) ==
                (WOLFIP_LOOPBACK_IP & WOLFIP_LOOPBACK_MASK)) {
            return;
        }
    }
    if (wolfIP_filter_notify_ip(WOLFIP_FILT_RECEIVING, s, if_idx, ip, len) != 0)
        return;
#if WOLFIP_RAWSOCKETS
    /* Raw sockets are a passive ingress tap and intentionally observe traffic
     * before the option/forwarding policy below: this is what makes them
     * useful for monitoring/IDS (e.g. seeing source-routed attack packets the
     * stack itself refuses to act on). raw_try_recv only copies the frame to
     * the socket queue; it never parses IP options or honours a source route,
     * so tapping ahead of the LSRR/SSRR drop cannot make the stack act on one. */
    raw_try_recv(s, if_idx, ip, len);
#endif
    /* IP fragments are dropped at arrival, before the forwarding decision
     * and before local dispatch. This is a deliberate exception to RFC 1812
     * 5.2.6, which requires a router to forward a datagram without
     * reassembly: reassembly is not implemented here, and relaying a
     * fragment set would let it bypass the L4 filters. The raw tap and the
     * IP filter above have already observed the datagram, which is the
     * granularity they need. */
    if ((ee16(ip->flags_fo) & 0x3FFFU) != 0U)
        return;
    /* Drop source-routed (LSRR/SSRR) packets before either forwarding or
     * local-delivery dispatch. RFC 7126 (IP Security Considerations) 4.3.5
     * (LSRR) and 4.4.5 (SSRR) recommend an option-specific configuration
     * knob whose DEFAULT setting SHOULD be "drop"; RFC 6274 notes the
     * security implications (firewall bypass, stealthy connections, network
     * topology disclosure, bandwidth-exhaustion attacks) outweigh any
     * legitimate use. wolfIP implements that secure default unconditionally:
     * source-routed packets are always dropped. This is deliberate
     * hardening for a minimal embedded stack, not a parsing limitation. */
    if (ip_hlen > IP_HEADER_LEN) {
        uint8_t *opt = ((uint8_t *)ip) + ETH_HEADER_LEN + IP_HEADER_LEN;
        uint8_t *opt_end = opt + (ip_hlen - IP_HEADER_LEN);
        while (opt < opt_end) {
            uint8_t type = *opt;
            if (type == 0)   /* End of Options */
                break;
            if (type == 1) { /* NOP */
                opt++;
                continue;
            }
            /* Validate the option length before acting on the type, so a
             * malformed option (of any type, including a malformed source
             * route) is reported with a Parameter Problem rather than
             * silently dropped. */
            if ((opt + 1 >= opt_end || opt[1] < 2) ||
                    opt[1] > (uint8_t)(opt_end - opt)) {
                /* Malformed option: record the offending type byte (offset
                 * from the IP header start) so the transit path can answer
                 * with a Parameter Problem; the packet is dropped either
                 * way. */
                bad_opt_off = (uint16_t)(opt - (uint8_t *)ip - ETH_HEADER_LEN);
                break;
            }
            if (type == 0x83 || type == 0x89) /* LSRR or SSRR, well-formed */
                return;
            opt += opt[1];
        }
    }
    #if WOLFIP_ENABLE_FORWARDING
    if (version == 4 && ip_hlen >= IP_HEADER_LEN) {
        ip4 dest = ee32(ip->dst);
        int is_local = 0;
        int l2_group = 0;
#ifdef ETHERNET
        /* RFC 1812 sec.5.3.4: a datagram received as a link-layer broadcast
         * or multicast must never be forwarded. The group bit (LSB of the
         * first MAC octet) covers ff:ff:ff:ff:ff:ff and every multicast MAC.
         * Only the forwarding attempt is skipped; local delivery below still
         * applies, which is what keeps an L2-broadcast DHCP offer carrying a
         * not-yet-ours unicast ip.dst reaching the DHCP socket. */
        if (!wolfIP_ll_is_non_ethernet(s, if_idx) && (ip->eth.dst[0] & 0x01))
            l2_group = 1;
#endif
        if (dest == IPADDR_ANY) {
            /* Limited broadcast: local-only, never forwarded. */
            is_local = 1;
        } else if (wolfIP_ip_is_broadcast(s, dest)) {
            /* Directed broadcast: local-only. The stack holds an address on
             * the network, so local (wildcard) sockets receive it; relaying
             * directed broadcasts is a smurf/amplification vector (RFC 2644)
             * and is intentionally not forwarded. */
            is_local = 1;
        } else {
            /* Every address of ours, not just the interface primaries: an
             * IPv4 alias added through wolfIP_ifaddr_add4() is as local as
             * the primary, and scanning only ipconf[] sent traffic
             * addressed to an alias into the forwarding path instead of
             * delivering it. */
            is_local = wolfIP_ifaddr_is_local4(s, dest, NULL);
        }
        if (!is_local) {
            ip4 src = ee32(ip->src);
            int rpf_drop = 0;

            /* Zero-network-prefix source: RFC 1812 §4.3.2.7 forbids an ICMP
             * error for a packet whose source has a zero network prefix, and
             * such a source is invalid for transit. The general filter above
             * lets src=0.0.0.0 through while the DHCP client is unbound (for
             * local DHCP/BOOTP traffic), but a non-local (transit) packet with
             * a zero source must be dropped here, not forwarded or used as an
             * ICMP-error destination. */
            if ((src & 0xFF000000U) == 0) {
                rpf_drop = 1;
            }
            /* Martian source: 127.0.0.0/8 must not arrive on a non-loopback
             * interface (and must never be forwarded). */
            if ((src & WOLFIP_LOOPBACK_MASK) ==
                    (WOLFIP_LOOPBACK_IP & WOLFIP_LOOPBACK_MASK) &&
                    !wolfIP_is_loopback_if(if_idx)) {
                rpf_drop = 1;
            }
            /* Martian source: 169.254.0.0/16 link-local is not routable. */
            if (!rpf_drop && (src & 0xFFFF0000U) == 0xA9FE0000U) {
                rpf_drop = 1;
            }
            /* Spoofed self: a source equal to one of our own configured
             * interface addresses can only be forged - the router originates
             * such packets locally, it never receives them from the wire. The
             * strict-RPF loop below skips the ingress interface (i == if_idx),
             * so its own address would otherwise pass; check every address of
             * ours here explicitly, aliases included. */
            if (!rpf_drop && wolfIP_ifaddr_is_local4(s, src, NULL)) {
                rpf_drop = 1;
            }
            /* Strict RPF: a source that belongs to some other configured
             * interface's local subnet must not arrive on this one. */
            if (!rpf_drop) {
                for (i = 0; i < s->if_count; i++) {
                    struct ipconf *conf = &s->ipconf[i];
                    if (i == if_idx)
                        continue;
                    if (!conf || conf->ip == IPADDR_ANY)
                        continue;
                    if (ip_is_local_conf(conf, src)) {
                        rpf_drop = 1;
                        break;
                    }
                }
            }
            if (rpf_drop)
                return;

            if (!l2_group) {
            int out_if = wolfIP_forward_interface(s, if_idx, dest);
            ip4 next_hop = dest;
            /* Forward the datagram at its declared length so trailing
             * link-layer padding is not relayed as IP payload. */
            uint32_t fwd_len = ETH_HEADER_LEN + ee16(ip->len);
            if (out_if < 0) {
                /* No connected egress: resolve the destination in the
                 * static route table (longest prefix, then order, then
                 * interface) and forward to the route's gateway. */
                unsigned int ri;
                uint8_t best_plen = 0;
                uint32_t best_order = UINT32_MAX;
                for (ri = 0; ri < WOLFIP_MAX_ROUTES; ri++) {
                    const struct wolfIP_route_entry *route = &s->routes[ri];
                    if (!route->used)
                        continue;
                    if (!wolfIP_route_match_prefix(dest, route->prefix,
                            route->prefix_len))
                        continue;
                    if (out_if < 0 || route->prefix_len > best_plen ||
                            (route->prefix_len == best_plen &&
                             (route->order < best_order ||
                              (route->order == best_order &&
                               route->if_idx < (unsigned int)out_if)))) {
                        out_if = (int)route->if_idx;
                        best_plen = route->prefix_len;
                        best_order = route->order;
                        next_hop = route->gateway != IPADDR_ANY ?
                                   route->gateway : dest;
                    }
                }
                if (out_if >= 0 && (unsigned int)out_if == if_idx)
                    out_if = -1;
            }
            if (out_if >= 0) {
                uint8_t mac[6];
                int broadcast = 0;

                if (bad_opt_off != 0) {
                    /* RFC 1122 3.2.2.4: a transit datagram with a malformed
                     * IP option gets a Parameter Problem pointing at the
                     * offending option byte, not a silent drop. Multicast
                     * destinations are exempt (RFC 1812 4.3.2.4). */
                    if (!wolfIP_ip_is_multicast(dest))
                        wolfIP_send_param_problem(s, if_idx, ip,
                                (uint8_t)bad_opt_off);
                    return;
                }
                if (ip->ttl <= 1) {
                    /* RFC 1812 4.3.2.7: no ICMP error for a multicast
                     * destination. */
                    if (!wolfIP_ip_is_multicast(dest))
                        wolfIP_send_ttl_exceeded(s, if_idx, ip);
                    return;
                }
                /* A datagram larger than the egress IP MTU cannot be relayed.
                 * With DF set, RFC 1812 4.3.2.4 requires a Fragmentation
                 * Needed reply carrying the egress next-hop MTU instead of a
                 * silent drop; a DF-clear datagram that does not fit is
                 * still dropped on transmit. */
                if (ee16(ip->len) >
                        (wolfIP_frame_mtu(s, (unsigned int)out_if) - ETH_HEADER_LEN) &&
                        (ee16(ip->flags_fo) & 0x4000U) != 0U) {
                    if (!wolfIP_ip_is_multicast(dest))
                        wolfIP_send_frag_needed(s, if_idx,
                                (unsigned int)out_if, ip);
                    return;
                }
                if (!wolfIP_forward_prepare(s, out_if, next_hop, mac,
                        &broadcast)) {
                    arp_queue_packet(s, out_if, next_hop, ip, fwd_len);
                    return;
                }
                ip->ttl--;
                ip->csum = 0;
                iphdr_set_checksum(ip);
                wolfIP_forward_packet(s, out_if, ip, fwd_len, broadcast ? NULL : mac,
                        broadcast);
                return;
            }
            /* No connected or static route to a non-local destination:
             * discard. A router must not pass unroutable traffic on to its
             * own protocol handlers (RFC 1122 sec.4.2.2.9). The ICMP
             * Network Unreachable reply is a separate concern (F-1332,
             * wont_fix) and is intentionally not sent here. */
            return;
            }
            else {
                /* l2_group (RFC 1812 sec.5.3.4): a link-layer group frame
                 * must never be forwarded, but local delivery is legitimate
                 * only for traffic this stack itself consumes:
                 *  - IGMP queries/reports (router-facing, 224.0.0.x),
                 *  - IP multicast for locally joined groups,
                 *  - DHCP server -> client (UDP 67 -> 68): OFFER/ACK arrive
                 *    L2-broadcast carrying an ip.dst the client does not
                 *    own yet (RFC 2131).
                 * Anything else is not addressed to this node: discard
                 * instead of falling through to local dispatch. */
                int locally_deliverable = 0;
#ifdef IP_MULTICAST
                if (ip->proto == WI_IPPROTO_IGMP ||
                        wolfIP_ip_is_multicast(dest))
                    locally_deliverable = 1;
#endif
                if (!locally_deliverable && ip->proto == WI_IPPROTO_UDP &&
                        len >=
                        (uint32_t)(ETH_HEADER_LEN + ip_hlen + UDP_HEADER_LEN)) {
                    const uint8_t *uh =
                        (const uint8_t *)ip + ETH_HEADER_LEN + ip_hlen;
                    uint16_t sport, dport;
                    memcpy(&sport, uh + 0, sizeof(sport));
                    memcpy(&dport, uh + 2, sizeof(dport));
                    if (ee16(sport) == DHCP_SERVER_PORT &&
                            ee16(dport) == DHCP_CLIENT_PORT)
                        locally_deliverable = 1;
                }
                if (!locally_deliverable)
                    return;
            }
        }
    }
#endif /* WOLFIP_ENABLE_FORWARDING */
    if (bad_opt_off != 0)
        return; /* malformed IP options: never deliver locally */
    #ifdef DEBUG_IP
    wolfIP_print_ip(ip);
    #endif /* DEBUG_IP*/

    {
        struct wolfIP_ip_packet *dispatch_ip = ip;
        uint32_t dispatch_len = len;
        uint8_t frame[LINK_MTU];

        if (ip_hlen > IP_HEADER_LEN) {
            uint32_t opt_len = ip_hlen - IP_HEADER_LEN;
            uint16_t total_ip_len = ee16(ip->len);

            if (len > LINK_MTU)
                return;
            memcpy(frame, ip, len);
            dispatch_ip = (struct wolfIP_ip_packet *)frame;
            memmove(((uint8_t *)dispatch_ip) + ETH_HEADER_LEN + IP_HEADER_LEN,
                    ((uint8_t *)dispatch_ip) + ETH_HEADER_LEN + ip_hlen,
                    len - (ETH_HEADER_LEN + ip_hlen));
            dispatch_len -= opt_len;
            dispatch_ip->ver_ihl = (uint8_t)((dispatch_ip->ver_ihl & 0xf0U) | 0x05U);
            dispatch_ip->len = ee16(total_ip_len - (uint16_t)opt_len);
            dispatch_ip->csum = 0;
            iphdr_set_checksum(dispatch_ip);
        }

    #ifdef WOLFIP_ESP
        /* note: esp transport mode only handled here.
         * ip forwarding would require esp tunnel mode.
         * Run after the option strip above: esp_transport_unwrap reads the
         * ESP header at a fixed 20-byte-IP-header offset, so it must be given
         * a packet whose options have already been removed (IHL == 5).
         * Otherwise an IHL>5 ESP packet has its SPI read from the option
         * bytes, the SA lookup fails, and it is silently dropped. */
        if (dispatch_ip->proto == 0x32) {
            int err;
            if (wolfIP_ll_is_non_ethernet(s, if_idx)) {
                return;
            }
            /* proto is ESP 0x32 (50), try to unwrap. */
            err = esp_transport_unwrap(dispatch_ip, &dispatch_len);
            if (err) {
                LOG("info: failed to unwrap esp packet, dropping.\n");
                return;
            }
        }
    #endif /* WOLFIP_ESP */

        if (dispatch_ip->proto == 0x06) {
            struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)dispatch_ip;
            tcp_input(s, if_idx, tcp, dispatch_len);
        }
        else if (dispatch_ip->proto == 0x11) {
            struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)dispatch_ip;
            if (dispatch_len < sizeof(struct wolfIP_udp_datagram))
                return;
            if (ee16(udp->len) < UDP_HEADER_LEN)
                return;
            if (ee16(udp->len) > dispatch_len - ETH_HEADER_LEN - IP_HEADER_LEN)
                return;
        #ifdef DEBUG_UDP
            wolfIP_print_udp(udp);
        #endif /* DEBUG_UDP */
            udp_try_recv(s, if_idx, udp, dispatch_len);
        }
        else if (dispatch_ip->proto == 0x01) {
            icmp_input(s, if_idx, dispatch_ip, dispatch_len);
        }
#ifdef IP_MULTICAST
        else if (dispatch_ip->proto == WI_IPPROTO_IGMP) {
            igmp_input(s, if_idx, dispatch_ip, dispatch_len);
        }
#endif
    #ifdef DEBUG_IP
        else {
            LOG("info: dropping ip packet: 0x%02x\n", dispatch_ip->proto);
        }
    #endif
    }
}

#if WOLFIP_ENABLE_MACSEC
static struct macsec_rx_sc *macsec_port_rx_sc(struct wolfIP_macsec_port *mp,
                                              const struct macsec_sectag *tag,
                                              const uint8_t *src_mac)
{
    unsigned int i;

    for (i = 0; i < mp->rx_count; i++) {
        if (!mp->rx[i].in_use)
            continue;
        if (tag->sci_present) {
            if (memcmp(mp->rx[i].sci, tag->sci, MACSEC_SCI_LEN) == 0)
                return &mp->rx[i];
        }
        else if (mp->rx_count == 1
                 || memcmp(mp->rx[i].sci, src_mac, MACSEC_MAC_LEN) == 0) {
            return &mp->rx[i];
        }
    }
    return NULL;
}

/* Returns 0 and points *buf at the frame to deliver, or -1 to drop it. */
static int macsec_port_recv(struct wolfIP_macsec_port *mp, void **buf,
                            uint32_t *len)
{
    struct wolfIP_eth_frame *eth = (struct wolfIP_eth_frame *)*buf;
    uint8_t *frame = (uint8_t *)*buf;
    struct macsec_sectag tag;
    struct macsec_rx_sc *sc;
    size_t out_len = 0;
    size_t hdr_len;
    int ret;

    if (eth->type == ee16(ETH_TYPE_EAPOL)) {
        mp->stats.in_pkts_untagged++;
        return 0;
    }
    if (eth->type != ee16(MACSEC_ETHERTYPE)) {
        if (mp->flags & WOLFIP_MACSEC_ACCEPT_UNPROTECTED) {
            mp->stats.in_pkts_untagged++;
            return 0;
        }
        mp->stats.in_pkts_no_tag++;
        return -1;
    }
    if (macsec_sectag_parse(frame + MACSEC_ETH_ADDR_PAIR_LEN,
                            *len - MACSEC_ETH_ADDR_PAIR_LEN, &tag) != 0) {
        mp->stats.in_pkts_bad_tag++;
        return -1;
    }
    sc = macsec_port_rx_sc(mp, &tag, eth->src);
    if (sc == NULL) {
        mp->stats.in_pkts_no_sa++;
        return -1;
    }
    /* In place: plaintext replaces the Secure Data, the MAC pair the SecTAG. */
    hdr_len = MACSEC_ETH_ADDR_PAIR_LEN + tag.len;
    ret = macsec_rx(sc, frame, *len, frame + hdr_len, *len - hdr_len,
                    &out_len);
    if (ret == MACSEC_RX_OK
        && out_len < ETH_HEADER_LEN - MACSEC_ETH_ADDR_PAIR_LEN) {
        wolfIP_force_zero(frame + hdr_len, out_len);
        ret = MACSEC_RX_BAD_ARG;
    }
    switch (ret) {
    case MACSEC_RX_OK:
        mp->stats.in_pkts_ok++;
        memmove(frame + tag.len, frame, MACSEC_ETH_ADDR_PAIR_LEN);
        *buf = frame + tag.len;
        *len = (uint32_t)(MACSEC_ETH_ADDR_PAIR_LEN + out_len);
        return 0;
    case MACSEC_RX_NO_SA:
        mp->stats.in_pkts_no_sa++;
        break;
    case MACSEC_RX_AUTH_FAIL:
        mp->stats.in_pkts_not_valid++;
        break;
    case MACSEC_RX_REPLAY:
        mp->stats.in_pkts_late++;
        break;
    default:
        mp->stats.in_pkts_bad_tag++;
        break;
    }
    return -1;
}
#endif

static void wolfIP_recv_on(struct wolfIP *s, unsigned int if_idx, void *buf, uint32_t len)
{
#ifdef ETHERNET
    struct wolfIP_ll_dev *ll;
    struct wolfIP_eth_frame *eth;
#if WOLFIP_PACKET_SOCKETS
    int pkt_match_wildcard = 1;
#endif
#else
    struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)buf;
#endif
    if (!s)
        return;

#ifdef ETHERNET
    ll = wolfIP_ll_at(s, if_idx);
    if (!ll)
        return;
    if (ll->non_ethernet) {
        /* No link header and so no ethertype: the version nibble of the
         * packet itself is the only demux there is. The stack still keeps
         * ETH_HEADER_LEN of headroom on such an interface - poll_devices()
         * zeroes it and hands the driver the offset buffer - so the packet
         * starts where the Ethernet payload would, and both receive paths
         * below can be reached unchanged. */
        if (len <= (uint32_t)ETH_HEADER_LEN)
            return;
        switch (((const uint8_t *)buf)[ETH_HEADER_LEN] >> 4) {
        case 4:
            ip_recv(s, if_idx, (struct wolfIP_ip_packet *)buf, len);
            break;
#if WOLFIP_IPV6
        case 6:
            (void)ip6_recv(s, if_idx, (struct wolfIP_ip6_packet *)buf, len);
            break;
#endif
        default:
            break; /* not IP: nothing on this link can carry it */
        }
        return;
    }
    if (len < (uint32_t)ETH_HEADER_LEN)
        return;
    eth = (struct wolfIP_eth_frame *)buf;
    #ifdef DEBUG_ETH
    wolfIP_print_eth(eth, len);
    #endif /* DEBUG_ETH */
    if (wolfIP_filter_notify_eth(WOLFIP_FILT_RECEIVING, s, if_idx, eth, len) != 0)
        return;
#if WOLFIP_ENABLE_MACSEC
    if (ll->macsec) {
        void *in = buf;
        if (macsec_port_recv(ll->macsec, &buf, &len) != 0)
            return;
        eth = (struct wolfIP_eth_frame *)buf;
        if (buf != in && wolfIP_filter_notify_eth(WOLFIP_FILT_RECEIVING, s,
                    if_idx, eth, len) != 0)
            return;
    }
#endif
#if WOLFIP_VLAN
    if (eth->type == ee16(ETH_TYPE_VLAN_8021Q)) {
        uint16_t tci_be, tci, vid;
        unsigned int sub_idx;
        int found = 0;
        /* Require enough bytes for Ethernet header + 4-byte VLAN tag. */
        if (len < (uint32_t)(ETH_HEADER_LEN + WOLFIP_VLAN_TAG_LEN))
            return;
        memcpy(&tci_be, (uint8_t *)buf + ETH_HEADER_LEN, 2);
        tci = ee16(tci_be);
        vid = tci & 0x0FFF;
        /* Walk sub-interfaces to find a match on this physical link + VID. */
        for (sub_idx = 0; sub_idx < s->if_count; sub_idx++) {
            struct wolfIP_ll_dev *cand = &s->ll_dev[sub_idx];
            if (cand->vlan_active && cand->vlan_parent == ll
                && cand->vlan_vid == vid) {
                found = 1;
                break;
            }
        }
        if (!found)
            return; /* No matching VLAN sub-interface; drop. */
#if WOLFIP_PACKET_SOCKETS
        /* Tap the physical (parent) interface with the original, still-tagged
         * frame so AF_PACKET listeners bound to the parent - and wildcard
         * sniffers/IDS - observe VLAN traffic in wire form. The post-demux
         * delivery below then targets only sockets bound explicitly to the
         * sub-interface, so wildcard sockets are not given the frame twice. */
        packet_try_recv(s, if_idx, eth, len, 1);
        pkt_match_wildcard = 0;
#endif
        /* Strip the 4-byte tag in place: slide MAC headers forward. */
        memmove((uint8_t *)buf + WOLFIP_VLAN_TAG_LEN, buf, 12);
        buf = (uint8_t *)buf + WOLFIP_VLAN_TAG_LEN;
        len -= WOLFIP_VLAN_TAG_LEN;
        /* Rebind dispatch context to the matched sub-interface. */
        eth = (struct wolfIP_eth_frame *)buf;
        if_idx = sub_idx;
        ll = wolfIP_ll_at(s, if_idx);
        /* Re-notify the eth-layer filter with the demuxed view. */
        if (wolfIP_filter_notify_eth(WOLFIP_FILT_RECEIVING, s,
                    if_idx, eth, len) != 0)
            return;
    }
#endif /* WOLFIP_VLAN */
#if WOLFIP_PACKET_SOCKETS
    packet_try_recv(s, if_idx, eth, len, pkt_match_wildcard);
#endif
    /* EAPOL (0x888E) demux: hand the 802.1X payload to the registered
     * supplicant handler. Only triggered on Wi-Fi interfaces (those
     * whose ll->wifi_ops is populated by the port). The IP/ARP path is
     * skipped entirely for these frames - they never carry IP. */
    if (eth->type == ee16(ETH_TYPE_EAPOL)) {
        if (s->eapol_handler != NULL && ll->wifi_ops != NULL
            && len > (uint32_t)ETH_HEADER_LEN) {
            (void)s->eapol_handler(s->eapol_handler_ctx, if_idx,
                                   (const uint8_t *)eth + ETH_HEADER_LEN,
                                   len - (uint32_t)ETH_HEADER_LEN);
        }
        return;
    }
    if (eth->type == ee16(ETH_TYPE_IP)) {
        struct wolfIP_ip_packet *ip = (struct wolfIP_ip_packet *)eth;
        if ((memcmp(eth->dst, ll->mac, 6) != 0) &&
                (memcmp(eth->dst, "\xff\xff\xff\xff\xff\xff", 6) != 0)) {
#ifdef IP_MULTICAST
            ip4 dst_ip;
            /* Guard the read of ip->dst (bytes 30-33) against short frames
             * from drivers that don't pad to 60 bytes. */
            if (len < (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN))
                return;
            dst_ip = ee32(ip->dst);
            if (!eth_is_ipv4_multicast_mac(eth->dst) ||
                    !wolfIP_ip_is_multicast(dst_ip) ||
                    (!mcast_is_joined(s, if_idx, dst_ip) &&
                     dst_ip != IGMPV3_REPORT_DST && dst_ip != IGMP_ALL_HOSTS)) {
                return; /* Not for us */
            }
#else
            return; /* Not for us */
#endif
        }
        ip_recv(s, if_idx, ip, len);
    } else if (eth->type == ee16(ETH_TYPE_ARP)) {
        arp_recv(s, if_idx, buf, len);
    }
#if WOLFIP_IPV6
    else if (eth->type == ee16(ETH_TYPE_IPV6)) {
        struct wolfIP_ip6_packet *ip6pkt = (struct wolfIP_ip6_packet *)eth;
        /* Unicast to us, or any IPv6 multicast group: Neighbor Discovery and
         * Router Advertisements all arrive on 33:33:.. addresses, so the
         * filter has to let them through. Per-group membership filtering
         * belongs with the multicast layer, not here. */
        if ((memcmp(eth->dst, ll->mac, 6) != 0) &&
                !eth_is_ipv6_multicast_mac(eth->dst)) {
            return; /* Not for us */
        }
        (void)ip6_recv(s, if_idx, ip6pkt, len);
    }
#endif
#else
    /* No ethernet, assume IP */
    ip = (struct wolfIP_ip_packet *)buf;
    ip_recv(s, if_idx, ip, len);
#endif
}

/* Try to receive a packet from the network interface.
 *
 * This function is called either after polling the device driver
 * in the loop, or in the device driver dsr callback.
 */
void wolfIP_recv(struct wolfIP *s, void *buf, uint32_t len)
{
    if (wolfIP_ll_is_non_ethernet(s, WOLFIP_PRIMARY_IF_IDX)) {
        uint8_t frame[LINK_MTU];
        uint32_t ip_mtu = wolfIP_ip_mtu(s, WOLFIP_PRIMARY_IF_IDX);
        if (len > ip_mtu)
            return;
#if ETH_HEADER_LEN > 0
        memset(frame, 0, ETH_HEADER_LEN);
#endif
        memcpy(frame + ETH_HEADER_LEN, buf, len);
        wolfIP_recv_on(s, WOLFIP_PRIMARY_IF_IDX, frame, len + ETH_HEADER_LEN);
        wolfIP_wake(s);
        return;
    }
    wolfIP_recv_on(s, WOLFIP_PRIMARY_IF_IDX, buf, len);
    /* A frame handed in outside wolfIP_poll() leaves its events for the next. */
    wolfIP_wake(s);
}

void wolfIP_recv_ex(struct wolfIP *s, unsigned int if_idx, void *buf, uint32_t len)
{
    if (wolfIP_ll_is_non_ethernet(s, if_idx)) {
        uint8_t frame[LINK_MTU];
        uint32_t ip_mtu = wolfIP_ip_mtu(s, if_idx);
        if (len > ip_mtu)
            return;
#if ETH_HEADER_LEN > 0
        memset(frame, 0, ETH_HEADER_LEN);
#endif
        memcpy(frame + ETH_HEADER_LEN, buf, len);
        wolfIP_recv_on(s, if_idx, frame, len + ETH_HEADER_LEN);
        wolfIP_wake(s);
        return;
    }
    wolfIP_recv_on(s, if_idx, buf, len);
    wolfIP_wake(s);
}

/* DNS Client */
#define DNS_PORT 53
#define DNS_QUERY 0x00
#define DNS_RESPONSE 0x80
#define DNS_A 0x01 /* A record only */
#define DNS_PTR 0x0C
#define DNS_CLASS_IN 0x01
#define DNS_RD 0x0100 /* Recursion desired */
#define DNS_TC 0x0200 /* Truncated response */
#define DNS_RCODE_MASK 0x000F
/* QR bit (bit 15 of the 16-bit flags field): per RFC 1035 s4.1.1 this alone
 * distinguishes a response from a query. RD is only the Recursion-Desired
 * flag echoed from the query, so it must not gate response detection. */
#define DNS_FLAGS_RESPONSE ((uint16_t)DNS_RESPONSE << 8)
#define DNS_FLAGS_RESPONSE_RD (DNS_RD | DNS_FLAGS_RESPONSE)
#define DNS_ID_NONE 0
#define DNS_QUESTION_COUNT 1
#define DNS_MIN_ID 1
#define DNS_QUERY_TYPE_NONE 0
#define DNS_QUERY_TYPE_A 1
#define DNS_QUERY_TYPE_PTR 2
#define DNS_NAME_TERMINATOR 0x00
#define DNS_LABEL_SEPARATOR '.'
#define DNS_COMPRESSION_PTR_MASK 0xC0
#define DNS_COMPRESSION_PTR_VALUE 0xC0
#define DNS_COMPRESSION_OFFSET_MASK 0x3F
#define DNS_IPV4_RDATA_LEN 4
#define DNS_PTR_OCTET_COUNT 4
#define DNS_PTR_NAME_BUF_LEN 128
#define MAX_DNS_NAME_LEN 255
#define MAX_DNS_LABEL_LEN 63
#define DNS_QUERY_TIMEOUT 2000U
#define DNS_QUERY_TIMEOUT_INITIAL 2000U
#define DNS_QUERY_TIMEOUT_INITIAL_JITTER 391U
#ifndef DNS_QUERY_RETRIES
#define DNS_QUERY_RETRIES 3
#endif

struct PACKED dns_header {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};

struct PACKED dns_question {
    uint16_t qtype;
    uint16_t qclass;
};
#define MAX_DNS_RESPONSE 512

struct PACKED dns_rr {
    uint16_t type;
    uint16_t class;
    uint32_t ttl;
    uint16_t rdlength;
};

static size_t dns_write_u8(char *dst, uint8_t val)
{
    char tmp[3];
    size_t n = 0;
    if (val >= 100) {
        tmp[n++] = '0' + (val / 100);
        val %= 100;
    }
    if (val >= 10 || n != 0) {
        tmp[n++] = '0' + (val / 10);
        val %= 10;
    }
    tmp[n++] = '0' + val;
    memcpy(dst, tmp, n);
    return n;
}

static int dns_format_ptr_name(char *dst, size_t len, uint32_t ip)
{
    uint8_t octets[DNS_PTR_OCTET_COUNT] = {
        (uint8_t)(ip & 0xFF),
        (uint8_t)((ip >> 8) & 0xFF),
        (uint8_t)((ip >> 16) & 0xFF),
        (uint8_t)((ip >> 24) & 0xFF)
    };
    size_t pos = 0;
    size_t i;
    static const char suffix[] = "in-addr.arpa";
    for (i = 0; i < DNS_PTR_OCTET_COUNT; i++) {
        uint8_t val = octets[i];
        size_t written;
        if (pos + 3 >= len)
            return -1;
        written = dns_write_u8(dst + pos, val);
        pos += written;
        if (pos + 1 >= len)
            return -1;
        dst[pos++] = DNS_LABEL_SEPARATOR;
    }
    {
        size_t suffix_len = sizeof(suffix);
        if (pos + suffix_len >= len)
            return -1;
        memcpy(dst + pos, suffix, suffix_len);
        pos += suffix_len - 1;
        dst[pos] = DNS_NAME_TERMINATOR;
    }
    return 0;
}

static int dns_skip_name(const uint8_t *buf, int len, int offset)
{
    int pos = offset;
    int loop = 0;
    while (pos < len && loop++ < len) {
        uint8_t c = buf[pos++];
        if (c == DNS_NAME_TERMINATOR)
            break;
        if ((c & DNS_COMPRESSION_PTR_MASK) == DNS_COMPRESSION_PTR_VALUE) {
            if (pos >= len)
                return -1;
            pos++;
            break;
        }
        pos += c;
        if (pos > len)
            return -1;
    }
    /* Defensive: bound the number of label iterations to `len`. The in-loop
     * guards above already prevent runaway pos advance, but this catch-all
     * protects against any future refactor that lets the loop body advance
     * pos by zero (e.g. a malformed compression pointer that doesn't break
     * out). DoS via crafted name compression must NOT be possible. */
    if (loop >= len)
        return -1;
    return pos;
}

/* Simple helper function to convert characters
 * to lower case.
 * Needed for case insensitive. */
static uint8_t dns_tolower(uint8_t c)
{
    if ((c >= 'A') && (c <= 'Z'))
        return (uint8_t)(c - 'A' + 'a');
    return c;
}

/* Walks the response's question bytes against the copy of the outbound
 * query already sitting in s->dns_query_buf, and dns_callback calls it.
 * Returns 1 if they are equal, 0 otherwise.
 * */
static int dns_question_matches(struct wolfIP *s, const uint8_t *buf, int len,
                                int offset)
{
    const uint8_t *want = s->dns_query_buf + sizeof(struct dns_header);
    int want_len = (int)s->dns_query_len - (int)sizeof(struct dns_header);
    int name_len = want_len - (int)sizeof(struct dns_question);
    int i;

    if (name_len <= 0)
        return 0; /* No outstanding query to compare against. */
    if (offset < 0 || want_len > len - offset)
        return 0;
    for (i = 0; i < name_len; i++) {
        if (dns_tolower(buf[offset + i]) != dns_tolower(want[i]))
            return 0;
    }
    return memcmp(buf + offset + name_len, want + name_len,
            sizeof(struct dns_question)) == 0;
}

/* len bounds the whole message (compression-pointer targets and the
 * post-jump name portion are validated against it); rdata_end bounds the
 * initial inline portion of the name, which per RFC 1035 must be encoded
 * within the record's RDATA. Pass rdata_end == len when the name encoding
 * is not part of an RDATA (unit tests on bare buffers). */
static int dns_copy_name(const uint8_t *buf, int len, int offset, char *out,
                         size_t out_len, int rdata_end)
{
    int pos = offset;
    size_t o = 0;
    int loop = 0;
    int jumped = 0;
    while (loop++ < len) {
        int bound;
        uint8_t c;
        /* The inline portion stops at the RDATA edge; once a compression
         * pointer has jumped elsewhere in the message the name is bounded
         * by the message length. */
        if (jumped)
            bound = len;
        else
            bound = (rdata_end < len) ? rdata_end : len;
        if (pos >= bound)
            break;
        c = buf[pos];
        if (c == DNS_NAME_TERMINATOR) {
            if (!jumped)
                pos++;
            /* Defensive: when out_len == 0 the label-copy guards below
             * never run, so this catches the empty-name + zero-capacity
             * case. Required to prevent an out-of-bounds write to out[0]. */
            if (o >= out_len)
                return -1;
            out[o] = DNS_NAME_TERMINATOR;
            return 0;
        }
        if ((c & DNS_COMPRESSION_PTR_MASK) == DNS_COMPRESSION_PTR_VALUE) {
            int ptr_pos = pos;
            if (pos + 1 >= len)
                return -1;
            /* The pointer is part of the inline encoding: both bytes must
             * lie within the RDATA. */
            if (!jumped && pos + 2 > rdata_end)
                return -1;
            {
                uint16_t ptr = ((c & DNS_COMPRESSION_OFFSET_MASK) << 8) |
                        buf[pos + 1];
                if (ptr >= ptr_pos)
                    return -1;
                pos = ptr;
            }
            jumped = 1;
            continue;
        }
        pos++;
        if (pos + c > len)
            return -1;
        /* An inline label (length byte + label bytes) must fit in the
         * RDATA; do not let it continue into the following record. */
        if (!jumped && pos + c > rdata_end)
            return -1;
        if (o != 0) {
            if (o + 1 >= out_len)
                return -1;
            out[o++] = DNS_LABEL_SEPARATOR;
        }
        if (o + c >= out_len)
            return -1;
        memcpy(out + o, buf + pos, c);
        o += c;
        pos += c;
    }
    return -1;
}

static void dns_timeout_cb(void *arg);

static void dns_cancel_timer(struct wolfIP *s)
{
    if (!s)
        return;
    if (s->dns_timer != NO_TIMER) {
        timer_binheap_cancel(&s->timers, s->dns_timer);
        s->dns_timer = NO_TIMER;
    }
}

static int dns_schedule_timer(struct wolfIP *s)
{
    struct wolfIP_timer tmr = { };
    uint64_t interval = DNS_QUERY_TIMEOUT;

    if (!s)
        return -1;
    if (s->dns_retry_count == 0) {
        /* RFC 1035 recommends a 2s minimum retransmission interval. On embedded
         * targets, add a small 0..390 ms random offset to 2000 ms so many
         * devices do not synchronize their first retry after a shared loss. */
        interval = DNS_QUERY_TIMEOUT_INITIAL +
                (wolfIP_getrandom() % DNS_QUERY_TIMEOUT_INITIAL_JITTER);
    } else {
        /* dns_retry_count is capped at DNS_QUERY_RETRIES by its single
         * increment site, so the shift cannot overflow. */
        interval <<= s->dns_retry_count;
    }
    tmr.expires = s->last_tick + interval;
    tmr.arg = s;
    tmr.cb = dns_timeout_cb;
    s->dns_timer = timers_binheap_insert(&s->timers, tmr);
    if (s->dns_timer == NO_TIMER)
        return -1;
    return 0;
}

static int dns_resend_query(struct wolfIP *s)
{
    struct wolfIP_sockaddr_in dns_srv;

    if (!s || s->dns_udp_sd <= 0 || s->dns_query_len == 0)
        return -1;
    memset(&dns_srv, 0, sizeof(struct wolfIP_sockaddr_in));
    dns_srv.sin_family = AF_INET;
    dns_srv.sin_port = ee16(DNS_PORT);
    dns_srv.sin_addr.s_addr = ee32(s->dns_server);
    return wolfIP_sock_sendto(s, s->dns_udp_sd, s->dns_query_buf, s->dns_query_len, 0,
            (struct wolfIP_sockaddr *)&dns_srv, sizeof(struct wolfIP_sockaddr_in));
}

static void dns_abort_query(struct wolfIP *s)
{
    if (!s)
        return;
    dns_cancel_timer(s);
    /* RFC 5452 s9.2: the source port is part of the anti-spoofing entropy, so
     * it must not outlive the query it was drawn for. Releasing it here makes
     * the next wolfIP_sock_sendto() draw a fresh one, and leaves the socket
     * bound to no port in between, so a late forged reply aimed at the retired
     * port no longer matches in udp_try_recv(). */
    if (s->dns_udp_sd > 0 && SOCKET_UNMARK(s->dns_udp_sd) < MAX_UDPSOCKETS)
        s->udpsockets[SOCKET_UNMARK(s->dns_udp_sd)].src_port = 0;
    s->dns_id = 0;
    s->dns_retry_count = 0;
    s->dns_query_type = DNS_QUERY_TYPE_NONE;
    s->dns_query_len = 0;
    s->dns_lookup_cb = NULL;
    s->dns_ptr_cb = NULL;
}

static void dns_timeout_cb(void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;

    if (!s)
        return;
    s->dns_timer = NO_TIMER;
    if (s->dns_id == 0)
        return;
    if (s->dns_retry_count < DNS_QUERY_RETRIES) {
        if (dns_resend_query(s) < 0) {
            dns_abort_query(s);
            return;
        }
        s->dns_retry_count++;
        if (dns_schedule_timer(s) != 0) {
            dns_abort_query(s);
            return;
        }
    } else {
        dns_abort_query(s);
    }
}

static void dns_callback_one(int dns_sd, uint16_t ev, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    char buf[MAX_DNS_RESPONSE];
    struct dns_header *hdr = (struct dns_header *)buf;
    uint16_t flags;
    int dns_len;
    int pos;
    int qcount;
    int ancount;

    if (!s)
        return;
    if (ev & CB_EVENT_READABLE) {
        dns_len = wolfIP_sock_recvfrom(s, dns_sd, buf, MAX_DNS_RESPONSE, 0, NULL, 0);
        if (dns_len < 0) {
            wolfIP_sock_close(s, dns_sd);
            s->dns_udp_sd = -1;
            dns_abort_query(s);
            return;
        }
        if (dns_len < (int)sizeof(struct dns_header))
            return;
        if (ee16(hdr->id) != s->dns_id)
            return;
        flags = ee16(hdr->flags);
        /* Parse DNS response: key on the QR bit alone (RFC 1035 s4.1.1). A
         * conformant server that does not echo the RD bit must still have its
         * reply parsed; requiring RD as well silently drops such responses
         * and lets the outstanding query time out and retransmit. */
        if ((flags & DNS_FLAGS_RESPONSE) != 0) {
            /* RFC 1035 s4.1.1: RCODE != 0 is an error; abort query. */
            if ((flags & DNS_RCODE_MASK) != 0) {
                dns_abort_query(s);
                return;
            }
            pos = sizeof(struct dns_header);
            qcount = ee16(hdr->qdcount);
            ancount = ee16(hdr->ancount);
            /* A reply to our query echoes back exactly the one question we
             * asked (RFC 1035 s7.3). */
            if (qcount != DNS_QUESTION_COUNT)
                return;
            while (qcount-- > 0) {
                pos = dns_skip_name((const uint8_t *)buf, dns_len, pos);
                if (pos < 0 || pos + (int)sizeof(struct dns_question) > dns_len) {
                    dns_abort_query(s);
                    return;
                }
                pos += sizeof(struct dns_question);
            }
            /* Drop a response that answers a different question, but leave the
             * query outstanding. */
            if (!dns_question_matches(s, (const uint8_t *)buf, dns_len,
                    (int)sizeof(struct dns_header)))
                return;
            while (ancount-- > 0) {
                struct dns_rr *rr;
                uint16_t rdlen;
                pos = dns_skip_name((const uint8_t *)buf, dns_len, pos);
                if (pos < 0 || pos + (int)sizeof(struct dns_rr) > dns_len) {
                    dns_abort_query(s);
                    return;
                }
                rr = (struct dns_rr *)(buf + pos);
                pos += sizeof(struct dns_rr);
                rdlen = ee16(rr->rdlength);
                if (pos + rdlen > dns_len) {
                    dns_abort_query(s);
                    return;
                }
                if (s->dns_query_type == DNS_QUERY_TYPE_A &&
                        ee16(rr->type) == DNS_A &&
                        ee16(rr->class) == DNS_CLASS_IN &&
                        rdlen == DNS_IPV4_RDATA_LEN) {
                    uint32_t ip;
                    ip = get_be32((const uint8_t *)buf + pos);
                    if (s->dns_lookup_cb)
                        s->dns_lookup_cb(ip);
                    dns_abort_query(s);
                    return;
                } else if (s->dns_query_type == DNS_QUERY_TYPE_PTR &&
                        ee16(rr->type) == DNS_PTR &&
                        ee16(rr->class) == DNS_CLASS_IN) {
                    if (dns_copy_name((const uint8_t *)buf, dns_len, pos,
                            s->dns_ptr_name, sizeof(s->dns_ptr_name),
                            pos + (int)rdlen) == 0) {
                        if (s->dns_ptr_cb)
                            s->dns_ptr_cb(s->dns_ptr_name);
                        dns_abort_query(s);
                        return;
                    }
                }
                pos += rdlen;
            }
            /* RFC 1035 s6.2: truncation drops whole records from the tail, so
             * the answers above were usable; a retry would only be truncated
             * again, so give up once none of them matched. */
            if ((flags & DNS_TC) != 0)
                dns_abort_query(s);
        }
    }
}

void dns_callback(int dns_sd, uint16_t ev, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    struct pkt_desc *head;

    if (!s)
        return;
    /* Keep reading while the query is outstanding, each pass consumes a
     * datagram and more remain (e.g. a stale reply ahead of the real one). */
    do {
        head = udp_rx_head(s, dns_sd);
        dns_callback_one(dns_sd, ev, arg);
    } while ((ev & CB_EVENT_READABLE) && head && s->dns_id != 0 &&
             s->dns_udp_sd == dns_sd &&
             (udp_rx_head(s, dns_sd) != NULL) &&
             (udp_rx_head(s, dns_sd) != head));
}

static int dns_send_query(struct wolfIP *s, const char *dname, uint16_t *id,
                          uint16_t qtype)
{
    uint8_t buf[MAX_DNS_RESPONSE];
    struct dns_header *hdr;
    struct dns_question *q;
    char *q_name, *tok_start, *tok_end;
    struct wolfIP_sockaddr_in dns_srv;
    int ret;
    uint32_t tok_len = 0;
    uint32_t label_len = 0;
    if (!dname || !id) return -22;
    if (strlen(dname) > MAX_DNS_NAME_LEN) return -22; /* Invalid arguments */
    if (s->dns_server == 0) return -101; /* Network unreachable: No DNS server configured */
    if (s->dns_id != 0) return -16; /* DNS query already in progress */
    if (s->dns_udp_sd <= 0) {
        s->dns_udp_sd = wolfIP_sock_socket(s, AF_INET, IPSTACK_SOCK_DGRAM, WI_IPPROTO_UDP);
        if (s->dns_udp_sd < 0)
            return -1;
        wolfIP_register_callback(s, s->dns_udp_sd, dns_callback, s);
    }
    s->dns_id = (uint16_t)(wolfIP_getrandom() & 0xFFFF);
    if (s->dns_id == 0)
        s->dns_id = DNS_MIN_ID;
    *id = s->dns_id;
    memset(buf, 0, sizeof(buf));
    s->dns_query_type = (qtype == DNS_PTR) ? DNS_QUERY_TYPE_PTR : DNS_QUERY_TYPE_A;
    hdr = (struct dns_header *)buf;
    hdr->id = ee16(s->dns_id);
    hdr->qdcount = ee16(DNS_QUESTION_COUNT);
    hdr->flags = ee16(DNS_QUERY | DNS_RD);
    /* Prepare the DNS query name */
    q_name = (char *)(buf + sizeof(struct dns_header));
    tok_start = (char *)dname;
    while(*tok_start) {
        tok_end = tok_start;
        while ((*tok_end != DNS_LABEL_SEPARATOR) &&
                (*tok_end != DNS_NAME_TERMINATOR)) {
            tok_end++;
        }
        label_len = (uint32_t)(tok_end - tok_start);
        if (label_len == 0) {
            /* A zero-length label is the wire-format root terminator
             * (RFC 1035 §3.1), only legal at the end of the name. The
             * trailing-dot presentation form ends the loop before an
             * empty token is encoded, so any zero-length label here is
             * a leading or interior dot: invalid. */
            dns_abort_query(s);
            *id = DNS_ID_NONE;
            return -22;
        }
        if (label_len > MAX_DNS_LABEL_LEN) {
            /* Unencodable name: roll back the armed query state, or every
             * later lookup would fail the busy guard with no timer to
             * clear it. */
            dns_abort_query(s);
            *id = DNS_ID_NONE;
            return -22;
        }
        /* +1 for the root terminator appended after the last label. */
        if (tok_len + label_len + 2 > MAX_DNS_NAME_LEN) {
            dns_abort_query(s);
            *id = DNS_ID_NONE;
            return -22;
        }
        *q_name = (char)label_len;
        q_name++;
        memcpy(q_name, tok_start, label_len);
        q_name += label_len;
        tok_len += label_len + 1;
        if (*tok_end == DNS_NAME_TERMINATOR)
            break;
        tok_start = tok_end + 1;
    }
    *q_name = DNS_NAME_TERMINATOR;
    tok_len++;
    q = (struct dns_question *)(buf + sizeof(struct dns_header) + tok_len);
    q->qtype = ee16(qtype);
    q->qclass = ee16(DNS_CLASS_IN);
    s->dns_query_len = (uint16_t)(sizeof(struct dns_header) + tok_len + sizeof(struct dns_question));
    memcpy(s->dns_query_buf, buf, s->dns_query_len);
    s->dns_retry_count = 0;
    memset(&dns_srv, 0, sizeof(struct wolfIP_sockaddr_in));
    dns_srv.sin_family = AF_INET;
    dns_srv.sin_port = ee16(DNS_PORT);
    dns_srv.sin_addr.s_addr = ee32(s->dns_server);
    /* RFC 1035 s4.2.1: the reply comes back from the server's port 53.
     * Connecting engages udp_try_recv()'s peer filter, so a forged reply from
     * any other source is dropped by the demux instead of being queued for
     * dns_callback() to sift through. */
    if (wolfIP_sock_connect(s, s->dns_udp_sd, (struct wolfIP_sockaddr *)&dns_srv,
            sizeof(struct wolfIP_sockaddr_in)) < 0) {
        dns_abort_query(s);
        *id = DNS_ID_NONE;
        return -1;
    }
    ret = wolfIP_sock_sendto(s, s->dns_udp_sd, buf, s->dns_query_len, 0,
            (struct wolfIP_sockaddr *)&dns_srv, sizeof(struct wolfIP_sockaddr_in));
    if (ret < 0) {
        /* Roll back the outstanding query state when the first send never queues. */
        dns_abort_query(s);
        *id = DNS_ID_NONE;
        return ret;
    }
    if (dns_schedule_timer(s) != 0) {
        /* Timer heap full: abort the armed query, or the busy guard
         * (dns_id != 0) would block every later lookup with no timer to
         * clear it. */
        dns_abort_query(s);
        *id = DNS_ID_NONE;
        return -1;
    }
    return 0;
}

int nslookup(struct wolfIP *s, const char *dname, uint16_t *id, void (*lookup_cb)(uint32_t ip))
{
    if (!s || !dname || !id || !lookup_cb)
        return -22;
    /* Reject before touching shared callback/type state: dns_send_query's
     * busy-guard runs too late to stop an in-flight query's callback from
     * being clobbered by this (rejected) call. */
    if (s->dns_id != 0)
        return -16;
    s->dns_lookup_cb = lookup_cb;
    s->dns_ptr_cb = NULL;
    s->dns_query_type = DNS_QUERY_TYPE_A;
    return dns_send_query(s, dname, id, DNS_A);
}

int wolfIP_dns_ptr_lookup(struct wolfIP *s, uint32_t ip, uint16_t *id, void (*lookup_cb)(const char *name))
{
    char ptr_name[DNS_PTR_NAME_BUF_LEN];
    if (!s || !id || !lookup_cb)
        return -22;
    if (dns_format_ptr_name(ptr_name, sizeof(ptr_name), ip) < 0)
        return -22;
    /* Reject before touching shared callback/type state (see nslookup). */
    if (s->dns_id != 0)
        return -16;
    s->dns_ptr_cb = lookup_cb;
    s->dns_lookup_cb = NULL;
    s->dns_ptr_name[0] = DNS_NAME_TERMINATOR;
    s->dns_query_type = DNS_QUERY_TYPE_PTR;
    return dns_send_query(s, ptr_name, id, DNS_PTR);
}

static void poll_devices(struct wolfIP *s)
{
    uint8_t buf[LINK_MTU];
    int len = 0;
    unsigned int if_idx;

    for (if_idx = 0; if_idx < s->if_count; if_idx++) {
        struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, if_idx);
        int budget = WOLFIP_POLL_BUDGET;
        if (!ll || !ll->poll)
            continue;
        do {
            unsigned int off = ll->non_ethernet ? ETH_HEADER_LEN : 0;
            uint32_t mtu = wolfIP_ll_frame_mtu(ll);

#if WOLFIP_ENABLE_MACSEC
            if (ll->macsec)
                mtu = wolfIP_ll_link_mtu(ll);
#endif
            if (off && mtu <= off)
                break;

            if (off)
                memset(buf, 0, off);

            len = ll->poll(ll, buf + off, mtu - off);

            if (len > 0) {
                /* Process packet */
                len += off;
                wolfIP_recv_on(s, if_idx, buf, len);
                budget--;
            }
        } while (len > 0 && budget > 0);
        if (budget == 0)
            wolfIP_poll_by(s, s->last_tick);
    }
}

static void handle_timers(struct wolfIP *s, uint64_t now)
{
    struct wolfIP_timer tmr;

    while(is_timer_expired(&s->timers, now)) {
        tmr = timers_binheap_pop(&s->timers);
        tmr.cb(tmr.arg);
    }
}

static void dispatch_events(struct wolfIP *s, struct tsocket *socks, int count,
        int mark)
{
    int i;
    for (i = 0; i < count; i++) {
        struct tsocket *ts = &socks[i];
        if (ts->callback && ts->events) {
            uint16_t events = ts->events;
            ts->events = 0;
            ts->callback(sock_fd_make(s, mark, i), events,
                    ts->callback_arg);
        }
    }
}

static void handle_socket_callbacks(struct wolfIP *s)
{
    int i = 0;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *ts = &s->tcpsockets[i];

        /* close_socket() deferred a final CB_EVENT_CLOSED (involuntary teardown
         * that ran close_socket() directly from the RX path, e.g. a RST). Reap
         * the slot first so the callback may safely re-enter the stack, then
         * deliver the saved event exactly once. */
        if (ts->close_notify_pending) {
            tsocket_cb cb = ts->callback;
            void *cb_arg = ts->callback_arg;
            uint16_t events = ts->events;
            memset(ts, 0, sizeof(struct tsocket));
            if (cb)
                cb(sock_fd_make(s, MARK_TCP_SOCKET, i), events, cb_arg);
            continue;
        }

        if ((ts->callback == NULL) || (ts->events == 0))
            continue;

        /* A socket the RX path moved to TCP_CLOSED is dispatched here only when
         * it deferred a CB_EVENT_CLOSED inline for delivery on this shallow
         * stack (LAST_ACK final ACK, or RST on a half-open accepted socket); the
         * teardown was deferred too so the callback would not run deep in
         * packet processing. Any other TCP_CLOSED socket is left alone. */
        if ((ts->sock.tcp.state == TCP_CLOSED) && !(ts->events & CB_EVENT_CLOSED))
            continue;
        {
            tsocket_cb cb = ts->callback;
            void *cb_arg = ts->callback_arg;
            uint16_t events = ts->events;
            ts->events = 0;
            cb(sock_fd_make(s, MARK_TCP_SOCKET, i), events, cb_arg);

            /* Now that CB_EVENT_CLOSED has been delivered, reap the
             * deferred-close socket - but only if the slot still holds the
             * socket that was just dispatched. The callback may have closed
             * this socket (freeing the slot) and allocated a fresh one in its
             * place; a fresh socket is TCP_CLOSED by design, so reaping on
             * state alone would destroy it. A replaced slot carries a
             * different (or no) callback, so key the reap on the identity of
             * the callback pair. Disarm the callback first so close_socket()
             * takes the plain teardown path instead of re-deferring (it
             * re-arms close_notify_pending whenever a TCP socket still has a
             * callback). A socket closed elsewhere is already memset (callback
             * NULL) and never reaches this branch. */
            if ((ts->callback == cb) && (ts->callback_arg == cb_arg) &&
                    (ts->sock.tcp.state == TCP_CLOSED)) {
                ts->callback = NULL;
                ts->callback_arg = NULL;
                close_socket(ts);
            }
        }
    }

    dispatch_events(s, s->udpsockets,  MAX_UDPSOCKETS,  MARK_UDP_SOCKET);
    dispatch_events(s, s->icmpsockets, MAX_ICMPSOCKETS, MARK_ICMP_SOCKET);

#if WOLFIP_RAWSOCKETS
    for (i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        struct rawsocket *r = &s->rawsockets[i];
        if (r->used && (r->callback) && (r->events)) {
            /* Snapshot and clear before the callback (as dispatch_events
             * does): the callback may re-enter the stack and raise events
             * on this same slot (e.g. close + re-socket in place); a
             * post-callback clear would wipe them. */
            uint16_t events = r->events;
            r->events = 0;
            r->callback(sock_fd_make(s, MARK_RAW_SOCKET, i), events,
                    r->callback_arg);
        }
    }
#endif
#if WOLFIP_PACKET_SOCKETS
    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        struct packetsocket *p = &s->packetsockets[i];
        if (p->used && (p->callback) && (p->events)) {
            /* Snapshot and clear before the callback (as dispatch_events
             * does): the callback may re-enter the stack and raise events
             * on this same slot (e.g. close + re-socket in place); a
             * post-callback clear would wipe them. */
            uint16_t events = p->events;
            p->events = 0;
            p->callback(sock_fd_make(s, MARK_PACKET_SOCKET, i),
                    events, p->callback_arg);
        }
    }
#endif
}

/* True when handle_socket_callbacks() would dispatch something. */
static int socket_events_pending(struct wolfIP *s)
{
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *ts = &s->tcpsockets[i];
        if (ts->close_notify_pending)
            return 1;
        if (ts->callback && ts->events &&
                !((ts->sock.tcp.state == TCP_CLOSED) &&
                  !(ts->events & CB_EVENT_CLOSED)))
            return 1;
    }
    for (i = 0; i < MAX_UDPSOCKETS; i++) {
        if (s->udpsockets[i].callback && s->udpsockets[i].events)
            return 1;
    }
    for (i = 0; i < MAX_ICMPSOCKETS; i++) {
        if (s->icmpsockets[i].callback && s->icmpsockets[i].events)
            return 1;
    }
#if WOLFIP_RAWSOCKETS
    for (i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        struct rawsocket *r = &s->rawsockets[i];
        if (r->used && r->callback && r->events)
            return 1;
    }
#if WOLFIP_PACKET_SOCKETS
    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        struct packetsocket *p = &s->packetsockets[i];
        if (p->used && p->callback && p->events)
            return 1;
    }
#endif
#endif
    return 0;
}

/* Segments are queued with the Timestamp option built at queue time. By the
 * time one is sent, or retransmitted, later segments (pure ACKs jumped past a
 * window-blocked data segment, earlier retransmissions) may already have moved
 * the peer's TS.Recent beyond that TSval, and PAWS (RFC 7323 section 5) would
 * discard it; TSecr would likewise hold the queued segment's FIFO delay in the
 * peer's RTT sample. Refresh TSval/TSecr on every transmission. */
static void tcp_tx_refresh_ts(struct tsocket *ts, struct wolfIP_tcp_seg *tcp)
{
    uint8_t *opt = (uint8_t *)tcp->data;
    uint32_t optlen = ((uint32_t)(tcp->hlen >> 2) > TCP_HEADER_LEN) ?
        ((uint32_t)(tcp->hlen >> 2) - TCP_HEADER_LEN) : 0;
    uint32_t off = 0;

    if (!ts->sock.tcp.ts_enabled || (tcp->flags & TCP_FLAG_SYN))
        return;
    while (off < optlen) {
        uint8_t kind = opt[off];
        uint8_t olen;
        if (kind == TCP_OPTION_EOO)
            break;
        if (kind == TCP_OPTION_NOP) {
            off++;
            continue;
        }
        if (off + 1 >= optlen)
            break;
        olen = opt[off + 1];
        if (olen < 2 || off + olen > optlen)
            break;
        if (kind == TCP_OPTION_TS && olen == TCP_OPTION_TS_LEN) {
            uint32_t val = ee32((uint32_t)(ts->S->last_tick & 0xFFFFFFFFU));
            uint32_t ecr = ts->sock.tcp.last_ts;
            memcpy(opt + off + 2, &val, sizeof(val));
            memcpy(opt + off + 6, &ecr, sizeof(ecr));
            break;
        }
        off += olen;
    }
}

static void flush_tcp_tx(struct wolfIP *s, uint64_t now)
{
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *ts = &s->tcpsockets[i];
        uint32_t in_flight;
        uint32_t size = 0;
        uint32_t send_guard = 0;
        uint32_t send_budget = fifo_desc_budget(&ts->sock.tcp.txbuf);
        struct pkt_desc *desc;
        struct wolfIP_tcp_seg *tcp;
        int ack_jump = 0;
        tcp_resync_inflight(s, ts, now);
        if (ts->sock.tcp.ack_retry_pending) {
            int ack_ret = tcp_send_empty(ts, TCP_FLAG_ACK);
            if (ack_ret == -WOLFIP_EAGAIN)
                ts->sock.tcp.ack_retry_pending = 1;
            else if (ack_ret >= 0)
                ts->sock.tcp.ack_retry_pending = 0;
        }
        in_flight = ts->sock.tcp.bytes_in_flight;
        if (ts->sock.tcp.persist_active &&
                tcp_head_unsent_seg_len(ts) <= ts->sock.tcp.peer_rwnd)
            tcp_persist_stop(ts);
        desc = fifo_peek(&ts->sock.tcp.txbuf);
        while (desc && send_guard++ < send_budget) {
            unsigned int tx_if = wolfIP_socket_if_idx(ts);
            struct pkt_desc *next_desc = NULL;
            int send_ret = 0;
            tcp = (struct wolfIP_tcp_seg *)(ts->txmem + desc->pos + sizeof(*desc));
            if (desc->flags & PKT_FLAG_SENT) {
                next_desc = fifo_next(&ts->sock.tcp.txbuf, desc);
                if (next_desc == desc)
                    break;
                desc = next_desc;
                continue;
            }

#ifdef ETHERNET
            /* IPv6 resolves its next hop through Neighbor Discovery at the
             * point of transmit below, not here. */
            if (!TSOCKET_IS_V6(ts))
            {
                ip4 nexthop = wolfIP_select_nexthop_ex(s, &tx_if, ts->remote_ip);
                if (wolfIP_is_loopback_if(tx_if)) {
                    struct wolfIP_ll_dev *loop = wolfIP_ll_at(s, tx_if);
                    if (loop)
                        memcpy(ts->nexthop_mac, loop->mac, 6);
                } else if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
                    if (arp_lookup(s, tx_if, nexthop, ts->nexthop_mac) < 0) {
                        /* Send ARP request */
                        arp_request(s, tx_if, nexthop);
                        break;
                    }
                }
            }
#endif
            {
                uint32_t snd_wnd = ts->sock.tcp.cwnd;
                int is_retrans;
                uint32_t seg_ip_len;
                uint32_t seg_hdr_len;
                uint32_t seg_payload_len;
                uint32_t seg_unacked_len;
                if (ts->sock.tcp.peer_rwnd < snd_wnd)
                    snd_wnd = ts->sock.tcp.peer_rwnd;
                is_retrans = (desc->flags & PKT_FLAG_RETRANS) ? 1 : 0;
                seg_ip_len = tcp_tx_desc_ip_len(ts, desc, tcp);
                seg_hdr_len = IP_HEADER_LEN + (uint32_t)(tcp->hlen >> 2);
                seg_payload_len = (seg_ip_len > seg_hdr_len) ? (seg_ip_len - seg_hdr_len) : 0;
                seg_unacked_len = tcp_seg_unacked_len(ts, tcp, seg_payload_len);
                /* After jumping past a window-blocked data segment to send the
                 * pure ACKs behind it, stop at the next non-pure-ACK segment
                 * (data, FIN, RST): a zero-length segment such as a FIN would
                 * otherwise pass the send condition and go out ahead of the
                 * blocked data. Only further pure ACKs are sent. */
                if (ack_jump && !(seg_payload_len == 0 &&
                                  tcp->flags == TCP_FLAG_ACK))
                    break;
                /* RFC 5681 4.1: after more than an RTO without sending data,
                 * restart from min(IW, cwnd) instead of bursting a cwnd
                 * grown before the idle period. */
                if (!is_retrans && seg_payload_len > 0 && in_flight == 0 &&
                        (uint32_t)now - ts->sock.tcp.last_data_tx >
                        ts->sock.tcp.rto) {
                    uint32_t iw = tcp_initial_cwnd(ts->sock.tcp.peer_rwnd,
                            tcp_cc_mss(ts));
                    if (ts->sock.tcp.cwnd > iw) {
                        ts->sock.tcp.cwnd = iw;
                        ts->sock.tcp.cwnd_count = 0;
                        if (snd_wnd > iw)
                            snd_wnd = iw;
                    }
                }
                if (is_retrans || seg_payload_len == 0 ||
                        (in_flight < snd_wnd && seg_unacked_len <= (snd_wnd - in_flight))) {
                    struct wolfIP_timer new_tmr = {};
                    uint16_t win;
                    size = seg_ip_len;
                    win = tcp_adv_win(ts, 1);
                    /* A pure ACK keeps its own ack, so ACKs queued apart do
                     * not leave as duplicates. */
                    if (seg_payload_len != 0 || tcp->flags != TCP_FLAG_ACK)
                        tcp->ack = ee32(ts->sock.tcp.ack);
                    else
                        win = tcp_win_at_ack(ts, ee32(tcp->ack), win);
                    tcp->win = ee16(win);
                    tcp_tx_refresh_ts(ts, tcp);
                    if (seg_payload_len == 0 && tcp->flags == TCP_FLAG_ACK) {
                        /* A pure ACK sent ahead of queued data must carry the
                         * first unsent sequence, not SND.NXT: an out-of-window
                         * SEQ is discarded by the peer (RFC 9293 3.10.7.4). A
                         * FIN/SYN/RST keeps its own sequence (the byte after
                         * the queued data). */
                        tcp->seq = ee32(tcp_first_unsent_seq(ts));
                    }
#if WOLFIP_IPV6
                    if (ts->peer_is_v6) {
                        /* The segment is queued in the IPv4 shape and
                         * promoted on the way out, so that one set of
                         * builders serves both families; see
                         * tcp6_promote(). The filter callbacks below take a
                         * struct wolfIP_ip_packet and are IPv4-only, so
                         * they are not consulted here - an IPv6 filter
                         * surface is its own piece of work and inventing
                         * one by passing a v4 pointer at a v6 packet would
                         * be worse than not having it. */
                        send_ret = tcp6_send_seg(s, ts, tcp, desc->len);
                        if (send_ret == -WOLFIP_EAGAIN) {
                            if (tx_has_writable_space(ts))
                                ts->events |= CB_EVENT_WRITABLE;
                            break;
                        }
                        if (send_ret < 0)
                            break;
                        goto tcp_seg_sent;
                    }
#endif
                    ip_output_add_header(ts, (struct wolfIP_ip_packet *)tcp, WI_IPPROTO_TCP,
                ts->local_ip, ts->remote_ip, size);
#ifdef ETHERNET
                    if (!wolfIP_ll_is_non_ethernet(ts->S, tx_if))
                        eth_output_add_header(ts->S, tx_if, ts->nexthop_mac, &tcp->ip.eth, ETH_TYPE_IP);
#endif
                    if (wolfIP_filter_notify_tcp(WOLFIP_FILT_SENDING, ts->S, tx_if, tcp, desc->len,
                          IP_HEADER_LEN) != 0) {
                        break;
                    }
                    if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, ts->S, tx_if, &tcp->ip, desc->len) != 0) {
                        break;
                    }
#ifdef ETHERNET
                    if (!wolfIP_ll_is_non_ethernet(ts->S, tx_if)) {
                        if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, ts->S, tx_if, &tcp->ip.eth, desc->len) != 0) {
                            break;
                        }
                    }
#endif
                    {
#ifdef WOLFIP_ESP
                        if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
                            struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, tx_if);
                            send_ret = esp_send(s, ll,
                                                (struct wolfIP_ip_packet *)tcp,
                                                size);

                            switch (send_ret) {
                            case 1: /* send plaintext */
                                send_ret = wolfIP_ll_send_frame(s, tx_if, tcp,
                                                                desc->len);
                            case 0: /* success */
                                break;
                            default: /* error */
                                LOG("esp_send: %d\n", send_ret);
                            }
                        } else {
                            send_ret = wolfIP_ll_send_frame(s, tx_if, tcp, desc->len);
                        }
#else
                        send_ret = wolfIP_ll_send_frame(s, tx_if, tcp, desc->len);
#endif /* WOLFIP_ESP */
                    }
                    if (send_ret == -WOLFIP_EAGAIN) {
                        if (tx_has_writable_space(ts))
                            ts->events |= CB_EVENT_WRITABLE;
                        break;
                    }
                    if (send_ret < 0)
                        break;
#if WOLFIP_IPV6
tcp_seg_sent:
#endif
                    desc->flags |= PKT_FLAG_SENT;
                    desc->flags &= ~PKT_FLAG_RETRANS;
                    if (tcp->flags & TCP_FLAG_FIN)
                        ts->sock.tcp.fin_sent = 1;
                    if (is_retrans)
                        desc->flags |= PKT_FLAG_WAS_RETRANS;
                    desc->time_sent = now;
                    if (size == IP_HEADER_LEN + (uint32_t)(tcp->hlen >> 2)) {
                        if (desc == fifo_peek(&ts->sock.tcp.txbuf)) {
                            /* Cursor at the tail: fifo_pop() removes exactly
                             * this descriptor. Resume from the new peek: the
                             * popped pointer is stale, and when the pop
                             * clears h_wrap, fifo_next() from it lands in the
                             * unused wrap gap. */
                            desc = fifo_pop(&ts->sock.tcp.txbuf);
                            desc = fifo_peek(&ts->sock.tcp.txbuf);
                        } else {
                            /* fifo_pop() only removes the tail, so popping
                             * here would discard the unacked data descriptor
                             * at the tail. Leave the payload-less descriptor
                             * in place with PKT_FLAG_SENT set; tcp_ack()
                             * reclaims zero-length sent descriptors from the
                             * tail once the data ahead of them is acked. */
                            next_desc = fifo_next(&ts->sock.tcp.txbuf, desc);
                            if (next_desc == desc)
                                break;
                            desc = next_desc;
                        }
                    } else {
                        ts->sock.tcp.last_data_tx = (uint32_t)now;
                        /* RFC 6298 5.1: a running data RTO keeps its deadline
                         * for new data; only a retransmission restarts it.
                         * Control and pre-accept timers are swapped out. */
                        if (!tcp_close_timeout_active(ts) &&
                                (is_retrans || ts->sock.tcp.ctrl_rto_active ||
                                 ts->sock.tcp.preaccept_timeout_active)) {
                            if (ts->sock.tcp.tmr_rto != NO_TIMER) {
                                timer_binheap_cancel(&s->timers, ts->sock.tcp.tmr_rto);
                                ts->sock.tcp.tmr_rto = NO_TIMER;
                            }
                        }
                        if (ts->sock.tcp.tmr_rto == NO_TIMER) {
                            new_tmr.cb = tcp_rto_cb;
                            new_tmr.expires = now + tcp_backoff_rto_ms(ts->sock.tcp.rto,
                                    ts->sock.tcp.rto_backoff);
                            new_tmr.arg = ts;
                            ts->sock.tcp.tmr_rto = timers_binheap_insert(&s->timers, new_tmr);
                        }
                        if (!is_retrans) {
                            in_flight += seg_unacked_len;
                            ts->sock.tcp.bytes_in_flight += seg_unacked_len;
                        }
                        next_desc = fifo_next(&ts->sock.tcp.txbuf, desc);
                        if (next_desc == desc)
                            break;
                        desc = next_desc;
                        if (ts->sock.tcp.persist_active &&
                                tcp_head_unsent_seg_len(ts) <=
                                ts->sock.tcp.peer_rwnd)
                            tcp_persist_stop(ts);
                    }
                } else {
                    struct pkt_desc *rexmit_desc = NULL;
                    struct pkt_desc *ack_desc = NULL;
                    if (seg_payload_len > 0 && in_flight == 0 &&
                            seg_unacked_len > ts->sock.tcp.peer_rwnd)
                        tcp_persist_start(ts, now);
                    if (!is_retrans) {
                        rexmit_desc = tcp_find_pending_retrans(ts, desc);
                        if (rexmit_desc && rexmit_desc != desc) {
                            desc = rexmit_desc;
                            continue;
                        }
                        /* A window-blocked data segment must not hold back the
                         * pure ACKs queued behind it (RFC 5681 4.2): the peer
                         * needs our ACKs to advance its state even while our
                         * send window is closed. Jump to the first queued pure
                         * ACK so it is sent now; its SEQ is fixed to the first
                         * unsent byte by the send path above. */
                        ack_desc = tcp_find_pending_ack(ts, desc);
                        if (ack_desc) {
                            desc = ack_desc;
                            ack_jump = 1;
                            continue;
                        }
                    }
                    break;
                }
            }
        }
    }
}

static void flush_datagram_tx(struct wolfIP *s, struct tsocket *socks,
        int count, uint8_t proto)
{
    int i;
    int is_udp = (proto == WI_IPPROTO_UDP);

    for (i = 0; i < count; i++) {
        struct tsocket *t = &socks[i];
        struct pkt_desc *desc = fifo_peek(&t->sock.udp.txbuf);
        int tx_drained = 0;
        while (desc) {
            struct wolfIP_ip_packet *ip =
                (struct wolfIP_ip_packet *)(t->txmem + desc->pos + sizeof(*desc));
            unsigned int tx_if = wolfIP_socket_if_idx(t);
            int send_ret = 0;
            /* The IP header was filled at enqueue time and carries this
             * descriptor's destination; route and resolve for that address,
             * not the socket's current one. */
            ip4 desc_dst;
#ifdef ETHERNET
            ip4 nexthop;
#endif
#if WOLFIP_IPV6
            /* The queued packet carries its own family: the IPv6 header was
             * written at enqueue time, because its checksum covers the
             * addresses. Routing and address resolution still happen here,
             * so a datagram queued before the neighbour was known is sent
             * once Neighbor Discovery answers. */
            if ((((const uint8_t *)ip)[ETH_HEADER_LEN] >> 4) == 6) {
                int rc6 = flush_datagram6_one(s, t, desc, &tx_if);

                if ((rc6 == ND6_RESOLVE_UNREACHABLE) ||
                        (rc6 == ND6_RESOLVE_NO_ROUTE)) {
                    /* Address resolution gave up (RFC 4861 section 7.2.2),
                     * or the destination is not on-link and no default
                     * router is known: holding the datagram would pin the
                     * head of the queue for ever and stop every later one.
                     * Drop it and carry on, as an unreachable destination
                     * should. The datagram is locally originated, so there
                     * is no remote sender to notify: an RFC 4443 section
                     * 3.1 error goes out on the wire to the packet's source,
                     * which here is one of our own addresses. */
                    fifo_pop(&t->sock.udp.txbuf);
                    desc = fifo_peek(&t->sock.udp.txbuf);
                    tx_drained = 1;
                    continue;
                }
                if (rc6 < 0)
                    break;      /* resolution in flight: hold and retry */
                fifo_pop(&t->sock.udp.txbuf);
                desc = fifo_peek(&t->sock.udp.txbuf);
                tx_drained = 1;
                continue;
            }
#endif
            desc_dst = ee32(ip->dst);
#ifdef ETHERNET
#ifdef IP_MULTICAST
            if (is_udp && wolfIP_ip_is_multicast(desc_dst) &&
                    t->sock.udp.mcast_if_set) {
                /* IP_MULTICAST_IF pins this socket's multicast egress; the
                 * route lookup's no-route fallback would move the frame to
                 * another interface. */
                tx_if = t->sock.udp.mcast_if_idx;
                nexthop = desc_dst;
            } else
#endif
                nexthop = wolfIP_select_nexthop_ex(s, &tx_if, desc_dst);
            if (wolfIP_is_loopback_if(tx_if)) {
                struct wolfIP_ll_dev *loop = wolfIP_ll_at(s, tx_if);
                if (loop)
                    memcpy(t->nexthop_mac, loop->mac, 6);
            } else if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
#ifdef IP_MULTICAST
                if (wolfIP_ip_is_multicast(desc_dst)) {
                    mcast_ip_to_eth(desc_dst, t->nexthop_mac);
                } else
#endif
                    if (!wolfIP_ip_is_broadcast(s, nexthop) &&
                            arp_lookup(s, tx_if, nexthop, t->nexthop_mac) < 0) {
                        /* Send ARP request */
                        arp_request(s, tx_if, nexthop);
                        break;
                    }
                if (wolfIP_ip_is_broadcast(s, nexthop))
                    memset(t->nexthop_mac, 0xFF, 6);
            }
#endif
#ifdef ETHERNET
            if (!wolfIP_ll_is_non_ethernet(s, tx_if))
                eth_output_add_header(s, tx_if, t->nexthop_mac, &ip->eth, ETH_TYPE_IP);
#endif

            if (is_udp) {
                if (wolfIP_filter_notify_udp(WOLFIP_FILT_SENDING, s, tx_if,
                            (struct wolfIP_udp_datagram *)ip, desc->len,
                            IP_HEADER_LEN) != 0)
                    break;
            } else {
                if (wolfIP_filter_notify_icmp(WOLFIP_FILT_SENDING, s, tx_if,
                            (struct wolfIP_icmp_packet *)ip, desc->len,
                            IP_HEADER_LEN) != 0)
                    break;
            }
            if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, tx_if, ip, desc->len) != 0)
                break;
#ifdef ETHERNET
            if (!wolfIP_ll_is_non_ethernet(t->S, tx_if)) {
                if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, tx_if,
                            &ip->eth, desc->len) != 0)
                    break;
            }
#endif
#ifdef WOLFIP_ESP
            if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
                struct wolfIP_ll_dev *ll = wolfIP_ll_at(s, tx_if);
                /* IPsec not configured on this interface.
                 * Send plaintext instead.
                 * */
                send_ret = esp_send(s, ll, ip,
                                    (uint16_t)(desc->len - ETH_HEADER_LEN));
                switch (send_ret) {
                case 1: /* send plaintext */
                    send_ret = wolfIP_ll_send_frame(s, tx_if, ip, desc->len);
                case 0: /* success */
                    break;
                default: /* error */
                    LOG("esp_send: %d\n", send_ret);
                }
            } else {
                send_ret = wolfIP_ll_send_frame(s, tx_if, ip, desc->len);
            }
#else
            send_ret = wolfIP_ll_send_frame(s, tx_if, ip, desc->len);
#endif
            if (send_ret == -WOLFIP_EAGAIN || send_ret < 0)
                break;
#ifdef IP_MULTICAST
            /* UDP: Loopback only after a successful wire send. Running udp_try_recv
             * before the filter/send path caused repeated local deliveries
             * when a SENDING filter blocked the frame or the driver returned
             * -EAGAIN: the descriptor stays in the txbuf and every subsequent
             * wolfIP_poll() re-enters the loop and re-loops the datagram. */
            if (is_udp && wolfIP_ip_is_multicast(desc_dst) && t->sock.udp.mcast_loop)
                udp_try_recv(s, tx_if, (struct wolfIP_udp_datagram *)ip, desc->len);
#endif
            fifo_pop(&t->sock.udp.txbuf);
            tx_drained = 1;
            desc = fifo_peek(&t->sock.udp.txbuf);
        }
        /* UDP and ICMP sockets share this flush: draining the txbuf frees
         * space, so raise CB_EVENT_WRITABLE for either protocol to wake a
         * sender blocked on a full buffer (e.g. the FreeRTOS BSD shim's
         * sendto()). The loopback path is handled separately via
         * wolfIP_notify_loopback_space_available(). */
        if (tx_drained && tx_has_writable_space(t))
            t->events |= CB_EVENT_WRITABLE;
    }
}

static void flush_raw_tx(struct wolfIP *s)
{
#if WOLFIP_RAWSOCKETS
    int i;

    for (i = 0; i < WOLFIP_MAX_RAWSOCKETS; i++) {
        struct rawsocket *r = &s->rawsockets[i];
        struct pkt_desc *desc;
        if (!r->used)
            continue;
        desc = fifo_peek(&r->txbuf);
        while (desc) {
            struct wolfIP_ip_packet *ip =
                (struct wolfIP_ip_packet *)(r->txmem + desc->pos + sizeof(*desc));
            ip4 dst_ip = ee32(ip->dst);
            unsigned int tx_if = r->if_idx;
            ip4 nexthop;
            if (dst_ip == 0) {
                fifo_pop(&r->txbuf);
                desc = fifo_peek(&r->txbuf);
                continue;
            }
            if (tx_if >= s->if_count)
                tx_if = raw_route_for_ip(s, r, dst_ip, r->dontroute);
            r->if_idx = (uint8_t)tx_if;
#ifdef ETHERNET
            nexthop = dst_ip;
            if (!r->dontroute) {
                nexthop = wolfIP_select_nexthop_ex(s, &tx_if, dst_ip);
                r->if_idx = (uint8_t)tx_if;
            }
            if (wolfIP_is_loopback_if(tx_if)) {
                struct wolfIP_ll_dev *loop = wolfIP_ll_at(s, tx_if);
                if (loop)
                    memcpy(r->nexthop_mac, loop->mac, 6);
            } else if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
#ifdef IP_MULTICAST
                if (wolfIP_ip_is_multicast(dst_ip)) {
                    mcast_ip_to_eth(dst_ip, r->nexthop_mac);
                } else
#endif
                    if (!wolfIP_ip_is_broadcast(s, nexthop) &&
                            arp_lookup(s, tx_if, nexthop, r->nexthop_mac) < 0) {
                        arp_request(s, tx_if, nexthop);
                        break;
                    }
                if (wolfIP_ip_is_broadcast(s, nexthop))
                    memset(r->nexthop_mac, 0xFF, 6);
            }
#else
            nexthop = dst_ip;
#endif
            if (!r->ipheader_include) {
                ip->csum = 0;
                iphdr_set_checksum(ip);
            }
#ifdef ETHERNET
            /* Build the ethernet header before the filter callbacks run:
             * they may inspect the destination address the frame will
             * actually carry. */
            if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
                if (eth_output_add_header(s, tx_if, r->nexthop_mac, &ip->eth,
                        ETH_TYPE_IP) != 0) {
                    break;
                }
            }
#endif
            if (wolfIP_filter_notify_ip(WOLFIP_FILT_SENDING, s, tx_if, ip, desc->len) != 0) {
                break;
            }
#ifdef ETHERNET
            if (!wolfIP_ll_is_non_ethernet(s, tx_if)) {
                if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, tx_if,
                            &ip->eth, desc->len) != 0) {
                    break;
                }
            }
#endif
            /* Mirror flush_datagram_tx: on driver backpressure/hard error
             * keep the descriptor at the FIFO head so the next poll retries
             * it instead of silently dropping the frame. */
            if (wolfIP_ll_send_frame(s, tx_if, ip, desc->len) < 0)
                break;
            fifo_pop(&r->txbuf);
            desc = fifo_peek(&r->txbuf);
            (void)nexthop;
        }
    }
#else
    (void)s;
#endif
}

static void flush_packet_tx(struct wolfIP *s)
{
#if WOLFIP_PACKET_SOCKETS
    int i;
    for (i = 0; i < WOLFIP_MAX_PACKETSOCKETS; i++) {
        struct packetsocket *p = &s->packetsockets[i];
        struct pkt_desc *desc;
        if (!p->used)
            continue;
        desc = fifo_peek(&p->txbuf);
        while (desc) {
            uint8_t *frame = p->txmem + desc->pos + sizeof(*desc);
            unsigned int tx_if = p->if_idx;
            if (tx_if >= s->if_count)
                tx_if = 0;
            if (wolfIP_filter_notify_eth(WOLFIP_FILT_SENDING, s, tx_if,
                                         (struct wolfIP_eth_frame *)frame, desc->len) != 0) {
                /* The filter vetoed this frame. fifo_pop() only removes the
                 * tail, so walking forward with fifo_next() here would later
                 * pop the wrong descriptor and re-send an accepted frame. Drop
                 * the blocked frame from the head and re-evaluate. */
                fifo_pop(&p->txbuf);
                desc = fifo_peek(&p->txbuf);
                continue;
            }
            /* Mirror flush_datagram_tx: on driver backpressure/hard error
             * keep the descriptor at the FIFO head so the next poll retries
             * it instead of silently dropping the frame. */
            if (wolfIP_ll_send_frame(s, tx_if, frame, desc->len) < 0)
                break;
            fifo_pop(&p->txbuf);
            desc = fifo_peek(&p->txbuf);
        }
    }
#else
    (void)s;
#endif
}

/* wolfIP_poll: poll the network stack for incoming packets
 * This function should be called in a loop to process incoming packets.
 * It will call the poll function of the device driver and process the
 * received packets.
 *
 * This function also handles timers for all supported protocols.
 *
 * Returns the number of milliseconds until the next deadline, at most
 * WOLFIP_POLL_MAX_WAIT_MS; received frames can need service sooner.
 */
int wolfIP_poll(struct wolfIP *s, uint64_t now)
{
    uint64_t next_tmr;
    int32_t wait;

    if (!s)
        return -WOLFIP_EINVAL;

    if (now < s->last_tick) {
        /* The tick source restarted from a lower value (e.g. the app
         * handed off from a bare-metal tick loop to an RTOS tick, or a
         * 32-bit source wrapped around). Absolute tick values from the
         * previous domain are no longer comparable, so rebase pending
         * deadlines into the new domain: timers keep their remaining time
         * (or fire on this poll if already due) instead of stalling until
         * the restarted clock lapses the old absolute expiries. */
        timers_heap_rebase(&s->timers, now);
#if WOLFIP_IPV6
        /* Neighbor Discovery keeps deadlines and timestamps of its own,
         * outside the timer heap. */
        nd6_rebase_ticks(s, now);
#endif
        if (s->dhcp_renew_at != 0)
            s->dhcp_renew_at = tick_rebase(s->dhcp_renew_at, now);
        if (s->dhcp_rebind_at != 0)
            s->dhcp_rebind_at = tick_rebase(s->dhcp_rebind_at, now);
        if (s->dhcp_lease_expires != 0)
            s->dhcp_lease_expires = tick_rebase(s->dhcp_lease_expires, now);
        /* The in-flight acquisition start is re-timed in the new domain
         * so elapsed-time math never compares across domains. */
        s->dhcp_start_tick = now;
#ifdef IP_MULTICAST
        {
            unsigned int i;

            for (i = 0; i < WOLFIP_MCAST_MEMBERSHIPS; i++) {
                if (s->mcast[i].report_at != 0)
                    s->mcast[i].report_at =
                            tick_rebase(s->mcast[i].report_at, now);
                if (s->mcast[i].unsol_at != 0)
                    s->mcast[i].unsol_at =
                            tick_rebase(s->mcast[i].unsol_at, now);
            }
        }
#endif
#ifdef ETHERNET
        {
            unsigned int i;

            /* Also reset the ARP rate limit: otherwise a stale last_arp
             * from the old domain holds the first request in the new
             * domain for the whole stale offset. */
            for (i = 0; i < s->if_count; i++)
                s->arp.last_arp[i] = 0;
        }
#endif
    }

    timers_start_deferred(&s->timers,
            (now > s->last_tick) ? now - s->last_tick : 0);
    s->last_tick = now;
    s->in_poll = 1;
    s->timers.defer = 0;
    s->poll_next_at = now + WOLFIP_POLL_MAX_WAIT_MS;
    s->tick_valid = 1;

    /* Poll the device */
#if WOLFIP_IPV6
    /* Re-arms the Neighbor Discovery tick when there is work and no timer
     * running: the wake-up after an idle period, and the recovery path if an
     * earlier insert lost to a full heap. */
    nd6_poll(s);
#endif
    poll_devices(s);

    /* Handle timers */
    handle_timers(s, now);
#if WOLFIP_ENABLE_DHCP
    dhcp_timer_recover(s);
#endif
#ifdef IP_MULTICAST
    igmp_timer_recover(s);
#endif

    /* Handle socket callbacks */
    handle_socket_callbacks(s);

    /* Attempt to write any pending data for all supported protocols */
    flush_tcp_tx(s, now);
    flush_datagram_tx(s, s->udpsockets, MAX_UDPSOCKETS, WI_IPPROTO_UDP);
    flush_datagram_tx(s, s->icmpsockets, MAX_ICMPSOCKETS, WI_IPPROTO_ICMP);
    flush_raw_tx(s);
    flush_packet_tx(s);

    /* The flushes can raise events after this poll dispatched callbacks. */
    if (socket_events_pending(s))
        wolfIP_poll_by(s, now);
#if WOLFIP_ENABLE_LOOPBACK
    if (s->loopback_count > 0)
        wolfIP_poll_by(s, now);
#endif
    next_tmr = timers_next_expiry(&s->timers);
    if (next_tmr != 0)
        wolfIP_poll_by(s, next_tmr);
    s->in_poll = 0;
    s->timers.defer = (s->wake_cb != NULL);

    wait = (int32_t)((uint32_t)s->poll_next_at - (uint32_t)now);
    return (wait > 0) ? (int)wait : 0;
}

void wolfIP_set_wake_cb(struct wolfIP *s, wolfIP_wake_cb cb, void *arg)
{
    if (!s)
        return;
    s->wake_cb = cb;
    s->wake_arg = arg;
}

void wolfIP_ipconfig_set(struct wolfIP *s, ip4 ip, ip4 mask, ip4 gw)
{
    wolfIP_ipconfig_set_ex(s, WOLFIP_PRIMARY_IF_IDX, ip, mask, gw);
}

void wolfIP_ipconfig_get(struct wolfIP *s, ip4 *ip, ip4 *mask, ip4 *gw)
{
    wolfIP_ipconfig_get_ex(s, WOLFIP_PRIMARY_IF_IDX, ip, mask, gw);
}

void wolfIP_ipconfig_set_ex(struct wolfIP *s, unsigned int if_idx, ip4 ip,
                            ip4 mask, ip4 gw)
{
    struct ipconf *conf = wolfIP_ipconf_at(s, if_idx);
    if (!conf)
        return;
    conf->ip = ip;
    conf->mask = mask;
    conf->gw = gw;
}

void wolfIP_ipconfig_get_ex(struct wolfIP *s, unsigned int if_idx, ip4 *ip,
                            ip4 *mask, ip4 *gw)
{
    struct ipconf *conf = wolfIP_ipconf_at(s, if_idx);
    if (!conf)
        return;
    if (ip)
        *ip = conf->ip;
    if (mask)
        *mask = conf->mask;
    if (gw)
        *gw = conf->gw;
}

#if WOLFIP_ENABLE_FORWARDING
unsigned int wolfIP_route_count(struct wolfIP *s)
{
    unsigned int i;
    unsigned int count = 0U;

    if (!s)
        return 0U;

    for (i = 0; i < WOLFIP_MAX_ROUTES; i++) {
        if (s->routes[i].used)
            count++;
    }

    return count;
}

int wolfIP_route_get(struct wolfIP *s, unsigned int route_idx,
                     struct wolfIP_route_info *info)
{
    unsigned int i;
    unsigned int seen = 0U;

    if (!s || !info)
        return -WOLFIP_EINVAL;

    for (i = 0; i < WOLFIP_MAX_ROUTES; i++) {
        if (!s->routes[i].used)
            continue;
        if (seen++ != route_idx)
            continue;
        info->prefix = s->routes[i].prefix;
        info->gateway = s->routes[i].gateway;
        info->prefix_len = s->routes[i].prefix_len;
        info->if_idx = s->routes[i].if_idx;
        return 0;
    }

    return -WOLFIP_EINVAL;
}

int wolfIP_route_add(struct wolfIP *s, unsigned int if_idx, ip4 prefix,
                     uint8_t prefix_len, ip4 gateway)
{
    unsigned int i;
    struct wolfIP_route_entry *free_slot = NULL;
    uint32_t mask;

    if (!s || if_idx >= s->if_count || prefix_len > 32U)
        return -WOLFIP_EINVAL;

    mask = wolfIP_prefix_mask(prefix_len);
    prefix &= mask;

    for (i = 0; i < WOLFIP_MAX_ROUTES; i++) {
        struct wolfIP_route_entry *route = &s->routes[i];

        if (!route->used) {
            if (!free_slot)
                free_slot = route;
            continue;
        }

        if (route->if_idx == if_idx &&
            route->prefix_len == prefix_len &&
            route->prefix == prefix) {
            route->gateway = gateway;
            return 0;
        }
    }

    if (!free_slot)
        return -WOLFIP_ENOMEM;

    free_slot->used = 1U;
    free_slot->if_idx = (uint8_t)if_idx;
    free_slot->prefix_len = prefix_len;
    free_slot->prefix = prefix;
    free_slot->gateway = gateway;
    /* Start at 1: order 0 is reserved for connected subnets. */
    free_slot->order = ++s->route_generation;
    return 0;
}

int wolfIP_route_delete(struct wolfIP *s, unsigned int if_idx, ip4 prefix,
                        uint8_t prefix_len)
{
    unsigned int i;
    uint32_t mask;

    if (!s || if_idx >= s->if_count || prefix_len > 32U)
        return -WOLFIP_EINVAL;

    mask = wolfIP_prefix_mask(prefix_len);
    prefix &= mask;

    for (i = 0; i < WOLFIP_MAX_ROUTES; i++) {
        struct wolfIP_route_entry *route = &s->routes[i];

        if (!route->used)
            continue;
        if (route->if_idx != if_idx || route->prefix_len != prefix_len ||
            route->prefix != prefix)
            continue;
        memset(route, 0, sizeof(*route));
        return 0;
    }

    return -WOLFIP_EINVAL;
}

int wolfIP_route_lookup(struct wolfIP *s, ip4 dest, unsigned int *if_idx,
                        ip4 *nexthop)
{
    return wolfIP_route_lookup_internal(s, dest, if_idx, nexthop);
}
#endif /* WOLFIP_ENABLE_FORWARDING */
