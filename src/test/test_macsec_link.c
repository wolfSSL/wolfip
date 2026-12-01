/* test_macsec_link.c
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

/* wolfIP on a TAP device with a static-key MACsec SecY, answering ping and a
 * TCP echo on port 8. Driven by tools/macsec/run_macsec_link_test.sh. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include "config.h"
#include "wolfip.h"
#include "macsec_sa.h"
#include "macsec_test.h"

#define ECHO_PORT 8

extern int tap_init(struct wolfIP_ll_dev *dev, const char *name,
                    uint32_t host_ip);

static struct macsec_tx_sc tx_sc;
static struct macsec_rx_sc rx_sc;
static int listen_fd = -1;
static int client_fd = -1;

static void echo_cb(int fd, uint16_t event, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    uint8_t buf[1024];
    int ret;

    if (fd == listen_fd && (event & CB_EVENT_READABLE) && client_fd < 0) {
        client_fd = wolfIP_sock_accept(s, listen_fd, NULL, NULL);
        if (client_fd >= 0)
            wolfIP_register_callback(s, client_fd, echo_cb, s);
        return;
    }
    if (fd != client_fd)
        return;
    if (event & CB_EVENT_READABLE) {
        ret = wolfIP_sock_recv(s, client_fd, buf, sizeof(buf), 0);
        if (ret > 0)
            (void)wolfIP_sock_send(s, client_fd, buf, (size_t)ret, 0);
        else if (ret == 0)
            event |= CB_EVENT_CLOSED;
    }
    if (event & CB_EVENT_CLOSED) {
        (void)wolfIP_sock_close(s, client_fd);
        client_fd = -1;
    }
}

static uint64_t now_ms(void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000U + (uint64_t)tv.tv_usec / 1000U;
}

/* Keys the SecY, serves for the given time; returns the exit status. */
static int run(struct wolfIP *s, struct wolfIP_ll_dev *ll,
               const uint8_t sak[16], int seconds)
{
    struct wolfIP_macsec_stats st;
    struct wolfIP_sockaddr_in addr;
    uint8_t sci[8];
    uint8_t peer_sci[8];
    uint64_t end;
    int i;

    /* tap_init derives our MAC from the host side by flipping bit 0. */
    memcpy(sci, ll->mac, 6);
    sci[6] = 0;
    sci[7] = 1;
    memcpy(peer_sci, sci, 8);
    peer_sci[5] ^= 1;
    if (macsec_tx_sc_set_key(&tx_sc, sak, 16, sci, 0, 1, 0, 1, 1) != 0
        || macsec_rx_sc_set_key(&rx_sc, sak, 16, peer_sci, 0, 1, 0, 0) != 0
        || wolfIP_macsec_attach(s, 0, &tx_sc, &rx_sc, 1, 0) != 0) {
        fprintf(stderr, "macsec setup failed\n");
        return 2;
    }
    printf("MAC");
    for (i = 0; i < 6; i++)
        printf("%c%02x", i == 0 ? ' ' : ':', ll->mac[i]);
    printf("\n");
    fflush(stdout);

    listen_fd = wolfIP_sock_socket(s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(ECHO_PORT);
    if (listen_fd < 0
        || wolfIP_sock_bind(s, listen_fd, (struct wolfIP_sockaddr *)&addr,
                            sizeof(addr)) < 0
        || wolfIP_sock_listen(s, listen_fd, 1) < 0) {
        fprintf(stderr, "echo server setup failed\n");
        return 2;
    }
    wolfIP_register_callback(s, listen_fd, echo_cb, s);

    end = now_ms() + (uint64_t)seconds * 1000U;
    while (now_ms() < end) {
        (void)wolfIP_poll(s, now_ms());
        usleep(1000);
    }

    if (wolfIP_macsec_get_stats(s, 0, &st) != 0)
        return 1;
    printf("out_protected=%u out_dropped=%u in_ok=%u in_no_tag=%u "
           "in_not_valid=%u in_late=%u in_no_sa=%u in_bad_tag=%u\n",
           st.out_pkts_protected, st.out_pkts_dropped, st.in_pkts_ok,
           st.in_pkts_no_tag, st.in_pkts_not_valid, st.in_pkts_late,
           st.in_pkts_no_sa, st.in_pkts_bad_tag);
    return (st.in_pkts_ok > 0 && st.out_pkts_protected > 0
            && st.in_pkts_not_valid == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    struct wolfIP *s;
    struct wolfIP_ll_dev *ll;
    struct in_addr host_ip;
    uint8_t sak[16];
    int ret;

    if (argc != 3 || strlen(argv[1]) != 2 * sizeof(sak)
        || macsec_unhex(argv[1], sak, sizeof(sak)) != sizeof(sak)) {
        fprintf(stderr, "usage: %s <sak-hex-16-bytes> <seconds>\n", argv[0]);
        return 2;
    }
    wolfIP_init_static(&s);
    ll = wolfIP_getdev(s);
    inet_aton(HOST_STACK_IP, &host_ip);
    if (tap_init(ll, "wtcp0", host_ip.s_addr) < 0) {
        perror("tap init");
        return 2;
    }
    wolfIP_ipconfig_set(s, atoip4(WOLFIP_IP), atoip4("255.255.255.0"),
                        atoip4(HOST_STACK_IP));
    macsec_tx_sc_init(&tx_sc);
    macsec_rx_sc_init(&rx_sc);
    ret = run(s, ll, sak, atoi(argv[2]));
    macsec_tx_sc_free(&tx_sc);
    macsec_rx_sc_free(&rx_sc);
    return ret;
}
