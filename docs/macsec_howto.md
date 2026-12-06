# MACsec How-To

This guide shows how to protect an Ethernet interface of wolfIP with IEEE 802.1AE MACsec using static keys, and how to test it against the Linux kernel MACsec module.

The SecY itself lives in `src/macsec/`: `macsec_secy.h` holds the frame transform, `macsec_sa.h` the Secure Channels and Secure Associations. `wolfip.h` declares the calls that attach a SecY to an interface.

## 1. What it does

Once a SecY is attached to a physical Ethernet interface:

- Every frame the interface sends is protected (GCM-AES-128 or GCM-AES-256) with the active transmit SA and leaves as EtherType 0x88E5.
- Every MACsec frame it receives is validated against the receive Secure Channel its SecTAG names, checked against that SA's replay window, and then handed to the normal ARP, IPv4, IPv6 and VLAN demultiplexing.
- EAPOL frames (EtherType 0x888E) pass in the clear in both directions, so an MKA control plane can run before any key exists.
- Until a transmit SA is active, every other outgoing frame is dropped. The port behaves like a closed 802.1X controlled port.
- Unprotected received frames are dropped unless the interface is attached with `WOLFIP_MACSEC_ACCEPT_UNPROTECTED`.
- The Ethernet filter sees a received MACsec frame both before and after it is validated, and a sent frame only before it is protected.
- The frame MTU of the interface becomes the link MTU, capped at 1514 bytes, minus `WOLFIP_MACSEC_OVERHEAD` (32 bytes: a SecTAG carrying the SCI plus the ICV). On a 1500-byte link that gives an IP MTU of 1468, the same as a Linux `macsec` device, and TCP MSS follows automatically.

A VLAN sub-interface created on a MACsec port carries its 802.1Q tag inside the protected data, which is how Linux stacks a VLAN on a `macsec` device.

Not covered yet: the stack does not drive MKA itself (see section 7), there is no extended packet numbering (XPN), and there is no offload to a MACsec PHY.

## 2. Building

MACsec needs wolfSSL with AES-GCM. The key hierarchy in `macsec_crypto.c` also needs CMAC and AES key wrap, but the datapath only uses the SecY and SA layers.

Compile `src/wolfip.c` and the application with `-DWOLFIP_ENABLE_MACSEC=1 -Isrc/macsec`: the flag declares the MACsec API in `wolfip.h`. Link `src/macsec/macsec_secy.c`, `src/macsec/macsec_sa.c` and wolfCrypt. MACsec requires `ETHERNET`.

The `make WOLFIP_ENABLE_MACSEC=1` variable only adds the MACsec module and its standalone tests to the supplicant build. It does not enable the datapath in the default `wolfip.c` objects.

In the top-level `Makefile`, `MACSEC_CFLAGS` and `MACSEC_DP_OBJ` carry these settings:

```sh
make unit-macsec                 # libcheck unit tests
make build/test-macsec-link      # TAP test binary for the kernel interop
```

### RAM

The stack keeps one `LINK_MTU` buffer for protected transmit frames and validates received frames in place. Each channel holds `MACSEC_SA_PER_SC` SAs, and each SA keeps a wolfCrypt `Aes` with its key scheduled at install. Its size depends on the GHASH table wolfSSL is built with. Measured on Cortex-M7 with an AES-GCM-only `user_settings.h`:

| wolfSSL option | `Aes` per SA |
|---|---|
| `GCM_SMALL` | 320 B |
| `GCM_TABLE_4BIT` | 832 B |
| `GCM_TABLE` | 4416 B |

To use less:

- Build wolfSSL with `GCM_TABLE_4BIT` or `GCM_SMALL` rather than `GCM_TABLE`.
- Set `MACSEC_SA_PER_SC=1` when keys are never rotated make-before-break. MKA needs the default of 2.
- Define `MACSEC_NO_AES_CACHE`. Each SA then keeps only its raw SAK (40 B on a 32-bit target), and every frame schedules the key in an `Aes` on the stack. That adds a key schedule to every frame, which costs most on short frames, and under `GCM_TABLE` also rebuilds the 4 KB table each time. The `Aes` on the stack takes as much stack in `wolfIP_poll()` as it saves per SA, 4.4 KB under `GCM_TABLE`. Define the option for every file that includes `macsec_sa.h`, `src/wolfip.c` included, since it changes the channel layout; a mixed build fails to link.

## 3. Attaching a SecY with static keys

The application owns the channels and keeps them alive while they are attached. Attach before the interface carries traffic: frames already queued above the new MTU are dropped, and a TCP connection opened earlier keeps its MSS, so its full-size segments are lost until it times out. This sets up one peer with a shared 128-bit SAK:

```c
#include "wolfip.h"
#include "macsec_sa.h"

static struct macsec_tx_sc tx;
static struct macsec_rx_sc rx;

int macsec_up(struct wolfIP *s, unsigned int if_idx,
              const uint8_t sak[16], const uint8_t peer_mac[6])
{
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    uint8_t sci[8], peer_sci[8];
    int ret;

    if (ll == NULL)
        return -WOLFIP_EINVAL;
    /* SCI = MAC address || port number 1 */
    memcpy(sci, ll->mac, 6);
    sci[6] = 0;
    sci[7] = 1;
    memcpy(peer_sci, peer_mac, 6);
    peer_sci[6] = 0;
    peer_sci[7] = 1;

    /* Static storage starts zeroed; free drops keys from an earlier call. */
    macsec_tx_sc_free(&tx);
    macsec_rx_sc_free(&rx);
    /* AN 0, encrypt, confidentiality offset 0, SCI in the SecTAG, PN 1 */
    ret = macsec_tx_sc_set_key(&tx, sak, 16, sci, 0, 1, 0, 1, 1);
    if (ret == 0) {
        /* AN 0, replay protection on, window 0, offset 0 */
        ret = macsec_rx_sc_set_key(&rx, sak, 16, peer_sci, 0, 1, 0, 0);
    }
    if (ret == 0)
        ret = wolfIP_macsec_attach(s, if_idx, &tx, &rx, 1, 0);
    if (ret != 0) {
        macsec_tx_sc_free(&tx);
        macsec_rx_sc_free(&rx);
    }
    return ret;
}
```

Each call restarts the transmit packet number at 1. Reusing a SAK would repeat AES-GCM nonces and let recorded frames replay, so pass a fresh SAK on every call, including after a reboot.

To talk to several peers in the same Connectivity Association, pass an array of receive channels, one per peer SCI. A frame whose SecTAG carries no SCI is matched by its source MAC address, or goes to the only channel when there is one.

To run AES-GCM on a hardware engine registered as a wolfCrypt crypto callback device, call `macsec_tx_sc_set_devid()` and `macsec_rx_sc_set_devid()` after `*_sc_init()` or `*_sc_free()` (with MKA, after `mka_wolfmka_init_psk()`) and before the first key is installed.

`wolfIP_macsec_detach()` returns the interface to plain Ethernet. Free the channels with `macsec_tx_sc_free()` and `macsec_rx_sc_free()` afterwards; this releases the AES contexts and zeroes the keys. A freed channel can take new keys without another `*_sc_init()`. With MKA, `mka_wolfmka_free()` frees them instead, so call it after the detach.

## 4. Rotating keys

Each channel holds up to `MACSEC_SA_PER_SC` SAs (default 2), one per Association Number, so a new key can be installed while the old one still carries traffic:

1. Install the new SAK under a fresh AN on the receive channel, and on the transmit channel. Installing does not move transmission.
2. Once the peer can receive on the new key, call `macsec_tx_sc_set_active(&tx, new_an, 1)`.
3. When the peer has moved too, delete the old SA on both channels with `macsec_tx_sc_delete_sa()` and `macsec_rx_sc_delete_sa()`.

Install and delete keys from the thread that runs `wolfIP_poll()`, or while holding the lock that serializes it, such as the FreeRTOS port's mutex.

A transmit SA stops after packet number 0xFFFFFFFF. From then on frames are dropped and counted in `out_pkts_dropped` until a new key is active.

## 5. Interoperating with Linux

`tools/macsec/run_macsec_link_test.sh` runs `build/test-macsec-link` on a TAP device inside a network namespace and puts a kernel `macsec0` on the host side of the same TAP. Ping and a TCP echo only get through if both directions are protected. Run it as root on a kernel with the `macsec` module:

```sh
make build/test-macsec-link
sudo bash tools/macsec/run_macsec_link_test.sh
```

The kernel side of that test, with `$WMAC` the wolfIP MAC address and `$SAK` the shared key:

```sh
ip link add link wtcp0 macsec0 type macsec encrypt on
ip macsec add macsec0 tx sa 0 pn 1 on key 01 $SAK
ip macsec add macsec0 rx port 1 address $WMAC
ip macsec add macsec0 rx port 1 address $WMAC sa 0 pn 1 on key 02 $SAK
ip link set macsec0 up
ip addr add 10.10.10.1/24 dev macsec0
```

The kernel enables `send_sci` by default, which matches `include_sci = 1` on the wolfIP transmit channel.

## 6. Counters

`wolfIP_macsec_get_stats()` fills a `struct wolfIP_macsec_stats` for the interface. When traffic does not get through, these counters usually point at the cause:

| Counter | Usual cause |
|---|---|
| `out_pkts_dropped` | No active transmit SA, an exhausted packet number, a crypto backend error, or a frame above the frame MTU (an ESP-wrapped one) |
| `in_pkts_no_tag` | The peer sends unprotected frames |
| `in_pkts_no_sa` | The peer's SCI or AN has no installed receive SA |
| `in_pkts_not_valid` | Different SAK, cipher suite or confidentiality offset |
| `in_pkts_late` | Replayed or reordered frames with replay protection on |
| `in_pkts_bad_tag` | Malformed SecTAG, secure data too short for an EtherType or too long for `LINK_MTU`, or a crypto backend error |

## 7. MKA

The channels are the same structures the wolfMKA adapter in `src/macsec/mka_wolfmka.h` installs keys into, and EAPOL already bypasses protection. Delivering wired EAPOL-MKA frames to the adapter and ticking it from the poll loop are not wired into the stack yet, so for now keys are installed by the application.
