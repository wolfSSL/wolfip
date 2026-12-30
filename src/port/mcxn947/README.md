# wolfIP NXP MCXN947 port

Ethernet port and demo application for the NXP FRDM-MCXN947 and FRDM-MCXN947T. The Ethernet driver sets up the ENET (Synopsys Ethernet QoS) clock and reset and the LAN8741 PHY, and runs the MAC with the shared DWC EQoS driver core in [`../dwc_eqos`](../dwc_eqos/README.md). It needs no vendor SDK. The application gets an address by DHCP and runs a TCP echo server on port 7 and, with `ENABLE_TLS=1`, a TLS 1.3 echo server on port 8443 with the X25519MLKEM768 and SecP256r1MLKEM768 key exchanges. It uses the NXP MCUXpresso SDK for the clocks, pins and console.

## Files

- `nxp_mcxn_enet.h`, `nxp_mcxn_enet.c` - the Ethernet driver: public API, build options, clock, reset, PHY and link changes.
- `dwc_eqos_port.h` - the settings of this part for the DWC EQoS core.
- `config.h` - wolfIP configuration.
- `main.c`, `syscalls.c`, `Makefile` - the application. The start-up code and linker script come from the SDK.
- `user_settings.h` - wolfSSL configuration for `ENABLE_TLS=1`. The server is `../stm32h563/tls_server.c`.

## Build

The SDK is the west workspace of [mcuxsdk-manifests](https://github.com/nxp-mcuxpresso/mcuxsdk-manifests), updated for the board (`west update_board --set board frdmmcxn947`). `MCUXPRESSO` is its `mcuxsdk` directory. Tested with SDK 26.12; older releases may not have the FRDM-MCXN947T.

```
make MCUXPRESSO=<sdk>/mcuxsdk BOARD=frdmmcxn947
```

| Variable | Default | Notes |
|---|---|---|
| `BOARD` | `frdmmcxn947` | or `frdmmcxn947t` |
| `ENABLE_TLS` | `0` | `1`: add the TLS server, with wolfSSL from `WOLFSSL_ROOT` (`../wolfssl` next to this repository) |
| `ENABLE_IRQ` | `0` | `1`: use the receive interrupt |
| `CFLAGS_EXTRA` | | e.g. `-DWOLFIP_ENABLE_DHCP=0` for the static address in `config.h` |

The image is `build/<board>/app.bin`, linked at address 0. The console is LPUART4 at 115200 baud on the on-board debug probe.

```
=== wolfIP FRDM-MCXN947T ===
PHY 0 ID 0007:c121, link up, SCSR 1058
Starting DHCP
DHCP bound: 10.0.4.137
```

The echo server answers `nc <address> 7`. For TLS, use a wolfSSL built with `--enable-mlkem --enable-curve25519`:

```
./examples/client/client -h <address> -p 8443 -v 4 -d --pqc X25519MLKEM768
```

The certificate in `../certs.h` is a test certificate; `-d` skips its verification.

## Board

| Signal | Pin | Mux |
|---|---|---|
| TX_CLK (50 MHz in) | P1_4 | ALT9 |
| TX_EN, TXD0, TXD1 | P1_5, P1_6, P1_7 | ALT9 |
| RX_DV, RXD0, RXD1 | P1_13, P1_14, P1_15 | ALT9 |
| MDC, MDIO | P1_20, P1_21 | ALT9 |

All need the input buffer enabled. The board oscillator supplies the 50 MHz RMII reference clock (solder jumper SJ27 at 1-2, the default). The driver supports the Microchip LAN8741 only: `nxp_mcxn_enet_init()` checks the PHY identifier and returns -2 for any other PHY.

The ENET DMA reads and writes system RAM (`0x20000000`), which is not cached, so the descriptor rings need no cache maintenance. They must not be in the RAMX at `0x04000000`.

Random numbers come from the EdgeLock (ELS) random generator through its registers.

## Driver options

| Define | Default | Notes |
|---|---|---|
| `NXP_MCXN_ENET_SECURE` | follows `-mcmse` | `1`: use the secure peripheral aliases |
| `NXP_MCXN_ENET_IRQ` | `0` | `1`: route `ETHERNET_IRQn` (139) to `nxp_mcxn_enet_irq_handler()` |
| `NXP_MCXN_ENET_IRQ_PRIO` | `0x80` | NVIC priority |
| `NXP_MCXN_ENET_RX_DESC`, `_TX_DESC` | `8`, `4` | descriptors, one 1536-byte buffer each |
| `NXP_MCXN_ENET_PHY_ADDR` | `0` | MDIO address of the PHY |
| `NXP_MCXN_ENET_MAC` | `{ 0x02, 0x00, 0x94, 0x70, 0x00, 0x01 }` | used when `nxp_mcxn_enet_init()` is passed `mac=NULL` |

Call `nxp_mcxn_enet_link_up()` about once a second to follow a replug: when the link comes back with another speed or duplex, it restarts the MAC to match.

At 100 Mbit/s half duplex the MAC reports late collisions and TCP is slow when both sides send at once. Links that negotiate full duplex are not affected.
