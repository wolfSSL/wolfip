# wolfIP NXP MCX E EMAC port

Ethernet port for the EMAC (Synopsys Ethernet QoS) of NXP MCX E parts: it sets up the EMAC clock muxes, clock gate and pins and the LAN8741 PHY (over MDIO), and runs the EMAC with the shared DWC EQoS driver core in [`../dwc_eqos`](../dwc_eqos/README.md), which the STM32 ports use too. It can be polled or interrupt driven, and needs no vendor SDK. It was written for and tested on the MCX E31B; register addresses, clocks, pins and the IRQ number follow that part. Per the MCX E3 Reference Manual (MCXEP172M160FB0RM, Rev. 5), the EMAC is also in the MCX E327 and E32B (same base address and IRQ 105), and not in the E315, E316 or E317. The driver runs on Cortex-M7_0 and uses its DTCM; the second core of the E327 and E32B is not supported.

It is consumed by the wolfBoot test-app, which links wolfIP core, this port and the DWC EQoS core. With networking enabled (`ENABLE_WOLFIP=1`) the test-app runs a TCP and UDP throughput server by default; the TFTP client test needs `WOLFBOOT_TEST_TFTP=1`. See [NXP MCXE31B: Network test](https://github.com/wolfSSL/wolfBoot/blob/master/docs/Targets.md#nxp-mcxe31b-network-test) in the wolfBoot `docs/Targets.md` for the build.

## Files

- `nxp_mcxe_emac.h` - public API and build options.
- `nxp_mcxe_emac_board.h` - board parameters: pin muxing, PHY reset pin, PHY address, crystal frequency.
- `nxp_mcxe_emac.c` - clocks, pins, PHY reset and link wait, link changes; the MAC, MTL and DMA, the descriptor rings, the wolfIP poll/send callbacks and the interrupt handler are in `../dwc_eqos/dwc_eqos.c`.
- `dwc_eqos_port.h` - the settings of this part for the DWC EQoS core: base address, ring sizes, DMA bursts, the DTCM address translation, the interrupt.
- `nxp_mcxe_emac_regs.h` - the EMAC base, MC_ME, MC_CGM, PLL, DCM_GPR, SIUL2, NVIC, SCB and DWT registers the port uses (from the MCX E3 Reference Manual, MCXEP172M160FB0RM Rev. 5).
- `config.h` - wolfIP compile-time configuration for this port.

## Board

`nxp_mcxe_emac_board.h` holds everything that depends on the board. Its defaults target the FRDM-MCXE31B: RMII to a LAN8741A-EN PHY at MDIO address 0, 50 MHz RMII reference clock on PTD11 from the board oscillator, and PHY reset on PTC3. Each value can be overridden from CFLAGS or a header included first.

The driver supports the Microchip LAN8741 only: `nxp_mcxe_emac_init()` checks the PHY identifier and returns -2 for any other PHY. It reads the speed and duplex the PHY resolved from the LAN8741's special control/status register (31), which also covers a link partner that does not auto-negotiate.

The driver runs the link at 100 Mbit/s only. On the FRDM-MCXE31B the EMAC received no frames over RMII at 10 Mbit/s, with the MAC set for 10 Mbit/s and the MAC clocks either divided by 20 (2.5 MHz) or left at 25 MHz; NXP lists the same limit for the ENET_QOS of the i.MX RT1170 (ERR050539, "ENET_QOS does not support RMII 10Mbps mode"). A link that the PHY resolves at 10 Mbit/s is reported down by `nxp_mcxe_emac_link_up()`.

Without link, `nxp_mcxe_emac_init()` blocks for up to about 7 s: the PHY reset and the start of auto-negotiation wait up to about 1 s each, then the link wait up to 5 s. `poll()` and `send()` do not read the PHY: call `nxp_mcxe_emac_link_up()` periodically (e.g. once a second) to follow a replug. When the link comes back at 100 Mbit/s with another duplex, it restarts the MAC to match, dropping the frames in the rings.

| Signal | Pad | Mux |
|---|---|---|
| MDIO | PTB4 | ALT5, IMCR 291 |
| MDC | PTB5 | ALT7 |
| TXD0, TXD1, TX_EN | PTC2, PTD7, PTD12 | ALT5 |
| RXD0, RXD1, RX_DV | PTC1, PTC0, PTC17 | input, IMCR 294, 295, 292 |
| REF_CLK (50 MHz in) | PTD11 | input, IMCR 296 |
| PHY reset | PTC3 | GPIO, active low (`NXP_MCXE_EMAC_PHY_RESET=0`: none) |

The EMAC receive and transmit clocks (MC_CGM muxes 7 and 8) run from the reference clock pin, divided by 2 (25 MHz), as is the timestamp clock (mux 9). `DCM_GPR.DCMRWF1[MAC_CONF_SEL]` selects RMII before the EMAC is reset. The MDIO clock divider follows AIPS_PLAT_CLK, which the driver reads back from MC_CGM, the PLL (including a fractional divider) and the FIRC divider before each MDIO transfer; its timeouts follow the core clock, read the same way, so the application may change the clocks after init. Stop the MAC with `nxp_mcxe_emac_stop()` first, and call `nxp_mcxe_emac_init()` again afterwards.

| Define | Default | Notes |
|---|---|---|
| `NXP_MCXE_EMAC_PINS` | FRDM-MCXE31B pins above | pin table: pad, MSCR source, flags, IMCR index and source (`nxp_mcxe_emac_board.h`) |
| `NXP_MCXE_EMAC_PHY_RESET`, `_PAD`, `_US` | `1`, PTC3, `25000` | PHY reset GPIO and the time it is held low (`nxp_mcxe_emac_board.h`) |
| `NXP_MCXE_EMAC_PHY_ADDR` | `0` | MDIO address of the PHY (`nxp_mcxe_emac_board.h`) |
| `NXP_MCXE_EMAC_FXOSC_HZ` | `16000000` | crystal, used to work out the core and bus clocks when they run from the PLL (`nxp_mcxe_emac_board.h`) |
| `NXP_MCXE_EMAC_MAC` | `{ 0x02, 0x00, 0xE3, 0x1B, 0x00, 0x01 }` | used when `nxp_mcxe_emac_init()` is passed `mac=NULL` |

## Build options

| Define | Default | Notes |
|---|---|---|
| `NXP_MCXE_EMAC_IRQ` | `0` | `1`: the receive interrupt marks frames waiting, so `poll()` returns at once when there are none. Route EMAC IRQ 105 (the common line, which carries the DMA channel events) to `nxp_mcxe_emac_irq_handler()`. The transmit interrupt is not used. |
| `NXP_MCXE_EMAC_IRQ_PRIO` | `0x80` | NVIC priority of the EMAC interrupt |
| `NXP_MCXE_EMAC_RX_DESC` | `8` | receive descriptors, one 1536-byte buffer each; 8 hold a 6-segment TCP window. |
| `NXP_MCXE_EMAC_TX_DESC` | `8` | transmit descriptors, one 1536-byte buffer each; at most `NXP_MCXE_EMAC_TX_DESC - 1` frames are queued, so a full ring keeps one free. |
| `NXP_MCXE_EMAC_PBL` | `8` | DMA burst length in beats. |
| `NXP_MCXE_EMAC_SYSBUS` | `0x1001` | `DMA_SysBus_Mode`: fixed, address-aligned bursts (FB, AAL), slightly faster on transmit than the reset value 0 |
| `NXP_MCXE_EMAC_TX_OSF` | `1` | transmit DMA operates on the second frame. |
| `NXP_MCXE_EMAC_STATS` | `0` | `1`: count frames and the core cycles (DWT) spent receiving, sending, polling an empty ring, copying, and the sends refused because the transmit ring was full; read with `dwc_eqos_stats_get()` (`dwc_eqos.h`). The wolfBoot test-app throughput test uses it for its CPU breakdown. |

## Data path

wolfIP hands the driver its own buffers: `poll()` must fill the buffer it is given, and `send()` must be done with the buffer when it returns.

- Receive: the DMA writes each frame into one of the receive ring buffers (8 by default, 1536 bytes, one frame each, FCS stripped). `poll()` copies it into the wolfIP buffer and hands the descriptor back to the DMA. Frames with an error status are dropped in the same call, so that `poll()` returns 0 only when the ring is empty.
- Transmit: `send()` takes frames of up to 1518 bytes (a VLAN-tagged frame), as the MAC appends the 4-byte FCS. It copies each frame into one of the transmit ring buffers (8 by default) and returns while the MAC sends it in the background; the MAC pads short frames. When all are in use, `send()` returns `-WOLFIP_EAGAIN` at once and wolfIP retries: a queued TCP segment stays queued, and a refused ACK is sent again.
- `nxp_mcxe_emac_stop()` lets a frame in flight finish before it turns the MAC transmitter off.
- A fatal bus error stops the EMAC DMA. The next `poll()` or `send()` resets the MAC and DMA and starts them again with fresh rings, dropping the frames that were in them; `nxp_mcxe_emac_bus_errors()` counts these errors.

## Memory

The descriptor rings and frame buffers (25 KB by default, the `.bss` of `dwc_eqos.c`) must be in the CM7_0 DTCM. The core does not cache the DTCM, and the EMAC DMA reaches it through its backdoor port (`0x21000000`), so the driver does no cache maintenance. `nxp_mcxe_emac_init()` returns -5 when the D-cache is on and the buffers are elsewhere. The wolfIP buffers need no special placement: only the core reads and writes them.

`config.h` sets `LINK_MTU` to 1518, the largest frame the driver sends, so wolfIP rejects longer frames before it queues them. It defaults `RXBUF_SIZE` and `TXBUF_SIZE` to 1536 bytes, which allows one TCP segment in flight. The wolfBoot test-app sets both to 9216 (6 segments) and places the wolfIP state in SRAM.

An application that uses the EMAC interrupt must place its vector table at a 1 KB aligned address.
