# wolfIP NXP MCX E247 port

Ethernet driver for the NXP MCX E247 and the S32K148, which have the same ENET: it programs the ENET MAC and the PHY (over MDIO, with the clause-22 registers every PHY has). It can be polled or interrupt driven.

It is consumed by the wolfBoot test-app, which links wolfIP core and this driver. With networking enabled (`ENABLE_WOLFIP=1`) the test-app runs a TCP and UDP throughput server by default; the TFTP client test needs `WOLFBOOT_TEST_TFTP=1`. See [NXP MCXE247: Network test](https://github.com/wolfSSL/wolfBoot/blob/master/docs/Targets.md#nxp-mcxe247-network-test) in the wolfBoot `docs/Targets.md` for the build.

## Files

- `nxp_mcxe_enet.h` - public API and build options.
- `nxp_mcxe_enet_board.h` - board parameters: pin muxing, PHY reset pin, PHY address, oscillator frequency.
- `nxp_mcxe_enet.c` - pin setup, PHY bring-up (through `../common/nxp_phy.h`) and link wait, MAC start, descriptor rings, wolfIP poll/send callbacks, interrupt handler.
- `nxp_mcxe_enet_regs.h` - the ENET, system MPU, clock-gate, pin, SCG, NVIC and DWT registers the driver uses (from the MCXE24x Reference Manual).
- `config.h` - wolfIP compile-time configuration for this port.

## Board

`nxp_mcxe_enet_board.h` holds everything that depends on the board. Its defaults target the FRDM-MCXE247: RMII to a LAN8741A-EN PHY at MDIO address 0, 50 MHz RMII reference clock on PTD11 from the board oscillator, and PHY reset on PTC3. Each value can be overridden from CFLAGS or a header included first.

The driver finds the PHY on the MDIO bus, resets it and runs auto-negotiation with the shared NXP helper `../common/nxp_phy.h`, and reads the negotiated speed and duplex from the standard advertisement registers, so it works with any auto-negotiating clause-22 PHY; an NXP TJA110x 100BASE-T1 PHY, which does not auto-negotiate, is handled separately (see below). The other exception is a link partner that does not auto-negotiate: the PHY then links by parallel detection, which leaves the partner's abilities empty. A Microchip LAN8710, LAN8720, LAN8740, LAN8741 (on the FRDM-MCXE247) or LAN8742 reports the speed and duplex it resolved in its register 31, which the driver reads; for other PHYs it assumes 100 Mbit/s half duplex, so a partner forced to 10 Mbit/s does not work.

| Define | Default | Notes |
|---|---|---|
| `NXP_MCXE_ENET_PINS` | FRDM-MCXE247 RMII and MDIO pins | `{ port, pin, mux, flags }` entries; flags `NXP_MCXE_PIN_DSE` (high drive strength, for the transmit pads) and `NXP_MCXE_PIN_GPIO_OUT` (GPIO direction output, for MDIO) |
| `NXP_MCXE_ENET_PHY_RESET` | `1` | `0` on a board without a PHY reset GPIO |
| `NXP_MCXE_ENET_PHY_RESET_PORT`, `_PIN` | `NXP_MCXE_PORT_C`, `3` | GPIO that holds the PHY in reset while low |
| `NXP_MCXE_ENET_PHY_RESET_US` | `25000` | reset pulse, and the wait after it |
| `NXP_MCXE_ENET_PHY_ADDR` | `0` | MDIO address tried first; addresses 0-31 are scanned when no PHY answers there |
| `NXP_MCXE_ENET_SOSC_HZ` | `8000000` | system oscillator, used to work out the core clock when it runs from SOSC or the SPLL |
| `NXP_MCXE_ENET_MAC` | `{ 0x02, 0x00, 0xE2, 0x47, 0x00, 0x01 }` | in `nxp_mcxe_enet.h`; used when `nxp_mcxe_enet_init()` is passed `mac=NULL` |
| `NXP_MCXE_ENET_T1` | `0` | `1` builds the NXP TJA110x 100BASE-T1 PHY support (set by the S32K148EVB preset) |
| `NXP_MCXE_ENET_T1_MASTER` | `-1` | NXP TJA110x 100BASE-T1 PHY role: `-1` keeps the strapped role, `1` master, `0` slave |
| `NXP_MCXE_ENET_T1_MII_MODE` | `-1` | NXP TJA110x xMII mode, RMII only as the MAC is: `-1` keeps the strapped mode, `1` RMII with a 50 MHz reference clock input (on a TJA1101 or TJA1102 the clock mode is set to match, with no crystal; not tested on hardware), `2` RMII with the PHY's 25 MHz crystal and the reference clock output (on a TJA1101 or TJA1102 a clock mode set for a 50 MHz input is changed back to the crystal) |

An NXP TJA1100, TJA1101 or TJA1102 100BASE-T1 PHY (automotive Ethernet) does not auto-negotiate. With `NXP_MCXE_ENET_T1=1` the driver recognizes it by its ID, switches it to managed operation, sets its role and xMII mode over MDIO when asked to, waits for its PLL to lock and the PHY to settle, enables the link and runs the MAC at 100 Mbit/s full duplex; `nxp_mcxe_enet_link_up()` then reads the PHY's own link state, not the BMSR. One end of a 100BASE-T1 link must be master and the other slave. Only port 0 of a TJA1102 is found: port 1 has no PHY ID registers, so it is skipped even when `NXP_MCXE_ENET_PHY_ADDR` selects it.

### S32K148EVB

`NXP_MCXE_ENET_BOARD_S32K148EVB` selects the S32K148EVB (rev B) with an NXP ADTJA1101-RMII adapter on its J16 connector: the S32K148 has the same ENET as the MCX E247. The preset moves MDC to PTB5 (ALT7) and the PHY reset to PTA17, sets the TJA1101 to RMII with its own 25 MHz crystal (the EVB's 50 MHz oscillator Y500 is not fitted, so the PHY drives the reference clock on PTD11), and uses the MAC address `02:00:14:80:00:01` so it can share a network with a FRDM-MCXE247. The adapter's master/slave jumper sets the PHY role; the link partner must take the other role at 100BASE-T1.

## Build options

| Define | Default | Notes |
|---|---|---|
| `NXP_MCXE_ENET_IRQ` | `0` | `1`: the receive interrupt marks frames waiting, so `poll()` returns at once when there are none. Route ENET IRQs 74 (receive) and 75 (error) to `nxp_mcxe_enet_irq_handler()`; the transmit interrupt (73) is not enabled. |
| `NXP_MCXE_ENET_IRQ_PRIO` | `0x80` | NVIC priority of the ENET interrupts |
| `NXP_MCXE_ENET_SYSMPU` | `1` | program a system MPU region descriptor that lets the ENET bus master reach the driver's descriptors and frame buffers, and nothing else. `0`: the application sets up the system MPU. |
| `NXP_MCXE_ENET_SYSMPU_RGD` | `1` | region descriptor used (1-15), reserved for the driver |
| `NXP_MCXE_ENET_STATS` | `0` | `1`: count frames and the core cycles (DWT) spent receiving, sending, polling an empty ring and copying, and the sends refused because the transmit ring was full; read with `nxp_mcxe_enet_stats_get()`. The wolfBoot test-app throughput test uses it for its CPU breakdown. |

## Data path

wolfIP hands the driver its own buffers: `poll()` must fill the buffer it is given, and `send()` must be done with the buffer when it returns.

- Receive: the MAC DMA writes each frame into one of 8 ring buffers (1536 bytes, one frame each). `poll()` copies it into the wolfIP buffer and returns the descriptor to the MAC.
- Transmit: `send()` takes frames of up to 1514 bytes, as the MAC appends the 4-byte FCS. It copies each frame into one of 4 ring buffers, pads it to 60 bytes when short, and returns while the MAC sends it in the background. When all 4 are in use, `send()` returns `-WOLFIP_EAGAIN` at once and wolfIP retries: a queued TCP segment stays queued, and a refused ACK is sent again.

## Memory

`config.h` sets `LINK_MTU` to 1514, the largest frame the driver sends (1518 bytes on the wire with the FCS), so wolfIP rejects longer frames before it queues them. It defaults `RXBUF_SIZE` and `TXBUF_SIZE` to 1536 bytes, which allows one TCP segment in flight. Each socket carries one buffer of each, so with the 5 sockets of this configuration every extra 1536 bytes on both costs 15 KB. The wolfBoot test-app sets both to 9216 (6 segments) and places the wolfIP state, 124.5 KB, in SRAM_L.

The receive buffers must be 32-byte aligned, although the RM asks for 16: with a buffer at 16 mod 32, a UDP flood at line rate stops the receive DMA until the MAC is reset. The driver aligns the frame buffers to 64 bytes, like most other nxp enet drivers use.

Descriptors and ring buffers, and every buffer the MAC reads or writes, must be outside the code cache, e.g. in SRAM_U.

The system MPU stays enabled. At reset its region 0 gives the ENET bus master no access, so the driver adds one region descriptor that lets the ENET read and write its descriptors and frame buffers, which it keeps in one block for this.

An application that uses the ENET interrupts must place its vector table at a 1 KB aligned address.
