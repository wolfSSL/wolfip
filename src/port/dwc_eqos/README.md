# wolfIP DWC EQoS driver core

Shared driver core for the Synopsys DesignWare Ethernet QoS controller (DWC EQoS, GMAC 4.x and 5.x): the STM32 C5, H5, H7 and N6 ETH (`../stm32`), the NXP MCX E31B EMAC (`../nxp_mcxe_emac`) and the NXP MCXN947 ENET (`../mcxn947`). The core programs the MAC, MTL queue 0 and DMA channel 0, runs the descriptor rings and provides the wolfIP `poll()` and `send()` callbacks. The port sets up clocks, pins and the PHY, decides the link speed and duplex, and supplies the chip settings in a `dwc_eqos_port.h` on the include path.

## Files

- `dwc_eqos.h` - core API and the port settings with their defaults.
- `dwc_eqos.c` - MAC, MTL and DMA setup, descriptor rings, MDIO, `poll()`, `send()`, interrupt handler, counters.
- `dwc_eqos_regs.h` - the MAC, MTL and DMA registers and descriptor bits the core uses, at `DWC_EQOS_BASE`.

## Port

A port compiles `dwc_eqos.c` with its own directory ahead of this one on the include path, so the core includes the port's `config.h` and `dwc_eqos_port.h`. It brings the interface up with:

1. `dwc_eqos_stop()` if it was running, then the port's clocks and pins.
2. `dwc_eqos_reset(mode)`: software reset; with `DWC_EQOS_RESET_SETS_MODE` it also selects the speed and duplex while the reset runs (RMII on the MCX E samples them there). MDIO works after it.
3. PHY reset and auto-negotiation over `dwc_eqos_mdio_read()` and `dwc_eqos_mdio_write()`.
4. `dwc_eqos_start(ll, mac, mode)` with the resolved `DWC_EQOS_MODE_100M` and `DWC_EQOS_MODE_FULL` bits: fresh rings, then the MAC transmitter before the transmit DMA (ERR051222) and the receive DMA before the MAC receiver.

`dwc_eqos_set_mode()` restarts the running MAC for a link that came back with another speed or duplex.

`dwc_eqos.h` carries only the API and the settings; the port's `dwc_eqos_port.h` keeps register access and inline helpers under `#ifdef DWC_EQOS_CORE`, which only `dwc_eqos.c` defines, so an application can include `dwc_eqos.h` for the counters. The core checks at build time that `LINK_MTU` fits `DWC_EQOS_MAX_FRAME_LEN`.

The port must define `DWC_EQOS_BASE` and `DWC_EQOS_MDIO_CR` (the MDIO_Address clock range; `dwc_eqos_mdio_cr(hz)` computes it for a CSR clock), and the function `dwc_eqos_port_wait()`, which bounds every wait of the core. Everything else has a default in `dwc_eqos.h`:

| Define | Default | STM32 | MCX E | MCXN947 |
|---|---|---|---|---|
| `DWC_EQOS_RX_DESC`, `_TX_DESC` | `4`, `4` | `4`, `3` (2 frames in flight) | `8`, `8` | `8`, `4` |
| `DWC_EQOS_BUF_SIZE` | `1536` | `LINK_MTU` rounded up to 32 | `1536` | `1536` |
| `DWC_EQOS_MAX_FRAME_LEN` | buffer size | `LINK_MTU` | `1518` | `1518` |
| `DWC_EQOS_ALIGN` | `32` | `32` | `64` | `32` |
| `DWC_EQOS_SECTION` | `.bss` | `.eth_buffers` | `.bss` (DTCM) | `.bss` |
| `DWC_EQOS_DMA_ADDR(p)` | `p` | `p` | DTCM backdoor alias | `p` |
| `DWC_EQOS_DMA_MEM_OK(p, len)` | `1` | `1` | in the DTCM when the D-cache is on | in system RAM |
| `DWC_EQOS_DESC_SKIP_WORDS`, `_CH_CTRL`, `_DSL_WORDS` (skip words = DSL x DSL words) | `0`, `0`, `2` | N6: `2`, `0x40218` (DSL 1) | `0`, `0` | `0`, `0` |
| `DWC_EQOS_SYSBUS` | FB, AAL | `0x03031003` | `NXP_MCXE_EMAC_SYSBUS` | FB, AAL |
| `DWC_EQOS_PBL`, `_TX_OSF` | `8`, `1` | `32`; N6 OSF `0` | `NXP_MCXE_EMAC_PBL`, `_TX_OSF` | `8`, `1` |
| `DWC_EQOS_MAC_CONFIG` | ACS, CST | ACS, CST, IPC; N6 PS | PS, ACS, CST | PS, ACS, CST |
| `DWC_EQOS_PKT_FILTER` | `0` | `0` | pass all multicast | pass all multicast |
| `DWC_EQOS_RXQ_CTRL0` | not written | H7 `0x02`, N6 `0x0A` | `0x02` | `0x02` |
| `DWC_EQOS_MTL_TXQ_SIZE`, `_RXQ_SIZE` | whole FIFO | `2048`, `4096` | whole FIFO | whole FIFO |
| `DWC_EQOS_IRQ`, `_IRQ_HANDLER` | `0`, `dwc_eqos_irq_handler` | `0` | `NXP_MCXE_EMAC_IRQ`, `nxp_mcxe_emac_irq_handler` | `NXP_MCXN_ENET_IRQ`, `nxp_mcxn_enet_irq_handler` |
| `DWC_EQOS_IRQ_ENABLE()`, `_DISABLE()` | none | none | NVIC IRQ 105 | NVIC IRQ 139 |
| `DWC_EQOS_DMA_INT_POLLED` | `0` | NI, AI, RBU, RI, TI | `0` | `0` |
| `DWC_EQOS_PORT_CONFIG()`, `_START()`, `_STOP()` | none | HAL defaults; N6 DMA channel 1 | FPE counter masks | none |
| `DWC_EQOS_STATS`, `_CYCLES()`, `_CORE_HZ()` | `0` | `1` (frame counts) | `NXP_MCXE_EMAC_STATS`, DWT | `0` |
| `DWC_EQOS_RESET_TIMEOUT_US` | `10000` | `100000` | `10000` | `10000` |
| `DWC_EQOS_RESET_SETS_MODE` | `0` | `0` | `1` | `0` |

## Data path

- Receive: the DMA writes each frame into one ring buffer. `poll()` copies it into the wolfIP buffer and hands the descriptor back. Frames with a CRC, overflow, receive, watchdog or giant error are dropped in the same call, so that `poll()` returns 0 only when the ring is empty. A dribble-bit error alone does not drop the frame: the CRC is good, and on the STM32N6 the RMII receive path flags good frames with it after about half of MAC resets, for the whole session (the MMC alignment error counter rises while the CRC error counter stays at 0). ST is investigating a similar issue, but it is not confirmed as of 15-Dec-2026. The receive tail pointer follows the last descriptor handed back, so the DMA uses all but one descriptor of the ring; a fixed tail at the end of the ring stalled the STM32H7 receive DMA after each burst.
- Transmit: `send()` copies the frame into a ring buffer and returns while the MAC sends it; the MAC pads short frames and appends the FCS. One descriptor stays free, so a full ring is never read as empty. When the ring is full, `send()` returns `-WOLFIP_EAGAIN` at once and wolfIP retries.
- `dwc_eqos_stop()` clears the transmit DMA start bit and waits (bounded by `DWC_EQOS_STOP_TIMEOUT_US`) for the DMA to stop and MTL queue 0 to drain before the MAC transmitter turns off, so the transmit DMA never runs with TE at 0.
- A fatal bus error stops the DMA. The next `poll()` or `send()` resets the MAC and DMA and starts them again with fresh rings; `dwc_eqos_bus_errors()` counts them.
- The core does no cache maintenance: the rings and buffers must be in memory the core does not cache, or the D-cache must be off.
