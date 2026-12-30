/* dwc_eqos_port.h
 *
 * STM32 C5, H5, H7 and N6 ETH settings for the DWC EQoS driver core
 * (../dwc_eqos/dwc_eqos.c).
 *
 * Copyright (C) 2024-2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 */
#ifndef WOLFIP_STM32_DWC_EQOS_PORT_H
#define WOLFIP_STM32_DWC_EQOS_PORT_H

#include <stdint.h>

/* STM32C5 (Cortex-M33) uses a DWC GMAC that is byte-for-byte identical to
 * the STM32H5: same ETH_BASE (0x40028000), same register layout, same NS
 * access model, and the same MDIO clock-range divider (CR=4) at HCLK 144MHz.
 * Alias it onto the H5 path so it reuses every H5 value and code arm. */
#if defined(STM32C5) && !defined(STM32H5)
#define STM32H5
#endif

#if !defined(STM32H5) && !defined(STM32H7) && !defined(STM32N6)
#error "Define STM32C5, STM32H5, STM32H7 or STM32N6 for stm32_eth.c"
#endif

#if defined(STM32H5)
/* Always use the NS alias of ETH on H5. Both wolfIP build modes run in
 * the Non-Secure world: TZEN=0 has no security distinction, and TZEN=1
 * runs as a NS application launched by wolfBoot (plain LDR/STR carry
 * HNONSEC=1 and would fault on a 0x5xxxxxxx access). */
#define DWC_EQOS_BASE           0x40028000UL
#define STM32_ETH_LOOPS_PER_US  64U
#elif defined(STM32H7)
#define DWC_EQOS_BASE           0x40028000UL
#define STM32_ETH_LOOPS_PER_US  120U
#define DWC_EQOS_RXQ_CTRL0      0x02U
#elif defined(STM32N6)
#define DWC_EQOS_BASE           0x58036000UL  /* ETH1 on AHB5, secure alias */
#define STM32_ETH_LOOPS_PER_US  150U
/* Both RX queues enabled: the N6 needs both DMA channels running */
#define DWC_EQOS_RXQ_CTRL0      0x0AU
/* DSL=1 skips one doubleword after each 16-byte descriptor (24-byte stride,
 * the HAL descriptor), MSS=536 */
#define DWC_EQOS_DESC_SKIP_WORDS 2
#define DWC_EQOS_CH_CTRL        0x40218U
/* The N6 does not use OSF (per CubeN6/Oryx) */
#define DWC_EQOS_TX_OSF         0
#endif

/* MDIO clock divider CR=4 (/102) for HCLK 150-250 MHz */
#define DWC_EQOS_MDIO_CR        4U

#define DWC_EQOS_RX_DESC        4U
/* One stays free: 2 frames in flight */
#define DWC_EQOS_TX_DESC        3U
#define DWC_EQOS_ALIGN          32
/* LINK_MTU rounded up to the buffer alignment; send() still takes up to
 * LINK_MTU */
#define DWC_EQOS_BUF_SIZE       ((((LINK_MTU) + DWC_EQOS_ALIGN - 1) / \
                                  DWC_EQOS_ALIGN) * DWC_EQOS_ALIGN)
#define DWC_EQOS_MAX_FRAME_LEN  (LINK_MTU)
/* The linker scripts place .eth_buffers where the ETH DMA reaches it. H5
 * TZEN=1: SRAM2, as the ETH DMA master is unprivileged. */
#define DWC_EQOS_SECTION        __attribute__((section(".eth_buffers")))
/* System bus as CubeN6: fixed bursts, AAL, BLEN4, 3 outstanding reads and
 * writes */
#define DWC_EQOS_SYSBUS         0x03031003U
#define DWC_EQOS_PBL            32U
#if defined(STM32N6)
#define DWC_EQOS_MAC_CONFIG     (EQOS_MAC_CONFIG_ACS | EQOS_MAC_CONFIG_CST | \
                                 EQOS_MAC_CONFIG_IPC | EQOS_MAC_CONFIG_PS)
#else
#define DWC_EQOS_MAC_CONFIG     (EQOS_MAC_CONFIG_ACS | EQOS_MAC_CONFIG_CST | \
                                 EQOS_MAC_CONFIG_IPC)
#endif
#define DWC_EQOS_MTL_TXQ_SIZE   2048U
#define DWC_EQOS_MTL_RXQ_SIZE   4096U
/* Some GMAC implementations need these on for the DMA to process
 * descriptors, even when polled */
#define DWC_EQOS_DMA_INT_POLLED (EQOS_DMA_INT_NI | EQOS_DMA_INT_AI | \
                                 EQOS_DMA_INT_RBU | EQOS_DMA_INT_RI | \
                                 EQOS_DMA_INT_TI)
/* N6: SWR needs REF_CLK from the PHY (the HAL waits up to 1 s) */
#define DWC_EQOS_RESET_TIMEOUT_US 100000U
/* Frame counters for stm32_eth_get_stats() */
#define DWC_EQOS_STATS          1

void stm32_eth_port_config(void);
void stm32_eth_port_start(void);
void stm32_eth_port_stop(void);
#define DWC_EQOS_PORT_CONFIG()  stm32_eth_port_config()
#define DWC_EQOS_PORT_START()   stm32_eth_port_start()
#define DWC_EQOS_PORT_STOP()    stm32_eth_port_stop()

#endif /* WOLFIP_STM32_DWC_EQOS_PORT_H */
