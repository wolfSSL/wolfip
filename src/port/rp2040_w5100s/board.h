/* board.h - WIZnet W5100S-EVB-Pico pin map and clock settings
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 *
 * wolfIP is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 */
#ifndef WOLFIP_W5100S_EVB_PICO_BOARD_H
#define WOLFIP_W5100S_EVB_PICO_BOARD_H

/* 12 MHz crystal. BOARD_SYS_MHZ == 12 runs clk_sys straight from it;
 * 63..133 runs PLL_SYS at 12 MHz * BOARD_SYS_MHZ with a /12 post divider. */
#define BOARD_XOSC_HZ           12000000UL
#ifndef BOARD_SYS_MHZ
#define BOARD_SYS_MHZ           125
#endif
#if (BOARD_SYS_MHZ != 12) && ((BOARD_SYS_MHZ < 63) || (BOARD_SYS_MHZ > 133))
#error "BOARD_SYS_MHZ must be 12 or 63..133 (PLL VCO range 750..1600 MHz)"
#endif
#define BOARD_SYS_HZ            ((unsigned long)BOARD_SYS_MHZ * 1000000UL)

/* Console: UART0. */
#define BOARD_UART_TX_PIN       0
#define BOARD_UART_RX_PIN       1
#ifndef BOARD_UART_BAUD
#define BOARD_UART_BAUD         115200UL
#endif

/* W5100S on SPI0 (fixed on the board). */
#define BOARD_ETH_MISO_PIN      16
#define BOARD_ETH_CS_PIN        17
#define BOARD_ETH_SCK_PIN       18
#define BOARD_ETH_MOSI_PIN      19
#define BOARD_ETH_RST_PIN       20
#define BOARD_ETH_INT_PIN       21
#ifndef BOARD_ETH_SPI_HZ
#define BOARD_ETH_SPI_HZ        33300000UL
#endif

/* Locally administered address; override per board with -DBOARD_MAC_ADDR. */
#ifndef BOARD_MAC_ADDR
#define BOARD_MAC_ADDR          { 0x02, 0x57, 0x4F, 0x51, 0x00, 0x01 }
#endif

#endif /* WOLFIP_W5100S_EVB_PICO_BOARD_H */
