/* wolfHAL_board.h
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * wolfHAL board configuration for the WIZnet W5100S-EVB-Pico (RP2040 with
 * a W5100S on SPI0)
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

#ifndef WOLFHAL_BOARD_H
#define WOLFHAL_BOARD_H

#include <stdint.h>
#include <stddef.h>
#include <wolfHAL/wolfHAL.h>
#include <wolfHAL/platform/raspberrypi/rp2040.h>
#include <wolfHAL/eth/w5100s_eth.h>
#include <wolfHAL/eth_phy/w5100s_eth_phy.h>
#include <wolfHAL/watchdog/rp2040_watchdog.h>
#include "board.h"

extern whal_Uart g_whalUart;
extern whal_Uart g_whalUartPoll;
extern whal_Spi g_whalSpi;
extern whal_Spi_ComCfg g_whalEthSpiComCfg;
extern whal_Timeout g_whalTimeout;
extern whal_Timeout g_whalEthTimeout;

enum {
    UART_TX_PIN,
    UART_RX_PIN,
    ETH_MISO_PIN,
    ETH_CS_PIN,
    ETH_SCK_PIN,
    ETH_MOSI_PIN,
    ETH_RST_PIN,
    ETH_INT_PIN,
    PIN_COUNT,
};

#define BOARD_GPIO_DEV     WHAL_INTERNAL_DEV
#define BOARD_UART_DEV     (&g_whalUart)
#define BOARD_FLASH_DEV    ((whal_Flash *)&whal_Rp2040_Flash_Dev)
#define BOARD_RNG_DEV      WHAL_INTERNAL_DEV
#define BOARD_ETH_DEV      ((whal_Eth *)&whal_W5100s_Eth_Dev)
#define BOARD_ETH_PHY_DEV  ((whal_EthPhy *)&whal_W5100s_EthPhy_Dev)

#define WHAL_CFG_RP2040_GPIO_DEV { \
    .base = WHAL_RP2040_GPIO_BASE, \
    .cfg = (void *)&(const whal_Rp2040_Gpio_Cfg){ \
        .pinCfg = (const whal_Rp2040_Gpio_PinCfg[PIN_COUNT]){ \
            [UART_TX_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_UART_TX_PIN, \
                WHAL_RP2040_GPIO_FUNC_UART, 0, WHAL_RP2040_GPIO_PULL_NONE, 0), \
            [UART_RX_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_UART_RX_PIN, \
                WHAL_RP2040_GPIO_FUNC_UART, 0, WHAL_RP2040_GPIO_PULL_UP, 0), \
            [ETH_MISO_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_MISO_PIN, \
                WHAL_RP2040_GPIO_FUNC_SPI, 0, WHAL_RP2040_GPIO_PULL_NONE, 0), \
            /* Chip select and reset idle high */ \
            [ETH_CS_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_CS_PIN, \
                WHAL_RP2040_GPIO_FUNC_SIO, WHAL_RP2040_GPIO_DIR_OUT, \
                WHAL_RP2040_GPIO_PULL_NONE, 1), \
            [ETH_SCK_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_SCK_PIN, \
                WHAL_RP2040_GPIO_FUNC_SPI, 0, WHAL_RP2040_GPIO_PULL_NONE, 0), \
            [ETH_MOSI_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_MOSI_PIN, \
                WHAL_RP2040_GPIO_FUNC_SPI, 0, WHAL_RP2040_GPIO_PULL_NONE, 0), \
            [ETH_RST_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_RST_PIN, \
                WHAL_RP2040_GPIO_FUNC_SIO, WHAL_RP2040_GPIO_DIR_OUT, \
                WHAL_RP2040_GPIO_PULL_NONE, 1), \
            [ETH_INT_PIN] = WHAL_RP2040_GPIO_PIN(BOARD_ETH_INT_PIN, \
                WHAL_RP2040_GPIO_FUNC_SIO, WHAL_RP2040_GPIO_DIR_IN, \
                WHAL_RP2040_GPIO_PULL_UP, 0), \
        }, \
        .pinCount = PIN_COUNT, \
    }, \
}

#define WHAL_CFG_RP2040_FLASH_DEV { \
    /* .driver: direct API mapping */ \
    .cfg = (void *)&(const whal_Rp2040_Flash_Cfg){ \
        .startAddr = 0x10000000, \
        .size      = 0x200000, \
    }, \
}

/* The ROSC random bit is not a certified entropy source. */
#define WHAL_CFG_RP2040_RNG_DEV { \
    .base = WHAL_RP2040_ROSC_BASE, \
    .cfg  = (void *)&(const whal_Rp2040_Rng_Cfg){ \
        .maxPairs = 1000, \
    }, \
}

/* MACRAW with the chip's MAC filter off: wolfIP filters in software, which
 * keeps multicast and IPv6 working. */
#define WHAL_CFG_W5100S_ETH_DEV { \
    .macAddr = BOARD_MAC_ADDR, \
    .cfg     = (void *)&(const whal_W5100s_Eth_Cfg){ \
        .spiDev    = &g_whalSpi, \
        .spiComCfg = &g_whalEthSpiComCfg, \
        .gpioDev   = WHAL_INTERNAL_DEV, \
        .csPin     = ETH_CS_PIN, \
        .timeout   = &g_whalEthTimeout, \
    }, \
}

#define WHAL_CFG_W5100S_ETH_PHY_DEV { \
    .eth = WHAL_INTERNAL_DEV, \
}

/* Only the tick is used; the watchdog itself is not enabled. */
#define WHAL_CFG_RP2040_WATCHDOG_DEV { \
    .base = WHAL_RP2040_WATCHDOG_BASE, \
    .cfg  = (void *)&(const whal_Rp2040_Watchdog_Cfg){ \
        .timeoutUs = 1000000, \
    }, \
}

/* Clocks, pins, UART0, SPI0, flash, RNG and the W5100S. 0 on success. */
int board_init(void);

/* Milliseconds since reset, from the RP2040 TIMER. */
uint64_t board_get_tick(void);

/* SPI0 clock the PL022 divider gives for BOARD_ETH_SPI_HZ. */
uint32_t board_spi_hz(void);

#endif /* WOLFHAL_BOARD_H */
