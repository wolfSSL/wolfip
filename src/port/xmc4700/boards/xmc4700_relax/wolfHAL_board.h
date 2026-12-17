/* wolfHAL_board.h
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

#ifndef WOLFHAL_BOARD_H
#define WOLFHAL_BOARD_H

#include <stdint.h>
#include <stddef.h>
#include <wolfHAL/wolfHAL.h>
#include <wolfHAL/platform/infineon/xmc4700.h>
#include <wolfHAL/eth_phy/ksz8081_eth_phy.h>

/* XMC4700 Relax Kit: 12 MHz crystal, fCPU = fPERIPH = 144 MHz */
#define BOARD_OSC_HZ 12000000
#define BOARD_CPU_HZ 144000000

enum {
    LED_PIN,
    UART_TX_PIN,
    UART_RX_PIN,
    ETH_MDIO_PIN,
    ETH_MDC_PIN,
    ETH_TX_EN_PIN,
    ETH_TXD0_PIN,
    ETH_TXD1_PIN,
    ETH_RXD0_PIN,
    ETH_RXD1_PIN,
    ETH_RXER_PIN,
    ETH_REF_CLK_PIN,
    ETH_CRS_DV_PIN,
    PIN_COUNT,
};

extern whal_Timeout g_whalTimeout;
extern whal_Timeout g_whalPhyTimeout;

#define g_whalEth     (*(whal_Eth *)&whal_Xmc4_Eth_Dev)
#define g_whalEthPhy  (*(whal_EthPhy *)&whal_Ksz8081_Dev)
#define g_whalUart    (*(whal_Uart *)&whal_Xmc4_Uart_Dev)

#define BOARD_ETH_PHY_ADDR      0
#define BOARD_ETH_TX_DESC_COUNT 4
#define BOARD_ETH_RX_DESC_COUNT 4
#define BOARD_ETH_TX_BUF_SIZE   1536
#define BOARD_ETH_RX_BUF_SIZE   1536

extern whal_Xmc4_Eth_Desc ethTxDescs[BOARD_ETH_TX_DESC_COUNT];
extern whal_Xmc4_Eth_Desc ethRxDescs[BOARD_ETH_RX_DESC_COUNT];
extern uint8_t ethTxBufs[BOARD_ETH_TX_DESC_COUNT * BOARD_ETH_TX_BUF_SIZE];
extern uint8_t ethRxBufs[BOARD_ETH_RX_DESC_COUNT * BOARD_ETH_RX_BUF_SIZE];

#define WHAL_CFG_XMC4_GPIO_DEV { \
    .base = WHAL_XMC4700_GPIO_BASE, \
    .cfg = (void *)&(const whal_Xmc4_Gpio_Cfg){ \
        .pinCfg = (const whal_Xmc4_Gpio_PinCfg[PIN_COUNT]){ \
            /* LED1 on P5.9, active high */ \
            [LED_PIN] = WHAL_XMC4_GPIO_PIN(5, 9, \
                WHAL_XMC4_GPIO_MODE_OUTPUT, 0, \
                WHAL_XMC4_GPIO_STRENGTH_MEDIUM), \
            /* USIC0 CH0 to the J-Link virtual COM port: */ \
            /* TX P1.5 (ALT2), RX P1.4 (DX0B) */ \
            [UART_TX_PIN] = WHAL_XMC4_GPIO_PIN(1, 5, \
                WHAL_XMC4_GPIO_MODE_ALT(2), 1, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_SOFT), \
            [UART_RX_PIN] = WHAL_XMC4_GPIO_PIN(1, 4, \
                WHAL_XMC4_GPIO_MODE_INPUT_PULLUP, 0, 0), \
            /* ETH0 RMII to the KSZ8081: MDIO is under ETH hardware */ \
            /* control, the outputs are ALT1 */ \
            [ETH_MDIO_PIN] = WHAL_XMC4_GPIO_PIN(2, 0, \
                WHAL_XMC4_GPIO_MODE_HW0, 0, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_SHARP), \
            [ETH_MDC_PIN] = WHAL_XMC4_GPIO_PIN(2, 7, \
                WHAL_XMC4_GPIO_MODE_ALT(1), 0, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_MEDIUM), \
            [ETH_TX_EN_PIN] = WHAL_XMC4_GPIO_PIN(2, 5, \
                WHAL_XMC4_GPIO_MODE_ALT(1), 0, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_MEDIUM), \
            [ETH_TXD0_PIN] = WHAL_XMC4_GPIO_PIN(2, 8, \
                WHAL_XMC4_GPIO_MODE_ALT(1), 0, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_MEDIUM), \
            [ETH_TXD1_PIN] = WHAL_XMC4_GPIO_PIN(2, 9, \
                WHAL_XMC4_GPIO_MODE_ALT(1), 0, \
                WHAL_XMC4_GPIO_STRENGTH_STRONG_MEDIUM), \
            [ETH_RXD0_PIN] = WHAL_XMC4_GPIO_PIN(2, 2, \
                WHAL_XMC4_GPIO_MODE_INPUT, 0, 0), \
            [ETH_RXD1_PIN] = WHAL_XMC4_GPIO_PIN(2, 3, \
                WHAL_XMC4_GPIO_MODE_INPUT, 0, 0), \
            [ETH_RXER_PIN] = WHAL_XMC4_GPIO_PIN(2, 4, \
                WHAL_XMC4_GPIO_MODE_INPUT, 0, 0), \
            [ETH_REF_CLK_PIN] = WHAL_XMC4_GPIO_PIN(15, 8, \
                WHAL_XMC4_GPIO_MODE_INPUT, 0, 0), \
            [ETH_CRS_DV_PIN] = WHAL_XMC4_GPIO_PIN(15, 9, \
                WHAL_XMC4_GPIO_MODE_INPUT, 0, 0), \
        }, \
        .pinCount = PIN_COUNT, \
    }, \
}

#define WHAL_CFG_XMC4_UART_DEV { \
    .base = WHAL_XMC4700_USIC0_CH0_BASE, \
    .cfg = (void *)&(const whal_Xmc4_Uart_Cfg){ \
        .clockHz = BOARD_CPU_HZ, \
        .baud    = 115200, \
        .rxSel   = WHAL_XMC4_UART_DX0B, \
        .timeout = &g_whalTimeout, \
    }, \
}

/* Places the flash erase/program routine in RAM; the linker script must put
 * .ramfunc there. */
#define WHAL_CFG_XMC4_FLASH_RAMFUNC \
    __attribute__((section(".ramfunc"), noinline))

#define WHAL_CFG_XMC4_FLASH_DEV { \
    .base = WHAL_XMC4700_FLASH_BASE, \
    .cfg  = (void *)&(const whal_Xmc4_Flash_Cfg){ \
        .startAddr = WHAL_XMC4700_FLASH_BASE, \
        .size      = WHAL_XMC4700_FLASH_SIZE, \
    }, \
}

/* Locally administered MAC; override with -DBOARD_MAC_LAST=0xNN for a
 * second board on the same LAN. */
#ifndef BOARD_MAC_LAST
#define BOARD_MAC_LAST 0x01
#endif

#define WHAL_CFG_XMC4_ETH_DEV { \
    .base    = WHAL_XMC4700_ETH0_BASE, \
    .macAddr = {0x02, 0x00, 0x47, 0x00, 0x00, BOARD_MAC_LAST}, \
    .cfg     = (void *)&(const whal_Xmc4_Eth_Cfg){ \
        .txDescs     = ethTxDescs, \
        .txBufs      = ethTxBufs, \
        .txDescCount = BOARD_ETH_TX_DESC_COUNT, \
        .txBufSize   = BOARD_ETH_TX_BUF_SIZE, \
        .rxDescs     = ethRxDescs, \
        .rxBufs      = ethRxBufs, \
        .rxDescCount = BOARD_ETH_RX_DESC_COUNT, \
        .rxBufSize   = BOARD_ETH_RX_BUF_SIZE, \
        .conBase     = WHAL_XMC4700_ETH0_CON, \
        /* RXD0 P2.2, RXD1 P2.3, RXER P2.4: A; REF_CLK P15.8, */ \
        /* CRS_DV P15.9: C; MDIO P2.0: B */ \
        .con = WHAL_XMC4_ETH_CON_RXD0(0) | WHAL_XMC4_ETH_CON_RXD1(0) | \
               WHAL_XMC4_ETH_CON_RXER(0) | WHAL_XMC4_ETH_CON_CLK_RMII(2) | \
               WHAL_XMC4_ETH_CON_CRS_DV(2) | WHAL_XMC4_ETH_CON_MDIO(1) | \
               WHAL_XMC4_ETH_CON_RMII, \
        .mdioCr      = 0, /* fETH 72 MHz -> MDC = 72/42 ~= 1.7 MHz */ \
        .timeout     = &g_whalTimeout, \
    }, \
}

#define WHAL_CFG_KSZ8081_DEV { \
    .eth  = NULL, \
    .addr = BOARD_ETH_PHY_ADDR, \
    .cfg  = (void *)&(const whal_Ksz8081_Cfg){ \
        .timeout = &g_whalPhyTimeout, \
    }, \
}

#define WHAL_CFG_SYSTICK_DEV { \
    .base = WHAL_CORTEX_M4_SYSTICK_BASE, \
    .cfg  = (void *)&(const whal_SysTick_Cfg){ \
        .cyclesPerTick = BOARD_CPU_HZ / 1000, \
        .clkSrc  = WHAL_SYSTICK_CLKSRC_SYSCLK, \
        .tickInt = WHAL_SYSTICK_TICKINT_ENABLED, \
    }, \
}

whal_Error board_init(void);
uint64_t board_get_tick(void);
void board_led_set(int on);

#endif /* WOLFHAL_BOARD_H */
