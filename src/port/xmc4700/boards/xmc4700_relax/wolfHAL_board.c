/* wolfHAL_board.c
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

#include <stdint.h>
#include "wolfHAL_board.h"

static volatile uint64_t g_tick;

void SysTick_Handler(void)
{
    g_tick++;
}

uint64_t board_get_tick(void)
{
    return g_tick;
}

whal_Timeout g_whalTimeout = {
    .timeoutTicks = 1000,
    .GetTick = board_get_tick,
};

/* The PHY reset wait polls over MDIO, and every MDIO transfer restarts the
 * MAC's timeout, so the PHY needs its own. */
whal_Timeout g_whalPhyTimeout = {
    .timeoutTicks = 1000,
    .GetTick = board_get_tick,
};

/* ETH DMA descriptor rings and frame buffers, in DSRAM1 */
whal_Xmc4_Eth_Desc ethTxDescs[BOARD_ETH_TX_DESC_COUNT]
    __attribute__((aligned(16)));
whal_Xmc4_Eth_Desc ethRxDescs[BOARD_ETH_RX_DESC_COUNT]
    __attribute__((aligned(16)));
uint8_t ethTxBufs[BOARD_ETH_TX_DESC_COUNT * BOARD_ETH_TX_BUF_SIZE]
    __attribute__((aligned(4)));
uint8_t ethRxBufs[BOARD_ETH_RX_DESC_COUNT * BOARD_ETH_RX_BUF_SIZE]
    __attribute__((aligned(4)));

#define SCB_CCR (*(volatile uint32_t *)0xE000ED14)
#define SCB_CCR_UNALIGN_TRP (1UL << 3)

/* PFLASH access time is 22 ns: 4 wait states at 144 MHz */
#define BOARD_FLASH_WAIT_STATES 4

void board_led_set(int on)
{
    (void)whal_Gpio_Set(WHAL_INTERNAL_DEV, LED_PIN, on ? 1 : 0);
}

whal_Error board_init(void)
{
    whal_Error err;

    /* The boot ROM sets CCR.UNALIGN_TRP; GCC emits unaligned LDR/STR */
    SCB_CCR &= ~SCB_CCR_UNALIGN_TRP;

    err = whal_Xmc4_Flash_Ext_SetWaitStates(BOARD_FLASH_WAIT_STATES);
    if (err)
        return err;

    /* 12 MHz / 2 * 48 = 288 MHz VCO, fPLL = fSYS = 288 MHz / 2 */
    err = whal_Xmc4_Clock_EnablePll(&(whal_Xmc4_Clock_PllCfg){
        .oscHz = BOARD_OSC_HZ, .ndiv = 47, .pdiv = 1, .k2div = 1,
        .sysdiv = 0,
    });
    if (err)
        return err;

    err = whal_Xmc4_Clock_EnablePeriph(WHAL_XMC4_PERIPH_USIC0);
    if (err)
        return err;

    err = whal_Xmc4_Clock_EnableEthClock();
    if (err)
        return err;

    err = whal_Xmc4_Clock_EnablePeriph(WHAL_XMC4_PERIPH_ETH0);
    if (err)
        return err;

    err = whal_Timer_Init(WHAL_INTERNAL_DEV);
    if (err)
        return err;

    err = whal_Timer_Start(WHAL_INTERNAL_DEV);
    if (err)
        return err;

    err = whal_Uart_Init(WHAL_INTERNAL_DEV);
    if (err)
        return err;

    /* After the UART: an unconfigured channel drives its TX pin low */
    err = whal_Gpio_Init(WHAL_INTERNAL_DEV);
    if (err)
        return err;

    err = whal_Eth_Init(WHAL_INTERNAL_DEV);
    if (err)
        return err;

    return whal_EthPhy_Init(WHAL_INTERNAL_DEV);
}
