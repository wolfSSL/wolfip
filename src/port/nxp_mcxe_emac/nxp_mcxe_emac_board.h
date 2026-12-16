/* nxp_mcxe_emac_board.h
 *
 * Board parameters for the NXP MCX E EMAC driver (nxp_mcxe_emac.c): RMII
 * pin muxing, PHY reset pin, PHY address and crystal frequency. Defaults
 * target the FRDM-MCXE31B (LAN8741 PHY at MDIO address 0, 50 MHz RMII
 * reference clock on PTD11, reset on PTC3).
 *
 * Every value here can be overridden from CFLAGS or from a header included
 * first, so the same driver serves other MCX E31x boards.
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
#ifndef WOLFIP_NXP_MCXE_EMAC_BOARD_H
#define WOLFIP_NXP_MCXE_EMAC_BOARD_H

/* SIUL2 pad number of a port pin (PTA0 is 0, PTB0 32, ...) */
#define NXP_MCXE_EMAC_PAD(port, pin)    (32U * (port) + (pin))
#define NXP_MCXE_EMAC_PORT_A    0U
#define NXP_MCXE_EMAC_PORT_B    1U
#define NXP_MCXE_EMAC_PORT_C    2U
#define NXP_MCXE_EMAC_PORT_D    3U
#define NXP_MCXE_EMAC_PORT_E    4U

/* Pin table flags: SIUL2_MSCR input buffer, output buffer, slow slew rate */
#define NXP_MCXE_EMAC_PIN_IN    0x1U
#define NXP_MCXE_EMAC_PIN_OUT   0x2U
#define NXP_MCXE_EMAC_PIN_SLOW  0x4U
/* No input mux (SIUL2_IMCR) for the pin */
#define NXP_MCXE_EMAC_NO_IMCR   0xFFFFU

/* EMAC pins: { pad, MSCR source (SSS), flags, IMCR index, IMCR source }
 * for each RMII and MDIO signal. The IMCR index is the one of the MCX E31B
 * IOMUX attachment minus 512 (SIUL2_IMCR512 is index 0). */
#ifndef NXP_MCXE_EMAC_PINS
#define NXP_MCXE_EMAC_PINS \
    /* MDIO */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_B, 4U), 5U, \
      NXP_MCXE_EMAC_PIN_IN | NXP_MCXE_EMAC_PIN_OUT, 291U, 1U }, \
    /* MDC */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_B, 5U), 7U, \
      NXP_MCXE_EMAC_PIN_OUT, NXP_MCXE_EMAC_NO_IMCR, 0U }, \
    /* TXD0 */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_C, 2U), 5U, \
      NXP_MCXE_EMAC_PIN_OUT | NXP_MCXE_EMAC_PIN_SLOW, \
      NXP_MCXE_EMAC_NO_IMCR, 0U }, \
    /* TXD1 */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_D, 7U), 5U, \
      NXP_MCXE_EMAC_PIN_OUT | NXP_MCXE_EMAC_PIN_SLOW, \
      NXP_MCXE_EMAC_NO_IMCR, 0U }, \
    /* TX_EN */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_D, 12U), 5U, \
      NXP_MCXE_EMAC_PIN_OUT | NXP_MCXE_EMAC_PIN_SLOW, \
      NXP_MCXE_EMAC_NO_IMCR, 0U }, \
    /* RX_DV */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_C, 17U), 0U, \
      NXP_MCXE_EMAC_PIN_IN, 292U, 1U }, \
    /* RXD0 */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_C, 1U), 0U, \
      NXP_MCXE_EMAC_PIN_IN, 294U, 1U }, \
    /* RXD1 */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_C, 0U), 0U, \
      NXP_MCXE_EMAC_PIN_IN, 295U, 1U }, \
    /* RMII reference clock in */ \
    { NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_D, 11U), 0U, \
      NXP_MCXE_EMAC_PIN_IN, 296U, 1U }
#endif

/* GPIO that holds the PHY in reset while low. Set NXP_MCXE_EMAC_PHY_RESET
 * to 0 on a board without one. */
#ifndef NXP_MCXE_EMAC_PHY_RESET
#define NXP_MCXE_EMAC_PHY_RESET     1
#endif
#ifndef NXP_MCXE_EMAC_PHY_RESET_PAD
#define NXP_MCXE_EMAC_PHY_RESET_PAD NXP_MCXE_EMAC_PAD(NXP_MCXE_EMAC_PORT_C, 3U)
#endif
/* Time the reset line is held low, and the wait after release */
#ifndef NXP_MCXE_EMAC_PHY_RESET_US
#define NXP_MCXE_EMAC_PHY_RESET_US  25000U
#endif

/* MDIO address of the PHY. */
#ifndef NXP_MCXE_EMAC_PHY_ADDR
#define NXP_MCXE_EMAC_PHY_ADDR      0U
#endif

/* Crystal (FXOSC) frequency, used to work out the core and bus clocks when
 * they run from the PLL. */
#ifndef NXP_MCXE_EMAC_FXOSC_HZ
#define NXP_MCXE_EMAC_FXOSC_HZ      16000000U
#endif

#endif /* WOLFIP_NXP_MCXE_EMAC_BOARD_H */
