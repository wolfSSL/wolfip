/* nxp_mcxe_enet_board.h
 *
 * Board parameters for the NXP MCX E247 ethernet driver (nxp_mcxe_enet.c):
 * RMII pin muxing, PHY reset pin, PHY address and oscillator frequency.
 * Defaults target the FRDM-MCXE247 (LAN8741 PHY at MDIO address 0, reset on
 * PTC3).
 *
 * Every value here can be overridden from CFLAGS or from a header included
 * first, so the same driver serves other MCX E24x boards. The PHY needs no
 * entry: the driver finds it on the MDIO bus and brings it up with the
 * clause-22 registers every PHY has (common/nxp_phy.h). Only against a link
 * partner that does not auto-negotiate does it read a PHY-specific register,
 * on a Microchip LAN8710/8720/8740/8741/8742; other PHYs then get
 * 100 Mbit/s half duplex.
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
#ifndef WOLFIP_NXP_MCXE_ENET_BOARD_H
#define WOLFIP_NXP_MCXE_ENET_BOARD_H

/* Port numbers for the pin table */
#define NXP_MCXE_PORT_A         0U
#define NXP_MCXE_PORT_B         1U
#define NXP_MCXE_PORT_C         2U
#define NXP_MCXE_PORT_D         3U
#define NXP_MCXE_PORT_E         4U

/* Pin table flags */
#define NXP_MCXE_PIN_DSE        0x1U    /* high drive strength */
#define NXP_MCXE_PIN_GPIO_OUT   0x2U    /* set the GPIO direction to output */

/* ENET pins: { port, pin, mux, flags } for each RMII and MDIO signal. The
 * transmit pads need high drive strength, and MDIO needs its GPIO direction
 * set as an output (RM 51.1). */
#ifndef NXP_MCXE_ENET_PINS
#define NXP_MCXE_ENET_PINS \
    { NXP_MCXE_PORT_B,  4U, 5U, NXP_MCXE_PIN_GPIO_OUT },  /* MDIO */          \
    { NXP_MCXE_PORT_E,  8U, 5U, NXP_MCXE_PIN_DSE },       /* MDC */           \
    { NXP_MCXE_PORT_C,  0U, 4U, 0U },                     /* RXD1 */          \
    { NXP_MCXE_PORT_C,  1U, 5U, 0U },                     /* RXD0 */          \
    { NXP_MCXE_PORT_C, 17U, 5U, 0U },                     /* RX_DV */         \
    { NXP_MCXE_PORT_D, 11U, 5U, 0U },                     /* 50 MHz ref clk */\
    { NXP_MCXE_PORT_C,  2U, 5U, NXP_MCXE_PIN_DSE },       /* TXD0 */          \
    { NXP_MCXE_PORT_D,  7U, 5U, NXP_MCXE_PIN_DSE },       /* TXD1 */          \
    { NXP_MCXE_PORT_D, 12U, 5U, NXP_MCXE_PIN_DSE }        /* TX_EN */
#endif

/* GPIO that holds the PHY in reset while low. Set NXP_MCXE_ENET_PHY_RESET
 * to 0 on a board without one. */
#ifndef NXP_MCXE_ENET_PHY_RESET
#define NXP_MCXE_ENET_PHY_RESET 1
#endif
#ifndef NXP_MCXE_ENET_PHY_RESET_PORT
#define NXP_MCXE_ENET_PHY_RESET_PORT    NXP_MCXE_PORT_C
#endif
#ifndef NXP_MCXE_ENET_PHY_RESET_PIN
#define NXP_MCXE_ENET_PHY_RESET_PIN     3U
#endif
/* Time the reset line is held low, and the wait after release */
#ifndef NXP_MCXE_ENET_PHY_RESET_US
#define NXP_MCXE_ENET_PHY_RESET_US      25000U
#endif

/* MDIO address tried first. When no PHY answers there, the driver scans
 * addresses 0-31. */
#ifndef NXP_MCXE_ENET_PHY_ADDR
#define NXP_MCXE_ENET_PHY_ADDR  0U
#endif

/* System oscillator frequency, used to work out the core clock when it
 * runs from SOSC or the SPLL. */
#ifndef NXP_MCXE_ENET_SOSC_HZ
#define NXP_MCXE_ENET_SOSC_HZ   8000000U
#endif

#endif /* WOLFIP_NXP_MCXE_ENET_BOARD_H */
