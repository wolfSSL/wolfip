/* rp2040_xip.c - switch the RP2040 XIP flash interface to quad read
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
 *
 * The second-stage boot leaves the flash in single-bit 03h read mode,
 * which every SPI NOR flash understands. This moves a W25Q-compatible
 * flash to Fast Read Quad I/O (EBh) in continuous read mode: four data
 * lines and no command byte per access. It runs from RAM, since the flash
 * is unreadable while its interface is reconfigured.
 */
#include <stdint.h>

#include "rp2040.h"

#define SSI_BASE            0x18000000UL
#define SSI_CTRLR0          (SSI_BASE + 0x00UL)
#define SSI_CTRLR1          (SSI_BASE + 0x04UL)
#define SSI_SSIENR          (SSI_BASE + 0x08UL)
#define SSI_SER             (SSI_BASE + 0x10UL)
#define SSI_BAUDR           (SSI_BASE + 0x14UL)
#define SSI_SR              (SSI_BASE + 0x28UL)
#define SSI_DR0             (SSI_BASE + 0x60UL)
#define SSI_RX_SAMPLE_DLY   (SSI_BASE + 0xF0UL)
#define SSI_SPI_CTRLR0      (SSI_BASE + 0xF4UL)

#define SSI_SR_BUSY         (1UL << 0)
#define SSI_SR_TFE          (1UL << 2)
#define SSI_SR_RFNE         (1UL << 3)

/* CTRLR0: frame format (21), data frame size - 1 (16), transfer mode (8) */
#define CTRLR0_STD_8BIT     (7UL << 16)
#define CTRLR0_QUAD_READ    ((2UL << 21) | (31UL << 16) | (3UL << 8))
#define CTRLR0_STD_READ     ((31UL << 16) | (3UL << 8))
/* SPI_CTRLR0: XIP command (24), wait cycles (11), instruction length (8),
 * address length in nibbles (2), transfer type (0) */
#define SPI_CTRLR0_ADDR32   (8UL << 2)
#define SPI_CTRLR0_INST8    (2UL << 8)
#define SPI_CTRLR0_WAIT4    (4UL << 11)
#define SPI_CTRLR0_CMD_STD_ADDR_QUAD  1UL
#define SPI_CTRLR0_ALL_QUAD           2UL
#define SPI_CTRLR0_CFG_MASK           0x00FFFFFFUL
/* 03h read as set up by boot2.S */
#define SPI_CTRLR0_READ_03H 0x03000218UL
#define BAUDR_READ_03H      4UL

#define FLASH_CMD_READ_SR2  0x35UL
#define FLASH_SR2_QE        0x02UL
#define FLASH_CMD_QUAD_READ 0xEBUL
/* Mode bits after the address that keep the flash in continuous read. */
#define FLASH_MODE_CONTINUOUS 0xA0UL

#define RAMCODE __attribute__((used, noinline, section(".ramcode"), long_call))

/* Returns 0 in quad read mode. Returns -1, with the 03h mode restored,
 * when the flash does not have its Quad Enable bit set; that bit is
 * non-volatile and is deliberately not written here. */
int RAMCODE rp2040_xip_quad(uint32_t baud_div)
{
    const uint32_t quad_xip = (FLASH_MODE_CONTINUOUS << 24) |
        SPI_CTRLR0_ADDR32 | SPI_CTRLR0_WAIT4 | SPI_CTRLR0_ALL_QUAD;
    uint32_t primask;
    uint32_t sr2;
    int ret = 0;

    /* Already there, as when wolfBoot made the switch before this image.
     * Running the sequence again would send a serial command to a flash
     * that expects quad address bits. The XIP command field reads back as
     * zero, so it is left out of the comparison. */
    if (RP2040_REG(SSI_CTRLR0) == CTRLR0_QUAD_READ &&
            (RP2040_REG(SSI_SPI_CTRLR0) & SPI_CTRLR0_CFG_MASK) ==
            (quad_xip & SPI_CTRLR0_CFG_MASK))
        return 0;

    __asm__ volatile("mrs %0, primask" : "=r"(primask));
    __asm__ volatile("cpsid i");

    RP2040_REG(SSI_SSIENR) = 0;
    RP2040_REG(SSI_SER) = 1;
    RP2040_REG(SSI_BAUDR) = baud_div;
    RP2040_REG(SSI_RX_SAMPLE_DLY) = 1;
    RP2040_REG(SSI_CTRLR0) = CTRLR0_STD_8BIT;
    RP2040_REG(SSI_SSIENR) = 1;
    RP2040_REG(SSI_DR0) = FLASH_CMD_READ_SR2;
    RP2040_REG(SSI_DR0) = 0;
    while ((RP2040_REG(SSI_SR) & (SSI_SR_TFE | SSI_SR_BUSY)) != SSI_SR_TFE)
        ;
    (void)RP2040_REG(SSI_DR0);
    sr2 = RP2040_REG(SSI_DR0) & 0xFFUL;

    RP2040_REG(SSI_SSIENR) = 0;
    if ((sr2 & FLASH_SR2_QE) == 0UL) {
        RP2040_REG(SSI_BAUDR) = BAUDR_READ_03H;
        RP2040_REG(SSI_RX_SAMPLE_DLY) = 0;
        RP2040_REG(SSI_CTRLR0) = CTRLR0_STD_READ;
        RP2040_REG(SSI_SPI_CTRLR0) = SPI_CTRLR0_READ_03H;
        ret = -1;
    }
    else {
        /* One read with the command byte puts the flash into continuous
         * read mode... */
        RP2040_REG(SSI_CTRLR0) = CTRLR0_QUAD_READ;
        RP2040_REG(SSI_CTRLR1) = 0;
        RP2040_REG(SSI_SPI_CTRLR0) = SPI_CTRLR0_ADDR32 | SPI_CTRLR0_INST8 |
            SPI_CTRLR0_WAIT4 | SPI_CTRLR0_CMD_STD_ADDR_QUAD;
        RP2040_REG(SSI_SSIENR) = 1;
        RP2040_REG(SSI_DR0) = FLASH_CMD_QUAD_READ;
        RP2040_REG(SSI_DR0) = FLASH_MODE_CONTINUOUS;
        while ((RP2040_REG(SSI_SR) & (SSI_SR_TFE | SSI_SR_BUSY)) !=
                SSI_SR_TFE)
            ;
        while ((RP2040_REG(SSI_SR) & SSI_SR_RFNE) != 0UL)
            (void)RP2040_REG(SSI_DR0);
        RP2040_REG(SSI_SSIENR) = 0;
        /* ...after which every XIP access is address and mode bits only. */
        RP2040_REG(SSI_SPI_CTRLR0) = quad_xip;
    }
    RP2040_REG(SSI_SSIENR) = 1;

    __asm__ volatile("msr primask, %0" : : "r"(primask));
    return ret;
}
