/* ota_fdt.h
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
 */
#ifndef AMD_VERSAL_OTA_FDT_H
#define AMD_VERSAL_OTA_FDT_H

#include <stdint.h>

/* Find a 4-byte property by name anywhere in a flattened device tree.
 * fdt must hold at least the 40-byte header and then totalsize bytes.
 * Returns 0 and the value (converted from big-endian) in *val, or -1
 * with *val unchanged. */
int ota_fdt_find_u32(const uint8_t *fdt, const char *name, uint32_t *val);

#endif /* AMD_VERSAL_OTA_FDT_H */
