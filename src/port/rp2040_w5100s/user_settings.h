/* user_settings.h - wolfSSL configuration for the RP2040 (Cortex-M0+)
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
 * TLS 1.3 server only, ECDSA P-256 certificate, no RSA or DH.
 */
#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#define SINGLE_THREADED
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_GENERAL_ALIGNMENT 4
/* The Cortex-M0+ faults on unaligned word access. */
#define WOLFSSL_USE_ALIGN
#define WOLFSSL_USER_IO
#define WOLFSSL_NO_SOCK
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_WOLFSSL_DIR

/* Single-precision math with the Thumb-1 assembly for P-256. */
#define WOLFSSL_SP_MATH
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_ARM_THUMB_ASM
#define SP_WORD_SIZE 32
#define WOLFSSL_SP_NO_3072
#define WOLFSSL_SP_NO_4096

#define WOLFSSL_TLS13
#define WOLFSSL_NO_TLS12
#define NO_OLD_TLS
#define NO_WOLFSSL_CLIENT
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_HKDF
#define NO_SESSION_CACHE

#define HAVE_ECC
#define ECC_USER_CURVES
#define ECC_TIMING_RESISTANT
#define HAVE_AESGCM
/* The bitwise GHASH of GCM_SMALL runs at 28 KiB/s on this core. */
#define GCM_TABLE_4BIT
#define HAVE_CHACHA
#define HAVE_POLY1305
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_ASN_TEMPLATE
#define WOLFSSL_BASE64_ENCODE

#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_DES3
#define NO_PSK
#define NO_PWDBASED

/* No real-time clock: certificate dates are not checked. */
#define NO_ASN_TIME

/* The Hash-DRBG is seeded from the ring oscillator's random bit, which is
 * not a certified entropy source. */
int rp2040_rand_seed(unsigned char *output, unsigned int sz);
#define CUSTOM_RAND_GENERATE_SEED rp2040_rand_seed

#ifdef WOLFCRYPT_BENCH
#define BENCH_EMBEDDED
#define WOLFSSL_USER_CURRTIME
#define NO_CRYPT_TEST
#else
#define NO_CRYPT_BENCHMARK
#define NO_CRYPT_TEST
#endif

#endif /* USER_SETTINGS_H */
