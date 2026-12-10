/* user_settings.h
 *
 * wolfSSL/wolfSSH/wolfMQTT configuration for STM32H563 bare-metal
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

#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Platform / OS */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define SINGLE_THREADED
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_USER_IO           /* Use custom I/O callbacks (wolfssl_io.c) */
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER

/* Bare-metal: no system headers */
#define WOLFSSL_NO_SOCK
#define NO_WOLFSSL_DIR

/* ------------------------------------------------------------------------- */
/* Math - Portable C implementation */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_SP_MATH_ALL       /* Use SP math for all operations */
#define WOLFSSL_SP_SMALL          /* Smaller code size */
#define SP_WORD_SIZE 32           /* 32-bit platform */

/* SP ECC and RSA acceleration (uses sp_c32.c) */
#define WOLFSSL_HAVE_SP_ECC       /* SP-optimized ECC operations */
#define WOLFSSL_HAVE_SP_RSA       /* SP-optimized RSA operations */

/* Disabled when WOLFSSL_SP_NO_ASM is set */
#ifndef WOLFSSL_SP_NO_ASM
    /* Use Cortex-M assembly optimizations for SP math */
    #define WOLFSSL_SP_ARM_CORTEX_M_ASM
#endif

/* Disable TFM ASM (we use SP math instead) */
#define TFM_NO_ASM


/* ------------------------------------------------------------------------- */
/* TLS Configuration */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_TLS13
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_SNI               /* Server Name Indication - required by most servers */

/* Session */
#define NO_SESSION_CACHE          /* Save RAM - no session resumption */

/* ------------------------------------------------------------------------- */
/* Cipher Suites */
/* ------------------------------------------------------------------------- */

/* AES-GCM (primary) */
#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define WOLFSSL_AES_DIRECT

/* ChaCha20-Poly1305 (fallback for non-AES scenarios) */
#define HAVE_CHACHA
#define HAVE_POLY1305

/* SHA-2 family */
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512

/* HKDF for TLS 1.3 key derivation */
#define HAVE_HKDF

/* ------------------------------------------------------------------------- */
/* Key Exchange / Certificates */
/* ------------------------------------------------------------------------- */

/* ECC */
#define HAVE_ECC
#define ECC_USER_CURVES           /* Only enable curves we specify */
#define HAVE_ECC256               /* P-256 (secp256r1) - most common */
#define ECC_SHAMIR
#define ECC_TIMING_RESISTANT

/* Hardening options */
#define TFM_TIMING_RESISTANT
#define WC_RSA_BLINDING

/* RSA - needed for certificate verification (most servers use RSA certs) */
#define WC_RSA_PSS                /* Required for TLS 1.3 with RSA */

/* X.509 certificates */
#define WOLFSSL_ASN_TEMPLATE      /* Smaller ASN.1 code */
#define WOLFSSL_BASE64_ENCODE
#define WOLFSSL_CERT_GEN
#define WOLFSSL_CERT_EXT

/* ------------------------------------------------------------------------- */
/* Disable Unused Features */
/* ------------------------------------------------------------------------- */
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5                    /* MD5 deprecated, not needed */
#define NO_DES3
#define NO_RABBIT
#define NO_HC128
#define NO_PSK
#ifndef HAVE_PBKDF2          /* dot1x/supplicant needs PBKDF2 (wc_PBKDF2) */
#define NO_PWDBASED
#endif
#define NO_OLD_TLS                /* Disable TLS 1.0/1.1 */
#define NO_CHECK_PRIVATE_KEY      /* Save code - we trust our own keys */

/* DH not needed if using ECC */
#define NO_DH

/* ------------------------------------------------------------------------- */
/* Memory */
/* ------------------------------------------------------------------------- */

/* Use wolfSSL static memory if desired (optional)
 * For now, rely on newlib malloc from syscalls.c
 * #define WOLFSSL_STATIC_MEMORY
 * #define WOLFSSL_NO_MALLOC
 */

/* Reduce memory usage */
#define ALT_ECC_SIZE              /* Smaller ECC structs */
#define WOLFSSL_SMALL_CERT_VERIFY
#define BENCH_EMBEDDED            /* Use smaller benchmark/test buffers */

/* ------------------------------------------------------------------------- */
/* RNG */
/* ------------------------------------------------------------------------- */
#ifdef WOLFSSL_STM32_HWCRYPTO
/* ENABLE_HWCRYPTO=1 (STM32H573): AES, HASH and RNG through wolfCrypt's
 * register-level STM32 port; HMAC runs on the HASH peripheral too. The RNG
 * seeds a Hash-DRBG; main.c still sets up the HSI48 kernel clock the RNG
 * runs from. ECC stays on the SP Cortex-M
 * assembly, which completes a P-256 handshake faster than the PKA does
 * (WOLFSSL_STM32_PKA moves ECDSA sign and verify to the PKA). */
#define WOLFSSL_STM32H5
#define WOLFSSL_STM32_BARE
#define STM32_CRYPTO
#define STM32_HASH
#define STM32_RNG
#define NO_AES_192               /* the AES peripheral has no 192-bit keys */
#define HAVE_HASHDRBG
#else
/* wc_GenerateSeed is implemented in main.c using the STM32 RNG peripheral. */
#define CUSTOM_RAND_GENERATE_BLOCK custom_rand_gen_block
int custom_rand_gen_block(unsigned char* output, unsigned int sz);
#endif

/* ------------------------------------------------------------------------- */
/* Debug (uncomment for troubleshooting) */
/* ------------------------------------------------------------------------- */
/* #define DEBUG_WOLFSSL */
/* #define WOLFSSL_DEBUG_TLS */
/* #define DEBUG_WOLFSSH */       /* Enable wolfSSH debug output */

/* ------------------------------------------------------------------------- */
/* wolfSSH Settings (when ENABLE_SSH=1) */
/* ------------------------------------------------------------------------- */
#ifdef ENABLE_SSH
/* Enable wolfSSL features needed for wolfSSH */
#define WOLFSSL_WOLFSSH           /* Enable wc_SSH_KDF function */
#define WOLFSSL_KEY_GEN           /* Key generation for wolfSSH keygen */

/* Disable features not needed for basic shell */
#define WOLFSSH_NO_TIMESTAMP
#define WOLFSSH_NO_AGENT
#define WOLFSSH_NO_SFTP
#define WOLFSSH_NO_SCP

/* Bare-metal: no termios/pty support */
#define WOLFSSH_NO_TERM

/* Memory optimization - reduced for embedded */
#define WOLFSSH_SMALL_STACK
#define DEFAULT_WINDOW_SZ (4 * 1024)   /* Reduced from 16KB to 4KB */
#define DEFAULT_HIGHWATER_MARK ((DEFAULT_WINDOW_SZ * 3) / 4)
#define MAX_PACKET_SZ (DEFAULT_WINDOW_SZ + 256)
/* The advertised channel packet size has to shrink with MAX_PACKET_SZ above,
 * not stay at the wolfSSH default of 32 KB: it is what this end tells the peer
 * it can receive, and a packet that size could not be framed inside a 4 KB+256
 * wire limit. The 256 octets of headroom cover the transport framing, channel
 * header, padding and MAC (wolfSSH budgets at most 101). */
#define DEFAULT_MAX_PACKET_SZ DEFAULT_WINDOW_SZ

/* Custom I/O - we use wolfIP sockets */
#define WOLFSSH_USER_IO

/* No certificate-based auth files */
#define NO_WOLFSSH_CERTS_FROM_FILE

/* ECC key support (matches our host key) */
#define WOLFSSH_KEYGEN
#endif

/* ------------------------------------------------------------------------- */
/* wolfMQTT Settings (when ENABLE_MQTT=1) */
/* ------------------------------------------------------------------------- */
#ifdef ENABLE_MQTT
/* Non-blocking mode for integration with wolfIP event loop */
#define WOLFMQTT_NONBLOCK

/* No standard I/O available on bare-metal */
#define WOLFMQTT_NO_STDIO

/* Custom I/O callbacks - we use wolfIP sockets via wolfmqtt_io.c */
#define WOLFMQTT_USER_IO

/* Disable error strings to save space */
#define WOLFMQTT_NO_ERROR_STRINGS

/* Use TLS for secure MQTT connections */
#define ENABLE_MQTT_TLS

/* Define POSIX error codes for bare-metal */
#ifndef EWOULDBLOCK
#define EWOULDBLOCK 11
#endif
#ifndef EAGAIN
#define EAGAIN 11
#endif
#endif

/* ------------------------------------------------------------------------- */
/* wolfMQTT Broker Settings (when ENABLE_MQTT_BROKER=1) */
/* ------------------------------------------------------------------------- */
#ifdef ENABLE_MQTT_BROKER
/* Enable the broker module */
#define WOLFMQTT_BROKER

/* Use wolfIP network backend */
#define WOLFMQTT_WOLFIP

/* wolfIP provides its own TLS context via broker_tls_init(), so skip
 * BrokerTls_Init() which requires file-based cert/key paths */
#define WOLFMQTT_BROKER_CUSTOM_NET

/* Non-blocking mode for integration with wolfIP event loop */
#define WOLFMQTT_NONBLOCK

/* No standard I/O available on bare-metal */
#define WOLFMQTT_NO_STDIO

/* Custom printf for broker logging: route WBLOG through UART.
 * wolfmqtt_log() is implemented in main.c using vsnprintf + uart_puts. */
#define WOLFMQTT_CUSTOM_PRINTF
extern void wolfmqtt_log(const char *fmt, ...);
#define PRINTF(_f_, ...) wolfmqtt_log(_f_ "\n", ##__VA_ARGS__)

/* Disable error strings to save space */
#define WOLFMQTT_NO_ERROR_STRINGS

/* Static memory allocation (no malloc for broker structures) */
#define WOLFMQTT_STATIC_MEMORY

/* Use TLS for secure MQTT connections */
#define ENABLE_MQTT_TLS

/* Embedded-sized broker limits */
#define BROKER_MAX_CLIENTS         3
#define BROKER_MAX_SUBS           16
#define BROKER_RX_BUF_SZ        1024
#define BROKER_TX_BUF_SZ        1024
#define BROKER_LISTEN_BACKLOG      4
#define BROKER_MAX_RETAINED        4
#define BROKER_MAX_PAYLOAD_LEN  1024

/* Broker persistence (encrypted-at-rest flash KV) is opt-in via the
 * Makefile flag ENABLE_MQTT_BROKER_PERSIST, which defines
 * WOLFMQTT_BROKER_PERSIST{,_ENCRYPT} and the BROKER_MAX_PERSIST_* sizes on
 * the compiler command line. They are intentionally NOT defined here: the
 * port's mqtt_broker.c includes <wolfmqtt/mqtt_broker.h> before
 * <wolfssl/ssl.h> pulls in this file, so a #define here would land after
 * the broker header's persistence structs were already skipped. */

/* Broker logging: errors and info (connections, subscriptions) */
#define BROKER_LOG_LEVEL_DEFAULT   2 /* BROKER_LOG_INFO */

/* Disable optional features to save space */
#define WOLFMQTT_BROKER_NO_AUTH

/* Time abstraction: use tick counter from main loop */
extern volatile unsigned long broker_uptime_sec;
#define WOLFMQTT_BROKER_GET_TIME_S() \
    ((unsigned long)broker_uptime_sec)

/* Define POSIX error codes for bare-metal */
#ifndef EWOULDBLOCK
#define EWOULDBLOCK 11
#endif
#ifndef EAGAIN
#define EAGAIN 11
#endif
#endif /* ENABLE_MQTT_BROKER */

#ifdef __cplusplus
}
#endif

#endif /* USER_SETTINGS_H */
