# wolfIP port: WIZnet W5100S-EVB-Pico (RP2040 + W5100S)

Bare-metal wolfIP on the W5100S-EVB-Pico: an RP2040 (dual Cortex-M0+, 264 KB SRAM, 2 MB QSPI flash) with a WIZnet W5100S Ethernet controller on SPI0. No pico-sdk; the second-stage boot and the clock, GPIO, UART, SPI, flash, RNG and W5100S drivers come from [wolfHAL](https://github.com/wolfSSL/wolfHAL) (`lib/wolfHAL`), configured for this board in `boards/w5100s_evb_pico/`.

The W5100S is used as a plain Ethernet MAC/PHY (MACRAW mode). Its built-in TCP/IP offload is not used; wolfIP is the stack. The wolfHAL `w5100s_eth` driver reaches the chip through any wolfHAL SPI and GPIO driver, and wolfIP talks to it through the generic bridge in `../wolfHAL/wolfhal_eth.c`.

## Hardware

| Signal | RP2040 pin |
|---|---|
| W5100S MISO | GP16 |
| W5100S CSn | GP17 |
| W5100S SCK | GP18 |
| W5100S MOSI | GP19 |
| W5100S RSTn | GP20 |
| W5100S INTn | GP21 (not used, the driver polls) |
| Console TX / RX | GP0 / GP1 (UART0, 115200 8N1) |

## Prerequisites

- `arm-none-eabi-gcc` with newlib
- `python3` (UF2 conversion)
- The wolfHAL submodule: `git submodule update --init lib/wolfHAL`

## Quick start

```sh
make -C src/port/rp2040_w5100s
```

Hold BOOTSEL while plugging in USB and copy `app.uf2` to the `RPI-RP2` drive. The image requests a DHCP lease (static fallback 192.168.12.11 after 30 s) and serves TCP and UDP echo on port 7. Console keys: `s` statistics, `r` reset, `b` reboot into the USB loader.

## Build variants

| Option | Effect |
|---|---|
| `SPEED_TEST=1` | TCP discard on port 9 and chargen on port 19, for throughput tests |
| `RAM_CODE=1` | Run the stack from SRAM as well as the drivers (40 KB more RAM, about 1.6x the TCP throughput) |
| `OPT=-O2` | Optimization level, default `-Os` |
| `XIP_QUAD=n` | Switch the flash to quad read at `clk_sys / n` (2 or 4) at startup; needs a W25Q-compatible flash with its Quad Enable bit set, otherwise the image stays in serial read mode |
| `SYS_MHZ=n` | `clk_sys`: 12 (crystal, PLL off) or 63..133, default 125 |
| `SPI_HZ=n` | Upper limit for the W5100S SPI clock, default 33300000 |
| `ENABLE_TLS=1` | TLS 1.3 echo server on port 8443 (`WOLFSSL_ROOT`, default `../wolfssl` beside wolfip) |
| `WOLFCRYPT_BENCH=1` | `ENABLE_TLS=1` plus console key `c` to run the wolfCrypt benchmark |
| `WOLFBOOT=1` | Image for the wolfBoot BOOT partition; `make WOLFBOOT=1 factory.uf2` signs it and joins it with wolfBoot |
| `ENABLE_TFTP=1` | With `WOLFBOOT=1`: console key `t` downloads a signed image by TFTP into the UPDATE partition |
| `NET_CONSOLE=1` | Bring-up aid for a board with no UART adapter, see below |

### Network console

`NET_CONSOLE=1` adds an unauthenticated UDP service on port 9999 that takes the console keys, broadcasts the status line every 2 s, and returns the recent console text (`o`) and, under wolfBoot, the wolfBoot console text (`l`). It also arms the watchdog: an image that crashes, hangs, finds no W5100S or gets no DHCP lease reboots into the USB loader, so a board without a UART or debug probe can always be reflashed. It is a development aid and must not be enabled in a product.

## wolfBoot and firmware update

wolfBoot has a native `rp2040` target (`config/examples/rp2040.config`): wolfBoot in the first 64 KB, BOOT partition at 0x10010000, UPDATE at 0x10100000, both 960 KB. The RP2040 has no secure boot or OTP key storage, so this gives authenticated updates with rollback, not a hardware root of trust.

```sh
# in wolfBoot
cp config/examples/rp2040.config .config && make

# in wolfIP
make -C src/port/rp2040_w5100s WOLFBOOT=1 ENABLE_TFTP=1 \
    TFTP_SERVER=192.168.12.1 WOLFBOOT_ROOT=/path/to/wolfboot factory.uf2
make -C src/port/rp2040_w5100s WOLFBOOT=1 ENABLE_TFTP=1 \
    TFTP_SERVER=192.168.12.1 WOLFBOOT_ROOT=/path/to/wolfboot \
    APP_VERSION=2 signed
```

Flash `factory.uf2`, serve `app_v2_signed.bin` as `update.bin` from the TFTP server and press `t`. Each TFTP block is programmed straight into the UPDATE partition; nothing is staged in RAM. The board then resets, wolfBoot verifies the image and swaps it in, and the new image confirms itself with `wolfBoot_success()` once the network is configured. An image that fails verification is not installed, and one that never confirms is rolled back on the next reset.

## Memory usage

`arm-none-eabi-gcc` 13.2, `-Os`, default socket configuration (4 TCP and 2 UDP sockets with 6 KB buffers each way).

| Build | Flash | RAM (data + bss) |
|---|---|---|
| default | 86.7 KB | 139.5 KB |
| `RAM_CODE=1` | 87.3 KB | 179.1 KB |
| `ENABLE_TLS=1` | 236.0 KB | 140.7 KB plus heap |
| `WOLFBOOT=1 ENABLE_TFTP=1` | 91.3 KB | 177.9 KB |

The W5100S, SPI and GPIO driver code always runs from SRAM (about 3 KB): from flash it would share the 16 KB XIP cache with the stack. Most of the RAM is socket buffers; `MAX_TCPSOCKETS`, `MAX_UDPSOCKETS`, `RXBUF_SIZE` and `TXBUF_SIZE` in `config.h` can all be overridden with `EXTRA_CFLAGS`.

## Performance

Measured on the board over a 100 Mbit switch, `clk_sys` 125 MHz, SPI at 31.25 MHz. TCP figures are from a Linux host against the `SPEED_TEST=1` ports (4 s runs); RX is host to board.

| Build | TCP RX | TCP TX |
|---|---|---|
| default (stack runs from flash, serial read) | 6.7 Mbit/s | 6.5 Mbit/s |
| `XIP_QUAD=4` | 9.2 Mbit/s | 8.8 Mbit/s |
| `XIP_QUAD=2` | 10.0 Mbit/s | 9.4 Mbit/s |
| `RAM_CODE=1` | 11.0 Mbit/s | 10.4 Mbit/s |
| `RAM_CODE=1 OPT=-O2` | 11.3 Mbit/s | 10.6 Mbit/s |
| `RAM_CODE=1 OPT=-O2 SYS_MHZ=133` | 12.0 Mbit/s | 11.4 Mbit/s |

The SPI link is the limit: at 31.25 MHz every frame crosses it at 3.9 MB/s at best, and the stack then copies and checksums it on a core with no cache in front of the flash. The W5100S datasheet lists 33.3 MHz as the highest tested SPI clock.

| Item | Result |
|---|---|
| UDP echo, 1400-byte datagrams, `RAM_CODE=1` | lossless at 600 datagrams/s in three runs (6.7 Mbit/s each way) |
| TLS 1.3 handshake (ECDHE P-256, ECDSA P-256) | 505 ms |
| TLS 1.3 echo, ChaCha20-Poly1305, `RAM_CODE=1` | 1.40 Mbit/s each way |
| TFTP update download into flash | 93 KB in 1.2 s |

wolfCrypt benchmark at 125 MHz: SHA-256 914 KiB/s, ChaCha20-Poly1305 591 KiB/s, AES-128-GCM 445 KiB/s, ECDSA P-256 sign 149 ms, verify 122 ms, ECDHE 108 ms.

## Testing

Verified on a W5100S-EVB-Pico: DHCP, ping, UDP echo, the throughput runs above with zero driver resyncs, TLS 1.3 echo of 512 KB compared byte for byte, console output on UART0, and under wolfBoot a TFTP update and rejection of a tampered image. The wolfHAL drivers have their own on-target test suite in `lib/wolfHAL/tests`.

## Known limitations

- Console keys were tested over `NET_CONSOLE=1`; console output on UART0 was tested, key input on UART0 was not.
- The driver polls the W5100S; the INTn line is not used.
- The W5100S has 8 KB of receive memory. A UDP sender that outruns the SPI link loses datagrams in the chip, and the driver cannot count them.
- The random source is the RP2040 ring oscillator bit. With wolfSSL it only seeds the Hash-DRBG; it is not a certified entropy source.
- The TLS server has no real-time clock, so it is built with `NO_ASN_TIME`, and it uses the test certificate in `src/port/certs.h`.
- The second-stage boot (from the wolfHAL board) reads the flash in single-bit `03h` mode so that it works with any SPI NOR flash; quad read is the opt-in `XIP_QUAD`, which costs no RAM and recovers most of what `RAM_CODE=1` gains.
