# wolfIP on the Infineon XMC4700 Relax Kit

Bare-metal wolfIP port for the KIT_XMC47_RELAX_V1 (XMC4700-F144K2048,
Cortex-M4F at 144 MHz). All drivers come from wolfHAL: the ETH0 MAC
(Synopsys DWC GMAC 3.x, RMII), the on-board KSZ8081RNA PHY, the USIC0
UART, GPIO and SysTick. The generic `src/port/wolfHAL/wolfhal_eth.c`
bridge connects the MAC to wolfIP.

The demo gets an address over DHCP (falling back to the static address
in `config.h` after 10 s), answers ping, and runs a TCP echo server on
port 7. A lease that arrives later replaces the static address. The DHCP
client stops after its retries and starts again on the next link-up. wolfIP
does not answer ping while the client is still trying, even on the static
address; TCP works. The demo follows the PHY link: without a cable at boot the network starts on the
first link-up, and the MAC restarts at the new speed/duplex when the
cable comes back.

## Building

```
make -C src/port/xmc4700
```

The build uses the `lib/wolfHAL` submodule; point `WOLFHAL_ROOT` at
another wolfHAL tree to build against it instead.

## Flashing

The kit's on-board J-Link programs the image and carries the console
(USIC0 CH0, P1.5/P1.4, 115200 8N1) on its virtual COM port:

```
make -C src/port/xmc4700 flash
```

Set `JLINK_SERIAL=<serial>` when more than one J-Link is attached.

## Console output

```
=== wolfIP XMC4700 Relax Kit (wolfHAL) ===
Initializing wolfIP stack...
Initializing Ethernet (waiting for link)...
  MAC: 02:00:47:00:00:01
Starting DHCP client...
TCP echo server listening on port 7
Ready
  IP: 10.0.4.228
  Mask: 255.255.255.0
  GW: 10.0.4.1
```

## Notes

- The MAC address is locally administered (`02:00:47:00:00:01`). Build
  a second board on the same LAN with `EXTRA_CFLAGS=-DBOARD_MAC_LAST=0x02`,
  after a `make clean`.
- The XMC4700 has no TRNG. `wolfIP_getrandom()` is a xorshift generator
  stirred with the DWT cycle counter and SysTick phase. It covers the
  stack's non-cryptographic needs (ephemeral ports, TCP ISN, DHCP xid)
  and must not be used for key material.
- The image runs from the uncached flash alias at 0x0C000000. The ETH
  DMA descriptors and buffers, and the whole stack, live in the 128 KB
  DSRAM1.
