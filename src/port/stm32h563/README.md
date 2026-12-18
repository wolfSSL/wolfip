# wolfIP STM32H563 Port

This directory contains a bare-metal port of wolfIP for the STM32H563 microcontroller, featuring an Ethernet driver and TCP/IP echo server example.

## Quick Start

1. **Build with all features:**
   ```bash
   cd src/port/stm32h563
   CC=arm-none-eabi-gcc OBJCOPY=arm-none-eabi-objcopy \
   make ENABLE_HTTPS=1 ENABLE_SSH=1 ENABLE_MQTT_BROKER=1
   ```

2. **Flash to board:**
   ```bash
   openocd -f interface/stlink-dap.cfg -f target/stm32h5x.cfg \
       -c "program app.elf verify reset exit"
   ```

3. **Monitor UART output** (115200 baud on /dev/ttyACM0):
   ```bash
   screen /dev/ttyACM0 115200
   ```
   Get the device IP address from the DHCP output.

4. **Test features** (replace `<device-ip>` with IP from step 3):
   ```bash
   # TCP Echo
   echo "Hello" | nc <device-ip> 7

   # HTTPS Web
   curl -k https://<device-ip>/

   # SSH (password: wolfip)
   ssh admin@<device-ip>

   # MQTT Broker (TLS on port 8883) — using wolfMQTT mqttclient
   mqttclient -h <device-ip> -p 8883 -t -A /tmp/wolfip_cert.pem \
       -n "test/hello" -m "Hello MQTT!" -x
   ```

## Hardware Requirements

- STM32H563 development board (e.g., NUCLEO-H563ZI)
- Ethernet connection (RMII interface)
- ST-LINK debugger (built-in on NUCLEO boards)
- USB cable for serial output

### STM32H573I-DK

The same port runs on the STM32H573I-DK. Build with `BOARD=stm32h573i_dk` to select its pinout: the ST-LINK VCP console on USART1 (PA9) and ETH_TXD1 on PG12. All other RMII pins and the LED (PF4) are the same as on the NUCLEO-H563ZI. `TZEN=0` only. `ENABLE_HWCRYPTO=1` moves TLS crypto to the STM32H573 peripherals (see [Hardware Crypto](#hardware-crypto-stm32h573)).

```bash
CC=arm-none-eabi-gcc OBJCOPY=arm-none-eabi-objcopy \
make BOARD=stm32h573i_dk ENABLE_HTTPS=1 ENABLE_SSH=1 ENABLE_MQTT_BROKER=1
```

## Software Requirements

- ARM GCC toolchain (`arm-none-eabi-gcc`)
- OpenOCD (STMicroelectronics fork recommended)
- Serial terminal (e.g., minicom, screen, or picocom)

### Installing Dependencies (Ubuntu/Debian)

```bash
sudo apt install gcc-arm-none-eabi openocd
```

## Building

### Default Build (TrustZone Disabled - Recommended)

```bash
cd src/port/stm32h563
CC=arm-none-eabi-gcc OBJCOPY=arm-none-eabi-objcopy make
```

This produces `app.elf` and `app.bin` for use with TZEN=0 (TrustZone disabled).

### Verifying Build

After building, verify which features are compiled in:

```bash
make verify
```

Output example:
```
=== Build Verification ===
Checking compiled features in app.bin...
  ✓ TLS server enabled
  ✓ HTTPS server enabled
  ✓ SSH server enabled
  ✓ MQTT client enabled

Binary size: 262K
```

### Checking Memory Usage

```bash
make size
```

Output example:
```
=== Memory Usage ===
   text    data     bss     dec     hex filename
 265560    1804  400676  668040   a3188 app.elf

Flash usage: 12.7% (267364 / 2097152 bytes)
RAM usage (static): 61.4% (402480 / 655360 bytes)
```

### TrustZone Enabled Build

```bash
make TZEN=1
```

This builds firmware for execution in TrustZone secure mode with proper SAU, GTZC, and MPCBB configuration for Ethernet DMA access.

## Disabling TrustZone (Option Bytes)

If your board has TrustZone enabled, you must disable it via option bytes before using the TZEN=0 build. Use STM32CubeProgrammer or OpenOCD:

### Using STM32CubeProgrammer (Recommended)

1. Open STM32CubeProgrammer
2. Connect to the target
3. Go to **Option Bytes** tab
4. Find **TZEN** under "User Configuration"
5. Set TZEN to **0xC3** (disabled)
6. Click **Apply**

## TrustZone Support (TZEN=1)

The TZEN=1 build provides full TrustZone support for running wolfIP in secure mode:

- **SAU Configuration:** Enables ALLNS mode for non-secure DMA access to all undefined regions
- **GTZC/MPCBB:** Configures SRAM3 blocks (registers 36-39) as non-secure for Ethernet DMA buffers
- **TZSC:** Marks Ethernet MAC peripheral as non-secure for DMA operation
- **Secure Aliases:** Uses secure peripheral addresses (0x5xxxxxxx) for RCC, GPIO, GTZC
- **Separate ETHMEM:** Places Ethernet TX/RX buffers in dedicated non-secure SRAM region

### Enabling TrustZone (Option Bytes)

To use the TZEN=1 build, TrustZone must be enabled in the option bytes:

1. Open STM32CubeProgrammer
2. Connect to the target
3. Go to **Option Bytes** tab
4. Find **TZEN** under "User Configuration"
5. Set TZEN to **0xB4** (enabled)
6. Click **Apply**

### Using OpenOCD

```bash
openocd -f interface/stlink-dap.cfg -f target/stm32h5x.cfg -c "init" -c "halt" -c "stm32h5x option_write 0 0x5200201C 0xC3B6" -c "reset" -c "exit"
```

> **Warning:** Modifying option bytes can lock the device. Ensure you understand the process before proceeding.

### Verifying TrustZone Status

When flashing, OpenOCD will report TrustZone status:

```
Info : TZEN = 0xC3 : TrustZone disabled by option bytes   # Good for TZEN=0
Info : TZEN = 0xB4 : TrustZone enabled by option bytes    # Requires TZEN=1 build
```

## Flashing

```bash
openocd -f interface/stlink-dap.cfg -f target/stm32h5x.cfg \
    -c "program app.elf verify reset exit"
```

## Serial Console

Connect to the USB serial port (typically `/dev/ttyACM0`) at 115200 baud:

```bash
# Using screen
screen /dev/ttyACM0 115200

# Using minicom
minicom -D /dev/ttyACM0 -b 115200

# Using picocom
picocom -b 115200 /dev/ttyACM0
```

## Example Output

When the firmware boots successfully with DHCP (default), you should see output similar to:

```
=== wolfIP STM32H563 Echo Server ===
Initializing wolfIP stack...
Configuring GPIO for RMII...
Enabling Ethernet clocks...
Resetting Ethernet MAC...
Initializing Ethernet MAC...
  PHY link: UP, PHY addr: 0x00000000
Setting IP configuration:
  IP: 192.168.12.11
  Mask: 255.255.255.0
  GW: 192.168.12.1
Creating TCP socket on port 7...
Entering main loop. Ready for connections!
Loop starting...
```

When static IP is enabled, the output will show "Setting IP configuration:" instead of "DHCP configuration received:".

The "PHY link: UP" message indicates the Ethernet PHY has established a link with the network.

## Network Configuration

The example can be configured to use either DHCP or static IP. By default, DHCP is enabled.

### DHCP Configuration (Default)

By default, the device uses DHCP to automatically obtain IP address, subnet mask, gateway, and DNS server from a DHCP server on the network. The obtained configuration will be displayed on the serial console.

**Note:** When DHCP is enabled, the device will wait up to 30 seconds for a DHCP server response during initialization. If no DHCP server is available, the device will timeout and continue without network configuration.

### Static IP Configuration

To use static IP instead of DHCP, set `WOLFIP_ENABLE_DHCP` to `0` in `config.h`:

```c
#define WOLFIP_ENABLE_DHCP 0
```

Or compile with:

```bash
make CFLAGS+="-DWOLFIP_ENABLE_DHCP=0"
```

When static IP is enabled, the example configures the following:

| Setting | Value |
|---------|-------|
| IP Address | 192.168.12.11 |
| Subnet Mask | 255.255.255.0 |
| Gateway | 192.168.12.1 |

Configure your host PC's Ethernet interface to be on the same subnet:

```bash
sudo ip addr add 192.168.12.1/24 dev <interface>
sudo ip link set <interface> up
```

Replace `<interface>` with your Ethernet interface name (e.g., `eth0`, `enp5s0`).

## Testing TCP Echo Server

The default build provides a TCP echo server on port 7.

### Building default build

```bash
make
```

### Expected Serial Output

```
=== wolfIP STM32H563 Echo Server ===
Initializing wolfIP stack...
Configuring GPIO for RMII...
Enabling Ethernet clocks...
Resetting Ethernet MAC...
Initializing Ethernet MAC...
  PHY link: UP, PHY addr: 0x00000000
DHCP configuration received:
  IP: 192.168.0.197
  Mask: 255.255.255.0
  GW: 192.168.0.1
Creating TCP socket on port 7...
Entering main loop. Ready for connections!
```

### Testing Echo Server

```bash
# Get the device IP from serial output (DHCP) or use static IP

# Test ICMP connectivity
ping <device-ip>

# Test TCP echo server (port 7)
echo "Hello wolfIP!" | nc <device-ip> 7
# Expected: "Hello wolfIP!" echoed back

# Interactive TCP test
nc <device-ip> 7
# Type messages and see them echoed back
```

## TLS

The port includes optional TLS 1.3 support using wolfSSL. This enables secure encrypted communication.

### Prerequisites

Clone wolfSSL alongside wolfip:

```bash
cd /path/to/parent
git clone https://github.com/wolfSSL/wolfssl.git
# wolfip should be at /path/to/parent/wolfip
```

### Building with TLS

```bash
make ENABLE_TLS=1
```

Or specify a custom wolfSSL path:

```bash
make ENABLE_TLS=1 WOLFSSL_ROOT=/path/to/wolfssl
```

### Building with HTTPS Web Server

The HTTPS web server provides a status page accessible via browser.
TLS is automatically enabled:

```bash
make ENABLE_HTTPS=1
```

### Building with SSH Server

SSH server requires wolfSSH. TLS is automatically enabled:

```bash
# Clone wolfSSH alongside wolfip
cd /path/to/parent
git clone https://github.com/wolfSSL/wolfssh.git

# Build with SSH support
make ENABLE_SSH=1
```

The port builds a minimal, explicit set of wolfSSH sources. Keep wolfIP and
wolfSSH on current compatible revisions (or update them together when using
development branches); do not substitute selected wolfSSH source files from a
different revision.

Or specify a custom wolfSSH path:

```bash
make ENABLE_SSH=1 WOLFSSH_ROOT=/path/to/wolfssh
```

### Full Featured Build

Build with all features (TLS echo, HTTPS web server, SSH shell, and MQTT broker).
TLS is automatically enabled when any feature that requires it is set:

```bash
make ENABLE_HTTPS=1 ENABLE_SSH=1 ENABLE_MQTT_BROKER=1
```

This provides:
- TCP echo server on port 7
- TLS echo server on port 8443
- HTTPS web server on port 443
- SSH shell on port 22
- MQTT broker on port 8883 (TLS)

### TLS Example Output

With TLS enabled, you'll see additional output including the TLS server startup and TLS client test:

```
=== wolfIP STM32H563 Echo Server ===
Initializing wolfIP stack...
...
DHCP configuration received:
  IP: 192.168.0.197
  Mask: 255.255.255.0
  GW: 192.168.0.1
Creating TCP socket on port 7...
Initializing TLS server on port 8443...
TLS: Initializing wolfSSL
TLS: Loading certificate
TLS: Loading private key
TLS: Server ready on port 8443
Initializing HTTPS server on port 443...
HTTPS: Initializing wolfSSL
HTTPS: Loading certificate
HTTPS: Loading private key
HTTPS: Server ready
Initializing TLS client...
TLS Client: Initializing wolfSSL
TLS Client: Initialized
Entering main loop. Ready for connections!
Loop starting...

--- TLS Client Test: Connecting to Google ---
Target: 142.250.189.174:443
TLS Client: Connecting...
TLS Client: TLS handshake...
TLS Client: Connected!
TLS Client: Sending HTTP GET request...
TLS Client received 851 bytes:
HTTP/1.1 301 Moved Permanently
...
TLS Client: Passed! Connection closed after response
```

### Building TLS Mode

```bash
make ENABLE_TLS=1
```

### Testing the TLS Server

The TLS echo server listens on port 8443. Test with OpenSSL:

```bash
# Basic TLS connection test
(echo "Hello TLS!"; sleep 2) | openssl s_client -connect <device-ip>:8443 -quiet

# View full handshake details
openssl s_client -connect <device-ip>:8443 -tls1_3

# View TLS session details
openssl s_client -connect <device-ip>:8443 -tls1_3 -brief
```

### Expected TLS Test Output

```
depth=0 CN = wolfIP-STM32H563, O = wolfSSL, C = US
verify error:num=18:self-signed certificate
Hello TLS!
```

The self-signed certificate warning is expected for development. Replace with a valid certificate for production.

### TLS Client (Google Test)

The TLS build includes a client example that connects to Google over HTTPS to verify outbound TLS connectivity. This runs automatically after boot.

**Example Output:**
```
--- TLS Client Test: Connecting to Google ---
Target: 142.250.189.174:443
TLS Client: Connecting...
TLS Client: Connection initiated
TLS Client: TLS handshake...
TLS Client: Connected!
TLS Client: Sending HTTP GET request...
TLS Client: Request sent
TLS Client received 851 bytes:
HTTP/1.1 301 Moved Permanently
Location: https://www.google.com/
...
TLS Client: Passed! Connection closed after response
```

The 301 redirect is expected - Google redirects `google.com` to `www.google.com`. The "Passed!" message confirms the full TLS 1.3 handshake completed successfully.

### TLS Configuration

The TLS configuration is in `user_settings.h`:

| Setting | Description |
|---------|-------------|
| TLS 1.3 only | `WOLFSSL_TLS13`, `NO_OLD_TLS` |
| Key Exchange | ECDHE with P-256 (secp256r1) |
| Cert Verify | RSA (most servers use RSA certs) |
| Ciphers | AES-GCM, ChaCha20-Poly1305 |
| SNI | Server Name Indication enabled |

### Hardware Crypto (STM32H573)

On the STM32H573I-DK, `ENABLE_HWCRYPTO=1` runs AES, SHA-2 and the RNG seed on the AES, HASH and RNG peripherals through wolfCrypt's register-level STM32 port (`wolfcrypt/src/port/st/stm32.c`). The hardware RNG seeds a Hash-DRBG. ECC stays on the SP Cortex-M assembly: it completes the handshake faster than the PKA. The build needs the CMSIS device headers from STM32CubeH5; set `STM32CUBE_FW_H5` if the tree is not under `~/STM32Cube/Repository`. The STM32H563 has no AES peripheral, so the option requires `BOARD=stm32h573i_dk`.

```bash
CC=arm-none-eabi-gcc OBJCOPY=arm-none-eabi-objcopy \
make BOARD=stm32h573i_dk ENABLE_TLS=1 ENABLE_HWCRYPTO=1
```

TLS 1.3 handshake time on the STM32H573I-DK at the 32 MHz reset clock (the `TZEN=0` build does not enable the PLL), `TLS_AES_256_GCM_SHA384` with ECDHE P-256 and an ECDSA P-256 server certificate. Measured from a Linux host on the same switch as the time from ClientHello to a completed handshake (Python `ssl`, OpenSSL 3.0.13), 20 connections per build, wolfSSL 1e75e93428:

| Build | Median | Range |
|-------|--------|-------|
| Software (default) | 262.6 ms | 261.9 - 270.7 ms |
| `ENABLE_HWCRYPTO=1` (AES, HASH, RNG) | 199.2 ms | 198.9 - 199.7 ms |
| `ENABLE_HWCRYPTO=1` plus `WOLFSSL_STM32_PKA` | 222.6 ms | 222.2 - 223.0 ms |

Most of the gain comes from the HASH peripheral: with AES and the RNG in hardware but SHA-2 in software, the handshake takes 267.9 ms.

### TLS Files

| File | Description |
|------|-------------|
| `user_settings.h` | wolfSSL compile-time configuration |
| `../certs.h` | Embedded ECC P-256 test certificate (shared) |
| `tls_server.c/h` | TLS echo server implementation |
| `../tls_client.c/h` | TLS client state machine (shared, for outbound connections) |

### Generating Custom Certificates

The included test certificate is for development only. Generate your own:

```bash
# Generate ECC P-256 key and self-signed certificate
openssl ecparam -genkey -name prime256v1 -out server_key.pem
openssl req -new -x509 -key server_key.pem -out server_cert.pem \
    -days 3650 -subj "/CN=my-device/O=my-org/C=US"

# Convert to C header (update certs.h)
# Copy PEM content into certs.h as string literals
```

## HTTPS Web Server

When built with `ENABLE_HTTPS=1`, the device serves a status web page on port 443.

### Building HTTPS Mode

```bash
make ENABLE_HTTPS=1
```

### Expected Serial Output (HTTPS Mode)

```
=== wolfIP STM32H563 Echo Server ===
...
DHCP configuration received:
  IP: 192.168.0.197
  Mask: 255.255.255.0
  GW: 192.168.0.1
Creating TCP socket on port 7...
Initializing TLS server on port 8443...
TLS: Server ready on port 8443
Initializing HTTPS server on port 443...
HTTPS: Initializing wolfSSL
HTTPS: Loading certificate
HTTPS: Loading private key
HTTPS: Server ready
Entering main loop. Ready for connections!
```

### Testing HTTPS

```bash
# Using curl (skip certificate verification for self-signed cert)
curl -k https://<device-ip>/

# Using openssl to see TLS details
openssl s_client -connect <device-ip>:443 -tls1_3

# Using a browser
# Navigate to https://<device-ip>/ and accept the self-signed certificate warning
```

### Expected HTTPS Response

```html
<!DOCTYPE html><html><head><title>wolfIP STM32H563</title>
<style>body{font-family:sans-serif;margin:40px;}
h1{color:#333;}table{border-collapse:collapse;}
td{padding:8px 16px;border:1px solid #ddd;}</style></head>
<body><h1>wolfIP Status</h1><table>
<tr><td>Device</td><td>STM32H563</td></tr>
<tr><td>IP Address</td><td>192.168.12.11</td></tr>
<tr><td>Uptime</td><td>1234 sec</td></tr>
<tr><td>TLS</td><td>TLS 1.3</td></tr>
</table></body></html>
```

### HTTPS Status Page

The status page displays:
- Device type (STM32H563)
- IP address (dynamically updated from DHCP or static config)
- Uptime in seconds (continuously updated)
- TLS version (TLS 1.3)

## SSH Server

When built with `ENABLE_SSH=1`, the device provides an SSH shell on port 22.

### Building SSH Mode

```bash
# First, clone wolfSSH alongside wolfip
cd /path/to/parent
git clone https://github.com/wolfSSL/wolfssh.git

# Build with SSH support (TLS automatically enabled)
cd wolfip/src/port/stm32h563
make ENABLE_SSH=1
```

### Expected Serial Output (SSH Mode)

```
=== wolfIP STM32H563 Echo Server ===
...
Initializing TLS server on port 8443...
TLS: Server ready on port 8443
Initializing SSH server on port 22...
SSH: Initializing wolfSSH
SSH: Loading host key
SSH: Server ready on port 22
Entering main loop. Ready for connections!
```

### SSH Credentials

| Username | Password |
|----------|----------|
| admin    | wolfip   |

**Warning:** These are default credentials for testing. Change them in `ssh_server.c` for production use.

### Testing SSH

```bash
# Connect via SSH
ssh admin@<device-ip>

# Enter password: wolfip
```

### SSH Shell Commands

Once connected, the following commands are available:

| Command | Description |
|---------|-------------|
| help    | Show available commands |
| info    | Show device information |
| uptime  | Show uptime in seconds |
| exit    | Close SSH session |

### SSH Example Session

```
$ ssh admin@192.168.0.197
admin@192.168.0.197's password:
=== wolfIP SSH Shell ===
Type 'help' for available commands.

wolfip> info

Device: STM32H563
Stack:  wolfIP
SSH:    wolfSSH
TLS:    wolfSSL TLS 1.3

wolfip> uptime

Uptime: 1234 seconds

wolfip> exit

Goodbye!
Connection to 192.168.0.197 closed.
```

### SSH Connection Hangs After Authentication Failure

**Symptom:** After one or more failed SSH login attempts the next connection hangs
— `ssh admin@<device-ip>` blocks and "SSH: Client connected" never appears in
the UART log.

**Root cause:** wolfIP's listen socket can be corrupted between connections.
When a new client SYN arrives while the state machine is busy in
`SSH_STATE_KEY_EXCHANGE` (e.g. because a concurrent connection is being torn
down), wolfIP places the listen socket in `TCP_SYN_RCVD`.  If
`wolfIP_sock_accept()` is not called within wolfIP's internal RTO window
(≈200 ms), wolfIP re-sends the SYN-ACK directly from the listen socket.  When
the client's ACK arrives the listen socket transitions from `TCP_SYN_RCVD` →
`TCP_ESTABLISHED`, which is a state `wolfIP_sock_accept()` does not accept, so
it returns `-1` on every call.  A secondary failure path exists when the RTO
fires `TCP_CTRL_RTO_MAXRTX` (6) times: wolfIP then destroys the listen socket
entirely.

**Fix (already applied):** `ssh_server.c` detects `wolfIP_sock_accept()` returning
`-1` and automatically calls `ssh_reinit_listen()` to close and recreate the
listen socket on the configured SSH port.  In addition, `wolfSSH_shutdown()` is now skipped for
connections that never reached the authenticated (`CONNECTED`) state, which
reduces the CLOSING-state latency and narrows the timing window.

**If the issue re-occurs** (e.g. after a very rapid series of failed attempts),
UART will now show:

```
SSH: Reinitializing listen socket
SSH: Listen socket recovered
```

and the next connection attempt will succeed.

### Generating Custom SSH Host Key

The included test host key is for development only. Generate your own:

```bash
# Generate ECC P-256 key
openssl ecparam -genkey -name prime256v1 -out ssh_host_key.pem
openssl ec -in ssh_host_key.pem -outform DER -out ssh_host_key.der

# Convert to C header
xxd -i ssh_host_key.der > ssh_keys.h

# Update the array name in ssh_keys.h to ssh_host_key_der
```

## MQTT Client

When built with `ENABLE_MQTT=1`, the device includes an MQTT client that publishes status messages to a broker.

### Prerequisites

Clone wolfMQTT alongside wolfip:

```bash
cd /path/to/parent
git clone https://github.com/wolfSSL/wolfMQTT.git
# wolfip should be at /path/to/parent/wolfip
```

### Building MQTT Mode

```bash
# TLS is automatically enabled
make ENABLE_MQTT=1
```

Or specify a custom wolfMQTT path:

```bash
make ENABLE_MQTT=1 WOLFMQTT_ROOT=/path/to/wolfmqtt
```

### Expected Serial Output (MQTT Mode)

```
=== wolfIP STM32H563 Echo Server ===
...
Initializing TLS server on port 8443...
TLS: Server ready on port 8443
Initializing MQTT client...
MQTT: Initializing client
MQTT: Initialized, connecting to 54.36.178.49:8883
Entering main loop. Ready for connections!
Loop starting...
MQTT: Connecting...
MQTT: TCP connected
MQTT: TLS handshake...
MQTT: TLS connected
MQTT: Sending CONNECT...
MQTT: Connected to broker
```

### MQTT Configuration

| Setting | Default Value |
|---------|--------------|
| Broker IP | 54.36.178.49 (test.mosquitto.org) |
| Broker Port | 8883 (TLS) |
| Client ID | wolfip-stm32h563 |
| Publish Topic | wolfip/status |
| Keep-alive | 60 seconds |
| QoS | 0 (fire and forget) |

### Subscribing to Device Messages

To see messages published by the device:

```bash
# Subscribe to the status topic
mosquitto_sub -h test.mosquitto.org -t "wolfip/status" -v

# Expected output (every 60 seconds):
# wolfip/status STM32H563 online, uptime: 60s
# wolfip/status STM32H563 online, uptime: 120s
```

### Full Featured Build

Build with all features (TLS, HTTPS, SSH, and MQTT):

```bash
make ENABLE_HTTPS=1 ENABLE_SSH=1 ENABLE_MQTT=1
```

This provides:
- TCP echo server on port 7
- TLS echo server on port 8443
- HTTPS web server on port 443
- SSH shell on port 22
- MQTT client publishing to test.mosquitto.org

### MQTT Files

| File | Description |
|------|-------------|
| `mqtt_client.c/h` | MQTT client state machine and API |
| `../wolfmqtt_io.c` | wolfMQTT I/O glue layer for wolfIP sockets |
| `user_settings.h` | wolfMQTT compile-time configuration |

## MQTT Broker

When built with `ENABLE_MQTT_BROKER=1`, the device runs a TLS-secured MQTT broker on port 8883.

### Building MQTT Broker Mode

```bash
# Clone wolfMQTT alongside wolfip (broker support required)
cd /path/to/parent
git clone https://github.com/wolfSSL/wolfMQTT.git wolfmqtt

# Build with broker (and optionally HTTPS + SSH)
cd wolfip/src/port/stm32h563
make ENABLE_MQTT_BROKER=1 ENABLE_HTTPS=1 ENABLE_SSH=1
```

### Expected Serial Output (MQTT Broker)

```
Initializing MQTT broker...
MQTT Broker: Initializing
Entering main loop. Ready for connections!
MQTT Broker: TLS initialized (TLS 1.3, ECC P-256)
broker: plain port == TLS port (8883), TLS-only mode
broker: listening on port 8883 (TLS)
MQTT Broker: Running on port 8883 (TLS)
```

When a client connects, the broker logs the full lifecycle:
```
broker: accept sock=261 (TLS)
broker: TLS handshake done sock=261 TLSv1.3
broker: CONNECT recv sock=261 len=14
broker: CONNECT proto=4 clean=1 will=0 client_id=(null)
broker: CONNACK send sock=261 code=0
broker: disconnect sock=261
```

### Extracting the Server Certificate

The broker uses a self-signed ECC P-256 certificate embedded in `../certs.h`. To test with TLS clients, extract it to a PEM file:

```bash
# Manual: copy the PEM block from src/port/certs.h to a file
cat > /tmp/wolfip_cert.pem << 'EOF'
-----BEGIN CERTIFICATE-----
MIIByTCCAW+gAwIBAgIUW3k96+M3BtW7CJRDEO/u5BaaGjgwCgYIKoZIzj0EAwIw
...
-----END CERTIFICATE-----
EOF
```

### Testing the MQTT Broker

Use the wolfMQTT `mqttclient` example binary (built from wolfMQTT source):

```bash
# Build mqttclient if needed
cd /path/to/wolfmqtt && ./autogen.sh && ./configure && make
```

#### Test 1: Publish (verify broker accepts connections)

```bash
mqttclient -h <device-ip> -p 8883 -t -A /tmp/wolfip_cert.pem \
    -n "test/hello" -m "Hello wolfIP!" -x
```

The `-x` flag skips subscribe and publishes then exits. A successful run prints `CONNACK` and exits cleanly.

#### Test 2: Subscribe and Publish (round-trip)

```bash
# Terminal 1: Start subscriber (allow time for TLS handshake ~10s)
mqttclient -h <device-ip> -p 8883 -t -A /tmp/wolfip_cert.pem \
    -n "test/#"

# Terminal 2: Publish (wait for subscriber TLS handshake first)
mqttclient -h <device-ip> -p 8883 -t -A /tmp/wolfip_cert.pem \
    -n "test/hello" -m "Round-trip works!" -x
```

**Important:** The embedded Cortex-M33 needs several seconds per TLS handshake. Allow 8-10 seconds between connecting the subscriber and publisher to avoid overwhelming the device with concurrent TLS negotiations.

### MQTT Broker Configuration

| Setting | Default | File |
|---------|---------|------|
| Port (TLS) | 8883 | `mqtt_broker.c` |
| Max Clients | 3 | `user_settings.h` (`BROKER_MAX_CLIENTS`) |
| Max Subscriptions | 16 | `user_settings.h` (`BROKER_MAX_SUBS`) |
| RX/TX Buffer | 1024 bytes | `user_settings.h` |
| Max Payload | 1024 bytes | `user_settings.h` |
| Log Level | INFO (2) | `user_settings.h` (`BROKER_LOG_LEVEL_DEFAULT`) |
| TLS Version | TLS 1.3 | `mqtt_broker.c` |

### MQTT Broker Files

| File | Description |
|------|-------------|
| `mqtt_broker.c/h` | Broker state machine wrapper for wolfIP |
| `../certs.h` | Embedded ECC P-256 cert/key (shared with TLS/HTTPS) |
| `user_settings.h` | wolfMQTT broker compile-time config |

## TFTP Client

When built with `ENABLE_TFTP=1`, the device runs a one-shot wolfIP TFTP
RRQ (GET) client at boot. After the network comes up, the client fetches
a single file from a host-side TFTP server and stages the bytes directly
into the wolfBoot update partition. On success the wolfBoot update flag
is written to the trailer of the update partition; the next reset hands
control to wolfBoot, which can verify the staged image and swap it in.

`ENABLE_TFTP=1` is **TZEN=0 only** in this release. The build errors out
if `TZEN=1` is also set.

### Building TFTP Mode

```bash
cd src/port/stm32h563
make clean
make ENABLE_TFTP=1
```

The Makefile pulls in `../../tftp/wolftftp.c` from wolfIP's TFTP module
and `tftp_client_demo.c` from this port, and sets
`-DWOLFIP_ENABLE_TFTP=1`. No external dependencies (no wolfSSL,
wolfSSH, wolfMQTT). The demo can be combined with the other services -
e.g. `make ENABLE_TFTP=1 ENABLE_HTTPS=1 ENABLE_SSH=1`.

### Configuration

The defaults in `config.h` and the Makefile target a host on the
`192.168.12.0/24` static-fallback subnet. Override them on the command
line via `EXTRA_CFLAGS`:

```bash
make ENABLE_TFTP=1 \
    EXTRA_CFLAGS='-DTFTP_SERVER_IP=\"10.0.4.24\" -DTFTP_FETCH_FILENAME=\"app_v2_signed.bin\"'
```

| Setting | Default | Where |
|---------|---------|-------|
| `TFTP_SERVER_IP` | `"192.168.12.10"` | `config.h` |
| `TFTP_FETCH_FILENAME` | `"app_v2_signed.bin"` | `config.h` |
| `WOLFBOOT_PARTITION_UPDATE_ADDRESS` | `0x08100000` | `Makefile` (matches `stm32h5-no-tz.config`) |
| `WOLFBOOT_PARTITION_SIZE` | `0xA0000` (640 KB) | `Makefile` |
| `WOLFBOOT_SECTOR_SIZE` | `0x4000` (16 KB) | `Makefile` |
| TFTP client local UDP port | `20100` | `tftp_client_demo.c` |
| TFTP block size | `1428` | `tftp_client_demo.c` |
| TFTP window size | `8` | `tftp_client_demo.c` |

Override the partition layout on the command line if your wolfBoot is
configured differently:

```bash
make ENABLE_TFTP=1 WOLFBOOT_PARTITION_UPDATE_ADDRESS=0x08080000 \
    WOLFBOOT_PARTITION_SIZE=0x70000
```

### Host Setup (`tftpd-hpa`)

```bash
sudo apt-get install tftpd-hpa
echo "TFTP test fixture" | sudo tee /srv/tftp/app_v2_signed.bin
sudo systemctl restart tftpd-hpa

# Sanity check from another host on the same LAN:
tftp <host-ip> -c get app_v2_signed.bin
```

`/etc/default/tftpd-hpa` (default Ubuntu/Debian install) listens on
`:69` and serves `/srv/tftp`. The TFTP daemon accepts files mode `0666`
by default; restart it after dropping a new fixture.

### Expected Serial Output (TFTP Mode)

```
DHCP configuration received:
  IP: 10.0.4.116
  Mask: 255.255.255.0
  GW: 10.0.4.1
Creating TCP socket on port 7...
Initializing TFTP client demo...
  TFTP server: 10.0.4.24
  TFTP file: test.txt
TFTP: RRQ sent
Entering main loop. Ready for connections!
  TCP Echo: port 7
TFTP: open update partition (erase on demand)
TFTP: programmed bytes=44
TFTP: update flag set, reset to apply
TFTP: close status=0
```

`programmed bytes=N` matches the file's size on the host. `close
status=0` means success. Negative values map to `WOLFTFTP_ERR_*` codes
in `../../tftp/wolftftp.h` (`-1000` IO, `-1001` STATE, `-1002` PACKET,
`-1003` TIMEOUT, `-1004` SIZE, `-1005` VERIFY, `-1006` UNSUPPORTED,
`-1007` TID).

### Verifying the Staged Image

Halt the target and dump the update partition to confirm the bytes
match the host file:

```bash
$OPENOCD -s $OPENOCD_SCRIPTS -f interface/stlink-dap.cfg \
    -c "adapter serial $H5_SN" \
    -f target/stm32h5x.cfg \
    -c "init; halt" \
    -c "dump_image /tmp/h5_update_head.bin 0x08100000 64" \
    -c "dump_image /tmp/h5_update_tail.bin 0x0819FF00 256" \
    -c "resume; shutdown"

# Compare:
xxd /srv/tftp/app_v2_signed.bin | head
xxd /tmp/h5_update_head.bin

# The last byte of the partition (0x0819FFFF) is the wolfBoot update
# trigger - it should read 0x70 (IMG_STATE_UPDATING):
tail -c 1 /tmp/h5_update_tail.bin | xxd
```

### How It Works

The demo uses the wolfIP UDP socket API directly (no BSD wrapper) and
plugs the TFTP state machine's `transport` callback into
`wolfIP_sock_sendto()`. The main loop drains the UDP socket with
`wolfIP_sock_recvfrom()`, hands incoming datagrams to
`wolftftp_client_receive()`, and lets `wolftftp_client_poll()` drive
retransmits and timeouts.

The `io.write` callback in `tftp_client_demo.c` buffers each incoming
DATA block into a 16-byte staging qword. When the staging buffer fills
up, the demo:

1. Lazily erases the 8 KB page that holds the destination address (if
   it has not already been erased on this transfer).
2. Programs the 16-byte quad-word at the destination address. STM32H5
   flash programs in 128-bit (16-byte) quanta with per-qword ECC; each
   qword can only be programmed once between erases.

On successful transfer completion the demo writes
`IMG_STATE_UPDATING` (`0x70`) to the very last byte of the update
partition (`WOLFBOOT_PARTITION_UPDATE_ADDRESS + WOLFBOOT_PARTITION_SIZE
- 1`). That single byte is the wolfBoot update trigger; on the next
reset wolfBoot reads the trailer and swaps in the staged image.

### Limitations / Out of Scope

- **wolfBoot is not bundled in the demo's flash image.** The current
  `target.ld` places the application at `0x08000000`, so when the
  unmodified demo boots there is no wolfBoot bootloader to consume the
  update flag. The TFTP staging side is correct and hardware-verified;
  the round-trip "fetch -> reset -> v2 boots" requires shifting the
  app linker script to `0x08060000`, installing a wolfBoot built from
  `config/examples/stm32h5-no-tz.config`, and re-packing `factory.bin`
  as `wolfboot_padded.bin + signed app`. That packaging is out of scope
  for the `ENABLE_TFTP=1` flag.
- **TZEN=1 is not supported.** The flash HAL uses the non-secure
  register view (`FLASH_NS_*` at `0x40022000`). A TrustZone-aware
  version would need the secure aliases plus
  `hal_tz_claim_nonsecure_area()` bracketing each program/erase.
- **Client only, RRQ only.** No WRQ (PUT), and no on-target TFTP
  server.
- **No authentication or integrity check on the wire.** TFTP is
  unauthenticated by design. The staged image is verified by wolfBoot
  on the next boot via its signature check; that catches a tampered
  or corrupted image but does not protect the partition until the next
  reset window.

### TFTP Files

| File | Description |
|------|-------------|
| `tftp_client_demo.c` | UDP glue + STM32H5 flash HAL + wolfBoot trigger |
| `tftp_client_demo.h` | `_start`/`_poll`/`_status` API |
| `../../tftp/wolftftp.c` | Library: TFTP state machine (RFC 1350 + RFC 2347 options) |
| `../../tftp/wolftftp.h` | Library: public API (`wolftftp_client_*`, `wolftftp_server_*`) |

## Files

| File | Description |
|------|-------------|
| `main.c` | Application entry point, wolfIP initialization, echo server |
| `../stm32/stm32_eth.c` | Ethernet PHY and chip setup (shared) |
| `../stm32/stm32_eth.h` | Ethernet driver header (shared) |
| `../dwc_eqos/dwc_eqos.c` | DWC EQoS MAC/DMA driver core (shared) |
| `startup.c` | Startup code and data initialization |
| `ivt.c` | Interrupt vector table |
| `syscalls.c` | Newlib syscall stubs |
| `target.ld` | Linker script for TZEN=0 |
| `target_tzen.ld` | Linker script for TZEN=1 |
| `config.h` | Build configuration |
| `Makefile` | Build system |
| `user_settings.h` | wolfSSL/wolfSSH/wolfMQTT configuration |
| `../certs.h` | Embedded TLS certificates, shared (TLS builds only) |
| `tls_server.c/h` | TLS echo server (TLS builds only) |
| `../tls_client.c/h` | TLS client (shared; outbound connections, TLS builds only) |
| `../http/httpd.c` | HTTPS web server - wolfIP httpd (HTTPS builds only) |
| `ssh_server.c/h` | SSH shell server (SSH builds only) |
| `ssh_keys.h` | Embedded SSH host key (SSH builds only) |
| `mqtt_client.c/h` | MQTT client state machine (MQTT builds only) |
| `tftp_client_demo.c/h` | TFTP client demo + inline H5 flash HAL (TFTP builds only) |
| `../../tftp/wolftftp.c` | wolfIP TFTP library (TFTP builds only) |
| `../wolfssl_io.c` | wolfSSL I/O callbacks for wolfIP (TLS builds only) |
| `../wolfssh_io.c` | wolfSSH I/O callbacks for wolfIP (SSH builds only) |
| `../wolfmqtt_io.c` | wolfMQTT I/O callbacks for wolfIP (MQTT builds only) |

## Troubleshooting

### No Serial Output

- Check USB connection and correct serial port
- Verify baud rate is 115200
- Try resetting the board
- Check that you're monitoring the correct port (usually /dev/ttyACM0)

### OpenOCD Connection Fails

- Ensure ST-LINK drivers are installed
- Try `sudo` if permission denied
- Check that no other debugger is connected
- Use `openocd --version` to verify installation

### Features Not Initializing

If you don't see "Initializing TLS/HTTPS/SSH/MQTT" messages in UART output:

**Problem:** Built without proper `ENABLE_*` flags

**Solution:** Rebuild with required flags:
```bash
CC=arm-none-eabi-gcc OBJCOPY=arm-none-eabi-objcopy \
make clean && make ENABLE_HTTPS=1 ENABLE_SSH=1 ENABLE_MQTT=1
```

**Verify build:** Check that strings exist in binary:
```bash
strings app.bin | grep "Initializing TLS"
strings app.bin | grep "Initializing HTTPS"
strings app.bin | grep "Initializing SSH"
strings app.bin | grep "Initializing MQTT"
```

### Ethernet Not Responding

- Verify physical Ethernet connection
- Check that host PC is on same subnet
- Confirm PHY link is up (check serial output for "PHY link: UP")
- If using DHCP, ensure a DHCP server is available on the network
- Try pinging the device: `ping <device-ip>`

### HTTPS Content-Length Error

If `curl` shows "Invalid Content-Length" error:
- This is a known issue with the httpd implementation
- Use `-k` flag: `curl -k https://<device-ip>/`
- Or access via web browser and accept the self-signed certificate

### Build Fails with "arpa/inet.h not found"

**Problem:** wolfSSL trying to include system headers

**Solution:** Ensure `user_settings.h` contains:
```c
#define WOLFSSL_NO_SOCK
#define NO_WOLFSSL_DIR
```
These are already in the default `user_settings.h`.

### TrustZone Errors

If you see `stm32h5x.cpu in Secure state` but built with TZEN=0:
- The board has TrustZone enabled
- Either rebuild with `make TZEN=1` or disable TrustZone via option bytes

### Compiler Not Found

If make fails with "command not found":
```bash
# Install ARM toolchain
sudo apt install gcc-arm-none-eabi

# Or specify full path
make CC=/usr/bin/arm-none-eabi-gcc OBJCOPY=/usr/bin/arm-none-eabi-objcopy
```

## License

This code is part of wolfIP and is licensed under GPLv3. See the LICENSE file in the repository root for details.

Copyright (C) 2026 wolfSSL Inc.
