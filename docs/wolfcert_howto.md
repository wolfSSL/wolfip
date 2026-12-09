# Certificate enrolment (wolfCert) How-To

wolfCert is wolfSSL's certificate enrolment library: it speaks EST (RFC 7030)
and SCEP (RFC 8894) to a CA and hands back an issued certificate. This guide
covers running it on wolfIP, so a device with no BSD sockets can enrol.

It is a getting-started document, not a reference manual. The authoritative
glue is `src/port/wolfcert_io.c` (declared in `wolfip.h` under
`WOLFCERT_WOLFIP`). The wolfCert API itself (`wolfcert_est_simple_enroll()`,
`wolfcert_scep_*`, key and CSR generation) is documented by wolfCert; this
guide only covers the wolfIP integration points.

## Table of Contents

- [Certificate enrolment (wolfCert) How-To](#certificate-enrolment-wolfcert-how-to)
  - [Table of Contents](#table-of-contents)
  - [1. What the integration provides](#1-what-the-integration-provides)
  - [2. Building with wolfCert support](#2-building-with-wolfcert-support)
  - [3. Registering the transport](#3-registering-the-transport)
  - [4. The transport callbacks](#4-the-transport-callbacks)
  - [5. Name resolution](#5-name-resolution)
  - [6. Timeouts and the poll loop](#6-timeouts-and-the-poll-loop)
  - [7. Troubleshooting](#7-troubleshooting)

---

## 1. What the integration provides

wolfCert opens its own connections, so it exposes a `WolfCertTransport` vtable
(`connect`, `read`, `write`, `disconnect`) that a stack without BSD sockets
fills in. `src/port/wolfcert_io.c` is wolfIP's implementation of that vtable,
in the same spirit as `src/port/wolfssl_io.c` for wolfSSL.

One transport carries every protocol wolfCert speaks:

| Deployment | Covered |
|---|---|
| EST over HTTPS | yes |
| SCEP over HTTPS | yes |
| SCEP over plain HTTP | yes |

TLS records travel through the same `read`/`write` as plain HTTP, so the rows
above are all carried by wolfIP end to end and the glue needs no TLS code of
its own.

`src/port/wolfssl_io.c` and `WOLFSSL_WOLFIP` are a different integration, which
runs wolfSSL directly on wolfIP sockets; see
[TLS over wolfIP](tls_howto.md). They are not needed here, and an application
can use both.

## 2. Building with wolfCert support

The integration is gated by **`WOLFCERT_WOLFIP`** and lives in one source
file, `src/port/wolfcert_io.c`, which you compile in and link against
`-lwolfcert` (and `-lwolfssl`, which wolfCert requires).

1. Build and install wolfCert first.
2. Compile `src/port/wolfcert_io.c` together with your application.
3. Add `-DWOLFCERT_WOLFIP` to the wolfIP/application `CFLAGS`, so the
   declarations in `wolfip.h` are exposed.
4. Link with `-lwolfcert -lwolfssl`.

On a device with no sockets and no filesystem, wolfCert can also drop its own
POSIX transport and file store; see wolfCert's `docs/EMBEDDED.md` for those
build options.

When `WOLFCERT_WOLFIP` is defined, `wolfip.h` declares the two entry points:

```c
void *wolfCert_Init_wolfIP(WolfCertTransport *t, struct wolfIP *stack,
                           uint64_t (*now_ms)(void));
void  wolfCert_Cleanup_wolfIP(void *context);
```

`MAX_WOLFCERT_CTX` (default 2, in `src/port/wolfcert_io.c`) sizes the static
context pool. Timeouts come from wolfCert's own config; see
[section 6](#6-timeouts-and-the-poll-loop).

## 3. Registering the transport

`wolfCert_Init_wolfIP()` opens nothing. It fills in a transport you own and
returns a context handle for the matching cleanup call:

```c
static WolfCertTransport wc_transport;
static void *wc_io;

static uint64_t my_now_ms(void)
{
    return board_get_tick();     /* the clock you already feed wolfIP_poll() */
}

wc_io = wolfCert_Init_wolfIP(&wc_transport, ipstack, my_now_ms);
if (wc_io == NULL)
    return -1;                   /* bad arguments, or the pool is full */

cfg.transport = wc_transport;    /* WolfCertServerCfg or
                                  * WolfCertHttpSessionCfg */
```

Call `wolfCert_Cleanup_wolfIP(wc_io)` when you are done with the stack, to
release the pool slot.

`now_ms` returns milliseconds and must advance. It is the transport's only
clock and bounds every timeout, so one that never moves leaves the transport
waiting with no deadline.

## 4. The transport callbacks

wolfCert calls these; your application does not. `read` and `write` map
wolfIP's return codes like this:

| `wolfIP_sock_recv`/`send` returns | Reported as |
|---|---|
| `> 0` | the byte count; short transfers are passed through |
| `0` (receive only) | `WOLFCERT_ERR_CONN_CLOSED` when the peer closed, `WOLFCERT_ERR_IO` when it reset |
| `-1` | `WOLFCERT_ERR_IO`; the connection is gone |
| `-WOLFIP_EAGAIN` | `WANT_READ`/`WANT_WRITE` when `timeout_ms` is 0, else poll and retry until it runs out (`WOLFCERT_ERR_TIMEOUT`) |
| `-WOLFIP_EINVAL` | `WOLFCERT_ERR_BAD_ARG` |
| anything else | `WOLFCERT_ERR_IO` |

`connect` does not use this mapping. It reports `WOLFCERT_ERR_BAD_ARG` for an
empty or 0.0.0.0 host, for an IPv6 literal it cannot dial (see
[section 5](#5-name-resolution)), for a name the resolver cannot encode and for
a `timeout_ms` that is not positive, `WOLFCERT_ERR_NOT_FOUND` when the resolver
answers 0.0.0.0, `WOLFCERT_ERR_TIMEOUT` when `timeout_ms` runs out, including
for a name that never resolves, and `WOLFCERT_ERR_IO` for every other failure,
including a refused connection.

The connection handle is the wolfIP descriptor, handed back as an opaque
pointer. After a reset, `read` and `write` fail with `WOLFCERT_ERR_IO` rather
than reporting a close. Once wolfIP has handed the socket's slot to another
connection, the old descriptor no longer reaches it: `read`, `write` and
`disconnect` fail without touching that connection. Otherwise `disconnect`
closes the socket, and resets the connection instead when the FIN cannot be
queued.

## 5. Name resolution

`connect` accepts a dotted quad, an IPv6 literal or a hostname. Literals are
parsed locally; a hostname goes to `nslookup()` and the answer is awaited
inside `connect`.

- **Hostnames connect over IPv4 only**, even on a stack built with
  `WOLFIP_IPV6`: `nslookup()` asks for A records.
- **IPv6 literals need `WOLFIP_IPV6`.** With it, the transport connects over
  an `AF_INET6` socket, and an IPv4-mapped literal such as `::ffff:192.0.2.1`
  over IPv4. The unspecified address `::` and multicast addresses are refused
  with `WOLFCERT_ERR_BAD_ARG`.
- **Without `WOLFIP_IPV6`**, any IPv6 literal is refused with
  `WOLFCERT_ERR_BAD_ARG`.

**Only one hostname lookup runs at a time, even if you created several
transport contexts.** `connect` runs to completion before returning, so under
wolfIP's single-threaded model lookups cannot overlap.

Two behaviours of the resolver shape what a failed lookup costs here: a name
that does not exist is never reported, only timed out, and an abandoned query
clears on its own schedule rather than being cancelled. Both are described in
[DHCP & DNS clients](dhcp_dns_howto.md); the practical effect is that a failed
resolution spends the connect budget, and retrying at once can spend part of
the next one.

Prefer keeping the hostname in the URL over an IP literal, so the server
certificate is verified against the name.

## 6. Timeouts and the poll loop

`connect`, and any blocking `read`/`write`, drive `wolfIP_poll()` themselves,
so your own loop does not run until they return. They poll back to back
without sleeping, so the CPU stays busy meanwhile. Under an RTOS, tasks of
lower priority than the caller, the idle task included, do not run until the
call returns. wolfIP's socket callbacks still run, including your
application's, from inside the transport's wait.

So do not call wolfCert from inside a wolfIP socket callback: these calls
would then run `wolfIP_poll()` inside itself. Nor may anything else drive the
stack. **The transport cannot be used together with the FreeRTOS socket
port** (`src/port/freeRTOS/bsd_socket.c`): it polls the stack from a task of
its own, under a lock this transport does not take.

The `timeout_ms` you set in `WolfCertServerCfg` or `WolfCertHttpSessionCfg`
bounds these calls. wolfCert passes it to `connect`, where it covers name
resolution and the TCP handshake together, and to every blocking `read` and
`write`, where it bounds each wait rather than the whole request. A wait that
runs out returns `WOLFCERT_ERR_TIMEOUT`. The transport has no default of its
own.

**On an MCU, keep `timeout_ms` inside your watchdog period**, a few seconds.
A refused connection fails at once; an unreachable peer, which never answers,
costs the full timeout.

Where wolfCert offers a non-blocking mode, prefer it: wolfCert then passes a
`timeout_ms` of 0 to `read` and `write`, which return immediately instead of
polling internally, leaving your own loop to pace the stack, as in
[TLS over wolfIP, section 8](tls_howto.md#8-non-blocking-handshakes-and-the-poll-loop).
The connect is synchronous either way.

## 7. Troubleshooting

**Link errors on `wolfCert_Init_wolfIP`.** `src/port/wolfcert_io.c` was not
compiled. See [section 2](#2-building-with-wolfcert-support).

**`wolfCert_Init_wolfIP` is undeclared.** `-DWOLFCERT_WOLFIP` was not passed,
so `wolfip.h` leaves the prototypes out.

**`wolfCert_Init_wolfIP()` returns NULL.** A NULL argument, or more transports
than `MAX_WOLFCERT_CTX`.

**Requests fail immediately with a bad-argument error.** The config carries no
transport or no positive `timeout_ms`, or the URL's host is empty, 0.0.0.0, a
malformed name, or an IPv6 literal on a stack built without `WOLFIP_IPV6`.

**Connects fail with a timeout error.** The peer is not answering, or the
name does not resolve; check the route and the DNS server.

**Connects, reads or writes fail with an I/O error.** The peer refused or
reset the connection.

**Reads or writes fail with a timeout error.** The peer sent or accepted
nothing for `timeout_ms`; raise it if the server is slow to respond.

**A connect never returns.** `now_ms` is not advancing; see
[section 3](#3-registering-the-transport).

**EST enrolment fails with a TLS error.** EST requires the client to
authenticate the server; check wolfCert's trust-anchor settings.
