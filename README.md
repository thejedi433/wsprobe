# wsprobe

`wsprobe` verifies WebSocket endpoints the way `curl` verifies HTTP ones: it
performs the RFC 6455 handshake, optionally sends one text frame, reads
messages for a bounded window, and judges declarative expectations with
Nagios-style exit codes — made for cron and CI alerting.

The gap it closes: an endpoint can answer `101 Switching Protocols` while
its producer is dead and no frame ever arrives — invisible to HTTP one-shot
fetchers (pageprobe), header-only probes (latprobe), and liveness monitors.
`sseprobe` covers Server-Sent Events; `wsprobe` covers the full-duplex side.

Stdlib-only Go, no dependencies. Cross-platform (Linux, macOS, Windows).

## Usage

```sh
wsprobe wss://echo.example/ws
wsprobe -expect status=101 -expect min_messages=2 wss://feed.example/ws
wsprobe -send '{"ping":1}' -expect echo='{"ping":1}' -expect close=0 wss://app.example/rpc
wsprobe -config checks.json -json
```

Exit codes: `0` all checks passed, `1` expectation failures, `2` connection
or protocol errors, `3` usage errors.

## Expectations (`-expect type=value`, repeatable)

| Type | Meaning |
| --- | --- |
| `status=101` / `status=401-403` | handshake HTTP status (exact or inclusive range) |
| `min_messages=N` | at least N complete messages received in the window |
| `contains=str` | some message contains the substring |
| `regex=re` | some message matches the Go regexp |
| `max_handshake_ms=N` | TCP+TLS+upgrade completed within N ms |
| `max_first_ms=N` | first message arrived within N ms of connect start |
| `echo=str` | a message equals the sent text exactly (pair with `-send`) |
| `close=1` / `close=0` | server sent / did not send a Close frame |
| `close=1002` | server closed with that exact code (1000-4999; reserved 1004/1006/1015 and the 1016-1999 range are rejected at parse; a status-less Close frame records 1005) |

A handshake rejected with any status other than 101 fails by default; if you
want to *assert* a gate (e.g. `status=401` for an auth wall), give an
explicit `status` expectation.

## Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-timeout` | 15s | overall budget per connection |
| `-window` | 10s | max time to hold the socket open |
| `-send` | — | text frame to send after handshake |
| `-max-messages` | 256 | stop after N messages (1-10000) |
| `-max-message-bytes` | 1MiB | cap per reassembled message |
| `-max-bytes` | 8MiB | cap payload bytes per connection |
| `-parallel` | 8 | concurrent sockets (1-32) |
| `-header` | — | extra handshake header `Name: value` (repeatable) |
| `-origin` | — | Origin header |
| `-subprotocol` | — | Sec-WebSocket-Protocol offer |
| `-insecure` | off | skip TLS verification |
| `-ca` | — | PEM file with extra trusted CAs |
| `-follow` | off | follow handshake redirects |
| `-user-agent` | wsprobe/1.0 | User-Agent |
| `-config` | — | JSON checks file (mutually exclusive with URL args) |
| `-json` / `-quiet` | — | machine-readable / one-line output |

## Config file

```json
{
  "checks": [
    {"name": "live feed", "url": "wss://feed.example/ws",
     "expect": ["status=101", "min_messages=1", "max_first_ms=500"]},
    {"name": "rpc echo", "url": "wss://app.example/rpc",
     "send": "{\"ping\":1}", "expect": ["echo={\"ping\":1}", "close=0"]}
  ]
}
```

## Protocol behaviour

- Validates `Sec-WebSocket-Accept` per RFC 6455 §1.3; rejects masked server
  frames, fragmented control frames, non-minimal lengths, reserved opcodes.
- Reassembles fragmented messages; answers pings with pongs; sends Close(1000)
  at window end (best-effort).
- Rejects a subprotocol the server accepted but the client never offered.
- Hop-by-hop headers in `-header` are dropped; `Connection: Upgrade` and
  `Upgrade: websocket` are always set exactly once.

## Development

```sh
go test ./...            # unit + hermetic loopback-server tests
go vet ./... && gofmt -l .
```

MIT licensed.
