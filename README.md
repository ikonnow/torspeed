# torspeed

[![ci](https://github.com/ikonnow/torspeed/actions/workflows/ci.yml/badge.svg)](https://github.com/ikonnow/torspeed/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/ikonnow/torspeed)](https://github.com/ikonnow/torspeed/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A VPN for your browser — powered by Tor, and actually fast.** One
switch routes all browser traffic fail-closed through Tor (no clearnet
fallback); torspeed continuously measures real exit relays and pins the
fastest one. Single binary, zero dependencies, everything local. Works
with Brave's bundled Tor, Tor Browser and system tor.

![torspeed popup during a hunt](docs/screenshot.png)

## Install

```sh
go install github.com/ikonnow/torspeed@latest   # or a binary from Releases
torspeed --install-ext                          # writes extension + native host
```

Then `brave://extensions` → **Developer mode** → **Load unpacked** →
`~/src/torspeed/extension` → enable **Allow in Incognito**. Click the
toolbar icon — the extension auto-starts `torspeed --serve` (API +
dashboard `127.0.0.1:8765`), which finds your Tor daemon or spawns one.

The popup shows live throughput while traffic flows, otherwise the
maximum the current route can do (a manual live/max toggle sits in the
caption row). Two window controls hide in the top right corner: the
arrow pops the UI out into a floating window that survives focus loss,
and the pin inside that window re-hosts it as an always-on-top overlay
(document picture-in-picture) — both resize freely and the panel flows
along.

## What it does

- **Route browser via Tor** — one toggle, all browser traffic through
  Tor via a fail-closed PAC: SOCKS5 failover across every ready daemon,
  loopback stays DIRECT, no clearnet fallback ever. WebRTC is locked to
  `disable_non_proxied_udp`. Unreachable Tor = dead pages, never a leak.
- **Find & pin the fastest exit** — real download measurement per exit
  (steady-state, fresh circuit per sample, /24-diverse candidates), then
  `SETCONF ExitNodes` on the winner. Measuring runs on a **dedicated
  probe tor daemon** — your browsing is never interrupted by a hunt.
- **Boost** — keeps sampling exits in the background after a hunt and
  switches only on a confirmed ≥15 % improvement; backs off and stops
  itself when nothing better exists.
- **System proxy → Tor** — one flag/toggle sets the OS SOCKS proxy
  (macOS `networksetup`, GNOME `gsettings`, Windows WinINET settings) so
  proxy-aware apps follow. Not a kernel VPN: apps ignoring the system
  proxy bypass it.
- **Zero-config daemon discovery** — Brave's bundled tor, Tor Browser,
  system tor or a spawned own daemon; cookie auth, no torrc edits.

## What it protects — honestly

| ✔ Protected | ✘ Not protected |
|---|---|
| Your IP from sites & trackers (verify against the shown exit IP) | Your **fingerprint** — the browser stays identifiable |
| ISP sees only "uses Tor", not the destinations | Sites see *that* you use Tor → CAPTCHAs possible |
| No clearnet leak, ever (fail-closed while the toggle is on) | Other apps — only this browser's traffic is covered |
| Remote DNS via SOCKS5, WebRTC can't leak the IP | One pinned exit sees your whole session — speed trades exit diversity (`--unpin` anytime) |

Hard limits: **TCP only** (no UDP — QUIC/HTTP3, WebRTC media, VoIP fall
back or fail) and a **structural speed ceiling** — three volunteer hops
mean ~5–15 Mbit/s even on a fast line. torspeed moves you to the front
of what Tor offers; it cannot make Tor faster than Tor is.

## Two ways to use it

**Everyday privacy: Brave + extension.** IP hidden, fail-closed, fast
exit — your normal browser fingerprint stays. Right for "sites must not
know my address", geo-blocks, private browsing without logins.

**Real anonymity: Tor Browser + the same daemon.** No extension needed
(and discouraged there) — run `torspeed --serve`, select the Tor Browser
daemon in the dashboard, hunt & pin. You get Tor Browser's fingerprint
uniformity *plus* the speed optimization. An extension can never
replicate that uniformity (workers, CSS and TLS fingerprint stay real).

## CLI

| Flag | Does |
|---|---|
| *(none)* | One-shot speed test through the active daemon |
| `--hunt` | Probe exits on the probe daemon, pin the winner |
| `--serve` / `--port N` | Local API + dashboard + extension backend (8765) |
| `-w` / `-c` | Live throughput / show circuits + pin |
| `--exit NAME` / `--unpin` | Pin a specific exit / remove the pin |
| `--proxy` / `--noproxy` | System SOCKS proxy on/off |
| `--compare` | Measure all daemons, activate the fastest |
| `--start-tor` / `--open` | Spawn own tor / launch a Tor window |
| `--install-ext` | Write extension files + native host manifest |
| `--target M` / `--candidates N` / `--samples N` | Hunt tuning (0 / 8 / 2) |
| `--maxmb N` | Byte budget per speed test (20) |

Dashboard at `http://127.0.0.1:8765` mirrors the popup (except browser
routing). Raw API: `POST /api/{hunt,measure,stop,unpin,compare}`,
`/api/proxy?on=0|1`, `/api/boost?on=0|1`, `/api/daemon?addr=…`,
`GET /api/status`.

## How it works

- **Discovery:** Brave `tor/watch/controlport` → Tor Browser 9151 →
  system 9051 → spawned; `PROTOCOLINFO` + cookie auth.
- **Candidates:** random draw from top-60 `Exit`+`Running` relays whose
  policy covers 80+443, preferring distinct /24 subnets (the pool
  concentrates operators on shared uplinks); `BadExit` skipped.
- **Measurement:** up to 3 parallel streams over SOCKS5; each sample a
  random SOCKS user → `IsolateSOCKSAuth` → fresh circuit. Score =
  steady-state rate (build/TTFB/slow-start excluded); samples verified
  against the pinned exit (a stale conflux leg can carry the old one).
- **Pinning:** new exit's circuit warmed first, then non-matching
  circuits swept — open tabs switch without reload. A watchdog releases
  the pin if the relay leaves the consensus, loses `Running` or gains
  `BadExit` (ExitNodes is strict — a dead pin would blackhole traffic).
- **Probe daemon:** `--serve` spawns a private tor at
  `~/.torspeed/probe`; all candidate `SETCONF ExitNodes` happen there,
  never on your browsing daemon.

## Development

```sh
make            # gofmt + vet + go test -race + jscheck + jstest + build
make test / make jstest / make release
```

Platforms: macOS / Linux / Windows. Android: Termux + `pkg install tor`.

## Troubleshooting

- **Popup `offline`:** API unreachable — the native host should
  auto-start `--serve`; check `curl http://127.0.0.1:8765/api/status`.
- **`No Tor daemon reachable`:** routing is on but no daemon is ready —
  run `torspeed --start-tor` or open a Tor window.
- **Extension won't load:** re-run `--install-ext`; reload the card.
