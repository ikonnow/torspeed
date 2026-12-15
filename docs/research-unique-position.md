# torspeed — unique position research

Research pass against primary sources (official docs, Tor specs/proposals,
project repos/manpages, academic papers), 2026-11. Goal: what does the
competitive landscape already provide, and what is defensibly unique here.

## Verified against this checkout

| Claim | Evidence |
|---|---|
| Zero dependencies (stdlib only) | `go.mod:1-3` — module + `go 1.24.5`, no requires |
| Dedicated probe Tor daemon | `main.go` `spawnTor()` / `spawnProbeTor(dir)` |
| Fresh circuit per sample via `IsolateSOCKSAuth` | SOCKS username `isolationToken()` on probes |
| Pin via `SETCONF ExitNodes=<fp>` (strict; no StrictNodes needed) | verified in tor 0.4.9 source, see research-speed-optimization.md §10 |
| Warm pin-swap on the browsing daemon | `main.go` `applyExit`: pin → warm connect → sweep; failure restores previous pin |
| Dead-pin watchdog | `main.go` `pinCheck`: releases pin when relay leaves consensus / loses `Running` / gains `BadExit` |
| Boost hysteresis | `switchRatio = 1.15`, `peakRatio = 0.9`, `peakHold = 30min`, stop after 60 min idle |
| Fail-closed MV3 PAC + failover + WebRTC lockdown + NM autostart | `extension/bg.js:23-33`, `bg.js:69-73`, `bg.js:87`, `bg.js:108-128` |
| Conflux-straggler-aware circuit parsing | `exitFP` handles `PURPOSE=CONFLUX_LINKED` |

## 1. Who else measures and picks Tor exits?

**Nobody ships it.** Verified:

- **Tor Project Exitmap** — an *abuse-detection* scanner (MITM, DNS
  tampering, SSL stripping, CAPTCHA rate). Its only perf-adjacent module
  measures latency, not throughput; README: "a network measurement tool
  and of little use to ordinary Tor users."
  https://github.com/nullhypothesis/exitmap
- **sbws / TorFlow** — the official bandwidth scanners run by directory
  authorities to produce consensus weights. 2-hop circuits from
  datacenter vantages; *not* per-user, *not* exit-3-hop, and explicitly
  forbidden on the public network for anyone else.
  https://github.com/torproject/sbws
- **GitHub scripts** — consensus-weight sorters (`TorNodeExplore`,
  `stem-scripts`, `TorFastExitNodes`), i.e. they sort by the self-reported
  `w` value. Nobody measures through the client's own vantage and pins.
- **Academic path selection** — none shipped:
  - Snader & Borisov, *A Tune-up for Tor* (NDSS'08) — the direct academic
    ancestor of this tool's thesis: client-side *measured* bandwidth
    beats consensus weight. Implemented, tested live, never merged.
    https://www.ndss-symposium.org/ndss2008/a-tune-up-for-tor-improving-security-and-performance-in-the-tor-network/
  - LASTor (S&P'12) — AS/geo-aware path selection, ~25% latency cut, never merged.
  - PredicTor (USENIX'18 → TOPS'25) — ML path prediction, +11–23%, never merged.
  - CLAPS (CCS'20) — dirauth-computed location masks, never merged.

**Tor's own speed work** (all already active in 0.4.9.x):

| Feature | Shipped | Note |
|---|---|---|
| prop324 congestion control (Tor-Vegas) | 0.4.7.7 (2022) | on via consensus `cc_alg=2` |
| prop329 Conflux (2-leg splitting) | 0.4.8.1-alpha | pre-built sets, ≥60% exit support → 3 sets |
| KIST scheduler | 0.3.2.9 (2018) | helps *relays*, not a client knob |
| NumEntryGuards | — | default 1 primary guard |

Exit selection remains consensus-weight random — **there is no
user-facing "pick the fast exit" in Tor, Tor Browser, or arti.**

## 2. Who gives Tor a "VPN" UX?

| Tool | Mechanism | Exit selection | Limits vs torspeed |
|---|---|---|---|
| anonsurf / kalitorify / Nipe | iptables nat → tor TransPort+DNSPort | none | **Linux-only** — TransPort is Unix-only per tor manpage |
| Tallow (Windows) | WinDivert packet capture → tor | none | driver-level, no exit control |
| Orbot (Android) | VpnService tun → tor | none | mobile only |
| Whonix / Tails | VM/OS isolation via iptables | none (Whonix quotes Tor FAQ *against* node overrides) | full OS stack |
| OnionFruit (Windows) | tor + system proxy + .onion DNS | country pinning only | no speed |
| OnionHop | spawned tor.exe/arti, country/node pinning | manual, no measurement | no bg loop, no browser fail-close |
| Brave Private w/ Tor | bundled tor, per-site SOCKS isolation | **none — confirmed absent** | "sluggish internet" per Brave docs |
| ProtonVPN Tor-over-VPN | VPN server → Tor | invisible to user | "very slow", trust concentrated in provider |
| NodeX-VPN (arti) | latency test before connect | latency-only | no throughput, no bg loop, arti-only |
| Kicksecure tor-control-panel | Qt GUI | PR #1 (closed unmerged): pinning + "Prefer Fastest" = highest consensus weight; filed audit cites critical vulns | desktop app, no browser integration |
| Tor Control (add0n ext) | extension spawns tor, proxy, WebRTC | none | no measurement/pinning |

**Structural point:** the iptables "tor-VPN" category cannot run on
Windows/macOS (tor manpage: TransPort needs "BSDs' pf or Linux's
IPTables"). torspeed's PAC/SOCKS approach works wherever Chromium runs.

## 3. The intersection

No shipped product combines any two of: (a) measured-throughput exit
ranking, (b) non-disruptive pinning on a live bundled daemon, (c)
continuous background optimization, (d) fail-closed browser integration,
(e) zero-config discovery of shipped tor binaries. torspeed has all five.

The single closest codebase (Kicksecure tor-control-panel PR #1) was
closed unmerged, ranks by consensus weight (the metric Snader/Borisov
proved inadequate), and carries a filed vuln audit.

## 4. Defensible moats (ranked)

1. **The integrated non-disruptive optimization loop** — probe daemon →
   warm pin-swap → conflux-aware straggler sweep → dead-pin watchdog →
   15%-hysteresis boost. Each piece is small; the *composition* encodes
   tor-internals facts a clone must rediscover in source (SETCONF
   ExitNodes kills prebuilt circuits — config.c:2335-2360; conflux legs
   can carry stale exits; top-60 pools concentrate on shared /24 uplinks
   → `pickDiverse`).
2. **Zero-config bundled-daemon discovery across 3 OSes** — Brave's
   `tor/watch` + cookie auth + read-only component dirs where SETCONF is
   the *only* channel (brave-browser#40370); TB 9151; system 9051;
   spawned fallback. Unglamorous plumbing nobody else does.
3. **The browser-integration surface** — fail-closed `pacScript.
   mandatory:true`, SOCKS5 failover list, last-known-port fallback,
   throttled `onProxyError` resync, WebRTC lockdown, NM autostart.
   No competitor has any of it; it's the difference between
   "a tor tool" and "a product".
4. **Embryonic data moat** — per-exit × vantage × time-of-day throughput
   is data nobody collects (sbws = datacenter vantage for consensus
   weights; Onionoo = no client-side measurements). Persisting it turns
   it from per-process state into a local exit-reputation DB — the seed
   of "Waze for Tor exits". Not yet a moat: currently in-memory only.

Not moats: the core idea (published 2008), the primitives (public
control-spec), any single feature (pinning exists in 4+ tools).

## 5. Honest weakest points of "Tor-as-browser-VPN"

1. **Exit pinning optimizes 1 of 3 hops** — all circuits share the one
   long-term primary guard; a slow guard caps everything. Deliberate
   anonymity-preserving limit (EntryNodes untouched); conflux partially
   mitigates (2nd leg = 2nd guard).
2. **No UDP — it is not a VPN.** TCP streams only (UDP-over-Tor remains
   unimplemented prop 339). QUIC/WebRTC-media/VoIP fall back or die.
   https://spec.torproject.org/proposals/339-udp-over-tor.html
3. **CAPTCHAs/site-blocking is exit-*reputation*-driven** — pinning
   picks a *faster* exit, not a *cleaner* one; can occasionally worsen.
   https://blog.cloudflare.com/the-trouble-with-tor/
4. **Fingerprint ≠ IP** — a normal browser leaks identity regardless of
   exit. Brave's docs: "Brave does NOT implement most of the privacy
   protections from Tor Browser." (README is already honest about this.)
5. **Tor Project discourages ExitNodes** — pinning trades exit diversity
   for speed; README acknowledges it.
6. **Structural speed ceiling** — 3-hop volunteer bandwidth; ~5–15 Mbit/s
   typical vs a real VPN. torspeed moves you to the *front* of the Tor
   distribution; it cannot move the distribution.

## Verdict

**torspeed is the only tool that turns any already-installed Tor daemon —
including browsers' bundled, un-modifiable ones — into a self-optimizing
connection:** continuous real-exit benchmarking on a private probe
daemon, warm pinning of the winner on the browsing daemon without
breaking its circuits, wrapped in a fail-closed browser routing UX.

Watch items: Kicksecure tor-control-panel's feature branch (if merged,
narrows moat #1) and arti's maturing RPC (could host clones — but arti
cannot drive Brave's/TB's bundled c-tor daemons, which is torspeed's
home turf).
