# Changelog

## v0.7

- Security: the local API no longer answers arbitrary web pages. The
  wildcard CORS header is gone (only the torspeed extension gets CORS),
  requests with a foreign `Origin` or a non-loopback `Host` (DNS
  rebinding) are rejected with 403, and every endpoint except
  `/api/status` requires POST. The printed bookmarklet was removed – it
  relied on cross-site access.
- System proxy → Tor now works on Windows too: it writes the user-scope
  WinINET settings (`socks=host:port`, loopback exempted) and broadcasts
  the change so running apps pick it up. Same semantics as the
  macOS/GNOME backends: proxy-aware SOCKS-capable apps follow, others
  bypass.
- `--install-ext` on Windows now registers the native messaging host
  itself: the manifest goes next to the extension files and each
  browser's HKCU key (`BraveSoftware\Brave-Browser`, `Google\Chrome`)
  points at it – no more manual registry editing, so the extension can
  auto-start `torspeed --serve` out of the box.
- Popup and dashboard show the build version next to the pin status –
  `/api/status` now reports `version` (ldflags-stamped, `dev` for local
  builds).
- Extension: a failed native-host spawn (host missing or no reply) now
  retries after 15 s instead of waiting the full 60 s throttle – a dead
  daemon no longer leaves "Browser über Tor" dark for a minute.
- README rewritten: compact format, honest privacy table (IP protected,
  fingerprint not), the two usage modes (Brave+extension vs Tor
  Browser+daemon) and the hard limits (TCP only, speed ceiling, pin
  tradeoff).
- Hunt display: the big number only turns green while a running probe
  exceeds the leading settled score – a spike you can actually act on.
- Stopping a hunt mid-candidate now discards that candidate's partial
  samples: only fully measured candidates can be pinned, so "Stop &
  keep best" always keeps the best *verified* exit.
- `best_mbps` is a true peak again – a degraded incumbent retest no
  longer overwrites it with a lower value.
- Extension files changed (manifest now `0.7`) – after upgrading, re-run
  `torspeed --install-ext` and reload the unpacked extension so the
  files match the binary. On Windows this also (re)writes the native
  messaging host registration, replacing any hand-written manifest.

## v0.6

- Hunts measure on a dedicated probe tor daemon (`~/.torspeed/probe`,
  spawned automatically) – the per-candidate re-pinning no longer
  abandons the browser's circuits: browsing is not interrupted.
- Graceful exit switch: the pinned exit's circuit is warmed up first,
  then stale circuits are swept; a 10 s watcher sweeps late conflux
  stragglers while a pin is active. No more `SIGNAL NEWNYM`, no reload.
- Per-sample exit verification: each isolated sample's circuits are
  checked against the pinned candidate (stale conflux sets can carry
  the previous exit) and always closed again.
- **Boost**: optional background optimizer keeps sampling exits on the
  probe daemon; switches the pin only at ≥15 % confirmed improvement
  over the incumbent's *proven peak* (decays after 30 min) – a
  congested retest can no longer hand the pin to a worse exit;
  prunes everything without potential, backs off 20 s → 5 min, and
  stops itself after 60 min without improvement. Toggle in the
  popup/dashboard or `POST /api/boost?on=0|1`.
- Measure re-rolls a bad circuit: a result clearly below the pinned
  score closes the no-auth circuits on the pin, warms again, re-measures.
- Hunt candidates are drawn preferring **distinct /24 subnets**: the
  bandwidth-top-60 pool concentrates operators (measured: 22 relays in a
  single /24), so a plain slice repeatedly probed the same uplink.
- Windows: the probe daemon now finds Brave's bundled tor – the
  component binary has no `.exe` suffix, so the old glob never matched
  and every hunt fell back to measuring in place.
- A hunt that finds no usable exit **keeps the previous pin** when it
  measured on the probe daemon (the browsing pin was never disturbed);
  in-place hunts still restore random selection.
- Pin watchdog: while a pin is active, `--serve` health-checks the exit
  every 60 s. `ExitNodes` is strict, so a relay gone from the consensus,
  no longer `Running` or flagged `BadExit` would leave the browser
  without exit circuits – such pins are now released automatically, the
  circuits still using that exit are closed and boost stops (its
  incumbent is gone). Country/list pins, transient directory gaps and
  pins a hunt/boost replaced meanwhile are never touched.
- Extension: proxy state changes are serialized in the background worker
  and stale async replies are ignored in the popup (generation counter) –
  fixes first-enable and toggle-on/off races.
- Status API gains `boost`, `boost_auto`, `boost_probes`,
  `boost_switches`, `probe`.
- Extension files changed (manifest now `0.6`) – after upgrading, re-run
  `torspeed --install-ext` and reload the unpacked extension so the
  files match the binary.

## v0.5

- Fail-closed browser routing via PAC script (`Route browser via Tor`):
  SOCKS5 entries for every ready daemon, loopback stays DIRECT,
  no clearnet fallback; WebRTC forced to `disable_non_proxied_udp`.
- System proxy toggle (macOS `networksetup`, GNOME `gsettings`),
  auto-re-pointed to a ready daemon every 30 s while `--serve` runs.
- `--compare`: measures all discovered daemons sequentially, activates
  the winner.
- Popup/dashboard: live throughput, hunt progress shows fastest score
  so far, toolbar badge follows the leading value.
- API: routes renamed (`/api/vpn` → `/api/proxy`,
  `/api/versus` → `/api/compare`) – re-run `torspeed --install-ext`
  when upgrading.
- `--version` flag; release binaries for macOS (arm64/amd64), Linux
  (amd64/arm64) and Windows (amd64).
