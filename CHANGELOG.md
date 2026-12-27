# Changelog

## v0.8

- Popup reworked towards Chromium extension best practices: real CSS
  reset (the default 8 px body margin plus content-box padding used to
  push the toggle switches past the window edge), width 210 → 250 px (exact sizing, no default-margin waste),
  the big number grows 29 → 44 px and shrinks-to-fit instead of
  overflowing, and empty probe/log/result rows collapse instead of
  reserving blank space.
- Popup and dashboard: the big number gains a live / max-possible
  toggle in the caption row, defaulting to *auto* – live throughput
  while traffic actually flows, otherwise the maximum the current route
  can do (the measured Tor value when the tab is routed via Tor, the
  no-Tor baseline otherwise). Flipping the toggle leaves auto mode until
  the next finished measurement; the choice persists across popup
  openings (`chrome.storage`) and dashboard reloads (`localStorage`).
  The "auto" chip next to the toggle is clickable in manual mode and
  returns to auto – without it manual mode was a dead end whenever no
  measurement can finish (e.g. no Tor daemon reachable).
- Popup and dashboard warn in the status line when no usable Tor daemon
  exists (orange, replacing the pin status) – clicking "Find fastest
  exit" in that state used to just flip the button back with only a tiny
  log line as feedback, looking exactly like a broken hunt.
- Dashboard rebuilt to mirror the popup one-to-one: same elements,
  order and mode logic, the same toggle switches instead of native
  checkboxes, German/English detection – log viewer and "Open Tor
  window" folded into collapsed `<details>` sections below the primary
  controls.
- Popup can be popped out into a floating window (arrow button, top
  right) that survives focus loss – extension popups close the moment
  they lose focus, so watching live traffic was impossible without it.
  The detached copy is the same page with full extension privileges and
  does not offer to spawn further windows.
- Accessibility pass: the toggle switches were `display:none` inputs and
  therefore unreachable by keyboard – they are now invisible overlays
  that keep focus, get a focus ring, and every icon-only control carries
  an aria-label (the visible label text sits outside the `<label>`, so
  screen readers used to read nothing at all).
- Extension finally ships proper icons (16/32/48/128, speedometer in
  torspeed green) instead of the default puzzle piece, plus a tooltip
  title on the toolbar action. `torspeed --install-ext` installs the
  icons along with the rest.
- Staleness fix: when traffic stops, the display now flips back to
  "max possible" ~4 s later instead of whenever the next 5 s poll
  happened to fire – Tor sends no bandwidth events at all while idle,
  so nothing else triggered the re-render.
- Detail pass measured against WCAG contrast ratios: the light scheme
  rendered the result green at 2.6:1 and the Compare link at 1.8:1
  (AA needs 4.5:1) – both now pass, as do the previously marginal
  log/meta lines in the dark scheme. The Compare control was an `<a>`
  without href and therefore unreachable by keyboard; it is a real
  button now, the popout button grew to a 24 px hit target with a
  visible focus ring, the popup document carries a `<title>` (the
  detached window's title bar used to show the raw chrome-extension
  URL) and a dynamic `lang`, and `prefers-reduced-motion` disables the
  pulse/slider animations. The popout glyph is now the conventional
  open-in-new icon (box with an arrow breaking out top right) instead
  of a bare arrow. Button text now passes AA as well: white on the
  green measured 2.5:1 and white on the light scheme's secondary gray
  2.9:1 – the buttons are near-black on green and dark on light gray
  now.
- Always-on-top overlay: once popped out, a pin button (same corner)
  re-hosts the UI in a document picture-in-picture window – the only
  kind of window Chromium allows extensions to float above others
  (`chrome.windows`' `alwaysOnTop` is read-only). The PiP context has
  no extension APIs of its own, so the detached window injects a shim
  delegating storage/messaging to its real chrome object before
  booting popup.js there, then minimizes itself to keep that bridge
  (and the browser-proxy toggle) alive; closing the overlay restores
  the detached window and re-syncs whatever was changed inside the
  overlay (display mode, routing toggles, daemon state). The overlay's
  content size is passed exactly at creation – resizing inside a PiP
  programmatically requires a user gesture per specification, so it
  could never correct itself afterwards – and content growth no longer
  clips horizontally (a vertical scrollbar would eat 15 px of the
  fixed width). The position is Chromium's alone: the specification
  forbids positioning control as spoofing protection, so the window
  opens at the bottom right of the screen and reuses the last manual
  position while the detached window lives (the cache is in-memory
  only, nothing is persisted across sessions). Verified end-to-end
  including toggle interaction through the bridge.
- Resizable contexts flow with the window: in the detached window and
  the overlay the panel is no longer hard-wired to 250 px – rows and
  buttons stretch and the big number scales with the width (viewport
  units), so manually resizing no longer leaves a dead frame. The
  action popup itself deliberately stays fixed-width: it has no
  viewport of its own (Chromium measures it around the content), so
  viewport units would be circular there.
- Popout positioning and exact-fit sizing: the detached window opens
  near the browser window's top right (where the action popup visually
  hangs) instead of wherever Chromium cascades, and calibrates its
  size onto the content by measuring its own frame (outer minus inner)
  rather than guessing static chrome offsets – this re-fits when the
  content height changes but stops permanently once the user resizes
  manually. The PiP inherits that calibrated size through the creation
  hints.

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
