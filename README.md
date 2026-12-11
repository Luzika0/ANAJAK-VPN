# ANAJAK VPN for iOS (Flutter)

Port of the Android client (`AJKVPN.zip`) to Flutter + a Swift Network Extension.
UI, 13 themes, folders, subscriptions, settings, link format and the wire protocol match the Android app.

**Transports:** WebSocket · XHTTP · gRPC · AJKDNS (TXT / DNSKEY, custom resolver) · AJKDNS2 (TXT / DNSKEY) · SOCKS5, security none / TLS,
WS + HTTP proxy + payload. Locked links `ajk://L1.` and `ajk://L2.` (device key in the Keychain), congestion BBR/CUBIC request, DNS cache,
hourly subscription auto-update.

## Status: written, NOT compiled
This was produced on Linux without Xcode / Swift / Flutter, so nothing here has been built or run. Expect a few compile errors
(Swift concurrency / Network.framework details) on first build; they should be small. Test on a real device (Packet Tunnel does not run in the simulator).

## Build
Requirements: macOS, Xcode 15+, Flutter 3.22+, a paid Apple Developer account with the **Network Extensions → Packet Tunnel** capability.

```sh
flutter create --platforms=ios --org com.ajkvpn --project-name ajkvpn .   # generates ios/Runner.xcodeproj
cp -R ios_overlay/* ios/                                                   # Swift core, extension, bridge, AppDelegate
flutter pub get && cd ios && pod install
ruby tools/setup_ios.rb && sh tools/patch_info_plist.sh && cd ..
open ios/Runner.xcworkspace
```
The Runner asset catalog uses `assets/logo.png` for the iOS app icon and launch image; the plist patch sets the display name to **ANAJAK VPN**.
In Xcode: pick your **Team** for both targets (Runner, PacketTunnel), check the bundle ids (`<id>` and `<id>.PacketTunnel`), enable
Network Extensions (Packet Tunnel) for both App IDs, then Run on a device. `setup_ios.rb` adds the extension target, compiles
`Core/*.swift` into both targets (the app uses it for latency tests), embeds the extension and sets iOS 16 as minimum.

## GitHub cloud build (no Mac needed)
`.github/workflows/ios-build.yml` builds an unsigned IPA on a GitHub macOS runner.
Push to `main` (or Actions -> *iOS build* -> *Run workflow*), then download the artifact **ANAJAK-VPN-unsigned-ipa** and sign/install it
with 3uTools, Sideloadly or AltStore. Tick *release* when running manually to also attach the IPA to a GitHub Release.

## Mobile data fix
* A connection in `waiting` state is no longer treated as failed (mobile data flaps through it); a deadline decides instead.
* First probe is retried once (radio wake-up), warm sockets are rebuilt when the device switches Wi-Fi <-> mobile data.
* Server name is resolved by the app (`HostResolver`: system lookup, then DNS-over-HTTPS to 1.1.1.1 / 8.8.8.8 by IP), fixing `Network error (96)` on 5G.
* AAAA queries are answered locally (tunnel is IPv4-only), IPv4 DNS is always set (carrier DNS is often IPv6-only), MTU 1400.

## Long-session speed + stability fix (same as Android 1.2.1)
Swift port of the Android fixes; wire format, links and UI are unchanged.
* **DNS 1 / DNS 2 tunnels self-heal** (`DnsProxy.swift`): a tiny probe query detects a silently dead tunnel in ~1-2 s and rebuilds it; a lookup with no
  answer is retried once; a slow resolver is **hedged to the other one** (DNS 1 slow -> DNS 2 is asked too, first answer wins, shown as coming from DNS 1);
  an idle tunnel sends a keepalive every 25 s.
* **Network switch** (`PacketTunnelProvider.networkChanged`, `NetStack.networkChanged`, `AjkClient.resetPool`): on Wi-Fi <-> mobile data the DNS tunnels,
  warm sockets and cached server address are rebuilt and stuck app connections are reset so apps reconnect at once (at most once per 10 s).
* **WS + XHTTP warm connections stay warm** (`AjkClient.swift`): a keeper replaces pooled connections before they expire while the VPN is in use
  (WS: 3 ready connections, XHTTP: 2, 9 s TTL). **XHTTP now has a warm pool** too (it had none).
* **Server address** (`HostResolver.swift`): an expired cache entry is answered at once and refreshed in the background instead of blocking a connection.
* **XHTTP**: uplink read timeout 60 s -> 20 s.
* **AJKDNS / AJKDNS2 transport** (`DnsStream.swift`): gentler start (window 48 -> 24, burst 48 -> 32), jitter-tolerant timers (RTO min 100 -> 200 ms,
  tail-loss probe 2 x RTT + 4 x variance), quicker loss reaction, a chunk at the retry limit is only fatal after 20 s of silence, idle polling backs off.
* Default DNS is now `8.8.8.8` + `1.1.1.1` (two independent providers; existing settings are kept).
* New logo: app icon (all sizes, opaque as iOS requires), launch image, in-app logo, web icons.

## gRPC + XHTTP (ported from Android)
* `Core/H2.swift` minimal HTTP/2 client (`H2Conn`) + flow-controlled read buffer (`StreamInbox`); 1 MB receive window, credit returned when the app reads.
* `Core/GrpcStream.swift` (Android `GrpcStream.java`): Xray "gun" over h2 (TLS ALPN) or h2c. Used by AJK type `grpc` and V2RAY net `grpc`.
* `Core/V2XhttpStream.swift` (Android `V2XhttpStream.java`): V2RAY net `xhttp` / `splithttp`; TLS = h2 packet-up (GET down, POST packets up), plain = HTTP/1.1 stream-one.
* `TcpConn` got ALPN (`TLSSpec.alpn`, `Transport.connectH2`). New files are picked up by `setup_ios.rb` automatically.
* Still not built (no Swift toolchain here). Not ported: `httpupgrade` for the AJK type, VayDNS, `vless://` / `vmess://` import.

## Layout
```
lib/            Flutter: profile.dart (links), store.dart (state + subscriptions), theme.dart, ui/
ios_overlay/Core/   Swift port of core/*.java: AjkChannel, WS, XHTTP, DnsStream (DNS + DNS2), Socks5, NetStack, TcpFlow, DnsProxy
ios_overlay/PacketTunnel/PacketTunnelProvider.swift   utun <-> NetStack
ios_overlay/Runner/ AppDelegate + VpnBridge (VPN control, ping, L1 / L2 crypto)
docs/sub.php    example subscription script (unchanged)
```

## Differences from Android (iOS limits)
* VPN permission is the system dialog on first connect; no foreground notification / speed in notification.
* Network extension memory is ~50 MB: max 300 flows, 64 KB buffer per flow (Android: 600 / 128 KB).
* Own tunnel sockets bypass the VPN automatically (no `addDisallowedApplication`).
* No signature check (`Integrity.kt`) and no build-time lock key; set `Profile.lockSeed / lockAad` in `lib/profile.dart` for your own L1 key.
* Telegram / website links in About are empty: set them in `AboutSheet(telegram:, website:)`.
* Latency shows 50 % of the measured value, same as Android (`AppStore.pingScalePercent`, set to 100 for real values).
* Clipboard banner uses `Clipboard.hasStrings()` first; iOS 16+ may still ask "Allow paste".

## Synced with Android build 1836bc55

Ported to Flutter/Swift: animated header logo (9 WebP frames, foreground only, still frame when animations are off) and the angry
logo on VPN error; subscription containers in the All list (name, "SUB · n servers", expiry, Update button, collapse arrow, soft panel,
SUB badge); the Update bar inside an open subscription folder; new servers/subscriptions inserted on top; encrypted-subscription
servers cannot be deleted; `ErrText.clean` for all user-visible errors; vless:// and vmess:// import; https-only subscriptions
(2 MB limit, `ajk://sub?url=` deep link); `Profile.hostHeader`; scroll glide/fade; updated `subscription_docs.txt` and `docs/sub.php`.

Not ported (Android-only, no iOS equivalent): ProtectedGet / via-tunnel download routes, foreign-VPN handling (RealNet),
foreign-VPN ping fallback, multi-network routes. On iOS the app's own traffic already uses the tunnel when it is up.

None of this was compiled or run (no Flutter/Swift toolchain was available): build and test on a Mac before release.
