# ANAJAK VPN for iOS (Flutter)

Port of the Android client (`AJKVPN.zip`) to Flutter + a Swift Network Extension.
UI, 13 themes, folders, subscriptions, settings, link format and the wire protocol match the Android app.

**Transports:** WebSocket · XHTTP · AJKDNS (TXT / DNSKEY, custom resolver) · AJKDNS2 (TXT / DNSKEY) · SOCKS5, security none / TLS,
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
* AAAA queries are answered locally (tunnel is IPv4-only), IPv4 DNS is always set (carrier DNS is often IPv6-only), MTU 1400.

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
