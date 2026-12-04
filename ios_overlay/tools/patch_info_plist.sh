#!/bin/sh
# Registers the ajk:// URL scheme (open links from Telegram / Safari) and Flutter deep linking in Runner/Info.plist.
P="$(dirname "$0")/../Runner/Info.plist"
B=/usr/libexec/PlistBuddy
$B -c "Set :CFBundleDisplayName 'ANAJAK VPN'" "$P" 2>/dev/null || $B -c "Add :CFBundleDisplayName string 'ANAJAK VPN'" "$P"
$B -c "Delete :CFBundleURLTypes" "$P" 2>/dev/null
$B -c "Add :CFBundleURLTypes array" "$P"
$B -c "Add :CFBundleURLTypes:0 dict" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLName string com.ajkvpn.kh" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes array" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string ajk" "$P"
$B -c "Set :FlutterDeepLinkingEnabled true" "$P" 2>/dev/null || $B -c "Add :FlutterDeepLinkingEnabled bool true" "$P"
echo "Info.plist patched"
