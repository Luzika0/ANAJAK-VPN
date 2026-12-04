import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Bridge to the Swift side (ios/Runner/VpnBridge.swift).
class Native {
  static const _m = MethodChannel('ajk/vpn');
  static const _e = EventChannel('ajk/vpn/events');

  static Stream<Map<dynamic, dynamic>> events() =>
      kIsWeb ? const Stream<Map<dynamic, dynamic>>.empty() : _e.receiveBroadcastStream().cast<Map<dynamic, dynamic>>();

  static Future<void> connect(String configJson, String name) async =>
      _m.invokeMethod('connect', {'config': configJson, 'name': name});

  static Future<void> disconnect() async => _m.invokeMethod('disconnect');

  /// Full AJK handshake to the server and on to 1.1.1.1:443, in ms. Throws PlatformException(message) on failure.
  static Future<int> ping(String profileJson, String deviceId, String deviceName, {int timeoutMs = 6000}) async =>
      (await _m.invokeMethod<int>('ping', {'profile': profileJson, 'deviceId': deviceId, 'deviceName': deviceName, 'timeoutMs': timeoutMs}))!;

  static Future<Map<String, String>> deviceInfo() async {
    if (kIsWeb) return {};
    return (await _m.invokeMapMethod<String, String>('deviceInfo')) ?? {};
  }

  static Future<String> l1Encrypt(String plain, String seed, String aad) async =>
      (await _m.invokeMethod<String>('l1Encrypt', {'plain': plain, 'seed': seed, 'aad': aad}))!;

  static Future<String?> l1Decrypt(String blob, String seed, String aad) async {
    try { return await _m.invokeMethod<String>('l1Decrypt', {'blob': blob, 'seed': seed, 'aad': aad}); } catch (_) { return null; }
  }

  static Future<String?> l2Decrypt(String blob) async {
    try { return await _m.invokeMethod<String>('l2Decrypt', {'blob': blob}); } catch (_) { return null; }
  }
}
