import Flutter
import UIKit
import NetworkExtension
import CryptoKit
import Security

/// Flutter <-> native: VPN control, latency probe, link crypto (locked links L1 / device key L2).
final class VpnBridge: NSObject, FlutterStreamHandler {
    static let shared = VpnBridge()
    private var manager: NETunnelProviderManager?
    private var sink: FlutterEventSink?
    private var timer: Timer?
    private var lastError: String?
    private var observer: NSObjectProtocol?

    func register(_ messenger: FlutterBinaryMessenger) {
        FlutterMethodChannel(name: "ajk/vpn", binaryMessenger: messenger).setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
        FlutterEventChannel(name: "ajk/vpn/events", binaryMessenger: messenger).setStreamHandler(self)
    }

    // ------------------------------------------------------------------ stream
    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        sink = events
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in self?.push() }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.push() }
        load { [weak self] _, error in
            if let error = error {
                self?.lastError = self?.describe(error, operation: "Loading VPN status")
            }
            self?.push()
        }
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        sink = nil; timer?.invalidate(); timer = nil
        if let o = observer { NotificationCenter.default.removeObserver(o) }
        return nil
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .connected: return "connected"
        case .connecting, .reasserting: return "connecting"
        case .disconnecting: return "disconnecting"
        default: return "idle"
        }
    }

    
private func push() {
    guard let m = manager, let sink = sink else { return }

    let st = m.connection.status
    var ev: [String: Any] = ["status": statusName(st)]

    if st == .connected {
        guard let session = m.connection as? NETunnelProviderSession else {
            sink(ev)
            return
        }

        do {
            try session.sendProviderMessage(Data("s".utf8)) { data in
                if let d = data,
                   let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                    ev["up"] = o["up"]
                    ev["down"] = o["down"]
                    ev["flows"] = o["flows"]
                }

                DispatchQueue.main.async {
                    sink(ev)
                }
            }
        } catch {
            ev["error"] = error.localizedDescription

            DispatchQueue.main.async {
                sink(ev)
            }
        }

    } else if st == .disconnected && lastError == nil,
              #available(iOS 16.0, *) {

        m.connection.fetchLastDisconnectError { [weak self] err in
            if let e = err {
                self?.lastError = e.localizedDescription
            }

            var e2 = ev

            if let le = self?.lastError {
                e2["error"] = le
            }

            DispatchQueue.main.async {
                sink(e2)
            }
        }

    } else {
        if let le = lastError {
            ev["error"] = le
        }

        sink(ev)
    }
}

    // ------------------------------------------------------------------ manager
    private func describe(_ error: Error, operation: String) -> String {
        let e = error as NSError
        return "\(operation) failed [\(e.domain) / \(e.code)]: \(e.localizedDescription)"
    }

    private func load(_ done: @escaping (NETunnelProviderManager?, Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] list, error in
            if let error = error {
                done(nil, error)
                return
            }
            let m = list?.first ?? NETunnelProviderManager()
            self?.manager = m
            done(m, nil)
        }
    }

    private func connect(_ json: String, name: String, result: @escaping FlutterResult) {
        lastError = nil
        load { [weak self] m, loadError in
            guard let self = self else { return }
            if let error = loadError {
                let message = self.describe(error, operation: "Loading VPN configuration")
                self.lastError = message
                result(FlutterError(code: "vpn_load_failed", message: message, details: nil))
                return
            }
            guard let m = m else {
                result(FlutterError(code: "vpn_unavailable", message: "iOS did not provide a VPN configuration manager", details: nil))
                return
            }

            let appBundleID = Bundle.main.bundleIdentifier ?? "com.ajkvpn.ajkvpn"
            let providerBundleID = appBundleID + ".PacketTunnel"
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = providerBundleID
            proto.serverAddress = "AJK VPN"
            proto.providerConfiguration = ["config": json]
            m.protocolConfiguration = proto
            m.localizedDescription = name.isEmpty ? "AJK VPN" : name
            m.isEnabled = true

            m.saveToPreferences { [weak self] saveError in
                guard let self = self else { return }
                if let error = saveError {
                    let message = self.describe(error, operation: "Saving VPN configuration for \(providerBundleID)")
                    self.lastError = message
                    NSLog("AJK VPN: %@", message)
                    result(FlutterError(code: "vpn_save_failed", message: message, details: nil))
                    return
                }

                m.loadFromPreferences { [weak self] reloadError in
                    guard let self = self else { return }
                    if let error = reloadError {
                        let message = self.describe(error, operation: "Reloading VPN configuration")
                        self.lastError = message
                        NSLog("AJK VPN: %@", message)
                        result(FlutterError(code: "vpn_reload_failed", message: message, details: nil))
                        return
                    }

                    do {
                        try m.connection.startVPNTunnel()
                        result(true)
                    } catch {
                        let message = self.describe(error, operation: "Starting VPN tunnel")
                        self.lastError = message
                        NSLog("AJK VPN: %@", message)
                        result(FlutterError(code: "vpn_start_failed", message: message, details: nil))
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ calls
    private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let a = call.arguments as? [String: Any] ?? [:]
        switch call.method {
        case "connect": connect(a["config"] as? String ?? "", name: a["name"] as? String ?? "", result: result)
        case "disconnect": manager?.connection.stopVPNTunnel(); result(true)
        case "ping":
            guard let pj = a["profile"] as? String, let p = try? Profile.decode(json: pj) else { result(FlutterError(code: "ping", message: "bad profile", details: nil)); return }
            AjkChannel.setDevice(id: a["deviceId"] as? String ?? "", name: a["deviceName"] as? String ?? "")
            let timeout = a["timeoutMs"] as? Int ?? 6000
            Task {
                do { let ms = try await AjkClient(p).probe(host: "1.1.1.1", port: 443, timeoutMs: timeout); result(ms) }
                catch { result(FlutterError(code: "ping", message: error.localizedDescription, details: nil)) }
            }
        case "deviceInfo":
            result(["name": UIDevice.current.name, "os": "iOS", "osVersion": UIDevice.current.systemVersion, "model": VpnBridge.model(),
                    "publicKey": LinkCrypto.devicePublicKey()])
        case "l1Encrypt":
            do { result(try LinkCrypto.l1Encrypt(Array((a["plain"] as? String ?? "").utf8), seed: a["seed"] as? String ?? "", aad: a["aad"] as? String ?? "")) }
            catch { result(FlutterError(code: "crypto", message: "cannot lock link", details: nil)) }
        case "l1Decrypt":
            if let s = try? LinkCrypto.l1Decrypt(a["blob"] as? String ?? "", seed: a["seed"] as? String ?? "", aad: a["aad"] as? String ?? "") { result(s) }
            else { result(FlutterError(code: "crypto", message: "bad", details: nil)) }
        case "l2Decrypt":
            if let s = try? LinkCrypto.l2Decrypt(a["blob"] as? String ?? "") { result(s) }
            else { result(FlutterError(code: "crypto", message: "bad", details: nil)) }
        default: result(FlutterMethodNotImplemented)
        }
    }

    static func model() -> String {
        var s = utsname(); uname(&s)
        return withUnsafePointer(to: &s.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
    }
}

/// Locked links: L1 = AES-256-GCM with a key derived from a phrase; L2 = ECDH(P-256) to this install's device key.
enum LinkCrypto {
    private static let info = Array("AJK-L2".utf8)
    private static let account = "ajk.devicekey.p256"

    static func b64uDecode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
    static func b64uEncode(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    // ---- L1
    static func l1Encrypt(_ plain: [UInt8], seed: String, aad: String) throws -> String {
        let key = SymmetricKey(data: SHA256.hash(data: Data(seed.utf8)))
        let box = try AES.GCM.seal(Data(plain), using: key, authenticating: Data(aad.utf8))
        return b64uEncode(box.nonce.withUnsafeBytes { Data($0) } + box.ciphertext + box.tag)
    }
    static func l1Decrypt(_ blob: String, seed: String, aad: String) throws -> String {
        guard let all = b64uDecode(blob), all.count >= 28 else { throw AjkError("Locked link is damaged") }
        let key = SymmetricKey(data: SHA256.hash(data: Data(seed.utf8)))
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: all[0..<12]), ciphertext: all[12..<(all.count - 16)], tag: all[(all.count - 16)...])
        return String(decoding: try AES.GCM.open(box, using: key, authenticating: Data(aad.utf8)), as: UTF8.self)
    }

    // ---- L2 (device key in the Keychain)
    private static func deviceKey() -> P256.KeyAgreement.PrivateKey {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data,
           let k = try? P256.KeyAgreement.PrivateKey(derRepresentation: d) { return k }
        let k = P256.KeyAgreement.PrivateKey()
        let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                  kSecValueData as String: k.derRepresentation,
                                  kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account] as CFDictionary)
        SecItemAdd(add as CFDictionary, nil)
        return k
    }

    /// X.509 SubjectPublicKeyInfo DER (91 bytes), base64url: what the subscription URL receives in x-pubkey.
    static func devicePublicKey() -> String { b64uEncode(deviceKey().publicKey.derRepresentation) }

    static func l2Decrypt(_ blob: String) throws -> String {
        guard let all = b64uDecode(blob), all.count >= 91 + 12 + 16 else { throw AjkError("Locked link is damaged") }
        let eph = try P256.KeyAgreement.PublicKey(derRepresentation: all[0..<91])
        let shared = try deviceKey().sharedSecretFromKeyAgreement(with: eph)
        let ikm = shared.withUnsafeBytes { Array($0) }
        let key = SymmetricKey(data: Crypto.hkdf(ikm: ikm, salt: [UInt8](repeating: 0, count: 32), info: "AJK-L2"))
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: all[91..<103]), ciphertext: all[103..<(all.count - 16)], tag: all[(all.count - 16)...])
        return String(decoding: try AES.GCM.open(box, using: key, authenticating: Data(info)), as: UTF8.self)
    }
}
