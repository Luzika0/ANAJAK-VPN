import Foundation

/// One AJK server entry as the Flutter side sends it (parsing / link formatting lives in Dart: lib/profile.dart).
struct Profile: Codable {
    static let ws = "ws", xhttp = "xhttp", dns = "dns", dns2 = "dns2", socks5 = "socks5"

    var secret = ""
    var proto = "vless"
    var net = "tcp"
    var address = ""
    var port = 80
    var type = "ws"
    var security = "none"
    var path = "/ajk"
    var host = ""
    var sni = ""
    var insecure = false
    var hostcdn = ""
    var proxy = ""
    var payload = ""
    var resolver = ""
    var dnsType = "txt"
    var name = "AJK"
    var lock = false
    var exp: Int64 = 0
    var notice = false
    var bind = ""

    var isTls: Bool { security == "tls" }
    var isDns: Bool { type == Profile.dns }
    var isDns2: Bool { type == Profile.dns2 }
    var isDnsLike: Bool { isDns || isDns2 }
    var isSocks5: Bool { type == Profile.socks5 }
    var hasProxy: Bool { !proxy.trimmingCharacters(in: .whitespaces).isEmpty }

    var socksUser: String { if let i = secret.firstIndex(of: ":") { return String(secret[..<i]) }; return secret }
    var socksPass: String { if let i = secret.firstIndex(of: ":") { return String(secret[secret.index(after: i)...]) }; return "" }

    /// Host header / :authority. No host in the link but TLS with an SNI: the SNI is used as the host (same as Android).
    var hostHeader: String { !host.isEmpty ? host : (isTls && !sni.isEmpty ? sni : address) }
    var serverName: String { !sni.isEmpty ? sni : (!host.isEmpty ? host : address) }

    static func splitHostPort(_ value: String, defPort: Int) -> (String, Int)? {
        let x = value.trimmingCharacters(in: .whitespaces)
        if x.isEmpty { return nil }
        var h: String, port = ""
        if x.hasPrefix("[") {
            guard let e = x.firstIndex(of: "]") else { return nil }
            h = String(x[x.index(after: x.startIndex)..<e])
            let rest = String(x[x.index(after: e)...])
            if rest.hasPrefix(":") { port = String(rest.dropFirst()) } else if !rest.isEmpty { return nil }
        } else if x.filter({ $0 == ":" }).count == 1, let c = x.firstIndex(of: ":") {
            h = String(x[..<c]); port = String(x[x.index(after: c)...])
        } else { h = x }
        h = h.trimmingCharacters(in: .whitespaces)
        if h.isEmpty || h.contains(" ") { return nil }
        var pn = defPort
        let ps = port.trimmingCharacters(in: .whitespaces)
        if !ps.isEmpty { guard let v = Int(ps) else { return nil }; pn = v }
        if pn < 1 || pn > 65535 { return nil }
        return (h, pn)
    }

    var dnsHost: String {
        if isDns, let r = Profile.splitHostPort(resolver, defPort: 53), !resolver.trimmingCharacters(in: .whitespaces).isEmpty { return r.0 }
        return address.trimmingCharacters(in: .whitespaces)
    }
    var dnsPort: Int {
        if isDns, let r = Profile.splitHostPort(resolver, defPort: 53), !resolver.trimmingCharacters(in: .whitespaces).isEmpty { return r.1 }
        return port
    }

    var proxyHost: String {
        let x = proxy.trimmingCharacters(in: .whitespaces)
        if x.hasPrefix("[") { if let e = x.firstIndex(of: "]") { return String(x[x.index(after: x.startIndex)..<e]) }; return String(x.dropFirst()) }
        if let c = x.lastIndex(of: ":") { return String(x[..<c]) }
        return x
    }
    var proxyPort: Int {
        let x = proxy.trimmingCharacters(in: .whitespaces)
        guard let c = x.lastIndex(of: ":"), !x.hasSuffix("]") else { return 80 }
        return Int(x[x.index(after: c)...].trimmingCharacters(in: .whitespaces)) ?? -1
    }

    static func decode(json: String) throws -> Profile {
        guard let d = json.data(using: .utf8) else { throw AjkError("bad profile") }
        return try JSONDecoder().decode(Profile.self, from: d)
    }
}

/// Everything the tunnel needs, as one JSON blob (providerConfiguration["config"]).
struct TunnelConfig: Codable {
    var profile: Profile
    var dns: [String] = []
    var bypassLan = true
    var congestion = 1
    var dnsCache = true
    var deviceId = ""
    var deviceName = ""
}
