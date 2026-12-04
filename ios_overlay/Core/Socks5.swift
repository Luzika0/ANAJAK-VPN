import Foundation
import Network

/// UDP socket towards a SOCKS5 relay (datagrams in / out).
final class SocksUdp {
    private let c: NWConnection
    private let q = DispatchQueue(label: "ajk.socksudp")
    private var closed = false

    init(host: String, port: Int) async throws {
        guard let p = NWEndpoint.Port(rawValue: UInt16(truncatingIfNeeded: port)) else { throw AjkError("bad relay port") }
        c = NWConnection(host: NWEndpoint.Host(host), port: p, using: .udp)
        try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
            var fired = false
            let fl = NSLock()
            c.stateUpdateHandler = { st in
                fl.lock(); let go = !fired; if go, case .ready = st { fired = true } else if go, case .failed = st { fired = true } else if go, case .cancelled = st { fired = true } else { fl.unlock(); return }; fl.unlock()
                if case .ready = st { k.resume() } else { k.resume(throwing: AjkError("SOCKS5 UDP relay unreachable")) }
            }
            c.start(queue: q)
        }
    }

    func send(_ d: [UInt8]) async throws {
        try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
            c.send(content: Data(d), completion: .contentProcessed { e in if let e = e { k.resume(throwing: e) } else { k.resume() } })
        }
    }

    func recv() async throws -> [UInt8]? {
        try await withCheckedThrowingContinuation { (k: CheckedContinuation<[UInt8]?, Error>) in
            c.receiveMessage { data, _, _, err in
                if err != nil { k.resume(returning: nil) }
                else if let d = data { k.resume(returning: [UInt8](d)) }
                else { k.resume(returning: nil) }
            }
        }
    }

    func close() { if !closed { closed = true; c.cancel() } }
}

/// Minimal SOCKS5 client (RFC 1928 + username/password RFC 1929). TCP flows use CONNECT, UDP flows use UDP ASSOCIATE.
enum Socks5 {
    private struct Bound { var ip: [UInt8]? = nil; var domain: String? = nil; var port = 0 }

    static func openTcp(_ p: Profile, host: String, port: Int) async throws -> Tunnel {
        let s = try await login(p)
        do {
            _ = try await request(s, cmd: 1, host: host, port: port)
            return Tunnel(sock: s)
        } catch { s.close(); throw error }
    }

    static func openUdp(_ p: Profile, host: String, port: Int) async throws -> UdpTunnel {
        let s = try await login(p)
        do {
            let b = try await request(s, cmd: 3, host: "0.0.0.0", port: 0)
            var relay = p.address
            if let ip = b.ip, ip.count == 4, ip != [0, 0, 0, 0], ip[0] != 127 {
                let isPrivate = ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] < 32) || (ip[0] == 192 && ip[1] == 168)
                if !isPrivate || parseIPv4(p.address) == nil { relay = ip.map(String.init).joined(separator: ".") }
            } else if let d = b.domain, !d.isEmpty { relay = d }
            let u = try await SocksUdp(host: relay, port: b.port)
            return try UdpTunnel(control: s, udp: u, host: host, port: port)
        } catch { s.close(); throw error }
    }

    // ------------------------------------------------------------------ handshake
    private static func login(_ p: Profile) async throws -> TcpConn {
        let s = try await TcpConn.open(host: p.address, port: p.port, tls: nil)
        do {
            let user = Array(p.socksUser.utf8), pass = Array(p.socksPass.utf8)
            let creds = !user.isEmpty || !pass.isEmpty
            try await s.send(creds ? [5, 2, 2, 0] : [5, 1, 0])
            try await s.withDeadline(15) {
                let r = try await s.readExactly(2)
                if r[0] != 5 { throw AjkError("Not a SOCKS5 server") }
                let method = Int(r[1])
                if method == 0xff { throw AjkError(creds ? "SOCKS5 server refused the login method" : "SOCKS5 server needs a username and password") }
                if method == 2 {
                    if !creds { throw AjkError("SOCKS5 server needs a username and password") }
                    var b: [UInt8] = [1, UInt8(user.count)] + user
                    b.append(UInt8(pass.count)); b.append(contentsOf: pass)
                    try await s.send(b)
                    let a = try await s.readExactly(2)
                    if a[1] != 0 { throw AjkError("SOCKS5 login failed (wrong username or password)") }
                } else if method != 0 { throw AjkError("SOCKS5 method \(method) is not supported") }
            }
            return s
        } catch { s.close(); throw error }
    }

    private static func request(_ s: TcpConn, cmd: UInt8, host: String, port: Int) async throws -> Bound {
        var b: [UInt8] = [5, cmd, 0]
        b.append(contentsOf: try address(host))
        b.append(UInt8((port >> 8) & 0xff)); b.append(UInt8(port & 0xff))
        try await s.send(b)
        return try await s.withDeadline(15) {
            let h = try await s.readExactly(4)
            if h[0] != 5 { throw AjkError("Not a SOCKS5 server") }
            let rep = Int(h[1])
            var r = Bound()
            switch h[3] {
            case 1: r.ip = try await s.readExactly(4)
            case 4: r.ip = try await s.readExactly(16)
            case 3: let n = Int(try await s.readExactly(1)[0]); r.domain = String(decoding: try await s.readExactly(n), as: UTF8.self)
            default: throw AjkError("SOCKS5 server sent an unknown address type")
            }
            let pt = try await s.readExactly(2)
            r.port = (Int(pt[0]) << 8) | Int(pt[1])
            if rep != 0 { throw AjkError(replyText(rep)) }
            return r
        }
    }

    private static func replyText(_ rep: Int) -> String {
        switch rep {
        case 1: return "SOCKS5: general server failure"
        case 2: return "SOCKS5: connection not allowed by the proxy"
        case 3: return "SOCKS5: network unreachable"
        case 4: return "SOCKS5: host unreachable"
        case 5: return "SOCKS5: connection refused"
        case 6: return "SOCKS5: TTL expired"
        case 7: return "SOCKS5: command not supported by the proxy"
        case 8: return "SOCKS5: address type not supported"
        default: return "SOCKS5: error \(rep)"
        }
    }

    // ------------------------------------------------------------------ addresses
    /// ATYP + address bytes: IPv4 / IPv6 literal, else a domain name (the proxy resolves it).
    static func address(_ host: String) throws -> [UInt8] {
        var h = host.trimmingCharacters(in: .whitespaces)
        if h.hasPrefix("[") && h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        if let v4 = parseIPv4(h) { return [1] + v4 }
        if h.contains(":") {
            var a = in6_addr()
            guard inet_pton(AF_INET6, h, &a) == 1 else { throw AjkError("Bad destination host") }
            var v = [UInt8](); withUnsafeBytes(of: &a) { v.append(contentsOf: $0) }
            return [4] + v
        }
        let d = Array(h.utf8)
        if d.isEmpty || d.count > 255 { throw AjkError("Bad destination host") }
        return [3, UInt8(d.count)] + d
    }

    /// Length of the ATYP + address + port block starting at `off` of a UDP datagram, or -1 when malformed.
    static func addressLength(_ d: [UInt8], _ off: Int, _ end: Int) -> Int {
        if off >= end { return -1 }
        var n: Int
        switch d[off] {
        case 1: n = 1 + 4
        case 4: n = 1 + 16
        case 3: if off + 1 >= end { return -1 }; n = 2 + Int(d[off + 1])
        default: return -1
        }
        n += 2
        return off + n <= end ? n : -1
    }
}
