import Foundation
import Darwin

/// AJK framed AEAD channel (ajk/proto.py).
///   HELLO = nonce(16) | unix_time(8, BE) | HMAC-SHA256(secret, "AJK-auth"|nonce|time)[:16]
///   keys  = HKDF-SHA256(secret, salt=nonce, info="AJK c2s" / "AJK s2c")
///   frame = AEAD(len:2)(18 bytes) | AEAD(payload)(len+16)       len == 0 -> EOF
final class AjkChannel {
    static let maxPayload = 16384
    static let version: UInt8 = 1
    static let cmdTcp: UInt8 = 1
    static let cmdUdp: UInt8 = 2

    private let s: AjkStream
    private let tx: AeadCipher, rx: AeadCipher
    private var txn: UInt64 = 0, rxn: UInt64 = 0
    private var prefix: [UInt8]?
    private let txLock = AsyncMutex()

    private init(_ s: AjkStream, sendKey: [UInt8], recvKey: [UInt8], hello: [UInt8]) {
        self.s = s
        tx = AeadCipher(key: sendKey)
        rx = AeadCipher(key: recvKey)
        prefix = hello
    }

    static func client(_ s: AjkStream, secret: String) -> AjkChannel {
        let key = Array(secret.utf8)
        var nonce = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { nonce[i] = UInt8.random(in: 0...255) }
        let t = UInt64(Date().timeIntervalSince1970)
        var ts = [UInt8](repeating: 0, count: 8)
        for i in 0..<8 { ts[i] = UInt8((t >> UInt64(8 * (7 - i))) & 0xff) }
        let msg = Array("AJK-auth".utf8) + nonce + ts
        let tag = Crypto.hmac(key, msg)
        let hello = nonce + ts + Array(tag[0..<16])
        return AjkChannel(s, sendKey: Crypto.hkdf(ikm: key, salt: nonce, info: "AJK c2s"),
                          recvKey: Crypto.hkdf(ikm: key, salt: nonce, info: "AJK s2c"), hello: hello)
    }

    // ------------------------------------------------------------------ send
    func send(_ data: [UInt8]) async throws {
        await txLock.lock()
        defer { txLock.unlock() }
        var out = [UInt8](); out.reserveCapacity(data.count + data.count / 800 * 36 + 80)
        if let p = prefix { out.append(contentsOf: p); prefix = nil }
        var pos = 0
        while pos < data.count {
            let n = Swift.min(AjkChannel.maxPayload, data.count - pos)
            let a = try tx.seal(txn, [UInt8(n >> 8), UInt8(n & 0xff)][...]); txn += 1
            let b = try tx.seal(txn, data[pos..<pos + n]); txn += 1
            out.append(contentsOf: a); out.append(contentsOf: b)
            pos += n
        }
        if !out.isEmpty { try await s.write(out) }
    }

    func sendEof() async throws {
        await txLock.lock()
        defer { txLock.unlock() }
        var out = [UInt8]()
        if let p = prefix { out.append(contentsOf: p); prefix = nil }
        out.append(contentsOf: try tx.seal(txn, [0, 0][...])); txn += 1
        try await s.write(out)
    }

    /// Next payload; an empty array means EOF (half close).
    func recv() async throws -> [UInt8] {
        let hdr = try await s.readExactly(2 + AeadCipher.tag)
        let l = try rx.open(rxn, hdr); rxn += 1
        let n = (Int(l[0]) << 8) | Int(l[1])
        if n == 0 { return [] }
        let body = try await s.readExactly(n + AeadCipher.tag)
        let r = try rx.open(rxn, body); rxn += 1
        return r
    }

    func close() { s.close() }

    // ------------------------------------------------------------------ command
    private static let idLock = NSLock()
    private static var deviceId = ""
    private static var deviceName = ""

    static func setDevice(id: String, name: String) {
        idLock.lock(); defer { idLock.unlock() }
        deviceId = cleanId(id); deviceName = cleanName(name)
    }

    static func cleanId(_ v: String) -> String {
        let t = v.trimmingCharacters(in: .whitespaces)
        let ok = t.count >= 8 && t.count <= 40 && t.unicodeScalars.allSatisfy { ($0.value < 128) && (CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0)) }
        return ok ? t : ""
    }

    static func cleanName(_ v: String) -> String {
        var t = String(v.unicodeScalars.filter { $0.value >= 32 && $0.value != 127 }.map { Character($0) }).trimmingCharacters(in: .whitespaces)
        while t.utf8.count > 40 { t.removeLast() }
        return t
    }

    /// cc: 0 = server default, 1 = BBR, 2 = CUBIC. Trailer: 0xCC cc 0xDD n ip [0xEE n id] [0xEF n name].
    static func encodeCommand(cmd: UInt8, host: String, port: Int, cc: Int) throws -> [UInt8] {
        var o: [UInt8] = [version, cmd]
        if let v4 = parseIPv4(host) {
            o.append(1); o.append(contentsOf: v4)
        } else if host.contains(":") {
            var a = in6_addr()
            let h = (host.hasPrefix("[") && host.hasSuffix("]")) ? String(host.dropFirst().dropLast()) : host
            guard inet_pton(AF_INET6, h, &a) == 1 else { throw AjkError("bad IPv6 address") }
            o.append(4)
            withUnsafeBytes(of: &a) { o.append(contentsOf: $0) }
        } else {
            let h = Array(host.utf8)
            if h.count > 255 { throw AjkError("host too long") }
            o.append(3); o.append(UInt8(h.count)); o.append(contentsOf: h)
        }
        o.append(UInt8((port >> 8) & 0xff)); o.append(UInt8(port & 0xff))
        var d = Array(localIp().utf8)
        if d.count > 45 { d = [] }
        idLock.lock(); let id = Array(deviceId.utf8), nm = Array(deviceName.utf8); idLock.unlock()
        let ccv: UInt8 = (cc == 1 || cc == 2) ? UInt8(cc) : 0
        if !d.isEmpty || !id.isEmpty || !nm.isEmpty {
            o.append(0xCC); o.append(ccv)
            o.append(0xDD); o.append(UInt8(d.count)); o.append(contentsOf: d)
            if !id.isEmpty { o.append(0xEE); o.append(UInt8(id.count)); o.append(contentsOf: id) }
            if !nm.isEmpty { o.append(0xEF); o.append(UInt8(nm.count)); o.append(contentsOf: nm) }
        } else if ccv != 0 { o.append(0xCC); o.append(ccv) }
        return o
    }

    private static var localIpCache: String?

    /// This device's own address on its network (first non-loopback IPv4, tunnel interfaces skipped); "127.0.0.1" if none.
    static func localIp() -> String {
        idLock.lock(); defer { idLock.unlock() }
        if let c = localIpCache { return c }
        var found = "127.0.0.1"
        var ifap: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifap) == 0 {
            var p = ifap
            while let cur = p {
                let ifa = cur.pointee
                let name = String(cString: ifa.ifa_name)
                if let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                   (ifa.ifa_flags & UInt32(IFF_UP)) != 0, (ifa.ifa_flags & UInt32(IFF_LOOPBACK)) == 0,
                   !name.hasPrefix("utun"), !name.hasPrefix("ipsec"), !name.hasPrefix("lo") {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: host)
                        if !ip.hasPrefix("169.254.") { found = ip; break }
                    }
                }
                p = ifa.ifa_next
            }
            freeifaddrs(ifap)
        }
        localIpCache = found
        return found
    }
}

/// One proxied TCP connection through the AJK server (status byte verified lazily by the first read).
final class Tunnel {
    private let chan: AjkChannel?
    private let sock: TcpConn?              // SOCKS5 backend: connected socket (proxy handshake already done)
    private var statusChecked = false
    private var closed = false
    private let l = NSLock()

    init(chan: AjkChannel) { self.chan = chan; sock = nil }
    private var v2: V2Conn?
    init(v2: V2Conn) { chan = nil; sock = nil; self.v2 = v2; statusChecked = true }
    init(sock: TcpConn) { chan = nil; self.sock = sock; statusChecked = true }

    func write(_ b: [UInt8]) async throws {
        if let v = v2 { try await v.write(b); return }
        if let s = sock { try await s.send(b); return }
        try await chan!.send(b)
    }

    func shutdownOutput() async throws {
        if let v = v2 { try await v.finish(); return }
        if let s = sock { s.shutdownOutput(); return }
        try await chan!.sendEof()
    }

    func awaitConnected() async throws {
        if !statusChecked, let c = chan {
            let st = try await c.recv()
            if st.count != 1 || st[0] != 0 { throw AjkError("remote connect failed") }
            statusChecked = true
        }
    }

    /// Next downlink chunk, or nil at EOF.
    func read() async throws -> [UInt8]? {
        try await awaitConnected()
        if let v = v2 { return try await v.read() }
        if let s = sock {
            do { return try await s.readSome(AjkChannel.maxPayload) }
            catch let e as AjkError where e.message == AjkError.eof.message { return nil }
        }
        let d = try await chan!.recv()
        return d.isEmpty ? nil : d
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if was { return }
        if let v = v2 { v.close(); return }
        if let s = sock { s.close(); return }
        chan?.close()
    }
}

/// A UDP "association" through the AJK server: every frame is one datagram to / from a fixed destination.
final class UdpTunnel {
    private let chan: AjkChannel?
    private var statusChecked = false
    private var closed = false
    private let l = NSLock()
    // SOCKS5 backend (UDP ASSOCIATE)
    private let control: TcpConn?
    private let udp: SocksUdp?
    private let header: [UInt8]

    init(chan: AjkChannel) { self.chan = chan; control = nil; udp = nil; header = [] }

    private var v2: V2Conn?
    init(v2: V2Conn) { chan = nil; control = nil; udp = nil; header = []; self.v2 = v2 }

    init(control: TcpConn, udp: SocksUdp, host: String, port: Int) throws {
        chan = nil; self.control = control; self.udp = udp
        let a = try Socks5.address(host)
        var h = [UInt8](repeating: 0, count: 3) + a
        h.append(UInt8((port >> 8) & 0xff)); h.append(UInt8(port & 0xff))
        header = h
    }

    func send(_ d: [UInt8]) async throws {
        if d.isEmpty || d.count > AjkChannel.maxPayload { return }
        if let v = v2 { try await v.write(d); return }
        if let u = udp { try await u.send(header + d); return }
        try await chan!.send(d)
    }

    /// Next datagram; nil if the server closed the association.
    func recv() async throws -> [UInt8]? {
        if let v = v2 { return try await v.read() }
        if let u = udp {
            while true {
                guard let b = try await u.recv() else { return nil }
                if b.count < 4 || b[2] != 0 { continue }
                let n = Socks5.addressLength(b, 3, b.count)
                if n < 0 { continue }
                return Array(b[(3 + n)...])
            }
        }
        if !statusChecked {
            let st = try await chan!.recv()
            if st.count != 1 || st[0] != 0 { throw AjkError("remote udp failed") }
            statusChecked = true
        }
        let d = try await chan!.recv()
        return d.isEmpty ? nil : d
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if was { return }
        if let v = v2 { v.close(); return }
        if let u = udp { u.close(); control?.close(); return }
        chan?.close()
    }
}

/// Where the userspace network stack sends its flows.
protocol Upstream: AnyObject {
    func openTcp(host: String, port: Int) async throws -> Tunnel
    func openUdp(host: String, port: Int) async throws -> UdpTunnel
}
