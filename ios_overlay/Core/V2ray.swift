import Foundation
import CryptoKit
import CommonCrypto

/// One VLESS or VMess connection over TCP / TLS / WebSocket / HTTPUpgrade / gRPC / XHTTP. Port of Android core/V2ray.kt.
final class V2Conn {
    private let vmess: Bool, udp: Bool
    private var tcp: TcpConn?
    private var ws: WsStream?
    private var st: ChunkStream?                       // gRPC or XHTTP (HTTP/2)
    private let key = V2Conn.random(16), iv = V2Conn.random(16)
    private let verify = UInt8.random(in: 0...255)
    private var sent = 0, received = 0, started = false

    private init(_ p: Profile, _ udp: Bool) { vmess = p.proto == "vmess"; self.udp = udp }

    static func open(_ p: Profile, udp: Bool, host: String, port: Int) async throws -> V2Conn {
        let hex = p.secret.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "-", with: "")
        let c = Array(hex)
        let id = stride(from: 0, to: c.count - 1, by: 2).compactMap { UInt8(String(c[$0...$0 + 1]), radix: 16) }
        if c.count != 32 || id.count != 16 { throw AjkError("V2RAY needs a UUID") }
        let v = V2Conn(p, udp)
        switch p.net {
        case "ws": v.ws = try await WsStream.open(p)
        case "tcp": v.tcp = try await Transport.connect(p)
        case "httpupgrade":
            let t = try await Transport.connect(p)
            let req = "GET \(p.path) HTTP/1.1\r\nHost: \(p.hostHeader)\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
            try await t.send(Array(req.utf8))
            let head = try await t.withDeadline(15) { try await t.readHead() }
            if !Http.statusIs(head, "101") { t.close(); throw AjkError("httpupgrade refused") }
            v.tcp = t
        case "grpc": v.st = try await GrpcStream.open(p)
        case "xhttp", "splithttp": v.st = try await V2XhttpStream.open(p)
        default: throw AjkError("V2RAY over \(p.net) is not supported on iOS yet")
        }
        do { try await v.request(id, host, port) } catch { v.close(); throw error }
        return v
    }

    private func send(_ b: [UInt8]) async throws {
        if let s = st { try await s.write(b) }
        else if let w = ws { try await w.write(b) } else { try await tcp!.send(b) }
    }
    private func take(_ n: Int) async throws -> [UInt8] {
        if let s = st { return try await s.readExactly(n) }
        if let w = ws { return try await w.readExactly(n) }
        return try await tcp!.readExactly(n)
    }
    func close() { st?.close(); ws?.close(); tcp?.close() }

    private func request(_ id: [UInt8], _ host: String, _ port: Int) async throws {
        let a = try Socks5.address(host)                       // SOCKS5 atyp 1/3/4 -> V2RAY 1/2/3
        let addr = [UInt8(port >> 8), UInt8(port & 255), a[0] == 1 ? 1 : a[0] == 3 ? 2 : 3] + a.dropFirst()
        let cmd: UInt8 = udp ? 2 : 1
        if !vmess { try await send([0] + id + [0, cmd] + addr); return }
        var h: [UInt8] = [1] + iv + key + [verify, 1, 3, 0, cmd] + addr
        var f: UInt32 = 0x811c9dc5
        for b in h { f = (f ^ UInt32(b)) &* 16777619 }
        h += V2Conn.be(f)
        let cmdKey = Array(Insecure.MD5.hash(data: id + Array("c48619fe-8f02-49e0-b9e9-edf763e17e21".utf8)))
        let t = UInt64(Date().timeIntervalSince1970)
        var a1 = V2Conn.be(UInt32(t >> 32)) + V2Conn.be(UInt32(truncatingIfNeeded: t)) + V2Conn.random(4)
        a1 += V2Conn.be(V2Conn.crc32(a1))
        let auth = try V2Conn.ecb(Array(V2Conn.kdf(cmdKey, [Array("AES Auth ID Encryption".utf8)]).prefix(16)), a1)
        let nonce = V2Conn.random(8)
        func k(_ label: String, _ n: Int) -> [UInt8] { Array(V2Conn.kdf(cmdKey, [Array(label.utf8), auth, nonce]).prefix(n)) }
        let len = try V2Conn.seal(k("VMess Header AEAD Key_Length", 16), k("VMess Header AEAD Nonce_Length", 12),
                                  [UInt8(h.count >> 8), UInt8(h.count & 255)], auth)
        let body = try V2Conn.seal(k("VMess Header AEAD Key", 16), k("VMess Header AEAD Nonce", 12), h, auth)
        try await send(auth + len + nonce + body)
    }

    func write(_ b: [UInt8]) async throws {
        if !vmess && !udp { if !b.isEmpty { try await send(b) }; return }
        var out = [UInt8](), at = 0
        repeat {
            let n = udp ? b.count : min(b.count - at, 8192)
            var part = Array(b[at..<at + n])
            if vmess {
                if sent > 65535 { throw AjkError("VMess chunk limit reached") }
                part = try V2Conn.seal(key, V2Conn.chunkIv(iv, sent), part, [])
                sent += 1
            }
            out += [UInt8(part.count >> 8), UInt8(part.count & 255)] + part
            at += n
        } while at < b.count
        try await send(out)
    }

    /// VMess end of stream is an empty chunk.
    func finish() async throws { if vmess { try await write([]) } }

    private func response() async throws {
        if !vmess {
            let h = try await take(2)
            if h[0] != 0 { throw AjkError("Bad VLESS response") }
            if h[1] > 0 { _ = try await take(Int(h[1])) }
            return
        }
        let rk = Array(Crypto.sha256(key).prefix(16)), ri = Array(Crypto.sha256(iv).prefix(16))
        func k(_ label: String, _ base: [UInt8], _ n: Int) -> [UInt8] { Array(V2Conn.kdf(base, [Array(label.utf8)]).prefix(n)) }
        let l = try V2Conn.unseal(k("AEAD Resp Header Len Key", rk, 16), k("AEAD Resp Header Len IV", ri, 12), try await take(18))
        let n = Int(l[0]) << 8 | Int(l[1])
        let h = try V2Conn.unseal(k("AEAD Resp Header Key", rk, 16), k("AEAD Resp Header IV", ri, 12), try await take(n + 16))
        if h.first != verify { throw AjkError("Bad VMess response") }
    }

    /// Next chunk / datagram, nil at end of stream.
    func read() async throws -> [UInt8]? {
        do {
            if !started { try await response(); started = true }
            if !vmess && !udp {
                if let s = st { return try await s.readSome() }
                if let w = ws { return try await w.readSome() }
                return try await tcp!.readSome(16384)
            }
            let l = try await take(2)
            let n = Int(l[0]) << 8 | Int(l[1])
            var d = n > 0 ? try await take(n) : []
            if vmess {
                let rk = Array(Crypto.sha256(key).prefix(16)), ri = Array(Crypto.sha256(iv).prefix(16))
                d = try V2Conn.unseal(rk, V2Conn.chunkIv(ri, received), d)
                received += 1
            }
            return d.isEmpty ? nil : d
        } catch let e as AjkError where e.message == AjkError.eof.message { return nil }
    }

    // ------------------------------------------------------------------ crypto helpers
    private static func random(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255) } }
    private static func be(_ v: UInt32) -> [UInt8] { [24, 16, 8, 0].map { UInt8((v >> UInt32($0)) & 255) } }
    private static func chunkIv(_ base: [UInt8], _ n: Int) -> [UInt8] { [UInt8((n >> 8) & 255), UInt8(n & 255)] + base[2..<12] }
    private static func crc32(_ d: [UInt8]) -> UInt32 {
        var c: UInt32 = 0xffff_ffff
        for b in d { c ^= UInt32(b); for _ in 0..<8 { c = (c & 1) != 0 ? (c >> 1) ^ 0xedb8_8320 : c >> 1 } }
        return c ^ 0xffff_ffff
    }
    /// VMess AEAD KDF: HMAC nested over HMAC.
    private static func kdf(_ key: [UInt8], _ path: [[UInt8]]) -> [UInt8] {
        var h: ([UInt8]) -> [UInt8] = { Crypto.sha256($0) }
        for k in [Array("VMess AEAD KDF".utf8)] + path {
            let inner = h
            var block = k.count > 64 ? inner(k) : k
            block += [UInt8](repeating: 0, count: 64 - block.count)
            h = { m in inner(block.map { $0 ^ 0x5c } + inner(block.map { $0 ^ 0x36 } + m)) }
        }
        return h(key)
    }
    private static func ecb(_ key: [UInt8], _ block: [UInt8]) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let s = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), key, key.count, nil, block, 16, &out, 16, &moved)
        if s != kCCSuccess { throw AjkError("AES failed") }
        return out
    }
    private static func seal(_ key: [UInt8], _ nonce: [UInt8], _ d: [UInt8], _ aad: [UInt8]) throws -> [UInt8] {
        let b = try AES.GCM.seal(d, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return Array(b.ciphertext) + Array(b.tag)
    }
    private static func unseal(_ key: [UInt8], _ nonce: [UInt8], _ d: [UInt8]) throws -> [UInt8] {
        if d.count < 16 { throw AjkError("VMess decrypt failed") }
        let b = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: d.dropLast(16), tag: d.suffix(16))
        return Array(try AES.GCM.open(b, using: SymmetricKey(data: key)))
    }
}
