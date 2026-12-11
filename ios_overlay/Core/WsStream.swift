import Foundation

/// Client side WebSocket (RFC 6455) carrying binary frames (ajk/transport.py WSStream).
final class WsStream: AjkStream {
    private static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private let c: TcpConn
    private var cur = [UInt8]()
    private var curOff = 0
    private var closed = false
    private let l = NSLock()

    private init(_ c: TcpConn) { self.c = c }

    /// The server (or a CDN in front of it) did not switch protocols. XHTTP can be used instead.
    struct UpgradeRefused: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static func open(_ p: Profile) async throws -> WsStream {
        var kb = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { kb[i] = UInt8.random(in: 0...255) }
        var key = base64Encode(kb)
        let link = try await Transport.dial(p, wsKey: key)
        let c = link.conn
        do {
            let head: String
            if let h = link.head {                              // the handshake went out inside the payload
                head = h
                if let k = link.key { key = k }
            } else {
                let req = "GET \(p.path) HTTP/1.1\r\nHost: \(p.hostHeader)\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Key: \(key)\r\nSec-WebSocket-Version: 13\r\n"
                    + "Origin: \(p.isTls ? "https://" : "http://")\(p.hostHeader)\r\n"
                    + "Pragma: no-cache\r\nCache-Control: no-cache\r\n"
                    + "User-Agent: Mozilla/5.0\r\n\r\n"
                try await c.send(latin1Bytes(req))
                head = try await c.withDeadline(15) { try await c.readHead() }
            }
            if !Http.statusIs(head, "101") {
                let first = head.components(separatedBy: "\r\n").first ?? head
                throw UpgradeRefused(message: "websocket upgrade refused: \(first)")
            }
            let accept = base64Encode(Crypto.sha1(latin1Bytes(key + guid)))
            if !head.contains(accept) { throw AjkError("bad websocket accept key") }
            return WsStream(c)
        } catch {
            c.close()
            throw error
        }
    }

    // ------------------------------------------------------------------ framing
    private static func frame(_ op: UInt8, _ payload: ArraySlice<UInt8>) -> [UInt8] {
        let len = payload.count
        var f = [UInt8](); f.reserveCapacity(len + 14)
        f.append(0x80 | op)
        if len < 126 { f.append(0x80 | UInt8(len)) }
        else if len < 65536 { f.append(0x80 | 126); f.append(UInt8(len >> 8)); f.append(UInt8(len & 0xff)) }
        else { f.append(0x80 | 127); for i in stride(from: 7, through: 0, by: -1) { f.append(UInt8((UInt64(len) >> UInt64(8 * i)) & 0xff)) } }
        var mk = [UInt8](repeating: 0, count: 4)
        for i in 0..<4 { mk[i] = UInt8.random(in: 0...255) }
        f.append(contentsOf: mk)
        var i = 0
        for b in payload { f.append(b ^ mk[i & 3]); i += 1 }
        return f
    }

    private func fill() async throws {
        while true {
            let h = try await c.readExactly(2)
            let op = h[0] & 0x0f
            var ln = UInt64(h[1] & 0x7f)
            if ln == 126 { let e = try await c.readExactly(2); ln = UInt64(e.u16(0)) }
            else if ln == 127 { let e = try await c.readExactly(8); ln = 0; for x in e { ln = (ln << 8) | UInt64(x) } }
            if ln > (1 << 24) { throw AjkError("ws frame too large") }
            var mk: [UInt8]? = nil
            if (h[1] & 0x80) != 0 { mk = try await c.readExactly(4) }
            var data = ln > 0 ? try await c.readExactly(Int(ln)) : []
            if let m = mk { for i in 0..<data.count { data[i] ^= m[i & 3] } }
            if op == 0x0 || op == 0x1 || op == 0x2 {
                if data.isEmpty { continue }
                cur = data; curOff = 0
                return
            }
            if op == 0x8 { throw AjkError("websocket closed by server") }
            if op == 0x9 { try await c.send(WsStream.frame(0xA, data[...])) }
        }
    }

    func readExactly(_ n: Int) async throws -> [UInt8] {
        var out = [UInt8](); out.reserveCapacity(n)
        while out.count < n {
            if curOff >= cur.count { try await fill() }
            let k = Swift.min(n - out.count, cur.count - curOff)
            out.append(contentsOf: cur[curOff..<curOff + k])
            curOff += k
        }
        return out
    }

    func readSome() async throws -> [UInt8] {
        if curOff >= cur.count { try await fill() }
        let out = Array(cur[curOff...]); curOff = cur.count
        return out
    }

    func write(_ b: [UInt8]) async throws {
        l.lock(); let cl = closed; l.unlock()
        if cl { throw AjkError("stream closed") }
        try await c.send(WsStream.frame(0x2, b[...]))
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if was { return }
        c.conn.send(content: Data(WsStream.frame(0x8, [][...])), completion: .contentProcessed { [c] _ in c.close() })
    }
}
