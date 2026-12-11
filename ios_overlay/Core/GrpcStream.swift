import Foundation

/// V2RAY / AJK gRPC ("gun") transport: one bidirectional HTTP/2 stream, every message is a protobuf Hunk { bytes data = 1 }.
/// Port of Android core/GrpcStream.java. h2 over TLS (ALPN) or h2c (cleartext).
final class GrpcStream: ChunkStream {
    private let h2: H2Conn
    private let inbox: StreamInbox
    private let wmu = AsyncMutex()
    private let l = NSLock()
    private var closed = false
    private var gbuf = [UInt8]()                         // partial gRPC message, touched by the read loop only
    private static let sid = 1
    private static let maxMessage = 4 << 20

    private init(_ h2: H2Conn) {
        self.h2 = h2
        inbox = StreamInbox(timeout: 30) { [h2] n in await h2.credit(GrpcStream.sid, n) }
    }

    static func open(_ p: Profile) async throws -> GrpcStream {
        let tcp: TcpConn
        if !p.hasProxy && p.isTls { tcp = try await Transport.connectH2(p) }
        else { tcp = try await Transport.dial(p, wsKey: nil).conn }          // h2c (or through the HTTP proxy)
        do {
            var service = p.path.trimmingCharacters(in: .whitespaces)
            if service.isEmpty || service == "/" {
                service = "//Tun"          // empty serviceName: Xray dials "/" + "" + "/Tun"
            } else {
                if !service.hasPrefix("/") { service = "/" + service }
                while service.hasSuffix("/") { service.removeLast() }
                let low = service.lowercased()
                if !low.hasSuffix("/tun") && !low.hasSuffix("/tunmulti") { service += "/Tun" }
            }
            let scheme = p.isTls ? "https" : "http"
            var authority = p.hostHeader
            if (p.isTls && p.port != 443) || (!p.isTls && p.port != 80) { authority += ":\(p.port)" }

            let h2 = H2Conn(tcp)
            let g = GrpcStream(h2)
            g.wire()
            h2.openStream(sid)
            try await h2.start()
            var hd = [UInt8]()
            hd += H2Conn.lit(":method", "POST")
            hd += H2Conn.lit(":scheme", scheme)
            hd += H2Conn.lit(":path", service)
            hd += H2Conn.lit(":authority", authority)
            hd += H2Conn.lit("content-type", "application/grpc")
            hd += H2Conn.lit("te", "trailers")
            hd += H2Conn.lit("user-agent", "grpc-java-ajk/1.0")
            hd += H2Conn.lit("grpc-accept-encoding", "identity")
            try await h2.sendHeaders(sid, hd, end: false)
            return g
        } catch {
            tcp.close()
            throw error
        }
    }

    private func wire() {
        h2.onData = { [weak self] sid, payload, flowLen, end in await self?.gotData(sid, payload, flowLen, end) }
        h2.onHeaders = { [weak self] sid, status, end in self?.gotHeaders(sid, status, end) }
        h2.onReset = { [weak self] sid, _ in
            if sid == GrpcStream.sid { self?.h2.fail(AjkError("grpc rst_stream")) }
        }
        h2.onFail = { [weak self] e in self?.inbox.finish(e) }
    }

    // ------------------------------------------------------------------ receive
    private func gotHeaders(_ sid: Int, _ status: Int, _ end: Bool) {
        if sid != GrpcStream.sid { return }
        if status > 0 && status != 200 { h2.fail(AjkError("grpc refused: HTTP \(status) (check serviceName / host)")); return }
        if end { h2.closeStream(sid); inbox.finish() }
    }

    private func gotData(_ sid: Int, _ payload: [UInt8], _ flowLen: Int, _ end: Bool) async {
        if sid != GrpcStream.sid { await h2.credit(0, flowLen); return }
        var outs = [[UInt8]]()
        if !payload.isEmpty {
            gbuf.append(contentsOf: payload)
            var pos = 0
            while gbuf.count - pos >= 5 {
                let comp = gbuf[pos]
                let mlen = Int(gbuf.u32(pos + 1))
                if mlen > GrpcStream.maxMessage { h2.fail(AjkError("grpc message too large")); return }
                if gbuf.count - pos - 5 < mlen { break }
                if comp != 0 { h2.fail(AjkError("grpc compressed messages are not supported")); return }
                if mlen > 0 { GrpcStream.unwrapHunk(gbuf, pos + 5, pos + 5 + mlen, &outs) }
                pos += 5 + mlen
            }
            if pos > 0 { gbuf.removeFirst(pos) }
        }
        if outs.isEmpty {
            await h2.credit(sid, flowLen)                 // nothing to wait for the app to read
        } else {
            for (i, o) in outs.enumerated() { inbox.push(o, credit: i == outs.count - 1 ? flowLen : 0) }
        }
        if end { h2.closeStream(sid); inbox.finish() }
    }

    /// Protobuf Hunk {bytes data = 1} or MultiHunk {repeated bytes data = 1}: every field-1 payload is data.
    private static func unwrapHunk(_ b: [UInt8], _ start: Int, _ end: Int, _ out: inout [[UInt8]]) {
        var p = start
        while p < end {
            let tag = Int(b[p]); p += 1
            let wt = tag & 7
            if wt == 2 {
                var ln = 0, shift = 0, c = 0
                repeat {
                    if p >= end { return }
                    c = Int(b[p]); p += 1
                    ln |= (c & 0x7f) << shift; shift += 7
                } while (c & 0x80) != 0 && shift < 35
                if ln < 0 || p + ln > end { return }
                if (tag >> 3) == 1 && ln > 0 { out.append(Array(b[p..<(p + ln)])) }
                p += ln
            } else if wt == 0 {
                var c = 0
                repeat { if p >= end { return }; c = Int(b[p]); p += 1 } while (c & 0x80) != 0
            } else if wt == 5 { p += 4 } else if wt == 1 { p += 8 } else { return }
        }
    }

    // ------------------------------------------------------------------ ChunkStream
    func readExactly(_ n: Int) async throws -> [UInt8] { try await inbox.readExactly(n) }
    func readSome() async throws -> [UInt8] { try await inbox.readSome() }

    func write(_ b: [UInt8]) async throws {
        l.lock(); let cl = closed; l.unlock()
        if cl { throw AjkError("stream closed") }
        if b.isEmpty { return }
        // Xray / v2ray "gun": gRPC message = 0 | len(4) | Hunk { 0x0a, varint(len), data }
        var vi = [UInt8](); var v = b.count
        while v >= 0x80 { vi.append(UInt8((v & 0x7f) | 0x80)); v >>= 7 }
        vi.append(UInt8(v))
        let plen = 1 + vi.count + b.count
        var msg = [UInt8](); msg.reserveCapacity(5 + plen)
        msg.append(0); msg.append(contentsOf: H2Conn.be32(plen)); msg.append(0x0a); msg.append(contentsOf: vi); msg.append(contentsOf: b)
        await wmu.lock()
        defer { wmu.unlock() }
        try await h2.sendData(GrpcStream.sid, msg[...], end: false)
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if was { return }
        inbox.finish()
        Task.detached { [h2] in
            await h2.sendEnd(GrpcStream.sid)
            h2.close()
        }
    }
}
