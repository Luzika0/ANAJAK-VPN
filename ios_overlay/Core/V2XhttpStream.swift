import Foundation

/// Xray XHTTP client for V2RAY links (net=xhttp / splithttp). Port of Android core/V2XhttpStream.java.
///  * TLS: HTTP/2 packet-up on ONE connection. GET {path}{sid} is the downlink (stream 1), every upload packet is
///    POST {path}{sid}/{seq} (streams 3, 5, ...). Needs ALPN h2.
///  * Plain: HTTP/1.1 stream-one: a chunked POST up, the response body down.
/// (The AJK server's own XHTTP transport is XhttpStream.swift - a different wire protocol.)
final class V2XhttpStream: ChunkStream {
    private let h2: H2Conn?
    private let tcp: TcpConn?
    private let inbox: StreamInbox
    private let wmu = AsyncMutex()
    private let l = NSLock()
    private var closed = false
    // packet-up state, guarded by l
    private var sessionPath = "/"
    private var sessionQuery = ""
    private var authority = ""
    private var sessionId = ""
    private var seqNo = 0
    private var nextStream = 3
    private var maxInflight = 16
    private var inflight = Set<Int>()
    private var getStatus = -1
    private let headWake = WakeFlag()
    private let inflightWake = WakeFlag()

    private init(h2: H2Conn) {
        self.h2 = h2; tcp = nil
        inbox = StreamInbox(timeout: 60) { [h2] n in await h2.credit(1, n) }
    }

    private init(plain: TcpConn) {
        h2 = nil; tcp = plain
        inbox = StreamInbox(timeout: 60) { _ in }
    }

    static func open(_ p: Profile) async throws -> V2XhttpStream {
        var path = p.path.isEmpty ? "/" : p.path
        var query = ""
        if let q = path.firstIndex(of: "?") { query = String(path[q...]); path = String(path[..<q]) }
        if !path.hasPrefix("/") { path = "/" + path }
        // Xray normalizes the XHTTP path to end with "/"; "/xhttp" and "/xhttp/" are different routes there (404).
        if !path.hasSuffix("/") { path += "/" }

        if p.isTls && !p.hasProxy {
            let tcp = try await Transport.connectH2(p)
            do {
                let h2 = H2Conn(tcp)
                let st = V2XhttpStream(h2: h2)
                st.sessionPath = path; st.sessionQuery = query
                st.authority = p.port != 443 ? "\(p.hostHeader):\(p.port)" : p.hostHeader
                st.sessionId = UUID().uuidString.lowercased()
                st.wire()
                h2.openStream(1)
                try await h2.start()
                let hd = headers("GET", path + st.sessionId + query, "https", st.authority, nil, -1)
                try await h2.sendHeaders(1, hd, end: true)
                // Xray starts uploading only after the download request got its response headers
                await st.headWake.wait(timeout: 15)
                if let e = h2.failureError { throw e }
                st.l.lock(); let gs = st.getStatus; st.l.unlock()
                if gs < 0 { throw AjkError("xhttp: no answer to the download request (server / CDN not routing this path)") }
                if gs != 200 { throw AjkError("xhttp download request refused: HTTP \(gs > 0 ? String(gs) : "?")") }
                return st
            } catch {
                tcp.close()
                throw error
            }
        }

        let c = try await Transport.dial(p, wsKey: nil).conn
        do {
            let req = "POST \(path) HTTP/1.1\r\nHost: \(p.hostHeader)\r\nUser-Agent: Mozilla/5.0\r\n"
                + "Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            try await c.send(latin1Bytes(req))
            let head = try await c.withDeadline(15) { try await c.readHead() }
            if !Http.statusIs(head, "200") {
                throw AjkError("xhttp refused: " + (head.components(separatedBy: "\r\n").first ?? head))
            }
            let chunked = head.lowercased().contains("transfer-encoding: chunked")
            let st = V2XhttpStream(plain: c)
            st.startPlainReader(chunked)
            return st
        } catch {
            c.close()
            throw error
        }
    }

    private func wire() {
        guard let h2 = h2 else { return }
        h2.onData = { [weak self] sid, payload, flowLen, end in await self?.gotData(sid, payload, flowLen, end) }
        h2.onHeaders = { [weak self] sid, status, end in self?.gotHeaders(sid, status, end) }
        h2.onReset = { [weak self] sid, code in
            guard let s = self else { return }
            if sid != 1 && code == 0 { s.release(sid) }                         // server finished a POST early: fine
            else { s.h2?.fail(AjkError("xhttp rst_stream \(code) on stream \(sid)")) }
        }
        h2.onMaxStreams = { [weak self] n in
            guard let s = self else { return }
            s.l.lock(); s.maxInflight = Swift.max(1, Swift.min(16, n - 1)); s.l.unlock()
            s.inflightWake.set()
        }
        h2.onFail = { [weak self] e in
            self?.inbox.finish(e)
            self?.headWake.set()
            self?.inflightWake.set()
        }
    }

    /// Xray default xPaddingBytes 100-1000, sent as a query value in the Referer.
    private static func headers(_ method: String, _ pathq: String, _ scheme: String, _ authority: String,
                                _ contentType: String?, _ contentLen: Int) -> [UInt8] {
        var b = [UInt8]()
        b += H2Conn.lit(":method", method)
        b += H2Conn.lit(":scheme", scheme)
        b += H2Conn.lit(":path", pathq)
        b += H2Conn.lit(":authority", authority)
        if let ct = contentType { b += H2Conn.lit("content-type", ct) }
        if contentLen >= 0 { b += H2Conn.lit("content-length", String(contentLen)) }
        b += H2Conn.lit("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        let pad = String(repeating: "X", count: Int.random(in: 100...1000))
        let sep = pathq.contains("?") ? "&" : "?"
        b += H2Conn.lit("referer", scheme + "://" + authority + pathq + sep + "x_padding=" + pad)
        return b
    }

    // ------------------------------------------------------------------ receive (h2)
    private func gotHeaders(_ sid: Int, _ status: Int, _ end: Bool) {
        if sid == 1 {
            l.lock(); if getStatus < 0 { getStatus = status > 0 ? status : 0 }; l.unlock()
            headWake.set()
            if end { h2?.closeStream(1); inbox.finish() }
        } else {
            if status > 0 && status != 200 { h2?.fail(AjkError("xhttp upload refused: HTTP \(status)")); return }
            if end { release(sid) }
        }
    }

    private func gotData(_ sid: Int, _ payload: [UInt8], _ flowLen: Int, _ end: Bool) async {
        guard let h2 = h2 else { return }
        if sid == 1 {
            if payload.isEmpty { await h2.credit(1, flowLen) } else { inbox.push(payload, credit: flowLen) }
            if end { h2.closeStream(1); inbox.finish() }
        } else {
            await h2.credit(0, flowLen)                  // body of a POST answer: count it, drop it
            if end { release(sid) }
        }
    }

    private func release(_ sid: Int) {
        l.lock(); inflight.remove(sid); l.unlock()
        h2?.closeStream(sid)
        inflightWake.set()
    }

    // ------------------------------------------------------------------ receive (HTTP/1.1)
    private func startPlainReader(_ chunked: Bool) {
        guard let c = tcp else { return }
        Task.detached { [weak self] in
            do {
                if chunked {
                    while true {
                        var line = try await c.readLine()
                        if line.isEmpty { continue }
                        if let semi = line.firstIndex(of: ";") { line = String(line[..<semi]) }
                        guard let size = Int(line.trimmingCharacters(in: .whitespaces), radix: 16), size >= 0, size <= (1 << 24)
                        else { throw AjkError("xhttp bad chunk (server did not speak XHTTP)") }
                        if size == 0 { while try await !c.readLine().isEmpty {}; break }
                        let data = try await c.readExactly(size)
                        _ = try await c.readExactly(2)                  // CRLF
                        guard let s = self else { return }
                        s.inbox.push(data, credit: 0)
                        await s.inbox.throttle(1 << 20)
                    }
                } else {
                    while true {
                        let d = try await c.readSome(16384)
                        guard let s = self else { return }
                        s.inbox.push(d, credit: 0)
                        await s.inbox.throttle(1 << 20)
                    }
                }
                self?.inbox.finish()
            } catch {
                self?.inbox.finish(error)
            }
        }
    }

    // ------------------------------------------------------------------ ChunkStream
    func readExactly(_ n: Int) async throws -> [UInt8] { try await inbox.readExactly(n) }
    func readSome() async throws -> [UInt8] { try await inbox.readSome() }

    func write(_ b: [UInt8]) async throws {
        l.lock(); let cl = closed; l.unlock()
        if cl { throw AjkError("stream closed") }
        if b.isEmpty { return }
        await wmu.lock()                                  // one writer: POST sequence numbers and stream ids stay in order
        defer { wmu.unlock() }
        if let h2 = h2 {
            var pos = 0
            while pos < b.count {
                let c = Swift.min(b.count - pos, 32768)
                try await postPacket(h2, b[pos..<(pos + c)])
                pos += c
            }
        } else {
            try await tcp!.send(latin1Bytes(String(b.count, radix: 16) + "\r\n") + b + [13, 10])
        }
    }

    /// One upload packet = one POST {path}{sessionId}/{seq}; packets go out in order, answers are not awaited.
    private func postPacket(_ h2: H2Conn, _ data: ArraySlice<UInt8>) async throws {
        let until = now() + 15
        while true {                                       // wait for a free stream slot
            l.lock(); let free = inflight.count < maxInflight; let cl = closed; l.unlock()
            if cl { throw AjkError("stream closed") }
            if let e = h2.failureError { throw e }
            if free { break }
            if now() > until { throw AjkError("xhttp upload stall") }
            await inflightWake.wait(timeout: 0.2)
        }
        l.lock()
        let sid = nextStream; nextStream += 2
        let seq = seqNo; seqNo += 1
        inflight.insert(sid)
        let sp = sessionPath, sq = sessionQuery, sd = sessionId, au = authority
        l.unlock()
        h2.openStream(sid)
        let hd = V2XhttpStream.headers("POST", sp + sd + "/" + String(seq) + sq, "https", au, "application/octet-stream", data.count)
        try await h2.sendData(sid, data, end: true, prefix: H2Conn.frame(0x1, 0x4, sid, hd))
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if was { return }
        inbox.finish()
        inflightWake.set()
        if let h2 = h2 { h2.close(); return }              // the GET is half-closed; closing the socket ends everything
        if let c = tcp {
            Task.detached { try? await c.send(latin1Bytes("0\r\n\r\n")); c.close() }
        }
    }
}
