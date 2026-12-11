import Foundation

/// XHTTP client stream: downlink = one long chunked GET, uplink = ordered POSTs on a second connection (ajk/transport.py).
final class XhttpStream: AjkStream {
    private static let maxBuf = 1 << 20
    private let p: Profile
    private let base: String
    private let sid: String
    private let mon = Monitor()

    // guarded by mon.lock
    private var chunks = [[UInt8]]()
    private var chunkHead = 0
    private var chunkOff = 0
    private var total = 0
    private var eof = false
    private var err: Error?
    private var closed = false
    private var upItems = [[UInt8]?]()           // nil = CLOSE marker
    private var upDone = false
    private var downConn: TcpConn?
    private var upConn: TcpConn?
    private var upUp = false, downUp = false       // both connections open and the downlink request sent (warm-pool readiness)

    init(_ p: Profile) {
        self.p = p
        var b = p.path
        while b.hasSuffix("/") { b.removeLast() }
        base = b
        sid = (0..<8).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        Task.detached { [weak self] in await self?.downLoop() }
        Task.detached { [weak self] in await self?.upLoop() }
    }

    private func fail(_ e: Error) {
        mon.lock.lock(); if err == nil { err = e }; eof = true; mon.lock.unlock()
        mon.notifyAll()
    }

    // ------------------------------------------------------------------ downlink
    private func downLoop() async {
        do {
            let s = try await Transport.connect(p)
            mon.lock.lock(); let cl = closed; downConn = s; mon.lock.unlock()
            if cl { s.close(); return }
            try await s.send(latin1Bytes("GET \(base)/\(sid) HTTP/1.1\r\nHost: \(p.hostHeader)\r\n"
                + "Accept: */*\r\nUser-Agent: Mozilla/5.0\r\nCache-Control: no-store\r\n\r\n"))
            mon.lock.lock(); downUp = true; mon.lock.unlock()
            let head = try await s.withDeadline(15) { try await s.readHead() }
            if !Http.statusIs(head, "200") { throw AjkError("xhttp downlink refused (check path/host)") }
            while true {
                var line = try await s.readLine()
                if let semi = line.firstIndex(of: ";") { line = String(line[..<semi]) }
                guard let size = Int(line.trimmingCharacters(in: .whitespaces), radix: 16) else { throw AjkError("bad chunk size (server did not speak XHTTP)") }
                if size == 0 { break }
                if size < 0 || size > (1 << 24) { throw AjkError("xhttp downlink is not a chunked stream (CDN/host mismatch?)") }
                let data = try await s.readExactly(size)
                _ = try await s.readExactly(2)                      // CRLF
                await put(data)
            }
            mon.lock.lock(); eof = true; mon.lock.unlock(); mon.notifyAll()
        } catch {
            mon.lock.lock(); let cl = closed; mon.lock.unlock()
            if cl { mon.lock.lock(); eof = true; mon.lock.unlock(); mon.notifyAll() } else { fail(error) }
        }
    }

    private func put(_ d: [UInt8]) async {
        await mon.wait { [unowned self] in self.total <= XhttpStream.maxBuf || self.closed }
        mon.lock.lock()
        chunks.append(d); total += d.count
        mon.lock.unlock()
        mon.notifyAll()
    }

    // ------------------------------------------------------------------ uplink
    private func nextUp() async -> [UInt8]?? {                      // .some(nil) = CLOSE
        await mon.wait { [unowned self] in !self.upItems.isEmpty || self.closed }
        mon.lock.lock(); defer { mon.lock.unlock() }
        if upItems.isEmpty { return .some(nil) }
        let x = upItems.removeFirst()
        mon.notifyAll()
        return .some(x)
    }

    private func upLoop() async {
        defer { mon.lock.lock(); upDone = true; mon.lock.unlock(); mon.notifyAll() }
        do {
            let s = try await Transport.connect(p)
            mon.lock.lock(); let cl = closed; upConn = s; mon.lock.unlock()
            if cl { s.close(); return }
            mon.lock.lock(); upUp = true; mon.lock.unlock()
            var seq = 0
            var closing = false
            while !closing {
                guard case .some(let first) = await nextUp(), var data = first else { break }
                // coalesce what is already queued (max 256 KB per POST)
                if data.count < 262144 {
                    mon.lock.lock()
                    while data.count < 262144, !upItems.isEmpty {
                        let nxt = upItems.removeFirst()
                        if nxt == nil { closing = true; break }
                        data.append(contentsOf: nxt!)
                    }
                    mon.lock.unlock(); mon.notifyAll()
                }
                var req = latin1Bytes("POST \(base)/\(sid)/\(seq) HTTP/1.1\r\nHost: \(p.hostHeader)\r\n"
                    + "Content-Type: application/octet-stream\r\nContent-Length: \(data.count)\r\n\r\n")
                req.append(contentsOf: data)
                try await s.send(req)
                seq += 1
                let h = try await s.withDeadline(20) { try await s.readHead() }      // a dead path used to hang for a full minute
                if !Http.statusIs(h, "200") { throw AjkError("xhttp uplink refused") }
                let cl = Http.contentLength(h)
                if cl > 0 { _ = try await s.readExactly(cl) }
            }
        } catch {
            mon.lock.lock(); let c = closed; mon.lock.unlock()
            if !c { fail(error) }
        }
    }

    /// Open, no error, not closed: usable for a new flow.
    var isAlive: Bool {
        mon.lock.lock(); defer { mon.lock.unlock() }
        return !closed && !eof && err == nil
    }

    /// Waits until both connections are established (TCP + TLS done), for the pre-warmed pool.
    func awaitReady(_ sec: Double) async -> Bool {
        let t0 = now()
        while now() - t0 < sec {
            mon.lock.lock(); let ready = upUp && downUp; let alive = !closed && !eof && err == nil; mon.lock.unlock()
            if !alive { return false }
            if ready { return true }
            await sleepSec(0.015)
        }
        return false
    }

    // ------------------------------------------------------------------ AjkStream
    func readExactly(_ n: Int) async throws -> [UInt8] {
        await mon.wait { [unowned self] in self.total >= n || self.eof }
        mon.lock.lock()
        if total < n {
            let e = err; mon.lock.unlock()
            throw e ?? AjkError.eof
        }
        var out = [UInt8](); out.reserveCapacity(n)
        while out.count < n {
            let c = chunks[chunkHead]
            let k = Swift.min(n - out.count, c.count - chunkOff)
            out.append(contentsOf: c[chunkOff..<chunkOff + k])
            chunkOff += k
            if chunkOff >= c.count { chunks[chunkHead] = []; chunkHead += 1; chunkOff = 0 }
        }
        if chunkHead > 64 { chunks.removeFirst(chunkHead); chunkHead = 0 }
        total -= n
        mon.lock.unlock()
        mon.notifyAll()
        return out
    }

    func write(_ b: [UInt8]) async throws {
        mon.lock.lock(); let e = err, cl = closed; mon.lock.unlock()
        if let e = e { throw e }
        if cl { throw AjkError("stream closed") }
        await mon.wait { [unowned self] in self.upItems.count < 32 || self.err != nil || self.closed }
        mon.lock.lock()
        if let e = err { mon.lock.unlock(); throw e }
        if closed { mon.lock.unlock(); throw AjkError("stream closed") }
        upItems.append(b)
        mon.lock.unlock()
        mon.notifyAll()
    }

    func close() {
        mon.lock.lock()
        if closed { mon.lock.unlock(); return }
        upItems.append(nil)                                          // flush pending uplink, then stop
        mon.lock.unlock()
        mon.notifyAll()
        Task.detached { [weak self] in
            guard let s = self else { return }
            await s.waitUpDone(3)
            s.mon.lock.lock(); s.closed = true; s.eof = true; let d = s.downConn, u = s.upConn; s.mon.lock.unlock()
            s.mon.notifyAll()
            d?.close(); u?.close()
        }
    }

    private func waitUpDone(_ sec: Double) async {
        let t0 = now()
        while now() - t0 < sec {
            mon.lock.lock(); let d = upDone; mon.lock.unlock()
            if d { return }
            await sleepSec(0.02)
        }
    }
}
