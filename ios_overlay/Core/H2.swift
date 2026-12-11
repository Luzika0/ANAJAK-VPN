import Foundation

/// A stream that also hands out "whatever has arrived" (V2Conn needs this for plain VLESS).
protocol ChunkStream: AjkStream {
    func readSome() async throws -> [UInt8]
}

// ---------------------------------------------------------------------- HTTP/2 connection
/// Minimal HTTP/2 client connection (RFC 9113) shared by GrpcStream and V2XhttpStream.
/// Port of the frame code that sat inside Android core/GrpcStream.java and core/V2XhttpStream.java:
/// literal HPACK only (no dynamic table, no Huffman), no server push, no CONTINUATION, one read loop.
///
/// Differences from Android, because the Network Extension has ~50 MB:
///  * receive window is 1 MB per stream (Android: 4 MB);
///  * the receive window is given back when the app has READ the bytes (see StreamInbox), not when they arrive,
///    so a slow reader can never make the extension buffer more than one window per connection.
final class H2Conn {
    static let rxWindow = 1 << 20
    private static let preface = latin1Bytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    private static let creditBatch = 32768

    let tcp: TcpConn
    private let l = NSLock()
    private var connWin = 65535                     // our send window, connection level
    private var peerInit = 65535                    // peer's INITIAL_WINDOW_SIZE
    private var peerMaxFrame = 16384
    private var streamWin = [Int: Int]()            // our send window per open stream
    private var credConn = 0                        // consumed but not yet returned receive window
    private var credStream = [Int: Int]()
    private var dead = false
    private var failure: Error?
    private let winWake = WakeFlag()                // wakes the (single, serialized) writer when a window opens

    // set before start(); called from the read loop, one frame at a time
    var onHeaders: (_ sid: Int, _ status: Int, _ end: Bool) async -> Void = { _, _, _ in }
    /// `flowLen` is the flow-controlled length of the frame (payload + padding): return it with `credit` once consumed.
    var onData: (_ sid: Int, _ payload: [UInt8], _ flowLen: Int, _ end: Bool) async -> Void = { _, _, _, _ in }
    var onReset: (_ sid: Int, _ code: UInt32) async -> Void = { _, _ in }
    var onMaxStreams: (_ n: Int) -> Void = { _ in }
    var onFail: (_ e: Error) -> Void = { _ in }

    init(_ tcp: TcpConn) { self.tcp = tcp }

    var failureError: Error? { l.lock(); defer { l.unlock() }; return failure }

    // ------------------------------------------------------------------ encoding helpers
    static func be32(_ v: Int) -> [UInt8] {
        [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
    }

    static func frameSlice(_ type: UInt8, _ flags: UInt8, _ sid: Int, _ payload: ArraySlice<UInt8>) -> [UInt8] {
        let n = payload.count
        var f = [UInt8](); f.reserveCapacity(9 + n)
        f.append(UInt8((n >> 16) & 0xff)); f.append(UInt8((n >> 8) & 0xff)); f.append(UInt8(n & 0xff))
        f.append(type); f.append(flags)
        f.append(UInt8((sid >> 24) & 0x7f)); f.append(UInt8((sid >> 16) & 0xff)); f.append(UInt8((sid >> 8) & 0xff)); f.append(UInt8(sid & 0xff))
        f.append(contentsOf: payload)
        return f
    }

    static func frame(_ type: UInt8, _ flags: UInt8, _ sid: Int, _ payload: [UInt8]) -> [UInt8] {
        frameSlice(type, flags, sid, payload[...])
    }

    /// HPACK integer (RFC 7541 5.1).
    private static func hpackInt(_ value: Int, _ prefixBits: UInt8, _ prefixSize: Int) -> [UInt8] {
        let mx = (1 << prefixSize) - 1
        if value < mx { return [prefixBits | UInt8(value)] }
        var out: [UInt8] = [prefixBits | UInt8(mx)]
        var v = value - mx
        while v >= 128 { out.append(UInt8((v & 0x7f) | 0x80)); v >>= 7 }
        out.append(UInt8(v))
        return out
    }

    /// Literal header field without indexing, new name, no Huffman.
    static func lit(_ name: String, _ value: String) -> [UInt8] {
        let n = latin1Bytes(name), v = Array(value.utf8)
        var out: [UInt8] = [0x00, UInt8(n.count)]
        out += n
        out += hpackInt(v.count, 0, 7)
        out += v
        return out
    }

    /// :status of a response HEADERS block, read from its first field only (static table 8...14 or a literal); -1 if unknown.
    static func statusOf(_ p: [UInt8], _ start: Int, _ end: Int) -> Int {
        var off = start
        while off < end && (p[off] & 0xE0) == 0x20 { off += 1 }      // dynamic table size update
        if off >= end { return -1 }
        let c = Int(p[off])
        if c >= 0x88 && c <= 0x8e { return [200, 204, 206, 304, 400, 404, 500][c - 0x88] }
        if ((c & 0xC0) == 0x40 && (c & 0x3f) == 8) || ((c & 0xF0) == 0 && (c & 0x0f) == 8) {
            if off + 1 < end {
                let ln = Int(p[off + 1])
                if (ln & 0x80) == 0 && ln == 3 && off + 5 <= end {
                    return Int(latin1String(Array(p[(off + 2)..<(off + 5)]))) ?? -1
                }
            }
        }
        return -1
    }

    // ------------------------------------------------------------------ lifecycle
    /// Sends the client preface (SETTINGS: no push, 1 MB stream window; connection window +1 MB) and starts the read loop.
    func start() async throws {
        var pre = H2Conn.preface
        var settings: [UInt8] = [0, 2, 0, 0, 0, 0, 0, 4]                 // ENABLE_PUSH = 0, INITIAL_WINDOW_SIZE = rxWindow
        settings += H2Conn.be32(H2Conn.rxWindow)
        pre += H2Conn.frame(0x4, 0, 0, settings)
        pre += H2Conn.frame(0x8, 0, 0, H2Conn.be32(H2Conn.rxWindow))
        try await tcp.send(pre)
        Task.detached { [self] in await readLoop() }
    }

    /// Ends the connection with an error; every waiting reader / writer wakes up.
    func fail(_ e: Error) {
        l.lock()
        if dead { l.unlock(); return }
        dead = true; failure = e
        l.unlock()
        winWake.set()
        onFail(e)
        tcp.close()
    }

    /// Deliberate close (readers see end of stream).
    func close() { fail(AjkError.eof) }

    func openStream(_ sid: Int) {
        l.lock(); streamWin[sid] = peerInit; l.unlock()
    }

    func closeStream(_ sid: Int) {
        l.lock(); streamWin[sid] = nil; credStream[sid] = nil; l.unlock()
    }

    // ------------------------------------------------------------------ sending
    func sendHeaders(_ sid: Int, _ block: [UInt8], end: Bool) async throws {
        try await tcp.send(H2Conn.frame(0x1, end ? 0x5 : 0x4, sid, block))       // END_HEADERS (| END_STREAM)
    }

    /// Empty DATA frame with END_STREAM (half-closes our side). Best effort.
    func sendEnd(_ sid: Int) async {
        try? await tcp.send(H2Conn.frame(0x0, 0x1, sid, []))
    }

    /// Waits (max 10 s) for `n` bytes of stream and connection send window and takes them.
    private func reserve(_ sid: Int, _ n: Int) async throws -> Bool {
        let until = now() + 10
        while true {
            l.lock()
            if let e = failure { l.unlock(); throw e }
            guard let sw = streamWin[sid] else {
                l.unlock()
                if sid != 1 { return false }                 // an upload POST the server already answered: stop sending it
                throw AjkError("stream closed")
            }
            if connWin >= n && sw >= n {
                connWin -= n; streamWin[sid] = sw - n
                l.unlock()
                return true
            }
            l.unlock()
            if now() > until { throw AjkError("HTTP/2 flow-control window stall") }
            await winWake.wait(timeout: 0.2)
        }
    }

    /// DATA frames for `data` (flow controlled, split at the peer's max frame size, which is capped at 16 KB).
    /// `prefix` (e.g. the HEADERS frame of a new stream) goes out in the same write as the first DATA frame.
    /// Callers must serialize calls per connection (single writer).
    func sendData(_ sid: Int, _ data: ArraySlice<UInt8>, end: Bool, prefix: [UInt8] = []) async throws {
        var pos = data.startIndex
        var pre = prefix
        repeat {
            l.lock(); let mf = peerMaxFrame; l.unlock()
            let n = Swift.min(data.endIndex - pos, mf)
            if !(try await reserve(sid, n)) { return }
            let last = pos + n >= data.endIndex
            var out = pre; pre = []
            out += H2Conn.frameSlice(0x0, (end && last) ? 0x1 : 0, sid, data[pos..<(pos + n)])
            try await tcp.send(out)
            pos += n
        } while pos < data.endIndex
    }

    /// Gives `n` consumed receive-window bytes back (batched). sid 0 = connection only.
    func credit(_ sid: Int, _ n: Int) async {
        if n <= 0 { return }
        l.lock()
        if dead { l.unlock(); return }
        var sendConn = 0, sendStream = 0
        credConn += n
        if credConn >= H2Conn.creditBatch { sendConn = credConn; credConn = 0 }
        if sid != 0 && streamWin[sid] != nil {                     // no stream update once the stream is closed
            let c = (credStream[sid] ?? 0) + n
            if c >= H2Conn.creditBatch { sendStream = c; credStream[sid] = nil } else { credStream[sid] = c }
        }
        l.unlock()
        var out = [UInt8]()
        if sendConn > 0 { out += H2Conn.frame(0x8, 0, 0, H2Conn.be32(sendConn)) }
        if sendStream > 0 { out += H2Conn.frame(0x8, 0, sid, H2Conn.be32(sendStream)) }
        if !out.isEmpty { try? await tcp.send(out) }
    }

    // ------------------------------------------------------------------ read loop
    private func readLoop() async {
        do {
            while true {
                let h = try await tcp.readExactly(9)
                let len = (Int(h[0]) << 16) | (Int(h[1]) << 8) | Int(h[2])
                let type = h[3], flags = h[4]
                let sid = Int(h.u32(5) & 0x7fff_ffff)
                if len > (1 << 24) { throw AjkError("HTTP/2 frame too large") }
                var pl = [UInt8]()
                if len > 0 { pl = try await tcp.readExactly(len) }
                switch type {
                case 0x0:                                             // DATA
                    var off = 0, pad = 0
                    if (flags & 0x8) != 0, len > 0 { pad = Int(pl[0]); off = 1 }
                    let n = len - off - pad
                    if n < 0 { throw AjkError("HTTP/2 bad padding") }
                    await onData(sid, n > 0 ? Array(pl[off..<(off + n)]) : [], len, (flags & 0x1) != 0)
                case 0x1:                                             // HEADERS
                    var off = 0, end = len
                    if (flags & 0x8) != 0, len > 0 { end -= Int(pl[0]); off = 1 }
                    if (flags & 0x20) != 0 { off += 5 }
                    let st = (end > off && end <= len) ? H2Conn.statusOf(pl, off, end) : -1
                    await onHeaders(sid, st, (flags & 0x1) != 0)
                case 0x3:                                             // RST_STREAM
                    await onReset(sid, pl.count >= 4 ? pl.u32(0) : 0xffff_ffff)
                case 0x4:                                             // SETTINGS
                    if (flags & 0x1) == 0 {
                        var i = 0
                        while i + 6 <= pl.count {
                            let id = pl.u16(i), val = Int(pl.u32(i + 2))
                            if id == 0x3 { onMaxStreams(val) }
                            else if id == 0x4 {                       // INITIAL_WINDOW_SIZE moves every open stream window
                                l.lock()
                                let d = val - peerInit
                                peerInit = val
                                streamWin = streamWin.mapValues { $0 + d }
                                l.unlock()
                                winWake.set()
                            } else if id == 0x5 && val >= 16384 && val <= 16_777_215 {
                                l.lock(); peerMaxFrame = Swift.min(val, 16384); l.unlock()
                            }
                            i += 6
                        }
                        try await tcp.send(H2Conn.frame(0x4, 0x1, 0, []))        // ACK
                    }
                case 0x6:                                             // PING
                    if (flags & 0x1) == 0 { try await tcp.send(H2Conn.frame(0x6, 0x1, 0, pl)) }
                case 0x7:                                             // GOAWAY
                    throw AjkError("HTTP/2 GOAWAY from server")
                case 0x8:                                             // WINDOW_UPDATE
                    if pl.count >= 4 {
                        let inc = Int(pl.u32(0) & 0x7fff_ffff)
                        l.lock()
                        if sid == 0 { connWin += inc } else if let w = streamWin[sid] { streamWin[sid] = w + inc }
                        l.unlock()
                        winWake.set()
                    }
                default: break                                        // PRIORITY, PUSH_PROMISE, CONTINUATION, unknown
                }
            }
        } catch {
            fail(error)
        }
    }
}

// ---------------------------------------------------------------------- read buffer
/// Bytes received on an HTTP/2 stream (or a plain HTTP/1.1 body), read with readExactly / readSome.
/// Every item carries the flow-control credit of the DATA frame it came from; the credit goes back to the peer
/// only when the item has been completely read, which is what bounds the memory use.
final class StreamInbox {
    private struct Item { let d: [UInt8]; let credit: Int }
    private let mon = Monitor()
    private var items = [Item]()
    private var head = 0
    private var off = 0
    private var total = 0
    private var eof = false
    private var err: Error?
    private let timeout: Double
    private let grant: (Int) async -> Void

    /// `timeout`: longest wait for data in a read (Android: 30 s gRPC, 60 s XHTTP).
    init(timeout: Double, grant: @escaping (Int) async -> Void) { self.timeout = timeout; self.grant = grant }

    func push(_ d: [UInt8], credit: Int) {
        if d.isEmpty { return }
        mon.lock.lock()
        if eof { mon.lock.unlock(); return }
        items.append(Item(d: d, credit: credit)); total += d.count
        mon.lock.unlock()
        mon.notifyAll()
    }

    /// End of stream; the first call wins. `e` = nil is a clean end.
    func finish(_ e: Error? = nil) {
        mon.lock.lock()
        if !eof { eof = true; err = e }
        mon.lock.unlock()
        mon.notifyAll()
    }

    /// Suspends while more than `limit` bytes are waiting to be read (plain HTTP/1.1 reader backpressure).
    func throttle(_ limit: Int) async {
        await mon.wait { [unowned self] in self.total <= limit || self.eof }
    }

    private func waitFor(_ pred: @escaping () -> Bool) async {
        let timedOut = Box(false)
        let item = DispatchWorkItem { [weak self] in
            guard let s = self else { return }
            s.mon.lock.lock(); timedOut.v = true; s.mon.lock.unlock()
            s.mon.notifyAll()
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: item)
        await mon.wait { [unowned self] in pred() || self.eof || timedOut.v }
        item.cancel()
    }

    private func compact() {                          // caller holds the lock
        if head > 64 { items.removeFirst(head); head = 0 }
    }

    private func endError() -> Error {                // caller holds the lock
        err ?? (eof ? AjkError.eof : AjkError("read timed out"))
    }

    func readExactly(_ n: Int) async throws -> [UInt8] {
        if n <= 0 { return [] }
        await waitFor { [unowned self] in self.total >= n }
        mon.lock.lock()
        if total < n { let e = endError(); mon.lock.unlock(); throw e }
        var out = [UInt8](); out.reserveCapacity(n)
        var give = 0
        while out.count < n {
            let it = items[head]
            let k = Swift.min(n - out.count, it.d.count - off)
            out.append(contentsOf: it.d[off..<(off + k)])
            off += k
            if off >= it.d.count { give += it.credit; items[head] = Item(d: [], credit: 0); head += 1; off = 0 }
        }
        total -= n
        compact()
        mon.lock.unlock()
        mon.notifyAll()
        if give > 0 { await grant(give) }
        return out
    }

    /// The rest of the oldest waiting item (at least one byte).
    func readSome() async throws -> [UInt8] {
        await waitFor { [unowned self] in self.total > 0 }
        mon.lock.lock()
        if total == 0 { let e = endError(); mon.lock.unlock(); throw e }
        let it = items[head]
        let out = off == 0 ? it.d : Array(it.d[off...])
        total -= out.count
        items[head] = Item(d: [], credit: 0); head += 1; off = 0
        compact()
        mon.lock.unlock()
        mon.notifyAll()
        if it.credit > 0 { await grant(it.credit) }
        return out
    }
}
