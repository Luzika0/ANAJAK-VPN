import Foundation

/// One TCP connection between an app (through the TUN) and a remote host (through an AJK tunnel). This object plays the role
/// of the *remote host* towards the app: it answers the handshake, ACKs the app's data and feeds it upstream, and turns
/// downstream bytes into TCP segments. All state is guarded by `mon.lock`.
final class TcpFlow {
    private enum Up { case data([UInt8]), eof, poison }

    private static let ourMss = 1460
    /// Max buffered downstream bytes per flow (kept small: an iOS network extension has ~50 MB in total).
    private static let cap = 64 * 1024
    private static let maxWnd = 65535
    private static let idleMs: Int64 = 15 * 60 * 1000
    private static let handshakeMs: Int64 = 20000

    private unowned let st: NetStack
    private let key: NetStack.Key
    private let cIp: UInt32, cPort: Int, sIp: UInt32, sPort: Int
    private let mon = Monitor()

    private var established = false, closed = false, finSent = false, finAcked = false, peerFin = false, downEof = false
    private var iss: UInt32 = 0, sndUna: UInt32 = 0, rcvNxt: UInt32 = 0
    private var peerWnd = 0, mss = TcpFlow.ourMss
    private var sentOff = 0
    private var out = [UInt8](repeating: 0, count: 8192)
    private var head = 0, outLen = 0
    private var dupAcks = 0, retries = 0, rto: Int64 = 1000
    private var created: Int64, lastActivity: Int64, lastProgress: Int64
    private var upPending = 0
    private var lastAdvWnd = TcpFlow.maxWnd
    private var tunnel: Tunnel?
    private let upCont: AsyncStream<Up>.Continuation
    private let upStream: AsyncStream<Up>

    init(_ st: NetStack, _ key: NetStack.Key, _ cIp: UInt32, _ cPort: Int, _ sIp: UInt32, _ sPort: Int) {
        self.st = st; self.key = key
        self.cIp = cIp; self.cPort = cPort; self.sIp = sIp; self.sPort = sPort
        let t = nowMs()
        created = t; lastActivity = t; lastProgress = t
        var c: AsyncStream<Up>.Continuation!
        upStream = AsyncStream<Up> { c = $0 }
        upCont = c
    }

    // ------------------------------------------------------------------ handshake
    func onSyn(_ seq: UInt32, _ peerMss: Int) {
        mon.lock.lock()
        rcvNxt = seq &+ 1
        iss = UInt32.random(in: 0...UInt32.max)
        sndUna = iss &+ 1
        mss = Swift.min(TcpFlow.ourMss, peerMss > 0 ? peerMss : 536)
        sendSynAck()
        mon.lock.unlock()
        let host = ipString(sIp)
        Task.detached { [self] in await connectAndRead(host) }
    }

    private func sendSynAck() { send(Pkt.SYN | Pkt.ACK, iss, nil, 0, 0, true) }

    // ------------------------------------------------------------------ upstream side
    private func connectAndRead(_ host: String) async {
        let t: Tunnel
        do { t = try await st.upstream.openTcp(host: host, port: sPort) }
        catch { fail(); return }
        if !attach(t) { t.close(); return }
        Task.detached { [self] in await writerLoop(t) }
        do {
            while let d = try await t.read() {
                st.addDown(d.count)
                if !(await onDown(d)) { return }
            }
            onDownEof()
        } catch { fail() }
    }

    private func attach(_ t: Tunnel) -> Bool {
        mon.lock.lock(); defer { mon.lock.unlock() }
        if closed { return false }
        tunnel = t
        return true
    }

    private func writerLoop(_ t: Tunnel) async {
        do {
            for await m in upStream {
                switch m {
                case .poison: return
                case .eof: try await t.shutdownOutput(); return
                case .data(let d):
                    try await t.write(d)
                    st.addUp(d.count)
                    onUpDrained(d.count)
                }
            }
        } catch { fail() }
    }

    /// Downstream bytes from the tunnel. Waits (back-pressure) while the buffer is full. Returns false if closed.
    private func onDown(_ d: [UInt8]) async -> Bool {
        var off = 0
        while off < d.count {
            await mon.wait { [unowned self] in self.closed || self.outLen < TcpFlow.cap }
            mon.lock.lock()
            if closed { mon.lock.unlock(); return false }
            let n = Swift.min(TcpFlow.cap - outLen, d.count - off)
            if n <= 0 { mon.lock.unlock(); continue }
            if head + outLen + n > out.count {
                if head > 0 { out.replaceSubrange(0..<outLen, with: out[head..<head + outLen]); head = 0 }
                if outLen + n > out.count { out.append(contentsOf: [UInt8](repeating: 0, count: Swift.min(TcpFlow.cap, Swift.max(out.count * 2, outLen + n)) - out.count)) }
            }
            out.replaceSubrange((head + outLen)..<(head + outLen + n), with: d[off..<off + n])
            outLen += n
            off += n
            pump()
            mon.lock.unlock()
        }
        return true
    }

    private func onDownEof() {
        mon.lock.lock(); downEof = true; pump(); mon.lock.unlock()
    }

    private func onUpDrained(_ n: Int) {
        mon.lock.lock()
        upPending -= n
        if !closed && advWnd() - lastAdvWnd >= 16384 { sendAck() }
        mon.lock.unlock()
    }

    // ------------------------------------------------------------------ segments from the app
    func onSegment(flags: Int, seq: UInt32, ack: UInt32, wnd: Int, p: [UInt8], off: Int, len: Int) {
        mon.lock.lock()
        segment(flags, seq, ack, wnd, p, off, len)
        mon.lock.unlock()
        mon.notifyAll()
    }

    private func segment(_ flags: Int, _ seq: UInt32, _ ack: UInt32, _ wnd: Int, _ p: [UInt8], _ off: Int, _ len: Int) {
        if closed { return }
        let now = nowMs()
        lastActivity = now
        if (flags & Pkt.RST) != 0 { closeLocked(); return }
        if (flags & Pkt.SYN) != 0 { if !established { sendSynAck() }; return }
        if (flags & Pkt.ACK) == 0 { return }
        if !established {
            if ack != iss &+ 1 { return }
            established = true
            peerWnd = wnd
            lastProgress = now
        }
        processAck(ack, wnd, now)

        var needAck = false
        if len > 0 && !peerFin {
            let diff = Int(Int32(bitPattern: seq &- rcvNxt))
            if diff == 0 { accept(p, off, len) }
            else if diff < 0 && diff + len > 0 { accept(p, off - diff, len + diff) }
            needAck = true                                  // also covers duplicates / out of order -> dup ACK
        } else if len > 0 { needAck = true }
        if (flags & Pkt.FIN) != 0 {
            if !peerFin && seq &+ UInt32(len) == rcvNxt {
                peerFin = true
                rcvNxt &+= 1
                upCont.yield(.eof)
            }
            needAck = true
        }
        if needAck && !closed { sendAck() }
        if finAcked && peerFin { closeLocked() }
    }

    private func accept(_ p: [UInt8], _ off: Int, _ len: Int) {
        rcvNxt &+= UInt32(len)
        upPending += len
        upCont.yield(.data(Array(p[off..<off + len])))
    }

    private func processAck(_ ack: UInt32, _ wnd: Int, _ now: Int64) {
        peerWnd = wnd
        let outstanding = sentOff + (finSent ? 1 : 0)
        let adv = Int(Int32(bitPattern: ack &- sndUna))
        if adv > 0 && adv <= outstanding {
            let dataAcked = Swift.min(adv, sentOff)
            head += dataAcked
            outLen -= dataAcked
            sentOff -= dataAcked
            sndUna &+= UInt32(adv)
            if finSent && adv > dataAcked { finAcked = true }
            if outLen == 0 { head = 0 }
            dupAcks = 0; retries = 0; rto = 1000
            lastProgress = now
        } else if adv == 0 && outstanding > 0 {
            dupAcks += 1
            if dupAcks == 3 { retransmit() }
        }
        pump()
    }

    // ------------------------------------------------------------------ sending to the app
    private func pump() {
        if !established || closed { return }
        while true {
            let inflight = sentOff + (finSent ? 1 : 0)
            let wndLeft = Swift.min(peerWnd, TcpFlow.maxWnd) - inflight
            let avail = outLen - sentOff
            if avail > 0 && wndLeft > 0 && !finSent {
                let n = Swift.min(avail, Swift.min(mss, wndLeft))
                send(Pkt.ACK | Pkt.PSH, sndUna &+ UInt32(sentOff), out, head + sentOff, n, false)
                sentOff += n
                continue
            }
            if avail == 0 && downEof && !finSent {
                send(Pkt.FIN | Pkt.ACK, sndUna &+ UInt32(sentOff), nil, 0, 0, false)
                finSent = true
            }
            break
        }
    }

    private func retransmit() {
        if sentOff > 0 { send(Pkt.ACK | Pkt.PSH, sndUna, out, head, Swift.min(mss, sentOff), false) }
        else if finSent && !finAcked { send(Pkt.FIN | Pkt.ACK, sndUna, nil, 0, 0, false) }
    }

    private func advWnd() -> Int { Swift.max(0, TcpFlow.maxWnd - upPending) }

    private func sendAck() { send(Pkt.ACK, sndUna &+ UInt32(sentOff) &+ (finSent ? 1 : 0), nil, 0, 0, false) }

    private func sendRst() { send(Pkt.RST | Pkt.ACK, sndUna &+ UInt32(sentOff), nil, 0, 0, false) }

    private func send(_ flags: Int, _ seq: UInt32, _ data: [UInt8]?, _ dOff: Int, _ dLen: Int, _ mssOpt: Bool) {
        let tcpHdr = mssOpt ? 24 : 20
        let total = 20 + tcpHdr + dLen
        var b = [UInt8](repeating: 0, count: total)
        Pkt.ipHeader(&b, totalLen: total, id: st.nextId(), proto: Pkt.TCP, src: sIp, dst: cIp)
        b.put16(20, sPort)
        b.put16(22, cPort)
        b.put32(24, seq)
        b.put32(28, (flags & Pkt.ACK) != 0 ? rcvNxt : 0)
        b[32] = UInt8((tcpHdr / 4) << 4)
        b[33] = UInt8(flags)
        let w = advWnd()
        lastAdvWnd = w
        b.put16(34, w)
        if mssOpt { b[40] = 2; b[41] = 4; b.put16(42, TcpFlow.ourMss) }
        if dLen > 0, let d = data { b.replaceSubrange((20 + tcpHdr)..<(20 + tcpHdr + dLen), with: d[dOff..<dOff + dLen]) }
        b.put16(36, Pkt.transportChecksum(b, proto: Pkt.TCP, src: sIp, dst: cIp, segLen: tcpHdr + dLen))
        st.sink(b)
        lastActivity = nowMs()
    }

    // ------------------------------------------------------------------ timers / teardown
    func tick(_ now: Int64) {
        mon.lock.lock()
        defer { mon.lock.unlock() }
        if closed { return }
        if !established {
            if now - created > TcpFlow.handshakeMs { closeLocked() }
            return
        }
        if now - lastActivity > TcpFlow.idleMs { sendRst(); closeLocked(); return }
        let inflight = sentOff + (finSent ? 1 : 0)
        if inflight > 0 && !finAcked {
            if now - lastProgress > rto {
                retransmit()
                lastProgress = now
                rto = Swift.min(rto * 2, 8000)
                retries += 1
                if retries > 8 { sendRst(); closeLocked() }
            }
        } else if peerWnd == 0 && outLen - sentOff > 0 && now - lastProgress > 1500 {
            send(Pkt.ACK, sndUna &+ UInt32(sentOff), out, head + sentOff, 1, false)      // zero-window probe
            lastProgress = now
        }
    }

    /// Tunnel failed or refused: reset the app's connection.
    func fail() {
        mon.lock.lock()
        if !closed { if established || iss != 0 { sendRst() }; closeLocked() }
        mon.lock.unlock()
        mon.notifyAll()
    }

    private func closeLocked() {
        if closed { return }
        closed = true
        st.remove(key)
        upCont.yield(.poison)
        upCont.finish()
        let t = tunnel
        tunnel = nil
        if let t = t { DispatchQueue.global().async { t.close() } }
    }

    /// Used when the whole stack stops: no RST.
    func shutdownSilently() {
        mon.lock.lock()
        if closed { mon.lock.unlock(); return }
        closed = true
        upCont.yield(.poison); upCont.finish()
        let t = tunnel; tunnel = nil
        mon.lock.unlock()
        mon.notifyAll()
        t?.close()
    }
}
