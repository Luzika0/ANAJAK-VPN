import Foundation

/// Minimal userspace IPv4 network stack ("tun2socks"): terminates the TCP connections coming out of the TUN device and
/// forwards every flow through an Upstream (AJK tunnels). DNS (UDP/53) goes through the AJK UDP command;
/// other UDP and IPv6 are dropped so apps fall back to TCP / IPv4.
final class NetStack {
    struct Key: Hashable {
        let sip: UInt32, sport: Int, dip: UInt32, dport: Int
    }

    /// iOS network extensions have ~50 MB: flows x per-flow buffer (TcpFlow.cap) must stay well below that.
    static let maxFlows = 300

    let sink: ([UInt8]) -> Void
    let upstream: Upstream
    private let l = NSLock()
    private var flows = [Key: TcpFlow]()
    private var udpFlows = [Key: UdpFlow]()
    private var ipId = Int.random(in: 0...0xffff)
    private var timer: DispatchSourceTimer?
    private(set) var dns: DnsProxy!
    private var stopped = false
    private let ctr = NSLock()
    private var up: Int64 = 0, down: Int64 = 0

    init(sink: @escaping ([UInt8]) -> Void, upstream: Upstream) {
        self.sink = sink
        self.upstream = upstream
        dns = DnsProxy(self)
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "ajk.net.timer"))
        t.schedule(deadline: .now() + 0.25, repeating: 0.25)
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    func setDnsCache(_ on: Bool) { dns.cacheOn = on; if !on { dns.clearCache() } }
    func warmDns(_ resolvers: [String]) { for r in resolvers { if let b = parseIPv4(r) { dns.warm(UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])) } } }

    var bytesUp: Int64 { ctr.lock(); defer { ctr.unlock() }; return up }
    var bytesDown: Int64 { ctr.lock(); defer { ctr.unlock() }; return down }
    func addUp(_ n: Int) { ctr.lock(); up += Int64(n); ctr.unlock() }
    func addDown(_ n: Int) { ctr.lock(); down += Int64(n); ctr.unlock() }
    var activeFlows: Int { l.lock(); defer { l.unlock() }; return flows.count }

    func stop() {
        l.lock(); stopped = true; let all = Array(flows.values); flows.removeAll(); l.unlock()
        timer?.cancel(); timer = nil
        closeUdp(idleSince: .distantFuture)
        for f in all { f.shutdownSilently() }
        dns.shutdown()
    }

    func nextId() -> Int { l.lock(); defer { l.unlock() }; ipId = (ipId + 1) & 0xffff; return ipId }
    func remove(_ k: Key) { l.lock(); flows.removeValue(forKey: k); l.unlock() }

    private func tick() {
        l.lock(); let all = Array(flows.values); l.unlock()
        let t = nowMs()
        for f in all { f.tick(t) }
        dns.tick(t)
        closeUdp(idleSince: Date(timeIntervalSinceNow: -60))
    }

    /// The phone switched network (Wi-Fi <-> mobile data). Every tunnel socket is bound to the old path and would only fail
    /// after minutes of silence: rebuild the DNS tunnels now and reset the app connections so apps reconnect on the new network.
    func networkChanged() {
        l.lock(); let s = stopped; let all = Array(flows.values); l.unlock()
        if s { return }
        dns.resetAll()
        closeUdp(idleSince: .distantFuture)
        for f in all { f.fail() }
    }

    // ------------------------------------------------------------------ input from TUN
    func input(_ p: [UInt8]) {
        var len = p.count
        if stopped || len < 20 { return }
        if ((p[0] >> 4) & 0xf) != 4 { return }                       // IPv6: dropped on purpose
        let ihl = Int(p[0] & 0xf) * 4
        if ihl < 20 || len < ihl { return }
        let total = p.u16(2)
        if total < ihl || total > len { return }
        len = total
        if (p.u16(6) & 0x3fff) != 0 { return }                       // fragments are not supported
        let proto = Int(p[9])
        let src = p.u32(12), dst = p.u32(16)
        if proto == Pkt.TCP { tcp(p, ihl, len, src, dst) }
        else if proto == Pkt.UDP { udp(p, ihl, len, src, dst) }
    }

    private func tcp(_ p: [UInt8], _ o: Int, _ len: Int, _ src: UInt32, _ dst: UInt32) {
        if len < o + 20 { return }
        let sport = p.u16(o), dport = p.u16(o + 2)
        let seq = p.u32(o + 4), ack = p.u32(o + 8)
        let dataOff = Int((p[o + 12] >> 4) & 0xf) * 4
        let flags = Int(p[o + 13] & 0x3f)
        let wnd = p.u16(o + 14)
        if dataOff < 20 || o + dataOff > len { return }
        let payOff = o + dataOff
        let payLen = len - payOff

        let k = Key(sip: src, sport: sport, dip: dst, dport: dport)
        l.lock(); let existing = flows[k]; l.unlock()
        guard let f = existing else {
            if (flags & Pkt.SYN) != 0 && (flags & (Pkt.ACK | Pkt.RST)) == 0 {
                l.lock(); let n = flows.count; l.unlock()
                if n >= NetStack.maxFlows { sendRstFor(src, sport, dst, dport, seq, ack, flags, payLen); return }
                var mss = 0
                var i = o + 20
                while i + 1 < o + dataOff {
                    let kind = Int(p[i])
                    if kind == 0 { break }
                    if kind == 1 { i += 1; continue }
                    let ol = Int(p[i + 1])
                    if ol < 2 { break }
                    if kind == 2 && ol == 4 && i + 3 < o + dataOff { mss = p.u16(i + 2) }
                    i += ol
                }
                let nf = TcpFlow(self, k, src, sport, dst, dport)
                l.lock(); flows[k] = nf; l.unlock()
                nf.onSyn(seq, mss)
            } else if (flags & Pkt.RST) == 0 {
                sendRstFor(src, sport, dst, dport, seq, ack, flags, payLen)
            }
            return
        }
        f.onSegment(flags: flags, seq: seq, ack: ack, wnd: wnd, p: p, off: payOff, len: payLen)
    }

    /// RFC 793 reset for a segment that belongs to no connection.
    private func sendRstFor(_ src: UInt32, _ sport: Int, _ dst: UInt32, _ dport: Int, _ seq: UInt32, _ ack: UInt32, _ flags: Int, _ payLen: Int) {
        var b = [UInt8](repeating: 0, count: 40)
        let rseq: UInt32, rack: UInt32, rflags: Int
        if (flags & Pkt.ACK) != 0 { rseq = ack; rack = 0; rflags = Pkt.RST }
        else {
            rseq = 0
            rack = seq &+ UInt32(payLen) &+ ((flags & Pkt.SYN) != 0 ? 1 : 0) &+ ((flags & Pkt.FIN) != 0 ? 1 : 0)
            rflags = Pkt.RST | Pkt.ACK
        }
        Pkt.ipHeader(&b, totalLen: 40, id: nextId(), proto: Pkt.TCP, src: dst, dst: src)
        b.put16(20, dport); b.put16(22, sport)
        b.put32(24, rseq); b.put32(28, rack)
        b[32] = 0x50; b[33] = UInt8(rflags)
        b.put16(34, 0); b.put16(36, 0)
        b.put16(36, Pkt.transportChecksum(b, proto: Pkt.TCP, src: dst, dst: src, segLen: 20))
        sink(b)
    }

    private func udp(_ p: [UInt8], _ o: Int, _ len: Int, _ src: UInt32, _ dst: UInt32) {
        if len < o + 8 { return }
        let sport = p.u16(o), dport = p.u16(o + 2)
        let ulen = p.u16(o + 4)
        if ulen < 8 || o + ulen > len { return }
        if dport == 53 { dns.query(cIp: src, cPort: sport, dIp: dst, q: Array(p[(o + 8)..<(o + ulen)])) }
        else if dport != 443 && dst < 0xE000_0000 {      // game / voice UDP. QUIC, multicast, broadcast stay dropped
            let k = Key(sip: src, sport: sport, dip: dst, dport: dport)
            l.lock()
            var f = udpFlows[k]
            if f == nil && !stopped && udpFlows.count < 64 { f = UdpFlow(self, k); udpFlows[k] = f }
            l.unlock()
            f?.send(Array(p[(o + 8)..<(o + ulen)]))
        }
    }

    func removeUdp(_ k: Key, _ f: UdpFlow) { l.lock(); if udpFlows[k] === f { udpFlows[k] = nil }; l.unlock() }
    private func closeUdp(idleSince: Date) {
        l.lock(); let old = udpFlows.values.filter { $0.lastUsed < idleSince }; l.unlock()
        for f in old { f.close() }
    }

    /// Sends a UDP datagram to the device (dst = app side).
    func sendUdp(from fromIp: UInt32, _ fromPort: Int, to toIp: UInt32, _ toPort: Int, _ data: [UInt8]) {
        let n = data.count
        var b = [UInt8](repeating: 0, count: 28 + n)
        Pkt.ipHeader(&b, totalLen: 28 + n, id: nextId(), proto: Pkt.UDP, src: fromIp, dst: toIp)
        b.put16(20, fromPort); b.put16(22, toPort)
        b.put16(24, 8 + n); b.put16(26, 0)
        for (i, x) in data.enumerated() { b[28 + i] = x }
        let c = Pkt.transportChecksum(b, proto: Pkt.UDP, src: fromIp, dst: toIp, segLen: 8 + n)
        b.put16(26, c == 0 ? 0xffff : c)
        sink(b)
    }
}

/// One game / voice UDP flow: app <-> UdpTunnel. Closed after 60 s without traffic.
final class UdpFlow {
    private weak var stack: NetStack?
    private let key: NetStack.Key
    private let l = NSLock()
    private var used = Date()
    private var input: AsyncStream<[UInt8]>.Continuation?
    private var task: Task<Void, Never>?
    var lastUsed: Date { l.lock(); defer { l.unlock() }; return used }
    private func touch() { l.lock(); used = Date(); l.unlock() }

    init(_ stack: NetStack, _ key: NetStack.Key) {
        self.stack = stack; self.key = key
        var c: AsyncStream<[UInt8]>.Continuation?
        let out = AsyncStream<[UInt8]>(bufferingPolicy: .bufferingNewest(64)) { c = $0 }
        input = c
        let up = stack.upstream
        let host = [24, 16, 8, 0].map { String((key.dip >> UInt32($0)) & 255) }.joined(separator: ".")
        task = Task { [weak self] in
            do {
                let t = try await up.openUdp(host: host, port: key.dport)
                let reader = Task { [weak self] in
                    while let d = try? await t.recv() {
                        guard let me = self, let s = me.stack else { break }
                        me.touch(); s.addDown(d.count)
                        s.sendUdp(from: key.dip, key.dport, to: key.sip, key.sport, d)
                    }
                    self?.close()
                }
                for await d in out {
                    try await t.send(d)
                    self?.stack?.addUp(d.count)
                }
                t.close()
                reader.cancel()
            } catch {}
            self?.close()
        }
    }

    func send(_ d: [UInt8]) { touch(); input?.yield(d) }

    func close() {
        input?.finish()                     // ends the send loop, which closes the tunnel
        stack?.removeUdp(key, self)
    }
}
