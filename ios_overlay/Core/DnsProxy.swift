import Foundation

/// Proxies DNS-over-UDP through one long-lived AJK UDP association per resolver address (DnsProxy.java).
/// Replies are matched to queries by (transaction id + question). Oversized answers are truncated (TC bit) so the resolver
/// retries over TCP. Cache: answers are kept for their TTL (clamped); expired positive answers are served instantly while a
/// refresh runs in the background; identical questions in flight are coalesced.
final class DnsProxy {
    private static let pendingMs: Int64 = 8000
    private static let maxReply = 1400
    private static let maxEntries = 1500
    private static let minTtl: Int64 = 20, maxTtl: Int64 = 1800
    private static let negMin: Int64 = 10, negMax: Int64 = 60
    private static let staleMs: Int64 = 10 * 60 * 1000

    private unowned let st: NetStack
    private let l = NSLock()
    private var chans = [UInt32: Chan]()
    private var stopped = false
    var cacheOn = true

    private struct CacheEntry { let resp: [UInt8]; let at: Int64; let expire: Int64; let staleUntil: Int64; let extS: Int64 }
    private struct Waiter { let ip: UInt32; let port: Int; let dIp: UInt32; let id0: UInt8; let id1: UInt8; let rd: UInt8 }
    private final class Flight { let at: Int64; var extra = [Waiter](); init(_ a: Int64) { at = a } }
    private var cache = [String: CacheEntry]()
    private var cacheOrder = [String]()
    private var flights = [String: Flight]()
    private var refreshing = [String: Int64]()

    init(_ st: NetStack) { self.st = st }

    func clearCache() { l.lock(); cache.removeAll(); cacheOrder.removeAll(); l.unlock() }

    func warm(_ dIp: UInt32) { if !stopped { chan(dIp).warm() } }

    func query(cIp: UInt32, cPort: Int, dIp: UInt32, q: [UInt8]) {
        if stopped || q.count < 12 { return }
        if DnsProxy.isAAAA(q) {                                  // tunnel is IPv4-only: no AAAA, apps use A records
            var r = Array(q[0..<DnsProxy.questionEnd(q)])
            r[2] = 0x80 | (q[2] & 0x01)
            r[3] = 0x80                                          // RA=1, RCODE=0
            r[6] = 0; r[7] = 0; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
            r[4] = 0; r[5] = 1
            st.sendUdp(from: dIp, 53, to: cIp, cPort, r)
            return
        }
        let qk: String? = cacheOn ? DnsProxy.keyFor(q) : nil
        let t = nowMs()
        if let qk = qk {
            l.lock(); let e = cache[qk]; l.unlock()
            if let e = e {
                if t < e.expire {
                    st.sendUdp(from: dIp, 53, to: cIp, cPort, DnsProxy.fromCache(e, q, t, false))
                    return
                }
                if t < e.staleUntil {                               // expired: answer now, refresh behind the scenes
                    st.sendUdp(from: dIp, 53, to: cIp, cPort, DnsProxy.fromCache(e, q, t, true))
                    refresh(qk, dIp, q, t)
                    return
                }
                l.lock(); cache.removeValue(forKey: qk); l.unlock()
            }
            l.lock()
            if let old = flights[qk], t - old.at < DnsProxy.pendingMs {          // same question already asked upstream
                old.extra.append(Waiter(ip: cIp, port: cPort, dIp: dIp, id0: q[0], id1: q[1], rd: q[2] & 1))
                l.unlock()
                return
            }
            flights[qk] = Flight(t)
            l.unlock()
        }
        chan(dIp).query(cIp, cPort, q, qk)
    }

    private func chan(_ dIp: UInt32) -> Chan {
        l.lock(); defer { l.unlock() }
        if let c = chans[dIp] { return c }
        let c = Chan(self, dIp)
        chans[dIp] = c
        return c
    }

    private func refresh(_ qk: String, _ dIp: UInt32, _ q: [UInt8], _ t: Int64) {
        l.lock()
        if let x = refreshing[qk], t - x < DnsProxy.pendingMs { l.unlock(); return }
        refreshing[qk] = t
        l.unlock()
        var c = q
        c[0] = UInt8.random(in: 0...255); c[1] = UInt8.random(in: 0...255)
        chan(dIp).query(0, 0, c, qk)
    }

    func shutdown() {
        l.lock(); stopped = true; let all = Array(chans.values); chans.removeAll(); l.unlock()
        for c in all { c.closeNow() }
    }

    // ------------------------------------------------------------------ keys / cache helpers
    /// id + question section, used to pair a reply with its query.
    static func keyOf(_ d: [UInt8]) -> String {
        var pos = 12
        while pos < d.count {
            let l = Int(d[pos])
            if l == 0 { pos += 1; break }
            if l >= 0xc0 { pos += 2; break }
            pos += l + 1
        }
        var end = Swift.min(d.count, pos + 4)
        if end < 12 { end = Swift.min(d.count, 12) }
        let id = (Int(d[0]) << 8) | Int(d[1])
        return "\(id):" + latin1String(Array(d[12..<Swift.max(12, end)]))
    }

    static func isAAAA(_ d: [UInt8]) -> Bool {
        if d.count < 17 || (d[2] & 0x80) != 0 || d[4] != 0 || d[5] != 1 { return false }
        let e = questionEnd(d)
        return e >= 4 && e <= d.count && d[e - 4] == 0 && d[e - 3] == 28
    }

    static func questionEnd(_ d: [UInt8]) -> Int {
        var pos = 12
        while pos < d.count {
            let l = Int(d[pos])
            if l == 0 { pos += 1; break }
            if l >= 0xc0 { pos += 2; break }
            pos += l + 1
        }
        return Swift.min(d.count, pos + 4)
    }

    private static func skipName(_ d: [UInt8], _ start: Int) -> Int {
        var pos = start
        while pos < d.count {
            let l = Int(d[pos])
            if l == 0 { return pos + 1 }
            if (l & 0xc0) == 0xc0 { return pos + 2 <= d.count ? pos + 2 : -1 }
            if l > 63 { return -1 }
            pos += l + 1
        }
        return -1
    }

    /// Non-zero if q is a plain single-question query we can cache.
    private static func questionKey(_ q: [UInt8]) -> Int {
        if q.count < 17 || (q[2] & 0x80) != 0 || ((q[2] >> 3) & 0xf) != 0 { return 0 }
        if q.u16(4) != 1 || q.u16(6) != 0 || q.u16(8) != 0 { return 0 }
        var pos = 12
        while true {
            if pos >= q.count { return 0 }
            let l = Int(q[pos])
            if l == 0 { pos += 1; break }
            if l > 63 { return 0 }
            pos += l + 1
        }
        if pos + 4 > q.count { return 0 }
        let type = q.u16(pos)
        if type == 251 || type == 252 || type == 255 { return 0 }       // IXFR / AXFR / ANY
        return pos + 4
    }

    private static func keyFor(_ q: [UInt8]) -> String? {
        let end = questionKey(q)
        if end == 0 { return nil }
        var s = [UInt8](); s.reserveCapacity(end - 12 + 1)
        for i in 12..<end { var c = q[i]; if c >= 65 && c <= 90 { c += 32 }; s.append(c) }
        s.append(q.u16(10) > 0 ? 101 : 110)                             // EDNS or not
        return latin1String(s)
    }

    private func store(_ qk: String, _ d: [UInt8], _ t: Int64) {
        if d.count < 12 || d.count > DnsProxy.maxReply || (d[2] & 0x80) == 0 || (d[2] & 0x02) != 0 { return }
        let rcode = Int(d[3] & 0xf)
        if rcode != 0 && rcode != 3 { return }                          // never cache SERVFAIL / REFUSED
        if d.u16(4) != 1 { return }
        let an = d.u16(6), ns = d.u16(8), ar = d.u16(10)
        var pos = DnsProxy.skipName(d, 12)
        if pos < 0 { return }
        pos += 4
        var posMin = Int64.max, negMin = Int64.max
        for i in 0..<(an + ns + ar) {
            pos = DnsProxy.skipName(d, pos)
            if pos < 0 || pos + 10 > d.count { return }
            let type = d.u16(pos)
            var ttl = Int64(d.u32(pos + 4))
            if ttl > 0x7fffffff { ttl = 0 }
            let rd = d.u16(pos + 8)
            pos += 10 + rd
            if pos > d.count { return }
            if type == 41 { continue }
            if i < an { posMin = Swift.min(posMin, ttl) } else if i < an + ns { negMin = Swift.min(negMin, ttl) }
        }
        let positive = rcode == 0 && an > 0
        let ttl: Int64
        if positive { ttl = Swift.max(DnsProxy.minTtl, Swift.min(DnsProxy.maxTtl, posMin == Int64.max ? DnsProxy.minTtl : posMin)) }
        else { ttl = Swift.max(DnsProxy.negMin, Swift.min(DnsProxy.negMax, negMin == Int64.max ? DnsProxy.negMax : negMin)) }
        let exp = t + ttl * 1000
        let base = positive ? posMin : negMin
        let ext = base == Int64.max ? 0 : Swift.max(0, ttl - base)
        let e = CacheEntry(resp: d, at: t, expire: exp, staleUntil: positive ? exp + DnsProxy.staleMs : exp, extS: ext)
        l.lock()
        if cache[qk] == nil { cacheOrder.append(qk) }
        cache[qk] = e
        while cacheOrder.count > DnsProxy.maxEntries { cache.removeValue(forKey: cacheOrder.removeFirst()) }
        l.unlock()
    }

    /// A cached answer for query q: new id, RD, original question case, TTLs counted down.
    private static func fromCache(_ e: CacheEntry, _ q: [UInt8], _ t: Int64, _ stale: Bool) -> [UInt8] {
        var r = e.resp
        r[0] = q[0]; r[1] = q[1]
        r[2] = UInt8((Int(r[2]) & ~1) | Int(q[2] & 1))
        let qe = questionKey(q)
        if qe > 0 && qe <= r.count { for i in 12..<qe { r[i] = q[i] } }              // keep 0x20 case of this client
        let elapsed = Swift.max(0, (t - e.at) / 1000)
        let an = r.u16(6), ns = r.u16(8), ar = r.u16(10)
        var pos = skipName(r, 12)
        if pos < 0 { return r }
        pos += 4
        for _ in 0..<(an + ns + ar) {
            pos = skipName(r, pos)
            if pos < 0 || pos + 10 > r.count { break }
            if r.u16(pos) != 41 {
                let ttl = Int64(r.u32(pos + 4))
                let left: Int64 = stale ? 5 : Swift.min(Swift.max(1, ttl + e.extS - elapsed), Swift.max(1, (e.expire - t) / 1000))
                r.put32(pos + 4, UInt32(truncatingIfNeeded: left))
            }
            pos += 10 + r.u16(pos + 8)
        }
        return r
    }

    // ------------------------------------------------------------------ one UDP association per resolver
    private final class Chan {
        private unowned let o: DnsProxy
        private let dIp: UInt32
        private let l = NSLock()
        private var tunnel: UdpTunnel?
        private var opening = false
        private var queued = [[UInt8]]()
        private struct Pending { let ip: UInt32; let port: Int; let at: Int64; let qk: String? }
        private var pending = [String: Pending]()

        init(_ o: DnsProxy, _ d: UInt32) { self.o = o; dIp = d }

        func warm() {
            l.lock()
            if tunnel != nil || opening { l.unlock(); return }
            opening = true
            l.unlock()
            Task.detached { [self] in await openAndRead() }
        }

        func query(_ cIp: UInt32, _ cPort: Int, _ q: [UInt8], _ qk: String?) {
            let t = nowMs()
            l.lock()
            pending = pending.filter { t - $0.value.at <= DnsProxy.pendingMs }
            pending[DnsProxy.keyOf(q)] = Pending(ip: cIp, port: cPort, at: t, qk: qk)
            guard let tun = tunnel else {
                queued.append(q)
                let start = !opening
                if start { opening = true }
                l.unlock()
                if start { Task.detached { [self] in await openAndRead() } }
                return
            }
            l.unlock()
            Task.detached { [self] in
                do { try await tun.send(q) } catch { reset(tun) }
            }
        }

        private func openAndRead() async {
            let t: UdpTunnel
            do { t = try await o.st.upstream.openUdp(host: ipString(dIp), port: 53) }
            catch {
                l.lock(); opening = false; queued.removeAll(); l.unlock()
                failFlights()
                return
            }
            l.lock(); tunnel = t; opening = false; let q = queued; queued.removeAll(); l.unlock()
            do {
                for d in q { try await t.send(d) }
                while let d = try await t.recv() { deliver(d) }
            } catch {}
            reset(t)
        }

        private func deliver(_ dd: [UInt8]) {
            var d = dd
            if d.count < 12 { return }
            l.lock(); let p = pending.removeValue(forKey: DnsProxy.keyOf(d)); l.unlock()
            guard let p = p else { return }
            let t = nowMs()
            var cut = false
            if d.count > DnsProxy.maxReply {
                let qe = DnsProxy.questionEnd(d)
                var tr = Array(d[0..<qe])
                tr[2] |= 0x02                                   // TC
                for i in 6..<12 { tr[i] = 0 }
                d = tr; cut = true
            }
            if let qk = p.qk {
                if !cut && o.cacheOn { o.store(qk, d, t) }
                o.l.lock()
                o.refreshing.removeValue(forKey: qk)
                let f = o.flights.removeValue(forKey: qk)
                o.l.unlock()
                if let f = f {
                    o.l.lock(); let ws = f.extra; f.extra.removeAll(); o.l.unlock()
                    for w in ws {
                        var c = d
                        c[0] = w.id0; c[1] = w.id1
                        c[2] = UInt8((Int(c[2]) & ~1) | Int(w.rd))
                        o.st.addDown(c.count)
                        o.st.sendUdp(from: w.dIp, 53, to: w.ip, w.port, c)
                    }
                }
            }
            if p.ip == 0 { return }                             // background refresh: nobody is waiting
            o.st.addDown(d.count)
            o.st.sendUdp(from: dIp, 53, to: p.ip, p.port, d)
        }

        private func reset(_ t: UdpTunnel) {
            l.lock(); if tunnel === t { tunnel = nil }; l.unlock()
            t.close()
            failFlights()
        }

        /// Nothing will answer the outstanding queries: release coalesced waiters so apps can retry cleanly.
        private func failFlights() {
            l.lock(); let keys = pending.values.compactMap { $0.qk }; pending.removeAll(); l.unlock()
            o.l.lock()
            for k in keys { o.flights.removeValue(forKey: k); o.refreshing.removeValue(forKey: k) }
            o.l.unlock()
        }

        func closeNow() {
            l.lock(); let t = tunnel; tunnel = nil; l.unlock()
            t?.close()
        }
    }
}
