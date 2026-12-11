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
    // ---- tunnel health (a DNS tunnel that died silently used to stall every lookup until the OS gave up)
    private static let hedgeMs: Int64 = 800          // slow answer: ask the other resolver (DNS 2) too
    private static let retryMs: Int64 = 1200         // still nothing: send the same question again once
    private static let suspectMs: Int64 = 1200       // nothing came back at all for this long: probe the tunnel
    private static let probeFailMs: Int64 = 1000     // probe unanswered for this long: tunnel is dead, rebuild it
    private static let keepaliveMs: Int64 = 25000    // idle tunnel: tiny query so NAT / CDN / server never time it out
    private static let maxTries = 3

    private unowned let st: NetStack
    private let l = NSLock()
    private var chans = [UInt32: Chan]()
    private var stopped = false
    var cacheOn = true

    /// One question travelling through a tunnel. `done` is shared by the hedged copy so only the first answer is delivered.
    fileprivate final class DoneFlag {
        private let lk = NSLock()
        private var v = false
        func claim() -> Bool { lk.lock(); defer { lk.unlock() }; if v { return false }; v = true; return true }
        var isDone: Bool { lk.lock(); defer { lk.unlock() }; return v }
    }
    fileprivate final class Pending {
        let ip: UInt32, port: Int, from: UInt32, at: Int64
        var sentAt: Int64
        var tries = 0
        var retried = false, hedged = false
        let probe: Bool
        let qk: String?
        let q: [UInt8]
        let done: DoneFlag
        init(ip: UInt32, port: Int, from: UInt32, at: Int64, qk: String?, q: [UInt8], probe: Bool, done: DoneFlag) {
            self.ip = ip; self.port = port; self.from = from; self.at = at; sentAt = at
            self.qk = qk; self.q = q; self.probe = probe; self.done = done
        }
    }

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

    fileprivate var isStopped: Bool { l.lock(); defer { l.unlock() }; return stopped }

    fileprivate func forget(_ keys: [String]) {
        if keys.isEmpty { return }
        l.lock()
        for k in keys { flights.removeValue(forKey: k); refreshing.removeValue(forKey: k) }
        l.unlock()
    }

    /// Called every 250 ms by the stack: retries, hedging, dead-tunnel detection, keepalive.
    func tick(_ t: Int64) {
        l.lock(); let st = stopped; let all = Array(chans.values); l.unlock()
        if st { return }
        for c in all {
            for p in c.collectHedge(t) {
                var alt: Chan? = nil
                for o in all where o !== c && o.isUp() { alt = o; break }
                if let a = alt, a.submitHedge(p) { p.hedged = true }
            }
            c.tick(t)
        }
    }

    /// The phone changed network (Wi-Fi <-> mobile): every DNS tunnel is dead, rebuild them now.
    func resetAll() {
        l.lock()
        if stopped { l.unlock(); return }
        refreshing.removeAll(); flights.removeAll()
        let all = Array(chans.values)
        l.unlock()
        for c in all { c.rebuild(keepQueries: false) }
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
    fileprivate final class Chan {
        private unowned let o: DnsProxy
        private let dIp: UInt32
        private let l = NSLock()
        private var tunnel: UdpTunnel?
        private var opening = false
        private var lastRx: Int64, lastTx: Int64
        private var queued = [[UInt8]]()
        private var pending = [String: Pending]()

        init(_ o: DnsProxy, _ d: UInt32) { self.o = o; dIp = d; let n = nowMs(); lastRx = n; lastTx = n }

        func isUp() -> Bool { l.lock(); defer { l.unlock() }; return tunnel != nil }

        func warm() {
            l.lock()
            if tunnel != nil || opening { l.unlock(); return }
            opening = true
            l.unlock()
            Task.detached { [self] in await openAndRead() }
        }

        func query(_ cIp: UInt32, _ cPort: Int, _ q: [UInt8], _ qk: String?) {
            submit(Pending(ip: cIp, port: cPort, from: dIp, at: nowMs(), qk: qk, q: q, probe: false, done: DoneFlag()))
        }

        /// The same question already asked on another resolver's tunnel: ask here too, first answer wins.
        fileprivate func submitHedge(_ x: Pending) -> Bool {
            let p = Pending(ip: x.ip, port: x.port, from: x.from, at: x.at, qk: x.qk, q: x.q, probe: false, done: x.done)
            p.hedged = true
            l.lock(); let dup = pending[DnsProxy.keyOf(p.q)] != nil; l.unlock()
            if dup { return false }
            submit(p)
            return true
        }

        /// Drops expired entries; the caller holds `l` and passes the returned keys to `o.forget` after unlocking.
        private func prune(_ t: Int64) -> [String] {
            var drop = [String]()
            for (k, p) in pending where t - p.at > DnsProxy.pendingMs { drop.append(k) }
            var keys = [String]()
            for k in drop {
                if let p = pending.removeValue(forKey: k), let qk = p.qk, p.ip != 0, !p.done.isDone { keys.append(qk) }
            }
            return keys
        }

        private func submit(_ p: Pending) {
            let t = nowMs()
            l.lock()
            let gone = prune(t)
            p.sentAt = t; p.tries += 1
            pending[DnsProxy.keyOf(p.q)] = p
            guard let tun = tunnel else {
                queued.append(p.q)
                let start = !opening
                if start { opening = true }
                l.unlock()
                o.forget(gone)
                if start { Task.detached { [self] in await openAndRead() } }
                return
            }
            lastTx = t
            l.unlock()
            o.forget(gone)
            Task.detached { [self] in
                do { try await tun.send(p.q) } catch { dropped(tun) }
            }
        }

        /// Pending queries older than hedgeMs that have a client waiting and were not asked elsewhere yet.
        fileprivate func collectHedge(_ t: Int64) -> [Pending] {
            l.lock(); defer { l.unlock() }
            return pending.values.filter { !$0.probe && $0.ip != 0 && !$0.hedged && !$0.done.isDone && t - $0.sentAt >= DnsProxy.hedgeMs }
        }

        private static func probeQuery() -> [UInt8] {
            var q: [UInt8] = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]      // ". IN NS"
            q[0] = UInt8.random(in: 0...255); q[1] = UInt8.random(in: 0...255)
            return q
        }

        func tick(_ t: Int64) {
            var resend = [Pending]()
            var needProbe = false
            var dead = false
            var reopen = false
            l.lock()
            let gone = prune(t)
            if tunnel == nil {
                if !opening && !pending.isEmpty {                 // opening failed earlier, queries still wanted
                    queued.removeAll()
                    for p in pending.values { queued.append(p.q); p.sentAt = t }
                    opening = true; reopen = true
                }
                l.unlock()
                o.forget(gone)
                if reopen { Task.detached { [self] in await openAndRead() } }
                return
            }
            var probe: Pending? = nil
            var suspect = false
            for p in pending.values {
                if p.probe { probe = p; continue }
                if lastRx < p.sentAt && t - p.sentAt >= DnsProxy.suspectMs { suspect = true }
                if !p.retried && !p.done.isDone && t - p.sentAt >= DnsProxy.retryMs { resend.append(p) }
            }
            if let pr = probe {
                if lastRx < pr.sentAt && t - pr.sentAt >= DnsProxy.probeFailMs { dead = true }
            } else if suspect || (pending.isEmpty && t - Swift.max(lastRx, lastTx) >= DnsProxy.keepaliveMs) {
                needProbe = true
            }
            l.unlock()
            o.forget(gone)
            if dead { rebuild(keepQueries: true); return }
            if needProbe {
                submit(Pending(ip: 0, port: 0, from: dIp, at: t, qk: nil, q: Chan.probeQuery(), probe: true, done: DoneFlag()))
            }
            for p in resend { p.retried = true; resubmit(p) }
        }

        private func resubmit(_ p: Pending) {
            let t = nowMs()
            l.lock()
            guard let tun = tunnel else { l.unlock(); return }
            p.sentAt = t; p.tries += 1; lastTx = t
            l.unlock()
            Task.detached { [self] in
                do { try await tun.send(p.q) } catch { dropped(tun) }
            }
        }

        /// Throws the current tunnel away and opens a new one; queries that are still wanted are sent again on it.
        func rebuild(keepQueries: Bool) {
            if o.isStopped { return }
            let t = nowMs()
            var start = false
            var forgetKeys = [String]()
            l.lock()
            let old = tunnel
            tunnel = nil
            queued.removeAll()
            var drop = [String]()
            for (k, p) in pending {
                if !keepQueries || p.probe || p.tries >= DnsProxy.maxTries || t - p.at > DnsProxy.pendingMs {
                    drop.append(k)
                    if let qk = p.qk, p.ip != 0 { forgetKeys.append(qk) }
                    continue
                }
                p.sentAt = t; p.retried = false
                queued.append(p.q)
            }
            for k in drop { pending.removeValue(forKey: k) }
            lastRx = t; lastTx = t
            if !opening && (!queued.isEmpty || !keepQueries) { opening = true; start = true }
            l.unlock()
            o.forget(forgetKeys)
            old?.close()
            if start { Task.detached { [self] in await openAndRead() } }
        }

        /// Writing to / reading from the current tunnel failed.
        private func dropped(_ t: UdpTunnel) {
            l.lock(); let cur = tunnel === t; l.unlock()
            if cur { rebuild(keepQueries: true) } else { t.close() }
        }

        private func openAndRead() async {
            let t: UdpTunnel
            do { t = try await o.st.upstream.openUdp(host: ipString(dIp), port: 53) }
            catch {
                l.lock(); opening = false; queued.removeAll(); l.unlock()
                return                                            // tick() tries again while queries are still wanted
            }
            if o.isStopped {
                l.lock(); opening = false; l.unlock()
                t.close()
                return
            }
            l.lock()
            tunnel = t; opening = false
            let n = nowMs(); lastRx = n; lastTx = n
            let q = queued; queued.removeAll()
            l.unlock()
            do {
                for d in q { try await t.send(d) }
                while let d = try await t.recv() { deliver(d) }
            } catch {}
            l.lock(); let cur = tunnel === t; l.unlock()
            if cur && !o.isStopped { rebuild(keepQueries: true) } else { t.close() }
        }

        private func deliver(_ dd: [UInt8]) {
            var d = dd
            if d.count < 12 { return }
            l.lock(); lastRx = nowMs(); let p = pending.removeValue(forKey: DnsProxy.keyOf(d)); l.unlock()
            guard let p = p else { return }
            if !p.done.claim() { return }                         // the other resolver answered first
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
            if p.ip == 0 { return }                             // background refresh / probe: nobody is waiting
            o.st.addDown(d.count)
            o.st.sendUdp(from: p.from, 53, to: p.ip, p.port, d)
        }

        func closeNow() {
            l.lock(); let t = tunnel; tunnel = nil; l.unlock()
            t?.close()
        }
    }
}
