import Foundation
import Network

/// AJKDNS / AJKDNS2 client stream: the AJK handshake / framing are unchanged, only the byte stream is DNS.
/// Wire compatible with ajk/dns.py + ajk/dns2.py (port of DnsStream.java, same constants and loss recovery):
///   AJKDNS  (type=dns)   query <base32(sid|seq|ack|flags|data) in labels>.t.<zone>             TXT or DNSKEY
///   AJKDNS2 (type=dns2)  query <base32(sid|seq|ack|flags|data) in labels>.<tag>.<decoy domain> TXT or DNSKEY
/// Reliable engine: cumulative ACK + SACK ranges, RACK loss detection, tail-loss probes, RTO as last resort,
/// per chunk RTT samples, loss-rate based window, poll pipe sized from measured rate x RTT.
final class DnsStream: AjkStream {
    private static let WINDOW = 512
    private static let CWND0 = 24.0
    private static let CWND_MIN = 16.0
    private static let BURST = 32
    private static let PIPE = 1024.0
    private static let PIPE0 = 16.0
    private static let EDNS_SIZE = 1232
    private static let MAX_RETRIES = 40
    private static let LATE_MAX = 4096
    private static let SACK_BLOCKS = 40
    private static let RTO0 = 0.50, RTO_MIN = 0.20, RTO_MAX = 2.0     // recursive-resolver paths jitter: tight timers caused spurious resends
    private static let POLL = 0.05, HOLD = 0.25, STALE = 300.0
    private static let LOSS_CUT = 0.03, CA_GAIN = 0.25
    private static let MASK = 0xffffffff

    private static let FLAG_DATA = 0x01, FLAG_ACK = 0x02, FLAG_FIN = 0x04, FLAG_SACK = 0x08
    private static let S_INFL = 0, S_SACK = 1, S_LOST = 2
    private static let QTYPE_TXT = 16, QTYPE_DNSKEY = 48
    private static let DNSKEY_PROTOCOL = 3, DNSKEY_ALGORITHM = 253

    private static let B32 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
    private static let FAKE_HOSTS = ["googleapis.com", "gstatic.com", "cloudflare.com", "akamaiedge.net",
                                     "fastly.net", "msedge.net", "amazonaws.com", "office.net", "apple.com", "icloud.com"]

    private final class Rec {
        let data: [UInt8]
        var sent = 0.0
        var tries = 0
        var state = DnsStream.S_INFL
        init(_ d: [UInt8]) { data = d }
    }
    private struct Out { let pkt: [UInt8]; let txid: Int }
    private struct Packet { var sid: [UInt8]; var seq: Int; var ack: Int; var flags: Int; var data: [UInt8] }

    private let sid: [UInt8]
    private let dns2: Bool
    private let zone: String
    private let tag: String
    private let qtype: Int
    private let chunk: Int
    private let udp: NWConnection
    private let q = DispatchQueue(label: "ajk.dns", qos: .userInitiated)
    private let mon = Monitor()
    private let wake = WakeFlag()

    // ---- guarded by mon.lock
    private var rx = [UInt8](); private var rxHead = 0
    private var rxNext = 0
    private var late = [Int: [UInt8]]()
    private var pending = [Int: Rec]()
    private var una = 0, sndNew = 0, txNext = 0
    private var inflight = 0, nsack = 0
    private var rtq = IntDeque()
    private var hiSack = -1
    private var cwnd = DnsStream.CWND0, ssthresh = Double(DnsStream.WINDOW)
    private var srtt = -1.0, rttvar = 0.0, minRtt = -1.0, minRttAt = 0.0, rttFast = -1.0
    private var rackSent = 0.0
    private var reoN = 0
    private var lastSpur = 0.0
    private var sackPeer = false
    private var lastAck = 0.0
    private var backoff = 0
    private var lastScan = 0.0, lastProbe = 0.0
    private var epStart = 0.0
    private var epAcked = 0, epLost = 0
    private var rates = [Double]()
    private var dupAck = -1, dups = 0
    private var pollTimes = [Int: Double](), pollOrder = [Int]()
    private var txidNext = Int.random(in: 0...0xffff)
    private var pollRtt = -1.0, pollMin = -1.0, pollMinAt = 0.0
    private var pipe = DnsStream.PIPE0, pipePeak = 0.0, peakT = 0.0, winT0 = 0.0, ratePrev = 0.0
    private var winCnt = 0
    private var lastDataRx = 0.0, lastPoll = 0.0, lastAct = 0.0      // lastAct: last real data either way (idle poll back-off)
    private var outbox = [Out]()
    private var eof = false, dead = false, closed = false, finSent = false
    private var err: Error?
    private var lastRx = 0.0
    private var rxLen: Int { rx.count - rxHead }

    init(_ p: Profile) throws {
        dns2 = p.isDns2
        if dns2 {
            zone = ""
            tag = try DnsStream.normTag(p.host)
            chunk = DnsStream.maxChunkDns2(tag)
        } else {
            zone = try DnsStream.normZone(p.host)
            tag = ""
            chunk = DnsStream.maxChunk(zone)
        }
        qtype = p.dnsType.lowercased() == "dnskey" ? DnsStream.QTYPE_DNSKEY : DnsStream.QTYPE_TXT
        var addr = p.dnsHost.trimmingCharacters(in: .whitespaces)
        if addr.hasPrefix("[") && addr.hasSuffix("]") { addr = String(addr.dropFirst().dropLast()) }
        guard !addr.isEmpty, let port = NWEndpoint.Port(rawValue: UInt16(truncatingIfNeeded: p.dnsPort)) else {
            throw AjkError("bad DNS resolver address")
        }
        sid = (0..<4).map { _ in UInt8.random(in: 0...255) }
        udp = NWConnection(host: NWEndpoint.Host(addr), port: port, using: .udp)
        let t = now()
        lastRx = t; lastAck = t; epStart = t; lastAct = t
        udp.stateUpdateHandler = { [weak self] st in
            if case .failed(let e) = st { self?.fail(AjkError("DNS socket failed: \(e)")) }
        }
        udp.start(queue: q)
        armRecv()
        Task.detached { [weak self] in await self?.sendLoop() }
    }

    // ------------------------------------------------------------------ names
    private static func normZone(_ raw: String) throws -> String {
        var z = raw.trimmingCharacters(in: .whitespaces)
        while z.hasPrefix(".") { z.removeFirst() }
        while z.hasSuffix(".") { z.removeLast() }
        let bad = AjkError("DNS zone is invalid (set host to the delegated zone)")
        if z.isEmpty || z.count > 200 || z.contains("..") { throw bad }
        for c in z.unicodeScalars {
            let ok = (c.value >= 97 && c.value <= 122) || (c.value >= 65 && c.value <= 90) || (c.value >= 48 && c.value <= 57) || c == "-" || c == "_" || c == "."
            if !ok { throw bad }
        }
        return z.lowercased()
    }

    private static func normTag(_ raw: String) throws -> String {
        let t = raw.trimmingCharacters(in: .whitespaces).lowercased()
        let ok = t.count >= 3 && t.count <= 16 && t.unicodeScalars.allSatisfy { ($0.value >= 97 && $0.value <= 122) || ($0.value >= 48 && $0.value <= 57) }
        if !ok { throw AjkError("AJKDNS2 tag is invalid (set Host to the tag from your link: 3-16 lowercase letters/digits)") }
        return t
    }

    private static func ceilDiv(_ a: Int, _ b: Int) -> Int { (a + b - 1) / b }

    private static func maxChunk(_ zone: String) -> Int {
        let budget = 250 - zone.count - 3
        var d = 120
        while d > 0 {
            let b = ((13 + d) * 8 + 4) / 5
            let labels = (b + 59) / 60
            if b + labels - 1 <= budget { return d }
            d -= 1
        }
        return 16
    }

    private static func maxChunkDns2(_ tag: String) -> Int {
        let maxHost = FAKE_HOSTS.map { $0.count }.max() ?? 0
        let budget = 250 - tag.count - (maxHost + 2) - 2
        var d = 120
        while d > 0 {
            let b = ceilDiv((13 + d) * 8, 5)
            let labels = ceilDiv(b, 60)
            if b + labels - 1 <= budget { return d }
            d -= 1
        }
        return 16
    }

    private static func b32(_ d: [UInt8]) -> [UInt8] {
        var sb = [UInt8](); sb.reserveCapacity((d.count * 8 + 4) / 5)
        var bits = 0, nbits = 0
        for b in d {
            bits = ((bits << 8) | Int(b)) & 0xffffff
            nbits += 8
            while nbits >= 5 { nbits -= 5; sb.append(B32[(bits >> nbits) & 31]) }
        }
        if nbits > 0 { sb.append(B32[(bits << (5 - nbits)) & 31]) }
        return sb
    }

    private func qname(_ raw: [UInt8]) -> [UInt8] {
        var b = DnsStream.b32(raw)
        if dns2 { b = b.map { ($0 >= 65 && $0 <= 90) ? $0 + 32 : $0 } }
        var sb = [UInt8](); sb.reserveCapacity(b.count + 40)
        var i = 0
        while i < b.count {
            if i > 0 { sb.append(46) }
            sb.append(contentsOf: b[i..<Swift.min(i + 60, b.count)])
            i += 60
        }
        if dns2 {
            sb.append(46); sb.append(contentsOf: Array(tag.utf8)); sb.append(46)
            sb.append(contentsOf: Array(DnsStream.FAKE_HOSTS.randomElement()!.utf8))
        } else {
            sb.append(contentsOf: Array(".t.".utf8)); sb.append(contentsOf: Array(zone.utf8))
        }
        return sb
    }

    private static func encName(_ name: [UInt8]) throws -> [UInt8] {
        var out = [UInt8]()
        for label in name.split(separator: 46, omittingEmptySubsequences: true) {
            if label.count > 63 { throw AjkError("DNS label too long") }
            out.append(UInt8(label.count)); out.append(contentsOf: label)
        }
        out.append(0)
        return out
    }

    private static func skipName(_ d: [UInt8], _ start: Int) throws -> Int {
        var off = start
        if off + 1 < d.count && (d[off] & 0xc0) == 0xc0 { return off + 2 }
        var jumps = 0
        while true {
            if off >= d.count { throw AjkError("bad DNS name") }
            let n = Int(d[off])
            if (n & 0xc0) == 0xc0 {
                if off + 1 >= d.count { throw AjkError("bad DNS pointer") }
                off = ((n & 0x3f) << 8) | Int(d[off + 1])
                jumps += 1
                if jumps > 16 || off >= d.count { throw AjkError("bad DNS pointer") }
                continue
            }
            off += 1
            if n == 0 { return off }
            if (n & 0xc0) != 0 || off + n > d.count { throw AjkError("bad DNS name") }
            off += n
        }
    }

    private func query(txid: Int, qname: [UInt8]) throws -> [UInt8] {
        let name = try DnsStream.encName(qname)
        var out = [UInt8](repeating: 0, count: 12 + name.count + 4 + 11)
        out.put16(0, txid & 0xffff)
        out.put16(2, 0x0100)                       // RD
        out.put16(4, 1)                            // QD
        out.put16(10, 1)                           // AR: EDNS0 OPT
        for (i, b) in name.enumerated() { out[12 + i] = b }
        out.put16(12 + name.count, qtype)
        out.put16(14 + name.count, 1)              // IN
        let o = 16 + name.count                    // OPT: root, type 41, class = UDP size, ttl 0, rdlen 0
        out[o] = 0
        out.put16(o + 1, 41)
        out.put16(o + 3, DnsStream.EDNS_SIZE)
        return out
    }

    /// Base64 AJK packet from the first AJKDNS answer, or nil when the DNS answer is not ours.
    private func parseAnswer(_ d: [UInt8]) -> [UInt8]? {
        if d.count < 12 { return nil }
        do {
            let flags = d.u16(2), qd = d.u16(4), an = d.u16(6)
            if (flags & 0x8000) == 0 || an < 1 { return nil }
            var off = 12
            for _ in 0..<qd { off = try DnsStream.skipName(d, off) + 4 }
            for _ in 0..<an {
                off = try DnsStream.skipName(d, off)
                if off + 10 > d.count { return nil }
                let typ = d.u16(off), rdlen = d.u16(off + 8)
                off += 10
                let end = Swift.min(off + rdlen, d.count)
                if typ == DnsStream.QTYPE_TXT && qtype == DnsStream.QTYPE_TXT && off < end {
                    var txt = [UInt8](); var o = off
                    while o < end {
                        let n = Int(d[o])
                        if o + 1 + n > end { break }
                        txt.append(contentsOf: d[(o + 1)..<(o + 1 + n)]); o += 1 + n
                    }
                    if !txt.isEmpty { return txt }
                }
                if typ == DnsStream.QTYPE_DNSKEY && qtype == DnsStream.QTYPE_DNSKEY && off + 4 < end
                    && Int(d[off + 2]) == DnsStream.DNSKEY_PROTOCOL && Int(d[off + 3]) == DnsStream.DNSKEY_ALGORITHM {
                    return Array(d[(off + 4)..<end])
                }
                off = end
            }
        } catch {}
        return nil
    }

    // ------------------------------------------------------------------ packets
    private func mkpkt(_ seq: Int, _ ack: Int, _ flags: Int, _ data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 13 + data.count)
        for i in 0..<4 { out[i] = sid[i] }
        out.put32(4, UInt32(truncatingIfNeeded: seq & DnsStream.MASK))
        out.put32(8, UInt32(truncatingIfNeeded: ack & DnsStream.MASK))
        out[12] = UInt8(flags & 0xff)
        for (i, b) in data.enumerated() { out[13 + i] = b }
        return out
    }

    private func parsepkt(_ raw: [UInt8]) throws -> Packet {
        if raw.count < 13 { throw AjkError("short AJKDNS packet") }
        return Packet(sid: Array(raw[0..<4]), seq: Int(raw.u32(4)), ack: Int(raw.u32(8)), flags: Int(raw[12]), data: Array(raw[13...]))
    }

    private func appendRx(_ d: [UInt8]) { rx.append(contentsOf: d) }

    private func drainRx(_ n: Int) -> [UInt8] {
        let out = Array(rx[rxHead..<rxHead + n])
        rxHead += n
        if rxHead >= rx.count { rx.removeAll(keepingCapacity: rx.capacity <= 65536); rxHead = 0 }
        else if rxHead > 65536 && rxHead * 2 > rx.count { rx.removeFirst(rxHead); rxHead = 0 }
        return out
    }

    // ------------------------------------------------------------------ reliable engine (call with mon.lock held)
    private func onPacket(_ p: Packet, txid: Int) {
        mon.lock.lock()
        defer { mon.lock.unlock() }
        if closed || dead || p.sid != sid { return }
        let t = now()
        let sack: [UInt8] = ((p.flags & DnsStream.FLAG_SACK) != 0 && (p.flags & DnsStream.FLAG_DATA) == 0) ? p.data : []
        if !sack.isEmpty { sackPeer = true }
        if p.ack != 0 || !sack.isEmpty { _ = onAck(p.ack, sack, t) }
        if (p.flags & DnsStream.FLAG_DATA) != 0 {
            lastDataRx = t; lastAct = t
            if p.seq == rxNext {
                appendRx(p.data)
                rxNext = (rxNext + 1) & DnsStream.MASK
                while let nx = late.removeValue(forKey: rxNext) {
                    appendRx(nx)
                    rxNext = (rxNext + 1) & DnsStream.MASK
                }
            } else if p.seq > rxNext && late.count < DnsStream.LATE_MAX {
                late[p.seq] = p.data
            }
        }
        if (p.flags & DnsStream.FLAG_FIN) != 0 { eof = true }
        lastRx = t
        afterAnswer(flags: p.flags, txid: txid, t: t)
        DispatchQueue.global().async { [mon] in mon.notifyAll() }
    }

    private func got(_ r: Rec, _ t: Double, _ samples: inout [Double]) {
        if r.tries == 1 {
            samples.append(r.sent)
            if r.sent > rackSent { rackSent = r.sent }
        } else if t - r.sent < 0.5 * Swift.max(minRtt, 0.0) {
            spurious(t)
        }
    }

    private func spurious(_ t: Double) { reoN = Swift.min(6, reoN + 1); lastSpur = t }

    private func onAck(_ ack: Int, _ sack: [UInt8], _ t: Double) -> Bool {
        var newly = 0
        var samples = [Double]()
        let top = Swift.min(ack, sndNew)
        if top > una {
            for s in una..<top {
                guard let r = pending.removeValue(forKey: s) else { continue }
                if r.state == DnsStream.S_INFL { inflight -= 1; newly += 1; got(r, t, &samples) }
                else if r.state == DnsStream.S_LOST { newly += 1; spurious(t) }
                else { nsack -= 1 }
            }
            una = top
        }
        if !sack.isEmpty {
            var pos = ack
            var i = 0
            while i + 1 < sack.count {
                let start = pos + Int(sack[i]); let end = start + Int(sack[i + 1])
                pos = end
                let lo = Swift.max(start, una), hi = Swift.min(end, sndNew)
                if lo < hi {
                    for s in lo..<hi {
                        guard let r = pending[s], r.state != DnsStream.S_SACK else { continue }
                        if r.state == DnsStream.S_INFL { inflight -= 1; got(r, t, &samples) } else { spurious(t) }
                        r.state = DnsStream.S_SACK
                        nsack += 1; newly += 1
                        if s > hiSack { hiSack = s }
                    }
                }
                i += 2
            }
        }
        if !samples.isEmpty {
            if sackPeer { for s in samples { rttSample(t - s) } }
            else { rttSample(t - (samples.max() ?? t)) }
        }
        if newly > 0 {
            lastAck = t; backoff = 0; epAcked += newly; dups = 0
            if Double(inflight + newly) >= 0.5 * cwnd {
                let qd = qdelay()
                let base = Swift.max(minRtt, 0.0)
                if cwnd < ssthresh {
                    if qd > Swift.max(0.008, base * 0.25) { ssthresh = cwnd }
                    else { cwnd = Swift.min(Double(DnsStream.WINDOW), cwnd + Double(newly)) }
                } else if qd <= Swift.max(0.02, base * 0.5) {
                    cwnd = Swift.min(Double(DnsStream.WINDOW), cwnd + Double(newly) * DnsStream.CA_GAIN)
                }
            }
        } else if sack.isEmpty && inflight > 0 {
            dupAckCheck(ack, t)
        }
        if !sack.isEmpty { detectLoss(t) }
        epoch(t)
        return newly > 0
    }

    private func dupAckCheck(_ ack: Int, _ t: Double) {
        guard let hole = pending[una], hole.state == DnsStream.S_INFL, ack == una else { return }
        if ack == dupAck {
            dups += 1
            if dups >= 3 && t - hole.sent >= Swift.max(0.04, 1.1 * (srtt < 0 ? DnsStream.RTO0 : srtt) + 0.02) {
                hole.state = DnsStream.S_LOST; inflight -= 1
                rtq.addLast(una); epLost += 1; dups = 0
            }
        } else { dupAck = ack; dups = 1 }
    }

    private func reo() -> Double {
        let base = (minRtt < 0 ? 0.02 : minRtt) / 4.0
        return Swift.min(Swift.max(0.004, base * Double(1 + reoN)), Swift.max(0.02, srtt < 0 ? 0.02 : srtt))
    }

    private func detectLoss(_ t: Double) {
        if hiSack <= una || rackSent <= 0.0 || t - lastScan < 0.002 { return }
        lastScan = t
        let lim = rackSent - reo()
        var lost = 0
        for s in una..<hiSack {
            guard let r = pending[s], r.state == DnsStream.S_INFL else { continue }
            if r.sent > lim { if r.tries == 1 { break }; continue }
            r.state = DnsStream.S_LOST; inflight -= 1
            rtq.addLast(s); lost += 1
        }
        epLost += lost
    }

    private func epoch(_ t: Double) {
        let dt = t - epStart
        if dt < Swift.max(0.03, srtt < 0 ? DnsStream.RTO0 : srtt) { return }
        if reoN > 0 && t - lastSpur > 20 * (srtt < 0 ? DnsStream.RTO0 : srtt) + 1.0 { reoN -= 1; lastSpur = t }
        let tot = epAcked + epLost
        if epAcked >= 8 {
            rates.append(Double(epAcked) / dt)
            while rates.count > 6 { rates.removeFirst() }
        }
        let base = Swift.max(minRtt, 0.0)
        if tot >= 12 && Double(epLost) / Double(tot) > DnsStream.LOSS_CUT {
            let rate = Double(epLost) / Double(tot)
            cwnd = Swift.max(DnsStream.CWND_MIN, cwnd * (1.0 - Swift.min(0.5, rate)))
            ssthresh = cwnd
        } else if !rates.isEmpty && qdelay() > Swift.max(0.012, base * 0.3) {
            let mx = rates.max() ?? 0
            let target = Swift.max(DnsStream.CWND_MIN, mx * base * 1.3 + 4)
            if cwnd > target { cwnd = Swift.max(target, cwnd * 0.7) }
            ssthresh = Swift.min(ssthresh, cwnd)
        }
        epStart = t; epAcked = 0; epLost = 0
    }

    private func pto() -> Double { srtt < 0 ? 0.35 : Swift.max(0.06, 2 * srtt + 4 * rttvar + 0.03) }

    private func probe(_ t: Double) {
        var inf = [(Int, Rec)]()
        if una < sndNew { for s in una..<sndNew { if let r = pending[s], r.state == DnsStream.S_INFL { inf.append((s, r)) } } }
        for _ in 0..<Swift.min(4, inf.count) {
            var best = -1
            for j in 0..<inf.count where inf[j].1.state == DnsStream.S_INFL {
                if best < 0 || inf[j].1.sent < inf[best].1.sent { best = j }
            }
            if best < 0 { break }
            inf[best].1.state = DnsStream.S_LOST; inflight -= 1
            rtq.addFirst(inf[best].0)
        }
        lastProbe = t
    }

    private func onRto(_ t: Double) {
        if una < sndNew {
            for s in una..<sndNew {
                if let r = pending[s], r.state == DnsStream.S_INFL { r.state = DnsStream.S_LOST; inflight -= 1; rtq.addLast(s) }
            }
        }
        backoff = Swift.min(backoff + 1, 4)
        lastAck = t
        ssthresh = Swift.max(DnsStream.CWND_MIN, cwnd * 0.8)
        cwnd = Swift.max(DnsStream.CWND_MIN, cwnd * 0.4)
    }

    private func rttSample(_ r: Double) {
        if r < 0 { return }
        if srtt < 0 { srtt = r; rttvar = r / 2 }
        else { rttvar = 0.75 * rttvar + 0.25 * abs(srtt - r); srtt = 0.875 * srtt + 0.125 * r }
        rttFast = rttFast < 0 ? r : 0.7 * rttFast + 0.3 * r
        let t = now()
        if minRtt < 0 || r < minRtt || t - minRttAt > 10.0 { minRtt = r; minRttAt = t }
    }

    private func qdelay() -> Double { (rttFast < 0 || minRtt < 0) ? 0.0 : Swift.max(0.0, rttFast - minRtt) }

    private func rto() -> Double {
        let base = srtt < 0 ? DnsStream.RTO0 : Swift.max(DnsStream.RTO_MIN, Swift.min(DnsStream.RTO_MAX, srtt + Swift.max(4 * rttvar, 0.02) + 0.03))
        return Swift.min(DnsStream.RTO_MAX * 2, base * Double(1 << backoff))
    }

    private func due(_ limit: Int, _ t: Double) -> [[UInt8]] {
        var out = [[UInt8]]()
        if dead { return out }
        if inflight > 0 {
            let idle = t - lastAck
            if idle >= rto() { onRto(t) }
            else if idle >= pto() && t - lastProbe >= pto() && rtq.isEmpty { probe(t) }
        }
        if hiSack > una { detectLoss(t) }
        while let s = rtq.peekFirst(), out.count < limit {
            guard let r = pending[s], r.state == DnsStream.S_LOST else { rtq.pollFirst(); continue }
            if Double(inflight) >= cwnd && inflight > 0 { break }
            rtq.pollFirst()
            if r.tries >= DnsStream.MAX_RETRIES {
                // only fatal when the peer has really gone quiet; while it still answers (rate-limited resolver, weak signal) keep repairing
                if t - lastRx > 20.0 { failLocked("AJKDNS retransmit limit reached"); return out }
                r.tries = DnsStream.MAX_RETRIES - 10
            }
            if inflight == 0 { lastAck = t }
            r.state = DnsStream.S_INFL; r.sent = t; r.tries += 1; inflight += 1
            out.append(mkpkt(s, rxNext, DnsStream.FLAG_DATA | DnsStream.FLAG_ACK, r.data))
        }
        while sndNew < txNext && Double(inflight) < cwnd && out.count < limit {
            let s = sndNew
            guard let r = pending[s] else { break }
            if inflight == 0 { lastAck = t }
            r.state = DnsStream.S_INFL; r.sent = t; r.tries = 1; inflight += 1; sndNew += 1
            out.append(mkpkt(s, rxNext, DnsStream.FLAG_DATA | DnsStream.FLAG_ACK, r.data))
        }
        return out
    }

    private func sackPayload() -> [UInt8] {
        if late.isEmpty { return [] }
        var out = [UInt8]()
        var pos = rxNext, start = -1, prev = -1
        var blocks = 0
        for s in late.keys.sorted() {
            if start >= 0 && s == prev + 1 && prev - start < 254 { prev = s; continue }
            if start >= 0 {
                out.append(UInt8(start - pos)); out.append(UInt8(prev - start + 1))
                pos = prev + 1
                blocks += 1
                if blocks >= DnsStream.SACK_BLOCKS { return out }
            }
            if s - pos > 255 { return out }
            start = s; prev = s
        }
        if start >= 0 { out.append(UInt8(start - pos)); out.append(UInt8(prev - start + 1)) }
        return out
    }

    private func ackOnly() -> [UInt8] {
        let sk = sackPayload()
        if !sk.isEmpty { return mkpkt(txNext, rxNext, DnsStream.FLAG_ACK | DnsStream.FLAG_SACK, sk) }
        return mkpkt(txNext, rxNext, DnsStream.FLAG_ACK, [])
    }

    private func pollsOut(_ t: Double) -> Int {
        let rtt = pollRtt < 0 ? 0.15 : pollRtt
        let busy = t - lastDataRx < 0.5
        let lim = t - (busy ? (2 * rtt + 0.06) : (DnsStream.HOLD + 2 * rtt + 0.1))
        while let first = pollOrder.first {
            guard let tm = pollTimes[first] else { pollOrder.removeFirst(); continue }
            if tm >= lim { break }
            pollTimes.removeValue(forKey: first); pollOrder.removeFirst()
        }
        return pollTimes.count
    }

    private func newPoll(_ t: Double) -> Out {
        txidNext = (txidNext + 1) & 0xffff
        pollTimes[txidNext] = t; pollOrder.append(txidNext)
        return Out(pkt: ackOnly(), txid: txidNext)
    }

    private func afterAnswer(flags: Int, txid: Int, t: Double) {
        let t0 = pollTimes.removeValue(forKey: txid)
        if let t0 = t0, (flags & DnsStream.FLAG_DATA) != 0 {
            let r = t - t0
            pollRtt = pollRtt < 0 ? r : 0.9 * pollRtt + 0.1 * Swift.min(r, 2 * pollRtt + 0.05)
            if pollMin < 0 || r < pollMin || t - pollMinAt > 10.0 { pollMin = r; pollMinAt = t }
        }
        if (flags & DnsStream.FLAG_DATA) != 0 {
            lastPoll = t
            winCnt += 1
            let span = t - winT0
            if span >= Swift.max(0.02, pollMin < 0 ? 0.05 : pollMin) {
                let rate = Double(winCnt) / span
                let best = Swift.max(rate, 0.8 * ratePrev)
                ratePrev = rate; winT0 = t; winCnt = 0
                let pm = pollMin < 0 ? 0.05 : pollMin
                let tgt = 1.6 * best * pm + 16.0
                pipePeak = Swift.max(tgt, pipePeak * pow(0.5, (t - peakT) / 4.0))
                peakT = t
                pipe = Swift.min(DnsStream.PIPE, Swift.max(DnsStream.PIPE0, Swift.max(tgt, 0.6 * pipePeak)))
            }
            let room = Int(pipe) - pollsOut(t)
            if room > 0 { for _ in 0..<room { outbox.append(newPoll(t)) } }
        }
        if !late.isEmpty && pollsOut(t) < 1 { outbox.append(newPoll(t)) }
    }

    private func fail(_ e: Error) {
        mon.lock.lock(); if err == nil { err = e }; dead = true; eof = true; mon.lock.unlock()
        mon.notifyAll()
    }

    private func failLocked(_ m: String) { if err == nil { err = AjkError(m) }; dead = true; eof = true }

    /// Idle poll interval: a stream that carries no data does not need 20 polls a second. With many idle app connections that
    /// flooded the resolver, which then rate-limited / dropped answers. Any data (either way) snaps it back to the fast interval.
    private func pollGap(_ t: Double) -> Double {
        let idle = t - lastAct
        if idle < 5.0 { return DnsStream.POLL }
        if idle < 30.0 { return 0.10 }
        return 0.20                                  // below HOLD: the server never waits long for a poll to answer
    }

    private func dueLocked() -> [Out] {
        var out = [Out]()
        if dead { return out }
        let t = now()
        for d in due(DnsStream.BURST, t) { out.append(Out(pkt: d, txid: -1)) }
        out.append(contentsOf: outbox); outbox.removeAll(keepingCapacity: true)
        if t - lastDataRx > 2.0 { pipe = DnsStream.PIPE0 }
        if t - lastPoll >= pollGap(t) && pollsOut(t) < 2 { lastPoll = t; out.append(newPoll(t)) }
        else if !late.isEmpty && t - lastPoll >= 0.02 && pollsOut(t) < 2 { lastPoll = t; out.append(newPoll(t)) }
        if !finSent && closed { finSent = true; out.append(Out(pkt: mkpkt(txNext, rxNext, DnsStream.FLAG_ACK | DnsStream.FLAG_FIN, []), txid: -1)) }
        if t - lastRx > DnsStream.STALE { failLocked("AJKDNS peer is silent") }
        return out
    }

    // ------------------------------------------------------------------ io loops
    private func sendOut(_ o: Out) {
        let txid = o.txid >= 0 ? o.txid : Int.random(in: 0...0xffff)
        do {
            let wire = try query(txid: txid, qname: qname(o.pkt))
            udp.send(content: Data(wire), completion: .idempotent)
        } catch { fail(error) }
    }

    private func sendLoop() async {
        while true {
            mon.lock.lock()
            if closed || dead { mon.lock.unlock(); break }
            let out = dueLocked()
            mon.lock.unlock()
            mon.notifyAll()
            for o in out { sendOut(o) }
            await wake.wait(timeout: 0.015)
        }
    }

    private func armRecv() {
        udp.receiveMessage { [weak self] data, _, _, error in
            guard let s = self else { return }
            if let e = error { s.mon.lock.lock(); let c = s.closed; s.mon.lock.unlock(); if !c { s.fail(AjkError("DNS receive failed: \(e)")) }; return }
            if let d = data { s.handle([UInt8](d)) }
            s.mon.lock.lock(); let stop = s.closed || s.dead; s.mon.lock.unlock()
            if !stop { s.armRecv() }
        }
    }

    private func handle(_ d: [UInt8]) {
        guard d.count >= 2, let txt = parseAnswer(d), let raw = try? base64Decode(txt), let p = try? parsepkt(raw) else { return }
        onPacket(p, txid: (Int(d[0]) << 8) | Int(d[1]))
        wake.set()
    }

    // ------------------------------------------------------------------ AjkStream
    func readExactly(_ n: Int) async throws -> [UInt8] {
        await mon.wait { [unowned self] in self.rxLen >= n || self.eof || self.dead || self.closed }
        mon.lock.lock()
        if rxLen < n {
            let e = err; mon.lock.unlock()
            throw e ?? AjkError.eof
        }
        let out = drainRx(n)
        mon.lock.unlock()
        mon.notifyAll()
        return out
    }

    func write(_ b: [UInt8]) async throws {
        if b.isEmpty { return }
        var i = 0
        while i < b.count {
            let data = Array(b[i..<Swift.min(i + chunk, b.count)])
            await mon.wait { [unowned self] in
                self.pending.count - self.nsack < Int(self.cwnd) + 16 || self.dead || self.eof || self.closed
            }
            mon.lock.lock()
            if dead || eof || closed {
                let e = err; mon.lock.unlock()
                throw e ?? AjkError("AJKDNS stream closed")
            }
            pending[txNext] = Rec(data)
            txNext += 1
            lastAct = now()
            mon.lock.unlock()
            mon.notifyAll()
            wake.set()
            i += chunk
        }
    }

    func close() {
        mon.lock.lock()
        if closed { mon.lock.unlock(); return }
        closed = true
        var fin: [UInt8]? = nil
        if !finSent { finSent = true; fin = mkpkt(txNext, rxNext, DnsStream.FLAG_ACK | DnsStream.FLAG_FIN, []) }
        mon.lock.unlock()
        mon.notifyAll()
        if let f = fin { sendOut(Out(pkt: f, txid: -1)) }
        wake.set()
        q.asyncAfter(deadline: .now() + 0.05) { [udp] in udp.cancel() }
    }
}
