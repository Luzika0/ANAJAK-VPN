import Foundation

/// Opens tunnels to a server described by a Profile. Thread-safe; holds no connection itself except the warm pool.
final class AjkClient: Upstream {
    let profile: Profile
    private var wsRefused = false
    private var cc = 0                                   // 0 = server default, 1 = BBR, 2 = CUBIC
    // pre-warmed WebSocket pool: TCP (+TLS) + HTTP upgrade done before the first byte is needed
    private static let poolTtl = 9.0                     // the server drops an idle un-authenticated socket after 15 s
    private static let poolTarget = 3                    // WebSocket (XHTTP keeps 2: two sockets each, the extension has little memory)
    private static let poolActive = 120.0                // keep the pool topped up while a flow was opened in the last 2 minutes
    private struct Warm { let s: AjkStream; let at: Double }
    private var pool = [Warm]()
    private var filling = 0
    private var noFillUntil = 0.0
    private var poolOn = false
    private var lastUse = 0.0
    private var keeper: DispatchSourceTimer?
    private let l = NSLock()

    init(_ p: Profile) { profile = p }

    func setCongestion(_ id: Int) { cc = (id == 1 || id == 2) ? id : 0 }

    func enablePool(_ on: Bool) {
        l.lock(); poolOn = on; if on { lastUse = now() }; l.unlock()
        if on { startKeeper(); refill() } else { stopKeeper(); closePool() }
    }

    /// Network changed (Wi-Fi <-> mobile data): warm sockets and the cached server address belong to the old path, drop and rebuild them.
    func resetPool() {
        closePool()
        HostResolver.forgetAll()
        l.lock(); noFillUntil = 0; lastUse = now(); l.unlock()
        refill()
    }

    func shutdown() {
        l.lock(); poolOn = false; l.unlock()
        stopKeeper()
        closePool()
    }

    /// Replaces pooled connections before they expire, so a new flow always finds a fresh one (while the VPN is in use).
    private func startKeeper() {
        l.lock()
        if keeper != nil { l.unlock(); return }
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "ajk.pool.keeper", qos: .utility))
        t.schedule(deadline: .now() + 2, repeating: 2)
        t.setEventHandler { [weak self] in self?.maintain() }
        keeper = t
        l.unlock()
        t.resume()
    }

    private func stopKeeper() {
        l.lock(); let k = keeper; keeper = nil; l.unlock()
        k?.cancel()
    }

    private func maintain() {
        l.lock(); let on = poolOn; let used = lastUse; l.unlock()
        if !on { return }
        purgeExpired()
        if now() - used < AjkClient.poolActive { refill() }
    }

    private func purgeExpired() {
        let t = now()
        var dead = [AjkStream]()
        l.lock()
        var kept = [Warm]()
        for w in pool {
            if t - w.at > AjkClient.poolTtl || !AjkClient.alive(w.s) { dead.append(w.s) } else { kept.append(w) }
        }
        pool = kept
        l.unlock()
        for s in dead { s.close() }
    }

    private static func alive(_ s: AjkStream) -> Bool {
        if let x = s as? XhttpStream { return x.isAlive }
        return true
    }

    /// Caller holds `l`.
    private func poolableLocked() -> Bool {
        if profile.isDnsLike || profile.isSocks5 || profile.type == "v2ray" { return false }
        if profile.type == "grpc" || profile.type == "httpupgrade" { return false }     // no warm pool (same as Android)
        if profile.type == Profile.ws { return !wsRefused }
        return !profile.hasProxy                                  // XHTTP (or WebSocket that fell back to it)
    }

    private func openWarm() async throws -> AjkStream {
        l.lock(); let refused = wsRefused; l.unlock()
        if profile.type == Profile.ws && !refused { return try await WsStream.open(profile) }
        let x = XhttpStream(profile)
        if !(await x.awaitReady(8)) { x.close(); throw AjkError("xhttp warm-up timed out") }
        return x
    }

    private func closePool() {
        l.lock(); let all = pool; pool.removeAll(); l.unlock()
        for w in all { w.s.close() }
    }

    private func takeWarm() -> AjkStream? {
        let t = now()
        var got: AjkStream? = nil
        l.lock()
        lastUse = t
        while !pool.isEmpty {
            let w = pool.removeFirst()
            if t - w.at <= AjkClient.poolTtl && AjkClient.alive(w.s) { got = w.s; break }
            w.s.close()
        }
        l.unlock()
        refill()
        return got
    }

    private func refill() {
        l.lock()
        if !poolOn || !poolableLocked() { l.unlock(); return }
        if now() < noFillUntil { l.unlock(); return }
        let target = (profile.type == Profile.ws && !wsRefused) ? AjkClient.poolTarget : 2
        let n = target - pool.count - filling
        if n <= 0 { l.unlock(); return }
        filling += n
        l.unlock()
        for _ in 0..<n {
            Task.detached { [self] in
                var s: AjkStream? = nil
                do { s = try await openWarm() }
                catch is WsStream.UpgradeRefused {
                    l.lock(); if profile.hasProxy { noFillUntil = now() + 5 } else { wsRefused = true }; l.unlock()
                } catch { l.lock(); noFillUntil = now() + 5; l.unlock() }
                l.lock()
                filling -= 1
                let keep = s != nil && poolOn
                if keep { pool.append(Warm(s: s!, at: now())) }
                l.unlock()
                if let x = s, !keep { x.close() }
            }
        }
    }

    private func checkSupported() throws {
        if ["httpupgrade", "vaydns"].contains(profile.type) { throw AjkError("\(profile.type) is not supported on iOS yet") }
    }

    func openTcp(host: String, port: Int) async throws -> Tunnel {
        try checkSupported()
        if profile.type == "v2ray" { return Tunnel(v2: try await V2Conn.open(profile, udp: false, host: host, port: port)) }
        if profile.isSocks5 { return try await Socks5.openTcp(profile, host: host, port: port) }
        return Tunnel(chan: try await begin(cmd: AjkChannel.cmdTcp, host: host, port: port))
    }

    func openUdp(host: String, port: Int) async throws -> UdpTunnel {
        try checkSupported()
        if profile.type == "v2ray" { return UdpTunnel(v2: try await V2Conn.open(profile, udp: true, host: host, port: port)) }
        if profile.isSocks5 { return try await Socks5.openUdp(profile, host: host, port: port) }
        return UdpTunnel(chan: try await begin(cmd: AjkChannel.cmdUdp, host: host, port: port))
    }

    private func begin(cmd: UInt8, host: String, port: Int) async throws -> AjkChannel {
        let c = try AjkChannel.encodeCommand(cmd: cmd, host: host, port: port, cc: cc)
        l.lock(); let usePool = poolOn; l.unlock()
        if usePool, let w = takeWarm() {
            do {
                let ch = AjkChannel.client(w, secret: profile.secret)
                try await ch.send(c)
                return ch
            } catch { w.close() }                         // went stale while idle: fall through to a fresh one
        }
        let s = try await openStream()
        do {
            let ch = AjkChannel.client(s, secret: profile.secret)
            try await ch.send(c)
            return ch
        } catch { s.close(); throw error }
    }

    /// "ws", "grpc", "dns", "dns2", or "xhttp" when this profile is xhttp or WebSocket was refused and we fell back.
    func transportInUse() -> String {
        if profile.isDnsLike || profile.isSocks5 || profile.type == "v2ray" || profile.type == "grpc" { return profile.type }
        return (profile.type == Profile.ws && !wsRefused) ? Profile.ws : Profile.xhttp
    }

    private func openStream() async throws -> AjkStream {
        if profile.isSocks5 { throw AjkError("SOCKS5 has no AJK stream") }
        if profile.type == "v2ray" { throw AjkError("V2RAY has no AJK stream") }
        if profile.isDnsLike { return try DnsStream(profile) }
        if profile.type == "grpc" { return try await GrpcStream.open(profile) }
        l.lock(); let refused = wsRefused; l.unlock()
        if profile.type == Profile.ws && !refused {
            do { return try await WsStream.open(profile) }
            catch let e as WsStream.UpgradeRefused {
                if profile.hasProxy { throw e }          // proxy mode is WS only: no XHTTP fallback
                l.lock(); wsRefused = true; l.unlock()   // same server/path also speaks XHTTP
            }
        }
        return XhttpStream(profile)
    }

    /// End-to-end check: connects, authenticates and asks the server to reach host:port. Returns elapsed milliseconds.
    /// Returns when the answer arrives or after `timeoutMs`, whichever is first (a late connection is closed).
    func probe(host: String, port: Int, timeoutMs: Int) async throws -> Int {
        let t0 = now()
        let holder = Box<Tunnel?>(nil)
        let abandoned = Box(false)
        let lk = NSLock()
        let isSocks = profile.isSocks5
        return try await withCheckedThrowingContinuation { (k: CheckedContinuation<Int, Error>) in
            let done = Box(false)
            func finish(_ r: Result<Int, Error>) {
                lk.lock(); let first = !done.v; done.v = true
                if first { abandoned.v = true }
                let t = holder.v
                lk.unlock()
                guard first else { return }
                t?.close()
                k.resume(with: r)
            }
            Task.detached { [self] in
                do {
                    let t = try await openTcp(host: host, port: port)
                    lk.lock(); holder.v = t; let ab = abandoned.v; lk.unlock()
                    if ab { t.close(); return }
                    try await t.awaitConnected()
                    t.close()
                    finish(.success(Int((now() - t0) * 1000)))
                } catch let e as AjkError where e.message == AjkError.eof.message {
                    finish(.failure(AjkError(isSocks ? "SOCKS5 server closed the connection"
                                                      : "Server closed the connection (wrong secret, path, or device clock?)")))
                } catch {
                    finish(.failure(AjkError("Server did not answer in time (\(error.localizedDescription))")))
                }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + Double(timeoutMs) / 1000) {
                finish(.failure(AjkError("Server did not answer in time")))
            }
        }
    }
}
