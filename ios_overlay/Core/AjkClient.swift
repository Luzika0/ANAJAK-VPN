import Foundation

/// Opens tunnels to a server described by a Profile. Thread-safe; holds no connection itself except the warm pool.
final class AjkClient: Upstream {
    let profile: Profile
    private var wsRefused = false
    private var cc = 0                                   // 0 = server default, 1 = BBR, 2 = CUBIC
    // pre-warmed WebSocket pool: TCP (+TLS) + HTTP upgrade done before the first byte is needed
    private static let poolTtl = 6.0                     // the server drops an idle un-authenticated socket after 15 s
    private static let poolTarget = 2
    private struct Warm { let s: AjkStream; let at: Double }
    private var pool = [Warm]()
    private var filling = 0
    private var noFillUntil = 0.0
    private var poolOn = false
    private let l = NSLock()

    init(_ p: Profile) { profile = p }

    func setCongestion(_ id: Int) { cc = (id == 1 || id == 2) ? id : 0 }

    func enablePool(_ on: Bool) {
        l.lock(); poolOn = on; l.unlock()
        if on { refill() } else { closePool() }
    }

    /// Network changed (Wi-Fi <-> mobile data): warm sockets belong to the old path, drop and rebuild them.
    func resetPool() {
        closePool()
        l.lock(); noFillUntil = 0; l.unlock()
        refill()
    }

    func shutdown() {
        l.lock(); poolOn = false; l.unlock()
        closePool()
    }

    private func closePool() {
        l.lock(); let all = pool; pool.removeAll(); l.unlock()
        for w in all { w.s.close() }
    }

    private func takeWarm() -> AjkStream? {
        let t = now()
        var got: AjkStream? = nil
        l.lock()
        while !pool.isEmpty {
            let w = pool.removeFirst()
            if t - w.at <= AjkClient.poolTtl { got = w.s; break }
            w.s.close()
        }
        l.unlock()
        refill()
        return got
    }

    private func refill() {
        l.lock()
        if !poolOn || wsRefused || profile.type != Profile.ws { l.unlock(); return }
        if now() < noFillUntil { l.unlock(); return }
        let n = AjkClient.poolTarget - pool.count - filling
        if n <= 0 { l.unlock(); return }
        filling += n
        l.unlock()
        for _ in 0..<n {
            Task.detached { [self] in
                var s: AjkStream? = nil
                do { s = try await WsStream.open(profile) }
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

    func openTcp(host: String, port: Int) async throws -> Tunnel {
        if profile.isSocks5 { return try await Socks5.openTcp(profile, host: host, port: port) }
        return Tunnel(chan: try await begin(cmd: AjkChannel.cmdTcp, host: host, port: port))
    }

    func openUdp(host: String, port: Int) async throws -> UdpTunnel {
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

    /// "ws", "dns", "dns2", or "xhttp" when this profile is xhttp or WebSocket was refused and we fell back.
    func transportInUse() -> String {
        if profile.isDnsLike || profile.isSocks5 { return profile.type }
        return (profile.type == Profile.ws && !wsRefused) ? Profile.ws : Profile.xhttp
    }

    private func openStream() async throws -> AjkStream {
        if profile.isSocks5 { throw AjkError("SOCKS5 has no AJK stream") }
        if profile.isDnsLike { return try DnsStream(profile) }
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
