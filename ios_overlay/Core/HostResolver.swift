import Foundation

/// Resolves the server name to an IPv4 address without depending on the carrier DNS.
/// Mobile data (5G / IPv6-only / NAT64 carriers) often answers "no data" (errno 96) for the system lookup while Wi-Fi works.
/// Order: cache -> system getaddrinfo (IPv4, 4 s) -> DNS-over-HTTPS to 1.1.1.1 / 8.8.8.8 (by IP, no DNS needed).
enum HostResolver {
    private static let l = NSLock()
    private static var cache = [String: (ip: String, at: Double)]()
    private static let ttl = 300.0

    private static var refreshing = Set<String>()

    /// The addresses of an old network mean nothing on a new one.
    static func forgetAll() { l.lock(); cache.removeAll(); l.unlock() }

    /// A cached name is answered at once; an expired one is refreshed in the background so a new connection never waits for a
    /// slow carrier lookup once the server has been resolved before.
    static func resolve(_ host: String) async -> String? {
        let key = host.lowercased()
        let t = Date().timeIntervalSince1970
        l.lock(); let hit = cache[key]; l.unlock()
        if let h = hit {
            if t - h.at < ttl { return h.ip }
            l.lock()
            let go = !refreshing.contains(key)
            if go { refreshing.insert(key) }
            l.unlock()
            if go {
                Task.detached {
                    _ = await HostResolver.fetch(host)
                    HostResolver.l.lock(); HostResolver.refreshing.remove(key); HostResolver.l.unlock()
                }
            }
            return h.ip                                                  // stale beats waiting
        }
        return await fetch(host)
    }

    private static func fetch(_ host: String) async -> String? {
        let key = host.lowercased()
        var ip = await system(host)
        if ip == nil { ip = await doh(host, "https://1.1.1.1/dns-query?name=\(host)&type=A") }
        if ip == nil { ip = await doh(host, "https://8.8.8.8/resolve?name=\(host)&type=A") }
        if let ip = ip {
            l.lock(); cache[key] = (ip, Date().timeIntervalSince1970); l.unlock()
            return ip
        }
        return nil
    }

    private static func system(_ host: String) async -> String? {
        await withCheckedContinuation { (k: CheckedContinuation<String?, Never>) in
            let done = Box(false); let lk = NSLock()
            func finish(_ v: String?) { lk.lock(); let first = !done.v; done.v = true; lk.unlock(); if first { k.resume(returning: v) } }
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo(); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM
                var res: UnsafeMutablePointer<addrinfo>?
                guard getaddrinfo(host, nil, &hints, &res) == 0, let r = res else { finish(nil); return }
                defer { freeaddrinfo(res) }
                var out: String? = nil
                var p: UnsafeMutablePointer<addrinfo>? = r
                while let a = p {
                    if a.pointee.ai_family == AF_INET, let sa = a.pointee.ai_addr {
                        sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { s in
                            var addr = s.pointee.sin_addr
                            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                            if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil { out = String(cString: buf) }
                        }
                        if out != nil { break }
                    }
                    p = a.pointee.ai_next
                }
                finish(out)
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 4) { finish(nil) }
        }
    }

    private static func doh(_ host: String, _ url: String) async -> String? {
        guard let u = URL(string: url) else { return nil }
        var rq = URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4)
        rq.setValue("application/dns-json", forHTTPHeaderField: "accept")
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 4; cfg.timeoutIntervalForResource = 5
        cfg.waitsForConnectivity = false
        let s = URLSession(configuration: cfg)
        defer { s.finishTasksAndInvalidate() }
        guard let (data, _) = try? await s.data(for: rq),
              let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ans = o["Answer"] as? [[String: Any]] else { return nil }
        for a in ans where (a["type"] as? Int) == 1 {
            if let d = a["data"] as? String, parseIPv4(d) != nil { return d }
        }
        return nil
    }
}
