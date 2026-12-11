import Foundation
import Network

/// Byte stream under the AJK channel (WebSocket, XHTTP or AJKDNS).
protocol AjkStream: AnyObject {
    func readExactly(_ n: Int) async throws -> [UInt8]
    func write(_ b: [UInt8]) async throws
    func close()
}

struct TLSSpec {
    var sni: String
    var insecure: Bool
    var alpn: [String] = []          // e.g. ["h2"] for gRPC / XHTTP over HTTP/2
}

/// Buffered async TCP (optionally TLS) connection on Network.framework.
final class TcpConn {
    let conn: NWConnection
    private let q = DispatchQueue(label: "ajk.tcp", qos: .userInitiated)
    private var buf = [UInt8]()
    private var off = 0
    private var closed = false
    private let l = NSLock()

    private init(_ c: NWConnection) { conn = c }

    static func open(host: String, port: Int, tls: TLSSpec?, timeout: Int = 10) async throws -> TcpConn {
        guard port > 0, port < 65536, let p = NWEndpoint.Port(rawValue: UInt16(port)) else { throw AjkError("bad port") }
        var h = host
        if h.hasPrefix("[") && h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        // resolve ourselves: the carrier DNS on mobile data may answer "no data" (errno 96) for the server name
        var sniHost = ""
        if parseIPv4(h) == nil && !h.contains(":"), let ip = await HostResolver.resolve(h) { sniHost = h; h = ip }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.connectionTimeout = timeout
        let params: NWParameters
        if let t = tls {
            let o = NWProtocolTLS.Options()
            let sni = t.sni.isEmpty ? sniHost : t.sni
            if !sni.isEmpty && parseIPv4(sni) == nil && !sni.contains(":") {
                sec_protocol_options_set_tls_server_name(o.securityProtocolOptions, sni)
            }
            for a in t.alpn { sec_protocol_options_add_tls_application_protocol(o.securityProtocolOptions, a) }
            if t.insecure {
                sec_protocol_options_set_verify_block(o.securityProtocolOptions, { _, _, done in done(true) }, DispatchQueue(label: "ajk.tls"))
            }
            params = NWParameters(tls: o, tcp: tcp)
        } else {
            params = NWParameters(tls: nil, tcp: tcp)
        }
        let c = NWConnection(host: NWEndpoint.Host(h), port: p, using: params)
        let t = TcpConn(c)
        try await t.start(timeout: timeout)
        return t
    }

    private func start(timeout: Int) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            var fired = false
            let fl = NSLock()
            func once(_ r: Result<Void, Error>) {
                fl.lock(); let go = !fired; fired = true; fl.unlock()
                if go { cont.resume(with: r) }
            }
            var lastWait: NWError? = nil
            conn.stateUpdateHandler = { [weak self] st in
                switch st {
                case .ready: once(.success(()))
                case .failed(let e): once(.failure(AjkError(TcpConn.describe(e)))); self?.conn.cancel()
                case .waiting(let e):
                    // Mobile data: the path often flaps through "waiting" (radio waking, interface switch) and recovers
                    // by itself. Do NOT fail here - the deadline below ends a connection that never becomes ready.
                    lastWait = e
                case .cancelled: once(.failure(AjkError("connection cancelled")))
                default: break
                }
            }
            q.asyncAfter(deadline: .now() + Double(max(timeout, 5))) { [weak self] in
                if let e = lastWait { once(.failure(AjkError(TcpConn.describe(e)))) }
                else { once(.failure(AjkError("Server timed out"))) }
                self?.conn.cancel()
            }
            conn.start(queue: q)
        }
    }

    /// ALPN protocol the TLS handshake agreed on (nil for plain TCP or when the server offered none).
    var negotiatedProtocol: String? {
        guard let m = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              let p = sec_protocol_metadata_get_negotiated_protocol(m.securityProtocolMetadata) else { return nil }
        return String(cString: p)
    }

    static func describe(_ e: NWError) -> String {
        switch e {
        case .posix(let c):
            switch c {
            case .ECONNREFUSED: return "Server refused the connection (check address and port)"
            case .ETIMEDOUT: return "Server timed out"
            case .ENODATA: return "Cannot resolve server address (DNS)"
            case .ENETUNREACH, .EHOSTUNREACH: return "Network unreachable"
            default: return "Network error (\(c.rawValue))"
            }
        case .dns: return "Cannot resolve server address"
        case .tls(let s): return "TLS error (\(s))"
        @unknown default: return "Network error"
        }
    }

    // ------------------------------------------------------------------ io
    private func receiveChunk() async throws -> [UInt8] {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<[UInt8], Error>) in
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, err in
                if let e = err { c.resume(throwing: AjkError(TcpConn.describe(e))) }
                else if let d = data, !d.isEmpty { c.resume(returning: [UInt8](d)) }
                else if complete { c.resume(throwing: AjkError.eof) }
                else { c.resume(returning: []) }
            }
        }
    }

    private func fill() async throws {
        let c = try await receiveChunk()
        if off > 0 && off >= buf.count { buf.removeAll(keepingCapacity: true); off = 0 }
        else if off > 65536 { buf.removeFirst(off); off = 0 }
        buf.append(contentsOf: c)
    }

    var buffered: Int { buf.count - off }

    func readExactly(_ n: Int) async throws -> [UInt8] {
        while buf.count - off < n { try await fill() }
        let r = Array(buf[off..<off + n])
        off += n
        return r
    }

    /// Up to `max` bytes (at least one).
    func readSome(_ max: Int = 65536) async throws -> [UInt8] {
        if buf.count - off == 0 { try await fill() }
        let n = Swift.min(max, buf.count - off)
        let r = Array(buf[off..<off + n]); off += n
        return r
    }

    func readByte() async throws -> UInt8 {
        if buf.count - off == 0 { try await fill() }
        let b = buf[off]; off += 1
        return b
    }

    /// HTTP head including the blank line.
    func readHead() async throws -> String {
        var out = [UInt8]()
        var state = 0
        while true {
            let b = try await readByte()
            out.append(b)
            if out.count > 16384 { throw AjkError("HTTP header too large") }
            if b == 13 && (state == 0 || state == 2) { state += 1 }
            else if b == 10 && (state == 1 || state == 3) { state += 1; if state == 4 { break } }
            else { state = (b == 13) ? 1 : 0 }
        }
        return latin1String(out)
    }

    func readLine() async throws -> String {
        var out = [UInt8]()
        while true {
            let b = try await readByte()
            if b == 10 { break }
            if b != 13 { out.append(b) }
            if out.count > 4096 { throw AjkError("line too long") }
        }
        return latin1String(out)
    }

    func send(_ bytes: [UInt8]) async throws {
        if bytes.isEmpty { return }
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            conn.send(content: Data(bytes), completion: .contentProcessed { e in
                if let e = e { c.resume(throwing: AjkError(TcpConn.describe(e))) } else { c.resume() }
            })
        }
    }

    /// Cancels the connection if `body` has not finished within `sec` (replacement of setSoTimeout).
    func withDeadline<T>(_ sec: Double, _ body: () async throws -> T) async throws -> T {
        let timedOut = Box(false)
        let item = DispatchWorkItem { [weak self] in timedOut.v = true; self?.conn.cancel() }
        q.asyncAfter(deadline: .now() + sec, execute: item)
        defer { item.cancel() }
        do { return try await body() }
        catch { throw timedOut.v ? AjkError("Server did not answer in time") : error }
    }

    func shutdownOutput() {
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
    }

    func close() {
        l.lock(); let was = closed; closed = true; l.unlock()
        if !was { conn.cancel() }
    }
}

// ---------------------------------------------------------------------- HTTP helpers
enum Http {
    static func statusIs(_ head: String, _ code: String) -> Bool {
        let first = head.components(separatedBy: "\r\n").first ?? head
        return first.contains(" " + code)
    }

    static func contentLength(_ head: String) -> Int {
        for line in head.components(separatedBy: "\r\n") {
            if let c = line.firstIndex(of: ":"), line[..<c].trimmingCharacters(in: .whitespaces).lowercased() == "content-length" {
                return Int(line[line.index(after: c)...].trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        return 0
    }

    static func skipBody(_ c: TcpConn, head: String) async throws {
        if statusIs(head, "204") || statusIs(head, "304") || statusIs(head, "100") { return }
        var chunked = false
        for line in head.components(separatedBy: "\r\n") {
            if let i = line.firstIndex(of: ":"), line[..<i].trimmingCharacters(in: .whitespaces).lowercased() == "transfer-encoding",
               line[line.index(after: i)...].lowercased().contains("chunked") { chunked = true }
        }
        if chunked {
            while true {
                var line = try await c.readLine()
                if let semi = line.firstIndex(of: ";") { line = String(line[..<semi]) }
                guard let size = Int(line.trimmingCharacters(in: .whitespaces), radix: 16) else { throw AjkError("bad chunk size from proxy") }
                if size == 0 { while try await !c.readLine().isEmpty {}; break }
                _ = try await c.readExactly(size + 2)
            }
            return
        }
        var n = contentLength(head)
        while n > 0 { let r = try await c.readSome(Swift.min(n, 4096)); n -= r.count }
    }
}

// ---------------------------------------------------------------------- dialing
/// Opens the raw (optionally TLS) connection of a profile, through the HTTP proxy when one is set.
enum Transport {
    struct Link {
        let conn: TcpConn
        let head: String?       // set when the WebSocket handshake went out inside the payload (answer already read)
        let key: String?
    }

    static func connect(_ p: Profile) async throws -> TcpConn { try await dial(p, wsKey: nil).conn }

    /// TLS connection that must negotiate HTTP/2 (ALPN "h2"). Used by gRPC and XHTTP; never goes through the HTTP proxy.
    static func connectH2(_ p: Profile) async throws -> TcpConn {
        let c = try await TcpConn.open(host: p.address, port: p.port, tls: TLSSpec(sni: p.serverName, insecure: p.insecure, alpn: ["h2"]))
        let alpn = c.negotiatedProtocol
        if alpn != "h2" { c.close(); throw AjkError("server did not negotiate h2 (ALPN=\(alpn ?? "none")): gRPC / XHTTP need HTTP/2") }
        return c
    }

    static func dial(_ p: Profile, wsKey: String?) async throws -> Link {
        if !p.hasProxy {
            let c = try await TcpConn.open(host: p.address, port: p.port, tls: p.isTls ? TLSSpec(sni: p.serverName, insecure: p.insecure) : nil)
            return Link(conn: c, head: nil, key: nil)
        }
        if p.proxyPort < 1 || p.proxyPort > 65535 { throw AjkError("Proxy port must be 1-65535") }
        let raw = try await TcpConn.open(host: p.proxyHost, port: p.proxyPort, tls: nil)
        do {
            if !Injector.active(p) {
                let target = (p.address.contains(":") ? "[\(p.address)]" : p.address) + ":\(p.port)"
                let req = "CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\nProxy-Connection: keep-alive\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
                try await raw.send(latin1Bytes(req))
                let h = try await raw.withDeadline(15) { try await raw.readHead() }
                let first = h.components(separatedBy: "\r\n").first ?? h
                let w = first.split(separator: " ", maxSplits: 2).map(String.init)
                if w.count < 2 || !w[1].hasPrefix("2") { throw AjkError("proxy refused CONNECT: \(first)") }
                return Link(conn: raw, head: nil, key: nil)
            }
            let plan = Injector.build(p, wsKey: wsKey, allowHandshake: wsKey != nil && !p.isTls)
            for (i, part) in plan.parts.enumerated() {
                try await raw.send(part)
                if i < plan.parts.count - 1 { await sleepSec(0.15) }
            }
            let front = plan.handshake ? plan.requests - 1 : plan.requests
            var last: String? = nil
            try await raw.withDeadline(15) {
                var i = 0
                while i < front {
                    let h = try await raw.readHead()
                    if Http.statusIs(h, "101") { if plan.handshake { last = h }; break }   // proxy switched to a plain tunnel already
                    try await Http.skipBody(raw, head: h)
                    i += 1
                }
                if plan.handshake && last == nil { last = try await raw.readHead() }
            }
            return Link(conn: raw, head: last, key: plan.wsKey)
        } catch {
            raw.close()
            throw error
        }
    }
}
