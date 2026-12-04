import Foundation

/// Payload templates for "WebSocket + Proxy" (port of Injector.java). Placeholders: [crlf] [cr] [lf] [host] [hostcdn]
/// [hostdomainvpscdn] [path] [port] [protocol] [ua] [key] [split].
enum Injector {
    static let defaultUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
    private static let splitMark = "\u{0}SPLIT\u{0}"

    struct Plan {
        let parts: [[UInt8]]
        let requests: Int
        let handshake: Bool
        let wsKey: String?
    }

    static func active(_ p: Profile) -> Bool {
        p.hasProxy && !p.payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    static func render(_ p: Profile, _ template: String, wsKey: String?) -> String {
        var t = template.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .replacingOccurrences(of: "\\r\\n", with: "\n").replacingOccurrences(of: "\\n", with: "\n")
        t = t.replacingOccurrences(of: "\n", with: "\r\n")
        let re = try! NSRegularExpression(pattern: "\\[([A-Za-z_]+)\\]")
        let ns = t as NSString
        var out = ""
        var last = 0
        for m in re.matches(in: t, range: NSRange(location: 0, length: ns.length)) {
            out += ns.substring(with: NSRange(location: last, length: m.range.location - last))
            let k = ns.substring(with: m.range(at: 1)).lowercased()
            let v: String
            switch k {
            case "crlf": v = "\r\n"
            case "cr": v = "\r"
            case "lf": v = "\n"
            case "split": v = splitMark
            case "host": v = p.hostHeader
            case "hostcdn", "hostdomainvpscdn": v = p.hostcdn.isEmpty ? p.hostHeader : p.hostcdn
            case "path": v = p.path
            case "port": v = String(p.port)
            case "protocol": v = "HTTP/1.1"
            case "ua": v = defaultUA
            case "key": v = wsKey ?? ""
            default: v = ns.substring(with: m.range)
            }
            out += v
            last = m.range.location + m.range.length
        }
        out += ns.substring(from: last)
        return out
    }

    private static func headerName(_ line: String) -> String {
        guard let c = line.firstIndex(of: ":"), c != line.startIndex else { return "" }
        return line[..<c].trimmingCharacters(in: .whitespaces).lowercased()
    }

    private static func isUpgrade(_ head: String) -> Bool {
        let lines = head.components(separatedBy: "\r\n")
        for l in lines.dropFirst() where headerName(l) == "upgrade" {
            if let c = l.firstIndex(of: ":"), l[l.index(after: c)...].lowercased().contains("websocket") { return true }
        }
        return false
    }

    static func build(_ p: Profile, wsKey: String?, allowHandshake: Bool) -> Plan {
        let text = render(p, p.payload, wsKey: wsKey)
        let pieces = text.components(separatedBy: splitMark)
        var all = ""
        var cuts = [Int]()                                        // offsets in UTF-16 units of `all`
        for (i, pc) in pieces.enumerated() {
            all += pc
            if i < pieces.count - 1 { cuts.append((all as NSString).length) }
        }
        var full = all
        if !full.hasSuffix("\r\n\r\n") { full += full.hasSuffix("\r\n") ? "\r\n" : "\r\n\r\n" }

        var heads = [String]()
        var rest = full
        while !rest.isEmpty {
            if let r = rest.range(of: "\r\n\r\n") {
                heads.append(String(rest[..<r.lowerBound]))
                rest = String(rest[r.upperBound...])
            } else { heads.append(rest); break }
        }
        var requests = 0
        let reqLine = try! NSRegularExpression(pattern: "^[A-Za-z][A-Za-z0-9_-]*\\s+\\S+\\s+HTTP/\\d(?:\\.\\d)?$")
        for h in heads {
            let first = h.components(separatedBy: "\r\n").first ?? h
            if reqLine.firstMatch(in: first, range: NSRange(location: 0, length: (first as NSString).length)) != nil { requests += 1 }
        }

        var handshake = false
        var key = wsKey
        if allowHandshake, let wk = wsKey, let last = heads.last, isUpgrade(last) {
            handshake = true
            let lines = last.components(separatedBy: "\r\n")
            var lb = [String]()
            var hasKey = false, hasVer = false
            for (i, var ln) in lines.enumerated() {
                if i == 0 {
                    let w = ln.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                    if w.count == 3 && w[1] == "/" { ln = "\(w[0]) \(p.path) \(w[2])" }
                } else {
                    let name = headerName(ln)
                    if name == "sec-websocket-key" { hasKey = true; if let c = ln.firstIndex(of: ":") { key = ln[ln.index(after: c)...].trimmingCharacters(in: .whitespaces) } }
                    if name == "sec-websocket-version" { hasVer = true }
                }
                lb.append(ln)
            }
            var joined = lb.joined(separator: "\r\n")
            if !hasKey { joined += "\r\nSec-WebSocket-Key: " + wk }
            if !hasVer { joined += "\r\nSec-WebSocket-Version: 13" }
            let fullNS = full as NSString
            let start = fullNS.length - 4 - (last as NSString).length
            full = fullNS.substring(to: max(0, start)) + joined + "\r\n\r\n"
            cuts.removeAll { $0 > start }
        }

        var parts = [[UInt8]]()
        let fns = full as NSString
        var from = 0
        for c in cuts where c > from && c <= fns.length {
            parts.append(latin1Bytes(fns.substring(with: NSRange(location: from, length: c - from)))); from = c
        }
        if from < fns.length { parts.append(latin1Bytes(fns.substring(from: from))) }
        return Plan(parts: parts, requests: requests, handshake: handshake, wsKey: key)
    }
}
