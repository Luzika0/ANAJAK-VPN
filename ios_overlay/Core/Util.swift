import Foundation

/// Error with a human readable message (shown to the user as is).
struct AjkError: Error, LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { message }
    static let eof = AjkError("connection closed")
}

@inline(__always) func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e9 }
@inline(__always) func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

extension Array where Element == UInt8 {
    @inline(__always) func u16(_ o: Int) -> Int { (Int(self[o]) << 8) | Int(self[o + 1]) }
    @inline(__always) func u32(_ o: Int) -> UInt32 {
        (UInt32(self[o]) << 24) | (UInt32(self[o + 1]) << 16) | (UInt32(self[o + 2]) << 8) | UInt32(self[o + 3])
    }
    @inline(__always) mutating func put16(_ o: Int, _ v: Int) { self[o] = UInt8((v >> 8) & 0xff); self[o + 1] = UInt8(v & 0xff) }
    @inline(__always) mutating func put32(_ o: Int, _ v: UInt32) {
        self[o] = UInt8(v >> 24); self[o + 1] = UInt8((v >> 16) & 0xff); self[o + 2] = UInt8((v >> 8) & 0xff); self[o + 3] = UInt8(v & 0xff)
    }
}

func latin1Bytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); out.reserveCapacity(s.unicodeScalars.count)
    for u in s.unicodeScalars { out.append(UInt8(truncatingIfNeeded: u.value)) }
    return out
}

func latin1String(_ b: [UInt8]) -> String {
    var s = String.UnicodeScalarView()
    for x in b { s.append(Unicode.Scalar(x)) }
    return String(s)
}

func base64Encode(_ d: [UInt8]) -> String { Data(d).base64EncodedString() }

func base64Decode(_ src: [UInt8]) throws -> [UInt8] {
    var out = [UInt8](); out.reserveCapacity(src.count * 3 / 4)
    var buf = 0, bits = 0
    for c in src {
        if c == 61 { break }                                     // '='
        if c == 13 || c == 10 || c == 32 || c == 9 { continue }
        let v: Int
        switch c {
        case 65...90: v = Int(c) - 65
        case 97...122: v = Int(c) - 97 + 26
        case 48...57: v = Int(c) - 48 + 52
        case 43: v = 62
        case 47: v = 63
        default: throw AjkError("bad base64 in DNS answer")
        }
        buf = ((buf << 6) | v) & 0xffffff; bits += 6
        if bits >= 8 { bits -= 8; out.append(UInt8((buf >> bits) & 0xff)) }
    }
    return out
}

/// Async mutex (FIFO). Used where Java used `synchronized` around an operation that awaits.
final class AsyncMutex {
    private let l = NSLock()
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func lock() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            l.lock()
            if !locked { locked = true; l.unlock(); c.resume() } else { waiters.append(c); l.unlock() }
        }
    }
    func unlock() {
        l.lock()
        if waiters.isEmpty { locked = false; l.unlock() }
        else { let c = waiters.removeFirst(); l.unlock(); c.resume() }
    }
}

/// Lock + async condition. State is changed while holding `lock`; call `notifyAll()` after unlocking.
final class Monitor {
    let lock = NSLock()
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// Suspends until `pred()` (evaluated with `lock` held) is true.
    func wait(_ pred: @escaping () -> Bool) async {
        while true {
            var ready = false
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                lock.lock()
                if pred() { ready = true; lock.unlock(); c.resume() }
                else { waiters.append(c); lock.unlock() }
            }
            if ready { return }
        }
    }
    func notifyAll() {
        lock.lock(); let w = waiters; waiters.removeAll(); lock.unlock()
        for c in w { c.resume() }
    }
}

/// One-shot wake flag with timeout (replacement of wait(15) / notify).
final class WakeFlag {
    private let l = NSLock()
    private var flag = false
    private var cont: CheckedContinuation<Void, Never>?
    private var token = 0
    func set() {
        l.lock()
        if let c = cont { cont = nil; token += 1; l.unlock(); c.resume() }
        else { flag = true; l.unlock() }
    }
    func wait(timeout: Double) async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            l.lock()
            if flag { flag = false; l.unlock(); c.resume(); return }
            cont = c
            token += 1
            let my = token
            l.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
                guard let s = self else { return }
                s.l.lock()
                if s.token == my, let cc = s.cont { s.cont = nil; s.token += 1; s.l.unlock(); cc.resume() }
                else { s.l.unlock() }
            }
        }
    }
}

/// FIFO of Ints with cheap push at both ends (retransmit queue).
struct IntDeque {
    private var buf: [Int] = []
    private var head = 0
    var isEmpty: Bool { head >= buf.count }
    mutating func addLast(_ v: Int) { buf.append(v) }
    mutating func addFirst(_ v: Int) { if head > 0 { head -= 1; buf[head] = v } else { buf.insert(v, at: 0) } }
    func peekFirst() -> Int? { head < buf.count ? buf[head] : nil }
    @discardableResult mutating func pollFirst() -> Int? {
        guard head < buf.count else { return nil }
        let v = buf[head]; head += 1
        if head > 1024 && head * 2 > buf.count { buf.removeFirst(head); head = 0 }
        return v
    }
}

func sleepSec(_ s: Double) async { try? await Task.sleep(nanoseconds: UInt64(s * 1e9)) }

func parseIPv4(_ s: String) -> [UInt8]? {
    let p = s.split(separator: ".", omittingEmptySubsequences: false)
    guard p.count == 4 else { return nil }
    var r = [UInt8]()
    for x in p {
        guard !x.isEmpty, x.count <= 3, x.allSatisfy({ $0 >= "0" && $0 <= "9" }), let v = Int(x), v <= 255 else { return nil }
        r.append(UInt8(v))
    }
    return r
}

func ipString(_ a: UInt32) -> String { "\((a >> 24) & 0xff).\((a >> 16) & 0xff).\((a >> 8) & 0xff).\(a & 0xff)" }

/// Reference box so closures can share a mutable value.
final class Box<T> { var v: T; init(_ v: T) { self.v = v } }
