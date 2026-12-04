import Foundation

/// IPv4 / TCP / UDP byte helpers (Pkt.java).
enum Pkt {
    static let TCP = 6, UDP = 17
    static let FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10

    static func sum(_ acc: UInt32, _ b: [UInt8], _ off: Int, _ len: Int) -> UInt32 {
        var a = acc
        var i = off
        let end = off + len
        while i + 1 < end { a &+= (UInt32(b[i]) << 8) | UInt32(b[i + 1]); i += 2 }
        if i < end { a &+= UInt32(b[i]) << 8 }
        return a
    }

    static func fold(_ acc: UInt32) -> Int {
        var a = acc
        while (a >> 16) != 0 { a = (a & 0xffff) + (a >> 16) }
        return Int(~a & 0xffff)
    }

    /// Writes a 20 byte IPv4 header (DF set, TTL 64) and its checksum at offset 0.
    static func ipHeader(_ b: inout [UInt8], totalLen: Int, id: Int, proto: Int, src: UInt32, dst: UInt32) {
        b[0] = 0x45; b[1] = 0
        b.put16(2, totalLen)
        b.put16(4, id)
        b.put16(6, 0x4000)
        b[8] = 64; b[9] = UInt8(proto)
        b[10] = 0; b[11] = 0
        b.put32(12, src)
        b.put32(16, dst)
        b.put16(10, fold(sum(0, b, 0, 20)))
    }

    /// Transport checksum with the IPv4 pseudo header. The segment starts at offset 20.
    static func transportChecksum(_ b: [UInt8], proto: Int, src: UInt32, dst: UInt32, segLen: Int) -> Int {
        var acc: UInt32 = 0
        acc &+= (src >> 16) &+ (src & 0xffff)
        acc &+= (dst >> 16) &+ (dst & 0xffff)
        acc &+= UInt32(proto)
        acc &+= UInt32(segLen)
        acc = sum(acc, b, 20, segLen)
        return fold(acc)
    }
}
