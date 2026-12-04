import Foundation
import CryptoKit

/// HMAC / HKDF / AEAD used by the AJK wire protocol (ajk/proto.py).
enum Crypto {
    static func hmac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        let k = SymmetricKey(data: key.isEmpty ? [0] : key)           // HMAC pads with zeros: [0] == empty key
        return Array(HMAC<SHA256>.authenticationCode(for: data, using: k))
    }

    /// HKDF-SHA256 (RFC 5869), single 32 byte block.
    static func hkdf(ikm: [UInt8], salt: [UInt8], info: String) -> [UInt8] {
        let prk = hmac(salt, ikm)
        return hmac(prk, Array(info.utf8) + [1])
    }

    static func sha256(_ d: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: d)) }
    static func sha1(_ d: [UInt8]) -> [UInt8] { Array(Insecure.SHA1.hash(data: d)) }
}

/// ChaCha20-Poly1305, no AAD, nonce = 64-bit little endian counter + 4 zero bytes (exactly the AJK frames).
final class AeadCipher {
    static let tag = 16
    private let key: SymmetricKey
    init(key: [UInt8]) { self.key = SymmetricKey(data: key) }

    private func nonce(_ counter: UInt64) -> ChaChaPoly.Nonce {
        var n = [UInt8](repeating: 0, count: 12)
        var c = counter
        for i in 0..<8 { n[i] = UInt8(c & 0xff); c >>= 8 }
        return try! ChaChaPoly.Nonce(data: n)
    }

    /// Returns ciphertext || tag.
    func seal(_ counter: UInt64, _ plain: ArraySlice<UInt8>) throws -> [UInt8] {
        let box = try ChaChaPoly.seal(Data(plain), using: key, nonce: nonce(counter))
        var out = [UInt8](); out.reserveCapacity(plain.count + 16)
        out.append(contentsOf: box.ciphertext); out.append(contentsOf: box.tag)
        return out
    }

    /// Input is ciphertext || tag.
    func open(_ counter: UInt64, _ data: [UInt8]) throws -> [UInt8] {
        guard data.count >= AeadCipher.tag else { throw AjkError("short frame") }
        let n = data.count - AeadCipher.tag
        do {
            let box = try ChaChaPoly.SealedBox(nonce: nonce(counter), ciphertext: Data(data[0..<n]), tag: Data(data[n...]))
            return Array(try ChaChaPoly.open(box, using: key))
        } catch {
            throw AjkError("bad frame (authentication failed)")
        }
    }
}
