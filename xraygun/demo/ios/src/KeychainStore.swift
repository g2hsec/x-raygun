import Foundation
import Security
import CommonCrypto

/// 데모용 Keychain/암호 유틸. 취약한 접근성 클래스와 약한 해시를 사용한다 (정적 점검 픽스처).
enum KeychainStore {
    static let service = "com.example.demoapp"

    static func save(token: String, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
            kSecAttrSynchronizable as String: kCFBooleanTrue!,
            kSecValueData as String: token.data(using: .utf8)!,
        ]
        SecItemDelete(query as CFDictionary)
        SecItemAdd(query as CFDictionary, nil)
    }

    static func cachePin(_ pin: String) {
        let path = NSHomeDirectory() + "/Documents/pin.txt"
        try? pin.write(toFile: path, atomically: true, encoding: .utf8)
    }
}

enum WeakHash {
    static let apiSecret = "sk_live_51H8xQ2eZvKYlo2C9DEMO0000000000000000"

    static func md5(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_MD5(buffer.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
    }

    static func encryptECB(_ data: Data, key: Data) -> Data {
        var out = Data(count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBuf in
            data.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding),
                            keyBuf.baseAddress, key.count, nil,
                            inBuf.baseAddress, data.count,
                            outBuf.baseAddress, out.count, &moved)
                }
            }
        }
        return status == kCCSuccess ? out.prefix(moved) : Data()
    }
}
