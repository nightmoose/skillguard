import CryptoKit
import Foundation

public struct CatalogIdentityRecord: Codable, Sendable, Equatable {
    public let scannedAt: String
    public let anchors: [String]

    public init(scannedAt: String, anchors: [String]) {
        self.scannedAt = scannedAt
        self.anchors = anchors
    }

    public init(from decoder: Decoder) throws {
        var c = try decoder.unkeyedContainer()
        scannedAt = try c.decode(String.self)
        let packed = try c.decode(String.self)
        let chars = Array(packed.utf8)
        guard chars.count == CatalogIdentity.anchorCount * 8 else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Invalid catalog identity")
        }
        var result: [String] = []
        for i in 0..<CatalogIdentity.anchorCount {
            result.append(String(decoding: chars[(i * 8)..<(i * 8 + 8)], as: UTF8.self))
        }
        anchors = result
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.unkeyedContainer()
        try c.encode(scannedAt)
        try c.encode(anchors.joined())
    }
}

public enum CatalogIdentity {
    public static let anchorCount = 6
    public static let requiredMatches = 4

    private static func isSpace(_ b: UInt8) -> Bool {
        b == 32 || (b >= 9 && b <= 13)
    }

    private static func trim(_ bytes: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        var s = bytes.startIndex
        var e = bytes.endIndex
        while s < e && isSpace(bytes[s]) { s += 1 }
        while e > s && isSpace(bytes[e - 1]) { e -= 1 }
        return bytes[s..<e]
    }

    private static func digest(_ domain: String, _ text: String, _ length: Int) -> String {
        var data = Data(domain.utf8)
        data.append(0)
        data.append(contentsOf: text.utf8)
        let hex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return String(hex.prefix(length))
    }

    public static func features(path: String, isDirectory: Bool) -> (name: String, anchors: Set<String>)? {
        let root = URL(fileURLWithPath: path)
        let file = isDirectory ? root.appendingPathComponent("SKILL.md") : root
        guard file.lastPathComponent == "SKILL.md",
              let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
              attrs[.type] as? FileAttributeType == .typeRegular,
              let size = attrs[.size] as? NSNumber, size.intValue <= 2 * 1024 * 1024,
              var data = try? Data(contentsOf: file),
              data.count <= 2 * 1024 * 1024 else { return nil }

        if data.starts(with: [0xEF, 0xBB, 0xBF]) {
            data = Data(data.dropFirst(3))
        }
        guard String(data: data, encoding: .utf8) != nil else { return nil }
        let bytes = Array(data)
        let lines = bytes.split(separator: 10, omittingEmptySubsequences: false)
        guard let first = lines.first, Array(trim(first)) == Array("---".utf8) else { return nil }
        guard let end = lines.indices.dropFirst().first(where: { Array(trim(lines[$0])) == Array("---".utf8) }) else {
            return nil
        }

        var name: String? = nil
        let prefix = Array("name:".utf8)
        for line in lines[1..<end] where line.starts(with: prefix) {
            var value = trim(line.dropFirst(prefix.count))
            if value.count >= 2, let a = value.first, let b = value.last,
               a == b, a == 34 || a == 39 {
                value = trim(value.dropFirst().dropLast())
            }
            name = String(decoding: value, as: UTF8.self)
            break
        }
        guard let rawName = name, !rawName.isEmpty else { return nil }
        let normalized = String(decoding: rawName.precomposedStringWithCanonicalMapping.utf8.map {
            ($0 >= 65 && $0 <= 90) ? $0 + 32 : $0
        }, as: UTF8.self)

        var anchors = Set<String>()
        for line in lines[(end + 1)...] {
            var normalizedLine: [UInt8] = []
            var pendingSpace = false
            for b in line {
                if isSpace(b) {
                    if !normalizedLine.isEmpty { pendingSpace = true }
                } else {
                    if pendingSpace { normalizedLine.append(32) }
                    pendingSpace = false
                    normalizedLine.append(b)
                }
            }
            if normalizedLine.count >= 40 {
                anchors.insert(digest("skillguard-line-v1", String(decoding: normalizedLine, as: UTF8.self), 8))
            }
        }
        guard anchors.count >= 8 else { return nil }
        return (digest("skillguard-name-v1", normalized, 12), anchors)
    }

    public static func changedVersion(path: String, isDirectory: Bool,
                                      identities: [String: [CatalogIdentityRecord]]?) -> CatalogIdentityRecord? {
        guard let identities = identities, !identities.isEmpty,
              let f = features(path: path, isDirectory: isDirectory),
              let records = identities[f.name] else { return nil }
        var best: CatalogIdentityRecord? = nil
        var bestScore = 0
        for record in records {
            let score = record.anchors.filter { f.anchors.contains($0) }.count
            guard score >= requiredMatches else { continue }
            if score > bestScore || (score == bestScore && record.scannedAt > (best?.scannedAt ?? "")) {
                best = record
                bestScore = score
            }
        }
        return best
    }
}
