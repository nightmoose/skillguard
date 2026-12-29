import CryptoKit
import Foundation

/// Deterministic canonical folder hasher (algorithm: skillguard-folder-v1).
/// Computes an identical SHA-256 hex digest on macOS and Linux by:
/// - Skipping .git, .DS_Store, and __MACOSX entries
/// - Recording symlinks by hashing their target text, without following them
/// - Normalizing relative paths with forward slashes and Unicode NFC
/// - Sorting relative paths by raw UTF-8 byte order
/// - Hashing each regular file's exact bytes with SHA-256
/// - Hashing "skillguard-folder-v1\n" + sorted "<file_sha256>  <rel_path>\n" lines
public enum CanonicalHasher {
    public static let algorithmVersion = "skillguard-folder-v1"

    public static func hashSkill(at path: String, isDirectory: Bool) -> String? {
        let rootURL = URL(fileURLWithPath: path).standardizedFileURL
        var entries: [(relPath: String, fileHash: String)] = []

        if !isDirectory {
            guard !isSymlink(rootURL), let digest = sha256File(at: rootURL) else {
                return nil
            }
            let name = rootURL.lastPathComponent.precomposedStringWithCanonicalMapping
            entries.append((relPath: name, fileHash: digest))
        } else {
            guard collectFiles(root: rootURL, current: rootURL, relPrefix: "", into: &entries) else {
                return nil
            }
        }

        entries.sort { lhs, rhs in
            Array(lhs.relPath.utf8).lexicographicallyPrecedes(Array(rhs.relPath.utf8))
        }

        var hasher = SHA256()
        hasher.update(data: Data("\(algorithmVersion)\n".utf8))
        for entry in entries {
            let line = "\(entry.fileHash)  \(entry.relPath)\n"
            hasher.update(data: Data(line.utf8))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private static func collectFiles(
        root: URL,
        current: URL,
        relPrefix: String,
        into entries: inout [(relPath: String, fileHash: String)]
    ) -> Bool {
        let fm = FileManager.default
        let keys: Set<URLResourceKey> = [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]
        guard let children = try? fm.contentsOfDirectory(
            at: current,
            includingPropertiesForKeys: Array(keys),
            options: []
        ) else {
            return false
        }

        for child in children {
            let name = child.lastPathComponent
            if name == ".git" || name == ".DS_Store" || name == "__MACOSX" {
                continue
            }
            guard let vals = try? child.resourceValues(forKeys: keys) else {
                return false
            }
            let rawRel = relPrefix.isEmpty ? name : "\(relPrefix)/\(name)"
            if vals.isSymbolicLink == true {
                guard let target = try? fm.destinationOfSymbolicLink(atPath: child.path) else { return false }
                let digest = SHA256.hash(data: Data(target.utf8)).map { String(format: "%02x", $0) }.joined()
                entries.append((relPath: rawRel.precomposedStringWithCanonicalMapping, fileHash: "symlink:" + digest))
            } else if vals.isDirectory == true {
                guard collectFiles(root: root, current: child, relPrefix: rawRel, into: &entries) else { return false }
            } else if vals.isRegularFile == true {
                guard let digest = sha256File(at: child) else { return false }
                entries.append((relPath: rawRel.precomposedStringWithCanonicalMapping, fileHash: digest))
            } else {
                return false
            }
        }
        return true
    }

    private static func isSymlink(_ url: URL) -> Bool {
        (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) ?? false
    }

    private static func sha256File(at url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = (try? handle.read(upToCount: 65536)) ?? nil
            guard let data = chunk, !data.isEmpty else { break }
            hasher.update(data: data)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
