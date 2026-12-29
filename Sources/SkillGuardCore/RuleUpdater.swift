import CryptoKit
import Foundation

public enum RuleSource: String, Codable, Sendable, Equatable {
    case live = "Live"
    case cached = "Cached"
    case bundled = "Bundled"
}

public struct RuleLoadResult: Sendable, Equatable {
    public let ruleSet: RuleSet
    public let source: RuleSource
    public let lastCheckedAt: Date?
    public let statusNote: String?

    public init(
        ruleSet: RuleSet,
        source: RuleSource,
        lastCheckedAt: Date?,
        statusNote: String? = nil
    ) {
        self.ruleSet = ruleSet
        self.source = source
        self.lastCheckedAt = lastCheckedAt
        self.statusNote = statusNote
    }
}

public enum RuleSignatureVerifier {
    public static func verify(
        rulesData: Data,
        signatureBase64: String,
        publicKeyBase64: String = RuleUpdater.defaultPublicKeyBase64
    ) -> Bool {
        let trimmedSig = signatureBase64.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPub = publicKeyBase64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let sigData = Data(base64Encoded: trimmedSig),
              let pubData = Data(base64Encoded: trimmedPub),
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData) else {
            return false
        }
        return publicKey.isValidSignature(sigData, for: rulesData)
    }
}

/// Proof of purchase attached to rule-fetch requests. Never includes skill names, file
/// hashes, or any analytics — only what the server needs to authorize the request.
public struct LicenseCredentials: Sendable, Equatable {
    public let key: String
    public let machineHash: String

    public init(key: String, machineHash: String) {
        self.key = key
        self.machineHash = machineHash
    }
}

private struct RuleCacheMetadata: Codable {
    var etag: String?
    var lastModified: String?
    var lastCheckedAt: Date?
    var rulesVersion: Int
}

public final class RuleUpdater: @unchecked Sendable {
    public static let defaultPublicKeyBase64 = "diEUZLIhmERPXJ5QKWtC/54JjO82vEiL2WI7nTO3nvM="
    public static let defaultRulesURL = URL(string: "https://www.nightmoose.com/api/skillguard/rules")!
    public static let defaultSignatureURL = URL(string: "https://www.nightmoose.com/api/skillguard/rules?sig=1")!
    public static let defaultUserAgent = "SkillGuard/1.4.1"

    public let rulesURL: URL
    public let signatureURL: URL
    public let publicKeyBase64: String
    public let cacheDirectory: URL
    public let timeoutInterval: TimeInterval
    public let userAgent: String
    public let bundledRuleSet: RuleSet

    private let session: URLSession
    private let fileManager: FileManager

    public init(
        rulesURL: URL = RuleUpdater.defaultRulesURL,
        signatureURL: URL = RuleUpdater.defaultSignatureURL,
        publicKeyBase64: String = RuleUpdater.defaultPublicKeyBase64,
        cacheDirectory: URL = RuleUpdater.defaultCacheDirectory(),
        session: URLSession? = nil,
        timeoutInterval: TimeInterval = 5.0,
        userAgent: String = RuleUpdater.defaultUserAgent,
        bundledRuleSet: RuleSet = DetectionRules.bundledRuleSet,
        fileManager: FileManager = .default
    ) {
        self.rulesURL = rulesURL
        self.signatureURL = signatureURL
        self.publicKeyBase64 = publicKeyBase64
        self.cacheDirectory = cacheDirectory
        self.timeoutInterval = timeoutInterval
        self.userAgent = userAgent
        self.bundledRuleSet = bundledRuleSet
        self.fileManager = fileManager

        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = timeoutInterval
            config.timeoutIntervalForResource = timeoutInterval
            config.httpShouldSetCookies = false
            config.httpCookieAcceptPolicy = .never
            config.urlCache = nil
            self.session = URLSession(configuration: config)
        }
    }

    public static func defaultCacheDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("SkillGuard", isDirectory: true)
            .appendingPathComponent("Rules", isDirectory: true)
    }

    private var cachedRulesURL: URL { cacheDirectory.appendingPathComponent("rules.json") }
    private var cachedSigURL: URL { cacheDirectory.appendingPathComponent("rules.json.sig") }
    private var cachedMetaURL: URL { cacheDirectory.appendingPathComponent("rules-meta.json") }

    /// Loads the best verified local rule set without making any network calls:
    /// verified Application Support cache (>= bundled version) -> bundled copy.
    public func loadLocalRules() -> RuleLoadResult {
        let meta = readMetadata()
        if let cached = readVerifiedCachedRuleSet(),
           cached.rulesVersion >= bundledRuleSet.rulesVersion {
            return RuleLoadResult(
                ruleSet: cached,
                source: .cached,
                lastCheckedAt: meta?.lastCheckedAt,
                statusNote: "Using cached rules v\(cached.rulesVersion)"
            )
        }
        return RuleLoadResult(
            ruleSet: bundledRuleSet,
            source: .bundled,
            lastCheckedAt: meta?.lastCheckedAt,
            statusNote: "Using bundled rules v\(bundledRuleSet.rulesVersion)"
        )
    }

    /// Fetches the latest signed rules via conditional GET when enabled and licensed.
    /// Never uploads any local data beyond the license key + machine hash headers. Never
    /// throws or blocks a scan beyond `timeoutInterval`.
    ///
    /// - Unlicensed copies (`credentials == nil`) make ZERO network calls and always use
    ///   bundled rules — rule updates are a paid feature, not just a UI nag.
    public func fetchAndVerify(enabled: Bool, credentials: LicenseCredentials? = nil) async -> RuleLoadResult {
        let local = loadLocalRules()
        guard enabled else {
            return RuleLoadResult(
                ruleSet: local.ruleSet,
                source: local.source,
                lastCheckedAt: local.lastCheckedAt,
                statusNote: "Rule updates disabled"
            )
        }

        guard let credentials else {
            return RuleLoadResult(
                ruleSet: bundledRuleSet,
                source: .bundled,
                lastCheckedAt: local.lastCheckedAt,
                statusNote: "Unlicensed — using bundled rules only"
            )
        }

        let meta = readMetadata()
        var request = URLRequest(url: rulesURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutInterval)
        request.httpMethod = "GET"
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(credentials.key, forHTTPHeaderField: "X-SkillGuard-Key")
        request.setValue(credentials.machineHash, forHTTPHeaderField: "X-SkillGuard-Machine")

        if local.source == .cached {
            if let etag = meta?.etag, !etag.isEmpty {
                request.setValue(etag, forHTTPHeaderField: "If-None-Match")
            }
            if let lastModified = meta?.lastModified, !lastModified.isEmpty {
                request.setValue(lastModified, forHTTPHeaderField: "If-Modified-Since")
            }
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return fallback(local, note: "Invalid server response")
            }

            let now = Date()

            if http.statusCode == 304 {
                if local.source == .cached {
                    var updatedMeta = meta ?? RuleCacheMetadata(
                        etag: nil,
                        lastModified: nil,
                        lastCheckedAt: now,
                        rulesVersion: local.ruleSet.rulesVersion
                    )
                    updatedMeta.lastCheckedAt = now
                    writeMetadata(updatedMeta)
                    return RuleLoadResult(
                        ruleSet: local.ruleSet,
                        source: .cached,
                        lastCheckedAt: now,
                        statusNote: "Rules up to date"
                    )
                }
                return fallback(local, note: "304 without valid cache")
            }

            if http.statusCode == 401 || http.statusCode == 403 {
                return fallback(local, note: "License rejected by server (\(http.statusCode)) — using bundled rules")
            }

            guard http.statusCode == 200 else {
                return fallback(local, note: "Server returned HTTP \(http.statusCode)")
            }

            var sigRequest = URLRequest(url: signatureURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutInterval)
            sigRequest.httpMethod = "GET"
            sigRequest.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            sigRequest.setValue(credentials.key, forHTTPHeaderField: "X-SkillGuard-Key")
            sigRequest.setValue(credentials.machineHash, forHTTPHeaderField: "X-SkillGuard-Machine")

            let (sigData, sigResponse) = try await session.data(for: sigRequest)
            guard let sigHTTP = sigResponse as? HTTPURLResponse,
                  sigHTTP.statusCode == 200,
                  let sigString = String(data: sigData, encoding: .utf8) else {
                return fallback(local, note: "Could not download rules signature")
            }

            guard RuleSignatureVerifier.verify(
                rulesData: data,
                signatureBase64: sigString,
                publicKeyBase64: publicKeyBase64
            ) else {
                return fallback(local, note: "Signature verification failed")
            }

            let fresh: RuleSet
            do {
                fresh = try RuleSet.decode(from: data)
            } catch {
                return fallback(local, note: "Invalid rules payload")
            }

            // Anti-rollback protection: never accept a lower rules_version than local best.
            guard fresh.rulesVersion >= local.ruleSet.rulesVersion else {
                return fallback(
                    local,
                    note: "Rejected rule rollback (v\(fresh.rulesVersion) < v\(local.ruleSet.rulesVersion))"
                )
            }

            let newMeta = RuleCacheMetadata(
                etag: http.value(forHTTPHeaderField: "ETag"),
                lastModified: http.value(forHTTPHeaderField: "Last-Modified"),
                lastCheckedAt: now,
                rulesVersion: fresh.rulesVersion
            )
            saveCache(rulesData: data, signatureString: sigString, metadata: newMeta)

            return RuleLoadResult(
                ruleSet: fresh,
                source: .live,
                lastCheckedAt: now,
                statusNote: "Loaded rules v\(fresh.rulesVersion)"
            )
        } catch {
            return fallback(local, note: "Offline or timed out")
        }
    }

    private func fallback(_ local: RuleLoadResult, note: String) -> RuleLoadResult {
        RuleLoadResult(
            ruleSet: local.ruleSet,
            source: local.source,
            lastCheckedAt: local.lastCheckedAt,
            statusNote: note
        )
    }

    private func readVerifiedCachedRuleSet() -> RuleSet? {
        guard let rulesData = try? Data(contentsOf: cachedRulesURL),
              let sigString = try? String(contentsOf: cachedSigURL, encoding: .utf8),
              RuleSignatureVerifier.verify(
                rulesData: rulesData,
                signatureBase64: sigString,
                publicKeyBase64: publicKeyBase64
              ),
              let decoded = try? RuleSet.decode(from: rulesData) else {
            return nil
        }
        return decoded
    }

    private func readMetadata() -> RuleCacheMetadata? {
        guard let data = try? Data(contentsOf: cachedMetaURL) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(RuleCacheMetadata.self, from: data)
    }

    private func writeMetadata(_ meta: RuleCacheMetadata) {
        try? fileManager.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(meta) {
            try? data.write(to: cachedMetaURL, options: .atomic)
        }
    }

    private func saveCache(rulesData: Data, signatureString: String, metadata: RuleCacheMetadata) {
        try? fileManager.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
        try? rulesData.write(to: cachedRulesURL, options: .atomic)
        try? Data(signatureString.utf8).write(to: cachedSigURL, options: .atomic)
        writeMetadata(metadata)
    }
}
