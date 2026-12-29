import Foundation

public enum LicenseStoreError: Error, LocalizedError, Equatable {
    case invalidKeyFormat
    case invalidTokenFormat
    case retiredLegacyToken

    public var errorDescription: String? {
        switch self {
        case .invalidKeyFormat:
            return "Invalid license key format. Paste the full key from your purchase confirmation (SG-XXXX-XXXX-XXXX-XXXX)."
        case .invalidTokenFormat:
            return "Invalid activation token format."
        case .retiredLegacyToken:
            return "The 1.3.1 interim shared license has been retired. Enter your personal license key or email ai@nightmoose.com."
        }
    }
}

/// A fully activated license bound to this machine, persisted locally for offline grace.
public struct StoredLicense: Codable, Sendable, Equatable {
    public let licenseKey: String
    public let activationToken: String
    public let machineHash: String
    public let activatedAt: Date
    public let lastVerifiedAt: Date

    public init(
        licenseKey: String,
        activationToken: String,
        machineHash: String,
        activatedAt: Date,
        lastVerifiedAt: Date
    ) {
        self.licenseKey = licenseKey
        self.activationToken = activationToken
        self.machineHash = machineHash
        self.activatedAt = activatedAt
        self.lastVerifiedAt = lastVerifiedAt
    }
}

public final class LicenseStore: @unchecked Sendable {
    public let storageURL: URL
    private let fileManager: FileManager

    /// v1.3.1 legacy interim shared-license file path. Its mere presence (regardless of
    /// contents) signals that the user had the old shared token and should see a retirement notice.
    public let legacyInterimTokenURL: URL

    public init(
        storageURL: URL = LicenseStore.defaultStorageURL(),
        legacyInterimTokenURL: URL = LicenseStore.defaultLegacyInterimTokenURL(),
        fileManager: FileManager = .default
    ) {
        self.storageURL = storageURL
        self.legacyInterimTokenURL = legacyInterimTokenURL
        self.fileManager = fileManager
    }

    public static func defaultStorageURL() -> URL {
        defaultSupportDirectory().appendingPathComponent("license.json")
    }

    public static func defaultLegacyInterimTokenURL() -> URL {
        defaultSupportDirectory().appendingPathComponent("license.token")
    }

    private static func defaultSupportDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("SkillGuard", isDirectory: true)
    }

    /// Validates `SG-XXXX-XXXX-XXXX-XXXX` using a human-friendly alphabet (no 0/O/1/I).
    public static func normalizeKey(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let pattern = "^SG-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$"
        guard trimmed.range(of: pattern, options: .regularExpression) != nil else {
            return nil
        }
        return trimmed
    }

    public static func isLegacyInterimToken(_ raw: String) -> Bool {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("sg1.")
    }

    /// Parses `skillguard://activate?key=SG-...` (and the legacy `token=` query param for
    /// backwards compatibility with 1.3.1 deep links, though legacy tokens are rejected on load).
    public static func extractKey(from url: URL) -> String? {
        guard url.scheme?.lowercased() == "skillguard",
              url.host?.lowercased() == "activate",
              let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        if let key = comps.queryItems?.first(where: { $0.name == "key" })?.value,
           let normalized = normalizeKey(key) {
            return normalized
        }
        if let token = comps.queryItems?.first(where: { $0.name == "token" })?.value {
            return normalizeKey(token)
        }
        return nil
    }

    /// Loads the cached license. Rejects legacy `sg1.*` shared tokens outright, and if
    /// `expectedMachineHash` is provided and doesn't match, treats the license as unlicensed
    /// (e.g. a config copied to a different Mac).
    public func load(expectedMachineHash: String? = nil) -> StoredLicense? {
        guard let data = try? Data(contentsOf: storageURL) else { return nil }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let license = try? decoder.decode(StoredLicense.self, from: data) else { return nil }

        if Self.isLegacyInterimToken(license.activationToken) {
            return nil
        }
        if let expectedMachineHash, license.machineHash != expectedMachineHash {
            return nil
        }
        return license
    }

    /// True if a v1.3.1 legacy shared-license file exists on disk, so the UI can surface a
    /// clean retirement message instead of silently treating the user as never-licensed.
    public var hasRetiredInterimLicense: Bool {
        fileManager.fileExists(atPath: legacyInterimTokenURL.path)
    }

    public func save(_ license: StoredLicense) throws {
        let dir = storageURL.deletingLastPathComponent()
        try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(license)

        let tempURL = dir.appendingPathComponent(".license-\(UUID().uuidString).tmp")
        try data.write(to: tempURL, options: .atomic)
        try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)
        if fileManager.fileExists(atPath: storageURL.path) {
            _ = try fileManager.replaceItemAt(storageURL, withItemAt: tempURL)
        } else {
            try fileManager.moveItem(at: tempURL, to: storageURL)
        }
        try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storageURL.path)
    }

    public func clear() {
        try? fileManager.removeItem(at: storageURL)
    }

    /// True if a cached license exists and matches `forMachineHash`. This is the offline-grace
    /// check used by the app at launch: we don't require a network round trip to stay licensed.
    public func isLicensed(forMachineHash: String) -> Bool {
        load(expectedMachineHash: forMachineHash) != nil
    }
}

/// Pure, unit-testable gating and feed-parameter logic used by SPUUpdaterDelegate.
public struct SparkleUpdateGate: Sendable {
    public let licenseStore: LicenseStore
    public let machineHash: String

    public init(licenseStore: LicenseStore = LicenseStore(), machineHash: String = MachineIdentity.currentMachineHash()) {
        self.licenseStore = licenseStore
        self.machineHash = machineHash
    }

    public var currentLicense: StoredLicense? {
        licenseStore.load(expectedMachineHash: machineHash)
    }

    public var hasValidLicense: Bool {
        currentLicense != nil
    }

    /// Free/unlicensed copies must not check for updates or show update prompts.
    public func shouldAllowUpdateChecks() -> Bool {
        hasValidLicense
    }

    /// Attaches the buyer's license key + machine hash to Sparkle's appcast request so the
    /// server returns a signed download enclosure URL. Never includes skill data or analytics.
    public func feedParameters() -> [[String: String]] {
        guard let lic = currentLicense else { return [] }
        return [
            ["key": "key", "value": lic.licenseKey],
            ["key": "machine", "value": lic.machineHash],
        ]
    }
}
