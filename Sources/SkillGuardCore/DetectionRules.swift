import Foundation

public struct RegexRule: Codable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let category: FindingCategory
    public let severity: RiskSeverity
    public let pattern: String
    public let caseInsensitive: Bool
    public let explanation: String

    enum CodingKeys: String, CodingKey {
        case id
        case title
        case category
        case severity
        case pattern
        case caseInsensitive = "case_insensitive"
        case explanation
    }

    public init(
        id: String,
        title: String,
        category: FindingCategory,
        severity: RiskSeverity,
        pattern: String,
        caseInsensitive: Bool = true,
        explanation: String
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.severity = severity
        self.pattern = pattern
        self.caseInsensitive = caseInsensitive
        self.explanation = explanation
    }
}

public struct IndicatorDetails: Codable, Sendable, Equatable {
    public let title: String?
    public let explanation: String?
    public let source: String?
    public let sourceURL: String?
    public let category: String?

    enum CodingKeys: String, CodingKey {
        case title, explanation, source, category
        case sourceURL = "source_url"
    }

    public func findingExplanation(fallback: String) -> String {
        var text = Self.clean(explanation) ?? fallback
        if let source = Self.clean(source) {
            text += " Source: \(source)"
            if let url = Self.clean(sourceURL) { text += " (\(url))" }
            text += "."
        } else if let url = Self.clean(sourceURL) {
            text += " Source: \(url)."
        }
        return text
    }

    public static func clean(_ value: String?) -> String? {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
        return value
    }

    public var findingCategory: FindingCategory {
        category.flatMap { FindingCategory(rawValue: $0) } ?? .reportedMalicious
    }
}

public struct CatalogHashEntry: Codable, Sendable, Equatable {
    public let name: String
    public let source: String
    public let scannedAt: String
    public let findingsCount: Int
    public let remoteFetch: Bool

    enum CodingKeys: String, CodingKey {
        case name, source
        case scannedAt = "scanned_at"
        case findingsCount = "findings"
        case remoteFetch = "remote_fetch"
    }

    public init(name: String = "", source: String = "", scannedAt: String, findingsCount: Int, remoteFetch: Bool) {
        self.name = name
        self.source = source
        self.scannedAt = scannedAt
        self.findingsCount = findingsCount
        self.remoteFetch = remoteFetch
    }

    public init(from decoder: Decoder) throws {
        if var compact = try? decoder.unkeyedContainer() {
            self.name = ""
            self.source = ""
            self.scannedAt = try compact.decode(String.self)
            self.findingsCount = try compact.decode(Int.self)
            self.remoteFetch = try compact.decode(Bool.self)
        } else {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
            self.source = try c.decodeIfPresent(String.self, forKey: .source) ?? ""
            self.scannedAt = try c.decode(String.self, forKey: .scannedAt)
            self.findingsCount = try c.decode(Int.self, forKey: .findingsCount)
            self.remoteFetch = try c.decode(Bool.self, forKey: .remoteFetch)
        }
    }
}

public struct RuleSet: Codable, Sendable, Equatable {
    public static let supportedSchemaVersion = 1

    public let schemaVersion: Int
    public let rulesVersion: Int
    public let generatedAt: String
    public let knownMaliciousSHA256: [String: String]
    public let knownMaliciousHelperPackages: Set<String>
    public let regexRules: [RegexRule]
    public let knownMaliciousHelperPackageDetails: [String: IndicatorDetails]
    public let knownMaliciousSHA256Details: [String: IndicatorDetails]
    /// Optional backward-compatible map of canonical folder SHA-256 -> catalog scan metadata.
    /// Older v1.4/v1.4.1 clients ignore this key cleanly.
    public let knownCatalogHashes: [String: CatalogHashEntry]?
    /// Optional context-aware matching. Older clients ignore this key.
    public let precisionFilter: Bool?
    /// Hashed skill names and sampled SKILL.md lines, used only to report changed versions.
    public let catalogIdentities: [String: [CatalogIdentityRecord]]?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case rulesVersion = "rules_version"
        case generatedAt = "generated_at"
        case knownMaliciousSHA256 = "known_malicious_sha256"
        case knownMaliciousHelperPackages = "known_malicious_helper_packages"
        case regexRules = "regex_rules"
        case knownMaliciousHelperPackageDetails = "known_malicious_helper_package_details"
        case knownMaliciousSHA256Details = "known_malicious_sha256_details"
        case knownCatalogHashes = "known_catalog_hashes"
        case precisionFilter = "precision_filter"
        case catalogIdentities = "catalog_identities"
    }

    public init(
        schemaVersion: Int = RuleSet.supportedSchemaVersion,
        rulesVersion: Int,
        generatedAt: String,
        knownMaliciousSHA256: [String: String],
        knownMaliciousHelperPackages: Set<String>,
        regexRules: [RegexRule],
        knownMaliciousHelperPackageDetails: [String: IndicatorDetails] = [:],
        knownMaliciousSHA256Details: [String: IndicatorDetails] = [:],
        knownCatalogHashes: [String: CatalogHashEntry]? = nil,
        precisionFilter: Bool? = nil,
        catalogIdentities: [String: [CatalogIdentityRecord]]? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.rulesVersion = rulesVersion
        self.generatedAt = generatedAt
        self.knownMaliciousSHA256 = knownMaliciousSHA256
        self.knownMaliciousHelperPackages = knownMaliciousHelperPackages
        self.regexRules = regexRules
        self.knownMaliciousHelperPackageDetails = knownMaliciousHelperPackageDetails
        self.knownMaliciousSHA256Details = knownMaliciousSHA256Details
        self.knownCatalogHashes = knownCatalogHashes
        self.precisionFilter = precisionFilter
        self.catalogIdentities = catalogIdentities
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        guard schemaVersion == Self.supportedSchemaVersion else {
            throw DecodingError.dataCorruptedError(
                forKey: .schemaVersion,
                in: container,
                debugDescription: "Unsupported rules schema_version \(schemaVersion)"
            )
        }
        let rulesVersion = try container.decode(Int.self, forKey: .rulesVersion)
        guard rulesVersion >= 1 else {
            throw DecodingError.dataCorruptedError(
                forKey: .rulesVersion,
                in: container,
                debugDescription: "rules_version must be >= 1"
            )
        }
        self.schemaVersion = schemaVersion
        self.rulesVersion = rulesVersion
        self.generatedAt = try container.decode(String.self, forKey: .generatedAt)
        self.knownMaliciousSHA256 = try container.decode([String: String].self, forKey: .knownMaliciousSHA256)
        let pkgList = try container.decode([String].self, forKey: .knownMaliciousHelperPackages)
        self.knownMaliciousHelperPackages = Set(pkgList)
        self.regexRules = try container.decode([RegexRule].self, forKey: .regexRules)
        // Optional display metadata must never prevent an otherwise valid rules feed from loading.
        self.knownMaliciousHelperPackageDetails = (try? container.decodeIfPresent([String: IndicatorDetails].self, forKey: .knownMaliciousHelperPackageDetails)) ?? [:]
        self.knownMaliciousSHA256Details = (try? container.decodeIfPresent([String: IndicatorDetails].self, forKey: .knownMaliciousSHA256Details)) ?? [:]
        self.precisionFilter = (try? container.decodeIfPresent(Bool.self, forKey: .precisionFilter)) ?? nil
        self.catalogIdentities = (try? container.decodeIfPresent([String: [CatalogIdentityRecord]].self, forKey: .catalogIdentities)) ?? nil
        self.knownCatalogHashes = (try? container.decodeIfPresent([String: CatalogHashEntry].self, forKey: .knownCatalogHashes)) ?? nil
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(rulesVersion, forKey: .rulesVersion)
        try container.encode(generatedAt, forKey: .generatedAt)
        try container.encode(knownMaliciousSHA256, forKey: .knownMaliciousSHA256)
        try container.encode(knownMaliciousHelperPackages.sorted(), forKey: .knownMaliciousHelperPackages)
        try container.encode(regexRules, forKey: .regexRules)
        if !knownMaliciousHelperPackageDetails.isEmpty {
            try container.encode(knownMaliciousHelperPackageDetails, forKey: .knownMaliciousHelperPackageDetails)
        }
        if !knownMaliciousSHA256Details.isEmpty {
            try container.encode(knownMaliciousSHA256Details, forKey: .knownMaliciousSHA256Details)
        }
        if let catalogIdentities = catalogIdentities, !catalogIdentities.isEmpty {
            try container.encode(catalogIdentities, forKey: .catalogIdentities)
        }
        if let precisionFilter = precisionFilter {
            try container.encode(precisionFilter, forKey: .precisionFilter)
        }
        if let hashes = knownCatalogHashes, !hashes.isEmpty {
            try container.encode(hashes, forKey: .knownCatalogHashes)
        }
    }

    public static func decode(from data: Data) throws -> RuleSet {
        try JSONDecoder().decode(RuleSet.self, from: data)
    }
}

private final class RulesBundleAnchor {}

public enum DetectionRules {
    /// Loads the bundled fallback rules.json from the app or SwiftPM resource bundle.
    public static let bundledRuleSet: RuleSet = {
        guard let url = bundledRulesURL(),
              let data = try? Data(contentsOf: url),
              let decoded = try? RuleSet.decode(from: data) else {
            preconditionFailure("Missing or invalid bundled rules.json resource.")
        }
        return decoded
    }()

    public static func bundledRulesURL() -> URL? {
        #if SWIFT_PACKAGE
        if let url = Bundle.module.url(forResource: "rules", withExtension: "json") {
            return url
        }
        if let url = Bundle.module.url(forResource: "rules", withExtension: "json", subdirectory: "Resources") {
            return url
        }
        #endif
        if let url = Bundle.main.url(forResource: "rules", withExtension: "json") {
            return url
        }
        let anchorBundle = Bundle(for: RulesBundleAnchor.self)
        if let url = anchorBundle.url(forResource: "rules", withExtension: "json") {
            return url
        }
        return nil
    }

    public static var knownMaliciousSHA256: [String: String] {
        bundledRuleSet.knownMaliciousSHA256
    }

    public static var knownMaliciousHelperPackages: Set<String> {
        bundledRuleSet.knownMaliciousHelperPackages
    }

    public static var allRules: [RegexRule] {
        bundledRuleSet.regexRules
    }
}
