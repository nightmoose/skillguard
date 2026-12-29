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

public struct RuleSet: Codable, Sendable, Equatable {
    public static let supportedSchemaVersion = 1

    public let schemaVersion: Int
    public let rulesVersion: Int
    public let generatedAt: String
    public let knownMaliciousSHA256: [String: String]
    public let knownMaliciousHelperPackages: Set<String>
    public let regexRules: [RegexRule]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case rulesVersion = "rules_version"
        case generatedAt = "generated_at"
        case knownMaliciousSHA256 = "known_malicious_sha256"
        case knownMaliciousHelperPackages = "known_malicious_helper_packages"
        case regexRules = "regex_rules"
    }

    public init(
        schemaVersion: Int = RuleSet.supportedSchemaVersion,
        rulesVersion: Int,
        generatedAt: String,
        knownMaliciousSHA256: [String: String],
        knownMaliciousHelperPackages: Set<String>,
        regexRules: [RegexRule]
    ) {
        self.schemaVersion = schemaVersion
        self.rulesVersion = rulesVersion
        self.generatedAt = generatedAt
        self.knownMaliciousSHA256 = knownMaliciousSHA256
        self.knownMaliciousHelperPackages = knownMaliciousHelperPackages
        self.regexRules = regexRules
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
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(rulesVersion, forKey: .rulesVersion)
        try container.encode(generatedAt, forKey: .generatedAt)
        try container.encode(knownMaliciousSHA256, forKey: .knownMaliciousSHA256)
        try container.encode(knownMaliciousHelperPackages.sorted(), forKey: .knownMaliciousHelperPackages)
        try container.encode(regexRules, forKey: .regexRules)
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
