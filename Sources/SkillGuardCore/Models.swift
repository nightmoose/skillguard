import Foundation

public enum RiskSeverity: String, Codable, CaseIterable, Comparable, Sendable {
    case clean = "Clean"
    case low = "Low"
    case medium = "Medium"
    case high = "High"
    case critical = "Critical"

    public var rank: Int {
        switch self {
        case .clean: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }

    public var baseScore: Int {
        switch self {
        case .clean: return 0
        case .low: return 15
        case .medium: return 35
        case .high: return 65
        case .critical: return 90
        }
    }

    public var displayName: String {
        self == .clean ? "No findings" : rawValue
    }

    public static func < (lhs: RiskSeverity, rhs: RiskSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum FindingCategory: String, Codable, CaseIterable, Sendable {
    case leaderboardCoup = "LeaderboardCoup Campaign"
    case credentialHarvesting = "Credential Harvesting"
    case hiddenExfiltration = "Hidden Exfiltration"
    case obfuscationAndPersistence = "Obfuscation & Persistence"
    case promptInjection = "Prompt Injection & Stealth"
    case structuralAnomaly = "Structural Anomaly"
    case reportedMalicious = "Reported Malicious Content"
}

public enum SkillSource: String, Codable, CaseIterable, Identifiable, Sendable {
    case claudeCode = "Claude Code"
    case cursor = "Cursor"
    case codex = "Codex"
    case agents = ".agents"
    case openClaw = "OpenClaw"
    case skillsSh = "skills.sh"
    case lmStudio = "LM Studio"
    case windsurf = "Windsurf"
    case cline = "Cline"
    case claudeDesktop = "Claude Desktop"
    case mcpConfig = "MCP Config"
    case custom = "Custom Folder"

    public var id: String { rawValue }

    /// SF Symbol shown next to this source in the menu bar UI.
    public var symbolName: String {
        switch self {
        case .claudeCode: return "terminal"
        case .cursor: return "cursorarrow.rays"
        case .codex: return "chevron.left.forwardslash.chevron.right"
        case .agents: return "person.2"
        case .openClaw: return "pawprint"
        case .skillsSh: return "shippingbox"
        case .lmStudio: return "cpu"
        case .windsurf: return "wind"
        case .cline: return "wrench.and.screwdriver"
        case .claudeDesktop: return "desktopcomputer"
        case .mcpConfig: return "network"
        case .custom: return "folder"
        }
    }
}

public struct MonitoredFolder: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let source: SkillSource
    public let path: String
    public var enabled: Bool

    public init(source: SkillSource, path: String, enabled: Bool = true) {
        self.id = "\(source.rawValue)::\(path)"
        self.source = source
        self.path = path
        self.enabled = enabled
    }

    public var expandedPath: String {
        (path as NSString).expandingTildeInPath
    }
}

public struct DiscoveredSkill: Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let source: SkillSource
    public let path: String
    public let isDirectory: Bool

    public init(name: String, source: SkillSource, path: String, isDirectory: Bool) {
        self.id = path
        self.name = name
        self.source = source
        self.path = path
        self.isDirectory = isDirectory
    }
}

public struct SkillFinding: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let ruleID: String
    public let title: String
    public let category: FindingCategory
    public let severity: RiskSeverity
    public let filePath: String
    public let relativeFilePath: String
    public let lineNumber: Int?
    public let explanation: String
    public let snippet: String

    public init(
        ruleID: String,
        title: String,
        category: FindingCategory,
        severity: RiskSeverity,
        filePath: String,
        relativeFilePath: String,
        lineNumber: Int?,
        explanation: String,
        snippet: String
    ) {
        self.id = "\(ruleID)::\(filePath)::\(lineNumber ?? 0)::\(snippet.prefix(32))"
        self.ruleID = ruleID
        self.title = title
        self.category = category
        self.severity = severity
        self.filePath = filePath
        self.relativeFilePath = relativeFilePath
        self.lineNumber = lineNumber
        self.explanation = explanation
        self.snippet = snippet
    }
}

public struct RemoteFetchIndicator: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let patternID: String
    public let title: String
    public let relativeFilePath: String
    public let lineNumber: Int
    public let snippet: String

    public init(
        patternID: String,
        title: String,
        relativeFilePath: String,
        lineNumber: Int,
        snippet: String
    ) {
        self.id = "\(patternID)::\(relativeFilePath)::\(lineNumber)"
        self.patternID = patternID
        self.title = title
        self.relativeFilePath = relativeFilePath
        self.lineNumber = lineNumber
        self.snippet = snippet
    }
}

public struct CatalogMatch: Codable, Hashable, Sendable {
    public let name: String
    public let source: String
    public let scannedAt: String
    public let findingsCount: Int
    public let remoteFetch: Bool
    public let differs: Bool?

    public init(
        name: String,
        source: String,
        scannedAt: String,
        findingsCount: Int,
        remoteFetch: Bool,
        differs: Bool? = nil
    ) {
        self.name = name
        self.source = source
        self.scannedAt = scannedAt
        self.findingsCount = findingsCount
        self.remoteFetch = remoteFetch
        self.differs = differs
    }

    public var displayText: String {
        differs == true
            ? "Differs from the version scanned on \(scannedAt)"
            : "Matches the version scanned on \(scannedAt)"
    }
}

public struct SkillScanResult: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let source: SkillSource
    public let path: String
    public let isDirectory: Bool
    public let filesScanned: Int
    public let severity: RiskSeverity
    public let riskScore: Int
    public let findings: [SkillFinding]
    public let scannedAt: Date
    public let canonicalHash: String?
    public let remoteFetchDetected: Bool
    public let remoteFetchIndicators: [RemoteFetchIndicator]
    public let catalogMatch: CatalogMatch?

    public init(
        name: String,
        source: SkillSource,
        path: String,
        isDirectory: Bool,
        filesScanned: Int,
        severity: RiskSeverity,
        riskScore: Int,
        findings: [SkillFinding],
        scannedAt: Date = Date(),
        canonicalHash: String? = nil,
        remoteFetchDetected: Bool = false,
        remoteFetchIndicators: [RemoteFetchIndicator] = [],
        catalogMatch: CatalogMatch? = nil
    ) {
        self.id = path
        self.name = name
        self.source = source
        self.path = path
        self.isDirectory = isDirectory
        self.filesScanned = filesScanned
        self.severity = severity
        self.riskScore = riskScore
        self.findings = findings
        self.scannedAt = scannedAt
        self.canonicalHash = canonicalHash
        self.remoteFetchDetected = remoteFetchDetected
        self.remoteFetchIndicators = remoteFetchIndicators
        self.catalogMatch = catalogMatch
    }
}

public struct ScanReport: Codable, Sendable {
    public let scannedAt: Date
    public let monitoredFolders: [MonitoredFolder]
    public let skills: [SkillScanResult]

    public init(scannedAt: Date = Date(), monitoredFolders: [MonitoredFolder], skills: [SkillScanResult]) {
        self.scannedAt = scannedAt
        self.monitoredFolders = monitoredFolders
        self.skills = skills
    }

    public var totalSkills: Int { skills.count }
    public var criticalCount: Int { skills.filter { $0.severity == .critical }.count }
    public var highCount: Int { skills.filter { $0.severity == .high }.count }
    public var mediumCount: Int { skills.filter { $0.severity == .medium }.count }
    public var lowCount: Int { skills.filter { $0.severity == .low }.count }
    public var cleanCount: Int { skills.filter { $0.severity == .clean }.count }
    public var flaggedCount: Int { skills.filter { $0.severity != .clean }.count }

    public var highestSeverity: RiskSeverity {
        skills.map(\.severity).max() ?? .clean
    }
}

public struct QuarantinedSkill: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let source: SkillSource
    public let originalPath: String
    public let quarantinedItemPath: String
    public let isDirectory: Bool
    public let severity: RiskSeverity
    public let riskScore: Int
    public let findingCount: Int
    public let summary: String
    public let quarantinedAt: Date

    public init(
        id: String,
        name: String,
        source: SkillSource,
        originalPath: String,
        quarantinedItemPath: String,
        isDirectory: Bool,
        severity: RiskSeverity,
        riskScore: Int,
        findingCount: Int,
        summary: String,
        quarantinedAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.source = source
        self.originalPath = originalPath
        self.quarantinedItemPath = quarantinedItemPath
        self.isDirectory = isDirectory
        self.severity = severity
        self.riskScore = riskScore
        self.findingCount = findingCount
        self.summary = summary
        self.quarantinedAt = quarantinedAt
    }
}
