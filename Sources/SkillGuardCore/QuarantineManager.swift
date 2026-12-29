import Foundation

public enum QuarantineError: Error, LocalizedError, Sendable {
    case itemNotFound(String)
    case destinationAlreadyExists(String)
    case manifestMissing(String)

    public var errorDescription: String? {
        switch self {
        case .itemNotFound(let path):
            return "Skill not found at \(path)"
        case .destinationAlreadyExists(let path):
            return "Cannot restore: a file or folder already exists at \(path)"
        case .manifestMissing(let id):
            return "Quarantine manifest missing for \(id)"
        }
    }
}

public struct QuarantineManager: Sendable {
    public let quarantineRoot: URL

    public init(quarantineRoot: URL? = nil) {
        if let root = quarantineRoot {
            self.quarantineRoot = root
        } else {
            let home = FileManager.default.homeDirectoryForCurrentUser
            self.quarantineRoot = home.appendingPathComponent(".skillguard/quarantine", isDirectory: true)
        }
    }

    /// Moves a flagged skill out of its active folder into ~/.skillguard/quarantine/<uuid>/ with a manifest.json.
    /// Zero destructive deletion — can be restored verbatim with one click.
    public func quarantine(skill: SkillScanResult) throws -> QuarantinedSkill {
        let fm = FileManager.default
        let sourceURL = URL(fileURLWithPath: skill.path)
        guard fm.fileExists(atPath: sourceURL.path) else {
            throw QuarantineError.itemNotFound(skill.path)
        }

        try fm.createDirectory(at: quarantineRoot, withIntermediateDirectories: true)

        let id = UUID().uuidString.lowercased()
        let entryDir = quarantineRoot.appendingPathComponent(id, isDirectory: true)
        try fm.createDirectory(at: entryDir, withIntermediateDirectories: true)

        let payloadName = sourceURL.lastPathComponent
        let payloadDest = entryDir.appendingPathComponent(payloadName)
        try fm.moveItem(at: sourceURL, to: payloadDest)

        let topRuleTitles = Array(Set(skill.findings.map(\.title))).sorted().prefix(3).joined(separator: "; ")
        let summary = topRuleTitles.isEmpty ? "Manually quarantined by user" : topRuleTitles

        let record = QuarantinedSkill(
            id: id,
            name: skill.name,
            source: skill.source,
            originalPath: skill.path,
            quarantinedItemPath: payloadDest.path,
            isDirectory: skill.isDirectory,
            severity: skill.severity,
            riskScore: skill.riskScore,
            findingCount: skill.findings.count,
            summary: summary,
            quarantinedAt: Date()
        )

        let manifestURL = entryDir.appendingPathComponent("manifest.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(record)
        try data.write(to: manifestURL, options: .atomic)

        return record
    }

    /// Restores a quarantined skill back to its exact original path and removes the quarantine entry folder.
    public func restore(quarantinedID: String) throws -> QuarantinedSkill {
        let fm = FileManager.default
        let entryDir = quarantineRoot.appendingPathComponent(quarantinedID, isDirectory: true)
        let manifestURL = entryDir.appendingPathComponent("manifest.json")

        guard fm.fileExists(atPath: manifestURL.path) else {
            throw QuarantineError.manifestMissing(quarantinedID)
        }

        let data = try Data(contentsOf: manifestURL)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let record = try decoder.decode(QuarantinedSkill.self, from: data)

        let payloadURL = URL(fileURLWithPath: record.quarantinedItemPath)
        let originalURL = URL(fileURLWithPath: record.originalPath)

        guard fm.fileExists(atPath: payloadURL.path) else {
            throw QuarantineError.itemNotFound(payloadURL.path)
        }
        guard !fm.fileExists(atPath: originalURL.path) else {
            throw QuarantineError.destinationAlreadyExists(originalURL.path)
        }

        try fm.createDirectory(at: originalURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.moveItem(at: payloadURL, to: originalURL)
        try? fm.removeItem(at: entryDir)

        return record
    }

    public func listQuarantined() -> [QuarantinedSkill] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: quarantineRoot, includingPropertiesForKeys: nil) else {
            return []
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        var items: [QuarantinedSkill] = []
        for entry in entries {
            let manifestURL = entry.appendingPathComponent("manifest.json")
            guard let data = try? Data(contentsOf: manifestURL),
                  let record = try? decoder.decode(QuarantinedSkill.self, from: data) else {
                continue
            }
            items.append(record)
        }

        return items.sorted { $0.quarantinedAt > $1.quarantinedAt }
    }
}
