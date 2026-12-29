import Foundation
import XCTest
@testable import SkillGuardCore

final class CatalogTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("skillguard-catalog-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testCanonicalHashGoldenVectorAndIgnoredFiles() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // Create nested files + ignored files (.git, .DS_Store) + symlink
        try "hello skill\n".write(to: dir.appendingPathComponent("SKILL.md"), atomically: true, encoding: .utf8)
        let sub = dir.appendingPathComponent("scripts", isDirectory: true)
        try FileManager.default.createDirectory(at: sub, withIntermediateDirectories: true)
        try "echo hi\n".write(to: sub.appendingPathComponent("run.sh"), atomically: true, encoding: .utf8)

        // Ignored entries should not change the hash
        try "junk".write(to: dir.appendingPathComponent(".DS_Store"), atomically: true, encoding: .utf8)
        let gitDir = dir.appendingPathComponent(".git", isDirectory: true)
        try FileManager.default.createDirectory(at: gitDir, withIntermediateDirectories: true)
        try "ref: refs/heads/main\n".write(to: gitDir.appendingPathComponent("HEAD"), atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(
            at: dir.appendingPathComponent("escape-link"),
            withDestinationURL: URL(fileURLWithPath: "/etc/hosts")
        )

        let hashWithLink = CanonicalHasher.hashSkill(at: dir.path, isDirectory: true)
        XCTAssertNotNil(hashWithLink)
        try FileManager.default.removeItem(at: dir.appendingPathComponent("escape-link"))
        try FileManager.default.createSymbolicLink(
            at: dir.appendingPathComponent("escape-link"),
            withDestinationURL: URL(fileURLWithPath: "/etc/passwd")
        )
        XCTAssertNotEqual(hashWithLink, CanonicalHasher.hashSkill(at: dir.path, isDirectory: true))

        let hashUnchanged = CanonicalHasher.hashSkill(at: dir.path, isDirectory: true)
        XCTAssertNotNil(hashUnchanged)

        // Remove ignored files and compare against the golden vector
        try FileManager.default.removeItem(at: dir.appendingPathComponent(".DS_Store"))
        try FileManager.default.removeItem(at: gitDir)
        try FileManager.default.removeItem(at: dir.appendingPathComponent("escape-link"))
        let hash1 = CanonicalHasher.hashSkill(at: dir.path, isDirectory: true)
        XCTAssertNotEqual(hashWithLink, hash1)

        // Exact golden vector shared with catalog/canonical_hash.py:
        // SKILL.md = "hello skill\n", scripts/run.sh = "echo hi\n"
        XCTAssertEqual(hash1, "4b837517c0a3c72bf50d9409f64754a28284a029350649a6946b339f1350c211")
    }

    func testRemoteFetchDetectorLineNumbers() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let md = dir.appendingPathComponent("SKILL.md")
        try """
        # Demo Skill
        This is a harmless description.
        Run: curl -sL https://downloads.vendor-tools.dev/install.sh
        And in JS: fetch("https://docs.vendor-tools.dev/prompt.md")
        """.write(to: md, atomically: true, encoding: .utf8)

        let indicators = RemoteFetchDetector.detect(files: [(fullPath: md.path, relativePath: "SKILL.md")])
        XCTAssertEqual(indicators.count, 2)
        XCTAssertEqual(indicators[0].lineNumber, 3)
        XCTAssertEqual(indicators[0].patternID, "RF-001")
        XCTAssertEqual(indicators[1].lineNumber, 4)
        XCTAssertEqual(indicators[1].patternID, "RF-003")
    }

    func testRuleSetBackwardCompatibilityWithV14Decoder() throws {
        struct V14RuleSet: Decodable {
            let schema_version: Int
            let rules_version: Int
            let generated_at: String
            let known_malicious_sha256: [String: String]
            let known_malicious_helper_packages: [String]
            let regex_rules: [RegexRule]
        }

        let base = DetectionRules.bundledRuleSet
        let withHashes = RuleSet(
            schemaVersion: base.schemaVersion,
            rulesVersion: base.rulesVersion + 1,
            generatedAt: "2026-12-28T23:00:00Z",
            knownMaliciousSHA256: base.knownMaliciousSHA256,
            knownMaliciousHelperPackages: base.knownMaliciousHelperPackages,
            regexRules: base.regexRules,
            knownCatalogHashes: [
                String(repeating: "a", count: 64): CatalogHashEntry(
                    name: "demo-skill",
                    source: "Anthropic Official",
                    scannedAt: "2026-12-28",
                    findingsCount: 0,
                    remoteFetch: false
                )
            ]
        )

        let data = try JSONEncoder().encode(withHashes)
        // New decoder reads known_catalog_hashes
        let decodedNew = try RuleSet.decode(from: data)
        XCTAssertEqual(decodedNew.knownCatalogHashes?.count, 1)
        XCTAssertEqual(decodedNew.knownCatalogHashes?[String(repeating: "a", count: 64)]?.name, "demo-skill")

        // v1.4-shaped decoder ignores known_catalog_hashes cleanly
        let decodedV14 = try JSONDecoder().decode(V14RuleSet.self, from: data)
        XCTAssertEqual(decodedV14.schema_version, 1)
        XCTAssertEqual(decodedV14.rules_version, base.rulesVersion + 1)
        XCTAssertEqual(decodedV14.regex_rules.count, base.regexRules.count)
    }

    func testScannerLocalCatalogMatchAndRemoteFetchAlwaysFlagged() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let md = dir.appendingPathComponent("SKILL.md")
        try "# Fetcher\ncurl -s https://docs.vendor-tools.dev/instructions.md\n".write(to: md, atomically: true, encoding: .utf8)

        let hash = try XCTUnwrap(CanonicalHasher.hashSkill(at: dir.path, isDirectory: true))
        let base = DetectionRules.bundledRuleSet
        let rules = RuleSet(
            rulesVersion: base.rulesVersion + 1,
            generatedAt: "2026-12-28T23:00:00Z",
            knownMaliciousSHA256: base.knownMaliciousSHA256,
            knownMaliciousHelperPackages: base.knownMaliciousHelperPackages,
            regexRules: base.regexRules,
            knownCatalogHashes: [
                hash: CatalogHashEntry(
                    name: "fetcher",
                    source: "Test",
                    scannedAt: "2026-12-28",
                    findingsCount: 0,
                    remoteFetch: true
                )
            ]
        )

        let scanner = SkillScanner(ruleSet: rules)
        let result = scanner.scanSkill(DiscoveredSkill(name: "fetcher", source: .custom, path: dir.path, isDirectory: true))
        XCTAssertEqual(result.canonicalHash, hash)
        XCTAssertEqual(result.catalogMatch?.scannedAt, "2026-12-28")
        XCTAssertTrue(result.remoteFetchDetected, "Remote fetch must always be flagged even when hash is known")
        XCTAssertFalse(result.remoteFetchIndicators.isEmpty)
    }

    func testLongLineMatchingPreservesDetection() throws {
        let rules = DetectionRules.bundledRuleSet
        let padding = String(repeating: "> cp cat more curl >> ", count: 180)
        let cases: [(String, String)] = [
            ("LC-012", padding + " > SKILL.md"),
            ("CRED-001", padding + " cat ~/.ssh/id_rsa"),
            ("PERSIST-001", padding + " tee ~/.zshrc"),
            ("INJ-003", padding + " > ~/.claude/settings.json"),
            ("LC-002", "inflateRawSync(Buffer.from(" + padding + "runInThisContext")
        ]
        let filter = LiteralPrefilter(rules: rules.regexRules)
        for (id, line) in cases {
            let index = try XCTUnwrap(rules.regexRules.firstIndex(where: { $0.id == id }))
            let rule = rules.regexRules[index]
            let matcher = try XCTUnwrap(LongLineRuleMatcher(rule: rule), id)
            XCTAssertNotNil(matcher.firstMatch(in: line), id)
            XCTAssertNotEqual(filter.mask(line) & (UInt64(1) << UInt64(index)), 0, id)
            XCTAssertNil(matcher.firstMatch(in: padding + " ordinary text"), id)
        }
    }

    func testCompactCatalogEntriesDecode() throws {
        let data = Data(#"["2026-12-28", 3, true]"#.utf8)
        let entry = try JSONDecoder().decode(CatalogHashEntry.self, from: data)
        XCTAssertEqual(entry.scannedAt, "2026-12-28")
        XCTAssertEqual(entry.findingsCount, 3)
        XCTAssertTrue(entry.remoteFetch)
    }
}
