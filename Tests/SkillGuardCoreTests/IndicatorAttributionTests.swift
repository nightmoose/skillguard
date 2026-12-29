import CryptoKit
import Foundation
import XCTest
#if canImport(SkillGuardCore)
@testable import SkillGuardCore
#endif

final class IndicatorAttributionTests: XCTestCase {
    func testPackageAndHashFindingsUseTheirOwnSourcesAndNeutralFallback() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for name in ["oxc-tsconfig", "bitget-wallet-skill", "legacy-package"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent("node_modules/\(name)"), withIntermediateDirectories: true)
        }
        try Data(#"{"name":"fixture"}"#.utf8).write(to: dir.appendingPathComponent("package.json"))
        let artifact = Data("harmless attribution fixture".utf8)
        try artifact.write(to: dir.appendingPathComponent("artifact.txt"))
        let digest = SHA256.hash(data: artifact).map { String(format: "%02x", $0) }.joined()

        let original = try Data(contentsOf: XCTUnwrap(DetectionRules.bundledRulesURL()))
        var feed = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
        feed["known_malicious_helper_packages"] = ["oxc-tsconfig", "bitget-wallet-skill", "legacy-package"]
        feed["known_malicious_sha256"] = [digest: "Reported malicious artifact"]
        feed["known_malicious_sha256_details"] = [digest: [
            "title": "Reported Malicious File",
            "source": "Socket",
            "source_url": "https://socket.dev/blog/example"
        ]]
        var details = try XCTUnwrap(feed["known_malicious_helper_package_details"] as? [String: Any])
        details["bitget-wallet-skill"] = [
            "title": "Known Malicious Package",
            "explanation": "GitHub published a malware advisory for this npm package.",
            "source": "GitHub Security Advisory GHSA-ch85-3f4w-x4r6",
            "source_url": "https://github.com/advisories/GHSA-ch85-3f4w-x4r6",
            "category": "Reported Malicious Content"
        ]
        feed["known_malicious_helper_package_details"] = details

        let skill = DiscoveredSkill(name: "fixture", source: .custom, path: dir.path, isDirectory: true)
        let decoded = try RuleSet.decode(from: JSONSerialization.data(withJSONObject: feed))
        XCTAssertEqual(try RuleSet.decode(from: JSONEncoder().encode(decoded)), decoded)
        let findings = SkillScanner(ruleSet: decoded).scanSkill(skill).findings

        let bitget = try XCTUnwrap(findings.first { $0.relativeFilePath == "node_modules/bitget-wallet-skill" })
        XCTAssertEqual(bitget.title, "Known Malicious Package (bitget-wallet-skill)")
        XCTAssertEqual(bitget.category, .reportedMalicious)
        XCTAssertEqual(bitget.ruleID, "LC-002")
        XCTAssertTrue(bitget.explanation.contains("GHSA-ch85-3f4w-x4r6"))
        XCTAssertFalse(bitget.explanation.contains("JFrog"))

        let jfrog = try XCTUnwrap(findings.first { $0.relativeFilePath == "node_modules/oxc-tsconfig" })
        XCTAssertEqual(jfrog.title, "Known LeaderboardCoup Helper Package (oxc-tsconfig)")
        XCTAssertTrue(jfrog.explanation.contains("JFrog Security Research"))

        let hash = try XCTUnwrap(findings.first { $0.ruleID == "LC-006" })
        XCTAssertEqual(hash.title, "Reported Malicious File")
        XCTAssertTrue(hash.explanation.contains("Socket"))

        // Older feeds have no attribution metadata and must still detect the same packages.
        feed.removeValue(forKey: "known_malicious_helper_package_details")
        feed.removeValue(forKey: "known_malicious_sha256_details")
        let legacy = try RuleSet.decode(from: JSONSerialization.data(withJSONObject: feed))
        let legacyFindings = SkillScanner(ruleSet: legacy).scanSkill(skill).findings
        for name in ["oxc-tsconfig", "bitget-wallet-skill", "legacy-package"] {
            let finding = try XCTUnwrap(legacyFindings.first { $0.relativeFilePath == "node_modules/\(name)" })
            XCTAssertEqual(finding.title, "Known Malicious Package (\(name))")
            XCTAssertEqual(finding.category, .reportedMalicious)
            XCTAssertFalse(finding.explanation.contains("JFrog"))
        }
        let legacyHash = try XCTUnwrap(legacyFindings.first { $0.ruleID == "LC-006" })
        XCTAssertFalse(legacyHash.title.contains("LeaderboardCoup"))
    }
}
