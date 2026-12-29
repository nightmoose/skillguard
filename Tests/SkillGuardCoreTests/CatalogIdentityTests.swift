import Foundation
import XCTest
@testable import SkillGuardCore

final class CatalogIdentityTests: XCTestCase {
    func testExactChangedAndUnrelatedSkills() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("skillguard-identity-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let md = dir.appendingPathComponent("SKILL.md")
        let original = Data(base64Encoded: "77u/LS0tDQpuYW1lOiAiRGVtby1Ta2lsbCINCmRlc2NyaXB0aW9uOiBleGFtcGxlIGNhZsOpDQotLS0NClN0ZXAgMDogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgMTogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgMjogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgMzogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgNDogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgNTogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgNjogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgNzogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgODogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NClN0ZXAgOTogcmVhZCB0aGUgcHJvamVjdCBjb25maWd1cmF0aW9uIGFuZCBwcmVwYXJlIHRoZSBmaW5hbCByZXBvcnQgZm9yIHJldmlldy4NCg==")!
        try original.write(to: md)
        let hash = try XCTUnwrap(CanonicalHasher.hashSkill(at: dir.path, isDirectory: true))

        let name = "fdcb7097b313"
        let anchors = "0bb03c0c337ae6b33ee258a57a3d43af8112157f90229893"
        let parsed = try XCTUnwrap(CatalogIdentity.features(path: dir.path, isDirectory: true))
        XCTAssertEqual(parsed.name, name)
        XCTAssertEqual(parsed.anchors.sorted().prefix(6).joined(), anchors)

        let base = DetectionRules.bundledRuleSet
        XCTAssertEqual(base.precisionFilter, true)
        let record = try JSONDecoder().decode(CatalogIdentityRecord.self,
            from: Data("[\"2026-12-29\",\"\(anchors)\"]".utf8))
        let rules = RuleSet(
            rulesVersion: 9, generatedAt: base.generatedAt,
            knownMaliciousSHA256: [:], knownMaliciousHelperPackages: [], regexRules: [],
            knownCatalogHashes: [hash: CatalogHashEntry(scannedAt: "2026-12-29", findingsCount: 7, remoteFetch: true)],
            catalogIdentities: [name: [record]]
        )
        let scanner = SkillScanner(ruleSet: try RuleSet.decode(from: JSONEncoder().encode(rules)))
        func scan() -> SkillScanResult {
            scanner.scanSkill(DiscoveredSkill(name: "demo-skill", source: .custom, path: dir.path, isDirectory: true))
        }
        let exact = scan()
        XCTAssertEqual(exact.catalogMatch?.displayText, "Matches the version scanned on 2026-12-29")
        XCTAssertTrue(exact.findings.isEmpty)
        XCTAssertEqual(exact.severity, .clean)
        XCTAssertEqual(exact.severity.displayName, "No findings")

        try Data("changed".utf8).write(to: dir.appendingPathComponent("extra.txt"))
        let changed = scan()
        XCTAssertEqual(changed.catalogMatch?.differs, true)
        XCTAssertEqual(changed.catalogMatch?.displayText, "Differs from the version scanned on 2026-12-29")
        XCTAssertTrue(changed.findings.isEmpty)

        try "---\nname: demo-skill\n---\nThis is a completely unrelated skill that happens to use the same name.\n"
            .write(to: md, atomically: true, encoding: .utf8)
        XCTAssertNil(scan().catalogMatch)

        let renamed = String(decoding: original, as: UTF8.self).replacingOccurrences(of: "Demo-Skill", with: "another-skill")
        try renamed.write(to: md, atomically: true, encoding: .utf8)
        XCTAssertNil(scan().catalogMatch)
    }
}
