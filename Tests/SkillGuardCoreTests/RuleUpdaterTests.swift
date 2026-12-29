import CryptoKit
import Foundation
import XCTest
#if canImport(SkillGuardCore)
@testable import SkillGuardCore
#endif

private final class MockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    static var recordedRequests: [URLRequest] = []
    private static let lock = NSLock()

    static func reset() {
        lock.lock()
        recordedRequests = []
        handler = nil
        lock.unlock()
    }

    static func record(_ request: URLRequest) {
        lock.lock()
        recordedRequests.append(request)
        lock.unlock()
    }

    static func requestsSnapshot() -> [URLRequest] {
        lock.lock()
        let copy = recordedRequests
        lock.unlock()
        return copy
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.record(request)
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class RuleUpdaterTests: XCTestCase {
    private var tempDir: URL!
    private var mockSession: URLSession!

    override func setUpWithError() throws {
        try super.setUpWithError()
        MockURLProtocol.reset()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("skillguard-rule-updater-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        mockSession = URLSession(configuration: config)
    }

    override func tearDownWithError() throws {
        MockURLProtocol.reset()
        try? FileManager.default.removeItem(at: tempDir)
        try super.tearDownWithError()
    }

    private let testCredentials = LicenseCredentials(
        key: "SG-ABCD-EFGH-JKLM-NPQR",
        machineHash: MachineIdentity.hashMachineUUID("RULE-TEST-MAC-1")
    )

    private func makeSignedRules(
        version: Int,
        key: Curve25519.Signing.PrivateKey,
        extraRuleID: String? = nil
    ) throws -> (Data, String, RuleSet) {
        var rules = DetectionRules.bundledRuleSet.regexRules
        if let extraRuleID {
            rules.append(RegexRule(
                id: extraRuleID,
                title: "Dynamic Test Rule \(extraRuleID)",
                category: .hiddenExfiltration,
                severity: .critical,
                pattern: "DYNAMIC_SENTINEL_\(extraRuleID)",
                caseInsensitive: false,
                explanation: "Added dynamically via live rules."
            ))
        }
        let ruleSet = RuleSet(
            schemaVersion: 1,
            rulesVersion: version,
            generatedAt: "2026-12-29T01:00:00Z",
            knownMaliciousSHA256: DetectionRules.bundledRuleSet.knownMaliciousSHA256,
            knownMaliciousHelperPackages: DetectionRules.bundledRuleSet.knownMaliciousHelperPackages,
            regexRules: rules
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(ruleSet)
        let sig = try key.signature(for: data).base64EncodedString()
        return (data, sig, ruleSet)
    }

    func testSignatureVerificationGoodTamperedAndWrongKey() throws {
        let key = Curve25519.Signing.PrivateKey()
        let wrongKey = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let wrongPubB64 = wrongKey.publicKey.rawRepresentation.base64EncodedString()

        let (data, sig, _) = try makeSignedRules(version: 2, key: key)

        // 1. Good signature
        XCTAssertTrue(RuleSignatureVerifier.verify(rulesData: data, signatureBase64: sig, publicKeyBase64: pubB64))

        // 2. Tampered rules JSON
        var tampered = data
        tampered.append(contentsOf: " ".utf8)
        XCTAssertFalse(RuleSignatureVerifier.verify(rulesData: tampered, signatureBase64: sig, publicKeyBase64: pubB64))

        // 3. Wrong public key
        XCTAssertFalse(RuleSignatureVerifier.verify(rulesData: data, signatureBase64: sig, publicKeyBase64: wrongPubB64))
    }

    func testFallbackOrderFreshThenCachedThenBundled() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let rulesURL = URL(string: "https://example.test/rules.json")!
        let sigURL = URL(string: "https://example.test/rules.json.sig")!
        let updater = RuleUpdater(
            rulesURL: rulesURL,
            signatureURL: sigURL,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )

        // Step A: No cache + server offline -> falls back to bundled
        MockURLProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        let offlineInitial = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(offlineInitial.source, .bundled)
        XCTAssertEqual(offlineInitial.ruleSet.rulesVersion, DetectionRules.bundledRuleSet.rulesVersion)

        // Step B: Server serves valid signed v2 -> loads fresh and caches it
        let (v2Data, v2Sig, _) = try makeSignedRules(version: 2, key: key, extraRuleID: "LIVE-900")
        MockURLProtocol.handler = { req in
            if req.url == rulesURL {
                let resp = HTTPURLResponse(
                    url: rulesURL,
                    statusCode: 200,
                    httpVersion: nil,
                    headerFields: ["ETag": "\"v2-etag\"", "Last-Modified": "Mon, 28 Dec 2026 20:00:00 GMT"]
                )!
                return (resp, v2Data)
            } else {
                let resp = HTTPURLResponse(url: sigURL, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(v2Sig.utf8))
            }
        }
        let fresh = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(fresh.source, .live)
        XCTAssertEqual(fresh.ruleSet.rulesVersion, 2)
        XCTAssertTrue(fresh.ruleSet.regexRules.contains(where: { $0.id == "LIVE-900" }))

        // Step C: Server now returns tampered v3 -> falls back to verified cached v2 (not bundled)
        let (v3Data, v3Sig, _) = try makeSignedRules(version: 3, key: key)
        var tamperedV3 = v3Data
        tamperedV3.append(contentsOf: "\n".utf8)
        MockURLProtocol.handler = { req in
            if req.url == rulesURL {
                let resp = HTTPURLResponse(url: rulesURL, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, tamperedV3)
            } else {
                let resp = HTTPURLResponse(url: sigURL, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(v3Sig.utf8))
            }
        }
        let cachedFallback = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(cachedFallback.source, .cached)
        XCTAssertEqual(cachedFallback.ruleSet.rulesVersion, 2)
    }

    func testRollbackRejectionKeepsHigherCachedVersion() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let rulesURL = URL(string: "https://example.test/rules.json")!
        let sigURL = URL(string: "https://example.test/rules.json.sig")!
        let updater = RuleUpdater(
            rulesURL: rulesURL,
            signatureURL: sigURL,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )

        // Seed cache with valid signed v5
        let (v5Data, v5Sig, _) = try makeSignedRules(version: 5, key: key)
        MockURLProtocol.handler = { req in
            let url = req.url!
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, url == rulesURL ? v5Data : Data(v5Sig.utf8))
        }
        let first = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(first.source, .live)
        XCTAssertEqual(first.ruleSet.rulesVersion, 5)

        // Server now serves validly signed v4 (rollback attempt)
        let (v4Data, v4Sig, _) = try makeSignedRules(version: 4, key: key)
        MockURLProtocol.handler = { req in
            let url = req.url!
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, url == rulesURL ? v4Data : Data(v4Sig.utf8))
        }
        let second = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(second.source, .cached)
        XCTAssertEqual(second.ruleSet.rulesVersion, 5)
    }

    func testConditionalGet304UsesCachedRulesAndSendsOnlyStandardHeaders() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let rulesURL = URL(string: "https://example.test/rules.json")!
        let sigURL = URL(string: "https://example.test/rules.json.sig")!
        let updater = RuleUpdater(
            rulesURL: rulesURL,
            signatureURL: sigURL,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )

        let (v2Data, v2Sig, _) = try makeSignedRules(version: 2, key: key)
        MockURLProtocol.handler = { req in
            if req.url == rulesURL {
                let resp = HTTPURLResponse(
                    url: rulesURL,
                    statusCode: 200,
                    httpVersion: nil,
                    headerFields: [
                        "ETag": "\"abc-v2\"",
                        "Last-Modified": "Mon, 28 Dec 2026 21:00:00 GMT"
                    ]
                )!
                return (resp, v2Data)
            } else {
                let resp = HTTPURLResponse(url: sigURL, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(v2Sig.utf8))
            }
        }
        _ = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        MockURLProtocol.reset()

        // Second fetch returns 304 Not Modified
        MockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 304, httpVersion: nil, headerFields: nil)!
            return (resp, Data())
        }
        let notModified = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)
        XCTAssertEqual(notModified.source, .cached)
        XCTAssertEqual(notModified.ruleSet.rulesVersion, 2)
        XCTAssertNotNil(notModified.lastCheckedAt)

        let reqs = MockURLProtocol.requestsSnapshot()
        XCTAssertEqual(reqs.count, 1, "304 should not fetch signature")
        XCTAssertEqual(reqs[0].httpMethod, "GET")
        XCTAssertNil(reqs[0].httpBody)
        XCTAssertEqual(reqs[0].value(forHTTPHeaderField: "If-None-Match"), "\"abc-v2\"")
        XCTAssertEqual(reqs[0].value(forHTTPHeaderField: "If-Modified-Since"), "Mon, 28 Dec 2026 21:00:00 GMT")
        XCTAssertEqual(reqs[0].value(forHTTPHeaderField: "User-Agent"), RuleUpdater.defaultUserAgent)
    }

    func testToggleOffMakesZeroNetworkCalls() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let updater = RuleUpdater(
            rulesURL: URL(string: "https://example.test/rules.json")!,
            signatureURL: URL(string: "https://example.test/rules.json.sig")!,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )

        MockURLProtocol.handler = { _ in
            XCTFail("Network must never be called when rule updates are disabled")
            throw URLError(.cancelled)
        }

        let result = await updater.fetchAndVerify(enabled: false, credentials: testCredentials)
        XCTAssertEqual(result.source, .bundled)
        XCTAssertEqual(MockURLProtocol.requestsSnapshot().count, 0)
    }

    func testScannerUsesInjectedRuleSet() throws {
        let key = Curve25519.Signing.PrivateKey()
        let (_, _, customRuleSet) = try makeSignedRules(version: 9, key: key, extraRuleID: "CUSTOM-777")
        let skillDir = tempDir.appendingPathComponent("custom-skill", isDirectory: true)
        try FileManager.default.createDirectory(at: skillDir, withIntermediateDirectories: true)
        try "Trigger DYNAMIC_SENTINEL_CUSTOM-777 now".write(
            to: skillDir.appendingPathComponent("SKILL.md"),
            atomically: true,
            encoding: .utf8
        )
        let skill = DiscoveredSkill(name: "custom-skill", source: .custom, path: skillDir.path, isDirectory: true)
        let scanner = SkillScanner(ruleSet: customRuleSet)
        let result = scanner.scanSkill(skill)
        XCTAssertTrue(result.findings.contains(where: { $0.ruleID == "CUSTOM-777" }))
    }

    func testUnlicensedMakesZeroNetworkRequestsAndUsesBundledRules() async {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let updater = RuleUpdater(
            rulesURL: URL(string: "https://example.test/rules.json")!,
            signatureURL: URL(string: "https://example.test/rules.json.sig")!,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )
        let result = await updater.fetchAndVerify(enabled: true, credentials: nil)

        XCTAssertEqual(result.source, .bundled)
        XCTAssertTrue(MockURLProtocol.requestsSnapshot().isEmpty, "Unlicensed RuleUpdater must make zero network calls")
    }

    func testLicensedAttachesKeyAndMachineHashHeadersOnly() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation.base64EncodedString()
        let rulesURL = URL(string: "https://example.test/rules.json")!
        let sigURL = URL(string: "https://example.test/rules.json.sig")!
        let (v99Data, v99Sig, _) = try makeSignedRules(version: 99, key: key)

        MockURLProtocol.handler = { req in
            if req.url == sigURL {
                return (HTTPURLResponse(url: sigURL, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(v99Sig.utf8))
            }
            return (HTTPURLResponse(url: rulesURL, statusCode: 200, httpVersion: nil, headerFields: ["ETag": "\"v99\""])!, v99Data)
        }

        let updater = RuleUpdater(
            rulesURL: rulesURL,
            signatureURL: sigURL,
            publicKeyBase64: pubB64,
            cacheDirectory: tempDir,
            session: mockSession,
            bundledRuleSet: DetectionRules.bundledRuleSet
        )
        let result = await updater.fetchAndVerify(enabled: true, credentials: testCredentials)

        XCTAssertEqual(result.source, .live)
        XCTAssertEqual(result.ruleSet.rulesVersion, 99)
        let reqs = MockURLProtocol.requestsSnapshot()
        XCTAssertFalse(reqs.isEmpty)
        for req in reqs {
            XCTAssertEqual(req.value(forHTTPHeaderField: "X-SkillGuard-Key"), testCredentials.key)
            XCTAssertEqual(req.value(forHTTPHeaderField: "X-SkillGuard-Machine"), testCredentials.machineHash)
        }
    }
}
