import Foundation
import XCTest
#if canImport(SkillGuardCore)
@testable import SkillGuardCore
#endif

#if !MAC_APP_STORE
private final class LicenseMockURLProtocol: URLProtocol {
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
#endif

final class LicenseGateTests: XCTestCase {
    private var tempDir: URL!
    private var store: LicenseStore!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("skillguard-license-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        store = LicenseStore(
            storageURL: tempDir.appendingPathComponent("license.json"),
            legacyInterimTokenURL: tempDir.appendingPathComponent("license.token")
        )
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
        try super.tearDownWithError()
    }

    func testMachineIdentitySaltingAndDeterminism() {
        let rawUUID = "11111111-2222-3333-4444-555555555555"
        let hash1 = MachineIdentity.hashMachineUUID(rawUUID)
        let hash2 = MachineIdentity.hashMachineUUID("  11111111-2222-3333-4444-555555555555  ")
        let hashOther = MachineIdentity.hashMachineUUID("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")

        XCTAssertEqual(hash1, hash2)
        XCTAssertNotEqual(hash1, hashOther)
        XCTAssertEqual(hash1.count, 64)
        XCTAssertFalse(hash1.contains("11111111"))
        XCTAssertNotNil(hash1.range(of: "^[a-f0-9]{64}$", options: .regularExpression))
    }

    func testLicenseStoreSaveLoadOfflineGraceAndPermissions() throws {
        let machineHash = MachineIdentity.hashMachineUUID("TEST-UUID-MAC-1")
        let otherHash = MachineIdentity.hashMachineUUID("TEST-UUID-MAC-2")
        let stored = StoredLicense(
            licenseKey: "SG-ABCD-EFGH-JKLM-NPQR",
            activationToken: "sga1.payload1234567890.signature1234567890",
            machineHash: machineHash,
            activatedAt: Date(),
            lastVerifiedAt: Date()
        )

        XCTAssertNil(store.load(expectedMachineHash: machineHash))
        try store.save(stored)

        XCTAssertEqual(store.load(expectedMachineHash: machineHash)?.licenseKey, stored.licenseKey)
        XCTAssertTrue(store.isLicensed(forMachineHash: machineHash))
        XCTAssertNil(store.load(expectedMachineHash: otherHash))
        XCTAssertFalse(store.isLicensed(forMachineHash: otherHash))

        let attrs = try FileManager.default.attributesOfItem(atPath: store.storageURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(perms, 0o600)

        store.clear()
        XCTAssertNil(store.load(expectedMachineHash: machineHash))
    }

    func testLegacyInterimTokenIsRejectedAndDetected() throws {
        XCTAssertTrue(LicenseStore.isLegacyInterimToken("sg1.abc.def"))
        XCTAssertNil(LicenseStore.normalizeKey("sg1.abc.def"))
        XCTAssertEqual(LicenseStore.normalizeKey("  sg-abcd-efgh-jklm-npqr "), "SG-ABCD-EFGH-JKLM-NPQR")

        XCTAssertFalse(store.hasRetiredInterimLicense)
        try Data("sg1.legacy.token".utf8).write(to: store.legacyInterimTokenURL)
        XCTAssertTrue(store.hasRetiredInterimLicense)
    }

    func testActivationURLExtraction() {
        let key = "SG-ABCD-EFGH-JKLM-NPQR"
        let goodURL = URL(string: "skillguard://activate?key=\(key)")!
        XCTAssertEqual(LicenseStore.extractKey(from: goodURL), key)

        let compatURL = URL(string: "skillguard://activate?token=\(key)")!
        XCTAssertEqual(LicenseStore.extractKey(from: compatURL), key)

        let legacyURL = URL(string: "skillguard://activate?token=sg1.abc.def")!
        XCTAssertNil(LicenseStore.extractKey(from: legacyURL))

        let badScheme = URL(string: "https://activate?key=\(key)")!
        XCTAssertNil(LicenseStore.extractKey(from: badScheme))
    }

    func testSparkleUpdateGateBlocksUnlicensedAndAttachesKeyAndMachineWhenLicensed() throws {
        let machineHash = MachineIdentity.hashMachineUUID("SPARKLE-MAC-1")
        let gate = SparkleUpdateGate(licenseStore: store, machineHash: machineHash)

        XCTAssertFalse(gate.hasValidLicense)
        XCTAssertFalse(gate.shouldAllowUpdateChecks())
        XCTAssertTrue(gate.feedParameters().isEmpty)

        let stored = StoredLicense(
            licenseKey: "SG-ABCD-EFGH-JKLM-NPQR",
            activationToken: "sga1.payload1234567890.signature1234567890",
            machineHash: machineHash,
            activatedAt: Date(),
            lastVerifiedAt: Date()
        )
        try store.save(stored)

        XCTAssertTrue(gate.hasValidLicense)
        XCTAssertTrue(gate.shouldAllowUpdateChecks())
        let params = gate.feedParameters()
        XCTAssertEqual(params.count, 2)
        XCTAssertEqual(params.first(where: { $0["key"] == "key" })?["value"], "SG-ABCD-EFGH-JKLM-NPQR")
        XCTAssertEqual(params.first(where: { $0["key"] == "machine" })?["value"], machineHash)
    }

    #if !MAC_APP_STORE
    func testLicenseClientActivateSuccessOverLimitAndInvalid() async throws {
        LicenseMockURLProtocol.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [LicenseMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = LicenseClient(baseURL: URL(string: "https://example.test")!, session: session)
        let machineHash = MachineIdentity.hashMachineUUID("CLIENT-MAC-1")

        LicenseMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            let body = #"{"ok":true,"key":"SG-ABCD-EFGH-JKLM-NPQR","activation_token":"sga1.abc.def"}"#
            return (resp, Data(body.utf8))
        }
        let ok = try await client.activate(key: "SG-ABCD-EFGH-JKLM-NPQR", machineHash: machineHash)
        XCTAssertEqual(ok.licenseKey, "SG-ABCD-EFGH-JKLM-NPQR")
        XCTAssertEqual(ok.activationToken, "sga1.abc.def")

        LicenseMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!
            let body = #"{"ok":false,"code":"machine_limit_exceeded","error":"Already activated on 2 Macs."}"#
            return (resp, Data(body.utf8))
        }
        do {
            _ = try await client.activate(key: "SG-ABCD-EFGH-JKLM-NPQR", machineHash: machineHash)
            XCTFail("Expected machineLimitExceeded")
        } catch let err as LicenseActivationError {
            XCTAssertEqual(err, .machineLimitExceeded("Already activated on 2 Macs."))
        }

        LicenseMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 401, httpVersion: nil, headerFields: nil)!
            let body = #"{"ok":false,"code":"invalid_key","error":"Invalid license key."}"#
            return (resp, Data(body.utf8))
        }
        do {
            _ = try await client.activate(key: "SG-ZZZZ-ZZZZ-ZZZZ-ZZZZ", machineHash: machineHash)
            XCTFail("Expected invalidKey")
        } catch let err as LicenseActivationError {
            XCTAssertEqual(err, .invalidKey("Invalid license key."))
        }
    }

    func testLicenseClientClaimPendingClaimedAndAlreadyClaimed() async throws {
        LicenseMockURLProtocol.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [LicenseMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = LicenseClient(baseURL: URL(string: "https://example.test")!, session: session)
        let machineHash = MachineIdentity.hashMachineUUID("CLAIM-MAC-1")

        LicenseMockURLProtocol.handler = { req in
            (HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!, Data())
        }
        let pendingResult = try await client.claim(machineHash: machineHash)
        XCTAssertEqual(pendingResult, .pending)

        LicenseMockURLProtocol.handler = { req in
            let body = #"{"ok":true,"key":"SG-ABCD-EFGH-JKLM-NPQR","activation_token":"sga1.xyz.123"}"#
            return (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(body.utf8))
        }
        let claimedResult = try await client.claim(machineHash: machineHash)
        XCTAssertEqual(claimedResult, .claimed(licenseKey: "SG-ABCD-EFGH-JKLM-NPQR", activationToken: "sga1.xyz.123"))

        LicenseMockURLProtocol.handler = { req in
            (HTTPURLResponse(url: req.url!, statusCode: 410, httpVersion: nil, headerFields: nil)!, Data())
        }
        let alreadyResult = try await client.claim(machineHash: machineHash)
        XCTAssertEqual(alreadyResult, .alreadyClaimed)
    }

    func testCheckoutURLIncludesClientReferenceId() {
        let machineHash = MachineIdentity.hashMachineUUID("CHECKOUT-MAC-1")
        let url = LicenseClient.checkoutURL(machineHash: machineHash)
        XCTAssertEqual(
            url.absoluteString,
            "https://buy.stripe.com/00waEY0sP87T2Iv7Sl4Ja0f?client_reference_id=\(machineHash)"
        )
    }
    #endif

    func testMASBuildGuardNoUnprotectedStripeURL() throws {
        let testFile = URL(fileURLWithPath: #filePath)
        let repoRoot = testFile.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let sourcesDir = repoRoot.appendingPathComponent("Sources")
        let enumerator = FileManager.default.enumerator(at: sourcesDir, includingPropertiesForKeys: nil)
        while let fileURL = enumerator?.nextObject() as? URL {
            guard fileURL.pathExtension == "swift" else { continue }
            let text = try String(contentsOf: fileURL, encoding: .utf8)
            if text.contains("buy.stripe.com") {
                XCTAssertTrue(
                    text.contains("#if !MAC_APP_STORE"),
                    "File \(fileURL.lastPathComponent) references buy.stripe.com without #if !MAC_APP_STORE guard"
                )
            }
        }
    }
}
