import Foundation
import SkillGuardCore

func printUsage() {
    print("""
    skillguard-cli — Headless scanner for AI agent skills (NightMoose SkillGuard)

    Usage:
      skillguard-cli scan [--path <folder>]... [--rules <rules.json>] [--json]
      skillguard-cli list-quarantine [--json]
      skillguard-cli quarantine <skill-path>
      skillguard-cli restore <quarantine-id>
      skillguard-cli check-rules [--url <rules-url>] [--sig-url <sig-url>]
      skillguard-cli scan-catalog --dir <skills-dir> [--rules <rules.json>] [--out <out.json>] [--jsonl]
      skillguard-cli hash <skill-path>
    """)
}

let args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else {
    printUsage()
    exit(0)
}

// Optional --rules <rules.json>: scan with a specific (e.g. candidate) rules file
// instead of the bundled rules.
var cliRuleSet: RuleSet? = nil
if let ri = args.firstIndex(of: "--rules") {
    guard ri + 1 < args.count else {
        fputs("Missing <rules.json> after --rules\n", stderr)
        exit(1)
    }
    let rulesPath = (args[ri + 1] as NSString).expandingTildeInPath
    do {
        cliRuleSet = try RuleSet.decode(from: Data(contentsOf: URL(fileURLWithPath: rulesPath)))
    } catch {
        fputs("Could not load rules file \(rulesPath): \(error)\n", stderr)
        exit(1)
    }
}
let scanner = command == "scan-catalog"
    ? SkillScanner(ruleSet: cliRuleSet ?? DetectionRules.bundledRuleSet, precision: true, catalogBuild: true)
    : (cliRuleSet.map { SkillScanner(ruleSet: $0) } ?? SkillScanner())
let quarantineManager = QuarantineManager()

switch command {
case "scan":
    var customPaths: [String] = []
    var jsonOutput = false
    var i = 1
    while i < args.count {
        if args[i] == "--path", i + 1 < args.count {
            customPaths.append(args[i + 1])
            i += 2
        } else if args[i] == "--json" {
            jsonOutput = true
            i += 1
        } else {
            i += 1
        }
    }

    let folders: [MonitoredFolder]
    if customPaths.isEmpty {
        folders = SkillDiscovery.defaultFolders()
    } else {
        folders = customPaths.map { MonitoredFolder(source: .custom, path: $0) }
    }

    let report = scanner.scanFolders(folders)

    if jsonOutput {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(report), let str = String(data: data, encoding: .utf8) {
            print(str)
        }
    } else {
        print("SkillGuard Scan Summary")
        print("  Skills scanned : \(report.totalSkills)")
        print("  Critical       : \(report.criticalCount)")
        print("  High           : \(report.highCount)")
        print("  Medium         : \(report.mediumCount)")
        print("  Low            : \(report.lowCount)")
        print("  No findings    : \(report.cleanCount)")
        print("")
        for skill in report.skills {
            print("[\(skill.severity == .clean ? "NO FINDINGS" : skill.severity.rawValue.uppercased())] \(skill.name) (\(skill.source.rawValue), score \(skill.riskScore)/100, \(skill.filesScanned) files)")
            if let match = skill.catalogMatch {
                print("    Catalog: \(match.displayText)")
            }
            for f in skill.findings {
                let loc = f.lineNumber.map { "\(f.relativeFilePath):\($0)" } ?? f.relativeFilePath
                print("    - [\(f.ruleID) \(f.severity.rawValue)] \(f.title) @ \(loc)")
                print("      \(f.explanation)")
            }
        }
    }

case "list-quarantine":
    let items = quarantineManager.listQuarantined()
    if args.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(items), let str = String(data: data, encoding: .utf8) {
            print(str)
        }
    } else if items.isEmpty {
        print("No quarantined skills.")
    } else {
        for item in items {
            print("\(item.id) | \(item.name) [\(item.severity.displayName)] <- \(item.originalPath)")
        }
    }

case "quarantine":
    guard args.count >= 2 else {
        fputs("Missing <skill-path>\n", stderr)
        exit(1)
    }
    let path = (args[1] as NSString).expandingTildeInPath
    var isDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else {
        fputs("Path not found: \(path)\n", stderr)
        exit(1)
    }
    let skill = DiscoveredSkill(
        name: (path as NSString).lastPathComponent,
        source: .custom,
        path: path,
        isDirectory: isDir.boolValue
    )
    let result = scanner.scanSkill(skill)
    do {
        let record = try quarantineManager.quarantine(skill: result)
        print("Quarantined \(record.name) -> \(record.id)")
    } catch {
        fputs("Error: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

case "restore":
    guard args.count >= 2 else {
        fputs("Missing <quarantine-id>\n", stderr)
        exit(1)
    }
    do {
        let record = try quarantineManager.restore(quarantinedID: args[1])
        print("Restored \(record.name) -> \(record.originalPath)")
    } catch {
        fputs("Error: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

case "check-rules":
    var rulesURL = RuleUpdater.defaultRulesURL
    var sigURL = RuleUpdater.defaultSignatureURL
    var licenseKey: String?
    var i = 1
    while i < args.count {
        if args[i] == "--url", i + 1 < args.count, let u = URL(string: args[i + 1]) {
            rulesURL = u
            i += 2
        } else if args[i] == "--sig-url", i + 1 < args.count, let u = URL(string: args[i + 1]) {
            sigURL = u
            i += 2
        } else if args[i] == "--key", i + 1 < args.count {
            licenseKey = args[i + 1]
            i += 2
        } else {
            i += 1
        }
    }
    let semaphore = DispatchSemaphore(value: 0)
    var exitCode: Int32 = 0
    Task {
        let tmpCache = FileManager.default.temporaryDirectory.appendingPathComponent("skillguard-cli-rules-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpCache) }
        let updater = RuleUpdater(rulesURL: rulesURL, signatureURL: sigURL, cacheDirectory: tmpCache)
        let credentials = licenseKey.map { LicenseCredentials(key: $0, machineHash: MachineIdentity.currentMachineHash()) }
        let result = await updater.fetchAndVerify(enabled: true, credentials: credentials)
        print("source=\(result.source.rawValue) rules_version=\(result.ruleSet.rulesVersion) regex_rules=\(result.ruleSet.regexRules.count) hashes=\(result.ruleSet.knownMaliciousSHA256.count) packages=\(result.ruleSet.knownMaliciousHelperPackages.count) note=\(result.statusNote ?? "")")
        if result.source != .live {
            exitCode = 2
        }
        semaphore.signal()
    }
    semaphore.wait()
    exit(exitCode)

case "hash":
    guard args.count >= 2 else {
        fputs("Missing <skill-path>\n", stderr)
        exit(1)
    }
    let hashPath = (args[1] as NSString).expandingTildeInPath
    var hashIsDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: hashPath, isDirectory: &hashIsDir) else {
        fputs("Path not found: \(hashPath)\n", stderr)
        exit(1)
    }
    guard let digest = CanonicalHasher.hashSkill(at: hashPath, isDirectory: hashIsDir.boolValue) else {
        fputs("Failed to hash: \(hashPath)\n", stderr)
        exit(1)
    }
    print(digest)

case "scan-catalog":
    var skillsDir: String?
    var outPath: String?
    var i = 1
    while i < args.count {
        if args[i] == "--dir", i + 1 < args.count {
            skillsDir = (args[i + 1] as NSString).expandingTildeInPath
            i += 2
        } else if args[i] == "--out", i + 1 < args.count {
            outPath = (args[i + 1] as NSString).expandingTildeInPath
            i += 2
        } else {
            i += 1
        }
    }
    guard let dir = skillsDir else {
        fputs("Missing --dir <skills-dir>\n", stderr)
        exit(1)
    }
    let fm = FileManager.default
    guard let children = try? fm.contentsOfDirectory(atPath: dir) else {
        fputs("Cannot list directory: \(dir)\n", stderr)
        exit(1)
    }
    let sortedChildren = children.sorted()
    var results: [SkillScanResult] = []
    let streamEncoder = JSONEncoder()
    streamEncoder.outputFormatting = [.sortedKeys]
    streamEncoder.dateEncodingStrategy = .iso8601
    var stream: FileHandle? = nil
    if args.contains("--jsonl") {
        guard let out = outPath else {
            fputs("--jsonl requires --out <file>\n", stderr)
            exit(1)
        }
        guard fm.createFile(atPath: out, contents: nil),
              let handle = FileHandle(forWritingAtPath: out) else {
            fputs("Cannot create output: \(out)\n", stderr)
            exit(1)
        }
        stream = handle
    } else {
        results.reserveCapacity(sortedChildren.count)
    }
    var scannedCount = 0
    for child in sortedChildren {
        if child.hasPrefix(".") { continue }
        let full = (dir as NSString).appendingPathComponent(child)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue else { continue }
        let skill = DiscoveredSkill(name: child, source: .custom, path: full, isDirectory: true)
        do {
            try autoreleasepool {
                let result = scanner.scanSkill(skill)
                if let handle = stream {
                    var data = try streamEncoder.encode(result)
                    data.append(0x0A)
                    try handle.write(contentsOf: data)
                } else {
                    results.append(result)
                }
            }
        } catch {
            fputs("Failed to write scan result: \(error)\n", stderr)
            exit(1)
        }
        scannedCount += 1
    }
    if let handle = stream {
        try? handle.close()
        fputs("Scanned \(scannedCount) skills -> \(outPath ?? "")\n", stderr)
        exit(0)
    }
    let report = ScanReport(scannedAt: Date(), monitoredFolders: [MonitoredFolder(source: .custom, path: dir)], skills: results)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    encoder.dateEncodingStrategy = .iso8601
    do {
        let data = try encoder.encode(report)
        if let out = outPath {
            try data.write(to: URL(fileURLWithPath: out))
            fputs("Scanned \(results.count) skills -> \(out)\n", stderr)
        } else if let str = String(data: data, encoding: .utf8) {
            print(str)
        }
    } catch {
        fputs("Failed to encode/write scan report: \(error)\n", stderr)
        exit(1)
    }

default:
    printUsage()
    exit(1)
}
