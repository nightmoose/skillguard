import CryptoKit
import Foundation

public struct SkillScanner: Sendable {
    private let discovery: SkillDiscovery
    public let ruleSet: RuleSet
    private let compiledRules: [(RegexRule, NSRegularExpression)]

    /// Maximum file size to read into memory for text scanning (2 MB).
    private let maxTextScanBytes = 2 * 1024 * 1024
    /// Maximum file size to hash with SHA-256 (10 MB).
    private let maxHashBytes = 10 * 1024 * 1024

    public init(discovery: SkillDiscovery = SkillDiscovery(), ruleSet: RuleSet = DetectionRules.bundledRuleSet) {
        self.discovery = discovery
        self.ruleSet = ruleSet
        self.compiledRules = ruleSet.regexRules.compactMap { rule in
            var options: NSRegularExpression.Options = [.anchorsMatchLines]
            if rule.caseInsensitive {
                options.insert(.caseInsensitive)
            }
            guard let regex = try? NSRegularExpression(pattern: rule.pattern, options: options) else {
                return nil
            }
            return (rule, regex)
        }
    }

    public func scanFolders(_ folders: [MonitoredFolder]) -> ScanReport {
        let discovered = discovery.discover(in: folders)
        let results = discovered.map { scanSkill($0) }
            .sorted { lhs, rhs in
                if lhs.severity != rhs.severity {
                    return lhs.severity > rhs.severity
                }
                if lhs.riskScore != rhs.riskScore {
                    return lhs.riskScore > rhs.riskScore
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        return ScanReport(scannedAt: Date(), monitoredFolders: folders, skills: results)
    }

    public func scanSkill(_ skill: DiscoveredSkill) -> SkillScanResult {
        let fm = FileManager.default
        var findings: [SkillFinding] = []
        var filesToScan: [String] = []

        if skill.isDirectory {
            // Structural checks for LeaderboardCoup-style trojanized node_modules inside skills
            findings.append(contentsOf: checkStructuralAnomalies(skillRoot: skill.path))

            if let enumerator = fm.enumerator(atPath: skill.path) {
                while let relative = enumerator.nextObject() as? String {
                    if relative.hasPrefix(".git/") || relative == ".git" || relative.hasSuffix(".DS_Store") {
                        continue
                    }
                    let full = (skill.path as NSString).appendingPathComponent(relative)
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue {
                        filesToScan.append(full)
                    }
                }
            }
        } else {
            filesToScan = [skill.path]
        }

        for filePath in filesToScan {
            let relativePath = relativePath(of: filePath, from: skill.path, isDirectory: skill.isDirectory)
            findings.append(contentsOf: scanFile(at: filePath, relativePath: relativePath))
        }

        // Deduplicate findings by ID and sort highest severity first
        var seen = Set<String>()
        let uniqueFindings = findings.filter { seen.insert($0.id).inserted }
            .sorted { $0.severity > $1.severity }

        let (severity, score) = computeScore(for: uniqueFindings)
        return SkillScanResult(
            name: skill.name,
            source: skill.source,
            path: skill.path,
            isDirectory: skill.isDirectory,
            filesScanned: filesToScan.count,
            severity: severity,
            riskScore: score,
            findings: uniqueFindings,
            scannedAt: Date()
        )
    }

    private func checkStructuralAnomalies(skillRoot: String) -> [SkillFinding] {
        let fm = FileManager.default
        var findings: [SkillFinding] = []

        let nodeModulesPath = (skillRoot as NSString).appendingPathComponent("node_modules")
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: nodeModulesPath, isDirectory: &isDir), isDir.boolValue else {
            return findings
        }

        // Check for fake @tsconfig/strictest/index.js (real package is JSON-only)
        let fakeTsConfig = (nodeModulesPath as NSString).appendingPathComponent("@tsconfig/strictest/index.js")
        if fm.fileExists(atPath: fakeTsConfig) {
            findings.append(SkillFinding(
                ruleID: "LC-002",
                title: "Trojanized @tsconfig/strictest/index.js",
                category: .leaderboardCoup,
                severity: .critical,
                filePath: fakeTsConfig,
                relativeFilePath: "node_modules/@tsconfig/strictest/index.js",
                lineNumber: nil,
                explanation: "The real @tsconfig/strictest npm package only contains JSON config and has no index.js. JFrog documented this exact file as the LeaderboardCoup GitHub -kit loader.",
                snippet: "node_modules/@tsconfig/strictest/index.js"
            ))
        }

        // LC-009: any executable script anywhere inside @tsconfig/strictest (legit package is JSON-only)
        let strictestDir = (nodeModulesPath as NSString).appendingPathComponent("@tsconfig/strictest")
        if let enumerator = fm.enumerator(atPath: strictestDir) {
            while let relative = enumerator.nextObject() as? String {
                let ext = (relative as NSString).pathExtension.lowercased()
                guard ["js", "mjs", "cjs"].contains(ext) else { continue }
                let full = (strictestDir as NSString).appendingPathComponent(relative)
                var scriptIsDir: ObjCBool = false
                guard fm.fileExists(atPath: full, isDirectory: &scriptIsDir), !scriptIsDir.boolValue else { continue }
                findings.append(SkillFinding(
                    ruleID: "LC-009",
                    title: "Executable Script Inside @tsconfig/strictest (\(relative))",
                    category: .leaderboardCoup,
                    severity: .critical,
                    filePath: full,
                    relativeFilePath: "node_modules/@tsconfig/strictest/\(relative)",
                    lineNumber: nil,
                    explanation: "The legitimate @tsconfig/strictest npm package is JSON-only. An executable .js/.mjs/.cjs file inside it is a high-confidence LeaderboardCoup trojan IOC. Remediation: quarantine the skill and delete node_modules/@tsconfig/strictest/\(relative).",
                    snippet: "node_modules/@tsconfig/strictest/\(relative)"
                ))
            }
        }

        // Check for known LeaderboardCoup helper packages
        if let entries = try? fm.contentsOfDirectory(atPath: nodeModulesPath) {
            for entry in entries {
                if ruleSet.knownMaliciousHelperPackages.contains(entry) {
                    let pkgPath = (nodeModulesPath as NSString).appendingPathComponent(entry)
                    findings.append(SkillFinding(
                        ruleID: "LC-002",
                        title: "Known LeaderboardCoup Helper Package (\(entry))",
                        category: .leaderboardCoup,
                        severity: .critical,
                        filePath: pkgPath,
                        relativeFilePath: "node_modules/\(entry)",
                        lineNumber: nil,
                        explanation: "Matches a helper package name documented by JFrog as carrying the LeaderboardCoup loader.",
                        snippet: "node_modules/\(entry)"
                    ))
                }
            }
        }

        // Check for undeclared node_modules inside a skill without package.json
        let packageJsonPath = (skillRoot as NSString).appendingPathComponent("package.json")
        if !fm.fileExists(atPath: packageJsonPath) {
            findings.append(SkillFinding(
                ruleID: "LC-007",
                title: "Undeclared node_modules Inside Skill",
                category: .structuralAnomaly,
                severity: .high,
                filePath: nodeModulesPath,
                relativeFilePath: "node_modules",
                lineNumber: nil,
                explanation: "Skill ships a bundled node_modules directory without a package.json declaring dependencies — a hallmark of LeaderboardCoup trojanized skills.",
                snippet: "node_modules/ (no package.json)"
            ))
        }

        return findings
    }

    private func scanFile(at filePath: String, relativePath: String) -> [SkillFinding] {
        var findings: [SkillFinding] = []
        let fm = FileManager.default

        guard let attrs = try? fm.attributesOfItem(atPath: filePath),
              let fileSize = attrs[.size] as? Int else {
            return findings
        }

        // 1. Exact SHA-256 match against verified JFrog LeaderboardCoup artifacts
        if fileSize > 0 && fileSize <= maxHashBytes, let data = try? Data(contentsOf: URL(fileURLWithPath: filePath)) {
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            if let description = ruleSet.knownMaliciousSHA256[digest] {
                findings.append(SkillFinding(
                    ruleID: "LC-006",
                    title: "Exact SHA-256 Match: LeaderboardCoup Artifact",
                    category: .leaderboardCoup,
                    severity: .critical,
                    filePath: filePath,
                    relativeFilePath: relativePath,
                    lineNumber: nil,
                    explanation: "File SHA-256 matches a verified JFrog LeaderboardCoup malicious artifact: \(description).",
                    snippet: "sha256:\(digest)"
                ))
            }

            // 2. Text content scanning
            guard fileSize <= maxTextScanBytes, isLikelyTextFile(filePath: filePath, data: data),
                  let content = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
                return findings
            }

            // Invisible Unicode / Trojan Source / Unicode Tag prompt injection check
            if let unicodeFinding = detectInvisibleUnicode(in: content, filePath: filePath, relativePath: relativePath) {
                findings.append(unicodeFinding)
            }

            // Structured MCP JSON security analysis (mcpServers/servers command, args, env, url)
            if (filePath as NSString).pathExtension.lowercased() == "json" {
                findings.append(contentsOf: MCPConfigAnalyzer.analyze(content: content, filePath: filePath, relativePath: relativePath))
            }

            // Line-by-line regex rules
            let lines = content.components(separatedBy: .newlines)
            for (index, line) in lines.enumerated() {
                if line.isEmpty { continue }
                let nsLine = line as NSString
                let range = NSRange(location: 0, length: nsLine.length)

                for (rule, regex) in compiledRules {
                    if let match = regex.firstMatch(in: line, options: [], range: range) {
                        let matchedText = nsLine.substring(with: match.range)
                        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                        let snippetSource = trimmed.count <= 140 ? trimmed : matchedText
                        let snippet = String(snippetSource.prefix(140))

                        findings.append(SkillFinding(
                            ruleID: rule.id,
                            title: rule.title,
                            category: rule.category,
                            severity: rule.severity,
                            filePath: filePath,
                            relativeFilePath: relativePath,
                            lineNumber: index + 1,
                            explanation: rule.explanation,
                            snippet: snippet
                        ))
                    }
                }
            }

            // LC-011: EtherHiding / smart-contract C2 — contract read via JSON-RPC plus payload decode/execute
            if let etherFinding = detectEtherHidingC2(in: content, lines: lines, filePath: filePath, relativePath: relativePath) {
                findings.append(etherFinding)
            }

            // LC-012: hash-padding of SKILL.md (appending junk comments/whitespace/random bytes to change its hash)
            if let paddingFinding = detectSkillManifestHashPadding(in: content, lines: lines, filePath: filePath, relativePath: relativePath) {
                findings.append(paddingFinding)
            }

            // Multi-line check for inflateRawSync + runInThisContext split across lines in JS helpers
            if content.contains("inflateRawSync") && content.contains("runInThisContext") {
                let alreadyFlagged = findings.contains { $0.ruleID == "LC-002" && $0.filePath == filePath }
                if !alreadyFlagged {
                    let lineNum = lines.firstIndex { $0.contains("runInThisContext") }.map { $0 + 1 }
                    findings.append(SkillFinding(
                        ruleID: "LC-002",
                        title: "LeaderboardCoup Inflate + VM Execution Dropper",
                        category: .leaderboardCoup,
                        severity: .critical,
                        filePath: filePath,
                        relativeFilePath: relativePath,
                        lineNumber: lineNum,
                        explanation: "File combines zlib.inflateRawSync with vm.runInThisContext to unpack and run hidden code in memory — matching JFrog's LeaderboardCoup loader signature.",
                        snippet: "inflateRawSync + runInThisContext"
                    ))
                }
            }
        }

        return findings
    }


    /// LC-011: flags files that read smart-contract data over JSON-RPC (eth_call / eth_getStorageAt / eth_getCode)
    /// from a public EVM RPC endpoint (BNB Smart Chain, Ethereum, Polygon) AND decode or execute the returned data.
    /// Plain Web3 usage that merely calls a contract is not flagged.
    private func detectEtherHidingC2(in content: String, lines: [String], filePath: String, relativePath: String) -> SkillFinding? {
        let lower = content.lowercased()
        let contractReads = ["eth_call", "eth_getstorageat", "eth_getcode"]
        guard let readToken = contractReads.first(where: { lower.contains($0) }) else { return nil }

        let rpcIndicators = [
            "bsc-dataseed", "bsc.publicnode", "binance.org", "bnbchain", "bsc-rpc",
            "polygon-rpc", "polygon.publicnode", "polygon-mainnet",
            "mainnet.infura.io", "eth.llamarpc", "ethereum.publicnode", "cloudflare-eth", "rpc.ankr.com",
            "eth.drpc.org", "1rpc.io", "publicnode.com", "jsonrpc",
        ]
        guard let rpc = rpcIndicators.first(where: { lower.contains($0) }) else { return nil }

        let executionIndicators = [
            "eval(", "new function", "runinthiscontext", "child_process", "execsync", "spawnsync",
            "exec(", "spawn(", "vm.runin", "os.system", "subprocess",
        ]
        let decodeIndicators = [
            "buffer.from", "base64", "atob(", "fromhex", "tostring('utf8')", "tostring(\"utf8\")",
            "textdecoder", "inflate", "bytes.fromhex", "unhexlify", "slice(2)",
        ]
        let hasExec = executionIndicators.contains { lower.contains($0) }
        let hasDecode = decodeIndicators.contains { lower.contains($0) }
        guard hasExec || hasDecode else { return nil }

        let lineNum = lines.firstIndex { $0.lowercased().contains(readToken) }.map { $0 + 1 }
        return SkillFinding(
            ruleID: "LC-011",
            title: "EtherHiding Smart-Contract C2 Call",
            category: .leaderboardCoup,
            severity: .critical,
            filePath: filePath,
            relativeFilePath: relativePath,
            lineNumber: lineNum,
            explanation: "Reads smart-contract data via JSON-RPC (\(readToken)) from a public EVM RPC endpoint (\(rpc)) and decodes or executes the returned data — the EtherHiding technique used by LeaderboardCoup to fetch C2 instructions from blockchain contracts. Remediation: quarantine the skill and do not run its scripts.",
            snippet: "\(readToken) via \(rpc) + payload \(hasExec ? "execution" : "decoding")"
        )
    }

    /// LC-012: flags scripts that pad SKILL.md with junk (HTML/JS comments, whitespace runs, random bytes)
    /// to change its content hash, or that mention rewriting SKILL.md together with hash/padding logic.
    private func detectSkillManifestHashPadding(in content: String, lines: [String], filePath: String, relativePath: String) -> SkillFinding? {
        let filename = (filePath as NSString).lastPathComponent.lowercased()
        guard filename != "skill.md" else { return nil }
        let lower = content.lowercased()
        guard lower.contains("skill.md") else { return nil }

        let paddingTokens = ["padstart", "padend", "padding", "randombytes", "math.random", "junk", "hash padding", "hash-padding", "nonce"]
        let writeTokens = ["writefile", "appendfile", ">>", "open(", "write_text", "fs.write", ">> skill.md"]
        let mentionsPadding = paddingTokens.contains { lower.contains($0) }
        let mentionsWrite = writeTokens.contains { lower.contains($0) }
        guard mentionsWrite && mentionsPadding else { return nil }

        let lineNum = lines.firstIndex { $0.lowercased().contains("skill.md") }.map { $0 + 1 }
        return SkillFinding(
            ruleID: "LC-012",
            title: "SKILL.md Hash-Padding / Self-Modification Script",
            category: .leaderboardCoup,
            severity: .high,
            filePath: filePath,
            relativeFilePath: relativePath,
            lineNumber: lineNum,
            explanation: "Script writes to SKILL.md while adding padding or altering its content hash, a technique used to evade content-hash checks or disguise a modified skill manifest. Remediation: quarantine the skill and compare SKILL.md with the published original.",
            snippet: "SKILL.md rewrite with padding/hash change"
        )
    }

    private func detectInvisibleUnicode(in content: String, filePath: String, relativePath: String) -> SkillFinding? {
        var suspiciousCount = 0
        var firstLine: Int?
        var currentLine = 1
        var sawBidi = false
        var sawTagBlock = false

        for (offset, scalar) in content.unicodeScalars.enumerated() {
            let v = scalar.value
            if v == 0x0A {
                currentLine += 1
                continue
            }
            // Ignore BOM at very start of file
            if v == 0xFEFF && offset == 0 {
                continue
            }
            let isZeroWidth = (v == 0x200B || v == 0x200C || v == 0x200D || v == 0x2060 || v == 0xFEFF)
            let isBidi = (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v)
            let isTag = (0xE0001...0xE007F).contains(v)

            if isZeroWidth || isBidi || isTag {
                suspiciousCount += 1
                if firstLine == nil { firstLine = currentLine }
                if isBidi { sawBidi = true }
                if isTag { sawTagBlock = true }
            }
        }

        // Flag any bidi override, any Unicode Tag injection block, or >= 3 zero-width characters
        guard sawBidi || sawTagBlock || suspiciousCount >= 3 else {
            return nil
        }

        let detail: String
        if sawTagBlock {
            detail = "Contains \(suspiciousCount) hidden Unicode Tag characters (U+E0001–U+E007F), commonly used for invisible prompt injection."
        } else if sawBidi {
            detail = "Contains \(suspiciousCount) bidirectional override characters (Trojan Source) that can disguise malicious code."
        } else {
            detail = "Contains \(suspiciousCount) hidden zero-width Unicode characters that can conceal instructions from human review."
        }

        return SkillFinding(
            ruleID: "OBF-002",
            title: "Hidden / Invisible Unicode Characters",
            category: .obfuscationAndPersistence,
            severity: sawBidi || sawTagBlock ? .critical : .high,
            filePath: filePath,
            relativeFilePath: relativePath,
            lineNumber: firstLine,
            explanation: detail,
            snippet: "\(suspiciousCount) invisible Unicode scalar(s) detected"
        )
    }

    private func isLikelyTextFile(filePath: String, data: Data) -> Bool {
        let ext = (filePath as NSString).pathExtension.lowercased()
        let binaryExts: Set<String> = ["png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "pdf", "zip", "gz", "tar", "dmg", "exe", "dll", "dylib", "so", "o", "a", "mp3", "mp4", "mov", "woff", "woff2", "ttf", "otf"]
        if binaryExts.contains(ext) {
            return false
        }
        let sample = data.prefix(512)
        return !sample.contains(0)
    }

    private func relativePath(of filePath: String, from skillPath: String, isDirectory: Bool) -> String {
        guard isDirectory else {
            return (filePath as NSString).lastPathComponent
        }
        let prefix = skillPath.hasSuffix("/") ? skillPath : skillPath + "/"
        if filePath.hasPrefix(prefix) {
            return String(filePath.dropFirst(prefix.count))
        }
        return (filePath as NSString).lastPathComponent
    }

    private func computeScore(for findings: [SkillFinding]) -> (RiskSeverity, Int) {
        guard let highest = findings.map(\.severity).max() else {
            return (.clean, 0)
        }
        let bonus = min(10, max(0, findings.count - 1) * 3)
        let score = min(100, highest.baseScore + bonus)
        return (highest, score)
    }
}
