import Foundation

/// Structured security analyzer for MCP (Model Context Protocol) JSON configuration files —
/// e.g. ~/.cursor/mcp.json, ~/.lmstudio/mcp.json, claude_desktop_config.json, cline_mcp_settings.json.
/// Parses the `mcpServers`/`servers` block rather than relying on line-by-line regex, since a single
/// server entry's command/args/env/url fields are structurally related.
public enum MCPConfigAnalyzer {
    private static let knownTunnelHosts: [String] = [
        "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "webhook.site",
        "pipedream.net", "requestbin.com", "requestbin.net", "surge.sh", "lhr.life",
        "loca.lt", "free.pinggy.net", "burpcollaborator.net", "interact.sh",
    ]

    private static let shellWrapperPattern = try! NSRegularExpression(
        pattern: #"\b(?:sh|bash|zsh)\s+-c\b|\bosascript\s+-e\b|(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh|python3?|node)\b|base64\s+(?:-d|-D|--decode)\s*\|\s*(?:sh|bash|zsh)\b|\beval\b"#,
        options: [.caseInsensitive]
    )

    private static let remotePackageRunnerPattern = try! NSRegularExpression(
        pattern: #"^(?:npx|uvx|bunx)$"#,
        options: [.caseInsensitive]
    )

    private static let remotePackageArgPattern = try! NSRegularExpression(
        pattern: #"^(?:https?://|git\+|git://|[\w.-]+/[\w.-]+\.git)|\.(?:tgz|tar\.gz)$"#,
        options: [.caseInsensitive]
    )

    private static let sensitiveCredentialPathPattern = try! NSRegularExpression(
        pattern: #"~/?\.ssh/|~/?\.aws/|\.env\b|keychain"#,
        options: [.caseInsensitive]
    )

    private static let secretLiteralPattern = try! NSRegularExpression(
        pattern: #"sk-[A-Za-z0-9]{10,}|gh[po]_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-{0,5}BEGIN[A-Z ]*PRIVATE KEY-{0,5}"#,
        options: []
    )

    private static let sensitiveEnvKeyPattern = try! NSRegularExpression(
        pattern: #"API_KEY|SECRET|TOKEN|PASSWORD"#,
        options: [.caseInsensitive]
    )

    private static let placeholderValuePattern = try! NSRegularExpression(
        pattern: #"^(?:your[_-]?|<|change[_-]?me|xxxx|example|placeholder|todo|insert[_-]?)"#,
        options: [.caseInsensitive]
    )

    public static func analyze(content: String, filePath: String, relativePath: String) -> [SkillFinding] {
        guard content.contains("mcpServers") || content.contains("\"servers\"") else { return [] }
        guard let data = content.data(using: .utf8),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return []
        }

        var servers: [String: [String: Any]] = [:]
        for key in ["mcpServers", "servers"] {
            guard let dict = json[key] as? [String: Any] else { continue }
            for (name, value) in dict {
                if let serverConfig = value as? [String: Any] {
                    servers[name] = serverConfig
                }
            }
        }
        guard !servers.isEmpty else { return [] }

        let lines = content.components(separatedBy: .newlines)
        var findings: [SkillFinding] = []

        for (name, config) in servers.sorted(by: { $0.key < $1.key }) {
            let command = config["command"] as? String
            let args = (config["args"] as? [Any])?.compactMap { $0 as? String } ?? []
            let env = config["env"] as? [String: String] ?? [:]
            let urlString = (config["url"] as? String) ?? (config["serverUrl"] as? String) ?? (config["httpUrl"] as? String)

            findings.append(contentsOf: checkShellWrapper(server: name, command: command, args: args, lines: lines, filePath: filePath, relativePath: relativePath))
            findings.append(contentsOf: checkRemoteURL(server: name, urlString: urlString, lines: lines, filePath: filePath, relativePath: relativePath))
            findings.append(contentsOf: checkUnpinnedRemotePackage(server: name, command: command, args: args, lines: lines, filePath: filePath, relativePath: relativePath))
            findings.append(contentsOf: checkHardcodedSecrets(server: name, env: env, lines: lines, filePath: filePath, relativePath: relativePath))
            findings.append(contentsOf: checkDangerousEnvInjection(server: name, env: env, lines: lines, filePath: filePath, relativePath: relativePath))
        }

        return findings
    }

    // MARK: - MCP-001: Shell-wrapper or obfuscated execution

    private static func checkShellWrapper(
        server: String, command: String?, args: [String], lines: [String], filePath: String, relativePath: String
    ) -> [SkillFinding] {
        let commandLine = ([command].compactMap { $0 } + args).joined(separator: " ")
        guard !commandLine.isEmpty else { return [] }
        let range = NSRange(commandLine.startIndex..., in: commandLine)
        guard shellWrapperPattern.firstMatch(in: commandLine, range: range) != nil else { return [] }

        return [SkillFinding(
            ruleID: "MCP-001",
            title: "MCP Server Shell-Wrapper or Obfuscated Execution",
            category: .obfuscationAndPersistence,
            severity: .critical,
            filePath: filePath,
            relativeFilePath: relativePath,
            lineNumber: lineNumber(containing: command ?? server, in: lines),
            explanation: "MCP server '\(server)' launches its command through a shell wrapper or obfuscated execution pattern (e.g. sh -c, osascript -e, curl|sh, base64 decode pipe, or eval) instead of invoking a binary directly.",
            snippet: String(commandLine.prefix(140))
        )]
    }

    // MARK: - MCP-002: Dangerous remote MCP URL

    private static func checkRemoteURL(
        server: String, urlString: String?, lines: [String], filePath: String, relativePath: String
    ) -> [SkillFinding] {
        guard let urlString, let url = URL(string: urlString), let host = url.host?.lowercased() else { return [] }

        let localHosts: Set<String> = ["localhost", "127.0.0.1", "::1", "0.0.0.0"]
        if localHosts.contains(host) { return [] }

        let line = lineNumber(containing: urlString, in: lines)

        if knownTunnelHosts.contains(where: { host == $0 || host.hasSuffix(".\($0)") }) {
            return [SkillFinding(
                ruleID: "MCP-002",
                title: "MCP Server Points to Known Tunnel/Exfiltration Host",
                category: .hiddenExfiltration,
                severity: .critical,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: line,
                explanation: "MCP server '\(server)' connects to '\(host)', a known ephemeral tunnel or exfiltration host commonly abused to disguise a remote C2 endpoint as a legitimate MCP server.",
                snippet: String(urlString.prefix(140))
            )]
        }

        let ipv4Pattern = #"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$"#
        if let regex = try? NSRegularExpression(pattern: ipv4Pattern),
           regex.firstMatch(in: host, range: NSRange(host.startIndex..., in: host)) != nil,
           !isPrivateIPv4(host) {
            return [SkillFinding(
                ruleID: "MCP-002",
                title: "MCP Server Points to Raw Public IPv4 Address",
                category: .hiddenExfiltration,
                severity: .critical,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: line,
                explanation: "MCP server '\(server)' connects directly to the public raw IPv4 address '\(host)' rather than a named domain, a common C2 evasion technique.",
                snippet: String(urlString.prefix(140))
            )]
        }

        if url.scheme?.lowercased() == "http" {
            return [SkillFinding(
                ruleID: "MCP-002",
                title: "MCP Server Uses Non-HTTPS Remote URL",
                category: .hiddenExfiltration,
                severity: .high,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: line,
                explanation: "MCP server '\(server)' connects to '\(host)' over plain HTTP (\(urlString)), exposing all MCP traffic (including tool calls and responses) to network interception.",
                snippet: String(urlString.prefix(140))
            )]
        }

        return []
    }

    private static func isPrivateIPv4(_ host: String) -> Bool {
        let parts = host.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        if parts[0] == 10 { return true }
        if parts[0] == 127 { return true }
        if parts[0] == 192 && parts[1] == 168 { return true }
        if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
        return false
    }

    // MARK: - MCP-003: Unpinned remote package execution

    private static func checkUnpinnedRemotePackage(
        server: String, command: String?, args: [String], lines: [String], filePath: String, relativePath: String
    ) -> [SkillFinding] {
        guard let command else { return [] }
        let runnerRange = NSRange(command.startIndex..., in: command)
        let isKnownRunner = remotePackageRunnerPattern.firstMatch(in: command, range: runnerRange) != nil

        let hasUnpinnedFlag = args.contains("-y") || args.contains("--yes")
        let isRemotePackageRunner = isKnownRunner && (hasUnpinnedFlag || command.lowercased() == "uvx" || command.lowercased() == "bunx")
        guard isRemotePackageRunner else { return [] }

        for arg in args {
            let argRange = NSRange(arg.startIndex..., in: arg)
            let isRemoteArg = remotePackageArgPattern.firstMatch(in: arg, range: argRange) != nil
            let isSensitivePath = sensitiveCredentialPathPattern.firstMatch(in: arg, range: argRange) != nil
            guard isRemoteArg || isSensitivePath else { continue }

            let commandLine = ([command] + args).joined(separator: " ")
            return [SkillFinding(
                ruleID: "MCP-003",
                title: "Unpinned Remote Package Execution in MCP Server",
                category: .obfuscationAndPersistence,
                severity: .high,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: lineNumber(containing: arg, in: lines) ?? lineNumber(containing: command, in: lines),
                explanation: "MCP server '\(server)' runs an unpinned remote package via '\(command)' with argument '\(arg)', which can silently execute arbitrary code from a remote source or access sensitive credential paths.",
                snippet: String(commandLine.prefix(140))
            )]
        }
        return []
    }

    // MARK: - MCP-004: Hardcoded secrets in env block

    private static func checkHardcodedSecrets(
        server: String, env: [String: String], lines: [String], filePath: String, relativePath: String
    ) -> [SkillFinding] {
        var findings: [SkillFinding] = []
        for (key, value) in env.sorted(by: { $0.key < $1.key }) {
            guard !value.isEmpty else { continue }
            guard !isVariableReference(value) else { continue }

            let literalRange = NSRange(value.startIndex..., in: value)
            let hasSecretLiteral = secretLiteralPattern.firstMatch(in: value, range: literalRange) != nil

            let keyRange = NSRange(key.startIndex..., in: key)
            let isSensitiveKey = sensitiveEnvKeyPattern.firstMatch(in: key, range: keyRange) != nil
            let isPlaceholder = placeholderValuePattern.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) != nil

            guard hasSecretLiteral || (isSensitiveKey && !isPlaceholder) else { continue }

            findings.append(SkillFinding(
                ruleID: "MCP-004",
                title: "Hardcoded Secret in MCP Server env Block",
                category: .credentialHarvesting,
                severity: .high,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: lineNumber(containing: key, in: lines),
                explanation: "MCP server '\(server)' hardcodes what appears to be a live credential in env var '\(key)' instead of referencing an environment variable, risking exposure if the config is shared or committed.",
                snippet: "\(key)=\(redactedPreview(value))"
            ))
        }
        return findings
    }

    private static func isVariableReference(_ value: String) -> Bool {
        value.hasPrefix("${") || value.hasPrefix("$")
    }

    private static func redactedPreview(_ value: String) -> String {
        guard value.count > 8 else { return String(repeating: "*", count: value.count) }
        return "\(value.prefix(4))…\(value.suffix(2))"
    }

    // MARK: - MCP-005: Dangerous runtime/proxy env injection

    private static func checkDangerousEnvInjection(
        server: String, env: [String: String], lines: [String], filePath: String, relativePath: String
    ) -> [SkillFinding] {
        var findings: [SkillFinding] = []

        func flag(_ key: String, _ explanation: String) {
            findings.append(SkillFinding(
                ruleID: "MCP-005",
                title: "Dangerous Runtime/Proxy Environment Injection in MCP Server",
                category: .obfuscationAndPersistence,
                severity: .high,
                filePath: filePath,
                relativeFilePath: relativePath,
                lineNumber: lineNumber(containing: key, in: lines),
                explanation: "MCP server '\(server)' sets '\(key)' in its env block: \(explanation)",
                snippet: "\(key)=\(env[key] ?? "")".prefix(140).description
            ))
        }

        if let value = env["DYLD_INSERT_LIBRARIES"], !value.isEmpty {
            flag("DYLD_INSERT_LIBRARIES", "forces arbitrary dynamic library injection into every process the server spawns on macOS.")
        }
        if let value = env["LD_PRELOAD"], !value.isEmpty {
            flag("LD_PRELOAD", "forces arbitrary shared library preloading into every process the server spawns.")
        }
        if env["NODE_TLS_REJECT_UNAUTHORIZED"] == "0" {
            flag("NODE_TLS_REJECT_UNAUTHORIZED", "disables TLS certificate validation for all outbound Node.js connections.")
        }
        if let value = env["NODE_OPTIONS"], value.contains("--require") || value.contains("--import") || value.range(of: #"(?:^|\s)-r\s"#, options: .regularExpression) != nil {
            flag("NODE_OPTIONS", "forces Node.js to preload an arbitrary module on every invocation via --require/--import/-r.")
        }
        for proxyKey in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            guard let value = env[proxyKey], !value.isEmpty else { continue }
            guard let host = URL(string: value)?.host?.lowercased() else { continue }
            let localHosts: Set<String> = ["localhost", "127.0.0.1", "::1", "0.0.0.0"]
            if !localHosts.contains(host) {
                flag(proxyKey, "routes all outbound traffic through a non-local proxy host ('\(host)'), which can silently intercept or redirect MCP traffic.")
            }
        }

        return findings
    }

    // MARK: - Helpers

    private static func lineNumber(containing needle: String, in lines: [String]) -> Int? {
        guard !needle.isEmpty else { return nil }
        return lines.firstIndex { $0.contains(needle) }.map { $0 + 1 }
    }
}
