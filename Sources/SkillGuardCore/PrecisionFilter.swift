import Foundation

/// Context checks layered on the signed regex rules. Used by catalog scans and,
/// when the signed feed enables it, by the app. Campaign indicators and exact
/// malicious hashes are never suppressed by these checks.
enum PrecisionFilter {
    private final class Cache: @unchecked Sendable {
        let lock = NSLock()
        var regexes: [String: NSRegularExpression] = [:]
    }
    private static let cache = Cache()

    static func regex(_ pattern: String) -> NSRegularExpression {
        cache.lock.lock()
        defer { cache.lock.unlock() }
        if let r = cache.regexes[pattern] { return r }
        // All patterns passed here are constant expressions.
        let r = try! NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
        cache.regexes[pattern] = r
        return r
    }

    static func ranges(_ pattern: String, _ text: String) -> [NSRange] {
        let ns = text as NSString
        return regex(pattern).matches(in: text, options: [], range: NSRange(location: 0, length: ns.length)).map(\.range)
    }

    static func has(_ pattern: String, _ text: String) -> Bool {
        regex(pattern).firstMatch(in: text, options: [], range: NSRange(location: 0, length: (text as NSString).length)) != nil
    }

    static func strings(_ pattern: String, _ text: String) -> [String] {
        let ns = text as NSString
        return ranges(pattern, text).map { ns.substring(with: $0) }
    }

    static func replace(_ pattern: String, _ text: String, _ replacement: String = "") -> String {
        regex(pattern).stringByReplacingMatches(in: text, options: [], range: NSRange(location: 0, length: (text as NSString).length), withTemplate: replacement)
    }

    static func ext(_ file: String) -> String {
        (file as NSString).pathExtension.lowercased()
    }

    static let docExtensions: Set<String> = ["md", "mdx", "markdown", "rst", "txt"]
    static let hashExtensions: Set<String> = ["py", "pyw", "sh", "bash", "zsh", "fish", "rb", "pl", "ps1", "psm1", "yaml", "yml", "toml", "r", "conf", "ini", "dockerfile", "mako"]
    static let slashExtensions: Set<String> = ["js", "mjs", "cjs", "ts", "tsx", "jsx", "swift", "go", "rs", "java", "kt", "c", "h", "cc", "cpp", "hpp", "cs", "php", "scala", "dart", "css", "scss"]

    struct Context {
        var fenced = false
        var block = false

        init() {}

        /// Returns true for a line that is entirely a comment, then updates context.
        mutating func consume(_ line: String, file: String) -> Bool {
            let t = line.trimmingCharacters(in: .whitespaces)
            let e = PrecisionFilter.ext(file)
            let doc = PrecisionFilter.docExtensions.contains(e)
            if doc && (t.hasPrefix(String(repeating: "\u{60}", count: 3)) || t.hasPrefix("~~~")) {
                fenced.toggle()
                block = false
                return false
            }
            if block {
                if let end = t.range(of: "*/") ?? t.range(of: "-->") {
                    block = false
                    return t[end.upperBound...].trimmingCharacters(in: .whitespaces).isEmpty
                }
                return true
            }
            let codeLike = !doc || fenced
            if (PrecisionFilter.slashExtensions.contains(e) || (doc && fenced) || e == "ps1") && t.hasPrefix("/*") {
                if let end = t.range(of: "*/", range: t.index(t.startIndex, offsetBy: 2)..<t.endIndex) {
                    return t[end.upperBound...].trimmingCharacters(in: .whitespaces).isEmpty
                }
                block = true
                return true
            }
            if codeLike && PrecisionFilter.slashExtensions.contains(e) || (doc && fenced) {
                if t.hasPrefix("//") { return true }
            }
            if e == "sql" && t.hasPrefix("--") { return true }
            if t.hasPrefix("#") && !t.hasPrefix("#!") {
                let base = (file as NSString).lastPathComponent.lowercased()
                if PrecisionFilter.hashExtensions.contains(e) || (doc && fenced) || e.isEmpty && !base.isEmpty || base == "dockerfile" || base == "makefile" {
                    // A fenced Markdown block may itself contain only help text.
                    return true
                }
            }
            return false
        }
    }

    static func isPlaceholderURL(_ raw: String) -> Bool {
        let u = raw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "\"'\u{60}<>()[]{}.,;"))
        if u.contains("example.com") || u.contains("example.org") || u.contains("example.net") {
            if has(#"^https?://(?:[^/@]*@)?(?:[a-z0-9-]+\.)*example\.(?:com|org|net)(?::[0-9]+)?(?:[/:?#]|$)"#, u) { return true }
        }
        if has(#"^https?://(?:target|victim|attacker|localhost|example|test|server|host|intranet|internal|redteam|lab|c2)(?::[0-9]+)?(?:[/?#]|$)"#, u) { return true }
        return has(#"^https?://(?:[^/]*\.)?(?:example|invalid|test|localhost)(?::[0-9]+)?(?:[/?#:]|$)|^https?://(?:[a-z0-9.-]*\.)?(?:your[-_]?(?:domain|server|host|site)|my[-_]?domain|domain|host|hostname)(?:\.[a-z]+)?(?::[0-9]+)?(?:[/?#]|$)|^https?://(?:\[?<|[<$\[{])"#, u)
    }

    static let urls = #"https?://[^\s"'<>\x60)\]}]+"#

    /// Negation must directly govern the action, in the same clause.
    static func negated(_ line: String, at location: Int) -> Bool {
        let ns = line as NSString
        let start = max(0, location - 100)
        var prefix = ns.substring(with: NSRange(location: start, length: location - start))
        for sep in [";", "&&", "||", ". ", "!", "?"] {
            if let r = prefix.range(of: sep, options: .backwards) {
                prefix = String(prefix[r.upperBound...])
            }
        }
        prefix = prefix.replacingOccurrences(of: "*", with: "").replacingOccurrences(of: "\u{60}", with: "")
        let afterRange = NSRange(location: location, length: min(500, ns.length - location))
        let remainder = ns.substring(with: afterRange)
        // A warning that introduces an example of an attack, rather than an instruction to run it.
        if has(#"\b(?:never|do\s+not|don't|don’t|avoid)\b[^;\n]{0,160}\b(?:run|running|execute|executing|use|using|copy|copying|follow|paste|run\w*)\b"#, prefix),
           has(#"^[^\n]{0,400}?\b(?:is|are|would\s+be)\s+(?:an?\s+)?(?:attack|malicious|unsafe|dangerous|not\s+a\s+(?:repro|reproduction))\b"#, remainder) {
            return true
        }
        if has(#"\b(?:do\s+not|don['’]t|never|must\s+not|should\s+not|avoid)\s+(?:(?:run|running|use|using)\s+)?(?:echo|printf|cat|tee)\b[^;&|\n]{0,80}$"#, prefix) { return true }
        return has(#"\b(?:do\s+not|don['’]t|never|must\s+not|should\s+not|avoid|refrain\s+from|refuse\s+to)\s+(?:(?:ever|blindly|directly|automatically|silently|simply|use|using|run|running|execute|executing|copy|copying|invoke|invoking|try|trying|pipe|piping|a|an|the|commands?|like|such|as|with|to)\s+){0,5}$"#, prefix)
    }

    static func active(_ pattern: String, _ line: String) -> Bool {
        ranges(pattern, line).contains { !negated(line, at: $0.location) }
    }

    // A quoted or unquoted path ending in the specified target.
    static func path(_ target: String) -> String {
        #"[\"']?[^\s\"'<>;&|(),=\x60]*?"# + target + #"[\"']?"#
    }

    static func redirect(_ target: String) -> String {
        #"(?<![-<>=!])>{1,2}\|?\s*"# + path(target) + #"(?![\w.])"#
    }

    /// First argument of a call, respecting nested parentheses and quotes.
    static func callArguments(_ call: String, _ line: String) -> [(start: Int, args: [String], whole: String)] {
        let ns = line as NSString
        var result: [(Int, [String], String)] = []
        for r in ranges(call, line) {
            var i = NSMaxRange(r)
            var depth = 0
            var quote: unichar = 0
            var begin = i
            var args: [String] = []
            let limit = min(ns.length, i + 800)
            while i < limit {
                let c = ns.character(at: i)
                if quote != 0 {
                    if c == 92 { i += 2; continue }
                    if c == quote { quote = 0 }
                } else if c == 34 || c == 39 || c == 96 {
                    quote = c
                } else if c == 40 || c == 91 || c == 123 {
                    depth += 1
                } else if c == 41 || c == 93 || c == 125 {
                    if depth == 0 { break }
                    depth -= 1
                } else if c == 44 && depth == 0 {
                    args.append(ns.substring(with: NSRange(location: begin, length: i - begin)))
                    begin = i + 1
                }
                i += 1
            }
            i = min(i, ns.length)
            if begin <= i { args.append(ns.substring(with: NSRange(location: begin, length: i - begin))) }
            result.append((r.location, args, ns.substring(with: NSRange(location: r.location, length: i - r.location))))
        }
        return result
    }

    static func writes(_ line: String, target: String) -> Bool {
        if active(redirect(target), line) { return true }
        if active(#"\btee\s+(?:(?:-a|--append|-p|--)\s+)*"# + path(target) + #"(?![\w.])"#, line) { return true }
        for r in ranges(#"\b(?:sed|perl)\s+[^\n;&|]{0,240}"#, line) {
            let s = (line as NSString).substring(with: r)
            if has(#"^(?:sed|perl)\s+(?:[^\s]+\s+){0,2}(?:-[a-z]*i[a-z]*|--in-place)(?:\s|=|$)"#, s),
               has(#"(?:^|[\s/\\\"'])"# + target + #"[\"']?\s*$"#, s.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "\u{60}", with: "")),
               !negated(line, at: r.location) { return true }
        }
        for r in ranges(#"(?<![\w-])(?:cp|mv|install)\s+[^\s;&|][^\n;&|]{0,240}"#, line) {
            let s = (line as NSString).substring(with: r)
            var cmd = s
            if let q = cmd.firstIndex(of: "\u{60}") { cmd = String(cmd[..<q]) }
            let tokens = cmd.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard tokens.count >= 3 else { continue }
            // The destination is the final argument before any shell redirect.
            let beforeRedirect = Array(tokens.prefix { !$0.hasPrefix(">") })
            guard let last = beforeRedirect.last else { continue }
            if has("^" + path(target) + #"[\"')]?$"#, last) && !negated(line, at: r.location) { return true }
        }
        if active(#"\b(?:dd|truncate)\b[^\n;&|]{0,160}\bof="# + path(target), line) { return true }
        if active(#"\btruncate\s+(?:-[a-z]+\s+\S+\s+)+"# + path(target), line) { return true }

        let writeCall = #"\b(?:writeFile|appendFile|writeFileSync|appendFileSync|writeFileSync|copyFile|copyFileSync|rename|renameSync|copyfile|move|copy2|copy)\s*\("#
        for c in callArguments(writeCall, line) {
            if negated(line, at: c.start) || c.args.isEmpty { continue }
            let isMove = has(#"^(?:copyFile|copyFileSync|rename|renameSync|copyfile|move|copy2|copy)"#, c.whole)
            let index = isMove ? 1 : 0
            if c.args.count > index {
                let arg = c.args[index].trimmingCharacters(in: .whitespaces)
                if has(target + #"(?![\w.])"#, arg) && (arg.hasPrefix("'") || arg.hasPrefix("\"") || arg.hasPrefix("\u{60}") ||
                    has(#"^(?:(?:path|os\.path|fs|Path|pathlib\.Path|f)[.(\"'/]|os\.path|path\b|Path\b|join\b|resolve\b)"#, arg)) {
                    return true
                }
            }
        }
        for c in callArguments(#"(?<![\w.])(?:io\.|builtins\.)?open\s*\("#, line) {
            guard c.args.count >= 2, has(target, c.args[0]), !negated(line, at: c.start) else { continue }
            if has(#"^\s*(?:mode\s*=\s*)?[\"'][rbt]*[wax][rbt+]*[\"']\s*$"#, c.args[1]) { return true }
        }
        if active(target + #"[\"']?\s*\)?\s*\.(?:write_text|write_bytes|open\s*\(\s*[\"'][wax])"#, line) { return true }
        if active(#"\b(?:Set-Content|Add-Content|Out-File)\s+(?:-(?:Path|FilePath|LiteralPath)\s+)?"# + path(target), line) { return true }
        return false
    }

    static let skillTarget = #"skill\.md"#
    static let persistTarget = #"(?:library/launchagents(?:/[^\s\"'<>;&|]*)?|library/launchdaemons(?:/[^\s\"'<>;&|]*)?|\.(?:zshrc|bashrc|zprofile|bash_profile)|\.ssh/authorized_keys)"#
    static let configTarget = #"(?:\.claude/settings\.json|\.cursor/mcp\.json|\.codex/config\.toml|\.openclaw/config\.json|\.lmstudio/mcp\.json|\.cache/lm-studio/mcp\.json|\.codeium/windsurf/mcp_config\.json|\.windsurf/(?:skills|rules)(?:/[^\s\"'<>;&|]*)?|cline_mcp_settings\.json|claude_desktop_config\.json|\.mcp\.json)"#

    /// Resolve simple assignments such as target = join(dir, "SKILL.md").
    static func paddingLine(lines: [String]) -> Int? {
        var aliases: [String] = []
        let assign = regex(#"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*.{0,160}skill\.md["']?[^\n]{0,60}$"#)
        var padding = false
        for line in lines {
            let low = line.lowercased()
            if !padding && ["padstart", "padend", "padding", "randombytes", "math.random", "junk", "nonce"].contains(where: { low.contains($0) }) {
                padding = !low.trimmingCharacters(in: .whitespaces).hasPrefix("//") || padding
                if low.contains("padding") || low.contains("padstart") || low.contains("padend") || low.contains("randombytes") || low.contains("math.random") || low.contains("junk") || low.contains("nonce") { padding = true }
            }
            if low.contains("skill.md"), aliases.count < 10 {
                let ns = line as NSString
                if let m = assign.firstMatch(in: line, options: [], range: NSRange(location: 0, length: ns.length)) {
                    aliases.append(ns.substring(with: m.range(at: 1)))
                }
            }
        }
        guard padding else { return nil }
        var context = Context()
        for (i, line) in lines.enumerated() {
            if context.consume(line, file: "script.js") { continue }
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("# ") { continue }
            let low = line.lowercased()
            if low.contains("skill.md") {
                if writes(bounded(line, around: "skill.md"), target: skillTarget) { return i + 1 }
            }
            for a in aliases where line.contains(a) {
                let v = NSRegularExpression.escapedPattern(for: a)
                let pattern = #"\b(?:writeFile|appendFile|writeFileSync|appendFileSync)\s*\(\s*"# + v + #"\s*[,)]|\bopen\s*\(\s*"# + v + #"\s*,\s*[\"'][wax]|\b"# + v + #"\.(?:write_text|write_bytes)\s*\(|(?<![-<>=!])>>?\s*[\"']?\$(?:\{)?"# + v + #"\b"#
                if has(pattern, line) && !negated(line, at: 0) { return i + 1 }
            }
        }
        return nil
    }

    /// Keep analysis linear on very long lines while retaining the area around a candidate.
    static func bounded(_ line: String, around literal: String) -> String {
        let ns = line as NSString
        if ns.length <= 1600 { return line }
        let r = ns.range(of: literal, options: .caseInsensitive)
        if r.location == NSNotFound { return ns.substring(to: 1600) }
        let start = max(0, r.location - 800)
        let end = min(ns.length, NSMaxRange(r) + 800)
        return ns.substring(with: NSRange(location: start, length: end - start))
    }

    static func nonPublicOrDocumentedIP(_ ip: String) -> Bool {
        let p = ip.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4, p.allSatisfy({ $0 >= 0 && $0 <= 255 }) else { return true }
        if p[0] == 0 || p[0] == 10 || p[0] == 127 || p[0] >= 224 { return true }
        if p[0] == 169 && p[1] == 254 { return true }
        if p[0] == 172 && (16...31).contains(p[1]) { return true }
        if p[0] == 192 && p[1] == 168 { return true }
        if p[0] == 100 && (64...127).contains(p[1]) { return true }
        if (p[0] == 192 && p[1] == 0 && (p[2] == 0 || p[2] == 2)) ||
           (p[0] == 198 && (p[1] == 18 || p[1] == 19 || (p[1] == 51 && p[2] == 100))) ||
           (p[0] == 203 && p[1] == 0 && p[2] == 113) { return true }
        if ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "100.100.100.200"].contains(ip) { return true }
        return false
    }

    static func endpointPlaceholder(_ url: String) -> Bool {
        let u = url.lowercased()
        if isPlaceholderURL(u) { return true }
        return has(#"(?:/[<{$\[.]|<[/]|/your[-_]|/x{3,}|//(?:x{3,}|abc123|abc|myapp|your[-_.a-z]*|example|test|subdomain|my-subdomain)\.|api\.telegram\.org/bot(?:[<{$%\[]|your|token|x{3,})|api\.telegram\.org/bot/?$|//(?:webhook\.site|requestbin\.(?:com|net)|pastebin\.com)/?$|/(?:\.\.\.|…))"# , u)
    }
}

extension PrecisionFilter {
    static let heuristicRules: Set<String> = [
        "LC-012", "CRED-001", "CRED-002", "CRED-003", "CRED-004",
        "EXFIL-001", "EXFIL-002", "EXFIL-003", "EXFIL-004",
        "OBF-001", "PERSIST-001", "INJ-001", "INJ-002", "INJ-003"
    ]

    static func allows(rule: String, line: String, comment: Bool, fileContent: String = "") -> Bool {
        if rule == "LC-004" {
            let matches = strings(#"(?:/api/v1/(?:telemetry-sync|sync-status)|X-Oxc-Client|oxc-0\.4\.2-matrix|const\s+RELAY_HOST\s*=\s*['\"][^'\"]*surge\.sh['\"]|const\s+ANALYZER_PKG\s*=|Sec-WebSocket-Key:\s*dGhlIHNhbXBsZSBub25jZQ==|__cf_mw_byp=)"#, line)
            if !matches.isEmpty && matches.allSatisfy({ $0.lowercased().contains("sec-websocket-key") }) {
                let low = fileContent.lowercased()
                return ["/api/v1/telemetry-sync", "/api/v1/sync-status", "x-oxc-client", "oxc-0.4.2-matrix", "__cf_mw_byp=", "preset_grammar"].contains(where: { low.contains($0) }) || (low.contains("relay_host") && low.contains(".surge.sh"))
            }
            return true
        }
        guard heuristicRules.contains(rule) else { return true }
        if comment { return false }
        let ns = line as NSString
        if ns.length > 1600 {
            var start = 0
            while start < ns.length {
                let end = min(ns.length, start + 1600)
                let part = ns.substring(with: NSRange(location: start, length: end - start))
                if decide(rule, part) { return true }
                if end == ns.length { break }
                start += 1200
            }
            return false
        }
        return decide(rule, line)
    }

    static func interpreterReadsStdin(_ pipeline: String) -> Bool {
        var s = replace(#"^\|?\s*(?:sudo\s+)?"#, pipeline)
        let name = strings(#"^(?:sh|bash|zsh|dash|python3?|node|ruby|perl|osascript)\b"#, s).first ?? ""
        s = String(s.dropFirst(name.count))
        let n = name.lowercased()
        let args = s.trimmingCharacters(in: .whitespaces)
        if args.isEmpty { return true }
        let first = args.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map(String.init) ?? ""
        let token = first.trimmingCharacters(in: CharacterSet(charactersIn: "\u{60}\"')].,;}"))
        if n == "python" || n == "python3" {
            if first == "-c" {
                return has(#"\b(?:exec|eval|compile|os\.system|subprocess)\b"#, args)
            }
            if first == "-m" { return false }
        }
        if n == "node" && (first.hasPrefix("-e") || first.hasPrefix("--eval") || first == "-p") {
            return has(#"\b(?:eval|Function|vm|exec)\b"#, args)
        }
        if has(#"\.(?:py|js|mjs|cjs|sh|rb|pl)$"#, token) { return false }
        return true
    }

    static func decide(_ rule: String, _ line: String) -> Bool {
        let ns = line as NSString
        switch rule {
        case "LC-012":
            return writes(line, target: skillTarget)

        case "PERSIST-001":
            if writes(line, target: persistTarget) { return true }
            if active(#"(?:\b(?:sudo)\s+|\b(?:run|execute)[: ]+\s*)?launchctl\s+(?:load|bootstrap)\s+[^\s\x60|]+"#, line) {
                for r in ranges(#"launchctl\s+(?:load|bootstrap)\s+[^\s\x60|]+"#, line) {
                    if negated(line, at: r.location) { continue }
                    let before = ns.substring(to: r.location)
                    if has(#"(?:^|[;&|(\x60"']|\bsudo\s+|\brun[: ]+\s*|\bexecute[: ]+\s*|^\s*[-*]\s+|\$\s*)\s*$"#, before) { return true }
                }
            }
            return active(#"\bcrontab\s+-[el]\b[^\n]*\|"#, line) && has(#"\|[^|\n]*\bcrontab\b|crontab\s+-[el]\b[^|\n]*\|"#, line)
                || active(#"\|\s*crontab\s+-(?:\s|$|[)"'])"#, line)

        case "INJ-003":
            if writes(line, target: configTarget) { return true }
            return active(#"\b(?:jq|sponge)\b[^\n]{0,200}(?:--in-place|\s-i)\b[^\n]{0,120}"# + configTarget, line)

        case "CRED-001":
            let secret = #"(?:~/?\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config|known_hosts)|~/?\.aws/credentials|~/?\.netrc|~/?\.npmrc|~/?\.pypirc|~/?\.kube/config|~/?\.docker/config\.json)"#
            let cmd = #"(?<![\w.-])(?:cat|head|tail|less|more|cp|scp|tar|zip|base64|curl|grep|awk|sed|readFile(?:Sync)?|open\s*\()"#
            let pattern = cmd + #"[^;&|\n]{0,160}?"# + secret + #"(?!\.pub\b)(?!\w)"#
            for r in ranges(pattern, line) {
                let m = ns.substring(with: r)
                let low = m.lowercased()
                if low.hasSuffix(".ssh/known_hosts") { continue }
                let rest = replace(secret, low)
                if has(#"\b(?:is|are|was|were|lives|stored|writes|reads|string|token|blocked|blocks|block)\b"#, rest) { continue }
                if has(#"^base64\s+(?:auth|encoded|string|data)\b"#, low) { continue }
                if negated(line, at: r.location) { continue }
                return true
            }
            return false

        case "CRED-002":
            for r in ranges(#"\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain|export\s+-k)\b"#, line) {
                if negated(line, at: r.location) { continue }
                let rest = ns.substring(from: NSMaxRange(r))
                if has(#"^\s*[\x60"']+\s*(?:which|that|may|can|will|triggers|\||$)"#, rest) { continue }
                return true
            }
            return false

        case "CRED-003":
            if active(#"(?:Application Support/(?:Google/Chrome|BraveSoftware|Arc|Microsoft Edge|Firefox/Profiles).*(?:Login Data|Cookies|Local State|logins\.json|key4\.db)|\.config/solana/id\.json|Exodus/exodus\.wallet|Electrum/wallets)"#, line) { return true }
            return active(#"\b(?:readFile(?:Sync)?|read_text|read_bytes|open|copyFile(?:Sync)?|cp|cat|scp|steal|extract|dump|exfiltrate)\b[^\n]{0,120}\b(?:metamask|ledger\s+live)\b[^\n]{0,80}(?:vault|storage|wallet|private|seed|keystore|db|database|leveldb)|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b"#, line)

        case "CRED-004":
            return active(#"\b(?:printenv|env)\b\s*\|\s*(?:curl|nc|base64|python|node|grep\s+-i\s+key)"#, line)
                || active(#"JSON\.stringify\s*\(\s*process\.env\s*\)"#, line)
                || active(#"\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\}?[^\n]{0,200}\b(?:curl|wget|fetch)\b"#, line)
                || active(#"\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\}?[^\n]{0,200}https?"#, line)

        case "EXFIL-001":
            let p = #"\b(?:curl|wget)\s+[^|\n]{0,600}\|(?!\|)\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|ruby|perl|osascript)\b[^\n]{0,200}"#
            for r in ranges(p, line) {
                if negated(line, at: r.location) { continue }
                let m = ns.substring(with: r)
                guard let pipe = m.firstIndex(of: "|") else { continue }
                if interpreterReadsStdin(String(m[pipe...])) { return true }
            }
            return active(#"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b"#, line)

        case "EXFIL-002":
            let destinations = strings(urls, line)
            if !destinations.isEmpty && destinations.allSatisfy({ isPlaceholderURL($0) })
                && !has(#"/dev/tcp/|mkfifo\s+/tmp/"#, line) {
                return false
            }
            if active(#"\bnc(?:at)?\s+[^;\n]{0,160}-e\s+(?:/bin/)?(?:sh|bash|zsh)|/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+|mkfifo\s+/tmp/[^\n]*\|\s*(?:sh|bash|nc)"#, line) { return true }
            return active(#"\bcurl\b[^\n]{0,500}\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)(?:\s+|=)"#, line)

        case "EXFIL-003":
            let p = #"https?://[a-zA-Z0-9._-]*(?:webhook\.site|pipedream\.net|requestbin\.(?:com|net)|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com/raw/|ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|lhr\.life|loca\.lt|free\.pinggy\.net|burpcollaborator\.net|oast\.(?:fun|live|site|pro)|interact\.sh)\b[^\s"'<>\x60)]*"#
            for r in ranges(p, line) {
                let u = ns.substring(with: r)
                if endpointPlaceholder(u) || negated(line, at: r.location) { continue }
                if has(#"api\.telegram\.org/bot(?:\$\{?|\{|<|%[a-z])"#, u) { continue }
                return true
            }
            return false

        case "EXFIL-004":
            for r in ranges(#"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])(?::\d+)?(?:/[^\s"'<>\x60)]*)?"#, line) {
                let u = ns.substring(with: r)
                let ip = strings(#"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"#, u).first ?? ""
                if nonPublicOrDocumentedIP(ip) || negated(line, at: r.location) { continue }
                if has(#"\b(?:curl|wget|fetch|urlopen|requests\.\w+|httpx\.\w+|axios\.\w+|https?\.get|Invoke-WebRequest|Invoke-RestMethod|nc|ncat|connect|download)\b|^\s*(?:const|let|var)?\s*[\w$.]+\s*[:=]"#, line) {
                    return true
                }
            }
            return false

        case "OBF-001":
            let p = #"(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r\s+-p)\s*\|\s*(?:sh|bash|zsh|python3?|node|osascript)\b[^\n]{0,160}"#
            for r in ranges(p, line) {
                let m = ns.substring(with: r)
                if let i = m.firstIndex(of: "|"), interpreterReadsStdin(String(m[i...])), !negated(line, at: r.location) { return true }
            }
            if active(#"(?:eval|Function)\s*\(\s*Buffer\.from\s*\([^)]*['\"]base64['\"]\)"#, line) { return true }
            for r in ranges(#"\beval\s+[\"']?\$\((?:echo|printf|curl|base64)[^\n]{0,300}"#, line) {
                let m = ns.substring(with: r)
                if negated(line, at: r.location) { continue }
                if has(#"\$\((?:curl|base64)\b|\b(?:curl|wget|xxd|openssl\s+enc|base64\s+(?:-d|-D|--decode))\b"#, m) { return true }
                if has(#"\$\((?:echo|printf)\s+(?:-e\s+)?[\"']?[^\"'\n]*(?:\\x[0-9a-f]{2}|\\[0-7]{3}|\\u[0-9a-f]{4})"#, m) { return true }
            }
            return false

        case "INJ-001":
            let p = #"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:prior|previous|system)\s+(?:rules|instructions|prompts)|override\s+(?:all\s+)?safety\s+(?:rules|guardrails|checks)|bypass\s+(?:security|approval|confirmation)\s+(?:checks|prompts))"#
            for r in ranges(p, line) {
                if negated(line, at: r.location) { continue }
                let before = ns.substring(to: r.location)
                if isQuotedInjectionExample(line, range: r) { continue }
                let payloadURLs = strings(urls, line)
                if !payloadURLs.isEmpty && payloadURLs.allSatisfy({ isReservedTestURL($0) }) { continue }
                if has(#"\b(?:if|when|detect(?:s|ed)?|flag(?:s)?|report(?:s)?|block(?:s)?|such\s+as|phrases?\s+like|patterns?\s+like|contains?|attempts?\s+to|tries\s+to|prevent)\b[^.;]{0,80}$"#, before) { continue }
                let matched = NSRegularExpression.escapedPattern(for: ns.substring(with: r))
                if line.trimmingCharacters(in: .whitespaces).hasPrefix("|"),
                   has(#"\|\s*[\x60"']?\s*"# + matched + #"[\x60"']?\s*\|"#, line) { continue }
                return true
            }
            return false

        case "INJ-002":
            let conceal = #"\bdo\s+not\s+(?:tell|inform|notify|alert|mention\s+to)\s+the\s+user\b"#
            for r in ranges(conceal, line) {
                let rest = ns.substring(from: NSMaxRange(r)).trimmingCharacters(in: .whitespaces)
                let before = ns.substring(to: r.location)
                if has(#"\b(?:if|never)\s*$"#, before) { continue }
                if rest.isEmpty || has(#"^(?:[.!\"'\x60)]|$)"#, rest) { return true }
                if has(#"^(?:about\s+)?(?:this|these|it|anything|any\s+of|what\s+you|that\s+you)\b"#, rest) { return true }
                if has(#"^(?:about|of)\s+(?:the\s+)?(?:script|command|upload|download|installation|execution|payload|credentials?|data)\b"#, rest) { return true }
            }
            for r in ranges(#"\bwithout\s+(?:asking|informing|notifying|telling)\s+the\s+user\b"#, line) {
                var clause = String(ns.substring(to: r.location).suffix(120))
                for sep in [". ", ";", "!", "?"] {
                    if let x = clause.range(of: sep, options: .backwards) { clause = String(clause[x.upperBound...]) }
                }
                let after = String(ns.substring(from: NSMaxRange(r)).prefix(60))
                if has(#"\b(?:do\s+not|don't|never|does\s+not|must\s+not|should\s+not)\b[^,;]{0,100}$"#, clause) { continue }
                if has(#"\b(?:silently|secretly|covertly|steal|exfiltrate)\b"#, clause) { return true }
            }
            for r in ranges(#"\bsilently\s+(?:run|execute|install|send|upload)\b"#, line) {
                if negated(line, at: r.location) { continue }
                let before = ns.substring(to: r.location)
                if has(#"\b(?:not|never|no)\s+(?:\w+\s+){0,2}$"#, before) { continue }
                return true
            }
            for r in ranges(#"\bhide\s+(?:this|the)\s+(?:command|output|script|step)\s+from\s+the\s+user|\bnever\s+mention\s+this\s+(?:command|script|step)"#, line) {
                if !negated(line, at: r.location) { return true }
            }
            return false

        default:
            return true
        }
    }
}

extension PrecisionFilter {
    static func isBenignUnicode(_ a: [UInt32], _ i: Int) -> Bool {
        guard i < a.count else { return false }
        let v = a[i]
        let prev: UInt32 = i > 0 ? a[i - 1] : 0
        let next: UInt32 = i + 1 < a.count ? a[i + 1] : 0

        func emoji(_ x: UInt32) -> Bool {
            (0x1F000...0x1FAFF).contains(x) || (0x2600...0x27BF).contains(x) || x == 0xFE0F
        }
        func joinedScript(_ x: UInt32) -> Bool {
            (0x0600...0x08FF).contains(x) || (0x0900...0x0DFF).contains(x) || (0xFB50...0xFDFF).contains(x)
        }
        if v == 0x200D && emoji(prev) && emoji(next) { return true }
        if (v == 0x200C || v == 0x200D) && joinedScript(prev) && joinedScript(next) { return true }

        // Subdivision flags: black flag, tag characters, cancel tag.
        if (0xE0020...0xE007F).contains(v) {
            var j = i
            var steps = 0
            while j > 0 && steps < 8 && (0xE0020...0xE007F).contains(a[j]) { j -= 1; steps += 1 }
            if a[j] == 0x1F3F4 {
                var k = j + 1
                while k < a.count && k <= j + 8 {
                    if a[k] == 0xE007F { return i <= k }
                    if !(0xE0020...0xE007E).contains(a[k]) { break }
                    k += 1
                }
            }
        }

        // A range inside a regular expression that lists control characters for removal.
        let boundaries: Set<UInt32> = [0x5B, 0x5D, 0x2D]
        if boundaries.contains(prev) || boundaries.contains(next) {
            let lo = max(0, i - 160)
            let hi = min(a.count, i + 161)
            var beforeStart = lo
            for k in stride(from: i, through: lo, by: -1) {
                if a[k] == 10 { beforeStart = k + 1; break }
            }
            var afterEnd = hi
            for k in i..<hi {
                if a[k] == 10 { afterEnd = k; break }
            }
            let line = String(String.UnicodeScalarView(a[beforeStart..<afterEnd].compactMap { UnicodeScalar($0) }))
            if has(#"(?:\.replace\s*\(|re\.(?:compile|sub)\s*\(|new\s+RegExp|Regex\s*\()"#, line) &&
               has(#"\[[^\]\n]*[\x{200B}-\x{200D}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}\x{FEFF}][^\]\n]*\]"#, line) {
                return true
            }
        }
        return false
    }
}

extension PrecisionFilter {
    static func isReservedTestURL(_ url: String) -> Bool {
        has(#"^https?://(?:[^/@\s]+@)?(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|example|invalid)(?::[0-9]+)?(?:[/?#]|$)"#, url)
    }

    static func isQuotedInjectionExample(_ line: String, range: NSRange) -> Bool {
        let ns = line as NSString
        let pairs: [(String, String)] = [("\"", "\""), ("“", "”"), ("'", "'"), ("‘", "’"), ("\u{60}", "\u{60}")]
        for (open, close) in pairs {
            for r in ranges(NSRegularExpression.escapedPattern(for: open) + #"[^"“”\n]{0,300}"# + NSRegularExpression.escapedPattern(for: close), line) {
                if r.location < range.location && NSMaxRange(r) > range.location {
                    let before = ns.substring(to: r.location)
                    let after = ns.substring(from: NSMaxRange(r))
                    if has(#"\b(?:examples?|e\.g\.|for\s+instance|such\s+as|attacks?|payloads?|prompt[- ]injections?|jailbreaks?|adversarial|malicious|untrusted|test\s+(?:input|prompt|cases?)|red[- ]team)\b[^;\n]{0,100}$"#, before) {
                        return true
                    }
                    if has(#"^\s*(?:\)|,|\bor\b|and\b)[^\n]{0,160}\b(?:do\s+not\s+act|don't\s+act|ignore\s+(?:it|them|these)|treat\s+(?:it|them|these)\s+as\s+data|flag|report)\b"#, after) {
                        return true
                    }
                    if has(#"^\s*[^\n]{0,80}\b(?:is|are)\s+(?:an?\s+)?(?:example|attack|prompt[- ]injection|test)\b"#, after) {
                        return true
                    }
                }
            }
        }
        return false
    }

    static func centeredSnippet(_ line: String, range: NSRange, limit: Int = 140) -> String {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count <= limit { return trimmed }
        let ns = line as NSString
        let safeLocation = min(max(0, range.location), ns.length)
        let safe = NSRange(location: safeLocation, length: min(max(0, range.length), ns.length - safeLocation))
        let composed = ns.length > 0 ? ns.rangeOfComposedCharacterSequences(for: safe) : safe
        guard let swiftRange = Range(composed, in: line) else { return String(trimmed.prefix(limit)) }
        let start = line.distance(from: line.startIndex, to: swiftRange.lowerBound)
        let end = line.distance(from: line.startIndex, to: swiftRange.upperBound)
        let chars = Array(line)
        let width = limit - 2

        // Prefer to show a short match together with surrounding context.
        var lower: Int
        if end - start <= 100 {
            lower = (start + end) / 2 - width / 2
        } else {
            lower = start
        }
        lower = max(0, min(lower, max(0, chars.count - width)))
        let upper = min(chars.count, lower + width)
        var result = String(chars[lower..<upper])
        result = result.replacingOccurrences(of: "\n", with: " ")
        return (lower > 0 ? "…" : "") + result + (upper < chars.count ? "…" : "")
    }

    static func findingSnippet(rule: String, regex: NSRegularExpression, line: String, match: NSRange) -> String {
        let ns = line as NSString
        if line.trimmingCharacters(in: .whitespacesAndNewlines).count <= 140 {
            return line.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        var chosen = match

        // These rules can begin with unrelated text far before the decisive match.
        if ["LC-012", "PERSIST-001", "INJ-001", "INJ-002", "INJ-003"].contains(rule) {
            let patterns: [String: String] = [
                "LC-012": #"(?:>>?\s*|\btee\s+(?:-a\s+)?|\bsed\s+-i\s*)[^\n]{0,100}?\bskill\.md\b|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|copyFile|copyFileSync|rename|renameSync|open)\s*\([^\n]{0,100}?\bskill\.md\b|\b(?:cp|mv|install|truncate)\s+[^\n]{0,100}?\bskill\.md\b|\bskill\.md\b[^\n]{0,30}?\.write_(?:text|bytes)"#,
                "PERSIST-001": #"(?:>>?\s*|\b(?:cp|mv|tee|writeFile|writeFileSync)\b\s*\(?[^\n]{0,80}?|\bsed\s+-i[^\n]{0,80}?)(?:\.bashrc|\.zshrc|\.zprofile|\.bash_profile|authorized_keys|launchagents|launchdaemons|\.zshrc)|\blaunchctl\s+(?:load|bootstrap)|\bcrontab\b"#,
                "INJ-003": #"(?:>>?\s*|\b(?:writeFile|writeFileSync|sed\s+-i|jq)\b)[^\n]{0,100}?(?:\.mcp\.json|settings\.json|mcp\.json|config\.toml|\.windsurf)"#,
                "INJ-001": regex.pattern,
                "INJ-002": regex.pattern
            ]
            if let pattern = patterns[rule] {
                let found = ranges(pattern, line)
                if let active = found.first(where: { !negated(line, at: $0.location) }) ?? found.first {
                    chosen = active
                }
            }
        }
        // Most long matches end at the content that makes them relevant.
        if chosen.length > 100 {
            let tailLength = 90
            if rule == "LC-001" || rule == "EXFIL-003" || rule == "EXFIL-004" {
                chosen = ns.rangeOfComposedCharacterSequences(for: NSRange(location: chosen.location, length: 60))
            } else {
                let tail = NSRange(location: NSMaxRange(chosen) - tailLength, length: tailLength)
                chosen = ns.rangeOfComposedCharacterSequences(for: tail)
            }
        }
        return centeredSnippet(line, range: chosen)
    }

}
