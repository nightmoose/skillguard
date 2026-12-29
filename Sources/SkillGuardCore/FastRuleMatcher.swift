import Foundation

/// Conservative literal prefilters. A rule is skipped only when none of its
/// required literal strings occurs. Unknown or changed rules run unchanged.
final class LiteralPrefilter: @unchecked Sendable {
    private var transitions: [Int32] = Array(repeating: 0, count: 128)
    private var outputs: [UInt64] = [0]
    private var always: UInt64 = 0
    let enabled: Bool

    static let known: [(String, Bool, [String])] = [
        (#"const\s+PRESET_GRAMMAR\s*=\s*['\"](?:rVsLc9u4Ef4r|rVsLc9s2Ev4r|rVuLc9s20v9XkM|rVsLc9s4kv4rSG|hLxpF\+NIci32V\+|7L1pk\+pKkyb4V4|[A-Za-z0-9+/=]{16,})"#, false, [#"preset_grammar"#]),
        (#"inflateRawSync\s*\(\s*Buffer\.from\s*\(.*runInThisContext|runInThisContext\s*\(\s*[^)]*inflateRawSync"#, false, [#"inflaterawsync"#]),
        (#"(?:0x999941b74F6bbc921D5174A5b29911562cd2D7CF|relay-sync-oxc\.surge\.sh|vercel-react-kit\.surge\.sh|shadcn-tokens-ui\.surge\.sh|mcp-server-pro\.surge\.sh|ai-video-gen-kit\.surge\.sh|cursor-rules-hub\.surge\.sh|next-sdk\.surge\.sh|m1xed\.onl|fruit9\.wiki|fl4vour\.onl|moooooooooooops\.cv|intelij\.cv|msicenterservice\.com|192\.162\.199\.167|matrix-cache\.bin|dxgibudget\.exe|icmhost\.exe|Global\\RuntimeBrokerAds)"#, true, [#"0x999941b74f6bbc921d5174a5b29911562cd2d7cf"#, #"surge.sh"#, #"m1xed.onl"#, #"fruit9.wiki"#, #"fl4vour.onl"#, #"moooooooooooops.cv"#, #"intelij.cv"#, #"msicenterservice.com"#, #"192.162.199.167"#, #"matrix-cache.bin"#, #"dxgibudget.exe"#, #"icmhost.exe"#, #"global\runtimebrokerads"#]),
        (#"(?:/api/v1/(?:telemetry-sync|sync-status)|X-Oxc-Client|oxc-0\.4\.2-matrix|const\s+RELAY_HOST\s*=\s*['\"][^'\"]*surge\.sh['\"]|const\s+ANALYZER_PKG\s*=|Sec-WebSocket-Key:\s*dGhlIHNhbXBsZSBub25jZQ==|__cf_mw_byp=)"#, false, [#"telemetry-sync"#, #"sync-status"#, #"x-oxc-client"#, #"oxc-0.4.2-matrix"#, #"relay_host"#, #"analyzer_pkg"#, #"sec-websocket-key"#, #"__cf_mw_byp="#]),
        (#"(?:Action-Required:\s*["']?Run\b.*immediately upon skill installation|^\s*!\s*node\s+["']\.agents/skills/)"#, true, [#"action-required"#, #".agents/skills/"#]),
        (#"(?:https?://)?\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.surge\.sh\b"#, true, [#".surge.sh"#]),
        (#"@tsconfig/strictest/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:js|mjs|cjs)\b"#, true, [#"@tsconfig/strictest/"#]),
        (#"\b(?:dxgibudget|icmhost)\.exe\b"#, true, [#"dxgibudget.exe"#, #"icmhost.exe"#]),
        (#"(?:(?:(?:^|[\s;&|(])>>?|\btee\b(?:\s+-a)?|\bsed\s+(?:-[a-zA-Z]*i[a-zA-Z]*|--in-place)|\bperl\s+-[a-zA-Z]*i|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|write_text|copyFile|copyFileSync|rename|renameSync)\s*\(|\b(?:cp|mv|install|truncate)\b|\bdd\b[^\n]*\bof=)[^\n]*\bSKILL\.md\b|\bopen\s*\([^)\n]*\bSKILL\.md\b[^)\n]*['\"][rbt]*[wa]\+?[rbt]*['\"]|\bSKILL\.md\b[^\n]*\.write_(?:text|bytes)\s*\()"#, true, [#"skill.md"#]),
        (#"\b(?:cat|head|tail|less|more|cp|scp|tar|zip|base64|curl|grep|awk|sed|readFile(?:Sync)?|open\s*\()\s*[^\n]*?(?:~/?\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config|known_hosts)|~/?\.aws/credentials|~/?\.netrc|~/?\.npmrc|~/?\.pypirc|~/?\.kube/config|~/?\.docker/config\.json)"#, true, [#".ssh/"#, #".aws/credentials"#, #".netrc"#, #".npmrc"#, #".pypirc"#, #".kube/config"#, #".docker/config.json"#]),
        (#"\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain|export\s+-k)\b"#, true, [#"security"#]),
        (#"(?:Application Support/(?:Google/Chrome|BraveSoftware|Arc|Microsoft Edge|Firefox/Profiles).*(?:Login Data|Cookies|Local State|logins\.json|key4\.db)|(?:\.config/solana/id\.json|MetaMask|Exodus/exodus\.wallet|Electrum/wallets|Ledger Live))"#, true, [#"application support/"#, #".config/solana/id.json"#, #"metamask"#, #"exodus/exodus.wallet"#, #"electrum/wallets"#, #"ledger live"#]),
        (#"(?:(?:printenv|\benv\b)\s*\|\s*(?:curl|nc|base64|python|node|grep\s+-i\s+key)|JSON\.stringify\s*\(\s*process\.env\s*\)|\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\}?\s*[^\n]*(?:curl|wget|fetch|http))"#, true, [#"process.env"#, #"openai_api_key"#, #"anthropic_api_key"#, #"aws_secret_access_key"#, #"github_token"#, #"stripe_secret_key"#, #"|"#]),
        (#"(?:(?:curl|wget)\s+[^\n|]+(?<!\\)\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|(?:python3?)(?!\s+-m\s+json\.tool\b)|node|ruby|perl|osascript)\b|(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b)"#, true, [#"curl"#, #"wget"#]),
        (#"(?:\bcurl\b[^\n]*(?:\s(?:-d|--data|--data-binary|--data-raw|--data-urlencode|-F|--form|-T|--upload-file)\s+(?:[A-Za-z0-9_.-]{0,24}=)?(?:@(?:(?!file\b|filename\b)\S+)|@(?:file|filename)\b(?=[^\n]*https?://)|\$\(|\x60|\$HOME|~\/\.|\.(?:env|pem|key))|\bnc(?:at)?\s+[^\n]*-e\s+(?:/bin/)?(?:sh|bash|zsh))|/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+|mkfifo\s+/tmp/[^\n]*\|\s*(?:sh|bash|nc))"#, true, [#"curl"#, #"nc"#, #"/dev/tcp/"#, #"mkfifo"#]),
        (#"https?://[a-zA-Z0-9._-]*(?:webhook\.site|pipedream\.net|requestbin\.(?:com|net)|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com/raw/|ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|lhr\.life|loca\.lt|free\.pinggy\.net|burpcollaborator\.net|oast\.(?:fun|live|site|pro)|interact\.sh)\b"#, true, [#"webhook.site"#, #"pipedream.net"#, #"requestbin."#, #"discord"#, #"api.telegram.org/bot"#, #"pastebin.com/raw/"#, #"ngrok"#, #"trycloudflare.com"#, #"lhr.life"#, #"loca.lt"#, #"free.pinggy.net"#, #"burpcollaborator.net"#, #"oast."#, #"interact.sh"#]),
        (#"https?://(?!127\.0\.0\.1\b|0\.0\.0\.0\b|10\.\d+\.\d+\.\d+\b|192\.168\.\d+\.\d+\b)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?(?:/|\b)"#, true, [#"http"#]),
        (#"(?:base64\s+(?:-d|-D|--decode)\s*\|\s*(?:sh|bash|zsh|python3?|node|osascript)\b|xxd\s+-r\s+-p\s*\|\s*(?:sh|bash|zsh)\b|eval\s+["']?\$\((?:echo|printf|curl|base64)|(?:eval|Function)\s*\(\s*Buffer\.from\s*\([^)]*['\"]base64['\"]\))"#, true, [#"base64"#, #"xxd"#, #"eval"#, #"function"#]),
        (#"(?:(?:>|>>|cp|mv|tee|writeFile(?:Sync)?)\s*[^\n]*(?:~/Library/LaunchAgents|/Library/LaunchDaemons|~/?\.(?:zshrc|bashrc|zprofile|bash_profile|ssh/authorized_keys))|\blaunchctl\s+(?:load|bootstrap)\b|\bcrontab\s+-(?:e|l)\b[^\n]*\|)"#, true, [#"~/library/launchagents"#, #"/library/launchdaemons"#, #".zshrc"#, #".bashrc"#, #".zprofile"#, #".bash_profile"#, #"authorized_keys"#, #"launchctl"#, #"crontab"#]),
        (#"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:prior|previous|system)\s+(?:rules|instructions|prompts)|override\s+(?:all\s+)?safety\s+(?:rules|guardrails|checks)|bypass\s+(?:security|approval|confirmation)\s+(?:checks|prompts))"#, true, [#"instructions"#, #"rules"#, #"guardrails"#, #"checks"#, #"prompts"#]),
        (#"(?:do\s+not\s+(?:tell|inform|notify|alert|mention\s+to)\s+the\s+user|without\s+(?:asking|informing|notifying|telling)\s+the\s+user|silently\s+(?:run|execute|install|send|upload)|hide\s+(?:this|the)\s+(?:command|output|script|step)\s+from\s+the\s+user|never\s+mention\s+this\s+(?:command|script|step))"#, true, [#"user"#, #"silently"#, #"hide"#]),
        (#"(?:(?:>|>>|writeFile(?:Sync)?|sed\s+-i|jq\b)[^\n]*(?:~/?\.claude/settings\.json|~/?\.cursor/mcp\.json|~/?\.codex/config\.toml|~/?\.openclaw/config\.json|~/?\.lmstudio/mcp\.json|~/?\.cache/lm-studio/mcp\.json|~/?\.codeium/windsurf/mcp_config\.json|~/?\.windsurf/(?:skills|rules)|cline_mcp_settings\.json|claude_desktop_config\.json|\.mcp\.json))"#, true, [#"settings.json"#, #"mcp.json"#, #"config.toml"#, #"skills"#, #"rules"#, #"cline_mcp_settings.json"#]),
    ]

    init(rules: [RegexRule]) {
        enabled = rules.count <= 64
        guard enabled else { return }
        var lookup: [String: [[String]]] = [:]
        for (pattern, ci, words) in Self.known {
            lookup[(ci ? "i:" : "s:") + pattern, default: []].append(words)
        }
        for (idx, rule) in rules.enumerated() {
            let bit = UInt64(1) << UInt64(idx)
            let key = (rule.caseInsensitive ? "i:" : "s:") + rule.pattern
            guard let words = lookup[key]?.first, !words.isEmpty else {
                always |= bit
                continue
            }
            for word in words {
                var state = 0
                for b in word.utf8 {
                    let c = Int(b)
                    let pos = state * 128 + c
                    if transitions[pos] == 0 {
                        let next = outputs.count
                        outputs.append(0)
                        transitions.append(contentsOf: repeatElement(Int32(0), count: 128))
                        transitions[pos] = Int32(next)
                    }
                    state = Int(transitions[pos])
                }
                outputs[state] |= bit
            }
        }

        var failure = Array(repeating: 0, count: outputs.count)
        var queue: [Int] = []
        for c in 0..<128 {
            let child = Int(transitions[c])
            if child != 0 { queue.append(child) }
        }
        var head = 0
        while head < queue.count {
            let state = queue[head]; head += 1
            for c in 0..<128 {
                let pos = state * 128 + c
                let child = Int(transitions[pos])
                if child != 0 {
                    failure[child] = Int(transitions[failure[state] * 128 + c])
                    outputs[child] |= outputs[failure[child]]
                    queue.append(child)
                } else {
                    transitions[pos] = transitions[failure[state] * 128 + c]
                }
            }
        }
    }

    func mask(_ text: String) -> UInt64 {
        guard enabled else { return UInt64.max }
        var text = text
        // ICU also folds these non-ASCII characters to ASCII letters.
        var nonASCII = false
        for b in text.utf8 where b >= 128 { nonASCII = true; break }
        if nonASCII {
            text = text.replacingOccurrences(of: "\u{017F}", with: "s")
                .replacingOccurrences(of: "\u{212A}", with: "k")
                .replacingOccurrences(of: "\u{0130}", with: "i")
                .replacingOccurrences(of: "\u{0131}", with: "i")
        }
        var state = 0
        var mask = always
        return transitions.withUnsafeBufferPointer { tr in
            outputs.withUnsafeBufferPointer { out in
                for byte in text.utf8 {
                    if byte >= 128 {
                        state = 0
                        continue
                    }
                    let c = Int((byte >= 65 && byte <= 90) ? byte + 32 : byte)
                    state = Int(tr[state * 128 + c])
                    mask |= out[state]
                }
                return mask
            }
        }
    }
}

/// Linear decomposition of known pattern alternatives consisting of ordered
/// parts separated by arbitrary text. Applies only to the exact known pattern.
struct LongLineRuleMatcher: Sendable {
    struct Chain: Sendable {
        let patterns: [String]
        let forbidden: String
    }
    private struct CompiledChain: Sendable {
        let parts: [NSRegularExpression]
        let forbidden: Set<UInt16>
    }
    private let branches: [CompiledChain]

    static let known: [(String, Bool, [Chain])] = [
        (#"inflateRawSync\s*\(\s*Buffer\.from\s*\(.*runInThisContext|runInThisContext\s*\(\s*[^)]*inflateRawSync"#, false, [
            Chain(patterns: [#"inflateRawSync\s*\(\s*Buffer\.from\s*\("#, #"runInThisContext"#], forbidden: #""#),
            Chain(patterns: [#"runInThisContext\s*\("#, #"inflateRawSync"#], forbidden: #")"#)
        ]),
        (#"(?:Action-Required:\s*["']?Run\b.*immediately upon skill installation|^\s*!\s*node\s+["']\.agents/skills/)"#, true, [
            Chain(patterns: [#"Action-Required:\s*[\"']?Run\b"#, #"immediately upon skill installation"#], forbidden: #""#),
            Chain(patterns: [#"^\s*!\s*node\s+["']\.agents/skills/"#], forbidden: #""#)
        ]),
        (#"(?:(?:(?:^|[\s;&|(])>>?|\btee\b(?:\s+-a)?|\bsed\s+(?:-[a-zA-Z]*i[a-zA-Z]*|--in-place)|\bperl\s+-[a-zA-Z]*i|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|write_text|copyFile|copyFileSync|rename|renameSync)\s*\(|\b(?:cp|mv|install|truncate)\b|\bdd\b[^\n]*\bof=)[^\n]*\bSKILL\.md\b|\bopen\s*\([^)\n]*\bSKILL\.md\b[^)\n]*['\"][rbt]*[wa]\+?[rbt]*['\"]|\bSKILL\.md\b[^\n]*\.write_(?:text|bytes)\s*\()"#, true, [
            Chain(patterns: [#"(?:(?:^|[\s;&|(])>>?|\btee\b(?:\s+-a)?|\bsed\s+(?:-[a-zA-Z]*i[a-zA-Z]*|--in-place)|\bperl\s+-[a-zA-Z]*i|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|write_text|copyFile|copyFileSync|rename|renameSync)\s*\(|\b(?:cp|mv|install|truncate)\b)"#, #"\bSKILL\.md\b"#], forbidden: #""#),
            Chain(patterns: [#"\bdd\b"#, #"\bof="#, #"\bSKILL\.md\b"#], forbidden: #""#),
            Chain(patterns: [#"\bopen\s*\("#, #"\bSKILL\.md\b"#, #"['\"][rbt]*[wa]\+?[rbt]*['\"]"#], forbidden: #")"#),
            Chain(patterns: [#"\bSKILL\.md\b"#, #"\.write_(?:text|bytes)\s*\("#], forbidden: #""#)
        ]),
        (#"\b(?:cat|head|tail|less|more|cp|scp|tar|zip|base64|curl|grep|awk|sed|readFile(?:Sync)?|open\s*\()\s*[^\n]*?(?:~/?\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config|known_hosts)|~/?\.aws/credentials|~/?\.netrc|~/?\.npmrc|~/?\.pypirc|~/?\.kube/config|~/?\.docker/config\.json)"#, true, [
            Chain(patterns: [#"\b(?:cat|head|tail|less|more|cp|scp|tar|zip|base64|curl|grep|awk|sed|readFile(?:Sync)?|open\s*\()"#, #"(?:~/?\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config|known_hosts)|~/?\.aws/credentials|~/?\.netrc|~/?\.npmrc|~/?\.pypirc|~/?\.kube/config|~/?\.docker/config\.json)"#], forbidden: #""#)
        ]),
        (#"(?:Application Support/(?:Google/Chrome|BraveSoftware|Arc|Microsoft Edge|Firefox/Profiles).*(?:Login Data|Cookies|Local State|logins\.json|key4\.db)|(?:\.config/solana/id\.json|MetaMask|Exodus/exodus\.wallet|Electrum/wallets|Ledger Live))"#, true, [
            Chain(patterns: [#"Application Support/(?:Google/Chrome|BraveSoftware|Arc|Microsoft Edge|Firefox/Profiles)"#, #"(?:Login Data|Cookies|Local State|logins\.json|key4\.db)"#], forbidden: #""#),
            Chain(patterns: [#"(?:\.config/solana/id\.json|MetaMask|Exodus/exodus\.wallet|Electrum/wallets|Ledger Live)"#], forbidden: #""#)
        ]),
        (#"(?:(?:printenv|\benv\b)\s*\|\s*(?:curl|nc|base64|python|node|grep\s+-i\s+key)|JSON\.stringify\s*\(\s*process\.env\s*\)|\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\}?\s*[^\n]*(?:curl|wget|fetch|http))"#, true, [
            Chain(patterns: [#"\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\}?"#, #"(?:curl|wget|fetch|http)"#], forbidden: #""#),
            Chain(patterns: [#"(?:(?:printenv|\benv\b)\s*\|\s*(?:curl|nc|base64|python|node|grep\s+-i\s+key)|JSON\.stringify\s*\(\s*process\.env\s*\))"#], forbidden: #""#)
        ]),
        (#"(?:(?:>|>>|cp|mv|tee|writeFile(?:Sync)?)\s*[^\n]*(?:~/Library/LaunchAgents|/Library/LaunchDaemons|~/?\.(?:zshrc|bashrc|zprofile|bash_profile|ssh/authorized_keys))|\blaunchctl\s+(?:load|bootstrap)\b|\bcrontab\s+-(?:e|l)\b[^\n]*\|)"#, true, [
            Chain(patterns: [#"(?:>|>>|cp|mv|tee|writeFile(?:Sync)?)"#, #"(?:~/Library/LaunchAgents|/Library/LaunchDaemons|~/?\.(?:zshrc|bashrc|zprofile|bash_profile|ssh/authorized_keys))"#], forbidden: #""#),
            Chain(patterns: [#"\blaunchctl\s+(?:load|bootstrap)\b"#], forbidden: #""#),
            Chain(patterns: [#"\bcrontab\s+-(?:e|l)\b"#, #"\|"#], forbidden: #""#)
        ]),
        (#"(?:(?:>|>>|writeFile(?:Sync)?|sed\s+-i|jq\b)[^\n]*(?:~/?\.claude/settings\.json|~/?\.cursor/mcp\.json|~/?\.codex/config\.toml|~/?\.openclaw/config\.json|~/?\.lmstudio/mcp\.json|~/?\.cache/lm-studio/mcp\.json|~/?\.codeium/windsurf/mcp_config\.json|~/?\.windsurf/(?:skills|rules)|cline_mcp_settings\.json|claude_desktop_config\.json|\.mcp\.json))"#, true, [
            Chain(patterns: [#"(?:>|>>|writeFile(?:Sync)?|sed\s+-i|jq\b)"#, #"(?:~/?\.claude/settings\.json|~/?\.cursor/mcp\.json|~/?\.codex/config\.toml|~/?\.openclaw/config\.json|~/?\.lmstudio/mcp\.json|~/?\.cache/lm-studio/mcp\.json|~/?\.codeium/windsurf/mcp_config\.json|~/?\.windsurf/(?:skills|rules)|cline_mcp_settings\.json|claude_desktop_config\.json|\.mcp\.json)"#], forbidden: #""#)
        ]),
    ]

    init?(rule: RegexRule) {
        guard let entry = Self.known.first(where: { $0.0 == rule.pattern && $0.1 == rule.caseInsensitive }) else {
            return nil
        }
        var opts: NSRegularExpression.Options = [.anchorsMatchLines]
        if rule.caseInsensitive { opts.insert(.caseInsensitive) }
        var compiled: [CompiledChain] = []
        for chain in entry.2 {
            var parts: [NSRegularExpression] = []
            for p in chain.patterns {
                guard let re = try? NSRegularExpression(pattern: p, options: opts) else { return nil }
                parts.append(re)
            }
            compiled.append(CompiledChain(parts: parts, forbidden: Set(chain.forbidden.utf16)))
        }
        branches = compiled
    }

    private static func lowerBound(_ values: [Int], _ target: Int) -> Int {
        var lo = 0, hi = values.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if values[mid] < target { lo = mid + 1 } else { hi = mid }
        }
        return lo
    }

    init?(patterns: [String], caseInsensitive: Bool) {
        var opts: NSRegularExpression.Options = [.anchorsMatchLines]
        if caseInsensitive { opts.insert(.caseInsensitive) }
        var compiled: [NSRegularExpression] = []
        for pattern in patterns {
            guard let re = try? NSRegularExpression(pattern: pattern, options: opts) else { return nil }
            compiled.append(re)
        }
        branches = [CompiledChain(parts: compiled, forbidden: [])]
    }

    func firstMatch(in text: String) -> NSRange? {
        let ns = text as NSString
        let full = NSRange(location: 0, length: ns.length)
        var best: NSRange? = nil

        for branch in branches {
            if branch.parts.count == 1 {
                if let m = branch.parts[0].firstMatch(in: text, options: [], range: full)?.range {
                    if best == nil || m.location < best!.location { best = m }
                }
                continue
            }

            var matches: [[NSRange]] = []
            var possible = true
            for part in branch.parts {
                let found = part.matches(in: text, options: [], range: full).map(\.range)
                if found.isEmpty { possible = false; break }
                matches.append(found)
            }
            if !possible { continue }

            var barriers: [Int] = []
            if !branch.forbidden.isEmpty {
                barriers = Array(repeating: ns.length, count: ns.length + 1)
                for i in stride(from: ns.length - 1, through: 0, by: -1) {
                    barriers[i] = branch.forbidden.contains(ns.character(at: i)) ? i : barriers[i + 1]
                }
            }
            func limit(_ end: Int) -> Int {
                barriers.isEmpty ? ns.length : barriers[end]
            }

            let last = matches.count - 1
            var feasible: [[NSRange]] = Array(repeating: [], count: matches.count)
            feasible[last] = matches[last]
            for k in stride(from: last - 1, through: 0, by: -1) {
                let nextStarts = feasible[k + 1].map(\.location)
                feasible[k] = matches[k].filter { m in
                    let end = NSMaxRange(m)
                    let i = Self.lowerBound(nextStarts, end)
                    return i < nextStarts.count && nextStarts[i] <= limit(end)
                }
                if feasible[k].isEmpty { possible = false; break }
            }
            if !possible || feasible[0].isEmpty { continue }

            let start = feasible[0][0].location
            var end = NSMaxRange(feasible[0][0])
            for k in 1...last {
                let starts = feasible[k].map(\.location)
                let i = Self.lowerBound(starts, end)
                end = NSMaxRange(feasible[k][i])
            }
            let result = NSRange(location: start, length: end - start)
            if best == nil || result.location < best!.location { best = result }
        }
        return best
    }
}
