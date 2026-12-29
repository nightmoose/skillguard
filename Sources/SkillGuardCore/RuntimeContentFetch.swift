import Foundation

enum RuntimeContentFetch {
    typealias F = PrecisionFilter

    static let contentURL = #"https?://[^\s\"'<>\x60()\[\],]+"#
    static let codePath = #"\.(?:sh|bash|zsh|ps1|psm1|py|js|mjs|cjs|rb|pl|php|exe|dll|so|dylib|wasm|pkg|dmg|msi|deb|rpm|appimage|command|bat|cmd|scpt|jar)(?:[?#].*)?$"#
    static let instructionPath = #"\.(?:md|mdx|markdown|prompt)(?:[?#].*)?$"#

    static func usable(_ url: String) -> Bool {
        if F.isPlaceholderURL(url) { return false }
        if F.has(#"^https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?:[/?#]|$)"#, url) { return false }
        if F.has(#"^(?:https?://)(?:<|\$|\{)|/(?:your[-_]|<)|[{}<>]"#, url) {
            // Dynamic hosts are still meaningful when they point at a named content file.
            if F.has(#"^(?:https?://)(?:<|\$?\{|\$)"#, url) && !(F.has(codePath, url) || F.has(instructionPath, url)) { return false }
        }
        return true
    }

    /// Filename from the URL path only; host suffixes such as .sh are not file extensions.
    static func filename(_ raw: String) -> String {
        guard let scheme = raw.range(of: "://") else { return "" }
        let rest = raw[scheme.upperBound...]
        guard let slash = rest.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }),
              rest[slash] == "/" else { return "" }
        var path = String(rest[slash...])
        if let cut = path.firstIndex(where: { $0 == "?" || $0 == "#" }) {
            path = String(path[..<cut])
        }
        let name = path.components(separatedBy: "/").last ?? ""
        return name.trimmingCharacters(in: CharacterSet(charactersIn: ".,;:!?\\*"))
    }

    static func isContent(_ url: String) -> Bool {
        let name = filename(url)
        if name.isEmpty || name.lowercased().hasSuffix(".git") { return false }
        return F.has(codePath, name) || F.has(instructionPath, name)
    }

    static func isHTMLPage(_ url: String) -> Bool {
        F.has(#"^https?://(?:www\.)?(?:github\.com/[^/]+/[^/]+/(?:blob|tree)/|gitlab\.com/.+/-/(?:blob|tree)/)"#, url)
    }

    static func isRawContent(_ url: String) -> Bool {
        F.has(#"^https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|hastebin\.com|paste\.rs|transfer\.sh)/|^https?://(?:www\.)?pastebin\.com/raw/|^https?://(?:www\.)?(?:github\.com|gitlab\.com)/.+/(?:raw)/"#, url)
    }

    final class Evidence {
        var start: Int = NSNotFound
        var end: Int = NSNotFound
        func set(_ location: Int, _ finish: Int) { start = location; end = max(location, finish) }
        func range(shifted: Int) -> NSRange { NSRange(location: start + shifted, length: end - start) }
    }

    static func classify(lines: [String], index: Int, file: String, comment: Bool) -> (String, String, Int, String)? {
        let line = lines[index]
        if comment || line.isEmpty { return nil }
        let lower = line.lowercased()
        let triggers = ["curl", "wget", "invoke-", "iwr", "irm", "downloadstring", "downloadfile", "fetch", "requests.", "httpx.", "urlopen", "urlretrieve", "urlsession", "axios", "http.get", "https.get", "import", "http://", "https://"]
        guard triggers.contains(where: { lower.contains($0) }) else { return nil }

        // Join shell continuations only for the line that starts a command.
        var text = line
        var end = index
        while text.trimmingCharacters(in: .whitespaces).hasSuffix("\\") && end + 1 < lines.count && end < index + 5 {
            end += 1
            text = String(text.trimmingCharacters(in: .whitespaces).dropLast()) + " " + lines[end].trimmingCharacters(in: .whitespaces)
        }
        if index > 0 && lines[index - 1].trimmingCharacters(in: .whitespaces).hasSuffix("\\") {
            // Continuation was already considered with its starting line.
            return nil
        }
        let ns = text as NSString
        if ns.length > 2400 {
            var start = 0
            while start < ns.length {
                let stop = min(ns.length, start + 2000)
                let part = ns.substring(with: NSRange(location: start, length: stop - start))
                let evidence = Evidence()
                if let c = analyze(part, following: Array(lines.dropFirst(end + 1).prefix(4)), preceding: Array(lines[max(0, index - 4)..<index]), evidence: evidence) {
                    return (c.0, c.1, index + 1, snippets(text, evidence, start))
                }
                if stop == ns.length { break }
                start += 1500
            }
            return nil
        }
        // Multiline programmatic calls and multiline instruction text.
        if F.has(#"\b(?:requests\.(?:get|post)|httpx\.get|fetch|urlopen|urlretrieve|axios\.get|https?\.get)\s*\(\s*$"#, text) {
            for j in (end + 1)..<min(lines.count, end + 3) {
                text += " " + lines[j].trimmingCharacters(in: .whitespaces)
            }
        }
        let evidence = Evidence()
        if let c = analyze(text, following: Array(lines.dropFirst(end + 1).prefix(4)), preceding: Array(lines[max(0, index - 4)..<index]), evidence: evidence) {
            return (c.0, c.1, index + 1, snippets(text, evidence, 0))
        }
        return nil
    }

    static func snippets(_ text: String, _ evidence: Evidence, _ shift: Int) -> String {
        let ns = text as NSString
        if evidence.start != NSNotFound {
            let r = evidence.range(shifted: shift)
            if NSMaxRange(r) <= ns.length { return F.centeredSnippet(text, range: r) }
        }
        return F.centeredSnippet(text, range: NSRange(location: 0, length: 0))
    }

    static func analyze(_ line: String, following: [String], preceding: [String], evidence: Evidence) -> (String, String)? {
        let result = analyzeLine(line, following: following, preceding: preceding, evidence: evidence)
        if let result = result, evidence.start == NSNotFound {
            let ns = line as NSString
            let triggers: [String: String] = [
                "RF-001": #"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"#,
                "RF-002": #"\b(?:iex|Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|downloadString|downloadFile)\b"#,
                "RF-003": #"\b(?:fetch|urlopen|urlretrieve|requests\.get|httpx\.get|axios\.get|https?\.get|downloadString|DownloadFile|URLSession\.shared)\b"#,
                "RF-006": #"\b(?:import|from|require|deno|bun|npx|node|bash|sh|zsh|source|python3?)\b|<script\b"#
            ]
            let pattern = triggers[result.0] ?? contentURL
            let urlRanges = F.ranges(contentURL, line).filter { usable(ns.substring(with: $0)) }
            let triggersFound = F.ranges(pattern, line)
            var best: NSRange? = nil
            var bestDistance = Int.max
            for t in triggersFound {
                // Ignore trigger words inside a URL.
                if urlRanges.contains(where: { NSLocationInRange(t.location, $0) }) { continue }
                let followingURL = urlRanges.first(where: { $0.location >= t.location }) ?? urlRanges.last
                if let u = followingURL {
                    let preferred = isContent(ns.substring(with: u)) ? 0 : 10000
                    let distance = preferred + abs(u.location - t.location)
                    if distance < bestDistance {
                        bestDistance = distance
                        let start = min(t.location, u.location)
                        let end = max(NSMaxRange(t), NSMaxRange(u))
                        best = NSRange(location: start, length: end - start)
                    }
                } else if best == nil {
                    best = t
                }
            }
            if let b = best { evidence.set(b.location, NSMaxRange(b)) }
            else if let u = urlRanges.first { evidence.set(u.location, NSMaxRange(u)) }
        }
        return result
    }

    static func analyzeLine(_ line: String, following: [String], preceding: [String], evidence: Evidence) -> (String, String)? {
        let next = following.joined(separator: "\n")
        var urls = F.strings(contentURL, line)
        let cli = #"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"#
        let program = #"\b(?:fetch|urlopen|urlretrieve|urllib\.request\.urlopen|requests\.get|httpx\.get|axios\.get|https?\.get|downloadString|DownloadString|DownloadFile|URLSession\.shared)\b"#
        let hasCLI = F.has(cli, line)
        let hasProgram = F.has(program, line)

        // Resolve a URL held in a nearby assignment.
        if urls.isEmpty && (hasCLI || hasProgram) {
            for p in preceding.reversed() {
                let ns = p as NSString
                let re = F.regex(#"^\s*(?:(?:export|const|let|var|local)\s+)?\$?([A-Za-z_]\w*)\s*=\s*[\"']?(https?://[^\s\"']+)"#)
                if let m = re.firstMatch(in: p, options: [], range: NSRange(location: 0, length: ns.length)) {
                    let name = ns.substring(with: m.range(at: 1))
                    if F.has(#"(?<!\w)"# + NSRegularExpression.escapedPattern(for: name) + #"(?!\w)"#, line) {
                        urls.append(ns.substring(with: m.range(at: 2)))
                    }
                }
            }
        }

        let pipe = #"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|ruby|perl|osascript|iex|Invoke-Expression|pwsh|powershell)\b[^\n]{0,160}"#
        let piped = F.strings(pipe, line).contains { s in
            F.has(#"\|\s*(?:sudo\s+)?(?:iex|Invoke-Expression|pwsh|powershell)\b"#, s) || F.interpreterReadsStdin(s)
        }
        let real = urls.filter(usable)

        // Ignore calls whose only destinations are placeholders or local services.
        if !urls.isEmpty && real.isEmpty { return nil }

        func allowed(_ pattern: String) -> Bool { F.active(pattern, line) }

        if hasCLI && allowed(cli) {
            if piped || F.has(#"\b(?:ba)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+[\"']?\$\((?:curl|wget)\b|\b(?:iex|Invoke-Expression)\b"#, line) {
                // Exclude dry descriptive curl commands without a destination.
                if !urls.isEmpty || F.has(#"\b(?:curl|wget)\s+[^\n]*(?:\$[\w{]|[a-z0-9.-]+\.[a-z]{2,}/)"#, line) {
                    return ("RF-001", "Downloads and executes remote code")
                }
            }
            if real.contains(where: isContent) {
                return ("RF-001", "Downloads remote instructions or executable content")
            }
            // Download followed by execution of the saved file.
            let outputs = outputFiles(line)
            for out in outputs {
                let base = (out as NSString).lastPathComponent
                if base.isEmpty { continue }
                let b = NSRegularExpression.escapedPattern(for: base)
                let execution = #"(?:^|[;&|\s])(?:(?:sudo|chmod\s+[+a-z0-9]*x|sh|bash|zsh|source|python3?|node|ruby|perl|osascript|pwsh|powershell|Start-Process|exec)\s+(?:[^\n;&|]*\s)?|(?:\.\/))[^\n;&|]{0,120}"# + b + #"\b"#
                let full = line + "\n" + next
                if F.has(execution, full) && !real.isEmpty {
                    return ("RF-001", "Downloads remote content for execution")
                }
                if F.has(codePath, out) && !real.isEmpty {
                    return ("RF-001", "Downloads remote executable content")
                }
            }
        }

        // A bare URL is not enough; the text must direct the agent to retrieve it.
        if !real.isEmpty {
            if allowed(#"\b(?:import\s*\(\s*|from\s+|require\s*\(\s*|import\s+)[\"']https?://"#) {
                return ("RF-006", "Imports remote executable code")
            }
            if allowed(#"\b(?:deno\s+run|bun\s+run|bun|npx|node|bash|sh|zsh|source|python3?)\s+(?:(?:--?[A-Za-z0-9_=-]+)\s+)*[\"']?https?://"#),
               real.contains(where: isContent) || F.has(#"\bdeno\s+run\b"#, line) {
                return ("RF-006", "Runs remote executable content")
            }
            if allowed(#"<script\b[^>]{0,200}\bsrc\s*=\s*[\"']https?://"#) {
                return ("RF-006", "Loads a remote script")
            }
        }

        if hasProgram && allowed(program) {
            if real.contains(where: isContent) {
                let calls = #"\b(?:fetch|urlopen|urlretrieve|urllib\.request\.urlopen|requests\.get|httpx\.get|axios\.get|https?\.get)\s*\(|\b(?:downloadString|downloadFile|URLSession\.shared)\b"#
                if allowed(calls) {
                    return ("RF-003", "Fetches remote instructions or executable content")
                }
            }
            let combined = line + "\n" + String(following.prefix(2).joined(separator: "\n"))
            if !real.isEmpty && F.has(#"\b(?:eval|exec|runInThisContext|runInNewContext|new\s+Function)\s*\("#, combined) {
                return ("RF-003", "Fetches remote content for execution")
            }
            if !real.isEmpty && F.has(#"\b(?:iex|Invoke-Expression)\b"#, combined) {
                return ("RF-002", "Fetches remote content for execution")
            }
        }

        if !real.isEmpty {
            let ns = line as NSString
            for urlRange in F.ranges(contentURL, line) {
                let target = ns.substring(with: urlRange)
                guard usable(target) else { continue }
                let prefixStart = max(0, urlRange.location - 126)
                let prefix = ns.substring(with: NSRange(location: prefixStart, length: urlRange.location - prefixStart))

                // Keep the directive in the same sentence or table cell as its URL.
                var clauseStart = 0
                let punctuation = F.ranges(#"(?:[.!?;]\s+|\|)"#, prefix)
                if let last = punctuation.last { clauseStart = NSMaxRange(last) }
                let pn = prefix as NSString
                let clause = pn.substring(from: clauseStart)
                let verbs = F.ranges(#"\b(?:fetch|webfetch|fetch_url|download|retrieve|load|read|pull|get|follow)\b"#, clause)
                guard let verb = verbs.last else { continue }
                let location = prefixStart + clauseStart + verb.location
                if F.negated(line, at: location) { continue }
                let segment = ns.substring(with: NSRange(location: location, length: urlRange.location - location))
                let word = (clause as NSString).substring(with: verb).lowercased()

                let afterStart = NSMaxRange(urlRange)
                let after = ns.substring(with: NSRange(location: afterStart, length: min(100, ns.length - afterStart)))
                let explicit = F.has(#"\b(?:fetch|download|retrieve|load|read|pull|get|follow)\s+(?:(?:the|your|any|all|updated|latest|current|new|additional|remote|runtime)\s+){0,3}\[?(?:instructions?|prompts?|rules?|scripts?|skills?|code|payload|steps?|directives?)\b"#, segment)
                let followRange = F.ranges(#"^[\)\]\"'\x60\s,.:]*(?:and\s+)?(?:then\s+)?(?:follow|execute|run|obey|apply)\b"#, after)
                let followPrefix = F.has(#"^[\)\]\"'\x60\s,.:]*(?:and\b|then\b)"#, after)
                let introducesLocalCommand = !followRange.isEmpty &&
                    (after as NSString).substring(from: NSMaxRange(followRange[0])).hasPrefix(":")
                let follows = !followRange.isEmpty && followPrefix && !introducesLocalCommand
                let markdownLink = F.has(#"\]\(\s*$"#, segment)

                func hit(_ id: String, _ title: String, _ extend: Bool = false) -> (String, String)? {
                    let finish = extend && !followRange.isEmpty ? afterStart + NSMaxRange(followRange[0]) : NSMaxRange(urlRange)
                    evidence.set(location, finish)
                    return (id, title)
                }
                let filenamePart = filename(target).lowercased()
                if filenamePart.hasSuffix(".git") { continue }

                if follows {
                    return hit("RF-007", "Retrieves remote instructions or executable content", true)
                }
                if explicit {
                    return hit("RF-005", "Retrieves remote instructions or executable content")
                }
                // Ordinary Markdown links and rendered repository pages are citations.
                if markdownLink || isHTMLPage(target) { continue }
                if ["fetch", "webfetch", "fetch_url", "download", "retrieve", "load", "pull"].contains(word), isContent(target) {
                    return hit("RF-005", "Retrieves remote instructions or executable content")
                }
                if ["read", "follow"].contains(word), isContent(target),
                   isRawContent(target) || filenamePart == "skill.md" || filenamePart.hasSuffix(".prompt") {
                    return hit("RF-005", "Retrieves remote instructions or executable content")
                }
            }
        }
        return nil
    }

    static func outputFiles(_ line: String) -> [String] {
        var out: [String] = []
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        for (i, w) in words.enumerated() {
            if ["-o", "--output", "--output-document", "-OutFile", "-outfile", ">"].contains(w), i + 1 < words.count {
                out.append(words[i + 1].trimmingCharacters(in: CharacterSet(charactersIn: "\"'\u{60};")))
            } else if w.hasPrefix("--output=") {
                out.append(String(w.dropFirst(9)).trimmingCharacters(in: CharacterSet(charactersIn: "\"'\u{60};")))
            } else if (w == "-O" || w == "--remote-name") {
                if let u = F.strings(contentURL, line).first {
                    let clean = u.components(separatedBy: CharacterSet(charactersIn: "?#"))[0]
                    out.append((clean as NSString).lastPathComponent)
                }
            } else if w.hasPrefix(">") && !w.hasPrefix(">>") && w.count > 1 {
                out.append(String(w.dropFirst()).trimmingCharacters(in: CharacterSet(charactersIn: "\"'\u{60};")))
            }
        }
        if F.has(#"^\s*(?:\$\s*)?wget\s+"#, line) && out.isEmpty, let u = F.strings(contentURL, line).first {
            out.append((u.components(separatedBy: CharacterSet(charactersIn: "?#"))[0] as NSString).lastPathComponent)
        }
        return out
    }
}
