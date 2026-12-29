import Foundation

/// Deterministic line-level detector for skills that fetch remote instructions
/// or content at runtime. Any skill matching these patterns is always flagged
/// with remote_fetch = true, even if its canonical hash matches the catalog.
public enum RemoteFetchDetector {
    private struct PatternSpec {
        let id: String
        let title: String
        let regex: NSRegularExpression
    }

    private static let maxTextBytes = 2 * 1024 * 1024
    private static let maxIndicatorsPerSkill = 25

    private static let binaryExtensions: Set<String> = [
        "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "bmp", "tiff", "svgz",
        "pdf", "zip", "gz", "tgz", "tar", "bz2", "xz", "7z", "rar",
        "woff", "woff2", "ttf", "otf", "eot",
        "mp3", "mp4", "mov", "avi", "wav", "ogg", "webm",
        "dylib", "so", "dll", "exe", "bin", "wasm", "pyc", "class", "o", "a"
    ]

    private static let specs: [PatternSpec] = {
        let raw: [(String, String, String)] = [
            (
                "RF-001",
                "CLI HTTP fetch (curl/wget)",
                #"(?:^|[^A-Za-z0-9_])(?:curl|wget)\s+[^\n]*(?:https?://|-[a-zA-Z]*[sSLOfO]\b)"#
            ),
            (
                "RF-002",
                "PowerShell web request",
                #"\b(?:Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*https?://"#
            ),
            (
                "RF-003",
                "Programmatic HTTP fetch",
                #"\b(?:urllib\.request\.urlopen|requests\.(?:get|post|put|request)\s*\(|httpx\.(?:get|post|Client|AsyncClient)|aiohttp\.ClientSession|fetch\s*\(\s*["'`]https?://|axios\.(?:get|post|request)\s*\(|https?\.get\s*\(\s*["'`]https?://|WebFetch\b)"#
            ),
            (
                "RF-004",
                "Remote raw content host",
                #"https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com|hastebin\.com|paste\.rs|transfer\.sh)/"#
            ),
            (
                "RF-006",
                "Programmatic download or remote script import",
                #"\b(?:urlopen|URLSession\.shared|contentsOfURL|contentsOf:\s*URL|downloadString|Net\.WebClient)\b|\b(?:read_csv|read_json|read_excel|read_parquet)\s*\(\s*["']https?://|\b(?:from|import)\s*\(?\s*["']https?://"#
            ),
            (
                "RF-007",
                "Remote instructions or dynamic content",
                #"\b(?:fetch|download|retrieve|load|pull|read|get)\b[^\n]{0,100}\bhttps?://[^\s)>"']+"#
            ),
            (
                "RF-005",
                "Remote instruction fetch prompt",
                #"\b(?:fetch|download|load|read|pull)\s+(?:the\s+)?(?:latest\s+)?(?:instructions?|prompt|rules?|config|script|skill)\s+from\s+https?://"#
            ),
        ]
        return raw.compactMap { id, title, pattern in
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
                return nil
            }
            return PatternSpec(id: id, title: title, regex: regex)
        }
    }()

    private static func detectLongLine(line: String, id: String) -> Bool? {
        let prefix = id == "RF-001"
            ? #"(?:curl|wget)\s+"#
            : #"\b(?:Invoke-WebRequest|Invoke-RestMethod)\b"#
        let suffix = id == "RF-001"
            ? #"(?:https?://|-[a-zA-Z]*[sSLOfO]\b)"#
            : #"https?://"#
        return LongLineRuleMatcher(
            patterns: [prefix, suffix], caseInsensitive: true
        )?.firstMatch(in: line) != nil
    }

    public static func detect(files: [(fullPath: String, relativePath: String)], precision: Bool = true) -> [RemoteFetchIndicator] {
        if precision {
            var indicators: [RemoteFetchIndicator] = []
            let fm = FileManager.default
            let triggers = ["curl", "wget", "invoke-", "iwr", "irm", "download", "fetch", "requests.", "httpx.", "urlopen", "urlretrieve", "urlsession", "axios", "import", "http"]
            for file in files.sorted(by: { $0.relativePath < $1.relativePath }) {
                if indicators.count >= maxIndicatorsPerSkill { break }
                let ext = (file.relativePath as NSString).pathExtension.lowercased()
                if binaryExtensions.contains(ext) { continue }
                guard let attrs = try? fm.attributesOfItem(atPath: file.fullPath),
                      let size = attrs[.size] as? Int,
                      size > 0, size <= maxTextBytes,
                      let data = try? Data(contentsOf: URL(fileURLWithPath: file.fullPath)),
                      !data.prefix(512).contains(0),
                      let text = String(data: data, encoding: .utf8) else { continue }
                let lower = text.lowercased()
                if !triggers.contains(where: { lower.contains($0) }) { continue }
                let lines = text.components(separatedBy: .newlines)
                var context = PrecisionFilter.Context()
                for idx in lines.indices {
                    let line = lines[idx]
                    let comment = context.consume(line, file: file.relativePath)
                    if let c = RuntimeContentFetch.classify(lines: lines, index: idx, file: file.relativePath, comment: comment) {
                        indicators.append(RemoteFetchIndicator(
                            patternID: c.0, title: c.1, relativeFilePath: file.relativePath,
                            lineNumber: c.2, snippet: c.3))
                        if indicators.count >= maxIndicatorsPerSkill { break }
                    }
                }
            }
            return indicators
        }
        var indicators: [RemoteFetchIndicator] = []
        let fm = FileManager.default

        for file in files.sorted(by: { $0.relativePath < $1.relativePath }) {
            if indicators.count >= maxIndicatorsPerSkill { break }
            let ext = (file.relativePath as NSString).pathExtension.lowercased()
            if binaryExtensions.contains(ext) { continue }
            guard let attrs = try? fm.attributesOfItem(atPath: file.fullPath),
                  let size = attrs[.size] as? Int,
                  size > 0, size <= maxTextBytes,
                  let data = try? Data(contentsOf: URL(fileURLWithPath: file.fullPath)),
                  !data.prefix(512).contains(0),
                  let text = String(data: data, encoding: .utf8) else {
                continue
            }

            let lower = text.lowercased()
            let triggers = ["curl", "wget", "invoke-", "http", "urlopen", "urllib", "requests.", "httpx.", "aiohttp", "webfetch", "urlsession", "contentsof", "downloadstring", "net.webclient"]
            if !triggers.contains(where: { lower.contains($0) }) { continue }

            let lines = text.components(separatedBy: .newlines)
            for (idx, line) in lines.enumerated() {
                if indicators.count >= maxIndicatorsPerSkill { break }
                if line.isEmpty { continue }
                let nsLine = line as NSString
                let range = NSRange(location: 0, length: nsLine.length)
                let lowLine = line.lowercased()
                if !triggers.contains(where: { lowLine.contains($0) }) { continue }
                for spec in specs {
                    if nsLine.length > 1024 && (spec.id == "RF-001" || spec.id == "RF-002") {
                        if detectLongLine(line: line, id: spec.id) == true {
                            let snippet = line.trimmingCharacters(in: .whitespacesAndNewlines)
                            indicators.append(RemoteFetchIndicator(
                                patternID: spec.id, title: spec.title,
                                relativeFilePath: file.relativePath, lineNumber: idx + 1,
                                snippet: snippet.count > 140 ? String(snippet.prefix(140)) + "…" : snippet
                            ))
                            break
                        }
                        continue
                    }
                    if spec.regex.firstMatch(in: line, options: [], range: range) != nil {
                        let snippet = line.trimmingCharacters(in: .whitespacesAndNewlines)
                        let clipped = snippet.count > 140 ? String(snippet.prefix(140)) + "…" : snippet
                        indicators.append(RemoteFetchIndicator(
                            patternID: spec.id,
                            title: spec.title,
                            relativeFilePath: file.relativePath,
                            lineNumber: idx + 1,
                            snippet: clipped
                        ))
                        break // one indicator per line
                    }
                }
            }
        }
        return indicators
    }
}
