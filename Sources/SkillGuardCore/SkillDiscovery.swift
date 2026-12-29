import Foundation

public struct SkillDiscovery: Sendable {
    public init() {}

    /// Directory names that are always skipped during recursive config discovery to avoid huge/irrelevant trees.
    private static let skippedDirectoryNames: Set<String> = ["node_modules", ".git", ".DS_Store"]

    /// Known "parent config" directory names worth a shallow peek even though they're hidden,
    /// so selecting e.g. ~/.cursor or ~/.codeium as a folder root still surfaces nested MCP configs.
    private static let hiddenConfigParentDirectoryNames: Set<String> = [
        ".cursor", ".claude", ".codex", ".agents", ".openclaw", ".skills",
        ".lmstudio", ".cache", ".codeium", ".windsurf", ".cline", ".vscode",
    ]

    /// Maximum recursion depth (below the monitored root) used when hunting for nested MCP/rule configs.
    private static let maxConfigRecursionDepth = 2

    /// Sub-directory names inside an agent config folder that group individual skills/rules.
    /// When the monitored root (or a peeked config parent) is e.g. ~/.codex or a project's .agents,
    /// descend into these instead of reporting the container itself as one "skill".
    private static let skillContainerDirectoryNames: Set<String> = ["skills", "commands", "rules", "prompts", "memories"]

    /// Non-skill working directories commonly found inside ~/.codex / ~/.agents that must not be
    /// reported (or scanned) as installed skills.
    private static let nonSkillWorkingDirectoryNames: Set<String> = [
        "sessions", "archived_sessions", "log", "logs", "cache", "tmp", "shell_snapshots",
        "history", "vendor_imports", "plugins", "sqlite",
    ]

    /// Maps a hidden config-parent directory name to the first-class source it represents,
    /// so project-local .agents/.codex folders discovered inside a workspace are labeled correctly.
    private static func sourceForHiddenConfigParent(_ name: String, fallback: SkillSource) -> SkillSource {
        switch name.lowercased() {
        case ".agents": return .agents
        case ".codex": return .codex
        default: return fallback
        }
    }

    private static func isAgentConfigRoot(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent.lowercased()
        return hiddenConfigParentDirectoryNames.contains(name)
    }

    public static func defaultFolders(homeDirectory: String = NSHomeDirectory()) -> [MonitoredFolder] {
        let home = (homeDirectory as NSString).standardizingPath
        return [
            MonitoredFolder(source: .claudeCode, path: "\(home)/.claude/skills"),
            MonitoredFolder(source: .claudeCode, path: "\(home)/.claude/commands"),
            MonitoredFolder(source: .cursor, path: "\(home)/.cursor/skills"),
            MonitoredFolder(source: .cursor, path: "\(home)/.cursor/rules"),
            MonitoredFolder(source: .cursor, path: "\(home)/.cursor/mcp.json"),
            MonitoredFolder(source: .codex, path: "\(home)/.codex"),
            MonitoredFolder(source: .codex, path: "\(home)/.codex/skills"),
            MonitoredFolder(source: .agents, path: "\(home)/.agents"),
            MonitoredFolder(source: .agents, path: "\(home)/.agents/skills"),
            MonitoredFolder(source: .openClaw, path: "\(home)/.openclaw/skills"),
            MonitoredFolder(source: .openClaw, path: "\(home)/.openclaw/workspace/skills"),
            MonitoredFolder(source: .skillsSh, path: "\(home)/.skills"),
            MonitoredFolder(source: .lmStudio, path: "\(home)/.lmstudio/mcp.json"),
            MonitoredFolder(source: .lmStudio, path: "\(home)/.cache/lm-studio/mcp.json"),
            MonitoredFolder(source: .windsurf, path: "\(home)/.codeium/windsurf/mcp_config.json"),
            MonitoredFolder(source: .windsurf, path: "\(home)/.codeium/windsurf/memories"),
            MonitoredFolder(source: .windsurf, path: "\(home)/.windsurf/skills"),
            MonitoredFolder(source: .windsurf, path: "\(home)/.windsurf/rules"),
            MonitoredFolder(source: .cline, path: "\(home)/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
            MonitoredFolder(source: .cline, path: "\(home)/Documents/Cline/Rules"),
            MonitoredFolder(source: .claudeDesktop, path: "\(home)/Library/Application Support/Claude/claude_desktop_config.json"),
        ]
    }

    /// Discovers installed skills, rules, and MCP/config files inside the given monitored folders.
    /// Monitored entries may be directories (scanned for skill files/sub-folders) or direct single
    /// config files (e.g. ~/.cursor/mcp.json, claude_desktop_config.json, cline_mcp_settings.json).
    /// Deduplicates by resolved standardized path so overlapping locations aren't double-counted.
    public func discover(in folders: [MonitoredFolder]) -> [DiscoveredSkill] {
        let fm = FileManager.default
        var seenPaths = Set<String>()
        var results: [DiscoveredSkill] = []

        for folder in folders where folder.enabled {
            let rootPath = (folder.expandedPath as NSString).standardizingPath
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: rootPath, isDirectory: &isDir) else { continue }

            if !isDir.boolValue {
                // Direct single config file monitored entry.
                guard seenPaths.insert(rootPath).inserted else { continue }
                let filename = (rootPath as NSString).lastPathComponent
                let displayName = (filename as NSString).deletingPathExtension
                results.append(DiscoveredSkill(
                    name: displayName.isEmpty ? filename : displayName,
                    source: folder.source,
                    path: rootPath,
                    isDirectory: false
                ))
                continue
            }

            discoverDirectory(
                rootPath,
                source: folder.source,
                depth: 0,
                insideConfigRoot: Self.isAgentConfigRoot(rootPath),
                fm: fm,
                seenPaths: &seenPaths,
                results: &results
            )
        }

        return results.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private func discoverDirectory(
        _ rootPath: String,
        source: SkillSource,
        depth: Int,
        insideConfigRoot: Bool,
        fm: FileManager,
        seenPaths: inout Set<String>,
        results: inout [DiscoveredSkill]
    ) {
        guard let entries = try? fm.contentsOfDirectory(atPath: rootPath) else { return }

        for entry in entries.sorted() {
            if Self.skippedDirectoryNames.contains(entry) { continue }

            let fullPath = (rootPath as NSString).appendingPathComponent(entry)
            let canonical = (fullPath as NSString).standardizingPath

            var entryIsDir: ObjCBool = false
            guard fm.fileExists(atPath: fullPath, isDirectory: &entryIsDir) else { continue }

            let isHidden = entry.hasPrefix(".")

            if entryIsDir.boolValue {
                if insideConfigRoot && Self.nonSkillWorkingDirectoryNames.contains(entry.lowercased()) {
                    continue
                }

                if insideConfigRoot && Self.skillContainerDirectoryNames.contains(entry.lowercased()) {
                    // e.g. ~/.codex/skills, <project>/.agents/skills — enumerate the skills inside.
                    discoverDirectory(fullPath, source: source, depth: depth + 1, insideConfigRoot: false, fm: fm, seenPaths: &seenPaths, results: &results)
                    continue
                }

                if isHidden {
                    // Only peek inside known config-parent hidden directories, and only shallowly,
                    // so selecting a folder like ~/.cursor or a project repo still surfaces nested
                    // MCP configs without pulling in arbitrary hidden trees.
                    if Self.hiddenConfigParentDirectoryNames.contains(entry.lowercased()),
                       depth < Self.maxConfigRecursionDepth {
                        let childSource = Self.sourceForHiddenConfigParent(entry, fallback: source)
                        discoverDirectory(fullPath, source: childSource, depth: depth + 1, insideConfigRoot: true, fm: fm, seenPaths: &seenPaths, results: &results)
                    }
                    continue
                }

                guard seenPaths.insert(canonical).inserted else { continue }
                results.append(DiscoveredSkill(name: entry, source: source, path: canonical, isDirectory: true))
            } else if isHidden {
                guard isImportantConfigFile(entry) else { continue }
                guard seenPaths.insert(canonical).inserted else { continue }
                results.append(DiscoveredSkill(name: entry, source: source, path: canonical, isDirectory: false))
            } else if isSkillFile(entry) || isImportantConfigFile(entry) {
                guard seenPaths.insert(canonical).inserted else { continue }
                let displayName = (entry as NSString).deletingPathExtension
                results.append(DiscoveredSkill(
                    name: displayName.isEmpty ? entry : displayName,
                    source: source,
                    path: canonical,
                    isDirectory: false
                ))
            }
        }
    }

    private func isSkillFile(_ filename: String) -> Bool {
        let ext = (filename as NSString).pathExtension.lowercased()
        let allowed: Set<String> = ["md", "mdc", "txt", "json", "yaml", "yml", "sh", "zsh", "bash", "js", "mjs", "cjs", "ts", "py"]
        return allowed.contains(ext)
    }

    /// Important MCP/rule config filenames that must be discovered even though they're dotfiles or
    /// otherwise wouldn't match the plain skill-file extension allowlist.
    private func isImportantConfigFile(_ filename: String) -> Bool {
        let lower = filename.lowercased()
        let exactNames: Set<String> = [
            ".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json",
            "cline_mcp_settings.json", ".windsurfrules", ".clinerules", ".cursorrules",
            "config.toml", "agents.md",
        ]
        if exactNames.contains(lower) { return true }

        // Any *mcp*settings*.json or *mcp*config*.json
        if lower.hasSuffix(".json"), lower.contains("mcp"), lower.contains("settings") || lower.contains("config") {
            return true
        }
        return false
    }
}
