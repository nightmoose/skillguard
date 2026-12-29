import Foundation

public enum MASFolderValidationResult: Equatable, Sendable {
    case accepted(String)
    case rejected(String)

    public var isAccepted: Bool {
        if case .accepted = self { return true }
        return false
    }
}

/// Validates user-selected folders for the Mac App Store sandboxed edition.
/// Explicitly rejects the user's entire home directory or filesystem root per App Store Guideline 2.4.5.
public enum MASFolderValidator {
    public static let rejectionMessage =
        "Pick a specific project or skill folder — e.g. .claude/skills, .cursor/rules, or a repo folder — rather than your entire home folder."

    private static let blockedSystemPaths: Set<String> = [
        "/",
        "/Users",
        "/System",
        "/Library",
        "/Applications",
        "/Volumes",
        "/private",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/var",
    ]

    public static func normalize(_ path: String) -> String {
        let expanded = (path as NSString).expandingTildeInPath
        let standardized = (expanded as NSString).standardizingPath
        if standardized.count > 1 && standardized.hasSuffix("/") {
            return String(standardized.dropLast())
        }
        return standardized
    }

    public static func validate(
        path: String,
        homeDirectory: String = NSHomeDirectory()
    ) -> MASFolderValidationResult {
        let normalizedPath = normalize(path)
        let normalizedHome = normalize(homeDirectory)

        if normalizedPath.isEmpty || blockedSystemPaths.contains(normalizedPath) {
            return .rejected(rejectionMessage)
        }

        if normalizedPath == normalizedHome {
            return .rejected(rejectionMessage)
        }

        return .accepted(normalizedPath)
    }

    public static func validate(
        url: URL,
        homeDirectory: String = NSHomeDirectory()
    ) -> MASFolderValidationResult {
        validate(path: url.path, homeDirectory: homeDirectory)
    }

    public static func inferredSource(for path: String) -> SkillSource {
        let lower = normalize(path).lowercased()
        if lower.contains("/.claude/") || lower.hasSuffix("/.claude") {
            return .claudeCode
        }
        if lower.hasSuffix("/mcp.json") && lower.contains("/.cursor") {
            return .mcpConfig
        }
        if lower.contains("/.cursor/") || lower.hasSuffix("/.cursor") {
            return .cursor
        }
        if lower.contains("/.agents/") || lower.hasSuffix("/.agents") {
            return .agents
        }
        if lower.contains("/.codex/") || lower.hasSuffix("/.codex") {
            return .codex
        }
        if lower.contains("/.openclaw/") || lower.hasSuffix("/.openclaw") {
            return .openClaw
        }
        if lower.contains("/.skills/") || lower.hasSuffix("/.skills") {
            return .skillsSh
        }
        if lower.contains("/.lmstudio") || lower.contains("/lm-studio") {
            return .lmStudio
        }
        if lower.contains("/.codeium/windsurf") || lower.contains("/.windsurf") {
            return .windsurf
        }
        if lower.contains("cline_mcp_settings.json") || lower.contains("/cline/") {
            return .cline
        }
        if lower.contains("claude_desktop_config.json") || lower.contains("/claude/claude_desktop_config") {
            return .claudeDesktop
        }
        if lower.hasSuffix("mcp.json") || lower.hasSuffix("mcp_config.json") {
            return .mcpConfig
        }
        return .custom
    }
}

public enum MASFolderBookmarkError: LocalizedError, Equatable {
    case rejectedFolder(String)
    case bookmarkCreationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .rejectedFolder(let message):
            return message
        case .bookmarkCreationFailed(let detail):
            return "Could not save folder permission: \(detail)"
        }
    }
}

public struct StoredFolderBookmark: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let path: String
    public let source: SkillSource
    public var enabled: Bool
    public var bookmarkData: Data

    public init(path: String, source: SkillSource, enabled: Bool = true, bookmarkData: Data) {
        self.id = path
        self.path = path
        self.source = source
        self.enabled = enabled
        self.bookmarkData = bookmarkData
    }

    public var monitoredFolder: MonitoredFolder {
        MonitoredFolder(source: source, path: path, enabled: enabled)
    }
}

/// Manages App-Scoped Security Bookmarks for user-granted folders in the sandboxed Mac App Store edition.
public final class MASFolderBookmarkStore: @unchecked Sendable {
    public typealias BookmarkDataBuilder = @Sendable (URL) throws -> Data
    public typealias BookmarkResolver = @Sendable (Data) throws -> (url: URL, isStale: Bool)

    public static let defaultStorageKey = "com.nightmoose.skillguard.mas.folderBookmarks"

    private let userDefaults: UserDefaults
    private let storageKey: String
    private let bookmarkDataBuilder: BookmarkDataBuilder
    private let bookmarkResolver: BookmarkResolver
    private let lock = NSLock()
    private var records: [StoredFolderBookmark] = []

    public init(
        userDefaults: UserDefaults = .standard,
        storageKey: String = MASFolderBookmarkStore.defaultStorageKey,
        bookmarkDataBuilder: @escaping BookmarkDataBuilder = { url in
            try url.bookmarkData(
                options: [.withSecurityScope, .securityScopeAllowOnlyReadAccess],
                includingResourceValuesForKeys: nil,
                relativeTo: nil
            )
        },
        bookmarkResolver: @escaping BookmarkResolver = { data in
            var isStale = false
            let url = try URL(
                resolvingBookmarkData: data,
                options: .withSecurityScope,
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            )
            return (url, isStale)
        }
    ) {
        self.userDefaults = userDefaults
        self.storageKey = storageKey
        self.bookmarkDataBuilder = bookmarkDataBuilder
        self.bookmarkResolver = bookmarkResolver
        self.records = Self.load(from: userDefaults, key: storageKey)
    }

    public var monitoredFolders: [MonitoredFolder] {
        lock.lock()
        defer { lock.unlock() }
        return records.map(\.monitoredFolder)
    }

    @discardableResult
    public func addFolder(
        url: URL,
        homeDirectory: String = NSHomeDirectory()
    ) throws -> MonitoredFolder {
        let validation = MASFolderValidator.validate(url: url, homeDirectory: homeDirectory)
        let normalizedPath: String
        switch validation {
        case .accepted(let path):
            normalizedPath = path
        case .rejected(let reason):
            throw MASFolderBookmarkError.rejectedFolder(reason)
        }

        let bookmarkData: Data
        do {
            bookmarkData = try bookmarkDataBuilder(url)
        } catch {
            throw MASFolderBookmarkError.bookmarkCreationFailed(error.localizedDescription)
        }

        let source = MASFolderValidator.inferredSource(for: normalizedPath)

        lock.lock()
        defer { lock.unlock() }

        if let idx = records.firstIndex(where: { $0.path == normalizedPath }) {
            records[idx].bookmarkData = bookmarkData
            records[idx].enabled = true
            persistLocked()
            return records[idx].monitoredFolder
        }

        let record = StoredFolderBookmark(
            path: normalizedPath,
            source: source,
            enabled: true,
            bookmarkData: bookmarkData
        )
        records.append(record)
        persistLocked()
        return record.monitoredFolder
    }

    public func toggleFolder(path: String) {
        let normalized = MASFolderValidator.normalize(path)
        lock.lock()
        defer { lock.unlock() }
        if let idx = records.firstIndex(where: { $0.path == normalized }) {
            records[idx].enabled.toggle()
            persistLocked()
        }
    }

    public func removeFolder(path: String) {
        let normalized = MASFolderValidator.normalize(path)
        lock.lock()
        defer { lock.unlock() }
        records.removeAll { $0.path == normalized }
        persistLocked()
    }

    /// Resolves security-scoped bookmarks for enabled folders, starts scoped access, runs body, and stops access on exit.
    public func withScopedAccess<T>(
        for folders: [MonitoredFolder],
        _ body: ([MonitoredFolder]) -> T
    ) -> T {
        let enabledPaths = Set(folders.filter(\.enabled).map { MASFolderValidator.normalize($0.expandedPath) })
        let accessedURLs = beginScopedAccess(forPaths: enabledPaths)
        defer {
            endScopedAccess(accessedURLs)
        }
        return body(folders)
    }

    /// Starts security-scoped access for enabled folders (used while FSEvents watcher is active).
    public func beginScopedAccess(for folders: [MonitoredFolder]) -> [URL] {
        let enabledPaths = Set(folders.filter(\.enabled).map { MASFolderValidator.normalize($0.expandedPath) })
        return beginScopedAccess(forPaths: enabledPaths)
    }

    public func endScopedAccess(_ urls: [URL]) {
        for url in urls {
            url.stopAccessingSecurityScopedResource()
        }
    }

    private func beginScopedAccess(forPaths enabledPaths: Set<String>) -> [URL] {
        lock.lock()
        let snapshot = records.filter { enabledPaths.contains($0.path) }
        lock.unlock()

        var accessed: [URL] = []
        var refreshed: [String: Data] = [:]

        for record in snapshot {
            guard let resolved = try? bookmarkResolver(record.bookmarkData) else { continue }
            if resolved.url.startAccessingSecurityScopedResource() {
                accessed.append(resolved.url)
                if resolved.isStale, let fresh = try? bookmarkDataBuilder(resolved.url) {
                    refreshed[record.path] = fresh
                }
            }
        }

        if !refreshed.isEmpty {
            lock.lock()
            for (path, freshData) in refreshed {
                if let idx = records.firstIndex(where: { $0.path == path }) {
                    records[idx].bookmarkData = freshData
                }
            }
            persistLocked()
            lock.unlock()
        }

        return accessed
    }

    private func persistLocked() {
        if let data = try? JSONEncoder().encode(records) {
            userDefaults.set(data, forKey: storageKey)
        }
    }

    private static func load(from defaults: UserDefaults, key: String) -> [StoredFolderBookmark] {
        guard let data = defaults.data(forKey: key),
              let decoded = try? JSONDecoder().decode([StoredFolderBookmark].self, from: data) else {
            return []
        }
        return decoded
    }
}
