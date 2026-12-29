import CoreServices
import Foundation

/// Watches monitored skill folders using macOS FSEvents and fires a debounced callback when new or modified skills land.
public final class SkillFolderWatcher: @unchecked Sendable {
    private var stream: FSEventStreamRef?
    private let queue = DispatchQueue(label: "com.nightmoose.skillguard.watcher", qos: .utility)
    private var debounceWorkItem: DispatchWorkItem?
    private let debounceInterval: TimeInterval
    private let onChange: @Sendable () -> Void

    public init(debounceInterval: TimeInterval = 0.6, onChange: @escaping @Sendable () -> Void) {
        self.debounceInterval = debounceInterval
        self.onChange = onChange
    }

    deinit {
        stop()
    }

    /// Watches the given paths for changes. Each path may be either a directory (e.g. a skills folder)
    /// or a direct single config file (e.g. ~/.cursor/mcp.json, claude_desktop_config.json) — FSEvents
    /// supports watching individual files when combined with kFSEventStreamCreateFlagFileEvents.
    public func start(watching paths: [String]) {
        stop()

        let fm = FileManager.default
        let existingPaths = Array(Set(paths.map { ($0 as NSString).expandingTildeInPath }
            .filter { fm.fileExists(atPath: $0) })).sorted()

        guard !existingPaths.isEmpty else { return }

        var context = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )

        let callback: FSEventStreamCallback = { _, info, _, _, _, _ in
            guard let info else { return }
            let watcher = Unmanaged<SkillFolderWatcher>.fromOpaque(info).takeUnretainedValue()
            watcher.scheduleDebouncedTrigger()
        }

        let flags = FSEventStreamCreateFlags(
            kFSEventStreamCreateFlagUseCFTypes |
            kFSEventStreamCreateFlagFileEvents |
            kFSEventStreamCreateFlagNoDefer
        )

        guard let created = FSEventStreamCreate(
            kCFAllocatorDefault,
            callback,
            &context,
            existingPaths as CFArray,
            FSEventStreamEventId(kFSEventStreamEventIdSinceNow),
            0.25,
            flags
        ) else {
            return
        }

        stream = created
        FSEventStreamSetDispatchQueue(created, queue)
        FSEventStreamStart(created)
    }

    public func stop() {
        queue.sync {
            debounceWorkItem?.cancel()
            debounceWorkItem = nil
        }
        if let activeStream = stream {
            FSEventStreamStop(activeStream)
            FSEventStreamInvalidate(activeStream)
            FSEventStreamRelease(activeStream)
            stream = nil
        }
    }

    private func scheduleDebouncedTrigger() {
        debounceWorkItem?.cancel()
        let callback = onChange
        let work = DispatchWorkItem {
            callback()
        }
        debounceWorkItem = work
        queue.asyncAfter(deadline: .now() + debounceInterval, execute: work)
    }
}
