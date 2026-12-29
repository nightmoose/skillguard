import AppKit
#if canImport(SkillGuardCore)
import SkillGuardCore
#endif
#if !MAC_APP_STORE && canImport(Sparkle)
import Sparkle
#endif
import SwiftUI

#if !MAC_APP_STORE && canImport(Sparkle)
final class SkillGuardSparkleDelegate: NSObject, SPUUpdaterDelegate {
    let gate: SparkleUpdateGate

    init(gate: SparkleUpdateGate) {
        self.gate = gate
    }

    func updaterMayCheck(forUpdates updater: SPUUpdater) -> Bool {
        gate.shouldAllowUpdateChecks()
    }

    func feedParameters(for updater: SPUUpdater, sendingSystemProfile sendingProfile: Bool) -> [[String : String]] {
        gate.feedParameters()
    }
}
#endif

#if !MAC_APP_STORE
final class SkillGuardAppDelegate: NSObject, NSApplicationDelegate {
    var onOpenURL: ((URL) -> Void)?

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            onOpenURL?(url)
        }
    }
}
#endif

@MainActor
final class SkillGuardViewModel: ObservableObject {
    @Published var report: ScanReport?
    @Published var quarantined: [QuarantinedSkill] = []
    @Published var mutedSkillPaths: Set<String> = []
    @Published var monitoredFolders: [MonitoredFolder] = []
    @Published var isScanning: Bool = false
    @Published var autoWatchEnabled: Bool = true {
        didSet {
            UserDefaults.standard.set(autoWatchEnabled, forKey: Self.autoWatchKey)
            configureWatcher()
        }
    }
    @Published var statusBanner: String?
    @Published var errorMessage: String?

    #if !MAC_APP_STORE
    @Published var downloadRuleUpdatesEnabled: Bool = true {
        didSet {
            UserDefaults.standard.set(downloadRuleUpdatesEnabled, forKey: Self.downloadRuleUpdatesKey)
        }
    }
    @Published var activeRulesVersion: Int = DetectionRules.bundledRuleSet.rulesVersion
    @Published var activeRulesSource: RuleSource = .bundled
    @Published var rulesLastCheckedAt: Date?
    @Published var isLicensed: Bool = false
    @Published var activeLicenseKey: String?
    @Published var hasRetiredInterimLicense: Bool = false
    @Published var licenseInput: String = ""
    @Published var licenseMessage: String?
    @Published var isActivatingLicense: Bool = false
    @Published var isWaitingForPurchaseClaim: Bool = false
    @Published var automaticallyChecksForUpdates: Bool = false {
        didSet {
            #if canImport(Sparkle)
            let desired = isLicensed ? automaticallyChecksForUpdates : false
            if updaterController.updater.automaticallyChecksForUpdates != desired {
                updaterController.updater.automaticallyChecksForUpdates = desired
            }
            #endif
        }
    }
    let machineHash: String
    private let ruleUpdater = RuleUpdater()
    private let licenseStore = LicenseStore()
    private let licenseClient = LicenseClient()
    private let sparkleGate: SparkleUpdateGate
    private var claimPollTask: Task<Void, Never>?
    private var activationObserver: NSObjectProtocol?
    #if canImport(Sparkle)
    private let sparkleDelegate: SkillGuardSparkleDelegate
    private let updaterController: SPUStandardUpdaterController
    #endif
    private static let downloadRuleUpdatesKey = "com.nightmoose.skillguard.downloadRuleUpdates"
    #endif

    private let scanner = SkillScanner()
    #if MAC_APP_STORE
    private let bookmarkStore = MASFolderBookmarkStore()
    private var activeWatchedURLs: [URL] = []
    private static let mutedSkillsKey = "com.nightmoose.skillguard.mas.mutedSkills"
    private static let autoWatchKey = "com.nightmoose.skillguard.mas.autoWatch"
    #else
    private let quarantineManager = QuarantineManager()
    private static let customFoldersKey = "com.nightmoose.skillguard.customFolders"
    private static let autoWatchKey = "com.nightmoose.skillguard.autoWatch"
    #endif
    private var watcher: SkillFolderWatcher?

    init() {
        let savedAutoWatch = UserDefaults.standard.object(forKey: Self.autoWatchKey) as? Bool
        self.autoWatchEnabled = savedAutoWatch ?? true
        #if MAC_APP_STORE
        self.monitoredFolders = bookmarkStore.monitoredFolders
        let savedMuted = UserDefaults.standard.stringArray(forKey: Self.mutedSkillsKey) ?? []
        self.mutedSkillPaths = Set(savedMuted)
        #else
        let hash = MachineIdentity.currentMachineHash()
        self.machineHash = hash
        let gate = SparkleUpdateGate(licenseStore: licenseStore, machineHash: hash)
        self.sparkleGate = gate
        let cachedLicense = licenseStore.load(expectedMachineHash: hash)
        let licensed = cachedLicense != nil
        self.isLicensed = licensed
        self.activeLicenseKey = cachedLicense?.licenseKey
        self.hasRetiredInterimLicense = licenseStore.hasRetiredInterimLicense
        #if canImport(Sparkle)
        let delegate = SkillGuardSparkleDelegate(gate: gate)
        self.sparkleDelegate = delegate
        self.updaterController = SPUStandardUpdaterController(
            startingUpdater: licensed,
            updaterDelegate: delegate,
            userDriverDelegate: nil
        )
        if !licensed {
            self.updaterController.updater.automaticallyChecksForUpdates = false
        }
        self.automaticallyChecksForUpdates = licensed && self.updaterController.updater.automaticallyChecksForUpdates
        #endif
        let savedDownloadRules = UserDefaults.standard.object(forKey: Self.downloadRuleUpdatesKey) as? Bool
        self.downloadRuleUpdatesEnabled = savedDownloadRules ?? true
        let initialLocal = ruleUpdater.loadLocalRules()
        self.activeRulesVersion = initialLocal.ruleSet.rulesVersion
        self.activeRulesSource = initialLocal.source
        self.rulesLastCheckedAt = initialLocal.lastCheckedAt
        self.monitoredFolders = Self.loadFolders()
        self.quarantined = quarantineManager.listQuarantined()
        #endif
        configureWatcher()
        scanNow()
        #if !MAC_APP_STORE
        observeAppActivation()
        #endif
    }

    deinit {
        watcher?.stop()
        #if MAC_APP_STORE
        for url in activeWatchedURLs {
            url.stopAccessingSecurityScopedResource()
        }
        #else
        claimPollTask?.cancel()
        if let activationObserver {
            NotificationCenter.default.removeObserver(activationObserver)
        }
        #endif
    }

    var activeSkills: [SkillScanResult] {
        guard let skills = report?.skills else { return [] }
        #if MAC_APP_STORE
        return skills.filter { !mutedSkillPaths.contains($0.path) }
        #else
        return skills
        #endif
    }

    var ignoredSkills: [SkillScanResult] {
        guard let skills = report?.skills else { return [] }
        return skills.filter { mutedSkillPaths.contains($0.path) }
    }

    var activeCriticalCount: Int { activeSkills.filter { $0.severity == .critical }.count }
    var activeHighCount: Int { activeSkills.filter { $0.severity == .high }.count }
    var activeMediumCount: Int { activeSkills.filter { $0.severity == .medium }.count }
    var activeCleanCount: Int { activeSkills.filter { $0.severity == .clean }.count }
    var activeFlaggedCount: Int { activeSkills.filter { $0.severity != .clean }.count }

    var highestActiveSeverity: RiskSeverity {
        activeSkills.map(\.severity).max() ?? .clean
    }

    var menuBarSymbolName: String {
        guard report != nil else { return "shield" }
        switch highestActiveSeverity {
        case .critical, .high:
            return "exclamationmark.shield.fill"
        case .medium, .low:
            return "shield.lefthalf.filled.trianglebadge.exclamationmark"
        case .clean:
            return "checkmark.shield.fill"
        }
    }

    var menuBarBadgeText: String {
        guard report != nil else { return "" }
        let urgent = activeCriticalCount + activeHighCount
        return urgent > 0 ? "\(urgent)" : ""
    }

    func scanNow() {
        guard !isScanning else { return }
        isScanning = true
        let folders = monitoredFolders

        #if MAC_APP_STORE
        let store = bookmarkStore
        Task.detached(priority: .userInitiated) { [scanner] in
            let newReport = store.withScopedAccess(for: folders) { scopedFolders in
                scanner.scanFolders(scopedFolders)
            }
            await MainActor.run {
                self.report = newReport
                self.isScanning = false
            }
        }
        #else
        errorMessage = nil
        let shouldDownloadRules = downloadRuleUpdatesEnabled
        let updater = ruleUpdater
        let credentials: LicenseCredentials? = isLicensed
            ? licenseStore.load(expectedMachineHash: machineHash).map { LicenseCredentials(key: $0.licenseKey, machineHash: machineHash) }
            : nil
        Task.detached(priority: .userInitiated) { [quarantineManager] in
            let ruleLoad = await updater.fetchAndVerify(enabled: shouldDownloadRules, credentials: credentials)
            let activeScanner = SkillScanner(ruleSet: ruleLoad.ruleSet)
            let newReport = activeScanner.scanFolders(folders)
            let qList = quarantineManager.listQuarantined()
            await MainActor.run {
                self.activeRulesVersion = ruleLoad.ruleSet.rulesVersion
                self.activeRulesSource = ruleLoad.source
                self.rulesLastCheckedAt = ruleLoad.lastCheckedAt
                self.report = newReport
                self.quarantined = qList
                self.isScanning = false
            }
        }
        #endif
    }

    #if MAC_APP_STORE
    func revealInFinder(_ skill: SkillScanResult) {
        let url = URL(fileURLWithPath: skill.path)
        let accessed = bookmarkStore.beginScopedAccess(for: monitoredFolders)
        NSWorkspace.shared.activateFileViewerSelecting([url])
        bookmarkStore.endScopedAccess(accessed)
    }

    func copyPath(_ skill: SkillScanResult) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(skill.path, forType: .string)
        statusBanner = "Copied path for '\(skill.name)'."
    }

    func toggleMuteSkill(_ skill: SkillScanResult) {
        if mutedSkillPaths.contains(skill.path) {
            mutedSkillPaths.remove(skill.path)
            statusBanner = "Unmuted '\(skill.name)'."
        } else {
            mutedSkillPaths.insert(skill.path)
            statusBanner = "Ignored '\(skill.name)'. You can unmute it anytime in Ignored."
        }
        saveMutedSkills()
    }

    func unmuteSkill(path: String, name: String) {
        mutedSkillPaths.remove(path)
        saveMutedSkills()
        statusBanner = "Unmuted '\(name)'."
    }

    private func saveMutedSkills() {
        UserDefaults.standard.set(Array(mutedSkillPaths).sorted(), forKey: Self.mutedSkillsKey)
    }
    #else
    var activeRulesSourceLabel: String {
        activeRulesSource.rawValue.lowercased()
    }

    var rulesLastCheckedLabel: String {
        guard let date = rulesLastCheckedAt else { return "Never" }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter.string(from: date)
    }

    func activateLicense(_ rawKey: String) {
        let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if LicenseStore.isLegacyInterimToken(trimmed) {
            licenseMessage = LicenseStoreError.retiredLegacyToken.localizedDescription
            return
        }
        guard let normalized = LicenseStore.normalizeKey(trimmed) else {
            licenseMessage = LicenseStoreError.invalidKeyFormat.localizedDescription
            return
        }
        isActivatingLicense = true
        licenseMessage = "Activating license…"
        let client = licenseClient
        let hash = machineHash
        Task {
            do {
                let response = try await client.activate(key: normalized, machineHash: hash)
                let now = Date()
                let stored = StoredLicense(
                    licenseKey: response.licenseKey,
                    activationToken: response.activationToken,
                    machineHash: hash,
                    activatedAt: now,
                    lastVerifiedAt: now
                )
                try licenseStore.save(stored)
                applyActivatedLicense(stored, message: "License active on this Mac — rule & app updates enabled.")
            } catch {
                isActivatingLicense = false
                licenseMessage = error.localizedDescription
            }
        }
    }

    private func applyActivatedLicense(_ stored: StoredLicense, message: String) {
        claimPollTask?.cancel()
        claimPollTask = nil
        isWaitingForPurchaseClaim = false
        isActivatingLicense = false
        isLicensed = true
        activeLicenseKey = stored.licenseKey
        hasRetiredInterimLicense = false
        licenseInput = ""
        licenseMessage = message
        statusBanner = message
        #if canImport(Sparkle)
        try? updaterController.updater.start()
        updaterController.updater.automaticallyChecksForUpdates = true
        automaticallyChecksForUpdates = true
        #endif
        scanNow()
    }

    func startInAppPurchase() {
        let url = LicenseClient.checkoutURL(machineHash: machineHash)
        NSWorkspace.shared.open(url)
        isWaitingForPurchaseClaim = true
        licenseMessage = "Complete checkout in your browser — SkillGuard will activate automatically."
        startClaimPolling()
    }

    private func startClaimPolling() {
        claimPollTask?.cancel()
        let client = licenseClient
        let hash = machineHash
        claimPollTask = Task { [weak self] in
            for _ in 0..<75 {
                if Task.isCancelled { return }
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                if Task.isCancelled { return }
                guard let self, !self.isLicensed else { return }
                if await self.performClaimCheck(client: client, hash: hash) {
                    return
                }
            }
            await MainActor.run { [weak self] in
                guard let self, !self.isLicensed else { return }
                self.isWaitingForPurchaseClaim = false
                self.licenseMessage = "Still waiting on checkout. You can paste your key from the purchase confirmation page anytime. If you need help, email ai@nightmoose.com."
            }
        }
    }

    private func observeAppActivation() {
        activationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, !self.isLicensed else { return }
                await self.checkClaimOnce()
            }
        }
    }

    func checkClaimOnce() async {
        guard !isLicensed else { return }
        _ = await performClaimCheck(client: licenseClient, hash: machineHash)
    }

    private func performClaimCheck(client: LicenseClient, hash: String) async -> Bool {
        do {
            let result = try await client.claim(machineHash: hash)
            switch result {
            case .claimed(let key, let token):
                let now = Date()
                let stored = StoredLicense(
                    licenseKey: key,
                    activationToken: token,
                    machineHash: hash,
                    activatedAt: now,
                    lastVerifiedAt: now
                )
                try licenseStore.save(stored)
                applyActivatedLicense(stored, message: "Purchase confirmed — SkillGuard is now licensed on this Mac.")
                return true
            case .pending:
                return false
            case .alreadyClaimed:
                isWaitingForPurchaseClaim = false
                licenseMessage = "This purchase was already claimed. Paste your key from the purchase confirmation page to activate. If you need help, email ai@nightmoose.com."
                return true
            case .rateLimited:
                return false
            }
        } catch {
            return false
        }
    }

    func removeLicense() {
        claimPollTask?.cancel()
        claimPollTask = nil
        isWaitingForPurchaseClaim = false
        licenseStore.clear()
        isLicensed = false
        activeLicenseKey = nil
        automaticallyChecksForUpdates = false
        licenseMessage = "License removed. Using bundled rules only (no rule or app updates)."
        #if canImport(Sparkle)
        updaterController.updater.automaticallyChecksForUpdates = false
        #endif
    }

    func handleActivationURL(_ url: URL) {
        if let key = LicenseStore.extractKey(from: url) {
            activateLicense(key)
        } else if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
                  let raw = comps.queryItems?.first(where: { $0.name == "token" || $0.name == "key" })?.value,
                  LicenseStore.isLegacyInterimToken(raw) {
            licenseMessage = LicenseStoreError.retiredLegacyToken.localizedDescription
            errorMessage = LicenseStoreError.retiredLegacyToken.localizedDescription
        }
    }

    func checkForUpdates() {
        guard isLicensed else {
            licenseMessage = "Buy or enter a license key to enable automatic app updates."
            return
        }
        #if canImport(Sparkle)
        updaterController.checkForUpdates(nil)
        #endif
    }

    func quarantineSkill(_ skill: SkillScanResult) {
        errorMessage = nil
        do {
            let record = try quarantineManager.quarantine(skill: skill)
            statusBanner = "Quarantined '\(record.name)'. You can restore it anytime from Quarantined."
            quarantined = quarantineManager.listQuarantined()
            scanNow()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func restoreSkill(_ item: QuarantinedSkill) {
        errorMessage = nil
        do {
            let record = try quarantineManager.restore(quarantinedID: item.id)
            statusBanner = "Restored '\(record.name)' to its original folder."
            quarantined = quarantineManager.listQuarantined()
            scanNow()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
    #endif

    func addCustomFolder() {
        let panel = NSOpenPanel()
        panel.title = "Choose Skill or Project Folders to Audit"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.showsHiddenFiles = true

        #if MAC_APP_STORE
        panel.allowsMultipleSelection = true
        panel.prompt = "Grant Read-Only Access"
        panel.message = "Select specific project or skill folders (e.g. .claude/skills, .cursor/rules, or a repo folder)."

        if panel.runModal() == .OK {
            var addedCount = 0
            var rejectionMessage: String?

            for url in panel.urls {
                do {
                    _ = try bookmarkStore.addFolder(url: url)
                    addedCount += 1
                } catch {
                    rejectionMessage = error.localizedDescription
                }
            }

            monitoredFolders = bookmarkStore.monitoredFolders
            if let rejectionMessage {
                errorMessage = rejectionMessage
            } else {
                errorMessage = nil
            }
            if addedCount > 0 {
                statusBanner = addedCount == 1
                    ? "Added 1 folder for read-only scanning."
                    : "Added \(addedCount) folders for read-only scanning."
                configureWatcher()
                scanNow()
            }
        }
        #else
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            let path = url.path
            guard !monitoredFolders.contains(where: { $0.expandedPath == path }) else { return }
            monitoredFolders.append(MonitoredFolder(source: .custom, path: path, enabled: true))
            saveCustomFolders()
            configureWatcher()
            scanNow()
        }
        #endif
    }

    func toggleFolder(_ folder: MonitoredFolder) {
        #if MAC_APP_STORE
        bookmarkStore.toggleFolder(path: folder.path)
        monitoredFolders = bookmarkStore.monitoredFolders
        configureWatcher()
        scanNow()
        #else
        guard let idx = monitoredFolders.firstIndex(where: { $0.id == folder.id }) else { return }
        monitoredFolders[idx].enabled.toggle()
        configureWatcher()
        scanNow()
        #endif
    }

    func removeCustomFolder(_ folder: MonitoredFolder) {
        #if MAC_APP_STORE
        bookmarkStore.removeFolder(path: folder.path)
        monitoredFolders = bookmarkStore.monitoredFolders
        configureWatcher()
        scanNow()
        #else
        monitoredFolders.removeAll { $0.id == folder.id }
        saveCustomFolders()
        configureWatcher()
        scanNow()
        #endif
    }

    private func configureWatcher() {
        watcher?.stop()
        watcher = nil

        #if MAC_APP_STORE
        if !activeWatchedURLs.isEmpty {
            bookmarkStore.endScopedAccess(activeWatchedURLs)
            activeWatchedURLs = []
        }
        #endif

        guard autoWatchEnabled else { return }
        let enabledFolders = monitoredFolders.filter(\.enabled)
        guard !enabledFolders.isEmpty else { return }

        #if MAC_APP_STORE
        activeWatchedURLs = bookmarkStore.beginScopedAccess(for: enabledFolders)
        #endif

        let paths = enabledFolders.map(\.expandedPath)
        let newWatcher = SkillFolderWatcher(debounceInterval: 0.8) { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.statusBanner = "New or updated skill detected — rescanning…"
                self.scanNow()
            }
        }
        newWatcher.start(watching: paths)
        watcher = newWatcher
    }

    #if !MAC_APP_STORE
    private static func loadFolders() -> [MonitoredFolder] {
        var folders = SkillDiscovery.defaultFolders()
        if let customPaths = UserDefaults.standard.stringArray(forKey: customFoldersKey) {
            for p in customPaths where !folders.contains(where: { $0.expandedPath == p }) {
                folders.append(MonitoredFolder(source: .custom, path: p, enabled: true))
            }
        }
        return folders
    }

    private func saveCustomFolders() {
        let custom = monitoredFolders.filter { $0.source == .custom }.map(\.path)
        UserDefaults.standard.set(custom, forKey: Self.customFoldersKey)
    }
    #endif
}

@main
struct SkillGuardApp: App {
    #if !MAC_APP_STORE
    @NSApplicationDelegateAdaptor(SkillGuardAppDelegate.self) private var appDelegate
    #endif
    @StateObject private var viewModel = SkillGuardViewModel()

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(viewModel: viewModel)
                #if !MAC_APP_STORE
                .onAppear {
                    appDelegate.onOpenURL = { [weak viewModel] url in
                        Task { @MainActor in
                            viewModel?.handleActivationURL(url)
                        }
                    }
                }
                .onOpenURL { url in
                    viewModel.handleActivationURL(url)
                }
                #endif
        } label: {
            HStack(spacing: 4) {
                Image(systemName: viewModel.menuBarSymbolName)
                if !viewModel.menuBarBadgeText.isEmpty {
                    Text(viewModel.menuBarBadgeText)
                        .font(.system(size: 12, weight: .bold))
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}
