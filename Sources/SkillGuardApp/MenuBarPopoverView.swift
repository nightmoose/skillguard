import AppKit
#if canImport(SkillGuardCore)
import SkillGuardCore
#endif
import SwiftUI

enum SkillGuardTab: String, CaseIterable, Identifiable {
    case active = "Skills"
    case secondary = "Secondary"
    case settings = "Settings"

    var id: String { rawValue }
}

struct MenuBarPopoverView: View {
    @ObservedObject var viewModel: SkillGuardViewModel
    @State private var selectedTab: SkillGuardTab = .active
    @State private var expandedSkillIDs: Set<String> = []

    #if MAC_APP_STORE
    private let privacyPolicyURL = URL(string: "https://www.nightmoose.com/privacy-skillguard.html")!
    #else
    private let hardeningURL = URL(string: "https://www.nightmoose.com/harden")!
    #endif

    var body: some View {
        VStack(spacing: 0) {
            headerSection
            Divider()
            summaryBar
            Divider()

            #if !MAC_APP_STORE
            if !viewModel.isLicensed {
                unlicensedNagBanner
                Divider()
            }
            #endif

            if let err = viewModel.errorMessage {
                bannerRow(text: err, isError: true)
            } else if let note = viewModel.statusBanner {
                bannerRow(text: note, isError: false)
            }

            Picker("View", selection: $selectedTab) {
                Text("Skills (\(viewModel.activeSkills.count))").tag(SkillGuardTab.active)
                #if MAC_APP_STORE
                Text("Ignored (\(viewModel.ignoredSkills.count))").tag(SkillGuardTab.secondary)
                #else
                Text("Quarantined (\(viewModel.quarantined.count))").tag(SkillGuardTab.secondary)
                #endif
                Text("Settings").tag(SkillGuardTab.settings)
            }
            .pickerStyle(.segmented)
            .font(.system(size: 14, weight: .semibold))
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Group {
                switch selectedTab {
                case .active:
                    activeSkillsList
                case .secondary:
                    #if MAC_APP_STORE
                    ignoredSkillsList
                    #else
                    quarantinedList
                    #endif
                case .settings:
                    settingsView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()
            footerSection
        }
        .frame(width: 520, height: 640)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var headerSection: some View {
        HStack(spacing: 12) {
            Image(systemName: viewModel.menuBarSymbolName)
                .font(.system(size: 24, weight: .semibold))
                .foregroundStyle(headerAccentColor)

            VStack(alignment: .leading, spacing: 2) {
                Text("SkillGuard")
                    .font(.system(size: 18, weight: .bold))
                Text(headerSubtitle)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button(action: { viewModel.scanNow() }) {
                HStack(spacing: 6) {
                    if viewModel.isScanning {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                    Text(viewModel.isScanning ? "Scanning…" : "Scan Now")
                        .font(.system(size: 14, weight: .semibold))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isScanning)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
    }

    private var summaryBar: some View {
        HStack(spacing: 10) {
            statPill(label: "Critical", count: viewModel.activeCriticalCount, color: .red)
            statPill(label: "High", count: viewModel.activeHighCount, color: .orange)
            statPill(label: "Medium", count: viewModel.activeMediumCount, color: .yellow)
            statPill(label: "No findings", count: viewModel.activeCleanCount, color: .secondary)
            Spacer()
            if let scannedAt = viewModel.report?.scannedAt {
                Text(scannedAt, style: .time)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private func statPill(label: String, count: Int, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 9, height: 9)
            Text("\(count) \(label)")
                .font(.system(size: 13, weight: .semibold))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(color.opacity(0.14))
        .clipShape(Capsule())
    }

    private func bannerRow(text: String, isError: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .foregroundStyle(isError ? .red : .accentColor)
            Text(text)
                .font(.system(size: 13, weight: .medium))
                .lineLimit(3)
            Spacer()
            Button("Dismiss") {
                viewModel.errorMessage = nil
                viewModel.statusBanner = nil
            }
            .buttonStyle(.borderless)
            .font(.system(size: 12, weight: .semibold))
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background((isError ? Color.red : Color.accentColor).opacity(0.12))
    }

    private var activeSkillsList: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                if !viewModel.activeSkills.isEmpty {
                    ForEach(viewModel.activeSkills) { skill in
                        skillRow(skill)
                    }
                } else {
                    #if MAC_APP_STORE
                    if viewModel.monitoredFolders.isEmpty {
                        VStack(spacing: 14) {
                            emptyState(
                                icon: "folder.badge.plus",
                                title: "Choose Skill Folders to Audit",
                                detail: "SkillGuard runs in a read-only macOS sandbox with zero network access. Add specific skill, rule, or MCP config folders such as .claude/skills, .cursor/rules, .codex/skills, .agents/skills, .lmstudio, .codeium/windsurf, or a repository."
                            )
                            Button {
                                viewModel.addCustomFolder()
                            } label: {
                                Label("Add Skill Folder…", systemImage: "plus")
                                    .font(.system(size: 14, weight: .semibold))
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 6)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    } else {
                        emptyState(
                            icon: "checkmark.shield",
                            title: "No Agent Skills Found",
                            detail: "No skill files were found in your selected folders yet. Add another folder or drop a skill into a monitored folder to scan automatically."
                        )
                    }
                    #else
                    emptyState(
                        icon: "checkmark.shield",
                        title: "No Agent Skills Found",
                        detail: "SkillGuard checks Claude Code, Cursor, Codex, .agents, OpenClaw, skills.sh, LM Studio, Windsurf, Cline, and Claude Desktop MCP configs automatically. Add custom folders in Settings."
                    )
                    #endif
                }
            }
            .padding(16)
        }
    }

    private func skillRow(_ skill: SkillScanResult) -> some View {
        let isExpanded = expandedSkillIDs.contains(skill.id)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                Button(action: {
                    if isExpanded {
                        expandedSkillIDs.remove(skill.id)
                    } else {
                        expandedSkillIDs.insert(skill.id)
                    }
                }) {
                    HStack(spacing: 10) {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(.secondary)
                            .frame(width: 14)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(skill.name)
                                    .font(.system(size: 15, weight: .bold))
                                    .foregroundStyle(.primary)
                                severityBadge(skill.severity, score: skill.riskScore)
                                if skill.remoteFetchDetected {
                                    Text("Remote fetch")
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundStyle(.orange)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.orange.opacity(0.15), in: Capsule())
                                }
                            }
                            if let match = skill.catalogMatch {
                                Text(match.displayText)
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(.secondary)
                            }
                            Label {
                                Text("\(skill.source.rawValue) • \(skill.filesScanned) file\(skill.filesScanned == 1 ? "" : "s") • \(skill.findings.count) finding\(skill.findings.count == 1 ? "" : "s")")
                            } icon: {
                                Image(systemName: skill.source.symbolName)
                            }
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Spacer()

                #if MAC_APP_STORE
                HStack(spacing: 6) {
                    Button {
                        viewModel.revealInFinder(skill)
                    } label: {
                        Image(systemName: "folder")
                    }
                    .help("Reveal in Finder")
                    .buttonStyle(.bordered)

                    Button {
                        viewModel.copyPath(skill)
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .help("Copy Path")
                    .buttonStyle(.bordered)

                    Button("Ignore") {
                        viewModel.toggleMuteSkill(skill)
                    }
                    .font(.system(size: 12, weight: .semibold))
                    .buttonStyle(.bordered)
                }
                #else
                Button("Quarantine") {
                    viewModel.quarantineSkill(skill)
                }
                .font(.system(size: 13, weight: .semibold))
                .buttonStyle(.bordered)
                .tint(skill.severity >= .high ? .red : .secondary)
                #endif
            }

            if isExpanded {
                Divider()
                Text(skill.path)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                if skill.findings.isEmpty {
                    Text("No malicious patterns or LeaderboardCoup indicators detected.")
                        .font(.system(size: 13))
                        .foregroundStyle(.green)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(skill.findings) { finding in
                            findingCard(finding)
                        }
                    }
                }
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(severityColor(skill.severity).opacity(skill.severity == .clean ? 0.2 : 0.6), lineWidth: 1.2)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private func findingCard(_ finding: SkillFinding) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(finding.ruleID)
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(severityColor(finding.severity).opacity(0.2))
                    .clipShape(RoundedRectangle(cornerRadius: 4))
                Text(finding.title)
                    .font(.system(size: 13, weight: .bold))
            }

            let location = finding.lineNumber.map { "\(finding.relativeFilePath):\($0)" } ?? finding.relativeFilePath
            Text(location)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(.secondary)

            Text(finding.explanation)
                .font(.system(size: 13))
                .foregroundStyle(.primary)

            if !finding.snippet.isEmpty {
                Text(finding.snippet)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .lineLimit(3)
            }
        }
        .padding(10)
        .background(Color(nsColor: .windowBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    #if MAC_APP_STORE
    private var ignoredSkillsList: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                if viewModel.ignoredSkills.isEmpty {
                    emptyState(
                        icon: "bell.slash",
                        title: "No Ignored Skills",
                        detail: "Muted skills are hidden from active alerts without modifying any files on disk. Unmute any skill here at any time."
                    )
                } else {
                    ForEach(viewModel.ignoredSkills) { skill in
                        HStack(alignment: .center, spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 8) {
                                    Text(skill.name)
                                        .font(.system(size: 15, weight: .bold))
                                    severityBadge(skill.severity, score: skill.riskScore)
                                }
                                Text(skill.path)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button("Unmute") {
                                viewModel.unmuteSkill(path: skill.path, name: skill.name)
                            }
                            .font(.system(size: 13, weight: .semibold))
                            .buttonStyle(.borderedProminent)
                        }
                        .padding(12)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                }
            }
            .padding(16)
        }
    }
    #else
    private var quarantinedList: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                if viewModel.quarantined.isEmpty {
                    emptyState(
                        icon: "archivebox",
                        title: "No Quarantined Skills",
                        detail: "Quarantined skills are moved out of your AI agent folders into ~/.skillguard/quarantine and can be restored with one click."
                    )
                } else {
                    ForEach(viewModel.quarantined) { item in
                        HStack(alignment: .center, spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 8) {
                                    Text(item.name)
                                        .font(.system(size: 15, weight: .bold))
                                    severityBadge(item.severity, score: item.riskScore)
                                }
                                Text(item.summary)
                                    .font(.system(size: 13))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                                Text(item.originalPath)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button("Restore") {
                                viewModel.restoreSkill(item)
                            }
                            .font(.system(size: 13, weight: .semibold))
                            .buttonStyle(.borderedProminent)
                        }
                        .padding(12)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                }
            }
            .padding(16)
        }
    }
    #endif

    private var settingsView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                GroupBox {
                    Toggle(isOn: $viewModel.autoWatchEnabled) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Automatic Folder Watch")
                                .font(.system(size: 15, weight: .semibold))
                            Text("Automatically rescan whenever new or modified skills land in monitored folders.")
                                .font(.system(size: 13))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .padding(6)
                }

                #if !MAC_APP_STORE
                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        Toggle(isOn: $viewModel.downloadRuleUpdatesEnabled) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("Download signed rule updates")
                                    .font(.system(size: 15, weight: .semibold))
                                Text(viewModel.isLicensed
                                     ? "Checks your license and downloads signed detection rules from nightmoose.com before each scan. Never uploads your skills, files, or analytics."
                                     : "License required — unlicensed copies scan with bundled rules only and make zero network calls.")
                                    .font(.system(size: 13))
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .toggleStyle(.switch)
                        .disabled(!viewModel.isLicensed)

                        Divider()

                        HStack {
                            Text("Rules version: v\(viewModel.activeRulesVersion) (\(viewModel.activeRulesSourceLabel))")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("Last checked: \(viewModel.rulesLastCheckedLabel)")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(6)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        if viewModel.isLicensed {
                            HStack {
                                Label("Licensed on this Mac", systemImage: "checkmark.seal.fill")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(.green)
                                Spacer()
                                if let key = viewModel.activeLicenseKey {
                                    Text(key)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                            }

                            Divider()

                            Toggle(isOn: $viewModel.automaticallyChecksForUpdates) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("Check for app updates automatically")
                                        .font(.system(size: 15, weight: .semibold))
                                    Text("Keep SkillGuard up to date with signed Sparkle releases (up to 2 Macs per key).")
                                        .font(.system(size: 13))
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            HStack {
                                Text("SkillGuard v\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.5.0")")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button("Remove License") {
                                    viewModel.removeLicense()
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                Button("Check for Updates…") {
                                    viewModel.checkForUpdates()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        } else {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("License Required for Live Rules & App Updates")
                                    .font(.system(size: 15, weight: .semibold))
                                if viewModel.hasRetiredInterimLicense {
                                    Text("Your 1.3.1 interim shared license has been retired. Enter your personal key below, or email ai@nightmoose.com if you purchased earlier.")
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(.orange)
                                }
                                Text("Buy a license ($19, up to 2 Macs) or paste your license key. SkillGuard checks your license and downloads signed rule updates — it never uploads your skills or files.")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)

                                HStack(spacing: 8) {
                                    Button(action: { viewModel.startInAppPurchase() }) {
                                        HStack(spacing: 6) {
                                            if viewModel.isWaitingForPurchaseClaim {
                                                ProgressView().controlSize(.small)
                                            }
                                            Text(viewModel.isWaitingForPurchaseClaim ? "Waiting for checkout…" : "Buy license — $19")
                                                .font(.system(size: 13, weight: .semibold))
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                    Spacer()
                                }

                                Divider()

                                Text("Enter license key")
                                    .font(.system(size: 12, weight: .semibold))
                                HStack(spacing: 8) {
                                    TextField("SG-XXXX-XXXX-XXXX-XXXX", text: $viewModel.licenseInput)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(size: 12, design: .monospaced))
                                    Button(viewModel.isActivatingLicense ? "Activating…" : "Activate") {
                                        viewModel.activateLicense(viewModel.licenseInput)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(viewModel.isActivatingLicense || viewModel.licenseInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                                if let msg = viewModel.licenseMessage {
                                    Text(msg)
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .padding(6)
                }
                #endif

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Monitored Skill Folders")
                            .font(.system(size: 15, weight: .bold))
                        Spacer()
                        Button("Add Folder…") {
                            viewModel.addCustomFolder()
                        }
                        .font(.system(size: 13, weight: .semibold))
                    }

                    #if MAC_APP_STORE
                    Text("Grant read-only access to specific skill or project folders (e.g. .claude/skills, .cursor/rules, .codex/skills, .agents/skills, or a repo). Permissions persist via security-scoped bookmarks.")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    #endif

                    ForEach(viewModel.monitoredFolders) { folder in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { folder.enabled },
                                set: { _ in viewModel.toggleFolder(folder) }
                            ))
                            .labelsHidden()

                            VStack(alignment: .leading, spacing: 2) {
                                Label(folder.source.rawValue, systemImage: folder.source.symbolName)
                                    .font(.system(size: 13, weight: .semibold))
                                Text(folder.path)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }

                            Spacer()

                            #if MAC_APP_STORE
                            Button(role: .destructive) {
                                viewModel.removeCustomFolder(folder)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            #else
                            if folder.source == .custom {
                                Button(role: .destructive) {
                                    viewModel.removeCustomFolder(folder)
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                            }
                            #endif
                        }
                        .padding(.vertical, 4)
                    }
                }

                #if MAC_APP_STORE
                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Privacy & Sandboxed Scanning")
                            .font(.system(size: 14, weight: .bold))
                        Text("SkillGuard scans 100% locally in a read-only macOS App Sandbox with zero network access and zero telemetry.")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                        Link("Privacy Policy", destination: privacyPolicyURL)
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }
                #else
                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Team Security & Hardening")
                            .font(.system(size: 14, weight: .bold))
                        Link("Need a team-wide AI security audit or custom hardening?", destination: hardeningURL)
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }
                #endif

                HStack {
                    Spacer()
                    Button("Quit SkillGuard") {
                        NSApplication.shared.terminate(nil)
                    }
                    .font(.system(size: 13, weight: .semibold))
                }
            }
            .padding(16)
        }
    }

    #if !MAC_APP_STORE
    private var unlicensedNagBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Unlicensed — Bundled Rules Only")
                    .font(.system(size: 12, weight: .bold))
                Text("No live rule updates or Sparkle app updates.")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Buy license — $19") {
                viewModel.startInAppPurchase()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            Button("Enter key") {
                selectedTab = .settings
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.12))
    }
    #endif

    private var footerSection: some View {
        HStack(spacing: 8) {
            #if MAC_APP_STORE
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(.green)
            Text("100% Local & Sandboxed • Read-Only Folder Access")
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.secondary)
            Spacer()
            #else
            Image(systemName: "shield.lefthalf.filled")
                .foregroundStyle(.secondary)
            Link("Need a team-wide AI security audit or custom hardening?", destination: hardeningURL)
                .font(.system(size: 13, weight: .semibold))
            Spacer()
            #endif
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private func emptyState(icon: String, title: String, detail: String) -> some View {
        VStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.system(size: 16, weight: .bold))
            Text(detail)
                .font(.system(size: 14))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 380)
        }
        .padding(.vertical, 36)
    }

    private func severityBadge(_ severity: RiskSeverity, score: Int) -> some View {
        Text(severity == .clean ? severity.displayName : "\(severity.rawValue) (\(score))")
            .font(.system(size: 12, weight: .bold))
            .foregroundStyle(severity == .medium ? Color.black : (severity == .clean ? Color.primary : Color.white))
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(severity == .clean ? Color.secondary.opacity(0.18) : severityColor(severity))
            .clipShape(Capsule())
    }

    private func severityColor(_ severity: RiskSeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        case .clean: return .secondary
        }
    }

    private var headerAccentColor: Color {
        severityColor(viewModel.highestActiveSeverity)
    }

    private var headerSubtitle: String {
        guard viewModel.report != nil else { return "Ready to scan AI agent skills" }
        let total = viewModel.activeSkills.count
        let flagged = viewModel.activeFlaggedCount
        if flagged == 0 {
            return "\(total) skills • No findings • Auto-Watch \(viewModel.autoWatchEnabled ? "On" : "Off")"
        }
        return "\(flagged) flagged of \(total) skills • Auto-Watch \(viewModel.autoWatchEnabled ? "On" : "Off")"
    }
}
