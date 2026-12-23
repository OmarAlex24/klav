import AppKit
import Combine
import Sparkle

/// Updates with Sparkle 2 (ADR 0027 §7, docs/macos.md §6). The appcast and
/// every update are signed with Klav's EdDSA key, and Sparkle checks the
/// update before extracting it (`SUVerifyUpdateBeforeExtraction`).
/// `UpdateGuard` adds the Team ID: what Sparkle downloaded must be signed
/// by SZ3F58F8LX before it is extracted (T123).
///
/// An update that was ready can disappear before it is installed
/// (`PreparedUpdate`): then Klav downloads it again.
///
/// Without `SUPublicEDKey` (a build that empties it), the app does not
/// look for updates.
@MainActor
final class Updates: ObservableObject {
    @Published private(set) var canCheck = false
    private let guardian = UpdateGuard()
    private let presenter = UpdatePresenter()
    private var updater: SPUUpdater?

    var enabled: Bool { updater != nil }

    init() {
        guard Self.publicKey != nil else {
            macLog.info("no Sparkle key in this build: updates are off")
            return
        }
        let driver = UpdateDriver(hostBundle: .main, delegate: presenter)
        driver.onLost = { [guardian] in guardian.preparedUpdateWasLost() }
        let updater = SPUUpdater(hostBundle: .main, applicationBundle: .main, userDriver: driver, delegate: guardian)
        do {
            try updater.start()
        } catch {
            macLog.error("updates are off: \(error.localizedDescription, privacy: .public)")
            return
        }
        self.updater = updater
        updater.publisher(for: \.canCheckForUpdates).assign(to: &$canCheck)
        var checkNow = PreparedUpdate.wasNotInstalled() && updater.automaticallyChecksForUpdates
        #if DEBUG
        // For the update test (docs/macos.md §6): look now, in the background.
        checkNow = checkNow || UserDefaults.standard.bool(forKey: "KlavCheckUpdatesNow")
        // And later, as from the menu, with an update already waiting.
        let later = UserDefaults.standard.double(forKey: "KlavCheckUpdatesAfter")
        if later > 0 {
            DispatchQueue.main.asyncAfter(deadline: .now() + later) { [weak self] in self?.check() }
        }
        #endif
        if checkNow { updater.checkForUpdatesInBackground() }
    }

    static var publicKey: String? {
        guard let key = Bundle.main.object(forInfoDictionaryKey: "SUPublicEDKey") as? String,
              !key.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return key
    }

    func check() {
        updater?.checkForUpdates()
    }
}

/// An update Sparkle downloaded and extracted, waiting for Klav to close.
///
/// It waits in `~/Library/Caches`, which macOS or a cleaning app may empty
/// at any time. Sparkle's installer doesn't look again until Klav has
/// closed: it then finds nothing, and Klav stays closed on the old version
/// without a word (seen on 2026-12-23, from 0.17.3). So Klav looks before
/// it closes to install (`UpdateDriver`), and at launch, whether the last
/// update it prepared is the one running.
enum PreparedUpdate {
    static let defaultsKey = "KlavPreparedUpdate"

    /// Where Sparkle 2.10's installer keeps the extracted app (its
    /// `AppInstaller`: `Installation/<random>/<random>/Klav.app`).
    static var sparkleInstallation: URL {
        UpdateGuard.sparkleCache.appendingPathComponent("Installation")
    }

    /// Whether an app with that build (`sparkle:version`), or with any if
    /// nil, is still there with its executable.
    static func isThere(build: String?, in installation: URL = sparkleInstallation) -> Bool {
        guard let walker = FileManager.default.enumerator(at: installation, includingPropertiesForKeys: nil,
                                                          options: [.skipsPackageDescendants]) else { return false }
        for case let app as URL in walker where app.pathExtension == "app" {
            let contents = app.appendingPathComponent("Contents")
            // Not `Bundle`: it caches what it read.
            guard let info = NSDictionary(contentsOf: contents.appendingPathComponent("Info.plist")),
                  let executable = info["CFBundleExecutable"] as? String,
                  FileManager.default.isExecutableFile(atPath: contents.appendingPathComponent("MacOS/\(executable)").path)
            else { continue }
            if build == nil || info["CFBundleVersion"] as? String == build { return true }
        }
        return false
    }

    static func remember(build: String, defaults: UserDefaults = .standard) {
        defaults.set(build, forKey: defaultsKey)
    }

    /// At launch: true when a newer build was ready and this one is still
    /// running. The note stays until that build, or a later one, runs.
    static func wasNotInstalled(running: String? = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
                                defaults: UserDefaults = .standard) -> Bool {
        guard let prepared = defaults.string(forKey: defaultsKey), let running else { return false }
        guard SUStandardVersionComparator.default.compareVersion(running, toVersion: prepared) == .orderedAscending else {
            defaults.removeObject(forKey: defaultsKey)
            return false
        }
        macLog.notice("build \(prepared, privacy: .public) was ready and isn’t installed: looking for updates")
        return true
    }
}

/// Sparkle's own windows, except that Klav doesn't close to install an
/// update that is no longer there. Answering «skip» makes Sparkle dismiss
/// its waiting installer; `UpdateGuard` then starts a new check.
final class UpdateDriver: SPUStandardUserDriver {
    var onLost: () -> Void = {}
    var isThere: (_ build: String?) -> Bool = { PreparedUpdate.isThere(build: $0) }

    /// An installer is already waiting: from the last time, or since an
    /// automatic download.
    override func showUpdateFound(with item: SUAppcastItem, state: SPUUserUpdateState,
                                  reply: @escaping (SPUUserUpdateChoice) -> Void) {
        guard state.stage == .installing else {
            super.showUpdateFound(with: item, state: state, reply: reply)
            return
        }
        guard isThere(item.versionString) else {
            lost(reply)
            return
        }
        super.showUpdateFound(with: item, state: state, reply: checked(build: item.versionString, reply))
    }

    /// Just downloaded; the window can stay open for days.
    override func showReady(toInstallAndRelaunch reply: @escaping (SPUUserUpdateChoice) -> Void) {
        super.showReady(toInstallAndRelaunch: checked(build: nil, reply))
    }

    /// `reply`, looking again when the person chooses to install.
    func checked(build: String?, _ reply: @escaping (SPUUserUpdateChoice) -> Void) -> (SPUUserUpdateChoice) -> Void {
        { [self] choice in
            if choice == .install, !isThere(build) { lost(reply) } else { reply(choice) }
        }
    }

    private func lost(_ reply: (SPUUserUpdateChoice) -> Void) {
        macLog.notice("the prepared update is gone: downloading it again")
        onLost()
        reply(.skip)
    }
}

/// Klav lives in the menu bar: Sparkle's window for a scheduled update
/// would open behind other apps. The Dock icon shows while it is up, as
/// with the main window, so it is seen (Sparkle's gentle reminders).
final class UpdatePresenter: NSObject, SPUStandardUserDriverDelegate {
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem,
                                                   state: SPUUserUpdateState) {
        guard handleShowingUpdate, !state.userInitiated else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
    }

    func standardUserDriverWillFinishUpdateSession() {
        // Back to the menu bar only, unless the main window is open (or minimized).
        let windowOpen = NSApp.windows.contains { ($0.isVisible || $0.isMiniaturized) && WindowID.isMain($0) }
        if !windowOpen { NSApp.setActivationPolicy(.accessory) }
    }
}

/// T123: Sparkle accepts an update whose EdDSA signature is valid even if
/// another team signed the app inside, and it exposes no hook with the
/// extracted app before its installer takes over. The only moment the app
/// can stop it is `didDownloadUpdate`, which Sparkle calls synchronously
/// right before extracting: here every file it downloaded must be signed
/// by Klav's team (the DMG is, by `scripts/macos/build-app.sh`, and its
/// signature seals the whole image). If one is not, the download goes and
/// Sparkle has nothing to extract.
final class UpdateGuard: NSObject, SPUUpdaterDelegate {
    let downloads: URL
    private var rejectedVersion: String?
    /// The prepared update is gone: check again when this session ends.
    private var lostUpdate = false
    /// New checks in a row since the last update was prepared.
    private var renewals = 0

    init(downloads: URL = UpdateGuard.sparkleDownloads) {
        self.downloads = downloads
    }

    /// Where Sparkle 2.10 keeps downloads for this app (its
    /// `SPULocalCacheDirectory` and `SPUDownloader`; its installer refuses
    /// any other place). Sparkle is pinned exactly: a new version means
    /// checking this again.
    static var sparkleDownloads: URL { sparkleCache.appendingPathComponent("PersistentDownloads") }

    static var sparkleCache: URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return caches
            .appendingPathComponent(Bundle.main.bundleIdentifier ?? "dev.klav.mac")
            .appendingPathComponent("org.sparkle-project.Sparkle")
    }

    /// nil when there is a download and every file in it satisfies
    /// `requirement`; otherwise, why not. Fails closed: nothing found is a
    /// rejection too.
    static func vet(_ downloads: URL, requirement: String = HelperSignature.requirement()) -> String? {
        let fm = FileManager.default
        guard let walker = fm.enumerator(at: downloads, includingPropertiesForKeys: [.isRegularFileKey],
                                         options: [.skipsHiddenFiles]) else {
            return "no download"
        }
        var found = 0
        for case let url as URL in walker {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { continue }
            found += 1
            if let problem = HelperSignature.verify(url, requirement: requirement) {
                return "\(url.lastPathComponent): \(problem)"
            }
        }
        return found == 0 ? "no download" : nil
    }

    func updater(_ updater: SPUUpdater, didDownloadUpdate item: SUAppcastItem) {
        guard let why = Self.vet(downloads) else {
            macLog.info("update \(item.displayVersionString, privacy: .public): signed by Klav's team")
            return
        }
        rejectedVersion = item.displayVersionString
        try? FileManager.default.removeItem(at: downloads)
        macLog.error("update \(item.displayVersionString, privacy: .public) rejected: \(why, privacy: .public)")
    }

    /// Sparkle stops once it finds nothing to extract. The notice waits for
    /// that: shown earlier, Sparkle's teardown closes it.
    func updater(_ updater: SPUUpdater, didAbortWithError error: Error) {
        guard let version = rejectedVersion else { return }
        rejectedVersion = nil
        macLog.info("Sparkle stopped after the rejected update")
        DispatchQueue.main.async {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = String(localized: "Klav \(version) wasn’t installed")
            alert.informativeText = String(localized: "The update isn’t signed by Klav, so Klav deleted it and kept this version. If it happens again, download Klav from klav.dev.")
            // A menu bar app is not active: without this the alert opens
            // behind other apps.
            NSApp.activate()
            alert.runModal()
        }
    }

    func updater(_ updater: SPUUpdater, didExtractUpdate item: SUAppcastItem) {
        renewals = 0
        PreparedUpdate.remember(build: item.versionString)
    }

    func preparedUpdateWasLost() {
        lostUpdate = true
    }

    func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor check: SPUUpdateCheck, error: Error?) {
        guard lostUpdate else { return }
        lostUpdate = false
        // The person didn't skip this version: that was Klav's way of
        // dismissing the installer. A background check would obey it.
        UserDefaults.standard.removeObject(forKey: "SUSkippedVersion")
        guard renewals < 5 else {
            macLog.error("the installer of the lost update is still there: trying again at the next check")
            return
        }
        renewals += 1
        renew(updater, check: check)
    }

    /// After a moment: Sparkle ends its session after this callback, and the
    /// installer takes a little to go (until then, a check would resume it).
    private func renew(_ updater: SPUUpdater, check: SPUUpdateCheck, tries: Int = 5) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [self] in
            guard !updater.sessionInProgress else {
                // Still scheduling, or another check began, which finds it too.
                if tries > 1 { renew(updater, check: check, tries: tries - 1) }
                return
            }
            if check == .updates { updater.checkForUpdates() } else { updater.checkForUpdatesInBackground() }
        }
    }

    #if DEBUG
    /// The update test serves its own appcast (`KLAV_SPARKLE_FEED_URL`).
    func feedURLString(for updater: SPUUpdater) -> String? {
        ProcessInfo.processInfo.environment["KLAV_SPARKLE_FEED_URL"].flatMap { $0.isEmpty ? nil : $0 }
    }
    #endif
}
