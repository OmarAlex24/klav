import AppKit
import SwiftUI
import UserNotifications

/// Klav for macOS (ADR 0027): always in the menu bar, with a window for
/// the vault and the agents. The Dock icon shows only while the window is
/// open (`LSUIElement`, then `.regular` while it is).
@main
struct KlavMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Engines.model()
    @StateObject private var installer = Engines.installer()
    @StateObject private var updates = Updates()

    var body: some Scene {
        MenuBarExtra {
            MenuBarView()
                .environmentObject(model)
                .environmentObject(installer)
        } label: {
            MenuBarLabel()
                .environmentObject(model)
                .environmentObject(installer)
        }
        .menuBarExtraStyle(.window)

        Window("Klav", id: WindowID.main) {
            MainWindow()
                .environmentObject(model)
                .environmentObject(installer)
        }
        // Room for the sidebar and a three-to-five-column map without
        // scrolling (docs/macos.md §13); the minimum stays MainWindow's.
        .defaultSize(width: 1200, height: 780)
        .windowResizability(.contentMinSize)
        // SwiftUI never opens it on its own: the app delegate decides at
        // launch (LaunchPolicy). Opened at login, no window opens, and
        // macOS doesn't bring this one or Settings back from the last
        // session; opened from Spotlight or Finder, it opens.
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        .commands { KlavCommands(model: model, updates: updates) }

        // Settings › This Mac: the setup again, and uninstalling.
        Settings {
            MacSettingsView()
                .environmentObject(model)
                .environmentObject(installer)
        }
        .restorationBehavior(.disabled)

        #if DEBUG
        // The menu bar's panel in a window, for screenshots (Snapshot.swift).
        Window("Klav menu", id: WindowID.menuPreview) {
            MenuBarView()
                .environmentObject(model)
                .environmentObject(installer)
                .background(Palette.papel)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
        #endif
    }
}

enum WindowID {
    static let main = "main"
    static let menuPreview = "menu-preview"

    /// The main window (SwiftUI names it `main` or `main-AppWindow-…`),
    /// also minimized; never the menu bar's panel, an alert or Settings.
    static func isMain(_ window: NSWindow) -> Bool {
        guard !(window is NSPanel), let id = window.identifier?.rawValue else { return false }
        return id == Self.main || id.hasPrefix("\(Self.main)-")
    }
}

/// Which engine: `klavd` of this Mac's `KLAV_HOME`, or the sample vault
/// for screenshots (`-KlavSample YES`, debug builds only).
enum Engines {
    @MainActor
    static func model() -> MacModel {
        #if DEBUG
        if sample {
            let engine = SampleEngine()
            return MacModel(engine: engine, accounts: SampleAccounts(engine: engine))
        }
        #endif
        do {
            let home = try KlavHome.directory().path
            return MacModel(engine: try DaemonEngine(homeDir: home), accounts: LiveAccounts(homeDir: home))
        } catch {
            fatalError("Klav cannot find its home: \(error.localizedDescription)")
        }
    }

    @MainActor
    static func installer() -> Installer {
        #if DEBUG
        if sample {
            let agent: AgentState = UserDefaults.standard.bool(forKey: "KlavSampleAgent") ? .enabled : .notRegistered
            return Installer(paths: .live(), system: SampleSystem(agent: agent), placement: .applications)
        }
        #endif
        return .live()
    }

    static var sample: Bool { UserDefaults.standard.bool(forKey: "KlavSample") }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        UNUserNotificationCenter.current().delegate = self
        #if DEBUG
        Snapshot.configure()
        #endif
        // Here and synchronously: the launch's Apple event is current only
        // while this runs.
        if LaunchPolicy.opensMainWindow() { MainWindowOpener.shared.request() }
    }

    /// Opened again while it runs (Spotlight, Finder, Applications, the
    /// Dock icon): the window comes up, closed, minimized or behind other
    /// apps. The menu bar icon may be hidden behind the notch, so this is
    /// the way in. `false`: the window is handled, AppKit does nothing more.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MainWindowOpener.shared.request()
        return false
    }

    /// Closing the window leaves Klav in the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    /// A request's notification, or its «Review», opens the window on the
    /// requests, also when it launched Klav (MainWindowOpener).
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        MainWindowOpener.shared.request(section: OpenMain.requests)
    }
}

/// Whether a launch opens the window. The window's scene is
/// `.defaultLaunchBehavior(.suppressed)`: SwiftUI never opens it by itself,
/// and the app delegate asks this once, at launch.
enum LaunchPolicy {
    /// Opened by the person (Spotlight, Finder, Applications, Launchpad,
    /// `open -a Klav`): yes. Not at login («Open Klav at login»), not as
    /// the unit tests' host, and not for screenshots (debug builds with
    /// `-KlavSample` or `-KlavOpen`), which open only what `-KlavOpen` names.
    static func shouldOpenMainWindowOnLaunch(isLoginItem: Bool, isXCTest: Bool, isSample: Bool,
                                             hasSnapshotOpen: Bool) -> Bool {
        !isLoginItem && !isXCTest && !isSample && !hasSnapshotOpen
    }

    /// macOS opened the app as a login item: its «open application» event
    /// says so in `keyAEPropData`.
    static func isLaunchedAsLoginItem(event: NSAppleEventDescriptor?) -> Bool {
        guard let event, event.eventClass == AEEventClass(kCoreEventClass),
              event.eventID == AEEventID(kAEOpenApplication) else { return false }
        let propData = event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))
        return propData?.enumCodeValue == DescType(keyAELaunchedAsLogInItem)
    }

    /// This launch. Only from `applicationDidFinishLaunching`.
    static func opensMainWindow() -> Bool {
        #if DEBUG
        let sample = Engines.sample
        let snapshot = UserDefaults.standard.string(forKey: "KlavOpen") != nil
        #else
        let sample = false
        let snapshot = false
        #endif
        return shouldOpenMainWindowOnLaunch(
            isLoginItem: isLaunchedAsLoginItem(event: NSAppleEventManager.shared().currentAppleEvent),
            isXCTest: ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil,
            isSample: sample,
            hasSnapshotOpen: snapshot)
    }
}

/// Opens the window from outside SwiftUI: a launch, a reopen or a
/// notification. Only a view has `openWindow`, and the menu bar's label,
/// there from launch, does it. The launch may ask before the label
/// listens, so the request waits here until the label takes it, and each
/// request opens the window once.
@MainActor
final class MainWindowOpener {
    static let shared = MainWindowOpener()

    struct Request: Equatable {
        /// `OpenMain.requests`, or nil: the section it was on.
        var section: String?
    }

    private var pending: Request?
    private let center: NotificationCenter

    init(center: NotificationCenter = .default) {
        self.center = center
    }

    /// Asks for the window, and wakes the label if it listens already. A
    /// request without a section keeps the waiting one's: a notification's
    /// «Review» still lands on the requests.
    func request(section: String? = nil) {
        pending = Request(section: section ?? pending?.section)
        center.post(name: .klavOpenMain, object: nil)
    }

    /// The waiting request, once: the label's `.task` and `.onReceive` both
    /// ask, and only the first gets it.
    func take() -> Request? {
        defer { pending = nil }
        return pending
    }

    /// Shows the window on `section` and brings it to the front: closed,
    /// minimized or behind other apps. Every way into the window from
    /// outside it goes through here.
    static func present(section: String?, model: MacModel, openWindow: OpenWindowAction) {
        // After the deletion only the vault is left (ADR 0037 D-C).
        if section == OpenMain.requests, !model.accountDeleted { model.section = .requests }
        NSApp.setActivationPolicy(.regular)
        openWindow(id: WindowID.main)
        // A closed window is SwiftUI's to show; one minimized or behind
        // other apps is brought up here.
        for window in NSApp.windows where WindowID.isMain(window) && (window.isVisible || window.isMiniaturized) {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
        }
        activate()
    }

    /// Gives Klav the focus, except for screenshots (`-KlavOpen`): the
    /// person may be typing in another app.
    static func activate() {
        #if DEBUG
        if UserDefaults.standard.string(forKey: "KlavOpen") != nil { return }
        #endif
        NSApp.activate()
    }
}

extension Notification.Name {
    /// Wakes the menu bar's label to take `MainWindowOpener`'s request.
    static let klavOpenMain = Notification.Name("dev.klav.mac.open-main")
}

/// Where `MainWindowOpener` opens the window; nil: where it was.
enum OpenMain {
    static let requests = "requests"
}

/// Shows the Dock icon while the window is open, and gives focus to it.
struct DockWhileOpen: ViewModifier {
    func body(content: Content) -> some View {
        content
            .onAppear {
                NSApp.setActivationPolicy(.regular)
                MainWindowOpener.activate()
            }
            .onDisappear {
                NSApp.setActivationPolicy(.accessory)
            }
    }
}

/// The app's menus: lock, search and the window's sections.
struct KlavCommands: Commands {
    @ObservedObject var model: MacModel
    @ObservedObject var updates: Updates
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if updates.enabled {
                Button("Check for Updates…") { updates.check() }
                    .disabled(!updates.canCheck)
            }
            Button("Lock Klav") { model.lock() }
                .keyboardShortcut("l", modifiers: [.command])
                .disabled(model.phase != .unlocked)
            Divider()
            Button("Uninstall Klav from this Mac…") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.uninstalling = true
            }
        }
        // Items (read-only after the deletion, ADR 0037 D-C), never over
        // an open sheet (the model checks it too).
        CommandGroup(replacing: .newItem) {
            Button("New Item") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.newItem()
            }
            .keyboardShortcut("n", modifiers: [.command])
            .disabled(!model.canChangeItems || model.sheetOpen)
            Button("New Environment") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.newEnvironment()
            }
            .disabled(!model.canChangeItems || model.sheetOpen)
            Button("Edit Item") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.editSelected()
            }
            .keyboardShortcut("e", modifiers: [.command])
            .disabled(!model.canEditSelected)
            // What the CLI does, in the app too (ADR 0055, layer 2).
            Divider()
            Button("New Vault…") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.newVault()
            }
            .disabled(!model.canChangeItems || model.sheetOpen)
            Button("New Project…") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.newProject()
            }
            .disabled(!model.canChangeItems || model.sheetOpen)
            Divider()
            Button("Import…") {
                MainWindowOpener.present(section: nil, model: model, openWindow: openWindow)
                model.startImport()
            }
            .keyboardShortcut("i", modifiers: [.command, .shift])
            .disabled(!model.canChangeItems || model.sheetOpen)
        }
        // The numbers never moved (ADR 0055 §3.3): a hidden group shows
        // while one of its rows is chosen, so each works on any vault.
        CommandMenu("Go") {
            Button("All items") { model.section = .vault(.all) }
                .keyboardShortcut("1", modifiers: [.command])
            Button("Keys & environments") { model.section = .vault(.developer) }
            // After the deletion only the vault is left (D-C).
            Group {
                Button("Get started") { model.section = .start }
                Button("Requests") { model.section = .requests }
                    .keyboardShortcut("2", modifiers: [.command])
                Button("Agents") { model.section = .agents }
                    .keyboardShortcut("3", modifiers: [.command])
                Button("Vault health") { model.section = .health }
                    .keyboardShortcut("4", modifiers: [.command])
                Button("Activity") { model.section = .activity }
                    .keyboardShortcut("5", modifiers: [.command])
                Button("Connect apps") { model.section = .clients }
                    .keyboardShortcut("6", modifiers: [.command])
                Button("Sentinel") { model.section = .sandboxes }
                    .keyboardShortcut("7", modifiers: [.command])
                Button("MCP servers") { model.section = .mcpServers }
                    .keyboardShortcut("8", modifiers: [.command])
                Button("Map") { model.section = .map }
                    .keyboardShortcut("9", modifiers: [.command])
            }
            .disabled(model.accountDeleted)
        }
    }
}
