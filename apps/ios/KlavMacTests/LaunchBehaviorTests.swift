import AppKit
import CoreServices
import XCTest
@testable import Klav

/// Opening Klav from Spotlight, Finder or Applications opens the window,
/// and macOS opening it at login doesn't (`LaunchPolicy`). The launch, a
/// reopen or a notification may ask for the window before the menu bar's
/// label listens: the request waits, and opens the window once
/// (`MainWindowOpener`).
@MainActor
final class LaunchBehaviorTests: XCTestCase {
    // MARK: Whether a launch opens the window

    /// Spotlight, Finder, Applications, Launchpad or `open -a Klav`.
    func testOpenedByThePersonOpensTheWindow() {
        XCTAssertTrue(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: false, isXCTest: false, isSample: false,
                                                                hasSnapshotOpen: false))
    }

    /// «Open Klav at login»: only the menu bar.
    func testAtLoginNoWindowOpens() {
        XCTAssertFalse(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: true, isXCTest: false, isSample: false,
                                                                 hasSnapshotOpen: false))
    }

    /// The unit tests' host never shows a live window.
    func testTheTestsHostOpensNoWindow() {
        XCTAssertFalse(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: false, isXCTest: true, isSample: false,
                                                                 hasSnapshotOpen: false))
    }

    /// Screenshots open only what `-KlavOpen` names.
    func testScreenshotsOpenOnlyWhatTheyName() {
        XCTAssertFalse(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: false, isXCTest: false, isSample: true,
                                                                 hasSnapshotOpen: false))
        XCTAssertFalse(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: false, isXCTest: false, isSample: false,
                                                                 hasSnapshotOpen: true))
        XCTAssertFalse(LaunchPolicy.shouldOpenMainWindowOnLaunch(isLoginItem: false, isXCTest: false, isSample: true,
                                                                 hasSnapshotOpen: true))
    }

    /// This run: XCTest names its configuration in the host's environment,
    /// so the host app opened no window by itself.
    func testThisLaunchOpensNoWindow() {
        XCTAssertNotNil(ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"])
        XCTAssertFalse(LaunchPolicy.opensMainWindow())
    }

    // MARK: The login item's Apple event

    /// An Apple event as macOS sends it to launch an app, with
    /// `keyAEPropData` set to `propData` if any.
    private func appleEvent(_ eventID: AEEventID = AEEventID(kAEOpenApplication),
                            propData: OSType? = nil) -> NSAppleEventDescriptor {
        let event = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass),
            eventID: eventID,
            targetDescriptor: NSAppleEventDescriptor.currentProcess(),
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID))
        if let propData {
            event.setParam(NSAppleEventDescriptor(enumCode: propData), forKeyword: AEKeyword(keyAEPropData))
        }
        return event
    }

    func testTheLoginItemsOpenEventIsALoginLaunch() {
        let event = appleEvent(propData: OSType(keyAELaunchedAsLogInItem))
        XCTAssertTrue(LaunchPolicy.isLaunchedAsLoginItem(event: event))
    }

    /// Spotlight, Finder and Applications send the same event without it.
    func testAnOpenEventWithoutItIsThePersons() {
        XCTAssertFalse(LaunchPolicy.isLaunchedAsLoginItem(event: appleEvent()))
        XCTAssertFalse(LaunchPolicy.isLaunchedAsLoginItem(event: appleEvent(propData: OSType(kAEOpenApplication))))
    }

    /// No event (launched some other way), or another event: not at login.
    func testOnlyTheOpenEventCounts() {
        XCTAssertFalse(LaunchPolicy.isLaunchedAsLoginItem(event: nil))
        let reopen = appleEvent(AEEventID(kAEReopenApplication), propData: OSType(keyAELaunchedAsLogInItem))
        XCTAssertFalse(LaunchPolicy.isLaunchedAsLoginItem(event: reopen))
    }

    // MARK: The request waits for the label

    /// The launch asks before the label listens: the label takes it once it
    /// is there, and only once (its `.task` and `.onReceive` both ask).
    func testARequestWaitsAndOpensOnce() {
        let opener = MainWindowOpener(center: NotificationCenter())
        XCTAssertNil(opener.take())
        opener.request()
        XCTAssertEqual(opener.take(), MainWindowOpener.Request(section: nil))
        XCTAssertNil(opener.take())
    }

    /// A notification's «Review» that launched Klav lands on the requests.
    func testANotificationKeepsItsSection() {
        let opener = MainWindowOpener(center: NotificationCenter())
        opener.request(section: OpenMain.requests)
        XCTAssertEqual(opener.take(), MainWindowOpener.Request(section: OpenMain.requests))
        XCTAssertNil(opener.take())
    }

    /// A reopen right after the notification opens the window once, still
    /// on the requests.
    func testRequestsBeforeTheLabelOpenOnce() {
        let opener = MainWindowOpener(center: NotificationCenter())
        opener.request(section: OpenMain.requests)
        opener.request()
        XCTAssertEqual(opener.take(), MainWindowOpener.Request(section: OpenMain.requests))
        XCTAssertNil(opener.take())
    }

    /// Once taken, a later reopen asks again, without the old section.
    func testALaterReopenAsksAgain() {
        let opener = MainWindowOpener(center: NotificationCenter())
        opener.request(section: OpenMain.requests)
        XCTAssertNotNil(opener.take())
        opener.request()
        XCTAssertEqual(opener.take(), MainWindowOpener.Request(section: nil))
    }

    /// Each request wakes a label that listens already.
    func testEachRequestWakesTheLabel() {
        let center = NotificationCenter()
        let opener = MainWindowOpener(center: center)
        let woken = expectation(forNotification: .klavOpenMain, object: nil, notificationCenter: center)
        woken.expectedFulfillmentCount = 2
        opener.request()
        opener.request(section: OpenMain.requests)
        wait(for: [woken], timeout: 1)
    }

    // MARK: Which window is the main one

    private func window(_ identifier: String?, title: String, panel: Bool = false) -> NSWindow {
        let rect = NSRect(x: 0, y: 0, width: 100, height: 100)
        let window: NSWindow = panel
            ? NSPanel(contentRect: rect, styleMask: [.titled], backing: .buffered, defer: true)
            : NSWindow(contentRect: rect, styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.identifier = identifier.map { NSUserInterfaceItemIdentifier($0) }
        window.title = title
        return window
    }

    /// The window is brought up, never the menu bar's panel, Settings or
    /// the screenshots' menu window.
    func testOnlyTheMainWindowIsBroughtUp() {
        XCTAssertTrue(WindowID.isMain(window(WindowID.main, title: "Klav")))
        XCTAssertTrue(WindowID.isMain(window("main-AppWindow-1", title: "Klav")))
        XCTAssertFalse(WindowID.isMain(window(nil, title: "Klav")))
        XCTAssertFalse(WindowID.isMain(window("domain-AppWindow-1", title: "Klav")))
        XCTAssertFalse(WindowID.isMain(window(WindowID.main, title: "Klav", panel: true)))
        XCTAssertFalse(WindowID.isMain(window(WindowID.menuPreview, title: "Klav menu")))
        XCTAssertFalse(WindowID.isMain(window("com_apple_SwiftUI_Settings_window", title: "This Mac")))
        XCTAssertFalse(WindowID.isMain(window(nil, title: "")))
    }
}
