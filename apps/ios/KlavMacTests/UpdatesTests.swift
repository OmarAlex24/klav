import Sparkle
import XCTest
@testable import Klav

/// An update that was ready and disappeared before Klav closed to install
/// it (docs/macos.md §6). The whole path, with Sparkle's installer, is the
/// update test there.
@MainActor
final class UpdatesTests: XCTestCase {
    private var root: URL!
    private var defaults: UserDefaults!
    private let suite = "dev.klav.tests.updates"

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("klav-updates-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDownWithError() throws {
        defaults.removePersistentDomain(forName: suite)
        try FileManager.default.removeItem(at: root)
    }

    /// `Installation/<random>/<random>/Klav.app`, as Sparkle leaves it.
    private func prepare(build: String, in installation: URL) throws -> URL {
        let app = installation.appendingPathComponent("5RScJ6nff/a2VeIh87e/Klav.app")
        let macOS = app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        let info = ["CFBundleExecutable": "Klav", "CFBundleVersion": build]
        try PropertyListEncoder().encode(info).write(to: app.appendingPathComponent("Contents/Info.plist"))
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/ls"), to: macOS.appendingPathComponent("Klav"))
        return app
    }

    func testAPreparedUpdateIsThereOnlyWithItsAppAndItsBuild() throws {
        let installation = root.appendingPathComponent("Installation")
        XCTAssertFalse(PreparedUpdate.isThere(build: "21", in: installation), "macOS emptied the caches")
        try FileManager.default.createDirectory(at: installation, withIntermediateDirectories: true)
        XCTAssertFalse(PreparedUpdate.isThere(build: "21", in: installation), "the folder without the app")

        let app = try prepare(build: "21", in: installation)
        XCTAssertTrue(PreparedUpdate.isThere(build: "21", in: installation))
        XCTAssertTrue(PreparedUpdate.isThere(build: nil, in: installation))
        XCTAssertFalse(PreparedUpdate.isThere(build: "22", in: installation), "another build left behind")

        try FileManager.default.removeItem(at: app.appendingPathComponent("Contents/MacOS/Klav"))
        XCTAssertFalse(PreparedUpdate.isThere(build: "21", in: installation), "half deleted")
        XCTAssertFalse(PreparedUpdate.isThere(build: nil, in: installation))
    }

    func testAtLaunchKlavKnowsThatAnUpdateWasNotInstalled() {
        XCTAssertFalse(PreparedUpdate.wasNotInstalled(running: "20", defaults: defaults), "nothing was prepared")

        PreparedUpdate.remember(build: "21", defaults: defaults)
        XCTAssertTrue(PreparedUpdate.wasNotInstalled(running: "20", defaults: defaults))
        XCTAssertTrue(PreparedUpdate.wasNotInstalled(running: "20", defaults: defaults), "until it runs, at every launch")
        XCTAssertTrue(PreparedUpdate.wasNotInstalled(running: "9", defaults: defaults), "9 comes before 21")

        XCTAssertFalse(PreparedUpdate.wasNotInstalled(running: "21", defaults: defaults), "installed")
        XCTAssertNil(defaults.string(forKey: PreparedUpdate.defaultsKey))

        PreparedUpdate.remember(build: "21", defaults: defaults)
        XCTAssertFalse(PreparedUpdate.wasNotInstalled(running: "22", defaults: defaults), "a later one, by hand")
    }

    func testKlavDoesNotCloseToInstallAnUpdateThatIsGone() {
        let driver = UpdateDriver(hostBundle: .main, delegate: nil)
        var there = true
        var lost = 0
        var answers: [SPUUserUpdateChoice] = []
        driver.isThere = { build in
            XCTAssertEqual(build, "21")
            return there
        }
        driver.onLost = { lost += 1 }
        let reply = driver.checked(build: "21") { answers.append($0) }

        reply(.install)
        XCTAssertEqual(answers, [.install])
        XCTAssertEqual(lost, 0)

        there = false
        reply(.install)
        XCTAssertEqual(answers, [.install, .skip], "Sparkle dismisses its installer and Klav stays open")
        XCTAssertEqual(lost, 1)

        // «Later» closes nothing: it goes through as it is.
        reply(.dismiss)
        XCTAssertEqual(answers, [.install, .skip, .dismiss])
        XCTAssertEqual(lost, 1)
    }
}
