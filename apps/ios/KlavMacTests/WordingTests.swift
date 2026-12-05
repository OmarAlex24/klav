import XCTest
@testable import Klav

/// Two wordings that were wrong: Spanish «hasta las 1:15» (it is «la» at
/// one o'clock), and the pause promising Touch ID on a Mac without it.
final class WordingTests: XCTestCase {
    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    func testOneOClockIsToldApart() {
        for clock in ["1:15 PM", "1:00 a.m.", "01:15", "1:59 p. m."] {
            XCTAssertTrue(TaskWords.atOne(clock), clock)
        }
        for clock in ["10:15 PM", "11:00 a.m.", "13:15", "21:05", "12:01 AM", "2:15 p.m.", "00:15", ""] {
            XCTAssertFalse(TaskWords.atOne(clock), clock)
        }
    }

    /// Spanish takes «la» at one o'clock and «las» at every other hour.
    func testSpanishSaysLaAtOneOClock() throws {
        let es = try es()
        func say(_ key: String, _ args: CVarArg...) -> String {
            String(format: es.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
        }
        XCTAssertEqual(say("task.until.atOne", "1:15 p.m."), "hasta la 1:15 p.m.")
        XCTAssertEqual(say("until %@", "2:15 p.m."), "hasta las 2:15 p.m.")
        XCTAssertEqual(say("task.lasts.atOne", "2 h", "1:15 p.m."), "2 h desde que apruebes, hasta la 1:15 p.m.")
        XCTAssertEqual(say("%@ from approval, until %@", "2 h", "3:15 p.m."), "2 h desde que apruebes, hasta las 3:15 p.m.")
        XCTAssertEqual(say("task.left.atOne", "10 min", "1:15 p.m."), "Quedan 10 min · termina a la 1:15 p.m.")
        XCTAssertEqual(say("%@ left · ends at %@", "10 min", "4:15 p.m."), "Quedan 10 min · termina a las 4:15 p.m.")
    }

    /// English reads the same either way.
    func testEnglishIsTheSameAtAnyHour() {
        let one = Date(timeIntervalSince1970: 0)
        XCTAssertTrue(TaskWords.until(0).hasPrefix("until "))
        XCTAssertTrue(TaskWords.lasts(60, now: one).contains(" from approval, until "))
        XCTAssertTrue(TaskWords.left(until: 600_000, now: one).contains(" left · ends at "))
    }

    /// At one o'clock the keyed variants resolve: never a raw key on screen.
    func testOneOClockShowsWordsNotKeys() throws {
        let one = try XCTUnwrap(Calendar.current.date(bySettingHour: 1, minute: 15, second: 0, of: Date()))
        let end = Int64(one.timeIntervalSince1970 * 1000)
        XCTAssertTrue(TaskWords.atOne(TaskWords.clock(end)), TaskWords.clock(end))
        let before = one.addingTimeInterval(-600)
        for (text, phrase) in [(TaskWords.until(end), "until "),
                               (TaskWords.lasts(600, now: before), " from approval, until "),
                               (TaskWords.left(until: end, now: before), " left · ends at ")] {
            XCTAssertFalse(text.contains("task."), text)
            XCTAssertTrue(text.contains(phrase), text)
            XCTAssertTrue(text.contains(TaskWords.clock(end)), text)
        }
    }

    func testThePauseSaysWhatResumingAsks() throws {
        let es = try es()
        for key in ["Stops every agent of your account at once, on this Mac and everywhere else, until the time is up or you resume. Pausing asks nothing; resuming asks for your master password.",
                    "Agents can use Klav again once you enter your master password."] {
            let spanish = es.localizedString(forKey: key, value: "∅", table: nil)
            XCTAssertNotEqual(spanish, "∅", key)
            XCTAssertTrue(spanish.contains("contraseña maestra"), spanish)
            XCTAssertFalse(spanish.contains("Touch ID"), spanish)
        }
    }

    /// Each key once in the string catalog: JSON readers keep only one of
    /// two equal keys, so a second «Keep it» with its own Spanish silently
    /// took the place of the first, or was lost. Read from the catalog
    /// itself, where `JSONSerialization` would hide the repeat.
    func testTheCatalogHasEachKeyOnce() throws {
        let catalog = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Shared/Localizable.xcstrings")
        let data = try Data(contentsOf: catalog)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let strings = try XCTUnwrap(json?["strings"] as? [String: Any])
        // The entries of `strings`, each opening on its own line at four
        // spaces (Xcode's layout); deeper keys have more.
        let keys = String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { line -> Substring? in
            guard line.hasPrefix("    \""), line.hasSuffix("{"),
                  let colon = line.range(of: "\"", options: .backwards) else { return nil }
            return line[line.index(line.startIndex, offsetBy: 4)..<colon.upperBound]
        }
        let repeated = Dictionary(grouping: keys, by: { $0 }).filter { $0.value.count > 1 }.keys.sorted()
        XCTAssertEqual(repeated, [], "keys written twice")
        XCTAssertEqual(keys.count, strings.count, "every entry read once")
    }

    /// «Keep it» keeps a passkey or the development extension (feminine);
    /// the issuer sheet keeps «el emisor», with a key of its own.
    func testKeepItAgreesWithWhatItKeeps() throws {
        let es = try es()
        XCTAssertEqual(es.localizedString(forKey: "Keep it", value: "∅", table: nil), "Conservarla")
        XCTAssertEqual(es.localizedString(forKey: "issuer.keep", value: "∅", table: nil), "Conservarlo")
        XCTAssertEqual(Bundle(for: MacModel.self).localizedString(forKey: "issuer.keep", value: "∅", table: nil), "Keep it")
    }
}
