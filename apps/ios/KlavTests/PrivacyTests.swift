import XCTest
@testable import Klav

/// What the App Store asks of the app's privacy (publicar-ios.md §1): the
/// policy and the support page a tap away (B3), and a privacy manifest in
/// the app and in the AutoFill extension (B10) that says what the App
/// Privacy answers say (`apps/ios/store/ficha.md` §6.2).
final class PrivacyTests: XCTestCase {
    private func spanish(_ key: String) -> String {
        guard let path = Bundle.main.path(forResource: "es", ofType: "lproj"), let bundle = Bundle(path: path) else {
            return "no es.lproj"
        }
        return bundle.localizedString(forKey: key, value: "MISSING", table: nil)
    }

    private func manifest(in bundle: URL) throws -> [String: Any] {
        let data = try Data(contentsOf: bundle.appendingPathComponent("PrivacyInfo.xcprivacy"))
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    func testThePagesAreKlavDevs() {
        XCTAssertEqual(KlavPages.privacy.absoluteString, "https://klav.dev/privacy")
        XCTAssertEqual(KlavPages.support.absoluteString, "https://klav.dev/support")
    }

    func testTheRowsSpeakSpanish() {
        XCTAssertEqual(spanish("About"), "Acerca de Klav")
        XCTAssertEqual(spanish("Privacy policy"), "Política de privacidad")
        XCTAssertEqual(spanish("Support"), "Soporte")
    }

    /// The app and the extension each carry their own manifest, with no
    /// tracking and the five types of the label, linked, for App
    /// Functionality only.
    func testBothManifestsMatchTheLabel() throws {
        let app = Bundle.main.bundleURL
        let appex = try XCTUnwrap(Bundle.main.builtInPlugInsURL).appendingPathComponent("KlavCredentials.appex")
        for bundle in [app, appex] {
            let plist = try manifest(in: bundle)
            XCTAssertEqual(plist["NSPrivacyTracking"] as? Bool, false, bundle.lastPathComponent)
            XCTAssertEqual((plist["NSPrivacyTrackingDomains"] as? [String])?.isEmpty, true, bundle.lastPathComponent)
            let collected = try XCTUnwrap(plist["NSPrivacyCollectedDataTypes"] as? [[String: Any]])
            XCTAssertEqual(collected.compactMap { $0["NSPrivacyCollectedDataType"] as? String },
                           ["EmailAddress", "OtherUserContent", "UserID", "DeviceID", "OtherUsageData"]
                               .map { "NSPrivacyCollectedDataType" + $0 },
                           bundle.lastPathComponent)
            for type in collected {
                XCTAssertEqual(type["NSPrivacyCollectedDataTypeLinked"] as? Bool, true)
                XCTAssertEqual(type["NSPrivacyCollectedDataTypeTracking"] as? Bool, false)
                XCTAssertEqual(type["NSPrivacyCollectedDataTypePurposes"] as? [String],
                               ["NSPrivacyCollectedDataTypePurposeAppFunctionality"])
            }
            var reasons: [String: [String]] = [:]
            for api in try XCTUnwrap(plist["NSPrivacyAccessedAPITypes"] as? [[String: Any]]) {
                if let category = api["NSPrivacyAccessedAPIType"] as? String {
                    reasons[category] = api["NSPrivacyAccessedAPITypeReasons"] as? [String]
                }
            }
            // The App Group's defaults (`KlavHome.defaults`).
            XCTAssertEqual(reasons["NSPrivacyAccessedAPICategoryUserDefaults"], ["CA92.1", "1C8F.1"], bundle.lastPathComponent)
            XCTAssertNotNil(reasons["NSPrivacyAccessedAPICategoryFileTimestamp"], bundle.lastPathComponent)
            XCTAssertNotNil(reasons["NSPrivacyAccessedAPICategorySystemBootTime"], bundle.lastPathComponent)
        }
    }
}
