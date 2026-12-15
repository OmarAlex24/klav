import CoreImage
import XCTest
@testable import Klav

/// Adding a device with a QR code on the iPhone (ADR 0029, layer 4): a
/// real mode-A code from `klav-ffi` drawn and read back, the other
/// direction refused before the network, the `device` notification, and
/// the words in Spanish. The flows against a server are
/// `crates/klav-client/tests/device_link.rs`; the shared flows are tested
/// on the Mac's sample engine (`KlavMacTests/DeviceLinkTests.swift`).
final class DeviceLinkTests: XCTestCase {
    private var home: URL!

    override func setUpWithError() throws {
        home = FileManager.default.temporaryDirectory
            .appendingPathComponent("klav-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: home)
    }

    private func spanish(_ key: String, table: String? = nil) -> String {
        guard let path = Bundle.main.path(forResource: "es", ofType: "lproj"), let bundle = Bundle(path: path) else {
            return "no es.lproj"
        }
        return bundle.localizedString(forKey: key, value: "MISSING", table: table)
    }

    private func decode(_ matrix: QRMatrix) throws -> String? {
        let image = try XCTUnwrap(matrix.image)
        let scaled = CIImage(cgImage: image).samplingNearest().transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: scaled).first as? CIQRCodeFeature)?.messageString
    }

    /// Mode A on a new iPhone needs no network to show its code (§3): 99
    /// characters, the copyable text in groups of four, six words, and a QR
    /// code that reads back as exactly that text. Cancelling drops it.
    func testANewIPhoneShowsACodeThatReadsBack() throws {
        let core = try KlavCore(homeDir: home.path)
        let link = try core.startDeviceLinkLogin(server: "https://klav.example.com")
        let qr = try link.qrText()
        XCTAssertTrue(qr.hasPrefix("KD2-"), "ADR 0057 §4.1: an updated new device shows KD2-")
        XCTAssertEqual(qr.count, 99, "ADR 0029 §6, ADR 0057 §4.1: 59 bytes are 95 BASE32 characters, 99 with the prefix")
        let text = try link.text()
        XCTAssertEqual(text.replacingOccurrences(of: "-", with: ""), qr.replacingOccurrences(of: "-", with: ""))
        let groups = String(text.dropFirst(4)).components(separatedBy: "-")
        XCTAssertTrue(groups.dropLast().allSatisfy { $0.count == 4 })
        XCTAssertEqual(try link.words().split(separator: " ").count, 6)
        let matrix = try XCTUnwrap(QRMatrix(qr))
        XCTAssertEqual(try decode(matrix), qr)
        XCTAssertGreaterThan(try link.expiresAtMs(), UInt64(Date().timeIntervalSince1970 * 1000))
        link.cancel()
        XCTAssertThrowsError(try link.qrText())
    }

    /// A new device's code read on another new device is the other
    /// direction, refused before anything goes to the server.
    func testANewDevicesCodeIsTheOtherDirection() throws {
        let core = try KlavCore(homeDir: home.path)
        let other = try core.startDeviceLinkLogin(server: "https://klav.example.com")
        XCTAssertThrowsError(try core.submitDeviceLinkCode(qrText: try other.qrText(), deviceName: "iPhone")) { error in
            XCTAssertEqual(DeviceLinkWords.problem(error, describe: describe),
                           "This is a code a new device shows. Scan or paste the code shown by the device that’s already signed in.")
        }
        // NOTACODE is valid Base32 starting with 0x6b. ADR 0057 checks the version before the length.
        XCTAssertThrowsError(try core.submitDeviceLinkCode(qrText: "KD1-NOT-A-CODE", deviceName: "iPhone")) { error in
            XCTAssertEqual(DeviceLinkWords.problem(error, describe: describe),
                           "This data uses a newer Klav format (version 107). Update Klav on this device to open it.")
        }
        XCTAssertThrowsError(try core.submitDeviceLinkCode(qrText: "KD1-!", deviceName: "iPhone")) { error in
            XCTAssertEqual(DeviceLinkWords.problem(error, describe: describe),
                           "That isn’t a Klav device code. It starts with KD2- or KD1-.")
        }
        other.cancel()
    }

    /// Without an account there is nothing to approve from.
    func testWithoutAnAccountNothingIsInspected() throws {
        let core = try KlavCore(homeDir: home.path)
        let other = try core.startDeviceLinkLogin(server: "https://klav.example.com")
        XCTAssertThrowsError(try core.inspectDeviceLink(qrText: try other.qrText()))
        XCTAssertThrowsError(try core.openDeviceLink())
        other.cancel()
    }

    /// ADR 0029 §7: the `device` notification carries the new device's ID
    /// and opens the device list.
    func testADeviceNotificationOpensTheDeviceList() {
        XCTAssertEqual(PushRoute(userInfo: ["klav": ["type": "device", "id": "d1"]]), .device("d1"))
        XCTAssertNil(PushRoute(userInfo: ["klav": ["type": "device", "id": ""]]))
        XCTAssertEqual(String(localized: "PUSH_DEVICE_TITLE"), "A device was added to your Klav account")
        XCTAssertEqual(spanish("PUSH_DEVICE_TITLE"), "Se añadió un dispositivo a tu cuenta de Klav")
        XCTAssertFalse(spanish("PUSH_DEVICE_BODY").contains("PUSH"))
    }

    /// The «Wasn't me» note names where the device came from.
    func testTheNotificationsDeviceSaysWhereItCameFrom() {
        let device = DeviceInfo(id: "d1", name: "MacBook Pro", kind: "macos", createdAt: 0, lastSeenAt: 0, revokedAt: nil,
                                thisDevice: false, addedFromDeviceId: "d0", addedFromDeviceName: "iPhone de Ana")
        XCTAssertEqual(DevicesView.notice(device),
                       "MacBook Pro was added with a code from iPhone de Ana. If it wasn’t you, someone approved it there and signed in with your master password.")
    }

    func testTheWordsAreInSpanish() {
        XCTAssertEqual(spanish("Sign in with another device"), "Iniciar sesión con otro dispositivo")
        XCTAssertEqual(spanish("Or with your emergency kit"), "O con tu kit de emergencia")
        XCTAssertEqual(spanish("Is this your account?"), "¿Es tu cuenta?")
        XCTAssertEqual(spanish("The new device is on another network. That’s expected if one of them uses mobile data; if it isn’t in front of you, cancel."),
                       "El dispositivo nuevo está en otra red. Es normal si uno de los dos usa datos móviles; si no lo tienes delante, cancela.")
        XCTAssertEqual(spanish("Your account didn’t make this package, so this device signed out and removed itself. Nothing was saved. Start again from a device you trust."),
                       "Este paquete no lo hizo tu cuenta, así que este dispositivo cerró sesión y se dio de baja. No se guardó nada. Empieza de nuevo desde un dispositivo de confianza.")
        XCTAssertEqual(spanish("NSCameraUsageDescription", table: "InfoPlist"),
                       "Klav usa la cámara solo para leer códigos QR: los de Google Authenticator cuando los importas y el de otro dispositivo cuando lo añades a tu cuenta.")
    }
}
