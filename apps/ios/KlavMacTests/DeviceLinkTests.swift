import CoreImage
import XCTest
@testable import Klav

/// Adding a device with a QR code in the Mac app (ADR 0029, layer 4), over
/// the sample engine: the QR code Core Image draws, the review before
/// approving (§7), both directions of «Add a device…», «Sign in with
/// another device», and the device list. The real flows against a server
/// and `klavd` are `crates/klav-client/tests/device_link.rs`.
@MainActor
final class DeviceLinkTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<150 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func engine(touchID: Bool = true) -> SampleEngine {
        SampleEngine(locked: false, touchID: touchID, signedOut: false, deletion: "")
    }

    /// Reads a QR code back the way a camera would: Core Image's detector,
    /// on the code scaled up by nearest neighbour.
    private func decode(_ matrix: QRMatrix) throws -> String? {
        let image = try XCTUnwrap(matrix.image)
        let scaled = CIImage(cgImage: image).samplingNearest().transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: scaled).first as? CIQRCodeFeature)?.messageString
    }

    /// Whether the 7 × 7 modules at (`x`, `y`) are a finder pattern.
    private func finder(_ m: QRMatrix, x: Int, y: Int) -> Bool {
        for row in 0..<7 {
            for column in 0..<7 {
                let ring = row == 0 || row == 6 || column == 0 || column == 6
                let center = (2...4).contains(row) && (2...4).contains(column)
                if m.dark[(y + row) * m.size + x + column] != (ring || center) { return false }
            }
        }
        return true
    }

    // MARK: The QR code (ADR 0029 §6, §9)

    /// One pixel per module, only pure black or pure white (no blur), and
    /// four white modules all around.
    func testTheQRCodeIsCrispBlackOnWhiteWithItsQuietZone() throws {
        let matrix = try XCTUnwrap(QRMatrix(SampleDeviceLinks.modeA))
        let image = try XCTUnwrap(matrix.image)
        XCTAssertEqual(image.width, matrix.size)
        XCTAssertEqual(image.height, matrix.size)
        XCTAssertFalse(image.shouldInterpolate)
        let bytes = try XCTUnwrap(image.dataProvider?.data as Data?)
        XCTAssertEqual(Set(bytes), [0, 255], "only black and white")
        let q = QRMatrix.quietZone
        XCTAssertEqual(q, 4)
        for i in 0..<matrix.size {
            for band in 0..<q {
                XCTAssertFalse(matrix.dark[band * matrix.size + i], "top")
                XCTAssertFalse(matrix.dark[(matrix.size - 1 - band) * matrix.size + i], "bottom")
                XCTAssertFalse(matrix.dark[i * matrix.size + band], "left")
                XCTAssertFalse(matrix.dark[i * matrix.size + matrix.size - 1 - band], "right")
            }
        }
        // A version-1 symbol is 21 modules; every version adds 4.
        XCTAssertEqual((matrix.size - 2 * q - 21) % 4, 0)
    }

    /// The finder patterns sit in three corners, not the fourth: the code
    /// isn't mirrored or upside down.
    func testTheQRCodeIsTheRightWayUp() throws {
        let m = try XCTUnwrap(QRMatrix(SampleDeviceLinks.slot))
        let q = QRMatrix.quietZone, far = m.size - q - 7
        XCTAssertTrue(finder(m, x: q, y: q), "top left")
        XCTAssertTrue(finder(m, x: far, y: q), "top right")
        XCTAssertTrue(finder(m, x: q, y: far), "bottom left")
        XCTAssertFalse(finder(m, x: far, y: far), "bottom right")
    }

    /// A camera reads back exactly the text, for every sample code.
    func testTheQRCodeReadsBackAsTheExactText() throws {
        for code in [SampleDeviceLinks.modeA, SampleDeviceLinks.otherNetwork, SampleDeviceLinks.stale,
                     SampleDeviceLinks.slot] {
            let matrix = try XCTUnwrap(QRMatrix(code))
            XCTAssertEqual(try decode(matrix), code)
        }
        XCTAssertNotNil(QRCodeCache.rendered(SampleDeviceLinks.modeA))
    }

    // MARK: The review (ADR 0029 §7)

    func testAnotherNetworkAndANewDeviceNotWaitingAreBothSaid() {
        let far = Int64(Date().timeIntervalSince1970 * 1000) + 60_000
        let warned = DeviceLinkReview(preview: DeviceLinkPreviewInfo(linkId: "l", words: SampleDeviceLinks.wordsA, waiting: false,
                                                                     sameNetwork: false, expiresAtMs: far),
                                      qrText: SampleDeviceLinks.modeA, pasted: false)
        XCTAssertEqual(warned.notices, [.otherNetwork, .notWaiting])
        XCTAssertTrue(warned.canApprove(), "a hint, never a block (Q5)")
        let calm = DeviceLinkReview(preview: DeviceLinkPreviewInfo(linkId: "l", words: SampleDeviceLinks.wordsA, waiting: true,
                                                                   sameNetwork: nil, expiresAtMs: far),
                                    qrText: SampleDeviceLinks.modeA, pasted: true)
        XCTAssertEqual(calm.notices, [], "no hint is not «another network»")
        XCTAssertTrue(calm.pasted)
        let old = DeviceLinkReview(preview: DeviceLinkPreviewInfo(linkId: "l", words: SampleDeviceLinks.wordsA, waiting: true,
                                                                  sameNetwork: true, expiresAtMs: 1),
                                   qrText: SampleDeviceLinks.modeA, pasted: false)
        XCTAssertFalse(old.canApprove(), "expired")
    }

    /// Mode B: nothing to approve until the offer, and its first words stay.
    func testModeBWaitsForTheOfferAndKeepsItsFirstWords() {
        let far = Int64(Date().timeIntervalSince1970 * 1000) + 60_000
        var review = DeviceLinkReview(slot: DeviceLinkSlotInfo(linkId: "b", qrText: SampleDeviceLinks.slot,
                                                               text: SampleDeviceLinks.grouped(SampleDeviceLinks.slot),
                                                               expiresAtMs: far))
        XCTAssertNil(review.words)
        XCTAssertFalse(review.canApprove())
        XCTAssertEqual(review.notices, [], "«not waiting» is mode A's only")
        review.update(DeviceLinkOfferStateInfo(ready: true, deviceName: "iPhone de Ana", deviceKind: "ios",
                                               words: SampleDeviceLinks.wordsB, sameNetwork: false, waiting: true,
                                               expiresAtMs: far))
        XCTAssertEqual(review.words, SampleDeviceLinks.wordsB)
        XCTAssertEqual(review.claimedName, "iPhone de Ana")
        XCTAssertEqual(review.notices, [.otherNetwork])
        XCTAssertTrue(review.canApprove())
        review.update(DeviceLinkOfferStateInfo(ready: true, deviceName: "Someone else", deviceKind: "cli",
                                               words: "other words from a second offer here", sameNetwork: true,
                                               waiting: true, expiresAtMs: far))
        XCTAssertEqual(review.words, SampleDeviceLinks.wordsB)
        XCTAssertEqual(review.claimedName, "iPhone de Ana")
    }

    // MARK: Showing a code (mode B)

    func testShowingACodeWaitsForTheOfferThenApprovesWithTouchID() async throws {
        let engine = engine()
        engine.deviceOfferAfterPolls = 2
        let model = MacModel.sample(engine)
        let flow = DeviceLinkAddFlow(host: model, every: .milliseconds(20))
        await flow.show()
        guard case .showing(let slot, let waiting) = flow.step else { return XCTFail("\(flow.step)") }
        XCTAssertEqual(slot.qrText, SampleDeviceLinks.slot)
        XCTAssertFalse(waiting.canApprove())
        try await settle { if case .review = flow.step { return true } else { return false } }
        let review = try XCTUnwrap(flow.review)
        XCTAssertEqual(review.mode, .shown)
        XCTAssertEqual(review.words, SampleDeviceLinks.wordsB)
        XCTAssertEqual(review.claimedKind, "ios")
        XCTAssertEqual(review.notices, [])
        XCTAssertTrue(engine.deviceLinkApprovals.isEmpty, "nothing sealed before «They match»")
        var approved = false
        try await model.approveDeviceLink(review) {
            approved = true
            flow.approved()
        }
        XCTAssertTrue(approved)
        XCTAssertNil(model.passwordPrompt, "Touch ID through klavd")
        XCTAssertEqual(engine.deviceLinkApprovals, [SampleDeviceLinks.normalized(SampleDeviceLinks.slot)])
        XCTAssertEqual(flow.step, .added("iPhone de Ana"))
        let devices = try await model.deviceLink { try $0.devices() }
        XCTAssertEqual(devices.last?.name, "iPhone de Ana")
        XCTAssertEqual(devices.last?.addedFromDeviceName, SampleDeviceLinks.thisMac)
    }

    /// ADR 0029 Q4: no Touch ID, the master password, over the sheet.
    func testWithoutTouchIDTheMasterPasswordShowsOverTheSheet() async throws {
        let engine = engine(touchID: false)
        engine.deviceOfferAfterPolls = 1
        let model = MacModel.sample(engine)
        let flow = DeviceLinkAddFlow(host: model, every: .milliseconds(20))
        await flow.show()
        try await settle { flow.review?.words != nil }
        let review = try XCTUnwrap(flow.review)
        var approved = false
        try await model.approveDeviceLink(review) { approved = true }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.host, .addDeviceSheet)
        XCTAssertEqual(prompt.reason, "Add a device to your account")
        XCTAssertEqual(model.passwordPromptHere(.addDeviceSheet).wrappedValue?.id, prompt.id)
        XCTAssertNil(model.passwordPromptHere(.window).wrappedValue)
        do {
            try await prompt.retry("nope")
            XCTFail("approved with a wrong password")
        } catch KlavError.WrongCredentials {}
        XCTAssertFalse(approved)
        XCTAssertTrue(engine.deviceLinkApprovals.isEmpty)
        try await prompt.retry("sample")
        XCTAssertTrue(approved)
        XCTAssertEqual(engine.deviceLinkApprovals.count, 1)
    }

    /// klavd compares the words again: other words approve nothing.
    func testChangedWordsApproveNothing() async throws {
        let engine = engine()
        let model = MacModel.sample(engine)
        let far = Int64(Date().timeIntervalSince1970 * 1000) + 60_000
        let review = DeviceLinkReview(preview: DeviceLinkPreviewInfo(linkId: "l", words: "not the words anybody compared here",
                                                                     waiting: true, sameNetwork: true, expiresAtMs: far),
                                      qrText: SampleDeviceLinks.modeA, pasted: true)
        do {
            try await model.approveDeviceLink(review) { XCTFail("approved") }
            XCTFail("approved")
        } catch {
            XCTAssertEqual(DeviceLinkWords.problem(error, describe: describe),
                           "The words changed, so nothing was approved. Start again with a new code.")
        }
        XCTAssertTrue(engine.deviceLinkApprovals.isEmpty)
    }

    /// «Scan a code instead» and «They don’t match» drop the code.
    func testStartingOverDropsTheCode() async throws {
        let engine = engine()
        engine.deviceOfferAfterPolls = .max
        let model = MacModel.sample(engine)
        let flow = DeviceLinkAddFlow(host: model, every: .milliseconds(20))
        await flow.show()
        guard case .showing = flow.step else { return XCTFail("\(flow.step)") }
        flow.startOver()
        XCTAssertEqual(flow.step, .start)
        XCTAssertNil(flow.problem)
        flow.startOver(String(localized: "Nothing was approved."))
        XCTAssertEqual(flow.problem, "Nothing was approved.")
    }

    // MARK: Pasting a code (mode A)

    func testAPastedCodeOnAnotherNetworkWarns() async throws {
        let model = MacModel.sample(engine())
        let flow = DeviceLinkAddFlow(host: model, every: .milliseconds(20))
        await flow.inspect(SampleDeviceLinks.grouped(SampleDeviceLinks.otherNetwork).lowercased(), pasted: true)
        let review = try XCTUnwrap(flow.review, flow.problem ?? "")
        XCTAssertEqual(review.mode, .pasted)
        XCTAssertEqual(review.words, SampleDeviceLinks.wordsA)
        XCTAssertEqual(review.notices, [.otherNetwork])
        XCTAssertEqual(DeviceLinkWords.warning(pasted: review.pasted),
                       "You’re about to add a device to your account. Only do this with a device that is in front of you. If someone asked you to paste this code, cancel.")
        flow.stop()
    }

    func testAnOldCodeSaysNobodyWaits() async throws {
        let model = MacModel.sample(engine())
        let flow = DeviceLinkAddFlow(host: model, every: .milliseconds(20))
        await flow.inspect(SampleDeviceLinks.stale, pasted: false)
        let review = try XCTUnwrap(flow.review)
        XCTAssertEqual(review.notices, [.notWaiting])
        XCTAssertEqual(DeviceLinkWords.notWaiting, "The new device isn’t waiting yet. This code may be old or photographed.")
        flow.stop()
    }

    func testThisMacsOwnCodeIsTheOtherDirection() async {
        let model = MacModel.sample(engine())
        let flow = DeviceLinkAddFlow(host: model)
        await flow.inspect(SampleDeviceLinks.slot, pasted: true)
        XCTAssertEqual(flow.step, .start)
        XCTAssertEqual(flow.problem,
                       "This code is shown by a device that’s already signed in. Scan or paste it on the new device instead.")
        await flow.inspect("https://example.com/not-a-code", pasted: true)
        XCTAssertEqual(flow.problem, "That isn’t a Klav device code. It starts with KD2- or KD1-.")
    }

    // MARK: Signing in with another device (the new device)

    func testSigningInShowsTheCodeThenTheAccountAndTheMasterPasswordOpensIt() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: true, deletion: "")
        engine.deviceLinkApprovedAfter = 0.2
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .signedOut }
        let flow = DeviceLinkJoinFlow(joiner: model.accounts, describe: describe)
        await flow.showCode(server: "https://api.klav.dev")
        guard case .waiting(let code) = flow.step else { return XCTFail("\(flow.step)") }
        XCTAssertFalse(code.read)
        XCTAssertEqual(code.words, SampleDeviceLinks.wordsA)
        XCTAssertTrue(code.qrText.hasPrefix("KD2-"), "ADR 0057 §4.1: the sample shows KD2- too")
        XCTAssertEqual(code.text, SampleDeviceLinks.grouped(SampleDeviceLinks.modeA))
        try await settle { if case .received = flow.step { return true } else { return false } }
        guard case .received(let info) = flow.step else { return XCTFail() }
        XCTAssertEqual(info.email, "ana@example.com")
        XCTAssertEqual(info.approvedByName, "iPhone de Ana")
        let link = try XCTUnwrap(flow.link)
        try await model.finishDeviceLink(link, server: info.server, password: "sample", deviceName: "Mac",
                                         stepDecided: true)
        flow.finished(nil)
        XCTAssertNil(flow.link)
        try await settle { model.phase == .unlocked }
        XCTAssertFalse(model.agentsStepPending, "already decided")
    }

    /// «Not me» drops the package; nothing signs in.
    func testNotMeDropsThePackage() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: true, deletion: "")
        engine.deviceLinkApprovedAfter = 0.1
        let model = MacModel.sample(engine)
        let flow = DeviceLinkJoinFlow(joiner: model.accounts, describe: describe)
        await flow.showCode(server: "https://api.klav.dev")
        try await settle { if case .received = flow.step { return true } else { return false } }
        let link = try XCTUnwrap(flow.link)
        flow.notMe()
        XCTAssertEqual(flow.step, .start)
        XCTAssertNil(flow.link)
        XCTAssertThrowsError(try link.qrText(), "cancelled")
        do {
            try await model.finishDeviceLink(link, server: "https://api.klav.dev", password: "sample", deviceName: "Mac",
                                             stepDecided: true)
            XCTFail("signed in with a dropped package")
        } catch KlavError.Invalid {}
        XCTAssertFalse(engine.status().loggedIn)
    }

    /// The package is used up by a wrong password: show a new code.
    func testAWrongPasswordUsesTheCodeUp() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: true, deletion: "")
        engine.deviceLinkApprovedAfter = 0.1
        let model = MacModel.sample(engine)
        let flow = DeviceLinkJoinFlow(joiner: model.accounts, describe: describe)
        await flow.showCode(server: "https://api.klav.dev")
        try await settle { if case .received = flow.step { return true } else { return false } }
        let link = try XCTUnwrap(flow.link)
        do {
            try await model.finishDeviceLink(link, server: "https://api.klav.dev", password: "nope", deviceName: "Mac",
                                             stepDecided: true)
            XCTFail("signed in with a wrong password")
        } catch {
            flow.finished(error)
        }
        XCTAssertEqual(flow.step, .start)
        XCTAssertEqual(flow.problem, "The master password isn’t right. Klav dropped the code: show a new one and approve it again.")
        do {
            try await model.finishDeviceLink(link, server: "https://api.klav.dev", password: "sample", deviceName: "Mac",
                                             stepDecided: true)
            XCTFail("the package was used twice")
        } catch KlavError.Invalid {}
    }

    /// Mode B on the new device: only the words show, and a new device's
    /// code is the other direction.
    func testPastingACodeShowsOnlyTheWords() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: true, deletion: "")
        engine.deviceLinkApprovedAfter = nil
        let model = MacModel.sample(engine)
        let flow = DeviceLinkJoinFlow(joiner: model.accounts, describe: describe)
        await flow.submit(code: SampleDeviceLinks.modeA, deviceName: "Mac")
        XCTAssertEqual(flow.step, .start)
        XCTAssertEqual(flow.problem,
                       "This is a code a new device shows. Scan or paste the code shown by the device that’s already signed in.")
        await flow.submit(code: SampleDeviceLinks.grouped(SampleDeviceLinks.slot), deviceName: "Mac")
        guard case .waiting(let code) = flow.step else { return XCTFail("\(flow.step)") }
        XCTAssertTrue(code.read)
        XCTAssertEqual(code.words, SampleDeviceLinks.wordsB)
        flow.discard()
        XCTAssertNil(flow.link)
    }

    // MARK: The list

    func testTheListSaysWhereEachDeviceCameFrom() async throws {
        let model = MacModel.sample(engine())
        let devices = DeviceRow.sorted(try await model.deviceLink { try $0.devices() })
        XCTAssertEqual(devices.first?.thisDevice, true)
        XCTAssertEqual(devices.last?.revokedAt != nil, true, "revoked last")
        let phone = try XCTUnwrap(devices.first { $0.name == "iPhone de Ana" })
        XCTAssertEqual(DeviceLinkWords.addedFrom(try XCTUnwrap(phone.addedFromDeviceName)),
                       "Added with a code from Ana’s MacBook Air")
        XCTAssertTrue(DeviceRow.detail(phone).hasPrefix("iPhone · added "))
        XCTAssertEqual(DeviceLinkWords.kind("cli"), "Command line")
        XCTAssertEqual(DeviceLinkWords.kind("something-new"), "Other device")
    }

    func testTheCountdownSaysMinutesAndSeconds() {
        let now = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(DeviceLinkWords.expires(atMs: 1_000_000 + 272_000, now: now), "Expires in 4:32")
        XCTAssertEqual(DeviceLinkWords.expires(atMs: 1_000_000, now: now), "Expired")
    }

    // MARK: Languages

    func testTheWordsAreInSpanish() throws {
        let es = try es()
        func say(_ key: String, _ args: CVarArg...) -> String {
            String(format: es.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
        }
        XCTAssertEqual(say("Sign in with another device"), "Iniciar sesión con otro dispositivo")
        XCTAssertEqual(say("Add a device…"), "Añadir un dispositivo…")
        XCTAssertEqual(say("According to the new device"), "Según el dispositivo nuevo")
        XCTAssertEqual(say("Added with a code from %@", "iPhone de Ana"), "Añadido con un código desde iPhone de Ana")
        XCTAssertEqual(say("%@ · added %@", "iPhone", "12 nov 2026"), "iPhone · añadido el 12 nov 2026")
        XCTAssertEqual(say("Not me"), "No soy yo")
        XCTAssertEqual(say("The new device isn’t waiting yet. This code may be old or photographed."),
                       "El dispositivo nuevo todavía no está esperando. Puede que este código sea viejo o una foto.")
        XCTAssertEqual(say("You’re about to add a device to your account. Only do this with a device that is in front of you. If someone asked you to scan this code, cancel."),
                       "Estás a punto de añadir un dispositivo a tu cuenta. Hazlo solo con un dispositivo que tengas delante. Si alguien te pidió que escanearas este código, cancela.")
        XCTAssertEqual(say("Sign in with another device or your emergency kit, or create an account. The master password and the Secret Key stay on this Mac."),
                       "Inicia sesión con otro dispositivo o con tu kit de emergencia, o crea una cuenta. La contraseña maestra y la Secret Key se quedan en este Mac.")
    }
}
