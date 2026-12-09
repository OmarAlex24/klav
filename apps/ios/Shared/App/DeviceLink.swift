import Foundation

// Adding a device with a QR code (ADR 0029), what the iPhone and the Mac
// share: the words, what the device already signed in reviews before it
// approves, and the two flows. The new device (N) shows a code or reads
// one and waits for its package; the device already signed in (E) reads
// N's code or shows its own, compares the six words, and approves with
// presence. Presence differs between the two apps, so each one approves.

/// Runs a call that blocks for long (the new device's wait for its
/// package, a long-poll of up to 5 minutes) on a thread of its own, never
/// on Swift's cooperative pool.
func blockingCall<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result { try body() })
        }
    }
}

// MARK: - Words

enum DeviceLinkWords {
    /// ADR 0029 §7, before approving. «Scan» or «paste», as the code came.
    static func warning(pasted: Bool) -> String {
        pasted
            ? String(localized: "You’re about to add a device to your account. Only do this with a device that is in front of you. If someone asked you to paste this code, cancel.")
            : String(localized: "You’re about to add a device to your account. Only do this with a device that is in front of you. If someone asked you to scan this code, cancel.")
    }

    /// The network hint (§7, Q5): a warning, never a block.
    static let otherNetwork = String(localized: "The new device is on another network. That’s expected if one of them uses mobile data; if it isn’t in front of you, cancel.")

    /// Mode A, before anyone started collecting (§7).
    static let notWaiting = String(localized: "The new device isn’t waiting yet. This code may be old or photographed.")

    /// Mode A, a code whose slot the server doesn't have: N never started
    /// waiting on it, or it expired or was used (§3).
    static let noOneWaiting = String(localized: "Nobody is waiting on this code: it may be old, photographed or already used. Show a new code on the new device.")

    /// The server has no slot for the code (`404`): never opened, expired,
    /// or already used.
    static func gone(_ error: Error) -> Bool {
        switch error as? KlavError {
        case .Invalid(let message)?: return message.contains("(404)")
        case .NotFound?: return true
        default: return false
        }
    }

    /// N's name and kind are its own claim (§7, the pattern of T92).
    static let claimed = String(localized: "According to the new device")

    /// The device list (§7): «Added with a code from <E>».
    static func addedFrom(_ name: String) -> String {
        String(localized: "Added with a code from \(name)")
    }

    /// A device's kind, as `klav-ffi` names it.
    static func kind(_ kind: String?) -> String {
        switch kind {
        case "ios": return String(localized: "iPhone")
        case "macos": return String(localized: "Mac")
        case "cli": return String(localized: "Command line")
        case "daemon": return String(localized: "klavd")
        case "browser": return String(localized: "Browser extension")
        case "android": return String(localized: "Android")
        default: return String(localized: "Other device")
        }
    }

    /// «Expires in 4:32», or «Expired».
    static func expires(atMs: Int64, now: Date = Date()) -> String {
        let left = Int((Double(atMs) / 1000 - now.timeIntervalSince1970).rounded(.down))
        guard left > 0 else { return String(localized: "Expired") }
        let clock = String(format: "%d:%02d", left / 60, left % 60)
        return String(localized: "Expires in \(clock)")
    }

    /// What went wrong, in the person's language. `klav-client` explains
    /// in English; the cases a person can fix are worded here.
    static func problem(_ error: Error, describe: (Error) -> String) -> String {
        guard let error = error as? KlavError else { return describe(error) }
        switch error {
        case .Invalid(let message):
            // A server from before `KD2-` codes (ADR 0057 §4.1): Klav never
            // falls back to `KD1-`.
            if message.contains("older than KD2- device codes") {
                return String(localized: "Your Klav server is older than this version of Klav’s device codes. Update the server, then add the device again.")
            }
            if message.contains("other direction") {
                return String(localized: "This is a code a new device shows. Scan or paste the code shown by the device that’s already signed in.")
            }
            if message.contains("shown by a signed-in device") {
                return String(localized: "This code is shown by a device that’s already signed in. Scan or paste it on the new device instead.")
            }
            if let range = message.range(of: "your account is on ") {
                let server = String(message[range.upperBound...])
                return String(localized: "This device is waiting on another server; your account is on \(serverName(server: server)).")
            }
            if message.contains("payload mismatch") {
                return String(localized: "The package didn’t match this code, so Klav dropped it. Start again with a new code.")
            }
            if message.contains("expired") || message.contains("already collected") || message.contains("(404)") {
                return String(localized: "The code expired or was already used. Start again with a new code.")
            }
            if message.contains("has not offered a key") {
                return String(localized: "The new device hasn’t read the code yet.")
            }
            // `klav-core` couldn't read it as an offer at all.
            if ["malformed data", "unsupported format version", "unexpected blob kind", "base32"]
                .contains(where: { message.contains($0) }) {
                return String(localized: "That isn’t a Klav device code. It starts with KD2- or KD1-.")
            }
            return message
        case .Security(let message):
            if message.contains("words changed") {
                return String(localized: "The words changed, so nothing was approved. Start again with a new code.")
            }
            if message.contains("not signed by this account") {
                return String(localized: "Your account didn’t make this package, so this device signed out and removed itself. Nothing was saved. Start again from a device you trust.")
            }
            return describe(error)
        default:
            return describe(error)
        }
    }
}

// MARK: - What the device already signed in reviews

/// What the person sees on E before approving (ADR 0029 §7): the words,
/// N's own claim of its name (mode B only), the network hint and, in mode
/// A, whether N is waiting.
struct DeviceLinkReview: Equatable {
    enum Mode: Equatable {
        /// N's code (mode A), from the camera.
        case scanned
        /// N's code (mode A), pasted as text.
        case pasted
        /// This device's code (mode B): N's key came through the server,
        /// so the words are the barrier.
        case shown
    }

    enum Notice: Hashable { case otherNetwork, notWaiting }

    let qrText: String
    let mode: Mode
    private(set) var words: String?
    private(set) var claimedName: String?
    private(set) var claimedKind: String?
    private(set) var sameNetwork: Bool?
    private(set) var waiting: Bool
    private(set) var expiresAtMs: Int64

    /// A new device's code, read here.
    init(preview: DeviceLinkPreviewInfo, qrText: String, pasted: Bool) {
        self.qrText = qrText
        mode = pasted ? .pasted : .scanned
        words = preview.words
        sameNetwork = preview.sameNetwork
        waiting = preview.waiting
        expiresAtMs = preview.expiresAtMs
    }

    /// This device's code, until the new device offers its key.
    init(slot: DeviceLinkSlotInfo) {
        qrText = slot.qrText
        mode = .shown
        waiting = false
        expiresAtMs = slot.expiresAtMs
    }

    mutating func update(_ preview: DeviceLinkPreviewInfo) {
        guard mode != .shown else { return }
        sameNetwork = preview.sameNetwork
        waiting = preview.waiting
        expiresAtMs = preview.expiresAtMs
    }

    mutating func update(_ state: DeviceLinkOfferStateInfo) {
        guard mode == .shown else { return }
        // One offer per slot: the first words stay, whatever comes later.
        if words == nil, state.ready, let offered = state.words {
            words = offered
            claimedName = state.deviceName.map { AgentText.line($0, max: 64) }
            claimedKind = state.deviceKind
        }
        sameNetwork = state.sameNetwork
        waiting = state.waiting
        expiresAtMs = state.expiresAtMs
    }

    var pasted: Bool { mode == .pasted }

    /// The warnings, most important first. «Not waiting» is mode A's only:
    /// in mode B the offer itself says N is there.
    var notices: [Notice] {
        var list: [Notice] = []
        if sameNetwork == false { list.append(.otherNetwork) }
        if mode != .shown, !waiting { list.append(.notWaiting) }
        return list
    }

    func expired(now: Date = Date()) -> Bool {
        Double(expiresAtMs) / 1000 <= now.timeIntervalSince1970
    }

    /// The words are there to compare, and the code is still good.
    func canApprove(now: Date = Date()) -> Bool {
        words != nil && !expired(now: now)
    }
}

// MARK: - The device already signed in

/// Where E's flow runs its engine calls: the iPhone's `KlavCore` or the
/// Mac's `klavd`, off the main thread.
@MainActor
protocol DeviceLinkHost: AnyObject {
    func deviceLink<T: Sendable>(_ body: @escaping @Sendable (any VaultEngine) throws -> T) async throws -> T
    /// A user-facing message for any error, in this app's words.
    func deviceLinkProblem(_ error: Error) -> String
}

/// «Add a device» on E: read N's code (mode A) or show this device's own
/// (mode B), then the review. Approving is the app's: Face ID bound to
/// Klav's key on the iPhone, Touch ID through `klavd` on the Mac, or the
/// master password on either.
@MainActor
final class DeviceLinkAddFlow: ObservableObject {
    enum Step: Equatable {
        case start
        case checking
        /// Mode B: this device's code, waiting for N's offer.
        case showing(DeviceLinkSlotInfo, DeviceLinkReview)
        case review(DeviceLinkReview)
        /// Approved: N's name when it said one.
        case added(String?)
    }

    @Published private(set) var step: Step = .start
    @Published var problem: String?
    private weak var host: (any DeviceLinkHost)?
    private var watching: Task<Void, Never>?
    /// Seconds between two reads of the code's state.
    let every: Duration

    init(host: any DeviceLinkHost, every: Duration = .seconds(2)) {
        self.host = host
        self.every = every
    }

    deinit { watching?.cancel() }

    var review: DeviceLinkReview? {
        switch step {
        case .review(let review): return review
        case .showing(_, let review): return review
        default: return nil
        }
    }

    /// N's code, scanned or pasted (mode A). Hyphens, spaces and case
    /// don't matter (ADR 0029 §6).
    func inspect(_ text: String, pasted: Bool) async {
        let code = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty, let host else { return }
        stop()
        problem = nil
        step = .checking
        do {
            let preview = try await host.deviceLink { try $0.inspectDeviceLink(qrText: code) }
            step = .review(DeviceLinkReview(preview: preview, qrText: code, pasted: pasted))
            watch()
        } catch {
            problem = DeviceLinkWords.gone(error)
                ? DeviceLinkWords.noOneWaiting
                : DeviceLinkWords.problem(error, describe: host.deviceLinkProblem)
            step = .start
        }
    }

    /// This device's code (mode B), then N's offer as it arrives.
    func show() async {
        guard let host else { return }
        stop()
        problem = nil
        step = .checking
        do {
            let slot = try await host.deviceLink { try $0.openDeviceLink() }
            step = .showing(slot, DeviceLinkReview(slot: slot))
            watch()
        } catch {
            problem = DeviceLinkWords.problem(error, describe: host.deviceLinkProblem)
            step = .start
        }
    }

    /// Reads the code's state while it is on screen: in mode B until N's
    /// offer arrives, in mode A while N isn't waiting yet (or the network
    /// hint may change). Stops on its own once the code expires.
    private func watch() {
        watching?.cancel()
        watching = Task { [weak self, every] in
            while !Task.isCancelled {
                try? await Task.sleep(for: every)
                guard !Task.isCancelled, let self, await self.readOnce() else { return }
            }
        }
    }

    /// One read. False: nothing more to watch.
    private func readOnce() async -> Bool {
        guard let host, var review else { return false }
        if review.expired() {
            problem = String(localized: "The code expired or was already used. Start again with a new code.")
            step = .start
            return false
        }
        let code = review.qrText
        do {
            switch step {
            case .showing(let slot, _):
                let state = try await host.deviceLink { try $0.pollDeviceLink(qrText: code) }
                guard case .showing = step else { return false }
                review.update(state)
                if review.words != nil {
                    step = .review(review)
                    return false
                }
                step = .showing(slot, review)
                return true
            case .review where review.mode != .shown && !review.waiting:
                let preview = try await host.deviceLink { try $0.inspectDeviceLink(qrText: code) }
                guard case .review = step else { return false }
                review.update(preview)
                step = .review(review)
                return !review.waiting
            default:
                return false
            }
        } catch let error where DeviceLinkWords.gone(error) {
            // The slot is gone (expired, used): nothing more to read.
            problem = DeviceLinkWords.problem(error, describe: host.deviceLinkProblem)
            step = .start
            return false
        } catch {
            // A passing failure (the network) shows and the next read tries
            // again; the code's own expiry ends it.
            problem = DeviceLinkWords.problem(error, describe: host.deviceLinkProblem)
            return true
        }
    }

    /// The app approved it.
    func approved() {
        stop()
        problem = nil
        step = .added(review?.claimedName)
    }

    /// «They don’t match», «Start again», or leaving: nothing was approved.
    func startOver(_ note: String? = nil) {
        stop()
        problem = note
        step = .start
    }

    func stop() {
        watching?.cancel()
        watching = nil
    }
}

// MARK: - The new device

/// Starts N's side: mode A shows this device's code, mode B reads the code
/// of the device already signed in. Both block (mode B goes to the server).
protocol DeviceLinkJoiner: Sendable {
    func startDeviceLink(server: String) throws -> any DeviceLinkLoginProtocol
    func submitDeviceLink(code: String, deviceName: String) throws -> any DeviceLinkLoginProtocol
}

/// «Sign in with another device» on N (ADR 0029 §1, §2): the code and the
/// words, the wait for the package, then the account it brings, read-only,
/// with «Not me». The Secret Key never reaches Swift: it stays in the
/// pending `DeviceLinkLogin` until the app finishes with the password.
@MainActor
final class DeviceLinkJoinFlow: ObservableObject {
    struct Code: Equatable {
        /// What goes in the QR code, unbroken.
        let qrText: String
        /// The same, in groups of four, to copy.
        let text: String
        let words: String
        let expiresAtMs: Int64
        /// Mode B: the other device's code was read here, so only the
        /// words show.
        let read: Bool
    }

    enum Step: Equatable {
        case start
        case working
        case waiting(Code)
        case received(DeviceLinkReceivedInfo)
    }

    @Published private(set) var step: Step = .start
    @Published var problem: String?
    private let joiner: any DeviceLinkJoiner
    private let describe: (Error) -> String
    /// The pending link; only this flow cancels it.
    private(set) var link: (any DeviceLinkLoginProtocol)?
    private var waiting: Task<Void, Never>?
    /// Moves with every new link: an answer for an older one is dropped.
    private var epoch = 0

    init(joiner: any DeviceLinkJoiner, describe: @escaping (Error) -> String) {
        self.joiner = joiner
        self.describe = describe
    }

    deinit {
        waiting?.cancel()
        link?.cancel()
    }

    /// Mode A: a new code for `server`, and the wait starts.
    func showCode(server: String) async {
        let joiner = joiner
        await begin(read: false) { try joiner.startDeviceLink(server: server) }
    }

    /// Mode B: the code the device already signed in shows.
    func submit(code: String, deviceName: String) async {
        let joiner = joiner
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { return }
        await begin(read: true) { try joiner.submitDeviceLink(code: code, deviceName: deviceName) }
    }

    private func begin(read: Bool, _ make: @escaping @Sendable () throws -> any DeviceLinkLoginProtocol) async {
        discard()
        problem = nil
        step = .working
        let mine = epoch
        do {
            let code = try await blockingCall { () -> (any DeviceLinkLoginProtocol, Code) in
                let made = try make()
                return (made, Code(qrText: try made.qrText(), text: try made.text(), words: try made.words(),
                                   expiresAtMs: Int64(clamping: try made.expiresAtMs()), read: read))
            }
            guard epoch == mine else { code.0.cancel(); return }
            link = code.0
            step = .waiting(code.1)
            wait(for: code.0, epoch: mine)
        } catch {
            guard epoch == mine else { return }
            problem = DeviceLinkWords.problem(error, describe: describe)
            step = .start
        }
    }

    /// Waits for the package on a thread of its own. Leaving cancels the
    /// link; the call already running ends at its next answer and its
    /// result, if any, is dropped and zeroized there.
    private func wait(for link: any DeviceLinkLoginProtocol, epoch mine: Int) {
        waiting?.cancel()
        waiting = Task { [weak self] in
            let outcome: Result<DeviceLinkReceivedInfo, Error>
            do {
                outcome = .success(try await blockingCall { try link.claim() })
            } catch {
                outcome = .failure(error)
            }
            guard let self, self.epoch == mine, !Task.isCancelled else {
                link.cancel()
                return
            }
            switch outcome {
            case .success(let info):
                self.step = .received(info)
            case .failure(let error):
                self.link = nil
                link.cancel()
                self.problem = DeviceLinkWords.problem(error, describe: self.describe)
                self.step = .start
            }
        }
    }

    /// «Not me» (§2): the package is dropped with its Secret Key, and
    /// nothing was signed in.
    func notMe() {
        discard()
        problem = String(localized: "Nothing was signed in. If you didn’t expect that account, the code may have been scanned by someone else’s device.")
        step = .start
    }

    /// The app tried the password with the package: it is used up either
    /// way (`finishDeviceLinkLogin` consumes it), so a failure starts over.
    func finished(_ error: Error?) {
        link = nil
        waiting?.cancel()
        waiting = nil
        epoch += 1
        guard let error else { return }
        if case KlavError.WrongCredentials? = error as? KlavError {
            problem = String(localized: "The master password isn’t right. Klav dropped the code: show a new one and approve it again.")
        } else {
            problem = DeviceLinkWords.problem(error, describe: describe)
        }
        step = .start
    }

    /// Leaving or going back: cancels the link and the wait.
    func discard() {
        epoch += 1
        waiting?.cancel()
        waiting = nil
        link?.cancel()
        link = nil
    }
}
