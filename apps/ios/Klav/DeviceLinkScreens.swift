import SwiftUI
import UIKit

// Adding a device with a QR code on the iPhone (ADR 0029 §9): «Sign in with
// another device» on the sign-in screen (this iPhone is the new device),
// and Settings › Devices › «Add a device» (this iPhone approves).

extension CoreService: DeviceLinkJoiner {
    func startDeviceLink(server: String) throws -> any DeviceLinkLoginProtocol {
        try core.startDeviceLinkLogin(server: server)
    }

    func submitDeviceLink(code: String, deviceName: String) throws -> any DeviceLinkLoginProtocol {
        try core.submitDeviceLinkCode(qrText: code, deviceName: deviceName)
    }
}

extension AppModel: DeviceLinkHost {
    func deviceLink<T: Sendable>(_ body: @escaping @Sendable (any VaultEngine) throws -> T) async throws -> T {
        guard let service else { throw KlavError.NotLoggedIn }
        return try await service.run { core, _ in try body(core) }
    }

    func deviceLinkProblem(_ error: Error) -> String { describe(error) }
}

/// A sheet's top bar: its title, and the button that closes it.
private struct SheetBar: View {
    let title: LocalizedStringKey
    var close: LocalizedStringKey = "Cancel"
    let action: () -> Void

    var body: some View {
        HStack {
            Title(title, size: 22)
            Spacer()
            Button(close, action: action).buttonStyle(SecondaryButtonStyle(compact: true))
        }
        .padding(.horizontal, 20)
        .frame(minHeight: 64)
        .overlay(alignment: .bottom) { Rule() }
    }
}

private func paragraph(_ key: LocalizedStringKey) -> some View {
    Text(key)
        .font(.ui(15, relativeTo: .subheadline))
        .foregroundStyle(Palette.gris)
        .fixedSize(horizontal: false, vertical: true)
}

// MARK: - Reading a code

/// Reads a `KD2-…` code (or an older Klav's `KD1-…`): the camera, or its
/// text pasted. Klav's own
/// scanner, never the system camera (ADR 0029 §1): the code is no link.
struct DeviceCodeReader: View {
    let onCode: (_ code: String, _ pasted: Bool) -> Void
    @State private var pasting = false
    @State private var text = ""
    @State private var notACode = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if pasting {
                TextField("Code", text: $text, prompt: placeholder(String("KD2-XXXX-XXXX-…"), font: .mono(15, relativeTo: .body)),
                          axis: .vertical)
                    .lineLimit(3...6)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .focused($focused)
                    .padding(.vertical, 10)
                    .inputBox(focused: focused, font: .mono(15, relativeTo: .body))
                    .accessibilityIdentifier("device-link-paste")
                Button("Use this code") { onCode(text, true) }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("Scan it instead") { pasting = false }
                    .buttonStyle(LinkButtonStyle())
            } else {
                QRCameraBox(denied: String(localized: "Klav can’t use the camera. Turn it on in the iPhone’s Settings › Klav, or paste the code instead."),
                            missing: String(localized: "This iPhone has no camera available. Paste the code instead."),
                            onCode: read)
                    .aspectRatio(1, contentMode: .fit)
                    .crossCorners()
                    .frame(maxWidth: .infinity)
                if notACode {
                    Notice(text: String(localized: "That isn’t a Klav device code. It starts with KD2- or KD1-."))
                }
                Button("Paste a code") {
                    pasting = true
                    focused = true
                }
                .buttonStyle(SecondaryButtonStyle())
                .accessibilityIdentifier("device-link-paste-button")
            }
        }
    }

    /// Any QR code comes through the camera: only Klav's go on, `KD` and
    /// an ASCII version digit, as `klav-core` reads them. A version this
    /// build doesn't read (ADR 0057 §3.4) goes on too, so `klav-ffi` can
    /// say "update Klav".
    private func read(_ code: String) {
        let upper = code.uppercased()
        guard upper.hasPrefix("KD"), let digit = upper.dropFirst(2).first, digit.isASCII, digit.isNumber else {
            notACode = true
            return
        }
        notACode = false
        onCode(code, false)
    }
}

// MARK: - The new device

/// «Sign in with another device» (ADR 0029 §1, §2): this iPhone shows its
/// code (mode A) for a device already signed in to scan, or reads that
/// device's code (mode B). Then the account it received, read-only with
/// «Not me», and the master password. The Secret Key stays in Rust.
struct SignInWithDeviceView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var flow: DeviceLinkJoinFlow
    @State private var ownServer: Bool
    @State private var server: String
    @State private var deviceName: String
    @State private var scanning = false
    @State private var password = ""
    @State private var busy = false
    @FocusState private var focus: Field?

    enum Field: Hashable { case server, password, device }

    init(service: CoreService, server: String, ownServer: Bool, deviceName: String) {
        _flow = StateObject(wrappedValue: DeviceLinkJoinFlow(joiner: service, describe: describe))
        _server = State(initialValue: server)
        _ownServer = State(initialValue: ownServer)
        _deviceName = State(initialValue: deviceName)
    }

    /// The server the code waits on (mode A): klav.dev, or the one typed.
    private var chosenServer: String? {
        let typed = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ownServer, !typed.isEmpty else { return ownServer ? nil : defaultServer() }
        return try? serverFromInput(text: typed)
    }

    private var name: String {
        let typed = deviceName.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? "iPhone" : typed
    }

    var body: some View {
        VStack(spacing: 0) {
            SheetBar(title: "Sign in with another device") { dismiss() }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    content
                }
                .padding(20)
                .frame(maxWidth: 560, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .background(Palette.papel)
        .task {
            if let chosen = chosenServer, flow.step == .start { await flow.showCode(server: chosen) }
        }
        .onDisappear { flow.discard() }
        .sheet(isPresented: $scanning) {
            VStack(spacing: 0) {
                SheetBar(title: "Scan a code") { scanning = false }
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        paragraph("On the device that’s already signed in, choose Add a device › Show a code, then scan it here.")
                        DeviceCodeReader { code, _ in
                            scanning = false
                            let device = name
                            Task { await flow.submit(code: code, deviceName: device) }
                        }
                    }
                    .padding(20)
                }
            }
            .background(Palette.papel)
        }
    }

    @ViewBuilder private var content: some View {
        switch flow.step {
        case .start, .working:
            start
        case .waiting(let code) where code.read:
            readWords(code)
        case .waiting(let code):
            showing(code)
        case .received(let info):
            received(info)
        }
    }

    /// Before a code, or after one ended: what went wrong, the server, and
    /// the two ways to go on.
    private var start: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let problem = flow.problem { Notice(text: problem) }
            if flow.step == .working {
                Palette.niebla
                    .frame(width: 232, height: 232)
                    .crossCorners()
                    .overlay {
                        Text("Making a code…").font(.ui(14)).foregroundStyle(Palette.gris)
                    }
            } else {
                paragraph("Approve this iPhone from a device where you’re already signed in, and you won’t type the Secret Key. You still need your master password.")
                serverChoice
                Button("Show a code") {
                    if let chosen = chosenServer { Task { await flow.showCode(server: chosen) } }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(chosenServer == nil)
                .accessibilityIdentifier("device-link-show")
                Button("Scan a code") { scanning = true }
                    .buttonStyle(SecondaryButtonStyle())
                    .accessibilityIdentifier("device-link-scan")
            }
        }
    }

    /// Mode A: the code for the other device to scan, its text, the words.
    private func showing(_ code: DeviceLinkJoinFlow.Code) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            paragraph("On a device that’s already signed in, choose Add a device and scan this code. On a computer, you can paste its text instead.")
            DeviceCodeBlock(qrText: code.qrText, text: code.text, expiresAtMs: code.expiresAtMs,
                            waiting: String(localized: "Waiting for the other device")) {
                Clipboard.copy(code.text)
                model.show(Toast(text: String(localized: "Code copied")))
            }
            .padding(.top, 20)
            SectionLabel("Compare the words").padding(.top, 26).padding(.bottom, 10)
            WordsCard(words: code.words)
            paragraph("The other device shows these six words too. Check they’re the same before it approves.")
                .padding(.top, 10)
            Rule().padding(.top, 24)
            Button("Scan a code instead") { scanning = true }
                .buttonStyle(SecondaryButtonStyle())
                .padding(.top, 20)
            serverChoice.padding(.top, 8)
        }
    }

    /// Mode B: the other device showed the code; only the words are left.
    private func readWords(_ code: DeviceLinkJoinFlow.Code) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Title("Compare the words", size: 20)
            paragraph("The device that showed the code now shows six words. Approve there only if they’re these, in the same order.")
                .padding(.top, 8)
            WordsCard(words: code.words).padding(.top, 20)
            ExpiryLine(expiresAtMs: code.expiresAtMs, waiting: String(localized: "Waiting for the other device"))
                .padding(.top, 12)
            Button("Start again") {
                flow.discard()
                flow.problem = nil
                if let chosen = chosenServer { Task { await flow.showCode(server: chosen) } }
            }
            .buttonStyle(SecondaryButtonStyle())
            .padding(.top, 24)
        }
    }

    /// The package arrived: the account, read-only, «Not me», and the
    /// master password (ADR 0029 §2, Q1).
    private func received(_ info: DeviceLinkReceivedInfo) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Title("Is this your account?", size: 20)
            paragraph("Check the email and the server. If they aren’t yours, choose Not me.")
                .padding(.top, 8)
            ReceivedAccountBlock(info: info).padding(.top, 18)
            VStack(alignment: .leading, spacing: 6) {
                FieldLabel("Master password")
                SecureField("Master password", text: $password, prompt: placeholder(String()))
                    .textContentType(.password)
                    .focused($focus, equals: .password)
                    .submitLabel(.go)
                    .onSubmit { finish(info) }
                    .inputBox(focused: focus == .password)
            }
            .padding(.top, 22)
            VStack(alignment: .leading, spacing: 6) {
                FieldLabel("This iPhone’s name")
                TextField("This iPhone’s name", text: $deviceName, prompt: placeholder(String("iPhone")))
                    .focused($focus, equals: .device)
                    .inputBox(focused: focus == .device)
            }
            .padding(.top, 16)
            Button { finish(info) } label: { Text(busy ? "Opening the vault…" : "Sign in") }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(password.isEmpty || busy)
                .padding(.top, 24)
                .accessibilityIdentifier("device-link-finish")
            Button("Not me") {
                password = ""
                flow.notMe()
            }
            .buttonStyle(SecondaryButtonStyle(danger: true))
            .disabled(busy)
            .padding(.top, 10)
            .accessibilityIdentifier("device-link-not-me")
            Text("The Secret Key came from the other device, sealed for this iPhone. Klav keeps it here and never shows it.")
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 14)
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .onAppear { focus = .password }
    }

    /// «Use my own server» before the code (ADR 0029 §3): mode A's code
    /// carries only a digest of the server, so the new device must know it.
    @ViewBuilder private var serverChoice: some View {
        if ownServer {
            VStack(alignment: .leading, spacing: 8) {
                FieldLabel("Server")
                TextField("Server", text: $server, prompt: placeholder("https://klav.your-domain.com"))
                    .keyboardType(.URL)
                    .textContentType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focus, equals: .server)
                    .submitLabel(.go)
                    .onSubmit { if let chosen = chosenServer { Task { await flow.showCode(server: chosen) } } }
                    .inputBox(focused: focus == .server)
                if case .waiting = flow.step {
                    Button("Show a new code for this server") {
                        if let chosen = chosenServer { Task { await flow.showCode(server: chosen) } }
                    }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(chosenServer == nil)
                }
            }
        } else {
            Button {
                ownServer = true
                focus = .server
            } label: {
                Text("Use my own server")
            }
            .buttonStyle(LinkButtonStyle())
        }
    }

    private func finish(_ info: DeviceLinkReceivedInfo) {
        guard let link = flow.link, !password.isEmpty, !busy else { return }
        busy = true
        focus = nil
        let typed = password
        password = ""
        let device = name
        Task {
            do {
                try await model.finishDeviceLink(link, server: info.server, password: typed, deviceName: device)
                flow.finished(nil)
            } catch {
                flow.finished(error)
            }
            busy = false
        }
    }
}

// MARK: - The device already signed in

/// Opens the device list, maybe on a device a notification named.
struct DevicesRequest: Identifiable {
    let id = UUID()
    var highlight: String?
}

/// Settings › Devices: the account's devices, where each came from, and
/// «Add a device». A notification about a new device opens it on that
/// one (ADR 0029 §7).
struct DevicesView: View {
    var highlight: String?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var devices: [DeviceInfo]?
    @State private var problem: String?
    @State private var adding = false

    var body: some View {
        VStack(spacing: 0) {
            SheetBar(title: "Devices", close: "Done") { dismiss() }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let device = devices?.first(where: { $0.id == highlight }) {
                        Notice(text: DevicesView.notice(device))
                            .padding(.bottom, 20)
                    }
                    if !model.readOnly {
                        Button("Add a device") { adding = true }
                            .buttonStyle(PrimaryButtonStyle())
                            .accessibilityIdentifier("devices-add")
                    }
                    SectionLabel("Your devices").padding(.top, 28).padding(.bottom, 4)
                    if let problem { Notice(text: problem).padding(.vertical, 8) }
                    if let devices {
                        ForEach(Array(devices.enumerated()), id: \.element.id) { index, device in
                            if index > 0 { Rule() }
                            DeviceRow(device: device, highlighted: device.id == highlight)
                        }
                    } else if problem == nil {
                        Text("Loading…").font(.ui(15)).foregroundStyle(Palette.gris).padding(.vertical, 12)
                    }
                    Text("To stop using Klav on a device, sign out on it.")
                        .font(.ui(13, relativeTo: .footnote))
                        .foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 14)
                }
                .padding(20)
            }
        }
        .background(Palette.papel)
        .task { await load() }
        .sheet(isPresented: $adding, onDismiss: { Task { await load() } }) {
            AddDeviceView(model: model).environmentObject(model)
        }
        .toastHost(model)
    }

    /// What the notification's device is, for a «Wasn't me» (§7).
    static func notice(_ device: DeviceInfo) -> String {
        guard let from = device.addedFromDeviceName else {
            return String(localized: "\(device.name) was added to your account. If it wasn’t you, someone signed in with your master password.")
        }
        return String(localized: "\(device.name) was added with a code from \(from). If it wasn’t you, someone approved it there and signed in with your master password.")
    }

    private func load() async {
        do {
            let list = try await model.deviceLink { try $0.devices() }
            devices = DeviceRow.sorted(list)
            problem = nil
        } catch {
            problem = describe(error)
        }
    }
}

/// «Add a device» (ADR 0029 §1, §7): scan the new device's code (mode A,
/// the iPhone's default), paste its text, or show a code for it to scan
/// (mode B). Then the review and the approval, with Face ID that opens
/// Klav's own key or the master password.
struct AddDeviceView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var flow: DeviceLinkAddFlow
    @State private var busy = false
    @State private var askPassword = false

    init(model: AppModel) {
        _flow = StateObject(wrappedValue: DeviceLinkAddFlow(host: model))
    }

    var body: some View {
        VStack(spacing: 0) {
            SheetBar(title: "Add a device", close: isAdded ? "Done" : "Cancel") { dismiss() }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let problem = flow.problem {
                        Notice(text: problem).padding(.bottom, 16)
                    }
                    content
                }
                .padding(20)
            }
            if let review = flow.review, case .review = flow.step {
                decision(review)
            }
        }
        .background(Palette.papel)
        .onDisappear { flow.stop() }
        .sheet(isPresented: $askPassword) {
            ConfirmPasswordSheet(title: "Add the device",
                                 message: "Enter your master password to add the new device to your account.",
                                 action: "Add the device") { password in
                guard let review = flow.review else { return }
                try await model.approveDeviceLink(review, password: password)
                flow.approved()
            }
            .presentationDetents([.height(340)])
        }
    }

    private var isAdded: Bool {
        if case .added = flow.step { return true }
        return false
    }

    @ViewBuilder private var content: some View {
        switch flow.step {
        case .start:
            VStack(alignment: .leading, spacing: 14) {
                paragraph("On the new device, choose Sign in with another device, then scan the code it shows.")
                DeviceCodeReader { code, pasted in Task { await flow.inspect(code, pasted: pasted) } }
                Button("Show a code instead") { Task { await flow.show() } }
                    .buttonStyle(LinkButtonStyle())
                    .accessibilityIdentifier("devices-show-code")
            }
        case .checking:
            Text("Checking the code…").font(.ui(15)).foregroundStyle(Palette.gris)
        case .showing(let slot, _):
            VStack(alignment: .leading, spacing: 0) {
                paragraph("On the new device, choose Sign in with another device › Scan a code, and scan this one.")
                DeviceCodeBlock(qrText: slot.qrText, text: slot.text, expiresAtMs: slot.expiresAtMs,
                                waiting: String(localized: "Waiting for the new device")) {
                    Clipboard.copy(slot.text)
                    model.show(Toast(text: String(localized: "Code copied")))
                }
                .padding(.top, 20)
                Button("Scan a code instead") { flow.startOver() }
                    .buttonStyle(SecondaryButtonStyle())
                    .padding(.top, 24)
            }
        case .review(let review):
            DeviceLinkReviewBlock(review: review)
        case .added(let name):
            VStack(alignment: .leading, spacing: 10) {
                Title("Device added", size: 20)
                Text(verbatim: name.map { String(localized: "\($0) now asks for your master password to finish signing in.") }
                     ?? String(localized: "The new device now asks for your master password to finish signing in."))
                    .font(.ui(15, relativeTo: .subheadline))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                paragraph("Your other devices get a notice that it was added.")
            }
        }
    }

    /// «They match: approve» with Face ID, «They don’t match», and the
    /// master password instead.
    private func decision(_ review: DeviceLinkReview) -> some View {
        VStack(spacing: 10) {
            Button { approve(review) } label: {
                Text(busy ? "Waiting for \(Biometry.name)…" : "They match: approve")
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(busy || !review.canApprove())
            .accessibilityIdentifier("device-link-approve")
            Button("They don’t match") { flow.startOver(String(localized: "Nothing was approved.")) }
                .buttonStyle(SecondaryButtonStyle(danger: true))
                .disabled(busy)
            Button("Use the master password instead") { askPassword = true }
                .buttonStyle(LinkButtonStyle())
                .disabled(busy || !review.canApprove())
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .background(Palette.papel)
        .overlay(alignment: .top) { Rule() }
    }

    private func approve(_ review: DeviceLinkReview) {
        busy = true
        flow.problem = nil
        Task {
            defer { busy = false }
            do {
                switch try await model.approveDeviceLink(review) {
                case .approved: flow.approved()
                case .needsPassword: askPassword = true
                }
            } catch KlavError.BiometryFailed {
                flow.problem = String(localized: "\(Biometry.name) didn’t finish. Try again, or use the master password.")
            } catch {
                flow.problem = DeviceLinkWords.problem(error, describe: describe)
            }
        }
    }
}
