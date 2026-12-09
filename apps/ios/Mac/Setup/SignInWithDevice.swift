import SwiftUI

/// «Sign in with another device» in «Set up this Mac» (ADR 0029 §1, §9):
/// this Mac shows its code (mode A, the default) for the iPhone to scan,
/// or takes the code another device shows as text (mode B, «Paste a
/// code»). Then the account it received, read-only with «Not me», and the
/// master password. The sign-in runs in this process with `KlavCore`, as
/// with the emergency kit, and `klavd` opens the vault afterwards.
struct MacSignInWithDevice: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var flow: DeviceLinkJoinFlow
    @State private var ownServer: Bool
    @State private var server: String
    @State private var deviceName: String
    @State private var pasting = false
    @State private var pasted = ""
    @State private var password = ""
    @State private var busy = false
    @FocusState private var focus: Field?

    enum Field: Hashable { case server, pasted, password, device }

    init(accounts: any AccountMaker, initialServer: String, ownServer: Bool, deviceName: String) {
        _flow = StateObject(wrappedValue: DeviceLinkJoinFlow(joiner: accounts, describe: describe))
        var own = ownServer
        #if DEBUG
        // The sample has no default server (`KLAV_NO_DEFAULT_SERVER`): it
        // shows klav.dev's code, as a person sees it.
        if Engines.sample, initialServer.isEmpty { own = false }
        #endif
        _server = State(initialValue: initialServer)
        _ownServer = State(initialValue: own)
        _deviceName = State(initialValue: deviceName)
    }

    /// The server the code waits on (mode A): klav.dev, or the one typed.
    private var chosenServer: String? {
        let typed = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ownServer, !typed.isEmpty else { return ownServer ? nil : defaultServer() ?? sampleServer }
        return try? serverFromInput(text: typed)
    }

    private var name: String {
        let typed = deviceName.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? "Mac" : typed
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Title("Sign in with another device", size: 22)
            content.padding(.top, 8)
            if let problem = flow.problem, flow.step != .start {
                Notice(text: problem).padding(.top, 14)
            }
            footer.padding(.top, 20)
        }
        .padding(24)
        .task {
            if let chosen = chosenServer, flow.step == .start { await flow.showCode(server: chosen) }
        }
        .onDisappear {
            flow.discard()
            password = ""
        }
    }

    /// The sample's server, where `defaultServer()` has none.
    private var sampleServer: String? {
        #if DEBUG
        if Engines.sample { return "https://api.klav.dev" }
        #endif
        return nil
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

    private func intro(_ key: LocalizedStringKey) -> some View {
        Text(key).font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var start: some View {
        VStack(alignment: .leading, spacing: 12) {
            intro("Approve this Mac from a device where you’re already signed in, and you won’t type the Secret Key. You still need your master password.")
            if let problem = flow.problem { Notice(text: problem) }
            if flow.step == .working {
                Text("Making a code…").font(.ui(13)).foregroundStyle(Palette.gris)
            } else if pasting {
                pasteField
            } else {
                serverChoice
            }
        }
    }

    /// Mode A: this Mac's code for the iPhone to scan, its text for a
    /// terminal, and the words.
    private func showing(_ code: DeviceLinkJoinFlow.Code) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            intro("On your iPhone, open Klav › Settings › Add a device and scan this code. In a terminal that’s signed in, run klav device add with its text.")
            HStack(alignment: .top, spacing: 20) {
                QRCodeView(text: code.qrText, side: 176)
                VStack(alignment: .leading, spacing: 8) {
                    FieldLabel("Compare the words")
                    WordsCard(words: code.words)
                }
            }
            .padding(.top, 16)
            HStack(alignment: .top, spacing: 10) {
                Text(verbatim: code.text)
                    .font(.mono(11))
                    .foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("device-link-text")
                SmallAction(title: "Copy", label: String(localized: "Copy the code")) {
                    model.copy(code.text, what: String(localized: "Code copied"))
                }
            }
            .padding(.top, 14)
            ExpiryLine(expiresAtMs: code.expiresAtMs, waiting: String(localized: "Waiting for the other device"))
                .padding(.top, 6)
            Rule().padding(.top, 16)
            if pasting {
                pasteField.padding(.top, 14)
            } else {
                HStack(spacing: 16) {
                    Button("Paste a code instead") {
                        pasting = true
                        focus = .pasted
                    }
                    .buttonStyle(LinkButtonStyle())
                    if !ownServer {
                        Button("Use my own server") { ownServer = true; focus = .server }
                            .buttonStyle(LinkButtonStyle())
                    }
                }
                if ownServer { serverChoice.padding(.top, 8) }
            }
        }
    }

    /// Mode B: the other device showed the code; only the words are left.
    private func readWords(_ code: DeviceLinkJoinFlow.Code) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            intro("The device that showed the code now shows six words. Approve there only if they’re these, in the same order.")
            WordsCard(words: code.words).padding(.top, 16)
            ExpiryLine(expiresAtMs: code.expiresAtMs, waiting: String(localized: "Waiting for the other device"))
                .padding(.top, 10)
        }
    }

    /// The package arrived: the account, read-only, «Not me», and the
    /// master password (ADR 0029 §2, Q1).
    private func received(_ info: DeviceLinkReceivedInfo) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            intro("Check the email and the server. If they aren’t yours, choose Not me.")
            ReceivedAccountBlock(info: info)
            labelled("Master password") {
                SecureField("", text: $password)
                    .textContentType(.password)
                    .textFieldStyle(.plain)
                    .focused($focus, equals: .password)
                    .onSubmit { finish(info) }
                    .inputBox(focused: focus == .password)
            }
            labelled("This Mac’s name") {
                TextField("", text: $deviceName)
                    .textFieldStyle(.plain)
                    .focused($focus, equals: .device)
                    .inputBox(focused: focus == .device)
            }
            Text("The Secret Key came from the other device, sealed for this Mac. Klav keeps it here and never shows it.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
        .onAppear { focus = .password }
    }

    /// «Paste a code» (mode B): the `KD2-…` text another device shows (or
    /// an older Klav's `KD1-…`).
    private var pasteField: some View {
        labelled("Code") {
            TextField("", text: $pasted, prompt: placeholder(String("KD2-XXXX-XXXX-…"), font: .mono(13)), axis: .vertical)
                .lineLimit(2...4)
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .focused($focus, equals: .pasted)
                .onSubmit(submitPasted)
                .padding(.vertical, 8)
                .inputBox(focused: focus == .pasted, font: .mono(13))
                .accessibilityIdentifier("device-link-paste")
        }
    }

    /// «Use my own server» before the code (ADR 0029 §3).
    @ViewBuilder private var serverChoice: some View {
        if ownServer {
            labelled("Server") {
                TextField("", text: $server, prompt: placeholder(String("https://klav.example.com")))
                    .textFieldStyle(.plain)
                    .focused($focus, equals: .server)
                    .onSubmit(showCode)
                    .inputBox(focused: focus == .server)
            }
        } else if case .start = flow.step {
            Button("Use my own server") { ownServer = true; focus = .server }
                .buttonStyle(LinkButtonStyle())
        }
    }

    @ViewBuilder private var footer: some View {
        HStack(spacing: 8) {
            if case .received = flow.step {
                Button("Not me") {
                    password = ""
                    flow.notMe()
                }
                .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                .disabled(busy)
                .accessibilityIdentifier("device-link-not-me")
            }
            Spacer()
            Button("Cancel") { dismiss() }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .keyboardShortcut(.cancelAction)
            switch flow.step {
            case .received(let info):
                Button(busy ? "Signing in…" : "Sign in") { finish(info) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || password.isEmpty)
                    .accessibilityIdentifier("device-link-finish")
            case .start where pasting, .waiting where pasting:
                Button("Continue") { submitPasted() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(pasted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            case .start:
                Button("Show a code") { showCode() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(chosenServer == nil)
            case .waiting(let code) where !code.read && ownServer:
                Button("Show a new code") { showCode() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .disabled(chosenServer == nil)
            default:
                EmptyView()
            }
        }
    }

    private func labelled<Content: View>(_ label: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label)
            content()
        }
    }

    private func showCode() {
        guard let chosen = chosenServer else { return }
        pasting = false
        Task { await flow.showCode(server: chosen) }
    }

    private func submitPasted() {
        let code = pasted
        guard !code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        let device = name
        pasting = false
        pasted = ""
        Task { await flow.submit(code: code, deviceName: device) }
    }

    private func finish(_ info: DeviceLinkReceivedInfo) {
        guard let link = flow.link, !password.isEmpty, !busy else { return }
        busy = true
        let typed = password
        password = ""
        let device = name
        Task {
            do {
                try await model.finishDeviceLink(link, server: info.server, password: typed, deviceName: device)
                flow.finished(nil)
                dismiss()
            } catch {
                flow.finished(error)
            }
            busy = false
        }
    }
}
