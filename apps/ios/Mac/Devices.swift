import SwiftUI

// The account's devices in Settings › Account, and «Add a device…» (ADR
// 0029 §1, §9): the Mac shows a code for a new iPhone to scan (mode B),
// or takes the `KD1-…` text a new device shows (mode A), say `klav login
// --qr` over SSH. It approves with Touch ID through `klavd`, or the master
// password where Touch ID can't.

/// Settings › Account › Devices: where each came from, and «Add a device…».
struct MacDevicesBlock: View {
    @EnvironmentObject private var model: MacModel
    @Binding var adding: Bool
    @State private var devices: [DeviceInfo]?
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                FieldLabel("Devices")
                Spacer()
                if !model.accountDeleted {
                    Button("Add a device…") { adding = true }
                        .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                        .disabled(model.phase != .unlocked)
                        .accessibilityIdentifier("settings-add-device")
                }
            }
            if let devices {
                ForEach(Array(devices.enumerated()), id: \.element.id) { index, device in
                    if index > 0 { Rule() }
                    DeviceRow(device: device)
                }
            } else if model.phase != .unlocked {
                Text("Unlock Klav to see your devices.")
                    .font(.ui(13)).foregroundStyle(Palette.gris).padding(.vertical, 8)
            }
            if let problem { Notice(text: problem).padding(.top, 6) }
        }
        .task(id: "\(model.phase == .unlocked)|\(adding)") {
            if !adding { await load() }
        }
    }

    private func load() async {
        guard model.phase == .unlocked else { devices = nil; return }
        do {
            devices = DeviceRow.sorted(try await model.deviceLink { try $0.devices() })
            problem = nil
        } catch {
            problem = describe(error)
        }
    }
}

/// «Add a device…»: «Show a code» (mode B, for a new iPhone) or «Paste a
/// code» (mode A, for `klav login --qr` or another Mac), the review of
/// ADR 0029 §7, and the approval.
struct AddDeviceSheet: View {
    enum Tab: Hashable { case show, paste }

    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var flow: DeviceLinkAddFlow
    @State private var tab: Tab
    @State private var pasted = ""
    @State private var busy = false
    @FocusState private var pasteFocused: Bool

    init(model: MacModel, tab: Tab = .show) {
        _flow = StateObject(wrappedValue: DeviceLinkAddFlow(host: model))
        _tab = State(initialValue: tab)
    }

    private var added: Bool {
        if case .added = flow.step { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Title("Add a device", size: 20)
                .padding(.horizontal, 24)
                .padding(.top, 24)
                .padding(.bottom, 12)
            if !added {
                PaneTabs(tabs: [PaneTab(value: Tab.show, title: Text("Show a code")),
                                PaneTab(value: Tab.paste, title: Text("Paste a code"))],
                         selected: tab, inset: 24) { choose($0) }
            }
            VStack(alignment: .leading, spacing: 0) {
                content
                if let problem = flow.problem {
                    Notice(text: problem).padding(.top, 14)
                }
                footer.padding(.top, 20)
            }
            .padding(24)
        }
        .frame(width: 480, alignment: .leading)
        .background(Palette.papel)
        .task { if tab == .show, flow.step == .start, flow.problem == nil { await flow.show() } }
        // macOS shows no second sheet from the window under this one.
        .sheet(item: model.passwordPromptHere(.addDeviceSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear {
            flow.stop()
            model.withdrawPrompt(over: .addDeviceSheet)
        }
    }

    private func choose(_ next: Tab) {
        guard next != tab else { return }
        tab = next
        flow.startOver()
        pasted = ""
        if next == .show {
            Task { await flow.show() }
        } else {
            pasteFocused = true
        }
    }

    private func intro(_ key: LocalizedStringKey) -> some View {
        Text(key).font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var content: some View {
        switch flow.step {
        case .start where tab == .paste:
            VStack(alignment: .leading, spacing: 12) {
                intro("Paste the KD1-… code the new device shows. In a terminal, klav login --qr prints it.")
                TextField("", text: $pasted, prompt: placeholder(String("KD1-XXXX-XXXX-…"), font: .mono(13)), axis: .vertical)
                    .lineLimit(3...5)
                    .textFieldStyle(.plain)
                    .autocorrectionDisabled()
                    .focused($pasteFocused)
                    .onSubmit(check)
                    .padding(.vertical, 8)
                    .inputBox(focused: pasteFocused, font: .mono(13))
                    .accessibilityIdentifier("device-link-paste")
            }
            .onAppear { pasteFocused = true }
        case .start:
            intro("Show a code here for the new device to scan. On a new iPhone, it’s under Sign in with another device › Scan a code.")
        case .checking:
            Text(tab == .show ? "Making a code…" : "Checking the code…")
                .font(.ui(13)).foregroundStyle(Palette.gris)
        case .showing(let slot, _):
            VStack(alignment: .leading, spacing: 14) {
                intro("On the new iPhone, choose Sign in with another device › Scan a code. In a terminal, run klav login --code with its text.")
                DeviceCodeBlock(qrText: slot.qrText, text: slot.text, expiresAtMs: slot.expiresAtMs, side: 200,
                                waiting: String(localized: "Waiting for the new device")) {
                    model.copy(slot.text, what: String(localized: "Code copied"))
                }
            }
        case .review(let review):
            DeviceLinkReviewBlock(review: review)
        case .added(let name):
            VStack(alignment: .leading, spacing: 8) {
                Text(verbatim: name.map { String(localized: "\($0) now asks for your master password to finish signing in.") }
                     ?? String(localized: "The new device now asks for your master password to finish signing in."))
                    .font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                intro("Your other devices get a notice that it was added.")
            }
        }
    }

    @ViewBuilder private var footer: some View {
        HStack(spacing: 8) {
            if case .review = flow.step {
                Button("They don’t match") { flow.startOver(String(localized: "Nothing was approved.")) }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .disabled(busy)
            }
            Spacer()
            Button(added ? "Done" : "Cancel") { dismiss() }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .keyboardShortcut(added ? KeyboardShortcut.defaultAction : KeyboardShortcut.cancelAction)
            switch flow.step {
            case .review(let review):
                Button(busy ? model.waitingForPresence : String(localized: "They match: approve")) { approve(review) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || !review.canApprove())
                    .accessibilityIdentifier("device-link-approve")
            case .start where tab == .paste:
                Button("Check the code") { check() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(pasted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            case .start:
                Button("Show a code") { Task { await flow.show() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
            default:
                EmptyView()
            }
        }
    }

    private func check() {
        let code = pasted
        Task { await flow.inspect(code, pasted: true) }
    }

    private func approve(_ review: DeviceLinkReview) {
        busy = true
        flow.problem = nil
        Task {
            defer { busy = false }
            do {
                try await model.approveDeviceLink(review) { flow.approved() }
            } catch {
                flow.problem = DeviceLinkWords.problem(error, describe: describe)
            }
        }
    }
}
