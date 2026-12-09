import SwiftUI

/// Private bridges in Agents (ADR 0058 §5.1, layer 7): every bridge of the
/// account, on a Mac or under systemd on a Linux machine, with its state,
/// the Sentinel it attaches to and the services its grant lists; «Pause»
/// and «Revoke…» at once, with nothing asked, and «Resume» with Face ID,
/// as any agent. Adding services happens where the bridge runs (the Mac
/// app, or `klav-bridge expose`), never from here.
struct BridgesSection: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        let bridges = model.bridgeList?.bridges ?? []
        if !bridges.isEmpty || model.bridgeProblem != nil {
            SectionLabel("Private bridges").padding(.top, 28).padding(.bottom, 6)
            Text(verbatim: BridgeListWords.note)
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.bottom, 10)
            if let problem = model.bridgeProblem { Notice(text: problem).padding(.bottom, 10) }
            if !bridges.isEmpty {
                FieldBlock {
                    ForEach(Array(bridges.enumerated()), id: \.element.id) { index, bridge in
                        if index > 0 { Rule() }
                        BridgeItemRow(bridge: bridge)
                    }
                }
            }
        }
    }
}

/// One bridge: its name and ID, its state, its Sentinel and its services,
/// then «Pause» or «Resume», and «Revoke…».
private struct BridgeItemRow: View {
    @EnvironmentObject private var model: AppModel
    let bridge: BridgeInfo
    @State private var busy = false
    @State private var problem: String?
    @State private var confirmingRevoke = false

    private var stateColor: Color {
        switch bridge.state {
        case .active, .paused: return Palette.cobalto
        case .revoked, .denied: return Palette.rojo
        case .pending: return Palette.gris
        }
    }

    private var name: String { AgentText.line(bridge.name, max: 40) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    (Text(verbatim: name).font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                        + Text(verbatim: "  " + AgentText.idPrefix(bridge.id)).font(.mono(12)).foregroundStyle(Palette.gris))
                        .fixedSize(horizontal: false, vertical: true)
                    Text(verbatim: BridgeListWords.proxy(bridge))
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    Text(verbatim: BridgeListWords.targets(bridge))
                        .font(.mono(12)).foregroundStyle(bridge.targets.isEmpty ? Palette.gris : Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Tag(text: BridgeListWords.state(bridge.state), color: stateColor)
            }
            actions
            if let problem { Notice(text: problem) }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 12)
        .confirmationDialog(BridgeListWords.revokeTitle(bridge.name), isPresented: $confirmingRevoke,
                            titleVisibility: .visible) {
            Button("Revoke", role: .destructive) { Task { await revoke() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: BridgeListWords.revokeMessage)
        }
    }

    @ViewBuilder
    private var actions: some View {
        if bridge.state != .revoked && bridge.state != .denied {
            HStack(spacing: 10) {
                if bridge.state == .paused {
                    ResumeButton(agentId: bridge.id, problem: $problem)
                } else if bridge.state == .active {
                    Button(busy ? String(localized: "Pausing…") : String(localized: "Pause")) {
                        Task { await pause() }
                    }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .disabled(busy)
                    .accessibilityLabel(Text("Pause \(name)"))
                }
                Button("Revoke…") { confirmingRevoke = true }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                    .fixedSize()
                    .disabled(busy)
                    .accessibilityLabel(Text("Revoke \(name)"))
                    .accessibilityIdentifier("bridge-revoke")
            }
        }
    }

    private func pause() async {
        busy = true
        problem = nil
        do { try await model.pauseBridge(bridge) } catch { problem = describe(error) }
        busy = false
    }

    private func revoke() async {
        busy = true
        problem = nil
        do { try await model.revokeBridge(bridge) } catch { problem = describe(error) }
        busy = false
    }
}
