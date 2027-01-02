import SwiftUI

/// Sentinel › Sandboxes on the iPhone (ADR 0036 E2, E4), as the Mac shows
/// them: a security problem apart from the warnings, revocations the server
/// didn't register and theft signals in red above everything, then the live
/// ones with «Revoke» and «Revoke all…», and those that ended, folded.
/// Revoking only takes access away, so it asks no Face ID (E2.3).
struct SentinelSandboxesView: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @State private var showEnded = false
    @State private var revokingAll: RevokeAllScope?

    var body: some View {
        // Ages grow while the screen is open, without reading again.
        TimelineView(.periodic(from: .now, by: 30)) { tick in
            let board = sentinel.board(now: Int64(tick.date.timeIntervalSince1970 * 1000))
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Title("Sandboxes")
                    if let integrity = sentinel.sandboxIntegrity {
                        SandboxSecurityBlock(text: integrity.text, detail: integrity.detail, command: integrity.command)
                            .padding(.top, 16)
                    }
                    ForEach(sentinel.unregistered) { check in
                        UnregisteredBlock(check: check).padding(.top, 16)
                    }
                    if let board { content(board) }
                    if let problem = sentinel.sandboxProblem { Notice(text: problem).padding(.top, 16) }
                    if let notice = sentinel.shownNotice {
                        Notice(text: notice.text, tone: notice.error ? .error : .info).padding(.top, 16)
                    }
                    if let board {
                        if board.showsList { list(board) }
                        source(board).padding(.top, 24)
                    } else if sentinel.sandboxProblem == nil, sentinel.sandboxIntegrity == nil {
                        FirstSandboxRead().padding(.top, 40)
                    } else {
                        Button("Read again") { Task { await sentinel.loadSandboxes() } }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .disabled(sentinel.readingSandboxes)
                            .padding(.top, 14)
                    }
                }
                .padding(.horizontal, 20)
                .padding(.top, 20)
                .padding(.bottom, 40)
            }
        }
        .refreshable { await sentinel.loadSandboxes() }
        .task {
            // Each read syncs and verifies the log: once a minute is enough
            // for the proxy's quiet to be judged again.
            while !Task.isCancelled {
                await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge)
                try? await Task.sleep(for: .seconds(60))
            }
        }
        .sheet(item: $revokingAll) { scope in
            RevokeAllSheet(scope: scope).environmentObject(sentinel)
        }
    }

    /// What is above the list: the flag, the pause, a heartbeat the server
    /// held back and the warnings.
    @ViewBuilder
    private func content(_ board: SandboxBoard) -> some View {
        if let security = board.security {
            SandboxSecurityBlock(text: SandboxWords.security(security, everyProxy: board.everyProxysRows), detail: nil,
                                 command: { if case .preferencesByAgent = security { true } else { false } }())
                .padding(.top, 16)
        }
        if let proxy = board.proxy, proxy.noSigns == .rollback {
            SandboxSecurityBlock(text: SandboxWords.heartbeat(proxy, paused: board.paused, now: board.now,
                                                              readMs: board.readMs, stale: board.stale).0,
                                 detail: nil, command: false)
                .padding(.top, 16)
        }
        if board.paused {
            HStack(spacing: 10) {
                IconView(icon: .pause).foregroundStyle(Palette.cobalto)
                Text("Agents are paused: no sandbox can use the proxy.")
                    .font(.ui(14, .medium, relativeTo: .subheadline)).foregroundStyle(Palette.cobalto)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .padding(12)
            .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
            .padding(.top, 16)
        }
        ForEach(board.warnings, id: \.self) { warning in
            Notice(text: AgentText.line(warning, max: 300), tone: .info).padding(.top, 12)
        }
    }

    @ViewBuilder
    private func list(_ board: SandboxBoard) -> some View {
        if !board.thefts.isEmpty {
            SectionLabel("Theft signals").padding(.top, 28).padding(.bottom, 10)
            VStack(spacing: 12) {
                ForEach(board.thefts, id: \.sandboxId) { TheftBlock(sandbox: $0, now: board.now) }
            }
        }
        if board.everyProxysRows {
            SectionLabel("Active sandboxes (all proxies)").padding(.top, 28).padding(.bottom, 10)
        } else {
            SectionLabel("Active sandboxes").padding(.top, 28).padding(.bottom, 10)
        }
        if board.live.isEmpty {
            Text("No sandbox is connected. Start one in the app where you open your projects.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            rows(board.live, board)
            if !board.revokeAll.isEmpty, let proxy = board.proxy {
                Button("Revoke all…") { revokingAll = RevokeAllScope(proxyId: proxy.agentId, covered: board.revokeAll) }
                    .buttonStyle(SecondaryButtonStyle(danger: true))
                    .padding(.top, 14)
                    .accessibilityIdentifier("sandboxes-revoke-all")
            }
        }
        if !board.ended.isEmpty {
            Button { showEnded.toggle() } label: {
                HStack(spacing: 8) {
                    IconView(icon: .back, size: 12).rotationEffect(.degrees(showEnded ? -90 : 180))
                        .foregroundStyle(Palette.gris)
                    SectionLabel("Ended in the last 24 h (\(Int64(board.ended.count)))")
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(showEnded ? Text("Shown") : Text("Hidden"))
            .padding(.top, 20)
            if showEnded { rows(board.ended, board) }
        }
    }

    private func rows(_ list: [SandboxInfo], _ board: SandboxBoard) -> some View {
        FieldBlock {
            ForEach(Array(list.enumerated()), id: \.element.sandboxId) { index, sandbox in
                if index > 0 { Rule() }
                SandboxRow(sandbox: sandbox, board: board)
            }
        }
    }

    private func source(_ board: SandboxBoard) -> some View {
        Text(verbatim: String(localized: "From the verified log, up to event #\(Int64(board.list.verifiedEvents)).")
             + " " + SandboxWords.read(board.readMs, now: board.now))
            .font(.ui(12, relativeTo: .caption)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Waiting for the list with nothing to show yet. Each read verifies the
/// account's whole activity log, and the first one on an iPhone downloads
/// it, so a wait that isn't short says what Klav is doing.
private struct FirstSandboxRead: View {
    @State private var slow = false

    var body: some View {
        VStack(spacing: 16) {
            ProgressView()
            if slow {
                Text("Klav is checking your account’s activity log before it shows your sandboxes. The first time on this iPhone can take a couple of minutes: keep Klav open.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 360)
                    .accessibilityIdentifier("sandboxes-first-read")
            }
        }
        .frame(maxWidth: .infinity)
        .task {
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { slow = true }
        }
    }
}

extension RevokeAllScope: Identifiable {
    var id: String { proxyId }
}

/// A sandbox's label in quotes, as the issuer's words (T136), with the start
/// of its ID. The provider its start names is the issuer's word too.
private struct SandboxName: View {
    let sandbox: SandboxInfo

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            NameAndID(name: SandboxWords.quoted(sandbox.label), id: sandbox.sandboxId)
            if let provider = SandboxProvider.infer(label: sandbox.label) {
                HStack(spacing: 6) {
                    IconView(icon: provider.icon, size: 12)
                    Text(verbatim: SandboxWords.provider(provider)).font(.ui(13, relativeTo: .footnote))
                }
                .foregroundStyle(Palette.gris)
            } else {
                Text("according to the issuer").font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

private struct SandboxRow: View {
    @EnvironmentObject private var sentinel: SentinelModel
    let sandbox: SandboxInfo
    let board: SandboxBoard
    @State private var busy = false
    @State private var confirming = false

    var body: some View {
        let (state, note, tone) = SandboxWords.state(sandbox, paused: board.paused, now: board.now)
        let live = SandboxBoard.isLive(sandbox)
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 10) {
                SandboxName(sandbox: sandbox)
                Spacer(minLength: 8)
                Tag(text: live && board.paused ? String(localized: "Paused") : state,
                    color: live && board.paused ? Palette.cobalto : tone.color)
            }
            Text(verbatim: SandboxWords.profiles(sandbox))
                .font(.mono(12)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            if let attached = SandboxWords.attached(sandbox) {
                Text(verbatim: attached).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.cobalto)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: SandboxWords.issuer(sandbox))
                if live { Text(verbatim: SandboxWords.expiry(sandbox, now: board.now)) }
                if let connection = SandboxWords.connection(sandbox, proxy: board.proxy, paused: board.paused,
                                                            now: board.now, readMs: board.readMs, stale: board.stale) {
                    Text(verbatim: connection)
                }
                if let note { Text(verbatim: note) }
            }
            .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            if SandboxBoard.revocable(sandbox) {
                Button(busy ? String(localized: "Revoking…") : String(localized: "Revoke")) { confirming = true }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                    .fixedSize()
                    .disabled(busy)
                    .padding(.top, 4)
                    .accessibilityLabel(Text("Revoke \(SandboxWords.quoted(sandbox.label))"))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 14)
        .confirmationDialog(SandboxRequestWords.stopTitle, isPresented: $confirming, titleVisibility: .visible) {
            Button("Revoke", role: .destructive) { Task { await revoke() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: SandboxRequestWords.stopQuestion)
        }
    }

    private func revoke() async {
        busy = true
        do {
            try await sentinel.revokeSandbox(proxyId: sandbox.proxyId, sandboxId: sandbox.sandboxId, label: sandbox.label)
        } catch {
            sentinel.say(SandboxWords.failure(error), error: true)
        }
        busy = false
    }
}

/// A security problem, above everything, in red: the list's flag, a read
/// that failed its checks, or a heartbeat that went back.
private struct SandboxSecurityBlock: View {
    let text: String
    let detail: String?
    let command: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Security problem").font(.ui(16, .semibold)).foregroundStyle(Palette.rojo)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: text)
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            if let detail {
                Text("What the check said (in English):")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                Text(verbatim: detail).font(.mono(12)).foregroundStyle(Palette.tinta).textSelection(.enabled)
            }
            if command {
                Text("Choose your proxy again in the terminal of your computer:")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                Text(verbatim: SandboxWords.chooseProxy).font(.mono(12)).foregroundStyle(Palette.tinta).textSelection(.enabled)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .redBlock(filled: true)
    }
}

private extension View {
    /// The red outline of what can't be missed.
    func redBlock(filled: Bool = false) -> some View {
        frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(filled ? Palette.niebla : Palette.papel)
            .overlay(alignment: .leading) { Rectangle().fill(Palette.rojo).frame(width: 2) }
            .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
            .crossCorners()
            .accessibilityElement(children: .contain)
    }
}

/// «The server didn’t register your revocation» (ADR 0036 E3.3).
private struct UnregisteredBlock: View {
    @EnvironmentObject private var sentinel: SentinelModel
    let check: RevocationCheck
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("The server didn’t register your revocation")
                .font(.ui(16, .semibold)).foregroundStyle(Palette.rojo)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: SandboxWords.unregistered(check))
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            Button(busy ? String(localized: "Revoking…") : String(localized: "Revoke again")) { Task { await again() } }
                .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                .disabled(busy)
                .padding(.top, 2)
        }
        .fixedSize(horizontal: false, vertical: true)
        .redBlock()
    }

    private func again() async {
        busy = true
        do { try await sentinel.revokeAgain(check) } catch { sentinel.say(SandboxWords.failure(error), error: true) }
        busy = false
    }
}

/// A theft signal (ADR 0036 E2.1), in red until «Got it»: never hidden.
private struct TheftBlock: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var sentinel: SentinelModel
    let sandbox: SandboxInfo
    let now: Int64
    @State private var pausing = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Theft signal").font(.ui(16, .semibold)).foregroundStyle(Palette.rojo)
                .accessibilityAddTraits(.isHeader)
            SandboxName(sandbox: sandbox)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: SandboxWords.issuer(sandbox))
                if let ended = sandbox.endedMs {
                    Text(verbatim: String(localized: "Ended \(SandboxWords.ago(now - ended))"))
                }
            }
            .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            Text(verbatim: SandboxWords.theft)
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            Flow(spacing: 8) {
                // Cuts its other sandboxes too, and asks nothing (E2.2).
                Button(pausing ? String(localized: "Pausing…") : String(localized: "Pause the issuer")) { Task { await pause() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .disabled(pausing)
                Button("Got it") { sentinel.gotIt(theft: sandbox.sandboxId) }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.top, 2)
            if let problem { Notice(text: problem) }
        }
        .fixedSize(horizontal: false, vertical: true)
        .redBlock()
    }

    private func pause() async {
        pausing = true
        problem = nil
        do { try await model.pauseAgents(agentId: sandbox.issuerId, minutes: nil) } catch { problem = describe(error) }
        pausing = false
    }
}

/// «Revoke all…»: how many, whose, and that issuers can start others.
private struct RevokeAllSheet: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss
    let scope: RevokeAllScope
    @State private var busy = false
    @State private var problem: String?

    private var covered: [SandboxInfo] { scope.covered ?? [] }

    /// Each issuer once, in the list's order.
    private var issuers: [SandboxInfo] {
        var seen = Set<String>()
        return covered.filter { seen.insert($0.issuerId).inserted }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Title(covered.count == 1 ? String(localized: "Revoke 1 sandbox?")
                                         : String(localized: "Revoke \(Int64(covered.count)) sandboxes?"), size: 22)
                Text("Every sandbox of your proxy issued so far gets no access from its next call: the conversations working in them stop. Nothing asks for \(Biometry.name), and there is no undo.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 10)
                Text("Their issuers can start others. To stop that, pause agents, or remove the issuer:")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 14)
                FieldBlock {
                    ForEach(Array(issuers.enumerated()), id: \.element.issuerId) { index, sandbox in
                        if index > 0 { Rule() }
                        Text(verbatim: SandboxWords.issuer(sandbox))
                            .font(.ui(15)).foregroundStyle(Palette.tinta)
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                            .padding(.horizontal, 12)
                    }
                }
                .padding(.top, 10)
                if let problem { Notice(text: problem).padding(.top, 16) }
                VStack(spacing: 10) {
                    Button(busy ? String(localized: "Revoking…") : String(localized: "Revoke all")) { Task { await revoke() } }
                        .buttonStyle(SecondaryButtonStyle(danger: true))
                        .accessibilityIdentifier("sandboxes-revoke-all-confirm")
                    Button("Cancel") { dismiss() }
                        .buttonStyle(SecondaryButtonStyle())
                }
                .disabled(busy)
                .padding(.top, 24)
            }
            .padding(24)
        }
        .background(Palette.papel)
        .interactiveDismissDisabled(busy)
    }

    private func revoke() async {
        busy = true
        problem = nil
        do {
            try await sentinel.revokeAll(proxyId: scope.proxyId)
            dismiss()
        } catch {
            problem = SandboxWords.failure(error)
        }
        busy = false
    }
}
