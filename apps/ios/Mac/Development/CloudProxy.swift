import SwiftUI

// Klav Cloud Sentinel, Klav Cloud's hosted proxy (ADR 0051 §6.1, §6.3,
// §4.4; ADR 0055 §1), in Sentinel › Setup: the row when the
// account uses it (attested, its version and commit, the PCRs on
// «Details»), the red row when it couldn't be verified (with «Stop using
// it», and «Set it up again» when it lost its keys), and «Use Klav Cloud
// Sentinel» for an entitled account. While the account has no Sentinel,
// Setup's step 1 offers it instead (`SentinelChoice`, `CloudOffer`).
// Every check runs in `klav-client` through klavd; this only shows the
// answer.
//
// The proxy on this Mac (Q5 (a)) stays as it is: its row and its Start and
// Stop come right after, and it keeps serving this Mac's local agents.

// The reads (`loadCredentialProxy`, `loadCloudProxy`) are in
// PaneReads.swift, with the other panes' (docs/macos.md §14).
extension MacModel {
    /// The account has no Sentinel: its setting says none or, before that
    /// is read, the sandboxes' list names no proxy and nothing is wrong.
    var sentinelNotSetUp: Bool {
        if let credentialProxy { return credentialProxy.mode == .none }
        return sandboxBoard?.noProxy ?? false
    }

    /// Setup still has a step for the person: no Sentinel yet, or a
    /// Sentinel with no sandbox issuer. Before the account's proxy is read,
    /// only what `sentinelNotSetUp` knows, so a finished setup never shows
    /// the agent's prompt while it loads.
    var sentinelSetupUnfinished: Bool {
        if let credentialProxy { return credentialProxy.mode == .none || credentialProxy.issuers.isEmpty }
        return sentinelNotSetUp
    }

    /// «Use Klav Cloud Sentinel», «Stop using it» or «Set it up again»:
    /// Touch ID in klavd, or the master password here.
    func actOnCloudProxy(_ action: HostedProxyAction) async {
        guard !cloudProxyBusy else { return }
        let epoch = paneEpoch
        cloudProxyBusyAction = action
        defer { if epoch == paneEpoch { cloudProxyBusyAction = nil } }
        do {
            // Keep the action in flight through a master password retry.
            let outcome = try await presenceResult(CloudProxyWords.reasonFor(action)) { engine, password in
                try engine.hostedProxyActWithPassword(action: action, password: password)
            }
            guard epoch == paneEpoch else { return }
            // The account's proxy changed with it: the panes read it again.
            invalidate(PaneRead.proxyStatus)
            cloudProxy = outcome.info
            cloudProxyNotes = CloudProxyWords.notes(outcome)
            cloudProxyProblem = nil
            Task { await self.loadSandboxes(maxAge: 0) }
        } catch is CancellationError {
        } catch {
            if epoch == paneEpoch { cloudProxyProblem = describe(error) }
        }
    }
}

/// The row, in Sentinel › Setup.
struct CloudProxyRow: View {
    @EnvironmentObject private var model: MacModel
    @State private var details = false

    var body: some View {
        // With nothing to show the stack has no size, and the parents use
        // no spacing: the gap above comes only with content.
        VStack(alignment: .leading, spacing: 0) {
            if let info = model.cloudProxy {
                content(info).padding(.top, 12)
            } else if let problem = model.cloudProxyProblem {
                Notice(text: problem).padding(.top, 12)
            }
        }
        // One read stands for a while (the enclave limits attestations),
        // whichever pane asks; «Check again» reads it now.
        .task(id: model.paneReadKey(.credentialProxy)) { await model.loadCredentialProxy() }
    }

    @ViewBuilder
    private func content(_ info: HostedProxyInfo) -> some View {
        if info.needsAttention {
            red(info)
        } else if let line = CloudProxyWords.headline(info) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("Klav Cloud Sentinel").font(.ui(12)).foregroundStyle(Palette.gris)
                    Text(verbatim: line)
                        .font(.ui(12.5))
                        .foregroundStyle(info.state == .verified ? Palette.cobalto : Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    actions(info)
                }
                CloudProxyProgress(action: model.cloudProxyBusyAction)
                if info.state == .notUsed {
                    Text(verbatim: CloudProxyWords.useNote(replacesOwn: info.replacesOwn))
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if info.state == .verified { CloudTrafficRow().padding(.top, 6) }
                if details, info.state == .verified { detailLines(info) }
                footer
            }
        }
    }

    @ViewBuilder
    private func actions(_ info: HostedProxyInfo) -> some View {
        switch info.state {
        case .verified:
            SmallAction(title: details ? "Hide details" : "Details") { details.toggle() }.fixedSize()
            SmallAction(title: "Stop using it") { Task { await model.actOnCloudProxy(.stop) } }
                .disabled(model.cloudProxyBusy).fixedSize()
        case .notUsed:
            SmallAction(title: "Use Klav Cloud Sentinel") { Task { await model.actOnCloudProxy(.use) } }
                .disabled(model.cloudProxyBusy).fixedSize()
        case .unreachable:
            SmallAction(title: "Check again") { Task { await model.loadCloudProxy() } }.fixedSize()
        default:
            EmptyView()
        }
    }

    private func red(_ info: HostedProxyInfo) -> some View {
        HStack(alignment: .top, spacing: 0) {
            Rectangle().fill(Palette.rojo).frame(width: 2)
            VStack(alignment: .leading, spacing: 6) {
                Text("Klav Cloud Sentinel").font(.ui(15, .semibold)).foregroundStyle(Palette.rojo)
                if let line = CloudProxyWords.headline(info) {
                    Text(verbatim: line).font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let reason = CloudProxyWords.reason(info) {
                    Text(verbatim: reason).font(.ui(12.5)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(verbatim: CloudProxyWords.keeps).font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 8) {
                    SmallAction(title: "Stop using it") { Task { await model.actOnCloudProxy(.stop) } }
                        .disabled(model.cloudProxyBusy).fixedSize()
                    if info.state == .lostKeys || info.state == .revoked {
                        SmallAction(title: "Set it up again") { Task { await model.actOnCloudProxy(.reset) } }
                            .disabled(model.cloudProxyBusy).fixedSize()
                    }
                }
                .padding(.top, 4)
                CloudProxyProgress(action: model.cloudProxyBusyAction)
                footer
            }
            .padding(14)
            Spacer(minLength: 0)
        }
        .background(Palette.niebla)
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .crossCorners()
    }

    private func detailLines(_ info: HostedProxyInfo) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            if let commit = info.commit { line("Commit", commit) }
            if let seq = info.manifestSeq { line("Manifest", "deploy/nitro/manifests/\(seq).json") }
            if let pcr0 = info.pcr0 { line("PCR0", pcr0) }
            if let pcr1 = info.pcr1 { line("PCR1", pcr1) }
            if let pcr2 = info.pcr2 { line("PCR2", pcr2) }
            if let channel = info.channel { line("Channel", channel) }
        }
        .padding(.leading, 2)
    }

    private func line(_ label: LocalizedStringKey, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).font(.ui(11.5)).foregroundStyle(Palette.gris).frame(width: 64, alignment: .leading)
            Text(verbatim: value).font(.mono(11)).foregroundStyle(Palette.tinta)
                .textSelection(.enabled).lineLimit(1).truncationMode(.middle)
        }
    }

    @ViewBuilder
    private var footer: some View {
        ForEach(model.cloudProxyNotes, id: \.self) { note in
            Notice(text: note, tone: .info)
        }
        if let problem = model.cloudProxyProblem { Notice(text: problem) }
    }
}

/// Refresh uses the same coalesced read as Setup. The timer only ages the
/// local report and cannot consume another attestation.
struct CloudTrafficRow: View {
    @EnvironmentObject private var model: MacModel
    @State private var checking = false

    var body: some View {
        if let proxy = model.credentialProxy, proxy.mode == .klav,
           let info = model.cloudProxy, info.state == .verified, info.agentId == proxy.agentId {
            TimelineView(.periodic(from: .now, by: 15)) { tick in
                let cache = model.credentialProxyCache
                let fresh = cache.landed && model.cloudProxyProblem == nil &&
                    cache.isFresh(maxAge: PaneRead.credentialProxy.maxAge, now: tick.date)
                let meter = CloudTraffic(info, agent: proxy.agentId, fresh: fresh,
                                         now: Int64(tick.date.timeIntervalSince1970 * 1000))
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("Daily cloud traffic").font(.ui(12, .medium))
                        Spacer(minLength: 6)
                        SmallAction(title: checking ? "Checking…" : "Check again") {
                            checking = true
                            Task {
                                defer { checking = false }
                                await model.loadCredentialProxy(force: true)
                            }
                        }.disabled(checking || model.cloudProxyBusy).fixedSize()
                    }
                    CloudTrafficReading(meter: meter)
                }
                .font(.ui(12)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
