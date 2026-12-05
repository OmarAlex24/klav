import SwiftUI

extension ProxyCredentialRowInfo: Identifiable {
    public var id: String { itemId }
}

/// What «Revoke…» in Sentinel › Credentials says (`klav proxy revoke`).
enum RevokeCredentialWords {
    /// The credential: its title, or the start of its ID when this Mac no
    /// longer sees the item (klavd still finds it by ID in the grant).
    static func name(_ row: ProxyCredentialRowInfo) -> String {
        row.title.isEmpty ? String(localized: "item \(AgentText.idPrefix(row.itemId))") : AgentText.line(row.title, max: 64)
    }

    /// What a revocation that didn't finish left, and what finishes it:
    /// running it again re-issues the grants that still name the item.
    static func unfinished(_ report: ProxyGrantReportInfo) -> String {
        var parts: [String] = []
        if let failed = report.failed { parts.append(AgentText.line(failed, max: 300)) }
        parts.append(contentsOf: report.notRegranted.map { AgentText.line($0, max: 200) })
        let why = parts.joined(separator: " ")
        return report.granted
            ? String(localized: "Revoked, but not finished: \(why) Revoke it again to finish.")
            : String(localized: "Not revoked: \(why) Nothing changed. Try again.")
    }
}

extension MacModel {
    /// «Revoke…» on a row of Sentinel › Credentials: its sheet, over the
    /// window. Nothing while another sheet is open.
    func revokeFromSentinel(_ row: ProxyCredentialRowInfo) {
        guard canChangeItems, !sheetOpen else { return }
        revokingCredential = row
    }

    /// Revokes the credential, once the person confirmed it: klavd takes
    /// the item out of the proxy's grant, changes the item's key and
    /// re-issues the grants of the agents that still hold it, after Touch
    /// ID, or the master password over the sheet. A finished one closes
    /// the sheet and says so; `done` gets the report either way.
    func revokeCredential(_ row: ProxyCredentialRowInfo,
                          done: @escaping @MainActor (ProxyGrantReportInfo) -> Void = { _ in }) async throws {
        let item = row.itemId, name = RevokeCredentialWords.name(row)
        try await withPresenceResult(String(localized: "Revoke “\(name)” from Sentinel"),
                                     host: .revokeCredentialSheet) { (engine: MacEngine, password: String?) throws -> ProxyGrantReportInfo in
            if let password { return try engine.proxyRevokeWithPassword(itemId: item, password: password) }
            return try engine.proxyRevoke(itemId: item)
        } done: { [weak self] report in
            guard let self else { return }
            if report.complete {
                if self.revokingCredential?.itemId == item { self.revokingCredential = nil }
                self.show(Toast(text: String(localized: "Revoked “\(name)” from Sentinel.")))
            }
            done(report)
            // What Sentinel holds and the sandboxes, read again now.
            Task {
                await self.loadCloudProxy()
                await self.loadSandboxes(maxAge: 0)
            }
        }
    }
}

/// «Revoke…» (ADR 0036 §2): the credential with its profile, host and
/// tunnel hosts, what revoking does, and «Revoke» in red. klavd asks for
/// Touch ID; without it, the master password shows over this sheet.
struct RevokeProxyCredentialSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    let row: ProxyCredentialRowInfo

    @State private var busy = false
    @State private var problem: String?

    private var name: String { RevokeCredentialWords.name(row) }

    /// The issuers whose sandboxes use its profile: they lose it too.
    private var issuers: [String] {
        model.credentialProxy.map { ShareWords.issuers(of: row, in: $0) } ?? []
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Title("Revoke “\(name)” from Sentinel?", size: 20)
            let detail = ShareWords.detail(row)
            if !detail.isEmpty {
                Text(verbatim: detail)
                    .font(.mono(11)).foregroundStyle(Palette.gris)
                    .lineLimit(1).truncationMode(.middle)
                    .padding(.top, 6)
            }
            if !row.tunnelHosts.isEmpty { TunnelHostsLine(hosts: row.tunnelHosts).padding(.top, 4) }

            SectionLabel("What revoking does").padding(.top, 20).padding(.bottom, 10)
            VStack(alignment: .leading, spacing: 8) {
                PointLine("Sentinel loses access to it right away.")
                PointLine("Klav rotates its encryption key, so the key Sentinel held no longer opens it.")
                PointLine("Agents that still hold it get their grants re-issued with the new key.")
                if let profile = row.profile, !issuers.isEmpty {
                    PointLine(String(localized: "Sandboxes from \(issuers.joined(separator: ", ")) can’t use \(profile) until you allow a credential for it again."))
                }
            }
            Text("The value itself doesn’t change at the provider. Rotate it there too if it may have leaked.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 12)

            if let problem { Notice(text: problem).padding(.top, 14) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(busy ? model.waitingForPresence : String(localized: "Revoke")) { Task { await revoke() } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .disabled(busy)
            }
            .padding(.top, 18)
        }
        .padding(24)
        .frame(width: 460, alignment: .leading)
        .background(Palette.papel)
        // macOS shows no second sheet from the window under this one.
        .sheet(item: model.passwordPromptHere(.revokeCredentialSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .revokeCredentialSheet) }
    }

    private func revoke() async {
        busy = true
        problem = nil
        defer { busy = false }
        do {
            // A finished one closes the sheet (`revokeCredential`).
            try await model.revokeCredential(row) { report in
                if !report.complete { problem = RevokeCredentialWords.unfinished(report) }
            }
        } catch is CancellationError {
        } catch KlavError.Locked {
            model.refresh()
        } catch KlavError.NotSupported {
            problem = String(localized: "Klav’s background service is too old to revoke a credential here. Update Klav, or run klav proxy revoke in the terminal.")
        } catch {
            problem = describe(error)
        }
    }
}
