import Foundation
import SwiftUI

// Development › Sandboxes on the Mac: reading the list from `klavd` and
// revoking. The list as the person reads it and its words are shared with
// the iPhone (`Shared/App/SandboxBoard.swift`).

extension MacModel {
    var nowMs: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// The pane's list, as the board reads it; nil until `klavd` answered,
    /// and after a read that failed its checks.
    var sandboxBoard: SandboxBoard? { sandboxBoard(now: nowMs) }

    func sandboxBoard(now: Int64) -> SandboxBoard? {
        sandboxList.map {
            SandboxBoard(list: $0, now: now, readMs: sandboxListReadMs, everyonePaused: everyonePaused != nil,
                         seenThefts: seenThefts, stale: sandboxProblem != nil)
        }
    }

    /// Theft signals not answered yet: in the menu bar, in red, whatever
    /// else is shown (ADR 0036 E4).
    var shownThefts: [SandboxInfo] { sandboxBoard?.thefts ?? [] }

    /// Revocations a read after the answer didn't find in the log.
    var unregisteredRevocations: [RevocationCheck] { revocationChecks.filter(\.missed) }

    /// Reads the list from `klavd`, unless it was read less than `maxAge`
    /// seconds ago. Each read syncs and verifies the log, so the menu bar
    /// reads it at most every 5 minutes.
    ///
    /// With `maxAge` 0 the caller needs a read that starts now: if one is
    /// already running (it may have the list from before a revocation), it
    /// waits for it and reads again. Otherwise a running read is enough.
    func loadSandboxes(maxAge: TimeInterval) async {
        let wanted = sandboxReadsStarted + 1
        while true {
            guard phase == .unlocked, !accountDeleted else { return }
            if sandboxReadsDone >= wanted { return }
            if let running = sandboxRead {
                guard maxAge == 0 else { return }
                await running.value
                continue
            }
            guard maxAge == 0 || Date().timeIntervalSince(sandboxesReadAt) >= maxAge else { return }
            sandboxReadsStarted += 1
            let number = sandboxReadsStarted
            let read = Task { @MainActor in
                await self.readSandboxes(number: number)
                self.sandboxReadsDone = number
                self.sandboxRead = nil
            }
            sandboxRead = read
            await read.value
            return
        }
    }

    /// One read. A plain failure keeps the last list and says why; one that
    /// failed its checks drops it, so nothing old reads as current.
    private func readSandboxes(number: Int) async {
        let started = nowMs
        let epoch = sandboxEpoch
        // Signed out or the account deleted while it read: nothing lands.
        var current: Bool { epoch == sandboxEpoch && phase == .unlocked && !accountDeleted }
        do {
            let answer = try await run { try $0.sandboxListChecked(allProxies: false) }
            #if DEBUG
            if let hold = sandboxReadHold {
                sandboxReadHold = nil
                await hold()
            }
            #endif
            guard current else { return }
            let list: SandboxListInfo
            switch answer {
            case .listed(let listed):
                list = listed
            case .refused(let check, let message):
                dropSandboxes(SandboxWords.integrity(check, message: message))
                sandboxesReadAt = Date()
                return
            }
            if let notice = sandboxNotice, notice.fingerprint != SandboxNotice.fingerprint(list) {
                sandboxNotice = nil
            }
            sandboxList = list
            sandboxListReadMs = started
            sandboxProblem = nil
            sandboxIntegrity = nil
            judgeRevocations(list, read: number)
            pruneSeenThefts(list)
        } catch KlavError.Locked {
            refresh()
        } catch {
            guard current else { return }
            if let integrity = SandboxWords.integrity(error) {
                dropSandboxes(integrity)
            } else {
                sandboxProblem = describe(error)
            }
        }
        sandboxesReadAt = Date()
    }

    /// A read that failed its checks drops the list, so nothing old reads
    /// as current, and says why.
    private func dropSandboxes(_ integrity: SandboxIntegrity) {
        sandboxList = nil
        sandboxProblem = nil
        sandboxNotice = nil
        sandboxIntegrity = integrity
    }

    /// Each revocation waiting, as this read has it (`judged`).
    private func judgeRevocations(_ list: SandboxListInfo, read: Int) {
        revocationChecks = revocationChecks.judged(by: list, read: read)
    }

    /// «Revoke»: signed by `klavd` with the account, without Touch ID
    /// (E2.3). Says what the server answered, then reads the list again.
    func revokeSandbox(_ s: SandboxInfo) async throws -> String {
        try await revokeSandbox(proxyId: s.proxyId, sandboxId: s.sandboxId, label: s.label)
    }

    func revokeSandbox(proxyId: String, sandboxId: String, label: String) async throws -> String {
        sandboxNotice = nil
        let outcome = try await run { try $0.revokeSandbox(proxyId: proxyId, sandboxId: sandboxId) }
        let check = expectInLog(outcome, proxyId: proxyId, label: label)
        await loadSandboxes(maxAge: 0)
        return say(SandboxWords.revoked(outcome), about: check)
    }

    /// «Revoke all»: every sandbox of the account's proxy issued so far.
    func revokeAllSandboxes(proxyId: String) async throws -> String {
        sandboxNotice = nil
        let outcome = try await run { try $0.revokeAllSandboxes(proxyId: proxyId) }
        let check = expectInLog(outcome, proxyId: proxyId, label: "")
        await loadSandboxes(maxAge: 0)
        return say(SandboxWords.revoked(outcome), about: check)
    }

    /// What «Revoke all» signs for: the proxy a «Revoke again» names, or
    /// the list's. The sandboxes it covers only when the list on screen is
    /// that proxy's and has some; otherwise the sheet says it can't tell
    /// how many, and still revokes (E3.3: revoking only takes access away).
    var revokeAllScope: RevokeAllScope? {
        let board = sandboxBoard
        guard let proxyId = revokeAllFor ?? board?.proxy?.agentId else { return nil }
        guard let board, board.proxy?.agentId == proxyId, !board.revokeAll.isEmpty else {
            return RevokeAllScope(proxyId: proxyId, covered: nil)
        }
        return RevokeAllScope(proxyId: proxyId, covered: board.revokeAll)
    }

    /// «Revoke all» in its sheet.
    func confirmRevokeAll() async throws -> String {
        guard let scope = revokeAllScope else { throw KlavError.NotFound(message: "proxy") }
        return try await revokeAllSandboxes(proxyId: scope.proxyId)
    }

    /// «Revoke again» on a revocation the log didn't show. The check stays
    /// until a new answer replaces it (`expectInLog`, same proxy and
    /// scope), and the new one stays red until a read shows it: a failure,
    /// «not applied» or an answer that covers nothing leaves the red block
    /// where it was. With `all` it opens «Revoke all» for the check's
    /// proxy (sandboxes issued since are covered too); nil then.
    func revokeAgain(_ check: RevocationCheck) async throws -> String? {
        if check.scope == RevocationCheck.all {
            revokeAllFor = check.proxyId
            revokingAllSandboxes = true
            return nil
        }
        return try await revokeSandbox(proxyId: check.proxyId, sandboxId: check.scope, label: check.label)
    }

    @discardableResult
    private func expectInLog(_ outcome: SandboxRevokeInfo, proxyId: String, label: String) -> RevocationCheck? {
        revocationChecks.expect(outcome, proxyId: proxyId, label: label, afterRead: sandboxReadsStarted)
    }

    /// The answer, kept until the list it speaks of changes or the next
    /// action; about a revocation, it goes once that one turns red.
    @discardableResult
    func say(_ text: String, error: Bool = false, about check: RevocationCheck? = nil) -> String {
        sandboxNotice = SandboxNotice(text: text, error: error, check: check?.id,
                                      fingerprint: sandboxList.map(SandboxNotice.fingerprint) ?? [])
        return text
    }

    /// The notice to show: none once the revocation it speaks of is red.
    var shownSandboxNotice: SandboxNotice? {
        guard let notice = sandboxNotice else { return nil }
        if let id = notice.check, unregisteredRevocations.contains(where: { $0.id == id }) { return nil }
        return notice
    }

    /// «Got it» on a theft signal, kept in memory until the app quits; the
    /// row moves to «Ended in the last 24 h».
    func gotIt(theft id: String) {
        seenThefts.insert(id)
    }

    /// Answers for theft signals the list no longer has are forgotten.
    private func pruneSeenThefts(_ list: SandboxListInfo) {
        let thefts = Set(list.sandboxes.filter(SandboxBoard.isTheft).map(\.sandboxId))
        let kept = seenThefts.intersection(thefts)
        guard kept != seenThefts else { return }
        seenThefts = kept
    }

    /// The sandboxes' page, from the menu bar or a theft signal.
    func openSandboxes() { section = .sandboxes }
}
