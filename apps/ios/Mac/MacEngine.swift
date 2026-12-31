import Foundation

/// The Mac app's engine (ADR 0027 §3): what the screens share with iOS
/// (`VaultEngine`) plus what only `klavd` does here: its state, unlocking
/// with Touch ID or the password, locking for everyone, and the master
/// password instead of Touch ID on a Mac without it.
///
/// `DaemonEngine` conforms as it is; `SampleEngine` (debug builds only)
/// gives the screenshots a vault without a `klavd`.
protocol MacEngine: VaultEngine {
    func status() -> DaemonInfo
    /// What the unlock's question may say (ADR 0041 §2.4), read on the
    /// held connection the password then goes to.
    func unlockQuestion() throws -> UnlockQuestionInfo
    /// `shown`: the window the question said a typed password opens.
    func unlock(password: String?, shown: PresenceSetting?) throws -> UnlockOutcome
    func lock() throws
    /// The person is using the app right now: puts off klavd's idle lock
    /// (`activity`, T31), nothing else. `Locked` while locked.
    func noteActivity() throws
    func shutdown() throws
    func decideApprovalWithPassword(id: String, approve: Bool, leaseMinutes: UInt32, requestDigest: String,
                                    password: String?) throws
    func decideTaskWithPassword(id: String, approve: Bool, choice: TaskChoiceInput?, requestDigest: String,
                                password: String?) throws -> TaskItem
    func addToTaskWithPassword(approvalId: String, requestDigest: String, password: String?) throws -> TaskItem
    func fulfillSecretRequestWithPassword(id: String, input: SecretRequestFulfillInput,
                                          password: String?) throws -> SecretRequestFulfillOutput
    func approvePermissionRequestWithPassword(id: String, input: PermissionApprovalInput,
                                              password: String?) throws -> PermissionApprovalReport
    func approveAgentWithPassword(id: String, pairingWords: String, projectIds: [String],
                                  expiresInDays: UInt32?, password: String?) throws -> AgentItem

    // «Fix my reused passwords» (ADR 0022 §6): the card, the offer
    // (Touch ID in klavd, or the master password), and each site's progress.
    func reusedOffer(agent: String?) throws -> ReusedOfferInfo
    func offerTaskWithPassword(offer: OfferInput, password: String?) throws -> TaskItem
    func taskProgress(taskId: String) throws -> TaskProgressInfo

    // Development (ADR 0033, ADR 0047): pauses, person-owned labels and the audit log.
    func devAgents() throws -> [DevAgentInfo]
    func setAgentLabel(id: String, label: String?, host: String?) throws
    func pauseAgents(agentId: String?, untilMs: Int64?) throws -> [PauseInfo]
    func resumeAgentsWithPassword(agentId: String?, password: String?) throws -> [PauseInfo]
    // Revoking an agent and changing its grant (ADR 0033, amendment of
    // 2026-11-10): «what it saw», the revocation in two calls and what is
    // left of its key change, the grant in the editor and the sheet of
    // differences. Revoking and narrowing ask nothing; widening asks for
    // Touch ID, or the master password where there is none.
    func agentExposure(id: String) throws -> ExposureInfo
    func revokeAgent(id: String, rotate: Bool) throws -> RevokeReportInfo
    func revokeAgentInBackground(id: String) throws -> RevokeReportInfo?
    func agentRevocations() throws -> [RevocationInfo]
    func grantEditor(id: String) throws -> GrantEditorInfo
    func grantChangePrepare(id: String, change: GrantChangeInput) throws -> GrantChangePreviewInfo
    func grantChangeApplyWithPassword(id: String, change: GrantChangeInput, digest: String,
                                      password: String?) throws -> GrantChangeReportInfo
    func auditLog(filter: LogFilterInput) throws -> [LogEntryInfo]
    func itemActivity(item: String) throws -> ItemActivityInfo
    func auditStatus() throws -> AuditStatusInfo
    func verifyAudit() throws -> VerifyInfo
    // Sandboxes (ADR 0036 E2): the list with its security problem and,
    // when it fails its checks, which one, never `sandbox_list`; and the
    // revocations, signed with the account and without Touch ID (E2.3).
    func sandboxListChecked(allProxies: Bool) throws -> SandboxListCheckedInfo
    func revokeSandbox(proxyId: String, sandboxId: String) throws -> SandboxRevokeInfo
    // A sandbox's secret request (ADR 0053 §3.3, T297): «Don't let
    // <issuer>'s sandboxes ask again», with Touch ID in klavd or the
    // master password. «Stop this sandbox» is `revokeSandbox`.
    func stopIssuerSecretRequestsWithPassword(id: String, password: String?) throws -> Bool
    func revokeAllSandboxes(proxyId: String) throws -> SandboxRevokeInfo
    // The MCP gateway (ADR 0049 §3, §9): Development › MCP servers, and
    // the account's switch, turned on after «update every device first»
    // with Touch ID in klavd or the master password.
    func mcpServers() throws -> McpServersInfo
    func turnMcpGatewayOnWithPassword(everyDeviceUpdated: Bool, password: String?) throws -> Bool
    // Klav Cloud's proxy (ADR 0051): its row, as klavd checks it now (the
    // signed manifest and a fresh attestation), and «Use», «Stop using it»
    // and «Set it up again», with Touch ID in klavd or the master password.
    func hostedProxy() throws -> HostedProxyInfo
    func hostedProxyActWithPassword(action: HostedProxyAction, password: String?) throws -> HostedProxyOutcomeInfo
    // «Allow credential…» (ADR 0036 §2, §7; ADR 0051 §6.1): the account's
    // proxy with what it holds and Klav Cloud's row from the same read,
    // what a share would sign (every check of `klav proxy grant`, run in
    // klavd), and the share itself, with Touch ID in klavd or the master
    // password.
    func credentialProxy() throws -> CredentialProxyInfo
    func proxyGrantPreview(itemId: String, spec: ProxyGrantSpecInput) throws -> ProxyGrantPreviewInfo
    func proxyGrantWithPassword(itemId: String, spec: ProxyGrantSpecInput, baseVersion: UInt64, shownWords: String?,
                                everyDeviceUpdated: Bool, password: String?) throws -> ProxyGrantReportInfo
    // «Revoke…» in Sentinel › Credentials: `klav proxy revoke ITEM`. klavd
    // takes the item out of the proxy's grant, changes the item's key and
    // re-issues the grants of the agents that still hold it, with Touch ID
    // in klavd or the master password.
    func proxyRevoke(itemId: String) throws -> ProxyGrantReportInfo
    func proxyRevokeWithPassword(itemId: String, password: String?) throws -> ProxyGrantReportInfo
    // Sandbox issuers of the account's proxy (ADR 0036 §4, E6.2): the
    // same preview/sign/remove operations as `klav proxy issuer add|remove`,
    // with Touch ID in klavd or the master password.
    func proxyIssuerPreview(agent: String, spec: ProxyIssuerSpecInput) throws -> ProxyIssuerPreviewInfo
    func proxyIssuerAddWithPassword(agent: String, spec: ProxyIssuerSpecInput, proxyBaseVersion: UInt64,
                                    issuerBaseVersion: UInt64, shownIssuer: String, shownProxy: String,
                                    everyDeviceUpdated: Bool, shownWords: String?, password: String?) throws -> ProxyIssuerReportInfo
    func proxyIssuerRemoveWithPassword(agent: String, password: String?) throws -> ProxyIssuerReportInfo
    // The credential proxy on this Mac (ADR 0036 E3.5, layer 11), through
    // its local socket: never klavd, so both work while Klav is locked.
    // Revoking asks nothing and only takes access away (E2.3).
    func localProxy() -> LocalProxyState
    func localProxyRevoke(sandboxId: String?) throws -> LocalRevokeInfo
    // Private bridges (ADR 0058 §5.1, layer 7): the account's bridges, and
    // pairing this Mac's own, changing the proxy's grant for one and
    // signing this Mac's `targets.json`, with Touch ID in klavd or the
    // master password only when it widens; pausing (`pauseAgents`),
    // narrowing and revoking ask nothing.
    func bridges() throws -> BridgeListInfo
    func bridgePairPreview(input: BridgePairInput) throws -> BridgePairPreviewInfo
    func pairBridgeWithPassword(input: BridgePairInput, everyDeviceUpdated: Bool,
                                password: String?) throws -> BridgePairResultInfo
    func bridgeChangePreview(change: BridgeChangeInput) throws -> BridgeChangePreviewInfo
    func applyBridgeChangeWithPassword(change: BridgeChangeInput, baseVersion: UInt64, everyDeviceUpdated: Bool,
                                       shownWords: String?, password: String?) throws -> BridgeChangeResultInfo
    func revokeBridge(bridgeId: String) throws -> BridgeRevokeInfo
    // A service with a credential: whether the proxy's grant changes at
    // all, as a state. No presence.
    func bridgeExposeCheck(bridgeId: String, targets: [String]) throws -> BridgeExposeStateInfo
    // klavd reads and verifies the file on disk it replaces itself. The
    // check asks and signs nothing: what signing would ask, in its words.
    func checkBridgeTargets(targetsJson: String) throws -> BridgeTargetsCheckInfo
    func signBridgeTargetsWithPassword(targetsJson: String, password: String?) throws -> BridgeTargetsMacInfo

    // Adding a device with a QR code (ADR 0029 §7, §9): klavd checks the
    // words again and asks for Touch ID; where it can't, the master
    // password. The list and the codes are `VaultEngine`'s.
    func approveDeviceLink(qrText: String, words: String) throws
    func approveDeviceLinkWithPassword(qrText: String, words: String, password: String?) throws

    // Deleting the account (ADR 0037): Touch ID through klavd where it is
    // set up, the master password in this process. Canceling asks what
    // resuming the agents asks (A2): Touch ID, or the master password.
    func deletionSupported() throws -> Bool
    func requestAccountDeletion(password: String) throws -> AccountDeletionInfo
    func cancelAccountDeletion() throws -> Bool
    func cancelAccountDeletionWithPassword(password: String?) throws -> Bool
    // «Delete this Mac’s copy»: refused while generated passwords that
    // never went up wait, unless `discardUnsent` («Delete anyway», Q3).
    func deleteCopyCheck() throws -> SignOutCheck
    func deleteThisCopy(discardUnsent: Bool) throws

    // The presence gate (ADR 0041, layer 5): the setting, only while
    // unlocked (Q-N2); and each value again with the master password, as
    // the answer to `PresenceRequired`, on the connection that got it.
    func presenceWindow() throws -> PresenceSetting
    func setPresenceWindow(window: PresenceSetting, password: String?) throws -> PresenceSetting
    func presenceCancel()
    func fieldValueWithPassword(id: String, field: String, password: String) throws -> String
    func notesWithPassword(id: String, password: String) throws -> String?
    func totpWithPassword(id: String, password: String) throws -> TotpInfo
    func previousPasswordWithPassword(id: String, index: UInt32, password: String) throws -> String
    func generatedValueWithPassword(createdAt: Int64, password: String) throws -> String

    // Environments (ADR 0032 §6): the list, one environment's variables
    // with no value, a value the person asked for (Touch ID in klavd for a
    // protected one, or the presence gate's master password), and the
    // edits; lowering the protection and trashing a protected environment
    // ask for Touch ID, or the master password where there is none.
    func environments(projectId: String?) throws -> [EnvironmentInfo]
    func environment(projectId: String, name: String) throws -> EnvironmentDetailInfo?
    func variableValue(reference: String) throws -> String
    func variableValueWithPassword(reference: String, password: String) throws -> String
    func saveEnvironment(projectId: String, name: String, edit: EnvironmentEditInput) throws -> EnvironmentSavedInfo
    func saveEnvironmentWithPassword(projectId: String, name: String, edit: EnvironmentEditInput,
                                     password: String?) throws -> EnvironmentSavedInfo
    func trashEnvironment(projectId: String, name: String) throws -> EnvironmentSavedInfo
    func trashEnvironmentWithPassword(projectId: String, name: String, password: String?) throws -> EnvironmentSavedInfo

    // What the CLI does that the app does too (ADR 0055, layer 2): vaults
    // and projects, the trash, imports from another password manager and
    // attachments. Writes ask for nothing (ADR 0041 §3, P6); an
    // attachment's bytes are a value, so they go through the presence gate.
    func createVault(name: String) throws -> VaultInfo
    func restoreItem(id: String) throws
    func purgeItem(id: String) throws
    /// «Move…»: `klav item move`. A copy in the destination project, under
    /// a fresh item key and a new ID; the item itself goes to the trash.
    /// `vaultId` and `projectId` by name or ID.
    func moveItem(id: String, vaultId: String?, projectId: String?) throws -> ItemInfo
    /// Adds a file (or a QR code's text) to the import this engine feeds,
    /// starting it when there is none; `klavd` tells the format.
    func importAdd(name: String, data: Data) throws -> ImportAddedInfo
    /// `vault` and `project` by name or ID; nil: the default ones.
    func importPreview(vault: String?, project: String?) throws -> ImportPreviewInfo
    func importApply(vault: String?, project: String?) throws -> ImportResultInfo
    func importCancel() throws
    /// `name` is the item's field; `filename`, the attachment's own name.
    func attachFile(id: String, name: String, filename: String, data: Data) throws
    func attachmentBytes(id: String, field: String) throws -> Data
    func attachmentBytesWithPassword(id: String, field: String, password: String) throws -> Data
}

extension DaemonEngine: MacEngine {}

extension KlavError {
    /// What to tell the person on the Mac, in the interface's language.
    var macMessage: String {
        switch self {
        case .WrongCredentials: return String(localized: "The master password isn’t right.")
        case .NotLoggedIn: return String(localized: "This Mac doesn’t have an account yet.")
        case .Locked: return String(localized: "Klav is locked.")
        case .SessionExpired: return String(localized: "The session expired or was revoked. Sign in again.")
        case .Network: return String(localized: "Couldn’t reach the server. Check your connection.")
        case .Rollback: return String(localized: "The server sent older data than this Mac has already seen. Nothing was synced: it may be an attack or an old backup.")
        case .Security(let message): return String(localized: "Security problem: \(message)")
        case .BiometryFailed: return String(localized: "Touch ID didn’t finish.")
        case .BiometryUnavailable(let message):
            return message.contains("changed")
                ? String(localized: "Touch ID changed on this Mac. Enter the master password to turn it back on.")
                : String(localized: "Touch ID isn’t available right now: use your master password.")
        case .PasswordRequired: return String(localized: "Enter the master password.")
        case .NotFound(let message): return String(localized: "Not found: \(message)")
        case .Conflict: return String(localized: "The item changed on another device. Sync and try again.")
        // ADR 0041 §2.4. The password window handles `PresenceRequired`;
        // this is what is left when it can't.
        case .PresenceRequired: return String(localized: "Klav needs the master password to show this.")
        case .PresenceBusy(let passwordCheck, let inThisApp, _):
            if passwordCheck {
                return String(localized: "Klav is checking another master password. Try again in a moment.")
            }
            if inThisApp {
                return String(localized: "Klav is already confirming something else in this app. Finish that first.")
            }
            return String(localized: "Another program is asking for Touch ID in Klav. Try again once that prompt closes.")
        case .NotSupported: return String(localized: "Klav’s background service doesn’t offer this. Update Klav.")
        case .ChangedWhileConfirming:
            return String(localized: "The item changed while you confirmed, so Klav didn’t hand anything out. Try again.")
        case .SiteMismatch: return String(localized: "This item isn’t saved for this site.")
        case .Denied(let message): return String(localized: "Not allowed: \(message)")
        case .DaemonUnavailable: return String(localized: "Klav’s background service isn’t running.")
        // ADR 0037 §7.6, §7.7. A person's session never gets
        // `AccountDeleting`: only agents do, and the message says when.
        case .AccountDeleted: return String(localized: "Klav deleted your account")
        case .AccountDeleting(let message): return message
        case .DeletionUnsupported: return String(localized: "This server can’t delete accounts from the app. Ask whoever runs it.")
        case .DeletionAlreadyScheduled: return String(localized: "The deletion of your account is already scheduled. Klav shows when as soon as it syncs.")
        case .DeletionRateLimited: return String(localized: "Klav limits how often the deletion can be asked for. Try again later.")
        case .DeletionNotRecorded(let deleteAt, _):
            guard let deleteAt else {
                return String(localized: "The server canceled the deletion, but this Mac couldn’t save it. It shows after the next sync.")
            }
            return String(localized: "The server scheduled the deletion for \(deletionDay(deleteAt)), but this Mac couldn’t save it. It shows after the next sync.")
        // ADR 0048 §2, §3.2: the invite, in the person's language; a
        // quota, in the server's words (which limit, used, maximum).
        case .InviteInvalid: return String(localized: "This invite code isn’t valid for this email.")
        case .QuotaExceeded(let message): return message
        case .Invalid(let message): return message
        }
    }

    /// Touch ID cannot confirm: the same action goes again with the
    /// master password.
    var wantsPassword: Bool {
        if case .BiometryUnavailable = self { return true }
        if case .PasswordRequired = self { return true }
        return false
    }
}

/// A user-facing message for any error.
func describe(_ error: Error) -> String {
    if let e = error as? KlavError { return e.macMessage }
    return String(localized: "Something went wrong: \(error.localizedDescription)")
}
