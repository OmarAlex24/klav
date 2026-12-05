import SwiftUI

// The pieces of adding a device with a QR code (ADR 0029) that the iPhone
// and the Mac draw the same way: the code with its text and expiry, what
// the device already signed in reviews, the account a new device received,
// and a row of the device list.

#if os(macOS)
private let textSize: CGFloat = 13
private let smallSize: CGFloat = 12
private let valueSize: CGFloat = 14
#else
private let textSize: CGFloat = 15
private let smallSize: CGFloat = 13
private let valueSize: CGFloat = 16
#endif

/// A code to show: the QR code, its text to copy (`KD1-…` in groups of
/// four, for a terminal over SSH, ADR 0029 §1), and how long it lasts.
struct DeviceCodeBlock: View {
    let qrText: String
    let text: String
    let expiresAtMs: Int64
    var side: CGFloat = 232
    /// What the line under it says while the code lasts.
    let waiting: String
    let copy: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            QRCodeView(text: qrText, side: side)
            HStack(alignment: .top, spacing: 12) {
                Text(verbatim: text)
                    .font(.mono(smallSize))
                    .foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("device-link-text")
                SmallAction(title: "Copy", label: String(localized: "Copy the code"), action: copy)
            }
            ExpiryLine(expiresAtMs: expiresAtMs, waiting: waiting)
        }
    }
}

/// «Waiting for the other device · Expires in 4:32», each second.
struct ExpiryLine: View {
    let expiresAtMs: Int64
    let waiting: String

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let expires = DeviceLinkWords.expires(atMs: expiresAtMs, now: context.date)
            Text(verbatim: "\(waiting) · \(expires)")
                .font(.ui(smallSize, relativeTo: .footnote))
                .monospacedDigit()
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// What the person checks on the device already signed in before
/// approving (ADR 0029 §7): the warning, the network hint, whether the new
/// device waits, its own claim of a name, and the six words.
struct DeviceLinkReviewBlock: View {
    let review: DeviceLinkReview

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Notice(text: DeviceLinkWords.warning(pasted: review.pasted), tone: .info)
            ForEach(review.notices, id: \.self) { notice in
                Notice(text: notice == .otherNetwork ? DeviceLinkWords.otherNetwork : DeviceLinkWords.notWaiting)
                    .padding(.top, 8)
                    .accessibilityIdentifier(notice == .otherNetwork ? "device-link-other-network" : "device-link-not-waiting")
            }
            if review.mode == .shown {
                VStack(alignment: .leading, spacing: 4) {
                    FieldLabel(DeviceLinkWords.claimed)
                    Text(verbatim: review.claimedName ?? String(localized: "No name"))
                        .font(.ui(valueSize, .medium))
                        .foregroundStyle(Palette.tinta)
                        .lineLimit(2)
                    Text(verbatim: DeviceLinkWords.kind(review.claimedKind))
                        .font(.mono(smallSize - 1))
                        .foregroundStyle(Palette.gris)
                }
                .padding(.top, 18)
            }
            if let words = review.words {
                SectionLabel("Compare the words").padding(.top, 22).padding(.bottom, 10)
                WordsCard(words: words)
                Text(review.mode == .shown
                     ? "The new device shows six words too. Approve only if they’re the same, in the same order."
                     : "The new device shows these six words too. Check they’re the same before you approve.")
                    .font(.ui(smallSize, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 10)
            }
        }
    }
}

/// The account a new device received (ADR 0029 §2), read-only: the person
/// checks it is theirs before typing the master password.
struct ReceivedAccountBlock: View {
    let info: DeviceLinkReceivedInfo

    var body: some View {
        VStack(spacing: 0) {
            row("Email", info.email)
            Rule()
            row("Server", serverName(server: info.server))
            Rule()
            row("Approved by", info.approvedByName)
        }
        .padding(.horizontal, 14)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .crossCorners()
    }

    private func row(_ label: LocalizedStringKey, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.ui(smallSize - 1, relativeTo: .caption)).foregroundStyle(Palette.gris)
            Text(verbatim: value).font(.ui(valueSize)).foregroundStyle(Palette.tinta)
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }
}

/// One device of the account: its name, kind and when it was added, and
/// where it came from when a code added it (ADR 0029 §7).
struct DeviceRow: View {
    let device: DeviceInfo
    var highlighted = false

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(verbatim: device.name)
                        .font(.ui(valueSize, .medium))
                        .foregroundStyle(device.revokedAt == nil ? Palette.tinta : Palette.gris)
                        .lineLimit(1)
                    if device.thisDevice { Tag(text: String(localized: "This device"), color: Palette.gris) }
                }
                Text(verbatim: DeviceRow.detail(device))
                    .font(.ui(smallSize, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
                if let from = device.addedFromDeviceName {
                    Text(verbatim: DeviceLinkWords.addedFrom(from))
                        .font(.ui(smallSize, relativeTo: .footnote))
                        .foregroundStyle(highlighted ? Palette.tinta : Palette.gris)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 10)
        .padding(.leading, highlighted ? 10 : 0)
        .overlay(alignment: .leading) {
            if highlighted { Rectangle().fill(Palette.rojo).frame(width: 2) }
        }
        .accessibilityElement(children: .combine)
    }

    /// «iPhone · added Nov 12, 2026», or when it was revoked.
    static func detail(_ device: DeviceInfo) -> String {
        let kind = DeviceLinkWords.kind(device.kind)
        if let revoked = device.revokedAt {
            return String(localized: "\(kind) · revoked \(day(revoked))")
        }
        return String(localized: "\(kind) · added \(day(device.createdAt))")
    }

    private static func day(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .omitted)
    }

    /// This device first, then the others by last use, revoked ones last.
    static func sorted(_ list: [DeviceInfo]) -> [DeviceInfo] {
        list.sorted { a, b in
            if a.thisDevice != b.thisDevice { return a.thisDevice }
            if (a.revokedAt == nil) != (b.revokedAt == nil) { return a.revokedAt == nil }
            return a.lastSeenAt > b.lastSeenAt
        }
    }
}
