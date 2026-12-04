import SwiftUI

/// Items known to have no one-time code (klav-core said `NotFound`), so
/// their rows stop asking. Cleared when the vault changes.
@MainActor
enum CodeMemo {
    static var none: Set<String> = []
}

/// A live one-time code: the digits in Departure Mono and the period as
/// blocks, one per second (docs/diseno-visual §4.1). It is asked for only
/// while on screen (the task ends when the view goes away) and again each
/// time the code changes. Tapping it copies the code.
struct LiveCode: View {
    enum Style {
        /// In a list row: small digits, short bar, aligned to the end.
        case row
        /// In an item's fields: large digits and a long bar.
        case detail
        /// A row of the Mac's item fields: «One-time code» above the
        /// digits, and «Show»/«Hide» and the copy button at the end, as
        /// the item's other fields have them.
        case field
    }

    let id: String
    let title: String
    var style: Style = .row
    /// Asks klav-core for the code. Called only from this view, on the main
    /// actor; the closures callers pass in still do the work off it.
    let fetch: @MainActor (String) async throws -> TotpInfo
    /// The item has no code after all.
    var onNone: () -> Void = {}
    /// Any other failure (a locked vault, mostly).
    var onError: (Error) -> Void = { _ in }
    /// Tapping the code (copy). Nil: not tappable.
    var onCopy: ((String) -> Void)?
    /// Asked for only when the person asks (the Mac app with the presence
    /// gate on, ADR 0041: each fetch may ask for Touch ID, so nothing
    /// fetches on its own until then).
    var onDemand = false
    /// On demand, once shown: how long after «Show» the code may keep
    /// itself current, in seconds (the presence window, inside which a
    /// fetch asks nothing). Nil: shown until it changes, then hidden again.
    var liveFor: TimeInterval?
    /// On demand: the next codes after the first, asked for without any
    /// question (no Touch ID of the app's own, no password sheet). Any
    /// refusal hides the code again. Nil: `fetch`.
    var refetch: (@MainActor (String) async throws -> TotpInfo)?

    @State private var info: TotpInfo?
    @State private var validUntil = Date.distantPast
    /// On demand: each «Show» and «Hide» starts the task again.
    @State private var asked = 0
    /// On demand: the person asked to see the code.
    @State private var wanted = false
    /// On demand: the first code is being asked for (Touch ID may be up).
    @State private var revealing = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = max(0, Int(validUntil.timeIntervalSince(context.date).rounded(.up)))
            if style == .field {
                field(left: left)
            } else {
                code(left: left)
            }
        }
        .task(id: "\(id)#\(asked)") {
            if onDemand {
                if wanted { await showLive() }
            } else {
                await refresh()
            }
        }
    }

    /// The digits and the blocks, tappable: on demand and hidden, tapping
    /// shows the code; shown, it copies it.
    @ViewBuilder
    private func code(left: Int) -> some View {
        let trailing = style == .row && !typeSize.isAccessibilitySize
        let content = VStack(alignment: trailing ? .trailing : .leading, spacing: style == .row ? 5 : 8) {
            Text(info.map { spacedCode($0.code) } ?? "··· ···")
                .font(.pixel(style == .row ? 19 : 34, relativeTo: style == .row ? .body : .largeTitle))
                .foregroundStyle(style == .field && info == nil ? Palette.gris : Palette.tinta)
                .lineLimit(1)
                .fixedSize()
                // Read in the label below, with the seconds left.
                .accessibilityHidden(true)
            TimeBlocks(remaining: info == nil ? 0 : left, period: Int(info?.period ?? 30),
                       height: style == .row ? 3 : 4)
                .frame(width: style == .row ? 66 : 220)
                // A field row keeps its height, but an empty bar there
                // reads as a code that is stuck: it shows with the code.
                .opacity(style == .field && info == nil ? 0 : 1)
        }
        // One element for VoiceOver, the button included: the digits
        // and the blocks are read once, in the label, never again as
        // the text inside.
        Group {
            if onDemand && info == nil {
                Button { show() } label: { content.contentShape(Rectangle()) }
                    .buttonStyle(.plain)
                    .disabled(revealing)
                    .accessibilityHint("Shows the code")
            } else if let onCopy, let value = info?.code {
                Button { onCopy(value) } label: { content.contentShape(Rectangle()) }
                    .buttonStyle(.plain)
                    .accessibilityHint("Copies the code")
            } else {
                content
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(label(left: left))
    }

    /// A row of the item's fields, as the Mac's `fieldRow`: the name, the
    /// code, and its actions at the end.
    private func field(left: Int) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("One-time code").font(.ui(12)).foregroundStyle(Palette.gris)
                    .accessibilityHidden(true)
                code(left: left)
            }
            Spacer(minLength: 8)
            HStack(spacing: 6) {
                if onDemand {
                    SmallAction(title: info == nil ? "Show" : "Hide",
                                label: info == nil ? String(localized: "Show the one-time code")
                                                   : String(localized: "Hide the one-time code"),
                                disabled: revealing) {
                        if info == nil { show() } else { hide() }
                    }
                }
                if onCopy != nil {
                    IconButton(icon: .copy, label: "Copy the one-time code", size: 26) { copy() }
                        .help("Copy")
                        .disabled(revealing)
                }
            }
        }
    }

    /// On demand: asks for the code, and keeps it current while it may.
    private func show() {
        wanted = true
        asked += 1
    }

    private func hide() {
        wanted = false
        info = nil
        asked += 1
    }

    /// Copies the code on screen, or asks for it (on demand, hidden) and
    /// copies it without showing it, as the item's other fields do.
    private func copy() {
        guard let onCopy else { return }
        if let value = info?.code {
            onCopy(value)
            return
        }
        let id = id, fetch = fetch
        Task {
            do {
                onCopy(try await fetch(id).code)
            } catch is CancellationError {
            } catch KlavError.NotFound, KlavError.Invalid {
                CodeMemo.none.insert(id)
                onNone()
            } catch {
                onError(error)
            }
        }
    }

    /// Whether a code shown on demand at `started` may still ask for the
    /// next one without a question: only inside `liveFor`.
    nonisolated static func staysLive(since started: Date, now: Date = Date(), liveFor: TimeInterval?) -> Bool {
        guard let liveFor else { return false }
        return now.timeIntervalSince(started) < liveFor
    }

    /// On demand: the first code with `fetch` (it may ask for Touch ID or
    /// the master password), then the next ones with `refetch` while
    /// `liveFor` lasts. Past it, or once a next one is refused (the window
    /// closed, Klav locked), the code is hidden again, with «Show»: never
    /// an error for a question nobody asked.
    private func showLive() async {
        let started = Date()
        var first = true
        revealing = true
        while !Task.isCancelled {
            do {
                let fresh = try await (first ? fetch : (refetch ?? fetch))(id)
                // «Hide», or another item: what this task asked for is
                // no longer wanted.
                if Task.isCancelled { return }
                if first { revealing = false }
                first = false
                info = fresh
                validUntil = Date().addingTimeInterval(TimeInterval(fresh.remaining))
                try await Task.sleep(for: .seconds(Double(max(fresh.remaining, 1)) + 0.15))
                guard Self.staysLive(since: started, liveFor: liveFor) else {
                    conceal()
                    return
                }
            } catch is CancellationError {
                // The password sheet went without an answer (the task
                // itself was not cancelled): back to «Show».
                if !Task.isCancelled { conceal() }
                return
            } catch KlavError.NotFound, KlavError.Invalid {
                if Task.isCancelled { return }
                conceal()
                CodeMemo.none.insert(id)
                onNone()
                return
            } catch {
                if Task.isCancelled { return }
                conceal()
                // The person asked for the first one: say why it failed.
                if first { onError(error) }
                return
            }
        }
    }

    /// On demand: hidden again, with «Show».
    private func conceal() {
        revealing = false
        info = nil
        wanted = false
    }

    private func label(left: Int) -> String {
        guard let info else {
            if onDemand { return String(localized: "One-time code for \(title), hidden") }
            return String(localized: "One-time code for \(title), loading")
        }
        let digits = info.code.map(String.init).joined(separator: " ")
        let changes = String(localized: "Changes in \(left) seconds", comment: "VoiceOver, after the code; plural")
        return String(localized: "One-time code for \(title): \(digits). \(changes)")
    }

    /// Fetches the code, then again each time it changes.
    private func refresh() async {
        while !Task.isCancelled {
            do {
                let fresh = try await fetch(id)
                info = fresh
                validUntil = Date().addingTimeInterval(TimeInterval(fresh.remaining))
                try await Task.sleep(for: .seconds(Double(max(fresh.remaining, 1)) + 0.15))
            } catch is CancellationError {
                return
            } catch KlavError.NotFound, KlavError.Invalid {
                CodeMemo.none.insert(id)
                onNone()
                return
            } catch {
                onError(error)
                return
            }
        }
    }
}

/// A secret that is not on screen: two greys of noise instead of dots.
/// Once shown it dissolves into the text in ~200 ms, pixel by pixel along
/// the same thresholds (instant with Reduce Motion).
struct MaskedValue: View {
    /// The value, once the person asked to see it.
    let value: String?
    var font: Font = .mono(15, relativeTo: .body)
    var hiddenWidth: CGFloat = 140

    @State private var reveal: Double = 1
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if let value {
                Text(value)
                    .font(font)
                    .foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .overlay {
                        if reveal < 1 {
                            DitherView(kind: .mask, palette: .mask, pixel: 2, reveal: reveal, keep: false)
                        }
                    }
            } else {
                DitherView(kind: .mask, palette: .mask, pixel: 2)
                    .frame(width: hiddenWidth, height: 16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Hidden")
            }
        }
        .onChange(of: value != nil) { _, shown in
            guard shown else { return }
            dissolve()
        }
    }

    private func dissolve() {
        guard !reduceMotion else {
            reveal = 1
            return
        }
        reveal = 0
        Task {
            let steps = 8
            for step in 1...steps {
                try? await Task.sleep(for: .milliseconds(200 / steps))
                reveal = Double(step) / Double(steps)
            }
        }
    }
}
