import SwiftUI

/// A temporary item's countdown as a tag (ADR 0056): Geist Mono, grey,
/// red under an hour and once expired. It counts down on its own every 30
/// seconds, so a list redraws only the rows that carry one.
struct ExpiryTag: View {
    let expiresAtMs: Int64
    var size: CGFloat = 11

    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = ExpiryFormatting.now(context.date)
            let state = ExpiryFormatting.state(expiresAtMs, now: now)
            Text(verbatim: ExpiryFormatting.tag(expiresAtMs, now: now))
                .font(.mono(size))
                .foregroundStyle(state == .soon || state == .expired ? Palette.rojo : Palette.gris)
                .lineLimit(1)
                .fixedSize()
                .accessibilityLabel(Text(verbatim: ExpiryFormatting.badge(expiresAtMs, now: now)))
        }
    }
}

/// «Expiry» in the New/Edit item editor, on the iPhone and the Mac:
/// permanent, the four quick lifetimes or a date (ADR 0056 §3), when the
/// item will expire, and what that means. `compact`: the Mac's sizes, one
/// row of six; the iPhone has two rows of three.
struct ExpiryPicker: View {
    @Binding var draft: ExpiryDraft
    var compact = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if compact {
                HStack(spacing: -1) { ForEach(ExpiryPreset.allCases) { segment($0) } }
            } else {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: -1), count: 3), spacing: -1) {
                    ForEach(ExpiryPreset.allCases) { segment($0) }
                }
            }
            if draft.preset == .custom {
                DatePicker(selection: $draft.customDate,
                           in: ExpiryFormatting.customRange(including: draft.customDate),
                           displayedComponents: [.date, .hourAndMinute]) {
                    Text("Expiry date and time")
                }
                .labelsHidden()
                .tint(Palette.cobalto)
                .accessibilityLabel(Text("Expiry date and time"))
            }
            // When it will expire, as the clock moves.
            TimelineView(.periodic(from: .now, by: 30)) { context in
                let now = ExpiryFormatting.now(context.date)
                if let problem = draft.problem(now: now) {
                    Text(verbatim: problem)
                        .font(.ui(compact ? 12.5 : 14, relativeTo: .footnote)).foregroundStyle(Palette.rojo)
                        .fixedSize(horizontal: false, vertical: true)
                } else if let at = draft.expiresAtMs(now: now) {
                    Text(verbatim: ExpiryFormatting.resolved(at))
                        .font(.mono(compact ? 12 : 13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                }
            }
            if draft.preset != .permanent {
                Text(verbatim: ExpiryFormatting.editorNote)
                    .font(.ui(compact ? 12 : 13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// A square segment; the chosen one in ink, like the kind's.
    private func segment(_ option: ExpiryPreset) -> some View {
        let on = draft.preset == option
        return Button {
            draft.choose(option, now: ExpiryFormatting.now())
        } label: {
            Text(verbatim: option.label)
                .font(.ui(compact ? 12.5 : 14, on ? .medium : .regular))
                .foregroundStyle(on ? Palette.botonTexto : Palette.tinta)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .padding(.horizontal, 4)
                .frame(maxWidth: .infinity, minHeight: compact ? 32 : 44)
                .background(on ? Palette.boton : Palette.papel)
                .overlay(Rectangle().strokeBorder(on ? Palette.boton : Palette.linea, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// «Temporary credential» at the top of an item (ADR 0056): the countdown,
/// the exact moment, that Klav deletes it for good, then «Extend…» and
/// «Make permanent». Past its expiry it says its secrets can't be read any
/// more, with the same two ways back while the item still waits for its
/// purge. `onSet` writes an expiry (nil: permanent); without it the strip
/// is read-only. `compact`: the Mac's sizes.
struct TemporaryStrip: View {
    let expiresAtMs: Int64
    var compact = false
    var busy = false
    var onSet: ((Int64?) -> Void)?

    @State private var choosingDate = false
    @State private var customDate = Date()

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            let now = ExpiryFormatting.now(context.date)
            let state = ExpiryFormatting.state(expiresAtMs, now: now)
            let alert = state == .soon || state == .expired
            HStack(spacing: 0) {
                Rectangle().fill(alert ? Palette.rojo : Palette.tinta).frame(width: 2)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        (state == .expired ? Text("This credential expired") : Text("Temporary credential"))
                            .font(.ui(compact ? 13 : 15, .semibold, relativeTo: .subheadline))
                            .foregroundStyle(Palette.tinta)
                        Spacer(minLength: 8)
                        Text(verbatim: ExpiryFormatting.tag(expiresAtMs, now: now))
                            .font(.mono(compact ? 14 : 15, relativeTo: .subheadline))
                            .foregroundStyle(alert ? Palette.rojo : Palette.tinta)
                            .accessibilityHidden(true)
                    }
                    Text(verbatim: state == .expired
                         ? "\(ExpiryFormatting.expiredWord) · \(ExpiryFormatting.when(expiresAtMs))"
                         : ExpiryFormatting.detail(expiresAtMs, now: now))
                        .font(.ui(compact ? 13 : 15, relativeTo: .subheadline))
                        .foregroundStyle(Palette.tinta)
                    Text(verbatim: state == .expired ? ExpiryFormatting.expiredNote : ExpiryFormatting.deletionNote)
                        .font(.ui(compact ? 12 : 13, relativeTo: .footnote))
                        .foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                    if let onSet {
                        Flow(spacing: 8) {
                            extendMenu(onSet)
                            Button("Make permanent") { onSet(nil) }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                        }
                        .disabled(busy)
                        .padding(.top, 4)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Palette.niebla)
            .accessibilityElement(children: .contain)
        }
        .popover(isPresented: $choosingDate) { datePopover }
    }

    /// «Extend…»: the four quick lifetimes, added to the current expiry (or
    /// to now, once it passed), and a date of the person's own.
    private func extendMenu(_ onSet: @escaping (Int64?) -> Void) -> some View {
        Menu {
            ForEach(ExpiryPreset.quick) { preset in
                Button(preset.extendLabel) {
                    guard let lifetime = preset.lifetimeMs else { return }
                    onSet(ExpiryFormatting.extended(expiresAtMs, by: lifetime, now: ExpiryFormatting.now()))
                }
            }
            Divider()
            Button(ExpiryPreset.custom.label) {
                let now = ExpiryFormatting.now()
                customDate = ExpiryFormatting.date(ExpiryFormatting.extended(expiresAtMs, by: ExpiryFormatting.dayMs, now: now))
                choosingDate = true
            }
        } label: {
            HStack(spacing: 6) {
                Text("Extend…")
                Text(verbatim: "▾").font(.ui(10)).accessibilityHidden(true)
            }
            .font(.ui(14, .medium))
            .foregroundStyle(Palette.tinta)
            .padding(.horizontal, 12)
            .frame(minHeight: 36)
            .background(Palette.papel)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
    }

    /// «Custom date…»: until when, within klav-core's bounds.
    private var datePopover: some View {
        let problem = ExpiryFormatting.problem(ExpiryFormatting.ms(customDate), now: ExpiryFormatting.now())
        return VStack(alignment: .leading, spacing: 12) {
            Text("Extend until")
                .font(.ui(14, .semibold)).foregroundStyle(Palette.tinta)
            DatePicker(selection: $customDate, in: ExpiryFormatting.customRange(including: customDate),
                       displayedComponents: [.date, .hourAndMinute]) {
                Text("Expiry date and time")
            }
            .labelsHidden()
            .tint(Palette.cobalto)
            #if os(iOS)
            // Inside a popover: wheels, never a second popover.
            .datePickerStyle(.wheel)
            #endif
            if let problem {
                Text(verbatim: problem).font(.ui(12.5)).foregroundStyle(Palette.rojo)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { choosingDate = false }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                Button("Extend") {
                    choosingDate = false
                    onSet?(ExpiryFormatting.ms(customDate))
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .disabled(problem != nil || busy)
            }
        }
        .padding(16)
        .frame(width: 340)
        .background(Palette.papel)
        .presentationCompactAdaptation(.popover)
    }
}
