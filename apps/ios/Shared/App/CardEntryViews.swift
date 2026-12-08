import SwiftUI

/// What the item editor says under a card's fields, on the iPhone and the
/// Mac (`CardEntry`): the network and bank of the number with its Luhn
/// check, a month that doesn't exist or a card that expired, and the names
/// already on the person's cards. `compact`: the Mac's sizes.
struct CardFieldNote: View {
    let field: String
    let values: [String: String]
    var holderNames: [String] = []
    var compact = false
    var chooseHolder: (String) -> Void = { _ in }

    private var font: Font { compact ? .ui(12) : .ui(14, relativeTo: .footnote) }

    var body: some View {
        switch field {
        case "number": number
        case "expiry": expiry
        case "cardholder": holders
        default: EmptyView()
        }
    }

    @ViewBuilder
    private var number: some View {
        let typed = values["number"] ?? ""
        let label = CardEntry.label(CardEntry.detect(typed))
        let check = CardEntry.check(typed)
        if label != nil || check != .none {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if let label {
                    Tag(text: label, color: Palette.tinta)
                        .accessibilityLabel(Text("Card: \(label)"))
                }
                switch check {
                case .valid:
                    HStack(spacing: 4) {
                        IconView(icon: .check)
                        Text("The number looks right.")
                    }
                    .font(font).foregroundStyle(Palette.gris)
                case .failsChecksum:
                    note("This number doesn’t pass the card check: look for a typo. You can still save it.",
                         color: Palette.rojo)
                case .none:
                    EmptyView()
                }
            }
        }
    }

    @ViewBuilder
    private var expiry: some View {
        let shown = values["expiry"] ?? ""
        switch CardEntry.expiryState(shown) {
        case .invalidMonth:
            note("The month goes from 01 to 12.", color: Palette.rojo)
        case .expired:
            note("This card expired in \(shown). You can still save it.", color: Palette.gris)
        case .valid, .none:
            EmptyView()
        }
    }

    @ViewBuilder
    private var holders: some View {
        let suggestions = CardEntry.holderSuggestions(typed: values["cardholder"] ?? "", names: holderNames)
        if !suggestions.isEmpty {
            HStack(spacing: 12) {
                Text("Saved names:").font(font).foregroundStyle(Palette.gris)
                ForEach(suggestions, id: \.self) { name in
                    Button(name) { chooseHolder(name) }
                        .buttonStyle(LinkButtonStyle())
                        .lineLimit(1)
                        .accessibilityLabel(Text("Use \(name) as the cardholder name"))
                }
            }
        }
    }

    private func note(_ key: LocalizedStringKey, color: Color) -> some View {
        Text(key)
            .font(font)
            .foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }
}
