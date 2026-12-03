import SwiftUI

/// One tab of `PaneTabs`.
struct PaneTab<Value: Hashable>: Identifiable {
    let value: Value
    let title: Text
    var icon: Icon?
    /// How many there are, in grey after the name; none at zero.
    var count: Int?
    /// Something in it is wrong: a small red square after the name (red
    /// only for errors, docs/diseno-visual §2).
    var alert = false
    var id: Value { value }
}

/// Tabs on a hairline (docs/diseno-visual §7, «Pestañas»): grey text, the
/// chosen one in ink with a 2 pt rule under it, and a hairline closing the
/// row. No boxes and no colour: choosing a tab is not about agents or
/// time. When they don't fit, they scroll sideways.
struct PaneTabs<Value: Hashable>: View {
    let tabs: [PaneTab<Value>]
    let selected: Value
    /// Where the first tab starts: the pane's margin.
    var inset: CGFloat = 28
    let choose: (Value) -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 20) {
                ForEach(tabs) { tab in item(tab) }
            }
            .padding(.horizontal, inset)
        }
        .scrollBounceBehavior(.basedOnSize, axes: .horizontal)
        .frame(height: 34)
        // Under the chosen tab's rule, so that rule stays on top.
        .background(alignment: .bottom) { Rule() }
        .accessibilityElement(children: .contain)
    }

    private func item(_ tab: PaneTab<Value>) -> some View {
        let chosen = tab.value == selected
        return Button { if !chosen { choose(tab.value) } } label: {
            HStack(spacing: 6) {
                if let icon = tab.icon { IconView(icon: icon, size: 12) }
                tab.title
                    .font(.ui(12, chosen ? .medium : .regular))
                    .lineLimit(1)
                if let count = tab.count, count > 0 {
                    Text(count, format: .number)
                        .font(.ui(11)).monospacedDigit()
                        .foregroundStyle(Palette.gris)
                }
                if tab.alert {
                    Rectangle().fill(Palette.rojo).frame(width: 6, height: 6)
                }
            }
            .foregroundStyle(chosen ? Palette.tinta : Palette.gris)
            .frame(height: 34)
            .overlay(alignment: .bottom) {
                if chosen { Rectangle().fill(Palette.tinta).frame(height: 2) }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen ? .isSelected : [])
        .accessibilityValue(tab.alert ? Text("Needs attention") : Text(verbatim: ""))
    }
}

/// A pane with tabs (Agents, Sentinel; ADR 0055 §3.2) around the pane of
/// one tab: that pane's `PaneHeader` shows this name instead of its own,
/// and the tabs under its line.
struct PaneTabsHost {
    let title: LocalizedStringKey
    let tabs: AnyView
}

private struct PaneTabsHostKey: EnvironmentKey {
    static let defaultValue: PaneTabsHost? = nil
}

extension EnvironmentValues {
    var paneTabsHost: PaneTabsHost? {
        get { self[PaneTabsHostKey.self] }
        set { self[PaneTabsHostKey.self] = newValue }
    }
}

extension View {
    /// Shows this pane under `title`'s tabs: every tab is a section, so
    /// choosing one moves the window there.
    func paneTabs(_ title: LocalizedStringKey, _ tabs: [PaneTab<Section>], selected: Section,
                  choose: @escaping (Section) -> Void) -> some View {
        environment(\.paneTabsHost, PaneTabsHost(
            title: title,
            tabs: AnyView(PaneTabs(tabs: tabs, selected: selected, choose: choose))))
    }
}
