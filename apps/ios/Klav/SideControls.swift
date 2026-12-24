import SwiftUI
import UIKit

/// Says whether iOS keeps a screen's controls on the side here: in the
/// iPhone Duo's strip under the clock, closed or open sideways. Open
/// upright and on every other iPhone, the screens draw their bar on top.
struct SideReader<Content: View>: View {
    @ViewBuilder var content: (_ side: Bool) -> Content

    var body: some View {
        if #available(iOS 27.1, *) {
            EdgeReader(content: content)
        } else {
            content(false)
        }
    }

    @available(iOS 27.1, *)
    private struct EdgeReader: View {
        @Environment(\.toolbarVerticalEdge) private var edge
        var content: (_ side: Bool) -> Content

        var body: some View { content(edge != nil) }
    }
}

/// A navigation stack that says where its screens' controls go. Its
/// structure is the same in every pose, so folding the phone keeps what is
/// typed and open.
struct SideStack<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        SideReader { side in
            NavigationStack(root: content).environment(\.controlsOnSide, side)
        }
    }
}

/// A sheet: its title, the button that closes it and its content. On the
/// closed iPhone Duo the button goes in the strip on the side; open, iOS
/// shows a sheet as a card away from the strip, with the bar on top.
struct SheetScreen<Content: View>: View {
    let title: LocalizedStringKey
    var close: LocalizedStringKey = "Done"
    /// For a sheet with steps: where there is one to go back to.
    var back: (() -> Void)?
    let action: () -> Void
    @ViewBuilder var content: () -> Content

    var body: some View {
        SideStack {
            VStack(spacing: 0) {
                SheetBar(title: title, close: close, back: back, action: action)
                content()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(Palette.papel)
            .sideControls(back: back.map { ("Back", $0) }, close: (close, action))
        }
    }
}

struct SheetBar: View {
    let title: LocalizedStringKey
    let close: LocalizedStringKey
    let back: (() -> Void)?
    let action: () -> Void
    @Environment(\.controlsOnSide) private var side

    var body: some View {
        HStack(spacing: 8) {
            if !side, let back { IconButton(icon: .back, label: "Back", action: back) }
            Title(title, size: 22)
            Spacer()
            if !side { Button(close, action: action).buttonStyle(SecondaryButtonStyle(compact: true)) }
        }
        .padding(.horizontal, 20)
        .frame(minHeight: 64)
        // Beside the strip it ends where the content does.
        .overlay(alignment: .bottom) { Rule().padding(.horizontal, side ? 20 : 0) }
    }
}

extension View {
    /// The bar of a screen in a stack: back and close in the strip on the
    /// side, or no iOS bar, where the screen draws its own.
    func sideControls(back: (label: LocalizedStringKey, action: () -> Void)? = nil,
                      close: (label: LocalizedStringKey, action: () -> Void)? = nil) -> some View {
        modifier(SideControls(back: back, close: close))
    }

    /// A screen pushed in a sheet: «‹ title» on top, or back in the strip.
    func backBar(_ title: LocalizedStringKey) -> some View { modifier(WithBackBar(title: title)) }
}

private struct SideControls: ViewModifier {
    let back: (label: LocalizedStringKey, action: () -> Void)?
    let close: (label: LocalizedStringKey, action: () -> Void)?
    @Environment(\.controlsOnSide) private var side

    func body(content: Content) -> some View {
        content
            .toolbar {
                if side {
                    // Back is always the first one, as on an item.
                    if let back {
                        ToolbarItem(placement: .cancellationAction) {
                            SideButton(icon: .back, label: back.label, action: back.action)
                        }
                    }
                    if let close {
                        ToolbarItem(placement: back == nil ? .cancellationAction : .topBarTrailing) {
                            SideButton(icon: .close, label: close.label, action: close.action)
                        }
                    }
                }
            }
            .ownBar(side: side)
    }
}

private struct WithBackBar: ViewModifier {
    let title: LocalizedStringKey
    @Environment(\.controlsOnSide) private var side
    @Environment(\.dismiss) private var dismiss

    func body(content: Content) -> some View {
        VStack(spacing: 0) {
            if !side { BackBar(title: title) }
            content
        }
        .background(Palette.papel)
        .toolbar { if side { SideBack(label: title) } }
        .ownBar(side: side)
    }
}

/// A button for the strip on the side: Klav's icon, and its name for
/// VoiceOver and for the menu iOS makes when they don't all fit.
struct SideButton: View {
    let icon: Icon
    let label: LocalizedStringKey
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Label { Text(label) } icon: { icon.image }
        }
        .tint(Palette.tinta)
    }
}

/// The way back, first in the strip.
struct SideBack: ToolbarContent {
    let label: LocalizedStringKey
    @Environment(\.dismiss) private var dismiss

    var body: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            SideButton(icon: .back, label: label) { dismiss() }
        }
    }
}

/// Keeps what is added after it in a group of its own: beside the vault,
/// «Edit» is about the open item and «+» is not.
struct SideGap: ToolbarContent {
    var body: some ToolbarContent {
        if #available(iOS 26, *) { ToolbarSpacer(.fixed, placement: .topBarTrailing) }
    }
}

extension ToolbarContent {
    /// Goes last into the «…» menu iOS makes when they don't all fit, as
    /// with the keyboard open.
    @MainActor @ToolbarContentBuilder
    func keptInView() -> some ToolbarContent {
        if #available(iOS 27, *) { visibilityPriority(.high) } else { self }
    }
}

private extension Icon {
    /// The icon as a template image: iOS's bars only take those.
    var image: Image {
        let size: CGFloat = 22
        let drawn = UIGraphicsImageRenderer(size: CGSize(width: size, height: size)).image { context in
            let stroke = StrokeStyle(lineWidth: 1.5 * size / 16, lineCap: .square)
            context.cgContext.addPath(path(in: CGRect(x: 0, y: 0, width: size, height: size)).strokedPath(stroke).cgPath)
            context.cgContext.fillPath()
        }
        return Image(uiImage: drawn.withRenderingMode(.alwaysTemplate))
    }
}
