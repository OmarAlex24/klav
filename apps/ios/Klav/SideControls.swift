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

extension EnvironmentValues {
    /// The controls of this screen go in the strip on the side, so it draws
    /// no bar of its own. The vault sets it; sheets keep theirs on top.
    @Entry var controlsOnSide = false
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
