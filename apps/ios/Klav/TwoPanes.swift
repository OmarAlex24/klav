import SwiftUI

/// Says whether there is room for `TwoPanes`: the open iPhone Duo held
/// sideways (951 pt). Upright (669 pt), closed, in half of the screen and on
/// every other iPhone, the screens keep their single column. The width
/// decides, not the size class, which is also regular upright, where the
/// system hides the second pane.
struct WidthReader<Content: View>: View {
    static var wideFrom: CGFloat { 700 }

    @ViewBuilder var content: (_ wide: Bool, _ size: CGSize) -> Content

    var body: some View {
        GeometryReader { geo in
            content(geo.size.width >= Self.wideFrom, geo.size)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

/// Two panes side by side, where `WidthReader` says there is room. The
/// system keeps the seam on the fold while the phone is half open.
struct TwoPanes<Leading: View, Trailing: View>: View {
    /// The leading pane's share of the width, when the phone is flat.
    var ratio: CGFloat
    @ViewBuilder var leading: Leading
    @ViewBuilder var trailing: Trailing

    var body: some View {
        if #available(iOS 27.1, *) {
            ArrangementView {
                leading.splitArrangementLayoutRatio(ratio)
            } secondary: {
                trailing
            }
            .arrangementViewStyle(.split.axes(.horizontal))
        } else {
            HStack(spacing: 0) {
                leading.frame(maxWidth: .infinity)
                trailing.frame(maxWidth: .infinity)
            }
        }
    }
}

/// The right pane before an item is chosen.
struct NoItemChosen: View {
    /// Items draw their bar on top here.
    var bar = true

    var body: some View {
        VStack(spacing: 0) {
            // As tall as an item's bar, so its line doesn't appear and
            // disappear.
            if bar { Color.clear.frame(height: 56).overlay(alignment: .bottom) { Rule() } }
            VStack(spacing: 0) {
                DitherView(kind: .keyhole(open: 0), palette: .mask, pixel: 4)
                    .frame(width: 132, height: 132)
                    .crossCorners()
                Title("Choose an item", size: 22)
                    .padding(.top, 24)
                Text("It opens here, and your vault stays beside it.")
                    .font(.ui(15, relativeTo: .subheadline))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
            }
            .multilineTextAlignment(.center)
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Palette.papel)
        .accessibilityElement(children: .combine)
    }
}
