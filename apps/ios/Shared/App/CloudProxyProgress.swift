import SwiftUI

/// One status beside the action controls, including when both Stop and
/// Set it up again are available.
struct CloudProxyProgress: View {
    let action: HostedProxyAction?

    var body: some View {
        if let action {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small).accessibilityHidden(true)
                Text(verbatim: CloudProxyWords.busyLabel(action))
                    .font(.ui(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
