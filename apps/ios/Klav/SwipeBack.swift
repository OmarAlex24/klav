import SwiftUI
import UIKit

extension View {
    /// For every screen in a navigation stack. Klav draws its own bar and
    /// back button, so iOS's bar is hidden, or on the side with Klav's
    /// buttons when `side` (`SideReader`).
    func ownBar(side: Bool = false) -> some View {
        toolbar(side ? .visible : .hidden, for: .navigationBar)
            .navigationBarBackButtonHidden(true)
            .background(SwipeBack())
    }
}

/// Without iOS's own back button, UIKit also turns off the swipe back, from
/// the edge and, since iOS 26, from anywhere on the screen. This gives both
/// back to the stack around it: they start only when there is a screen to
/// go back to, so the root never swallows the gesture. SwiftUI may reset
/// the recognizers, so each screen claims them when it appears and changes.
///
/// It is a controller of its own because an extension of
/// `UINavigationController` that overrides a method replaces UIKit's: doing
/// that with `viewDidLayoutSubviews` left the bar on the side with the
/// width of the closed iPhone Duo after opening it.
private struct SwipeBack: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> Claimer { Claimer() }
    func updateUIViewController(_ claimer: Claimer, context: Context) { claimer.claim() }

    final class Claimer: UIViewController, UIGestureRecognizerDelegate {
        override func viewDidLoad() {
            super.viewDidLoad()
            view.isUserInteractionEnabled = false
        }

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            claim()
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            claim()
        }

        func claim() {
            guard let stack = navigationController else { return }
            var pops = [stack.interactivePopGestureRecognizer]
            if #available(iOS 26, *) { pops.append(stack.interactiveContentPopGestureRecognizer) }
            for pop in pops.compactMap({ $0 }) {
                pop.isEnabled = true
                pop.delegate = self
            }
        }

        func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            (navigationController?.viewControllers.count ?? 0) > 1
        }
    }
}
