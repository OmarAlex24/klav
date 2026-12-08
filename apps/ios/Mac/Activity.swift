import AppKit

/// When the app tells `klavd` the person is using it (`activity`, which
/// puts off its idle lock, T31; docs/klavd.md §2): only after the person's
/// own input, while Klav is unlocked and the app is in front, and at most
/// once every `interval`. Nothing here runs on a timer: the status poll and
/// the vault's reads never come here.
struct ActivityThrottle {
    /// At most one `activity` a minute.
    static let minute: TimeInterval = 60

    let interval: TimeInterval
    private(set) var sentAt: Date?

    init(interval: TimeInterval = ActivityThrottle.minute) {
        self.interval = interval
    }

    /// Whether this input sends one now. When it does, the next waits
    /// `interval`; input that sends nothing moves nothing.
    mutating func shouldSend(at now: Date, unlocked: Bool, appActive: Bool) -> Bool {
        guard unlocked, appActive else { return false }
        if let sentAt, now.timeIntervalSince(sentAt) < interval { return false }
        sentAt = now
        return true
    }
}

/// The person's own input, as AppKit hands it to this app: a key, a click
/// or the scroll wheel in one of its windows (a sheet too) or in the menu
/// bar's panel. A local monitor never sees another app's events.
@MainActor
enum ActivityMonitor {
    static let events: NSEvent.EventTypeMask = [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]

    /// The app is in front for `event`: active, or the event's window is
    /// the key window (the menu bar's panel can be key without activating
    /// the app). A scroll over a window of the app in the background is not.
    static func inFront(_ event: NSEvent) -> Bool {
        NSApp.isActive || event.window?.isKeyWindow == true
    }
}
