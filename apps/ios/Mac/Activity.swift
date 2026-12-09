import AppKit

/// When the app tells `klavd` the person is using it (`activity`, which
/// puts off its idle lock, T31; docs/klavd.md §2): only after the person's
/// own input, while Klav is unlocked and the app is in front, and at most
/// once every `interval(idleLockSecs:)`. Nothing here runs on a timer: the
/// status poll and the vault's reads never come here.
struct ActivityThrottle {
    /// At most one `activity` a minute, and one a minute while the idle
    /// lock isn't known.
    static let minute: TimeInterval = 60
    /// The shortest gap between two, whatever the idle lock.
    static let shortest: TimeInterval = 5

    /// How often for an idle lock of `idleLockSecs` (`status`; 0 while
    /// `klavd` isn't running): a third of it, so a short `--idle-lock`
    /// doesn't lock a person who keeps typing, between 5 s and a minute.
    static func interval(idleLockSecs: UInt64) -> TimeInterval {
        guard idleLockSecs > 0 else { return minute }
        return min(minute, max(shortest, TimeInterval(idleLockSecs / 3)))
    }

    private(set) var sentAt: Date?

    /// Whether this input sends one now. When it does, the next waits the
    /// interval for `idleLockSecs`; input that sends nothing moves nothing.
    mutating func shouldSend(at now: Date, unlocked: Bool, appActive: Bool, idleLockSecs: UInt64) -> Bool {
        guard unlocked, appActive else { return false }
        if let sentAt, now.timeIntervalSince(sentAt) < Self.interval(idleLockSecs: idleLockSecs) { return false }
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
        inFront(appActive: NSApp.isActive, windowIsKey: event.window?.isKeyWindow == true)
    }

    static func inFront(appActive: Bool, windowIsKey: Bool) -> Bool {
        appActive || windowIsKey
    }
}
