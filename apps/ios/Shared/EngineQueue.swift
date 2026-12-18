import Foundation

/// Where the apps run their blocking engine calls (`KlavCore` on the
/// iPhone, `klavd` through `DaemonEngine` on the Mac): GCD queues, never
/// Swift's cooperative pool. That pool has about one thread per core, and
/// a few calls stuck on a slow network held them all, so every other task
/// (search, copy, the screens' own) waited for one of them to end (the
/// slow-network regression of 2026-12-18). GCD gives a queue whose work
/// blocks more threads. What the person waits for and what nobody waits on
/// go on separate queues, so a pile of stuck polls never delays a search or
/// a reveal.
enum EngineQueue {
    /// What the person is waiting for: a search, a reveal, a copy, a
    /// decision.
    static let interactive = DispatchQueue(label: "app.klav.engine.interactive", qos: .userInitiated,
                                           attributes: .concurrent)
    /// Polls and reads nobody waits on.
    static let background = DispatchQueue(label: "app.klav.engine.background", qos: .utility,
                                          attributes: .concurrent)

    /// The queue for a call made at `priority`: `.userInitiated` and above
    /// are the person's.
    static func queue(for priority: TaskPriority) -> DispatchQueue {
        priority.rawValue >= TaskPriority.userInitiated.rawValue ? interactive : background
    }

    /// Runs the blocking `body` on the queue for `priority` and waits for
    /// it without holding a thread of the cooperative pool.
    static func run<T: Sendable>(priority: TaskPriority = .userInitiated,
                                 _ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue(for: priority).async { continuation.resume(with: Result(catching: body)) }
        }
    }

    /// ``run(priority:_:)`` for a body that cannot fail.
    static func value<T: Sendable>(priority: TaskPriority = .userInitiated,
                                   _ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            queue(for: priority).async { continuation.resume(returning: body()) }
        }
    }
}
