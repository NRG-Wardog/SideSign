import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Separate from RemoteMac: selecting this context changes ownership, not SRP/2FA wire policy.
public enum OwnedODAAuthentication {
    @TaskLocal public static var current: OwnedODAAuthenticationContext?

    public static func data(for request: URLRequest, legacySession: URLSession,
                            remoteSelected: Bool, validateAfterResponse: Bool = true) async throws -> (Data, URLResponse) {
        // V3_GRANDSLAM_CLIENT_NAME_V1: see GrandSlamClientName below.
        let request = GrandSlamClientName.applied(to: request)
        guard let step = grandSlamStep(of: request) else {
            return try await respelled(request, legacySession: legacySession,
                                       remoteSelected: remoteSelected, validateAfterResponse: validateAfterResponse)
        }
        // V3_GRANDSLAM_OPENING_RECORD_V1: see GrandSlamOpeningRecord below.
        let opening = GrandSlamOpeningRecord.current
        opening?.willSend(step)
        var reply = try await respelled(request, legacySession: legacySession,
                                        remoteSelected: remoteSelected, validateAfterResponse: validateAfterResponse)
        // V3_GRANDSLAM_BUSY_V1: see GrandSlamBusy below.
        for halfSeconds in GrandSlamBusy.pauses(before: step) where GrandSlamBusy.isBusy(reply.1) {
            await opening?.wasBusy()
            for _ in 0..<halfSeconds {
                try await Task.sleep(nanoseconds: 500_000_000)
                try checkActive(remoteSelected: remoteSelected)
            }
            reply = try await transmit(GrandSlamClientSpelling.shared.first(for: request)?.request ?? request,
                                       legacySession: legacySession, remoteSelected: remoteSelected,
                                       validateAfterResponse: validateAfterResponse)
        }
        await opening?.received(reply, for: step)
        return reply
    }

    private static func respelled(_ request: URLRequest, legacySession: URLSession,
                                  remoteSelected: Bool, validateAfterResponse: Bool) async throws -> (Data, URLResponse) {
        // V3_GRANDSLAM_CLIENT_SPELLING_V1: see GrandSlamClientSpelling below.
        let spelling = GrandSlamClientSpelling.shared
        guard let first = spelling.first(for: request) else {
            return try await transmit(request, legacySession: legacySession,
                                      remoteSelected: remoteSelected, validateAfterResponse: validateAfterResponse)
        }
        let reply = try await transmit(first.request, legacySession: legacySession,
                                       remoteSelected: remoteSelected, validateAfterResponse: validateAfterResponse)
        guard let second = spelling.second(for: request, after: first, response: reply.1) else { return reply }
        try Task.checkCancellation()
        let retried = try await transmit(second.request, legacySession: legacySession,
                                         remoteSelected: remoteSelected, validateAfterResponse: validateAfterResponse)
        spelling.remember(second, response: retried.1)
        return retried
    }

    private static func transmit(_ request: URLRequest, legacySession: URLSession,
                                 remoteSelected: Bool, validateAfterResponse: Bool) async throws -> (Data, URLResponse) {
        guard let context = current else {
            try checkActive(remoteSelected: remoteSelected)
            return try await legacySession.data(for: request)
        }
        guard !remoteSelected else { throw OwnedODAAuthenticationError.conflictingRoutes }
        try context.checkActive()
        let result = try await withTaskCancellationHandler {
            try await context.session.data(for: request)
        } onCancel: { context.invalidate() }
        if validateAfterResponse { try context.checkActive() }
        return result
    }

    // Cancel ends the session of a sign-in at any moment, also in a pause or while the reply before
    // this request is still being handled. Creating a request in an ended URLSession raises an
    // exception and ends the app.
    private static func checkActive(remoteSelected: Bool) throws {
        if let context = current { try context.checkActive() }
        else if remoteSelected { try ILoaderRemoteAuthentication.current?.checkActive() }
    }
}

/// The step a request to Apple's sign-in address performs, or nil for any other request.
private func grandSlamStep(of request: URLRequest) -> String? {
    guard request.url?.scheme == "https", request.url?.host == "gsa.apple.com",
          request.url?.path == "/grandslam/GsService2", let body = request.httpBody,
          let root = try? PropertyListSerialization.propertyList(from: body, format: nil) as? [String: Any],
          let parameters = root["Request"] as? [String: Any] else { return nil }
    return parameters["o"] as? String
}

/// What one sign-in attempt learned from Apple's opening reply. Apple refuses most
/// new Anisette identities there with -29004, before it looks at the account, and
/// gives one identity the same answer every time (FrizzleM/SideInstaller 02dea161).
/// The caller may then try a new identity, but only while no password proof has been
/// sent. Only the transport writes here, from Apple's own reply to the opening step.
/// `onAccepted` runs when that reply goes on to the password proof instead, before the
/// proof is sent: the identity has passed, whatever becomes of the rest of the sign-in.
/// Once Apple has accepted the proof as well, a later failure says nothing about it.
/// `onBusy` runs for each reply that only asks to come back later.
public final class GrandSlamOpeningRecord: @unchecked Sendable {
    @TaskLocal public static var current: GrandSlamOpeningRecord?
    private static let identityRefusal = -29004
    private let lock = NSLock()
    private let onAccepted: (@Sendable () async -> Void)?
    private let onBusy: (@Sendable () async -> Void)?
    private var refused = false
    private var passedOpening = false
    private var passedProof = false

    public init(onAccepted: (@Sendable () async -> Void)? = nil, onBusy: (@Sendable () async -> Void)? = nil) {
        self.onAccepted = onAccepted; self.onBusy = onBusy
    }

    public var identityRefusedBeforeProof: Bool { lock.withLock { refused && !passedOpening } }
    public var proofSent: Bool { lock.withLock { passedOpening } }
    public var proofAccepted: Bool { lock.withLock { passedProof } }

    fileprivate func willSend(_ step: String) {
        guard step != "init" else { return }
        lock.withLock { passedOpening = true }
    }

    fileprivate func wasBusy() async { await onBusy?() }

    fileprivate func received(_ reply: (Data, URLResponse), for step: String) async {
        guard step == "init" || step == "complete" else { return }
        let code = Self.code(reply)
        lock.withLock {
            if step == "init" { refused = code == Self.identityRefusal }
            else if code == 0 { passedProof = true }
        }
        if step == "init", code == 0 { await onAccepted?() }
    }

    private static func code(_ reply: (Data, URLResponse)) -> Int? {
        guard (reply.1 as? HTTPURLResponse)?.statusCode == 200,
              let root = try? PropertyListSerialization.propertyList(from: reply.0, format: nil) as? [String: Any],
              let envelope = root["Response"] as? [String: Any],
              let status = envelope["Status"] as? [String: Any],
              // Apple asks for a resync first and has not answered yet.
              status["hsc"] as? Int != 434 else { return nil }
        return status["ec"] as? Int
    }
}

/// Apple's sign-in server says now and then, to any request, that it cannot answer (HTTP 5xx)
/// or has too many of them (429). It has not looked at the request then, and usually answers a
/// moment later. Each such reply used to end the sign-in: 66 of them in three days in another
/// app (cartouche-app/Cartouche#606). iLoader repeats a 429 as well. The two steps that hold
/// neither the password proof nor a code are sent again after these pauses, in half seconds.
/// The proof is sent once: nobody can tell whether Apple counted one it did not answer.
enum GrandSlamBusy {
    static func pauses(before step: String) -> [Int] { step == "init" || step == "apptokens" ? [1, 2, 4, 8] : [] }

    static func isBusy(_ response: URLResponse) -> Bool {
        guard let status = (response as? HTTPURLResponse)?.statusCode else { return false }
        return status == 429 || (500...599).contains(status)
    }
}

/// Since 2026-12-25 Apple is reported to answer the opening handshake with -20970,
/// without looking at the account, when the request names no app
/// (FrizzleM/SideInstaller 02dea161). The password exchange says truthfully that
/// it comes from SideStore. The names are fixed: the installed bundle identifier
/// carries the owner's team and is never sent. Later steps stay as they were.
enum GrandSlamClientName {
    static let headers = ["X-Apple-I-Client-Bundle-Id": "com.SideStore.SideStore",
                          "X-Apple-Client-App-Name": "SideStore"]

    static func applied(to request: URLRequest) -> URLRequest {
        guard let step = grandSlamStep(of: request), step == "init" || step == "complete" else { return request }
        var named = request
        headers.forEach { named.setValue($1, forHTTPHeaderField: $0) }
        return named
    }
}

/// Apple's sign-in front door refuses some spellings of the OS name in the client
/// header with an HTML 503, before it reads the request. On 2026-12-23 it refused
/// "macOS" and accepted "Mac OS X". Send the accepted spelling; if the opening
/// handshake step is refused that way, send it once more with the other one, so a
/// later reversal needs no new build. No other request and no other reply changes
/// the spelling, and only the sign-in address is changed.
final class GrandSlamClientSpelling: @unchecked Sendable {
    struct Attempt {
        let index: Int
        let request: URLRequest
    }

    static let shared = GrandSlamClientSpelling()
    private static let tokens = ["<Mac OS X;", "<macOS;"]
    private static let header = "X-Mme-Client-Info"
    private let lock = NSLock()
    private var preferred = 0

    func first(for request: URLRequest) -> Attempt? {
        let index = lock.withLock { preferred }
        return Self.respelled(request, index)
    }

    func second(for request: URLRequest, after first: Attempt, response: URLResponse) -> Attempt? {
        guard Self.isRefusal(response), grandSlamStep(of: request) == "init" else { return nil }
        return Self.respelled(request, 1 - first.index)
    }

    /// The later steps of the same sign-in must use the spelling that was accepted.
    func remember(_ attempt: Attempt, response: URLResponse) {
        guard !Self.isRefusal(response) else { return }
        lock.withLock { preferred = attempt.index }
    }

    private static func respelled(_ request: URLRequest, _ index: Int) -> Attempt? {
        guard request.url?.scheme == "https", request.url?.host == "gsa.apple.com",
              request.url?.path == "/grandslam/GsService2",
              let value = request.value(forHTTPHeaderField: header),
              let present = tokens.first(where: { value.contains($0) }) else { return nil }
        var copy = request
        copy.setValue(value.replacingOccurrences(of: present, with: tokens[index]), forHTTPHeaderField: header)
        return Attempt(index: index, request: copy)
    }

    private static func isRefusal(_ response: URLResponse) -> Bool {
        (response as? HTTPURLResponse)?.statusCode == 503 && response.mimeType?.lowercased() == "text/html"
    }
}

public enum OwnedODAAuthenticationError: Error, Sendable {
    case revoked, overlappingFetch, conflictingRoutes, staleBlob
}

/// Each authentication operation owns one context. Each native fetch must drain
/// before its task completes. Invalidation never substitutes a legacy provider.
public final class OwnedODAAuthenticationContext: @unchecked Sendable {
    public let session: URLSession
    private let lock = NSLock()
    private let isAuthorized: @Sendable () -> Bool
    private let fetcher: @Sendable (Data?) async throws -> (data: AnisetteData, newBlob: Data?)
    private let canceller: @Sendable () -> Void
    private var invalidated = false
    private var currentBlob: Data?
    private var pendingBlob: Data?
    private var active: Task<AnisetteData, Error>?
    private var fetching = false

    public init(existingBlob: Data?, isAuthorized: @escaping @Sendable () -> Bool,
                canceller: @escaping @Sendable () -> Void,
                fetcher: @escaping @Sendable (Data?) async throws -> (data: AnisetteData, newBlob: Data?)) {
        currentBlob = existingBlob
        self.isAuthorized = isAuthorized; self.canceller = canceller; self.fetcher = fetcher
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil; configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 30; configuration.timeoutIntervalForResource = 60
        session = URLSession(configuration: configuration)
    }

    deinit { session.invalidateAndCancel() }

    public func checkActive() throws {
        try Task.checkCancellation()
        guard isAuthorized(), lock.withLock({ !invalidated }) else {
            throw OwnedODAAuthenticationError.revoked
        }
    }

    public func invalidate() {
        let task = lock.withLock { () -> Task<AnisetteData, Error>? in
            invalidated = true; pendingBlob = nil
            return active
        }
        session.invalidateAndCancel()
        task?.cancel()
        canceller()
    }

    /// Awaiting this method joins even a cancelled native worker. It is not a timeout shortcut.
    public func finish() async {
        invalidate()
        let task = lock.withLock { active }
        _ = await task?.result
    }

    public func fetch() async throws -> AnisetteData {
        try checkActive()
        let task: Task<AnisetteData, Error> = try lock.withLock {
            guard !invalidated else { throw OwnedODAAuthenticationError.revoked }
            guard !fetching else { throw OwnedODAAuthenticationError.overlappingFetch }
            fetching = true
            let blob = currentBlob
            // Publish the child under the same lock that invalidation/finish reads.
            // No cancellation can observe an admitted worker without its drain handle.
            let child = Task<AnisetteData, Error> { [self] in
                try checkActive()
                let result = try await fetcher(blob)
                try checkActive()
                try lock.withLock {
                    guard !invalidated else { throw OwnedODAAuthenticationError.revoked }
                    if let fresh = result.newBlob {
                        guard !fresh.isEmpty, blob == nil || blob == fresh else {
                            throw OwnedODAAuthenticationError.staleBlob
                        }
                        currentBlob = fresh; pendingBlob = fresh
                    }
                }
                return result.data
            }
            active = child
            return child
        }
        defer { lock.withLock { active = nil; fetching = false } }
        return try await withTaskCancellationHandler {
            let value = try await task.value
            try checkActive()
            return value
        } onCancel: { self.invalidate() }
    }

    /// The caller captures this while authorized, then commits under its own
    /// compare-and-reserve identity transition and Keychain snapshot CAS.
    public func stagedBlobForCommit() throws -> Data? {
        try checkActive()
        return try lock.withLock {
            guard !invalidated, !fetching else { throw OwnedODAAuthenticationError.revoked }
            return pendingBlob
        }
    }

    /// Commit and invalidation have one linearization lock. The supplied closure
    /// must synchronously verify the caller's reserved identity and perform its
    /// snapshot-CAS write; it must not suspend or call this context recursively.
    public func commitStagedBlob(_ expected: Data?, commit: (Data?) throws -> Void) throws {
        try lock.withLock {
            try Task.checkCancellation()
            guard !invalidated, !fetching, pendingBlob == expected else {
                throw OwnedODAAuthenticationError.revoked
            }
            try commit(expected)
            pendingBlob = nil
        }
    }
}
