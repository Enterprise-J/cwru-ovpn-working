import Foundation
import Model

extension SessionMachine {
    var hasBootstrap: Bool { !intent.configuration.dnsBootstrapServers.isEmpty }

    var authenticationOpen: Bool { signInURL != nil || timers[.signIn] != nil }

    var canRetrySignIn: Bool {
        phase == .connecting(.authPending) && connectedAt == nil && !retryUsed && presenting && !asleep && workerLive
    }

    mutating func resolveGateway(_ host: String, initial: Bool) {
        gatewayLookup = initial
        commands.append(.resolveGateway(attempt: instance, host: host, checkSinkhole: initial))
    }

    mutating func retryGateway() {
        guard phase == .connecting(.handshake), !handshakeObserved, !authenticationOpen, !bootstrapRetryUsed else { return }
        bootstrapRetryUsed = true
        if let host = preparation?.profile.firstRemoteHost, !NetworkValidation.isValidIPAddress(host) {
            resolveGateway(host, initial: false)
        }
    }

    mutating func finishLookup(attempt: UInt64, sinkholed: Bool, address: String?, at now: Instant) {
        guard attempt == instance, let initial = gatewayLookup else { return }
        gatewayLookup = nil
        guard phase == .connecting(.handshake) else { return }
        if initial {
            if sinkholed {
                let message: Message = address == nil
                    ? "This network blocks DNS for the VPN gateway, and the configured DNS bootstrap servers did not respond. Continuing with the system resolver."
                    : "This network blocks DNS for the VPN gateway. Connecting with the address from the configured DNS bootstrap servers."
                note(message)
                serverOverride = address
            }
            startWorker(at: now)
        } else if !handshakeObserved && !authenticationOpen {
            if let address { beginTeardown(restart: .bootstrap(address: address)) }
            else { note("Could not re-resolve the VPN gateway through the configured DNS bootstrap servers. Continuing with the system resolver.") }
        }
    }

    private static func timeout(_ info: String) -> Duration {
        var seconds: UInt?
        for clause in info.utf8.split(separator: 0x2C) {
            let fields = clause.split { $0 == 0x20 || (9...13).contains($0) }
            guard let first = fields.first, first.elementsEqual("timeout".utf8) else { continue }
            guard seconds == nil, fields.count == 2, let value = UInt(String(decoding: fields[1], as: UTF8.self)), value > 0 else {
                return .seconds(300)
            }
            seconds = value
        }
        return .seconds(Int(min(seconds ?? 300, 900)))
    }

    mutating func beginSignIn(_ info: String, at now: Instant) {
        if phase == .connecting(.configuring) { invalidateConfiguration() }
        if transportHealth == .stabilizing { degrade(.reconnecting, at: now) }
        if phase != .connected { phase = .connecting(.authPending) }
        cancel(.connecting)
        if timers[.signIn] == nil { arm(.signIn, at: now + Self.timeout(info)) }
        if !authReported && startupOutcome == nil {
            authReported = true
            commands.append(.launch(.authenticationPending))
        }
    }

    mutating func signInInformation(_ text: String, appControl: Bool) {
        switch appControl ? SignInURL.parse(appControl: text) : SignInURL.parse(info: text) {
        case nil: return
        case .failure(let error): signInFailure(error)
        case .success(let url):
            guard url.absoluteString.utf8.count <= 8192 else { signInFailure(.invalidRequest); return }
            signInGeneration += 1
            signInURL = url
            presenting = false
            commands.append(.ui(.closeAuthentication))
            if hasBootstrap {
                commands.append(.checkSignInDNS(generation: signInGeneration, host: url.host(percentEncoded: true)!))
            } else { present(signInGeneration) }
        }
    }

    private mutating func signInFailure(_ error: SignInURLError) {
        let event = switch error {
        case .invalidRequest: "INVALID_AUTH_REQUEST"
        case .unsupportedURLMethod: "UNSUPPORTED_AUTH_METHOD"
        case .unsupportedPrompt: "UNSUPPORTED_AUTH_CHALLENGE"
        }
        fail(event, error.message)
    }

    mutating func checkedDNS(_ generation: UInt64, sinkholed: Bool) {
        guard generation == signInGeneration, signInURL != nil else { return }
        if sinkholed && work == nil {
            work = .bootstrap(generation)
            commands.append(.installBootstrap(generation: generation))
        } else { present(generation) }
    }

    mutating func present(_ generation: UInt64) {
        guard generation == signInGeneration, let signInURL else { return }
        presenting = true
        commands += [.ui(.authenticate(url: SignInURL.presentation(signInURL), ephemeral: intent.configuration.webAuthSessionMode == .ephemeral,
                                       generation: generation)), .emit(.info, "Opening sign-in window.")]
    }

    mutating func closeSignIn(force: Bool = false) {
        if force || authenticationOpen { commands.append(.ui(.closeAuthentication)) }
        presenting = false
        signInURL = nil
    }

    mutating func signInAction(_ action: UIAction) {
        switch action {
        case .retrySignIn where canRetrySignIn:
            retryUsed = true
            beginTeardown(restart: .signInRetry)
        case .signInCancelled(let generation) where generation == signInGeneration && signInURL != nil:
            fail("AUTH_CANCELLED", "Sign-in was cancelled.")
        case .signInFailed(let generation) where generation == signInGeneration && signInURL != nil:
            fail("AUTH_SESSION_FAILED", "The sign-in session failed.")
        default: break
        }
    }
}
