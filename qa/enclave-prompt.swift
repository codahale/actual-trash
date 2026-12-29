// Manual QA only. Use a new, unpersisted Secure Enclave key for each run.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

// Keep native error identities, never userInfo, keys or localized messages.
func report(_ error: Error, stage: String) {
    print("\(stage) threw \(type(of: error))")
    if case let CryptoKitError.underlyingCoreCryptoError(code) = error {
        print("corecrypto \(code)")
    }
    var current: NSError? = error as NSError
    for _ in 0..<8 {
        guard let cause = current else { break }
        print("\(cause.domain) \(cause.code)")
        current = cause.userInfo[NSUnderlyingErrorKey] as? NSError
    }
}

@available(macOS 26, *)
func run(_ mode: String) {
    typealias Key = SecureEnclave.MLDSA87.PrivateKey
    guard let acl = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil
    ) else { fail("Cannot create access control") }

    let noUI = mode == "no-ui" || mode == "invalid"
    func authentication(_ reason: String) -> LAContext {
        let auth = LAContext()
        auth.localizedReason = reason
        auth.interactionNotAllowed = noUI
        guard auth.localizedReason == reason, auth.interactionNotAllowed == noUI
        else { fail("macOS did not retain the authentication settings") }
        return auth
    }

    var stage = "generate"
    do {
        let original = try Key(accessControl: acl, authenticationContext: authentication("create a disposable QA key"))
        let data = original.dataRepresentation
        let message = Data("Disposable prompt check".utf8)
        let context = Data("actual-trash-v1 local:qa".utf8)
        for attempt in 1...(mode == "repeat" ? 2 : 1) {
            let auth = authentication("sign disposable QA message \(attempt)")
            defer { auth.invalidate() }
            stage = "reopen"
            let key = try Key(dataRepresentation: mode == "invalid" ? Data(data.prefix(4)) : data,
                              authenticationContext: auth)
            guard mode != "invalid", key.publicKey.rawRepresentation == original.publicKey.rawRepresentation
            else { fail("Unexpected key on reopen") }
            stage = "sign"
            let signature = try key.signature(for: message, context: context)
            guard mode != "no-ui" else { fail("Protected key signed without UI") }
            guard original.publicKey.isValidSignature(signature, for: message, context: context)
            else { fail("Invalid signature") }
            print("Signature \(attempt) verified")
        }
    } catch {
        report(error, stage: stage)
        if (mode == "no-ui" && stage == "sign") || (mode == "invalid" && stage == "reopen") {
            return
        }
        exit(1)
    }
}

let args = CommandLine.arguments
guard args.count == 2, ["sign", "repeat", "no-ui", "invalid"].contains(args[1])
else { fail("Expected sign, repeat, no-ui, or invalid") }
if #available(macOS 26, *) {
    run(args[1])
} else {
    fail("Requires macOS 26 or newer")
}
