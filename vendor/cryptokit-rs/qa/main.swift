// Standalone checks for the local Swift bridge. No key access or authentication.
import Foundation
import LocalAuthentication
import Security

func expect(_ error: NSError, _ status: Int32, line: UInt = #line) {
    for fallback in [CK_KEY_FAILED, CK_SIGNATURE_FAILED] {
        let actual = ckAuthenticationStatus(error, fallback: fallback)
        precondition(actual == status, "Unexpected bridge status at line \(line)")
    }
}

func local(_ code: LAError.Code) -> NSError {
    NSError(domain: LAError.errorDomain, code: code.rawValue)
}

func security(_ code: OSStatus, underlying: NSError? = nil) -> NSError {
    let info = underlying.map { [NSUnderlyingErrorKey: $0] }
    return NSError(domain: NSOSStatusErrorDomain, code: Int(code), userInfo: info)
}

expect(local(.userCancel), CK_AUTHENTICATION_CANCELED)
expect(local(.systemCancel), CK_AUTHENTICATION_INTERRUPTED)
expect(local(.appCancel), CK_AUTHENTICATION_INTERRUPTED)
expect(local(.authenticationFailed), CK_AUTHENTICATION_FAILED)
expect(security(errSecUserCanceled), CK_AUTHENTICATION_CANCELED)
expect(security(errSecAuthFailed), CK_AUTHENTICATION_FAILED)
expect(security(errSecUserCanceled, underlying: local(.systemCancel)), CK_AUTHENTICATION_INTERRUPTED)
expect(security(errSecAuthFailed, underlying: local(.userCancel)), CK_AUTHENTICATION_CANCELED)

// Numeric collisions, string matches and unavailable UI do not identify a cancellation.
for error in [
    local(.userFallback), local(.notInteractive), security(errSecInteractionNotAllowed),
    NSError(domain: "other", code: LAError.userCancel.rawValue),
    NSError(domain: "other", code: Int(errSecUserCanceled)),
    NSError(domain: "other", code: 0, userInfo: [NSLocalizedDescriptionKey: "User canceled"]),
] {
    for fallback in [CK_KEY_FAILED, CK_SIGNATURE_FAILED] {
        precondition(ckAuthenticationStatus(error, fallback: fallback) == fallback)
    }
}

let handle = ck_authentication_context_create(nil)!
defer { ck_authentication_context_release(handle) }
precondition(ck_authentication_context_set_interaction_not_allowed(handle, 1, nil) == CK_OK)
let reason = "sign \"résumé.pdf\" (key 012345abcdef)"
let status = Array(reason.utf8).withUnsafeBufferPointer {
    ck_authentication_context_set_localized_reason(handle, $0.baseAddress, UInt($0.count), nil)
}
precondition(status == CK_OK)
let context = try ckAuthenticationContext(handle)!
precondition(context.localizedReason == reason && context.interactionNotAllowed)
precondition(ck_authentication_context_set_localized_reason(handle, nil, 0, nil) == CK_INVALID_ARGUMENT)
precondition(context.localizedReason == reason)
print("CryptoKit authentication status and reason checks passed")
