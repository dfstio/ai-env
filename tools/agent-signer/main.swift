// ai-env-agent-signer: signs agent tokens with an ML-DSA-65 key in this Mac's Secure Enclave, for `ai-env relay token`
// and `ai-env relay token-key`, which run it beside themselves (crates/ai-env-cli/src/bridge/relay/signer.rs).
//
// One JSON object on stdin, one on stdout, then the exit code; one key per process. It takes no argument, reads no file
// and no environment variable, starts nothing and logs nothing.
//
//   {"v":1,"op":"keygen"}                                          -> {"v":1,"ok":true,"blob":"B64","public_key":"B64"}
//   {"v":1,"op":"pubkey","blob":"B64"}                             -> {"v":1,"ok":true,"public_key":"B64"}
//   {"v":1,"op":"sign","blob":"B64","reason":"..","inputs":[".."]} -> {"v":1,"ok":true,"signatures":["B64"]}
//   a failure                                                      -> {"v":1,"ok":false,"error":"WORD","message":".."}
//
// The key never leaves the Secure Enclave. Its blob is the key wrapped by this Mac's Secure Enclave, of use nowhere else,
// and a signature needs a touch: `sign` shows one Touch ID dialog, whatever the number of inputs, and nothing else shows
// one. Whether a key insists on the touch is tried each time: one that signs without is refused.

import CoreGraphics
import CryptoKit
import CryptoTokenKit
import Darwin
import Foundation
import LocalAuthentication
import Security

let inputMax = 131_072
let publicKeyLength = 1_952
let signatureLength = 3_309
let batchMax = 32
let signingInputMax = 2_860
let reasonMax = 200
let touchWaitS = 60.0

/// The words of a failure, each with its exit code.
enum Word: String {
    case failed
    case badInput = "bad_input"
    case cancelled
    case timeout
    case keyInvalid = "key_invalid"
    case unavailable

    var exitCode: Int32 {
        switch self {
        case .failed: 1
        case .badInput: 2
        case .cancelled: 3
        case .timeout: 4
        case .keyInvalid: 5
        case .unavailable: 6
        }
    }

    /// What `message` says before the deciding code. Apple's own texts can name the key, and are never passed on.
    var phrase: String {
        switch self {
        case .failed: "the Secure Enclave did not do it"
        case .badInput: "not a request of this program"
        case .cancelled: "the Touch ID dialog was cancelled"
        case .timeout: "nobody touched the sensor within 60 s"
        case .keyInvalid: "this Mac's Secure Enclave does not take the key"
        case .unavailable: "Touch ID cannot be asked now"
        }
    }
}

struct Failure: Error {
    let word: Word
    let detail: String
}

/// What a request asks for, checked as a whole before the Secure Enclave is asked anything.
enum Request {
    case keygen
    case publicKey(blob: Data)
    case sign(blob: Data, reason: String, inputs: [String])
}

// MARK: - The request

func badInput(_ detail: String) -> Failure {
    Failure(word: .badInput, detail: detail)
}

/// stdin to its end, at most `inputMax` bytes.
func readInput() throws -> Data {
    var input = Data()
    while let part = try? FileHandle.standardInput.read(upToCount: 65_536), !part.isEmpty {
        input.append(part)
        if input.count > inputMax { throw badInput("over \(inputMax) bytes") }
    }
    return input
}

func string(_ object: [String: Any], _ key: String) throws -> String {
    guard let value = object[key] as? String else { throw badInput("\(key) is not a string") }
    return value
}

/// Padded base64 in its one form, not empty.
func blob(_ object: [String: Any]) throws -> Data {
    let text = try string(object, "blob")
    guard let bytes = Data(base64Encoded: text), !bytes.isEmpty, bytes.base64EncodedString() == text else {
        throw badInput("blob is not base64")
    }
    return bytes
}

/// What a token's signature covers: two base64url segments.
func isSigningInput(_ text: String) -> Bool {
    let segments = text.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
    let plain = { (c: UInt8) -> Bool in
        switch c {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
            UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
            true
        default: false
        }
    }
    return text.utf8.count <= signingInputMax && segments.count == 2
        && segments.allSatisfy { !$0.isEmpty && $0.allSatisfy(plain) }
}

func parse(_ input: Data) throws -> Request {
    guard let object = (try? JSONSerialization.jsonObject(with: input)) as? [String: Any] else {
        throw badInput("not a JSON object")
    }
    guard let version = object["v"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(version), version == 1
    else { throw badInput("v is not 1") }
    let op = try string(object, "op")
    let expected: Set<String>
    switch op {
    case "keygen": expected = ["v", "op"]
    case "pubkey": expected = ["v", "op", "blob"]
    case "sign": expected = ["v", "op", "blob", "reason", "inputs"]
    default: throw badInput("no such op")
    }
    guard Set(object.keys) == expected else { throw badInput("not the keys of \(op)") }
    switch op {
    case "keygen": return .keygen
    case "pubkey": return .publicKey(blob: try blob(object))
    default: break
    }
    let reason = try string(object, "reason")
    guard (1...reasonMax).contains(reason.utf8.count), reason.utf8.allSatisfy({ (0x20...0x7e).contains($0) }),
        !reason.allSatisfy({ $0 == " " })
    else { throw badInput("reason is not 1 to \(reasonMax) printable characters") }
    guard let inputs = object["inputs"] as? [String], (1...batchMax).contains(inputs.count) else {
        throw badInput("inputs is not 1 to \(batchMax) strings")
    }
    guard inputs.allSatisfy(isSigningInput) else { throw badInput("an input is not a signing input") }
    return .sign(blob: try blob(object), reason: reason, inputs: inputs)
}

// MARK: - Apple's errors

/// `error` and what lies under it, 8 levels at most.
func levels(_ error: Error) -> [NSError] {
    var found: [NSError] = []
    var queue = [error as NSError]
    while !queue.isEmpty && found.count < 8 {
        let next = queue.removeFirst()
        found.append(next)
        if let under = next.userInfo[NSUnderlyingErrorKey] as? NSError { queue.append(under) }
        if let under = next.userInfo[NSMultipleUnderlyingErrorsKey] as? [NSError] { queue.append(contentsOf: under) }
    }
    return found
}

/// kIOReturnNotPermitted, 0xe00002e2, as an OSStatus: a locked screen.
let notPermitted = Int(Int32(bitPattern: 0xe000_02e2))

/// The codes of each word, by domain, in the order they are asked: the first word that any level matches is the answer.
let codes: [(word: Word, la: [Int], tk: [Int], os: [Int])] = [
    (.unavailable, [-1004, -4, -5, -6, -7, -8, -12, -13], [-9, -2, -7], [-25308, notPermitted]),
    (.keyInvalid, [], [-3, -10], [-26275, -25300]),
    (.cancelled, [-2, -1, -3], [-4, -5], [-128]),
]

func classify(_ error: Error) -> Failure {
    if let failure = error as? Failure { return failure }
    let found = levels(error)
    for (word, la, tk, os) in codes {
        for level in found {
            let (name, wanted) =
                switch level.domain {
                case LAError.errorDomain: ("LA", la)
                case TKError.errorDomain: ("TK", tk)
                case NSOSStatusErrorDomain: ("OSStatus", os)
                default: ("", [Int]())
                }
            if wanted.contains(level.code) { return Failure(word: word, detail: "\(name) \(level.code)") }
        }
    }
    let last = found.last.map { "\($0.domain) \($0.code)" } ?? "no code"
    return Failure(word: .failed, detail: last)
}

// MARK: - The Secure Enclave

/// The key's rule: this Mac alone, unlocked, and a finger enrolled now or later; never the password.
func accessControl() throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard
        let rule = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryAny], &error)
    else {
        if let error { throw error.takeRetainedValue() as Error }
        throw Failure(word: .failed, detail: "no access control")
    }
    return rule
}

func needSecureEnclave() throws {
    guard SecureEnclave.isAvailable else { throw Failure(word: .unavailable, detail: "no Secure Enclave") }
}

/// The key of `blob`, loaded with dialogs forbidden, once it refused to sign that way: a key that signs without a touch
/// is none of ours.
func guarded(_ blob: Data) throws -> SecureEnclave.MLDSA65.PrivateKey {
    let quiet = LAContext()
    quiet.interactionNotAllowed = true
    defer { quiet.invalidate() }
    let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: quiet)
    do {
        _ = try key.signature(for: Data("ai-env-agent-signer: does this key ask for a touch?".utf8))
    } catch {
        let asks = levels(error).contains { $0.domain == LAError.errorDomain && $0.code == LAError.Code.notInteractive.rawValue }
        guard asks else { throw error }
        return key
    }
    throw Failure(word: .keyInvalid, detail: "it signs without a touch")
}

func publicBytes(_ key: SecureEnclave.MLDSA65.PrivateKey) throws -> String {
    let bytes = key.publicKey.rawRepresentation
    guard bytes.count == publicKeyLength else { throw Failure(word: .failed, detail: "a public key of \(bytes.count) bytes") }
    return bytes.base64EncodedString()
}

func keygen() throws -> String {
    try needSecureEnclave()
    let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl())
    let blob = key.dataRepresentation
    let loaded: String
    do {
        loaded = try publicBytes(guarded(blob))
    } catch {
        // Whatever the new key did, it is not one to keep.
        throw Failure(word: .failed, detail: "the new key: \(classify(error).detail)")
    }
    guard try publicBytes(key) == loaded else { throw Failure(word: .failed, detail: "the blob is another key") }
    return #""blob":"\#(blob.base64EncodedString())","public_key":"\#(loaded)""#
}

/// LocalAuthentication's answer, which arrives on a queue of its own.
final class Reply: @unchecked Sendable {
    private let lock = NSLock()
    private var kept: (Bool, Error?) = (false, nil)

    var value: (Bool, Error?) {
        get { lock.withLock { kept } }
        set { lock.withLock { kept = newValue } }
    }
}

/// Whether somebody can answer a dialog: a session at the screen, not locked.
func needScreen() throws {
    guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        throw Failure(word: .unavailable, detail: "no session at the screen")
    }
    if session["CGSSessionScreenIsLocked"] as? Bool == true {
        throw Failure(word: .unavailable, detail: "the screen is locked")
    }
}

/// One dialog, then every signature, or none.
func sign(blob: Data, reason: String, inputs: [String]) throws -> String {
    try needSecureEnclave()
    try needScreen()
    _ = try guarded(blob)
    let context = LAContext()
    context.localizedFallbackTitle = ""
    let (reply, done) = (Reply(), DispatchSemaphore(value: 0))
    context.evaluateAccessControl(try accessControl(), operation: .useKeySign, localizedReason: reason) { granted, error in
        reply.value = (granted, error)
        done.signal()
    }
    if done.wait(timeout: .now() + touchWaitS) == .timedOut {
        context.invalidate()
        throw Failure(word: .timeout, detail: "\(Int(touchWaitS)) s")
    }
    let (granted, error) = reply.value
    guard granted else { throw error ?? Failure(word: .failed, detail: "refused without an error") }
    let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: context)
    let signatures = try inputs.map { input in
        let signature = try key.signature(for: Data(input.utf8))
        guard signature.count == signatureLength else { throw Failure(word: .failed, detail: "a signature of \(signature.count) bytes") }
        return "\"\(signature.base64EncodedString())\""
    }
    return #""signatures":[\#(signatures.joined(separator: ","))]"#
}

// MARK: - The answer

/// Every text of an answer is base64, a word, or ASCII of this file and Apple's domain names: nothing to escape.
func answer(_ line: String, exit code: Int32) -> Never {
    var rest = Data((line + "\n").utf8)
    while !rest.isEmpty {
        let written = rest.withUnsafeBytes { Darwin.write(STDOUT_FILENO, $0.baseAddress, $0.count) }
        guard written > 0 else { exit(Word.failed.exitCode) }
        rest.removeFirst(written)
    }
    // At once: a context that was granted signs on after `invalidate()` (measured), so it ends with its process.
    exit(code)
}

func run() throws -> String {
    guard CommandLine.arguments.count == 1 else { throw badInput("it takes no argument") }
    switch try parse(readInput()) {
    case .keygen: return try keygen()
    case .publicKey(let blob):
        try needSecureEnclave()
        return #""public_key":"\#(try publicBytes(guarded(blob)))""#
    case .sign(let blob, let reason, let inputs): return try sign(blob: blob, reason: reason, inputs: inputs)
    }
}

var noCore = rlimit(rlim_cur: 0, rlim_max: 0)
_ = setrlimit(RLIMIT_CORE, &noCore)
do {
    answer(#"{"v":1,"ok":true,\#(try run())}"#, exit: 0)
} catch {
    let failure = classify(error)
    answer(#"{"v":1,"ok":false,"error":"\#(failure.word.rawValue)","message":"\#(failure.word.phrase) (\#(failure.detail))"}"#, exit: failure.word.exitCode)
}
