//! The worker handshake (R-7 to R-13): the transcript, the nonce, `verify_proof`, `AuthFault`.
//!
//! The worker signs P's transcript (R-8), which the relay builds with P's own function and never re-implements;
//! the signature is checked with W/M's `PublicKey::verify` against the whitelisted key (R-10). Every fault reaches
//! the worker as the same `authentication failed` (R-11): the fault's word is for the tunnel line only, and every
//! shaped `Hello` costs one verify of its own algorithm (F5), so a refusal takes as long whether or not the id is
//! whitelisted.

use std::time::{Duration, SystemTime};

use ai_env_relay_proto::v1::{AuthProof, Hello};
use ai_env_worker::keys::{self, Alg, PublicKey};

use crate::files::{Loaded, Watched};
use crate::lists::{WorkerEntry, Workers};

/// P's transcript (P-R25) and its 27-byte domain, from ai-env-source's `wire` (review A-M13; was the proto crate's,
/// Q-R1).
pub use ai_env_source::wire::{transcript, DOMAIN as AUTH_DOMAIN};

/// `Challenge.nonce`'s length.
pub const NONCE_LEN: usize = ai_env_source::wire::NONCE_LEN;
/// The protocols this relay speaks.
pub const SUPPORTED_PROTOCOLS: [u32; 1] = [ai_env_relay_proto::PROTOCOL];

/// 32 bytes from aws-lc-rs's `SystemRandom`.
pub fn new_nonce() -> [u8; NONCE_LEN] {
    use aws_lc_rs::rand::SecureRandom;
    let mut nonce = [0u8; NONCE_LEN];
    // A failing system RNG leaves nothing safe to do: no handshake may proceed on a guessable nonce (R-13).
    aws_lc_rs::rand::SystemRandom::new().fill(&mut nonce).expect("the system random generator works");
    nonce
}

/// Why a handshake failed: for the tunnel line only (the worker sees `authentication failed`, P-R9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFault {
    /// The whitelist was never loaded.
    NotLoaded,
    /// The whitelist is stale.
    Stale,
    /// A frame out of shape.
    Malformed,
    /// Another protocol.
    BadProtocol,
    /// An algorithm this relay does not know.
    BadAlg,
    /// No entry for the worker id.
    UnknownWorker,
    /// The entry lapsed.
    Expired,
    /// The signature does not verify.
    BadSignature,
    /// A frame out of order.
    OutOfOrder,
    /// The time budget passed.
    Timeout,
    /// The stream ended.
    Eof,
    /// `open()`: no client certificate on the connection (R-126; `admit`'s config lets none through).
    NoCert,
    /// `open()`: no entry in force holds the connection's certificate (R-126).
    UnknownCert,
    /// The key is right and the certificate another's, or the entry holds none (R-127).
    CertMismatch,
}

impl AuthFault {
    /// The tunnel line's `reason` (R-65): not_loaded, stale, malformed, bad_protocol, bad_alg, unknown_worker,
    /// expired, bad_signature, out_of_order, timeout, eof, no_cert, unknown_cert, cert_mismatch.
    pub fn word(self) -> &'static str {
        match self {
            AuthFault::NotLoaded => "not_loaded",
            AuthFault::Stale => "stale",
            AuthFault::Malformed => "malformed",
            AuthFault::BadProtocol => "bad_protocol",
            AuthFault::BadAlg => "bad_alg",
            AuthFault::UnknownWorker => "unknown_worker",
            AuthFault::Expired => "expired",
            AuthFault::BadSignature => "bad_signature",
            AuthFault::OutOfOrder => "out_of_order",
            AuthFault::Timeout => "timeout",
            AuthFault::Eof => "eof",
            AuthFault::NoCert => "no_cert",
            AuthFault::UnknownCert => "unknown_cert",
            AuthFault::CertMismatch => "cert_mismatch",
        }
    }

    /// R-102: a fault of the peer's, counted toward its certificate's ban: every fault but the relay's own (`NotLoaded`,
    /// `Stale`) and `Eof` (the client left; a shutdown yields it too).
    pub fn is_fault(self) -> bool {
        match self {
            AuthFault::NotLoaded | AuthFault::Stale | AuthFault::Eof => false,
            AuthFault::Malformed
            | AuthFault::BadProtocol
            | AuthFault::BadAlg
            | AuthFault::UnknownWorker
            | AuthFault::Expired
            | AuthFault::BadSignature
            | AuthFault::OutOfOrder
            | AuthFault::Timeout
            | AuthFault::NoCert
            | AuthFault::UnknownCert
            | AuthFault::CertMismatch => true,
        }
    }
}

/// The one signature verify of a handshake (F5); the unit tests count the calls and see the key.
fn verify_once(key: &PublicKey, signed: &[u8], signature: &[u8]) -> bool {
    #[cfg(test)]
    tests::VERIFIES.with(|n| n.set(n.get() + 1));
    #[cfg(test)]
    tests::VERIFIED_WITH.with(|k| k.set(Some(key.key_ref())));
    key.verify(signed, signature)
}

/// R-10's checks once both frames are in; the signature through WM's `PublicKey::verify`.
///
/// Every shaped `Hello` runs exactly one verify (F5): with the entry's key for a pair in force, else with the decoy of
/// the `Hello`'s own algorithm (`keys::decoy`), and the fault R-10's order names first is returned after it. So a
/// worker id that is unknown, holds another key or lapsed costs what a whitelisted one does, and the time of a refusal
/// says nothing about the whitelist. An unshaped one (an id that is no id, a key or a signature of another length than
/// its algorithm's) is refused before anything is hashed. An algorithm the relay does not know has Ed25519's lengths
/// and decoy.
///
/// R-127 is the last check: an entry with no `tls_fp`, no fingerprint presented, or the entry's `tls_fp` not the hex of
/// `cert_fp` is `CertMismatch`, so one worker's certificate never serves another's key (LD-R34).
pub fn verify_proof(
    workers: Option<&Workers>,
    relay_id: &str,
    nonce: &[u8; NONCE_LEN],
    hello: &Hello,
    proof: &AuthProof,
    cert_fp: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<WorkerEntry, AuthFault> {
    verify_with(workers, relay_id, nonce, hello, proof, cert_fp, now_unix, keys::decoy)
}

/// [`verify_proof`] with these decoys: the unit tests pass some whose private halves they hold.
#[allow(clippy::too_many_arguments)]
fn verify_with(
    workers: Option<&Workers>,
    relay_id: &str,
    nonce: &[u8; NONCE_LEN],
    hello: &Hello,
    proof: &AuthProof,
    cert_fp: Option<&[u8; 32]>,
    now_unix: u64,
    decoy: fn(Alg) -> &'static PublicKey,
) -> Result<WorkerEntry, AuthFault> {
    let known = Alg::of_wire(hello.alg);
    let alg = known.unwrap_or(Alg::Ed25519);
    let shaped = ai_env_worker::globs::valid_id(&hello.worker_id)
        && hello.public_key.len() == alg.public_key_len()
        && proof.signature.len() == alg.signature_len();
    if !shaped {
        // The lengths and the name before anything is hashed (P-R25), so a peer-sized field never reaches the
        // transcript (R-73). This fault is the frame's own, so refusing at once says nothing of the whitelist; R-10's
        // order still names `NotLoaded` first.
        return Err(if workers.is_none() { AuthFault::NotLoaded } else { AuthFault::Malformed });
    }
    let offered = PublicKey::from_raw(alg, &hello.public_key).map_err(|_| AuthFault::Malformed)?;
    // One key per worker id (LD-R6): the Hello's key must be the entry's, of the same algorithm, else the pair is
    // unknown.
    let entry = workers.and_then(|w| w.entry(&hello.worker_id)).filter(|e| e.key_ref() == Some(offered.key_ref()));
    let fault = if workers.is_none() {
        Some(AuthFault::NotLoaded)
    } else if !SUPPORTED_PROTOCOLS.contains(&hello.protocol) {
        Some(AuthFault::BadProtocol)
    } else if known.is_none() {
        Some(AuthFault::BadAlg)
    } else if entry.is_none() {
        Some(AuthFault::UnknownWorker)
    } else if workers.and_then(|w| w.in_force(&hello.worker_id, now_unix)).is_none() {
        Some(AuthFault::Expired)
    } else {
        None
    };
    // After a fault the verify is there for its time alone: whatever it says, the fault stands.
    let key = if fault.is_some() { decoy(alg) } else { &offered };
    let signed = transcript(relay_id, nonce, &hello.worker_id, hello.alg as u32, &hello.public_key, hello.protocol);
    let verified = verify_once(key, &signed, &proof.signature);
    match (fault, entry) {
        (Some(fault), _) => Err(fault),
        (None, Some(e)) if verified => match (e.tls_fp.as_deref(), cert_fp) {
            (Some(held), Some(presented)) if held == hex::encode(presented) => Ok(e.clone()),
            _ => Err(AuthFault::CertMismatch),
        },
        _ => Err(AuthFault::BadSignature),
    }
}

/// The workers file as R-10's first check, and `open()`'s (R-126), read it: loaded (`NotLoaded`) and fresh (`Stale`, R-17).
pub(crate) fn whitelist(workers: &Watched<Workers>, now: SystemTime, max_stale: Duration) -> Result<Loaded<Workers>, AuthFault> {
    let loaded = workers.loaded().ok_or(AuthFault::NotLoaded)?;
    if !crate::files::is_fresh(loaded.fresh_at, now, max_stale) {
        return Err(AuthFault::Stale);
    }
    Ok(loaded)
}

/// `Hello.sdk_version` as logged (R-10): itself when it is `^[0-9A-Za-z.+-]{1,32}$`, else `?`.
pub(crate) fn sdk_label(v: &str) -> String {
    let ok = !v.is_empty() && v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    if ok { v.to_string() } else { "?".to_string() }
}

/// What the handshake keeps of a verified worker.
pub(crate) struct Authed {
    pub(crate) entry: WorkerEntry,
    pub(crate) hello: Hello,
    pub(crate) whitelist_version: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::{test_key, test_mldsa_key};
    use ai_env_relay_proto::v1::SigAlg;
    use ai_env_worker::keys::{KeyRef, WorkerKey};
    use ai_env_worker::policy;
    use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
    use std::sync::OnceLock;

    thread_local! {
        /// `verify_once`'s calls on this thread.
        pub(super) static VERIFIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        /// The key of the last one.
        pub(super) static VERIFIED_WITH: std::cell::Cell<Option<KeyRef>> = const { std::cell::Cell::new(None) };
    }

    /// `f`'s result and how many verifies it ran.
    fn counted<T>(f: impl FnOnce() -> T) -> (T, u32) {
        VERIFIES.with(|n| n.set(0));
        let out = f();
        (out, VERIFIES.with(std::cell::Cell::get))
    }

    /// `f`'s result, how many verifies it ran and the key of the last.
    fn verified_with<T>(f: impl FnOnce() -> T) -> (T, u32, Option<KeyRef>) {
        VERIFIED_WITH.with(|k| k.set(None));
        let (out, verifies) = counted(f);
        (out, verifies, VERIFIED_WITH.with(std::cell::Cell::get))
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn sha(b: &[u8]) -> String {
        hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref())
    }

    fn nonce() -> [u8; NONCE_LEN] {
        std::array::from_fn(|i| i as u8)
    }

    fn hello(worker_id: &str, seed: u8) -> Hello {
        let key = test_key(seed).public_key();
        Hello { worker_id: worker_id.into(), alg: SigAlg::Ed25519 as i32, public_key: key.bytes().to_vec(), protocol: ai_env_relay_proto::PROTOCOL, sdk_version: "0.1.0".into() }
    }

    fn sign(seed: u8, relay_id: &str, nonce: &[u8; NONCE_LEN], h: &Hello) -> AuthProof {
        let t = transcript(relay_id, nonce, &h.worker_id, h.alg as u32, &h.public_key, h.protocol);
        AuthProof { signature: test_key(seed).sign(&t).to_vec() }
    }

    /// The fingerprint of `worker-a`'s client certificate in `workers`, and another's.
    const CERT_A: [u8; 32] = [0xa1; 32];
    const CERT_B: [u8; 32] = [0xb2; 32];

    fn entry(not_after: &str, tls_fp: Option<String>) -> Workers {
        let key = test_key(1).public_key().b64();
        let entry = WorkerEntry { worker_id: "worker-a".into(), alg: "ed25519".into(), public_key: Some(key), key_fp: None, sources: vec!["example.alpha*".into()], not_after: not_after.into(), tls_fp };
        crate::lists::parse_workers(policy::render_workers(&[entry]).unwrap().as_bytes()).unwrap()
    }

    fn workers(not_after: &str) -> Workers {
        entry(not_after, Some(hex(&CERT_A)))
    }

    /// Test key number `n` of `alg`.
    fn worker_key(alg: Alg, n: u8) -> WorkerKey {
        match alg {
            Alg::Ed25519 => test_key(n).into(),
            Alg::MlDsa65 => test_mldsa_key(n).into(),
        }
    }

    fn hello_of(worker_id: &str, key: &WorkerKey) -> Hello {
        Hello { worker_id: worker_id.into(), alg: key.alg().wire() as i32, public_key: key.public_key().bytes().to_vec(), protocol: ai_env_relay_proto::PROTOCOL, sdk_version: "0.1.0".into() }
    }

    fn proof_of(key: &WorkerKey, h: &Hello) -> AuthProof {
        let t = transcript("relay-test", &nonce(), &h.worker_id, h.alg as u32, &h.public_key, h.protocol);
        AuthProof { signature: key.sign(&t).unwrap() }
    }

    /// `workers`' list with this key in place of its own.
    fn list_of(key: &WorkerKey, not_after: &str) -> Workers {
        let (alg, public_key, key_fp) = policy::key_fields(&key.public_key().key_ref());
        let entry = WorkerEntry { alg, public_key, key_fp, ..workers(not_after).entries[0].clone() };
        crate::lists::parse_workers(policy::render_workers(&[entry]).unwrap().as_bytes()).unwrap()
    }

    /// The decoy of `alg` that these tests pass to `verify_with`: made as the real one is, its private half at hand.
    fn held_decoy(alg: Alg) -> &'static (WorkerKey, PublicKey) {
        static HELD: OnceLock<[(WorkerKey, PublicKey); 2]> = OnceLock::new();
        let made = |alg: Alg| {
            let key = WorkerKey::generate(alg).unwrap();
            let public = key.public_key();
            (key, public)
        };
        let [ed25519, ml_dsa_65] = HELD.get_or_init(|| [made(Alg::Ed25519), made(Alg::MlDsa65)]);
        match alg {
            Alg::Ed25519 => ed25519,
            Alg::MlDsa65 => ml_dsa_65,
        }
    }

    fn test_decoy(alg: Alg) -> &'static PublicKey {
        &held_decoy(alg).1
    }

    /// The transcript for relay `relay-test`, nonce 00 to 1f, `worker-a`, algorithm 1 and protocol 1: every byte frozen
    /// but the key's. ai-env-worker's `signer.rs` (WM-T10), ai-env-relay's `handshake.rs` (unit 7) and ai-env-cli's
    /// `bridge/relay/agent.rs` (WM-T37) hold the same bytes, so all three sign one message.
    fn golden_transcript(public_key: &[u8]) -> Vec<u8> {
        let head = "0000001b61692d656e762f72656c61792f776f726b65722d617574682f76310000000a72656c61792d7465737400000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000008776f726b65722d610000000400000001";
        let mut out: Vec<u8> = (0..head.len()).step_by(2).map(|i| u8::from_str_radix(&head[i..i + 2], 16).expect("hex")).collect();
        out.extend([0, 0, 0, 32]);
        out.extend(public_key);
        out.extend([0, 0, 0, 4, 0, 0, 0, 1]);
        out
    }

    /// Unit 7.
    #[test]
    fn the_transcript_is_the_golden_bytes() {
        let key = test_key(1);
        let pk = key.public_key();
        let t = transcript("relay-test", &nonce(), "worker-a", 1, pk.bytes(), 1);
        assert_eq!(t.len(), 145);
        let mut golden = golden_transcript(pk.bytes());
        assert_eq!(t, golden);
        let sig = key.sign(&t);
        let key = UnparsedPublicKey::new(&ED25519, pk.bytes());
        assert!(key.verify(&golden, &sig).is_ok(), "the golden bytes are signed");
        golden[0] ^= 1;
        assert!(key.verify(&golden, &sig).is_err(), "a changed byte");
        assert_eq!(AUTH_DOMAIN.len(), 27);
        // P's vector (P-T1).
        let p = transcript("relay-test", &[7; 32], "w1", 1, &[1; 32], 1);
        assert_eq!(p.len(), 139);
        assert_eq!(sha(&p)[..8], *"1f2d4d18");
    }

    /// Unit 8.
    #[test]
    fn verify_proof_accepts_the_golden_and_refuses_each_change() {
        let not_after = "2027-01-01T23:59:59Z";
        let w = workers(not_after);
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let n = nonce();
        let h = hello("worker-a", 1);
        let proof = sign(1, "relay-test", &n, &h);
        let cert = Some(&CERT_A);
        let ok = verify_proof(Some(&w), "relay-test", &n, &h, &proof, cert, now).expect("the golden proof, with its certificate");
        assert_eq!(ok.worker_id, "worker-a");

        let mut other_nonce = n;
        other_nonce[0] ^= 1;
        assert_eq!(verify_proof(Some(&w), "relay-test", &other_nonce, &h, &proof, cert, now), Err(AuthFault::BadSignature));
        assert_eq!(verify_proof(Some(&w), "relay-other", &n, &h, &proof, cert, now), Err(AuthFault::BadSignature));
        let hb = Hello { worker_id: "worker-b".into(), ..h.clone() };
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &hb, &sign(1, "relay-test", &n, &hb), cert, now), Err(AuthFault::UnknownWorker));
        let h2 = hello("worker-a", 2);
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h2, &sign(2, "relay-test", &n, &h2), cert, now), Err(AuthFault::UnknownWorker));
        let h0 = Hello { alg: 0, ..h.clone() };
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h0, &sign(1, "relay-test", &n, &h0), cert, now), Err(AuthFault::BadAlg));
        let hp = Hello { protocol: 1, ..h.clone() };
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &hp, &sign(1, "relay-test", &n, &hp), cert, now), Err(AuthFault::BadProtocol));
        let mut flipped = proof.clone();
        flipped.signature[10] ^= 0x01;
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &flipped, cert, now), Err(AuthFault::BadSignature));
        let short = AuthProof { signature: proof.signature[..63].to_vec() };
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &short, cert, now), Err(AuthFault::Malformed));
        let at = policy::unix_of(not_after).unwrap();
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &proof, cert, at + 1), Err(AuthFault::Expired), "not_after one second before now");
        assert!(verify_proof(Some(&w), "relay-test", &n, &h, &proof, cert, at).is_ok(), "not_after equal to now");
        assert_eq!(verify_proof(None, "relay-test", &n, &h, &proof, cert, now), Err(AuthFault::NotLoaded));

        // R-127: the certificate is the last check. Another fingerprint, none, and an entry that holds none are each
        // `CertMismatch`; every other fault comes first (LD-R34), so the word means the key is right.
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &proof, Some(&CERT_B), now), Err(AuthFault::CertMismatch));
        assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &proof, None, now), Err(AuthFault::CertMismatch));
        let no_tls_fp = entry(not_after, None);
        assert_eq!(verify_proof(Some(&no_tls_fp), "relay-test", &n, &h, &proof, cert, now), Err(AuthFault::CertMismatch));
        assert_eq!(verify_proof(Some(&no_tls_fp), "relay-test", &n, &h, &proof, None, now), Err(AuthFault::CertMismatch), "none on either side is no match");
        for presented in [Some(&CERT_B), None] {
            assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &flipped, presented, now), Err(AuthFault::BadSignature));
            assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h, &proof, presented, at + 1), Err(AuthFault::Expired));
            assert_eq!(verify_proof(Some(&w), "relay-test", &n, &h2, &sign(2, "relay-test", &n, &h2), presented, now), Err(AuthFault::UnknownWorker));
        }
        // The words of R-126 and R-127, each a fault of the peer's (R-102).
        for (fault, word) in [(AuthFault::NoCert, "no_cert"), (AuthFault::UnknownCert, "unknown_cert"), (AuthFault::CertMismatch, "cert_mismatch")] {
            assert_eq!(fault.word(), word);
            assert!(fault.is_fault(), "{word}");
        }

        // The workers file as the tunnel reads it: not loaded, then stale (R-17).
        let dir = tempfile::tempdir().unwrap();
        let watched: Watched<Workers> = Watched::new(dir.path().join(crate::lists::WORKERS_FILE));
        let max = Duration::from_secs(900);
        let clock = SystemTime::UNIX_EPOCH + Duration::from_secs(now);
        assert!(matches!(whitelist(&watched, clock, max), Err(AuthFault::NotLoaded)));
        let body = policy::render_workers(&w.entries).unwrap();
        std::fs::write(dir.path().join(crate::lists::WORKERS_FILE), body).unwrap();
        watched.poll(Some(clock), crate::lists::parse_workers);
        assert!(whitelist(&watched, clock, max).is_ok());
        assert!(matches!(whitelist(&watched, clock + Duration::from_secs(901), max), Err(AuthFault::Stale)));
    }

    /// F5: every outcome of `verify_proof` for a shaped `Hello` runs exactly one verify, a refusal's as a success's;
    /// an unshaped one runs none and hashes nothing, however large its id (P-R25). The decoy is no test list's key, and
    /// a proof made with one admits nobody.
    #[test]
    fn every_outcome_verifies_once() {
        let not_after = "2027-01-01T23:59:59Z";
        let w = workers(not_after);
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let n = nonce();
        let h = hello("worker-a", 1);
        let good = sign(1, "relay-test", &n, &h);
        let hb = Hello { worker_id: "worker-b".into(), ..h.clone() };
        let h2 = hello("worker-a", 2);
        let h0 = Hello { alg: 0, ..h.clone() };
        let hp = Hello { protocol: 1, ..h.clone() };
        let mut flipped = good.clone();
        flipped.signature[10] ^= 0x01;
        let short = AuthProof { signature: good.signature[..63].to_vec() };
        // A Hello as large as the public face decodes (`catalog_max_bytes`), its id all of it.
        let huge = Hello { worker_id: "w".repeat(256 * 1024), ..h.clone() };
        let lapsed = policy::unix_of(not_after).unwrap() + 1;
        let cases = [
            ("the golden proof", Some(&w), &h, good.clone(), now, Ok("worker-a"), 1),
            ("a flipped signature", Some(&w), &h, flipped, now, Err(AuthFault::BadSignature), 1),
            ("an unknown id", Some(&w), &hb, sign(1, "relay-test", &n, &hb), now, Err(AuthFault::UnknownWorker), 1),
            ("another key", Some(&w), &h2, sign(2, "relay-test", &n, &h2), now, Err(AuthFault::UnknownWorker), 1),
            ("a lapsed entry", Some(&w), &h, good.clone(), lapsed, Err(AuthFault::Expired), 1),
            ("another alg", Some(&w), &h0, sign(1, "relay-test", &n, &h0), now, Err(AuthFault::BadAlg), 1),
            ("another protocol", Some(&w), &hp, sign(1, "relay-test", &n, &hp), now, Err(AuthFault::BadProtocol), 1),
            ("no whitelist", None, &h, good.clone(), now, Err(AuthFault::NotLoaded), 1),
            ("a short signature", Some(&w), &h, short.clone(), now, Err(AuthFault::Malformed), 0),
            ("a 256 KiB worker id", Some(&w), &huge, good.clone(), now, Err(AuthFault::Malformed), 0),
            ("no whitelist, a short signature", None, &h, short, now, Err(AuthFault::NotLoaded), 0),
        ];
        for (what, list, hello, proof, at, want, n_verifies) in cases {
            let (got, verifies) = counted(|| verify_proof(list, "relay-test", &n, hello, &proof, Some(&CERT_A), at));
            assert_eq!(got.as_ref().map(|e| e.worker_id.as_str()), want.as_ref().copied(), "{what}");
            assert_eq!(verifies, n_verifies, "{what}: one verify for a shaped Hello, whatever the outcome; none for an unshaped one");
        }
        // R-127's fault comes after the one verify too.
        for (what, presented) in [("another certificate", Some(&CERT_B)), ("no certificate", None)] {
            let (got, verifies) = counted(|| verify_proof(Some(&w), "relay-test", &n, &h, &good, presented, now));
            assert_eq!(got, Err(AuthFault::CertMismatch), "{what}");
            assert_eq!(verifies, 1, "{what}");
        }

        let (decoy, decoy_public) = held_decoy(Alg::Ed25519);
        let test_keys: Vec<PublicKey> = [1u8, 2, 5, 7].iter().map(|n| test_key(*n).public_key()).collect();
        for public in [keys::decoy(Alg::Ed25519), decoy_public] {
            assert!(!test_keys.contains(public), "no test key");
            assert!(w.entries.iter().all(|e| e.key_ref() != Some(public.key_ref())), "in no list");
        }
        let with_decoy = |worker_id: &str| {
            let hd = Hello { worker_id: worker_id.into(), public_key: decoy_public.bytes().to_vec(), ..h.clone() };
            let t = transcript("relay-test", &n, &hd.worker_id, hd.alg as u32, &hd.public_key, hd.protocol);
            let pd = AuthProof { signature: decoy.sign(&t).unwrap() };
            (hd, pd)
        };
        for (worker_id, at, want) in [("worker-a", now, AuthFault::UnknownWorker), ("worker-b", now, AuthFault::UnknownWorker)] {
            let (hd, pd) = with_decoy(worker_id);
            assert_eq!(verify_with(Some(&w), "relay-test", &n, &hd, &pd, Some(&CERT_A), at, test_decoy), Err(want), "{worker_id}: the decoy's own proof");
        }
        // Signed with the decoy for the entry's own key: the decoy is never the entry's key, lapsed or not.
        let t = transcript("relay-test", &n, &h.worker_id, h.alg as u32, &h.public_key, h.protocol);
        let pd = AuthProof { signature: decoy.sign(&t).unwrap() };
        assert_eq!(verify_with(Some(&w), "relay-test", &n, &h, &pd, Some(&CERT_A), now, test_decoy), Err(AuthFault::BadSignature));
        assert_eq!(verify_with(Some(&w), "relay-test", &n, &h, &pd, Some(&CERT_A), lapsed, test_decoy), Err(AuthFault::Expired));
    }

    /// F5 for both algorithms: the one verify of a shaped `Hello` is with the key it brought or, after a fault, with
    /// its own algorithm's decoy. The other's would refuse the signature for its length, at once.
    #[test]
    fn either_algorithm_verifies_once_with_its_key_or_its_decoy() {
        let not_after = "2027-01-01T23:59:59Z";
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let lapsed = policy::unix_of(not_after).unwrap() + 1;
        let n = nonce();
        for (alg, signed_len) in [(Alg::Ed25519, 145), (Alg::MlDsa65, 2065)] {
            let (key, another) = (worker_key(alg, 1), worker_key(alg, 2));
            let w = list_of(&key, not_after);
            let h = hello_of("worker-a", &key);
            assert_eq!(transcript("relay-test", &n, &h.worker_id, h.alg as u32, &h.public_key, h.protocol).len(), signed_len, "{alg:?}");
            let good = proof_of(&key, &h);
            let hb = hello_of("worker-b", &key);
            let h2 = hello_of("worker-a", &another);
            let hp = Hello { protocol: 1, ..h.clone() };
            let huge = Hello { worker_id: "w".repeat(256 * 1024), ..h.clone() };
            let short_key = Hello { public_key: h.public_key[1..].to_vec(), ..h.clone() };
            let mut flipped = good.clone();
            flipped.signature[10] ^= 0x01;
            let short = AuthProof { signature: good.signature[1..].to_vec() };
            let long = AuthProof { signature: [good.signature.as_slice(), &[0u8]].concat() };
            let own = Some(key.public_key().key_ref());
            let decoy = Some(keys::decoy(alg).key_ref());
            assert_ne!(own, decoy);
            let cases = [
                ("the golden proof", Some(&w), &h, good.clone(), now, Ok("worker-a"), own),
                ("a flipped signature", Some(&w), &h, flipped, now, Err(AuthFault::BadSignature), own),
                ("an unknown id", Some(&w), &hb, proof_of(&key, &hb), now, Err(AuthFault::UnknownWorker), decoy),
                ("another key", Some(&w), &h2, proof_of(&another, &h2), now, Err(AuthFault::UnknownWorker), decoy),
                ("a lapsed entry", Some(&w), &h, good.clone(), lapsed, Err(AuthFault::Expired), decoy),
                ("another protocol", Some(&w), &hp, proof_of(&key, &hp), now, Err(AuthFault::BadProtocol), decoy),
                ("no whitelist", None, &h, good.clone(), now, Err(AuthFault::NotLoaded), decoy),
                ("a short signature", Some(&w), &h, short.clone(), now, Err(AuthFault::Malformed), None),
                ("a long signature", Some(&w), &h, long, now, Err(AuthFault::Malformed), None),
                ("a short key", Some(&w), &short_key, good.clone(), now, Err(AuthFault::Malformed), None),
                ("a 256 KiB worker id", Some(&w), &huge, good.clone(), now, Err(AuthFault::Malformed), None),
                ("no whitelist, a short signature", None, &h, short, now, Err(AuthFault::NotLoaded), None),
                ("no whitelist, a short key", None, &short_key, good.clone(), now, Err(AuthFault::NotLoaded), None),
            ];
            for (what, list, hello, proof, at, want, with) in cases {
                let (got, verifies, key) = verified_with(|| verify_proof(list, "relay-test", &n, hello, &proof, Some(&CERT_A), at));
                assert_eq!(got.as_ref().map(|e| e.worker_id.as_str()), want.as_ref().copied(), "{alg:?}, {what}");
                assert_eq!((verifies, key), (u32::from(with.is_some()), with), "{alg:?}, {what}");
            }
            for (what, presented) in [("another certificate", Some(&CERT_B)), ("no certificate", None)] {
                let got = verified_with(|| verify_proof(Some(&w), "relay-test", &n, &h, &good, presented, now));
                assert_eq!(got, (Err(AuthFault::CertMismatch), 1, own), "{alg:?}, {what}");
            }
        }
    }

    /// No algorithm passes for the other: its key under the other's entry is an unknown pair, though its proof is good,
    /// and a `Hello` with the other's lengths is out of shape. A number of no algorithm has Ed25519's lengths and
    /// decoy.
    #[test]
    fn a_key_of_the_other_algorithm_is_refused() {
        let not_after = "2027-01-01T23:59:59Z";
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let n = nonce();
        let tried = |w: &Workers, h: &Hello, p: &AuthProof| verified_with(|| verify_proof(Some(w), "relay-test", &n, h, p, Some(&CERT_A), now).map(|e| e.alg));
        for (alg, other) in [(Alg::Ed25519, Alg::MlDsa65), (Alg::MlDsa65, Alg::Ed25519)] {
            let (own, others) = (worker_key(alg, 1), worker_key(other, 1));
            let (w, w_others) = (list_of(&own, not_after), list_of(&others, not_after));
            let (h, h_others) = (hello_of("worker-a", &own), hello_of("worker-a", &others));
            let (proof, proof_others) = (proof_of(&own, &h), proof_of(&others, &h_others));
            assert_eq!(tried(&w_others, &h_others, &proof_others), (Ok(other.as_str().to_string()), 1, Some(others.public_key().key_ref())), "{other:?}: its own entry takes it");
            assert_eq!(tried(&w, &h_others, &proof_others), (Err(AuthFault::UnknownWorker), 1, Some(keys::decoy(other).key_ref())), "{other:?} under {alg:?}'s entry");

            let renamed = Hello { alg: h.alg, ..h_others.clone() };
            for (what, hello, proof) in [("the other's key and signature", &renamed, &proof_others), ("the other's key", &renamed, &proof), ("the other's signature", &h, &proof_others)] {
                assert_eq!(tried(&w, hello, proof), (Err(AuthFault::Malformed), 0, None), "{alg:?} with {what}");
            }
            for number in [0, 3, -1] {
                let unnamed = Hello { alg: number, ..h.clone() };
                let want = match alg {
                    Alg::Ed25519 => (Err(AuthFault::BadAlg), 1, Some(keys::decoy(Alg::Ed25519).key_ref())),
                    Alg::MlDsa65 => (Err(AuthFault::Malformed), 0, None),
                };
                assert_eq!(tried(&w, &unnamed, &proof_of(&own, &unnamed)), want, "number {number} with {alg:?}'s lengths");
            }
        }
    }

    /// 1952 bytes are a key, whatever they begin with. aws-lc-rs alone looks for a SubjectPublicKeyInfo in them first:
    /// it would refuse these, another parameter set's, without a verify.
    #[test]
    fn bytes_that_begin_as_another_keys_info_are_a_key_like_any_other() {
        use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_44_SIGNING};
        let not_after = "2027-01-01T23:59:59Z";
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let key = worker_key(Alg::MlDsa65, 1);
        let smaller = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let der: PublicKeyX509Der<'_> = smaller.public_key().as_der().unwrap();
        let mut offered = der.as_ref().to_vec();
        offered.resize(Alg::MlDsa65.public_key_len(), 0);
        assert!(PublicKey::from_raw(Alg::MlDsa65, &offered).is_ok(), "a key can be read from it");
        let h = Hello { public_key: offered, ..hello_of("worker-a", &key) };
        let got = verified_with(|| verify_proof(Some(&list_of(&key, not_after)), "relay-test", &nonce(), &h, &proof_of(&key, &h), Some(&CERT_A), now));
        assert_eq!(got, (Err(AuthFault::UnknownWorker), 1, Some(keys::decoy(Alg::MlDsa65).key_ref())));
    }

    /// Whoever held a decoy's private half would get no further: its proof verifies, and each fault stands. For an
    /// entry in force the entry's key is the one that counts.
    #[test]
    fn a_decoys_own_proof_admits_nobody() {
        let not_after = "2027-01-01T23:59:59Z";
        let now = policy::unix_of(not_after).unwrap() - 3600;
        let lapsed = policy::unix_of(not_after).unwrap() + 1;
        let n = nonce();
        for alg in [Alg::Ed25519, Alg::MlDsa65] {
            let (key, decoy) = (worker_key(alg, 1), &held_decoy(alg).0);
            let w = list_of(&key, not_after);
            let listed = hello_of("worker-a", &key);
            let its_own = hello_of("worker-a", decoy);
            let mut cases = vec![
                (None, its_own.clone(), now, AuthFault::NotLoaded),
                (Some(&w), Hello { protocol: 1, ..its_own.clone() }, now, AuthFault::BadProtocol),
                (Some(&w), its_own.clone(), now, AuthFault::UnknownWorker),
                (Some(&w), hello_of("worker-b", decoy), now, AuthFault::UnknownWorker),
                (Some(&w), listed.clone(), lapsed, AuthFault::Expired),
            ];
            if alg == Alg::Ed25519 {
                cases.push((Some(&w), Hello { alg: 3, ..its_own }, now, AuthFault::BadAlg));
            }
            for (list, hello, at, want) in cases {
                let proof = proof_of(decoy, &hello);
                let signed = transcript("relay-test", &n, &hello.worker_id, hello.alg as u32, &hello.public_key, hello.protocol);
                assert!(test_decoy(alg).verify(&signed, &proof.signature), "{alg:?}, {}: the decoy's signature is good", want.word());
                let got = verified_with(|| verify_with(list, "relay-test", &n, &hello, &proof, Some(&CERT_A), at, test_decoy));
                assert_eq!(got, (Err(want), 1, Some(test_decoy(alg).key_ref())), "{alg:?}, {}", want.word());
            }
            let own = Some(key.public_key().key_ref());
            for (signer, want) in [(decoy, Err(AuthFault::BadSignature)), (&key, Ok("worker-a".to_string()))] {
                let got = verified_with(|| verify_with(Some(&w), "relay-test", &n, &listed, &proof_of(signer, &listed), Some(&CERT_A), now, test_decoy).map(|e| e.worker_id));
                assert_eq!(got, (want, 1, own), "{alg:?}, an entry in force");
            }
        }
    }

    /// A handshake with several faults is refused for the first in this order, each one here with all the later ones: the
    /// list, the protocol, the algorithm, the pair of id and key, its end, the signature, the certificate.
    #[test]
    fn the_first_of_several_faults_is_named() {
        let not_after = "2027-01-01T23:59:59Z";
        let lapsed = policy::unix_of(not_after).unwrap() + 1;
        let now = lapsed - 3600;
        for alg in [Alg::Ed25519, Alg::MlDsa65] {
            let (key, another) = (worker_key(alg, 1), worker_key(alg, 2));
            let w = list_of(&key, not_after);
            let (listed, unlisted) = (hello_of("worker-a", &key), hello_of("worker-a", &another));
            let no_signature = AuthProof { signature: vec![0; alg.signature_len()] };
            let mut cases = vec![
                (None, Hello { protocol: 1, ..unlisted.clone() }, &no_signature, lapsed, AuthFault::NotLoaded),
                (Some(&w), Hello { protocol: 1, ..unlisted.clone() }, &no_signature, lapsed, AuthFault::BadProtocol),
                (Some(&w), unlisted.clone(), &no_signature, lapsed, AuthFault::UnknownWorker),
                (Some(&w), listed.clone(), &no_signature, lapsed, AuthFault::Expired),
                (Some(&w), listed.clone(), &no_signature, now, AuthFault::BadSignature),
            ];
            if alg == Alg::Ed25519 {
                let unnamed = Hello { alg: 3, ..unlisted };
                cases.push((None, Hello { protocol: 1, ..unnamed.clone() }, &no_signature, lapsed, AuthFault::NotLoaded));
                cases.push((Some(&w), Hello { protocol: 1, ..unnamed.clone() }, &no_signature, lapsed, AuthFault::BadProtocol));
                cases.push((Some(&w), unnamed, &no_signature, lapsed, AuthFault::BadAlg));
            }
            let good = proof_of(&key, &listed);
            cases.push((Some(&w), listed, &good, now, AuthFault::CertMismatch));
            for (list, hello, proof, at, want) in cases {
                assert_eq!(verify_proof(list, "relay-test", &nonce(), &hello, proof, Some(&CERT_B), at), Err(want), "{alg:?}, {}", want.word());
            }
        }
    }

    /// Unit 51 (R-102): which faults count toward an address's ban: all but the relay's own and the client's leaving.
    #[test]
    fn a_fault_of_the_peers_counts_and_no_other() {
        let table = [
            (AuthFault::NotLoaded, false),
            (AuthFault::Stale, false),
            (AuthFault::Malformed, true),
            (AuthFault::BadProtocol, true),
            (AuthFault::BadAlg, true),
            (AuthFault::UnknownWorker, true),
            (AuthFault::Expired, true),
            (AuthFault::BadSignature, true),
            (AuthFault::OutOfOrder, true),
            (AuthFault::Timeout, true),
            (AuthFault::Eof, false),
            (AuthFault::NoCert, true),
            (AuthFault::UnknownCert, true),
            (AuthFault::CertMismatch, true),
        ];
        for (fault, counts) in table {
            assert_eq!(fault.is_fault(), counts, "{}", fault.word());
        }
    }

    /// Unit 9.
    #[test]
    fn nonces_are_fresh() {
        let all: std::collections::HashSet<[u8; NONCE_LEN]> = (0..1000).map(|_| new_nonce()).collect();
        assert_eq!(all.len(), 1000);
        assert!(!all.contains(&[0u8; NONCE_LEN]));
    }

    #[test]
    fn sdk_versions_are_logged_only_in_their_shape() {
        assert_eq!(sdk_label("0.1.0+build-7"), "0.1.0+build-7");
        assert_eq!(sdk_label(""), "?");
        assert_eq!(sdk_label("0.1 beta"), "?");
        assert_eq!(sdk_label(&"1".repeat(33)), "?");
    }
}
