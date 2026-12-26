//! Signers (WM-R8): a signer never signs bytes it is handed; it builds the transcript
//! (`ai_env_source::wire::transcript`) from the challenge's fields itself.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::agent::{self, AgentError, Request, Response, SignRequest};
use crate::globs::valid_relay_id;
use crate::keys::{Alg, KeyFileError, PublicKey, WorkerKey};

/// One signature through the agent: one connection, within this budget (WM-R8).
const SIGN_BUDGET: Duration = Duration::from_secs(3);
/// The agent's refusals that a retry cannot cure (WM-R15's refused class); its other answers are transient.
const REFUSALS: [&str; 3] = ["wrong_key", "wrong_worker", "unsupported"];

/// The challenge's fields a signer needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    /// `Challenge.relay_id`.
    pub relay_id: String,
    /// `Challenge.nonce`: 32 bytes.
    pub nonce: Vec<u8>,
    /// The worker's id, as its `Hello` carries it.
    pub worker_id: String,
    /// The worker's `Hello.protocol`.
    pub protocol: u32,
}

/// Signs a worker's handshake.
pub trait Signer: Send + Sync + 'static {
    /// Its algorithm.
    fn alg(&self) -> Alg;
    /// Its public key.
    fn public_key(&self) -> PublicKey;
    /// The worker id this signer signs for, if it is bound to one (an agent's): `build()` refuses another.
    fn bound_worker_id(&self) -> Option<&str> {
        None
    }
    /// The signature of the transcript of `c`, its own `alg` and public key. One that is not as long as its `alg`'s
    /// signatures (`Alg::signature_len`) ends the tunnel, unsent.
    /// The form `#[async_trait]` expands to (LD-P2, Q-WM19), so an impl may be written either way.
    fn sign_worker_auth<'s, 'c, 'f>(&'s self, c: &'c AuthChallenge) -> crate::BoxFuture<'f, Result<Vec<u8>, SignError>>
    where
        's: 'f,
        'c: 'f,
        Self: 'f;
}

/// §P's transcript (P-R25) of `c` under `key` and its algorithm, after WM-R8's checks of the challenge: a
/// 32-byte nonce and a relay id that is a name. Every signer signs these bytes and no others.
pub(crate) fn transcript(c: &AuthChallenge, key: &PublicKey) -> Result<Vec<u8>, SignError> {
    if c.nonce.len() != ai_env_source::wire::NONCE_LEN {
        return Err(SignError::new(format!("the challenge's nonce is {} bytes, not {}", c.nonce.len(), ai_env_source::wire::NONCE_LEN)));
    }
    if !valid_relay_id(&c.relay_id) {
        return Err(SignError::new(format!("the challenge's relay id is not a name ({})", ai_env_source::names::NAME_RULE)));
    }
    Ok(ai_env_source::wire::transcript(&c.relay_id, &c.nonce, &c.worker_id, key.alg().wire() as i32 as u32, key.bytes(), c.protocol))
}

/// A signer over a 0600 key file (servers).
pub struct FileSigner {
    key: WorkerKey,
}

impl FileSigner {
    /// The key of that file (`keys::read_key_file`).
    pub fn open(path: impl AsRef<Path>) -> Result<FileSigner, KeyFileError> {
        crate::keys::read_key_file(path.as_ref()).map(FileSigner::from_key)
    }

    /// A signer of this key.
    pub fn from_key(key: impl Into<WorkerKey>) -> FileSigner {
        FileSigner { key: key.into() }
    }
}

impl Signer for FileSigner {
    fn alg(&self) -> Alg {
        self.key.alg()
    }

    fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    fn sign_worker_auth<'s, 'c, 'f>(&'s self, c: &'c AuthChallenge) -> crate::BoxFuture<'f, Result<Vec<u8>, SignError>>
    where
        's: 'f,
        'c: 'f,
        Self: 'f,
    {
        let signed = transcript(c, &self.key.public_key()).and_then(|t| self.key.sign(&t).map_err(|e| SignError::new(e.to_string())));
        Box::pin(std::future::ready(signed))
    }
}

/// A signer through the Mac's signing agent (`ai-env relay agent`).
pub struct AgentSigner {
    socket: PathBuf,
    worker_id: String,
    worker_key: PublicKey,
}

impl AgentSigner {
    /// Asks the agent's status once (its worker id and key); `None` is `agent::default_socket_path()`.
    pub async fn connect(socket: Option<PathBuf>) -> Result<AgentSigner, AgentError> {
        let socket = socket
            .or_else(agent::default_socket_path)
            .ok_or_else(|| AgentError::new(format!("no relay agent socket: set {} or HOME", agent::AGENT_SOCKET_ENV)))?;
        match agent::request(&socket, &Request::Status, agent::IO_TIMEOUT).await? {
            Response::Status(s) => Ok(AgentSigner { socket, worker_id: s.worker_id, worker_key: s.worker_key }),
            Response::Refused { error, .. } => Err(AgentError::new(format!("relay agent at {}: refused status: {error}", socket.display()))),
            _ => Err(AgentError::new(format!("relay agent at {}: an answer that is not its status", socket.display()))),
        }
    }
}

impl Signer for AgentSigner {
    fn alg(&self) -> Alg {
        self.worker_key.alg()
    }

    fn public_key(&self) -> PublicKey {
        self.worker_key.clone()
    }

    fn bound_worker_id(&self) -> Option<&str> {
        Some(&self.worker_id)
    }

    fn sign_worker_auth<'s, 'c, 'f>(&'s self, c: &'c AuthChallenge) -> crate::BoxFuture<'f, Result<Vec<u8>, SignError>>
    where
        's: 'f,
        'c: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let shown = self.socket.display();
            // Checked here too, so a bad challenge never reaches the agent; the agent builds its own copy.
            let expected = transcript(c, &self.worker_key).map_err(|e| SignError::new(format!("relay agent at {shown}: {e}")))?;
            let req = Request::SignWorkerAuth(SignRequest {
                worker_id: c.worker_id.clone(),
                relay_id: c.relay_id.clone(),
                nonce: c.nonce.clone(),
                key: self.worker_key.key_ref(),
                protocol: c.protocol,
            });
            match agent::request(&self.socket, &req, SIGN_BUDGET).await {
                Ok(Response::Signed { signature }) if self.worker_key.verify(&expected, &signature) => Ok(signature),
                Ok(Response::Signed { .. }) => Err(SignError::new(format!("relay agent at {shown}: its signature does not verify with its worker key"))),
                Ok(Response::Refused { error, message }) => {
                    let text = format!("relay agent at {shown}: refused: {error}: {message}");
                    Err(if REFUSALS.contains(&error.as_str()) { SignError::refusal(text) } else { SignError::new(text) })
                }
                Ok(_) => Err(SignError::new(format!("relay agent at {shown}: an answer that is not a signature"))),
                Err(e) => Err(SignError::new(e.to_string())),
            }
        })
    }
}

/// A signature refused or not made; it names the socket or the check, never a key. Phase 0 freezes the name;
/// W chooses its insides: the text, and whether a retry cannot cure it (WM-R15's refused class).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct SignError {
    message: String,
    refusal: bool,
}

impl SignError {
    /// A signature not made (the agent not answering, a bad challenge): the tunnel ends as transient.
    pub fn new(message: impl Into<String>) -> SignError {
        SignError { message: message.into(), refusal: false }
    }

    /// A refusal (a wrong key, a wrong worker, an unsupported protocol): the tunnel ends as refused and the
    /// next dial waits the refused floor (WM-R15, WM-R16).
    pub fn refusal(message: impl Into<String>) -> SignError {
        SignError { message: message.into(), refusal: true }
    }

    /// Whether it is a refusal.
    pub fn is_refusal(&self) -> bool {
        self.refusal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SigningKey;
    use crate::test_keys::{test_key, test_mldsa_key};
    use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

    fn challenge() -> AuthChallenge {
        AuthChallenge { relay_id: "relay-test".into(), nonce: (0u8..32).collect(), worker_id: "worker-a".into(), protocol: 1 }
    }

    /// A signer written with `#[async_trait]` (Q-WM19): the trait's form takes it, behind `Arc<dyn Signer>`.
    struct MacroSigner {
        key: SigningKey,
        bound: Option<String>,
    }

    #[async_trait::async_trait]
    impl Signer for MacroSigner {
        fn alg(&self) -> Alg {
            Alg::Ed25519
        }

        fn public_key(&self) -> PublicKey {
            self.key.public_key()
        }

        fn bound_worker_id(&self) -> Option<&str> {
            self.bound.as_deref()
        }

        async fn sign_worker_auth(&self, c: &AuthChallenge) -> Result<Vec<u8>, SignError> {
            tokio::task::yield_now().await;
            transcript(c, &self.key.public_key()).map(|t| self.key.sign(&t).to_vec())
        }
    }

    /// WM-T10.
    #[tokio::test]
    async fn file_signer_signs_the_transcript_vector() {
        let signer = FileSigner::from_key(test_key(1));
        let c = challenge();
        let t = transcript(&c, &signer.public_key()).expect("a transcript");
        assert_eq!(t.len(), 145);
        let public = signer.public_key();
        let mut golden = golden_transcript(public.bytes());
        assert_eq!(t, golden);
        let sig = signer.sign_worker_auth(&c).await.expect("signed");
        let key = UnparsedPublicKey::new(&ED25519, public.bytes());
        assert!(key.verify(&golden, &sig).is_ok(), "the golden bytes are signed");
        golden[0] ^= 1;
        assert!(key.verify(&golden, &sig).is_err(), "a changed byte");
        assert!(signer.public_key().verify(&t, &sig));
        assert_eq!(signer.alg(), Alg::Ed25519);
        assert_eq!(signer.bound_worker_id(), None);

        let short = AuthChallenge { nonce: vec![0; 31], ..challenge() };
        let e = signer.sign_worker_auth(&short).await.expect_err("31 bytes");
        assert!(e.to_string().contains("31 bytes") && !e.is_refusal(), "{e}");
        let spaced = AuthChallenge { relay_id: "relay test".into(), ..challenge() };
        assert!(signer.sign_worker_auth(&spaced).await.is_err());

        let dyn_signer: Arc<dyn Signer> = Arc::new(MacroSigner { key: test_key(1), bound: Some("other".into()) });
        let macro_sig = dyn_signer.sign_worker_auth(&c).await.expect("signed");
        assert_eq!(macro_sig, sig, "Ed25519 is deterministic: the same bytes");
        assert_eq!(dyn_signer.bound_worker_id(), Some("other"));
        let spawned = tokio::spawn(async move { dyn_signer.sign_worker_auth(&challenge()).await });
        assert_eq!(spawned.await.expect("joined").expect("signed"), sig);
    }

    /// The same challenge under an ML-DSA-65 key: the golden bytes up to the algorithm, then its number and longer key.
    #[tokio::test]
    async fn file_signer_signs_with_an_ml_dsa_key() {
        let key = test_mldsa_key(1);
        let public = PublicKey::MlDsa65(key.public_key().clone());
        let signer = FileSigner::from_key(key);
        assert_eq!((signer.alg(), signer.public_key(), signer.bound_worker_id()), (Alg::MlDsa65, public.clone(), None));
        let c = challenge();
        let t = transcript(&c, &public).expect("a transcript");
        assert_eq!(t.len(), 2065);
        let mut golden = golden_transcript(&[0; 32])[..93].to_vec();
        golden.extend([0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0x07, 0xa0]);
        golden.extend(public.bytes());
        golden.extend([0, 0, 0, 4, 0, 0, 0, 1]);
        assert_eq!(t, golden);
        let sig = signer.sign_worker_auth(&c).await.expect("signed");
        assert_eq!(sig.len(), 3309);
        assert!(public.verify(&golden, &sig), "the golden bytes are signed");
        golden[0] ^= 1;
        assert!(!public.verify(&golden, &sig), "a changed byte");

        let short = AuthChallenge { nonce: vec![0; 31], ..challenge() };
        let e = signer.sign_worker_auth(&short).await.expect_err("31 bytes");
        assert!(e.to_string().contains("31 bytes") && !e.is_refusal(), "{e}");
    }

    /// The agent's half of `AgentSigner`: a socket that answers `status`, then signs or refuses as scripted.
    async fn fake_agent(path: &Path, key: impl Into<WorkerKey>, answers: Vec<&'static str>) -> tokio::task::JoinHandle<Vec<Request>> {
        let key: WorkerKey = key.into();
        let listener = tokio::net::UnixListener::bind(path).expect("bind");
        tokio::spawn(async move {
            let mut seen = Vec::new();
            for answer in std::iter::once("status").chain(answers) {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut reader = BufReader::new(stream);
                let mut line = Vec::new();
                reader.read_until(b'\n', &mut line).await.expect("a line");
                let (v, req) = agent::decode_request(&line).expect("a request");
                let response = match (answer, &req) {
                    ("status", _) => Response::Status(agent::AgentStatus {
                        pid: 1,
                        until: u64::MAX,
                        worker_id: "worker-a".into(),
                        worker_key: key.public_key(),
                        session_key: test_key(7).public_key(),
                        signed: 0,
                        minted: 0,
                    }),
                    ("sign", Request::SignWorkerAuth(s)) => {
                        let c = AuthChallenge { relay_id: s.relay_id.clone(), nonce: s.nonce.clone(), worker_id: s.worker_id.clone(), protocol: s.protocol };
                        assert_eq!(s.key, key.public_key().key_ref());
                        Response::Signed { signature: key.sign(&transcript(&c, &key.public_key()).expect("a transcript")).expect("signed") }
                    }
                    ("garbage", _) => Response::Signed { signature: vec![0u8; key.alg().signature_len()] },
                    (code, _) => Response::Refused { error: code.into(), message: "scripted".into() },
                };
                reader.get_mut().write_all(&agent::encode_response(v, &response)).await.expect("answer");
                seen.push(req);
            }
            seen
        })
    }

    #[tokio::test]
    async fn agent_signer_asks_the_status_once_and_checks_each_signature() {
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").expect("a temp dir");
        let path = dir.path().join("agent.sock");
        let key = test_key(1);
        let public = key.public_key();
        let agent = fake_agent(&path, key, vec!["sign", "wrong_worker", "busy", "garbage"]).await;
        let signer = AgentSigner::connect(Some(path.clone())).await.expect("connected");
        assert_eq!((signer.bound_worker_id(), signer.public_key()), (Some("worker-a"), public.clone()));

        let c = challenge();
        let sig = signer.sign_worker_auth(&c).await.expect("signed");
        assert!(public.verify(&transcript(&c, &public).expect("a transcript"), &sig));
        let refused = signer.sign_worker_auth(&c).await.expect_err("refused");
        assert!(refused.is_refusal(), "{refused}");
        let busy = signer.sign_worker_auth(&c).await.expect_err("refused");
        assert!(!busy.is_refusal() && busy.to_string().contains(&path.display().to_string()), "{busy}");
        let garbage = signer.sign_worker_auth(&c).await.expect_err("a bad signature");
        assert!(garbage.to_string().contains("does not verify"), "{garbage}");
        let short = AuthChallenge { nonce: vec![0; 31], ..challenge() };
        let e = signer.sign_worker_auth(&short).await.expect_err("checked before the agent is asked");
        assert!(!e.is_refusal() && e.to_string().contains(&path.display().to_string()) && e.to_string().contains("31 bytes"), "names the socket (WM-R8): {e}");

        let seen = agent.await.expect("the agent ran");
        assert_eq!(seen.len(), 5, "one status, then one connection per signature");
        assert_eq!(seen[0], Request::Status);
        match &seen[1] {
            Request::SignWorkerAuth(s) => assert_eq!((s.worker_id.as_str(), s.relay_id.as_str(), s.nonce.len(), s.key), ("worker-a", "relay-test", 32, public.key_ref())),
            other => panic!("{other:?}"),
        }
        let gone = signer.sign_worker_auth(&c).await.expect_err("no agent");
        assert!(!gone.is_refusal() && gone.to_string().contains(&path.display().to_string()), "{gone}");
        assert!(AgentSigner::connect(Some(dir.path().join("none.sock"))).await.is_err());
    }

    #[tokio::test]
    async fn agent_signer_signs_with_the_agents_ml_dsa_key() {
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").expect("a temp dir");
        let path = dir.path().join("agent.sock");
        let public = PublicKey::MlDsa65(test_mldsa_key(1).public_key().clone());
        let agent = fake_agent(&path, test_mldsa_key(1), vec!["sign", "garbage", "unsupported", "failed"]).await;
        let signer = AgentSigner::connect(Some(path)).await.expect("connected");
        assert_eq!((signer.alg(), signer.public_key(), signer.bound_worker_id()), (Alg::MlDsa65, public.clone(), Some("worker-a")));

        let c = challenge();
        let sig = signer.sign_worker_auth(&c).await.expect("signed");
        assert_eq!(sig.len(), 3309);
        assert!(public.verify(&transcript(&c, &public).expect("a transcript"), &sig));
        let garbage = signer.sign_worker_auth(&c).await.expect_err("a bad signature");
        assert!(garbage.to_string().contains("does not verify"), "{garbage}");
        for (word, refusal) in [("unsupported", true), ("failed", false)] {
            let e = signer.sign_worker_auth(&c).await.expect_err("refused");
            assert_eq!(e.is_refusal(), refusal, "{e}");
            assert!(e.to_string().contains(&format!("refused: {word}: scripted")), "{e}");
        }
        let seen = agent.await.expect("the agent ran");
        assert_eq!(seen.len(), 5, "one status, then one connection per signature");
        match &seen[1] {
            Request::SignWorkerAuth(s) => assert_eq!(s.key, public.key_ref()),
            other => panic!("{other:?}"),
        }
    }

    /// An agent of these answers, one connection each, then gone; the lines it was sent.
    fn scripted(path: &Path, answers: Vec<String>) -> tokio::task::JoinHandle<Vec<String>> {
        let listener = tokio::net::UnixListener::bind(path).expect("bind");
        tokio::spawn(async move {
            let mut seen = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("a line");
                reader.get_mut().write_all(format!("{answer}\n").as_bytes()).await.expect("answer");
                seen.push(line);
            }
            seen
        })
    }

    /// An agent that knows version 1 alone, by its own lines: the status is asked twice, the signature once, in version
    /// 1. No other refusal and no other request is asked again.
    #[tokio::test]
    async fn agent_signer_asks_an_older_agent_in_its_version() {
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").expect("a temp dir");
        let refusal = |code: &str| format!(r#"{{"v":1,"ok":false,"error":"{code}","message":"scripted"}}"#);
        let (v1, v2) = ("{\"v\":1,\"op\":\"status\"}\n", "{\"v\":2,\"op\":\"status\"}\n");
        let (key, c) = (test_key(1), challenge());
        let public = key.public_key();
        let status = format!(
            r#"{{"v":1,"ok":true,"pid":1,"until":2,"worker_id":"worker-a","worker_key":"{}","session_key":"{}","signed":0,"minted":0}}"#,
            public.text(),
            test_key(7).public_key().text()
        );
        let signature = key.sign(&transcript(&c, &public).expect("a transcript"));
        let signed = format!(r#"{{"v":1,"ok":true,"signature":"{}"}}"#, STANDARD.encode(signature));

        let path = dir.path().join("older.sock");
        let agent = scripted(&path, vec![refusal("bad_request"), status, signed, refusal("bad_request")]);
        let signer = AgentSigner::connect(Some(path)).await.expect("connected");
        assert_eq!((signer.alg(), signer.public_key()), (Alg::Ed25519, public.clone()));
        assert_eq!(signer.sign_worker_auth(&c).await, Ok(signature.to_vec()));
        let e = signer.sign_worker_auth(&c).await.expect_err("refused");
        assert!(!e.is_refusal() && e.to_string().ends_with("refused: bad_request: scripted"), "{e}");
        let sign = format!(
            r#"{{"v":1,"op":"sign_worker_auth","worker_id":"worker-a","relay_id":"relay-test","nonce":"{}","alg":"ed25519","public_key":"{}","protocol":1}}"#,
            STANDARD.encode(&c.nonce),
            public.b64()
        ) + "\n";
        assert_eq!(agent.await.expect("the agent ran"), [v2, v1, &sign, &sign]);

        for (name, codes, lines) in [("expired.sock", vec!["expired"], vec![v2]), ("neither.sock", vec!["bad_request", "bad_request"], vec![v2, v1])] {
            let path = dir.path().join(name);
            let agent = scripted(&path, codes.iter().map(|code| refusal(code)).collect());
            let e = AgentSigner::connect(Some(path)).await.err().expect("refused").to_string();
            assert!(e.ends_with(&format!("refused status: {}", codes[0])), "{e}");
            assert_eq!(agent.await.expect("the agent ran"), lines);
        }
    }
}
