//! Keys of both signature algorithms, Ed25519 through aws-lc-rs and ML-DSA-65 through [`mldsa`], and key files
//! (WM-R3, WM-R4). Nothing here prints a private key: every `Debug` and error shows a 16-hex fingerprint at most.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::OnceLock;

use ai_env_relay_proto::v1::SigAlg;
use ai_env_source::wire::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};
use aws_lc_rs::signature::{self, Ed25519KeyPair, KeyPair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::mldsa::{self, MlDsa65Key, MlDsa65Public, MlDsaError};

/// The largest key file read.
pub const KEY_FILE_MAX: u64 = 4096;
/// An Ed25519 public key's length.
pub const PUBLIC_KEY_LEN: usize = 32;
/// An Ed25519 signature's length.
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 public key's text prefix (WM-R3).
const TEXT_PREFIX: &str = "ed25519:";
/// The one PEM label a key file holds.
const KEY_LABEL: &str = "PRIVATE KEY";

/// A signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// Ed25519.
    Ed25519,
    /// ML-DSA-65.
    MlDsa65,
}

impl Alg {
    /// `ed25519` or `ml-dsa-65`.
    pub fn as_str(self) -> &'static str {
        match self {
            Alg::Ed25519 => "ed25519",
            Alg::MlDsa65 => "ml-dsa-65",
        }
    }

    /// The proto's `SigAlg`.
    pub fn wire(self) -> SigAlg {
        match self {
            Alg::Ed25519 => SigAlg::Ed25519,
            Alg::MlDsa65 => SigAlg::MlDsa65,
        }
    }

    /// The algorithm of the proto's number; none for 0 and for a number it does not have.
    pub fn of_wire(n: i32) -> Option<Alg> {
        match SigAlg::try_from(n).ok()? {
            SigAlg::Unspecified => None,
            SigAlg::Ed25519 => Some(Alg::Ed25519),
            SigAlg::MlDsa65 => Some(Alg::MlDsa65),
        }
    }

    /// The algorithm of its text form.
    pub fn parse(s: &str) -> Option<Alg> {
        [Alg::Ed25519, Alg::MlDsa65].into_iter().find(|alg| alg.as_str() == s)
    }

    /// A raw public key's length.
    pub fn public_key_len(self) -> usize {
        match self {
            Alg::Ed25519 => PUBLIC_KEY_LEN,
            Alg::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
        }
    }

    /// A signature's length.
    pub fn signature_len(self) -> usize {
        match self {
            Alg::Ed25519 => SIGNATURE_LEN,
            Alg::MlDsa65 => ML_DSA_65_SIGNATURE_LEN,
        }
    }
}

/// A public key of either algorithm.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An Ed25519 key's 32 bytes.
    Ed25519([u8; 32]),
    /// An ML-DSA-65 key.
    MlDsa65(MlDsa65Public),
}

impl PublicKey {
    /// A key of its raw bytes: 32 or 1952, as `alg` has them.
    pub fn from_raw(alg: Alg, raw: &[u8]) -> Result<PublicKey, KeyError> {
        match alg {
            Alg::Ed25519 => PublicKey::from_bytes(raw),
            Alg::MlDsa65 if raw.len() != ML_DSA_65_PUBLIC_KEY_LEN => {
                Err(KeyError(format!("an ML-DSA-65 public key is {ML_DSA_65_PUBLIC_KEY_LEN} bytes, not {}", raw.len())))
            }
            Alg::MlDsa65 => Ok(PublicKey::MlDsa65(MlDsa65Public::from_raw(raw)?)),
        }
    }

    /// An Ed25519 key of these 32 bytes.
    pub fn from_bytes(b: &[u8]) -> Result<PublicKey, KeyError> {
        <[u8; PUBLIC_KEY_LEN]>::try_from(b).map(PublicKey::Ed25519).map_err(|_| KeyError(format!("a public key is {PUBLIC_KEY_LEN} bytes, not {}", b.len())))
    }

    /// `ed25519:<b64 of 32 bytes>`. An ML-DSA-65 key's text names it alone: [`KeyRef::parse_text`].
    pub fn parse_text(s: &str) -> Result<PublicKey, KeyError> {
        let b64 = s.strip_prefix(TEXT_PREFIX).ok_or_else(|| KeyError(format!("a public key's text is {TEXT_PREFIX}<base64 of 32 bytes>")))?;
        PublicKey::parse_b64(b64)
    }

    /// The relay lists' form of an Ed25519 key: the `b64` alone (standard base64 with its padding, 44 characters).
    pub fn parse_b64(s: &str) -> Result<PublicKey, KeyError> {
        let bad = || KeyError(format!("a public key is the standard base64 (with padding) of {PUBLIC_KEY_LEN} bytes"));
        let bytes = STANDARD.decode(s).map_err(|_| bad())?;
        PublicKey::from_bytes(&bytes).map_err(|_| bad())
    }

    /// Its algorithm.
    pub fn alg(&self) -> Alg {
        match self {
            PublicKey::Ed25519(_) => Alg::Ed25519,
            PublicKey::MlDsa65(_) => Alg::MlDsa65,
        }
    }

    /// What names it in a list, a note and a sign request.
    pub fn key_ref(&self) -> KeyRef {
        match self {
            PublicKey::Ed25519(bytes) => KeyRef::Ed25519(*bytes),
            PublicKey::MlDsa65(key) => KeyRef::MlDsa65(*key.digest()),
        }
    }

    /// The raw bytes, 32 or 1952.
    pub fn bytes(&self) -> &[u8] {
        match self {
            PublicKey::Ed25519(bytes) => bytes,
            PublicKey::MlDsa65(key) => key.raw(),
        }
    }

    /// Its [`KeyRef`]'s text: `ed25519:<b64>`, 52 characters, or `mldsa65:<64 lowercase hex>`, 72.
    pub fn text(&self) -> String {
        self.key_ref().text()
    }

    /// The `b64` of the raw bytes.
    pub fn b64(&self) -> String {
        STANDARD.encode(self.bytes())
    }

    /// The first 16 lowercase hex characters of SHA-256 of the raw bytes.
    pub fn fingerprint(&self) -> String {
        self.key_ref().fingerprint()
    }

    /// Whether `sig` is this key's signature of `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        sig.len() == self.alg().signature_len()
            && match self {
                PublicKey::Ed25519(bytes) => signature::UnparsedPublicKey::new(&signature::ED25519, bytes).verify(msg, sig).is_ok(),
                PublicKey::MlDsa65(key) => key.verify(msg, sig),
            }
    }
}

impl fmt::Debug for PublicKey {
    /// `PublicKey(fp <fp>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(fp {})", self.fingerprint())
    }
}

/// What names a public key: an Ed25519 key is its own name, an ML-DSA-65 key goes by its [`mldsa::key_digest`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRef {
    /// The key's 32 bytes.
    Ed25519([u8; 32]),
    /// The key's digest.
    MlDsa65([u8; 32]),
}

impl KeyRef {
    /// `ed25519:<b64 of 32 bytes>` or `mldsa65:<64 lowercase hex>`.
    pub fn parse_text(s: &str) -> Result<KeyRef, KeyError> {
        if let Some(b64) = s.strip_prefix(TEXT_PREFIX) {
            PublicKey::parse_b64(b64).map(|key| key.key_ref())
        } else if let Some(fp) = s.strip_prefix(mldsa::TEXT_PREFIX) {
            KeyRef::of_key_fp(fp)
        } else {
            Err(KeyError(format!("a public key's text is {TEXT_PREFIX}<base64 of 32 bytes> or {}<64 lowercase hex>", mldsa::TEXT_PREFIX)))
        }
    }

    /// An ML-DSA-65 key by its `key_fp`, the 64 lowercase hex characters of its digest.
    pub fn of_key_fp(fp: &str) -> Result<KeyRef, KeyError> {
        let bad = || KeyError("a key_fp is 64 lowercase hex characters".to_string());
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut digest = [0u8; 32];
        if fp.len() != 2 * digest.len() {
            return Err(bad());
        }
        for (byte, &[high, low]) in digest.iter_mut().zip(fp.as_bytes().as_chunks::<2>().0) {
            let (high, low) = digit(high).zip(digit(low)).ok_or_else(bad)?;
            *byte = high << 4 | low;
        }
        Ok(KeyRef::MlDsa65(digest))
    }

    /// The key's algorithm.
    pub fn alg(&self) -> Alg {
        match self {
            KeyRef::Ed25519(_) => Alg::Ed25519,
            KeyRef::MlDsa65(_) => Alg::MlDsa65,
        }
    }

    /// `ed25519:<b64>`, 52 characters, or `mldsa65:<64 lowercase hex>`, 72.
    pub fn text(&self) -> String {
        match self {
            KeyRef::Ed25519(bytes) => format!("{TEXT_PREFIX}{}", STANDARD.encode(bytes)),
            KeyRef::MlDsa65(digest) => format!("{}{}", mldsa::TEXT_PREFIX, mldsa::hex(digest)),
        }
    }

    /// The first 16 lowercase hex characters of SHA-256 of the key's raw bytes.
    pub fn fingerprint(&self) -> String {
        match self {
            KeyRef::Ed25519(bytes) => sha256_hex16(bytes),
            KeyRef::MlDsa65(digest) => mldsa::hex(&digest[..8]),
        }
    }

    /// An Ed25519 key's `b64`: a relay list's `public_key`.
    pub fn b64(&self) -> Option<String> {
        match self {
            KeyRef::Ed25519(bytes) => Some(STANDARD.encode(bytes)),
            KeyRef::MlDsa65(_) => None,
        }
    }

    /// An ML-DSA-65 key's digest as 64 lowercase hex characters: a relay list's `key_fp`.
    pub fn key_fp(&self) -> Option<String> {
        match self {
            KeyRef::Ed25519(_) => None,
            KeyRef::MlDsa65(digest) => Some(mldsa::hex(digest)),
        }
    }
}

impl fmt::Debug for KeyRef {
    /// `KeyRef(fp <fp>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyRef(fp {})", self.fingerprint())
    }
}

/// The first 16 lowercase hex characters of SHA-256 of `bytes` (WM-R3's fingerprint, `certs::fingerprint`).
pub(crate) fn sha256_hex16(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// An Ed25519 private key, in aws-lc-rs only. No `Clone`.
pub struct SigningKey {
    pair: Ed25519KeyPair,
}

impl SigningKey {
    /// A fresh key.
    pub fn generate() -> Result<SigningKey, KeyError> {
        Ed25519KeyPair::generate().map(|pair| SigningKey { pair }).map_err(|_| KeyError("no Ed25519 key could be generated".to_string()))
    }

    /// The key of a seed: tests and known answers (a real seed comes from a CSPRNG).
    pub fn from_seed(seed: &[u8; 32]) -> Result<SigningKey, KeyError> {
        Ed25519KeyPair::from_seed_unchecked(seed).map(|pair| SigningKey { pair }).map_err(|_| KeyError("not an Ed25519 seed".to_string()))
    }

    /// PKCS#8 v1 or v2 DER: exactly one DER element (aws-lc would ignore bytes after it).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<SigningKey, KeyError> {
        let bad = || KeyError("not a PKCS#8 Ed25519 private key".to_string());
        if !one_der_sequence(der) {
            return Err(bad());
        }
        Ed25519KeyPair::from_pkcs8(der).map(|pair| SigningKey { pair }).map_err(|_| bad())
    }

    /// One `PRIVATE KEY` PEM block.
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<SigningKey, KeyError> {
        SigningKey::from_pkcs8_der(&one_key_block(pem)?)
    }

    /// PKCS#8 v2 DER, in zeroizing memory.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        // `Document` zeroizes its own copy when dropped.
        let doc = self.pair.to_pkcs8().map_err(|_| KeyError("the key could not be encoded".to_string()))?;
        Ok(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// PKCS#8 v2 PEM (`PRIVATE KEY`, 64-character lines), in zeroizing memory.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        let der = self.to_pkcs8_der()?;
        Ok(crate::certs::pem_zeroizing(KEY_LABEL, &der))
    }

    /// Its public key.
    pub fn public_key(&self) -> PublicKey {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(self.pair.public_key().as_ref());
        PublicKey::Ed25519(out)
    }

    /// The Ed25519 signature of `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(self.pair.sign(msg).as_ref());
        out
    }
}

impl fmt::Debug for SigningKey {
    /// `SigningKey(fp <fp>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(fp {})", self.public_key().fingerprint())
    }
}

/// A worker's private key, of either algorithm. No `Clone`.
pub enum WorkerKey {
    /// An Ed25519 key.
    Ed25519(SigningKey),
    /// An ML-DSA-65 key.
    MlDsa65(MlDsa65Key),
}

impl WorkerKey {
    /// A fresh key.
    pub fn generate(alg: Alg) -> Result<WorkerKey, KeyError> {
        Ok(match alg {
            Alg::Ed25519 => SigningKey::generate()?.into(),
            Alg::MlDsa65 => MlDsa65Key::generate()?.into(),
        })
    }

    /// PKCS#8 DER of either algorithm: ML-DSA-65's one encoding, else what `SigningKey::from_pkcs8_der` takes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<WorkerKey, KeyError> {
        if let Ok(key) = MlDsa65Key::from_pkcs8_der(der) {
            return Ok(key.into());
        }
        SigningKey::from_pkcs8_der(der).map(WorkerKey::from).map_err(|_| KeyError("not a PKCS#8 Ed25519 or ML-DSA-65 private key".to_string()))
    }

    /// One `PRIVATE KEY` PEM block.
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<WorkerKey, KeyError> {
        WorkerKey::from_pkcs8_der(&one_key_block(pem)?)
    }

    /// PKCS#8 DER, in zeroizing memory.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        match self {
            WorkerKey::Ed25519(key) => key.to_pkcs8_der(),
            WorkerKey::MlDsa65(key) => Ok(key.to_pkcs8_der()?),
        }
    }

    /// Its algorithm.
    pub fn alg(&self) -> Alg {
        match self {
            WorkerKey::Ed25519(_) => Alg::Ed25519,
            WorkerKey::MlDsa65(_) => Alg::MlDsa65,
        }
    }

    /// Its public key.
    pub fn public_key(&self) -> PublicKey {
        match self {
            WorkerKey::Ed25519(key) => key.public_key(),
            WorkerKey::MlDsa65(key) => PublicKey::MlDsa65(key.public_key().clone()),
        }
    }

    /// Its signature of `msg`, 64 or 3309 bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        match self {
            WorkerKey::Ed25519(key) => Ok(key.sign(msg).to_vec()),
            WorkerKey::MlDsa65(key) => Ok(key.sign(msg)?),
        }
    }
}

impl From<SigningKey> for WorkerKey {
    fn from(key: SigningKey) -> WorkerKey {
        WorkerKey::Ed25519(key)
    }
}

impl From<MlDsa65Key> for WorkerKey {
    fn from(key: MlDsa65Key) -> WorkerKey {
        WorkerKey::MlDsa65(key)
    }
}

impl fmt::Debug for WorkerKey {
    /// `WorkerKey(<alg> fp <fp>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkerKey({} fp {})", self.alg().as_str(), self.public_key().fingerprint())
    }
}

/// Nobody's key of `alg`, drawn once per process: a verifier checks against it on its way to a refusal, so that a
/// refusal takes one verify too.
pub fn decoy(alg: Alg) -> &'static PublicKey {
    static ED25519: OnceLock<PublicKey> = OnceLock::new();
    static ML_DSA_65: OnceLock<PublicKey> = OnceLock::new();
    match alg {
        Alg::Ed25519 => ED25519.get_or_init(|| decoy_pair().public_key()),
        Alg::MlDsa65 => ML_DSA_65.get_or_init(|| PublicKey::MlDsa65(mldsa::decoy().clone())),
    }
}

fn decoy_pair() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate().expect("the system random generator works"))
}

/// The private half of the Ed25519 [`decoy`].
#[cfg(test)]
pub(crate) fn decoy_key() -> &'static SigningKey {
    decoy_pair()
}

/// Whether `der` is one DER SEQUENCE and nothing after it.
fn one_der_sequence(der: &[u8]) -> bool {
    let (Some(&0x30), Some(&first)) = (der.first(), der.get(1)) else {
        return false;
    };
    let (len, head): (usize, usize) = match first {
        0..=0x7f => (usize::from(first), 2),
        0x81 => (der.get(2).map_or(usize::MAX, |&b| usize::from(b)), 3),
        0x82 => (der.get(2..4).map_or(usize::MAX, |b| usize::from(b[0]) << 8 | usize::from(b[1])), 4),
        _ => return false,
    };
    head.checked_add(len) == Some(der.len())
}

/// One PEM block: its label and its decoded body (zeroized when dropped).
pub(crate) type PemBlock = (String, Zeroizing<Vec<u8>>);

/// The PEM blocks of `text`, in order: each label and its decoded body (zeroized when dropped). Text outside
/// the blocks is ignored (RFC 7468's explanatory text); a block without its END line, or with a body that
/// is not standard base64, is refused.
pub(crate) fn pem_blocks(text: &[u8]) -> Result<Vec<PemBlock>, String> {
    let text = std::str::from_utf8(text).map_err(|_| "not PEM text".to_string())?;
    let mut blocks = Vec::new();
    let mut open: Option<(String, Zeroizing<String>)> = None;
    for line in text.lines().map(str::trim) {
        if let Some((label, body)) = open.as_mut() {
            if let Some(end) = line.strip_prefix("-----END ").and_then(|l| l.strip_suffix("-----")) {
                if end != label {
                    return Err(format!("a {label} block ends as {end}"));
                }
                let der = Zeroizing::new(STANDARD.decode(body.as_bytes()).map_err(|_| format!("a {label} block that is not base64"))?);
                blocks.push((std::mem::take(label), der));
                open = None;
            } else if line.starts_with("-----") {
                return Err(format!("a {label} block without its END line"));
            } else {
                body.push_str(line);
            }
        } else if let Some(label) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
            open = Some((label.to_string(), Zeroizing::new(String::with_capacity(text.len()))));
        }
    }
    match open {
        Some((label, _)) => Err(format!("a {label} block without its END line")),
        None => Ok(blocks),
    }
}

/// The DER of the one `PRIVATE KEY` block in `pem`.
fn one_key_block(pem: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut blocks = pem_blocks(pem).map_err(KeyError)?;
    match blocks.as_slice() {
        [(label, _)] if label == KEY_LABEL => {}
        [(label, _)] => return Err(KeyError(format!("a {label} block, not a {KEY_LABEL} block"))),
        [] => return Err(KeyError(format!("no {KEY_LABEL} block"))),
        more => return Err(KeyError(format!("{} PEM blocks, not one {KEY_LABEL} block", more.len()))),
    }
    let (_, der) = blocks.remove(0);
    Ok(der)
}

/// Writes a 0600 key file of an Ed25519 key: `O_CREAT|O_EXCL`, or with `force` a temp file renamed over the old one
/// (WM-R4).
pub fn write_key_file(path: &Path, key: &SigningKey, force: bool) -> Result<(), KeyFileError> {
    let pem = key.to_pkcs8_pem().map_err(|e| KeyFileError(format!("{}: {e}", path.display())))?;
    write_private_pem(path, pem.as_bytes(), force)
}

/// Writes a 0600 private key file of `pem` (WM-R4, R-119): `O_CREAT|O_EXCL`, or with `force` a temp file in the
/// same directory renamed over the old one; fsynced either way. Both keys of a worker are written by it: its
/// Ed25519 key (`write_key_file`) and its P-256 TLS key (the template's `tls-keygen`).
pub fn write_private_pem(path: &Path, pem: &[u8], force: bool) -> Result<(), KeyFileError> {
    let shown = path.display();
    let create = |p: &Path| OpenOptions::new().write(true).create_new(true).mode(0o600).open(p);
    if !force {
        let mut file = create(path).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => KeyFileError(format!("{shown} already exists: --force replaces it")),
            _ => KeyFileError(format!("cannot create {shown}: {e}")),
        })?;
        return write_synced(&mut file, pem).map_err(|e| KeyFileError(format!("cannot write {shown}: {e}")));
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path.file_name().ok_or_else(|| KeyFileError(format!("{shown} names no file")))?;
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| KeyFileError(format!("{shown}: no random bytes for a temp name")))?;
    let tmp = dir.join(format!(".{}.tmp-{}-{}", name.to_string_lossy(), std::process::id(), u64::from_be_bytes(nonce)));
    let written = create(&tmp)
        .and_then(|mut file| write_synced(&mut file, pem))
        .and_then(|()| std::fs::rename(&tmp, path))
        .and_then(|()| File::open(dir).and_then(|d| d.sync_all()));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        KeyFileError(format!("cannot replace {shown}: {e}"))
    })
}

/// All of `bytes`, then fsync, then 0600 again (an inherited ACL or umask never widens it).
fn write_synced(file: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    file.write_all(bytes)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.sync_all()
}

/// Reads a worker's key file: a regular file of the effective uid, no group or other bits, at most 4096 bytes, one
/// `PRIVATE KEY` block of an Ed25519 or an ML-DSA-65 key (WM-R4): `read_private_pem`, then the key's parse.
pub fn read_key_file(path: &Path) -> Result<WorkerKey, KeyFileError> {
    let pem = read_private_pem(path)?;
    WorkerKey::from_pkcs8_pem(&pem).map_err(|e| KeyFileError(format!("{}: {e}", path.display())))
}

/// Reads a private key file (WM-R4, R-119): a regular file (`lstat`, so never a symlink) of the effective uid,
/// no group or other bits, at most `KEY_FILE_MAX` (4096) bytes, opened `O_NOFOLLOW | O_NONBLOCK`, holding one
/// `PRIVATE KEY` block; its bytes back, in zeroizing memory. Both keys of a worker are read by it: the key it
/// proves (`read_key_file`) and its P-256 TLS key (`RelayEndpoint::client_identity`'s `key_pem`).
pub fn read_private_pem(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    let shown = path.display();
    let refused = |why: String| KeyFileError(format!("{shown}: {why}"));
    let meta = std::fs::symlink_metadata(path).map_err(|e| KeyFileError(format!("cannot read {shown}: {e}")))?;
    let kind = meta.file_type();
    if kind.is_symlink() {
        return Err(refused("is a symlink: point the config at the key file itself".to_string()));
    }
    if !kind.is_file() {
        return Err(refused("is not a regular file".to_string()));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(refused(format!("is owned by uid {}, not this process's uid {euid}", meta.uid())));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(refused(format!("has mode {mode:04o}: a key file is 0600 (chmod 600)")));
    }
    if meta.len() > KEY_FILE_MAX {
        return Err(refused(format!("is {} bytes, over {KEY_FILE_MAX}", meta.len())));
    }
    // O_NOFOLLOW and O_NONBLOCK: a symlink or a FIFO swapped in since the lstat fails or never blocks.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| KeyFileError(format!("cannot open {shown}: {e}")))?;
    let opened = file.metadata().map_err(|e| KeyFileError(format!("cannot read {shown}: {e}")))?;
    if !opened.file_type().is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(refused("changed while it was opened".to_string()));
    }
    let cap = usize::try_from(KEY_FILE_MAX).unwrap_or(usize::MAX);
    let mut buf = Zeroizing::new(vec![0u8; cap + 1]);
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(KeyFileError(format!("cannot read {shown}: {e}"))),
        }
    }
    if n > cap {
        return Err(refused(format!("is over {KEY_FILE_MAX} bytes")));
    }
    // The buffer keeps its allocation: the zeroizing drop clears all of it.
    buf.truncate(n);
    match pem_blocks(&buf).map_err(refused)?.as_slice() {
        [(label, _)] if label == KEY_LABEL => Ok(buf),
        [(label, _)] => Err(refused(format!("a {label} block, not a {KEY_LABEL} block"))),
        [] => Err(refused(format!("no {KEY_LABEL} block"))),
        more => Err(refused(format!("{} PEM blocks, not one {KEY_LABEL} block", more.len()))),
    }
}

/// A key that cannot be used (WM-R3). Phase 0 freezes the name; W chooses its variants (its text names a
/// fingerprint at most, never a key).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyError(String);

impl From<MlDsaError> for KeyError {
    fn from(e: MlDsaError) -> KeyError {
        KeyError(e.to_string())
    }
}

/// A key file refused or not written (WM-R4), naming the path. Phase 0 freezes the name; W chooses its variants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyFileError(String);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::{key_seed, test_key, test_mldsa_key};

    /// Set only in the child process of `the_decoys_are_drawn_once_per_process`.
    const CHILD: &str = "AI_ENV_WORKER_DECOY_CHILD";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sha256(bytes: &[u8]) -> String {
        hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
    }

    /// WM-T3.
    #[test]
    fn a_key_round_trips_through_pkcs8_and_pem() {
        let key = SigningKey::generate().expect("a key");
        let der = key.to_pkcs8_der().expect("DER");
        assert_eq!(SigningKey::from_pkcs8_der(&der).expect("reads").public_key(), key.public_key());
        let pem = key.to_pkcs8_pem().expect("PEM");
        assert!(pem.starts_with(&format!("-----BEGIN {KEY_LABEL}-----\n")), "{}", pem.lines().next().unwrap_or(""));
        assert!(pem.ends_with(&format!("-----END {KEY_LABEL}-----\n")));
        let body: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!body.is_empty());
        for (i, line) in body.iter().enumerate() {
            if i + 1 < body.len() {
                assert_eq!(line.len(), 64, "line {i}");
            } else {
                assert!(line.len() <= 64);
            }
        }
        assert_eq!(SigningKey::from_pkcs8_pem(pem.as_bytes()).expect("reads").public_key(), key.public_key());

        let mut v1 = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        assert_eq!(hex(&v1), "302e020100300506032b657004220420");
        v1.extend_from_slice(&key_seed(7));
        let seven = test_key(7);
        assert_eq!(SigningKey::from_pkcs8_der(&v1).expect("a v1 DER").public_key(), seven.public_key());
        for len in [v1.len() - 1, v1.len() + 1] {
            let mut other = v1.clone();
            other.resize(len, 0);
            assert!(SigningKey::from_pkcs8_der(&other).is_err(), "a DER of {len} bytes");
        }
    }

    /// WM-T4.
    #[test]
    fn a_public_keys_text_and_fingerprint_are_made_of_its_bytes() {
        let key = test_key(7);
        let public = key.public_key();
        let pair = Ed25519KeyPair::from_seed_unchecked(&key_seed(7)).expect("a key pair");
        let raw = pair.public_key().as_ref();
        assert_eq!(public.bytes(), raw);
        let fingerprint = sha256(raw)[..16].to_string();
        assert_eq!(public.fingerprint(), fingerprint);
        let text = public.text();
        assert_eq!(text.len(), 52);
        assert!(text.starts_with("ed25519:"));
        assert_eq!(text, format!("ed25519:{}", STANDARD.encode(raw)));
        // A fixed answer too, for bytes that are no key: a random key's text need not hold the standard alphabet's `/`.
        let ones = PublicKey::from_bytes(&[0xff; 32]).expect("32 bytes");
        assert_eq!(ones.text(), format!("ed25519:{}8=", "/".repeat(42)));
        assert_eq!(ones.fingerprint(), "af9613760f72635f");
        assert_eq!(PublicKey::parse_text(&text), Ok(public.clone()));
        assert_eq!(PublicKey::parse_b64(&public.b64()), Ok(public.clone()));
        let b64 = public.b64();
        for bad in [
            format!("ed25519:{}", &b64[..43]),
            format!("ED25519:{b64}"),
            format!("ed448:{b64}"),
            format!("ed25519:{}", b64.trim_end_matches('=')),
            format!("ed25519:{b64}AAAA"),
        ] {
            assert!(PublicKey::parse_text(&bad).is_err(), "{bad} refused");
        }
        let shown = format!("{key:?} {public:?}");
        assert!(shown.contains(&format!("fp {fingerprint}")), "{shown}");
        assert!(!shown.contains(&b64), "{shown}");
        assert_eq!(Alg::parse("ed25519"), Some(Alg::Ed25519));
        assert_eq!(Alg::parse("Ed25519"), None);
        assert_eq!(Alg::Ed25519.wire() as i32, 1);
        let sig = key.sign(b"msg");
        assert!(public.verify(b"msg", &sig));
        assert!(!public.verify(b"msh", &sig));
        assert!(!public.verify(b"msg", &sig[..63]));
    }

    /// The words, numbers and lengths of both algorithms, and what names a key of each: the key itself, or its digest.
    #[test]
    fn a_key_of_either_algorithm_has_a_name() {
        assert_eq!((Alg::MlDsa65.as_str(), Alg::MlDsa65.wire() as i32), ("ml-dsa-65", 2));
        for alg in [Alg::Ed25519, Alg::MlDsa65] {
            assert_eq!((Alg::parse(alg.as_str()), Alg::of_wire(alg.wire() as i32)), (Some(alg), Some(alg)));
        }
        assert_eq!([Alg::parse("ML-DSA-65"), Alg::parse("mldsa65"), Alg::parse(""), Alg::of_wire(0), Alg::of_wire(3), Alg::of_wire(-1)], [None; 6]);
        assert_eq!((Alg::Ed25519.public_key_len(), Alg::Ed25519.signature_len()), (32, 64));
        assert_eq!((Alg::MlDsa65.public_key_len(), Alg::MlDsa65.signature_len()), (1952, 3309));

        let ed25519 = test_key(1).public_key();
        let mldsa = PublicKey::MlDsa65(test_mldsa_key(1).public_key().clone());
        for (public, len) in [(&ed25519, 52), (&mldsa, 72)] {
            let name = public.key_ref();
            assert_eq!(PublicKey::from_raw(public.alg(), public.bytes()).as_ref(), Ok(public));
            assert_eq!((name.alg(), name.text(), name.fingerprint()), (public.alg(), public.text(), public.fingerprint()));
            assert_eq!(name.text().len(), len);
            assert_eq!(KeyRef::parse_text(&name.text()), Ok(name));
            assert_eq!(name.fingerprint(), sha256(public.bytes())[..16]);
            assert_eq!(public.b64(), STANDARD.encode(public.bytes()));
            assert_eq!(format!("{name:?} {public:?}"), format!("KeyRef(fp {0}) PublicKey(fp {0})", name.fingerprint()));
        }
        let fp = sha256(mldsa.bytes());
        assert_eq!((ed25519.key_ref().b64(), ed25519.key_ref().key_fp()), (Some(ed25519.b64()), None));
        assert_eq!((mldsa.key_ref().b64(), mldsa.key_ref().key_fp()), (None, Some(fp.clone())));
        assert_eq!(mldsa.text(), format!("mldsa65:{fp}"));
        assert_eq!(KeyRef::of_key_fp(&fp), Ok(mldsa.key_ref()));

        let upper = fp.to_uppercase();
        assert_ne!(upper, fp, "a digest with letters");
        for bad in [upper, fp[..63].to_string(), format!("{fp}0"), format!("{}g", &fp[..63]), format!("{}\u{e9}", &fp[..62]), String::new()] {
            for refused in [KeyRef::of_key_fp(&bad), KeyRef::parse_text(&format!("mldsa65:{bad}"))] {
                assert_eq!(refused.expect_err("refused").to_string(), "a key_fp is 64 lowercase hex characters", "{bad:?}");
            }
        }
        for bad in [fp.clone(), format!("MLDSA65:{fp}"), format!("ml-dsa-65:{fp}"), ed25519.b64(), String::new()] {
            let e = KeyRef::parse_text(&bad).expect_err("refused").to_string();
            assert_eq!(e, "a public key's text is ed25519:<base64 of 32 bytes> or mldsa65:<64 lowercase hex>", "{bad:?}");
        }
        assert!(KeyRef::parse_text(&format!("ed25519:{fp}")).is_err() && KeyRef::parse_text(&format!("mldsa65:{}", ed25519.b64())).is_err());
        // Where only an Ed25519 key has a place, the other's text fails as any other text does.
        assert_eq!(PublicKey::parse_text(&mldsa.text()).expect_err("refused").to_string(), "a public key's text is ed25519:<base64 of 32 bytes>");
        for (alg, raw, want) in [
            (Alg::MlDsa65, &mldsa.bytes()[1..], "an ML-DSA-65 public key is 1952 bytes, not 1951"),
            (Alg::MlDsa65, ed25519.bytes(), "an ML-DSA-65 public key is 1952 bytes, not 32"),
            (Alg::Ed25519, mldsa.bytes(), "a public key is 32 bytes, not 1952"),
        ] {
            assert_eq!(PublicKey::from_raw(alg, raw).expect_err("refused").to_string(), want);
        }
    }

    /// A worker's key signs, is stored and is read back the same way, whichever its algorithm.
    #[test]
    fn a_workers_key_is_of_either_algorithm() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let keys = [Alg::Ed25519, Alg::MlDsa65].map(|alg| WorkerKey::generate(alg).expect("a key"));
        for (i, key) in keys.iter().enumerate() {
            let (alg, public) = (key.alg(), key.public_key());
            assert_eq!(public.alg(), alg);
            let sig = key.sign(b"msg").expect("signed");
            assert_eq!(sig.len(), alg.signature_len());
            assert!(public.verify(b"msg", &sig));
            assert!(!public.verify(b"msh", &sig) && !public.verify(b"msg", &sig[1..]));
            assert!(!keys[1 - i].public_key().verify(b"msg", &sig), "the other algorithm's key");

            let der = key.to_pkcs8_der().expect("DER");
            assert_eq!(WorkerKey::from_pkcs8_der(&der).expect("reads").public_key(), public);
            let pem = crate::certs::pem(KEY_LABEL, &der);
            let path = dir.path().join(format!("{}.key", alg.as_str()));
            write_private_pem(&path, pem.as_bytes(), false).expect("written");
            let back = read_key_file(&path).expect("read");
            assert_eq!((back.alg(), back.public_key()), (alg, public.clone()));
            assert_eq!(format!("{back:?}"), format!("WorkerKey({} fp {})", alg.as_str(), public.fingerprint()));

            for (bad, want) in [
                (format!("{pem}{pem}"), "2 PEM blocks, not one PRIVATE KEY block"),
                (pem.replace(KEY_LABEL, "CERTIFICATE"), "a CERTIFICATE block, not a PRIVATE KEY block"),
                ("no block here\n".to_string(), "no PRIVATE KEY block"),
            ] {
                assert_eq!(WorkerKey::from_pkcs8_pem(bad.as_bytes()).expect_err("refused").to_string(), want);
                assert_eq!(SigningKey::from_pkcs8_pem(bad.as_bytes()).expect_err("refused").to_string(), want);
            }
            let mut cut = der.to_vec();
            cut.pop();
            for bad in [cut.as_slice(), &crate::certs::client_key().expect("a P-256 key")] {
                let e = WorkerKey::from_pkcs8_der(bad).expect_err("refused").to_string();
                assert_eq!(e, "not a PKCS#8 Ed25519 or ML-DSA-65 private key");
            }
        }
        let der = keys[1].to_pkcs8_der().expect("DER");
        assert_eq!((der.len(), crate::certs::pem(KEY_LABEL, &der).len()), (54, 128));
        // A key that must be Ed25519 (a session key's) is never read from the other's file.
        assert_eq!(SigningKey::from_pkcs8_der(&der).expect_err("refused").to_string(), "not a PKCS#8 Ed25519 private key");
    }

    /// No `Debug`, error or text of an ML-DSA-65 key holds a part of its seed or of the key, in hex or in base64.
    #[test]
    fn nothing_shown_holds_an_ml_dsa_key() {
        let (seed, key) = (key_seed(7), test_mldsa_key(7));
        let raw = key.public_key().raw();
        let der = key.to_pkcs8_der().expect("DER");
        let worker = WorkerKey::from_pkcs8_der(&der).expect("reads");
        let public = worker.public_key();
        assert_eq!(public.bytes(), raw);
        assert_eq!(public.text().len(), 72);
        let shown = [
            format!("{key:?} {:?} {worker:?} {public:?} {:?}", key.public_key(), public.key_ref()),
            public.text(),
            format!("{:?}", MlDsa65Key::from_pkcs8_der(&der[1..]).expect_err("refused")),
            MlDsa65Key::from_pkcs8_der(&der[1..]).expect_err("refused").to_string(),
            MlDsa65Public::from_raw(&raw[1..]).expect_err("refused").to_string(),
            format!("{:?}", WorkerKey::from_pkcs8_der(&der[1..]).expect_err("refused")),
            format!("{:?}", PublicKey::from_raw(Alg::MlDsa65, &raw[1..]).expect_err("refused")),
            format!("{:?}", KeyRef::parse_text(&public.b64()).expect_err("refused")),
            format!("{:?}", KeyRef::parse_text(&format!("mldsa65:{}", hex(raw))).expect_err("refused")),
        ];
        let kept = [hex(&seed), STANDARD.encode(seed), hex(raw), STANDARD.encode(raw)];
        for text in &shown {
            let parts: Vec<char> = text.chars().collect();
            for part in parts.windows(12) {
                let part: String = part.iter().collect();
                assert!(!kept.iter().any(|k| k.contains(&part)), "{part:?} in {text}");
            }
        }
        assert!(shown[0].starts_with(&format!("MlDsa65Key(fp {0}) MlDsa65Public(fp {0}) WorkerKey(ml-dsa-65 fp {0}) ", public.fingerprint())), "{}", shown[0]);
    }

    fn decoy_texts() -> Vec<String> {
        [Alg::Ed25519, Alg::MlDsa65].map(|alg| decoy(alg).text()).to_vec()
    }

    /// A decoy is one key for the whole process, no test's, and another process has another: nobody can look its private
    /// half up.
    #[test]
    fn the_decoys_are_drawn_once_per_process() {
        assert_eq!(*decoy(Alg::Ed25519), decoy_key().public_key());
        assert_eq!(*decoy(Alg::MlDsa65), PublicKey::MlDsa65(mldsa::decoy_key().public_key().clone()));
        let mine = decoy_texts();
        assert!(mine[0].starts_with("ed25519:") && mine[1].starts_with("mldsa65:"), "{mine:?}");
        assert_eq!(std::thread::spawn(decoy_texts).join().expect("joined"), mine, "one key in a process");
        for n in 0..=u8::MAX {
            assert!(!mine.contains(&test_key(n).public_key().text()) && !mine.contains(&test_mldsa_key(n).public_key().text()), "test key {n}");
        }

        let exe = std::env::current_exe().expect("the test binary");
        let child = std::process::Command::new(exe)
            .args(["--exact", "keys::tests::the_decoys_of_a_child", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("the child runs");
        assert!(child.status.success(), "{}", String::from_utf8_lossy(&child.stderr));
        let stdout = String::from_utf8(child.stdout).expect("text");
        // The harness prints the test's name on the first answer's line.
        let theirs: Vec<&str> = stdout.lines().filter_map(|l| l.split_once("decoy:").map(|(_, text)| text)).collect();
        assert_eq!(theirs.len(), 2, "{stdout}");
        assert!(theirs[0].starts_with("ed25519:") && theirs[1].starts_with("mldsa65:"), "{stdout}");
        assert!(!mine.iter().any(|text| theirs.contains(&text.as_str())), "another key in another process");
    }

    /// The child half of `the_decoys_are_drawn_once_per_process` (nothing in the parent).
    #[test]
    fn the_decoys_of_a_child() {
        if std::env::var_os(CHILD).is_some() {
            for text in decoy_texts() {
                println!("decoy:{text}");
            }
        }
    }

    /// WM-T5.
    #[test]
    fn key_files_are_private_regular_and_the_owners() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join("worker.key");
        let key = SigningKey::generate().expect("a key");
        write_key_file(&path, &key, false).expect("written");
        assert_eq!(std::fs::metadata(&path).expect("meta").mode() & 0o777, 0o600);
        assert_eq!(read_key_file(&path).expect("read").public_key(), key.public_key());

        let again = SigningKey::generate().expect("a key");
        let e = write_key_file(&path, &again, false).expect_err("refused");
        assert!(e.to_string().contains(&path.display().to_string()), "{e}");
        assert_eq!(read_key_file(&path).expect("read").public_key(), key.public_key(), "unchanged");
        write_key_file(&path, &again, true).expect("replaced");
        assert_eq!(read_key_file(&path).expect("read").public_key(), again.public_key());
        let names: Vec<_> = std::fs::read_dir(dir.path()).expect("list").map(|e| e.expect("entry").file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("worker.key")], "no temp file is left");

        for mode in [0o640, 0o604, 0o644] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let e = read_key_file(&path).expect_err("refused");
            assert!(e.to_string().contains("mode"), "{mode:o}: {e}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(read_key_file(&link).expect_err("a symlink").to_string().contains("symlink"));
        assert!(read_key_file(dir.path()).expect_err("a directory").to_string().contains("not a regular file"));
        let fifo = dir.path().join("fifo.key");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().expect("mkfifo runs");
        assert!(made.success());
        assert!(read_key_file(&fifo).expect_err("a FIFO").to_string().contains("not a regular file"));

        let write = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).expect("create");
            f.write_all(bytes).expect("write");
            p
        };
        let big = write("big.key", &vec![b'A'; 4097]);
        assert!(read_key_file(&big).expect_err("too big").to_string().contains("4096"));
        let pem = key.to_pkcs8_pem().expect("PEM");
        let two = write("two.key", format!("{}{}", pem.as_str(), pem.as_str()).as_bytes());
        assert!(read_key_file(&two).expect_err("two blocks").to_string().contains("2 PEM blocks"));
        let cert = write("cert.key", pem.replace("PRIVATE KEY", "CERTIFICATE").as_bytes());
        assert!(read_key_file(&cert).expect_err("a certificate").to_string().contains("CERTIFICATE"));
        let none = write("none.key", b"no block here\n");
        assert!(read_key_file(&none).expect_err("no block").to_string().contains("no PRIVATE KEY block"));
        let missing = dir.path().join("missing.key");
        assert!(read_key_file(&missing).is_err());
    }

    /// WM-T55: a worker's two keys, its Ed25519 key and its P-256 TLS key, go through one writer and one reader,
    /// whose refusals keep today's texts.
    #[test]
    fn private_key_files_share_one_reader() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let key = SigningKey::generate().expect("a key");
        let ed25519 = dir.path().join("worker.key");
        write_key_file(&ed25519, &key, false).expect("written");
        let ed25519_pem = key.to_pkcs8_pem().expect("PEM").to_string();
        let der = crate::certs::client_key().expect("a P-256 key");
        let p256_pem = crate::certs::pem(KEY_LABEL, &der);
        let p256 = dir.path().join("relay-client.key");
        write_private_pem(&p256, p256_pem.as_bytes(), false).expect("written");
        let e = write_private_pem(&p256, p256_pem.as_bytes(), false).expect_err("it exists");
        assert_eq!(e.to_string(), format!("{} already exists: --force replaces it", p256.display()));
        write_private_pem(&p256, p256_pem.as_bytes(), true).expect("replaced");

        for path in [&ed25519, &p256] {
            assert_eq!(std::fs::metadata(path).expect("meta").mode() & 0o777, 0o600, "{}", path.display());
        }
        assert_eq!(read_private_pem(&ed25519).expect("read").as_slice(), ed25519_pem.as_bytes());
        assert_eq!(read_key_file(&ed25519).expect("read").public_key(), key.public_key());
        let back = read_private_pem(&p256).expect("read");
        assert_eq!(back.as_slice(), p256_pem.as_bytes());
        let blocks = pem_blocks(&back).expect("PEM");
        assert_eq!(crate::certs::client_point(&blocks[0].1), crate::certs::client_point(&der), "the P-256 key's own point");
        let e = read_key_file(&p256).expect_err("not a worker's key");
        assert_eq!(e.to_string(), format!("{}: not a PKCS#8 Ed25519 or ML-DSA-65 private key", p256.display()));

        let text = |p: &Path| read_private_pem(p).expect_err("refused").to_string();
        let write = |p: &Path, bytes: &[u8]| {
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).expect("create");
            f.write_all(bytes).expect("write");
        };
        for (path, pem) in [(&ed25519, &ed25519_pem), (&p256, &p256_pem)] {
            let shown = path.display();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert_eq!(text(path), format!("{shown}: has mode 0644: a key file is 0600 (chmod 600)"));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

            let link = path.with_extension("link");
            std::os::unix::fs::symlink(path, &link).expect("symlink");
            assert_eq!(text(&link), format!("{}: is a symlink: point the config at the key file itself", link.display()));

            // The key, then explanatory text (RFC 7468) to 4097 bytes.
            let big = path.with_extension("big");
            let mut padded = pem.clone().into_bytes();
            padded.resize(4097, b'\n');
            write(&big, &padded);
            assert_eq!(text(&big), format!("{}: is 4097 bytes, over 4096", big.display()));

            let two = path.with_extension("two");
            write(&two, format!("{pem}{pem}").as_bytes());
            assert_eq!(text(&two), format!("{}: 2 PEM blocks, not one PRIVATE KEY block", two.display()));
        }

        // Another owner: as root, copies of both keys handed to uid 1; else a file root owns (the owner is
        // checked before a byte is read).
        let euid = nix::unistd::geteuid().as_raw();
        let foreign: Vec<std::path::PathBuf> = if euid == 0 {
            [&ed25519, &p256]
                .into_iter()
                .map(|p| {
                    let theirs = p.with_extension("theirs");
                    std::fs::copy(p, &theirs).expect("copy");
                    std::os::unix::fs::chown(&theirs, Some(1), None).expect("chown");
                    theirs
                })
                .collect()
        } else {
            ["/etc/passwd", "/etc/hosts", "/etc/group"]
                .into_iter()
                .map(std::path::PathBuf::from)
                .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.uid() != euid))
                .take(1)
                .collect()
        };
        assert!(!foreign.is_empty(), "a regular file of another owner");
        for path in foreign {
            let uid = std::fs::symlink_metadata(&path).expect("meta").uid();
            assert_eq!(text(&path), format!("{}: is owned by uid {uid}, not this process's uid {euid}", path.display()));
        }
    }
}
