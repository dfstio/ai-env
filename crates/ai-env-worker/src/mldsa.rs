//! ML-DSA-65 keys (FIPS 204) through aws-lc-rs: the pure form, its context always empty. A private key has one
//! encoding, PKCS#8 with the 32-byte seed. Nothing here prints a key: every `Debug` and error shows a 16-hex
//! fingerprint at most.

use std::fmt;
use std::sync::OnceLock;

use ai_env_source::wire::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};
use aws_lc_rs::signature::{KeyPair, ParsedPublicKey, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

/// PKCS#8 with the seed (RFC 9881), up to the seed: 54 bytes in all.
const PKCS8_HEAD: [u8; 22] =
    [0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20];
/// A SubjectPublicKeyInfo up to the raw key: 1974 bytes in all.
const SPKI_HEAD: [u8; 22] =
    [0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00];
/// A public key's text prefix.
pub(crate) const TEXT_PREFIX: &str = "mldsa65:";

/// Why there is no key or no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MlDsaError {
    /// Not a key, or a key in another encoding.
    #[error("not an ML-DSA-65 key in the one form this takes")]
    Key,
    /// aws-lc-rs made no signature.
    #[error("the ML-DSA-65 key could not sign")]
    Sign,
}

/// An ML-DSA-65 private key, in aws-lc-rs only. No `Clone`.
pub struct MlDsa65Key {
    pair: PqdsaKeyPair,
    public: MlDsa65Public,
}

impl MlDsa65Key {
    /// A fresh key.
    pub fn generate() -> Result<MlDsa65Key, MlDsaError> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| MlDsaError::Key).and_then(MlDsa65Key::of)
    }

    /// The key of a seed (a real seed comes from a CSPRNG).
    pub fn from_seed(seed: &[u8; 32]) -> Result<MlDsa65Key, MlDsaError> {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| MlDsaError::Key).and_then(MlDsa65Key::of)
    }

    fn of(pair: PqdsaKeyPair) -> Result<MlDsa65Key, MlDsaError> {
        let public = MlDsa65Public::from_raw(pair.public_key().as_ref())?;
        Ok(MlDsa65Key { pair, public })
    }

    /// PKCS#8 DER with the seed, exactly 54 bytes. aws-lc's own reader takes the expanded key too, from which no seed
    /// comes back: such a key could never be written again.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<MlDsa65Key, MlDsaError> {
        MlDsa65Key::from_seed(seed_of(der)?)
    }

    /// PKCS#8 DER with the seed, in zeroizing memory.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, MlDsaError> {
        // `Document` zeroizes its own copy when dropped. A later aws-lc-rs may write the expanded key here, which
        // `from_pkcs8_der` would not read back.
        let doc = self.pair.to_pkcs8v1().map_err(|_| MlDsaError::Key)?;
        seed_of(doc.as_ref())?;
        Ok(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// Its public key.
    pub fn public_key(&self) -> &MlDsa65Public {
        &self.public
    }

    /// A signature of `msg`, 3309 bytes. It is randomized: two of one message differ.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, MlDsaError> {
        let mut out = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        match self.pair.sign(msg, &mut out) {
            Ok(ML_DSA_65_SIGNATURE_LEN) => Ok(out),
            _ => Err(MlDsaError::Sign),
        }
    }
}

/// The seed in a private key's one encoding.
fn seed_of(der: &[u8]) -> Result<&[u8; 32], MlDsaError> {
    der.strip_prefix(&PKCS8_HEAD).and_then(|seed| seed.try_into().ok()).ok_or(MlDsaError::Key)
}

impl fmt::Debug for MlDsa65Key {
    /// `MlDsa65Key(fp <fp>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa65Key(fp {})", hex(&self.public.digest[..8]))
    }
}

/// An ML-DSA-65 public key, parsed and hashed once.
#[derive(Clone)]
pub struct MlDsa65Public {
    parsed: ParsedPublicKey,
    digest: [u8; 32],
}

impl MlDsa65Public {
    /// A key of its 1952 raw bytes.
    pub fn from_raw(raw: &[u8]) -> Result<MlDsa65Public, MlDsaError> {
        if raw.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(MlDsaError::Key);
        }
        // Behind the head, never alone: in raw bytes aws-lc-rs looks for any algorithm's SubjectPublicKeyInfo first. A
        // peer's could make it decompress a P-224 point, at the cost of many verifies, or pass for no key at all.
        let parsed = ParsedPublicKey::new(&ML_DSA_65, [&SPKI_HEAD, raw].concat()).map_err(|_| MlDsaError::Key)?;
        Ok(MlDsa65Public { parsed, digest: key_digest(raw) })
    }

    /// A key of its SubjectPublicKeyInfo, exactly 1974 bytes of DER.
    pub fn from_spki(spki: &[u8]) -> Result<MlDsa65Public, MlDsaError> {
        spki.strip_prefix(&SPKI_HEAD).ok_or(MlDsaError::Key).and_then(MlDsa65Public::from_raw)
    }

    /// The 1952 raw bytes.
    pub fn raw(&self) -> &[u8] {
        &self.parsed.as_ref()[SPKI_HEAD.len()..]
    }

    /// [`key_digest`] of the raw bytes.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Whether `sig` is this key's signature of `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        sig.len() == ML_DSA_65_SIGNATURE_LEN && self.parsed.verify_sig(msg, sig).is_ok()
    }

    /// The digest as 64 lowercase hex characters.
    pub fn key_fp(&self) -> String {
        hex(&self.digest)
    }

    /// The digest as 43 base64url characters.
    pub fn kid(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.digest)
    }

    /// `mldsa65:<key_fp>`, 72 characters.
    pub fn text(&self) -> String {
        format!("{TEXT_PREFIX}{}", self.key_fp())
    }
}

impl PartialEq for MlDsa65Public {
    fn eq(&self, other: &MlDsa65Public) -> bool {
        self.raw() == other.raw()
    }
}

impl Eq for MlDsa65Public {}

impl fmt::Debug for MlDsa65Public {
    /// `MlDsa65Public(fp <fp>)`; `ParsedPublicKey`'s own would print the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa65Public(fp {})", hex(&self.digest[..8]))
    }
}

/// SHA-256 of a public key's raw bytes: what its `key_fp`, its `kid` and its text render.
pub fn key_digest(raw: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, raw).as_ref());
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Nobody's key, drawn once per process: a verifier checks against it on its way to a refusal, so that a refusal
/// takes one verify too.
pub fn decoy() -> &'static MlDsa65Public {
    decoy_pair().public_key()
}

fn decoy_pair() -> &'static MlDsa65Key {
    static KEY: OnceLock<MlDsa65Key> = OnceLock::new();
    KEY.get_or_init(|| MlDsa65Key::generate().expect("the system random generator works"))
}

/// The private half of [`decoy`].
#[cfg(test)]
pub(crate) fn decoy_key() -> &'static MlDsa65Key {
    decoy_pair()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SigningKey;
    use crate::test_keys::{key_seed, test_mldsa_key};
    use aws_lc_rs::encoding::{AsDer, AsRawBytes};
    use aws_lc_rs::signature::ML_DSA_44_SIGNING;

    /// One DER element, its contents under 128 bytes or over 255.
    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u16::try_from(contents.len()).expect("under 64 KiB").to_be_bytes() {
            [0, n @ 0..=0x7f] => out.push(n),
            [0, n] => panic!("{n} bytes"),
            len => {
                out.push(0x82);
                out.extend(len);
            }
        }
        out.extend(contents);
        out
    }

    #[test]
    fn a_public_key_goes_by_its_digest() {
        let counting: Vec<u8> = (0..ML_DSA_65_PUBLIC_KEY_LEN).map(|i| (i % 256) as u8).collect();
        assert_eq!(hex(&key_digest(&counting)[..4]), "0a9594d4");

        let key = MlDsa65Key::generate().expect("a key");
        let public = key.public_key();
        let digest = key_digest(public.raw());
        assert_eq!(public.digest(), &digest);
        assert_eq!(public.key_fp(), hex(&digest));
        assert_eq!((public.kid(), public.kid().len()), (URL_SAFE_NO_PAD.encode(digest), 43));
        assert_eq!((public.text(), public.text().len()), (format!("mldsa65:{}", hex(&digest)), 72));

        let spki = [&SPKI_HEAD, public.raw()].concat();
        assert_eq!(public.parsed.as_der().expect("aws-lc-rs writes it").as_ref(), spki, "the head is the one aws-lc-rs writes");
        let (from_raw, from_spki) = (MlDsa65Public::from_raw(public.raw()).expect("a key"), MlDsa65Public::from_spki(&spki).expect("a key"));
        assert_eq!((&from_raw, &from_spki), (public, public));
        assert_eq!((from_raw.key_fp(), from_spki.key_fp()), (public.key_fp(), public.key_fp()));
        assert_ne!(MlDsa65Key::generate().expect("a key").public_key(), public);
    }

    #[test]
    fn a_public_key_has_two_forms_and_no_third() {
        let public = test_mldsa_key(1).public_key().clone();
        let raw = public.raw();
        let spki = [&SPKI_HEAD, raw].concat();
        assert!(ParsedPublicKey::new(&ML_DSA_65, &spki).is_ok(), "aws-lc-rs would take it for a raw key");
        for (what, bad) in [("1951 bytes", &raw[1..]), ("1953 bytes", &[raw, &[0]].concat()), ("an SPKI", &spki), ("nothing", &[])] {
            assert_eq!(MlDsa65Public::from_raw(bad), Err(MlDsaError::Key), "{what}");
        }
        for i in 0..SPKI_HEAD.len() {
            let mut bad = spki.clone();
            bad[i] ^= 1;
            assert_eq!(MlDsa65Public::from_spki(&bad), Err(MlDsaError::Key), "byte {i} of the head");
        }
        for (what, bad) in [("1973 bytes", &spki[..1973]), ("1975 bytes", &[&spki[..], &[0]].concat()), ("a raw key", raw), ("the head", &SPKI_HEAD)] {
            assert_eq!(MlDsa65Public::from_spki(bad), Err(MlDsaError::Key), "{what}");
        }
    }

    /// 1952 bytes are the key, whatever they begin with. aws-lc-rs alone looks for a SubjectPublicKeyInfo in them
    /// first, of any algorithm, and finds another key here.
    #[test]
    fn raw_bytes_are_never_read_as_another_keys_info() {
        let smaller = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).expect("a key");
        let mut raw = smaller.public_key().as_der().expect("DER").as_ref().to_vec();
        raw.resize(ML_DSA_65_PUBLIC_KEY_LEN, 0);
        assert!(ParsedPublicKey::new(&ML_DSA_65, &raw).is_err(), "aws-lc-rs finds the ML-DSA-44 key");
        let key = MlDsa65Public::from_raw(&raw).expect("a key");
        assert_eq!((key.raw(), key.digest()), (&raw[..], &key_digest(&raw)));
    }

    #[test]
    fn a_private_key_has_one_encoding() {
        let key = test_mldsa_key(7);
        let good = key.to_pkcs8_der().expect("DER");
        assert_eq!(good.as_slice(), [&PKCS8_HEAD[..], &key_seed(7)].concat());
        assert_eq!(good.len(), 54);
        assert_eq!(MlDsa65Key::from_pkcs8_der(&good).expect("reads").public_key(), key.public_key());
        let drawn = MlDsa65Key::generate().expect("a key");
        let back = MlDsa65Key::from_pkcs8_der(&drawn.to_pkcs8_der().expect("DER")).expect("reads");
        assert_eq!(back.public_key(), drawn.public_key(), "a drawn key keeps its seed");

        let refused = |what: &str, bad: &[u8]| assert_eq!(MlDsa65Key::from_pkcs8_der(bad).expect_err(what), MlDsaError::Key, "{what}");
        refused("53 bytes", &good[..53]);
        refused("55 bytes", &[&good[..], &[0]].concat());
        for i in 0..PKCS8_HEAD.len() {
            let mut bad = good.to_vec();
            bad[i] ^= 1;
            refused(&format!("byte {i} of the head"), &bad);
        }
        // RFC 9881's other two forms, which aws-lc-rs reads: the expanded key, and the seed with it.
        let expanded = key.pair.private_key().as_raw_bytes().expect("the expanded key");
        assert_eq!(expanded.as_ref().len(), 4032);
        let expanded = der(0x04, expanded.as_ref());
        let both = der(0x30, &[der(0x04, &key_seed(7)), expanded.clone()].concat());
        for (what, form) in [("the expanded key", expanded), ("the seed and the expanded key", both)] {
            let bad = der(0x30, &[&PKCS8_HEAD[2..18], &der(0x04, &form)].concat());
            let read = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &bad).expect(what);
            assert_eq!(read.public_key().as_ref(), key.public_key().raw(), "{what} is well formed");
            refused(what, &bad);
        }
        refused("an Ed25519 key", &SigningKey::generate().expect("a key").to_pkcs8_der().expect("DER"));
        let texts = [MlDsaError::Key, MlDsaError::Sign].map(|e| e.to_string());
        assert_eq!(texts, ["not an ML-DSA-65 key in the one form this takes", "the ML-DSA-65 key could not sign"]);
    }

    #[test]
    fn a_signature_is_randomized_and_binds_every_bit() {
        let key = MlDsa65Key::generate().expect("a key");
        let (public, msg) = (key.public_key(), b"a worker's handshake");
        let (one, two) = (key.sign(msg).expect("signed"), key.sign(msg).expect("signed"));
        assert_ne!(one, two, "two signatures of one message");
        for sig in [&one, &two] {
            assert_eq!(sig.len(), 3309);
            assert!(public.verify(msg, sig));
        }
        assert!(!MlDsa65Key::generate().expect("a key").public_key().verify(msg, &one), "another key");
        for bit in 0..msg.len() * 8 {
            let mut other = msg.to_vec();
            other[bit / 8] ^= 1 << (bit % 8);
            assert!(!public.verify(&other, &one), "bit {bit} of the message");
        }
        for byte in (0..one.len()).step_by(47).chain([one.len() - 1]) {
            let mut other = one.clone();
            other[byte] ^= 1 << (byte % 8);
            assert!(!public.verify(msg, &other), "byte {byte} of the signature");
        }
        let long = [&one[..], &[0]].concat();
        for (what, other) in [("3308 bytes", &one[..3308]), ("3310 bytes", &long), ("nothing", &[])] {
            assert!(!public.verify(msg, other), "{what}");
        }
    }
}
