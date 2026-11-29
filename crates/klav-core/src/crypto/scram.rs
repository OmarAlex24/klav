//! SCRAM-SHA-256 and SCRAM-SHA-256-PLUS, the client side, for the Postgres
//! credential proxy (ADR 0052 §9.2, spec §13.17). RFC 5802 with RFC 7677's
//! hash, and the `tls-server-end-point` channel binding (RFC 5929 §4) for
//! `-PLUS`.
//!
//! `klav-proxy` speaks the Postgres wire; this module only builds and reads
//! the SASL payloads. It gets the vault item's password as a
//! [`SecretString`], runs SASLprep and `Hi()` (PBKDF2-HMAC-SHA-256 from
//! `pbkdf2`), and hands out only the client-first and client-final
//! messages. The salted password and the keys derived from it never leave
//! it, and are zeroed when dropped.
//!
//! What it refuses, so a hostile or impersonated database gains nothing:
//!
//! * an iteration count outside [`MIN_ITERATIONS`]`..=`[`MAX_ITERATIONS`],
//!   checked before any PBKDF2 runs (a CPU burn otherwise);
//! * a server nonce that does not extend the client's, a salt that is not
//!   canonical base64, a mandatory extension (`m=`), any attribute out of
//!   order or extra, and any byte outside the grammar;
//! * a server signature (`v=`) that differs from the one the password's
//!   verifier gives, compared in constant time: it proves the server knew
//!   the verifier, so a man in the middle without it is caught;
//! * `-PLUS` without channel-binding data, and a password SASLprep
//!   prohibits. PostgreSQL itself falls back to the raw bytes for such a
//!   password; Klav fails closed instead (spec §13.17).
//!
//! MD5 and cleartext are not here: the proxy refuses MD5 outright and
//! decides cleartext from the profile (ADR 0052 §9.2).

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use super::random;

/// The SASL mechanism name without channel binding.
pub const SCRAM_SHA_256: &str = "SCRAM-SHA-256";
/// The SASL mechanism name with channel binding.
pub const SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";
/// Fewest PBKDF2 iterations a server may ask for: RFC 7677 §4's minimum,
/// and PostgreSQL's default (ADR 0052 §13 #8).
pub const MIN_ITERATIONS: u32 = 4096;
/// Most PBKDF2 iterations a server may ask for (ADR 0052 §13 #8): above
/// it, a hostile server would only burn the proxy's CPU.
pub const MAX_ITERATIONS: u32 = 600_000;
/// Longest SCRAM message this client reads from a server.
pub const MAX_SERVER_MESSAGE: usize = 1024;
/// Random bytes in the client nonce (24 base64 characters).
const CLIENT_NONCE_BYTES: usize = 18;
/// Longest channel-binding data: the certificate's hash, at most SHA-512.
const MAX_CHANNEL_BINDING: usize = 64;

type HmacSha256 = Hmac<Sha256>;

/// Why a SCRAM exchange failed. None of them carries the password, the
/// keys or the server's free text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScramError {
    /// The server offers neither SCRAM-SHA-256 nor, with channel-binding
    /// data, SCRAM-SHA-256-PLUS.
    #[error("the server offers no SCRAM-SHA-256 mechanism this client accepts")]
    NoMechanism,
    /// SASLprep refuses the password or the user name (prohibited or
    /// unassigned characters, or bidirectional rules broken).
    #[error("SASLprep refuses the password or the user name")]
    Saslprep,
    /// The channel-binding data is empty or too long.
    #[error("invalid channel-binding data")]
    ChannelBinding,
    /// A server message outside the grammar.
    #[error("malformed SCRAM message from the server: {0}")]
    Malformed(&'static str),
    /// The server nonce does not extend the client's.
    #[error("the server nonce does not extend the client nonce")]
    Nonce,
    /// The iteration count is outside the accepted range.
    #[error(
        "the server asks for {0} PBKDF2 iterations, outside {MIN_ITERATIONS}..={MAX_ITERATIONS}"
    )]
    Iterations(u32),
    /// The server's signature does not match: it does not know the
    /// password's verifier, or the exchange was tampered with.
    #[error("the server signature does not verify")]
    ServerSignature,
    /// The server ended the exchange with `e=`.
    #[error("the server refused the authentication")]
    ServerRefused,
}

/// Which mechanism and GS2 header the client uses (RFC 5802 §6–§7).
#[derive(Clone, PartialEq, Eq)]
pub enum Mechanism {
    /// SCRAM-SHA-256 with `n,,`: the client has no channel binding to offer
    /// (the hop has no TLS this side verifies, such as inside a tunnel).
    Plain,
    /// SCRAM-SHA-256 with `y,,`: the client could bind, but the server did
    /// not offer `-PLUS`. A server that does support it then detects a
    /// downgrade by a man in the middle (RFC 5802 §6).
    PlainCouldBind,
    /// SCRAM-SHA-256-PLUS with `p=tls-server-end-point,,` and the hash of
    /// the server's certificate (RFC 5929 §4).
    Plus(Vec<u8>),
}

impl std::fmt::Debug for Mechanism {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mechanism::Plain => f.write_str("Plain"),
            Mechanism::PlainCouldBind => f.write_str("PlainCouldBind"),
            Mechanism::Plus(data) => write!(f, "Plus({} bytes)", data.len()),
        }
    }
}

impl Mechanism {
    /// Picks the mechanism from what the server offers in
    /// `AuthenticationSASL` and the `tls-server-end-point` data of a TLS
    /// connection this side verified, if any. The one place the downgrade
    /// rule lives: `-PLUS` whenever both sides can, `y` when only the
    /// client can, `n` when the client cannot.
    pub fn choose(
        offered: &[&str],
        tls_server_end_point: Option<&[u8]>,
    ) -> Result<Self, ScramError> {
        let plus = offered.contains(&SCRAM_SHA_256_PLUS);
        let plain = offered.contains(&SCRAM_SHA_256);
        match tls_server_end_point {
            Some(data) => {
                if data.is_empty() || data.len() > MAX_CHANNEL_BINDING {
                    return Err(ScramError::ChannelBinding);
                }
                if plus {
                    Ok(Mechanism::Plus(data.to_vec()))
                } else if plain {
                    Ok(Mechanism::PlainCouldBind)
                } else {
                    Err(ScramError::NoMechanism)
                }
            }
            None if plain => Ok(Mechanism::Plain),
            None => Err(ScramError::NoMechanism),
        }
    }

    /// The SASL mechanism name sent in `SASLInitialResponse`.
    pub fn name(&self) -> &'static str {
        match self {
            Mechanism::Plus(_) => SCRAM_SHA_256_PLUS,
            _ => SCRAM_SHA_256,
        }
    }

    fn gs2_header(&self) -> &'static str {
        match self {
            Mechanism::Plain => "n,,",
            Mechanism::PlainCouldBind => "y,,",
            Mechanism::Plus(_) => "p=tls-server-end-point,,",
        }
    }

    /// `c=`: base64 of the GS2 header and, with `-PLUS`, the binding data.
    fn channel_binding(&self) -> String {
        let mut input = self.gs2_header().as_bytes().to_vec();
        if let Mechanism::Plus(data) = self {
            input.extend_from_slice(data);
        }
        BASE64.encode(&input)
    }
}

/// Whether `iterations` is inside the accepted range.
pub fn iterations_ok(iterations: u32) -> bool {
    (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations)
}

/// `saslname` of RFC 5802 §5.1: SASLprep, then `=` as `=3D` and `,` as
/// `=2C`. PostgreSQL ignores the name (the role comes from the startup
/// message), and libpq sends it empty.
fn saslname(user: &str) -> Result<String, ScramError> {
    let prepared = stringprep::saslprep(user).map_err(|_| ScramError::Saslprep)?;
    Ok(prepared.replace('=', "=3D").replace(',', "=2C"))
}

/// The first step: the client-first message is ready to send.
pub struct ScramClient {
    password: Zeroizing<Vec<u8>>,
    mechanism: Mechanism,
    client_nonce: String,
    client_first_bare: String,
}

impl ScramClient {
    /// A client for `user` (usually empty for PostgreSQL) and `password`,
    /// with a fresh random nonce.
    pub fn new(
        user: &str,
        password: &SecretString,
        mechanism: Mechanism,
    ) -> Result<Self, ScramError> {
        let nonce = BASE64.encode(&random::array::<CLIENT_NONCE_BYTES>());
        Self::with_nonce(user, password, mechanism, &nonce)
    }

    /// [`ScramClient::new`] with a fixed nonce, for tests and vectors. The
    /// nonce is printable ASCII without `,`.
    pub(crate) fn with_nonce(
        user: &str,
        password: &SecretString,
        mechanism: Mechanism,
        nonce: &str,
    ) -> Result<Self, ScramError> {
        if nonce.is_empty() || !nonce.bytes().all(nonce_byte) {
            return Err(ScramError::Malformed("client nonce"));
        }
        if let Mechanism::Plus(data) = &mechanism
            && (data.is_empty() || data.len() > MAX_CHANNEL_BINDING)
        {
            return Err(ScramError::ChannelBinding);
        }
        let prepared =
            stringprep::saslprep(password.expose_secret()).map_err(|_| ScramError::Saslprep)?;
        let password = Zeroizing::new(prepared.as_bytes().to_vec());
        // A `Cow::Owned` copy of the password is zeroed before it drops.
        if let std::borrow::Cow::Owned(mut owned) = prepared {
            owned.zeroize();
        }
        let client_first_bare = format!("n={},r={nonce}", saslname(user)?);
        Ok(Self {
            password,
            mechanism,
            client_nonce: nonce.to_owned(),
            client_first_bare,
        })
    }

    /// The SASL mechanism name for `SASLInitialResponse`.
    pub fn mechanism_name(&self) -> &'static str {
        self.mechanism.name()
    }

    /// The client-first message: GS2 header and the bare message.
    pub fn client_first(&self) -> String {
        format!("{}{}", self.mechanism.gs2_header(), self.client_first_bare)
    }

    /// Reads the server-first message and answers the client-final one,
    /// which carries the proof. The returned state verifies the server's
    /// final message.
    pub fn handle_server_first(
        self,
        server_first: &[u8],
    ) -> Result<(ScramAwaitingFinal, Zeroizing<String>), ScramError> {
        let first = ServerFirst::parse(server_first, &self.client_nonce)?;
        // Checked before any PBKDF2 runs.
        if !iterations_ok(first.iterations) {
            return Err(ScramError::Iterations(first.iterations));
        }
        let mut salted = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(
            &self.password,
            &first.salt,
            first.iterations,
            salted.as_mut_slice(),
        );
        let client_key = hmac(salted.as_slice(), b"Client Key");
        let stored_key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(client_key.as_slice())));
        let server_key = hmac(salted.as_slice(), b"Server Key");
        let without_proof = format!("c={},r={}", self.mechanism.channel_binding(), first.nonce);
        let auth_message = Zeroizing::new(format!(
            "{},{},{}",
            self.client_first_bare, first.text, without_proof
        ));
        let client_signature = hmac(stored_key.as_slice(), auth_message.as_bytes());
        let mut proof = Zeroizing::new([0u8; 32]);
        for (p, (k, s)) in proof
            .iter_mut()
            .zip(client_key.iter().zip(client_signature.iter()))
        {
            *p = k ^ s;
        }
        let server_signature = hmac(server_key.as_slice(), auth_message.as_bytes());
        let client_final = Zeroizing::new(format!(
            "{without_proof},p={}",
            BASE64.encode(proof.as_slice())
        ));
        Ok((ScramAwaitingFinal { server_signature }, client_final))
    }
}

/// The last step: the server's signature still has to verify.
pub struct ScramAwaitingFinal {
    server_signature: Zeroizing<[u8; 32]>,
}

impl ScramAwaitingFinal {
    /// The server-final message an honest server sends, for test vectors.
    #[cfg(test)]
    pub(crate) fn expected_server_final(&self) -> String {
        format!("v={}", BASE64.encode(self.server_signature.as_slice()))
    }

    /// Verifies the server-final message (`v=`), in constant time. Only
    /// after this may the proxy believe the server's `AuthenticationOk`.
    pub fn verify_server_final(self, server_final: &[u8]) -> Result<(), ScramError> {
        if server_final.len() > MAX_SERVER_MESSAGE {
            return Err(ScramError::Malformed("message too long"));
        }
        let text =
            std::str::from_utf8(server_final).map_err(|_| ScramError::Malformed("not UTF-8"))?;
        if text.starts_with("e=") {
            return Err(ScramError::ServerRefused);
        }
        let value = text
            .strip_prefix("v=")
            .ok_or(ScramError::Malformed("server-final without v="))?;
        let signature = canonical_base64(value).ok_or(ScramError::Malformed("verifier"))?;
        if signature.len() != 32 {
            return Err(ScramError::Malformed("verifier length"));
        }
        if bool::from(signature.ct_eq(self.server_signature.as_slice())) {
            Ok(())
        } else {
            Err(ScramError::ServerSignature)
        }
    }
}

/// The `tls-server-end-point` channel-binding data of a server certificate
/// (RFC 5929 §4.1): the certificate's DER hashed with the hash of its
/// signature algorithm, SHA-256 when that is MD5 or SHA-1.
///
/// `None` when the certificate is not well-formed DER or its signature
/// algorithm names no single hash (RSASSA-PSS, Ed25519 and anything
/// unknown): RFC 5929 leaves those undefined. The caller then has no
/// channel binding to offer and must say so with `n`, never `y`
/// ([`Mechanism::choose`] with `None`): a `y` toward a server that offers
/// `-PLUS` is a downgrade the server refuses.
///
/// It reads only the outer `Certificate` sequence and the
/// `signatureAlgorithm` OID; the proxy's TLS stack already verified the
/// certificate.
pub fn tls_server_end_point(cert_der: &[u8]) -> Option<Vec<u8>> {
    use sha2::{Sha384, Sha512};
    let (outer, rest) = der_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (_tbs, after_tbs) = der_tlv(outer, 0x30)?;
    let (algorithm, _signature) = der_tlv(after_tbs, 0x30)?;
    let (oid, _params) = der_tlv(algorithm, 0x06)?;
    // 1.2.840.113549.1.1.x (RSA PKCS #1) and 1.2.840.10045.4.x (ECDSA).
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    const ECDSA_SHA2: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    enum Hash {
        S256,
        S384,
        S512,
    }
    let hash = match oid {
        o if o == ECDSA_SHA1 => Hash::S256,
        [prefix @ .., last] if prefix == RSA => match last {
            // md5WithRSA, sha1WithRSA, sha256WithRSA.
            0x04 | 0x05 | 0x0b => Hash::S256,
            0x0c => Hash::S384,
            0x0d => Hash::S512,
            _ => return None,
        },
        [prefix @ .., last] if prefix == ECDSA_SHA2 => match last {
            0x02 => Hash::S256,
            0x03 => Hash::S384,
            0x04 => Hash::S512,
            _ => return None,
        },
        _ => return None,
    };
    Some(match hash {
        Hash::S256 => Sha256::digest(cert_der).to_vec(),
        Hash::S384 => Sha384::digest(cert_der).to_vec(),
        Hash::S512 => Sha512::digest(cert_der).to_vec(),
    })
}

/// One DER element with tag `tag` at the start of `input`: its contents
/// and what follows it. Definite lengths only, in their shortest form.
fn der_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&got, rest) = input.split_first()?;
    if got != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        if len < 0x80 {
            return None;
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

fn hmac(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(message);
    let mut out = mac.finalize().into_bytes();
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(out.as_slice());
    out.as_mut_slice().zeroize();
    bytes
}

/// A nonce byte: printable ASCII except `,` (RFC 5802 §7).
fn nonce_byte(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) && b != b','
}

/// Standard base64 with padding, in its one canonical spelling.
fn canonical_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = BASE64.decode(text.as_bytes()).ok()?;
    (BASE64.encode(&bytes) == text).then_some(bytes)
}

/// The parsed server-first message: exactly `r=…,s=…,i=…`.
struct ServerFirst<'a> {
    text: &'a str,
    nonce: &'a str,
    salt: Vec<u8>,
    iterations: u32,
}

impl<'a> ServerFirst<'a> {
    fn parse(message: &'a [u8], client_nonce: &str) -> Result<Self, ScramError> {
        if message.len() > MAX_SERVER_MESSAGE {
            return Err(ScramError::Malformed("message too long"));
        }
        let text = std::str::from_utf8(message).map_err(|_| ScramError::Malformed("not UTF-8"))?;
        if text.starts_with("m=") {
            return Err(ScramError::Malformed("mandatory extension"));
        }
        let mut parts = text.split(',');
        let nonce = parts
            .next()
            .and_then(|p| p.strip_prefix("r="))
            .ok_or(ScramError::Malformed("server-first without r="))?;
        let salt = parts
            .next()
            .and_then(|p| p.strip_prefix("s="))
            .ok_or(ScramError::Malformed("server-first without s="))?;
        let iterations = parts
            .next()
            .and_then(|p| p.strip_prefix("i="))
            .ok_or(ScramError::Malformed("server-first without i="))?;
        if parts.next().is_some() {
            return Err(ScramError::Malformed("extra attributes"));
        }
        if !nonce.bytes().all(nonce_byte) {
            return Err(ScramError::Malformed("server nonce"));
        }
        if nonce.len() <= client_nonce.len() || !nonce.starts_with(client_nonce) {
            return Err(ScramError::Nonce);
        }
        let salt = canonical_base64(salt).ok_or(ScramError::Malformed("salt"))?;
        if salt.is_empty() {
            return Err(ScramError::Malformed("empty salt"));
        }
        // Digits only, no sign, no leading zero, one spelling.
        if iterations.is_empty()
            || iterations.len() > 10
            || !iterations.bytes().all(|b| b.is_ascii_digit())
            || (iterations.len() > 1 && iterations.starts_with('0'))
        {
            return Err(ScramError::Malformed("iteration count"));
        }
        let iterations: u64 = iterations
            .parse()
            .map_err(|_| ScramError::Malformed("iteration count"))?;
        let iterations = u32::try_from(iterations).unwrap_or(u32::MAX);
        Ok(Self {
            text,
            nonce,
            salt,
            iterations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7677 §3, copied from the RFC.
    const USER: &str = "user";
    const PASSWORD: &str = "pencil";
    const CLIENT_NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
    const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    fn password(p: &str) -> SecretString {
        SecretString::from(p.to_owned())
    }

    fn rfc_client() -> ScramClient {
        ScramClient::with_nonce(USER, &password(PASSWORD), Mechanism::Plain, CLIENT_NONCE)
            .expect("client")
    }

    #[test]
    fn rfc_7677_exchange() {
        let client = rfc_client();
        assert_eq!(client.mechanism_name(), "SCRAM-SHA-256");
        assert_eq!(client.client_first(), CLIENT_FIRST);
        let (last, client_final) = client.handle_server_first(SERVER_FIRST.as_bytes()).unwrap();
        assert_eq!(client_final.as_str(), CLIENT_FINAL);
        last.verify_server_final(SERVER_FINAL.as_bytes()).unwrap();
    }

    #[test]
    fn a_wrong_server_signature_is_refused() {
        let (last, _) = rfc_client()
            .handle_server_first(SERVER_FIRST.as_bytes())
            .unwrap();
        assert_eq!(
            last.verify_server_final(b"v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
            Err(ScramError::ServerSignature)
        );
        for bad in [
            &b"v="[..],
            b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4",
            b"V=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
            b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=,x=1",
            b"",
        ] {
            let (last, _) = rfc_client()
                .handle_server_first(SERVER_FIRST.as_bytes())
                .unwrap();
            assert!(matches!(
                last.verify_server_final(bad),
                Err(ScramError::Malformed(_))
            ));
        }
        let (last, _) = rfc_client()
            .handle_server_first(SERVER_FIRST.as_bytes())
            .unwrap();
        assert_eq!(
            last.verify_server_final(b"e=invalid-proof"),
            Err(ScramError::ServerRefused)
        );
    }

    #[test]
    fn the_wrong_password_gives_another_proof() {
        let client =
            ScramClient::with_nonce(USER, &password("pencil2"), Mechanism::Plain, CLIENT_NONCE)
                .unwrap();
        let (last, client_final) = client.handle_server_first(SERVER_FIRST.as_bytes()).unwrap();
        assert_ne!(client_final.as_str(), CLIENT_FINAL);
        assert_eq!(
            last.verify_server_final(SERVER_FINAL.as_bytes()),
            Err(ScramError::ServerSignature)
        );
    }

    fn server_first_with(iterations: &str) -> String {
        format!("r={CLIENT_NONCE}abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i={iterations}")
    }

    #[test]
    fn iterations_are_capped_before_pbkdf2_runs() {
        assert!(iterations_ok(4096) && iterations_ok(600_000));
        for (text, n) in [
            ("4095", 4095),
            ("600001", 600_001),
            ("1", 1),
            ("4294967295", u32::MAX),
            ("9999999999", u32::MAX),
        ] {
            assert_eq!(
                rfc_client()
                    .handle_server_first(server_first_with(text).as_bytes())
                    .err(),
                Some(ScramError::Iterations(n)),
                "{text}"
            );
        }
        for text in ["", "04096", "-4096", "+4096", "4096 ", "4e3", "0x1000"] {
            assert!(matches!(
                rfc_client()
                    .handle_server_first(server_first_with(text).as_bytes())
                    .err(),
                Some(ScramError::Malformed(_))
            ));
        }
    }

    #[test]
    fn malformed_server_first_messages_are_refused() {
        let cases: &[&[u8]] = &[
            b"",
            b"m=ext,r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            b"s=W22ZaJ0SNY7soEsUEjb6gQ==,r=rOprNGfwEbeRWgbNEkqOx,i=4096",
            b"r=rOprNGfwEbeRWgbNEkqOx,i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ==",
            b"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==",
            b"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,x=y",
            b"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ,i=4096",
            b"r=rOprNGfwEbeRWgbNEkqOx,s=,i=4096",
            b"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,",
            b"r=rOprNGfwEbeRWgbNEkqO x,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            b"r=rOprNGfwEbeRWgbNEkqO\xff,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        ];
        for case in cases {
            assert!(
                matches!(
                    rfc_client().handle_server_first(case).err(),
                    Some(ScramError::Malformed(_))
                ),
                "{}",
                String::from_utf8_lossy(case)
            );
        }
        let long = vec![b'a'; MAX_SERVER_MESSAGE + 1];
        assert!(rfc_client().handle_server_first(&long).is_err());
    }

    #[test]
    fn the_server_nonce_must_extend_the_clients() {
        for nonce in ["rOprNGfwEbeRWgbNEkqO", "xOprNGfwEbeRWgbNEkqOabc", "rOprNG"] {
            let msg = format!("r={nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096");
            assert_eq!(
                rfc_client().handle_server_first(msg.as_bytes()).err(),
                Some(ScramError::Nonce),
                "{nonce}"
            );
        }
    }

    #[test]
    fn mechanisms_follow_the_downgrade_rule() {
        let both = [SCRAM_SHA_256_PLUS, SCRAM_SHA_256];
        let cb = [7u8; 32];
        assert_eq!(
            Mechanism::choose(&both, Some(&cb)).unwrap(),
            Mechanism::Plus(cb.to_vec())
        );
        assert_eq!(Mechanism::choose(&both, None).unwrap(), Mechanism::Plain);
        assert_eq!(
            Mechanism::choose(&[SCRAM_SHA_256], Some(&cb)).unwrap(),
            Mechanism::PlainCouldBind
        );
        assert_eq!(
            Mechanism::choose(&[SCRAM_SHA_256_PLUS], None),
            Err(ScramError::NoMechanism)
        );
        assert_eq!(
            Mechanism::choose(&["MD5", "SCRAM-SHA-1"], None),
            Err(ScramError::NoMechanism)
        );
        assert_eq!(
            Mechanism::choose(&[], Some(&cb)),
            Err(ScramError::NoMechanism)
        );
        assert_eq!(
            Mechanism::choose(&both, Some(&[])),
            Err(ScramError::ChannelBinding)
        );
        assert_eq!(
            Mechanism::choose(&both, Some(&[0u8; 65])),
            Err(ScramError::ChannelBinding)
        );
        assert_eq!(Mechanism::Plus(cb.to_vec()).name(), SCRAM_SHA_256_PLUS);
        assert_eq!(
            format!("{:?}", Mechanism::Plus(cb.to_vec())),
            "Plus(32 bytes)"
        );
    }

    /// A minimal server side of RFC 5802, from the same primitives, to see
    /// that channel binding is part of what both sides sign.
    fn server_signature(
        client_first_bare: &str,
        server_first: &str,
        without_proof: &str,
    ) -> String {
        let mut salted = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(
            PASSWORD.as_bytes(),
            &BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap(),
            4096,
            &mut salted,
        );
        let server_key = hmac(&salted, b"Server Key");
        let auth = format!("{client_first_bare},{server_first},{without_proof}");
        format!(
            "v={}",
            BASE64.encode(hmac(server_key.as_slice(), auth.as_bytes()).as_slice())
        )
    }

    #[test]
    fn plus_binds_the_certificate_and_a_mismatch_fails() {
        let cert_hash = [0x5au8; 32];
        let client = ScramClient::with_nonce(
            "",
            &password(PASSWORD),
            Mechanism::Plus(cert_hash.to_vec()),
            CLIENT_NONCE,
        )
        .unwrap();
        assert_eq!(client.mechanism_name(), SCRAM_SHA_256_PLUS);
        assert_eq!(
            client.client_first(),
            format!("p=tls-server-end-point,,n=,r={CLIENT_NONCE}")
        );
        let server_first = server_first_with("4096");
        let (last, client_final) = client.handle_server_first(server_first.as_bytes()).unwrap();
        let mut cbind = b"p=tls-server-end-point,,".to_vec();
        cbind.extend_from_slice(&cert_hash);
        let expected_c = format!("c={},", BASE64.encode(&cbind));
        assert!(client_final.starts_with(&expected_c));
        // A server that saw another certificate (a man in the middle with
        // its own TLS) signs another binding: the client refuses it.
        let mut other = b"p=tls-server-end-point,,".to_vec();
        other.extend_from_slice(&[0xa5u8; 32]);
        let mitm = server_signature(
            &format!("n=,r={CLIENT_NONCE}"),
            &server_first,
            &format!("c={},r={CLIENT_NONCE}abc", BASE64.encode(&other)),
        );
        assert_eq!(
            last.verify_server_final(mitm.as_bytes()),
            Err(ScramError::ServerSignature)
        );
        // The honest server, same binding, verifies.
        let client = ScramClient::with_nonce(
            "",
            &password(PASSWORD),
            Mechanism::Plus(cert_hash.to_vec()),
            CLIENT_NONCE,
        )
        .unwrap();
        let (last, _) = client.handle_server_first(server_first.as_bytes()).unwrap();
        let honest = server_signature(
            &format!("n=,r={CLIENT_NONCE}"),
            &server_first,
            &format!("c={},r={CLIENT_NONCE}abc", BASE64.encode(&cbind)),
        );
        last.verify_server_final(honest.as_bytes()).unwrap();
        // `y,,` when only the client could bind.
        let client = ScramClient::with_nonce(
            "",
            &password(PASSWORD),
            Mechanism::PlainCouldBind,
            CLIENT_NONCE,
        )
        .unwrap();
        assert_eq!(client.client_first(), format!("y,,n=,r={CLIENT_NONCE}"));
        let (_, client_final) = client.handle_server_first(server_first.as_bytes()).unwrap();
        assert!(client_final.starts_with("c=eSws,"));
        assert!(matches!(
            ScramClient::with_nonce("", &password(PASSWORD), Mechanism::Plus(Vec::new()), "n"),
            Err(ScramError::ChannelBinding)
        ));
    }

    #[test]
    fn saslprep_normalizes_and_refuses() {
        // RFC 4013 §3: U+00AD (soft hyphen) maps to nothing, U+00A0 (no-break
        // space) to a space, and the result is NFKC: so these passwords give
        // the same proof as their prepared form.
        let proof = |pw: &str| {
            let client =
                ScramClient::with_nonce("", &password(pw), Mechanism::Plain, CLIENT_NONCE).unwrap();
            client
                .handle_server_first(server_first_with("4096").as_bytes())
                .unwrap()
                .1
                .to_string()
        };
        assert_eq!(proof("pen\u{00AD}cil"), proof("pencil"));
        assert_eq!(proof("a\u{00A0}b"), proof("a b"));
        assert_eq!(proof("\u{2168}"), proof("IX"));
        assert_ne!(proof("Pencil"), proof("pencil"));
        // Prohibited: a control character, an unassigned code point, and a
        // RandALCat string that breaks the bidi rule.
        // An emoji is unassigned in Unicode 3.2, the version SASLprep uses,
        // so it is refused too (PostgreSQL would use the raw bytes).
        for bad in ["pen\u{0007}cil", "\u{0221}", "\u{0627}1", "pencil\u{1F600}"] {
            assert_eq!(
                ScramClient::with_nonce("", &password(bad), Mechanism::Plain, CLIENT_NONCE).err(),
                Some(ScramError::Saslprep),
                "{bad:?}"
            );
        }
        // The user name is prepared and escaped.
        let c = ScramClient::with_nonce("a=b,c", &password("x"), Mechanism::Plain, CLIENT_NONCE)
            .unwrap();
        assert_eq!(c.client_first(), format!("n,,n=a=3Db=2Cc,r={CLIENT_NONCE}"));
        assert!(ScramClient::with_nonce("", &password("x"), Mechanism::Plain, "a,b").is_err());
        // A random nonce is 24 printable characters.
        let fresh = ScramClient::new("", &password("x"), Mechanism::Plain).unwrap();
        assert_eq!(fresh.client_nonce.len(), 24);
        assert!(fresh.client_nonce.bytes().all(nonce_byte));
    }

    /// A certificate's outer shape with this signature algorithm OID: an
    /// empty `tbsCertificate` (only the outer layers are read) and a short
    /// signature.
    fn cert_with(oid: &[u8], tbs_len: usize) -> Vec<u8> {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
            }
            out.extend_from_slice(body);
            out
        }
        let mut inner = tlv(0x30, &vec![0x05; tbs_len]);
        inner.extend(tlv(0x30, &tlv(0x06, oid)));
        inner.extend(tlv(0x03, &[0x00, 0x01, 0x02]));
        tlv(0x30, &inner)
    }

    #[test]
    fn tls_server_end_point_hashes_with_the_signature_hash() {
        use sha2::{Sha384, Sha512};
        let rsa = |n: u8| [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, n];
        let ecdsa = |n: u8| [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, n];
        for (oid, want) in [
            (rsa(0x0b).to_vec(), 32),
            (rsa(0x05).to_vec(), 32), // SHA-1 → SHA-256 (RFC 5929 §4.1)
            (rsa(0x04).to_vec(), 32), // MD5 → SHA-256
            (rsa(0x0c).to_vec(), 48),
            (rsa(0x0d).to_vec(), 64),
            (ecdsa(0x02).to_vec(), 32),
            (ecdsa(0x03).to_vec(), 48),
            (ecdsa(0x04).to_vec(), 64),
        ] {
            for tbs in [0, 300] {
                let der = cert_with(&oid, tbs);
                let got = tls_server_end_point(&der).expect("a known algorithm");
                assert_eq!(got.len(), want);
                let expected = match want {
                    32 => Sha256::digest(&der).to_vec(),
                    48 => Sha384::digest(&der).to_vec(),
                    _ => Sha512::digest(&der).to_vec(),
                };
                assert_eq!(got, expected);
            }
        }
        // RSASSA-PSS, Ed25519 and unknown: no binding (RFC 5929 leaves
        // them undefined).
        for oid in [rsa(0x0a).to_vec(), vec![0x2b, 0x65, 0x70], vec![0x2a]] {
            assert!(tls_server_end_point(&cert_with(&oid, 4)).is_none());
        }
        // Not DER: trailing bytes, a wrong tag, a truncated length, a
        // long form for a short length.
        let good = cert_with(&ecdsa(0x02), 4);
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(tls_server_end_point(&trailing).is_none());
        let mut tag = good.clone();
        tag[0] = 0x31;
        assert!(tls_server_end_point(&tag).is_none());
        assert!(tls_server_end_point(&good[..good.len() - 1]).is_none());
        assert!(tls_server_end_point(&[0x30, 0x81, 0x01, 0x00]).is_none());
        assert!(tls_server_end_point(&[]).is_none());
    }
}
