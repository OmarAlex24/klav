//! The ephemeral certificates of a sandbox's mode (b) (ADR 0052 §1.1, spec
//! §13.10): a CA that exists for two signatures, and the leaf it signs for
//! the sandbox's hosts.
//!
//! `klav-forward up` calls [`issue`] once, after the claim, with the hosts
//! the person signed (the profiles' upstream hosts and their tunnel hosts)
//! and the sandbox's expiry. It gets back:
//!
//! - the CA's certificate, which only the forwarder's shims trust
//!   (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`…), never the system store;
//! - the leaf's certificate, which the forwarder's local TLS server
//!   presents;
//! - the leaf's key as a [`TlsSigner`], which signs only a server's TLS 1.3
//!   `CertificateVerify` and never leaves this crate.
//!
//! **The CA key signs exactly two certificates, its own and the leaf, and
//! is wiped before [`issue`] returns.** Nothing can make it sign a third:
//! the signer refuses after two signatures, the key is never returned, and
//! `ed25519-dalek`'s `SigningKey` zeroes itself on drop. So no process in
//! the sandbox, the forwarder included, can mint a certificate for a host
//! the person did not sign, whatever a client does with the CA's name
//! constraints.
//!
//! The layout is `x509-cert`'s `builder` (approved by ADR 0052 §11, Q2);
//! the signatures are `ed25519-dalek`'s, through a small adapter here, so
//! `x509-cert` never sees a key. Both certificates are X.509 v3 with
//! Ed25519 keys and signatures (RFC 8410: the algorithm identifier has no
//! parameters).
//!
//! | | CA | Leaf |
//! |---|---|---|
//! | Subject | `CN=Klav sandbox CA` | `CN=Klav sandbox` |
//! | Issuer | itself | the CA's subject |
//! | Serial | 16 random bytes, positive | 16 random bytes, positive |
//! | Validity | `now − 5 min` … `expires_at` | the same |
//! | Basic constraints (critical) | `CA`, path length 0 | not a CA |
//! | Key usage (critical) | `keyCertSign` | `digitalSignature` |
//! | Name constraints (critical) | permitted `dNSName` = each host's base | — |
//! | Extended key usage | — | `serverAuth` |
//! | Subject alternative names | — | each host as written (`*.base` for a wildcard) |
//! | Subject key identifier | `SHA-256(key)` | `SHA-256(key)` |
//! | Authority key identifier | — | the CA's subject key identifier |
//!
//! A `dNSName` constraint `base` permits `base` and every name under it
//! (RFC 5280 §4.2.1.10), which is wider than a single-label wildcard: the
//! constraint is defence in depth, and the leaf's SAN list is the binding
//! limit.

use std::cell::Cell;
use std::time::Duration;

use der::asn1::{BitString, Ia5String, OctetString};
use der::{DateTime, Decode, Encode};
use ed25519_dalek::SigningKey;
use ed25519_dalek::ed25519::signature;
use sha2::{Digest, Sha256};
use spki::{
    AlgorithmIdentifier, Document, EncodePublicKey, ObjectIdentifier, SignatureAlgorithmIdentifier,
    SignatureBitStringEncoding, SubjectPublicKeyInfoOwned,
};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, NameConstraints};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

use super::CryptoError;
use super::channel::TlsSigner;
use super::random;
use super::sandbox::ed25519_spki_of;
use crate::policy::TunnelHost;

/// The Ed25519 signature algorithm (RFC 8410 §3): `1.3.101.112`.
pub const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `id-kp-serverAuth` (RFC 5280 §4.2.1.12).
const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// Subject of the CA.
pub const CA_SUBJECT: &str = "CN=Klav sandbox CA";
/// Subject of the leaf.
pub const LEAF_SUBJECT: &str = "CN=Klav sandbox";
/// How long before `now` both certificates start, for clocks a little
/// behind (ADR 0052 §1.1).
pub const BACKDATE_SECS: u64 = 5 * 60;
/// The longest a sandbox lives (ADR 0036 §4): no certificate outlives it.
pub const MAX_VALIDITY_SECS: u64 = 24 * 60 * 60;
/// Most hosts one sandbox's certificates name: 6 profiles per issuer
/// (ADR 0036 §4), each with its upstream and up to 4 tunnel hosts.
pub const MAX_HOSTS: usize = 30;
/// How many signatures the CA key makes before it is wiped.
const CA_SIGNATURES: u8 = 2;

/// What [`issue`] returns: two certificates and the leaf's signer. The CA's
/// key is already wiped. Not `Debug`, not `Clone`: it holds a key.
pub struct SandboxCertificates {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf: TlsSigner,
}

impl SandboxCertificates {
    /// The CA's certificate, DER.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// The CA's certificate, PEM (`ca.pem`, `NODE_EXTRA_CA_CERTS`).
    pub fn ca_pem(&self) -> String {
        pem(&self.ca_der)
    }

    /// The leaf's certificate, DER: what the forwarder's TLS server sends.
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf_der
    }

    /// The leaf's certificate, PEM.
    pub fn leaf_pem(&self) -> String {
        pem(&self.leaf_der)
    }

    /// The leaf's key: it signs only a server's TLS 1.3 `CertificateVerify`.
    pub fn leaf_signer(&self) -> &TlsSigner {
        &self.leaf
    }

    /// The leaf's signer, by value, for the forwarder's TLS server.
    pub fn into_leaf_signer(self) -> TlsSigner {
        self.leaf
    }
}

/// A certificate in PEM (RFC 7468): base64 in lines of 64 characters.
fn pem(der: &[u8]) -> String {
    let body = data_encoding::BASE64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Issues a sandbox's CA and leaf for `hosts`, valid from `now − 5 min` to
/// `expires_at` (Unix seconds), and wipes the CA's key.
///
/// Refuses (`CryptoError::Malformed`) no hosts, more than [`MAX_HOSTS`],
/// the same host twice, and a validity that is empty, starts in the past
/// of the backdate or lasts more than [`MAX_VALIDITY_SECS`]. Each host is a
/// [`TunnelHost`], so IP literals, `*` alone, `*.*`, upper case, ports and
/// bare top-level domains never get here.
pub fn issue(
    hosts: &[TunnelHost],
    now: u64,
    expires_at: u64,
) -> Result<SandboxCertificates, CryptoError> {
    check_inputs(hosts, now, expires_at)?;
    let validity = Validity::new(unix_time(now - BACKDATE_SECS)?, unix_time(expires_at)?);
    let ca_subject = name(CA_SUBJECT)?;

    let ca_seed = Zeroizing::new(random::array::<32>());
    let ca_key = CaKey::new(SigningKey::from_bytes(&ca_seed));
    let leaf_seed = Zeroizing::new(random::array::<32>());
    let leaf_key = SigningKey::from_bytes(&leaf_seed);

    let ca_public = ca_key.key.verifying_key().to_bytes();
    let ca_ski = key_identifier(&ca_public);
    let mut ca = CertificateBuilder::new(
        Profile {
            subject: ca_subject.clone(),
            issuer: ca_subject.clone(),
        },
        serial()?,
        validity,
        spki_of(&ca_public)?,
    )
    .map_err(builder_error)?;
    add(
        &mut ca,
        &BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        },
    )?;
    add(&mut ca, &KeyUsage(KeyUsages::KeyCertSign.into()))?;
    add(
        &mut ca,
        &NameConstraints {
            permitted_subtrees: Some(
                hosts
                    .iter()
                    .map(|h| {
                        Ok(GeneralSubtree {
                            base: dns_name(h.base())?,
                            minimum: 0,
                            maximum: None,
                        })
                    })
                    .collect::<Result<Vec<_>, CryptoError>>()?,
            ),
            excluded_subtrees: None,
        },
    )?;
    add(&mut ca, &SubjectKeyIdentifier(octets(&ca_ski)?))?;
    let ca_cert = ca
        .build::<_, Ed25519Signature>(&ca_key)
        .map_err(builder_error)?;

    let leaf_public = leaf_key.verifying_key().to_bytes();
    let mut leaf = CertificateBuilder::new(
        Profile {
            subject: name(LEAF_SUBJECT)?,
            issuer: ca_subject,
        },
        serial()?,
        validity,
        spki_of(&leaf_public)?,
    )
    .map_err(builder_error)?;
    add(
        &mut leaf,
        &BasicConstraints {
            ca: false,
            path_len_constraint: None,
        },
    )?;
    add(&mut leaf, &KeyUsage(KeyUsages::DigitalSignature.into()))?;
    add(&mut leaf, &ExtendedKeyUsage(vec![SERVER_AUTH_OID]))?;
    add(
        &mut leaf,
        &SubjectAltName(
            hosts
                .iter()
                .map(|h| dns_name(&h.to_string()))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    )?;
    add(
        &mut leaf,
        &SubjectKeyIdentifier(octets(&key_identifier(&leaf_public))?),
    )?;
    add(
        &mut leaf,
        &AuthorityKeyIdentifier {
            key_identifier: Some(octets(&ca_ski)?),
            ..AuthorityKeyIdentifier::default()
        },
    )?;
    let leaf_cert = leaf
        .build::<_, Ed25519Signature>(&ca_key)
        .map_err(builder_error)?;
    // Two signatures made: the CA key goes now, before anything returns.
    drop(ca_key);

    Ok(SandboxCertificates {
        ca_der: ca_cert.to_der().map_err(der_error)?,
        leaf_der: leaf_cert.to_der().map_err(der_error)?,
        leaf: TlsSigner::sandbox_leaf(leaf_key),
    })
}

fn check_inputs(hosts: &[TunnelHost], now: u64, expires_at: u64) -> Result<(), CryptoError> {
    if hosts.is_empty() || hosts.len() > MAX_HOSTS {
        return Err(CryptoError::Malformed(
            "a sandbox's certificates name 1 to 30 hosts",
        ));
    }
    for (i, host) in hosts.iter().enumerate() {
        if hosts[..i].contains(host) {
            return Err(CryptoError::Malformed(
                "a sandbox's certificates name each host once",
            ));
        }
    }
    if now < BACKDATE_SECS || expires_at <= now || expires_at - now > MAX_VALIDITY_SECS {
        return Err(CryptoError::Malformed(
            "a sandbox's certificates end after now and at most 24 hours later",
        ));
    }
    Ok(())
}

fn unix_time(secs: u64) -> Result<Time, CryptoError> {
    DateTime::from_unix_duration(Duration::from_secs(secs))
        .map(Time::from)
        .map_err(der_error)
}

fn name(text: &str) -> Result<Name, CryptoError> {
    text.parse().map_err(der_error)
}

fn dns_name(text: &str) -> Result<GeneralName, CryptoError> {
    Ia5String::new(text)
        .map(GeneralName::DnsName)
        .map_err(der_error)
}

fn octets(bytes: &[u8]) -> Result<OctetString, CryptoError> {
    OctetString::new(bytes).map_err(der_error)
}

/// A random, positive serial of 16 bytes (RFC 5280 §4.1.2.2): the top bit
/// is clear and the next one set, so it always takes 16 bytes.
fn serial() -> Result<SerialNumber, CryptoError> {
    let mut bytes = random::array::<16>();
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    SerialNumber::new(&bytes).map_err(der_error)
}

/// `SHA-256` of the raw Ed25519 public key (the `subjectPublicKey` bits):
/// the subject and authority key identifiers (ADR 0052 §1.1).
pub fn key_identifier(public: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(public).into()
}

fn spki_of(public: &[u8; 32]) -> Result<SubjectPublicKeyInfoOwned, CryptoError> {
    SubjectPublicKeyInfoOwned::from_der(&ed25519_spki_of(public)).map_err(der_error)
}

fn add<E>(builder: &mut CertificateBuilder<Profile>, extension: &E) -> Result<(), CryptoError>
where
    for<'a> &'a E: x509_cert::ext::ToExtension<Error = der::Error>,
{
    builder.add_extension(extension).map_err(der_error)
}

fn der_error(_: der::Error) -> CryptoError {
    CryptoError::Malformed("could not encode a sandbox certificate")
}

fn builder_error(_: x509_cert::builder::Error) -> CryptoError {
    CryptoError::Malformed("could not build a sandbox certificate")
}

/// A profile that adds nothing on its own: every extension above is ours.
struct Profile {
    subject: Name,
    issuer: Name,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// The CA key, as `x509-cert`'s builder needs a signer: it signs at most
/// [`CA_SIGNATURES`] times, then refuses. The key zeroes itself on drop.
struct CaKey {
    key: SigningKey,
    signed: Cell<u8>,
}

impl CaKey {
    fn new(key: SigningKey) -> Self {
        Self {
            key,
            signed: Cell::new(0),
        }
    }
}

/// An Ed25519 public key as `x509-cert` writes it into a certificate.
#[derive(Clone)]
struct Ed25519Public([u8; 32]);

impl EncodePublicKey for Ed25519Public {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        Ok(Document::try_from(&ed25519_spki_of(&self.0)[..])?)
    }
}

/// An Ed25519 signature (64 bytes) as a certificate's `BIT STRING`.
struct Ed25519Signature([u8; 64]);

impl SignatureBitStringEncoding for Ed25519Signature {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::from_bytes(&self.0)
    }
}

impl signature::Keypair for CaKey {
    type VerifyingKey = Ed25519Public;

    fn verifying_key(&self) -> Ed25519Public {
        Ed25519Public(self.key.verifying_key().to_bytes())
    }
}

impl SignatureAlgorithmIdentifier for CaKey {
    type Params = der::AnyRef<'static>;

    const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<der::AnyRef<'static>> =
        AlgorithmIdentifier {
            oid: ED25519_OID,
            parameters: None,
        };
}

impl signature::Signer<Ed25519Signature> for CaKey {
    fn try_sign(&self, message: &[u8]) -> Result<Ed25519Signature, signature::Error> {
        let signed = self.signed.get();
        if signed >= CA_SIGNATURES {
            return Err(signature::Error::new());
        }
        self.signed.set(signed + 1);
        Ok(Ed25519Signature(self.key.sign(message).to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::channel::{SERVER_CONTEXT, Side};
    use der::asn1::ObjectIdentifier as Oid;
    use ed25519_dalek::{Signature, VerifyingKey};
    use x509_cert::Certificate;
    use x509_cert::ext::pkix::constraints::name::GeneralSubtrees;

    const NOW: u64 = 1_800_000_000;
    const EXPIRES: u64 = NOW + 8 * 3600;

    fn hosts(list: &[&str]) -> Vec<TunnelHost> {
        list.iter().map(|h| h.parse().unwrap()).collect()
    }

    fn parse(der: &[u8]) -> Certificate {
        let cert = Certificate::from_der(der).expect("parses");
        assert_eq!(cert.to_der().unwrap(), der, "one DER encoding");
        cert
    }

    fn public_key(cert: &Certificate) -> [u8; 32] {
        let spki = &cert.tbs_certificate().subject_public_key_info();
        assert_eq!(spki.algorithm.oid, ED25519_OID);
        assert!(spki.algorithm.parameters.is_none());
        spki.subject_public_key
            .as_bytes()
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn verify(cert: &Certificate, issuer: &[u8; 32]) {
        assert_eq!(cert.signature_algorithm().oid, ED25519_OID);
        assert!(cert.signature_algorithm().parameters.is_none());
        assert_eq!(
            cert.tbs_certificate().signature(),
            cert.signature_algorithm()
        );
        let tbs = cert.tbs_certificate().to_der().unwrap();
        let sig: [u8; 64] = cert.signature().as_bytes().unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(issuer)
            .unwrap()
            .verify_strict(&tbs, &Signature::from_bytes(&sig))
            .expect("signature verifies");
    }

    fn extension(cert: &Certificate, oid: Oid) -> &Extension {
        let found: Vec<&Extension> = cert
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .filter(|e| e.extn_id == oid)
            .collect();
        assert_eq!(found.len(), 1, "{oid} once");
        found[0]
    }

    fn decode<'a, T: Decode<'a>>(cert: &'a Certificate, oid: Oid) -> (bool, T) {
        let ext = extension(cert, oid);
        (
            ext.critical,
            T::from_der(ext.extn_value.as_bytes()).expect("extension value"),
        )
    }

    fn oids(cert: &Certificate) -> Vec<Oid> {
        let mut v: Vec<Oid> = cert
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .map(|e| e.extn_id)
            .collect();
        v.sort();
        v
    }

    fn dns(names: &[GeneralName]) -> Vec<String> {
        names
            .iter()
            .map(|n| match n {
                GeneralName::DnsName(s) => s.to_string(),
                other => panic!("not a dNSName: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn issues_a_constrained_ca_and_a_leaf_for_the_hosts() {
        let list = hosts(&[
            "api.northflank.com",
            "tunnel.example.com",
            "*.tunnels.example.dev",
        ]);
        let bundle = issue(&list, NOW, EXPIRES).expect("issues");
        let ca = parse(bundle.ca_der());
        let leaf = parse(bundle.leaf_der());
        let ca_key = public_key(&ca);
        let leaf_key = public_key(&leaf);
        assert_ne!(ca_key, leaf_key);

        // Signatures: the CA by itself, the leaf by the CA.
        verify(&ca, &ca_key);
        verify(&leaf, &ca_key);
        assert!(
            VerifyingKey::from_bytes(&leaf_key)
                .unwrap()
                .verify_strict(
                    &leaf.tbs_certificate().to_der().unwrap(),
                    &Signature::from_bytes(
                        &leaf.signature().as_bytes().unwrap().try_into().unwrap()
                    )
                )
                .is_err()
        );

        // Names: the leaf's issuer is the CA's subject, byte for byte.
        let ca_tbs = ca.tbs_certificate();
        let leaf_tbs = leaf.tbs_certificate();
        assert_eq!(ca_tbs.version(), x509_cert::Version::V3);
        assert_eq!(leaf_tbs.version(), x509_cert::Version::V3);
        assert_eq!(ca_tbs.subject().to_string(), CA_SUBJECT);
        assert_eq!(
            ca_tbs.issuer().to_der().unwrap(),
            ca_tbs.subject().to_der().unwrap()
        );
        assert_eq!(leaf_tbs.subject().to_string(), LEAF_SUBJECT);
        assert_eq!(
            leaf_tbs.issuer().to_der().unwrap(),
            ca_tbs.subject().to_der().unwrap()
        );
        assert!(!leaf_tbs.issuer().is_empty());

        // Validity: now − 5 min to the expiry, the same for both.
        for tbs in [ca_tbs, leaf_tbs] {
            let v = tbs.validity();
            assert_eq!(
                v.not_before.to_unix_duration(),
                Duration::from_secs(NOW - BACKDATE_SECS)
            );
            assert_eq!(v.not_after.to_unix_duration(), Duration::from_secs(EXPIRES));
            let serial = tbs.serial_number().as_bytes();
            assert_eq!(serial.len(), 16);
            assert!(serial[0] & 0x80 == 0 && serial[0] != 0);
        }
        assert_ne!(ca_tbs.serial_number(), leaf_tbs.serial_number());

        // The CA's extensions, and nothing else.
        use der::oid::db::rfc5280 as oid;
        let mut want = vec![
            oid::ID_CE_BASIC_CONSTRAINTS,
            oid::ID_CE_KEY_USAGE,
            oid::ID_CE_NAME_CONSTRAINTS,
            oid::ID_CE_SUBJECT_KEY_IDENTIFIER,
        ];
        want.sort();
        assert_eq!(oids(&ca), want);
        let (critical, bc): (bool, BasicConstraints) = decode(&ca, oid::ID_CE_BASIC_CONSTRAINTS);
        assert!(critical && bc.ca && bc.path_len_constraint == Some(0));
        let (critical, ku): (bool, KeyUsage) = decode(&ca, oid::ID_CE_KEY_USAGE);
        assert!(critical);
        assert_eq!(ku, KeyUsage(KeyUsages::KeyCertSign.into()));
        let (critical, nc): (bool, NameConstraints) = decode(&ca, oid::ID_CE_NAME_CONSTRAINTS);
        assert!(critical);
        assert!(nc.excluded_subtrees.is_none());
        let permitted: GeneralSubtrees = nc.permitted_subtrees.expect("permitted");
        assert!(
            permitted
                .iter()
                .all(|s| s.minimum == 0 && s.maximum.is_none())
        );
        let bases: Vec<GeneralName> = permitted.into_iter().map(|s| s.base).collect();
        assert_eq!(
            dns(&bases),
            [
                "api.northflank.com",
                "tunnel.example.com",
                "tunnels.example.dev"
            ]
        );
        let (critical, ski): (bool, SubjectKeyIdentifier) =
            decode(&ca, oid::ID_CE_SUBJECT_KEY_IDENTIFIER);
        assert!(!critical);
        assert_eq!(ski.0.as_bytes(), key_identifier(&ca_key));

        // The leaf's extensions, and nothing else.
        let mut want = vec![
            oid::ID_CE_BASIC_CONSTRAINTS,
            oid::ID_CE_KEY_USAGE,
            oid::ID_CE_EXT_KEY_USAGE,
            oid::ID_CE_SUBJECT_ALT_NAME,
            oid::ID_CE_SUBJECT_KEY_IDENTIFIER,
            oid::ID_CE_AUTHORITY_KEY_IDENTIFIER,
        ];
        want.sort();
        assert_eq!(oids(&leaf), want);
        let (_, bc): (bool, BasicConstraints) = decode(&leaf, oid::ID_CE_BASIC_CONSTRAINTS);
        assert!(!bc.ca && bc.path_len_constraint.is_none());
        let (critical, ku): (bool, KeyUsage) = decode(&leaf, oid::ID_CE_KEY_USAGE);
        assert!(critical);
        assert_eq!(ku, KeyUsage(KeyUsages::DigitalSignature.into()));
        let (_, eku): (bool, ExtendedKeyUsage) = decode(&leaf, oid::ID_CE_EXT_KEY_USAGE);
        assert_eq!(eku.0, vec![SERVER_AUTH_OID]);
        assert_eq!(SERVER_AUTH_OID, der::oid::db::rfc5280::ID_KP_SERVER_AUTH);
        let (critical, san): (bool, SubjectAltName) = decode(&leaf, oid::ID_CE_SUBJECT_ALT_NAME);
        assert!(!critical, "the leaf has a subject");
        assert_eq!(
            dns(&san.0),
            [
                "api.northflank.com",
                "tunnel.example.com",
                "*.tunnels.example.dev"
            ]
        );
        let (_, ski): (bool, SubjectKeyIdentifier) =
            decode(&leaf, oid::ID_CE_SUBJECT_KEY_IDENTIFIER);
        assert_eq!(ski.0.as_bytes(), key_identifier(&leaf_key));
        let (_, aki): (bool, AuthorityKeyIdentifier) =
            decode(&leaf, oid::ID_CE_AUTHORITY_KEY_IDENTIFIER);
        assert_eq!(
            aki.key_identifier.expect("key id").as_bytes(),
            key_identifier(&ca_key)
        );
        assert!(aki.authority_cert_issuer.is_none() && aki.authority_cert_serial_number.is_none());

        // The leaf's signer is the leaf's key and signs only a server's
        // CertificateVerify.
        let signer = bundle.leaf_signer();
        assert_eq!(signer.public(), leaf_key);
        assert_eq!(signer.side(), Side::Server);
        let mut message = vec![0x20; 64];
        message.extend_from_slice(SERVER_CONTEXT);
        message.push(0);
        message.extend_from_slice(&[0xab; 32]);
        let sig = signer.sign_certificate_verify(&message).expect("signs");
        VerifyingKey::from_bytes(&leaf_key)
            .unwrap()
            .verify_strict(&message, &Signature::from_bytes(&sig))
            .expect("verifies");
        assert!(signer.sign_certificate_verify(b"anything else").is_err());
        assert!(signer.sign_certificate_verify(bundle.leaf_der()).is_err());
        let mut client = vec![0x20; 64];
        client.extend_from_slice(crate::crypto::channel::CLIENT_CONTEXT);
        client.push(0);
        client.extend_from_slice(&[0xab; 32]);
        assert!(signer.sign_certificate_verify(&client).is_err());
    }

    #[test]
    fn pem_wraps_the_der() {
        let bundle = issue(&hosts(&["tunnel.example.com"]), NOW, EXPIRES).unwrap();
        for (pem, der) in [
            (bundle.ca_pem(), bundle.ca_der()),
            (bundle.leaf_pem(), bundle.leaf_der()),
        ] {
            let lines: Vec<&str> = pem.lines().collect();
            assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
            assert_eq!(*lines.last().unwrap(), "-----END CERTIFICATE-----");
            assert!(lines[1..lines.len() - 1].iter().all(|l| l.len() <= 64));
            assert!(pem.ends_with('\n'));
            let body: String = lines[1..lines.len() - 1].concat();
            assert_eq!(data_encoding::BASE64.decode(body.as_bytes()).unwrap(), der);
        }
    }

    #[test]
    fn every_issue_is_fresh() {
        let list = hosts(&["tunnel.example.com"]);
        let a = issue(&list, NOW, EXPIRES).unwrap();
        let b = issue(&list, NOW, EXPIRES).unwrap();
        assert_ne!(a.ca_der(), b.ca_der());
        assert_ne!(a.leaf_signer().public(), b.leaf_signer().public());
        // The leaf of one is not signed by the other's CA.
        let other_ca = public_key(&parse(b.ca_der()));
        let leaf = parse(a.leaf_der());
        let tbs = leaf.tbs_certificate().to_der().unwrap();
        let sig: [u8; 64] = leaf.signature().as_bytes().unwrap().try_into().unwrap();
        assert!(
            VerifyingKey::from_bytes(&other_ca)
                .unwrap()
                .verify_strict(&tbs, &Signature::from_bytes(&sig))
                .is_err()
        );
    }

    #[test]
    fn refuses_bad_inputs() {
        let one = hosts(&["tunnel.example.com"]);
        assert!(issue(&[], NOW, EXPIRES).is_err());
        let too_many: Vec<TunnelHost> = (0..=MAX_HOSTS)
            .map(|i| format!("h{i}.example.com").parse().unwrap())
            .collect();
        assert!(issue(&too_many, NOW, EXPIRES).is_err());
        assert!(issue(&too_many[..MAX_HOSTS], NOW, EXPIRES).is_ok());
        assert!(issue(&hosts(&["a.example.com", "a.example.com"]), NOW, EXPIRES).is_err());
        assert!(issue(&hosts(&["*.example.com", "*.example.com"]), NOW, EXPIRES).is_err());
        // An exact host and a wildcard over it are different names.
        assert!(issue(&hosts(&["a.example.com", "*.example.com"]), NOW, EXPIRES).is_ok());
        // Validity: after now, at most 24 hours.
        assert!(issue(&one, NOW, NOW).is_err());
        assert!(issue(&one, NOW, NOW - 1).is_err());
        assert!(issue(&one, NOW, NOW + MAX_VALIDITY_SECS + 1).is_err());
        assert!(issue(&one, NOW, NOW + MAX_VALIDITY_SECS).is_ok());
        assert!(issue(&one, NOW, NOW + 1).is_ok());
        assert!(issue(&one, 0, 60).is_err());
    }

    #[test]
    fn the_ca_key_refuses_a_third_signature() {
        use signature::Signer as _;
        let key = CaKey::new(SigningKey::from_bytes(&[7; 32]));
        let one: Result<Ed25519Signature, _> = key.try_sign(b"ca");
        let two: Result<Ed25519Signature, _> = key.try_sign(b"leaf");
        let three: Result<Ed25519Signature, _> = key.try_sign(b"another leaf");
        assert!(one.is_ok() && two.is_ok());
        assert!(three.is_err());
    }
}
