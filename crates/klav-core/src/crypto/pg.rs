//! The Postgres proxy's approval formats (ADR 0052 §9.6, spec §13.17): the
//! `pg_sql` digest that binds one approval to the exact statement and
//! parameters, and the sealed statement (kind `0x29`) that carries them to
//! the person's devices without the server seeing them.
//!
//! The proxy computes the digest and seals the statement; a device opens
//! the blob, recomputes the digest from what it opened and shows a security
//! card when it differs from the approval's `pg_sql`. Nothing here knows
//! SQL: the statement is bytes, exactly as the client sent them.

use hpke::rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::encoding::{Kind, Tuple, strip_header};
use super::error::CryptoError;
use super::identity::{IdentityKeyPair, PublicIdentity};
use super::share::{ENC_LEN, hpke_open, hpke_seal};
use crate::ids::{AccountId, AgentId, ItemId};

/// Label of the `pg_sql` digest.
pub const LABEL_PG_SQL: &str = "klav/v1/proxy/pg-sql";
/// HPKE `info` label of a sealed statement (kind `0x29`).
pub const LABEL_PG_STATEMENT_SEAL: &str = "klav/v1/proxy/pg-statement-seal";
/// Longest database name: PostgreSQL's `NAMEDATALEN - 1`.
pub const MAX_PG_DATABASE: usize = 63;
/// Longest statement the proxy forwards (ADR 0052 §9.5): 1 MiB.
pub const MAX_PG_STATEMENT: usize = 1 << 20;
/// Most bytes of parameter values one statement may carry (ADR 0052 §9.5,
/// the `Bind` cap): 16 MiB.
pub const MAX_PG_PARAM_BYTES: usize = 16 << 20;
/// Longest plaintext of a sealed statement (ADR 0052 §9.6): 64 KiB. A
/// statement whose plaintext is longer can't be shown whole, so it can't be
/// approved, only denied (risk 119).
pub const MAX_SEALED_PG_STATEMENT: usize = 64 * 1024;
/// Fixed overhead of a kind `0x29` blob: `header(2) ‖ enc(32) ‖ tag(16)`.
pub const PG_STATEMENT_BLOB_OVERHEAD: usize = 2 + ENC_LEN + 16;
/// How a NULL parameter is written: the `Bind` message's length `-1`.
const NULL_LENGTH: u32 = u32::MAX;

/// One statement or batch as the proxy forwards it: the database of the
/// session, the exact statement bytes (a Simple Query's string or a
/// `Parse`'s), and, for the extended protocol, the `Bind` message's format
/// codes and parameter values (`None` for NULL). A Simple Query has no
/// format codes and no parameters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PgStatement<'a> {
    /// The session's database.
    pub database: &'a str,
    /// The statement's bytes, without the terminating NUL.
    pub statement: &'a [u8],
    /// The `Bind` parameter format codes: none, one for all, or one per
    /// parameter; each `0` (text) or `1` (binary).
    pub param_formats: &'a [i16],
    /// The `Bind` parameter values, `None` for NULL.
    pub params: &'a [Option<&'a [u8]>],
}

impl std::fmt::Debug for PgStatement<'_> {
    /// Sizes only: the statement and its parameters often carry data.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStatement")
            .field("database_len", &self.database.len())
            .field("statement_len", &self.statement.len())
            .field("param_formats", &self.param_formats.len())
            .field("params", &self.params.len())
            .finish()
    }
}

impl PgStatement<'_> {
    /// Checks what the digest and the blob need: a database of 1–63 bytes
    /// and a statement of at most 1 MiB, neither with NUL (the wire ends
    /// them with one); format codes `0` or `1`, none, one or one per
    /// parameter; at most 65 535 parameters of at most 16 MiB in all.
    pub fn check(&self) -> Result<(), CryptoError> {
        if self.database.is_empty()
            || self.database.len() > MAX_PG_DATABASE
            || self.database.bytes().any(|b| b == 0)
        {
            return Err(CryptoError::Malformed("pg database"));
        }
        if self.statement.len() > MAX_PG_STATEMENT || self.statement.contains(&0) {
            return Err(CryptoError::Malformed("pg statement"));
        }
        if self.params.len() > usize::from(u16::MAX)
            || !(self.param_formats.len() <= 1 || self.param_formats.len() == self.params.len())
            || self.param_formats.iter().any(|f| !matches!(f, 0 | 1))
        {
            return Err(CryptoError::Malformed("pg parameters"));
        }
        let total: usize = self.params.iter().flatten().map(|p| p.len()).sum();
        if total > MAX_PG_PARAM_BYTES {
            return Err(CryptoError::Malformed("pg parameters too large"));
        }
        Ok(())
    }

    /// The format codes as bytes: each code as `i16_be`, in order.
    fn formats_bytes(&self) -> Vec<u8> {
        self.param_formats
            .iter()
            .flat_map(|f| f.to_be_bytes())
            .collect()
    }

    /// `u16_be(n) ‖ value_1 ‖ … ‖ value_n`, each value `lp(bytes)` or, for
    /// NULL, `u32_be(0xFFFFFFFF)` with no bytes (the `Bind` message's `-1`).
    fn params_bytes(&self) -> Zeroizing<Vec<u8>> {
        let n = u16::try_from(self.params.len()).unwrap_or(u16::MAX);
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(&n.to_be_bytes());
        for param in self.params {
            match param {
                None => out.extend_from_slice(&NULL_LENGTH.to_be_bytes()),
                Some(bytes) => {
                    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
                    out.extend_from_slice(bytes);
                }
            }
        }
        out
    }

    /// `pg_sql` (ADR 0052 §9.6):
    /// `SHA-256(tuple("klav/v1/proxy/pg-sql", agent_id(16), item_id(16),
    /// database, statement, formats, params))`, where `formats` and
    /// `params` are as in [`PgStatement`]'s spec (§13.17). `agent_id` is
    /// the proxy's and `item_id` the profile's.
    pub fn digest(&self, proxy: AgentId, item: ItemId) -> Result<[u8; 32], CryptoError> {
        self.check()?;
        let mut t = Tuple::new(LABEL_PG_SQL);
        t.push(proxy.as_bytes())
            .push(item.as_bytes())
            .push(self.database.as_bytes())
            .push(self.statement)
            .push(&self.formats_bytes())
            .push(&self.params_bytes());
        let tuple = Zeroizing::new(t.into_bytes());
        Ok(Sha256::digest(tuple.as_slice()).into())
    }

    /// The length of the sealed plaintext ([`seal_pg_statement`] refuses
    /// one over [`MAX_SEALED_PG_STATEMENT`]), without building it: what the
    /// proxy checks before an `ask` it could never show (risk 119).
    pub fn sealed_len(&self) -> usize {
        let params: usize = self
            .params
            .iter()
            .map(|p| 4 + p.map_or(0, <[u8]>::len))
            .sum();
        4 + self.database.len()
            + 4
            + self.statement.len()
            + 4
            + 2 * self.param_formats.len()
            + 2
            + params
    }

    /// The sealed plaintext: `lp(database) ‖ lp(statement) ‖ lp(formats) ‖
    /// params`. It parses back to exactly the digest's inputs.
    pub(crate) fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.check()?;
        let formats = self.formats_bytes();
        let params = self.params_bytes();
        let mut out = Zeroizing::new(Vec::new());
        for field in [self.database.as_bytes(), self.statement, &formats] {
            out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&params);
        if out.len() > MAX_SEALED_PG_STATEMENT {
            return Err(CryptoError::Malformed("pg statement too large to seal"));
        }
        debug_assert_eq!(out.len(), self.sealed_len());
        Ok(out)
    }
}

/// A statement opened from a kind `0x29` blob. Its buffers are zeroed when
/// it drops, and its `Debug` shows only sizes.
pub struct OpenedPgStatement {
    database: Zeroizing<String>,
    statement: Zeroizing<Vec<u8>>,
    param_formats: Vec<i16>,
    params: Vec<Option<Zeroizing<Vec<u8>>>>,
}

impl std::fmt::Debug for OpenedPgStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedPgStatement")
            .field("database_len", &self.database.len())
            .field("statement_len", &self.statement.len())
            .field("param_formats", &self.param_formats.len())
            .field("params", &self.params.len())
            .finish()
    }
}

impl OpenedPgStatement {
    /// The session's database.
    pub fn database(&self) -> &str {
        &self.database
    }

    /// The statement's bytes, exactly as the client sent them.
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    /// The `Bind` format codes.
    pub fn param_formats(&self) -> &[i16] {
        &self.param_formats
    }

    /// The parameter values, `None` for NULL.
    pub fn params(&self) -> Vec<Option<&[u8]>> {
        self.params
            .iter()
            .map(|p| p.as_ref().map(|v| v.as_slice()))
            .collect()
    }

    /// Recomputes `pg_sql` from what was opened: a device compares it with
    /// the approval's claim and shows a security card on any difference.
    pub fn digest(&self, proxy: AgentId, item: ItemId) -> Result<[u8; 32], CryptoError> {
        let params = self.params();
        PgStatement {
            database: &self.database,
            statement: &self.statement,
            param_formats: &self.param_formats,
            params: &params,
        }
        .digest(proxy, item)
    }

    pub(crate) fn parse(plaintext: &[u8]) -> Result<Self, CryptoError> {
        let bad = || CryptoError::Malformed("sealed pg statement");
        let mut reader = Reader(plaintext);
        let database = reader.field().ok_or_else(bad)?.to_vec();
        let statement = Zeroizing::new(reader.field().ok_or_else(bad)?.to_vec());
        let formats = reader.field().ok_or_else(bad)?.to_vec();
        let n = u16::from_be_bytes(
            reader
                .take(2)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        );
        let mut params = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let len = reader.u32().ok_or_else(bad)?;
            if len == NULL_LENGTH {
                params.push(None);
            } else {
                let len = usize::try_from(len).map_err(|_| bad())?;
                params.push(Some(Zeroizing::new(
                    reader.take(len).ok_or_else(bad)?.to_vec(),
                )));
            }
        }
        let rest = reader.0;
        if !rest.is_empty() || formats.len() % 2 != 0 {
            return Err(bad());
        }
        let database = Zeroizing::new(String::from_utf8(database).map_err(|_| bad())?);
        let param_formats = formats
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_be_bytes(*c))
            .collect();
        let opened = Self {
            database,
            statement,
            param_formats,
            params,
        };
        let params = opened.params();
        PgStatement {
            database: &opened.database,
            statement: &opened.statement,
            param_formats: &opened.param_formats,
            params: &params,
        }
        .check()?;
        Ok(opened)
    }
}

/// Reads the sealed plaintext front to back.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn field(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.take(len)
    }
}

pub(crate) fn pg_statement_info(
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    account: &PublicIdentity,
) -> Tuple {
    let mut t = Tuple::new(LABEL_PG_STATEMENT_SEAL);
    t.push(account_id.as_bytes())
        .push(agent.as_bytes())
        .push(item.as_bytes())
        .push(&account.fingerprint());
    t
}

pub(crate) fn seal_pg_statement_with_rng(
    account: &PublicIdentity,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    statement: &PgStatement<'_>,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let plaintext = statement.plaintext()?;
    account.hpke_public_key()?;
    let header = Kind::PgStatement.header();
    let info = pg_statement_info(account_id, agent, item, account);
    let (enc, ciphertext) = hpke_seal(account.x25519(), info.as_bytes(), &header, &plaintext, rng)?;
    let mut out = Vec::with_capacity(2 + enc.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Seals a statement for an approval (kind `0x29`, spec §13.17, ADR 0052
/// §9.6) with HPKE to the account's identity:
/// `header(2) ‖ enc(32) ‖ ciphertext(n) ‖ tag(16)`, with
/// `info = tuple("klav/v1/proxy/pg-statement-seal", account_id, agent_id, item_id, account_fingerprint)`
/// and `aad = header`. Refused when the plaintext would pass 64 KiB.
pub fn seal_pg_statement(
    account: &PublicIdentity,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    statement: &PgStatement<'_>,
) -> Result<Vec<u8>, CryptoError> {
    seal_pg_statement_with_rng(
        account,
        account_id,
        agent,
        item,
        statement,
        &mut hpke::rand_core::UnwrapErr(getrandom::SysRng),
    )
}

/// Opens a sealed statement (kind `0x29`, spec §13.17) and parses it
/// strictly: every field present, nothing after the last parameter, and
/// the same limits as [`PgStatement::check`].
pub fn open_pg_statement(
    account: &IdentityKeyPair,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    blob: &[u8],
) -> Result<OpenedPgStatement, CryptoError> {
    let body = strip_header(blob, Kind::PgStatement)?;
    if blob.len() < PG_STATEMENT_BLOB_OVERHEAD
        || blob.len() > MAX_SEALED_PG_STATEMENT + PG_STATEMENT_BLOB_OVERHEAD
    {
        return Err(CryptoError::Malformed("sealed pg statement length"));
    }
    let (enc, ciphertext) = body.split_at(ENC_LEN);
    let info = pg_statement_info(account_id, agent, item, account.public());
    let plaintext = hpke_open(
        &account.hpke_private_key(),
        enc,
        info.as_bytes(),
        &Kind::PgStatement.header(),
        ciphertext,
    )?;
    OpenedPgStatement::parse(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (AccountId, AgentId, ItemId) {
        (
            AccountId::from_bytes([1; 16]),
            AgentId::from_bytes([2; 16]),
            ItemId::from_bytes([3; 16]),
        )
    }

    fn delete() -> PgStatement<'static> {
        PgStatement {
            database: "app",
            statement: b"DELETE FROM users WHERE id = $1 AND note = $2",
            param_formats: &[0],
            params: &[Some(b"42"), None],
        }
    }

    #[test]
    fn the_digest_binds_every_input() {
        let (_, agent, item) = ids();
        let base = delete().digest(agent, item).unwrap();
        let variants = [
            PgStatement {
                database: "app2",
                ..delete()
            },
            PgStatement {
                statement: b"DELETE FROM users WHERE id = $1 AND note = $2 ",
                ..delete()
            },
            PgStatement {
                param_formats: &[],
                ..delete()
            },
            PgStatement {
                param_formats: &[0, 0],
                ..delete()
            },
            PgStatement {
                params: &[Some(b"43"), None],
                ..delete()
            },
            // NULL is not the empty string.
            PgStatement {
                params: &[Some(b"42"), Some(b"")],
                ..delete()
            },
            PgStatement {
                params: &[Some(b"42")],
                ..delete()
            },
        ];
        for v in variants {
            assert_ne!(v.digest(agent, item).unwrap(), base, "{v:?}");
        }
        assert_ne!(
            delete().digest(AgentId::from_bytes([9; 16]), item).unwrap(),
            base
        );
        assert_ne!(
            delete().digest(agent, ItemId::from_bytes([9; 16])).unwrap(),
            base
        );
    }

    #[test]
    fn statements_outside_the_limits_are_refused() {
        let (_, agent, item) = ids();
        let long_db = "d".repeat(64);
        let long = vec![b'x'; MAX_PG_STATEMENT + 1];
        for bad in [
            PgStatement {
                database: "",
                ..delete()
            },
            PgStatement {
                database: &long_db,
                ..delete()
            },
            PgStatement {
                database: "a\0b",
                ..delete()
            },
            PgStatement {
                statement: b"SELECT 1\0",
                ..delete()
            },
            PgStatement {
                statement: &long,
                ..delete()
            },
            PgStatement {
                param_formats: &[2],
                ..delete()
            },
            PgStatement {
                param_formats: &[0, 1, 0],
                ..delete()
            },
        ] {
            assert!(bad.digest(agent, item).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sealed_statements_round_trip_and_bind_their_context() {
        let (account_id, agent, item) = ids();
        let account = IdentityKeyPair::generate();
        let blob = seal_pg_statement(account.public(), account_id, agent, item, &delete()).unwrap();
        assert_eq!(&blob[..2], &[0x01, 0x29]);
        let opened = open_pg_statement(&account, account_id, agent, item, &blob).unwrap();
        assert_eq!(opened.database(), "app");
        assert_eq!(opened.statement(), delete().statement);
        assert_eq!(opened.param_formats(), &[0]);
        assert_eq!(opened.params(), vec![Some(&b"42"[..]), None]);
        assert_eq!(
            opened.digest(agent, item).unwrap(),
            delete().digest(agent, item).unwrap()
        );
        assert!(!format!("{opened:?}").contains("DELETE"));
        // Another agent, item, account or kind does not open it.
        let other = AgentId::from_bytes([8; 16]);
        assert!(open_pg_statement(&account, account_id, other, item, &blob).is_err());
        assert!(
            open_pg_statement(
                &account,
                account_id,
                agent,
                ItemId::from_bytes([8; 16]),
                &blob
            )
            .is_err()
        );
        assert!(
            open_pg_statement(&account, AccountId::from_bytes([8; 16]), agent, item, &blob)
                .is_err()
        );
        assert!(
            open_pg_statement(&IdentityKeyPair::generate(), account_id, agent, item, &blob)
                .is_err()
        );
        let mut kind = blob.clone();
        kind[1] = 0x25;
        assert!(open_pg_statement(&account, account_id, agent, item, &kind).is_err());
        let mut flipped = blob.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(open_pg_statement(&account, account_id, agent, item, &flipped).is_err());
    }

    #[test]
    fn the_64_kib_cap() {
        let (account_id, agent, item) = ids();
        let account = IdentityKeyPair::generate();
        // lp(database) + lp(statement) + lp(formats) + u16(n): 4+3 + 4+s + 4 + 2.
        let fits = vec![b'x'; MAX_SEALED_PG_STATEMENT - 17];
        let st = PgStatement {
            database: "app",
            statement: &fits,
            param_formats: &[],
            params: &[],
        };
        let blob = seal_pg_statement(account.public(), account_id, agent, item, &st).unwrap();
        assert_eq!(
            blob.len(),
            MAX_SEALED_PG_STATEMENT + PG_STATEMENT_BLOB_OVERHEAD
        );
        open_pg_statement(&account, account_id, agent, item, &blob).unwrap();
        let over = vec![b'x'; MAX_SEALED_PG_STATEMENT - 16];
        let st = PgStatement {
            statement: &over,
            ..st
        };
        assert!(seal_pg_statement(account.public(), account_id, agent, item, &st).is_err());
        // The digest still works past the seal's cap: the card denies.
        assert!(st.digest(agent, item).is_ok());
    }

    #[test]
    fn the_plaintext_parser_is_strict() {
        let plain = delete().plaintext().unwrap();
        assert!(OpenedPgStatement::parse(&plain).is_ok());
        let mut trailing = plain.to_vec();
        trailing.push(0);
        assert!(OpenedPgStatement::parse(&trailing).is_err());
        for cut in 0..plain.len() {
            assert!(OpenedPgStatement::parse(&plain[..cut]).is_err(), "{cut}");
        }
        // A format field of odd length.
        let odd = [
            &3u32.to_be_bytes()[..],
            b"app",
            &0u32.to_be_bytes(),
            &1u32.to_be_bytes(),
            &[0],
            &0u16.to_be_bytes(),
        ]
        .concat();
        assert!(OpenedPgStatement::parse(&odd).is_err());
    }
}
