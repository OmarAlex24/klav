//! High-level operations shared by the CLI (direct mode) and the daemon:
//! serialisable inputs and outputs, so the same requests can travel over
//! the daemon socket.

use klav_core::crypto::context::VaultContext;
use klav_core::ids::{FieldId, ItemId, ProjectId, VaultId, looks_like_id};
use klav_core::model::database::parse_connection_url;
use klav_core::model::item::{AttachmentMeta, Field, FieldKind, FieldValue, ItemKind, template};
use klav_core::model::passkey::{Passkey, PasskeyAccount};
use klav_core::model::record::PasswordRecord;
use klav_core::model::reference::{Reference, resolve_field};
use klav_core::model::{Catalog, Item, Named, SecretValue, validate_item_expiry};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::{ClientError, ClientResult};
use crate::session::{ItemLocation, ItemSummary, Unlocked};

/// Text that may be secret. Zeroized on drop; `Debug` never shows it. It
/// serialises in the clear because it only travels over the local daemon
/// socket (same user) and is never logged.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wraps a value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The value.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(…)")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(String::deserialize(deserializer)?))
    }
}

impl From<&SecretValue> for SecretText {
    fn from(v: &SecretValue) -> Self {
        Self::new(v.expose())
    }
}

/// The catalog references resolve against when the item wanted is in the
/// trash: the same vaults and projects, but only trashed items.
struct TrashCatalog<'a> {
    unlocked: &'a Unlocked,
    trash: &'a [ItemSummary],
}

impl Catalog for TrashCatalog<'_> {
    fn vaults(&self) -> Vec<Named<VaultId>> {
        <Unlocked as Catalog>::vaults(self.unlocked)
    }

    fn projects(&self, vault: VaultId) -> Vec<Named<ProjectId>> {
        <Unlocked as Catalog>::projects(self.unlocked, vault)
    }

    fn items(&self, vault: VaultId, project: ProjectId) -> Vec<Named<ItemId>> {
        self.trash
            .iter()
            .filter(|s| s.vault_id == vault && s.project_id == project)
            .map(|s| Named {
                id: s.id,
                name: s.title.clone(),
            })
            .collect()
    }
}

/// A field value to set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldInput {
    /// Field name (`[a-z0-9][a-z0-9_-]{0,63}`).
    pub name: String,
    /// Value.
    pub value: SecretText,
    /// Type for a field the item does not have yet (default: `text`, or
    /// `concealed` when `secret` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<FieldKind>,
    /// The value was entered as a secret (prompt or stdin).
    #[serde(default)]
    pub secret: bool,
}

/// A new item.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewItem {
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// Vault name or ID (default: the "Personal" vault, or the only one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Project name or ID (default: "General").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Field values.
    #[serde(default)]
    pub fields: Vec<FieldInput>,
    /// URLs.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Expiry of a temporary item (Unix milliseconds); absent when permanent.
    /// Validated against this device's clock when the item is built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// Create it even if an item with the same title already exists in the
    /// project (references by title become ambiguous).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_duplicate: bool,
}

fn deserialize_expiry_edit<'de, D>(deserializer: D) -> Result<Option<Option<i64>>, D::Error>
where
    D: Deserializer<'de>,
{
    // The field's presence is the outer Option: present-null means "make
    // permanent", while an absent field means "keep". Plain serde cannot
    // represent that distinction in `Option<Option<T>>` (both become
    // `None`), so the daemon would silently ignore `--permanent`.
    Option::<i64>::deserialize(deserializer).map(Some)
}

/// Changes to an item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPatch {
    /// New title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Fields to set (created if missing).
    #[serde(default)]
    pub set: Vec<FieldInput>,
    /// Fields to remove.
    #[serde(default)]
    pub remove: Vec<String>,
    /// URLs to add.
    #[serde(default)]
    pub add_urls: Vec<String>,
    /// URLs to remove (exactly as stored): a site an agent added that the
    /// person does not want (ADR 0030 §7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_urls: Vec<String>,
    /// Tags to add.
    #[serde(default)]
    pub add_tags: Vec<String>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Expiry edit: absent keeps the current expiry, `Some(Some(ms))` sets
    /// a new expiry, and `Some(None)` clears it to make the item permanent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_expiry_edit"
    )]
    pub expires_at_ms: Option<Option<i64>>,
    /// Rename even if another live item of the project already has the
    /// new title (references by title become ambiguous).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_duplicate: bool,
}

/// One field as shown to the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldView {
    /// ID (for stable references).
    pub id: FieldId,
    /// Name (in `klav://…/<field>`).
    pub name: String,
    /// Label.
    pub label: String,
    /// Type.
    pub kind: FieldKind,
    /// Secret type.
    pub secret: bool,
    /// Has a value.
    pub filled: bool,
    /// The value: plain fields always; secret fields only when revealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<SecretText>,
}

/// An item as shown to the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemView {
    /// Metadata.
    #[serde(flatten)]
    pub summary: ItemSummary,
    /// Fields.
    pub fields: Vec<FieldView>,
    /// Has notes.
    pub has_notes: bool,
    /// Notes, only when revealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Attachments (name and size; content via `inject`).
    #[serde(default)]
    pub attachments: Vec<klav_core::model::item::AttachmentMeta>,
    /// Secret values are included.
    pub revealed: bool,
}

/// Bytes that may be secret (a resolved value or a file). Zeroized on
/// drop; base64url (no padding) in JSON; `Debug` shows only the length.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps bytes.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(&self.0));
        serializer.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        data_encoding::BASE64URL_NOPAD
            .decode(text.as_bytes())
            .map(|b| Self(Zeroizing::new(b)))
            .map_err(|_| serde::de::Error::custom("invalid base64url (no padding)"))
    }
}

/// A complete item in transit (CSV import through the daemon): its two
/// plaintext sections, as `klav-core` encodes them before encryption.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableItem {
    /// Item ID.
    pub id: klav_core::ids::ItemId,
    /// Overview section (JSON).
    pub overview: SecretBytes,
    /// Details section (JSON, with the secrets).
    pub details: SecretBytes,
}

impl PortableItem {
    /// Packs an item.
    pub fn from_item(item: &Item) -> Self {
        let (overview, details) = item.encode_sections();
        Self {
            id: item.id(),
            overview: SecretBytes::new(Zeroizing::new(overview)),
            details: SecretBytes::new(details),
        }
    }

    /// Unpacks (and validates) the item.
    pub fn to_item(&self) -> ClientResult<Item> {
        Ok(Item::decode_sections(
            self.id,
            self.overview.expose(),
            self.details.expose(),
        )?)
    }
}

/// A secret produced for the caller (`run`, `inject`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedValue {
    /// The reference as asked.
    pub reference: String,
    /// The canonical reference.
    pub canonical: String,
    /// Field type (`file` for attachments).
    pub kind: FieldKind,
    /// Value: UTF-8 text, or the file content for `file` fields.
    pub value: SecretBytes,
}

impl ResolvedValue {
    /// The value as text (fails for binary files).
    pub fn text(&self) -> ClientResult<&str> {
        std::str::from_utf8(self.value.expose()).map_err(|_| {
            ClientError::Invalid(format!("{} is a binary file, not text", self.reference))
        })
    }
}

/// A TOTP code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCode {
    /// The code.
    pub code: SecretText,
    /// Seconds until it changes.
    pub remaining: u64,
}

fn apply_field(item: &mut Item, input: &FieldInput) -> ClientResult<()> {
    if let Some(field) = item.field_mut(&input.name) {
        field.set_value(input.value.expose())?;
        return Ok(());
    }
    let kind = input.kind.unwrap_or(if input.secret {
        FieldKind::Concealed
    } else {
        FieldKind::Text
    });
    item.add_field(Field::new(&input.name, "", kind, input.value.expose())?)?;
    Ok(())
}

fn ensure_not_secret_in_plain(item: &Item, inputs: &[FieldInput]) -> ClientResult<()> {
    for input in inputs {
        let kind = item.field(&input.name).map(Field::kind).or(input.kind);
        if !input.secret
            && kind.is_some_and(FieldKind::is_secret)
            && !input.value.expose().is_empty()
        {
            return Err(ClientError::Invalid(format!(
                "field {:?} is secret: enter it with a prompt or stdin, not on the command line",
                input.name
            )));
        }
    }
    Ok(())
}

/// Fills a database item's structured fields from its canonical `url`
/// (ADR 0054 §2). The URL itself is never rewritten. With `overwrite`
/// false only empty fields are filled (create/paste); with it true the
/// structured fields are refreshed (rotating the URL). Returns whether the
/// URL parsed.
pub fn apply_database_url_fields(item: &mut Item, overwrite: bool) -> ClientResult<bool> {
    if item.kind() != ItemKind::Database {
        return Ok(false);
    }
    let url = match item.field("url").map(Field::value) {
        Some(FieldValue::Secret(value)) => value.expose().to_owned(),
        Some(FieldValue::Plain(value)) => value.clone(),
        _ => return Ok(false),
    };
    let Some(parsed) = parse_connection_url(&url) else {
        return Ok(false);
    };
    let mut set = |name: &str, value: &str| -> ClientResult<()> {
        if let Some(field) = item.field_mut(name)
            && (overwrite || field.is_empty())
        {
            field.set_value(value)?;
        }
        Ok(())
    };
    set("engine", &parsed.engine)?;
    set("host", &parsed.host)?;
    if let Some(port) = parsed.port {
        set("port", &port.to_string())?;
    }
    set("database", &parsed.database)?;
    set("username", &parsed.username)?;
    if let Some(password) = parsed.password.as_deref() {
        set("password", password)?;
    }
    if let Some(ssl_mode) = parsed.ssl_mode.as_deref() {
        set("ssl_mode", ssl_mode)?;
    }
    Ok(true)
}

/// Builds an item from a [`NewItem`].
pub fn build_item(new: &NewItem) -> ClientResult<Item> {
    if new.kind.is_system() {
        return Err(ClientError::Invalid(
            "items of this kind belong to Klav and cannot be created by hand".into(),
        ));
    }
    let mut item = Item::from_template(new.kind, &new.title)?;
    ensure_not_secret_in_plain(&item, &new.fields)?;
    for f in &new.fields {
        apply_field(&mut item, f)?;
    }
    for url in &new.urls {
        item.add_url(url)?;
    }
    for tag in &new.tags {
        item.add_tag(tag)?;
    }
    if let Some(notes) = &new.notes {
        item.set_notes(Some(notes.expose()));
    }
    if let Some(expires_at_ms) = new.expires_at_ms {
        validate_item_expiry(expires_at_ms, crate::session::now_ms())
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        item.set_expires_at_ms(Some(expires_at_ms));
    }
    apply_database_url_fields(&mut item, false)?;
    Ok(item)
}

/// Applies a patch to a decrypted item.
pub fn patch_item(item: &mut Item, patch: &ItemPatch) -> ClientResult<()> {
    ensure_not_secret_in_plain(item, &patch.set)?;
    if let Some(title) = &patch.title {
        item.set_title(title)?;
    }
    for name in &patch.remove {
        let builtin = template(item.kind()).iter().any(|(n, _, _)| n == name);
        if builtin {
            item.field_mut(name)
                .ok_or_else(|| ClientError::NotFound(format!("field {name:?}")))?
                .set_value("")?;
        } else if item.remove_field(name).is_none() {
            return Err(ClientError::NotFound(format!("field {name:?}")));
        }
    }
    for f in &patch.set {
        apply_field(item, f)?;
    }
    for url in &patch.remove_urls {
        if !item.remove_url(url) {
            return Err(ClientError::NotFound(format!("URL {url:?}")));
        }
    }
    for url in &patch.add_urls {
        item.add_url(url)?;
    }
    for tag in &patch.add_tags {
        if !item.has_tag(tag) {
            item.add_tag(tag)?;
        }
    }
    if let Some(notes) = &patch.notes {
        let text = notes.expose();
        item.set_notes((!text.is_empty()).then_some(text));
    }
    if let Some(expiry) = patch.expires_at_ms {
        if let Some(expires_at_ms) = expiry {
            validate_item_expiry(expires_at_ms, crate::session::now_ms())
                .map_err(|e| ClientError::Invalid(e.to_string()))?;
        }
        item.set_expires_at_ms(expiry);
    }
    if patch.set.iter().any(|f| f.name == "url") {
        apply_database_url_fields(item, true)?;
    }
    Ok(())
}

/// The user-facing view of an item; secrets only when `reveal`.
pub fn view(summary: ItemSummary, item: &Item, reveal: bool) -> ItemView {
    let fields = item
        .fields()
        .iter()
        .map(|f| {
            let secret = f.kind().is_secret();
            let value = match f.value() {
                FieldValue::Plain(s) => Some(SecretText::new(s.clone())),
                FieldValue::Secret(s) if reveal => Some(SecretText::from(s)),
                FieldValue::Secret(_) => None,
                FieldValue::File(id) => Some(SecretText::new(id.to_string())),
            };
            FieldView {
                id: f.id(),
                name: f.name().to_owned(),
                label: f.label().to_owned(),
                kind: f.kind(),
                secret,
                filled: !f.is_empty(),
                value,
            }
        })
        .collect();
    ItemView {
        summary,
        fields,
        has_notes: item.notes().is_some(),
        notes: if reveal {
            item.notes().map(SecretText::from)
        } else {
            None
        },
        attachments: item.attachments().to_vec(),
        revealed: reveal,
    }
}

impl Unlocked {
    /// The default vault: "Personal" if it exists, else the only vault.
    pub(crate) fn default_vault(&self) -> ClientResult<klav_core::ids::VaultId> {
        if let Ok(v) = self.find_vault(crate::DEFAULT_VAULT) {
            return Ok(v);
        }
        match self.vaults().as_slice() {
            [only] => Ok(only.id),
            [] => Err(ClientError::NotFound("a vault".into())),
            _ => Err(ClientError::Invalid(
                "several vaults: choose one with --vault".into(),
            )),
        }
    }

    /// Resolves the destination of a new item.
    pub fn destination(
        &self,
        vault: Option<&str>,
        project: Option<&str>,
    ) -> ClientResult<(klav_core::ids::VaultId, klav_core::ids::ProjectId)> {
        let vault = match vault {
            Some(v) => self.find_vault(v)?,
            None => self.default_vault()?,
        };
        let project = self.find_project(vault, project.unwrap_or(crate::DEFAULT_PROJECT))?;
        Ok((vault, project))
    }

    /// Creates an item from a [`NewItem`]. Refuses a title that another
    /// live item of the project already has, unless `allow_duplicate`:
    /// references by title would become ambiguous.
    pub async fn create(&mut self, new: &NewItem) -> ClientResult<ItemSummary> {
        if new.kind == ItemKind::Environment {
            return Err(environment_by_hand());
        }
        let item = build_item(new)?;
        let (vault, project) = self.destination(new.vault.as_deref(), new.project.as_deref())?;
        if !new.allow_duplicate
            && let Some(existing) = self.titled(vault, project, item.title()).first()
        {
            return Err(duplicate_title(existing));
        }
        let loc = self.add_item(vault, project, &item).await?;
        self.link_saved_login(loc).await;
        self.item_summary(loc)
    }

    /// Live items of a project with this title (case-insensitive).
    pub fn titled(&self, vault: VaultId, project: ProjectId, title: &str) -> Vec<ItemSummary> {
        let title = title.trim();
        let mut found: Vec<ItemSummary> = self
            .list_items(&crate::ItemFilter::default())
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                s.vault_id == vault
                    && s.project_id == project
                    && s.title.trim().eq_ignore_ascii_case(title)
            })
            .collect();
        found.sort_by_key(|s| s.id.to_string());
        found
    }

    /// Applies `patch` to the item `query` and uploads the next version.
    /// A new title that another live item of the project already has is
    /// refused unless `patch.allow_duplicate` (same rule as [`Self::create`]).
    pub async fn edit(&mut self, query: &str, patch: &ItemPatch) -> ClientResult<ItemSummary> {
        let loc = self.find_item(query)?;
        if self.locate(loc.item).map(|(_, kind)| kind) == Some(ItemKind::Environment) {
            return Err(environment_by_hand());
        }
        if let Some(title) = &patch.title
            && !patch.allow_duplicate
            && let Some(existing) = self
                .titled(loc.vault, loc.project, title)
                .into_iter()
                .find(|s| s.id != loc.item)
        {
            return Err(duplicate_title(&existing));
        }
        let mut item = self.open_item_for_edit(loc)?;
        let dropped: Vec<_> = patch
            .remove
            .iter()
            .filter_map(|name| item.field(name))
            .filter_map(|f| match f.value() {
                FieldValue::File(id) => Some(*id),
                _ => None,
            })
            .collect();
        patch_item(&mut item, patch)?;
        for id in &dropped {
            item.remove_attachment(*id);
        }
        self.update_item(loc, &item).await?;
        if !patch.set.is_empty() {
            self.link_saved_login(loc).await;
        }
        for id in dropped {
            // Best effort: the item no longer references it.
            let _ = self.delete_attachment(loc, id).await;
        }
        self.item_summary(loc)
    }

    /// The view of the item `query`.
    pub fn view_item(&self, query: &str, reveal: bool) -> ClientResult<ItemView> {
        let loc = self.find_item(query)?;
        let item = self.open_item(loc)?;
        Ok(view(self.item_summary(loc)?, &item, reveal))
    }

    /// The items `references` name, in order, as [`Self::resolve_all`]
    /// finds them, without reading any value: each reference parsed, its
    /// item found and its field checked, with the same errors. `klavd`
    /// binds a `resolve` to these, and their versions, before it asks for
    /// presence (ADR 0041, Omar's decision K of 2026-11-19).
    pub fn reference_items(&self, references: &[String]) -> ClientResult<Vec<ItemLocation>> {
        references
            .iter()
            .map(|reference| {
                let parsed = Reference::parse(reference.trim())?;
                let resolved = parsed.resolve(self)?;
                let loc = ItemLocation {
                    vault: resolved.vault,
                    project: resolved.project,
                    item: resolved.item,
                };
                let item = self.open_item(loc)?;
                if item.kind() == klav_core::model::item::ItemKind::Environment {
                    // A variable of an environment (ADR 0032 §1): checked
                    // here, its reference's item by `reference_targets`.
                    klav_core::model::reference::resolve_variable(&item, &resolved.field)?;
                } else {
                    resolve_field(&item, &resolved.field)?;
                }
                Ok(loc)
            })
            .collect()
    }

    /// Resolves `klav://vault/project/item/field` references to their
    /// values (`run`, `inject`); `file` fields are downloaded.
    pub async fn resolve_all(&self, references: &[String]) -> ClientResult<Vec<ResolvedValue>> {
        let mut out = Vec::with_capacity(references.len());
        for reference in references {
            let parsed = Reference::parse(reference.trim())?;
            let resolved = parsed.resolve(self)?;
            let loc = ItemLocation {
                vault: resolved.vault,
                project: resolved.project,
                item: resolved.item,
            };
            let item = self.open_item(loc)?;
            if item.kind() == klav_core::model::item::ItemKind::Environment {
                // A variable of an environment: its own value, or the field
                // its reference points to (ADR 0032 §1).
                let variable =
                    klav_core::model::reference::resolve_variable(&item, &resolved.field)?
                        .name()
                        .to_owned();
                let canonical = format!("{}/{variable}", self.item_summary(loc)?.reference);
                let value = self.variable_value(&item, &resolved.field).await?;
                out.push(ResolvedValue {
                    reference: reference.clone(),
                    canonical,
                    kind: FieldKind::Concealed,
                    value,
                });
                continue;
            }
            if item.kind() == klav_core::model::item::ItemKind::OAuth {
                return Err(ClientError::Denied(
                    "an OAuth item is never injected: only its OAuth proxy profile may use it (a rotating refresh token must not split-brain)".into(),
                ));
            }
            let field = resolve_field(&item, &resolved.field)?;
            let canonical = format!("{}/{}", self.item_summary(loc)?.reference, field.name());
            let kind = field.kind();
            let value = match field.value() {
                FieldValue::Plain(s) => Zeroizing::new(s.as_bytes().to_vec()),
                FieldValue::Secret(s) => Zeroizing::new(s.expose().as_bytes().to_vec()),
                FieldValue::File(id) => {
                    let id = *id;
                    drop(item);
                    self.download_attachment(loc, id).await?
                }
            };
            out.push(ResolvedValue {
                reference: reference.clone(),
                canonical,
                kind,
                value: SecretBytes::new(value),
            });
        }
        Ok(out)
    }

    /// The TOTP code of the item `query`.
    pub fn totp_code(&self, query: &str, field: Option<&str>) -> ClientResult<TotpCode> {
        let loc: ItemLocation = self.find_item(query)?;
        let (code, remaining) = self.totp(loc, field)?;
        Ok(TotpCode {
            code: SecretText::from(&code),
            remaining,
        })
    }

    /// Moves the item `query` to another project, perhaps of another vault.
    ///
    /// An item's encryption context includes its project, so the server
    /// cannot rewrite the row. This creates a copy in the destination with
    /// a fresh item key (every new item gets one), copies its attachments
    /// there, and only then moves the source to the trash. The copy has a
    /// new item ID: the source keeps its own while it spends its retention
    /// period in the trash.
    pub async fn move_item(
        &mut self,
        query: &str,
        vault: Option<&str>,
        project: Option<&str>,
        allow_duplicate: bool,
    ) -> ClientResult<ItemSummary> {
        let source = match self.find_item(query) {
            Ok(loc) => loc,
            Err(error) => {
                if self.find_trashed_item(query).is_ok() {
                    return Err(ClientError::Invalid(
                        "the item is in the trash; restore it before moving it".into(),
                    ));
                }
                return Err(error);
            }
        };
        let (source_ctx, _, source_wire) = self.item_parts(source)?;
        if source_wire.trashed_at.is_some() {
            return Err(ClientError::Invalid("the item is in the trash".into()));
        }
        let source_item = self.open_item(source)?;
        if source_item.kind() == ItemKind::Environment {
            return Err(ClientError::Invalid(
                "environments belong to their project and cannot be moved; create the environment in the destination instead".into(),
            ));
        }
        if source_item.kind().is_system()
            || klav_core::model::history::is_system_project(source.vault, source.project)
        {
            return Err(ClientError::Invalid(
                "this item belongs to Klav and cannot be moved".into(),
            ));
        }
        let (vault, project) = self.destination(vault, project)?;
        if vault == source.vault && project == source.project {
            return Err(ClientError::Invalid(
                "the item is already in that project".into(),
            ));
        }
        if klav_core::model::history::is_system_project(vault, project) {
            return Err(ClientError::Invalid(
                "items cannot be moved into Klav's system project".into(),
            ));
        }
        if !allow_duplicate
            && let Some(existing) = self.titled(vault, project, source_item.title()).first()
        {
            return Err(duplicate_title(existing));
        }

        // Copy the item under a fresh ID and re-seal the two blobs bound
        // to the vault and item ID: the password record and a passkey. Do
        // all of this before the first write, so a corrupt source fails
        // without leaving a partial copy.
        let new_id = ItemId::generate();
        let (overview, details) = source_item.encode_sections();
        let mut copy = Item::decode_sections(new_id, &overview, &details)?;
        let (source_vault_key, source_owner) = self.vault_key(source.vault)?;
        let source_vault_ctx = VaultContext {
            account: source_owner,
            vault: source.vault,
        };
        let (destination_vault_key, destination_owner) = self.vault_key(vault)?;
        let destination_vault_ctx = VaultContext {
            account: destination_owner,
            vault,
        };
        if let Some(blob) = source_item.password_record() {
            let record =
                PasswordRecord::open(source_vault_key, &source_vault_ctx, source_ctx.item, blob)?;
            copy.set_password_record(Some(record.seal(
                destination_vault_key,
                &destination_vault_ctx,
                new_id,
            )))?;
        }
        if let Some(passkey) = source_item.passkey() {
            let key = passkey.open_key(source_vault_key, &source_vault_ctx, source_ctx.item)?;
            let account = PasskeyAccount {
                rp_id: passkey.rp_id(),
                rp_name: passkey.rp_name(),
                user_handle: passkey.user_handle(),
                user_name: passkey.user_name(),
                user_display_name: passkey.user_display_name(),
                created_at: passkey.created_at(),
            };
            let copied = Passkey::import(
                destination_vault_key,
                &destination_vault_ctx,
                new_id,
                passkey.credential_id(),
                &account,
                &key,
            )?;
            drop(key);
            let urls = copy.urls().to_vec();
            copy.remove_passkey();
            copy.set_passkey(copied)?;
            // `set_passkey` makes sure the login is offered on the rpId;
            // a move copies the URLs exactly, so undo that addition when
            // the source did not have it.
            let added = format!("https://{}", passkey.rp_id());
            if !urls.iter().any(|u| u == &added) {
                copy.remove_url(&added);
            }
        }

        // Copy every attachment's plaintext before writing anything. The
        // copy first carries the source attachment IDs; once its own
        // uploads finish, the next version replaces them with the new IDs.
        let mut attachments = Vec::with_capacity(source_item.attachments().len());
        for meta in source_item.attachments() {
            let bytes = self.download_attachment(source, meta.id).await?;
            attachments.push((meta.clone(), bytes));
        }

        let destination = self.add_item(vault, project, &copy).await?;
        let mut uploaded: Vec<(AttachmentMeta, klav_core::ids::AttachmentId)> = Vec::new();
        for (meta, bytes) in attachments {
            match self.upload_attachment(destination, &bytes).await {
                Ok(id) => uploaded.push((meta, id)),
                Err(error) => {
                    self.abandon_move_copy(destination, &uploaded).await;
                    return Err(error);
                }
            }
        }
        if !uploaded.is_empty() {
            // The copy as the server took it: a first write that met a
            // rotated vault key sealed its passkey and password record
            // again (ADR 0057 stage B), and `copy` still holds them sealed
            // with the old key.
            let mut copy = match self.open_item_for_edit(destination) {
                Ok(copy) => copy,
                Err(error) => {
                    self.abandon_move_copy(destination, &uploaded).await;
                    return Err(error);
                }
            };
            for (old, new) in &uploaded {
                copy.add_attachment(AttachmentMeta {
                    id: *new,
                    file_name: old.file_name.clone(),
                    size: old.size,
                    media_type: old.media_type.clone(),
                })?;
                let fields: Vec<String> = copy
                    .fields()
                    .iter()
                    .filter(|f| matches!(f.value(), FieldValue::File(id) if *id == old.id))
                    .map(|f| f.name().to_owned())
                    .collect();
                for name in fields {
                    copy.field_mut(&name)
                        .ok_or_else(|| ClientError::Corrupt(format!("field {name:?}")))?
                        .set_value(&new.to_string())?;
                }
                copy.remove_attachment(old.id);
            }
            if let Err(error) = self.update_item(destination, &copy).await {
                self.abandon_move_copy(destination, &uploaded).await;
                return Err(error);
            }
        }

        // The destination is complete. Only now does the source leave the
        // live project.
        self.trash_item(source).await?;
        self.item_summary(destination)
    }

    /// Best-effort cleanup of a copy whose attachments could not be
    /// finished: the source was never trashed, so no copy should keep its
    /// title or look like the moved item. The copy itself was created by
    /// this operation, so removing it is safe.
    async fn abandon_move_copy(
        &mut self,
        copy: ItemLocation,
        uploaded: &[(AttachmentMeta, klav_core::ids::AttachmentId)],
    ) {
        for (_, id) in uploaded {
            let _ = self.delete_attachment(copy, *id).await;
        }
        if self.trash_item(copy).await.is_ok() {
            let _ = self.purge_item(copy).await;
        }
    }

    /// Moves the item `query` to the trash.
    pub async fn trash(&mut self, query: &str) -> ClientResult<ItemSummary> {
        let loc = self.find_item(query)?;
        let summary = self.item_summary(loc)?;
        self.trash_item(loc).await?;
        Ok(summary)
    }

    /// Finds an item in the trash: an item ID, a `klav://vault/project/item`
    /// reference, a `vault/project/item` path or a unique title.
    pub fn find_trashed_item(&self, wanted: &str) -> ClientResult<ItemLocation> {
        let wanted = wanted.trim();
        let trash = self.list_items(&crate::ItemFilter {
            trash: true,
            ..crate::ItemFilter::default()
        })?;
        let loc = |s: &ItemSummary| ItemLocation {
            vault: s.vault_id,
            project: s.project_id,
            item: s.id,
        };
        if looks_like_id(wanted) {
            let id: ItemId = wanted
                .parse()
                .map_err(|_| ClientError::Invalid("invalid item ID".into()))?;
            return trash
                .iter()
                .find(|s| s.id == id)
                .map(loc)
                .ok_or_else(|| ClientError::NotFound(format!("item {id} in the trash")));
        }
        let as_ref = if wanted
            .get(..klav_core::model::reference::SCHEME.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(klav_core::model::reference::SCHEME))
        {
            Some(wanted.to_owned())
        } else if wanted.split('/').count() == 3 {
            Some(format!("klav://{wanted}"))
        } else {
            None
        };
        if let Some(text) = as_ref {
            let text = if text["klav://".len()..].split('/').count() == 3 {
                format!("{text}/x")
            } else {
                text
            };
            let resolved = Reference::parse(&text)?.resolve(&TrashCatalog {
                unlocked: self,
                trash: &trash,
            })?;
            return Ok(ItemLocation {
                vault: resolved.vault,
                project: resolved.project,
                item: resolved.item,
            });
        }
        let matches: Vec<&ItemSummary> = trash
            .iter()
            .filter(|s| s.title.eq_ignore_ascii_case(wanted))
            .collect();
        match matches.as_slice() {
            [one] => Ok(loc(one)),
            [] => Err(ClientError::NotFound(format!(
                "item {wanted:?} in the trash"
            ))),
            many => Err(ClientError::Ambiguous(format!(
                "{} items in the trash are called {wanted:?}; use one of: {}",
                many.len(),
                many.iter()
                    .map(|s| format!("{} (ID {})", s.reference, s.id))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// Restores the item `query` from the trash.
    pub async fn restore(&mut self, query: &str) -> ClientResult<ItemSummary> {
        let loc = self.find_trashed_item(query)?;
        self.restore_item(loc).await?;
        self.item_summary(loc)
    }

    /// Permanently deletes the item `query`, which must be in the trash.
    pub async fn purge(&mut self, query: &str) -> ClientResult<ItemSummary> {
        let loc = self.find_trashed_item(query)?;
        let summary = self.item_summary(loc)?;
        self.purge_item(loc).await?;
        Ok(summary)
    }
}

/// Environments are written only through `klav env` ([`crate::environments`]),
/// which reissues the agents' grants before protection grows and asks for
/// presence before it shrinks (ADR 0032 §3.1).
fn environment_by_hand() -> ClientError {
    ClientError::Invalid(
        "environments are changed with `klav env create|set|rm`, which keep the agents' grants \
         in step with what they protect"
            .into(),
    )
}

/// The error for a title another live item of the project already has.
fn duplicate_title(existing: &ItemSummary) -> ClientError {
    ClientError::Invalid(format!(
        "{} already exists (item {}): change it with `klav item edit`, choose another title, or pass --allow-duplicate",
        existing.reference, existing.id
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(item: &Item, name: &str) -> String {
        match item.field(name).unwrap().value() {
            FieldValue::Plain(value) => value.clone(),
            FieldValue::Secret(value) => value.expose().to_owned(),
            FieldValue::File(_) => String::new(),
        }
    }

    #[test]
    fn secret_fields_cannot_come_from_plain_input() {
        let new = NewItem {
            kind: ItemKind::Login,
            title: "x".into(),
            vault: None,
            project: None,
            fields: vec![FieldInput {
                name: "password".into(),
                value: SecretText::new("hunter2"),
                kind: None,
                secret: false,
            }],
            urls: vec![],
            tags: vec![],
            notes: None,
            expires_at_ms: None,
            allow_duplicate: false,
        };
        assert!(matches!(build_item(&new), Err(ClientError::Invalid(_))));
        // Nobody creates Klav's own items by hand (agents included: the
        // SDK builds items here too).
        let system = NewItem {
            kind: ItemKind::GeneratorHistory,
            fields: vec![],
            ..new.clone()
        };
        assert!(matches!(build_item(&system), Err(ClientError::Invalid(_))));
        let mut ok = new.clone();
        ok.fields[0].secret = true;
        let item = build_item(&ok).unwrap();
        let shown = view(dummy_summary(), &item, false);
        let pw = shown.fields.iter().find(|f| f.name == "password").unwrap();
        assert!(pw.secret && pw.filled && pw.value.is_none());
        let revealed = view(dummy_summary(), &item, true);
        let pw = revealed
            .fields
            .iter()
            .find(|f| f.name == "password")
            .unwrap();
        assert_eq!(pw.value.as_ref().unwrap().expose(), "hunter2");
        assert_eq!(format!("{:?}", pw.value), "Some(SecretText(…))");
    }

    #[test]
    fn patches_add_set_and_remove_fields() {
        let mut item = Item::from_template(ItemKind::ApiKey, "Stripe").unwrap();
        let patch = ItemPatch {
            title: Some("Stripe live".into()),
            set: vec![
                FieldInput {
                    name: "api_key".into(),
                    value: SecretText::new("sk_live"),
                    kind: None,
                    secret: true,
                },
                FieldInput {
                    name: "account".into(),
                    value: SecretText::new("acme"),
                    kind: None,
                    secret: false,
                },
            ],
            add_tags: vec!["prod".into()],
            ..ItemPatch::default()
        };
        patch_item(&mut item, &patch).unwrap();
        assert_eq!(item.title(), "Stripe live");
        assert_eq!(item.field("account").unwrap().kind(), FieldKind::Text);
        assert!(item.has_tag("prod"));
        let remove = ItemPatch {
            remove: vec!["account".into(), "api_key".into()],
            ..ItemPatch::default()
        };
        patch_item(&mut item, &remove).unwrap();
        assert!(item.field("account").is_none());
        assert!(item.field("api_key").unwrap().is_empty());
    }

    /// ADR 0054 §2: the pasted connection URL stays byte-for-byte in `url`;
    /// on create it fills only empty structured fields, and replacing the
    /// URL refreshes them.
    #[test]
    fn database_urls_fill_and_refresh_their_structured_fields() {
        let pasted = "postgres://db_user:p%40ss@db.example.com:5433/app?sslmode=require";
        let new = NewItem {
            kind: ItemKind::Database,
            title: "Production database".into(),
            vault: None,
            project: None,
            fields: vec![
                FieldInput {
                    name: "url".into(),
                    value: SecretText::new(pasted),
                    kind: None,
                    secret: true,
                },
                FieldInput {
                    name: "database".into(),
                    value: SecretText::new("explicit_db"),
                    kind: None,
                    secret: false,
                },
            ],
            urls: vec![],
            tags: vec![],
            notes: None,
            expires_at_ms: None,
            allow_duplicate: false,
        };
        let mut item = build_item(&new).unwrap();
        assert_eq!(item.kind(), ItemKind::Database);
        assert_eq!(text(&item, "url"), pasted);
        assert_eq!(text(&item, "engine"), "postgres");
        assert_eq!(text(&item, "host"), "db.example.com");
        assert_eq!(text(&item, "port"), "5433");
        assert_eq!(text(&item, "database"), "explicit_db");
        assert_eq!(text(&item, "username"), "db_user");
        assert_eq!(text(&item, "password"), "p@ss");
        assert_eq!(text(&item, "ssl_mode"), "require");

        let rotated = "postgresql://new_user:new_secret@other.example.com/app2?sslmode=disable";
        patch_item(
            &mut item,
            &ItemPatch {
                set: vec![FieldInput {
                    name: "url".into(),
                    value: SecretText::new(rotated),
                    kind: None,
                    secret: true,
                }],
                ..ItemPatch::default()
            },
        )
        .unwrap();
        assert_eq!(text(&item, "url"), rotated);
        assert_eq!(text(&item, "engine"), "postgres");
        assert_eq!(text(&item, "host"), "other.example.com");
        assert_eq!(text(&item, "database"), "app2");
        assert_eq!(text(&item, "username"), "new_user");
        assert_eq!(text(&item, "password"), "new_secret");
        assert_eq!(text(&item, "ssl_mode"), "disable");
    }

    fn dummy_summary() -> ItemSummary {
        ItemSummary {
            id: klav_core::ids::ItemId::generate(),
            reference: "klav://a/b/c".into(),
            vault_id: klav_core::ids::VaultId::generate(),
            vault: "a".into(),
            project_id: klav_core::ids::ProjectId::generate(),
            project: "b".into(),
            kind: ItemKind::Login,
            title: "c".into(),
            username: None,
            urls: vec![],
            tags: vec![],
            version: 1,
            updated_at: 0,
            trashed: false,
            expires_at_ms: None,
            passkey: None,
            confirmed_urls: vec![],
            pending_urls: vec![],
            author_agent_id: None,
            protected_by: Vec::new(),
        }
    }
}
