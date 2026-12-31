# Especificación criptográfica de Klav (formato v1)

Estado: **borrador v1**, implementado por `crates/klav-core` (fase 1). Cualquier cambio de bytes exige subir la versión del formato o del tipo afectado, actualizar este documento y regenerar los vectores de `docs/vectores/`. La §17 fija los formatos v2 del ADR [0057](decisiones/0057-post-quantum-cryptography.md), que ningún cliente escribe todavía.

Este documento describe **byte a byte** lo que hace el núcleo. Otra implementación que siga esta especificación debe producir exactamente los vectores de prueba de §11. El *porqué* está en [`diseno.md`](diseno.md) §4 y en el [modelo de amenazas](modelo-de-amenazas.md).

---

## 1. Primitivas y dependencias

| Uso | Primitiva | Crate (ADR [0005](decisiones/0005-dependencias-criptograficas.md)) |
|---|---|---|
| Cifrado simétrico autenticado | XChaCha20-Poly1305 (nonce de 24 bytes, tag de 16) | `chacha20poly1305` 0.11 |
| Adjuntos por bloques | STREAM (variante `StreamBE32`) sobre XChaCha20-Poly1305 | `aead-stream` 0.6 |
| Derivación desde contraseña | Argon2id, versión 0x13 (RFC 9106) | `argon2` 0.6 |
| Derivación de llaves | HKDF-SHA256 (RFC 5869) | `hkdf` 0.13, `sha2` 0.11 |
| Cifrado a una llave pública | HPKE (RFC 9180), modo `base`; en v2, con el KEM híbrido X-Wing (ML-KEM-768 + X25519, §17.9) | `hpke` `=0.15.2` con la feature `mlkem` (ADR [0057](decisiones/0057-post-quantum-cryptography.md) §3.1; `deny.toml` rechaza `ml-kem` anterior a 0.3.4) |
| Autenticación con el servidor | OPAQUE (RFC 9807), suite `klav-opaque-v1` (§4.5) | `opaque-ke` 4.0 (ADR [0009](decisiones/0009-opaque.md)) |
| Firmas | Ed25519 (RFC 8032), verificación estricta | `ed25519-dalek` 3 |
| Aleatoriedad | CSPRNG del sistema operativo | `getrandom` 0.4 |
| Comparación en tiempo constante | — | `subtle` 2.6 |
| Contraseñas filtradas (opcional, solo el prefijo de Have I Been Pwned; ADR [0022](decisiones/0022-generador-historial-y-cambio-asistido.md) §4) | SHA-1, nunca para un uso de seguridad de Klav | `sha1` 0.11, feature `breach-check` (TOTP usa HMAC-SHA1 aparte, RFC 6238) |
| Secretos en memoria | `SecretBox`, borrado al soltar | `secrecy` 0.10, `zeroize` 1.9 |
| Atestación del proxy alojado (opcional, feature `nitro-attestation`; ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md)) | ECDSA P-384 con SHA-384 y X.509, solo verificación (§15) | `p384` 0.14, `x509-cert` 0.3, `der` 0.8, `spki` 0.8 |
| Autenticación con PostgreSQL del proxy de Postgres (opcional, feature `pg-scram`; ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §9.2) | SCRAM-SHA-256 y SCRAM-SHA-256-PLUS (RFC 5802, RFC 7677): `Hi()` es PBKDF2-HMAC-SHA-256, y SASLprep (RFC 4013) (§13.17) | `pbkdf2` 0.13 sobre `hmac` 0.13 y `sha2` 0.11, `stringprep` 0.1.5 |

No hay primitivas implementadas a mano. Todo el material aleatorio (llaves, nonces, sales, IDs) sale del CSPRNG del sistema operativo; si este falla, el proceso aborta (no hay forma segura de seguir).

## 2. Codificaciones comunes

### 2.1 Enteros
Todos los enteros van en **big-endian**: `u32_be(x)` ocupa 4 bytes y `u64_be(x)` ocupa 8.

### 2.2 Prefijo de longitud
`lp(x) = u32_be(len(x)) ‖ x`. Un campo no puede pasar de 2³²−1 bytes.

### 2.3 Tuplas con etiqueta
```
tuple(label, f1, …, fn) = lp(label) ‖ lp(f1) ‖ … ‖ lp(fn)
```
`label` es una cadena ASCII que separa dominios. Como cada campo lleva su longitud, la codificación es inyectiva: `tuple(l, "ab", "c") ≠ tuple(l, "a", "bc")`. Nunca se concatenan campos sin prefijo.

Etiquetas usadas en v1 (todas empiezan con `klav/v1/`):

| Etiqueta | Dónde |
|---|---|
| `klav/v1/kdf/secret-key` | info de HKDF, rama del Secret Key (§4.3) |
| `klav/v1/kdf/kek` | info de HKDF, KEK (§4.3) |
| `klav/v1/kdf/opaque` | info de HKDF, entrada de OPAQUE (§4.3, §4.5) |
| `klav/v1/kdf/local-key` | info de HKDF (dentro de `tuple`), llave local del dispositivo (§12.2) |
| `klav/v1/opaque` | contexto de OPAQUE (§4.5) |
| `klav/v1/server/decoy-kdf-salt` | sal de los parámetros señuelo (§4.5) |
| `klav/v1/server/token` | resumen de los tokens de sesión (§4.6) |
| `klav/v1/server/invite` | resumen de los códigos de invitación al registro, ADR [0048](decisiones/0048-invite-beta-and-distribution.md) (§4.7) |
| `klav/v1/secret-key/checksum` | checksum del Secret Key (§4.2) |
| `klav/v1/identity/secrets` | AAD de las llaves privadas selladas (§6.3) |
| `klav/v1/identity/fingerprint` | huella de una identidad (§6.2) |
| `klav/v1/wrap/project-key` | AAD de llave de proyecto envuelta (§5.2) |
| `klav/v1/wrap/item-key` | AAD de llave de elemento envuelta (§5.2) |
| `klav/v1/wrap/attachment-key` | AAD de llave de adjunto envuelta (§5.2) |
| `klav/v1/kdf/account-wrap` | `info` de HKDF (dentro de `tuple`) de la llave de envoltura de la cuenta, ADR [0057](decisiones/0057-post-quantum-cryptography.md) §2 (§5.3) |
| `klav/v1/wrap/vault-key` | AAD de la llave de bóveda del dueño envuelta con la llave de envoltura de la cuenta (§5.3) |
| `klav/v1/item/overview` | AAD de la sección *overview* (§7) |
| `klav/v1/item/details` | AAD de la sección *details* (§7) |
| `klav/v1/vault/meta` | AAD de los metadatos de una bóveda (§7.2) |
| `klav/v1/project/meta` | AAD de los metadatos de un proyecto (§7.2) |
| `klav/v1/local/identity` | AAD de la identidad local del dispositivo (§12.2) |
| `klav/v1/local/data` | AAD de los datos locales del dispositivo (§12.2) |
| `klav/v1/kdf/keystore-wrap` | `info` de HKDF de la llave que envuelve la llave local en el almacén de la plataforma (§12.3) |
| `klav/v1/local/keystore-wrap` | AAD de la llave local envuelta por el almacén de la plataforma (§12.3) |
| `klav/v1/share/vault-key` | `info` de HPKE, llave de bóveda (§8) |
| `klav/v1/share/project-key` | `info` de HPKE, llave de proyecto (§8) |
| `klav/v1/share/item-key` | `info` de HPKE, llave de un elemento compartida en un grant por elemento (§8, §13.4) |
| `klav/v1/sig/vault-key` | la cuenta dueña firma su llave de bóveda compartida, ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) (§8.3) |
| `klav/v1/link/id` | resumen del `fetch_key` que nombra el hueco de un enlace de dispositivo (§16) |
| `klav/v1/link/server` | resumen del servidor canónico en una oferta de modo A (§16) |
| `klav/v1/link/words` | resumen del que salen las 6 palabras de verificación de un enlace (§16) |
| `klav/v1/link/payload` | `info` de HPKE del paquete de un enlace de dispositivo (§16) |
| `klav/v1/sig/device-link` | la cuenta firma la aprobación de un enlace de dispositivo (§16) |
| `klav/v1/attachment` | AAD de cada bloque de un adjunto (§10) |
| `klav/v1/sig/…` | prefijo obligatorio de toda firma (§9) |
| `klav/v1/agent/labels` | AAD de los nombres que acompañan un grant (§13.4) |
| `klav/v1/sig/agent-request` | petición firmada de un agente (§13.3) |
| `klav/v1/sig/agent-grant` | grant firmado por la cuenta (§13.4) |
| `klav/v1/grant-change` | resumen local `SHA-256(tuple(etiqueta, bytes firmados del grant vigente, JSON de lo que el cambio resuelve: IDs de proyecto, política y `rotate_removed`))` que ata el cambio de un grant a la hoja que vio la persona; no es una firma, no sale del dispositivo y no cambia ningún formato, ADR [0033](decisiones/0033-agentes-desde-la-app-de-mac.md), enmienda del 2026-11-10, F3 (§13.4; vector `grant_change_digest` en `agentes.json`) |
| `klav/v1/sandbox/secret` | resumen del secreto de un sandbox que guarda el proxy en lugar del secreto (§13.10) |
| `klav/v1/sig/approval` | decisión sobre una aprobación `ask` (§13.5) |
| `klav/v1/sig/agent-revocation` | revocación de un agente (§13.6) |
| `klav/v1/audit/event` | eslabón de la cadena de la bitácora (§13.7) |
| `klav/v1/sig/audit-head` | cabeza de la bitácora firmada por un dispositivo (§13.7) |
| `klav/v1/passkey/private-key` | AAD de la llave privada de una passkey sellada con la llave de bóveda, ADR [0020](decisiones/0020-passkeys.md) (§14.3) |
| `klav/v1/local/outbox` | AAD de la cola de salida local (§14.7): en el escritorio, la del historial del generador (ADR [0022](decisiones/0022-generador-historial-y-cambio-asistido.md)); en iOS, la de las passkeys (ADR [0020](decisiones/0020-passkeys.md)) |
| `klav/v1/sig/task-decision` | decisión sobre una solicitud de tarea, ADR [0021](decisiones/0021-solicitudes-de-tarea.md) (§13.8) |
| `klav/v1/sig/task-end` | la persona termina una tarea, ADR [0021](decisiones/0021-solicitudes-de-tarea.md) (§13.8) |
| `klav/v1/item/password-record` | AAD del registro de contraseñas de un elemento, sellado con la llave de bóveda (§7.3) |
| `klav/v1/sig/agent-pause` | pausa o reanudación de los agentes, ADR [0033](decisiones/0033-agentes-desde-la-app-de-mac.md) (§13.9) |
| `klav/v1/sig/sandbox-revoke` | la persona revoca un sandbox de un proxy o todos, ADR [0036](decisiones/0036-sandboxes-de-agentes.md) E3.3 (§13.11) |
| `klav/v1/sig/agent-egress` | las redes de salida firmadas de un agente, ADR [0044](decisiones/0044-proxy-key-at-rest.md) (§13.13) |
| `klav/v1/agent/secret-request` | `info` de HPKE de la propuesta cifrada de una solicitud de secreto (tipo `0x25`), ADR [0046](decisiones/0046-agent-secret-requests.md) (§13.14) |
| `klav/v1/sig/secret-request-decision` | decisión de la persona sobre una solicitud de secreto de un agente, ADR [0046](decisiones/0046-agent-secret-requests.md) (§13.14) |
| `klav/v1/proxy/local-client` | resumen del token de un cliente local que lleva el grant del proxy, ADR [0049](decisiones/0049-mcp-gateway.md) (§13.16) |
| `klav/v1/proxy/mcp-args` | resumen de los argumentos de una llamada `tools/call` de la pasarela MCP, ADR [0049](decisiones/0049-mcp-gateway.md) (§13.16) |
| `klav/v1/proxy/tool-definition` | solo local: resumen de la definición de una herramienta que mostró `tools/list`, que el proxy guarda en memoria para notar que cambió (ADR [0049](decisiones/0049-mcp-gateway.md) §5.2). Nunca sale del proxy, nadie lo firma y no tiene vectores |
| `klav/v1/proxy/hosted-account` | `info` de HKDF (dentro de `tuple`) de las llaves por cuenta del proxy alojado, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.6) |
| `klav/v1/proxy/enclave-binding` | vínculo que lleva el `user_data` de la atestación del proxy alojado, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.6) |
| `klav/v1/proxy/enclave-handoff` | `info` de HPKE de la semilla que un enclave pasa a otro, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.6) |
| `klav/v1/sig/hosted-proxy-enroll` | la cuenta pide al proxy alojado su agente, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.6) |
| `klav/v1/proxy/hosted-seed` | `info` de HKDF (dentro de `tuple`) que mezcla la entropía del NSM en una semilla nueva del proxy alojado, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.6) |
| `klav/v1/proxy/hosted-service` | `info` de HKDF (dentro de `tuple`) de la llave de servicio del proxy alojado, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) §8 (§15.6) |
| `klav/v1/sig/hosted-proxy-registration` | el enclave marca con su llave de servicio el registro del agente alojado de una cuenta, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) §8 (§15.6, §15.8) |
| `klav/v1/proxy/pg-sql` | resumen del enunciado SQL exacto y sus parámetros que ata la aprobación de una sentencia del proxy de Postgres (`claims.pg_sql`), ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §9.6 (§13.17) |
| `klav/v1/proxy/pg-statement-seal` | `info` de HPKE de la sentencia sellada (tipo `0x29`) que lleva el SQL exacto a los dispositivos de la persona, ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §9.6 (§13.17) |
| `klav/v1/sig/enclave-manifest` | la autoridad de publicación firma el manifiesto de los enclaves, ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) (§15.5) |
| `klav/v1/bridge/targets` | resumen de los destinos lógicos que sirve un puente privado, ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) (§13.19) |
| `klav/v1/sig/bridge-attach` | un puente privado firma cada conexión al proxy (`attach`), ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) (§13.19) |
| `klav/v1/bridge/targets-mac` | HMAC-SHA256 sobre los bytes exactos del `targets.json` local de un puente privado (`targets.json.mac`), ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) (§13.19) |
| `klav/v1/sig/release-checksums` | la autoridad de publicación firma el `SHA256SUMS` de una versión, ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) (§13.20) |
| `klav/v1/oauth/token-state` | AAD del estado de token OAuth2 de un elemento (`0x17`), ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) (§3.2) |
| `klav/v1/sig/caller-attach` | un llamador de orquestador firma cada conexión al proxy (`attach`), ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) (§13.21) |

Las etiquetas de HKDF (`kdf/…`) y el contexto de OPAQUE se usan como bytes ASCII tal cual, sin `lp`, salvo `kdf/local-key`, `kdf/keystore-wrap` y `kdf/account-wrap`, que llevan contexto y van dentro de `tuple` como `server/decoy-kdf-salt`; `proxy/hosted-account`, `proxy/hosted-seed` y `proxy/hosted-service` también van dentro de `tuple`. El resto siempre va dentro de `tuple`.

Etiquetas de los formatos v2 (ADR [0057](decisiones/0057-post-quantum-cryptography.md), §17; todas empiezan con `klav/v2/` y todas van dentro de `tuple`):

| Etiqueta | Dónde |
|---|---|
| `klav/v2/identity/kem-seed` | `info` de HKDF de la semilla X-Wing de una identidad (§17.3) |
| `klav/v2/identity/fingerprint` | huella de una identidad pública v2 (§17.4) |
| `klav/v2/sig/identity` | la identidad v1 firma su identidad v2 (§17.5) |
| `klav/v2/sig/vault-key` | la cuenta dueña firma su envoltura `0x09` en su generación (§8.3) |
| `klav/v2/link/pk` | compromiso con `pk_N` en una oferta `KD2-` de modo A (§17.6) |
| `klav/v2/link/words` | resumen del que salen las 6 palabras de un enlace v2, sobre la oferta `KD2-` y el `pk_N` de 1216 bytes (§17.6) |
| `klav/v2/sig/device-link` | la cuenta firma la aprobación de un enlace de dispositivo v2, sobre el `pk_N` de 1216 bytes (§17.6) |
| `klav/v2/proxy/handoff-key` | compromiso con la llave de traspaso X-Wing de un enclave que se une (§17.7) |
| `klav/v2/share/project-key` | `info` de HPKE de una llave de proyecto compartida en v2 (`0x21`, §17.10) |
| `klav/v2/share/item-key` | `info` de HPKE de una llave de elemento compartida en v2 (`0x23`, §17.10) |
| `klav/v2/link/payload` | `info` de HPKE del paquete de enlace en v2 (`0x22`, §17.10) |
| `klav/v2/agent/secret-request` | `info` de HPKE de una propuesta de solicitud de secreto en v2 (`0x25`, §17.10) |
| `klav/v2/proxy/enclave-handoff` | `info` de HPKE del traspaso del enclave en v2 (`0x28`, §17.10) |
| `klav/v2/proxy/pg-statement-seal` | `info` de HPKE de una sentencia de Postgres sellada en v2 (`0x29`, §17.10) |

### 2.4 Encabezado y AAD
Todo dato binario persistido o transmitido empieza con un encabezado de dos bytes:

```
header = version(1) ‖ kind(1)        version = 0x01 en este documento, 0x02 en los formatos de §17
```

Un lector **rechaza** cualquier `version` desconocida y cualquier `kind` distinto del que espera la operación.

**Orden de lectura** (ADR 0057 §3.4). El lector comprueba el encabezado antes que la longitud o cualquier otro campo: un blob de al menos 2 bytes cuya versión no es la que lee la operación da `UnsupportedVersion(versión)`, sea cual sea su longitud, nunca un error de longitud (un `0x02 ‖ 0x05` de 1250 bytes ante el lector de §6.2, por ejemplo). Después, otro `kind` da `UnexpectedKind`, y solo entonces se mira la longitud (`Malformed`). Un blob vacío o de 1 byte no lleva versión y es `Malformed`. Las formas de texto con versión siguen la misma regla, y la versión se lee antes que su longitud: `KD2-…` ante el lector de `KD1-` (§16.1) es `UnsupportedVersion(2)`, aunque sea más largo que cualquier oferta `KD1-`.

**Qué ve la persona.** Solo una versión mayor que 1, la más nueva que conocen todos los lectores de esta especificación, viene de un Klav más nuevo (`CryptoError::newer_format`). `klav-client` la convierte en `ClientError::UnsupportedVersion`, también cuando llega dentro de un elemento, con el texto «This data uses a newer Klav format (version N). Update Klav on this device to open it.», que no promete que el dato esté sano. `klavd` y `klav-ffi` entregan ese texto sin un código de error nuevo. Una versión 0 (un byte a cero, típico de un archivo dañado), o una versión 1 ante un lector v2, es un blob dañado o equivocado, como antes (`ClientError::Crypto`). Las rutas que daban su propio sentido a cualquier fallo de un blob distinguen también la versión más nueva: la identidad de un emisor o del proxy dentro de un grant (`klav-client` y `klav-sdk`), la del proxy alojado (motivo `newer_format`), la de un agente al listarlo y al revisar su revocación, la sentencia sellada de Postgres de una aprobación (ya no es una tarjeta de seguridad), y en `klav-proxy` el traspaso del enclave. Donde el que llama no debe saber más, `klav-proxy` sigue respondiendo lo mismo (la firma de un emisor no verifica, la respuesta a una solicitud no se puede comprobar) y deja en su propio registro que necesita actualizarse. Un archivo local que el dispositivo escribió y no se lee, como la cola de passkeys (§14.7), se aparta sin borrarse también cuando su primer byte parece una versión más nueva: ahí es mucho más probable un byte dañado.

En todo blob cifrado con AEAD:

```
AAD = header ‖ tuple(label, contexto…)
```

El encabezado entra en el AAD, así que no se puede cambiar el tipo ni la versión de un blob sin que falle la autenticación. Además, la etiqueta depende del tipo: aunque se reescriba el byte `kind`, el AAD calculado por el lector no coincide.

### 2.5 Identificadores
Cuentas, bóvedas, proyectos, elementos, adjuntos y campos se identifican con **UUID v4 de 16 bytes**, generados por el cliente (deben existir antes de cifrar, porque van en el AAD). Dentro de `tuple` y de los formatos binarios van como los 16 bytes crudos. En texto van en forma canónica con guiones (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).

## 3. Tipos de blob

| `kind` | Nombre | Longitud total | Contenido | Sección |
|---|---|---|---|---|
| `0x01` | identity-secrets | 106 | llaves privadas de identidad selladas con la KEK | §6.3 |
| `0x02` | project-key-wrap | 74 | llave de proyecto envuelta con la de bóveda | §5.2 |
| `0x03` | item-key-wrap | 74 | llave de elemento envuelta con la de proyecto | §5.2 |
| `0x04` | attachment-key-wrap | 74 | llave de adjunto envuelta con la de elemento | §5.2 |
| `0x05` | public-identity | 66 | llaves públicas X25519 + Ed25519 | §6.2 |
| `0x06` | kdf-params | 30 | parámetros de Argon2id y sal | §4.4 |
| `0x07` | agent-secret | 66 | llaves privadas de un agente, sin cifrar (solo en la máquina del agente) | §13.2 |
| `0x08` | link-offer | 59 o 39 + n | oferta pública para añadir un dispositivo (modo A o B) | §16 |
| `0x09` | vault-key-wrap | 74 | llave de bóveda del dueño envuelta con la llave de envoltura de la cuenta (ADR 0057 §2) | §5.3 |
| `0x10` | item-overview | 42 + n | sección *overview* de un elemento | §7 |
| `0x11` | item-details | 42 + n | sección *details* de un elemento | §7 |
| `0x12` | vault-meta | 42 + n | nombre y descripción de una bóveda | §7.2 |
| `0x13` | project-meta | 42 + n | nombre y descripción de un proyecto | §7.2 |
| `0x14` | grant-labels | 42 + n | nombres de bóveda y proyecto para un agente, sellados con la llave de proyecto | §13.4 |
| `0x15` | passkey-key | 74 | llave privada P-256 de una passkey, sellada con la llave de bóveda (ADR 0020) | §14.3 |
| `0x16` | password-record | 42 + n | contraseñas anteriores y pendiente de un elemento, selladas con la llave de bóveda (ADR 0022) | §7.3 |
| `0x17` | oauth-token-state | 42 + n (máx. 16 KiB de texto plano) | estado rotado del `refresh_token` OAuth2 de un elemento, sellado con su llave de elemento (ADR 0059 §3.2) | §3.2 |
| `0x20` | shared-vault-key | 82 | llave de bóveda cifrada con HPKE para un miembro | §8 |
| `0x21` | shared-project-key | 82 | llave de proyecto cifrada con HPKE para un miembro | §8 |
| `0x22` | link-payload | 50 + n | paquete de un enlace de dispositivo, cifrado con HPKE para la llave efímera del dispositivo nuevo | §16 |
| `0x23` | shared-item-key | 82 | llave de un elemento cifrada con HPKE para un agente con un grant por elemento (ADR 0036 §2 y E10) | §8, §13.4 |
| `0x25` | secret-request-proposal | 50 + n | propuesta JSON de una solicitud de secreto cifrada con HPKE para la cuenta (ADR 0046 §1) | §13.14 |
| `0x28` | enclave-handoff | 82 + n | semilla del proxy alojado y estado del enclave, cifrados con HPKE para la llave X25519 atestiguada de otro enclave (ADR 0051 §4.2) | §15.6 |
| `0x29` | pg-statement | 50 + n | una sentencia SQL (o un lote) con su base de datos y sus parámetros, cifrada con HPKE para la cuenta, para la tarjeta de aprobación (ADR 0052 §9.6) | §13.17 |
| `0x30` | attachment | 25 + n + 16·k | adjunto cifrado con STREAM | §10 |
| `0x40` | local-identity | 106 | llaves privadas de identidad selladas con la llave local (nunca salen del dispositivo) | §12.2 |
| `0x41` | local-data | 42 + n | datos locales sellados con la llave local (caché, tokens) | §12.2 |
| `0x42` | keystore-wrap | 74 | llave local envuelta con un secreto del almacén de la plataforma (Secure Enclave) | §12.3 |
| `0x43` | local-outbox | 42 + n | cola de salida local, sellada con la llave local (nunca sale del dispositivo): la del historial del generador en `klavd` (ADR 0022) y la de la extensión de iOS (ADR 0020) | §14.7 |

Los tamaños v2 de los tipos que cambia el ADR 0057 están en §17.1.

Los valores `0x0A–0x0F`, `0x18–0x1F`, `0x24`, `0x26`, `0x27`, `0x2A–0x2F`, `0x31–0x3F` y `0x44–0xFF` están reservados. El `0x24` es del comando de `inject` del ADR 0041, el `0x26` del reporte de origen del ADR 0047 y el `0x27` de §13.15 (ADR 0049), todavía sin implementar. El rango `0x40–0x4F` es para blobs que solo existen en el dispositivo: un servidor nunca debe recibirlos.

### 3.1 Sobre XChaCha20-Poly1305
Los tipos `0x01–0x04`, `0x10–0x14` y `0x40–0x42` usan el mismo sobre (y también `0x09`, `0x15`, `0x16`, `0x17` y `0x43`):

```
blob = header(2) ‖ nonce(24) ‖ ciphertext(n) ‖ tag(16)
ciphertext ‖ tag = XChaCha20-Poly1305-Encrypt(key, nonce, plaintext, AAD)
AAD  = header ‖ tuple(label, contexto…)
```

- `nonce` son 24 bytes aleatorios nuevos en cada sellado. Con nonces de 192 bits, la probabilidad de colisión es despreciable aunque una llave selle muchísimos mensajes.
- Sobrecarga fija: 42 bytes.
- Al abrir: se valida el encabezado (§2.4), que haya al menos `24 + 16` bytes tras él y luego el tag. **Cualquier** fallo de autenticación (llave equivocada, bit alterado, contexto distinto, versión distinta) devuelve el mismo error opaco `Decryption`.

### 3.2 Estado de token OAuth2 (`kind = 0x17`, ADR 0059)

El estado rotado de un `refresh_token` OAuth2 es un sobre XChaCha20-Poly1305 normal (§3.1) bajo la llave del elemento:

```
header = 0x01 ‖ 0x17
aad    = header ‖ tuple("klav/v1/oauth/token-state", account_id(16), vault_id(16),
                        project_id(16), item_id(16), oauth_epoch(16), u64_be(seq))
```

El texto plano es JSON UTF-8 estricto, sin campos desconocidos y de 16 KiB como máximo:

```json
{"v":1,"refresh_token":"…","rotated_at_ms":1796603600000,"scopes":"sandboxes:write"}
```

`v` es exactamente `1` (se compara como entero JSON, sin convertirlo antes a un byte, así que `257` no es `1`); el texto plano tiene que ser un objeto JSON (nunca una lista), `refresh_token` no puede estar vacío ni ser solo espacios y no lleva NUL, CR, LF, otro carácter de control ni espacios al principio o al final; `scopes` es opcional. Nunca lleva `access_token`. Los proveedores que no rotan no escriben este blob. Vectores en `oauth-proxy.json` (§11).

## 4. Llaves de la cuenta

### 4.1 Contraseña maestra
La contraseña se normaliza con **Unicode NFKD** (crate `unicode-normalization`) y se codifica en UTF-8:

```
P = UTF-8(NFKD(contraseña))
```

No se recortan espacios ni se cambia mayúsculas/minúsculas. NFKD hace que la misma contraseña escrita en teclados o sistemas distintos (por ejemplo, `é` precompuesta frente a `e` + acento combinado) produzca los mismos bytes.

### 4.2 Secret Key
- 16 bytes aleatorios (`sk`), generados en el registro y que **nunca** salen del cliente ni llegan al servidor.
- `checksum = SHA-256(tuple("klav/v1/secret-key/checksum", sk))[0..4]`.
- Forma de texto (42 caracteres):

  ```
  "K1" ‖ "-" ‖ g1 ‖ "-" ‖ g2 ‖ … ‖ "-" ‖ g8
  g1…g8 = BASE32(sk ‖ checksum) partido en 8 grupos de 4 caracteres
  ```

  `BASE32` es el alfabeto RFC 4648 (`A–Z`, `2–7`) sin relleno; 20 bytes producen exactamente 32 caracteres. `K1` es el prefijo de versión: `K` de Klav y `1` de la versión del formato.
- Al leer: se ignoran mayúsculas/minúsculas, guiones y espacios. En el cuerpo (después de `K1`), los dígitos `0`, `1` y `8`, que no están en el alfabeto, se leen como `O`, `I` y `B`. Si el prefijo no es `K1`, se rechaza por versión no soportada. Si el checksum no coincide (comparación en tiempo constante), se rechaza como error de tecleo.
- El **kit de emergencia** contiene: correo de la cuenta, ID de la cuenta, URL del servidor y el Secret Key en forma de texto. El núcleo expone esos datos (`EmergencyKit`); los clientes generan el PDF.

### 4.3 Derivación de la KEK
```
A   = Argon2id(versión 0x13, P, sal, m, t, p, longitud = 32)       (sin secret ni ad)
B   = HKDF-SHA256(salt = sal, ikm = sk, info = "klav/v1/kdf/secret-key", L = 32)
KEK = HKDF-SHA256(salt = ∅,   ikm = A ⊕ B, info = "klav/v1/kdf/kek",  L = 32)
O   = HKDF-SHA256(salt = ∅,   ikm = A ⊕ B, info = "klav/v1/kdf/opaque", L = 32)
```

- `sal`: 16 bytes aleatorios por cuenta. Es la misma de Argon2id y de la rama del Secret Key, y se guarda en los parámetros (§4.4).
- `salt = ∅` significa HKDF sin sal (RFC 5869: una cadena de 32 ceros).
- `⊕` es XOR byte a byte. Es la fórmula del diseño (§4.1): `KEK = HKDF(Argon2id(…) ⊕ HKDF(secret_key))`.
- Sin el Secret Key, la base de datos del servidor no permite atacar solo la contraseña: `B` tiene 128 bits de entropía.
- La KEK solo sella las llaves privadas de identidad (§6.3).
- `O` es la entrada de OPAQUE (§4.5). Sale de `A ⊕ B` con otra etiqueta HKDF, nunca de la KEK: conocer `O` no revela nada de la KEK ni al revés. Un solo cálculo de Argon2id produce ambas (`derive_account_keys`).

### 4.4 Parámetros versionados (`kind = 0x06`)
```
kdf_params = 0x01 ‖ 0x06 ‖ u32_be(m_kib) ‖ u32_be(t) ‖ u32_be(p) ‖ sal(16)          (30 bytes)
```

| Parámetro | Producción v1 | Mínimo aceptado | Máximo aceptado |
|---|---|---|---|
| `m_kib` (memoria en KiB) | 262 144 (256 MiB) | 262 144 | 4 194 304 (4 GiB) |
| `t` (iteraciones) | 3 | 3 | 64 |
| `p` (paralelismo) | 4 | 1 | 64 |

- Los parámetros los guarda el servidor junto a la cuenta y el cliente los lee al iniciar sesión. El cliente **rechaza** parámetros por debajo del mínimo (para que un servidor malicioso no los baje y facilite la fuerza bruta de lo que el cliente vuelva a cifrar) y por encima del máximo (para que no pueda bloquear al cliente con un costo absurdo).
- El servidor aplica el mismo rango al registrar una cuenta y responde `400` fuera de él (defensa en profundidad, ADR [0010](decisiones/0010-decisiones-fase-3-y-plan-alojado.md)): un cliente defectuoso no puede crear una cuenta con parámetros débiles.
- Las pruebas usan parámetros reducidos con un constructor que solo existe en pruebas (`KdfParams::insecure_for_tests`, detrás de `cfg(test)` o del feature `insecure-test-kdf`). El código de producción no puede crearlos ni decodificarlos.
- Subir los costos en el futuro no cambia el formato. Cambiar el algoritmo o la estructura sí exige una nueva `version`.

### 4.5 Autenticación con OPAQUE
El servidor autentica a la cuenta con OPAQUE (RFC 9807) usando `opaque-ke` 4.0. Nunca recibe la contraseña, el Secret Key, la KEK ni `O`.

**Suite `klav-opaque-v1`:**

| Componente | Valor |
|---|---|
| OPRF | ristretto255-SHA512 (RFC 9497) |
| Intercambio de llaves | 3DH sobre ristretto255 con SHA-512 |
| Función de estiramiento (KSF) | identidad (ver abajo) |
| Contexto | `"klav/v1/opaque"` (bytes ASCII) |
| Identidades | las predeterminadas de RFC 9807 §4.1.2 (llaves públicas de cliente y servidor) |
| `credential_identifier` | correo normalizado (sin espacios a los lados y en minúsculas) |

- **Contraseña de OPAQUE:** `O` (§4.3), no la contraseña maestra.
- **KSF = identidad, a propósito.** Argon2id ya se ejecutó en el cliente para calcular `A`, así que cumple el papel de KSF antes de OPAQUE. Repetirlo dentro de OPAQUE duplicaría el costo de cada desbloqueo (256 MiB más) sin ganar nada: `O` ya lleva los 128 bits del Secret Key. Quien robe la base de datos del servidor (registro de OPAQUE, semilla OPRF y llave del servidor) no puede atacar la contraseña sin el Secret Key. Y si además robó el kit de emergencia, cada intento le cuesta un Argon2id completo (256 MiB, t=3), igual que atacar las llaves privadas selladas (§6.3). Ver ADR [0009](decisiones/0009-opaque.md).
- **Llave de exportación y llave de sesión de OPAQUE:** no se usan. La KEK sale de la KDF (§4.3) y el servidor emite sus propios tokens (§4.6) cuando el login termina bien.
- **Mensajes:** viajan con la codificación de RFC 9807 para esta suite, sin el encabezado `versión ‖ tipo` de §2.4 (no son formatos de Klav sino del protocolo estándar). La versión de la suite va implícita en la ruta de la API (`/v1/auth/…`) y en la clave de la configuración del servidor (`opaque_server_setup_v1`). Un cambio de suite exigirá rutas nuevas y volver a registrar las cuentas en el siguiente login.
- **Cuentas desconocidas.** El servidor responde a `login/start` con una respuesta señuelo de `opaque-ke`, indistinguible de una real; el login falla en `login/finish` igual que con una contraseña equivocada. El *prelogin*, que entrega los parámetros de la KDF antes de OPAQUE, devuelve para un correo desconocido parámetros de producción con una sal señuelo estable:

  ```
  sal_señuelo = HKDF-SHA256(salt = ∅, ikm = secreto_del_servidor(32),
                            info = tuple("klav/v1/server/decoy-kdf-salt", correo_normalizado), L = 16)
  ```

- **Borrar la cuenta** repite el login completo dentro de una sesión (`/v1/account/delete/start|finish`, ADR [0037](decisiones/0037-borrar-la-cuenta.md) §1): misma suite, mismo registro y mismo `credential_identifier` (el correo de la cuenta de la sesión). El estado del servidor queda ligado a la sesión y al propósito, y un `finish` que verifica programa el borrado en la misma petición.
- Las llaves de larga duración del servidor (semilla OPRF, par de llaves de 3DH y `secreto_del_servidor`) se generan en el primer arranque y se guardan en la base de datos.
- `opaque-ke` valida su implementación con los vectores de RFC 9807; las pruebas de `klav_core::crypto::opaque` cubren el registro, el login, la contraseña equivocada, la cuenta desconocida, otro `credential_identifier`, otras llaves del servidor y mensajes alterados.

### 4.6 Tokens de sesión
Tras un login correcto el servidor entrega un *access token* (vida corta, 15 min por defecto) y un *refresh token* de un solo uso (30 días deslizantes), ligados a un dispositivo:

```
token   = prefijo ‖ BASE64URL(32 bytes aleatorios)       prefijo = "kat_" (acceso) | "krt_" (renovación)
resumen = SHA-256(tuple("klav/v1/server/token", token))
```

El servidor solo guarda `resumen`, así que una copia de la base de datos no contiene tokens utilizables. Usar un *refresh token* ya rotado revoca la sesión entera (detección de robo). Revocar un dispositivo revoca todas sus sesiones.

### 4.7 Códigos de invitación al registro
Con `registration_mode = "invite"` (ADR [0048](decisiones/0048-invite-beta-and-distribution.md) §1.3), registrarse pide un código de invitación. No es un formato binario con versión: lo fijan su forma canónica, su resumen y los vectores de `invite.json`.

```
código  = "KLAV-" ‖ g1 "-" g2 "-" g3 "-" g4 "-" g5       grupos de 5, 5, 5, 5 y 6 símbolos
símbolos = Crockford base32 (0123456789ABCDEFGHJKMNPQRSTVWXYZ) de 16 bytes aleatorios (128 bits) seguidos de 2 bits a cero
resumen = SHA-256(tuple("klav/v1/server/invite", 16 bytes canónicos))
```

**Forma canónica:** se quitan guiones y espacios y se pasa a mayúsculas (cualquier otro carácter lo invalida). Con 30 caracteres, los 4 primeros deben ser `KLAV` y se quitan por longitud, no por patrón (`K`, `A` y `V` son símbolos de Crockford, y `L` se lee como `1`); con 26, es el código sin prefijo; cualquier otra longitud lo invalida. Después `I` y `L` valen `1`, y `O` vale `0`, y los 26 símbolos se decodifican a 16 bytes. Los 2 bits que sobran del último símbolo deben ser cero: si no, dos escrituras darían los mismos bytes. Un código que no cumple todo esto se rechaza antes de tocar la base de datos.

El servidor guarda solo `resumen`, como con los tokens (§4.6). El código va en un `SecretString` (`klav_core::crypto::invite::InviteCode`), sin `Debug` que lo muestre.

## 5. Jerarquía de llaves

### 5.1 Llaves
Todas son de 256 bits, aleatorias e independientes (no se derivan unas de otras):

```
Llave de bóveda      ── compartida con cada miembro mediante HPKE (§8) o envuelta para su dueño con la llave de envoltura de la cuenta (§5.3)
 └─ Llave de proyecto ── envuelta con la de bóveda (§5.2) y, si hay grant, con HPKE para el agente (§8)
     └─ Llave de elemento ── envuelta con la de proyecto (§5.2) y, si hay un grant por elemento, con HPKE para el agente (§8); cifra las secciones del elemento (§7)
         └─ Llave de adjunto ── envuelta con la de elemento (§5.2); cifra un adjunto (§10)
```

En el código, cada nivel tiene su propio tipo (`VaultKey`, `ProjectKey`, `ItemKey`, `AttachmentKey`, `Kek` y `AccountWrapKey`, §5.3), así que el compilador impide envolver con una llave del nivel equivocado. Ninguno implementa `Debug`, `Display` ni `Clone`.

### 5.2 Envoltura simétrica (`kind = 0x02, 0x03, 0x04`)
Sobre de §3.1 con `plaintext` = los 32 bytes de la llave envuelta (blob de 74 bytes):

| `kind` | Llave que envuelve | Llave envuelta | `tuple` del AAD |
|---|---|---|---|
| `0x02` | bóveda | proyecto | `tuple("klav/v1/wrap/project-key", account_id, vault_id, project_id)` |
| `0x03` | proyecto | elemento | `tuple("klav/v1/wrap/item-key", account_id, vault_id, project_id, item_id)` |
| `0x04` | elemento | adjunto | `tuple("klav/v1/wrap/attachment-key", account_id, vault_id, project_id, item_id, attachment_id)` |

Consecuencias:
- Mover un elemento a otro proyecto obliga a volver a envolver su llave (ADR 0004).
- Rotar la llave de un proyecto obliga a volver a envolver las llaves de sus elementos, sin volver a cifrar los datos (ADR 0002).

### 5.3 Envoltura de la llave de bóveda del dueño (`kind = 0x09`)

El `0x20` del dueño (§8) es una autoenvoltura: la cuenta sella con HPKE su propia llave de bóveda para su propia identidad. El ADR [0057](decisiones/0057-post-quantum-cryptography.md) §2 la sustituye por una envoltura simétrica, que no depende de X25519 ni de ML-KEM:

```
wrap_key = HKDF-SHA256(salt = ∅, ikm = x25519_sk(32) ‖ ed25519_seed(32),
                       info = tuple("klav/v1/kdf/account-wrap", account_id(16)), L = 32)
blob     = 0x01 ‖ 0x09 ‖ nonce(24) ‖ ct(32) ‖ tag(16)                                     (74 bytes)
ct ‖ tag = XChaCha20-Poly1305-Encrypt(wrap_key, nonce, vault_key(32), AAD)
AAD      = 0x01 ‖ 0x09 ‖ tuple("klav/v1/wrap/vault-key", account_id(16), vault_id(16), u32_be(generation))
```

- Es el sobre de §3.1, con un `nonce` aleatorio nuevo en cada envoltura.
- `x25519_sk` es la llave X25519 guardada, ya clampeada, y `ed25519_seed` la semilla de §6.1: los 64 bytes que sella §6.3. La llave de envoltura (`AccountWrapKey`, sin `Debug`, `Display` ni `Clone`) se deriva en memoria después de desbloquear, nunca se guarda ni sale de `klav-core`, y el desbloqueo biométrico no cambia. Esta entrada exacta de HKDF no sirve para nada más: la etiqueta la separa de la expansión SHA-512 de RFC 8032 y de `klav/v2/identity/kem-seed` (§17.3). El ADR 0057 §2 acepta a propósito que la semilla Ed25519 sirva a la vez para firmar y como material de entrada.
- `generation` es un `u32` que solo sube: cada nueva envoltura o rotación la incrementa. La etapa A escribe la generación `1`; la rotación de la etapa B pasa a la siguiente (`2` desde una envoltura de la etapa A, `1` desde un `0x20` solo), y una bóveda creada después del corte empieza en `1` (§17.11). Viaja junto al blob (`shared_key_generation`, [api.md](api.md) §4.1).
- Otra cuenta, otra bóveda, otra generación o cualquier byte cambiado dan el mismo `Decryption` opaco; otra versión da `UnsupportedVersion` antes que la longitud (§2.4).
- La cuenta dueña firma el blob con su generación (§8.3).
- **Etapa A** (capa 06, ADR 0057 §5): los clientes actualizados escriben el `0x09` de la misma llave **junto al** `0x20`, en la generación `1`, que es la inicial de la etapa A: al crear una bóveda y, para las que ya existen, en la sincronización, una vez que el `0x20` está firmado por la cuenta. El `0x20` se queda, sin rotar, para los dispositivos que solo leen `0x20`, y el servidor nunca lo quita en la etapa A ([api.md](api.md) §4.1, `owner_wrap`). Un dispositivo que ve los dos usa el `0x09`. La etapa B (capa 11, §17.11) rota la llave a una nueva cuya única copia es el `0x09` y borra el `0x20` del dueño. El `0x20` sigue siendo el formato de compartir una bóveda con otra persona, si eso llega a existir.
- Vector: `vault-key-wrap.json` (§11).

## 6. Identidades

Cuentas y agentes tienen una **identidad**: un par X25519 (para recibir llaves con HPKE) y un par Ed25519 (para firmar).

### 6.1 Llaves privadas
- **X25519:** 32 bytes guardados ya *clampeados* (RFC 7748: `k[0] &= 248; k[31] &= 127; k[31] |= 64`), es decir, el resultado de `DeserializePrivateKey`/`SerializePrivateKey` de RFC 9180 para DHKEM(X25519). Al generar, se toman 32 bytes aleatorios y se clampean. La llave pública es `X25519(k, 9)`.
- **Ed25519:** la semilla de 32 bytes de RFC 8032. La llave pública se deriva de ella.

### 6.2 Identidad pública (`kind = 0x05`)
```
public_identity = 0x01 ‖ 0x05 ‖ x25519_pk(32) ‖ ed25519_pk(32)                       (66 bytes)
fingerprint     = SHA-256(tuple("klav/v1/identity/fingerprint", x25519_pk, ed25519_pk))   (32 bytes)
```

Al decodificar se rechaza, en este orden (§2.4): encabezado incorrecto (una identidad v2, §17.4, es `UnsupportedVersion(2)`), longitud distinta de 66, una llave Ed25519 que no sea un punto válido o sea de orden pequeño, y una llave X25519 de puros ceros. Los demás puntos de orden pequeño de X25519 hacen fallar el encapsulado de HPKE (RFC 9180 §7.1.4).

La huella (`fingerprint`) entra en el `info` de HPKE (§8) y es la base del código de 6 palabras que se muestra al registrar un agente (§13.1).

### 6.3 Llaves privadas selladas con la KEK (`kind = 0x01`)
Sobre de §3.1 (106 bytes) con:

```
plaintext = x25519_sk(32) ‖ ed25519_seed(32)
AAD       = 0x01 ‖ 0x01 ‖ tuple("klav/v1/identity/secrets", account_id, public_identity(66))
```

Al abrir, el cliente usa la identidad pública que **espera** (la que tiene en caché o la que viene del servidor) para construir el AAD. Después recalcula las llaves públicas desde las privadas descifradas y las compara con las esperadas (`KeyMismatch` si no coinciden). Así, un servidor que cambie las llaves públicas guardadas por las suyas hace que el blob no abra, en lugar de lograr que otros cifren para él sin que se note.

Los agentes no tienen KEK. Su identidad se guarda en el llavero o en un archivo 0600 (fase 4).

## 7. Elementos

Un elemento se guarda como **dos** blobs independientes, cifrados con su llave de elemento:

| `kind` | Sección | Contenido (texto en claro) | Quién la descifra |
|---|---|---|---|
| `0x10` | *overview* | metadatos: tipo, título, URLs, usuario, etiquetas | permiso `list` |
| `0x11` | *details* | campos con valores, notas, referencias a adjuntos | `fill`, `inject`, `totp`, `reveal`… |

Separar las secciones permite listar y buscar sin tener los secretos en memoria. El texto en claro de cada sección es JSON UTF-8 con el esquema de §7.1; el formato binario no depende de su contenido.

Sobre de §3.1 con:

```
AAD = header ‖ tuple(label, account_id, vault_id, project_id, item_id, u64_be(version))
label = "klav/v1/item/overview" | "klav/v1/item/details"
```

- `version` es el número de versión del elemento: empieza en 1 y cada edición lo incrementa. Ambas secciones de una misma edición llevan el mismo número.
- Al descifrar, el cliente pasa la versión que **espera** según los metadatos de sincronización. Si el servidor entrega un blob de otra versión (o de otro elemento, proyecto, bóveda o cuenta), falla la autenticación.
- **Limitación:** si el servidor entrega a la vez un blob viejo *y* su número de versión viejo, el descifrado funciona. Detectar eso requiere que el cliente recuerde la última versión vista de cada elemento (*high-water mark*). Eso llega con la sincronización (fases 2–3); ver el modelo de amenazas.

### 7.1 Esquema JSON v1 de las secciones

Ambas secciones son objetos JSON UTF-8 que **rechazan claves desconocidas**. `v` es la versión del esquema (independiente de la versión del formato binario) y un lector rechaza cualquier valor distinto de 1.

*Overview* (no contiene secretos):

| Clave | Tipo | Obligatoria | Notas |
|---|---|---|---|
| `v` | entero | sí | `1` |
| `kind` | texto | sí | `login`, `card`, `identity`, `ssh_key`, `file`, `totp`, `note`, `api_key`, `database` (ADR 0054), `generator_history` (ADR 0022), `preferences` (ADR 0032 §7, ADR 0036 §3), `agent_labels` (ADR 0047), `environment` (ADR 0032 §1) |
| `title` | texto | sí | 1–256 caracteres, sin caracteres de control; es el nombre del elemento en `klav://`. Con `kind = environment`, además `[a-z0-9][a-z0-9_-]{0,63}` y sin forma de UUID: es el nombre del entorno |
| `expires_at_ms` | entero | no | ADR 0056: caducidad Unix en milisegundos de un elemento temporal; ausente en un elemento permanente. Si está, tiene que ser exactamente igual en *details* |
| `username` | texto | no | valor del primer campo de tipo `username` no vacío |
| `urls` | lista de texto | no | URLs para autocompletar (hasta 2048 bytes cada una); prohibida no vacía con `kind = database` (ADR 0054, T313) |
| `tags` | lista de texto | no | etiquetas (1–256 caracteres) |
| `passkey` | objeto | no | ADR 0020: solo con `kind = login`; resumen `{rp_id, credential_id, user_name}` de la passkey de *details* (§14.2), sin secretos |
| `environment` | objeto | no | ADR 0032 §1: obligatoria con `kind = environment` y prohibida en los demás tipos; `{protected, variables}`, que rechaza claves desconocidas: `protected` (booleano) es la marca de esa versión y `variables` la lista de nombres, en el orden de *details* |

*Details*:

| Clave | Tipo | Obligatoria | Notas |
|---|---|---|---|
| `v` | entero | sí | `1` |
| `kind` | texto | sí | igual al del *overview* |
| `expires_at_ms` | entero | no | ADR 0056: exactamente igual que en el *overview*; ausente en un elemento permanente |
| `fields` | lista | no | campos, en orden de presentación |
| `fields[].id` | UUID (texto) | sí | único dentro del elemento |
| `fields[].name` | texto | sí | `[a-z0-9][a-z0-9_-]{0,63}`, único, sin forma de UUID; es el nombre del campo en `klav://` |
| `fields[].label` | texto | no | etiqueta para mostrar |
| `fields[].type` | texto | sí | `username`, `password`, `totp`, `file`, `text`, `concealed`, `url`, `email`, `phone`, `date`, `month_year` |
| `fields[].value` | texto | sí | `file`: UUID del adjunto; `totp`: URI `otpauth://totp/…` o secreto base32; `date`: `AAAA-MM-DD`; `month_year`: `AAAA-MM`; el resto, texto libre |
| `notes` | texto | no | notas seguras |
| `attachments` | lista | no | `{id, file_name, size, media_type?}` de cada adjunto (§10) |
| `passkey` | objeto | no | ADR 0020: solo con `kind = login`, como mucho una por elemento; esquema en §14.2 |
| `password_record` | base64url | no | ADR 0022: blob `0x16` con las contraseñas anteriores y la pendiente (§7.3); los clientes lo conservan intacto al editar otros campos |
| `generated` | lista | no | ADR 0022: solo con `kind = generator_history`; entradas `{value, created_at, host?, saved_in?}`, `value` secreto |
| `preferences` | objeto | no | ADR 0032 §7 y ADR 0036 §3: solo con `kind = preferences`; `{developer?, proxy?}`, que rechaza claves desconocidas. Ver «Preferencias de la cuenta» en §7.3 |
| `variables` | lista | no | ADR 0032 §1: obligatoria con `kind = environment` (puede estar vacía) y prohibida en los demás tipos. Cada variable es `{name, value}` o `{name, ref}`, nunca las dos ni ninguna, y rechaza claves desconocidas. `name`: `[A-Za-z_][A-Za-z0-9_]{0,127}`, único y **distingue mayúsculas**; `value`: secreto, como un campo `concealed`; `ref`: una referencia `klav://` con los cuatro segmentos como UUID (bóveda, proyecto, elemento y campo), a un elemento que no es un entorno. Hasta 512 variables |

Los tipos `password`, `totp` y `concealed` son secretos: el núcleo los guarda en memoria como `SecretValue` y nunca los incluye en el *overview*. Al reconstruir un elemento, el cliente comprueba que `kind` y `username` del *overview* coincidan con lo que se deriva de *details*; si no, lo rechaza (`SectionMismatch`). La misma comprobación vale para el resumen `passkey` del *overview* frente a la `passkey` de *details* (ADR 0020) y para `expires_at_ms`, que tiene que ser idéntico en las dos secciones o estar ausente en las dos (ADR 0056).

**Entornos** (`kind = environment`, ADR [0032](decisiones/0032-entornos-por-repositorio.md) §1). Un elemento por proyecto y entorno (`development`, `staging`, `production`):

- `environment.variables` del *overview* es exactamente la lista de nombres de `variables` de *details*, en el mismo orden; si no, `SectionMismatch`.
- Un entorno no lleva `urls`, `fields`, `attachments`, `passkey` ni `password_record`.
- Los valores (`value`) son secretos y nunca van en el *overview*; las referencias (`ref`) tampoco.
- Una referencia no apunta a un entorno, tampoco al propio: no hay cadenas ni ciclos. El elemento solo no lo sabe; lo comprueba quien conoce el tipo del destino (`Environment::check_references`).
- En una referencia a un entorno, el cuarto segmento es el nombre de una variable y distingue mayúsculas (`klav://Trabajo/acme-api/production/STRIPE_KEY`); en los demás tipos sigue siendo un campo. Al analizar una referencia, el cuarto segmento puede ser un nombre de campo o de variable; `resolve_variable` y `resolve_field` lo resuelven según el tipo.
- **La marca efectiva** (`effective_protected`, ADR 0032 §3): cuenta la `protected` de la última versión que escribió la persona. Sin versión de la persona, el entorno está protegido si alguna versión tiene la marca o se llama `production` o `prod` (sin distinguir mayúsculas ASCII); sin ninguna versión, también.
- **El conjunto protegido** (`protected_set`, ADR 0032 §3.1): para cada entorno se toma su última versión escrita por la persona; si tiene `protected`, el elemento de destino de cada `ref` entra en el conjunto. Las versiones de un agente no cuentan, y un entorno que solo escribieron agentes no añade nada.
- Vectores en [`docs/vectores/entorno.json`](vectores/entorno.json).

**Bases de datos** (`kind = database`, ADR [0054](decisiones/0054-database-items.md) §1). El *overview* sigue en `v: 1` y no añade claves: lleva `kind`, `title`, `username` cuando el campo `username` no está vacío, `tags` y `urls` vacía. Nunca lleva el host, el puerto, la base, el motor ni el modo SSL, y los campos `url` (`concealed`) y `password` (`password`) son secretos (T312). La plantilla de *details* tiene, en este orden, `url` (`Connection URL`, `concealed`), `engine` (`Engine`, `text`), `host` (`Host`, `text`), `port` (`Port`, `text`), `database` (`Database`, `text`), `username` (`Username`, `username`), `password` (`Password`, `password`) y `ssl_mode` (`SSL mode`, `text`). Una URL en el *overview* se rechaza, para que ningún autocompletado de navegador coincida con una base de datos (T313). `klav_core::model::database` analiza y compone la URL de conexión como metadato puro: reconoce `postgres`/`postgresql`, `mysql`/`mariadb`, `redis`/`rediss`, `mongodb`/`mongodb+srv`, `clickhouse`, `libsql` y `mssql`/`sqlserver`; decodifica usuario, contraseña y base; conserva la URL canónica aparte, byte a byte, con sus parámetros; y rechaza caracteres ocultos o de control y metadatos excesivos (T317). Vectores en [`docs/vectores/elemento.json`](vectores/elemento.json).

**Tipo desconocido.** Si el JSON no se lee y su `kind` es un texto que este cliente no conoce, el error es `UnknownKind` («unknown item kind; update Klav»), no «does not decrypt»: lo escribió un cliente más nuevo, no es una manipulación. El elemento se salta igual, y este cliente no puede editarlo ni sobrescribirlo.

### 7.2 Metadatos de bóvedas y proyectos (`kind = 0x12, 0x13`)

Los nombres de las bóvedas y los proyectos (los que usan las referencias `klav://`) van cifrados en el campo `meta` de la API. Sobre de §3.1 con:

| `kind` | Llave | AAD |
|---|---|---|
| `0x12` | bóveda | `header ‖ tuple("klav/v1/vault/meta", account_id, vault_id, u64_be(version))` |
| `0x13` | proyecto | `header ‖ tuple("klav/v1/project/meta", account_id, vault_id, project_id, u64_be(version))` |

- `account_id` es la cuenta dueña de la bóveda y `version` la versión de la bóveda o del proyecto (empieza en 1 y sube con cada `PUT`), igual que en los elementos (§7).
- Los metadatos de un proyecto usan la llave **del proyecto**: un agente con un *grant* de proyecto puede leer su nombre sin tener la llave de la bóveda.
- Texto en claro: JSON UTF-8 que rechaza claves desconocidas.

| Clave | Tipo | Obligatoria | Notas |
|---|---|---|---|
| `v` | entero | sí | `1` |
| `name` | texto | sí | 1–64 caracteres, sin caracteres de control, sin `/`, sin espacios a los lados y sin forma de UUID |
| `description` | texto | no | hasta 1024 caracteres |
| `repos` | lista de texto | no | ADR 0032 §2: solo en un proyecto, los repositorios enlazados, normalizados a `host/dueño/repo` (minúsculas, sin esquema, usuario, contraseña, puerto, `.git` ni `/` final; las rutas con grupos van enteras). Hasta 32, sin repetir, cada uno hasta 256 bytes. Vacía no se escribe: los metadatos sin enlaces no cambian. Un lector anterior la rechaza y salta el proyecto entero (ADR 0032 §2, «los lectores primero») |

### 7.3 Registro de contraseñas (`kind = 0x16`)

> ADR [0022](decisiones/0022-generador-historial-y-cambio-asistido.md) §3. Implementado en `klav-core` (`crypto::record`, `model::record`), con vectores en [`docs/vectores/registro.json`](vectores/registro.json).

Sobre de §3.1 con la **llave de bóveda**, como `0x15`, para que un agente que recibe los *details* no pueda leer las contraseñas anteriores:

```
AAD       = 0x01 ‖ 0x16 ‖ tuple("klav/v1/item/password-record", account_id(16), vault_id(16), item_id(16))
plaintext = JSON UTF-8 {v: 1 | 2, history: [{field, value, from_ms, to_ms, unconfirmed?}], pending?: {field, value, created_at_ms, task_id?, rotation_id?}}
blob      = 0x01 ‖ 0x16 ‖ nonce(24) ‖ ct(n + 16)
```

- `field` es el `name` de un campo de tipo `password` o `concealed`; como mucho 100 entradas por campo, se descarta la más vieja.
- `pending` es la contraseña nueva de un cambio asistido aún sin confirmar (ADR 0022 §5). `klavd` la escribe antes de tocar la página; `rotation_id` es el ID del cambio en el servidor (`RotationInfo::id`), para que el `confirm` o `cancel` del agente solo cierre su propio cambio.
- **Versión 2** (cambio asistido): añade `unconfirmed: true` en una entrada del historial (una contraseña generada que nadie confirmó: el `cancel` del agente, «Mantener la actual», o una pendiente reemplazada por otro cambio; `from_ms` es su `created_at_ms` y `to_ms` el momento en que se descartó) y `rotation_id` en `pending`. Un registro sin ninguna de las dos claves se escribe como `v: 1`, byte a byte igual que antes. Los lectores aceptan `1` y `2` y rechazan otra versión, y también un `v: 1` con claves de la versión 2.
- Confirmar: la pendiente pasa al campo y el valor que reemplaza entra al historial con `to_ms` = ahora, como cualquier edición.
- La versión del elemento **no** va en el AAD: el registro se copia tal cual entre versiones cuando no cambia. Lo reescribe solo un cliente de la persona, con `PasswordRecord::note_changes` de `klav-core` (el elemento antes y después de la edición), nunca cada interfaz por su cuenta. Consecuencia aceptada (modelo de amenazas, riesgo 27, T97): un servidor puede servir el registro de otra versión del mismo elemento, nunca el de otro elemento. Si un agente cambió la contraseña, el cliente de la persona reconstruye el registro desde las versiones del servidor en su siguiente edición.
- `from_ms` es opcional: falta cuando no se sabe desde cuándo valía (un valor anterior al registro cuyas versiones ya borró el servidor).
- `history` va de la más vieja a la más nueva.

**Proyecto de sistema.** El historial del generador (`kind = generator_history`, ADR 0022 §2) vive en un proyecto de la bóveda personal con un ID fijo, derivado del de la bóveda, para que cualquier cliente lo reconozca sin leer su nombre y nunca lo meta en un grant:

```
project_id = SHA-256(tuple("klav/v1/id/system-project", vault_id(16)))[0..16], con la versión de UUID 8 (byte 6 = 0x8·) y la variante de RFC 9562 (byte 8 = 0b10······)
```

Los vectores están en `registro.json`: `password-record` (versión 1), `password-record-rotation` (versión 2, con una entrada no confirmada y una pendiente con `rotation_id`) y `system-project`.

**Preferencias de la cuenta** (ADR 0032 §7, ADR 0036 §3). Un elemento de sistema `kind = preferences`, título `Preferences`, en el proyecto de sistema de una bóveda de la cuenta (la por defecto al crearlo), sin campos. Sus *details* llevan `preferences`:

| Clave | Tipo | Obligatoria | Notas |
|---|---|---|---|
| `developer` | booleano | no | El interruptor «Desarrollo» (ADR 0032 §7). Sin la clave, encendido |
| `proxy` | objeto | no | `{mode, agent_id?}`. Sin la clave, `mode = none` |
| `proxy.mode` | texto | sí | `none`, `own` o `klav` |
| `proxy.agent_id` | UUID (texto) | con `own` | el agente que es el proxy propio; con `none` o `klav` no va |

- **Sin el elemento, valen los valores por defecto,** y un cliente solo escribe las claves que eligió la persona: crear el elemento para el proxy no escribe `developer`.
- **`klav`** es el proxy alojado y atestado (ADR 0036 §12), que no existe todavía: los clientes lo leen, lo tratan como no disponible y nunca lo escriben.
- **Leer falla cerrado.** Solo cuentan los elementos de las bóvedas de la propia cuenta. Si el proyecto de sistema de una de ellas tiene un elemento que este dispositivo no abre, o un elemento `preferences` escrito por un agente, leer las preferencias es un error, nunca «sin preferencias» (que se leería como «sin proxy»). De un elemento escrito por un agente no se usa nada: la lista de sandboxes lo marca (`security`, [klavd.md](klavd.md) `sandbox_list_flagged`) en vez de fallar, y solo `klav proxy use`, tras la presencia, lo reescribe con un cuerpo nuevo que lleva solo `proxy` (sin `developer`), sin usar ni conservar nada del contenido del agente. Reescribirlo sí descifra la versión actual, como toda actualización de un elemento, y la sincronización descifra su *overview*; nada de eso pasa al cuerpo nuevo. Dos dispositivos que lo crearon a la vez dejan dos: se leen los dos y, si no coinciden en `proxy`, es un error hasta que se vuelva a escribir el ajuste, que se escribe igual en todos; cada uno conserva sus demás claves.
- Un cliente anterior a esta versión no conoce el tipo y se salta el elemento con un aviso de que no se descifra (como un tipo desconocido cualquiera). No usa el ajuste, y por defecto no hay proxy.
- Ningún formato binario cambia, así que no hay vector: es una clave más del JSON de *details* (§7.1), como `generated`.

### 7.4 Elementos temporales (`expires_at_ms`, ADR 0056)

> ADR [0056](decisiones/0056-temporary-credentials.md). La capa 1 está implementada en `klav-core` (`model::expiry` y `model::item`), con vectores en [`docs/vectores/temporales.json`](vectores/temporales.json). Las capas de servidor, sincronización, clientes e interfaz están pendientes.

Un elemento temporal lleva `expires_at_ms` (Unix en milisegundos, entero con signo como los demás tiempos del modelo) en el JSON cifrado del *overview* y en el de *details*. Un elemento permanente **omite** la clave en las dos: `expires_at_ms` nunca se escribe como `null`. Con esa omisión, todos los elementos y vectores anteriores quedan byte a byte iguales; no cambian el encabezado, el `kind`, las etiquetas, el AAD ni la envoltura de llaves.

La clave está en las dos secciones por dos motivos distintos: el *overview* permite listar y contar el tiempo sin abrir secretos, y *details* liga la caducidad al valor que se va a usar. Las dos copias son autenticadas por el AEAD de su sección y deben ser exactamente iguales; una diferencia es `SectionMismatch`. Como el esquema rechaza claves desconocidas, un cliente anterior a este ADR no convierte por accidente un elemento temporal en permanente: lo rechaza o lo salta como un elemento que no entiende. Los elementos permanentes anteriores sí se leen sin cambio.

La caducidad se cumple con el reloj del dispositivo y sin conexión:

```
expirado(now_ms, expires_at_ms) <=> now_ms >= expires_at_ms
```

El límite es inclusivo: en el mismo milisegundo ya no se lee, rellena, inyecta, resuelve ni usa por proxy. Los ayudantes de `klav-core` son puros y reciben `now_ms`; ninguno acepta una hora del servidor como sustituto del reloj local.

Al crear o cambiar una caducidad, `validate_item_expiry(expires_at_ms, now_ms)` exige que sea futura y que la vida quede entre 1 minuto y 365 días, ambos incluidos. `parse_ttl_ms` acepta uno o más componentes `<número><unidad>` con unidades `s`, `m`, `h` y `d` (`30m`, `1h`, `8h`, `24h`, `7d`, `1d12h`) y aplica ese mismo rango. Un elemento ya guardado puede quedar caducado con el paso del tiempo: esa validación es de creación/edición, no una condición para descifrar y poder purgarlo.

La capa 2 añadirá una columna `expires_at` en claro en la fila del elemento para que el servidor pueda purgar aunque ningún dispositivo esté conectado. Esa columna no es evidencia de seguridad: el cliente compara su valor exactamente con el `expires_at_ms` autenticado (`NULL` frente a ausente). Una caducidad quitada, cambiada o alargada por el servidor, o una caducidad inventada para un elemento permanente, es una inconsistencia y el elemento queda fuera de uso para secretos. El servidor solo ve esta metadata en elementos temporales; en permanentes la columna es `NULL`. Servir una versión vieja del elemento con otra caducidad (o sin ella) es el *rollback* ya cubierto por las versiones monótonas y las marcas de agua; la caducidad no sustituye esa defensa ni la columna en claro puede mandar sobre ella.

Los vectores de `temporales.json` fijan los TTL aceptados y rechazados, los límites de validación, el límite inclusivo de caducidad, la comparación servidor/autenticado y dos cifrados completos del mismo elemento API key (temporal y permanente). El permanente demuestra que la clave se omite limpiamente; el temporal demuestra que queda autenticada en el cifrado de las dos secciones.

## 8. Compartir llaves con HPKE (`kind = 0x20, 0x21, 0x23`)

### 8.1 Suite
| Componente | Valor | Identificador RFC 9180 |
|---|---|---|
| KEM | DHKEM(X25519, HKDF-SHA256) | `0x0020` |
| KDF | HKDF-SHA256 | `0x0001` |
| AEAD | ChaCha20-Poly1305 | `0x0003` |
| Modo | `base` (`mode_base = 0x00`) | — |

La implementación se valida contra el vector oficial RFC 9180 A.2.1 (`docs/vectores/hpke-rfc9180.json`). La autenticidad de quien comparte no viene de HPKE (modo `base`). Viene de la firma Ed25519 del grant (§13.4), de la firma de la cuenta sobre su llave de bóveda (§8.3) y de la sesión autenticada con el servidor.

### 8.2 Formato
```
(enc, ct) = SealBase(pkR = x25519_pk del receptor, info, aad = header, pt = llave(32))
blob      = header(2) ‖ enc(32) ‖ ct(32 + 16)                                    (82 bytes)
```

| `kind` | Llave | `info` |
|---|---|---|
| `0x20` | bóveda | `tuple("klav/v1/share/vault-key", account_id, vault_id, fingerprint_receptor)` |
| `0x21` | proyecto | `tuple("klav/v1/share/project-key", account_id, vault_id, project_id, fingerprint_receptor)` |
| `0x23` | elemento | `tuple("klav/v1/share/item-key", account_id, vault_id, project_id, item_id, fingerprint_receptor)` |

- `account_id` es la cuenta dueña de la bóveda.
- `fingerprint_receptor` (§6.2) liga el blob a la identidad completa del receptor, incluida su llave de firma. El receptor calcula el `info` con su propia huella.
- HPKE de un solo disparo (*single-shot*): un blob por receptor y por llave, sin reutilizar contextos.
- El `0x23` lleva la llave de **un** elemento (ADR 0036 §2): el `info` incluye `project_id` e `item_id`, así que el blob no abre como llave de proyecto ni para otro elemento. La llave de un elemento no cambia al rotar su proyecto (§5.2); cambia cuando se revoca un grant que la compartía (§13.4).

### 8.3 Firma de la llave de bóveda

HPKE solo prueba que el blob `0x20` se cifró **para** la identidad de la cuenta, y esa identidad pública la conoce el servidor. Para que el servidor no pueda fabricar una llave de bóveda que el cliente use como propia, la cuenta dueña firma su blob (ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §1):

```
mensaje = tuple("klav/v1/sig/vault-key", account_id(16), vault_id(16), shared_key(82))
firma   = Ed25519(identidad de la cuenta dueña, mensaje)                        (64 bytes, §9)
```

- `shared_key` son los bytes exactos del blob `0x20` (con su encabezado). Como su `info` ya lleva la huella del destinatario (§8.2), la firma también liga a quién va la llave.
- `account_id` es el de la cuenta dueña, el mismo del AAD de todo lo que hay dentro de la bóveda. El cliente arma el contexto con el `account_id` de su sesión, nunca con el `owner_account_id` que manda el servidor, y rechaza una bóveda cuyo dueño no sea su cuenta.
- El mensaje no lleva la versión de la bóveda: `version` es la de los metadatos (cambia con cada cambio de nombre), la llave de un miembro no cambia y el retroceso de los metadatos ya lo cubre su AAD (§7.2). Si algún día la llave de bóveda rota, se añadirá un número de generación o una etiqueta nueva.
- El cliente verifica la firma con la identidad de **su propia cuenta** (la que tiene sellada con la KEK, §6.3), no con una que le dé el servidor. Una bóveda cuya firma no verifica no se usa.
- Las bóvedas creadas antes de esta firma se firman una vez por dispositivo (TOFU), con las reglas del ADR 0030 §1: si la caché sellada del dispositivo ya tenía la bóveda, el `shared_key` listado debe ser el de la caché byte a byte; después, una versión sin firma se rechaza siempre.
- Vector: `llave-de-boveda.json` (§11).

**La envoltura del dueño (`0x09`, §5.3)** se firma con su generación y con una etiqueta v2, como anunciaba el tercer punto (ADR 0057 §2):

```
mensaje = tuple("klav/v2/sig/vault-key", account_id(16), vault_id(16), u32_be(generation), wrapped_key(74))
firma   = Ed25519(identidad de la cuenta dueña, mensaje)                        (64 bytes, §9)
```

- `wrapped_key` son los 74 bytes exactos del blob `0x09`. Antes de firmar o de verificar se rechaza otra versión (`UnsupportedVersion`), otro tipo u otra longitud.
- Se verifica como la de arriba, con la identidad de la propia cuenta y el `account_id` de la sesión, y en modo estricto.
- Sin TOFU: un `0x09` sin firma, o cuya firma no verifica en la generación que se lista, no se usa nunca.
- El cliente guarda la generación más alta que aceptó para cada bóveda y el SHA-256 de los 74 bytes exactos de la envoltura que aceptó en ella (`vault-keys.bin`, §12.2, capa 11). Una generación menor, **otra envoltura en la misma generación** (otro SHA-256, aunque su firma verifique), o un `0x20`, para esa bóveda hace fallar la sincronización como *rollback* (`ClientError::Rollback`, como en T7) y la caché no cambia; un `0x20` que trae `shared_key_generation` se rechaza por incoherente. Cada sincronización relee el archivo, y al desbloquear los `0x09` que verifican en la caché sellada suben el piso y se vuelven a escribir, así que perder o dañar `vault-keys.bin` no lo baja. Como en T7, un dispositivo que nunca vio la bóveda no puede detectar un *rollback* coherente antes de su primera sincronización.
- En la etapa A el `0x09` viaja junto al `0x20`, en `owner_wrap` (generación y firma incluidas), y se verifica igual. Una vez fijada su generación, la misma bóveda con el `0x20` solo (sin `owner_wrap`) es un *rollback*, igual que un `0x20` en el `shared_key` tras un `0x09`. Un `shared_key` `0x09` con otro `owner_wrap` al lado, o un `0x20` con `shared_key_generation` y `owner_wrap`, se rechazan por incoherentes. El `0x20` que queda al lado es el que leen los dispositivos anteriores: una firma suya que no verifica, o que el servidor quite después de que el dispositivo la vio, se rechaza aunque haya envoltura. Un `0x20` sin firma junto a la envoltura no lo escribe ningún cliente honesto (solo se envuelve un `0x20` firmado): el dispositivo abre la bóveda con el `0x09`, avisa y no lo firma nunca, ni en la pasada de firma, porque le daría a los dispositivos anteriores, con la firma de la cuenta, una llave que pudo elegir el servidor (T335).
- Dos dispositivos que rotan a la vez escribirían la misma generación con llaves distintas: el servidor compara y cambia la generación (y la revisión de la bóveda) de forma atómica, así que uno gana y el otro recibe `409` (§17.11). Un servidor que aun así enseñe a un dispositivo otra envoltura en una generación que ya aceptó (un historial bifurcado, o la de quien perdió la carrera) choca con el SHA-256 fijado. En la etapa A el servidor acepta una sola envoltura por bóveda, y solo en la generación `1`: la misma otra vez no cambia nada, cualquier otra es `409` y una de otra generación es `400`, para que nadie deje una bóveda en `2^32 − 1` antes de las rotaciones de la etapa B.
- Vector: `vault-key-wrap.json` (§11).

## 9. Firmas

```
mensaje = tuple(label, campo1, …, campoN)        label empieza con "klav/v1/sig/" (o "klav/v2/sig/", §17.5) y no es solo el prefijo
firma   = Ed25519-Sign(ed25519_seed, mensaje)    (64 bytes: R ‖ S)
```

- Verificación **estricta** (`verify_strict` de `ed25519-dalek`): rechaza firmas maleables (S no canónico) y llaves de orden pequeño.
- Ninguna etiqueta de AEAD, HKDF, HPKE o resumen empieza con `klav/v1/sig/` ni con `klav/v2/sig/`, así que una firma no puede reinterpretarse como otra construcción.
- Las etiquetas concretas de cada objeto firmado se definen en la sección que lo introduce: la llave de bóveda (§8.3) y las peticiones de agentes, grants, aprobaciones, revocaciones, tareas y pausas (§13).

## 10. Adjuntos con STREAM (`kind = 0x30`)

Construcción STREAM (Hoang, Reyhanitabar, Rogaway, Vizár, *Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance*, 2015) en la variante `StreamBE32` de RustCrypto `aead-stream`, sobre XChaCha20-Poly1305 y con la llave de adjunto.

```
header  = 0x01 ‖ 0x30 ‖ u32_be(chunk_size) ‖ nonce_prefix(19)                    (25 bytes)
nonce_i = nonce_prefix(19) ‖ u32_be(i) ‖ last(1)          last = 0x01 en el último bloque, 0x00 en los demás
AAD     = header(25) ‖ tuple("klav/v1/attachment", account_id, vault_id, project_id, item_id, attachment_id)
bloque_i = XChaCha20-Poly1305-Encrypt(llave_adjunto, nonce_i, trozo_i, AAD)     (|trozo_i| + 16 bytes)
blob    = header ‖ bloque_0 ‖ bloque_1 ‖ … ‖ bloque_k
```

- `nonce_prefix`: 19 bytes aleatorios por adjunto. `i` empieza en 0.
- `chunk_size` por defecto: 65 536 bytes (64 KiB). El lector acepta valores en `[64, 1 048 576]`.
- Todos los trozos salvo el último tienen exactamente `chunk_size` bytes. El último tiene entre 1 y `chunk_size` bytes y se sella con `last = 0x01`. Un adjunto vacío produce un único bloque final de 16 bytes. Si el tamaño es múltiplo exacto de `chunk_size`, el último trozo completo es el final (no se añade un bloque vacío).
- Al leer, el cuerpo se corta en segmentos de `chunk_size + 16` bytes. El último segmento (que puede ser más corto, pero de al menos 16 bytes) se abre con `last = 0x01` y los demás con `last = 0x00`. Así se detectan reordenamientos, bloques eliminados o añadidos y truncamientos.
- Máximo: 2³² − 1 bloques (≈ 256 TiB con el tamaño por defecto).
- El descifrado por flujo entrega texto en claro bloque por bloque. Si al final devuelve error, el llamador **debe descartar** todo lo escrito.

## 11. Vectores de prueba

Están en [`docs/vectores/`](vectores/), uno por formato, en JSON (campos binarios en hexadecimal). Cada caso trae entradas (llaves, IDs, nonces, textos en claro) y salidas (AAD calculado, blob, etc.). La prueba `crypto::vectors::vectors_match_spec` de `klav-core` recalcula todas las salidas a partir de las entradas, abre o verifica cada blob guardado y, en el caso de HPKE, lo compara con los valores publicados en RFC 9180. Los nonces y la aleatoriedad de HPKE son fijos solo en estos vectores. En producción siempre vienen del CSPRNG.

| Archivo | Formato |
|---|---|
| `secret-key.json` | Secret Key: checksum y texto (§4.2) |
| `kdf.json` | KDF con parámetros reducidos, con NFKD y con parámetros de producción, incluida la entrada de OPAQUE (§4.3, §4.4) |
| `identidad.json` | identidad, huella y llaves privadas selladas (§6) |
| `envoltura.json` | llaves de proyecto, elemento y adjunto envueltas (§5.2) |
| `elemento.json` | secciones *overview* y *details* (§7) |
| `temporales.json` | elementos temporales (ADR 0056): TTL, validación y límites de caducidad, consistencia servidor/autenticado y cifrado autenticado de *overview* y *details*, con la clave omitida en el elemento permanente (§7.4) |
| `entorno.json` | entornos (ADR 0032): *overview* y *details* de un entorno con un valor y una referencia, documentos que hay que rechazar (variable repetida, valor y referencia a la vez, referencia a otro entorno, referencia por nombre, listas que no coinciden) y el conjunto protegido a partir de versiones de la persona y de agentes (§7.1) |
| `compartir.json` | llaves de bóveda y de proyecto con HPKE (§8) |
| `dispositivo.json` | ofertas de enlace de dispositivo A/B y su texto `KD1-…`, `link_id` y `server_hash`, las 6 palabras, la firma `device-link` y paquetes HPKE aceptados; también un paquete con otro `link_id` y uno vencido que hay que rechazar (§16) |
| `item-grant.json` | llave de un elemento con HPKE (`0x23`, §8.2), y un `GrantPayload` `v: 2` que la lleva, con su mensaje y la firma de la cuenta (§13.4) |
| `sandbox-grant.json` | dos `GrantPayload` `v: 3` (§13.4): el del proxy, con un emisor en `issuers`, y el del emisor, con `sandbox` y sin proyectos; y el `v: 6` del proxy, cuyo emisor lleva `secret_requests` (ADR 0053). Cada uno con su mensaje y la firma de la cuenta |
| `llave-de-boveda.json` | blob `0x20`, mensaje y firma de la cuenta dueña sobre su llave de bóveda (§8.3) |
| `vault-key-wrap.json` | la llave de bóveda del dueño envuelta (`0x09`, §5.3) en las generaciones 0 y 1: la llave de envoltura de la cuenta, el AAD, el blob de 74 bytes y la firma `klav/v2/sig/vault-key` (§8.3); y lo que hay que rechazar: otra generación, cuenta o bóveda, otro tipo, la versión 2, un byte cambiado en el nonce, el texto cifrado o el tag, un blob truncado y la firma leída como una v1 |
| `hpke-rfc9180.json` | vector oficial RFC 9180 A.2.1 (§8.1) |
| `adjunto.json` | adjuntos de 0, 64 y 150 bytes con `chunk_size = 64` (§10) |
| `firma.json` | firma con separación de dominio (§9) |
| `metadatos.json` | metadatos de bóveda y de proyecto (§7.2) |
| `local.json` | llave local, identidad local y datos locales (§12.2) |
| `llavero.json` | llave local envuelta por el almacén de la plataforma (§12.3) |
| `sandbox-events.json` | las tres peticiones firmadas del proxy para la vida de un sandbox (`sandbox.issued`, `sandbox.claimed`, `sandbox.revoked`, §13.7): el cuerpo, su mensaje de §13.3 y la firma, y el resumen de la llave del canal (§13.10) |
| `sandbox-revoke.json` | la revocación de sandboxes por la persona, firmada por la cuenta: un sandbox y `all`, con su mensaje y su firma (§13.11) |
| `sandbox-heartbeat.json` | las dos peticiones firmadas del proxy para su almacén: `sandbox.store_reset` y el latido, con la misma época; el cuerpo, su mensaje de §13.3 y la firma (§13.12) |
| `sandbox.json` | paquete de un sandbox (`ksb1_`), su SPKI y la huella fijada del proxy, el resumen del secreto y paquetes que hay que rechazar (§13.10) |
| `agentes.json` | código de emparejamiento, llave privada de agente (`0x07`), nombres del grant (`0x14`), firmas de peticiones, grants, aprobaciones y revocaciones, la cadena de la bitácora con su cabeza firmada, la solicitud, la decisión, la negativa y el fin de una tarea, y las pausas y la reanudación (§13) |
| `passkey.json` | llave privada de una passkey sellada (`0x15`), su llave pública (SEC1 y SPKI), una firma ES256 determinista, y un registro y una aserción de Klav (COSE, `authData`, `attestationObject` y `clientDataJSON`) (§14) |
| `webauthn-l3.json` | vector oficial de WebAuthn nivel 3, «ES256 Credential with No Attestation», transcrito del texto: con la misma llave, AAGUID, `credential_id` y banderas, `klav-core` produce el mismo `attestationObject`, el mismo `authenticatorData`, el mismo `clientDataJSON` de la aserción y la misma firma (RFC 6979) (§14) |
| `invite.json` | códigos de invitación: escritura canónica, otras escrituras que dan los mismos bytes (minúsculas, sin prefijo ni guiones, con espacios, con `I`/`L`/`O`), resumen, y códigos que hay que rechazar (§4.7) |
| `mcp-gateway.json` | la pasarela MCP: tokens de cliente local (`klc1_`) con su resumen y tokens que hay que rechazar, el resumen de los argumentos (también reordenados y ausentes), la coincidencia de los patrones de herramienta con patrones inválidos, y la evaluación de una llamada con herramienta (§13.4, §13.16) |
| `tunnel-grant.json` | los túneles WebSocket: hosts de túnel con su `base` y con qué coinciden, hosts que hay que rechazar, la evaluación de un *handshake* (`upgrade`) contra una política con regla de túnel, y un `GrantPayload` `v: 5` con un perfil con `tunnel`, su mensaje y la firma de la cuenta (§13.4) |
| `oauth-proxy.json` | los perfiles OAuth2 y llamadores de orquestador (ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md)): `ItemKind::OAuth` como `"oauth"` (nunca `"o_auth"`) y sin `urls`, el blob `0x17` con su AAD exacta y rechazo al cambiar cada campo, la firma `caller-attach`, el vector PKCE S256 del apéndice B de RFC 7636 y un `GrantPayload` `v: 8` firmado con perfiles `token_bridge` aceptados (`verify-full` y `pinned-spki`) y payloads que `klav-proto` debe rechazar, cada uno con el error por el que lo rechaza (§3.2, §13.4, §13.21) |
| `bridge.json` | los puentes privados (ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md)): nombres de destino y el resumen `klav/v1/bridge/targets` (con listas que hay que rechazar), referencias `"<bridge_id_hex>/<destino>"` aceptadas y rechazadas, `BridgeTls` aceptados y rechazados, la firma `bridge-attach` con su mensaje, su cuerpo JSON y cada campo alterado, el descriptor `kbr1_` y descriptores que hay que rechazar, la firma `release-checksums` con etiquetas de versión rechazadas, el MAC `targets-mac` del `targets.json` de un puente, el aislamiento bidireccional de `bridge_targets` en la política (con políticas que `check_proxy` rechaza), un `GrantPayload` `v: 7` firmado con payloads que `klav-proto` debe rechazar, cada uno con el error por el que lo rechaza, el grant sin llaves del propio puente (`bridge`, con y sin proxy; rechazados con `v: 6`, un elemento, una regla o él mismo como proxy), y Postgres por un puente (`verify-full`, `pinned-spki` y `none` aceptados; `pinned-spki` antes de `v: 7` o fuera de `bridge`, un pin inválido, texto en claro y un transporte `bridge` junto a un `bridge` HTTP rechazados) (§13.4, §13.19, §13.20) |
| `pg-proxy.json` | el proxy de Postgres: el intercambio SCRAM-SHA-256 de RFC 7677 §3 transcrito del RFC, un SCRAM-SHA-256-PLUS de Klav con `tls-server-end-point`, SASLprep y 600 000 iteraciones, el tope de iteraciones (cuentas aceptadas y rechazadas), resúmenes `pg_sql` (consulta simple, NULL frente a vacío, un formato para todos), una sentencia sellada (`0x29`) que se abre y recalcula su `pg_sql`, y la evaluación de las clases SQL (§13.4, §13.17). Los casos SCRAM se comprueban solo con `--features pg-scram` |
| `sql-guard.json` | el clasificador SQL del proxy de Postgres (capa B, ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §9.4): textos de sentencias con su clase, sus verbos, su número de sentencias y si tocan un ajuste fijado o control de transacciones, más las listas del clasificador (funciones permitidas de `pg_catalog`, excluidas y palabras clave). No es criptografía: lo comprueban `klav-proxy` y, contra PostgreSQL real, la tarea `test (postgres)` (§13.17) |
| `nitro-attestation.json` | atestación de Nitro (ADR 0051): la raíz fijada, un documento real de un enclave en modo *debug* y otro del enclave de Klav, una cadena sintética con un documento que verifica y documentos mutados que hay que rechazar, las llaves por cuenta, el vínculo, la inscripción y el `info` del traspaso (§15). Solo con `--features nitro-attestation` |
| `enclave-manifest.json` | manifiesto de los enclaves (ADR 0051): el mensaje firmado, manifiestos que se aceptan y que se rechazan, con llaves de prueba (§15.5). Solo con `--features nitro-attestation` |
| `hosted-proxy-registration.json` | la marca de la llave de servicio del proxy alojado sobre el registro de un agente, como la comprueba el servidor con su llave pública Ed25519, en dos generaciones, y una marca de otra generación que hay que rechazar (§15.8). Sin feature: corre con `cargo test -p klav-core` |
| `totp.json` | vectores oficiales de RFC 6238 (TOTP, SHA-1/256/512) y RFC 4226 (HOTP), transcritos de los RFC |
| `pqc-v2-framing.json` | los formatos v2 del ADR 0057 sin X-Wing (§17), con `format_version: 2`: `UnsupportedVersion` de los lectores v1 ante blobs v2 de cada tipo que cambia (con sus tamaños del ADR), ante una versión futura y ante blobs demasiado cortos; la semilla X-Wing; la identidad pública v2 de 1250 bytes con su huella y sus 6 palabras; la firma cruzada `klav/v2/sig/identity` con sus casos negativos; la oferta `KD2-` de modo A con su compromiso de `pk_N`; y el compromiso de 34 bytes del traspaso de Nitro |
| `device-link-v2.json` | el enlace de dispositivo en v2 (ADR 0057 §4.1, §17.6), con `format_version: 2` y llaves X-Wing reales: la oferta `KD2-` de modo A con su compromiso y la de modo B, las 6 palabras sobre el `pk_N` de 1216 bytes (`klav/v2/link/words`), la firma `klav/v2/sig/device-link` y el `0x22` sellado con su `info`, su tamaño y la reconstrucción fuera de `hpke`; y lo que hay que rechazar: otro `pk_N` (`DeviceLinkMismatch` en modo A; otras palabras y una firma que no verifica en los dos modos), otro `link_id`, otro servidor, un paquete vencido, las versiones 0, 1 y 3 de la oferta, un lector v1 ante el texto `KD2-` y ante el blob v2, un texto `KD3-` y el blob alterado |
| `hpke-xwing.json` | la suite HPKE v2 del ADR 0057 con llaves X-Wing reales (§17.9), con `format_version: 2`: la llave X-Wing de una identidad desde su `kem_seed`, su identidad pública v2 de 1250 bytes y la firma cruzada; dos vectores de la suite con el secreto compartido, `key` y `base_nonce` del calendario de RFC 9180; una mitad X25519 no contributiva en `enc`, que el X-Wing que la acepta abre y `XWingRejectNonContrib` rechaza al desencapsular, y llaves de destinatario con la mitad X25519 de orden pequeño, que sellar rechaza; y los sobres v2 `0x21`, `0x23`, `0x22`, `0x25`, `0x28` y `0x29` (§17.10), con su `info`, su tamaño, el encabezado como AAD y las respuestas a un byte cambiado, otro destinatario, otro contexto, otro tipo y otra versión. La prueba rehace cada blob fuera de `hpke` (el secreto de X-Wing, el calendario de RFC 9180 escrito con `hkdf` y ChaCha20-Poly1305 de `chacha20poly1305`), y `scripts/dev/xcheck-hpke-xwing.py` lo comprueba con código independiente (§17.9) |

Para regenerarlos tras un cambio **intencional** de formato: `KLAV_REGEN_VECTORS=1 cargo test -p klav-core --features pg-scram vectors` (sin la *feature*, `pg-proxy.json` no se reescribe, porque perdería las salidas del caso SCRAM-SHA-256-PLUS) y, para los dos de §15, `KLAV_REGEN_VECTORS=1 cargo test -p klav-core --features nitro-attestation nitro_vectors`.

## 12. Secretos en el dispositivo

### 12.1 Manejo de secretos en el código

- Las llaves, la contraseña, el Secret Key y las identidades viven en `secrecy::SecretBox` o `zeroize::Zeroizing` y se borran al soltarse. Ninguno de esos tipos implementa `Debug`, `Display` ni `Clone`; pruebas de compilación (`static_assertions`) lo comprueban.
- Los bytes de las llaves no salen de `klav-core`: el acceso está en un rasgo sellado y privado del crate.
- Los errores de descifrado son opacos (§3.1) para no dar oráculos.
- `mlock` (impedir que la memoria vaya a swap) queda pospuesto (ADR 0013): requiere `unsafe` o una dependencia nueva y no protege contra el atacante relevante (otro proceso del mismo usuario puede leer la memoria igualmente).

### 12.2 Llave local y datos del dispositivo (`kind = 0x40, 0x41`)

Cada dispositivo deriva de la KEK una **llave local**, ligada a la cuenta y al dispositivo (el `device_id` que asigna el servidor al iniciar sesión):

```
llave_local = HKDF-SHA256(salt = ∅, ikm = KEK,
                          info = tuple("klav/v1/kdf/local-key", account_id, device_id), L = 32)
```

Con ella se sellan, con el sobre de §3.1:

| `kind` | Contenido | AAD |
|---|---|---|
| `0x40` | `x25519_sk(32) ‖ ed25519_seed(32)` (como §6.3) | `header ‖ tuple("klav/v1/local/identity", account_id, device_id, public_identity(66))` |
| `0x41` | datos locales (JSON) | `header ‖ tuple("klav/v1/local/data", account_id, device_id, propósito)` |

- `propósito` separa los usos (`[a-z0-9-]{1,64}`): hoy `session` (tokens de sesión), `cache` (copia de la sincronización y *high-water marks*), `deletion` (lo que el dispositivo sabe del borrado de la cuenta, `deletion.bin`: `{v: 1, deletion: {requested_at, delete_at, device_id, device_name}, deleted}`, aparte de `cache` para que un cliente anterior, que rechaza campos desconocidos en la caché, la siga abriendo; ADR 0037 §3, enmienda A3), `audit` (la copia de la cadena de la bitácora que descargó el dispositivo, `audit-chain.bin`: `{v: 1, account_id, entries: [{seq, event, hash}]}`, con `event` y `hash` en base64url como en `GET /v1/audit`; ADR 0033 §8.4), `revocations` (los cambios de llave que este dispositivo debe y lo que firmó para cada agente, `revocations.bin`, formato abajo; aparte de `cache` por la misma razón que `deletion`; ADR 0033, enmienda del 2026-11-10, F4) `presence` y `passkey-window` (la configuración de presencia y la ventana de las passkeys de `klavd`, `presence.bin` y `passkey-window.bin`: `{v: 1, window}`, con `window` uno de `always`, `5m` o `unlocked`; se leen solo con `v == 1` exacto y sin otros campos, y un blob que no abre, de otra versión o de otro formato se lee como `always`; ADR 0041 §2.4, capa 2) y `sandbox-marks` (la marca de agua del latido de cada proxy, `sandbox-marks.bin`: `{v: 1, marks: [{proxy, store_epoch, epoch_seq, seq}]}`, una por proxy, bajo su época actual, con `epoch_seq` la posición en la cadena del `sandbox.store_reset` de esa época, y si dos épocas distintas empatan en `epoch_seq` se queda la marca guardada; aparte de `cache` por la misma razón; ADR 0036 E3.3, §13.12. Se lee solo con `v == 1` exacto y sin otros campos; un formato posterior conserva el propósito, el sobre y un `v` entero en el nivel de arriba). y `protection` (el conjunto protegido de ADR 0032 §3.1, `protection.bin`: lo que cada entorno protegido aporta al conjunto, los entornos vistos, lo que protegen los grants vigentes, las bóvedas sin leer y la última versión de la persona de cada entorno; aparte de `cache` por la misma razón que `deletion`; se lee solo con `v == 1` exacto; un archivo que existe y no abre se lee como desconocido: todo valor pide presencia y no se firma un grant que conserve permisos hasta la siguiente sincronización; ADR 0032 §3.1, capa 3) y `hosted-proxy` (lo que este dispositivo sabe del proxy alojado de Klav Cloud, `hosted-proxy.bin`: `{v: 1, highest_seq?, seed_epoch?, generation, agents}`, con `highest_seq` el `seq` más alto de un manifiesto que verificó (la marca de agua del ADR 0051 §2.4), `seed_epoch` el más alto de esos manifiestos, `generation` la más alta en la que inscribió un agente (un `reset` pide la siguiente; `use klav` pide la mayor entre ella y la que dice el enclave, y la siguiente si el agente de esa ya está revocado o no existe en el servidor) y `agents` cada agente alojado que inscribió, para que un grant a cualquiera de ellos se vuelva a verificar aunque las preferencias ya nombren otro; los valores solo suben y `agents` solo crece. Se lee con `v == 1` y sin otros campos; uno que no abre se lee vacío y la siguiente verificación lo escribe otra vez con un aviso de que se perdió la marca de agua, y uno con un `v` posterior se lee vacío y nunca se escribe; ADR 0051 §17, capa 5) y `vault-keys` (la generación más alta de la envoltura del dueño `0x09` que aceptó este dispositivo para cada bóveda y el SHA-256 de esa envoltura, `vault-keys.bin`: `{v: 2, vaults: [{vault, generation, digest?}]}`, con `digest` los 32 bytes en hexadecimal en minúsculas; el formato `1` de las capas 04–10, `{v: 1, vaults: [{vault, generation}]}`, se sigue leyendo, con cada entrada sin `digest` hasta que la envoltura de esa generación se vuelva a ver, y la siguiente escritura es `v: 2`; un `v: 1` con `digest`, o un `digest` que no son 32 bytes en hexadecimal, se lee como dañado; un cliente que solo conoce el formato `1` lee el `2` como posterior y nunca lo reescribe, así que no pierde los resúmenes; en una generación ya fijada sin `digest` se fija el primero que se vea, y uno fijado nunca se cambia; aparte de `cache` por la misma razón que `deletion`; `klav sync --reset-cache` conserva las generaciones y solo quita los `digest`, porque la persona vuelve a confiar en el estado del servidor (uno restaurado de una copia puede tener otra envoltura firmada en la misma generación); los valores solo suben, se escriben después de guardar la caché y se releen en cada sincronización. Al desbloquear, los `0x09` de la caché sellada que verifican suben el piso y se escriben en el archivo: uno que falta mientras la caché guarda `0x09`, o uno que no abre, se reconstruye así, con un aviso; uno con un `v` posterior se lee vacío, nunca se escribe y el piso sale solo de la caché; ADR 0057 §2, capas 04 y 11) y `pqc-cutover` (lo que este dispositivo aún debe del corte post-cuántico que empezó, `pqc-cutover.bin`: `{v: 1, vaults: {vault: {generation, shared_key, projects: {project: wrapped_key}}}, items?: [item], regrant_projects: [project], regrant_items: [item]}`, con `shared_key` el `0x09` de la rotación y cada `wrapped_key` el `0x02` del proyecto bajo esa llave, en base64url; se escribe antes de cada paso y se borra cuando no queda nada; uno de un `v` posterior es `NewerFormat` y no se toca; ADR 0057 etapa B, capa 11, §17.11). Un blob de un propósito no abre como otro.
- **`revocations.bin`** (`v: 1` o `v: 2`; todo campo marcado `?` falta cuando está vacío o en falso, y un archivo sin él se lee con su valor por defecto):

  ```
  {v: 1,
   agents:   {<agent_id>: {name, rotate?, regrants?, unknown?, log_unchecked?, items?, last_error?}},
   narrowed?: {<agent_id>: {name, projects, rotated?, regrants?, last_error?}},
   signed?:   {<agent_id>: {projects?, items?, version, sealed_v2?}}}   (sealed_v2: solo en v: 2)
  ```

  - `agents`: revocaciones con algo pendiente. `rotate` (por defecto `true`; se escribe solo `false`) dice si la persona pidió cambiar las llaves de sus proyectos; sin él solo quedan `items`, y ninguna llave de proyecto cambia. `regrants`: proyectos ya rotados cuyos otros agentes esperan su grant nuevo. `unknown`: este dispositivo no sabe qué proyectos tenía. `log_unchecked`: la bitácora no se pudo leer o no trae la última versión que este dispositivo firmó (`signed.version`); el cambio no termina hasta que un paso la lea. `items`: elementos compartidos uno por uno sin llave nueva o cuyos otros titulares esperan grant; también los que quedan fuera de alcance (su bóveda borrada o sin listar, o un elemento que este dispositivo ya no ve), que se quedan apuntados y cambian si vuelven. El formato no cambia, pero el significado se amplió (#308): los elementos cuya bóveda ya no está ya se quedaban; lo nuevo es que también se queda un elemento que este dispositivo ya no ve. Un lector anterior a ese cambio que abre un archivo así toma el elemento que ya no ve por pendiente, lo intenta una vez, no lo encuentra y lo quita de la lista. Un elemento purgado nunca vuelve (la sincronización rechaza uno purgado que reaparece), así que se queda en `items` hasta que la entrada se borre. Los proyectos de la revocación y los ya rotados siguen en `cache` (`revocations`), que además significa «nunca volver a otorgarle».
  - `narrowed`: cambios de llave de proyectos quitados a un agente que sigue activo (`rotate_removed`): `projects` quitados, `rotated` los ya cambiados. No es una revocación: no va en `cache`.
  - `signed`: lo que este dispositivo firmó para cada agente. `projects` e `items` (los elementos de un grant por elemento, ADR 0036 §18) se escriben antes de subir el grant; `version`, la mayor que el servidor aceptó, después. Una revocación con cambio de llaves cambia la llave de cada proyecto de `projects`, y toda revocación la de cada elemento de `items`, sirva el servidor el grant que sirva (uno anterior o ninguno) o corte la bitácora donde la corte. `version` es además el piso de los grants del agente que sirve el servidor (ADR 0057 capa 07): este dispositivo no firma sobre uno más antiguo (no servir ninguno cuenta como la versión 0). `sealed_v2` (solo en `v: 2`) dice que este dispositivo le selló llaves a su identidad v2 o verificó un grant suyo que las lleva; el servidor guarda esa identidad una vez y no la borra, así que desde entonces este dispositivo no le sella nada en v1 aunque el servidor deje de listarla (§17.10). Todo grant que el cliente verifica y lleva llaves v2, lo haya firmado este dispositivo u otro y lo verifique al listar agentes, al mostrar uno o antes de firmar encima, se anota así: `sealed_v2` y su versión como piso de `version` si es mayor. Se escribe solo cuando cambia lo anotado; si el archivo no se lee, verificar ese grant falla con el mismo error y el archivo no se toca. Apartar el archivo también olvida qué agentes tienen llaves v2 y el piso de sus grants: hasta volver a verificar su grant v2, este dispositivo es como uno nuevo (§17.10, riesgo residual de la etapa A).
  - **Cómo cambia el formato.** Todo cambio en esta disposición sube `v`. Dentro de una misma `v` el esquema es cerrado en todos los niveles: un campo desconocido es un error, nunca algo que se descarta al reescribir. El lector lee primero solo `v` (un objeto con ese único campo, sin cerrar) y después el resto:
    - una `v` mayor que la que conoce es un error propio, «lo escribió una versión más nueva de Klav; actualiza Klav», que no toca ni reescribe el archivo y nunca sugiere apartarlo: apartarlo perdería los cambios de llave pendientes y `signed`;
    - un archivo que no abre (otra llave), o que no se analiza en una `v` que conoce, es el otro error: se muestra, nunca es «nada pendiente», Klav no lo sobrescribe, y revocar con cambio de llaves o firmar un grant se detiene hasta que la persona lo aparte (lo que olvida también `signed`, con `sealed_v2` y los pisos de versión).

    La `v: 2` (ADR 0057 capa 07) es la `v: 1` con `signed.sealed_v2`. Se escribe `v: 2` solo mientras algún agente lo tiene; si no, `v: 1`, byte a byte como antes, que un Klav anterior sigue leyendo. Un Klav anterior que encuentra `v: 2` se detiene («actualiza Klav»), y es lo que debe hacer: le sellaría otra vez en v1 a ese agente. Una `v: 1` con `sealed_v2` no se analiza.

    La CLI de `~/.cargo/bin` y el `klavd` de la app pueden ser versiones distintas, así que un lector más viejo verá un día un archivo más nuevo: falla cerrado. Mantener los campos desconocidos al reescribir (un mapa `flatten`) no es mejor: un lector viejo haría su paso sin entender un campo nuevo que lo cambia, como `rotate: false` cambió qué se rota.
  - Vacío, el archivo se borra. La prueba `format_1_is_exactly_this_layout_and_closed` (`klav-client`, `revoke.rs`) fija la disposición completa de `v: 1`, y `format_2_is_format_1_with_sealed_v2_and_only_when_true` la de `v: 2`.
- Al abrir la identidad local se comprueban las llaves públicas igual que en §6.3.
- **Desbloqueo con contraseña:** contraseña + Secret Key → KEK → abre `sealed_identity` (§6.3) y recalcula la llave local.
- **Desbloqueo biométrico:** la llave local viene del almacén de llaves de la plataforma (§12.3) y abre la identidad local sin la KEK.
- Nada de esto sale del dispositivo: los tipos `0x40–0x4F` nunca se envían al servidor.
- La llave local es derivada (no aleatoria) para no tener que guardar otra envoltura en disco y para que no haya un ciclo KEK ↔ llave local. Cambiar la contraseña (fase futura) cambia la KEK y, con ella, la llave local: los clientes vuelven a sellar sus datos locales.

### 12.3 Llave local en el almacén de la plataforma (`kind = 0x42`)

Para el desbloqueo biométrico (diseño §4.3), el almacén de llaves de la plataforma guarda una llave P-256 no exportable que solo se usa tras Face ID o Touch ID. En Apple es el Secure Enclave, con el ACL `biometryCurrentSet` (ADR 0013). Esa llave protege la llave local de §12.2 sin que `klav-core` la vea nunca.

- **Envolver** (sin biometría): la plataforma crea un par efímero P-256 y calcula `ss = ECDH(efímera, pública_del_almacén)`, que son los 32 bytes de la coordenada x. Se descarta la privada efímera.
- **Desenvolver** (con biometría): el almacén calcula `ss = ECDH(privada_del_almacén, pública_efímera)`.

Con `ss`:

```
llave_envoltura = HKDF-SHA256(salt = ∅, ikm = ss,
                              info = tuple("klav/v1/kdf/keystore-wrap", account_id, device_id,
                                           pública_almacén(65), pública_efímera(65)), L = 32)
blob = sobre §3.1 (kind 0x42) de llave_local(32) con
       AAD = header ‖ tuple("klav/v1/local/keystore-wrap", account_id, device_id,
                            pública_almacén(65), pública_efímera(65),
                            u64_be(password_at_ms), u64_be(boot_time_s))
```

- Las llaves públicas van en SEC1 sin comprimir (`0x04 ‖ x ‖ y`, 65 bytes); otro formato se rechaza.
- `password_at_ms` es el último desbloqueo con contraseña (milisegundos Unix) y `boot_time_s` el arranque de la máquina en que se envolvió (segundos Unix). Están en el AAD para que la política "contraseña cada N días y tras reiniciar" no se pueda extender editando el archivo: un valor cambiado ya no abre. El cliente comprueba la política antes de pedir la biometría.
- Cada desbloqueo con contraseña vuelve a envolver con un par efímero nuevo y los valores de política actuales. Si la biometría registrada cambia, el almacén invalida su llave y hace falta la contraseña, que crea una llave nueva.

## 13. Agentes

Un agente tiene su propia identidad (§6), generada en su máquina (ADR [0014](decisiones/0014-agentes-fase-4.md)). Esta sección fija lo que el agente y la cuenta firman o se intercambian. El protocolo HTTP está en [`api.md`](api.md) §8.

Vectores en [`docs/vectores/agentes.json`](vectores/agentes.json). Además de las firmas, traen en `messages` los bytes exactos que cubre cada una (`tuple(etiqueta, campos…)`, §9) y en `labels_aad` el AAD del blob `0x14`, para comprobar la codificación antes que la firma, y en `negative` entradas que hay que rechazar: un blob `0x14` con otra versión, con otro `kind` o con el tag alterado, y un grant firmado con la etiqueta de aprobación.

### 13.1 Código de emparejamiento

```
palabra_i = EFF[u32_be(fingerprint[4i .. 4i+4]) mod 7776]      i = 0 … 5
código    = palabra_0 ␠ palabra_1 ␠ … ␠ palabra_5
```

- `fingerprint` es la huella de §6.2 y `EFF` la *EFF Large Wordlist* (7776 palabras, en el orden del archivo, índice desde 0; licencia CC BY 3.0 US en `crates/klav-core/src/generator/WORDLIST-NOTICE.md`).
- Seis palabras dan unos 77,5 bits. El sesgo de `mod 7776` sobre 2³² es menor que 2⁻¹⁹ por palabra.
- Al compararlas se ignoran las mayúsculas y los separadores (espacios, guiones, comas). Las palabras esperadas se separan igual: cuatro palabras de la lista llevan guion (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), así que `t-shirt` y `t shirt` valen lo mismo.
- La persona compara el código del agente en ambas pantallas antes de aprobarlo (T10). El de la cuenta se calcula igual y sirve para que el agente compruebe la identidad que fijó (TOFU).

### 13.2 Llave privada de un agente (`kind = 0x07`)

```
blob  = 0x01 ‖ 0x07 ‖ x25519_sk(32) ‖ ed25519_seed(32)          (66 bytes)
texto = "kag1_" ‖ BASE64URL-SIN-RELLENO(blob)
```

- No va cifrada, porque quien la tiene *es* el agente. Por eso los grants tienen alcance y caducidad y se pueden revocar (T23). Vive en el llavero de macOS, en un archivo 0600 o en la variable `KLAV_AGENT_KEY`.
- Al decodificar se rechaza: otro prefijo, base64url inválido, longitud distinta de 66, encabezado incorrecto. Las llaves públicas se recalculan como en §6.3.
- No se envía nunca al servidor.

### 13.3 Petición firmada

```
mensaje = tuple("klav/v1/sig/agent-request", agent_id(16), método, ruta, u64_be(ts_ms), nonce(16), SHA-256(cuerpo))
```

- `método` en mayúsculas (`GET`, `POST`…).
- `ruta`: la ruta con su *query*, tal como se envió (`/v1/agent/me`).
- `ts_ms`: hora del agente en milisegundos Unix.
- `nonce`: 16 bytes aleatorios nuevos.
- `cuerpo`: los bytes exactos del cuerpo; vacío si no hay.
- Cabeceras:
  - `Klav-Agent`: el ID en texto;
  - `Klav-Timestamp`: `ts_ms` en decimal;
  - `Klav-Nonce` y `Klav-Signature`: base64url sin relleno.
- El servidor rechaza con `401`:
  - una firma que no verifica con la identidad registrada del agente;
  - `|ahora − ts_ms| > 5 min`;
  - un nonce ya visto por ese agente en los últimos 10 minutos (T25).
- `klavd` verifica también la petición que el agente le reenvía en un cambio asistido (`AgentRequestProof`: método, ruta, `ts_ms`, nonce, cuerpo y firma; ADR 0022 §5): la identidad sale del grant firmado por la cuenta, exige `POST`, la ruta exacta, la misma ventana de 5 min y un nonce no visto en la sesión desbloqueada, y lee el elemento, la tarea y el host del cuerpo firmado.

### 13.4 Grant

```
payload = JSON de GrantPayload (klav-proto): { v: 1, account_id, agent_id, version, issued_at, policy, projects: [ { vault_id, owner_account_id, project_id, shared_key, labels } ] }
mensaje = tuple("klav/v1/sig/agent-grant", account_id(16), agent_id(16), identidad_pública_del_agente(66), payload)
```

- `shared_key` es la llave del proyecto compartida con el agente por HPKE (tipo `0x21`, §8), con `account` = dueño de la bóveda: en v1 (82 bytes) o, para un agente con una identidad v2 cuya firma cruzada verificó el dispositivo, en v2 (1170 bytes, §17.10, ADR 0057 capa 07).
- `labels` (tipo `0x14`) lleva los nombres de la bóveda y del proyecto, para que el agente pueda resolver referencias `klav://Bóveda/Proyecto/…`. El nombre de la bóveda está sellado con su llave, que el agente nunca recibe. Usa el sobre de §3.1 con la llave del proyecto:
  ```
  AAD = header ‖ tuple("klav/v1/agent/labels", account_id, vault_id, project_id, agent_id)
  texto en claro = {"vault": "…", "project": "…"}
  ```
  Los nombres son los del momento de la aprobación: un cambio de nombre posterior llega con el grant siguiente.
- El payload se firma y se guarda **byte por byte**: nadie lo vuelve a serializar, así que no hace falta una forma canónica.
- `version` empieza en 1 y cada grant nuevo usa la siguiente. El agente guarda la mayor que aceptó y rechaza una menor.
- La política solo puede nombrar bóvedas y proyectos por ID.

**Versión 2: grant por elemento (ADR 0036 §2).** El agente recibe llaves de elementos sueltos, nunca de un proyecto: es el grant del proxy de credenciales.

```
payload v2 = { v: 2, account_id, agent_id, version, issued_at, policy,
               projects: [],
               items: [ { vault_id, owner_account_id, project_id, item_id, shared_key } ],
               profiles: [ { name, item_id, field?, header, prefix?, upstream, rate_per_minute? } ] }
```

- `items[].shared_key` es la llave del elemento compartida por HPKE (tipo `0x23`, §8.2), en v1 o en v2 con la misma regla que `shared_key`. El grant no lleva `labels`: el agente no resuelve referencias por nombre.
- Un grant con `items` no lleva `projects`. Los IDs de `items` y los nombres de `profiles` no se repiten, y **dos perfiles nunca usan el mismo elemento**: las reglas se atan a elementos, no a perfiles, así que dos perfiles sobre un mismo token compartirían los hosts, métodos y rutas que las reglas le permiten (ADR 0036 §8 quiere listas por perfil). Un formato posterior puede permitirlo; los clientes de ahora lo rechazan, que es fallar cerrado.
- Un **perfil**:
  - `name`: de 1 a 32 caracteres, letras minúsculas ASCII, dígitos o `-`, empezando por una letra. En el modo (a) es el primer segmento de la URL local.
  - `item_id`: un elemento del grant.
  - `field`: el campo con el valor, por nombre o ID, de 1 a 64 caracteres, sin caracteres de control, formato o separación (Unicode `Cc`, `Cf`, `Zl`, `Zp`) y no solo espacios. Sin `field`, el secreto principal del elemento: `password` en un `login` y `api_key` en un `api_key`; con otro tipo, el perfil tiene que nombrar el campo. El proxy nunca pone en una cabecera una semilla TOTP ni un campo vacío.
  - `header`: de 1 a 64 caracteres, letras minúsculas ASCII, dígitos o `-`. No puede ser ninguna de estas 12: `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade`, `expect`, `forwarded`, `proxy-authorization`, `proxy-connection`; ni empezar por `proxy-` ni por `klav-`.
  - `prefix`: el texto delante del valor, hasta 64 bytes de ASCII imprimible (`0x20`–`0x7e`), sin saltos de línea.
  - `upstream`: `https://host` o `https://host:puerto` (puerto de 1 a 65535), sin ruta, usuario, consulta ni fragmento. El host ya está normalizado (minúsculas ASCII, sin punto final, etiquetas de `[a-z0-9-]`) y es un nombre, nunca una dirección IP: se rechaza un host cuya última etiqueta es un número (`10.0.0.1`, `127.1`, `2130706433`, `0x7f.1`), como lo leería un analizador de URL, y los literales IPv6 no pasan la normalización.
  - `rate_per_minute`: de 1 a 6000; 60 si falta.
- La política gana el permiso `proxy` y, en `Scope`, `items`, `methods` y `path_prefixes`, que solo pueden aparecer en reglas de `proxy`. Una regla de `proxy` que no es `deny` nombra sus elementos (todos del grant) y sus hosts; ninguno es `*` ni una dirección IP (la misma regla que en `upstream`). Si alguna regla puede permitir `proxy`, `reveal`, `inject` y `fill` llevan al menos una regla y todas son `deny`: el valor nunca sale del proxy por Klav, salvo hacia los hosts del perfil, que pueden devolverlo (un servicio que repite las cabeceras, T149 del modelo de amenazas). En la respuesta, el proxy reemplaza solo el valor entero, tal cual o en base64, hex, URL o JSON, nunca un trozo; los trozos de 12 caracteres o más los cuenta para la persona, sin que lo note un sandbox, que llama por el canal (un programa de la misma máquina y el mismo usuario puede leer las cuentas). Es una red para ecos accidentales, no una barrera.
- Cada perfil apunta a un elemento del grant, y alguna regla de `proxy` que no es `deny` deja a ese elemento llegar al host de su `upstream`.
- **Métodos:** de 1 a 16 letras mayúsculas ASCII (`A`–`Z`), comparados exactos; `get` se rechaza, no se pasa a mayúsculas. Una petición de `proxy` con un método que no cumple esto, o con `CONNECT` o `TRACE`, se deniega siempre, diga lo que diga una regla (una regla sin `methods` no mira el método).
- **Rutas:** cada byte se escribe de **una sola manera**, para que una regla `deny` o `ask` más estrecha no se esquive escribiendo la misma ruta de otra forma (`/v1/%63harges` por `/v1/charges`):
  - empieza con `/` y tiene como mucho 2048 bytes;
  - un byte ASCII visible (`0x21`–`0x7e`) que no sea `?`, `#`, `\`, `;` ni `%` va tal cual: su escape (`%63`, `%3A`) se rechaza;
  - un espacio, `?` o `#` va solo escapado y en hexadecimal mayúscula: `%20`, `%3F`, `%23`;
  - nada más se acepta: ni `;` (parámetros de ruta), ni `\`, ni otro escape (`%2F`, `%5C`, `%25`, `%3B`, hexadecimal en minúscula, caracteres de control, bytes de `0x80` en adelante, escapes mal formados), ni bytes fuera de ASCII;
  - sin segmentos vacíos (`//`) salvo una `/` final, y sin segmentos `.` ni `..`.

  Una ruta así se rechaza, no se normaliza. La de una petición puede terminar en `/`; un prefijo no (salvo `/`). Un prefijo coincide consigo mismo y en un límite de segmento (`/graphql` cubre `/graphql`, `/graphql/` y `/graphql/v2`, no `/graphqlx`). La comparación es **byte a byte y distingue mayúsculas**, y el proxy manda al proveedor exactamente los bytes que comprobó, sin volver a codificar ni normalizar nada entre la comprobación y el envío.
- **Límite:** un `deny` bajo un `allow` amplio vale lo que valga el enrutado del proveedor. Si el proveedor no distingue mayúsculas, o decodifica algo que el formato deja pasar tal cual, `/V1/Charges` puede llegar donde `deny /v1/charges` no alcanza. El formato no puede resolverlo; conviene que los `allow` sean estrechos. Lo mismo con un proveedor que lee `+` como espacio en la ruta, que recorta un `%20` final o los segmentos de solo puntos, o que decodifica y vuelve a analizar (`%3F`, `%23`): puede ver dos formas como una.
- **Escapes del cliente:** un cliente HTTP que escapa él mismo caracteres reservados dentro de un segmento (`%2C`, `%3A`, `%40`, `%2F` dentro de un ID, como hacen por defecto `PathEscape` de Go o `encodeURIComponent` de JavaScript) queda rechazado **a propósito**: esos escapes son otra forma de escribir la misma ruta. El proxy lo dice con el carácter rechazado y el motivo.
- **El servidor no impide que un grant por elemento se escriba sobre uno por proyecto, ni al revés.** Lo rechaza el cliente de la persona. Como todo grant lleva la firma de la cuenta, solo uno de los dispositivos de la persona podría hacerlo.
- Un elemento en la papelera puede seguir en un grant (el servidor solo rechaza los purgados): un grant que se vuelve a emitir tras un cambio de llave conserva todos sus elementos. Un grant **nuevo** no incluye elementos de la papelera, y `POST /v1/agent/access` nunca los entrega.
- `v: 1` sigue siendo el de arriba, byte por byte: `items` y `profiles` vacíos no se escriben. Un grant `v: 1` con algo de la versión 2, o un `v` que el cliente no conoce, se rechaza (falla cerrado), igual en el servidor, en los clientes de la persona y en el agente. Los clientes solo escriben `v: 2` cuando hace falta, y al volver a emitir un grant nunca bajan de `v: 2` a `v: 1` ni quitan sus `items` o `profiles` (`v: 3`, abajo).
- **Cambio de llave de un elemento.** Al revocar un grant que compartía un elemento, o al quitarlo de un grant por elemento, el cliente de la persona le da una llave nueva: sella sus secciones como la versión siguiente, envuelve la llave nueva con la del proyecto y vuelve a envolver con ella cada llave de adjunto (`0x04`) en la misma escritura (`attachment_keys` en `api.md`). Las versiones anteriores conservan sus llaves. Un elemento en la papelera también recibe la llave nueva y sigue en la papelera: el servidor acepta en él esa escritura y ninguna otra. Los demás agentes que tenían el elemento reciben un grant nuevo con la llave nueva; si uno falla, los demás siguen y el informe dice cuáles no la recibieron. Al quitar elementos de un grant por elemento, sus llaves cambian **antes** de subir el grant nuevo: si eso falla, el agente se queda con el grant anterior (cuyos elementos quitados ya no abre con la llave nueva) y repetir la operación la termina.
- **Adjuntos durante un cambio de llave.** `POST …/attachments` lleva `item_version`, la versión del elemento cuya llave envolvió la del adjunto. Si no es la actual, el servidor responde `409`, y lo comprueba con el candado de la bóveda que también toma el cambio de llave: o el adjunto se declara antes y el cambio de llave lo encuentra en curso (`409`), o el cambio de llave va antes y el adjunto ve una versión más nueva (`409`). Sin `item_version` (clientes anteriores) no se comprueba. La comprobación solo protege ante un servidor que conoce el campo: uno anterior rechaza el campo desconocido con un `400` que lo nombra, y el cliente vuelve a declarar el adjunto sin él. Eso no abre nada: un servidor que se salta la comprobación ya podía aceptar una subida con la llave vieja.

**Versión 3: emisores de sandboxes (ADR 0036 §3–§4).** Dos campos nuevos, cada uno en un grant distinto: `issuers` en el del proxy de credenciales y `sandbox` en el del agente que crea sandboxes (el **emisor**).

```
payload v3 del proxy  = payload v2 + { issuers: [ { agent_id, public_identity, profiles, max_ttl_secs, max_live } ] }
payload v3 del emisor = { v: 3, account_id, agent_id, version, issued_at, policy, projects,
                          sandbox: { proxy: { agent_id, public_identity, url } | null } }
```

- `issuers[]` solo va en un grant con `profiles`. `agent_id` no se repite ni es el propio proxy; `public_identity` (66 bytes, tipo `0x05`) es la que la persona aprobó, y es con la que el proxy verifica las peticiones del emisor, nunca una que le dé el servidor. `profiles`: de 1 a 6 nombres de perfiles de este grant, sin repetir. `max_ttl_secs`: de 300 a 86 400. `max_live`: de 1 a 100 (de 1 a 50 hasta la versión 0.17.6, que rechaza entero un grant con más: por eso el primer emisor con más de 50 pide `--every-device-is-updated`).
- `sandbox` va en el grant del emisor, nunca en uno con `items`, `profiles` o `issuers`: un proxy no es emisor. `proxy.public_identity` es la del proxy, de la que sale la huella del paquete (§13.10), y `proxy.url` es la dirección del paquete (`tls://host:puerto`, como mucho 255 bytes). `proxy` es `null` cuando la cuenta cambió de proxy (`klav proxy use`) o la persona quitó al emisor y el grant no tiene proyectos: un grant tiene que llevar algo. Con `sandbox`, el grant puede no llevar ni proyectos ni elementos: un emisor no necesita llaves (ADR 0036 §4).
- El servidor comprueba además que los agentes de `issuers` y `sandbox.proxy` son de la cuenta.
- **`v: 3` solo con `issuers` o `sandbox`**, y siempre con ellos: un grant `v: 2` no se reetiqueta `3`, y un grant `v: 1` o `v: 2` con alguno de los dos se rechaza. Al volver a emitir un grant, el cliente escribe el `v` que necesita lo que lleva, sin bajar nunca de 2 a 1: el grant del proxy vuelve a `v: 2` al quitar su último emisor, y el del emisor sigue en `v: 3` mientras lleve `sandbox`, también con `proxy: null`.
- Los clientes, `klavd`, el verificador de la bitácora y los `klav-proxy` anteriores rechazan `v: 3` («the grant is not readable»): el primer `klav proxy issuer add` de la cuenta pide `--every-device-is-updated`.

**Versión 4: la pasarela MCP (ADR [0049](decisiones/0049-mcp-gateway.md) §2–§3).** Un superconjunto de `v: 3` con tres cosas nuevas, todas en el grant del proxy:

```
perfil MCP      = perfil + { mcp: { endpoint, headers?: [ { name, value } ] } }
regla de proxy  = regla + { scope: { …, mcp_tools: [ patrón ] } }
payload v4      = payload v3 del proxy + { local_clients: [ { name, token_digest, profiles } ] }
```

- **`mcp.endpoint`:** la ruta del *endpoint* MCP en `upstream`, canónica (como las rutas de arriba) y de 64 bytes como mucho. Alguna regla de `proxy` que no es `deny` deja al elemento del perfil llegar al host de `upstream` con un prefijo que cubre el *endpoint*. **`mcp.headers`:** hasta 4 cabeceras fijas y no secretas; cada nombre sigue la regla de `header` de arriba, no es la del propio perfil ni una de estas: `authorization`, `cookie`, `www-authenticate`, `mcp-session-id`, `mcp-protocol-version`, `last-event-id`, `content-type`, `content-encoding`, `accept`, `accept-encoding`, `origin`; no se repite; y su valor tiene hasta 128 bytes de ASCII imprimible. `headers` vacío no se escribe.
- **`mcp_tools`:** patrones de herramienta, solo en reglas de `proxy` (`ToolPattern`). Un patrón es un nombre exacto en la gramática de herramientas (de 1 a 128 bytes de `A-Z a-z 0-9 _ - .`), ese nombre seguido de un `*` final (un prefijo), o `*` solo. Se compara byte a byte y distingue mayúsculas; un nombre fuera de la gramática no coincide con nada. Una regla con `mcp_tools` nombra al menos un elemento, y todos sus elementos son de perfiles MCP.
- **La evaluación** (ADR 0049 §5.3, Q3): una petición con herramienta (`mcp_tool`) solo la alcanzan las reglas sin `mcp_tools` que deniegan, como las peticiones que no se pueden juzgar; ningún valor por defecto deja pasar una herramienta (sin reglas para el permiso, `deny`); y una herramienta fuera de la gramática, o con un permiso que no es `proxy`, no se puede juzgar. Sin herramienta, la evaluación es la de siempre. Los vectores de `mcp-gateway.json` lo fijan.
- **`local_clients`:** solo en un grant con `profiles` (un proxy), como mucho 16. `name` tiene de 1 a 32 bytes de `a-z 0-9 -` y no se repite; `token_digest` son los 32 bytes de §13.16, sin repetir; `profiles` nombra uno o más perfiles **MCP** de este grant, sin repetir.
- **`v: 4` solo con algo de lo anterior**, y siempre con ello: un `v` menor con un perfil MCP, una regla con `mcp_tools` o `local_clients` se rechaza, y un `v: 4` sin nada de eso también. Al volver a emitir el grant, el cliente escribe el `v` que necesita lo que lleva, sin bajar de 2: vuelve a 3 o a 2 al quitar lo último de la pasarela.
- Los clientes, `klavd`, el verificador de la bitácora, los servidores y los `klav-proxy` anteriores rechazan `v: 4` (`deny_unknown_fields`, versión desconocida): fallan cerrados. Un `klav-proxy` de las capas 1–3 lo lee pero **no sirve** ningún perfil MCP hasta la capa 4.

**Versión 5: túneles WebSocket (ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §2, §3 y §10).** Un superconjunto de `v: 4` con dos cosas nuevas, las dos en el grant del proxy:

```
perfil con túnel = perfil + { tunnel: { hosts: [ host_de_túnel ], path_prefix, idle_secs?, max_secs? } }
regla de proxy   = regla + { scope: { …, upgrades: [ "websocket" ] } }
```

- **`tunnel.hosts`:** de 1 a 4 **hosts de túnel** (`TunnelHost`), sin repetir ni solaparse. Un host de túnel es un nombre exacto (`tunnel.example.com`) o `*.base`, que coincide con **exactamente una etiqueta** bajo `base` (`a.base`, nunca `base` ni `a.b.base`): el comodín de RFC 6125 §6.4.3, como lo lee el SAN de un certificado. Es más estrecho que el `*.` de `DomainPattern`, que cubre cualquier profundidad. Se escribe de una sola manera: etiquetas de `[a-z0-9-]` en minúsculas ASCII (*punycode* para los nombres internacionales), sin punto final, puerto, esquema ni ruta, de 253 bytes como mucho. Un nombre exacto tiene al menos dos etiquetas, y la `base` de un comodín también (`*.com` se rechaza); se rechazan además los literales IP (la regla de `upstream`), `*` solo, `*.*.…`, un `*` dentro de una etiqueta, `_`, espacios y mayúsculas.
- **Ningún host de túnel nombra el host de `upstream` de un perfil del grant** (el suyo incluido: un host de túnel nunca es un host de API, ADR 0052 §3), **ni un host de túnel de otro perfil**: el proxy elige el perfil por el host del `CONNECT` del modo (b), así que cada host es de un solo perfil.
- **`tunnel.path_prefix`:** un prefijo de ruta como los de las reglas (canónico, sin `/` final salvo `/`), de 32 bytes como mucho. `/tunnel` cubre `/tunnel/projects/…`; el ADR lo escribe `/tunnel/`, y el formato lo escribe sin la `/` final, que la gramática de prefijos no admite.
- **`tunnel.idle_secs`:** de 1 a 3600; 900 si falta. **`tunnel.max_secs`:** de 1 a 86 400; 28 800 (8 h) si falta. Si falta, el proxy usa el valor por defecto.
- **Un perfil MCP nunca lleva `tunnel`:** solo reenvía su *endpoint*.
- **`upgrades`:** una lista cerrada de *upgrades* de protocolo, solo en reglas de `proxy`; hoy un único valor, `websocket`. Un valor que el lector no conoce no se analiza, así que un lector anterior rechaza la regla. Una regla con `upgrades` nombra al menos un elemento, y todos sus elementos son de perfiles con `tunnel`.
- **Cada host de túnel tiene una regla que lo alcanza:** una regla de `proxy` que no es `deny`, con `upgrades`, para el elemento del perfil, con un patrón de host que cubre **todo** el host de túnel (un exacto lo cubre un patrón que coincide con él; `*.base` solo lo cubre un `*.base` o un comodín más arriba) y, si nombra prefijos, uno que cubre `tunnel.path_prefix`. Al revés, una regla con `upgrades` no cuenta para que un perfil alcance su `upstream` ni su *endpoint* MCP: nunca coincide con una llamada normal.
- **La evaluación** (ADR 0052 §3, el mismo mecanismo que `mcp_tools`): `Request.upgrade` dice el *upgrade* que pide una petición de `proxy`. Una petición con *upgrade* solo la alcanzan las reglas sin `upgrades` que deniegan; ninguna regla ni valor por defecto deja pasar un *upgrade* sin nombrarlo (sin reglas para el permiso, `deny`); y un *upgrade* con un permiso que no es `proxy` no se puede juzgar. Además, una regla con `upgrades` solo alcanza a una petición que pide uno de ellos, así que una petición normal a un host de túnel no la toca. Las reglas de hoy, sin `upgrades`, nunca dejan pasar el *handshake* de un túnel. Los vectores de `tunnel-grant.json` lo fijan.
- **La afirmación `upgrade`** (`Claims.upgrade`, `"websocket"`) acompaña al acceso de cada *handshake*, y se omite cuando no hay *upgrade*. Solo con `proxy` y `GET`, y nunca con `mcp_tool`, `mcp_args` ni `local_client`. Mientras el interruptor `proxy_tunnels` de la cuenta está apagado (ADR 0052 §10), el servidor la rechaza con `400 proxy_tunnels_off` antes de evaluar o registrar nada, igual que un grant `v: 5`. La clave de una aprobación (`target_key`) con `upgrade` añade la parte `["upgrade", "websocket"]` después del sandbox, así que la aprobación de un *handshake* nunca sirve a una llamada sin `upgrade`, ni al revés (API §8.16).
- **`v: 5` solo con algo de lo anterior o del proxy de Postgres** (abajo), y siempre con ello: un `v` menor con un perfil con `tunnel` o una regla con `upgrades` se rechaza, y un `v: 5` sin nada de eso ni de Postgres también. Al volver a emitir el grant, el cliente escribe el `v` que necesita lo que lleva, sin bajar de 2: vuelve a 4, 3 o 2 al quitar lo último de los túneles. Los lectores anteriores rechazan `v: 5` (`deny_unknown_fields`, versión desconocida): fallan cerrados.

**Versión 5: el proxy de Postgres (ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §7 y §10).** En el mismo `v: 5`, dos cosas más del grant del proxy, independientes de los túneles:

```
perfil de Postgres = { name, item_id, pg: { transport, databases, user_field, tls, write_item_id?, allow_cleartext_over_tls? } }
transport          = { "direct": { host, port } }
                   | { "northflank_addon": { profile, project, addon, team?, port } }
regla de proxy     = regla + { scope: { items, domains, sql_classes: [ clase ] } }
clase              = "read" | "write" | "ddl" | "admin" | "unknown"
```

- **Un perfil de Postgres no lleva `header`, `prefix`, `field`, `upstream`, `rate_per_minute`, `mcp` ni `tunnel`.** Por eso `header` y `upstream` pasan a leerse con valor por defecto vacío y no se escriben vacíos; un perfil que no es de Postgres sin ellos sigue rechazándose (la comprobación del formato exige su cabecera y su `upstream` como antes), así que los grants `v: 1`–`v: 5` de hoy no cambian ni un byte.
- **`transport`:** `direct` nombra un host en la forma normalizada de `upstream` (nunca un literal IP) y un puerto distinto de 0, y exige `tls: "verify-full"`. `northflank_addon` nombra **otro perfil del grant que tiene `tunnel`** (cuyo token abre el túnel), un proyecto, un *addon* y, si hace falta, un equipo, cada uno de 1 a 64 bytes de `a-z 0-9 -` empezando por letra o dígito, y un puerto distinto de 0.
- **`databases`:** de 1 a 4 nombres sin repetir, cada uno de 1 a 63 bytes de letras y dígitos ASCII, `_`, `.` o `-`, empezando por letra, dígito o `_`. Es más estrecho que PostgreSQL a propósito.
- **`user_field`:** el campo del elemento con el nombre del rol (las reglas de `field`). La contraseña es el secreto principal del elemento.
- **`tls`:** `"verify-full"` o `"none"`; `"none"` nunca con `direct`: en `v: 5` y `v: 6`, solo con `northflank_addon` (desde `v: 7`, también con el transporte `bridge`, que además admite `pinned-spki`; ver la versión 7). **`allow_cleartext_over_tls`** solo con `direct` (y por tanto `verify-full`); no se escribe en falso.
- **`write_item_id`:** un elemento del grant que ningún perfil usa, distinto del elemento del perfil y que ningún otro perfil de Postgres usa para escribir. `null` se lee como ausente.
- **`sql_classes`:** una lista cerrada, solo en reglas de `proxy`, y nunca junto con `methods`, `path_prefixes`, `mcp_tools` ni `upgrades` (una petición SQL no tiene ninguno). Una regla con `sql_classes` nombra al menos un elemento, y todos son de perfiles de Postgres. Una regla de `proxy` sin `sql_classes` que no es `deny` nunca nombra el elemento de un perfil de Postgres: ese perfil no sirve HTTP.
- **Cada perfil de Postgres tiene su regla de sesión:** una regla de `proxy` que no es `deny`, con `read` en `sql_classes`, para su elemento, con un patrón que coincide con el host de `direct` o que cubre **cada** host de túnel del perfil que nombra `northflank_addon`.
- **La evaluación** (ADR 0052 §7, el mismo mecanismo que `upgrades`): `Request.sql_class` dice la clase de la petición de `proxy`, que entonces nombra su host y nada de HTTP, MCP ni *upgrades*; si nombra alguno, no se puede juzgar. Una petición con clase solo la alcanzan las reglas sin `sql_classes` que deniegan; ninguna regla ni valor por defecto la deja pasar sin nombrar su clase; y una clase con un permiso que no es `proxy` no se puede juzgar. Una regla con `sql_classes` solo alcanza a una petición con una de esas clases, así que las reglas HTTP de hoy nunca dejan pasar una sentencia. Los vectores de `pg-proxy.json` lo fijan.
- **Las afirmaciones** (`Claims`, todas opcionales y omitidas cuando faltan): `pg_database` (la base de la sesión, en la gramática de `databases`); `pg_class` (la clase de una sentencia que no es de lectura: `write`, `ddl`, `admin` o `unknown`, nunca `read`); `pg_verbs` (de 1 a 8 verbos iniciales, cada uno de 1 a 3 palabras de `A-Z` separadas por un espacio, 32 bytes como mucho, sin datos); y `pg_sql` (§13.17, en su única forma de texto). El acceso de una **sesión** lleva el host y `pg_database`, sin clase, verbos ni resumen, y se evalúa como `read`; el de una **sentencia** lleva además `pg_class`, `pg_verbs` y `pg_sql`. Nada de HTTP, MCP ni `upgrade` con ellas, y solo con `proxy`.
- **El interruptor.** Hasta que el servidor tenga el interruptor `pg_guard` de la cuenta (ADR 0052 §10, capa 14), rechaza con `400`, antes de evaluar o registrar nada, todo acceso con alguna afirmación `pg_*` y todo grant con un perfil de Postgres o una regla con `sql_classes`, con el interruptor `proxy_tunnels` encendido o apagado; y `klav log verify` da por manipulado un cuerpo firmado o una aprobación que las lleve (API §8.17).

**Versión 6: solicitudes de secreto desde un sandbox (ADR [0053](decisiones/0053-sandbox-mcp.md) §3.2, §9 y Q3 (a)).** Un superconjunto de `v: 5` con una sola cosa nueva, en el grant del proxy:

```
emisor con permiso = emisor + { secret_requests: true }
```

- **`secret_requests`:** el permiso del emisor (*issuer opt-in*). Con `true`, los sandboxes de ese emisor pueden pedirle un secreto a la persona por el proxy (§13.14 y §13.18); el servidor lo comprueba en el grant firmado del proxy, nunca en lo que diga el proxy. Apagado por defecto: un emisor sin permiso no escribe la clave (`false` no se escribe), así que los grants `v: 3`–`v: 5` de hoy no cambian ni un byte. Como `issuers`, solo va en el grant de un proxy.
- **`v: 6` solo con algún emisor con `secret_requests: true`**, y siempre con él: un `v` menor con uno se rechaza, y un `v: 6` sin ninguno también. Al volver a emitir el grant, el cliente escribe el `v` que necesita lo que lleva, sin bajar de 2: vuelve a 5, 4 o 3 al quitar el último permiso. Volver a añadir un emisor conserva su permiso como estaba firmado.
- Los clientes, `klavd`, el verificador de la bitácora, los servidores y los `klav-proxy` anteriores rechazan `v: 6` (`deny_unknown_fields` en el emisor, versión desconocida): fallan cerrados. Por eso la persona lo firma solo con `--every-device-is-updated`, como `v: 2`–`v: 5`.
- **El interruptor.** Mientras el interruptor `sandbox_secret_requests` de la cuenta está apagado (ADR 0053 §9; el servidor lo tiene desde la capa 3, y antes lo daba siempre por apagado), el servidor rechaza todo grant `v: 6` con `400 sandbox_secret_requests_off`. `GET /v1/agent/me` lo anuncia con `sandbox_secret_requests: true` solo encendido, y omite el campo apagado.

**Versión 7: puentes privados (ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) §2.1, §3 y §7).** Un superconjunto de `v: 6`, en el grant del proxy y en el del propio puente:

```
payload       = payload + { bridges?: [ { agent_id, public_identity, label, targets: [ nombre ], max_streams? } ] }
payload       = payload + { bridge?: { proxy: agent_id | null } }
perfil        = perfil + { item_id?, bridge?: { bridge_agent_id, target, tls }, auth_none?: true, request_timeout_secs? }
tls           = { "verify-full": { sni } } | { "pinned-spki": { sni, spki_sha256 } } | "none"
transporte pg = transporte + { bridge: { bridge_agent_id, target, host } }
tls pg        = tls pg + { "pinned-spki": { spki_sha256 } }
scope         = scope + { bridge_targets: [ "<bridge_id_hex>/<destino>" ] }
afirmaciones  = afirmaciones + { bridge_id?, bridge_target? }
```

- **`bridges`:** los puentes que pueden conectarse al proxy, como máximo 8, cada uno un agente distinto que no es el proxy ni uno de sus emisores, con su identidad pública (`0x05`, §6.2; la v2 de 1250 bytes llega con el ADR 0057), una etiqueta de 1 a 64 caracteres sin espacios alrededor ni caracteres ocultos, de 1 a 32 destinos distintos y `max_streams` de 1 a 64 (64 si falta). Solo en el grant de un proxy. El grant nunca lleva una dirección: solo los nombres lógicos de los destinos, que siguen la gramática de los nombres de perfil (§13.19).
- **`bridge`** (`BridgeSelfGrant`, `deny_unknown_fields`): el grant del propio puente, que lo deja aprobado sin llaves. Nombra el proxy al que se conecta, o `null` mientras no tiene uno (como `IssuerGrant.proxy`), nunca el propio puente. Un grant con `bridge` no lleva proyectos, elementos, perfiles, emisores, `sandbox`, clientes locales, `bridges` ni reglas en la política: ni una llave de bóveda, proyecto o elemento. El servidor exige además que el `proxy` sea un agente de la cuenta. Tampoco necesita elementos ni proyectos el grant de un proxy con `bridges`: uno que solo tiene perfiles `auth_none` no comparte ningún elemento.
- **`item_id`** pasa a ser opcional y no se escribe si falta; con valor se escribe como antes, así que los grants `v: 1`–`v: 6` de hoy no cambian ni un byte. Falta solo en un perfil sin credencial (`auth_none: true`), y `auth_none` va siempre sin `item_id`: los dos van juntos o ninguno.
- **Un perfil `auth_none`** va siempre por un puente (`bridge`) y no lleva `header`, `prefix`, `field`, `mcp`, `tunnel` ni `pg` (sus reglas nombran elementos). Es el único de su destino, y una regla de `proxy` que permite con `bridge_targets` que lo nombran y un `domains` que cubre el host de su `upstream` lo alcanza.
- **`bridge`:** un destino de uno de los `bridges` del grant y el TLS hacia él, que solo termina el proxy (el puente pasa bytes). `"none"` (`BridgeTls::Off`) **solo en un perfil `auth_none`**: un perfil con `item_id` usa `verify-full` (raíces web, `sni` comprobado) o `pinned-spki` (`spki_sha256`: SHA-256 del SPKI DER de la hoja, en base64url sin relleno, 32 bytes, comprobado con `spki_matches_pin`), así que el host del puente nunca ve una credencial en claro. `sni` es un host normalizado (§13.4, `normalize_host`) que no es una IP. El `upstream` sigue siendo `https://host[:puerto]`: el host que casan las reglas y el `Host` que escribe el proxy; el puente, y no ese nombre, decide adónde van los bytes.
- **`request_timeout_secs`:** los segundos que el proxy espera las cabeceras de la respuesta, de 1 a 600 (120 si falta), en cualquier perfil que no es de Postgres.
- **`PgTransport::Bridge`:** un destino `pg` de un puente del grant y el `host` de la base (normalizado, nunca una IP), que casan las reglas de sesión como en `direct`. Nunca junto con `bridge` en el mismo perfil (un perfil de Postgres no lleva `bridge`) y nunca con `allow_cleartext_over_tls`, sea cual sea su `tls`. Un mismo destino sirve perfiles HTTP o de Postgres, nunca los dos. Su `tls` (`PgTls`) es uno de tres, y el proxy es siempre quien lo termina (el puente pasa bytes):
  - `"verify-full"`: `SSLRequest` por el puente, raíces web y `host` comprobado.
  - `{"pinned-spki": {"spki_sha256": …}}` (`PgTls::PinnedSpki`, nuevo en `v: 7` y **solo con `bridge`**): `SSLRequest` por el puente, y solo se acepta una hoja cuyo SPKI DER tiene ese SHA-256 (una base de la LAN con certificado autofirmado o de una CA privada). `spki_sha256` se lee como en `BridgeTls` (32 bytes, base64url canónico sin relleno) y el objeto tiene `deny_unknown_fields` (sin `sni`: el nombre es `host`). Con `direct` o `northflank_addon` se rechaza.
  - `"none"`: sin TLS propio. SCRAM sigue sin mandar la contraseña, pero las consultas y sus resultados cruzan el host del puente en claro (ADR 0058 §3.1).

  `"verify-full"` y `"none"` se escriben como en `v: 5` y `v: 6`, sin un byte distinto; `pinned-spki` en un `v` menor se rechaza (es solo de `bridge`, que ya pide `v: 7`).
- **`Scope.bridge_targets`** (§13.19): solo en reglas de `proxy` que permiten o deniegan, nunca `ask` (una aprobación nombra la bóveda y el proyecto de un elemento); como mucho 16, sin repetir, y nunca con `items`, `vaults`, `projects`, `tags`, `mcp_tools`, `upgrades` ni `sql_classes`. Cada uno nombra un destino de un puente del grant. Una regla así que permite nombra sus hosts, como toda regla de `proxy` que permite.
- **Aislamiento estricto en los dos sentidos** (`policy::evaluate`): una regla con `bridge_targets` casa solo una petición sin elemento que lleva uno de ellos en `Request::bridge_target`, nunca una petición sobre un elemento aunque sus `items` estén vacíos. Una petición sin elemento con `bridge_target` (solo de `proxy`, sin etiquetas ni nada de MCP, *upgrades* o SQL) casa solo esas reglas, o una regla que deniega sin `items` ni `bridge_targets`; no está en ninguna bóveda ni proyecto, así que una regla con `vaults` o `projects` nunca la casa, y ningún valor por defecto la deja pasar. Una petición con elemento y `bridge_target` a la vez nunca pasa por una regla. Las llamadas de un perfil de puente **con** elemento se juzgan por su elemento, sin `bridge_target`.
- **`AccessRequest.item_id`** y **`AccessGranted.item`** pasan a ser opcionales y no se escriben si faltan; con valor, se escriben como antes. Faltan solo en la llamada sin credencial de un perfil `auth_none`, que nombra su destino en `claims.bridge_id` y `claims.bridge_target` (solo con `proxy`, el host, el método y la ruta, y nada de etiquetas, MCP, *upgrades* ni Postgres) y nada de aprobación, tarea, adjuntos, otros elementos ni cliente local. Una petición con elemento no lleva esas afirmaciones.
- **`v: 7` solo con algo de lo anterior**, y siempre con ello: un `v` menor con algo de esto se rechaza, y un `v: 7` sin nada de esto también. Los lectores anteriores rechazan `v: 7` (`deny_unknown_fields`, versión desconocida): fallan cerrados.
- **El interruptor.** Desde la capa 3, el servidor tiene el interruptor `private_bridges` de la cuenta (ADR 0058 §7). Mientras está apagado, rechaza con `400 private_bridges_off`, antes de evaluar o registrar nada, todo grant `v: 7`, todo acceso sin `item_id`, toda afirmación `bridge_*` y los informes de los puentes (§13.19). Encendido, exige además que cada puente de `bridges` sea un agente activo de la cuenta con la identidad que registró, byte a byte. `klav log verify` acepta un acceso sin elemento solo como la llamada sin credencial de arriba (§13.7), y `klav-proxy` deja fuera todo perfil de puente o sin elemento hasta la capa 5.

**Versión 8: perfiles OAuth2 y llamadores de orquestador (ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) §2, §5 y §7).** Un superconjunto de `v: 7`, solo en el grant del proxy:

```
payload v8 = payload v7 del proxy + { callers: [ { agent_id, public_identity, label, profiles, rate_per_minute } ] }
perfil     = perfil + { oauth?: { grant_type, token_url, token_bridge?, token_auth_method,
                                  rotating_refresh, extra_params, min_ttl_secs, max_ttl_secs },
                         caller_only?: true }
```

- **`oauth`:** solo en un perfil normal con `item_id`, nunca en uno de Postgres ni en `auth_none`, y nunca con `field`: el perfil no inyecta un campo del elemento, sino el `access_token` que la capa de OAuth obtiene con su `refresh_token` o con `client_credentials`. `header` y `upstream` siguen siendo obligatorios, y el host de `upstream` lo permite una regla de `proxy` para su elemento como en cualquier perfil HTTP.
- **`grant_type`:** `"refresh_token"` o `"client_credentials"` (`OAuthGrantType`, la misma lista cerrada del elemento). **`token_auth_method`:** `"client_secret_basic"`, `"client_secret_post"` o `"none"` (`OAuthTokenAuthMethod`); `client_credentials` nunca usa `"none"`, porque la capa 1 no implementa clientes públicos de ese tipo.
- **`token_url`:** una sola gramática canónica compartida por el elemento y el grant (`klav_core::model::oauth::parse_oauth_token_url`). Es `https://host[:puerto]/ruta` o `bridge://puente/destino/ruta`, sin userinfo, consulta, fragmento, barras invertidas, espacios ni caracteres de control. El host va en ASCII normalizado (punycode, minúsculas, como `upstream`), nunca es un literal IPv4 o IPv6 ni está vacío y la ruta es canónica: empieza por `/`, sin segmentos de puntos ni barras repetidas. El puerto es 1–65535, pero el puerto por defecto se omite: `:443` explícito se rechaza, igual que cualquier puerto con ceros iniciales (`:00000443`, `:08443`). En `bridge://`, el puente y el destino siguen la gramática de nombres de destino, y la ruta tiene la misma forma. Nada se normaliza al validar: otra escritura se rechaza.
- **`token_bridge`:** obligatorio exactamente cuando `token_url` empieza por `bridge://` y prohibido con `https://`. Es el mismo `BridgeTarget` firmado de ADR 0058 (`{bridge_agent_id, target, tls}`, con `deny_unknown_fields`): `target` es el destino del `token_url`, `bridge_agent_id` es un puente de `bridges` del grant que sirve ese destino, y `tls` es `verify-full` o `pinned-spki`, nunca `"none"`, para que el host del puente no vea el `refresh_token` ni el `client_secret` en claro.
- **`extra_params`:** como mucho 4 entradas. Cada clave es `^[A-Za-z0-9_.-]{1,64}$` y no es una clave reservada de OAuth o autenticación, sin distinguir mayúsculas (`grant_type`, `refresh_token`, `client_id`, `client_secret`, `client_assertion`, `client_assertion_type`, `code`, `code_verifier`, `redirect_uri`, `username`, `password` ni `scope`). Cada valor es ASCII, no vacío y sin caracteres de control (CR y LF incluidos), y la suma de los bytes de la clave y del valor no pasa de 256. Al leer el objeto se rechaza una clave repetida: nunca se queda la última en silencio. La capa 3 escribe el cuerpo del token request como `application/x-www-form-urlencoded`, percent-codificando cada clave y cada valor.
- **`min_ttl_secs` y `max_ttl_secs`:** de 60 a 86 400, con `min_ttl_secs <= max_ttl_secs`. **`rotating_refresh`:** solo con `grant_type = "refresh_token"`.
- **`caller_only`:** el perfil solo lo usan los llamadores de `callers`, nunca un emisor ni un cliente local. No se escribe en falso. El formato permite `caller_only` en cualquier perfil para las capas de aislamiento, pero ese perfil nunca aparece en `issuers[].profiles` ni en `local_clients[].profiles`.
- **`callers`:** como mucho 16 llamadores. Cada uno es un agente distinto que no es el proxy, con su identidad pública (`0x05`), una etiqueta de 1 a 64 caracteres sin espacios Unicode alrededor ni caracteres ocultos, uno o más perfiles de este grant sin repetir y un ritmo de 1 a 6000 peticiones por minuto. Solo en un grant con perfiles. La capa 1 no lleva el llamador en las peticiones de acceso todavía: cualquier `caller`, o `oauth_refresh` combinado con otra forma de acceso, se rechaza en el formato (`oauth_fields_ok` / `caller_fields_ok`) y el servidor responde `400` antes de evaluar nada.
- **`v: 8` solo con algo de lo anterior**, y siempre con ello: un `v` menor con `callers`, `oauth` o `caller_only` se rechaza, y un `v: 8` sin nada de eso también. Los lectores anteriores rechazan `v: 8` (`deny_unknown_fields`, versión desconocida): fallan cerrados. Los campos vacíos o en falso no se escriben, así que los grants `v: 1`–`v: 7` no cambian ni un byte.
- **El interruptor.** En la capa 1 el servidor no implementa ni el runtime OAuth ni el aislamiento de llamadores: rechaza con `400` todo grant que use algo de `v: 8`, todo acceso con `caller` o `oauth_refresh`, y toda escritura de elemento con `reset_oauth_state` u `oauth_state`. `klav-proxy` y `proxy_admin` ignoran o rechazan todo perfil OAuth o `caller_only`, y un elemento OAuth nunca puede inyectarse como secreto estático ni aparecer en el navegador, `inject` o un entorno.

**Entornos (ADR [0032](decisiones/0032-entornos-por-repositorio.md) §3.1 y §4), en cualquier versión.** Tres claves nuevas en la política y una en el payload, que no se escriben vacías o en falso, así que los grants sin ellas no cambian ni un byte:

```
regla           = regla + { once?: true, origin?: "protected" }
scope de regla  = scope + { items: [ item_id ] }      ← ahora en cualquier permiso
payload         = payload + { released?: [ item_id ] }
```

- **`Scope.items` en cualquier regla** (§4.1), por ID: el servidor ve el elemento de cada petición. AND entre dimensiones, OR dentro de la lista. Ya no exige `v: 2`: solo las reglas de `proxy` siguen nombrando únicamente elementos del grant, y una regla de otro permiso nombra elementos de los proyectos compartidos. Los lectores anteriores rechazan `items` fuera de `proxy`, así que fallan cerrados.
- **`once`** (§4.2) solo con `ask`: una aprobación bajo esa regla no lleva arrendamiento, se gasta en un uso y nunca va en una tarea. Entre las reglas que aplican, el orden es `deny` > `ask once` > `ask` > `allow`, y `Decision::once` dice si el `ask` ganador es `once`.
- **`origin: "protected"`** (§3.1): una regla **heredada** del conjunto protegido. Es `ask once`, su alcance son solo sus elementos (ninguna otra dimensión: una etiqueta, un host o unas horas la dejarían sin aplicar aunque siguiera escrita), no caduca y solo puede ser de `fill`, `inject`, `reveal`, `totp`, `update` o `delete` (`Policy::check_once`). Cuenta como regla de su permiso, así que el valor por defecto deja de aplicar, pero nunca sube una petición por encima de lo que dan las demás reglas: si aplica, un `allow` o un `ask` pasa a `ask once`, y un `deny` sigue siendo `deny`. Añadir una no hace más permisiva ninguna decisión (*proptests* en `klav-core::policy`).
- **`released`**: los elementos cuya protección heredada el grant deja a propósito, porque el cliente de la persona vio su versión del entorno que los quitó. Sin repetir, hasta 1024, y ninguno nombrado aún por una regla heredada.
- El cliente de la persona no firma, y el servidor responde `400`, a un grant con `once` fuera de `ask` o una regla heredada mal formada. El servidor responde **`409`** a un grant nuevo que pierde un par `(permiso, elemento)` heredado del grant en vigor sin nombrar el elemento en `released` (`GrantPayload::lost_protection`).
- Para el servidor, un destino «pide cada vez» si `evaluate` dice `ask once` o, sin fiarse de las etiquetas, el host, el método, la ruta ni la herramienta que declara el agente, si alguna regla `once` viva de ese permiso coincide con la bóveda, el proyecto, las horas y el elemento (`Policy::may_require_once`). `passkey` y `rotate` sobre un elemento protegido se deniegan siempre, también dentro de una tarea.

### 13.5 Decisión sobre una aprobación

```
mensaje = tuple("klav/v1/sig/approval", approval_id(16), agent_id(16), petición, "approve" | "deny", u64_be(lease_until_ms), u64_be(decided_at_ms))
```

- `petición` son los bytes JSON de la petición pendiente, tal como los guarda el servidor y se le muestran a la persona.
- `lease_until_ms` es el fin del arrendamiento ("aprobar 15 min"), o `0` para "solo esta vez" y para las negativas.
- **Un entorno y sus elementos protegidos** (ADR [0032](decisiones/0032-entornos-por-repositorio.md) §3.1). Un `inject` sobre un entorno puede nombrar en `items` los demás elementos que resuelve la misma llamada. La petición pendiente gana entonces `items`, con sus IDs ordenados, y la aprobación vale **un** acceso a `item_id` y uno a cada elemento de la lista, cada uno con su propio `access` que nombra la aprobación. Nunca lleva arrendamiento ni va a una tarea. Se gasta cuando se usan todos o cuando pasa la ventana de una sola vez. Sin `items`, la petición es la de siempre byte a byte; un dispositivo anterior la rechaza (`deny_unknown_fields`) y no muestra la tarjeta.
- **Sin arrendamiento ni tarea en lo que pide cada vez** (ADR 0032 §4.2): el servidor responde `400` a una decisión con `lease_until_ms > 0`, o con «Añadir a la tarea», sobre un destino que pide cada vez (§13.4) o una petición con `items`.
- **La pasarela MCP** (ADR [0049](decisiones/0049-mcp-gateway.md) §5.4). Con el interruptor `mcp_gateway` de la cuenta encendido, la petición gana `caller`, `{"sandbox_id": …}` o `{"local_client": …}` (exactamente uno), cuando la llamada es de un sandbox o de un cliente local, y sus `claims` pueden traer `mcp_tool` y `mcp_args` (§13.16). Con el interruptor apagado no aparecen, y la petición es la de siempre byte a byte. El dispositivo comprueba la gramática de la herramienta y del cliente antes de mostrar nada; si falla, muestra una tarjeta de seguridad y no firma nada.

### 13.6 Revocación

```
mensaje = tuple("klav/v1/sig/agent-revocation", account_id(16), agent_id(16), u64_be(revoked_at_ms))
```

### 13.7 Bitácora

Cada cuenta tiene una sola cadena de eventos (diseño §6, ADR 0014 §6). El protocolo está en [`api.md`](api.md) §9.

```
hash_0 = 32 bytes en cero
hash_n = SHA-256(tuple("klav/v1/audit/event", u64_be(n), hash_{n-1}, evento_n))
cabeza = Ed25519 sobre tuple("klav/v1/sig/audit-head", account_id(16), u64_be(n), hash_n)
```

- `evento_n` son los bytes JSON exactos del `AuditEvent` (klav-proto) que guardó el servidor, con `seq = n`. Nadie lo vuelve a serializar.
- `n` empieza en 1 y no tiene huecos. Incluir `n` en el hash impide mover un evento de lugar.
- Lo que cada evento prueba por sí mismo lo fija una tabla cerrada por `action` (ADR 0030 §4). El verificador no se fía del `actor` que escribe el servidor: lo compara con la tabla, y una acción que no está en ella hace fallar la verificación.

  | `action` | `actor` | Lo respalda | Método y ruta firmados |
  |---|---|---|---|
  | `agent.access` | `agent` | petición del agente, **con cuerpo** (en `proxy`, también `method` y `path` de `claims`, y el `sandbox` para el que es la llamada, si lo nombra; el verificador rechaza un `sandbox` con otro permiso; sin elemento, solo la llamada sin credencial de un puente, con su `bridge_id` y `bridge_target`, §13.4 versión 7) | `POST /v1/agent/access` |
  | `agent.create` | `agent` | petición del agente | `POST /v1/agent/items` |
  | `agent.update` | `agent` | petición del agente | `PUT /v1/agent/items/{item_id}` |
  | `agent.trash` | `agent` | petición del agente | `POST /v1/agent/items/{item_id}/trash` |
  | `agent.ask` | `agent` | petición del agente, **con cuerpo** | `POST /v1/agent/approvals` |
  | `task.requested` | `agent` | petición del agente, **con cuerpo** | `POST /v1/agent/tasks` |
  | `task.ended` (`outcome = agent`) | `agent` | petición del agente, **con cuerpo** | `POST /v1/agent/tasks/{task_id}/end` |
  | `rotate.started` | `agent` | petición del agente, **con cuerpo** | `POST /v1/agent/rotations` |
  | `rotate.confirmed`, `rotate.cancelled` | `agent` | petición del agente, **con cuerpo**, y un `rotate.started` anterior | `POST /v1/agent/rotations/{rotation_id}/confirm` (o `/cancel`) |
  | `rotate.confirmed`, `rotate.cancelled` | `person` | solo el servidor, y un `rotate.started` anterior | — |
  | `agent.granted`, `approval.decided`, `task.decided`, `agent.revoked` | `person` | firma de la cuenta (§13.4–§13.6, §13.8) | — |
  | `agents.paused`, `agents.resumed` | `person` | firma de la cuenta (`agent-pause`, §13.9) | — |
  | `task.ended` (`outcome = person`) | `person` | firma de la cuenta (`task-end`, §13.8) | — |
  | `sandbox.issued` | `agent` | petición del proxy, **con cuerpo** | `POST /v1/agent/sandboxes` |
  | `sandbox.claimed` | `agent` | petición del proxy, **con cuerpo**, y un `sandbox.issued` anterior | `POST /v1/agent/sandboxes/{sandbox_id}/claimed` |
  | `sandbox.revoked` | `agent` | petición del proxy, **con cuerpo**, y un `sandbox.issued` anterior | `POST /v1/agent/sandboxes/{sandbox_id}/revoked` |
  | `sandbox.revoke_requested` | `person` | firma de la cuenta (`sandbox-revoke`, §13.11) | — |
| `agent.egress_pinned` | `person` | firma de la cuenta (`agent-egress`, §13.13) | — |
  | `sandbox.store_reset` | `agent` | petición del proxy, **con cuerpo** (`{store_epoch}`, §13.12) | `POST /v1/agent/sandboxes/epochs` |
  | `bridge.connected` | `agent` | petición del proxy, **con cuerpo** (`{attach, channel_name, channel_key_sha256}`), y dentro la firma `bridge-attach` del puente (§13.19) | `POST /v1/agent/bridge/attached` |
  | `bridge.conflict` | `agent` | petición del proxy, **con cuerpo** (`{bridge_agent_id, live_instance_id, new_instance_id}`) | `POST /v1/agent/bridge/conflict` |
  | `task.ended` (`outcome = revocation`), `agent.denied`, `item.created`, `item.updated`, `item.trashed`, `item.restored`, `item.purged`, `project.rotated`, `passkey.used` | `person` | solo el servidor | — |
  | `task.ended` (`outcome = expiry`), `agent.registered` | `agent` | solo el servidor | — |

- Eventos de un agente. Llevan su petición firmada (§13.3), con el cuerpo si mide hasta 16 KiB (`MAX_PROOF_BODY`). El servidor rechaza con `400` un cuerpo mayor en las rutas marcadas **con cuerpo**, así que en ellas el cuerpo es obligatorio. El verificador comprueba:
  - que el método y la ruta firmados sean los de la acción, y que el `item_id` o el `task_id` de la ruta sean los del evento;
  - que el cuerpo coincida con su resumen y se lea como la petición de esa ruta;
  - que el elemento, el permiso, la razón (sin espacios a los lados) y el host (`claims.domain`) del evento sean los firmados. En `agent.create`, la bóveda y el proyecto también; el permiso de `agent.create`, `agent.update` y `agent.trash` es `create`, `update` y `delete`. En `agent.ask`, la bóveda y el proyecto también, y el permiso firmado tiene que ser `create`, `update` o `delete`. `task.requested` y el fin por el agente no llevan elemento, permiso ni host. Los pasos de un cambio asistido (ADR 0022 §5) llevan el permiso `rotate`; el host de `rotate.started` es el `claims.domain` firmado, normalizado;
  - que el par `(agent_id, nonce)` no se repita en la cadena, y que `|timestamp − at| ≤ 5 min` (T25);
  - la firma, con la identidad del agente que da `GET /v1/agents`, pero solo si antes, en la cadena, un `agent.granted` verificó con esa misma identidad (el mensaje del grant la incluye, §13.4). Una identidad listada sin ese aval hace fallar la verificación. Un agente que el servidor ya no lista no hace fallar nada: queda como aviso y su firma no se comprueba, pero el resto de las reglas sí.

- La vida de un sandbox (ADR 0036 §9, E3.3). El proxy de credenciales firma cada paso; el evento solo dice el proxy (`agent_id`) y, en `sandbox.revoked`, el motivo firmado en `outcome`, sin elemento, permiso, razón, host, tarea ni aprobación. Lo demás (el emisor, la etiqueta, los perfiles, `expires_at`, la llave del canal) queda en el cuerpo firmado. El verificador exige:
  - en `sandbox.issued`, un cuerpo `{sandbox_id, issuer_id, label, profiles, expires_at}` con una etiqueta de 1 a 64 caracteres sin espacios a los lados ni caracteres ocultos (`klav_core::text::is_hidden`), de 1 a 6 perfiles sin repetir cuyos nombres siguen la regla del grant (de 1 a 32 minúsculas, dígitos o `-`, empezando por una letra; `klav_proto::agent::profile_name_ok`), un emisor que no es el proxy y un `sandbox_id` que la cadena no emitió antes;
  - en `sandbox.claimed`, `{channel_key_sha256}` de 32 bytes (§13.10), y en `sandbox.revoked`, `{reason}`, uno de `stop`, `ttl`, `inactivity`, `theft`, `released` o `issuer_removed`;
  - que el reclamo y el fin nombren en su ruta un sandbox que **el mismo proxy** emitió antes en la cadena, cada uno una sola vez, ninguno después del fin, y `theft` o `released` solo después del reclamo.

  Avisa (sin error) de un `sandbox.issued` o un `sandbox.claimed` con el proxy o el emisor en pausa. El fin nunca avisa: solo quita acceso. Un `klav log verify` anterior a estas acciones falla ante la primera (la tabla es cerrada).

  La revocación de la persona (capa 5a, §13.11) añade a la tabla `sandbox.revoke_requested` y a los motivos `person` (con el `at` de la revocación que responde) y `person_local`. `sandbox.revoke_requested` solo puede pedirlo la persona, con la firma de la cuenta. El servidor acepta un fin `person` solo si tiene registrada una revocación de ese proxy con ese `at` que cubre el sandbox. `person_local` (la persona por el *socket* local del proxy, E3.5) no responde a ninguna; el servidor lo acepta desde la capa 11 (la que lo manda), solo como `{"reason":"person_local"}`, y antes lo rechazaba con `400`: solo lo firma la llave del proxy (riesgo residual 64). Todo verificador publicado ya lo comprueba (este, de la capa 5a). El verificador acepta los tres y comprueba: la firma de la cuenta; que el `at` firmado de cada proxy y alcance crezca; que un sandbox nombrado lo haya emitido antes ese proxy; que el evento se haya registrado a no más de 5 min del `at` firmado (§13.11); que la lista de un `all` sea exactamente la que rehace de la cadena y del `at` firmado (§13.11); y que un fin `person` venga después de una revocación de ese proxy que cubre su sandbox, con ese `at`. Un fin con `person` o `person_local` solo vale como objeto JSON (el servidor rechaza la forma de arreglo de cualquier fin; el verificador sigue aceptándola en los motivos anteriores, como antes). Un `sandbox_id` o `sandbox_ids` en cualquier otra acción es un error. Avisa, sin error, como con la pausa (ADR 0033 §7.6), de una llamada permitida o de un reclamo de un sandbox después de su revocación por la persona. Un `klav log verify` anterior a esta capa falla ante el primero de los tres.

  El almacén nuevo del proxy (capa 5a, latido, §13.12) añade `sandbox.store_reset`. El verificador exige un cuerpo `{store_epoch}` de 16 bytes, que sea un objeto JSON (la forma de arreglo `["…"]` no vale) y sin otros campos, y sin `outcome` en el evento, y que ese proxy no haya nombrado antes esa época en la cadena; otro proxy puede tener los mismos bytes. La época del último `sandbox.store_reset` de cada proxy cuya firma comprobó (un proxy avalado por un grant, como en el resto de la tabla) sale en el informe (`VerifyReport::store_epochs`, con su posición), y es la única con la que un dispositivo acepta un latido. Un proxy que el servidor ya no lista no tiene época en el informe. Avisa, sin error, de un `sandbox.store_reset` con el proxy en pausa, porque el servidor rechaza toda petición firmada de un agente en pausa salvo `me`. Un `klav log verify` anterior a esta capa falla ante el primero.

  Los puentes privados (ADR 0058 §7, capa 3) añaden `bridge.connected` y `bridge.conflict`, y dos campos al evento, `bridge_id` y `bridge_target`, que no se escriben vacíos. Los dos informes solo dicen el proxy (`agent_id`) y el puente (`bridge_id`): nada de elemento, bóveda, proyecto, permiso, razón, host, destino ni resultado. El verificador exige un cuerpo que sea un objeto JSON en su formato, con el puente del evento, y que ese puente esté en los `bridges` del último grant del proxy que avaló la firma de la cuenta. En `bridge.connected`, además, que la firma `bridge-attach` del puente verifique con la identidad de ese grant para esta cuenta y este proxy, que `at_ms` esté a no más de 5 min de la hora del evento, que cada destino del `attach` esté en el grant para ese puente, y que ningún `bridge.connected` anterior haya usado el mismo `(puente, nonce)`; avisa, sin error, de un `attach` con el proxy o el puente en pausa o con el puente revocado. Un `agent.access` sin elemento solo vale con `proxy`, `bridge_id` y `bridge_target` firmados (`AccessRequest::target_shape_ok`), iguales a los del evento, y sin bóveda, proyecto, adjuntos, aprobación ni tarea; uno con elemento no lleva esos campos. `bridge_id` o `bridge_target` en cualquier otra acción es un error. Un `klav log verify` anterior a esta capa falla ante el primero.

  La salida firmada (capa 4, §13.13) añade `agent.egress_pinned`. El evento solo puede pedirlo la persona, con la firma de la cuenta, y lleva los campos de los que se rehace el mensaje: el agente (`agent_id`), `decided_at` = `at_ms` y `networks`, la lista de redes en su forma de texto; la lista vacía está presente como `[]`, porque quita el pin. No lleva `signed`: el mensaje es solo la tupla. El verificador comprueba que cada red se lea en forma canónica (bits de equipo a cero y prefijo en rango), que la lista esté estrictamente ordenada por los bytes binarios de sus entradas, sin duplicados y con 16 entradas como mucho; que la firma de la cuenta verifique; y que el `at_ms` firmado crezca para ese agente. El pin vigente de cada agente sale en el informe (`VerifyReport::egress_pins`); cuando la lista firmada es vacía, el pin deja de estar vigente. Un `networks` en cualquier otra acción es un error. Un `klav log verify` anterior a esta capa falla ante el primer `agent.egress_pinned`.
- Pasos de un cambio asistido. La confirmación o la cancelación (del agente o de la persona desde la tarjeta del elemento) no firman el host. El verificador exige que su agente, su elemento, su host y, si lo nombra, su tarea sean los de un `rotate.started` permitido que vino antes en la cadena; un `rotate.started` permitido sin tarea, elemento o host hace fallar la verificación. El paso de la persona no lleva permiso ni razón.

  En `agent.create` y `agent.update` con un cuerpo mayor de 16 KiB (el elemento cifrado), la ruta sigue fijando el elemento y el permiso; la razón y el host solo los atestigua el servidor. La bóveda y el proyecto de los demás eventos de agente, el `approval_id`, el `task_id` de la tarea que dejó pasar un uso, el `outcome` y las alertas los escribe el servidor.
- Grants, decisiones, revocaciones y pausas. Llevan los bytes firmados (o, en la revocación, el fin de una tarea y las pausas, los campos de los que se rehace la tupla) y la firma de la cuenta (§13.4–§13.6, §13.8, §13.9). Lo que el evento dice debe salir de esos bytes:
  - en `agent.granted`, la cuenta y el agente del payload deben ser los del evento;
  - en `approval.decided`, la aprobación, el agente, la bóveda, el proyecto, el elemento y el permiso deben ser los de la petición firmada, y la razón y el host, si el evento los lleva, también;
  - los demás no llevan elemento, permiso, razón ni host.
- Lo que solo atestigua el servidor no puede llevar permiso, razón, host, petición de agente ni firma de la cuenta. El contenido de los cambios de la persona ya lo protege el AEAD; el evento solo dice cuándo ocurrió.
- Al leer la cadena, cada página de `GET /v1/audit?after=` debe empezar en `after + 1` y seguir sin huecos. Una página vacía antes de `head_seq` es un error.
- Un dispositivo de confianza que verificó la cadena hasta `n` firma la cabeza `(n, hash_n)` con la identidad de la cuenta y la sube. También la guarda en `audit-head.json` en su directorio local, con el `account_id` de la cuenta: un archivo de otra cuenta no se usa, y uno sin `account_id` (anterior a la capa 05) se toma como propio y se reescribe. Si no hay archivo y la cadena tiene eventos, el verificador avisa de que es la primera verificación en ese dispositivo. En adelante, una cadena que ya no llegue a ese hash (evento editado, borrado o reordenado) o que sea más corta se rechaza.
- El servidor guarda una cabeza por dispositivo y posición (una que el dispositivo ya subió, o una anterior a su última, no se guarda otra vez) y lista las 100 más recientes de la cuenta más la última de cada dispositivo (la de `n` más alto), para 1 000 dispositivos como mucho ([`api.md`](api.md) §9). La lista es decisión del servidor: puede omitir cabezas (T12, riesgo residual 10).
- El servidor puede **omitir** eventos posteriores a la última cabeza firmada (no los puede probar nadie más que él). Es el riesgo residual de T12. También puede **reordenarlos**, encadenándolos de nuevo, mientras ninguna cabeza firmada los cubra: por ejemplo, poner un `all` antes del `sandbox.issued` de un sandbox, que entonces no lo cubre.

### 13.8 Decisión sobre una solicitud de tarea

ADR [0021](decisiones/0021-solicitudes-de-tarea.md) §4. Tipos `TaskRequest` y `TaskDecision` en `klav-core::task`; vectores en `agentes.json`.

```
mensaje = tuple("klav/v1/sig/task-decision", task_id(16), agent_id(16), solicitud, decisión, "approve" | "deny", u64_be(decided_at_ms))
fin     = tuple("klav/v1/sig/task-end", account_id(16), task_id(16), agent_id(16), u64_be(ended_at_ms))
```

- `solicitud` son los bytes JSON de la solicitud del agente, tal como los guarda el servidor; vacía en una tarea ofrecida por la persona (ADR 0022 §6). Es el cuerpo exacto del `POST /v1/agent/tasks` del agente, que ya va firmado por él (§13.3), así que su resumen coincide con el de la petición firmada:
  ```
  {v: 1, task, reason, duration_secs, access: [{vault_id, project_id, item_id, permissions, domain?}]}
  ```
  - `task` (1–120 caracteres) y `reason` (1–500) sin caracteres de control, de formato (`Cf`: *bidi* como U+202A–U+202E y U+2066–U+2069, de ancho cero) ni separadores de línea o párrafo (`Zl`, `Zp`), desde la capa 06 de la ronda 2026-11 (`klav_core::text::is_hidden`). Lo comprueban el cliente, el runtime y el servidor. Van en claro (T20).
  - `duration_secs` entre 300 y 86 400.
  - `access`: de 1 a 50, un elemento una sola vez; `permissions` sin repetir, entre `fill`, `totp`, `inject`, `update`, `passkey` y `rotate` (nunca `reveal`, `delete`, `list` ni `create`); `domain` es un host.
- `decisión` son los bytes JSON de la decisión, también guardados tal cual:
  ```
  {v: 1, task_id, agent_id, revision, expires_at_ms, access: [{vault_id, project_id, item_id, permissions, domains, added_by_klav}], offer?: {task, reason}}
  ```
  - `revision` empieza en 1. Cada «Añadir a la tarea» firma una decisión nueva con `revision + 1`, el mismo `expires_at_ms` y sin quitar nada de la anterior.
  - `domains` son los hosts aprobados, en minúsculas; vacío para elementos sin sitio (tarjetas, llaves de API).
  - `added_by_klav` es la lista de permisos que añadió el cliente de la persona (`totp`, `passkey`), un subconjunto de `permissions`. Es una lista y no un booleano porque Klav añade `totp` a un acceso que ya tiene el `fill` que pidió el agente.
  - En la primera decisión, cada elemento aprobado está en la solicitud y cada permiso lo pidió el agente o está en `added_by_klav`; `expires_at_ms` es posterior a `decided_at_ms` y no pasa de `decided_at_ms + min(duration_secs, 86 400) · 1000`.
  - Una negativa lleva `revision = 1`, `access` vacío y `expires_at_ms = 0`.
  - `rotate` exige al menos un host en `domains` (T99): sin sitio no hay página de cambio que comprobar.
  - `offer` solo existe en una **tarea ofrecida** (ADR 0022 §6): la persona la firma sin solicitud del agente, así que `solicitud` va vacía y el título y el motivo los escribe ella (`task` de 1–120 caracteres y `reason` de 1–500, sin caracteres de control). La primera decisión de una tarea ofrecida lleva `revision = 1`, vence después de `decided_at_ms` y no más de 24 h después, y `added_by_klav` solo contiene `totp` o `passkey`. Cada «Añadir a la tarea» conserva el mismo `offer`. Una decisión sobre una solicitud del agente no lleva `offer`; si falta, el campo no se serializa y los bytes de una decisión anterior no cambian. Vector: `task_offer` y `task_offer_signature` en `agentes.json`.
- `fin` lo firma la persona al terminar una tarea, con la misma forma que la revocación (§13.6). El agente que termina su propia tarea no firma nada más: su petición ya va firmada (§13.3).

### 13.9 Pausa y reanudación de los agentes

ADR [0033](decisiones/0033-agentes-desde-la-app-de-mac.md) §7. Funciones `sign_pause` y `verify_pause` en `klav-core::crypto::agent`; vectores en `agentes.json`.

```
mensaje = tuple("klav/v1/sig/agent-pause", account_id(16), alcance, estado, u64_be(at_ms), u64_be(until_ms))
```

- `alcance`: los 3 bytes ASCII `all` (todos los agentes de la cuenta, también los que se aprueben después), o los 16 bytes crudos del `agent_id` (un agente). Como las longitudes son distintas, un alcance no se puede leer como el otro.
- `estado`: `pause` o `resume`, en ASCII.
- `at_ms`: cuándo decidió la persona, en milisegundos Unix.
- `until_ms`: fin de la pausa en milisegundos Unix, o `0` si no tiene fin. Una reanudación lleva siempre `0`. El fin de una pausa con duración no necesita otra firma: `until_ms` ya va firmado.
- El servidor rechaza una decisión con `|ahora − at_ms| > 5 min`, como la revocación, y una cuyo `at_ms` no sea mayor que el de la última decisión del mismo alcance. Así no se puede repetir una reanudación vieja.
- En la bitácora, `agents.paused` y `agents.resumed` (§13.7) llevan la firma de la cuenta y los campos de los que se rehace el mensaje: el agente (ninguno si el alcance es `all`), `decided_at` = `at_ms` y, en una pausa con fin, `until` = `until_ms`. No llevan `signed`, igual que la revocación: el mensaje es solo la tupla.
- El servidor responde ese `409` con `last_at` = el `at_ms` de la última decisión del alcance. El cliente vuelve a firmar una **pausa** (nunca una reanudación) en `max(ahora, last_at + 1)` si eso queda a 5 minutos o menos de su reloj y antes de `until_ms`; es otra firma sobre otra tupla, no se reutiliza la anterior.
- El verificador comprueba además que el `at_ms` de cada alcance crezca a lo largo de la cadena. Avisa (sin error) de cada `agent.access`, `agent.create`, `agent.update`, `agent.trash`, `rotate.started`, `rotate.confirmed` o `rotate.cancelled` con `outcome = allow` y firmado por un agente en pausa: después de una pausa firmada de su alcance o de `all`, y antes de la reanudación firmada de ese alcance o de que `at` llegue a `until_ms`. Un `rotate.*` de la persona (`actor = person`, sin firma del agente) no avisa: cerrar un cambio es suyo. Una cancelación del agente sí, porque el servidor rechaza toda petición firmada de un agente en pausa.

### 13.10 Paquete de un sandbox (`ksb1_`)

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) §4 y §5. Funciones en `klav-core::crypto::sandbox`; vectores en [`docs/vectores/sandbox.json`](vectores/sandbox.json).

El **paquete** es lo que el emisor le da a un sandbox para que su reenviador lo reclame ante el proxy. **No es una llave de Klav:** no descifra nada ni firma nada ante el servidor. Su secreto se gasta con el primer reclamo (ADR 0036 §5).

```
paquete = 0x01 ‖ sandbox_id(16) ‖ secreto(32) ‖ u64_be(vence_ms) ‖ huella(32) ‖ lp(url)
texto   = "ksb1_" ‖ BASE64URL-SIN-RELLENO(paquete)
spki    = 30 2a 30 05 06 03 2b 65 70 03 21 00 ‖ ed25519_pk(32)          (44 bytes, RFC 8410)
huella  = SHA-256(spki)
resumen = SHA-256(tuple("klav/v1/sandbox/secret", sandbox_id(16), secreto(32)))
```

- **El primer byte es la versión** (`0x01`). No lleva byte de tipo: no es un blob de §3, y el prefijo `ksb1_` ya dice qué es.
- `sandbox_id`: 16 bytes que elige el proxy al crear el sandbox.
- `secreto`: 32 bytes aleatorios nuevos del proxy. El proxy no lo guarda: guarda el `resumen`, que lleva el `sandbox_id` dentro para que el resumen de un sandbox nunca sirva para otro, y lo compara en tiempo constante.
- `vence_ms`: cuándo vence el sandbox, en milisegundos Unix; nunca `0`.
- `huella`: el SHA-256 del `SubjectPublicKeyInfo` DER de la llave Ed25519 de la **identidad del proxy** (§6.2), la misma que la persona comparó con las 6 palabras al emparejarlo. Es lo que el reenviador fija en el canal TLS (ADR 0036 §6): el proxy la presenta como llave pública en bruto (RFC 7250) o dentro de un certificado autofirmado, y la huella es la misma en los dos casos. Las firmas de Klav sobre esa llave no se confunden con la de TLS 1.3: todo mensaje de Klav empieza con `lp(etiqueta)`, cuyos 4 primeros bytes son una longitud corta, y el de `CertificateVerify` de TLS 1.3 empieza con 64 bytes `0x20` (RFC 8446 §4.4.3).
- `url`: dónde el reenviador llega al proxy, `tls://HOST:PUERTO`, como mucho 255 bytes. `HOST` es un nombre DNS en minúsculas (etiquetas de `[a-z0-9-]`, de 1 a 63 bytes, sin `-` al principio ni al final), una IPv4 con cuatro decimales o una IPv6 entre corchetes en minúsculas; `PUERTO` va de 1 a 65535, en decimal y sin ceros a la izquierda. En esta versión no hay otro esquema.
- **El emisor arma el paquete** con lo que le responde el proxy (`sandbox_id`, `secreto`, `vence_ms`) y con la huella y la `url` de **su propio grant**, firmado por la cuenta (§13.4). Así, un proceso que se haga pasar por el proxy no puede mandar el sandbox a otro sitio: el proxy de verdad no conoce su secreto.
- Al decodificar se ignoran los espacios en blanco alrededor del texto y se rechaza: otro prefijo, base64url inválido, otra versión, un paquete más corto que su parte fija, `vence_ms = 0`, una longitud de `url` que no coincide con lo que sigue (ni bytes de más ni de menos) y una `url` que no cumple la regla de arriba.
- El paquete y el secreto nunca van a un registro, a un mensaje de error ni a la salida `--json` de `klav sandbox start` (ADR 0036 E6.1).
- **La llave de Tailscale de un sandbox nunca va en el paquete:** viaja aparte, en `KLAV_TAILNET_KEY` (ADR [0042](decisiones/0042-sandboxes-for-daily-use.md) §4).
- **La llave del canal.** El reenviador presenta en el canal una llave Ed25519 suya, nueva en cada arranque (ADR 0036 §5). El proxy registra el reclamo con `channel_key_sha256 = SHA-256(spki)` de esa llave, con el mismo `spki` de arriba: los dos extremos del canal fijado se nombran igual. Vectores de las tres peticiones del proxy (§13.3, §13.7) en [`docs/vectores/sandbox-events.json`](vectores/sandbox-events.json).
- **El canal** (ADR 0036 §6, capa 6). Es TLS 1.3 con `rustls` y el proveedor `aws-lc-rs`, y nada de lo que sigue es criptografía propia: TLS hace el intercambio y las firmas del *handshake* las verifica `rustls` (`verify_tls13_signature_with_raw_key`).
  - **Llaves en bruto (RFC 7250) en los dos extremos,** sin certificados: el proxy presenta el `spki` de la llave Ed25519 de su identidad, y el reenviador el de su llave del canal. El esquema de firma es solo `ed25519`.
  - **Solo TLS 1.3,** sin reanudación de sesión: cada conexión vuelve a probar su llave. TLS 1.2 se rechaza en los dos lados.
  - **El reenviador acepta al proxy** solo si presenta exactamente una llave, es un `spki` Ed25519 y `SHA-256(spki) = huella`, comparado en tiempo constante. No mira el nombre del servidor (la huella nombra al proxy, no el DNS) ni la fecha (una llave en bruto no vence).
  - **El proxy exige una llave al reenviador,** exactamente una y Ed25519, y no decide en el *handshake* si esa llave puede algo: una llave nueva es como empieza todo reclamo. Lo decide después, por `SHA-256(spki)` de la llave que el *handshake* probó, nunca por algo que diga la petición.
  - **Lo que firma cada llave.** La identidad del proxy firma en el canal solo el contenido de un `CertificateVerify` de servidor de TLS 1.3 (64 bytes `0x20`, `"TLS 1.3, server CertificateVerify"`, un `0x00` y un *hash* de 32 o 48 bytes). La llave del canal firma solo el de cliente. `klav-core` (`crypto::channel::TlsSigner`) rechaza cualquier otro mensaje, así que la llave de la identidad nunca sale de `klav-core` y el canal no la puede usar para firmar un mensaje de Klav.

#### 13.10.1 Los certificados efímeros del modo (b)

ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §1.1. Funciones en `klav-core::crypto::sandbox_ca`, detrás de la *feature* no predeterminada `sandbox-ca` (solo la activa `klav-forward`; `klav-wasm` nunca). La disposición es la de `x509-cert` con su *feature* `builder`; las firmas, las de `ed25519-dalek`. No es un formato de Klav con versión: son certificados X.509 v3 estándar que viven lo que vive el sandbox y que nadie guarda fuera de `~/.klav-forward/mode-b/`.

`klav-forward up`, tras el reclamo, llama una vez a `issue(hosts, ahora, vence)` con los hosts que firmó la persona (los de `upstream` de los perfiles y sus hosts de túnel, cada uno como `TunnelHost`) y el vencimiento del sandbox. Recibe el certificado de la CA, el de la hoja y la llave de la hoja como `TlsSigner`. **La llave de la CA firma exactamente dos certificados, el suyo y la hoja, y se borra antes de que `issue` vuelva:** el firmante se niega a una tercera firma, la llave nunca sale de la función y `SigningKey` se pone a cero al soltarse. Así ningún proceso del sandbox, el reenviador incluido, puede emitir un certificado para un host que la persona no firmó, haga lo que haga un cliente con las restricciones de nombre de la CA.

| | CA | Hoja |
|---|---|---|
| Llave | Ed25519 nueva (RFC 8410, el algoritmo sin parámetros) | Ed25519 nueva |
| Sujeto | `CN=Klav sandbox CA` | `CN=Klav sandbox` |
| Emisor | ella misma | el sujeto de la CA, byte a byte |
| Serie | 16 bytes aleatorios, positivo (bit alto a 0, el siguiente a 1) | igual |
| Validez | `ahora − 5 min` … `vence` | la misma |
| *Basic constraints* (crítica) | CA, longitud de ruta 0 | no es CA |
| *Key usage* (crítica) | `keyCertSign` | `digitalSignature` |
| *Name constraints* (crítica) | `dNSName` permitidos: la `base` de cada host (el nombre exacto, o lo que sigue a `*.`) | — |
| *Extended key usage* | — | `serverAuth` |
| *Subject alternative names* | — | cada host tal cual (`*.base` para un comodín) |
| *Subject key identifier* | `SHA-256(llave)` (los 32 bytes de la llave en bruto) | `SHA-256(llave)` |
| *Authority key identifier* | — | el *subject key identifier* de la CA |

- **Entradas que se rechazan:** ningún host, más de 30, un host repetido, y una validez vacía, que termina antes de `ahora` o que dura más de 24 horas (lo más que vive un sandbox, ADR 0036 §4). La gramática de `TunnelHost` (§13.4, versión 5) ya deja fuera los literales IP, `*` solo, `*.*`, mayúsculas, puertos y dominios de primer nivel sueltos.
- **Lo que limita de verdad es la lista de SAN de la hoja.** Una restricción `dNSName` con `base` permite `base` y cualquier nombre debajo (RFC 5280 §4.2.1.10), más que un comodín de una etiqueta: la restricción es defensa en profundidad, y si un cliente la ignora no se abre nada, porque ya no queda llave para firmar otra hoja.
- **La llave de la hoja firma solo el `CertificateVerify` de servidor de TLS 1.3** del servidor TLS local del reenviador (el mismo `TlsSigner` de arriba, del lado del servidor). Nunca sale de `klav-core`.
- **PEM:** `ca.pem` y el certificado de la hoja se escriben en PEM (RFC 7468: base64 en líneas de 64 caracteres entre `-----BEGIN CERTIFICATE-----` y `-----END CERTIFICATE-----`). Nada de esto es secreto.
- Sin vectores fijos: las llaves y las series son aleatorias por diseño. Las pruebas de `sandbox_ca` analizan los dos certificados con `x509-cert`, verifican las firmas Ed25519 y comprueban cada campo de la tabla.

### 13.11 La persona revoca sandboxes

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) E3.3 (capa 5a). Funciones `sign_revoke` y `verify_revoke` en `klav-core::crypto::sandbox`; vectores en [`docs/vectores/sandbox-revoke.json`](vectores/sandbox-revoke.json).

```
mensaje = tuple("klav/v1/sig/sandbox-revoke", account_id(16), proxy_id(16), alcance, u64_be(at_ms))
```

- `proxy_id`: el agente que es el proxy de credenciales de esos sandboxes.
- `alcance`: los 3 bytes ASCII `all` (todos los sandboxes de ese proxy que la bitácora emitió antes de esta revocación), o los 16 bytes crudos del `sandbox_id` (uno). Como en la pausa (§13.9), las longitudes distintas impiden leer un alcance como el otro.
- `at_ms`: cuándo revocó la persona, en milisegundos Unix. Sirve contra la repetición: el servidor rechaza un `at_ms` a más de 5 min de su reloj y uno que no sea mayor que el de la última revocación del mismo proxy y alcance (`409` con `last_at`, como la pausa). Qué sandboxes cubre `all` lo decide el orden de la bitácora (los emitidos antes del evento); `at_ms` solo deja fuera los que ya vencieron, con la ventana del reloj (abajo).
- En la bitácora, `sandbox.revoke_requested` (§13.7) lleva la firma de la cuenta y los campos de los que se rehace el mensaje: el proxy (`agent_id`), `decided_at` = `at_ms` y, con un sandbox, `sandbox_id`; sin él, el alcance es `all`. Con `all`, `sandbox_ids` lista, ordenados por sus 16 bytes, los sandboxes de ese proxy que el servidor leyó con el cerrojo de la cuenta: los que tienen su `sandbox.issued` antes en la cadena, ningún `sandbox.revoked` antes y `expires_at > at_ms − 5 min`, con el `at_ms` firmado (`klav_proto::sandbox::all_covers`, la misma regla en el servidor y en el verificador). Incluye los que la persona ya revocó y el proxy aún no terminó, y los que vencieron hace menos de 5 min: la ventana del reloj hace la regla más amplia, no más estrecha, para que un dispositivo con el reloj hasta 5 min adelantado no deje fuera un sandbox que el servidor todavía cuenta como vivo (uno ya vencido queda bloqueado igual). Así, ninguna hora que ponga el servidor decide qué cubre `all`. El `at` del propio evento, que nadie firma, debe estar a no más de 5 min (`CLOCK_SKEW_MS`) del `at_ms` firmado: el servidor rechaza un `at_ms` más lejos de su reloj y registra el evento con esa misma lectura del reloj, así que una cadena honesta siempre pasa. Ya no decide la lista, así que es solo una comprobación de cordura. Lo que el servidor sí decide es la posición del evento en la cadena, y con ella qué sandboxes se emitieron antes: eso lo cubre lo que §13.7 dice de omitir y reordenar tras la última cabeza firmada. La lista no la firma la cuenta, pero se rehace byte a byte de la cadena y del `at_ms` firmado, y el verificador la compara así. No lleva `signed`: el mensaje es solo la tupla.
- La posición `seq` de ese evento es el cursor con el que el proxy lee las revocaciones (`api.md` §8.8).

### 13.12 Época del almacén y latido del proxy

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) E3.3 (capa 5a, latido). Tipos `SandboxStoreReset` y `SandboxHeartbeat` en `klav-proto::sandbox`; comprobación del dispositivo en `klav-client::sandbox_state::check_heartbeat`; vectores en [`docs/vectores/sandbox-heartbeat.json`](vectores/sandbox-heartbeat.json). Las dos son peticiones firmadas del proxy (§13.3), sin etiqueta nueva. Las rutas, lo que el servidor rechaza y quién puede llamarlas están en `api.md` §8.8 desde la capa 5a (latido, rutas); el proxy las manda desde esa misma capa.

- **La época del almacén.** Cada almacén nuevo del proxy, también el primero, crea una época de 16 bytes al azar, y el proxy la registra antes de su primer latido con `POST /v1/agent/sandboxes/epochs` (la ruta, decidida por Omar el 2026-11-13) y el cuerpo `{"store_epoch": <16 bytes en base64url sin relleno>}`, un objeto JSON sin otros campos. En la bitácora es `sandbox.store_reset` (§13.7). Un proxy nunca usa una época dos veces: el verificador rechaza una que ese proxy ya nombró en la cadena, y el servidor la guarda en `sandbox_store_epochs` (migración 0019), y contesta `409` a una repetida y `400` a un cuerpo que no es un objeto JSON, sin registrar nada.
- **El latido.** `PUT /v1/agent/sandboxes/state` con el cuerpo:

  ```
  {"v": 1, "store_epoch": <16 bytes>, "seq": u64, "sent_at_ms": i64,
   "sandboxes": [{"id": <sandbox_id>, "connected": bool, "last_seen_at": i64 opcional}]}
  ```

  Sin otros campos en ningún nivel, y el cuerpo es un objeto JSON: el servidor contesta `400` a la forma de arreglo y no la guarda. `v` es 1. `seq` empieza en 1 y crece con cada latido de esa época; el proxy lo guarda antes de mandarlo, junto con la época, en su propio archivo junto al almacén (`<nombre>.sandbox-heartbeat`, 0600, con versión; `api.md` §8.9), así que el formato del almacén no cambia (decidido por Omar el 2026-11-13; el ADR, E3.3, pone `seq` en el almacén del proxy). Un latido que el servidor rechaza en pausa se guarda ahí y sale tal cual al reanudarse; si entonces el servidor lo rechaza con un `400`, se descarta y sale uno nuevo. Un archivo que falta o no se lee empieza una época nueva. `sent_at_ms` es la hora del proxy al firmar el latido (mayor que 0); la edad sale de ahí, no del `timestamp` de la petición, que el proxy firma de nuevo cada vez que lo manda (también el latido que guardó durante una pausa, al reanudarse). Como mucho 100 sandboxes (`MAX_HEARTBEAT_SANDBOXES`, decidido por Omar el 2026-11-13; subirlo después es caro, porque un dispositivo que lee más rechaza el latido en el paso 3, como error de seguridad), sin repetir; un proxy con más nombra primero los conectados y luego los vistos más recientemente. Así el cuerpo cabe siempre entero en los 16 KiB de `MAX_PROOF_BODY`. `last_seen_at` falta si el proxy nunca supo de ese sandbox, y si está, es mayor que 0 y no posterior a `sent_at_ms`. El latido no va a la bitácora: el servidor guarda solo el último de cada proxy (`sandbox_heartbeats`, migración 0019) y lo devuelve tal como se firmó.
- **Lo que comprueba el dispositivo** (`check_heartbeat`), con la identidad del proxy que avala un grant verificado:
  1. el método y la ruta firmados son `PUT /v1/agent/sandboxes/state`, con el cuerpo, que coincide con su resumen;
  2. la firma de §13.3, con el nonce de 16 bytes;
  3. el cuerpo es un latido con la forma de arriba.

  Si algo de esto falla, es un error de seguridad. Después:
  4. la época es la del último `sandbox.store_reset` de ese proxy en la cadena verificada. Si no hay ninguno, o es otra, el latido no cuenta y la app dice que el proxy no da señales;
  5. un `sent_at_ms` más de 5 min por delante del reloj del dispositivo tampoco cuenta;
  6. dentro de esa época, un `seq` menor que el mayor que el dispositivo ya aceptó es un *rollback* (T7, T168), con el mismo error que las demás marcas de agua.

  La edad del latido se mide desde `sent_at_ms`, nunca desde el servidor. Un latido solo dice cuándo se conectó cada sandbox: no hace vivo, terminado ni revocado a ninguno. Eso sale solo de la cadena, y un sandbox que el latido nombra y la cadena no muestra vivo se ignora.
- **Riesgo residual: el orden de las épocas.** La cadena no ordena los `sandbox.store_reset` por su hora. Un servidor deshonesto que tenga dos que el proxy firmó con menos de 5 min de diferencia puede registrarlos al revés, y entonces la época vieja queda como la actual y los latidos vivos se descartan como de otra época: la app dice que el proxy no da señales. Solo puede hacer que un proxy vivo parezca callado, como ya puede reteniendo latidos; no puede hacer que uno muerto parezca vivo ni que un sandbox vivo parezca terminado. No hay regla de horas crecientes porque fallaría con cadenas honestas cuando el reloj del proxy retrocede.
- **La marca de agua de `seq`.** La comprobación la recibe del llamador, una por proxy y época. La lista de sandboxes de la persona (`klav-client::sandboxes`) la guarda en `sandbox-marks.bin` (§12.2) y la sube con cada latido que cuenta. La lee, con el cerrojo del directorio, antes de pedir `GET /v1/sync`, y compara el latido con esa: así otro proceso del mismo dispositivo (la CLI y `klavd`) que guardó una mayor entretanto no provoca un *rollback* falso. La guarda con el cerrojo, leyendo el archivo otra vez: para el mismo proxy y la misma época se queda el `seq` mayor; la marca de otra época la reemplaza, salvo que la guardada sea de una época posterior en la cadena o empate con ella (`epoch_seq` mayor o igual). Así un proceso que listó con la época anterior y guarda tarde nunca devuelve la marca a esa época (decidido por Omar el 2026-11-15). Un latido de la época actual con un `seq` menor que esa marca es un *rollback*: no cuenta (la app dice que el proxy no da señales, con un aviso), la marca no se mueve, y la lista, que sale de la cadena, se muestra igual. Un archivo que no abre, o que no se lee con este formato (también uno sin `epoch_seq`) sin tener un `v` mayor, se lee como vacío, con un aviso, y se escribe de nuevo. Uno con un `v` mayor (de una versión más nueva) se lee como vacío, con un aviso, y nunca se escribe.
- **Un proxy que el servidor no lista.** Si el proxy que nombra el ajuste cifrado no está entre los agentes que lista el servidor (un servidor honesto los lista todos, también los revocados), la lista falla con un error de seguridad (decidido por Omar el 2026-11-13, ADR 0036): si no, el servidor podría esconder todos los sandboxes de ese proxy. No solo el servidor los puede desacordar: otro dispositivo de la cuenta puede guardar un ajuste que nombra un agente que el servidor no tiene, así que el error nombra las dos causas.
- **Preferencias que no se leen.** Si el dispositivo no puede leer las preferencias, o dos elementos no coinciden en el proxy, la lista no falla: muestra las filas de la cadena de todos los proxies, sin proxy ni latido y con un aviso (decidido por Omar el 2026-11-15, ADR 0036). Un error de seguridad sigue haciéndola fallar, como antes: una cadena alterada y también unas preferencias que escribió un agente.
- **Una versión que el dispositivo no conoce.** Antes de leer el cuerpo entero, el dispositivo lee su `v`. Un latido firmado con otro `v` (de un proxy más nuevo) no cuenta, como si no diera señales, y nunca es un error de seguridad.

### 13.13 La salida firmada de un agente

ADR [0044](decisiones/0044-proxy-key-at-rest.md) §2.1 (capa 4). Funciones `sign_egress` y `verify_egress` en `klav-core::crypto::agent`; vectores en [`docs/vectores/agent-egress.json`](vectores/agent-egress.json).

```
entradaIPv4 = 0x04 ‖ address(4)  ‖ prefix(1)      prefix de 16 a 32
entradaIPv6 = 0x06 ‖ address(16) ‖ prefix(1)      prefix de 32 a 128
networks    = concatenación de las entradas ordenadas
mensaje     = tuple("klav/v1/sig/agent-egress", account_id(16), agent_id(16), u64_be(at_ms), networks)
```

- La versión es el `v1` de la etiqueta, como en toda tupla firmada de §13; el byte de familia de cada entrada dice su longitud.
- La lista es canónica, así que el mismo conjunto firma siempre los mismos bytes: los bits de equipo de cada dirección están a cero; las entradas están ordenadas estrictamente por sus bytes binarios, sin duplicados; y hay como mucho 16 (`MAX_EGRESS_NETWORKS`). La lista vacía es válida y quita el pin. Quien lee rechaza cualquier otra cosa: nunca enmascara bits ni ordena por su cuenta.
- `at_ms` es cuándo lo decidió la persona, en milisegundos Unix. Sirve contra la repetición, como en la pausa: el servidor rechaza un `at_ms` a más de 5 min de su reloj y uno que no sea mayor que el del último pin del mismo agente (`409` con `last_at`). Esa aplicación es de la capa 5; esta capa fija el formato y el verificador de la bitácora.
- En la bitácora, `agent.egress_pinned` (§13.7) lleva la firma de la cuenta y los campos de los que se rehace el mensaje: el agente (`agent_id`), `decided_at` = `at_ms` y `networks` en forma de texto. No lleva `signed`: el mensaje es solo la tupla. El verificador exige la forma canónica, comprueba la firma y que `at_ms` crezca por agente, y muestra el pin vigente en `VerifyReport::egress_pins`.

### 13.14 Solicitudes de secreto por un agente (`kind = 0x25`, ADR 0046)

Un agente propone crear un elemento o actualizar un campo secreto enviando solo metadatos cifrados con HPKE para la identidad pública de la cuenta, con la misma suite de §8 (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20-Poly1305`, modo `base`):

```
blob = header(2) ‖ enc(32) ‖ ciphertext(n) ‖ tag(16)
header = 0x01 ‖ 0x25
info = tuple("klav/v1/agent/secret-request", account_id, agent_id, request_id, fingerprint(cuenta))
AAD  = header
```

- `plaintext` es el JSON UTF-8 de `SecretRequestProposal` (`v = 1`, `deny_unknown_fields`: no existe campo de valor). No puede estar vacío y el `blob` total mide como mucho 8 192 bytes (sobrecarga fija de 50 bytes).
- Desde la capa 08 del ADR 0057, el agente puede sellarla en v2 (§17.10: 1138 + n bytes, como mucho 9280, con el mismo tope de 8142 bytes de texto plano) cuando todos los dispositivos de la cuenta leen v2; la regla está en §17.10. El servidor acepta las dos versiones, cada una con sus límites, y el dispositivo abre las dos según el encabezado.
- El servidor guarda `proposal_digest = SHA-256(plaintext)` en claro junto con `reason` y el `blob` hasta que se decida o venza; nunca lee el contenido de la propuesta.
- La persona completa la solicitud en su dispositivo (cifrando el elemento con el flujo normal de §7) y firma su decisión con la identidad Ed25519 de la cuenta:

```
firma = Ed25519(cuenta, tuple(
  "klav/v1/sig/secret-request-decision",
  request_id(16),
  agent_id(16),
  proposal_digest(32),
  decision_bytes,
  u64_be(decided_at_ms)
))
```

- `decision_bytes` son los bytes JSON exactos de `SecretRequestDecision` (`v = 1`, `status: "fulfilled" | "denied"`, `in_grant`). Si `status = "fulfilled"` y `in_grant = false` (guardado fuera del grant del agente), `vault_id`, `project_id` e `item_id` se omiten (T236). Si `status = "denied"`, todos los campos de elemento y proxy se omiten.
- El agente verifica la firma con la identidad fijada de la cuenta (TOFU) y comprueba que `request_id`, `agent_id` y `proposal_digest` coinciden con su propuesta (T237).

**Solicitudes desde un sandbox (ADR [0053](decisiones/0053-sandbox-mcp.md) §3 y §5).** Un proxy de credenciales puede pedir un secreto **solo a nombre de uno de sus sandboxes vivos**, nunca para sí mismo. No hay tipo de blob, etiqueta de firma ni evento nuevos:

- **Quién sella y quién firma.** El sandbox le manda la propuesta en claro a su proxy por el canal fijado (§13.18). El proxy la sella con este mismo `0x25`, con la identidad de la cuenta que fijó al emparejarse (TOFU), y el `agent_id` de `info` es **el del proxy**. La firma la petición como siempre (§13.3).
- **La propuesta de un sandbox** no lleva `vault_id` ni `project_id`: un sandbox no conoce ninguno, y el selector de la persona empieza en el suyo por defecto (`SecretRequestProposal::validate_for_sandbox`). En `update`, el proxy pone en `target_item_id` el elemento del perfil del sandbox que la pide (Q5); el sandbox nunca ve un ID.
- **La propuesta nombra su sandbox** (capa 4): `SecretRequestProposal.sandbox_id` (un `SandboxId`, el último campo, que no se escribe si falta, así que los bytes del ADR 0046 no cambian) va sellado dentro del `0x25` y lo escribe el proxy. El dispositivo exige que sea igual al `sandbox_id` de `SecretRequestInfo`: `validate_for_sandbox(esperado)` pide `Some(esperado)`, y `validate()` (una solicitud sin sandbox) rechaza cualquier `sandbox_id`. Así, un servidor que muestra la propuesta auténtica de un sandbox bajo otro sandbox del mismo proxy, o que quita el sandbox para hacerla pasar por una del propio proxy, da una tarjeta que la rechaza por manipulada, y nadie firma un `attach_sandbox` para el sandbox equivocado. Límite: HPKE en modo base no autentica a quien sella, así que un servidor que sella una propuesta propia puede nombrar el sandbox que quiera; esa la detecta el proxy, que compara el `proposal_digest` de la decisión firmada con la propuesta que mandó (T306), y nunca añade el perfil a un sandbox por una decisión sobre una solicitud que no es suya.
- **`CreateSecretRequest.sandbox`** (un `SandboxId`, opcional, que no se escribe si falta, así que los bytes del ADR 0046 no cambian) nombra el sandbox. El servidor lo acepta solo de un proxy, para un sandbox suyo vivo, con el permiso de su emisor (`secret_requests`, `v: 6`, §13.4) y el interruptor de la cuenta encendido. El servidor devuelve el sandbox en `SecretRequestInfo.sandbox_id` y su etiqueta en `sandbox_label`, que se omiten si faltan; ese tipo acepta campos desconocidos, así que un lector anterior los ignora. El dispositivo muestra la etiqueta de su cadena verificada, no la copia del servidor.
- **`attach_sandbox`** (un `SandboxId`, el último campo de `SecretRequestDecision`, que no se escribe si falta): la persona deja que el sandbox que pidió use **en ese momento** el perfil de URL base que le acaba de dar al proxy, hasta que ese sandbox termine (Q6 (a)). Va dentro de `decision_bytes`, así que la firma de siempre lo cubre. Solo vale en una decisión `fulfilled` con `proxy_profile`, sobre la solicitud de un sandbox, e igual a su `sandbox_id`; no tiene que coincidir con el `profile` de la propuesta, porque la tarjeta puede cambiar un nombre ya usado por `<nombre>-2` (Q7). `SecretRequestDecision::validate` (sin sandbox) lo rechaza siempre y `validate_for(sandbox)` lo acepta con esas reglas, así que un lector que no sabe qué sandbox pidió falla cerrado.
- **Una decisión sobre la solicitud de un sandbox** lleva `in_grant: false` y ningún ID de elemento, bóveda ni proyecto: un proxy no tiene proyectos (T302).
- **El proxy verifica la decisión** con la identidad fijada de la cuenta antes de contestarle al sandbox o de añadirle el perfil (T306). Tras reiniciarse solo tiene el `proposal_digest` del servidor; la firma sigue atando `request_id`, su `agent_id`, el resumen y `decision_bytes`, con `attach_sandbox`.
- **El interruptor.** Mientras el interruptor `sandbox_secret_requests` está apagado (ADR 0053 §9, capa 3), el servidor rechaza con `400 sandbox_secret_requests_off` toda solicitud con `sandbox` y toda decisión con `attach_sandbox`, antes de guardar nada.
- **En la bitácora** (capa 3): el servidor nunca guarda el cuerpo firmado de `secret_request.created` (para no conservar `proposal_blob`), así que el verificador no ve `CreateSecretRequest.sandbox`. El evento de la solicitud de un sandbox lleva en su lugar `sandbox_id`, atestiguado por el servidor; la firma del proxy cubre el resumen del cuerpo, con el campo, pero el dispositivo no puede recalcularlo. Un `klav log verify` anterior a la capa 4 da por manipulado un `secret_request.created` con `sandbox_id` (T309).
- **El verificador** (capa 4) acepta el `sandbox_id` solo en `secret_request.created`, solo de un sandbox que ese mismo proxy emitió antes en la cadena (si no, es manipulación), y si el cuerpo firmado está, debe nombrar el mismo. Una solicitud para un sandbox ya terminado en la cadena es un aviso, nunca un error: el servidor comprueba que vive con su propio reloj. En `secret_request.decided`, valida la decisión con `validate_for` y el sandbox de su `secret_request.created` (el de ningún sandbox si no hubo); un `attach_sandbox` con otro sandbox, o sobre una solicitud que no nombró ninguno, es manipulación. Cada `attach_sandbox` válido añade su `proxy_profile` al registro de ese sandbox (`SandboxRecord.attached`, con la solicitud), que la lista de la persona muestra como «añadido por ti para este sandbox».
- Vectores en [`docs/vectores/secret-request.json`](vectores/secret-request.json): una solicitud de un sandbox, sellada por su proxy, con una decisión que lleva `attach_sandbox`, comprobada contra su `sandbox_id`; la de la capa 2, cuya propuesta no nombra su sandbox y que desde la capa 4 se rechaza, y la misma con la propuesta que lo nombra (`sandbox-create-fulfilled-attach-bound`).

**Bases de datos y enlaces a entornos (ADR [0054](decisiones/0054-database-items.md) §3, capa 1).** `kind = database` entra en los tipos permitidos de una propuesta `create`, con `url` como campo secreto habitual; `urls` y `base_url` se rechazan con ese tipo (T313). `SecretRequestProposal` puede llevar `env_link: {environment, variable}` (que rechaza claves desconocidas): `environment` es un nombre de entorno y `variable` un nombre de variable de ADR 0032. Solo vale en una solicitud local, nunca con `sandbox_id` (T315). `SecretRequestDecision` puede llevar `env_linked` con la misma forma solo cuando está `fulfilled` e `in_grant: true` (T316); fuera del grant, o al denegar, se omite. Las dos claves no se escriben cuando faltan, así que los bytes del ADR 0046 y del ADR 0053 no cambian. El vector `create-database-fulfilled-env-linked` cubre la propuesta y la decisión enlazada.

**Solicitudes de permisos (ADR [0067](decisiones/0067-agent-permission-requests.md)).** El `plaintext` del `0x25` puede tener una segunda forma, `PermissionRequestProposal`. No hay tipo de blob, etiqueta de firma, ruta ni evento nuevos, y en claro (`CreateSecretRequest`) va como `mode: "create"`, sin `target_item_id` ni `sandbox`:

```json
{"v":1,"mode":"permissions","projects":[{"vault":"Personal","project":"Atlas"}],
 "permissions":[{"permission":"reveal","effect":"ask"}],
 "fill_sites":["*.example.com"],"any_hour":true,"extend_days":30}
```

- `v` es `1` y `mode` siempre `"permissions"`, que no existe en `SecretRequestProposal`: ninguna de las dos formas se lee como la otra. Rechaza claves desconocidas, así que no hay dónde poner un valor. Las listas vacías, `any_hour` en `false` y `extend_days` ausente no se escriben, y tiene que pedir al menos una cosa.
- Topes: 10 proyectos (nombres de 1 a 128 caracteres, sin caracteres ocultos; `vault` es opcional), los 8 permisos `list`, `fill`, `inject`, `totp`, `reveal`, `create`, `update` y `delete`, cada uno una vez y con efecto `allow` o `ask`, 20 sitios (nunca `*`, y nunca junto con `fill`) y de 1 a 365 días.
- Al abrir, el dispositivo mira primero `mode`. Con `"permissions"` exige además que la solicitud del servidor sea `create`, sin elemento y sin sandbox; si no, es manipulación.
- Los nombres son lo que el agente escribió, no una autorización. El dispositivo los busca en la bóveda de la persona, compara con el grant en vigor verificado y firma un grant nuevo (§13.4) que conserva lo que el agente ya tenía.
- La decisión es la `SecretRequestDecision` de siempre: `fulfilled` con `in_grant: false` y `field: "permissions"`, o `denied`. No dice qué se concedió: el agente lo lee en su grant firmado.
- Límite: HPKE en modo base no autentica a quien sella, así que un servidor puede inventar una propuesta a nombre de un agente (T382). Lo más que consigue es que la persona conceda algo a la identidad de ese agente, que el servidor no tiene.
- Vector `permission-request-fulfilled` en [`docs/vectores/secret-request.json`](vectores/secret-request.json).

Todas las firmas de esta sección son Ed25519 según §9: las del agente con su identidad, y las de la persona con la identidad de la cuenta.

### 13.16 La pasarela MCP: token de cliente local y resumen de los argumentos (ADR 0049)

*(§13.15 queda reservada para el blob `0x27` `mcp-call`, los argumentos sellados de una capa posterior del ADR 0049.)*

**Token de cliente local.** Lo genera el dispositivo de la persona, uno por cliente MCP de su Mac, y va en la configuración del cliente como `Authorization: Bearer …` hacia el proxy en *loopback* (ADR 0049 §3.2). Versionado desde el primer byte, como `kag1_` (§13.2):

```
blob  = 0x01 ‖ token(32)                                   (33 bytes)
texto = "klc1_" ‖ BASE64URL-SIN-RELLENO(blob)               (49 caracteres)
token_digest = SHA-256(tuple("klav/v1/proxy/local-client", agent_id(16), token(32)))
```

- `agent_id` es el del proxy; `token` son los 32 bytes aleatorios, sin el byte de versión.
- Al decodificar se rechaza: otro prefijo (también `KLC1_`), espacios alrededor, un base64url que no es el canónico sin relleno (`=`, `+`, `/`), una longitud distinta de 33 bytes y otro byte de versión. 33 bytes son exactamente 44 símbolos, así que cada token tiene una sola escritura.
- El grant del proxy lleva solo `token_digest` (§13.4, `local_clients`); el proxy lo compara en tiempo constante. El token va en un `SecretString` (`klav_core::crypto::mcp::LocalClientToken`), sin `Debug` que lo muestre ni `Display`, y el servidor de Klav nunca lo ve.

**Resumen de los argumentos** (`claims.mcp_args`, ADR 0049 §5.4):

```
mcp_args = SHA-256(tuple("klav/v1/proxy/mcp-args", agent_id(16), item_id(16), herramienta, argumentos))
```

- Cada campo lleva su propio prefijo de longitud, como en toda `tuple` (§2.3): `herramienta` son los bytes UTF-8 del nombre (el `lp(tool)` del ADR 0049 §5.4 es este campo, no un segundo prefijo) y `argumentos` los bytes exactos de `params.arguments` tal como llegaron, sin reserializar; vacío cuando falta (que no es `{}`). `agent_id` es el del proxy e `item_id` el elemento del perfil.
- Su forma de texto es base64url sin relleno, 43 caracteres, con una sola escritura (los 2 bits que sobran son cero): el servidor rechaza cualquier otra con `400`.
- Los mismos argumentos escritos de otra manera (otro orden de claves, otros espacios) dan otro resumen y piden otra aprobación «una vez»: falla cerrado (ADR 0049 §5.4).

Vectores: `mcp-gateway.json` (tokens, sus resúmenes y tokens que hay que rechazar; resúmenes de argumentos, también reordenados y ausentes; coincidencia de patrones y patrones inválidos; y la evaluación del ejemplo de Maple de ADR 0049 §5.3).

### 13.17 El proxy de Postgres: SCRAM, el resumen `pg_sql` y la sentencia sellada (`kind = 0x29`, ADR 0052)

**SCRAM-SHA-256** (feature `pg-scram`, `klav_core::crypto::scram`). `klav-proxy` se autentica ante PostgreSQL con la contraseña del elemento del perfil; `klav-core` construye y lee los mensajes SASL y no entrega más que el primer y el último mensaje del cliente:

- **Mecanismo** (`Mechanism::choose`): `SCRAM-SHA-256-PLUS` con `p=tls-server-end-point,,` cuando el servidor lo ofrece y la conexión tiene datos de enlace (el *hash* del certificado del servidor según RFC 5929 §4, de 1 a 64 bytes, que calcula quien verificó el TLS); si el cliente tiene esos datos pero el servidor no ofrece `-PLUS`, `SCRAM-SHA-256` con `y,,`; sin datos de enlace (dentro de un túnel con `tls: none`), `SCRAM-SHA-256` con `n,,`. Cualquier otro mecanismo, MD5 incluido, se rechaza.
- **Contraseña:** SASLprep (RFC 4013) con `stringprep`. Si SASLprep la rechaza (caracteres prohibidos o sin asignar en Unicode 3.2, como un emoji, o la regla bidi), el intercambio falla. PostgreSQL usa entonces los bytes tal cual; Klav falla cerrado, y ese rol necesita otra contraseña.
- **Nombre:** SASLprep y luego `=` como `=3D` y `,` como `=2C`. PostgreSQL lo ignora, y el proxy lo manda vacío.
- **Nonce del cliente:** 18 bytes aleatorios en base64 (24 caracteres).
- **Primer mensaje del servidor:** exactamente `r=…,s=…,i=…`, en ese orden y sin más atributos (un `m=` se rechaza). El nonce extiende el del cliente y es ASCII imprimible sin `,`; la sal es base64 canónico y no vacío; las iteraciones son dígitos sin cero a la izquierda y van de **4096 a 600 000**. El tope se comprueba antes de correr PBKDF2. Un mensaje del servidor de más de 1024 bytes se rechaza.
- **Prueba:** `SaltedPassword = PBKDF2-HMAC-SHA-256(contraseña, sal, i, 32)` con `pbkdf2`, y lo demás según RFC 5802 §3, con `c=` igual al base64 de la cabecera GS2 y, con `-PLUS`, los datos de enlace.
- **Firma del servidor:** el último mensaje es `v=` con base64 canónico de 32 bytes, que se compara en tiempo constante con la esperada; un `e=` es un rechazo. Solo después vale el `AuthenticationOk`.
- La contraseña preparada y las llaves derivadas van en `Zeroizing` y no tienen `Debug` ni `Display`.

**El resumen `pg_sql`** (`klav_core::crypto::pg::PgStatement::digest`, ADR 0052 §9.6):

```
pg_sql = SHA-256(tuple("klav/v1/proxy/pg-sql", agent_id(16), item_id(16), base, sentencia, formatos, parámetros))
formatos   = i16_be(f_1) ‖ … ‖ i16_be(f_k)
parámetros = u16_be(n) ‖ valor_1 ‖ … ‖ valor_n
valor      = lp(bytes)  |  u32_be(0xFFFFFFFF)          (NULL, el −1 del mensaje Bind)
```

- Cada campo lleva su prefijo de longitud por ser de `tuple` (§2.3): el `lp(database)` y el `lp(param_formats)` del ADR son estos campos, no un segundo prefijo, como en §13.16. `agent_id` es el del proxy e `item_id` el elemento del perfil.
- `sentencia` son los bytes exactos de la cadena de un `Query` o de un `Parse`, sin el NUL final. Una consulta simple no tiene formatos ni parámetros (`formatos` vacío, `parámetros = u16_be(0)`), como un `Bind` sin ellos.
- Se rechaza: una base vacía, de más de 63 bytes o con NUL; una sentencia de más de 1 MiB o con NUL; códigos de formato que no son 0 o 1, o cuyo número no es 0, 1 ni el de parámetros; más de 65 535 parámetros, o más de 16 MiB de valores.
- Su forma de texto es base64url sin relleno, 43 caracteres, con una sola escritura (la de §13.16). Un NULL y una cadena vacía dan resúmenes distintos.

**La sentencia sellada** (tipo `0x29`, con la misma suite HPKE de §8):

```
blob   = header(2) ‖ enc(32) ‖ ciphertext(n) ‖ tag(16)
header = 0x01 ‖ 0x29
info   = tuple("klav/v1/proxy/pg-statement-seal", account_id, agent_id, item_id, fingerprint(cuenta))
AAD    = header
texto en claro = lp(base) ‖ lp(sentencia) ‖ lp(formatos) ‖ parámetros
```

- `formatos` y `parámetros` son los de `pg_sql`, así que el texto en claro se lee de vuelta exactamente a las entradas del resumen. El lector exige cada campo y nada después del último parámetro, y aplica los mismos límites.
- El texto en claro mide como mucho **64 KiB** (65 536 bytes; el blob, 65 586). Una sentencia más larga no se sella: la tarjeta dice «demasiado grande para mostrar» y solo ofrece denegar (riesgo 119). Su `pg_sql` sí se calcula.
- El dispositivo abre el blob, recalcula `pg_sql` con lo que abrió y muestra una tarjeta de seguridad si no es la `pg_sql` de la aprobación.
- **La entrega** (capa 14, `docs/api.md` §8.17): el agente lo sube con `PUT /v1/agent/approvals/{id}/sealed`, una vez, para su propia aprobación pendiente. El servidor no lo abre: solo comprueba `header` y que la longitud esté entre 51 y 65 586 bytes; desde la capa 08 del ADR 0057, también una sentencia v2 (`0x02 ‖ 0x29`, §17.10) de 1139 a 66 674 bytes, que el proxy sella con la regla de §17.10. Para una sentencia de más de 64 KiB, el agente sube solo `header` (`0x01 0x29`, 2 bytes): el dispositivo dice «demasiado grande para mostrar» y solo ofrece denegar. Un servidor que mande ese marcador, o cualquier blob que no abra, nunca consigue que se apruebe nada: la tarjeta solo puede denegar. El servidor borra el blob al decidirse o vencer la aprobación.

**El clasificador SQL** (capa B, `klav_proxy::pg::classify`, ADR 0052 §9.4). No es criptografía ni un formato con versión, pero sus casos viven en `sql-guard.json` y lo que decide entra en las afirmaciones (`pg_class`, `pg_verbs`):

- Un léxico exacto de PostgreSQL con `standard_conforming_strings = on` y `UTF8` fijados: comentarios `--` y `/* */` anidados, cadenas `'…'`, `E'…'`, `N'…'`, `B'…'`, `X'…'` y `U&'…'` (con `UESCAPE` válido), la continuación de una cadena tras un salto de línea en el mismo modo, cotización con dólares, identificadores entre comillas y `U&"…"`. Lo que no lexa (sin cerrar, NUL, `1abc`, `\`, paréntesis desparejados, más de 1 MiB, bytes que no son UTF-8) es `unknown`.
- Un lote se parte en `;` y toma la clase más restrictiva (el orden de `SqlClass`); sin sentencias es `read`.
- `read` exige el verbo inicial de §9.4, ninguna palabra `INSERT`, `UPDATE`, `DELETE`, `MERGE` o `INTO` ni bloqueo de filas fuera de cadenas y comentarios, y que cada llamada (un nombre seguido de `(` donde PostgreSQL no puede leer gramática) sea de la lista permitida, sin calificar o calificada como `pg_catalog`. La regla de llamadas vale también para las escrituras, para que una concesión de `INSERT` no cubra una llamada fuera de la lista.
- Un ajuste fijado (`SET`, `RESET`, `set_config()` o una llamada a un nombre `U&"…"`, que no se decodifica, `BEGIN READ WRITE`, `ALTER ROLE … SET`, `DISCARD ALL`; `statement_timeout` con cualquier valor) marca `pinned`: rechazado, nunca aprobable.
- Los verbos salen de un vocabulario cerrado y cada uno pasa `pg_verb_ok`.

Vectores: `pg-proxy.json` y `sql-guard.json` (§11).

### 13.18 La vista del sandbox y las rutas del canal para solicitudes de secreto (ADR 0053)

*(§13.13 y §13.15 siguen reservadas.)* Nada de esta sección es criptografía nueva ni un formato binario: son rutas JSON del canal fijado de §13.10, que el proxy (el propio o el enclave de Klav Cloud) sirve en el mismo enrutador que `claim`, `status` y `release`. Las implementan las capas 5 y 7 del ADR 0053; esta sección fija lo que cada lado comprueba.

- **Quién llama** es el sandbox al que está atada la llave del canal (`claims::bound`, el SHA-256 de la llave que el reenviador probó en el *handshake*), nunca lo que diga el cuerpo. Las rutas responden solo por ese sandbox: un ID de otro sandbox o un perfil que no es suyo reciben la misma respuesta que uno desconocido.
- **La guarda de páginas.** Cada ruta rechaza, antes de buscar el sandbox, una petición con `Origin` o `Sec-Fetch-Site` de un navegador (`from_a_page`, como `status` y `release`) o con un `Host` que no es de *loopback* (T303).
- **`GET /_klav/sandbox`, la vista** (§2 del ADR): el ID del sandbox, la etiqueta del emisor («según el emisor», T136), `expires_at` y, por cada perfil **de este sandbox** (los emitidos y los añadidos por la persona con `attach_sandbox`): `name`, `kind` (`http`, `mcp`, `pg` o `tunnel`), `upstream_host`, sus reglas firmadas (métodos, rutas, patrones de herramientas, clases SQL), el *endpoint* MCP y sus líneas de configuración, las bases de Postgres, y si fue añadido y por qué solicitud; y las solicitudes de secreto de este sandbox con su estado. `local_url` y la URL de Postgres las completa el reenviador con su puerto. **Nunca** lleva un ID, título o nombre de campo de un elemento, la bóveda o el proyecto, otro perfil del proxy, otro sandbox, la identidad o los límites del emisor ni la versión del grant. No hay ruta de búsqueda, lista ni revelado, y no se añade ninguna. Cuenta como actividad, como `status`.
- **`POST /_klav/secret-requests`** lleva `{reason, proposal}`: `proposal` es la `SecretRequestProposal` de §13.14 sin `vault_id` ni `project_id`; en `update`, nombra el perfil del sandbox en lugar de `target_item_id`, y el proxy lo traduce al elemento de ese perfil. El proxy comprueba el interruptor y el permiso del emisor (§13.4), el tope de 6 creadas por sandbox y hora con lo que él mismo levantó, `validate_for_sandbox` y `ProxyProposal::validate`; pone `proposal.sandbox_id` él mismo, sella y firma como dice §13.14 y manda `CreateSecretRequest.sandbox`. Los topes de 2 pendientes por sandbox y 10 por proxy los mira el servidor con el candado de la cuenta, y una propuesta con el mismo `proposal_digest` que una pendiente del mismo sandbox devuelve esa: el proxy comprueba entonces que la solicitud devuelta es de este proxy, de este sandbox y de ese `proposal_digest` antes de darla.
- **`GET /_klav/secret-requests/{id}?wait=N`** (como mucho 25 s por espera): el proxy lee la solicitud con `GET /v1/agent/secret-requests/{id}` y contesta solo si su `sandbox_id` es el del sandbox atado. Verifica la decisión (§13.14) contra la identidad de la cuenta fijada al emparejarse, con el `proposal_digest` que selló si lo guarda, y `attach_sandbox` contra el sandbox atado (T306); una que no verifica no se usa. Devuelve solo `{v, request_id, status, expires_at, field?, proxy_profile?, attached, profile?, next}`, donde `profile` es, en `update`, el perfil del sandbox cuya credencial cambió; nunca un ID de ítem, bóveda o proyecto, ni la firma. La comprobación de dueño es sin estado a propósito: un reinicio del proxy o un traspaso del enclave no pierde nada. Lo que el proxy sí guarda (los perfiles añadidos y, por solicitud, su `proposal_digest` y su último estado) va en un archivo aparte del almacén y en el traspaso del enclave; nunca un valor, la razón ni la propuesta (`api.md` §8.10).
- **Esperas fuera de los lugares de llamada** (Q10 (a)): las rutas `/_klav/*` no ocupan ninguno de los 4 lugares de llamada del sandbox, y tienen su propio tope de **una espera a la vez por sandbox** y su propio ritmo (30 por minuto por sandbox). En Klav Cloud, la vista y estas rutas cuentan en las peticiones por minuto de la cuenta (ADR 0053 §8).
- **Un proxy anterior** responde a estas rutas con la de un perfil desconocido (`_klav` nunca es nombre de perfil, porque estos empiezan por letra), que `klav-forward mcp` traduce a «el proxy es más viejo que este reenviador».

### 13.19 Puentes privados: destinos, `bridge-attach` y descriptor `kbr1_` (ADR 0058)

ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) §2 y §3. Funciones en `klav-core::bridge` (nombres, referencias y `BridgeTls`) y `klav-core::crypto::bridge` (resumen, firma y descriptor); cuerpos en `klav-proto::bridge`; vectores en [`docs/vectores/bridge.json`](vectores/bridge.json).

Un **puente privado** es un agente ligero (§13.2, `kag1_`) sin llaves de bóveda, proyecto ni elemento, que marca hacia afuera al proxy y le sirve destinos lógicos de su red. Nada de esta sección es un secreto ni un blob de §3.

```
nombre          = 1–32 de [a-z0-9-], empieza por letra        (la gramática de un nombre de perfil)
referencia      = HEX-MINÚSCULAS(bridge_agent_id(16)) ‖ "/" ‖ nombre      (32 dígitos hex, sin guiones)
targets_digest  = SHA-256(tuple("klav/v1/bridge/targets", t_1, …, t_k))   t_1 < … < t_k por bytes, 1 ≤ k ≤ 32
mensaje         = tuple("klav/v1/sig/bridge-attach",
                        account_id(16), proxy_agent_id(16), bridge_agent_id(16),
                        channel_key_digest(32), channel_name, instance_id(16),
                        u64_be(conn_seq), u64_be(at_ms), nonce(16), targets_digest(32))
descriptor      = 0x01 ‖ account_id(16) ‖ proxy_agent_id(16) ‖ bridge_agent_id(16) ‖ huella(32) ‖ lp(url)
texto           = "kbr1_" ‖ BASE64URL-SIN-RELLENO(descriptor)
targets.mac     = 0x01 ‖ HMAC-SHA256(llave(32), tuple("klav/v1/bridge/targets-mac", targets_json))
```

- **La referencia** (`BridgeTargetRef`) tiene una sola forma de texto: el ID del agente del puente en 32 dígitos hexadecimales en minúscula, como en el nombre de un canal (ADR 0051 §3.4), `/` y el nombre. Se rechaza todo lo demás: mayúsculas, el UUID con guiones, espacios, un nombre inválido o algo después del nombre. Así dos textos distintos nunca nombran el mismo destino.
- **El resumen de los destinos** ordena los nombres por bytes antes de la tupla, así que el orden en que se listan no cambia el resumen. Una lista vacía, de más de 32, con un nombre inválido o con un nombre **repetido** se rechaza; nunca se quitan repetidos en silencio: lo que el puente firma es exactamente lo que envió. El cuerpo del `attach` lleva además los nombres en orden estrictamente creciente, así que cada lista tiene una sola forma en el cable.
- **El `attach`** (`POST /_klav/bridge/attach` en el canal fijado, con `Upgrade: klav-bridge/1`) lleva `{v: 1, bridge_agent_id, instance_id, conn_seq, at_ms, nonce, targets, signature}` (`deny_unknown_fields`, como mucho 8 KiB): `instance_id` es aleatorio por proceso, `conn_seq` y `at_ms` empiezan en 1, `nonce` son 16 bytes y `signature` 64, en base64url sin relleno. La firma es Ed25519 con la **identidad del puente** (nunca con la llave efímera del canal), y se verifica con la identidad del puente que la cuenta firmó en `grant.bridges` del proxy. Ata la cuenta, el proxy, el puente, el SHA-256 del SPKI de la llave TLS de cliente que probó el *handshake* (`channel_key_digest`, la construcción de §13.10), el nombre exacto del canal (su SNI y su `Host`), el proceso y su conexión, la hora y un *nonce* de un solo uso: un `attach` robado no sirve en otra conexión, otro proxy ni otra cuenta. La ventana de `at_ms` es de ±5 minutos y la caché de *nonces* es la del proxy (ADR 0051 §19).
- **El informe al servidor** (`POST /v1/agent/bridge/attached`, firmado por el proxy como toda petición de agente, §13.3) lleva `{attach, channel_name, channel_key_sha256}`, así que `klav log verify` comprueba las dos firmas. Un conflicto (`POST /v1/agent/bridge/conflict`) lleva `{bridge_agent_id, live_instance_id, new_instance_id}`, dos instancias distintas.
- **El descriptor** (`BridgeDescriptor`) es lo que lee `klav-bridge serve`: dónde está su proxy y qué llave debe presentar. El primer byte es la versión (`0x01`), sin byte de tipo, como `ksb1_` (§13.10). `huella` es la del proxy (§13.10) y `url` sigue la regla de `ksb1_` (`tls://HOST:PUERTO`, como mucho 255 bytes). Al decodificar se ignoran los espacios alrededor y se rechaza otro prefijo, base64url inválido (también con relleno), otra versión, un descriptor más corto que su parte fija, una longitud de `url` que no coincide con lo que sigue, una `url` que no es UTF-8 o no es válida y un proxy que es el propio puente. No lleva ningún secreto: la llave del puente se queda en su `kag1_`.
- **El MAC de los destinos** (`targets.json.mac`, ADR 0058 §3.2) autentica los bytes exactos del `targets.json` local de un puente donde ese archivo no puede ser de solo lectura para el puente (en un Mac, el LaunchAgent corre como la persona). Son 33 bytes: la versión (`0x01`) y la etiqueta HMAC-SHA256 con una llave de 32 bytes que no sale del dispositivo. En un Mac es un elemento del llavero de inicio de sesión que `klavd` crea. `klavd` firma con ella solo tras comprobar el archivo y, si el archivo amplía algo, tras Touch ID. El elemento no tiene ACL biométrico y un programa del mismo usuario puede reemplazarlo, así que en un Mac la etiqueta es defensa en profundidad y no aísla del propio usuario (ADR 0058 §3.2, riesgo residual 161); en Linux el archivo es de root. `targets_json` son los bytes exactos del archivo, como mucho 64 KiB. `klav-bridge` comprueba la etiqueta en tiempo constante (`klav_core::crypto::bridge::verify_targets_mac`) antes de leer un byte del archivo como JSON, y rechaza otra longitud, otra versión, otra llave o cualquier byte cambiado. Vector en el caso `targets-mac`.
- **`BridgeTls`**, en el perfil firmado (§13.4): `{"verify-full": {"sni": …}}`, `{"pinned-spki": {"sni": …, "spki_sha256": …}}` o `"none"`, con `deny_unknown_fields`. `spki_sha256` se lee en base64url canónico (43 caracteres, sin bits sobrantes en el último). Solo `verify-full` y `pinned-spki` protegen una credencial (`protects_credentials`). El `pinned-spki` de Postgres (`PgTls::PinnedSpki`, §13.4 versión 7) lee y escribe su pin con el mismo código, sin `sni`.

### 13.20 La firma de los `SHA256SUMS` de una versión (ADR 0058)

ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) §5.2. Funciones en `klav-core::crypto::release`; vectores en [`docs/vectores/bridge.json`](vectores/bridge.json) (caso `release-checksums`).

```
mensaje = tuple("klav/v1/sig/release-checksums", etiqueta, SHA-256(sha256sums))
```

- **La llave** es la de la autoridad de publicación (`crypto::release::RELEASE_AUTHORITY_KEYS`, ADR 0051 §11.5: la activa y la de respaldo), en Ed25519; `verify_release_checksums` recibe las llaves públicas en bruto de 32 bytes en esa forma y acepta la firma de cualquiera de ellas, con verificación estricta (sin firmas maleables ni llaves de orden pequeño). La firma se hace sin conexión (`SHA256SUMS.sig`, 64 bytes).
- **`etiqueta`** sigue la gramática estricta de `scripts/release/kit.mjs`: semver estricto con la `v` inicial (`vMAYOR.MENOR.PARCHE`), sin ceros iniciales en los números, y opcionalmente `-` con identificadores ASCII alfanuméricos separados por puntos, ninguno vacío y sin ceros iniciales en los numéricos (`v0.17.0`, `v0.17.0-beta.1`), como mucho 64 bytes incluida la `v`. Va dentro del mensaje, así que la firma de una versión nunca avala los archivos de otra. Exigir una etiqueta no menor que `--min-version` es del que verifica (capa 8).
- `sha256sums` son los bytes exactos del archivo, como mucho 1 MiB.

### 13.21 Llamadores de orquestador: `caller-attach` (ADR 0059)

Al abrir el canal fijado, el agente llamador firma con su identidad Ed25519:

```
mensaje = tuple("klav/v1/sig/caller-attach", account_id(16), proxy_agent_id(16),
                caller_agent_id(16), channel_key_digest(32), channel_name,
                u64_be(at_ms), nonce(16))
```

`channel_key_digest` es el SHA-256 del SPKI DER de la llave TLS efímera del canal; `channel_name` es exactamente el SNI/`Host`. El proxy lo verifica con la identidad del llamador firmada en `GrantPayload.callers` (`v: 8`). Vectores en `oauth-proxy.json`.

## 14. Passkeys

> **ADR [0020](decisiones/0020-passkeys.md), en implementación.** Están en `klav-core` las primitivas (§14.1), la llave sellada `0x15` (§14.3, `crypto::passkey`), `authData`, COSE, `attestationObject` y `clientDataJSON` (§14.4–§14.6, `passkey::webauthn`), el AAGUID (§14.8), la validación del rpId (§14.9, `passkey::rp`) y la cola `0x43` del escritorio y de iOS (§14.7, `klav-client::passkey_outbox`), con vectores en [`docs/vectores/passkey.json`](vectores/passkey.json) y [`docs/vectores/webauthn-l3.json`](vectores/webauthn-l3.json). La passkey dentro de un login (§14.2) está en `model::passkey`.

Klav actúa como autenticador WebAuthn (nivel 3) para credenciales descubribles ES256. Esta sección fija los bytes que produce `klav-core`; el flujo entre la extensión, `klavd` e iOS está en el ADR 0020.

### 14.1 Primitivas
- **ES256** (`alg = -7`): ECDSA sobre P-256 con SHA-256, de `p256` 0.14 y `ecdsa` 0.17 (RustCrypto, ADR 0020 §6). Nonce determinista RFC 6979. Firma codificada en DER (ASN.1 `SEQUENCE { r, s }`), como pide WebAuthn para ES256.
- **Llave privada:** el escalar P-256 de 32 bytes en big-endian, generado con el CSPRNG (§1). Al abrirla (§14.3), un escalar fuera de `[1, n−1]` se rechaza.
- **Llave pública:** SEC1 sin comprimir (`0x04 ‖ x(32) ‖ y(32)`, 65 bytes) dentro del núcleo; en COSE (§14.5) hacia el RP; en SPKI DER para `getPublicKey()`.
- **Separación de usos (§9):** la regla «toda firma lleva `klav/v1/sig/`» vale para las llaves Ed25519 de identidad. Las llaves P-256 de passkey son de otro tipo, se generan una por credencial y solo firman mensajes WebAuthn (`authData ‖ clientDataHash`, §14.6). Ninguna otra construcción de Klav firma con ellas, así que no hay confusión entre protocolos.

### 14.2 La passkey dentro de *details* (§7.1)
Clave `passkey` de *details*, solo con `kind = login`:

| Clave | Tipo | Notas |
|---|---|---|
| `credential_id` | base64url sin relleno | 16 bytes aleatorios; inmutable |
| `rp_id` | texto | dominio ASCII (punycode) en minúsculas, sin puerto; inmutable |
| `rp_name` | texto | opcional, solo para mostrar |
| `user_handle` | base64url sin relleno | de 1 a 64 bytes, lo da el RP; inmutable |
| `user_name` | texto | `user.name` |
| `user_display_name` | texto | opcional, `user.displayName` |
| `alg` | entero | `-7`; otro valor se rechaza |
| `created_at` | entero | milisegundos Unix |
| `key` | base64url sin relleno | blob `0x15` de 74 bytes (§14.3) |

El resumen del *overview* (`{rp_id, credential_id, user_name}`) debe coincidir con estos valores (`SectionMismatch` si no). `v` sigue en 1: un lector anterior rechaza la clave desconocida y salta el elemento.

- `credential_id` tiene 16 bytes cuando la crea Klav; una passkey importada conserva el suyo (de 1 a 1023 bytes, §14.3).
- `rp_name`, `user_name` y `user_display_name` tienen hasta 256 caracteres, sin caracteres de control; `user_name` puede ir vacío (lo trae así alguna exportación).
- Un lector rechaza un `alg` distinto de `-7`, claves desconocidas dentro de `passkey`, un `key` que no sea un blob `0x15` de 74 bytes y una `passkey` en un elemento que no sea `login`.
- Al poner una passkey en un login (`Item::set_passkey`), si ninguna URL del login tiene el `rp_id` como host, se añade `https://<rp_id>`. Al leer no se añade nada.
- Las ediciones del login conservan la passkey tal cual; solo `Item::set_passkey` e `Item::remove_passkey` la cambian.

### 14.3 Llave privada sellada (`kind = 0x15`)
Sobre de §3.1 con la **llave de bóveda** (no la de elemento), para que ningún agente pueda abrirla aunque reciba los *details* (ADR 0020 §4):

```
plaintext = escalar(32)
AAD       = 0x01 ‖ 0x15 ‖ tuple("klav/v1/passkey/private-key", account_id(16), vault_id(16), item_id(16),
                                credential_id(16), rp_id(ASCII), user_handle(1..64))
blob      = 0x01 ‖ 0x15 ‖ nonce(24) ‖ ct(32 + 16)                                          (74 bytes)
```

- `account_id` es la cuenta dueña de la bóveda.
- `project_id` no entra en el AAD: mover el elemento a otro proyecto de la misma bóveda no obliga a volver a sellar. Moverlo a otra bóveda sí.
- `rp_id`, `credential_id` y `user_handle` están en el AAD: no se puede pasar la llave a otro sitio, otra credencial u otro usuario. Van con su prefijo de longitud (§2.3): una passkey creada por Klav tiene un `credential_id` de 16 bytes; el formato acepta de 1 a 1023 (el máximo de WebAuthn), y `user_handle` de 1 a 64.
- `rp_id` debe ser ASCII en minúsculas (letras, dígitos, `-` y `.`), sin punto al principio ni al final y de hasta 253 bytes; si no, el sellado y la apertura se niegan antes de cifrar.
- El escalar sellado se comprueba al abrir: fuera de `[1, n−1]` da `Malformed`, aunque el tag sea válido.
- Cualquier fallo de autenticación da el error opaco `Decryption` (§3.1).

### 14.4 Datos del autenticador (`authData`)
```
authData = rpIdHash(32) ‖ flags(1) ‖ u32_be(signCount)(4) ‖ [ attestedCredentialData ]
rpIdHash = SHA-256(rp_id en ASCII)
attestedCredentialData = aaguid(16) ‖ u16_be(len(credential_id)) ‖ credential_id(16) ‖ credentialPublicKey (COSE, §14.5)
```

| Campo | Valor |
|---|---|
| `flags` al crear | UP (`0x01`) · UV (`0x04`) · BE (`0x08`) · BS (`0x10`) · AT (`0x40`) = `0x5D`; sin UV, `0x59` |
| `flags` al firmar | UP · UV · BE · BS = `0x1D`; sin UV, `0x19` |
| `signCount` | siempre `0` |
| ED (`0x80`) | nunca: no hay extensiones del autenticador en v1 |

- UV solo vale 1 si hubo una verificación real (Touch ID, la contraseña maestra en un marco de Klav o el desbloqueo) dentro de la ventana que eligió la persona: «Siempre», «Cada 5 min» o «Mientras Klav esté desbloqueado» (ADR 0020 §8). En el uso de un agente dentro de una tarea, la verificación es la aprobación firmada de la tarea, con Touch ID o Face ID, y vale hasta que la tarea vence (ADR 0020 §9). En los dos casos los bytes son los mismos: solo cambia cuándo se pone la bandera.
- Tamaño: 148 bytes al crear (37 + 16 + 2 + 16 + 77) y 37 al firmar.

### 14.5 Llave pública COSE
Mapa CBOR de 5 entradas, en el orden canónico de CTAP2 (claves enteras ordenadas por su codificación):

```
{ 1: 2,            kty = EC2
  3: -7,           alg = ES256
 -1: 1,            crv = P-256
 -2: bstr(x, 32),
 -3: bstr(y, 32) }
= A5 01 02 03 26 20 01 21 58 20 ‖ x ‖ 22 58 20 ‖ y                                   (77 bytes)
```

`attestationObject` = mapa CBOR `{ "fmt": "none", "attStmt": {}, "authData": bstr(authData) }`, en ese orden (canónico de CTAP2: por largo de la clave y luego por bytes). Siempre `fmt = "none"`, aunque el RP pida `direct`. El codificador de `klav-core` solo produce enteros, `bstr`, `tstr` y mapas de largo definido, con la forma más corta de cada largo.

### 14.6 `clientDataJSON` y firma
Lo construye `klavd` con el origen que da el navegador, nunca la página. En iOS, el sistema entrega `clientDataHash` y Klav no ve el JSON.

```
clientDataJSON = {"type":"webauthn.create"|"webauthn.get","challenge":"<b64url>","origin":"<origen>","crossOrigin":false}
clientDataHash = SHA-256(clientDataJSON)
firma          = ECDSA-P256-SHA256-DER(escalar, authData ‖ clientDataHash)
```

- Las claves van en ese orden, sin espacios, con el escape de cadenas JSON que define WebAuthn L3 para serializar `CollectedClientData`.
- `challenge` es base64url sin relleno de los bytes que dio el RP.
- `crossOrigin` siempre es `false`: en v1 un marco de otro origen pasa al navegador, así que nunca hay `topOrigin`.
- Al crear, la firma no se usa (`fmt = "none"`). Al iniciar sesión, la firma va en `AuthenticatorAssertionResponse.signature`, junto a `authenticatorData` y `userHandle`.

### 14.7 Cola de salida de iOS (`kind = 0x43`)
Sobre de §3.1 con la **llave local** del dispositivo (§12.2):

```
AAD = 0x01 ‖ 0x43 ‖ tuple("klav/v1/local/outbox", account_id(16), device_id(16))
plaintext = JSON UTF-8 con las altas pendientes (llave de elemento envuelta, secciones selladas y blob 0x15) y los eventos passkey.used pendientes
```

- Como todo `0x40–0x4F`, nunca sale del dispositivo: la app envía su contenido como operaciones normales de la API, no el blob.
- **iOS (ADR 0020 §11):** `outbox.bin` en el *home* compartido de la app y su extensión. Implementado en `klav-client` (`passkey_outbox`) y expuesto por `klav-ffi`. El texto plano:

```
plaintext = {"v":1,
             "passkeys":[{"vault","project","item","base_version"?,"wrapped_key","overview","details","created_at",
                          "sealed_under"?:{"vault_key","generation"?,"project_key"}}],
             "used":[{"id","item","at"}]}
```

  - `passkeys`: el elemento tal como se subirá. `wrapped_key` es la llave del elemento envuelta con la del proyecto (`0x03`); `overview` y `details` son las secciones selladas (`0x10`, `0x11`) con la versión `base_version + 1`, o 1 sin `base_version` (un login nuevo); la llave `0x15` va dentro de *details*. Los tres en base64url.
  - `sealed_under` (ADR 0057 etapa B, revisión de la capa 11): las llaves con que se selló el alta, tal como las tenía la caché: `vault_key` es la llave de bóveda tal como la abrió el dispositivo (su `0x09` con `generation`, o el `0x20` sin ella) y `project_key` la llave del proyecto envuelta con esa llave de bóveda (`0x02`), los dos en base64url. Las dos se abren solo con la identidad de la cuenta. Tras cada sincronización, el dispositivo comprueba cada alta: si la llave del elemento ya no se abre con la llave de proyecto actual, o la `0x15` (o el `0x16`) con la llave de bóveda actual, abre lo que guardó `sealed_under` y lo sella otra vez con las llaves actuales (la llave del elemento envuelta con la de proyecto nueva, el `0x15`/`0x16` con la de bóveda nueva, las secciones otra vez con la misma llave de elemento), y anota las llaves nuevas. Así una passkey registrada sin red no se queda nunca bajo una llave que el dispositivo ya no tiene, por mucho que tarde en subir. Un alta sin `sealed_under` (de una versión anterior) lo recibe en la primera sincronización en que todavía se abre con las llaves actuales. Antes de subir un alta, el dispositivo comprueba que su `0x15` se abre con la llave de bóveda actual; si no, se queda en la cola.
  - `used`: los inicios de sesión pendientes de `passkey.used`; `id` son 16 bytes aleatorios en base64url, para borrar exactamente lo enviado.
  - Al leer, cada alta se superpone a la caché si todavía aplica: un login que la caché no tiene, o la versión siguiente de uno que la caché tiene en `base_version`.
  - La app la vacía con las operaciones normales (`POST` con el ID que eligió el dispositivo, o `PUT`); si el login cambió mientras tanto, pone la passkey sobre la versión nueva.
  - Las dos colas usan el mismo sobre y el mismo AAD; las distingue el nombre del archivo y el texto plano (`deny_unknown_fields`: una no se lee como la otra). El sobre es el del caso `local-outbox` de `local.json`; el texto plano no cambia ningún byte del formato.
- El AAD lo fijó el ADR 0020 (el plan no lo hacía), por simetría con `0x41`.
- **Escritorio (ADR 0022 §2):** `klavd` y la CLI en modo directo usan el mismo sobre y el mismo AAD para la cola del historial del generador, en `generator-outbox.bin` del *home*. Implementado en `klav-core` (`crypto::local::seal_local_outbox`) con el caso `local-outbox` de [`local.json`](vectores/local.json). Su texto plano es otro:

```
plaintext = {"v":1,"generated":[{"value","created_at","host"?,"saved_in"?}]}
```

  Cada contraseña generada se escribe ahí, y el archivo se sincroniza a disco antes de devolverla, para que nunca se pierda aunque el equipo esté sin red. `klavd` vacía la cola en el elemento `generator_history` del proyecto del sistema (§7.3) en cuanto puede, y la reintenta cada 30 s si falla.

### 14.8 AAGUID
Un UUID v4 fijo de Klav, constante en `klav-core` (`crypto::passkey::AAGUID`) y el mismo en todas las plataformas: **`a36a6cd0-200d-411f-a41d-b964cce16689`**. Se registra en la lista comunitaria `passkey-authenticator-aaguids` (pregunta P2 del ADR). **Por comprobar:** si Chromium lo pone a cero con `attestation: "none"` (ADR 0020, «Verificaciones pendientes»).

### 14.9 Validación del rpId
`klav_core::passkey::rp::validate(origen, rp_id?)`, detrás de la feature `rp-id` (ADR 0020 §7), que activa `klav-client` y no compila `klav-wasm`:

- El origen es el que da el navegador del remitente. Debe ser `https:`, o `http:` en `localhost` o en un nombre bajo `.localhost` (RFC 6761); el origen opaco (`null`, `data:`, `file:`) y los hosts que son una IP se rechazan.
- El `rp_id` pedido (por defecto, el host) se pasa a ASCII en minúsculas con punycode (`url::Host`); con puerto, punto final, `/`, `:` o `@` se rechaza.
- Debe valer `host == rp_id` o `host` termina en `"." + rp_id`.
- No puede ser un sufijo público conocido de la PSL (`psl` 2.1, secciones ICANN y privada), ni tener una sola etiqueta salvo `localhost`.
- Si falla, la llamada pasa al autenticador del navegador; no hay error propio de Klav.

## 15. Proxy alojado de Klav Cloud: atestación de Nitro, manifiesto y llaves por cuenta (ADR 0051)

Todo esto vive en `klav_core::nitro`, detrás de la feature `nitro-attestation`, que no está activada por defecto. `klav-wasm` nunca la compila: la extensión nunca envuelve llaves para un proxy. En esta capa ningún binario la activa todavía; la CLI, `klavd`, `klav-ffi` y el enclave la activan en sus capas del ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md).

### 15.1 Primitivas y dependencias

| Uso | Primitiva | Crate |
|---|---|---|
| Firma del documento y de la cadena | ECDSA P-384 con SHA-384, solo verificación | `p384` 0.14 (`ecdsa`, que trae `sha384`) |
| Certificados | X.509 v3 en DER, solo lectura | `x509-cert` 0.3, `der` 0.8, `spki` 0.8 |
| CBOR del documento | lector estricto propio (§15.2), no criptografía | — |
| Manifiesto | Ed25519, verificación estricta (§9) | `ed25519-dalek` 3 |
| Llaves por cuenta | HKDF-SHA256 | `hkdf` 0.13, `sha2` 0.11 |

`ciborium` sigue siendo solo dependencia de desarrollo: su `Value` acepta cadenas de longitud indefinida y enteros en forma larga sin dejar rastro, así que no se puede hacer estricto. Ninguna llave privada toca `p384`.

### 15.2 El documento de atestación

Un `COSE_Sign1` (RFC 9052) que firma el Nitro Secure Module. El NSM lo emite **sin** la etiqueta CBOR 18; la documentación de AWS la muestra, así que se aceptan las dos formas y ninguna otra etiqueta. El documento entero cabe en 16 KiB.

```
COSE_Sign1 = [ protected: bstr, unprotected: {}, payload: bstr, signature: bstr(96) ]
protected  = bstr que decodifica, con el lector estricto, a {1: -35} (ES384) y nada más
signature  = r(48) ‖ s(48)
```

El NSM escribe `protected` como `a1 01 38 22`; también se acepta otra codificación del mismo mapa de una entrada, como la indefinida `bf 01 38 22 ff`. Cualquier otra clave, una clave repetida, otro algoritmo o algo que el lector rechace es `protected_header`. La firma (`Sig_structure`, abajo) cubre los bytes de `protected` tal como llegan, no su valor decodificado.

**Lector CBOR estricto** (`nitro::cbor`), para el `COSE_Sign1`, para `protected` y para el `payload`. Acepta arreglos y mapas de longitud indefinida (`9f` o `bf`, … `ff`): el NSM real de un enclave en `c7g.large` los emite (ADR 0051 §18). Se leen igual que su forma definida y pasan por las mismas comprobaciones (claves repetidas, tipo de clave, profundidad). Si la entrada termina antes de su `ff` final, se rechazan con `cbor_truncated`. Rechaza:

- cadenas de bytes o de texto de longitud indefinida (`5f`, `7f`), y el byte `break` fuera del final de un arreglo o mapa indefinido;
- una longitud o un entero que no está en su forma más corta;
- claves repetidas en un mapa, definido o indefinido (se comparan los bytes de la clave, que son únicos porque todo va en forma corta y el texto nunca es indefinido), y claves que no son enteros ni texto;
- *floats*, `undefined` y valores simples que no sean `false`, `true` o `null`;
- texto que no es UTF-8, anidamiento de más de 8 niveles y bytes después del objeto.

El orden de las claves no se comprueba: el NSM escribe su mapa en un orden fijo que no es el canónico.

**`payload`**: un mapa con exactamente estas claves de texto; cualquier otra se rechaza.

| Clave | Tipo | Regla |
|---|---|---|
| `module_id` | texto | no vacío |
| `digest` | texto | `"SHA384"` |
| `timestamp` | entero sin signo | milisegundos Unix |
| `pcrs` | mapa `índice → bstr` | índices < 32, cada valor de 48 bytes, con 0, 1 y 2 presentes (los documentos reales traen 16) |
| `certificate` | bstr | el certificado hoja, DER |
| `cabundle` | arreglo de bstr | la raíz y luego cada intermedio |
| `public_key`, `user_data`, `nonce` | bstr de hasta 1024 bytes, `null` o ausente | el NSM escribe `null` cuando faltan |

**Firma** (RFC 9052 §4.4), verificada con la llave P-384 de la hoja:

```
Sig_structure = ["Signature1", protected, h'', payload]   (CBOR: 84 6a "Signature1" bstr(protected) 40 bstr(payload))
```

### 15.3 La cadena de certificados

`cabundle[0]` tiene que ser, byte a byte, la raíz fijada en `klav-core`: AWS Nitro Enclaves Root-G1 (`CN=aws.nitro-enclaves, C=US, O=Amazon, OU=AWS`, válida de 2019-10-28 a 2049-10-28), de `https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip`, con SHA-256 `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b` (una prueba lo comprueba). La cadena es `[cabundle[0], …, cabundle[n], certificate]`, de 2 a 8 certificados de 1 a 1024 bytes. Para cada uno:

1. DER estricto: el certificado se decodifica sin bytes de más y vuelve a codificarse en los mismos bytes. X.509 v3.
2. Algoritmo `ecdsa-with-SHA384` (1.2.840.10045.4.3.3, sin parámetros) en el certificado y en el TBS; llave `id-ecPublicKey` en `secp384r1`.
3. Desde el segundo: su `issuer` es el `subject` del anterior (comparados en DER) y la firma del anterior verifica sobre los bytes del `TBSCertificate` **tal como llegaron**.
4. Dentro de su validez en el reloj del dispositivo (`notBefore ≤ ahora ≤ notAfter`, en segundos).
5. Extensiones: `basicConstraints` y `keyUsage` se leen; cualquier otra extensión crítica, o una extensión repetida, se rechaza. No hay CRL (AWS dice que se desactive).
6. Los de `cabundle`: `cA = TRUE`, `keyUsage` con `keyCertSign`, y su `pathLenConstraint`, si lo hay, no menor que el número de intermedios que quedan debajo (sin contar la hoja).
7. La hoja: no es CA y, si trae `keyUsage`, incluye `digitalSignature`.

Los documentos reales de 2022 y 2023 (§15.7) traen tres intermedios (`pathLenConstraint` 2, 1 y 0), todos ECDSA P-384 con SHA-384.

### 15.4 Lo que comprueba el dispositivo, y lo que comprueba un enclave en un traspaso

`nitro::verify_hosted_proxy` (ADR 0051 §2.2, pasos 2 a 6), antes de envolver cualquier llave para el proxy alojado:

1. §15.2 y §15.3, y la firma del documento.
2. `nonce` igual al que mandó el dispositivo con `GET /v1/attest`.
3. `|timestamp − ahora| ≤ 5 minutos`.
4. `user_data` igual al vínculo de §15.6 para el agente que el servidor muestra como proxy alojado de la cuenta. `public_key` se ignora.
5. PCR0, PCR1 y PCR2 distintos de cero (un enclave en modo *debug* los reporta en cero y se rechaza).
6. PCR0–2 iguales a los de una imagen del manifiesto (§15.5) con estado `current` o `draining`; `revoked` se rechaza.

`nitro::verify_handoff_peer` (ADR 0051 §4.2, paso 2), lo que el enclave que tiene la semilla comprueba del que la pide: los pasos 1–3, 5 y 6 (con el `nonce` del que la tiene), y además que PCR3 esté en `parent_roles`, que la imagen del otro no sea más vieja que la propia (por `version`) y que `public_key` sea una llave X25519 de 32 bytes. Que el manifiesto sea el publicado en el repositorio lo comprueba quien llama.

`nitro::verify_handoff_peer_v2` (ADR 0057 §4.2, capa 10), lo que comprueba un enclave que sella en v2: lo mismo, con `public_key` de exactamente 34 bytes que empiezan por `0x02 ‖ 0x28` (el compromiso de §17.7). Una llave X25519 de 32 bytes, otra longitud u otro encabezado es `public_key`: un enclave que sella en v2 nunca sella en v1. No le hace falta, porque la imagen del que se une nunca es más vieja que la suya (`downgrade`), así que todo el que se le une legítimamente también es v2.

`nitro::verify_handoff_holder` (ADR 0051 §4.2, paso 3), lo que el enclave que se une comprueba del que tiene la semilla antes de aceptarla: los pasos 1–3, 5 y 6 (con su propio `nonce`) y que PCR3 esté en `parent_roles`. No pide `public_key` ni rechaza una imagen más vieja: en una actualización escalonada el que tiene la semilla corre la imagen anterior, y es él quien rechaza un *downgrade*. Desde la capa 10 del ADR 0057 devuelve además la versión del traspaso que sella el que tiene la semilla, leída de la forma exacta de su hello (§17.7): `user_data = 0x02 ‖ 0x28` sin `public_key` es v2; sin `user_data` ni `public_key`, el hello de una imagen anterior, es v1; cualquier otro documento es `not_a_hello` (`NitroError::NotAHello`).

Cada rechazo tiene su variante de `NitroError` y un código estable (`NitroError::code`), el que usan los vectores.

### 15.5 Manifiesto de transparencia de los enclaves

`manifest.json`, JSON en UTF-8 con estos campos y ningún otro (un campo desconocido o repetido se rechaza):

```json
{"v":1,"seq":7,"seed_epoch":0,"issued_at_ms":…,"expires_at_ms":…,
 "endpoint":"proxy.klav.dev","server":"api.klav.dev",
 "images":[{"version":"0.12.0","commit":"<40 hex>","arch":"aarch64",
            "pcr0":"<96 hex>","pcr1":"<96 hex>","pcr2":"<96 hex>","status":"current"}],
 "parent_roles":["<96 hex>"],"egress":["203.0.113.10/32"]}
```

- `v = 1`; `0 < expires_at_ms − issued_at_ms ≤ 30 días`; `endpoint` y `server` son nombres de host en minúsculas.
- Al menos una imagen. `version` es `MAYOR.MENOR.PARCHE` sin ceros a la izquierda; `commit` 40 hexadecimales en minúsculas; `arch` `aarch64` o `x86_64`; cada PCR 96 hexadecimales en minúsculas, ninguno en cero; dos imágenes no repiten PCR0–2; `status` es `current`, `draining` o `revoked`.
- `parent_roles`: valores de PCR3 (96 hexadecimales, no cero). `egress`: hasta 16 bloques CIDR, con la dirección escrita en su forma canónica.

**Firma**, Ed25519 (§9) sobre los bytes exactos que se recibieron:

```
mensaje = tuple("klav/v1/sig/enclave-manifest", SHA-256(manifest_bytes))
```

con cualquiera de las llaves públicas de la autoridad de publicación fijadas en `klav-core` (`RELEASE_AUTHORITY_KEYS`: la activa y una de respaldo). La lista fija la activa (`a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45`) y la de respaldo (`b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88`); una compilación con la lista vacía rechaza todo manifiesto con `no_release_key`.

El dispositivo verifica la firma antes de leer el JSON, y después rechaza: un `seq` menor que el más alto que ya verificó (el mismo `seq` se acepta), un manifiesto con `ahora ≥ expires_at_ms` y uno con `issued_at_ms > ahora + 5 minutos`.

### 15.6 Llaves por cuenta, vínculo, inscripción y traspaso

Una semilla de 32 bytes que vive solo en la memoria del enclave (`HostedSeed`, sin `Debug`, `Display` ni `Clone`, borrada al soltarse). Las llaves del agente proxy de cada cuenta:

```
okm         = HKDF-SHA256(ikm = semilla, sal = vacía,
                          info = tuple("klav/v1/proxy/hosted-account", account_id(16), u32_be(generation)), L = 64)
x25519_sk   = okm[0..32]          ed25519_seed = okm[32..64]
```

forman un par de identidad normal (§6.1), el de un agente (§13).

**Vínculo** que lleva `user_data` (ADR 0051 §2.2, paso 5):

```
binding = SHA-256(tuple("klav/v1/proxy/enclave-binding", account_id(16), agent_id(16),
                        agent_ed25519_pub(32), agent_x25519_pub(32), u32_be(generation)))
```

**Inscripción** (ADR 0051 §6.1, paso 2), firmada con la identidad de la cuenta (§9); el enclave comprueba además que `at_ms` esté a ±5 minutos:

```
tuple("klav/v1/sig/hosted-proxy-enroll", account_id(16), u32_be(generation), u64_be(at_ms))
```

**`info` de HPKE del traspaso de la semilla** del enclave que la tiene (H) al que se une (J) (ADR 0051 §4.2, paso 4); el `nonce` de cada documento tal como aparece en él (el del documento de J vino de H, y al revés):

```
info = tuple("klav/v1/proxy/enclave-handoff", pcr0_H(48), pcr0_J(48), nonce_del_documento_de_H, nonce_del_documento_de_J)
```

**Traspaso sellado** (tipo `0x28`, capa 3 del ADR 0051). El que se une genera una llave X25519 de un solo uso (`HandoffKey`) y la atestigua en `public_key`; el que tiene la semilla, tras `verify_handoff_peer`, sella:

```
blob = 0x01 ‖ 0x28 ‖ enc(32) ‖ HPKE(semilla(32) ‖ estado(n)) ‖ tag(16)      aad = 0x01 ‖ 0x28
```

con la suite de §8 en modo base, el `info` de arriba, y `n ≤ 8 MiB`. El estado son las inscripciones y los almacenes en memoria del enclave, en JSON; su forma la fija `klav-proxy`, no este formato. Un blob más corto que 82 bytes, de otro tipo o que no abre se rechaza.

El JSON lleva su versión en `v`. La 1 (capa 3) son solo las inscripciones. La 2 (capa 3b) añade `accounts`, a lo sumo uno por inscripción: el almacén de sandboxes de la cuenta (cada uno con el SHA-256 de su secreto, nunca el secreto), sus llaves de canal (el SHA-256 de cada una), la época del latido con su último `seq`, el cursor de revocaciones y si la persona ya aprobó el agente. El que se une lee la 1 y la 2, y rechaza otra versión, un campo desconocido, el estado de una cuenta sin inscripción o una cuenta repetida. El blob y el `info` no cambian, ni los vectores.

**Semilla nueva** (el primer enclave, o tras una pérdida total). Ninguna de las dos fuentes decide sola:

```
semilla = HKDF-SHA256(ikm = aleatorio_del_SO(32) ‖ entropía_del_NSM, sal = vacía,
                      info = tuple("klav/v1/proxy/hosted-seed"), L = 32)
```

**Llave de servicio** (ADR 0051 §8). Igual para todas las cuentas; `klav-server`, configurado con su mitad pública, distingue así el registro de un agente alojado. No es una frontera de seguridad:

```
okm = HKDF-SHA256(semilla, info = tuple("klav/v1/proxy/hosted-service"), L = 64)      // se parte como las llaves por cuenta
```

Con ella el enclave marca el registro del agente de cada cuenta; la marca, dónde va y cómo la comprueba el servidor están en §15.8, y su definición vive solo en `klav_core::crypto::hosted` (`nitro::sign_hosted_registration` y `nitro::verify_hosted_registration` llaman a ese módulo).

### 15.7 Vectores

`nitro-attestation.json` y `enclave-manifest.json` (§11). Se comprueban con `cargo test -p klav-core --features nitro-attestation nitro_vectors`; `cargo test --workspace` no los compila.

- **Un documento real**, de un enclave en modo *debug* en `us-east-1` del 2023-09-18, tomado de las pruebas de `evervault/attestation-doc-validation` (Apache-2.0, `crates/klav-core/src/nitro/testdata/README.md`): su cadena llega a la raíz fijada, su firma verifica, y sus PCR0–2 en cero lo hacen rechazar como `debug_enclave`.
- **Un documento real del enclave de Klav**, capturado el 2026-11-27 de `https://proxy.klav.dev/v1/attest` en un `c7g.large` de `us-east-2a`: su cadena llega a la raíz fijada, su firma verifica y sus PCR0–2 son los de una imagen `current` de `deploy/nitro/manifests/2.json` (commit `23f82370`). Solo el mapa de primer nivel del *payload* va con longitud indefinida; el arreglo `COSE_Sign1`, `protected`, `pcrs` y `cabundle` son definidos.
- **Una cadena sintética** con la forma de la de AWS (raíz, dos intermedios y hoja, ECDSA P-384 con SHA-384 y llaves deterministas), **que no es de AWS**: un documento que verifica, también con la etiqueta 18, y documentos mutados, cada uno vuelto a firmar para que llegue a la comprobación que nombra (un bit en el *payload* o en la firma, un PCR cambiado, la cadena fuera de orden, una clave de más, una clave repetida, una cadena de longitud indefinida, un certificado vencido, otra raíz, PCR en cero, un `timestamp` viejo, otro `nonce`, otro `user_data` y una imagen revocada), más dos documentos que verifican con arreglos y mapas indefinidos: uno con solo el mapa del `payload` indefinido y otro con todos, `protected` incluido.
- Las llaves por cuenta en dos generaciones, sus vínculos, la firma de inscripción y el `info` del traspaso; un traspaso sellado (`0x28`) con la llave del que se une, su `ikm_e` y el estado; la mezcla de una semilla nueva; la llave de servicio y la marca de un registro.
- Manifiestos firmados con llaves de prueba (la activa y la de respaldo) que se aceptan, y otros que se rechazan: otra llave, *rollback*, vencido, emitido en el futuro, un campo desconocido o repetido, más de 30 días y un PCR en cero.

El documento del enclave propio de Klav se captura en la capa 6 del ADR 0051.

### 15.8 La marca del registro del agente alojado, en el servidor

El enclave registra el agente proxy de cada cuenta en el servidor con el `POST /v1/agents/register` de siempre ([api.md](api.md) §8.15), con la marca en el campo `hosted: { account_id, generation, signature }` del cuerpo (`RegisterHostedAgent`), firmada con su **llave de servicio**, una identidad derivada de su semilla e igual para todas las cuentas. La derivación y la firma son del enclave (capa 3 del ADR 0051, en `nitro`):

```
okm   = HKDF-SHA256(semilla, info = tuple("klav/v1/proxy/hosted-service"), L = 64)      // se parte como las llaves por cuenta (§15.6)
firma = Ed25519(tuple("klav/v1/sig/hosted-proxy-registration", account_id(16), agent_id(16),
                      agent_ed25519_pub(32), agent_x25519_pub(32), u32_be(generation)))
```

- El servidor la comprueba con la llave pública Ed25519 de esa identidad (`KLAV_HOSTED_PROXY_SERVICE_KEY`, 64 dígitos hexadecimales; rechaza un punto fuera de la curva y uno de orden pequeño) con `verify_strict`, como `sign::verify`, y marca el agente `hosted`. El correo no va firmado: el servidor exige que sea el de `account_id`. No es una frontera de seguridad: lo que protege las llaves es la atestación que verifica cada dispositivo (§15.4).
- Una semilla nueva (tras una pérdida total, ADR 0051 §4.4) da otra llave de servicio, y la configuración del servidor cambia con ella.
- La comprobación del servidor vive en `klav_core::crypto::hosted`, sin feature, para que el servidor no compile las dependencias de la atestación.
- Vectores en `hosted-proxy-registration.json` (§11), que corren con `cargo test -p klav-core`.

## 16. Añadir un dispositivo con un QR (ADR 0029)

Esta sección fija solo la criptografía y los formatos del enlace. Las rutas del servidor, la aprobación con presencia y las interfaces son de sus capas del ADR [0029](decisiones/0029-anadir-dispositivo-con-qr.md). Todo vive en `klav_core::crypto::device`; el paquete nunca se guarda en el dispositivo nuevo después de abrirlo. Desde la capa 09 del ADR 0057, los dispositivos actualizados muestran ofertas `KD2-` (§17.6) en los dos modos y siguen leyendo las `KD1-` de esta sección, que es lo que muestra un dispositivo anterior.

### 16.1 La oferta (`kind = 0x08`)

La oferta es pública: no lleva ningún secreto. El dispositivo nuevo **N** genera una llave efímera X25519 (`pk_N`, con su secreto en `SecretBox` y descartado al terminar) y un `fetch_key` de 32 bytes aleatorios. El `link_id` del modo A es:

```
link_id = SHA-256(tuple("klav/v1/link/id", fetch_key))[0..16]
```

En el modo B el `link_id` son 16 bytes aleatorios; el mismo resumen del `fetch_key` va al servidor como `claim_hash` cuando la capa de red exista. Los dos formatos son:

```
modo A: 0x01 ‖ 0x08 ‖ 0x41 ('A') ‖ link_id(16) ‖ pk_N(32) ‖ server_hash(8)  (59 bytes)
modo B: 0x01 ‖ 0x08 ‖ 0x42 ('B') ‖ link_id(16) ‖ qr_nonce(16) ‖ lp(server_url)  (39 + n bytes)

server_hash = SHA-256(tuple("klav/v1/link/server", server_url_canónica))[0..8]
```

`qr_nonce` son 16 bytes aleatorios que atan las palabras al QR que se vio. La URL canónica del servidor:

- es `https:`; `http:` solo vale para `localhost` o una dirección de loopback;
- no lleva usuario ni contraseña, consulta ni fragmento;
- se analiza y serializa con las reglas WHATWG de `url` (host en minúsculas y ASCII/punycode, puerto por defecto quitado), y se quitan las `/` finales;
- cabe en 2048 bytes.

El texto es `"KD1-" ‖ BASE32_NOPAD(oferta)`. En el QR la parte BASE32 va seguida; en el texto copiado se agrupa de 4 en 4 con guiones. Al leerlo se ignoran guiones, espacios y mayúsculas/minúsculas, pero el BASE32 decodificado tiene que ser canónico y el binario tiene que pasar el lector estricto: versión `0x01`, tipo `0x08`, modo `A` o `B`, longitud exacta y, en modo B, URL UTF-8 canónica de 1 a 2048 bytes sin bytes de más.

El resumen del servidor del modo A se compara con el servidor de la cuenta antes de aprobar. El resumen de la oferta que usan las palabras y HPKE es siempre sobre los bytes binarios exactos:

```
offer_digest = SHA-256(oferta_binaria)
```

### 16.2 Las 6 palabras

```
words_digest = SHA-256(tuple("klav/v1/link/words", oferta_binaria, pk_N))
```

Las palabras salen de `words_digest` exactamente como el código de emparejamiento de §13.1: 6 palabras de la EFF Large Wordlist (la misma lista, sin duplicarla), `word_i = EFF[u32_be(digest[4i..4i+4]) mod 7776]`. La comparación acepta mayúsculas/minúsculas y espacios, guiones o comas como separadores. En el modo B son obligatorias antes de sellar; en el modo A confirman que se escaneó el dispositivo que está delante.

### 16.3 El paquete (`kind = 0x22`)

El sobre es el HPKE de §8, en modo `base` y con la misma suite:

```
(enc, ct) = SealBase(pkR = pk_N, info, aad = header, pt = payload_json)
info        = tuple("klav/v1/link/payload", link_id, offer_digest, pk_N)
blob        = header(2) ‖ enc(32) ‖ ct(n + 16)       header = 0x01 ‖ 0x22
```

El texto plano es JSON UTF-8 compacto, con los campos en este orden y sin ningún otro:

```json
{"v":1,"link_id":"…","server":"…","email":"…","account_id":"…",
 "secret_key":"…","approved_by":{"device_id":"…","device_name":"…"},
 "issued_at_ms":…,"expires_at_ms":…,"signature":"…"}
```

- `v` es el número `1`.
- `link_id` son sus 16 bytes en base64url sin relleno; `signature` son los 64 bytes de la firma, igual.
- `account_id` y `approved_by.device_id` van como UUID canónicos con guiones (§2.5).
- `server` es la URL canónica de §16.1; `email` tiene de 3 a 254 bytes, exactamente un `@` con parte local y dominio no vacíos, y ningún carácter de control ni espacio.
- `secret_key` es la forma de texto canónica `K1-…` de §4.2.
- `approved_by.device_name` tiene de 1 a 64 caracteres y ninguno oculto (`klav_core::text::is_hidden`).
- `issued_at_ms` y `expires_at_ms` son números enteros de milisegundos Unix, con `expires_at_ms > issued_at_ms`.

Un lector rechaza campos desconocidos o repetidos, otro tipo JSON, texto no canónico y más de 4096 bytes de texto plano (4146 bytes de blob como máximo). Al abrirlo, N comprueba además que `link_id` es el de la oferta, que `server` es exactamente el servidor canónico que usó para reclamarlo y que `now_ms < expires_at_ms`. En el modo A, el sobre y la apertura comprueban también que `pk_N` es el de la oferta. Cualquier alteración del `enc`, del ciphertext, del encabezado, del `link_id` o del `offer_digest` del `info` hace fallar HPKE; cualquier desacuerdo posterior es un error de enlace distinto de `Decryption`.

### 16.4 La firma de la cuenta

El dispositivo que aprueba firma con la identidad Ed25519 de la cuenta (§9):

```
mensaje = tuple("klav/v1/sig/device-link", account_id(16), link_id(16), pk_N(32),
                approved_by_device_id(16), server, u64_be(issued_at_ms))
```

La firma no cubre el Secret Key, así que el servidor puede guardarla en el evento de bitácora de su capa. N la verifica después de iniciar sesión, con la `public_identity` que ya comprobó al abrir su identidad sellada (T9) y con la misma `pk_N` efímera que abrió el paquete. Si no verifica, el paquete no fue hecho por la cuenta y el alta se cancela.

Los vectores están en [`docs/vectores/dispositivo.json`](vectores/dispositivo.json): ofertas de los dos modos con su texto, derivación de `link_id` y `server_hash`, palabras, mensaje y firma, y paquetes HPKE aceptados y rechazados (`link_id` interno distinto y paquete vencido).

## 17. Formatos v2 (ADR 0057): tamaños, etiquetas, firma cruzada y compromisos

Estado: **fijado** (capas 03 y 05 del ADR [0057](decisiones/0057-post-quantum-cryptography.md)); desde la capa 07, los agentes publican su identidad v2 y los `0x21` y `0x23` se escriben en v2, desde la capa 08, los `0x25` y `0x29` cuando todos los dispositivos leen v2 (§17.10), desde la capa 09, el enlace de dispositivos (§17.6), y desde la capa 10, el traspaso del enclave (§17.7) y la versión de formato `2` de los clientes. En v2, el KEM de HPKE pasa a ser X-Wing híbrido (ML-KEM-768 + X25519). La capa 03 fijó con vectores los bytes que no dependen de X-Wing; la capa 05 añade la suite HPKE v2 (§17.9), la llave X-Wing de cada identidad y los sobres v2 (§17.10), con vectores cruzados, antes de que ningún cliente escriba un blob v2. Las rutas que escriben v2 llegan con las capas 06 a 10. Todo vive en `klav_core::crypto::v2`, salvo el traspaso del enclave (`nitro::hosted`, con la feature `nitro-attestation`).

### 17.1 Tamaños

Todo blob v2 lleva `version = 0x02` como primer byte (§2.4). Con X-Wing, `enc` pasa de 32 a 1120 bytes y la llave pública de 32 a 1216:

| Constante | Bytes | Qué es |
|---|---:|---|
| `XWING_PUBLIC_KEY_LEN` | 1216 | llave de encapsulado X-Wing: `pk_M(1184) ‖ pk_X(32)` |
| `XWING_ENC_LEN` | 1120 | `enc` de HPKE v2: `ct_M(1088) ‖ ct_X(32)` |
| `XWING_SEED_LEN` | 32 | semilla de la llave privada X-Wing (§17.3) |

| `kind` | v1 | v2 | Forma v2 |
|---|---:|---:|---|
| `0x05` public-identity | 66 | 1250 | `0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)` (§17.4) |
| `0x21` shared-project-key | 82 | 1170 | `header(2) ‖ enc(1120) ‖ ct(32 + 16)` |
| `0x23` shared-item-key | 82 | 1170 | igual que `0x21` |
| `0x22` link-payload | 50 + n, máximo 4146 | 1138 + n, máximo 5234 | el mismo tope de 4096 bytes de texto plano (§16.3) |
| `0x25` secret-request-proposal | 50 + n, máximo 8192 | 1138 + n, máximo 9280 | el mismo tope de 8142 bytes de texto plano (§13.14) |
| `0x28` enclave-handoff | 82 + n | 1170 + n | la semilla de 32 bytes y el estado (§15.6) |
| `0x29` pg-statement | 50 + n | 1138 + n | el mismo tope de texto plano (§13.17) |
| `0x08` link-offer, modo A | 59 | 59 | un compromiso en el lugar de `pk_N` (§17.6) |
| `0x08` link-offer, modo B | 39 + n | 39 + n | los mismos campos que en v1 (§17.6) |

El `0x20` no pasa a v2: la llave de bóveda del dueño pasa a la envoltura simétrica `0x09` (ADR 0057 §2), y los `0x20` que ya existen solo se leen para migrar.

### 17.2 Versión no soportada

La regla de §2.4 vale para todos los lectores v1: identidad pública, parámetros de la KDF, llave de agente (`kag1_`), llaves privadas selladas, envolturas simétricas, secciones de elementos, registro de contraseñas, llave de passkey, adjuntos (también con el encabezado truncado), llaves compartidas `0x20`, `0x21` y `0x23`, ofertas (también en texto) y paquetes de enlace, propuestas de solicitud de secreto, sentencias selladas de Postgres, el traspaso del enclave y la llave local envuelta por el almacén de la plataforma. Todos comprueban versión y tipo antes de la longitud. Cómo se presenta cada caso (una versión mayor que 1 frente a una versión 0) está en §2.4. A la inversa, los lectores v2 de esta sección dan `UnsupportedVersion(1)` ante un blob v1: quien lee las dos versiones mira primero el encabezado (`encoding::peek_header`) y elige el lector.

### 17.3 Semilla X-Wing de una identidad

```
kem_seed = HKDF-SHA256(salt = ∅, ikm = x25519_sk(32) ‖ ed25519_seed(32),
                       info = tuple("klav/v2/identity/kem-seed"), L = 32)
```

- `x25519_sk` es la llave X25519 guardada, ya clampeada, y `ed25519_seed` la semilla de §6.1: los mismos 64 bytes que sella §6.3. Una cuenta y un agente conservan una sola identidad, y el desbloqueo biométrico no cambia.
- A diferencia de las etiquetas `kdf/…` de v1, `info` va dentro de `tuple`, es decir, `lp(etiqueta)`.
- La llave privada se instancia con `PrivateKey::from_bytes(kem_seed)` de `XWingRejectNonContrib`, nunca con `derive_keypair`: la semilla ya es material de alta entropía, y así no depende de la expansión propia de `derive_keypair` (ADR 0057 §3.3). X-Wing expande esa semilla con SHAKE256 en `d ‖ z` de ML-KEM-768 y la llave X25519. En el código, `IdentityKeyPair::v2` da un `IdentityKeyPairV2` (sin `Debug`, `Display` ni `Clone`) con la llave X-Wing y la identidad pública v2; se deriva en memoria cada vez y no se guarda.
- La semilla nunca sale de `klav-core`, no se guarda y se borra al soltarse (`SecretBox`).

### 17.4 Identidad pública v2 y su huella

```
public_identity_v2 = 0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)                          (1250 bytes)
fingerprint_v2     = SHA-256(tuple("klav/v2/identity/fingerprint", xwing_pk(1216), ed25519_pk(32)))
```

`ed25519_pk` es la misma llave de la identidad v1. Al decodificar se rechaza, en este orden: otra versión (`UnsupportedVersion`), otro tipo, una longitud distinta de 1250 y una llave Ed25519 inválida o de orden pequeño. La llave X-Wing no se valida al decodificar; la valida quien sella, antes de encapsular (§17.9). Las 6 palabras salen de `fingerprint_v2` con la regla de §13.1. En el código, la llave X-Wing va en un `Box<[u8; 1216]>` para no copiarla en la pila.

### 17.5 Firma cruzada de la identidad

```
mensaje = tuple("klav/v2/sig/identity", subject_id(16), public_identity_v1(66), public_identity_v2(1250))
firma   = Ed25519(identidad v1, mensaje)                                       (64 bytes, §9)
```

- `subject_id` es el `account_id` de una cuenta o el `agent_id` de un agente.
- Firma la llave Ed25519 de la identidad v1, y la identidad v2 debe llevar esa misma llave (`KeyMismatch` si no).
- Quien verifica usa la identidad v1 que ya tiene fijada (la de su identidad sellada, la del emparejamiento o la de un grant), nunca una que el servidor acaba de mandar, y verifica en modo estricto. Así el servidor no puede cambiar la mitad X-Wing ni servir una identidad v2 sin firma, y sin una firma que verifique el par sigue siendo v1: no puede hacerlo pasar por clásico solamente sin que se note.
- **Publicación** (capa 06, etapa A): el primer dispositivo actualizado publica la identidad v2 de la cuenta con su firma cruzada (`subject_id` = `account_id`) en `PUT /v1/account/identity-v2` ([api.md](api.md) §2.3). El servidor comprueba la codificación, que la mitad X-Wing sirva para encapsular (§17.9) y la firma con la identidad v1 que guarda, y no la reemplaza nunca. Cada dispositivo deriva la misma identidad, así que la que el servidor lista debe ser byte a byte la suya y verificar con la identidad v1 sellada; si no, avisa y no la usa.
- **Publicación de un agente** (capa 07): el agente deriva la suya de su identidad (`IdentityKeyPair::v2`; la llave `kag1_` no cambia) y la publica con su firma cruzada (`subject_id` = `agent_id`) en `PUT /v1/agent/identity-v2` ([api.md](api.md) §8.1), una petición firmada que el servidor acepta también de un agente pendiente: lo hace al registrarse y en cada `GET /v1/agent/me` que diga que el servidor no la tiene. El servidor la comprueba como la de la cuenta, con la identidad v1 guardada del agente, y no la reemplaza nunca (`409`). Klav Cloud Sentinel (el proxy alojado) la publica igual desde el enclave. Publicarla es de un solo sentido para esa llave `kag1_`: los dispositivos actualizados de la persona no le vuelven a sellar llaves en v1 (§17.10), así que devolver el agente a un binario anterior a la capa 07 pide una llave de agente nueva (registrarlo otra vez).
- Los vectores rechazan otro `subject_id`, la identidad v1 con otra llave X25519 (cambia el mensaje), otra identidad (`KeyMismatch`) y un byte cambiado en `xwing_pk`.

### 17.6 Enlace de dispositivo v2: ofertas `KD2-`, palabras y firma

```
oferta_v2_A = 0x02 ‖ 0x08 ‖ 0x41 ('A') ‖ link_id(16) ‖ commitment(32) ‖ server_hash(8)     (59 bytes)
oferta_v2_B = 0x02 ‖ 0x08 ‖ 0x42 ('B') ‖ link_id(16) ‖ qr_nonce(16) ‖ lp(server_url)       (39 + n bytes)
commitment  = SHA-256(tuple("klav/v2/link/pk", pk_N(1216)))
texto       = "KD2-" ‖ BASE32_NOPAD(oferta_v2)
```

`link_id`, `qr_nonce`, `server_hash` y la URL canónica son los de §16.1, y el texto se lee con las mismas reglas. `pk_N` es una llave X-Wing efímera (`XWingKeyPair::generate`, §17.9). El lector de `KD1-` da `UnsupportedVersion(2)` ante `KD2-…`, y el de `KD2-` da `UnsupportedVersion(1)` ante `KD1-…`. Quien lee las dos (`AnyDeviceLinkOffer`) elige el lector por el dígito del prefijo, antes de leer nada más: `KD1-` es v1, `KD2-` es v2 y otro dígito es la respuesta del lector v1 (`UnsupportedVersion(n)`: «actualiza Klav» con `n > 2`, daño con `n = 0`).

- **Modo A.** El QR no cabe con `pk_N` de 1216 bytes, así que lleva `commitment`. El dispositivo nuevo **N** sube su `pk_N` en `POST /v1/links/claim` ([api.md](api.md) §3.1), en la misma petición que lleva el `fetch_key`: la primera reclamación abre la ranura de modo A con la llave (`offer_pk_n`), así que una ranura de modo A siempre la tiene, y el `fetch_key` autentica la subida. Quien fotografió el QR conoce `link_id`, `commitment` y `server_hash`, no el `fetch_key`, y no puede poner su llave ni cambiarla; la primera llave se queda y otra es `409`. Lo que sí puede, como en v1, es dejar el enlace sin servicio: con una sesión en el mismo servidor y antes de la primera reclamación de N, ocupar el `link_id` con `POST /v1/links` como una ranura de modo B suya. La reclamación de N falla entonces sin subir nada, y E no ve la ranura (`404`) ni sella nada: no se revela ninguna llave, y basta con mostrar un código nuevo (modelo de amenazas, T340). El dispositivo que aprueba **E** lee la llave en el estado de la ranura, recalcula `commitment` y, si no coincide en tiempo constante con el del QR que escaneó, rechaza la oferta (`DeviceLinkMismatch`) sin sellar nada.
- **Modo B.** El QR no lleva `pk_N`: N lo manda a `POST /v1/links/{id}/offer`, de 1216 bytes ante una oferta `KD2-` (de 32 ante una `KD1-`). Las palabras son la barrera, como en v1. E rechaza una llave de la otra versión que la oferta que mostró, antes de mostrar las palabras: un servidor no puede bajar un enlace `KD2-` a X25519.
- **Las palabras** salen, con la regla de §16.2, de

  ```
  words_digest_v2 = SHA-256(tuple("klav/v2/link/words", oferta_v2_binaria, pk_N(1216)))
  ```

- **El paquete** es el `0x22` v2 de §17.10, con `SHA-256(oferta_v2)` de cualquiera de los dos modos en el `info`. En modo A, quien sella y quien abre comprueban primero el compromiso; en modo B no hay compromiso que comprobar.
- **La firma de la cuenta** (§16.4 con otra etiqueta y la llave de 1216 bytes) es la que va en el paquete v2, y la que guarda el servidor en el evento `device.linked`:

  ```
  mensaje = tuple("klav/v2/sig/device-link", account_id(16), link_id(16), pk_N(1216),
                  approved_by_device_id(16), server, u64_be(issued_at_ms))
  ```

  N la verifica después de iniciar sesión con su propia `pk_N`; el servidor la verifica al recibir el paquete y otra vez en `login/finish`. La longitud de `pk_N` elige la versión de la firma (32 bytes, `klav/v1/…`; 1216 bytes, `klav/v2/…`), nunca un campo que mande otro.
- **Etapa A** (ADR 0057 §5). Un dispositivo actualizado muestra `KD2-` en los dos modos, también como dispositivo nuevo, y lee las `KD1-` de un dispositivo anterior: aprueba un `KD1-` de modo A en v1 y responde a un `KD1-` de modo B con una llave X25519 y un paquete v1. Nunca sella v1 a una oferta `KD2-`. Un dispositivo anterior no lee un `KD2-`. Las versiones publicadas hasta la 0.16.0 responden `malformed data: device link offer must start with KD1` en la CLI y «Eso no es un código de dispositivo de Klav. Empieza por KD1-.» en las apps, tanto escaneado como pegado; las compilaciones posteriores a la capa 03 (antes de la capa 09) dicen «actualiza Klav» (`UnsupportedVersion(2)`) al pegarlo o en la CLI, mientras la cámara de la app de iPhone anterior a la capa 09 sigue mostrando «Eso no es un código de dispositivo de Klav. Empieza por KD1-.» porque solo deja pasar códigos que empiezan por `KD1` sin llegar a `klav-core`; desde la capa 09 deja pasar `KD` y cualquier dígito ASCII, para que una versión posterior diga «actualiza Klav». En los dos casos se actualiza Klav en el dispositivo que ya entra, porque mostrar `KD1-` pondría el Secret Key en un paquete clásico que un servidor puede guardar (HNDL). El dispositivo nuevo es casi siempre una instalación reciente. Un servidor anterior a la capa 09 rechaza la llave de 1216 bytes (un campo `pk_n` desconocido en la reclamación de modo A, una longitud distinta de 32 en la oferta de modo B): el dispositivo nuevo pide actualizar el servidor y nunca reintenta en `KD1-`, que pondría el Secret Key bajo X25519 sin que la persona lo elija.
- Los vectores están en `device-link-v2.json` (§11).

### 17.7 Compromiso de la llave de traspaso de Nitro

```
commitment = 0x02 ‖ 0x28 ‖ SHA-256(tuple("klav/v2/proxy/handoff-key", xwing_ek(1216)))     (34 bytes)
```

El enclave que se une atestigua `commitment` en el campo `public_key` del NSM, que admite como mucho 1024 bytes, y manda `xwing_ek` completo junto al documento. El que tiene la semilla comprueba, en este orden, el encabezado `0x02 ‖ 0x28`, la longitud de 34 bytes y el resumen en tiempo constante (`KeyMismatch`); solo entonces sella la semilla a `xwing_ek`. La longitud no es cosmética: un enclave v1 espera en `public_key` una llave X25519 de exactamente 32 bytes (§15.4) y rechaza los 34 bytes (`public_key`), en lugar de sellar la semilla a un resumen cuya llave privada no existe.

**El traspaso v2** (capa 10, `klav-proxy` con la feature `enclave`; ADR 0051 §4.2):

1. `POST /v1/handoff/hello`: el que tiene la semilla **H** atestigua su documento con el `nonce` del que se une **J** y, si sella en v2, con `user_data = 0x02 ‖ 0x28` (`nitro::HANDOFF_HELLO_V2`, el encabezado del `0x28` que sella). Una imagen anterior no pone `user_data`. Está dentro del documento firmado: el padre no puede quitarlo para que J vuelva a v1.
2. J verifica a H (§15.4) y lee esa versión de la forma exacta del hello: con la marca y sin `public_key` genera un par X-Wing efímero (`XWingKeyPair::generate`), atestigua el compromiso y manda `xwing_ek` (1216 bytes) en `POST /v1/handoff/seal`; sin `user_data` ni `public_key` (el hello de una imagen anterior), una llave X25519 de 32 bytes y ningún `xwing_ek`, que una imagen anterior rechazaría como campo desconocido (`nitro::JoinerHandoffKey`). Cualquier otro documento en lugar del hello es `not_a_hello` y J no pide nada: el padre no puede hacer pasar por hello el documento de `GET /v1/attest` del mismo H con el `nonce` de J (su `user_data` es el vínculo de una cuenta), ni uno con forma de enclave que se une (una llave en `public_key`).
3. H verifica a J con `verify_handoff_peer_v2` y sella solo en v2, con `nitro::seal_handoff_v2` (§17.10, `0x02 ‖ 0x28`, 1170 + n bytes), después de comprobar el compromiso contra `xwing_ek` (`key_mismatch` si no coincide). Una llave X25519 de 32 bytes en `public_key` se rechaza (`public_key`): un H v2 nunca sella en v1, haga lo que haga el padre con el hello. Sin `xwing_ek`, o con uno que no tiene 1216 bytes, se rechaza (`xwing_ek`) sin sellar nada. Cada rechazo es `403 klav_handoff_refused` con su `reason`.
4. J abre con la llave de la versión que atestiguó: un `0x28` de la otra versión da `UnsupportedVersion` y J no toma la semilla. Un J v2 nunca acepta un traspaso v1, y otro `info` (otra PCR0 u otro `nonce`) o un byte cambiado dan `Decryption`.

Despliegue: el único traspaso v1 es el de un H de una imagen anterior a un J de esta capa (la primera actualización a esta capa). Un H de esta capa nunca sella en v1, y no deja fuera a nadie: la imagen de J nunca es más vieja que la de H (§15.4, `downgrade`), así que desde que un enclave de esta capa tiene la semilla cada traspaso va en v2. En el tope del cuerpo de las dos rutas del traspaso (`MAX_HANDOFF_BODY`, unos 164 KiB) caben el documento, el manifiesto con sus comillas escapadas y `xwing_ek`; la respuesta, con hasta 8 MiB de estado, la lee J, y el padre solo reenvía bytes por vsock. Después, una rotación planificada `seed_epoch + 1` durante la beta (`deploy/nitro/runbook.md` §8.3) acota el estado que protegió el traspaso v1 de transición.

### 17.8 Vectores

`pqc-v2-framing.json` (§11), con `format_version: 2`. Fija la respuesta de 21 casos de lectores v1, también la llave local envuelta y el registro de contraseñas; el traspaso del enclave (`0x28`), cuyo lector solo existe con la feature `nitro-attestation`, lo cubre su prueba unitaria (`nitro::hosted`), igual que el rechazo del compromiso de 34 bytes por un enclave v1 (`nitro::tests`). Las llaves X-Wing de esos casos son relleno determinista de la longitud correcta, no llaves reales. La suite HPKE v2, la derivación de la llave X-Wing con llaves reales y los sobres v2 están en `hpke-xwing.json` (§17.9, §17.10), también con `format_version: 2`. El enlace de dispositivo v2 (ofertas, palabras, firma y paquete) está en `device-link-v2.json` (§17.6), también con `format_version: 2`.

### 17.9 Suite HPKE v2

| Componente | Valor | Identificador |
|---|---|---|
| KEM | X-Wing (ML-KEM-768 + X25519), `hpke::kem::XWingRejectNonContrib` | `0x647a` |
| KDF | HKDF-SHA256 | `0x0001` |
| AEAD | ChaCha20-Poly1305 | `0x0003` |
| Modo | `base` (`mode_base = 0x00`) | — |

```
(enc, ct) = SealBase(pkR = xwing_pk(1216) del receptor, info, aad = header, pt)    enc: ct_M(1088) ‖ ct_X(32)
blob      = 0x02 ‖ kind ‖ enc(1120) ‖ ct(n + 16)
```

- El secreto compartido de X-Wing (`SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")`) entra tal cual en el calendario de llaves de RFC 9180 §5.1, con `suite_id = "HPKE" ‖ 0x647a ‖ 0x0001 ‖ 0x0003`. La parte de X-Wing es de `hpke` y no se implementa a mano.
- **Al sellar**, la llave del receptor se valida antes de encapsular: la mitad ML-KEM debe pasar la comprobación de módulo de FIPS 203 y la mitad X25519 no puede ser un punto de orden pequeño (su secreto con X25519 sería todo ceros y quitaría la mitad clásica del híbrido). Las dos dan `InvalidPublicKey`. De quién es la llave lo dice la firma cruzada (§17.5), que quien sella verifica con la identidad v1 que tiene fijada.
- **Al abrir**, `XWingRejectNonContrib` rechaza en la desencapsulación una mitad X25519 no contributiva en `enc` (un punto de orden pequeño, cuyo `ss_X` es todo ceros), en lugar de dejar que el secreto dependa solo de ML-KEM. Ese fallo, como cualquier otro, es el mismo `Decryption` opaco.
- Las llaves efímeras (la del dispositivo nuevo en el enlace, la del enclave que se une) son `XWingKeyPair::generate`: 32 bytes del CSPRNG por la misma vía `from_bytes`. Ninguna clase de llave X-Wing implementa `Debug`, `Display` ni `Clone`, y su semilla se borra al soltarse.
- Los vectores conocidos de `hpke` combinan X-Wing con TurboSHAKE128, no con HKDF-SHA256, así que no cubren esta suite (ADR 0057 §7). `hpke-xwing.json` (§11) trae vectores propios con aleatoriedad fija: la prueba rehace cada blob con el secreto de X-Wing, el calendario de RFC 9180 escrito con `hkdf` y ChaCha20-Poly1305 de `chacha20poly1305`, sin el calendario ni el AEAD de `hpke`; y `scripts/dev/xcheck-hpke-xwing.py` los comprobó al generarlos con código independiente (ML-KEM-768 de kyber-py, X25519 en Python, ChaCha20-Poly1305 de OpenSSL), que antes reproduce los vectores del borrador de X-Wing.

### 17.10 Sobres v2

Los mismos sobres que en v1, con la suite de §17.9, el encabezado `0x02 ‖ kind` como AAD, etiquetas `klav/v2/…` y la huella v2 del receptor (§17.4) donde v1 ponía la huella v1:

| `kind` | `info` | Tamaño | En el código |
|---|---|---:|---|
| `0x21` | `tuple("klav/v2/share/project-key", account_id, vault_id, project_id, fingerprint_v2_receptor)` | 1170 | `share_project_key_v2`, `open_shared_project_key_v2` |
| `0x23` | `tuple("klav/v2/share/item-key", account_id, vault_id, project_id, item_id, fingerprint_v2_receptor)` | 1170 | `share_item_key_v2`, `open_shared_item_key_v2` |
| `0x22` | `tuple("klav/v2/link/payload", link_id, SHA-256(oferta_v2), pk_N(1216))`, con la oferta de modo A o B (§17.6) | 1138 + n, máximo 5234 | `seal_device_link_payload_v2`, `open_device_link_payload_v2` |
| `0x25` | `tuple("klav/v2/agent/secret-request", account_id, agent_id, request_id, fingerprint_v2_cuenta)` | 1138 + n, máximo 9280 | `seal_secret_request_v2`, `open_secret_request_v2` |
| `0x28` | `tuple("klav/v2/proxy/enclave-handoff", holder_pcr0(48), joiner_pcr0(48), holder_document_nonce, joiner_document_nonce)` | 1170 + n | `nitro::seal_handoff_v2`, `nitro::open_handoff_v2` |
| `0x29` | `tuple("klav/v2/proxy/pg-statement-seal", account_id, agent_id, item_id, fingerprint_v2_cuenta)` | 1138 + n | `seal_pg_statement_v2`, `open_pg_statement_v2` |

- Los textos en claro y sus topes son los de v1: la llave de 32 bytes (`0x21`, `0x23`), el JSON del paquete con su tope de 4096 bytes (§16.3), la propuesta con su tope de 8142 (§13.14), `seed(32) ‖ estado` (§15.6) y la sentencia con su tope de 64 KiB (§13.17). Los lectores comprueban versión y tipo, luego la longitud y después HPKE; tras abrir aplican las mismas comprobaciones que en v1 (el `link_id`, el servidor y la caducidad del paquete; el análisis estricto de la sentencia).
- `0x22` (capa 09): en modo A, quien sella y quien abre comprueban primero que `pk_N` es la llave del compromiso (§17.6, `DeviceLinkMismatch`); en modo B, las palabras atan `pk_N`. El paquete lleva la firma `klav/v2/sig/device-link` (§17.6). El servidor acepta `0x22` en v1 (de 51 a 4146 bytes) con una `pk_N` de 32 bytes o en v2 (de 1139 a 5234) con una de 1216, y `400` para la otra combinación.
- `0x28` sella solo después de comprobar el compromiso de 34 bytes que atestiguó el enclave que se une contra la llave que mandó aparte (§17.7): `seal_handoff_v2` recibe los dos y no sella si no coinciden (`KeyMismatch`). Desde la capa 10, el enclave que tiene la semilla sella solo en v2, y solo a un enclave que atestigua un compromiso; el único `0x28` v1 que queda es el que sella un enclave de una imagen anterior (§17.7).
- Quien abre un `0x21`, `0x23`, `0x25` o `0x29` usa su `IdentityKeyPairV2` (§17.3); quien sella, la `PublicIdentityV2` del receptor cuya firma cruzada verificó (§17.5).
- **`0x21` y `0x23` en la etapa A** (capa 07; `ShareRecipient` y `SharedKeyOpener` en `klav_core::crypto::v2`):
  - El dispositivo de la persona sella a un agente o al proxy de credenciales (Sentinel) en v2 solo si el servidor lista su identidad v2 y su firma cruzada, y la firma verifica con la identidad v1 que el dispositivo fijó para él: las palabras que la persona comparó al aprobarlo, o la identidad para la que se firmó el grant que verificó. Si el servidor no lista nada, sella en v1, que cualquier runtime lee. Si lista algo que no verifica (otra identidad, la mitad X-Wing cambiada, una firma alterada o solo una de las dos), no sella nada, ni en v2 ni en v1, y lo dice como un problema de seguridad.
  - Un grant que ya lleva llaves en v2 no vuelve a v1 desde un dispositivo actualizado: si el servidor deja de listar la identidad v2, ese dispositivo no firma el grant nuevo con llaves v1. No basta con mirar el grant que sirve el servidor, que podría volver a servir uno anterior en v1, firmado de verdad: el dispositivo anota en `revocations.bin` (§12.2, `signed`) la última versión que el servidor le aceptó para ese agente y si le selló llaves v2 o verificó un grant suyo con ellas. No firma sobre un grant más antiguo que esa versión y, con `sealed_v2`, no le sella nada en v1; `upgrade_agent_grants` lo da como fallo de seguridad, no como espera. Un dispositivo anterior, que solo escribe v1, sí puede volver a emitirlo en v1, y uno nuevo que nunca selló ni vio el grant v2 no tiene con qué comparar (riesgo residual de la etapa A).
  - El grant se sigue firmando para la identidad v1 del agente (§13.4), y la bitácora lo verifica igual con cualquiera de las dos versiones dentro.
  - El agente abre cada llave según su encabezado: v1 con su identidad, v2 con su `IdentityKeyPairV2`, y otra versión es la respuesta del lector v1 (`UnsupportedVersion(n)`: «actualiza Klav» con `n > 2`, daño con `n = 0`).
  - Volver a emitir un grant con las llaves actuales (`reissue_grant`) las sella otra vez para el destinatario de ahora, así que un grant en v1 pasa a v2 en cuanto el agente publicó su identidad v2; `upgrade_agent_grants` de `klav-client` lo hace con los grants activos que aún llevan llaves v1, y la etapa B lo usará (ADR 0057 §5, paso 4).
- **`0x25` y `0x29` en la etapa A** (capa 08; los métodos `seal_secret_request` y `seal_pg_statement` de `ShareRecipient`, y `open_secret_request_any` y `open_pg_statement_any`, en `klav_core::crypto::v2`):
  - Lo que un agente sella para la cuenta lo revisan todos los dispositivos de la persona, así que va en v2 solo si se cumplen las dos cosas: la identidad v2 de la cuenta y su firma cruzada, que el agente recibe en `GET /v1/agent/me` (`formats`), verifican con la identidad de la cuenta que el agente fijó (§13.3, nunca con una que acaba de mandar el servidor), y la versión de formato más baja de los dispositivos activos es `2` o más. Si falta cualquiera de las dos, va en v1, que lee cualquier dispositivo. Hasta la capa 09 cada cliente reportaba la versión `1`; desde la capa 10 reporta `2` (`CLIENT_FORMAT_VERSION`), así que una cuenta cuyos dispositivos activos corren todos esta versión recibe propuestas y sentencias en v2 sin que nadie haga nada, y una con un dispositivo anterior sigue en v1. Que todos lean v2 no inicia la etapa B, que solo inicia la persona (capa 11).
  - Si el servidor lista una identidad v2 de la cuenta que no verifica (otra identidad, la mitad X-Wing cambiada, una firma alterada), el agente no sella nada, ni en v2 ni en v1, y lo dice como un problema de seguridad. Un servidor que calla la identidad o miente sobre la versión de los dispositivos solo consigue v1.
  - `klav-proxy` vuelve a leer `formats` en su refresco periódico de `me`, así que sigue a los dispositivos de la cuenta sin reiniciarse.
  - El dispositivo abre cada blob según su encabezado. Una versión mayor que 2 es «actualiza Klav» (en la tarjeta de una solicitud y al completarla, y al abrir la sentencia de una aprobación), no una manipulación; una versión 0 o un texto cifrado alterado sí lo son.
- Con la capa 10 (enclave, §17.7) todos los sobres v2 tienen quien los escriba y quien los lea. Un lector v1 da `UnsupportedVersion(2)` ante cualquiera de ellos («actualiza Klav», §2.4).
- Vectores: `hpke-xwing.json` (§11), con las respuestas de cada sobre a un byte cambiado en `ct_M`, en `ct_X`, en el texto cifrado o en el tag, a otro destinatario, otro contexto, otro tipo, la versión 1 o 3, un blob truncado y el encabezado v1 como AAD.

### 17.11 Etapa B: el corte de la persona (capa 11)

El ADR 0057 §5 deja el corte en manos de la persona, con presencia, y nunca en una respuesta del servidor. En el código: `klav_client::cutover` (`pqc_status`, `pqc_cutover`, `pqc_inventory`), las rutas `POST /v1/vaults/{id}/rotate-key` y `PUT /v1/account/format-floor` ([api.md](api.md) §4.1 y §5.5) y la migración `0034`.

- **Antes de empezar:** todos los dispositivos activos reportan la versión de formato `2`, todos los agentes activos (Sentinel incluido) publicaron una identidad v2 cuya firma cruzada verifica con la identidad v1 que el grant fijó (§17.5), salvo un puente privado (ADR 0058): su grant propio (`bridge`) no lleva llaves y el puente nunca habla con el servidor, así que no hay nada que sellarle en ninguna versión, y no hay passkeys en la cola de salida de este dispositivo (§14.7: su `0x15` va sellado con la llave que se cambia). Si falta algo, el corte no empieza y lo nombra; nunca se salta a un agente ni lo deja en v1.
- **Pasos 1 y 2, por bóveda con un `0x20`:** una llave de bóveda nueva al azar; su `0x09` en `g' = g + 1` (`g` la generación de la envoltura que se confía, o `g' = 1` desde un `0x20` solo) y la firma `klav/v2/sig/vault-key` en `g'` (§5.3, §8.3); los metadatos (`0x12`) sellados con ella en `version + 1`; la misma llave de cada proyecto vivo envuelta con ella (`0x02`, sin cambiar la versión del proyecto); y cada elemento cuyos *details* guardan un `0x15` (§14.3) o un `0x16` (§7.3), con esos dos blobs abiertos con la llave vieja y sellados con la nueva y todo lo demás igual (`Item::reseal_vault_sealed`, `Passkey::reseal`), como su versión siguiente con la misma llave de elemento. Un elemento que no abre detiene la rotación de esa bóveda: no se puede saber si guarda alguno. El servidor lo aplica en una transacción con comparación atómica de la generación y de la revisión de la bóveda, y borra el `0x20` y la envoltura de la etapa A.
- **Paso 3:** cada proyecto de las bóvedas rotadas recibe una llave nueva (la rotación de proyecto de siempre, [api.md](api.md) §4.2), para que quien rompa un `0x20` anterior al corte no abra con la llave de proyecto vieja los elementos escritos después. Cada elemento que un agente activo tiene por sí solo (un `0x23`) recibe una llave nueva (la del ADR 0036 §18). Los demás elementos conservan su llave de elemento, envuelta con la llave de proyecto nueva.
- **Pasos 4 y 5:** los agentes que tienen esos proyectos o elementos reciben su grant otra vez, con cada llave en v2 (`0x21`/`0x23`, 1170 bytes); después, cualquier grant activo que aún tenga una llave v1 se pasa a v2 (`upgrade_agent_grants`). El corte comprueba que ningún grant activo que lista el servidor guarda una llave v1.
- **Paso 6:** `PUT /v1/account/format-floor` con `2`, que el servidor solo acepta si los dispositivos, las bóvedas y los grants activos cumplen; guarda la hora (`cutover_at`).
- **Reanudar:** el progreso se escribe antes de cada paso (`pqc-cutover.bin`, §12.2): para cada bóveda, la generación a la que se rota, su `0x09` y el `0x02` de cada proyecto vivo bajo la llave nueva, tal como los envía la rotación. Un proyecto sale de la lista cuando este dispositivo rota su llave, cuando deja de estar vivo o cuando su `0x02` ya es otro: solo la rotación de su llave lo cambia. Su versión no sirve para saberlo: editar sus metadatos (sus repositorios, también desde otro dispositivo a medio corte) la sube y devuelve el `0x02` igual, byte a byte. Una bóveda que ya es `0x09` sola y que este dispositivo no tiene anotada, o cuyo `0x09` no es el anotado (la rotó otro dispositivo, o se perdió el archivo), tiene todos sus proyectos pendientes mientras el piso sea `1`: rotar uno dos veces cuesta una versión; dejar uno, no se puede. Un `409` en la rotación de una bóveda sincroniza y prepara otra vez, una vez; si otro dispositivo ya la rotó, sigue con los proyectos. Un proyecto de una bóveda borrada queda anotado como pendiente: si la bóveda se restaura, otra pasada lo rota; si el servidor la purga (deja de listarla), `pqc_status` y `pqc_cutover` la quitan del archivo, porque ya no queda nada que rotar ahí.
- **Un dispositivo que no sincronizó la rotación** sella todavía con la llave vieja: un `0x02` (un proyecto nuevo, o el de un proyecto cuyos repositorios cambia), un `0x12` o los `0x15`/`0x16` de un elemento. El servidor no ve dentro, y lo que guardara así no lo abriría nadie. Cada escritura que lleva uno dice la generación de la llave con que lo selló (`vault_key_generation`, [api.md](api.md) §4.1): la de la envoltura sola de la bóveda, y nada mientras la bóveda conserva su `0x20` (su llave no rotó). El servidor la compara bajo el candado de la bóveda que toma la rotación y responde `409 stale_vault_key` si no es la actual o si falta en una bóveda ya rotada. El cliente entonces guarda una copia de la llave vieja (la abre otra vez de su caché), sincroniza, sella otra vez con la llave nueva lo que la escritura había sellado con la vieja (`Item::reseal_vault_sealed` si su `0x15`/`0x16` no abre con la nueva; la llave de proyecto la vuelve a envolver con la nueva) y repite una vez. Las passkeys de la cola de salida se sellan otra vez en la sincronización (§14.7). Antes de cada envío de un elemento, el cliente comprueba además que sus `0x15`/`0x16` abren con la llave de bóveda que tiene ahora, o que son, byte a byte, los que ya guarda la versión que la escritura reemplaza (un historial que este dispositivo no lee se conserva, como siempre); si no, no escribe nada (`Security`). Así ningún camino que guardó un elemento durante una sincronización (mover un elemento con adjuntos, importar, la cola de passkeys) sube lo que selló con la llave vieja, y los que lo hacen a propósito lo sellan otra vez antes (`Item::reseal_vault_sealed` deja como está un blob que ya abre con la llave nueva).
- **Después del corte:** las bóvedas nuevas nacen con el `0x09` solo en la generación `1` (el servidor rechaza un `0x20`), los grants con una llave v1 son `400`, también el paquete de añadir un dispositivo (`0x22`), la propuesta de una solicitud de secreto (`0x25`) y la sentencia sellada de Postgres (`0x29`) en v1, y un dispositivo por debajo del piso recibe `426 update_required`; esta versión, ante un `426`, reporta su versión una vez y repite, y si el piso es mayor que la suya devuelve `UnsupportedVersion` («Update Klav on this device»).
- **Lo que el corte no borra** (ADR 0057 §5 y «Security consequences»): las copias que alguien ya guardó de la base de datos o del tráfico; la cadena de la bitácora (`agent.granted` guarda cada grant firmado, con sus llaves v1, y no se puede reescribir sin romper la cadena); los grants de agentes revocados o rechazados; las llaves de elemento de los elementos que ningún agente tiene por sí solo (una edición posterior de uno de ellos usa la misma llave de elemento, que un adversario con una copia anterior al corte y otra posterior podría tener); y las versiones anteriores de los elementos (sus `0x15`/`0x16` siguen sellados con la llave vieja, que ya no se tiene). El inventario de rotación en proveedores (`pqc_inventory`) lista los elementos cuya versión actual se escribió antes de `cutover_at`, para cambiarlos en su proveedor.

## 18. Registro de cambios

| Fecha | Cambio |
|---|---|
| 2026-12-04 | **ADR 0029 en código, capa 1 (`klav-core`):** §3: tipos `0x08` (link-offer) y `0x22` (link-payload); §2.3: etiquetas `klav/v1/link/*` y `klav/v1/sig/device-link`; §16 nueva: ofertas A/B y su texto `KD1-…`, las 6 palabras, el paquete HPKE y la firma de la cuenta. Vector nuevo `dispositivo.json`; los demás no cambian. El registro de cambios pasa a §17. |
| 2026-11-02 | Versión inicial del formato v1. |
| 2026-11-02 | §7.1: esquema JSON v1 de las secciones de un elemento; vectores TOTP/HOTP. |
| 2026-11-02 | §4.3: entrada de OPAQUE `O`; §4.5: suite `klav-opaque-v1`; §4.6: tokens de sesión. `kdf.json` gana el campo `opaque_input` (los demás valores no cambian). |
| 2026-11-02 | §4.4: el servidor también rechaza parámetros fuera de rango al registrar (sin cambios de formato). |
| 2026-11-02 | §7.2: metadatos de bóvedas y proyectos (tipos `0x12`, `0x13`); §12.2: llave local, identidad local y datos locales (tipos `0x40`, `0x41`). Vectores nuevos `metadatos.json` y `local.json`; los demás no cambian. |
| 2026-11-02 | §12.3: llave local envuelta por el almacén de la plataforma (tipo `0x42`); vector nuevo `llavero.json`. §12.1: `mlock` pospuesto (ADR 0013). |
| 2026-11-02 | §13: agentes (código de emparejamiento, tipos `0x07` y `0x14`, peticiones firmadas, grants, aprobaciones y revocaciones); vector nuevo `agentes.json`. El registro de cambios pasa a §14. |
| 2026-11-02 | §13.7: cadena de la bitácora y cabezas firmadas. `agentes.json` gana `audit_events`, `audit_hashes` y `audit_head_signature` (los demás valores no cambian). |
| 2026-11-03 | §13.1: la comparación del código separa también las palabras esperadas que llevan guion (antes un código con `t-shirt` nunca coincidía). Sin cambios de formato ni de vectores. |
| 2026-11-03 | Cambio de nombre a Klav (ADR 0019), solo nombres: etiquetas `lacre/v1/…` → `klav/v1/…`, suite `lacre-opaque-v1` → `klav-opaque-v1`, Secret Key `L1` → `K1` (§4.2), tokens `lat_`/`lrt_` → `kat_`/`krt_` (§4.6), llave del agente `lak1_` → `kag1_` (§13.2) y cabeceras `Lacre-*` → `Klav-*` (§13.3). Ningún algoritmo, parámetro ni disposición cambia; todos los vectores se regeneran (en `hpke-rfc9180.json` solo la descripción). |
| 2026-11-04 | **Propuesto (ADR 0020, pendiente de aceptación):** passkeys. §2.3: etiquetas `klav/v1/passkey/private-key` y `klav/v1/local/outbox`; §3: tipos `0x15` (passkey-key) y `0x43` (local-outbox); §7.1: clave `passkey` en *overview* y *details* (`v` sigue en 1); §14 nueva: authData, COSE, `clientDataJSON`, AAGUID y los dos blobs. El registro de cambios pasa a §15 (la cita «especificación §14» del ADR 0019 se refiere a él). §14.4 recoge las respuestas de Omar sobre la UV (ventana elegida y aprobación de tareas de agentes), sin cambiar bytes. Ningún formato existente cambia; sin vectores hasta que haya código. |
| 2026-11-04 | **Propuesto (ADR 0021 y ADR 0022, pendientes de aceptación):** §2.3: etiquetas `klav/v1/sig/task-decision` y `klav/v1/item/password-record`; §3: tipo `0x16` (password-record) y `0x43` también en el escritorio; §7.1: tipo `generator_history` y claves `password_record` y `generated` (`v` sigue en 1); §7.3 nueva: registro de contraseñas; §13.8 nueva: decisión sobre una tarea. Ningún formato existente cambia; sin vectores hasta que haya código. |
| 2026-11-04 | **ADR 0022 en código:** §7.3: registro de contraseñas (`0x16`) e ID del proyecto del sistema; §14.7: la cola `0x43` también para el historial del generador en el escritorio. Vectores nuevos: `registro.json` y el caso `local-outbox` de `local.json`; los demás no cambian. |
| 2026-11-04 | ADR 0020, 0021, 0022 y 0023 aceptados. Lo del ADR 0022 (`0x16`, `0x43` en el escritorio, `generator_history`, `password_record`, `generated`, §7.3) pasa a vigente; lo de los ADR 0020 y 0021 (`0x15`, `0x43` en iOS, `passkey`, §13.8 y §14) queda como «aceptado, pendiente de implementar». Los rangos reservados de §3 pasan a `0x17–0x1F` y `0x44–0xFF`. Ningún byte ni vector cambia. |
| 2026-11-04 | **ADR 0021 en código:** §13.8: la solicitud y la decisión de una tarea quedan fijadas byte a byte (`added_by_klav` es una lista de permisos) y se añade la etiqueta `klav/v1/sig/task-end` (§2.3), con la forma de la revocación. `agentes.json` gana `task_*` (los demás valores no cambian). |
| 2026-11-05 | **ADR 0022 §4 en código** (salud de la bóveda): §1 lista SHA-1 (`sha1` 0.11, feature `breach-check`), solo para el prefijo de 5 caracteres que se envía a Have I Been Pwned. La comparación de reutilizadas, `SHA-256(sal ‖ valor)` con una sal aleatoria por corrida, vive solo en memoria. Ningún formato ni vector cambia. |
| 2026-11-05 | **ADR 0022 §5–6 en código, mitad del servidor:** §13.8: la decisión gana el campo opcional `offer` (`{task, reason}`) para las tareas que ofrece la persona, firmadas con `solicitud` vacía, y `rotate` exige al menos un host aprobado. Las decisiones sin `offer` no cambian ni un byte. `agentes.json` gana `task_offer`, `task_offer_decided_at_ms` y `task_offer_signature` (los demás valores no cambian). |
| 2026-11-05 | **ADR 0022 §5 en código, mitad de `klavd`:** §7.3: el registro `0x16` gana la versión 2 (`unconfirmed` en el historial, `rotation_id` en la pendiente); un registro sin esas claves sigue siendo `v: 1` byte a byte. §13.3: `klavd` verifica la petición firmada que le reenvía el agente. Vector nuevo: caso `password-record-rotation` en `registro.json`; los demás no cambian. |
| 2026-11-05 | **ADR 0030 en código (capa 02):** §8.3 nueva: la cuenta dueña firma su llave de bóveda compartida con la etiqueta `klav/v1/sig/vault-key` (§2.3). Vector nuevo `llave-de-boveda.json`; ningún formato cifrado ni vector existente cambia. |
| 2026-11-05 | **ADR 0030 en código (capa 05):** §13.7: tabla cerrada de acciones con su prueba, su método y su ruta; reglas del verificador (campos sacados de lo firmado, llaves de agente avaladas por un `agent.granted` de la cadena, nonce único, ventana de ±5 min, páginas sin huecos) y `account_id` en `audit-head.json`. Ningún formato firmado ni vector cambia. |
| 2026-11-05 | **ADR 0030 en código (capa 10):** §13: `agentes.json` añade `messages` (los bytes firmados de petición, grant, aprobación, revocación, decisión y denegación de tarea, fin de tarea y cabeza de la bitácora), `labels_aad` y casos `negative`. §7.3: el registro `0x16` sin versión del elemento en el AAD queda documentado como residual (riesgo 27). Ningún formato ni byte cambia; los demás vectores no cambian. |
| 2026-11-05 | **ADR 0020 en código, capa 1:** §14.1 y §14.3: llave privada de passkey (`0x15`, `crypto::passkey`) con `p256` 0.14 y `ecdsa` 0.17; §14.3 fija los largos que acepta el AAD (`credential_id` de 1 a 1023 bytes, 16 al crear) y la forma del `rp_id`; §14.8: AAGUID `a36a6cd0-200d-411f-a41d-b964cce16689`. Vector nuevo `passkey.json`; los demás no cambian. |
| 2026-11-05 | **ADR 0020 en código, capa 2:** §14.4–§14.6: `authData`, la llave COSE, `attestationObject` y `clientDataJSON` en `passkey::webauthn`, con un codificador CBOR mínimo; §14.9 nueva: validación del rpId con la PSL (`passkey::rp`, feature `rp-id`). `passkey.json` gana el caso `webauthn`; vector nuevo `webauthn-l3.json`, transcrito de WebAuthn nivel 3. Los demás no cambian. |
| 2026-11-05 | **ADR 0020 en código, capa 3:** §7.1 y §14.2: la clave `passkey` en *overview* y *details* (`model::passkey`), con la comprobación del resumen (`SectionMismatch`) y las reglas de lectura y edición. Ningún formato ni vector cambia. |
| 2026-11-05 | **ADR 0020 en código, capa 5:** §13.7: `passkey.used` entra en la tabla cerrada del verificador, con `person` y solo el servidor (lo envía un dispositivo de la persona por `POST /v1/audit/person`; lleva el elemento y, si lo usó un agente en una tarea, el agente y la tarea, nunca un host). Ningún formato ni vector cambia. |
| 2026-11-05 | **ADR 0020 en código, capa 8:** §14.7: la cola `0x43` de iOS (`outbox.bin`) y su texto plano. Mismo sobre y AAD que la del escritorio; ningún vector cambia. |
| 2026-11-06 | **ADR 0033 en código, capa 3:** §13.9 nueva: pausa y reanudación de los agentes, firmadas por la cuenta con la etiqueta `klav/v1/sig/agent-pause` (§2.3). §13.7: `agents.paused` y `agents.resumed` entran en la tabla cerrada del verificador, con la firma de la cuenta, el `at_ms` creciente por alcance y el aviso de los accesos durante una pausa. `agentes.json` gana `pause_at_ms`, `pause_until_ms`, `resume_at_ms`, las firmas `pause_all_signature`, `pause_agent_signature` y `resume_signature`, sus mensajes y un caso `negative`; los demás valores y vectores no cambian. |
| 2026-11-06 | **ADR 0033 en código, capa 4:** §12.2: el propósito `audit` de los datos locales (`0x41`), para la copia de la cadena de la bitácora en el dispositivo. El sobre y la AAD no cambian; ningún vector cambia. |
| 2026-11-09 | **ADR 0037 en código, capa 3 (revisión):** §12.2: el propósito `deletion` de los datos locales (`0x41`), para `deletion.bin`, lo que el dispositivo sabe del borrado de la cuenta; antes iba en la caché, y un cliente anterior no abría esa caché. El sobre y la AAD no cambian; ningún vector cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 2** (grants por elemento): §3 y §8: tipo `0x23` (shared-item-key) y etiqueta `klav/v1/share/item-key` (§2.3); §13.4: `GrantPayload` `v: 2` con `items` y `profiles`, el permiso `proxy` y `items`, `methods` y `path_prefixes` en `Scope`, y el cambio de llave de un elemento al revocar; §13.7: `method` y `path` en `agent.access`. Vector nuevo `item-grant.json`; los demás no cambian. Tras la revisión: una sola forma de escribir cada ruta, un perfil por elemento, hosts que no son IP, `CONNECT` y `TRACE` siempre denegados en `proxy`, `item_version` al declarar un adjunto, la llave nueva también en la papelera. |
| 2026-11-10 | §13.4: el límite de los proveedores que leen `+` como espacio, recortan `%20` o segmentos de puntos, o decodifican y vuelven a analizar; los escapes de reservados que hace el cliente se rechazan a propósito; `item_version` solo protege ante un servidor que conoce el campo, y el cliente lo vuelve a declarar sin él ante el `400` de un servidor anterior. |
| 2026-11-10 | **ADR 0036 en código, capa 3** (`klav-proxy`): §13.4: el secreto principal de un perfil sin `field` (`password` en un `login`, `api_key` en un `api_key`; otro tipo tiene que nombrar el campo) y nunca una semilla TOTP ni un campo vacío. Ningún formato ni vector cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 4a** (preferencias de la cuenta, ADR 0032 §7): §7.1: el tipo `preferences` y la clave `preferences` de *details*; §7.3: «Preferencias de la cuenta», con `developer` y `proxy` opcionales, `klav` reservado y la lectura que falla cerrada. Ningún formato binario ni vector cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 5** (el paquete de un sandbox): §13.10: el paquete `ksb1_`, la huella del proxy (SHA-256 del SPKI de su llave Ed25519) y el resumen del secreto con la etiqueta `klav/v1/sandbox/secret` (§2.3). Vectores nuevos en `sandbox.json`; ninguno de los anteriores cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 5** (emisores de sandboxes): §13.4: `GrantPayload` `v: 3` con `issuers` en el grant del proxy y `sandbox` en el del emisor; `v: 3` solo con alguno de los dos, y un grant de emisor sin proyectos ni elementos. Vector nuevo `sandbox-grant.json`; los demás no cambian. |
| 2026-11-10 | **ADR 0033, enmienda del 2026-11-10, capa 2** (cambiar el grant de un agente y revocarlo desde las apps): §2.3: la etiqueta `klav/v1/grant-change`, de un resumen local que no es firma ni sale del dispositivo; §12.2: el propósito `revocations` de los datos locales (`0x41`), para `revocations.bin`. Ningún formato firmado cambia; `docs/vectores/agentes.json` gana `grant_change` y `grant_change_digest`. |
| 2026-11-10 | **ADR 0033, enmienda del 2026-11-10, correcciones de la capa 4**: §12.2: formato completo de `revocations.bin` (`rotate`, `log_unchecked`, `items`, `narrowed`, `signed` con sus `items`) y la regla de cómo cambia: toda modificación sube `v`, el esquema es cerrado dentro de una `v`, y una `v` más nueva da su propio error («actualiza Klav») sin tocar el archivo. Es un formato local que esta misma pila introduce; ningún formato firmado ni del servidor cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 5** (la vida de un sandbox en el servidor): §13.7: `sandbox.issued`, `sandbox.claimed` y `sandbox.revoked` en la tabla cerrada, con la petición del proxy y su cuerpo, el orden emitir → reclamar → terminar y los motivos `stop`, `ttl`, `inactivity`, `theft`, `released` e `issuer_removed`; §13.10: el resumen de la llave del canal. Vector nuevo `sandbox-events.json`; los demás no cambian. |
| 2026-11-10 | **ADR 0036 en código, capa 5a** (primera parte): §13.7: el cuerpo de `agent.access` puede nombrar un `sandbox`, solo con `proxy`. Ningún vector cambia. El cuerpo firmado admite un campo más: un `klav log verify` anterior a esta capa rechaza como alterado un acceso que lo lleve, y desde la capa 6 el proxy lo manda en cada llamada de un sandbox (ruptura aceptada por Omar el 2026-11-10, ADR 0036 E9). |
| 2026-11-10 | **ADR 0036 en código, capa 6** (el canal): §13.10: el canal fijado, TLS 1.3 con llaves Ed25519 en bruto en los dos extremos, lo que comprueba cada lado y lo único que firman la identidad del proxy y la llave del canal. §13.7: desde esta capa el proxy nombra el `sandbox` en el cuerpo de cada `agent.access` que hace por una llamada de un sandbox, que es lo que la fila de la capa 5a anunciaba. Ningún formato binario ni vector cambia. |
| 2026-11-10 | **ADR 0036 en código, capa 6** (redacción, T149): §13.4: el proxy reemplaza en las respuestas solo el valor entero, en las codificaciones de siempre, nunca un trozo (respuesta de Omar, ADR 0036 E9); cuenta los trozos para la persona. Ningún formato ni vector cambia. |
| 2026-11-12 | **ADR 0036 en código, capa 5a** (la revocación de la persona, mitad del servidor): §13.11 nueva, etiqueta `klav/v1/sig/sandbox-revoke`; §13.7: `sandbox.revoke_requested` en la tabla cerrada, los motivos `person` (con `at`) y `person_local`, y los campos `sandbox_id` y `sandbox_ids` del evento. El servidor rechaza todavía esos dos motivos con `400`, y el verificador los tres; los acepta la capa siguiente de la pila. Vector nuevo `sandbox-revoke.json`; los demás no cambian. |
| 2026-11-12 | **ADR 0036 en código, capa 5a** (la revocación de la persona, verificación): §13.7: el verificador acepta `sandbox.revoke_requested` y los motivos `person` y `person_local`, y el servidor acepta `person` (`person_local` sigue siendo un `400` hasta la capa que lo manda); lo que comprueba cada uno. §13.11: la lista de un `all` sale del `at_ms` firmado, con la ventana del reloj (`expires_at > at_ms − 5 min`), en el servidor y en el verificador, y el `at` del evento queda a no más de 5 min del firmado como comprobación de cordura; §13.7: un servidor puede reordenar lo que sigue a la última cabeza firmada. No cambia ningún formato ni vector. |
| 2026-11-13 | **ADR 0036 en código, capa 5a** (el latido, verificación): §13.12 nueva: la época del almacén (`sandbox.store_reset`, `POST /v1/agent/sandboxes/epochs`) y el latido (`PUT /v1/agent/sandboxes/state`), y lo que comprueba el dispositivo. §13.7: `sandbox.store_reset` en la tabla cerrada; el verificador rechaza una época repetida de un proxy y da la última de cada proxy avalado. Ningún servidor tiene aún las dos rutas. Vector nuevo `sandbox-heartbeat.json`; los demás no cambian. |
| 2026-11-13 | **ADR 0036 en código, capa 5a** (el latido, verificación, corrección antes de publicar): §13.7 y §13.12: el cuerpo de `sandbox.store_reset` solo vale como objeto JSON; el verificador rechaza la forma de arreglo (`["…"]`), que antes leía igual que el objeto. Ningún servidor tiene aún la ruta ni ha registrado ese evento. Los vectores no cambian. |
| 2026-11-13 | **ADR 0036 en código, capa 5a** (el latido, rutas): §13.12: el servidor sirve las dos rutas y `GET /v1/sync` trae `sandbox_state` (solo de proxies activos); el proxy guarda la época y `seq` en `<nombre>.sandbox-heartbeat`, guarda el latido que rechaza una pausa y lo descarta si el servidor lo rechaza con un `400`. Las dos rutas exigen la ruta exacta, sin consulta, y un cuerpo que sea un objeto JSON. La ruta de la época, su cuerpo y el tope de 100 sandboxes los decidió Omar el 2026-11-13; dónde vive `seq` (su propio archivo, apartándose de E3.3) y quién llama a las dos rutas los decidió el 2026-11-13. Ningún formato ni vector cambia. |
| 2026-11-13 | **ADR 0036 en código, capa 5a** (la lista de la persona): §12.2: el propósito `sandbox-marks` de los datos locales (`0x41`), para `sandbox-marks.bin`, la marca de agua del latido; §13.12: la marca se guarda, y un latido de otra versión no cuenta y no es un error. El sobre y la AAD no cambian; ningún vector cambia. |
| 2026-11-15 | **ADR 0036 en código, capa 5a** (la lista de la persona, revisión): §12.2: cada marca de `sandbox-marks.bin` lleva `epoch_seq` y el archivo sigue en `v: 1`, porque ninguna versión publicada lo escribió; un formato posterior conserva el propósito, el sobre y un `v` entero arriba. §13.12: la marca nunca vuelve a una época anterior, y unas preferencias que no se leen dejan la lista sin proxy y con un aviso. El sobre y la AAD no cambian; ningún vector cambia. |
| 2026-11-16 | §13.7: el servidor guarda una cabeza por dispositivo y posición, y `GET /v1/audit/heads` lista, además de las 100 más recientes, la última de cada dispositivo (la de `n` más alto), para 1 000 dispositivos como mucho. Ningún formato cambia. |
| 2026-11-16 | **ADR 0036 en código, capa 5a** (preferencias que escribió un agente): §7.3: de un elemento `preferences` cuya versión actual es de un agente no se usa nada; la lista de sandboxes lo marca en vez de fallar, y `klav proxy use`, tras la presencia, lo reescribe con un cuerpo nuevo que lleva solo `proxy`. Ningún formato binario ni vector cambia: el cuerpo es el JSON de *details* de siempre. |
| 2026-11-16 | **ADR 0036 en código, capa 5a** (la marca del latido, empates): §13.12 ya lo decía y esta tabla no lo recogía. Para el mismo proxy y la misma época se guarda el `seq` mayor; un latido con el mismo `seq` que la marca cuenta y no la mueve, y solo uno menor es un *rollback*. Entre épocas, en un empate de `epoch_seq` se queda la marca guardada. Un latido que retrocede es un aviso, no un fallo: la lista no sale con 3 por él (decidido por Omar el 2026-11-16, ADR 0036). Ningún formato ni vector cambia. |
| 2026-11-19 | **ADR 0041 en código, capa 2** (la puerta de presencia, apagada): §12.2: los propósitos `presence` y `passkey-window` de los datos locales (`0x41`). El sobre y la AAD no cambian; ningún vector cambia. |
| 2026-11-23 | **ADR 0046 en código, capa 1** (solicitudes de secreto por un agente): §2.3, §3 y §13.14 nueva: tipo `0x25` (`secret-request-proposal`, HPKE con `klav/v1/agent/secret-request`), firma `klav/v1/sig/secret-request-decision`, tipos `SecretRequestProposal`/`SecretRequestDecision` y validador de `setup_url` en `klav-core`. Vector nuevo `secret-request.json`; los demás no cambian. |
| 2026-11-25 | **ADR 0048 en código, capa 1** (invitaciones al registro): §2.3: etiqueta `klav/v1/server/invite`; §4.7 nueva: el código de invitación (128 bits en Crockford base32 tras `KLAV-`), su forma canónica y su resumen, en `klav_core::crypto::invite`. Vector nuevo `invite.json`; los demás no cambian. |
| 2026-11-25 | **ADR 0049 aceptado y en código, capas 1–3** (la pasarela MCP): §2.3: etiquetas `klav/v1/proxy/local-client` y `klav/v1/proxy/mcp-args`; §13.4: grant `v: 4` (perfiles MCP, `mcp_tools`, `local_clients`) y la regla de evaluación de las herramientas; §13.5: `caller` y las *claims* de la pasarela, solo con el interruptor de la cuenta encendido; §13.16 nueva: el token de cliente local (`klc1_`) y el resumen de los argumentos, en `klav_core::crypto::mcp`. §13.15 queda reservada para `0x27`. Vector nuevo `mcp-gateway.json`; los demás no cambian. |
| 2026-11-25 | **ADR 0049 en código, capa 4** (el proxy): §2.3: etiqueta `klav/v1/proxy/tool-definition`, solo local, sin formato en el cable ni vectores. Nada más cambia: el proxy calcula `mcp_args` y compara `token_digest` con las funciones de §13.16. |
| 2026-11-25 | **ADR 0032 en código, capas 1–2** (entornos por repositorio): §7.1: el tipo `environment`, la clave `environment` del *overview* y `variables` de *details*, con sus reglas, la marca efectiva, el conjunto protegido y el error `UnknownKind`; §7.2: `repos` en los metadatos de proyecto (ya en código); §11: `entorno.json`; §13.4: `Scope.items` en cualquier regla sin `v: 2`, `once`, `origin: "protected"` y `released`, en cualquier versión, con el `400` y el `409` del servidor; §13.5: `items` en la petición de aprobación y sin arrendamiento ni tarea en lo que pide cada vez. Ningún formato binario, etiqueta ni AAD cambia; los vectores existentes no cambian. |
| 2026-11-25 | **ADR 0036 en código, capa 11** (el proxy en el Mac): §13.7: el servidor acepta el fin `person_local` (solo `{"reason":"person_local"}`), que el *socket* local del proxy manda sin firma de la persona; el verificador no cambia. Sin formatos nuevos: el *socket* habla líneas JSON con versión (`v: 1`), en [api.md](api.md) §8.14. |
| 2026-11-25 | **ADR 0032 en código, capa 3** (CLI y `klavd`): §12.2: el propósito `protection` de los datos locales (`0x41`), para `protection.bin`. Ningún formato firmado, del servidor ni binario cambia; los vectores no cambian. |
| 2026-11-26 | **ADR 0051 aceptado y en código, capas 1–2** (el proxy alojado de Klav Cloud): §1: `p384`, `x509-cert`, `der` y `spki`, detrás de la feature `nitro-attestation`; §2.3: etiquetas `klav/v1/proxy/hosted-account`, `klav/v1/proxy/enclave-binding`, `klav/v1/proxy/enclave-handoff`, `klav/v1/sig/hosted-proxy-enroll` y `klav/v1/sig/enclave-manifest`; §15 nueva: el documento de atestación con su lector CBOR estricto, la cadena hasta AWS Nitro Enclaves Root-G1, lo que comprueban el dispositivo y el enclave en un traspaso, el manifiesto, las llaves por cuenta, el vínculo, la inscripción y el `info` del traspaso, en `klav_core::nitro`. El registro de cambios pasa a §16 (la cita «§15» del ADR 0020 se refiere a él). Vectores nuevos `nitro-attestation.json` y `enclave-manifest.json`; los demás no cambian. |
| 2026-11-26 | **ADR 0051 en código, capa 4** (el servidor): §2.3: etiqueta `klav/v1/sig/hosted-proxy-registration`, la misma de la capa 3; §15.8 nueva: cómo comprueba el servidor la marca de la llave de servicio en el registro del agente alojado, en `klav_core::crypto::hosted` (sin feature). Vector nuevo `hosted-proxy-registration.json`; los demás no cambian. |
| 2026-11-26 | **ADR 0051 en código, capa 3** (el enclave): §2.3: etiquetas `klav/v1/proxy/hosted-seed`, `klav/v1/proxy/hosted-service` y `klav/v1/sig/hosted-proxy-registration`; §3: tipo `0x28` (`enclave-handoff`), y la nota de reservados nombra el `0x26` del ADR 0047 y el `0x27` de §13.15; §15.4: `verify_handoff_holder`; §15.6: el traspaso sellado, la mezcla de la semilla y la llave de servicio; §15.8: la marca va en el campo `hosted` del registro, y su único verificador es el de `klav_core::crypto::hosted`. `nitro-attestation.json` gana `handoff.sealed` y sus entradas, `seed_mix` y `service`; los demás valores no cambian. |
| 2026-11-26 | **ADR 0051 en código, capa 3b** (el traspaso con los sandboxes vivos): §15.6: el estado sellado pasa a la versión 2, con el almacén, las llaves de canal, el latido y el cursor de cada cuenta; el que se une lee también la 1. El blob `0x28`, su `info` y los vectores no cambian. |
| 2026-11-26 | **ADR 0051 en código, capa 5** (los clientes): §12.2: el propósito `hosted-proxy` de los datos locales (`0x41`), para `hosted-proxy.bin`. Ningún formato firmado, del servidor ni binario cambia: los clientes verifican con §15 (atestación, manifiesto y enlace) y firman la inscripción con la etiqueta `klav/v1/sig/hosted-proxy-enroll` que ya estaba; el ajuste `proxy` de §7.3 acepta `mode: "klav"` con `agent_id`. |
| 2026-11-26 | **ADR 0051 §18: lo que encontró el hardware real.** §15.2: el lector CBOR acepta arreglos y mapas de longitud indefinida, que el NSM de un enclave en `c7g.large` emite; sigue rechazando cadenas indefinidas, el `break` suelto, longitudes y enteros que no están en forma corta y claves repetidas. `protected` se decodifica y debe ser exactamente `{1: -35}`; la firma sigue cubriendo sus bytes. En `nitro-attestation.json`, el caso `indefinite-length` pasa de `cbor_indefinite_length` a `ok` (su documento no cambia) y se añaden `indefinite-arrays-and-maps` (`ok`) e `indefinite-length-string` (`cbor_indefinite_length`); los demás valores no cambian. |
| 2026-11-27 | **ADR 0051 §18: un documento real del enclave de Klav.** §15.7: `nitro-attestation.json` añade a `real_documents` el documento capturado de `proxy.klav.dev` en un `c7g.large` de `us-east-2a` (`expect_document` y `expect_measurement` `ok`). Muestra que el NSM real escribe con longitud indefinida solo el mapa de primer nivel del *payload*, no el arreglo `COSE_Sign1` ni `pcrs` ni `cabundle`. Ningún formato cambia y los demás valores tampoco. |
| 2026-11-28 | **ADR 0052 en código, capas 2 y 3.** §13.4: grant `v: 5` (`ProxyProfile.tunnel` con `TunnelHost`, `Scope.upgrades`, la regla de evaluación de los *upgrades* y la afirmación `upgrade`); vector nuevo `tunnel-grant.json`. §13.10.1 nueva: la CA efímera del modo (b) y su hoja (*feature* `sandbox-ca`), sin vectores fijos porque sus llaves son aleatorias. Ningún formato ni vector existente cambia. |
| 2026-11-29 | **ADR 0053 en código, capa 2** (`klav-core` y `klav-proto`): §13.4: grant `v: 6`, `SandboxIssuer.secret_requests` (el permiso del emisor), solo con él y siempre con él, rechazado por el servidor con `400 sandbox_secret_requests_off` hasta la capa 3; `AgentMe.sandbox_secret_requests`, omitido apagado. §13.14: `CreateSecretRequest.sandbox`, `SecretRequestInfo.sandbox_id` y `sandbox_label`, la propuesta de un sandbox sin `vault_id` ni `project_id` y `SecretRequestDecision.attach_sandbox`, que solo acepta `validate_for` con el sandbox de la solicitud. §13.18 nueva: la vista del sandbox y las rutas del canal; §13.13 y §13.15 siguen reservadas. `secret-request.json` y `sandbox-grant.json` ganan un caso cada uno; los casos que ya estaban no cambian. |
| 2026-11-29 | **ADR 0053 en código, capa 4** (`klav-client`, `klavd`, `klav-ffi`, `klav-cli`): §13.14: `SecretRequestProposal.sandbox_id`, sellado en el `0x25` y omitido si falta; el dispositivo lo exige igual al `sandbox_id` de la solicitud (`validate_for_sandbox(esperado)`), y `validate()` lo rechaza. El verificador acepta `sandbox_id` en `secret_request.created` de un sandbox emitido antes por ese proxy y comprueba `attach_sandbox` contra él. `secret-request.json` gana el caso `sandbox-create-fulfilled-attach-bound`; los casos que ya estaban no cambian. |
| 2026-11-29 | **ADR 0053 en código, capa 3** (`klav-server`): §13.4 y §13.14: el servidor tiene el interruptor `sandbox_secret_requests` y solo rechaza el grant `v: 6`, la solicitud con `sandbox` y la decisión con `attach_sandbox` mientras está apagado. §13.14: el `secret_request.created` de un sandbox lleva `sandbox_id`, atestiguado por el servidor, porque el cuerpo firmado no se guarda. Ningún formato ni vector cambia. |
| 2026-11-29 | **ADR 0053 en código, capa 7** (`klav-proxy`, `klav-sdk`): §13.18: el proxy pone `proposal.sandbox_id` del sandbox atado y solo mira el tope por hora; los de pendientes son del servidor. La lectura verifica la decisión contra la identidad de la cuenta y el `proposal_digest` sellado, y responde también `v`, `request_id`, `expires_at` y `profile`. Ritmo propio de las rutas y cuota de la cuenta en Klav Cloud. Ningún formato ni vector cambia. |
| 2026-11-29 | **ADR 0052 en código, capas 9 y 10.** §1: `pbkdf2` 0.13 y `stringprep` 0.1.5 detrás de la *feature* `pg-scram`. §2.3: etiquetas `klav/v1/proxy/pg-sql` y `klav/v1/proxy/pg-statement-seal`. §3: tipo `0x29` (`pg-statement`). §13.4: el perfil de Postgres, `Scope.sql_classes`, `Request.sql_class` y las afirmaciones `pg_*` en el grant `v: 5`, rechazados por el servidor hasta el interruptor `pg_guard`; `header` y `upstream` se leen con valor por defecto vacío solo para los perfiles de Postgres. §13.17 nueva: SCRAM-SHA-256 y `-PLUS`, el resumen `pg_sql` y la sentencia sellada. Vector nuevo `pg-proxy.json`; ningún formato ni vector existente cambia. |
| 2026-11-29 | **ADR 0044 en código, capa 4** (la salida firmada): §2.3 y §13.13 nuevos o completados: la etiqueta `klav/v1/sig/agent-egress`, las entradas IPv4 e IPv6 y su forma canónica, y `agent.egress_pinned` en la bitácora con `networks` en el evento. Vector nuevo `agent-egress.json`; los demás no cambian. Ningún formato existente cambia. |
| 2026-12-05 | **ADR 0056 en código, capa 1** (credenciales temporales): §7.1 y §7.4 nuevas: `expires_at_ms` opcional e idéntico en *overview* y *details*, omitido byte a byte en elementos permanentes; validación futura de 1 minuto a 365 días, TTL con `s`/`m`/`h`/`d`, límite inclusivo de caducidad y comparación exacta de la columna del servidor contra el valor autenticado. Vector nuevo `temporales.json`; ningún formato binario, etiqueta, AAD ni vector existente cambia. |
| 2026-12-08 | **ADR 0057 en código, capa 03** (formatos v2, sin X-Wing y sin uso en producción): §2.3: etiquetas `klav/v2/…`; §2.4: el encabezado se comprueba antes que la longitud, y `UnsupportedVersion` se presenta como «actualiza Klav»; los lectores v1 que miraban antes la longitud (identidad pública, parámetros de la KDF, llave de agente, llaves compartidas, envolturas simétricas, llave de passkey, llave local envuelta, adjuntos, ofertas y paquetes de enlace, propuestas, sentencias de Postgres y el traspaso del enclave) ahora dan `UnsupportedVersion` ante otra versión, y `KD2-…` también; §9: el prefijo `klav/v2/sig/`; §17 nueva: tamaños v2, semilla X-Wing, identidad pública v2, firma cruzada, oferta `KD2-` de modo A y compromiso del traspaso de Nitro. El registro de cambios pasa a §18. Vector nuevo `pqc-v2-framing.json`; los demás no cambian. |
| 2026-12-08 | **ADR 0057 en código, capa 04** (envoltura de la llave de bóveda del dueño): §2.3: etiquetas `klav/v1/kdf/account-wrap`, `klav/v1/wrap/vault-key` y `klav/v2/sig/vault-key`; §3: tipo `0x09` (`vault-key-wrap`); §5.3 nueva: la llave de envoltura de la cuenta y la envoltura `0x09` de 74 bytes con la generación en el AAD; §8.3: la firma de la cuenta dueña sobre un `0x09` en su generación, sin TOFU, y la generación más alta que acepta cada dispositivo; §12.2: el propósito `vault-keys`. Los clientes leen `0x20` y `0x09`; ninguno escribe todavía `0x09`. Vector nuevo `vault-key-wrap.json`; los demás no cambian. |
| 2026-12-08 | **ADR 0057 en código, capa 05** (la suite X-Wing en el núcleo, sin uso en producción): §1: `hpke` `=0.15.2` con la feature `mlkem`; §2.3: etiquetas `klav/v2/share/project-key`, `klav/v2/share/item-key`, `klav/v2/link/payload`, `klav/v2/agent/secret-request`, `klav/v2/proxy/enclave-handoff` y `klav/v2/proxy/pg-statement-seal`; §17.3: la llave X-Wing de una identidad con `PrivateKey::from_bytes(kem_seed)`; §17.9 nueva: la suite HPKE v2 (`XWingRejectNonContrib` + HKDF-SHA256 + ChaCha20-Poly1305), la validación de la llave del receptor y el rechazo de una mitad X25519 no contributiva; §17.10 nueva: los sobres v2 `0x21`, `0x23`, `0x22`, `0x25`, `0x28` y `0x29`. Vector nuevo `hpke-xwing.json`, comprobado también con código independiente; los demás no cambian. |
| 2026-12-08 | **ADR 0057 en código, capa 06** (etapa A, compatibilidad): §5.3: los clientes actualizados escriben el `0x09` de generación `1` junto al `0x20`, que se queda para los dispositivos anteriores; §8.3: la envoltura junto al `0x20` (`owner_wrap`) se verifica igual, y sin ella, una vez fijada su generación, la bóveda es un *rollback*; un `0x20` sin firma junto a ella no se firma nunca; el servidor solo la acepta en la generación `1`; §17.5: la publicación de la identidad v2 de la cuenta y lo que comprueba el servidor. Sin formatos, etiquetas ni vectores nuevos; ninguno cambia. |
| 2026-12-08 | **ADR 0057 en código, capa 07** (compartir con agentes y Sentinel en v2): §13.4: la `shared_key` de un proyecto y la de un elemento van en v1 (82 bytes) o en v2 (1170 bytes); §17.5: la publicación de la identidad v2 de un agente (`PUT /v1/agent/identity-v2`, `subject_id` = `agent_id`); §17.10: la regla de la etapa A para sellar `0x21` y `0x23` (v2 solo con la firma cruzada verificada con la identidad v1 fijada, v1 sin identidad v2, nada si no verifica), la lectura según el encabezado, ningún paso de v2 a v1 desde un dispositivo actualizado (tampoco si el servidor vuelve a servir un grant anterior en v1) y volver a emitir un grant en v2; §12.2: la `v: 2` de `revocations.bin`, con `signed.sealed_v2`, que se escribe solo mientras algún agente lo tiene, y `signed.version` como piso de los grants que sirve el servidor. Ningún formato firmado, etiqueta ni vector nuevo; el único formato que cambia es el local `revocations.bin`. |
| 2026-12-08 | **ADR 0057 en código, capa 08** (solicitudes de secreto y sentencias de Postgres en v2): §13.14 y §13.17: el `0x25` y el `0x29` también en v2, con sus límites (9280 bytes; de 1139 a 66 674 bytes); §17.10: la regla de la etapa A para sellar a la cuenta (v2 solo con su identidad v2 verificada con la identidad fijada y todos los dispositivos activos en la versión `2`; v1 si no; nada si la identidad listada no verifica) y la lectura según el encabezado, con «actualiza Klav» para una versión más nueva. Sin formatos, etiquetas ni vectores nuevos; ninguno cambia. |
| 2026-12-09 | **ADR 0057 en código, capa 09** (enlace de dispositivos en v2): §2.3: etiquetas `klav/v2/link/words` y `klav/v2/sig/device-link`; §16: los dispositivos actualizados muestran `KD2-` y leen `KD1-`; §17.6: la oferta `KD2-` de modo B, las palabras v2, la firma de la cuenta sobre el `pk_N` de 1216 bytes, la subida de `pk_N` en modo A autenticada con el `fetch_key`, la lectura de las dos versiones por el dígito del prefijo y la regla de la etapa A; §17.10: el `0x22` v2 en los dos modos. Vector nuevo `device-link-v2.json`; los demás no cambian. |
| 2026-12-09 | **ADR 0057 en código, capa 10** (traspaso del enclave en v2 y versión de formato `2`): §15.4: `verify_handoff_peer_v2`, que solo acepta el compromiso, y la versión del traspaso que `verify_handoff_holder` lee de la forma exacta del hello (`not_a_hello` para cualquier otro documento); §17.7: el traspaso v2 (la marca `0x02 ‖ 0x28` en el `user_data` del documento del hello, el compromiso y `xwing_ek`, el sellado solo en v2 con `seal_handoff_v2`, `JoinerHandoffKey`, el despliegue escalonado y la rotación `seed_epoch + 1`); §17.10: el `0x28` v2 en uso y los clientes en la versión de formato `2`. Ningún formato, etiqueta ni vector nuevo; ninguno cambia. |
| 2026-12-08 | **ADR 0058 en código, capa 2** (`klav-core` y `klav-proto`): §2.3: etiquetas `klav/v1/bridge/targets`, `klav/v1/sig/bridge-attach` y `klav/v1/sig/release-checksums`. §13.4: grant `v: 7` (`bridges`, `ProxyProfile.{item_id?, bridge, auth_none, request_timeout_secs}`, `BridgeTls`, `PgTransport::Bridge` con `PgTls::PinnedSpki` (solo en ese transporte), `Scope.bridge_targets` con aislamiento estricto en los dos sentidos, `AccessRequest.item_id` y `AccessGranted.item` opcionales y `Claims.bridge_*`), rechazado por el servidor hasta el interruptor `private_bridges` (capa 3). §13.19 y §13.20 nuevas: el resumen de los destinos, el `bridge-attach`, el descriptor `kbr1_` y la firma de `SHA256SUMS`. Vector nuevo `bridge.json`; ningún formato ni vector existente cambia. |
| 2026-12-08 | **ADR 0058 en código, capa 3** (`klav-server`, `klav-proto` y `klav-client`): §13.4: el grant `v: 7` del propio puente (`bridge: { proxy }`, sin llaves, caso nuevo `bridge-self-grant` de `bridge.json`; los casos existentes no cambian), y el servidor tiene el interruptor `private_bridges` y solo rechaza con `400 private_bridges_off` el grant `v: 7`, el acceso sin elemento, las afirmaciones `bridge_*` y los informes de los puentes mientras está apagado; encendido, cada puente de `bridges` es un agente activo con la identidad que registró. §13.7: `bridge.connected` (la petición del proxy y, dentro, la firma `bridge-attach` del puente, con su *nonce* una sola vez) y `bridge.conflict` en la tabla cerrada, los campos `bridge_id` y `bridge_target` del evento, y el `agent.access` sin elemento de un perfil `auth_none`. Ningún formato firmado ni vector cambia; los eventos sin esos campos conservan sus bytes. |
| 2026-12-09 | **ADR 0057 en código, capa 11** (etapa B, el corte de la persona): §5.3: la generación de la rotación (`g + 1`, o `1` desde un `0x20` solo) y la de una bóveda creada después del corte; §8.3: `vault-keys.bin` fija también el SHA-256 de la envoltura aceptada en cada generación, y otra envoltura en una generación ya aceptada es un *rollback*; §12.2: `vault-keys.bin` en formato `2` (con `digest`, y lectura del `1`) y el propósito `pqc-cutover`; §17.11: los pasos del corte, lo que se sella otra vez (`0x12`, `0x02`, `0x15`, `0x16`), la comparación atómica en el servidor, el piso `2` y lo que el corte no puede borrar. Sin formatos de blob nuevos ni vectores nuevos. |
| 2026-12-09 | **ADR 0057, revisión de la capa 11:** §14.7: cada alta de la cola de passkeys guarda `sealed_under` (las llaves con que se selló) y se sella otra vez con las actuales en cada sincronización; §17.11: `vault_key_generation` en cada escritura que lleva algo sellado con la llave de bóveda (`409 stale_vault_key`), el `0x22`, `0x25` y `0x29` en v1 rechazados con el piso en `2`, y las bóvedas purgadas fuera de `pqc-cutover.bin`. Ningún formato binario ni vector cambia. |
| 2026-12-09 | **ADR 0057, segunda revisión de la capa 11:** §12.2: `pqc-cutover.bin` anota de cada bóveda su `0x09` y el `0x02` de cada proyecto, no su versión; §17.11: un proyecto está rotado cuando su `0x02` cambió (editar sus metadatos sube la versión sin cambiar la llave), ninguna escritura de un elemento sube un `0x15`/`0x16` que no abre con la llave de bóveda actual, y un puente privado (ADR 0058, sin llaves) no detiene el corte. Ningún formato binario ni vector cambia. |
| 2026-12-09 | **ADR 0059 en código, capa 1** (`klav-core` y `klav-proto`): §2.3 y §3.2 ya tenían `klav/v1/oauth/token-state`, `klav/v1/sig/caller-attach` y el blob `0x17`; se endurece su texto plano (solo objeto, versión entera exacta y `refresh_token` sin controles ni espacios alrededor). §13.4: grant `v: 8` (`OAuthProfile`, `caller_only` y `callers`), su gramática estricta del endpoint de token compartida con el elemento, y sus rechazos hasta las capas del runtime OAuth y de aislamiento de llamadores. `oauth-proxy.json` gana el grant `v: 8` firmado y sus payloads rechazados; los casos y vectores firmados que ya estaban no cambian ni un byte. |
