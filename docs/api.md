# API de `klav-server` (v1)

Referencia de la API HTTP del servidor. Los tipos exactos están en el crate
[`klav-proto`](../crates/klav-proto/src) (ADR
[0007](decisiones/0007-crate-klav-proto.md)): si este documento y
`klav-proto` difieren, manda el código. La instalación está en
[`self-hosting.md`](self-hosting.md).

El servidor **no descifra nada**. Todo lo que dice "blob" lo cifró el cliente
con `klav-core` según la [especificación criptográfica](especificacion-cripto.md),
y el servidor lo guarda y lo devuelve byte por byte. Solo comprueba la forma
del blob: el encabezado `versión ‖ tipo`, la longitud y el tamaño máximo.

## 1. Convenciones

- Todas las rutas empiezan por `/v1`. Cuerpos en JSON (`application/json`),
  salvo el contenido de los adjuntos (`application/octet-stream`).
- **Blobs:** base64url sin relleno (`Blob` en `klav-proto`).
- **IDs:** UUID v4 en texto (`AccountId`, `VaultId`, `ProjectId`, `ItemId`,
  `AttachmentId`, `DeviceId`). **El cliente genera los IDs de bóvedas,
  proyectos, elementos y adjuntos**, porque van en el AAD de lo que cifra
  (§7 de la especificación). Un ID repetido devuelve `409`.
- **Fechas:** milisegundos desde la época Unix (`i64`).
- **Autenticación:** `Authorization: Bearer kat_…` con el token de acceso de
  la sesión (§3). Los agentes no usan tokens: firman cada petición (§8.2).
- Los campos desconocidos en un cuerpo JSON son un error `400`.

### 1.1 Errores

Todo error tiene la misma forma, y nunca incluye detalles internos (consultas
SQL, rutas de archivos, trazas):

```json
{ "error": "conflict", "message": "stale version: fetch the latest version and retry", "current_version": 7 }
```

| Código HTTP | `error` | Cuándo |
|---|---|---|
| 400 | `bad_request` | JSON inválido, blob con encabezado o tamaño incorrecto, valores fuera de rango |
| 401 | `unauthorized` | Falta el token, está vencido o revocado, o falló el login |
| 403 | `forbidden` | Registro cerrado, o la operación es solo del dueño de la bóveda |
| 403 | `agents_paused` | La persona pausó a ese agente o a todos (§8.1, Pausa) |
| 423 | `agents_paused` | La persona pausó al llamador orquestador que un proxy nombra en `caller`; el proxy distingue así una pausa del llamador de la suya propia, que sigue siendo `403` (§8.19, ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) §5.2) |
| 403 | `reauth_failed` | La contraseña maestra para borrar la cuenta no es correcta, o el `handle` venció, ya se usó, es de otra sesión o de un inicio de sesión (§2.4). Nunca `401`: la sesión sigue valiendo |
| 403 | `account_deleting` | La persona pidió borrar la cuenta: a sus agentes (§2.4, §8.2) |
| 403 | `not_issuer` | El emisor que nombra el proxy de credenciales no está en su grant, o ya no es un agente activo cuyo grant nombra a ese proxy (§8.8) |
| 403 | `profile_not_allowed` | El sandbox pide un perfil que su emisor no tiene (§8.8) |
| 403 | `sandbox_revoked` | El sandbox está revocado o vencido, o su emisor ya no lo es; también al registrar su fin por segunda vez (§8.8) |
| 403 | `bridge_revoked` | El puente privado que nombra el proxy (o por el que va el perfil de la llamada) está revocado o denegado, o ya no es un agente de la cuenta (§8.18). El proxy le responde al puente `403 klav_bridge_revoked`, y el puente deja de reintentar |
| 403 | `invite_invalid` | Servidor en modo `invite`: el código no sirve para ese correo ahora (no existe, está revocado, venció, se agotó o está ligado a otro correo). Una sola respuesta para todos los motivos, que nunca dice si el correo tiene cuenta (§2.2, ADR [0048](decisiones/0048-invite-beta-and-distribution.md) §1.3) |
| 403 | `quota_exceeded` | La escritura pasaría a la cuenta por encima de una cuota (adjuntos, datos de la bóveda, elementos o bóvedas); el mensaje dice cuál, cuánto se usa y el máximo (§7, ADR 0048 §3.2). No es `413`: aquí `413` es un cuerpo demasiado grande |
| 400 | `mcp_gateway_off` | La petición trae `claims.mcp_tool`, `claims.mcp_args` o `local_client` y el interruptor `mcp_gateway` de la cuenta está apagado (§8.13, ADR [0049](decisiones/0049-mcp-gateway.md) §9). Solo lo recibe un agente nuevo: uno anterior no manda esos campos |
| 400 | `proxy_tunnels_off` | La petición trae `claims.upgrade` (el *handshake* de un túnel WebSocket), o el grant que se sube usa túneles (`v: 5`), y el interruptor `proxy_tunnels` de la cuenta está apagado (§8.16, ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §10). Solo lo recibe un cliente o agente nuevo: uno anterior no manda ni lo uno ni lo otro |
| 400 | `pg_guard_off` | La petición trae una afirmación `claims.pg_*` (el proxy de Postgres), o el grant que se sube tiene un perfil de Postgres o una regla con `sql_classes`, y el interruptor `pg_guard` de la cuenta está apagado (§8.17, ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §10). Solo lo recibe un cliente o agente nuevo: uno anterior no manda ni lo uno ni lo otro |
| 400 | `sandbox_secret_requests_off` | La petición es una solicitud de secreto con `sandbox` (un proxy a nombre de uno de sus sandboxes), una decisión con `attach_sandbox`, o el grant que se sube es `v: 6` (un emisor con `secret_requests`), y el interruptor `sandbox_secret_requests` de la cuenta está apagado (§8.12, ADR [0053](decisiones/0053-sandbox-mcp.md) §9). Solo lo recibe un cliente, proxy o agente nuevo |
| 400 | `private_bridges_off` | El grant que se sube es `v: 7`, la petición es un acceso sin `item_id`, trae `claims.bridge_id` o `claims.bridge_target`, o es un informe de un puente (`POST /v1/agent/bridge/attached` o `/conflict`), y el interruptor `private_bridges` de la cuenta está apagado (§8.18, ADR [0058](decisiones/0058-private-bridge-and-long-streaming.md) §7). Solo lo recibe un cliente o proxy nuevo |
| 400 | `oauth_profiles_off` | El grant que se sube tiene un perfil OAuth, la petición trae `claims.oauth_refresh`, o es una ruta de estado OAuth, y el interruptor `oauth_profiles` de la cuenta está apagado (§8.19, ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) §7) |
| 400 | `proxy_callers_off` | El grant que se sube tiene `callers` o un perfil `caller_only`, o la petición de acceso trae `caller`, y el interruptor `proxy_callers` de la cuenta está apagado (§8.19, ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) §7) |
| 404 | `not_found` | No existe **o no eres miembro** (no se distingue a propósito) |
| 404 | `sandbox_not_found` | Las rutas de §8.8 no conocen ese sandbox: este proxy nunca registró su `sandbox.issued`. Solo este código le dice al proxy que puede olvidar el fin pendiente de un sandbox; el `not_found` genérico de una ruta que el servidor no tiene no dice nada de él. Los servidores anteriores responden `not_found` |
| 409 | `conflict` | Versión vieja, ID repetido, estado incompatible (p. ej. editar algo en la papelera) |
| 409 | `stale_vault_key` | La escritura trae algo sellado con una llave de bóveda que la bóveda ya no tiene: su `vault_key_generation` no es la de la bóveda, o falta y la llave de la bóveda ya es una envoltura del dueño sola (§4.1, ADR 0057 etapa B). Hay que sincronizar, sellarlo otra vez con la llave nueva y repetir. Un cliente anterior, que no conoce el código, ve un `409` |
| 409 | `too_many_sandboxes` | El emisor ya tiene tantos sandboxes vivos como le permite el grant del proxy (§8.8) |
| 409 | `sandbox_claimed` | El sandbox ya se reclamó (§8.8) |
| 409 | `oauth_reauth_required` | El arrendamiento único de recuperación OAuth en estado `indeterminate` ya se usó; la persona tiene que reconectar la cuenta OAuth (§8.19, ADR [0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) §3.3) |
| 413 | `payload_too_large` | Cuerpo mayor que el límite |
| 426 | `update_required` | La cuenta terminó su corte post-cuántico (ADR [0057](decisiones/0057-post-quantum-cryptography.md) etapa B) y el dispositivo que llama reportó una versión de formato menor que el piso de la cuenta (§3, §5.5): todas las rutas menos `PUT /v1/devices/current/format` y `POST /v1/auth/logout` lo rechazan. El mensaje dice «Update Klav on this device»; un cliente anterior, que no conoce el código, muestra el estado: `Upgrade Required` |
| 429 | `too_many_requests` | *Rate limit*; trae `Retry-After` en segundos |
| 500 | `internal` | Error interno (el detalle queda solo en el log) |
| 503 | `unavailable` | Saturación temporal (p. ej. demasiados logins a medio hacer) |

`current_version` solo aparece en los `409` por versión vieja (§4.4). Un
`agents_paused` trae además `scope` (`all` · `agent`), `since` y, si la pausa
tiene fin, `until` (milisegundos Unix). `last_at` solo aparece en el `409` de
una pausa o reanudación que no es posterior a la última decisión de su
alcance (§8.1, Pausa). Un `account_deleting` trae `delete_at`, cuándo se
borra la cuenta (milisegundos Unix, §2.4).

### 1.2 Cabeceras de seguridad

Todas las respuestas llevan `Strict-Transport-Security`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'…`,
`Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` y
`Server: klav`.

### 1.3 Salud

`GET /v1/health` → `200 {"status":"ok","version":"…","registration_open":true,"account_deletion":true,"registration_mode":"open","temporary_items":true}`.
Si la base no responde, devuelve `503`. No requiere sesión.

`temporary_items` (ADR [0056](decisiones/0056-temporary-credentials.md), capa 2)
es `true` cuando el servidor acepta la columna `expires_at` de los elementos,
la hace cumplir y purga su texto cifrado. Los clientes que saben crear
elementos temporales deben negarse a hacerlo contra un servidor que omite el
campo: ese servidor no puede purgarlos.

`registration_mode` (ADR [0048](decisiones/0048-invite-beta-and-distribution.md)
§1.2) dice cómo acepta cuentas nuevas el servidor: `open` (cualquiera),
`invite` (con un código de invitación, §2.2) o `closed` (nadie). Sale de
`registration_mode` / `KLAV_REGISTRATION_MODE` y del ajuste anterior
`allow_registration` / `KLAV_ALLOW_REGISTRATION`: `true` es `open`, `false` es
`closed`, y sin ninguno de los dos, `open`. Con los dos puestos tienen que
concordar (`true` solo con `open`; `false` con `closed` y con `invite`), o el
servidor no arranca. Los clientes nuevos lo leen primero; si falta (un
servidor anterior), usan `registration_open`. Un valor que no conocen (un
servidor más nuevo) lo tratan como `closed`.

`registration_open` dice si el servidor acepta cuentas nuevas
(`KLAV_ALLOW_REGISTRATION`, [`self-hosting.md`](self-hosting.md)). Los
clientes lo consultan antes de pedir la contraseña del registro y, si es
`false`, lo dicen sin crear nada (ADR
[0028](decisiones/0028-servidor-por-defecto-klav-dev.md) §3). Es opcional: un
servidor anterior no lo manda y el cliente intenta el registro, que responde
`403` si está cerrado (§2.2). En modo `invite` es `false`: así un cliente
anterior a `registration_mode` se detiene antes de escribir el kit de
emergencia o derivar llaves, con el mensaje de «registro no abierto».

`account_deletion` dice que el servidor sabe borrar una cuenta desde las apps
y la CLI (§2.4). Todo servidor con esta versión lo manda en `true`, sin un
ajuste para apagarlo. Los clientes lo consultan **antes** de pedir Face ID,
Touch ID o la contraseña; si falta, dicen «Este servidor no permite borrar la
cuenta desde la app. Pídeselo a quien lo opera.» (ADR
[0037](decisiones/0037-borrar-la-cuenta.md) §4).

## 2. Cuenta: registro e inicio de sesión (OPAQUE)

El cliente deriva de la contraseña maestra y el Secret Key dos valores
independientes (§4.3 de la especificación): la **KEK**, que nunca sale del
dispositivo, y la **entrada de OPAQUE** `O`, que solo se usa dentro del
protocolo. El servidor guarda un registro de OPAQUE que no permite atacar la
contraseña fuera de línea (§4.5; suite `klav-opaque-v1`, ADR
[0009](decisiones/0009-opaque.md)).

Los mensajes de OPAQUE (`registration_request`, `credential_request`, etc.) son
los bytes de `opaque-ke` en base64url, sin encabezado de Klav.

El correo se normaliza (sin espacios alrededor, en minúsculas) y es el
identificador de la credencial en OPAQUE.

### 2.1 Prelogin

`POST /v1/auth/prelogin` `{ "email" }` → `{ "kdf_params": Blob }`

Devuelve los parámetros de Argon2id de la cuenta (tipo `0x06`). Para un correo
desconocido devuelve parámetros **señuelo**, deterministas y con una sal
derivada de un secreto del servidor, así que no revela si la cuenta existe. El
cliente debe rechazar parámetros por debajo del mínimo de v1 (T3).

### 2.2 Registro

1. `POST /v1/auth/register/start` `{ "email", "registration_request" }` →
   `{ "registration_response" }`
2. `POST /v1/auth/register/finish` →
   `201 { "account_id" }`

```json
{
  "email": "ana@example.com",
  "account_id": "…",
  "registration_upload": "…",
  "kdf_params": "…",
  "public_identity": "…",
  "sealed_identity": "…"
}
```

`public_identity` son las llaves públicas X25519 y Ed25519 (tipo `0x05`).
`sealed_identity` son las privadas selladas con la KEK (tipo `0x01`, §6.3).
`kdf_params` debe llevar exactamente los costos por defecto de v1 (m = 256
MiB, t = 3, p = 4; especificación §4.4) con cualquier sal; si no, `400`
(defensa en profundidad para T3, ADR
[0010](decisiones/0010-decisiones-fase-3-y-plan-alojado.md)). No basta con
estar dentro del rango: `prelogin` responde esos mismos costos para los
correos desconocidos, y una cuenta con otros se distinguiría de un correo
que no existe.
Si el registro está cerrado responde `403`. Si el correo ya existe, `409`
(la verificación por correo que lo oculta llega con el plan alojado, fase 8).

**Con invitación** (`registration_mode = "invite"`, ADR
[0048](decisiones/0048-invite-beta-and-distribution.md) §1.3):

- `POST /v1/auth/invite/check` `{ "email", "invite" }` → `204` si el código
  sirve ahora para ese correo, o `403 invite_invalid` con el mismo mensaje
  por cualquier motivo. No lee las cuentas: responde igual tenga o no cuenta
  el correo. No reserva nada: dos personas con el último uso de un código de
  grupo pueden pasarlo, y solo una termina. En `open` y `closed` responde
  `404`. Los clientes lo llaman antes de pedir la contraseña y de entregar el
  kit.
- `register/start` y `register/finish` aceptan un campo opcional `invite`. En
  modo `invite` es obligatorio: `start` hace la misma comprobación antes del
  trabajo de OPAQUE, y `finish`, en una sola transacción y con la escritura
  primero, gasta un uso del código (un `UPDATE` condicional), crea la cuenta
  y anota qué cuenta lo usó. Si el correo ya existe, la transacción se
  deshace (el uso no se gasta) y la respuesta es el `409` de siempre. Dos
  `finish` por el último uso no pueden confirmarse los dos. En `open` el
  campo se ignora. Los clientes solo lo mandan cuando `health` dijo
  `invite`: un servidor anterior rechaza campos desconocidos.
- El código es `KLAV-` y 26 caracteres de Crockford base32 (128 bits), en
  grupos; se aceptan minúsculas, sin prefijo, sin guiones o con espacios, y
  `I`/`L` valen `1` y `O` vale `0` (especificación §4.7). El servidor guarda
  solo su resumen.
- Límite propio por IP (§7): cada `invite/check` y cada fallo de invitación
  en `start` o `finish` gastan una ficha; con el cubo vacío, también un
  código bueno espera (`429`). Cada fallo deja una línea `warn` con la IP y
  sin el código ni el correo.
- Los códigos los crea quien opera el servidor con `klav-server invite
  create|ls|revoke` (ADR 0048 §1.4), no hay API HTTP de administración, salvo
  la ruta acotada de abajo.

**Invitaciones emitidas solas** (ADR
[0050](decisiones/0050-auto-beta-invites.md); para el sitio de registro, no
para los clientes):

- `POST /v1/internal/invites/auto` con `Authorization: Bearer
  <KLAV_AUTO_INVITE_TOKEN>` y `{ "email" }` (nada más, 1 KiB como mucho) →
  `201 { "id", "code", "expires_at" }` (`expires_at` en milisegundos Unix):
  una invitación de un uso, ligada al correo, de 14 días y con la nota
  `auto-beta`. `409 { "error": "already_invited" }` si el correo ya tiene una
  `auto-beta` sin revocar, usada o no; `409 { "error": "cap_reached" }` si ya
  hay `KLAV_AUTO_INVITE_MAX` sin revocar. Estos `409` no son un `ErrorCode`
  de `klav-proto`.
- `POST /v1/internal/invites/auto/{id}/revoke` → `204` si revocó una
  invitación `auto-beta` sin usar, `404` si no. Libera el lugar y el correo.
- Las dos responden `404` salvo con `KLAV_AUTO_INVITE_MAX > 0`, un token y el
  modo `invite`, y `401` sin el token o con otro, antes de leer el cuerpo y
  de tocar la base de datos (comparación en tiempo constante). El servidor
  registra solo el `id`, nunca el código ni el token.

### 2.3 Login

1. `POST /v1/auth/login/start` `{ "email", "credential_request" }` →
   `{ "login_id", "credential_response" }`. El `login_id` vale 2 minutos y
   un solo uso.
2. `POST /v1/auth/login/finish`:

```json
{
  "login_id": "…",
  "credential_finalization": "…",
  "device": { "id": null, "name": "MacBook de Ana", "kind": "cli" },
  "link_id": null
}
```

→ `200 { "account": AccountKeyset, "device_id", "session": SessionTokens }`

`kind` ∈ `cli`, `daemon`, `browser`, `ios`, `android`, `other`. Si `device.id`
es un dispositivo vigente de la cuenta, se reutiliza; si no, se registra uno
nuevo. Una contraseña equivocada y una cuenta inexistente fallan igual, con
`401`.

`link_id` es opcional (ausente o `null` en un login normal). Cuando nombra un
enlace de dispositivo ya recogido (§3.1), el servidor comprueba que pertenece
a esta cuenta, gasta su procedencia una sola vez en la misma transacción que
registra el dispositivo y la sesión, escribe `device.linked` en la bitácora
(§9) y avisa a los demás dispositivos con un *push* `device`. Un `link_id`
desconocido, de otra cuenta, sin recoger o ya gastado responde `404`; si dos
logins concurrentes alcanzan el mismo enlace, solo uno lo gasta y el otro
recibe `409`.

`AccountKeyset` trae `kdf_params`, `public_identity` y `sealed_identity`: el
cliente abre `sealed_identity` con su KEK y comprueba que las llaves públicas
coinciden (T9). `GET /v1/account` devuelve lo mismo a una sesión activa y,
si la persona pidió borrar la cuenta, `deletion` (§2.4). Un cliente anterior
lo ignora.

**Identidad v2 de la cuenta** (ADR [0057](decisiones/0057-post-quantum-cryptography.md)
§3.3, etapa A). `GET /v1/account` trae además `public_identity_v2` (`kind =
0x05` en versión 2, 1250 bytes, §17.4 de la especificación) y
`public_identity_v2_signature` (la firma cruzada `klav/v2/sig/identity` de la
identidad v1, 64 bytes, §17.5) cuando un dispositivo ya la publicó; si no, no
vienen. Cada dispositivo deriva la misma identidad v2 de las llaves privadas
de la cuenta, así que el primero actualizado la publica:

- `PUT /v1/account/identity-v2` `{ "public_identity_v2", "signature" }` →
  `204`. `400` si no decodifica (otra versión, otro tipo, otra longitud, una
  llave Ed25519 inválida), si la mitad X-Wing no sirve para encapsular (la
  mitad ML-KEM no pasa la comprobación de módulo o la X25519 es de orden
  pequeño), si la firma no tiene 64 bytes o si no verifica con la identidad v1
  guardada y el `account_id` como sujeto. Publicar la misma otra vez no hace
  nada; otra distinta, con una ya guardada, es `409`: la identidad de la
  cuenta no cambia.
- El servidor no decide nada con ella: cada cliente la verifica con la
  identidad v1 que tiene sellada, nunca con una que le dé el servidor, y no
  usa una que no verifique o que no sea exactamente la que él deriva.

### 2.4 Borrar la cuenta

La persona borra su cuenta desde la app de iPhone, la de Mac o la CLI (ADR
[0037](decisiones/0037-borrar-la-cuenta.md)). Hacen falta su sesión y su
contraseña maestra: el cliente vuelve a hacer el intercambio OPAQUE completo
del login, con `O` calculado con la contraseña y el Secret Key del
dispositivo, en rutas propias. Si sale bien, en esa misma petición queda
**programado** el borrado para dentro de 7 días; hasta entonces, cualquier
dispositivo con sesión lo cancela.

| Ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /v1/account/delete/start` | `{ "credential_request" }` | `{ "handle", "credential_response" }` |
| `POST /v1/account/delete/finish` | `{ "handle", "credential_finalization" }` | `202 AccountDeletion` |
| `POST /v1/account/delete/cancel` | — | `204`; `404` si no hay borrado pedido |

`AccountDeletion` es `{ "requested_at", "delete_at", "device_id",
"device_name" }`: cuándo se pidió, cuándo se borra (`requested_at` + 7
días, en milisegundos Unix) y desde qué dispositivo.

- **Las tres rutas exigen la sesión de la persona** (`Authorization: Bearer
  kat_…`). Una petición firmada de un agente nunca llega: no lleva token
  (`401`). No hay permiso, herramienta de `klav mcp`, función del SDK ni
  operación de `klavd` que borre la cuenta.
- **El correo es el de la cuenta de la sesión**, nunca uno que mande el
  cliente.
- **El `handle` vale 2 minutos, un solo uso, solo para esa sesión y solo para
  borrar.** Un `login_id` no termina un borrado, ni un `handle` un inicio de
  sesión (`401` en `login/finish`); el que se usa mal queda gastado igual.
- **Una contraseña equivocada responde `403 reauth_failed`, nunca `401`**,
  porque los clientes toman cualquier `401` por el fin de la sesión. También
  un `handle` vencido, usado, de otra sesión o de un inicio de sesión.
- **Un borrado a la vez.** Con uno pedido, `start` y `finish` responden
  `409 conflict` (`start` antes de cualquier trabajo de OPAQUE en el
  servidor). El cliente ya gastó su Argon2id, del que sale el KE1: para
  ahorrárselo, los clientes miran antes `deletion` en `GET /v1/account` o
  `GET /v1/sync`.
- **Límites:** `start` cuenta en los de autenticación por IP y por correo e
  IP (§7), con el correo de la cuenta, y como mucho **5 por cuenta y hora**,
  salgan bien o mal. Como mucho **3 borrados pedidos por cuenta cada 7
  días** (`429` desde `start`). Cancelar solo cuenta en el límite por cuenta.
  Estos dos contadores viven en memoria, como los demás límites: un
  reinicio del servidor los vacía.
- **Mientras tanto todo sigue igual para la persona:** leer, editar,
  sincronizar e iniciar sesión en otro dispositivo, para cancelar desde uno
  nuevo. El correo no se puede volver a registrar (`409`), porque la cuenta
  existe.
- **Los demás dispositivos lo saben** por `deletion` en `GET /v1/account` y
  en `GET /v1/sync` (§5.2), y por los avisos de *push* (§3).
- **Los agentes se cortan al momento** (§8.2): toda petición firmada recibe
  `403 account_deleting` con `delete_at`, salvo `GET /v1/agent/me`, que trae
  `account_delete_at`. El servidor lo vuelve a mirar con el cerrojo de la
  cuenta al registrar en la bitácora un uso permitido, así que una petición
  en vuelo tampoco pasa, y otra vez antes de las escrituras que van después
  del evento, salvo la que cierra un cambio de contraseña (§8.2). Un
  registro nuevo de agente recibe el `202` de
  siempre, sin guardar nada ni avisar: no revela que la cuenta se va (§8.1).
  Al cancelar, vuelven.
- **Ni el pedido ni la cancelación ni el borrado entran en la bitácora**
  (ADR 0037 §5.3): la cadena se borra con la cuenta, y una acción nueva
  rompería los `klav log verify` anteriores.

**Al llegar `delete_at`,** la limpieza de cada hora borra la cuenta en una
transacción, con el mismo cerrojo que toma «Cancelar»: una cancelación de un
segundo antes gana.

1. Borra las filas de `vault_members` que nombran a la cuenta como miembro
   (`member_id` no tiene llave foránea).
2. Borra la fila de `accounts`, que se lleva en cascada todo lo demás:
   dispositivos, sesiones y *tokens* de *push*; bóvedas, proyectos,
   elementos, versiones y adjuntos; agentes, sus proyectos y nonces,
   aprobaciones, tareas, cambios asistidos y pausas; la bitácora y el
   propio pedido.
3. Después del *commit*, borra del disco los archivos de sus bóvedas (la
   limpieza de huérfanos queda de respaldo), cierra sus flujos SSE, olvida
   sus logins a medio hacer, manda el aviso final y escribe en el log
   `account deleted` con el `account_id`, sin el correo
   ([`self-hosting.md`](self-hosting.md) §4.3).

Después, sus sesiones y sus agentes reciben `401`, como una sesión revocada
o un agente que el servidor no conoce: el servidor no guarda nada de la
cuenta para responder otra cosa. El correo queda libre: con el registro
abierto, se puede crear con él otra cuenta, sin nada de la anterior.
**Ninguna respuesta del servidor borra una copia local**, ni un `401` ni
`deletion` ni el aviso final (T165): cada dispositivo ofrece borrar la suya.

## 3. Sesiones y dispositivos

```json
{
  "access_token": "kat_…",
  "access_expires_at": 1767225600000,
  "refresh_token": "krt_…",
  "refresh_expires_at": 1769817600000
}
```

- El **token de acceso** dura 15 minutos.
- El **token de renovación** dura 30 días, con plazo deslizante, y es de un
  solo uso. `POST /v1/auth/refresh` `{ "refresh_token" }` devuelve un par
  nuevo. Si alguien presenta el token de renovación **inmediatamente
  anterior** (el que se acaba de cambiar por el actual), **se revoca la
  sesión entera** (señal de robo). El servidor solo recuerda esa generación:
  un token de dos o más renovaciones atrás recibe `401` sin revocar nada.
  Quien robe un token y lo use primero hace que la siguiente renovación del
  dueño presente el anterior, y eso sí revoca.
- `POST /v1/auth/logout` revoca la sesión actual (`204`).
- El servidor guarda solo `SHA-256` de los tokens (§4.6 de la especificación).

Dispositivos:

- `GET /v1/devices` → `{ "devices": [ { "id", "name", "kind", "created_at", "last_seen_at", "revoked_at"?, "current", "added_from_device_id"?, "added_from_device_name"?, "format_version" } ], "oldest_format_version"? }`. Los dos campos `added_from_*` solo aparecen en un dispositivo añadido con un QR (§3.1) y nombran al dispositivo que lo aprobó; el nombre es una copia de entonces, no se reescribe si después se renombra. `format_version` y `oldest_format_version` son los de la versión de formato de abajo; un cliente que lee la respuesta de un servidor anterior toma `format_version = 1` y no tiene `oldest_format_version`.
- `PUT /v1/devices/current/format` `{ "format_version" }` → `204`: la
  **versión de formato** del dispositivo que llama (ADR
  [0057](decisiones/0057-post-quantum-cryptography.md) §5, etapa A), de `1` a
  `255` (`400` fuera de ese rango). Es una versión gruesa, no la de la app:
  `1` es un dispositivo que solo lee los formatos v1; `2`, uno que lee todos los
  formatos v2 y la envoltura del dueño (`0x09`), es decir, listo para la etapa
  B. **`2` no inicia la etapa B**: el corte lo empieza solo la persona, con
  presencia, cuando todos los dispositivos activos están en `2` (capa 11).
  Ningún cliente reporta `2` antes de leer todos los formatos v2: los de las
  capas 06 a 09 reportan `1`, y desde la capa 10, que añade el último lector,
  reportan `2`, en su siguiente `GET /v1/sync` y solo si el servidor tiene
  otra.
  Solo la reporta el propio dispositivo, y un dispositivo que nunca la reporta
  se queda en `1`: el servidor nunca la deduce del silencio. Puede bajar (una
  versión anterior de Klav reinstalada reporta menos). Los dispositivos
  revocados no cuentan. `oldest_format_version` es la más baja entre los
  activos, y `/v1/sync` la resume (§5.2).
  **Después del corte** (capa 11, §5.5): una versión menor que el piso de la
  cuenta se guarda igual (la cuenta ve que ese dispositivo está atrasado) y la
  respuesta es `426 update_required`; desde entonces el servidor rechaza a ese
  dispositivo en todas las rutas menos esta y `POST /v1/auth/logout`, hasta
  que reporte el piso otra vez. Un dispositivo que inicia sesión después del
  corte empieza en `1`: un cliente de esta capa, ante el primer `426`, reporta
  su versión una vez y repite la petición; uno anterior se queda en el `426`.
- `DELETE /v1/devices/{device_id}` → `204`. Revoca el dispositivo y todas sus
  sesiones. Sus flujos SSE se cierran en menos de 30 s. También borra su token
  de *push*.

*Push* del dispositivo actual (aprobaciones en el teléfono, ADR 0018 §5):

- `PUT /v1/devices/current/push` `{ "token", "environment" }` → `204`. `token`
  es el *device token* de APNs en hexadecimal (32 a 200 caracteres; `400` si
  no) y `environment` es `sandbox` o `production`. Un token que tenía otro
  dispositivo de la misma cuenta (la app se reinstaló) o un dispositivo
  revocado pasa a este. Si lo tiene un dispositivo **activo de otra
  cuenta**, `409`: esa cuenta debe cerrar la sesión allí (o revocar el
  dispositivo) antes.
- `DELETE /v1/devices/current/push` → `204`. `POST /v1/auth/logout` también lo
  borra.
- Con APNs configurado (`self-hosting.md` §2.4), el servidor avisa a los
  teléfonos de la cuenta cuando un agente pide registrarse (como mucho 5 avisos
  por cuenta y hora), cuando se crea una aprobación `ask` nueva (repetir la
  misma solicitud pendiente no vuelve a avisar; como mucho 60 por cuenta y
  hora) y cuando un agente pide una tarea (§8.5; como mucho 30 por cuenta y
  hora). Pasado el presupuesto, la solicitud se crea igual, sin aviso. El *payload* no lleva texto
  del servidor ni datos de la solicitud:

  ```json
  { "aps": { "alert": { "title-loc-key": "PUSH_APPROVAL_TITLE", "loc-key": "PUSH_APPROVAL_BODY" },
             "sound": "default", "thread-id": "approval" },
    "klav": { "type": "approval", "id": "<approval_id>" } }
  ```

  `type` es `approval` (el ID es el de la aprobación), `agent` (el del
  agente), `task` (el de la tarea, con `PUSH_TASK_TITLE`/`PUSH_TASK_BODY`) o
  `device` (el ID del dispositivo nuevo, con `PUSH_DEVICE_TITLE`/`PUSH_DEVICE_BODY`,
  cuando otro dispositivo se añade con un QR; como mucho 10 por cuenta y hora).
  La app pide los detalles con `GET /v1/approvals/{id}`, `GET /v1/agents`,
  `GET /v1/tasks` o `GET /v1/devices`. El aviso caduca en APNs
  (`apns-expiration`) cuando caduca lo que anuncia: 10 minutos para
  aprobaciones y tareas, una hora para registros y dispositivos. Un `410` o un
  `BadDeviceToken` de Apple borra el token.
- El borrado de la cuenta (§2.4) avisa tres veces: al pedirlo
  (`PUSH_ACCOUNT_DELETION_TITLE`/`_BODY`), al cancelarlo
  (`PUSH_ACCOUNT_CANCELED_…`) y al terminar (`PUSH_ACCOUNT_DELETED_…`). Van
  con `"klav": { "type": "account" }`, sin ID, sin `apns-collapse-id` (un
  aviso no tapa al otro) y caducan a los 7 días. El aviso final se manda a
  los *tokens* leídos antes del borrado, que se los lleva, y solo si el
  borrado se confirmó. Como mucho 10 de cada uno por cuenta y hora.

### 3.1 Añadir un dispositivo con un QR (ADR 0029)

El servidor es solo un relevo ciego: guarda el paquete `0x22` sellado sin
poder abrirlo, lo entrega una sola vez y lo borra en la entrega. Los blobs van
en base64url sin relleno, como en el resto de la API. `link_id` es la forma
base64url de 16 bytes; `fetch_key` son 32 bytes, nunca se guarda ni se
registra. Cada hueco vive 5 minutos desde que se abre, hay como mucho 3
huecos abiertos por cuenta (`409` al superarlo) y las rutas sin sesión usan el
mismo límite por IP de autenticación que `POST /v1/agents/register` (`429`).

| Método y ruta | Quién | Cuerpo | Respuesta |
|---|---|---|---|
| `POST /v1/links` | E, con sesión (modo B) | `{ "link_id" }` | `201 LinkState` · `409` si el hueco ya existe o la cuenta ya tiene 3 abiertos |
| `POST /v1/links/{id}/offer` | N, sin sesión (modo B) | `{ "pk_n", "claim_hash", "device_name", "device_kind" }` | `201` · `409` si ya había oferta · `404` si no existe, venció o no es modo B |
| `GET /v1/links/{id}` | E, con sesión | — | `200 LinkState` · `404` si no existe, venció, se gastó o es de otra cuenta |
| `PUT /v1/links/{id}/payload` | E, con sesión | `{ "blob", "signature", "pk_n", "issued_at_ms", "approved_by_device_id", "server" }` | `201` · `400` firma o formato inválidos, o un paquete v1 con el piso de la cuenta en `2` (§5.5) · `409` si ya había paquete (o aún no hay oferta en modo B) · `404` si no existe, venció o es de otra cuenta |
| `POST /v1/links/claim` | N, sin sesión | `{ "link_id", "fetch_key", "wait_secs"?, "pk_n"? }` | `200 { "blob" }` una sola vez · `204` si la espera termina sin paquete · `404` si la llave es incorrecta, el hueco no existe, venció o ya se recogió · `400` si `pk_n` no son 1216 bytes o el hueco es de modo B · `409` si el hueco ya tiene otra `pk_n` |

En la oferta, `pk_n` son 32 bytes (X25519, ante un código `KD1-`) o 1216
(X-Wing, ante un código `KD2-`, ADR 0057 §4.1; cualquier otra longitud es
`400`), `claim_hash` son los 16 bytes de
`SHA-256(tuple("klav/v1/link/id", fetch_key))[0..16]`, y el nombre y tipo del
dispositivo son solo declaraciones de N (el nombre sigue la validación normal
de 1 a 64 caracteres). En modo B el paquete solo se acepta si su `pk_n`
coincide con el de la oferta.

**Enlaces v2 (ADR 0057, capa 09).** La longitud de `pk_n` decide la versión
del enlace, y el paquete y la firma la siguen: `blob` es un `0x22` v1 (de 51 a
4146 bytes) con una `pk_n` de 32 bytes y la firma `klav/v1/sig/device-link`,
o un `0x22` v2 (de 1139 a 5234 bytes, encabezado `0x02 0x22`) con una `pk_n`
de 1216 bytes y la firma `klav/v2/sig/device-link` (especificación §17.6). La
otra combinación, otra versión u otro tipo son `400`. Un código `KD2-` de modo
A no lleva `pk_n`, solo un compromiso con ella, así que N la manda en cada
`claim` (`pk_n`, 1216 bytes): el primero abre el hueco con ella y el
`fetch_key` de la misma petición la autentica, de modo que quien fotografió el
código no puede adelantarse ni cambiarla (sin el `fetch_key` su `claim` es un
`404` más, que cuenta para los cinco que cierran el hueco). La primera `pk_n`
se queda: la misma otra vez es normal, otra es `409`, también una vez llegado
el paquete. `LinkState` la devuelve en `pk_n` para que E compruebe el
compromiso del código que escaneó antes de sellar; en modo A el paquete v2
solo se acepta para esa `pk_n`, y un paquete v1 para un hueco que la tiene es
`400`. En modo B, `pk_n` va en la oferta y un `claim` con `pk_n` es `400`. Los
cuerpos caben de sobra en el límite de JSON por defecto (4 MiB): el paquete v2
más grande con su `pk_n` en base64url ocupa unos 9 KB.

`LinkState` es:

```json
{
  "link_id": "…",
  "mode": "a",
  "expires_at": 1767225600000,
  "waiting": true,
  "same_network": true,
  "offer": {
    "pk_n": "…",
    "device_name": "iPad de Ana",
    "device_kind": "ios",
    "created_at": 1767225500000
  },
  "pk_n": "…",
  "payload_ready": false
}
```

`offer` solo existe en modo B y `pk_n` solo en modo A v2 (la llave que N subió
con su `fetch_key`); el ejemplo junta los dos campos para mostrarlos.

`waiting` es verdadero solo mientras N tiene abierto un *long-poll* de
`claim`; en modo A, `false` significa que N todavía no empezó a esperar.
`same_network` falta cuando N no ha ofrecido o esperado (o falta una
dirección). Si está presente, compara la IP pública de esta petición de E con
la última IP de N que el servidor conoce: IPv4 es igualdad exacta; IPv6 cuenta
toda la `/64`, como el límite por IP. Nunca devuelve la IP de N.

En modo A no hay `POST /v1/links`: el primer `claim` cuya
`link_id` coincide exactamente (en tiempo constante) con el resumen de su
`fetch_key` abre el hueco y espera. En modo B, `claim` comprueba la llave
contra `claim_hash` en tiempo constante. Cinco intentos con una llave
incorrecta cierran el hueco. `wait_secs` vale como mucho 60 (por defecto 60);
un paquete que llegue durante la espera despierta la petición al momento.

Antes de guardar `blob`, el servidor verifica `signature` (64 bytes Ed25519)
contra la `public_identity` de la cuenta con el mensaje de ADR 0029 §5.3:
`account_id`, `link_id`, `pk_n`, `approved_by_device_id`, `server` canonical
e `issued_at_ms`, con la etiqueta de la versión de `pk_n`. El evento
`device.linked` guarda ese mismo mensaje. `approved_by_device_id` debe ser el dispositivo de la sesión.
En modo A esta escritura liga el hueco a la cuenta y gasta uno de sus tres
huecos abiertos.

Cuando N recoge el paquete, el servidor pone `payload_blob` a vacío y marca el
hueco como consumido en una sola transición atómica: una segunda recogida
responde `404`. Conserva solo la firma y los metadatos de procedencia durante
15 minutos más para que `login/finish` pueda gastarlos una vez; la purga
periódica borra los huecos vencidos.

## 4. Bóvedas, proyectos y elementos

Jerarquía de llaves (§5 de la especificación): la llave de bóveda se comparte
con cada miembro por HPKE (`shared_key`), cada proyecto tiene su llave
envuelta con la de la bóveda, y cada elemento la suya envuelta con la del
proyecto.

### 4.1 Bóvedas

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/vaults` | — | `{ "vaults": [Vault] }` (sin las borradas; esas aparecen en `/v1/sync`) |
| `POST /v1/vaults` | `{ "id", "meta", "shared_key", "shared_key_signature", "shared_key_generation"?, "owner_wrap"? }` | `201 Vault`; `400` sin firma, si no verifica, si `owner_wrap` no es válida, o si la forma de la llave no es la del piso de la cuenta (abajo) |
| `GET /v1/vaults/{id}` | — | `Vault` |
| `PUT /v1/vaults/{id}` | `{ "version", "meta", "vault_key_generation"? }` | `Vault` (solo el dueño); `409 stale_vault_key` (abajo) |
| `DELETE /v1/vaults/{id}` | — | `204` (solo el dueño; se puede restaurar durante `trash_days`) |
| `POST /v1/vaults/{id}/restore` | — | `Vault` (solo el dueño); `404` si ya se purgó |
| `PUT /v1/vaults/{id}/signature` | `{ "shared_key_signature" }` | `Vault` (solo el dueño): firma una bóveda anterior a la firma; `409` si ya tiene otra |
| `PUT /v1/vaults/{id}/owner-wrap` | `OwnerWrap` | `Vault` (solo el dueño): guarda la envoltura del dueño junto al `0x20` (etapa A); `400` si no es válida, `409` si ya tiene otra o si la llave ya es una envoltura sola (etapa B) |
| `POST /v1/vaults/{id}/rotate-key` | `RotateVaultKey` | `Vault` (solo el dueño, también una bóveda borrada que espera su purga): rota la llave a una envoltura del dueño sola, con comparación atómica (etapa B, abajo) |
| `GET /v1/vaults/{id}/members` | — | `{ "members": [Member] }` |

`Vault` = `{ id, owner_account_id, role, revision, version, meta, shared_key,
shared_key_signature?, shared_key_generation?, owner_wrap?, created_at,
updated_at, deleted_at? }`. `shared_key` es la copia del que pregunta: la llave
de bóveda sellada con HPKE para su identidad, con contexto `(owner_account_id,
vault_id)`.

`shared_key_generation` (ADR [0057](decisiones/0057-post-quantum-cryptography.md)
§2) es la generación de un `shared_key` que sea la envoltura simétrica del
dueño (`kind = 0x09`, §5.3 de la especificación), la que atan su AAD y su
firma: la forma de la etapa B, cuando el `0x20` desaparece (capa 11, abajo).
Solo viene con un `0x09`. Los clientes no usan un `0x09` sin él, y rechazan
un `0x20` que lo traiga.

**Etapa A: la envoltura del dueño junto al `0x20`** (ADR 0057 §5, capa 06).
`owner_wrap` = `OwnerWrap` = `{ "wrapped_key", "generation", "signature" }`:
el `0x09` de la misma llave de bóveda (74 bytes, `0x01 ‖ 0x09`), su
generación (`1` en la etapa A) y la firma `klav/v2/sig/vault-key`
de la cuenta dueña sobre él en esa generación (64 bytes, §8.3 de la
especificación). Solo aparece en las bóvedas de la cuenta que la tienen. El
`shared_key` sigue siendo el `0x20` (con su `shared_key_signature`), para los
dispositivos que todavía no leen `0x09`; uno anterior ignora el campo.

- Se guarda al crear la bóveda (`owner_wrap` en `POST /v1/vaults`) o después
  con `PUT /v1/vaults/{id}/owner-wrap`. El servidor la acepta solo del dueño,
  con 74 bytes que empiecen por `0x01 ‖ 0x09`, la generación `1` y una firma
  de 64 bytes que verifique con la identidad de la cuenta en esa generación
  (`400` si no, también para una generación `2` o `4294967295` bien firmada:
  una primera envoltura en lo más alto dejaría sin sitio las rotaciones de la
  etapa B). Un `POST /v1/vaults` con `owner_wrap` a un servidor anterior
  da `400` (campo desconocido): los clientes solo la mandan a un servidor que
  trae `formats` en `/v1/sync` (§5.2).
- Una por bóveda en la etapa A: mandar la misma otra vez no hace nada, y
  cualquier otra es `409`. Ninguna ruta la
  quita: el servidor no devuelve una bóveda al `0x20` solo. Rotar la llave con
  una comparación atómica de la generación es de la etapa B (capa 11).
  Guardarla sube la revisión de la bóveda, así que los demás dispositivos la
  reciben en su siguiente `changes`. Firmar el `0x20` (`/signature`) o
  renombrar la bóveda no la tocan.
- **Lo que hace un cliente actualizado** (ADR 0057 §5): con un servidor que
  trae `formats`, crea cada bóveda con las dos; y en cada sincronización
  escribe la de generación `1` para cada bóveda de su cuenta cuyo único
  `shared_key` es un `0x20` firmado por la cuenta (una sin firmar espera a la
  pasada de firma), sin tocar ni rotar el `0x20`. Cuando una bóveda trae
  `owner_wrap`, la abre con ella y no con el `0x20`, la verifica sin TOFU y
  guarda la generación en `vault-keys.bin` (§12.2 de la especificación). Desde
  entonces, la misma bóveda sin `owner_wrap` (el `0x20` solo) o con una
  generación menor hace fallar la sincronización como *rollback* (T7, T330);
  una cuya firma no verifica se rechaza y el dispositivo se queda con su copia.
  El `0x20` de al lado sigue las reglas de la firma de arriba: una firma que no
  verifica, o que el servidor quita después de que el dispositivo la vio, hace
  rechazar el cambio. Un `0x20` sin firma junto a `owner_wrap` no lo escribe
  ningún cliente honesto (la envoltura solo se escribe junto a un `0x20`
  firmado, `POST /v1/vaults` exige la firma y ninguna ruta la quita): el
  dispositivo abre la bóveda con la envoltura, avisa y **nunca lo firma**, para
  no darles a los dispositivos anteriores, con la firma de la cuenta, una llave
  que pudo elegir el servidor (T335).

**Etapa B: la rotación a la envoltura sola** (ADR 0057 §5, capa 11).
`POST /v1/vaults/{id}/rotate-key` con `RotateVaultKey` = `{
"expected_generation"?, "expected_revision", "shared_key", "generation",
"signature", "version", "meta", "projects": [ { "project_id", "version",
"wrapped_key" } ], "items"?: [ { "item_id", "version", "overview", "details" }
] }` cambia la llave de la bóveda por una nueva cuya única copia es la
envoltura del dueño, y guarda en la **misma transacción** todo lo que la
llave vieja sellaba directamente:

- `shared_key` es el `0x09` de la llave nueva (74 bytes), `generation` su
  generación y `signature` la firma `klav/v2/sig/vault-key` de la cuenta en
  esa generación (64 bytes): `400` si no tiene esa forma, no verifica o
  `generation` no es exactamente `expected_generation + 1` (`1` sin ella).
- **Comparación atómica (CAS):** `expected_generation` debe ser la generación
  que tiene el servidor (la del `0x09` si el `shared_key` ya es uno, si no la
  de `owner_wrap`, y ninguna para un `0x20` solo), y `expected_revision` la
  revisión de la bóveda que el cliente sincronizó. Lo comprueba bajo el
  candado de la bóveda; si no coinciden, `409`. De dos dispositivos que rotan a
  la vez, uno recibe `200` y el otro `409`, sincroniza y ve la bóveda ya rotada.
- `meta` (`0x12`) es el nombre sellado con la llave nueva para `version`, la
  versión actual más uno (`409` con `current_version` si no).
- `projects` es **cada proyecto vivo** de la bóveda, en su versión actual, con
  la misma llave de proyecto envuelta con la llave nueva (`0x02`): uno que
  falte, sobre o tenga otra versión es `409`, para que ningún proyecto quede
  bajo la llave vieja. La versión del proyecto no cambia (la llave tampoco).
- `items` son los elementos cuyo `details` guardan una llave de passkey
  (`0x15`) o un historial de contraseñas (`0x16`), sellados otra vez por el
  cliente con la llave nueva, como su siguiente versión y con la misma llave
  de elemento (el `wrapped_key` no cambia; la versión anterior pasa al
  historial, como en cualquier escritura). El servidor no ve dentro de
  `details`: la revisión esperada le garantiza que el cliente los preparó con
  todo lo que hay en la bóveda.
- Antes de nada, todos los dispositivos activos de la cuenta deben reportar
  la versión de formato `2` (`409` si no).
- El `0x20` y la envoltura de la etapa A se **borran** de la base de datos
  (`owner_wrap` vuelve a `NULL`); la respuesta y `/v1/sync` traen el `0x09`
  como `shared_key`, con `shared_key_generation` y `shared_key_signature`, y
  sin `owner_wrap`. Se registra `vault.key_rotated` (§9) en la misma
  transacción. Lo que sella otra vez de lo que la cuenta ya guarda no cuenta
  para la cuota de datos de la bóveda: una cuenta en su cuota también tiene
  que poder dejar atrás la llave clásica (las versiones anteriores de los
  elementos sellados otra vez pasan al historial y siguen contando). Solo
  cuenta lo que un elemento crece más allá de 256 bytes sobre su versión
  actual (`overview` más `details`): sellar otra vez un `0x15` o un `0x16`
  no cambia su tamaño, así que una rotación que trae elementos más grandes
  con una cuenta sin espacio es `403 quota_exceeded`.

`/signature` ya no aplica a una bóveda rotada (`400`: no hay `0x20` que
firmar) y `/owner-wrap` es `409`, también cuando la rotación entra mientras
se guardaba la envoltura: el servidor lo comprueba otra vez bajo el candado
de la bóveda, el mismo que toma `rotate-key`, así que una envoltura de la
llave vieja nunca queda junto a la nueva.

**La generación de la llave en cada escritura** (etapa B, `409
stale_vault_key`). Un dispositivo que no sincronizó una rotación todavía
sella con la llave vieja; el servidor no ve dentro y, si lo guardara, nadie
lo podría abrir otra vez (un proyecto o una passkey perdidos para siempre).
Por eso cada escritura que lleva algo sellado con la llave de bóveda dice
con qué generación lo selló, en `vault_key_generation`: `PUT
/v1/vaults/{id}` (`meta`, `0x12`), `POST` y `PUT` de proyectos y `rotate` de
un proyecto (`wrapped_key`, `0x02`, §4.2) y `POST`/`PUT` de elementos (los
`0x15` y `0x16` dentro de `details`, §4.3). El servidor lo compara bajo el
candado de la bóveda, el mismo que toma `rotate-key`, así que ninguna
escritura sellada antes de una rotación entra después de ella:

- Si la llave de la bóveda ya es una envoltura del dueño sola, el campo es
  obligatorio y tiene que ser su generación; si falta o es otra, `409
  stale_vault_key` y no se guarda nada. Un agente no tiene la llave de
  bóveda: sus escrituras de elementos (§8.3) no lo necesitan, y la versión
  del elemento ya rechaza una escrita sobre lo que una rotación selló otra
  vez.
- Mientras la bóveda conserva su `0x20`, su llave nunca rotó: sin el campo
  (los clientes anteriores), `0` (el `0x20`) o la generación de la envoltura
  de la etapa A valen; otra es `409 stale_vault_key`.
- Los clientes lo mandan solo para una bóveda cuya llave tienen como
  envoltura sola, que solo lista un servidor que conoce el campo (uno
  anterior lo rechaza como desconocido). Ante un `409`, sincronizan, sellan
  otra vez con la llave nueva lo que habían sellado con la vieja (la llave de
  proyecto nueva, la llave de la passkey y el historial de contraseñas) y
  repiten una vez. Un dispositivo de la capa 10, que no conoce el campo, no
  puede escribir en una bóveda ya rotada: recibe `409` y debe actualizarse
  (la capa 10 nunca se publicó).

**El piso de la cuenta** (§5.5). Mientras es `1`, `POST /v1/vaults` exige el
`0x20` (con su firma, y con `owner_wrap` si el cliente lo manda) y rechaza un
`0x09` solo (`400`). Cuando es `2`, exige la envoltura sola: `shared_key` un
`0x09` de 74 bytes, `shared_key_generation = 1`, `shared_key_signature` la
firma `klav/v2/sig/vault-key` en la generación `1` y sin `owner_wrap`; un
`0x20` es `400`.

`shared_key_signature` es la firma Ed25519 de la cuenta dueña sobre
`shared_key` (64 bytes, etiqueta `klav/v1/sig/vault-key`, §8.3 de la
especificación, ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §1).
HPKE solo prueba que la llave se cifró *para* la cuenta, y el servidor conoce
su identidad pública; la firma prueba que la eligió la cuenta. El servidor la
verifica al crear la bóveda, pero quien decide es el cliente: no usa una
bóveda cuya firma no verifique con la identidad de su propia cuenta, ni una
cuyo `owner_account_id` no sea su cuenta.

Solo falta en las bóvedas creadas antes de la firma. La primera sincronización
de cada dispositivo actualizado las firma y sube la firma con `PUT
/v1/vaults/{id}/signature` (TOFU): si el dispositivo ya tenía la bóveda en su
caché, el `shared_key` listado debe ser byte a byte el de la caché. Después,
ese dispositivo rechaza cualquier bóveda sin firma. La ruta acepta también
bóvedas en la papelera, verifica la firma, no hace nada si recibe la misma
que ya tiene (Ed25519 es determinista) y responde `409` si tiene otra.
Guardarla sube la revisión de la bóveda, así que los demás dispositivos la
reciben en su siguiente `changes`. Si el servidor no la guarda, la
sincronización del cliente falla: los servidores se actualizan antes que los
clientes. `meta` es el nombre de la bóveda sellado con su
llave (tipo `0x12`, §7.2 de la especificación); el servidor solo lo trata como
blob. Los proyectos usan el mismo formato con su propia llave (tipo `0x13`).

Quien crea una bóveda es su dueño (`owner`). Compartir con otras cuentas y con
agentes llega en la fase 4. El esquema ya tiene la tabla de miembros con
`member_type` (`account`/`agent`) y `role`.

### 4.2 Proyectos

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/vaults/{v}/projects` | — | `{ "projects": [Project] }` |
| `POST /v1/vaults/{v}/projects` | `{ "id", "wrapped_key", "meta", "vault_key_generation"? }` | `201 Project`; `409 stale_vault_key` (§4.1) |
| `PUT /v1/vaults/{v}/projects/{p}` | `{ "version", "wrapped_key", "meta", "vault_key_generation"? }` | `Project`; `409 stale_vault_key` (§4.1) |
| `DELETE /v1/vaults/{v}/projects/{p}` | — | `204`; `409` si aún tiene elementos (incluidos los de la papelera) |
| `GET /v1/vaults/{v}/projects/{p}/keys` | — | `{ version, keys: [ { item_id, version?, wrapped_key } ] }` (solo el dueño) |
| `POST /v1/vaults/{v}/projects/{p}/rotate` | `{ version, wrapped_key, meta, keys, vault_key_generation? }` | `Project` (solo el dueño); `409 stale_vault_key` (§4.1) |

Un proyecto que no existe y uno de otra bóveda dan el mismo `404`: un miembro
no puede sondear IDs fuera de sus bóvedas.

- `PUT` acepta una `wrapped_key` nueva, pero sin tocar las llaves de los
  elementos: para rotar la llave de un proyecto con elementos se usa
  `rotate`.
- **Rotar la llave de un proyecto** (ADR 0014 §7):
  - solo el dueño de la bóveda lee `keys` y rota (`403` para cualquier otro
    miembro). Hoy no hay miembros ajenos; la regla queda puesta para cuando
    exista compartir con personas;
  - `keys` lista todas las llaves de elemento envueltas con la llave del
    proyecto: la de cada elemento no purgado (`version` ausente) y la de
    cada versión guardada (`version`);
  - el cliente las abre con la llave vieja, genera una nueva, las vuelve a
    envolver y manda en `rotate` exactamente las mismas entradas, junto con
    la llave nueva envuelta con la de la bóveda (`0x02`) y los metadatos
    sellados con ella para `version` = actual + 1;
  - el servidor lo aplica en una sola transacción. Responde `409` si la
    versión no es la siguiente o si el conjunto de llaves cambió entre
    medias (alguien editó o creó un elemento): basta con repetir;
  - los elementos cambian de revisión para que los demás dispositivos
    descarguen las llaves nuevas. El cuerpo admite hasta 64 MiB;
  - queda el evento `project.rotated` en la bitácora del dueño;
  - el cliente no se fía de la lista: comprueba que trae todos los elementos
    vivos del proyecto que tiene en su caché, con la misma `wrapped_key`, y
    si falta o cambia alguno no rota (error de seguridad). Las versiones
    guardadas no las puede comprobar: su caché no guarda el historial;
  - una escritura de elemento hecha con la llave vieja después de rotar
    recibe `409` (`project_version`, §4.4).

### 4.3 Elementos

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/vaults/{v}/items?project_id=&trash=` | — | `{ "items": [Item] }` **sin `details`** |
| `POST /v1/vaults/{v}/items` | `{ "id", "project_id", "version": 1, "wrapped_key", "project_version", "overview", "details", "expires_at"?, "vault_key_generation"? }` | `201 Item`; `409 stale_vault_key` (§4.1) |
| `GET /v1/vaults/{v}/items/{i}` | — | `Item` con `details` |
| `PUT /v1/vaults/{v}/items/{i}` | `{ "version", "wrapped_key", "project_version", "overview", "details", "expires_at"?, "attachment_keys"?, "vault_key_generation"? }` | `Item`; `409 stale_vault_key` (§4.1) |
| `DELETE /v1/vaults/{v}/items/{i}` | — | `204`: a la papelera |
| `POST /v1/vaults/{v}/items/{i}/restore` | — | `Item`: sale de la papelera |
| `POST /v1/vaults/{v}/items/{i}/purge` | — | `204`: borrado definitivo (solo desde la papelera) |
| `GET /v1/vaults/{v}/items/{i}/versions` | — | `{ "versions": [ { "version", "created_at", "author_agent_id"? } ] }`, de la más nueva a la más vieja |
| `GET /v1/vaults/{v}/items/{i}/versions/{n}` | — | `ItemVersion` con los blobs de esa versión |
| `DELETE /v1/vaults/{v}/items/{i}/versions` | — | `204`: borra las versiones anteriores guardadas; la actual queda (permiso de escritura en la bóveda) |

`trash` ∈ `exclude` (por defecto), `only`, `include`. La lista lleva `overview`
para mostrar títulos sin bajar los secretos. `details` se pide elemento por
elemento o llega por sincronización.

**Elementos temporales** (ADR [0056](decisiones/0056-temporary-credentials.md),
capa 2). `expires_at` es opcional en `Item`, en la creación y en cada
escritura: milisegundos Unix en claro, copia exacta del `expires_at_ms`
autenticado dentro de `overview` y `details`. `NULL`/ausente es un elemento
permanente; escribir la versión siguiente sin el campo vuelve permanente un
elemento temporal, con las reglas monótonas de versión de siempre. El servidor
valida la creación y la edición (`400` si ya caducó o si la vida sale del
rango de 1 minuto a 365 días), pero esa copia no es evidencia de seguridad:
el cliente la compara exactamente con el valor autenticado y falla cerrado
si falta, cambia o aparece en un elemento permanente. En `expires_at <= now`
(el límite es inclusivo) el elemento deja de existir para lecturas humanas,
de agentes y del proxy, y sus adjuntos responden `404`; la sincronización lo
omite hasta que la purga confirma su *tombstone*. Una edición posterior en
tiempo puede escribir una versión nueva antes de la purga.

**Autoría** (ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §7). `Item`, cada entrada de
`versions` e `ItemVersion` llevan `author_agent_id` cuando esa versión la
escribió un agente (por las rutas de §8.3); sin él, la escribió la persona.
Las versiones anteriores a la capa 06 no tienen autor y cuentan como de la
persona. Los **hosts confirmados** de un elemento son los de las URLs de la
última versión que escribió la persona. El cliente de la persona solo usa
esos para sugerir, autollenar y en el Credential Provider. Los demás los
muestra como «añadidos por *agente*», con confirmar (una edición normal de
la persona) y quitar. Si la versión actual es de un agente, el cliente busca
al sincronizar la última de la persona en `versions` y la baja; si no puede,
esos hosts quedan pendientes (falla cerrado).

Un elemento no se puede mover de proyecto: su AAD incluye el proyecto. Para
moverlo, el cliente lo crea de nuevo en el destino y purga el original.

**Llave nueva de un elemento** ([ADR 0036](decisiones/0036-sandboxes-de-agentes.md)
§18, especificación §13.4). Al revocar un grant que compartía el elemento, el
cliente de la persona escribe la versión siguiente con una llave de elemento
nueva y manda `attachment_keys`: `[ { attachment_id, wrapped_key } ]`, cada
adjunto completo y no borrado del elemento con su llave envuelta de nuevo
(tipo `0x04`), o `[]` si no tiene. El servidor guarda la versión y las llaves
de los adjuntos en la misma transacción y revisión, o nada:
- `409` si la lista no es exactamente esos adjuntos (falta uno, sobra uno o
  se repite) o si hay una subida en curso del elemento, que lleva una llave
  envuelta con la llave vieja: el cliente sincroniza y lo intenta otra vez;
- `400` si una llave no es un blob `0x04`.

Esta escritura también vale para un elemento en la papelera, que sigue ahí
con su `trashed_at` intacto: revocar no deja un elemento que el agente
revocado podría abrir tras una restauración. Cualquier otra escritura a un
elemento en la papelera sigue dando `409`.

Sin `attachment_keys`, la escritura conserva la llave (lo de siempre). Un
servidor anterior rechaza el campo (`400`): falla cerrado. Un agente nunca lo
manda (`400` en `PUT /v1/agent/items/{id}`).

### 4.4 Versiones y el contrato del `409`

- Cada elemento tiene una **versión** que empieza en 1 y sube de uno en uno.
  Va dentro del AAD de sus blobs (§7, T6).
- Para editar, el cliente envía `version = actual + 1` con los blobs sellados
  para esa versión. Si otra escritura llegó antes, el servidor responde
  `409` con `current_version`. El cliente baja la versión actual, combina los
  cambios y reintenta con `current_version + 1`. El servidor nunca sobrescribe
  en silencio.
- Lo mismo aplica a `PUT` de bóvedas y proyectos, con su propio `version`.
- **`project_version`.** Toda escritura de elemento (`POST` y `PUT`, de
  personas y de agentes) dice con qué versión del proyecto envolvió su
  `wrapped_key`. El servidor la compara con la versión actual del proyecto
  dentro de la misma transacción de la escritura, que toma el mismo cerrojo
  de la bóveda que una rotación. Si no es la actual, responde `409` **sin**
  `current_version` (ese campo es el del elemento). Así, una llave de
  elemento envuelta con una llave de proyecto que acaba de rotar nunca se
  guarda donde la llave nueva no la abre.
  - El cliente de la persona sincroniza y, si el proyecto cambió de
    versión, vuelve a envolver con la llave nueva y reintenta **una vez**.
  - La versión del proyecto sube también al renombrarlo: ese `409` es
    espurio pero inofensivo (el reintento lo resuelve).
  - El runtime del agente toma `project_version` de `GET /v1/agent/items`
    solo si los metadatos del proyecto abren con la llave de su grant para
    esa versión (va en su AAD). Si no abren, la llave rotó después del grant
    y no escribe nada en ese proyecto hasta recibir uno nuevo. Ante un `409`
    recarga la sesión (y el grant nuevo, si lo hay) y devuelve el error para
    que se reintente.
- Cada edición guarda la versión anterior en el historial (hasta
  `max_item_versions`, 50 por defecto), con su autor. La última versión que
  escribió la persona no se borra al recortar el historial: sus hosts son
  los confirmados (§4.3). `DELETE …/versions` sí la borra; con la versión
  actual de un agente, ningún host queda confirmado hasta que la persona
  vuelva a escribir el elemento.
- **Purgar las versiones** (`DELETE …/versions`) borra todo ese historial
  sin tocar la versión actual. El cliente lo usa al borrar entradas del
  historial del generador (ADR 0022 §2): si no, las versiones viejas
  seguirían guardando, cifradas, las contraseñas borradas.
- **Restaurar una versión vieja lo hace el cliente.** Baja la versión `n`,
  la descifra con su número `n`, la vuelve a sellar como `actual + 1` y la
  envía con `PUT`. El historial no se reescribe.
- La papelera conserva los elementos `trash_days` días (30 por defecto). La
  purga automática los convierte en *tombstones*: sin blobs, con `purged_at`,
  para que la sincronización propague el borrado. También borra su historial
  y sus adjuntos.
- Un elemento temporal se purga duro en cuanto `expires_at <= now`, esté o
  no en la papelera y sin esperar `trash_days`: la misma operación borra
  `wrapped_key`, `overview`, `details`, el historial y las llaves de sus
  adjuntos, marca los adjuntos como borrados y elimina sus archivos. No deja
  texto cifrado recuperable en la papelera; solo queda el *tombstone* que
  sincroniza el borrado. Las llaves compartidas dentro de grants firmados no
  pueden editarse sin romper su firma: dejan de servir porque el servidor
  niega el acceso al elemento y los clientes/Sentinel aplican la caducidad
  autenticada aunque estén sin conexión.

## 5. Sincronización

### 5.1 Revisiones

Cada bóveda tiene una **revisión** que sube en 1 con cada cambio confirmado
en ella: bóveda, miembros, proyectos, elementos y adjuntos. Cada fila guarda
la revisión del último cambio que la tocó. Las escrituras de una misma bóveda
se serializan, así que las revisiones se asignan en orden de confirmación.

### 5.2 Endpoints

- `GET /v1/sync` → `{ "vaults": [ { "vault_id", "revision", "deleted_at"? } ], "agent_pauses"?, "deletion"?, "sandbox_state"?, "formats"? }`:
  todas las bóvedas a las que perteneces. Si una desaparece de la lista, se
  purgó o perdiste el acceso: bórrala de la copia local. `agent_pauses` son
  las pausas de agentes en vigor, firmadas por la cuenta (§8.1, Pausa); el
  cliente se queda solo con las que verifican. `deletion` es el borrado de
  la cuenta que pidió la persona (`AccountDeletion`, §2.4): cada cliente
  guarda la fecha y muestra el aviso, y la quita cuando ya no viene.
  `sandbox_state` es el último latido de cada proxy de credenciales activo
  de la cuenta, firmado por él (§8.8, La época del almacén y el latido).
  `formats` (ADR [0057](decisiones/0057-post-quantum-cryptography.md) §5,
  etapa A) = `{ "device_format_version", "oldest_device_format_version",
  "devices_to_update", "public_identity_v2"?, "public_identity_v2_signature"? }`:
  la versión de formato que el servidor tiene para el dispositivo que llama,
  la más baja entre los dispositivos activos, cuántos activos siguen por
  debajo de `2` (los que tienen que actualizar Klav antes del corte) y la
  identidad v2 publicada (§2.3). Es informativo: nada aquí inicia la etapa B.
  Un servidor anterior no lo manda, y entonces un cliente actualizado no le
  reporta su versión, no publica la identidad v2 ni escribe envolturas del
  dueño. Con él, el cliente reporta su versión (`1` hasta que lea todos los
  formatos v2, §3) si el servidor tiene otra,
  publica la identidad v2 si falta (y avisa si la que hay no es la suya) y
  escribe las envolturas que faltan (§4.1); un fallo ahí es un aviso, nunca
  hace fallar la sincronización. Desde la capa 11, `formats` trae también
  `format_version_floor` (el piso de la cuenta, `1` si falta) y
  `cutover_at`? (cuándo pasó a `2`, en milisegundos Unix) (§5.5).
- `GET /v1/vaults/{v}/changes?since=<rev>` → `Changes`:

```json
{
  "vault_id": "…",
  "since": 41,
  "revision": 44,
  "vault": { … },
  "members": [ … ],
  "projects": [ … ],
  "items": [ … ],
  "attachments": [ … ]
}
```

Trae todo lo que cambió con `since < revisión ≤ revision`: los elementos
completos (con `details`), los proyectos borrados como *tombstone*
(`deleted_at`, sin blobs), los elementos purgados (`purged_at`) y los
adjuntos completados o borrados. Un elemento temporal ya caducado pero aún
no purgado se omite de esta respuesta; cuando su purga confirma la revisión
aparece como *tombstone*. `vault` solo aparece si cambiaron sus metadatos o
su estado. Con `since=0` se baja la bóveda entera.

El servidor lee la revisión actual **antes** que las filas. Así, todo lo que
tiene revisión `≤ revision` ya está a la vista y no se pierde nada: lo que se
confirme mientras tanto llega en la siguiente llamada. Hoy no hay paginación:
la respuesta incluye todos los cambios.

### 5.3 *High-water marks* y rollback (T7)

El cliente guarda, por bóveda, la última `revision` que aplicó, y por
elemento, la última `version` que vio. Si el servidor devuelve una revisión
menor que la guardada, o un elemento con una versión menor que la conocida,
el cliente debe tratarlo como *rollback* y rechazarlo (T7). El servidor solo
garantiza que ambos números son monótonos. La comprobación es del cliente:
`klav-client` (ADR [0011](decisiones/0011-cliente-tls-y-jerarquia-local.md))
guarda esas marcas en su caché cifrada, comprueba también las versiones de
bóvedas y proyectos, que `changes` responda el `since` pedido y que lo purgado
no reaparezca, y si algo retrocede aborta la sincronización entera sin tocar
la caché.

Además, un cambio nunca pisa una copia buena con una que no abre: si al
aplicar los cambios de una bóveda deja de descifrarse algo que se descifraba
(la bóveda, un proyecto o un elemento, aunque llegue con la misma versión, o
una llave de bóveda firmada que vuelve sin firma), el cliente descarta los
cambios de esa bóveda, conserva su copia y su revisión y avisa. La siguiente
sincronización lo vuelve a intentar. Los adjuntos de `changes` deben ser de
esa bóveda y estar completos (`completed_at`, `wrapped_key` y `received =
size`) o borrados; si no, también es *rollback*.

### 5.4 Avisos en vivo (SSE)

`GET /v1/events` (con `Authorization`) abre un flujo `text/event-stream`:

| Evento | `data` | Qué hacer |
|---|---|---|
| `ready` | `{}` | Ya estás suscrito: sincroniza ahora (`/v1/sync` + `changes`) para no perder lo ocurrido antes de suscribirte |
| `change` | `{ "vault_id", "revision" }` | Si `revision` es mayor que tu marca, pide `changes?since=<tu marca>` |
| `resync` | `{}` | Te quedaste atrás y se descartaron avisos: sincroniza todo |

Solo recibes avisos de bóvedas de las que eres miembro. Los avisos llevan IDs
y revisiones, nunca contenido. Cada 15 s llega un comentario para mantener
viva la conexión. El flujo se cierra cuando vence el token de acceso o se
revoca la sesión o el dispositivo: reconecta con un token nuevo.

### 5.5 El corte post-cuántico y el piso de la cuenta (ADR 0057 etapa B)

La cuenta tiene un **piso de versión de formato**, `1` hasta que la persona
termina el corte y `2` después, que nunca baja.

- `PUT /v1/account/format-floor` `{ "format_version_floor" }` →
  `{ "format_version_floor", "cutover_at"? }`. Solo `1` o `2` (`400` fuera de
  ese rango); el mismo piso otra vez no hace nada y uno menor es `409`. Para
  subirlo a `2`, el servidor comprueba, bajo el candado de la cuenta, que
  (1) todos los dispositivos activos reportan `2`, (2) cada bóveda de la
  cuenta (también una borrada que espera su purga) tiene como única llave su
  envoltura `0x09` (ningún `0x20` ni `owner_wrap`), y (3) ningún grant activo
  guarda una llave `0x21` o `0x23` en versión 1; si algo falla, `409` con el
  motivo. Guarda `pqc_cutover_at` y registra `account.format_floor_raised`
  (§9).
- Con el piso en `2`: `POST /v1/vaults` solo acepta la envoltura sola (§4.1),
  un grant con alguna llave en versión 1 es `400` (comprobado bajo el candado
  de la cuenta, §8.1), y un dispositivo por debajo del piso recibe
  `426 update_required` en todas las rutas menos el reporte de su versión y
  el cierre de sesión (§3). Tampoco entra nada nuevo sellado en versión 1:
  el paquete de añadir un dispositivo (`0x22`, §3.1), la propuesta de una
  solicitud de secreto (`0x25`, §8.12) y la sentencia sellada de Postgres
  (`0x29`, §8.17) son `400` si empiezan por `0x01` (el «demasiado grande para
  mostrar» de `0x29`, la cabecera `0x01 ‖ 0x29` sola, sigue valiendo).
- Nada de esto empieza el corte: lo hace un dispositivo de la persona, con
  presencia, con `klav pqc cutover` (o `pqc_cutover` de `klavd`), que rota
  cada bóveda (§4.1), cada llave de proyecto (§4.2) y la de cada elemento que
  un agente tiene por sí solo, vuelve a otorgar los grants en versión 2 y
  solo entonces sube el piso.

## 6. Adjuntos

Los adjuntos se cifran en el cliente con STREAM (§8 de la especificación) y su
llave va envuelta con la del elemento. El servidor guarda el ciphertext en
disco (`<data_dir>/attachments/<bóveda>/<adjunto>`).

1. **Crear:** `POST /v1/vaults/{v}/items/{i}/attachments`
   `{ "id", "size", "wrapped_key", "item_version"? }` → `201 Attachment`.
   `item_version` es la versión del elemento cuya llave envolvió
   `wrapped_key`: si no es la actual, `409` con `current_version` (el
   cliente sincroniza y vuelve a empezar). Se comprueba con el candado de la
   bóveda, el mismo que toma una llave nueva del elemento (§4.3), así que un
   adjunto nunca queda envuelto con la llave vieja. Los clientes de Klav
   siempre lo mandan; sin él no se comprueba, como antes. Solo protege ante
   un servidor que conoce el campo: uno anterior responde `400` nombrando
   `item_version` (campo desconocido), y el cliente declara otra vez sin él.
   Eso no abre nada, porque un servidor que se salta la comprobación ya
   podía aceptar la subida igual. `size` es el tamaño
   del ciphertext, como máximo `max_attachment_bytes` (100 MiB). Las subidas
   sin completar de todas las bóvedas del dueño suman como mucho
   `max_pending_upload_bytes` (1 GiB, contando el `size` declarado); pasarse
   da `409`. Una subida sin trozos nuevos durante un día se borra (fila y
   archivo).
2. **Subir por trozos:** `PUT /v1/vaults/{v}/attachments/{a}/content?offset=<n>`
   con el cuerpo en binario → `{ "received", "size" }`. Cada trozo mide como
   máximo `max_attachment_chunk_bytes` (8 MiB). `offset` debe ser igual a lo
   ya recibido; si no, `409` (para reanudar, consulta `received` con
   `GET /v1/vaults/{v}/attachments/{a}`). Pasarse de `size` da `400`. El
   primer trozo debe empezar con el encabezado de adjunto (`0x01 0x30`).
3. **Completar:** `POST /v1/vaults/{v}/attachments/{a}/complete` →
   `Attachment`. Exige que haya llegado todo (`409` si no) y asigna la
   revisión: hasta entonces el adjunto no aparece en la sincronización.
4. **Bajar:** `GET /v1/vaults/{v}/attachments/{a}/content` →
   `application/octet-stream`. Acepta `Range`, así que una descarga cortada
   se puede reanudar.
5. **Borrar:** `DELETE /v1/vaults/{v}/attachments/{a}` → `204`. Deja un
   *tombstone* (`deleted_at`) en la sincronización y borra el archivo. Si en
   ese momento se está escribiendo un trozo, `409` (reintenta).

No se pueden añadir adjuntos a un elemento en la papelera (`409`). En una
bóveda borrada no se crean, suben ni completan adjuntos (`404`).

## 7. Límites

| Límite | Por defecto | Error |
|---|---|---|
| Cuerpo JSON | 4 MiB | 413 |
| `meta` de bóveda o proyecto | 64 KiB | 400 |
| `overview` | 64 KiB | 400 |
| `details` | 1 MiB | 400 |
| Versiones guardadas por elemento | 50 | se descartan las más viejas |
| Adjunto | 100 MiB | 400 |
| Trozo de subida | 8 MiB | 413 |
| Subidas sin completar por cuenta | 1 GiB | 409 |
| Adjuntos de la cuenta (`max_account_attachment_bytes`, `KLAV_MAX_ACCOUNT_ATTACHMENT_BYTES`) | 10 GiB | 403 `quota_exceeded` |
| Datos de la bóveda de la cuenta (`max_account_vault_bytes`, `KLAV_MAX_ACCOUNT_VAULT_BYTES`) | 1 GiB | 403 `quota_exceeded` |
| Elementos de la cuenta (`max_items_per_account`, `KLAV_MAX_ITEMS_PER_ACCOUNT`) | 100 000 | 403 `quota_exceeded` |
| Bóvedas de la cuenta (`max_vaults_per_account`, `KLAV_MAX_VAULTS_PER_ACCOUNT`) | 1 000 | 403 `quota_exceeded` |
| Peticiones por IP | 600/min, ráfaga 120 | 429 |
| Autenticación por IP | 30/min, ráfaga 10 | 429 |
| Autenticación por correo e IP | 10/min, ráfaga 5 | 429 |
| Peticiones por cuenta | 1200/min, ráfaga 300 | 429 |
| Invitaciones por IP (`invite/check` y fallos de invitación, §2.2) | 1/min, ráfaga 10 | 429 |
| Reautenticaciones para borrar la cuenta (`account/delete/start`) | 5 por cuenta y hora | 429 |
| Borrados de la cuenta pedidos | 3 por cuenta cada 7 días | 429 |

**Cuotas por cuenta** (ADR [0048](decisiones/0048-invite-beta-and-distribution.md)
§3). Cuentan todo lo de las bóvedas de las que la cuenta es dueña (paga la
dueña), y `0` es sin límite:

- **Adjuntos:** el tamaño declarado de cada adjunto no purgado: terminados,
  pendientes y los de elementos en la papelera. Se comprueba al declararlo
  (`POST …/attachments`); su tamaño queda fijo ahí. Una cuota distinta de `0`
  tiene que ser al menos `max_attachment_bytes`.
- **Datos de la bóveda:** `overview`, `details` y `wrapped_key` de cada
  elemento no purgado **y de sus versiones guardadas**, más el `meta` de cada
  bóveda y proyecto. Una versión nueva cuenta lo que de verdad añade: su
  tamaño, menos las versiones viejas que descarta (la anterior pasa a la
  historia y sigue contando).
- **Elementos:** los no purgados (la papelera cuenta).
- **Bóvedas:** las de la cuenta, también las borradas hasta que se purgan.

Cada escritura que suma a una cuenta comprueba su cuota dentro de su
transacción, bajo el candado de la cuenta dueña, así que dos escrituras a la
vez no caben las dos en el último hueco: crear una bóveda toma ese candado, y
también crear o cambiar un proyecto o el `meta` de una bóveda. Nunca se
rechaza una escritura que no hace crecer la cuenta, ni borrar, ni mover a la
papelera, ni leer: una cuenta por encima de una cuota que se bajó después lo
conserva todo y puede limpiar.

Todos se pueden cambiar en la configuración (ver
[`self-hosting.md`](self-hosting.md) §2), salvo los dos del borrado de la
cuenta (§2.4), que son fijos. Los límites por IP agrupan IPv6 por
`/64` y, detrás de un proxy, usan la cabecera de IP que se configure
(`self-hosting.md` §3.2).

## 8. Agentes

Un agente tiene su propia identidad y nunca conoce la contraseña ni el Secret
Key de la persona (diseño §5, ADR [0014](decisiones/0014-agentes-fase-4.md)).
Los formatos firmados están en la especificación §13.

### 8.1 Registro y aprobación

| Método y ruta | Quién | Cuerpo | Respuesta |
|---|---|---|---|
| `POST /v1/agents/register` | el agente, sin sesión | `{ id, email, name, public_identity, note?, hosted? }` (`hosted`: solo el proxy alojado, §8.15) | `202 { id, status: "pending", expires_at }` |
| `GET /v1/agents` | la persona | — | `{ agents: [AgentInfo] }` |
| `GET /v1/agents/{id}` | la persona | — | `AgentInfo` |
| `POST /v1/agents/{id}/grant` | la persona | `SignedGrant { payload, signature }` | `AgentInfo` (estado `active`) |
| `POST /v1/agents/{id}/deny` | la persona | — | `204` |
| `POST /v1/agents/{id}/revoke` | la persona | `{ revoked_at, signature }` | `AgentInfo` (estado `revoked`) |
| `POST /v1/agents/pause` | la persona | `{ state, at, until?, signature }` | `{ pauses: [AgentPause] }` |
| `POST /v1/agents/{id}/pause` | la persona | `{ state, at, until?, signature }` | `{ pauses: [AgentPause] }` |
| `PUT /v1/agent/identity-v2` | el agente, firmado (`pending` o `active`) | `{ public_identity_v2, signature }` | `204` |

- **El registro no revela cuentas.** Responde siempre `202` con la misma
  forma, exista o no el correo. Con un correo desconocido no se guarda nada.
  - Un `id` repetido devuelve `409`, sea cual sea el correo.
  - Hay como máximo 20 solicitudes pendientes por cuenta; las demás se
    descartan en silencio (el tope se cuenta e inserta en un solo paso).
  - `name` (1 a 64 caracteres) y `note` (hasta 500) no admiten caracteres de
    control, de formato (bidi, ancho cero) ni separadores de línea o párrafo
    (`400`). `name` tampoco puede ser `you`, en mayúsculas o minúsculas, que
    es como la bitácora llama a la persona (`400`, ADR 0033 §8.1); un agente
    registrado antes con ese nombre lo conserva.
  - Una solicitud pendiente caduca a la hora y pasa a `denied`.
  - Con el borrado de la cuenta pedido (§2.4), la solicitud se descarta en
    silencio, como un correo desconocido: `202`, nada guardado y sin aviso.
  - Usa el *rate limit* de autenticación por IP.
- `AgentInfo`:
  - `id`, `name`, `note?`, `public_identity` (tipo `0x05`) y `status`
    (`pending` · `active` · `denied` · `revoked`);
  - las fechas `created_at`, `expires_at`, `approved_at?`, `revoked_at?` y
    `last_seen_at?` (precisión de un minuto);
  - el `grant?` vigente;
  - `paused?`: `{ scope, since, until? }` si una pausa lo detiene ahora (la
    suya o la de todos; con las dos, la que dura más);
  - `public_identity_v2?` (1250 bytes) y `public_identity_v2_signature?` (64
    bytes): la identidad v2 del agente y su firma cruzada, cuando el agente
    ya la publicó (ADR [0057](decisiones/0057-post-quantum-cryptography.md),
    capa 07). Un servidor anterior no los manda.
- **Identidad v2 del agente** (ADR 0057 §3.3, capa 07; especificación
  §17.5). El agente deriva su identidad v2 de sus propias llaves (`kag1_` no
  cambia) y la publica con su firma cruzada, con su `agent_id` como sujeto,
  en `PUT /v1/agent/identity-v2`, firmada como cualquier petición del agente
  (§8.2). Es la única ruta, además de `me`, abierta a un agente `pending`,
  para que el primer grant ya pueda ir en v2; un agente en pausa también
  puede llamarla, y uno `denied` o `revoked` recibe `403`. El servidor
  comprueba lo mismo que con la de la cuenta (§2.3), con la identidad v1
  guardada del agente: `400` si no decodifica, si la mitad X-Wing no sirve,
  si la firma no tiene 64 bytes o no verifica con ese sujeto, o con un campo
  desconocido. Publicar la misma otra vez da `204`; otra distinta, con una
  ya guardada, es `409`, y nada la borra. No escribe evento: no cambia
  ningún acceso. El dispositivo de la persona la verifica con la identidad
  v1 que fijó para el agente (sus palabras, o la del grant que verificó)
  antes de sellarle nada, y si no verifica no le sella ninguna llave, ni en
  v2 ni en v1. Publicarla es de un solo sentido para esa llave `kag1_`: los
  dispositivos actualizados de la persona no le vuelven a sellar llaves en
  v1, aunque el servidor deje de listarla (especificación §17.10), así que
  devolver el agente a un binario anterior a la capa 07 pide una llave de
  agente nueva (registrarlo otra vez).
- **Grant** (especificación §13.4). El servidor comprueba:
  - la firma con la identidad de la cuenta;
  - que `version` sea la actual + 1 (si no, `409` con `current_version`);
  - que los proyectos existan, sean de bóvedas de las que la cuenta es
    miembro y traigan una `shared_key` de tipo `0x21`: en v1 (`0x01 ‖ 0x21`,
    82 bytes) o en v2 (`0x02 ‖ 0x21`, 1170 bytes, ADR 0057 capa 07); otra
    versión, otro tipo o la longitud de la otra versión dan `400`, y una
    `shared_key` v2 (también `0x23`) para un agente sin identidad v2
    guardada, también `400`; con el piso de la cuenta en `2` (§5.5), una
    `shared_key` v1, `0x21` o `0x23`, es `400` (lo comprueba bajo el candado
    de la cuenta, el mismo con el que se sube el piso);
  - que la política nombre bóvedas y proyectos solo por ID (`400` si no);
  - que el payload sea `v: 1`, o `v: 2` con sus reglas (especificación
    §13.4, `400` si no): un grant por elemento lleva `items` y ningún
    proyecto; cada elemento existe, no está en la papelera, está en el
    proyecto y la bóveda que dice, de las que la cuenta es miembro, y trae
    una `shared_key` de tipo `0x23` (v1, 82 bytes, o v2, 1170 bytes, con las
    mismas reglas que `0x21`); los perfiles y las reglas de `proxy`
    solo nombran elementos del grant; y con `proxy`, `reveal`, `inject` y
    `fill` siempre en `deny`. Un `v` desconocido da `400`.

  Guarda el payload byte por byte. Un agente `denied` o `revoked` no puede
  recibir grants (`409`): tiene que registrarse otra vez.
- **Revocación** (especificación §13.6): la firma de la cuenta sobre
  `revoked_at`, que no puede alejarse más de 5 minutos del reloj del
  servidor. Solo se revocan agentes `active` (`409` si no; un registro
  pendiente se deniega). Desde ese momento:
  - toda petición firmada del agente recibe `403`, salvo `GET /v1/agent/me`,
    que le dice que fue revocado;
  - sus solicitudes pendientes pasan a `denied`;
  - queda el evento `agent.revoked` con la firma.
- **Pausa** ([ADR 0033](decisiones/0033-agentes-desde-la-app-de-mac.md) §7,
  especificación §13.9): detiene a todos los agentes (`/v1/agents/pause`) o
  a uno (`/v1/agents/{id}/pause`) sin tocar su grant, sus llaves, sus
  solicitudes ni sus tareas. Una sola ruta por alcance: `state` es `pause`
  o `resume`.
  - `at` es la hora de la decisión (milisegundos Unix) y `until` el fin de
    la pausa (`0` o ausente: hasta que la persona reanude). La firma de la
    cuenta cubre el alcance, el estado, `at` y `until`.
  - El servidor exige que `at` esté a ±5 minutos de su reloj, que una
    reanudación no traiga `until`, que el `until` de una pausa sea
    posterior a `at` y a ahora (`400` si no), y que `at` sea **mayor** que
    el de la última decisión del mismo alcance (`409` si no): una
    reanudación vieja no se puede repetir. Ese `409` trae `last_at`, el
    `at` de esa última decisión: el dispositivo que pausó mientras otro,
    con el reloj adelantado, decidía después, vuelve a firmar la pausa en
    `last_at + 1` si cae dentro de los ±5 minutos (nunca una reanudación:
    fechada después de la pausa de otro, la levantaría).
  - Un servidor anterior a las pausas no tiene estas rutas: responde `405`
    a la de todos (la lee como `/v1/agents/{id}` con el ID `pause`, que
    solo tiene `GET`) y `404` a la de uno. El cliente lo dice: «this
    server does not support pausing agents: update it».
  - Se pausan agentes `pending` o `active`; uno `denied` o `revoked` da
    `409`.
  - Reanudar un alcance que no estaba en pausa se acepta (mueve su reloj y
    queda en la bitácora). Reanudar a todos no levanta las pausas de un
    agente.
  - Guarda la última decisión de cada alcance y escribe el evento
    `agents.paused` o `agents.resumed` en la misma transacción, con el
    cerrojo de la cuenta. Responde con las pausas en vigor de la cuenta
    (`AgentPause`: `agent_id?` (ninguno: todos), `at`, `until`, `signature`),
    las mismas que da `GET /v1/sync`.
  - Mientras dure, toda petición firmada del agente recibe `403`
    `agents_paused`, salvo `GET /v1/agent/me`, que dice desde cuándo y hasta
    cuándo. El servidor vuelve a mirarla con el cerrojo de la cuenta al
    escribir el evento de un uso permitido: una petición en vuelo cuando
    llega la pausa también recibe `403`, y si gastaba una aprobación de un
    solo uso, la aprobación vuelve a quedar sin usar. Si la pausa llega
    después del evento y antes de la escritura que lo sigue (§8.2), la
    escritura recibe el `403` y no se hace, pero el evento ya está en la
    bitácora y la aprobación queda gastada. El cierre de un cambio de
    contraseña es la excepción: se escribe igual (§8.2).
  - Una pausa con `until` termina sola, sin otra firma.

### 8.2 Peticiones del agente

Toda ruta bajo `/v1/agent/` exige estas cabeceras (especificación §13.3):

| Cabecera | Valor |
|---|---|
| `Klav-Agent` | ID del agente |
| `Klav-Timestamp` | hora del agente, milisegundos Unix |
| `Klav-Nonce` | 16 bytes aleatorios, base64url |
| `Klav-Signature` | firma Ed25519, base64url |

El servidor responde `401` en estos casos:

- la firma no verifica;
- la hora se aleja más de 5 minutos;
- el nonce se repite (el servidor los recuerda 10 minutos y 1 segundo, más
  que la ventana de la hora);
- el agente no existe.

La ruta firmada es la que envió el cliente: un proxy inverso no debe
reescribirla ([`self-hosting.md`](self-hosting.md) §3). Cada agente tiene su
propio *rate limit*, con los valores del límite por cuenta. Se aplica después
de guardar el nonce. Si ese límite devuelve `429`, la petición ya gastó su
nonce y no se puede repetir más tarde.

El límite por IP se aplica antes de autenticar la petición. El servidor
devuelve la ficha solo si el agente del proxy alojado supera las comprobaciones
de firma, nonce y límite individual, está activo y sin pausa y su cuenta
tiene el proxy habilitado y no está pendiente de borrado. El registro de
agentes siempre consume la ficha.

| Método y ruta | Respuesta |
|---|---|
| `GET /v1/agent/me` | `{ id, name, status, lapsed?, account_id, account_public_identity, grant?, paused?, account_delete_at?, gone_issuers?, gone_bridges?, paused_bridges?, gone_callers?, paused_callers?, mcp_gateway?, proxy_tunnels?, pg_guard?, sandbox_secret_requests?, private_bridges?, hosted_proxy?, formats? }` (`proxy_tunnels`: §8.16; `pg_guard`: §8.17; `sandbox_secret_requests`: §8.12; `hosted_proxy`: §8.15; `private_bridges`, `gone_bridges` y `paused_bridges`: §8.18; `gone_callers` y `paused_callers`: §8.19; `formats`: abajo) |
| `PUT /v1/agent/identity-v2` | `204` (§8.1) |

`formats` (ADR 0057, capas 07 y 08) es `{ identity_v2,
account_public_identity_v2?, account_public_identity_v2_signature?,
oldest_device_format_version }`: si el servidor guarda la identidad v2 del
agente; la identidad v2 de la cuenta y su firma cruzada, cuando un
dispositivo la publicó (§2.3); y la versión de formato más baja de los
dispositivos activos de la cuenta (`1` si falta). El agente verifica la
identidad v2 de la cuenta con la identidad de la cuenta que fijó, nunca la
usa sin verificar, y sella una propuesta (`0x25`, §8.12) o una sentencia
(`0x29`, §8.17) en v2 solo si verifica y esa versión es `2` o más. Un servidor anterior no lo manda, y un agente nunca
le publica nada; uno actual que dice `false` la recibe del agente en ese
momento, sin que falle `me` si no puede. Solo lo recibe un agente
`pending` o `active`: uno `denied` o `revoked` no puede publicar su
identidad (`403`) ni sellar nada para la cuenta, y su `me` no lo lleva. Las
llaves del grant (`0x21`, `0x23`) llegan en v1 o en v2, y el agente las
abre según su encabezado.

Un agente pendiente, denegado o revocado solo puede consultar `me`, para
saber en qué estado está; uno pendiente también puede publicar su identidad
v2 (§8.1). Una solicitud pendiente que caducó sale como
`denied` con `lapsed: true`: nadie la aprobó ni la denegó, y el agente
puede pedir otra (ADR 0033 E2.2). El campo solo aparece cuando es `true`;
un servidor anterior no lo manda. El resto de rutas responde `403` si el agente no
está `active`: la revocación tiene efecto en la petición siguiente. Una
petición que ya pasó esa comprobación y llega a registrar su evento después
de la revocación también recibe `403` `forbidden`: el servidor vuelve a
mirar el estado del agente con el cerrojo de la cuenta al registrar el
evento (con cualquier resultado: permitido, denegado o `ask`), el mismo
cerrojo que toma la revocación, así que la bitácora no muestra ninguna
petición del agente detrás de `agent.revoked`, y lo que la ruta escribe en
la transacción del evento se deshace con él. Si la petición gastaba una
aprobación de un solo uso, la aprobación vuelve a quedar sin usar, como en
una pausa (§8.1), y lo mismo si la persona pidió borrar la cuenta mientras
la petición esperaba (`403` `account_deleting`). Una consulta previa
(`POST /v1/agent/approvals`) solo mira la aprobación, sin gastarla, así que
no devuelve ninguna. Crear, editar o mandar a la
papelera un elemento, y empezar o cerrar un cambio de contraseña, escriben
después de registrar su evento y fuera de su transacción; esa escritura
vuelve a tomar el cerrojo de la cuenta y a mirar el estado del agente, así
que si la revocación llega entre el evento y la escritura, la escritura
recibe el mismo `403` `forbidden` y no se hace. Las escrituras de un
elemento y el inicio de un cambio de contraseña miran además, en el mismo
orden que al registrar el evento, el borrado pedido y la pausa: si llegan
entre el evento y la escritura, la escritura recibe `403`
`account_deleting` o `agents_paused` y no se hace. En los dos casos, el
evento `allow` sí queda, sin su escritura (antes de `agent.revoked` si fue
una revocación), como ya puede quedar el de una escritura que después
recibe `409`, y la aprobación de un solo uso que gastó queda gastada: el
evento la nombra.

El cierre de un cambio de contraseña (`rotate_confirm`, `rotate_cancel`)
no se detiene por una pausa ni por un borrado pedido que lleguen entre el
evento y la escritura: el evento está en la bitácora y, con un cliente
anterior, `klavd` ya aplicó el paso en el elemento antes de mandarlo aquí,
así que el servidor cierra el cambio. Un cliente actual manda el paso aquí
primero y a `klavd` solo después (§8.6). Solo la revocación lo detiene.
Entonces el evento queda y el cambio sigue `started`. Con un cliente
actual, la contraseña sigue pendiente en el elemento y la persona lo cierra
desde su ficha. Con uno anterior ya no hay nada pendiente en él, así que la
persona no puede cerrarlo; como la revocación terminó las tareas del
agente, el servidor lo marca `abandoned` en el siguiente inicio de un
cambio de ese elemento.

Un agente `active` en pausa recibe `403` `agents_paused` en todas las
rutas salvo `me`, también al cerrar un cambio de contraseña (§8.1), y `me` trae
`paused: { scope, since, until? }`. Si la persona pidió borrar la cuenta,
todos sus agentes reciben `403` `account_deleting` con `delete_at` (§2.4),
antes que la pausa, y `me` trae `account_delete_at`. Cuando la cuenta ya se
borró, el agente recibe `401`, como uno que el servidor no conoce.

### 8.3 Uso de la bóveda por un agente

El servidor evalúa la política firmada del grant en cada ruta (ADR
[0014](decisiones/0014-agentes-fase-4.md) §4). No puede leer etiquetas ni
URLs, así que el agente declara las del elemento en `claims`
(`{ tags, domain?, method?, path? }`). Su runtime vuelve a evaluar la política con los datos
descifrados. Toda acción exige un `reason` no vacío, de 500 caracteres como
máximo y sin caracteres de control, de formato (bidi, ancho cero) ni
separadores de línea o párrafo. Los `claims` también se acotan (`400`):

- `domain` es un nombre de host tal como lo compara la política: en
  minúsculas, sin esquema, puerto ni punto final (`github.com`, no
  `GitHub.com.` ni `https://github.com`);
- `tags`: como mucho 64, cada una no vacía, de hasta 128 caracteres y sin
  esos caracteres;
- `method` y `path`, solo con `proxy`: en cualquier otro permiso y en
  cualquier ruta de agente (`access`, crear, editar, papelera, aprobaciones,
  cambios de contraseña) dan `400` antes de evaluar, guardar o registrar
  nada. El método son de 1 a 16 letras `A`–`Z`. La ruta es la de la petición
  que arma el proxy, sin consulta, escrita de **una sola manera**
  (especificación §13.4): ASCII visible tal cual, solo `%20`, `%3F` y `%23`
  escapados (hexadecimal mayúscula), sin `;`, `\`, segmentos vacíos, `.` ni
  `..`, hasta 2048 bytes. Cualquier otra forma da `400`: no se normaliza.
  Un cliente que escapa él mismo caracteres reservados dentro de un segmento
  (`%2C`, `%3A`, `%40`, `%2F` dentro de un ID, como `PathEscape` de Go o
  `encodeURIComponent` de JavaScript) queda rechazado a propósito.
  Además, el servidor rechaza con `400` una ruta con `"`, aunque la
  especificación la dé por canónica: la clave de la aprobación es JSON, donde
  cada `"` ocupa dos bytes, y en Postgres una ruta larga llena de ellas pasaba
  del límite del índice de aprobaciones (2704 bytes) y daba `500`. Los
  prefijos firmados no cambian: un prefijo con `"` sigue siendo válido, pero
  ninguna llamada bajo él pasa.

**`proxy`** ([ADR 0036](decisiones/0036-sandboxes-de-agentes.md) §2): el
proxy de credenciales pide un elemento por cada petición que inyecta, con
`claims.domain`, `claims.method` y `claims.path` obligatorios (`400` sin
ellos) y sin `include_attachments` (`400`). Solo llega a los elementos de su
grant por elemento, en el proyecto y la bóveda que el grant dice (`404` para
cualquier otro, también si el elemento se movió o está en la papelera); esos
elementos no se listan en `GET /v1/agent/items` ni se alcanzan con otro
permiso (`404`). La política decide con el elemento, el host, el método y la
ruta: una regla de `proxy` solo cubre los elementos que nombra, y
`CONNECT` y `TRACE` se deniegan siempre. Las rutas se comparan byte a byte,
distinguiendo mayúsculas; un `deny` bajo un `allow` amplio vale lo que valga
el enrutado del proveedor. Una aprobación de `proxy` vale para el mismo
método y la misma ruta, además del elemento y el host. El evento
`agent.access` lleva `method` y `path`, sin redactar: un token dentro de la
ruta quedaría en la bitácora, así que un perfil para una API que pone
credenciales en la ruta no está soportado.

Los elementos de una bóveda borrada no existen para el agente (no se listan,
`404` al usarlos) hasta que la persona la restaure. Una política vencida
deniega todo, también `passkey` y `rotate` dentro de una tarea.

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/agent/items` | — | `{ grant_version, projects: [ { vault_id, project_id, project_version, project_meta, items: [Item sin details], attachments?: [Attachment] } ] }` |
| `POST /v1/agent/access` | `{ item_id, permission, reason, claims?, approval_id?, task_id?, include_attachments?, sandbox? }` | `200 { item, attachments?, approval_id?, person_version?, sole_author? }` con `details` · `202` pendiente |
| `POST /v1/agent/items` | `{ vault_id, item: CreateItem, reason, claims?, approval_id?, task_id? }` | `201 Item` con `approval_id?` · `202` |
| `PUT /v1/agent/items/{id}` | `{ item: UpdateItem, reason, claims?, approval_id?, task_id? }` | `200 Item` con `approval_id?` · `202` · `409` versión vieja o `project_version` vieja |
| `POST /v1/agent/items/{id}/trash` | `{ reason, claims?, approval_id?, task_id? }` | `200 { approval_id? }` · `202` |
| `POST /v1/agent/approvals` | `{ permission, vault_id, project_id, item_id?, reason, claims?, task_id? }` | `200 { approval_id?, task_id? }` · `202` pendiente · `403` |
| `GET /v1/agent/approvals/{id}?wait=N` | — | `ApprovalInfo` (con `wait`, *long-poll*) |
| `PUT /v1/agent/approvals/{id}/sealed` | el blob sellado, en bruto | `204` · `400` · `404` · `409` (§8.17) |

- **`person_version`** (ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §7): si un agente escribió la versión actual
  (`item.author_agent_id`), `access` manda también `{ version, wrapped_key,
  overview }` de la última versión que escribió la persona. El runtime la
  abre con su llave de proyecto (la versión va en el AAD) y solo rellena en
  los hosts de esas URLs: un host que añadió un agente queda fuera hasta que
  la persona lo confirma. Sin `person_version` (lo creó un agente), ningún
  host está confirmado.
- **`sole_author`** (ADR 0030 §7, excepción del alta de ADR 0022 §7):
  `true` si el agente que pide escribió la versión actual y todas las
  guardadas, la persona ninguna, y no falta ninguna del historial. Solo
  entonces su runtime rellena en los hosts de las URLs del elemento que
  creó. Si falta, vale `false`.
- **`items`** solo lista los proyectos del grant cuyo `list` sale `allow`
  para alguna combinación de etiquetas (`evaluate_upper_bound`). Nunca
  incluye `details`: los secretos solo llegan por `access`, de uno en uno.
  Cada proyecto trae su versión actual (`project_version`) y sus metadatos
  sellados con su llave actual (`project_meta`, tipo `0x13`), para que el
  runtime sepa si su llave es la vigente (§4.4).
- **`access`** acepta `list` (solo metadatos: la respuesta no trae
  `details`), `fill`, `inject`, `totp`, `reveal` y `update` (para leer el
  elemento antes de escribir la versión siguiente). Las escrituras usan sus
  propias rutas con `create`, `update` y `delete`.
- **Adjuntos** (ADR [0016](decisiones/0016-adjuntos-para-agentes.md)): con
  `inject` e `include_attachments: true`, un `200` trae también
  `attachments: [{ attachment, content }]`, todos los adjuntos completados
  del elemento con su llave envuelta y su *ciphertext* en base64. Es la
  misma decisión que la del elemento. Con otro permiso, `400`; más de
  16 MiB en total, `400`. El evento `agent.access` lista en `attachments`
  los que entregó.
- **Respuestas de la política:**
  - `deny`: `403` con el motivo, por ejemplo "the policy denies `reveal` here".
  - Un elemento o proyecto fuera del grant: `404`.
  - `ask`: `202 { pending_approval_id, expires_at }`. El agente repite la
    petición cuando la persona decide, con `approval_id` o sin él (§8.4).
- **Mismo destino** (ADR [0015](decisiones/0015-aprobaciones-reutilizables-y-espera.md)):
  mismo agente y versión del grant, mismo permiso, bóveda, proyecto y
  elemento, y mismo `claims.domain`; para `proxy`, también el método y la
  ruta (sin la consulta), y el `sandbox` cuando la petición lo nombra
  (§8.8): la aprobación de un sandbox no sirve a otro ni a una llamada sin
  sandbox. Con la pasarela MCP, también la herramienta, el resumen de sus
  argumentos y el cliente local (§8.13). El motivo y las etiquetas no cuentan.
- **Con `ask` y sin `approval_id`**, el servidor prueba en este orden:
  1. una tarea vigente que cubre la acción (§8.5): pasa;
  1. un arrendamiento vigente con el mismo destino: pasa;
  1. una aprobación de un solo uso sin gastar, con el mismo destino y
     decidida hace menos de 10 minutos: la gasta y pasa. Nunca una ligada a
     una tarea por «Añadir a la tarea» (§8.4): esa solo pasa nombrada;
  1. la solicitud pendiente con el mismo destino: devuelve **su** ID (`202`),
     sin crear otra;
  1. si no hay nada, crea una solicitud nueva.

  Dos peticiones simultáneas con el mismo destino reciben la misma
  solicitud, y una aprobación de un solo uso deja pasar solo a una.
- **Un `approval_id`** sirve si:
  - es de ese agente (si no, `404`);
  - el grant no cambió desde entonces (`409`);
  - es para el mismo destino (`400`);
  - está aprobado (`409` si sigue pendiente o venció; `403` si la persona lo
    denegó);
  - no ha vencido su arrendamiento, o era de un solo uso, no se ha usado y
    se decidió hace menos de 10 minutos (`409`).
- Cada agente puede tener como máximo 10 solicitudes pendientes; las demás
  reciben `429`. Un reintento que reutiliza su pendiente no cuenta.
- La bitácora registra cada petición: `ask` con el ID de la solicitud
  (nueva o reutilizada) y `allow` con el ID de la aprobación que la dejó
  pasar.
- **`approval_id` en la respuesta** (ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §3):
  `200`/`201` de `access`, de crear, editar y mandar a la papelera llevan
  `approval_id` cuando una aprobación dejó pasar la petición (la nombrada o
  una reutilizada). El runtime del agente, si su política local dice `ask`,
  pide esa aprobación y verifica la firma de la cuenta antes de usar la
  respuesta; sin aprobación válida ni tarea verificada que cubra la acción,
  la trata como un fallo de seguridad. La papelera de agentes responde
  `200 {}` (antes `204`).
- **`POST /v1/agent/approvals`, preguntar antes de escribir** (ADR [0030](decisiones/0030-ronda-de-seguridad-2026-11.md) §3, riesgo residual 35):
  el runtime pide así la aprobación de una escritura **antes** de mandar su
  cuerpo, cuando su política local dice `ask` y ninguna tarea que verificó
  la cubre. Solo acepta `create` (sin `item_id`), `update` y `delete` (con
  `item_id`, del proyecto indicado); otro permiso, `400`. El servidor hace
  las mismas comprobaciones que la escritura, **sin gastar nada**:
  - `202 { pending_approval_id, expires_at }`: la solicitud de la persona
    (nueva, o la pendiente con el mismo destino);
  - `200 { approval_id }`: un arrendamiento vigente, o una aprobación de un
    solo uso sin gastar, con el mismo destino. No la gasta: la gasta la
    escritura que la nombra;
  - `200 { task_id }`: una tarea vigente que cubre la escritura;
  - `200 {}`: la política del servidor la deja pasar;
  - `403`: la política la niega.

  El runtime verifica la firma de la cuenta y que la aprobación sea para
  esa misma escritura antes de mandar el cuerpo con su `approval_id`. Si el
  servidor dice que no hace falta aprobación (`200 {}`, o una tarea que el
  runtime no puede verificar), no le cree: no manda nada y lo trata como un
  fallo de seguridad. Se registra como `agent.ask` con su cuerpo (como
  `access`, hasta 16 KiB): `ask` con el ID de la solicitud, `allow` si algo
  ya la cubre (sin que eso sea un uso) o `deny`.
- **`GET /v1/agent/approvals/{id}?wait=N`** espera hasta `N` segundos (30
  como máximo) mientras la solicitud siga pendiente. Responde en cuanto la
  persona decide, cuando la solicitud vence (`expired`) o al acabarse `N`.
  Sin `wait`, responde al momento.

- **`passkey` y `rotate`** (ADR [0021](decisiones/0021-solicitudes-de-tarea.md) §5): solo
  pasan dentro de una tarea vigente que los cubre; fuera, `403` con la
  indicación de pedir una tarea (`request_task`). Se usan a través de
  `klavd`, nunca entregando el elemento al agente:
  - **`passkey`** ([ADR 0020](decisiones/0020-passkeys.md) §9, paso 1):
    `claims.domain` es obligatorio (`400` sin él) y es el host de la pestaña
    de la persona, ya en forma normal: en minúsculas, sin esquema, puerto ni
    punto final (`400` si no lo está). El servidor lo registra tal como se
    firmó, porque el verificador de la bitácora lo compara con la firma.
    Si la tarea cubre el elemento con `passkey` en ese host,
    el servidor registra el uso (`agent.access`, con la tarea) **antes** de
    responder `200` con `PasskeyAccess { task_id, item_id, domain }`, sin
    el elemento. El agente entrega esa petición firmada a `klavd`
    (`agent_passkey_arm`, [`klavd.md`](klavd.md) §3), que la vuelve a
    comprobar.
  - **`rotate`**: `access` responde `400`; va por `/v1/agent/rotations`
    (§8.6).

### 8.4 Aprobaciones (la persona)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/approvals` | — | `{ approvals: [ApprovalInfo] }` (las 100 más recientes) |
| `GET /v1/approvals/{id}` | — | `ApprovalInfo` |
| `POST /v1/approvals/{id}/decide` | `{ approve, lease_until, decided_at, signature, task_id? }` | `ApprovalInfo` |

- **`ApprovalInfo`:**
  - `id`, `agent_id` y `status` (`pending` · `approved` · `denied` · `expired`);
  - `request`: bytes JSON de `ApprovalRequest`, que el servidor construye al
    crear la solicitud;
  - `created_at`, `expires_at` (10 minutos después), `decided_at?`,
    `lease_until?`, `signature?` y `used_at?` (cuándo se gastó una
    aprobación de un solo uso);
  - `sealed_blob?`: solo en las rutas de la persona, solo mientras está
    pendiente y solo si el agente subió el blob sellado que esa solicitud
    espera (§8.17). Una solicitud que espera un blob no aparece en
    `GET /v1/approvals`, y `GET` y `decide` responden `404`, hasta que
    llega.
- **`ApprovalRequest`:** `{ v, approval_id, agent_id, agent_name, permission,
  vault_id, project_id, item_id?, reason, claims, grant_version, requested_at }`.
- **`task_id`** («Añadir a la tarea», ADR [0021](decisiones/0021-solicitudes-de-tarea.md) §6): la tarea vigente
  del agente que la persona acaba de revisar para cubrir esta petición. No
  va firmado (lo firmado es la revisión de la tarea). El servidor exige que
  sea una aprobación (`approve`) y que esa tarea la cubra (`400` si no), y
  la liga a ella: nunca la reutiliza sin su ID, por su ID solo pasa
  mientras la tarea siga vigente (`409` después), y el evento
  `approval.decided` lleva el `task_id`.
- **La decisión va firmada** por la identidad de la cuenta sobre esos bytes
  exactos (especificación §13.5). El servidor la rechaza (`400`) si:
  - la firma no verifica;
  - `decided_at` se aleja más de 5 minutos;
  - `lease_until` no es `0` ni está entre `decided_at` y 24 horas después;
  - hay arrendamiento en una negativa.
- Si el agente ya no está activo o su grant cambió, la solicitud pasa a
  `expired` (`409`). Un grant nuevo también vence las pendientes.

### 8.5 Solicitudes de tarea

ADR [0021](decisiones/0021-solicitudes-de-tarea.md): el agente pide de una vez los elementos y permisos de un trabajo, la persona aprueba una sola tarjeta y el agente usa ese conjunto de destinos hasta que la tarea vence. Formatos y firmas en la especificación §13.8.

**El agente** (peticiones firmadas, §8.2):

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /v1/agent/tasks` | `TaskRequest` `{ v: 1, task, reason, duration_secs, access: [{ vault_id, project_id, item_id, permissions, domain? }] }` | `202 { pending_task_id, expires_at }` · `400` · `429` |
| `GET /v1/agent/tasks` | — | `{ tasks: [TaskInfo] }` (las suyas, 100 más recientes) |
| `GET /v1/agent/tasks/{id}?wait=N` | — | `TaskInfo` (con `wait`, *long-poll* de hasta 30 s, como §8.3) |
| `POST /v1/agent/tasks/{id}/end` | `{ reason }` | `TaskInfo` · `409` si ya no está pendiente ni vigente |

- El servidor guarda **los bytes exactos del cuerpo** como solicitud (los mismos que firmó el agente) y genera el ID.
- `400` si la solicitud no cumple los límites (1–50 accesos, de 5 min a 24 h, `task` de hasta 120 caracteres, `reason` de hasta 500), si pide `reveal`, `delete`, `list` o `create`, si repite un elemento o si un elemento no está en los proyectos del grant.
- `429` con 5 solicitudes pendientes o 10 tareas vigentes del agente.
- La persona tiene 10 minutos para decidir; después, `expired`.
- Con APNs, cada solicitud nueva avisa a los teléfonos de la cuenta con `type: "task"` y el ID de la tarea, sin título, motivo ni nombre del agente (§3).

**La persona:**

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/tasks` | — | `{ tasks: [TaskInfo] }` (las 100 más recientes) |
| `POST /v1/tasks` | `{ task_id, agent_id, decision, decided_at, signature }` | `201 TaskInfo` (tarea ofrecida) |
| `GET /v1/tasks/{id}` | — | `TaskInfo` |
| `POST /v1/tasks/{id}/decide` | `{ approve, decision, decided_at, signature }` | `TaskInfo` |
| `POST /v1/tasks/{id}/end` | `{ ended_at, signature }` | `TaskInfo` |

- **`TaskInfo`:** `id`, `agent_id`, `agent_name`, `status` (`pending` · `approved` · `denied` · `expired` · `ended`), `request` (bytes de la solicitud), `created_at`, `decide_by`, `decided_at?`, `decision?` y `signature?` (la decisión vigente y su firma), `revision` (0 mientras está pendiente), `expires_at?`, `ended_at?` y `ended_by?` (`person` · `agent` · `expiry` · `revocation`).
- **`decide`** sobre una pendiente: la primera decisión (`revision = 1`) o la negativa. Sobre una vigente: «Añadir a la tarea», que solo acepta la revisión siguiente (`409` si no), con el mismo `expires_at_ms` y sin quitar nada (`400`). El servidor rechaza (`400`) una firma que no verifica, un `decided_at` a más de 5 minutos, una decisión para otra tarea o agente, un elemento que no se pidió, un permiso que no pidió el agente ni añadió Klav, y un vencimiento posterior a lo pedido. `409` si el agente ya no está activo o ya tiene 10 tareas vigentes.
- **`end`** va firmado por la cuenta (`klav/v1/sig/task-end`) y solo termina una tarea vigente.
- **`POST /v1/tasks`** crea una **tarea ofrecida** (ADR 0022 §6): la persona la propone sin que el agente la pida, por ejemplo «arreglar mis contraseñas repetidas».
  - El cliente genera `task_id` y firma la decisión con la solicitud vacía. La decisión lleva `offer: { task, reason }`, con el título y el motivo de la persona, y dura hasta 24 h (especificación §13.8).
  - El servidor la guarda ya aprobada, con `request` vacío, y registra `task.decided` (`approve`) con la firma y `task_request` vacío. El agente la ve en `GET /v1/agent/tasks` (MCP `list_tasks`), con `offered: true` y el motivo de la persona.
  - `400` por una firma que no verifica, un `decided_at` a más de 5 minutos, una decisión sin `offer`, de otra tarea o de otro agente, o un elemento que no está vivo en los proyectos del grant.
  - `404` si el agente no es de la cuenta. `409` si el agente no está activo o no tiene grant, si ya tiene 10 tareas vigentes o si el `task_id` ya existe.
  - «Añadir a la tarea» funciona igual que en las demás tareas, y cada revisión conserva el mismo `offer`.
- **`rotate`** exige al menos un host aprobado en el elemento (`400` si no; T99).
- Al aprobar, el servidor guarda una fila por `(elemento, permiso)` en `task_targets`, con el destino del ADR 0015 sin dominio ni versión del grant y la lista de hosts aprobados.

**En cada uso** (§8.3), una tarea cubre la acción si está aprobada, antes de `expires_at`, sin terminar, con el agente vigente, y su decisión firmada incluye el elemento y el permiso; para `fill`, `passkey` y `rotate`, además, el `claims.domain` es uno de los hosts aprobados o un subdominio. Sin hosts aprobados, la tarea no cubre esos permisos (ADR 0030 §6), y el servidor rechaza al decidir una tarea que los lleve con la lista vacía (`400`). Las peticiones aceptan `task_id`: con él, solo cuenta esa tarea. La tarea **no** amplía la política: con `deny` sigue siendo `deny`, y cada uso evalúa el grant actual. Un grant nuevo no termina las tareas; la revocación sí, y deniega las pendientes. Una tarea vencida pasa a `ended` (`expiry`) la primera vez que el servidor la ve, en una consulta o en la limpieza periódica.

### 8.6 Cambio asistido de contraseñas

ADR [0022](decisiones/0022-generador-historial-y-cambio-asistido.md) §5. Esta es la mitad del servidor. `klavd` genera la contraseña nueva, la guarda como pendiente en el registro sellado del elemento y rellena el formulario: por estas rutas no pasa ningún valor. Cada paso es una petición firmada del agente (§8.2) que pasa por la misma evaluación que un uso (§8.3) con el permiso `rotate`.

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /v1/agent/rotations` | `{ item_id, reason, claims: { domain }, task_id? }` | `201 { rotation: RotationInfo, task: TaskInfo }` |
| `POST /v1/agent/rotations/{id}/confirm` | `{ item_id, reason }` | `RotationInfo` |
| `POST /v1/agent/rotations/{id}/cancel` | `{ item_id, reason }` | `RotationInfo` |
| `POST /v1/rotations/{id}/confirm` | — (sesión de la persona) | `RotationInfo` |
| `POST /v1/rotations/{id}/cancel` | — (sesión de la persona) | `RotationInfo` |

- **`RotationInfo`:** `id` (el `pending_id` del agente), `task_id`, `vault_id`, `project_id`, `item_id`, `host`, `status` (`started` · `confirmed` · `cancelled` · `abandoned`), `started_at` y `finished_at?`.
- **Empezar** (`rotate_password`):
  - `claims.domain` es obligatorio (`400`): es el host de la página de cambio.
  - Hace falta una tarea vigente que cubra `rotate` en ese elemento y ese host. Si no la hay, `403` y un evento `deny`; nunca pasa a `ask`. El permiso no existe fuera de una tarea, y `access` responde `400` a `rotate`.
  - Solo un cambio por elemento a la vez (`409`, con el ID del que está en curso).
  - La respuesta incluye la tarea con su decisión firmada, para que `klavd` la verifique antes de rellenar.
- **Confirmar o cancelar** (`rotate_confirm` y `rotate_cancel`):
  - Solo el agente que empezó el cambio puede cerrarlo (`404` para los demás). El `item_id` debe ser el del cambio (`400`).
  - Se vuelve a comprobar la misma tarea con el host guardado: si terminó o venció, `403` y un evento `deny`.
  - Un cambio ya cerrado responde `409`.
- **La persona cierra el cambio** (`/v1/rotations/{id}/confirm` o `/cancel`, con su sesión): su `klavd` lo manda cuando ella decide en la tarjeta «Cambio pendiente» («Usar la nueva» confirma, «Mantener la actual» cancela). Solo en un cambio `started` de su cuenta (`404` si no es suyo, `409` si ya está cerrado). Deja `rotate.confirmed` o `rotate.cancelled` con `actor: person`, su `device_id`, el agente, la tarea, el elemento y el host; sin `permission` ni petición firmada. Después, el cierre del agente responde `409` y no deja evento.
- **Un cambio que se queda en `started`** cuando su tarea termina pasa a `abandoned` la próxima vez que empieza un cambio de ese elemento. La contraseña pendiente sigue en el elemento y la resuelve la persona en su ficha (T100).
- **En la bitácora** (§9): `rotate.started`, `rotate.confirmed` y `rotate.cancelled`. Los del agente llevan `permission: rotate`, el `item_id`, el host en `domain`, el `task_id` y la petición firmada. Los de la persona (su cierre desde la tarjeta) llevan su `device_id`, el agente, el `item_id`, el host y el `task_id`, sin `permission` ni petición. Nunca llevan valores.
- **Del lado de `klavd`** ([`klavd.md`](klavd.md) §3, «Cambio asistido de contraseña»): el agente le da la misma petición firmada (`AgentRequestProof`) con `agent_rotate_begin`, `agent_rotate_confirm` o `agent_rotate_cancel`. `klavd` la verifica por su cuenta, junto con la decisión de la tarea, antes de tocar el elemento o la página.
  - **Empezar:** primero el servidor y después `klavd` (en el SDK, `Agent::call_proved` devuelve la respuesta y la prueba): `klavd` rellena con la tarea que devolvió el servidor.
  - **Confirmar o cancelar:** tres llamadas.
    1. El agente le pregunta a `klavd` si la contraseña pendiente del elemento es la de este cambio (`agent_rotate_pending`, solo lectura), con una petición firmada propia para `POST /v1/agent/rotations/{id}/pending`, una ruta que este servidor no tiene. Si no lo es (la persona ya decidió desde la ficha, un cliente anterior ya lo aplicó, o `klavd` nunca la guardó), no se manda nada al servidor. La excepción es el `cancel` que el propio runtime manda cuando `klavd` no rellenó: el servidor lo cierra igual.
    2. El servidor registra el paso (en el SDK, `Agent::sign_post` y `Agent::send_proved`). Si lo rechaza (pausa, revocación, borrado pedido, firma vieja), en el elemento no cambia nada: la ficha y un reintento siguen sirviendo. Su `409` «already confirmed» (o «cancelled») para el mismo paso quiere decir que una llamada anterior ya lo registró: el agente sigue al paso 3. Un `409` con el otro resultado detiene todo, sin tocar el elemento.
    3. `klavd` aplica el paso con la misma petición firmada. Si falla (bloqueado, detenido) o su respuesta se pierde, el elemento y la bitácora pueden no coincidir hasta que se aplique: el agente lo dice, y lo termina reintentando el mismo paso (que responde «no pendiente» si `klavd` ya lo había aplicado) o la persona desde la ficha. Mientras el elemento tenga la pendiente de un cambio de la tarea, `klavd` rechaza empezar otro en él con la misma tarea, y el runtime cancela el nuevo en el acto: la bitácora muestra un par `rotate.started` y `rotate.cancelled` de ese cambio rechazado, que nunca tocó el elemento.
    - Un SDK anterior manda primero a `klavd` y después aquí; `klavd` acepta los dos órdenes. Si la persona decide en la ficha lo contrario de lo que el agente ya registró, `klavd` responde con un aviso (la bitácora dice una cosa y el elemento otra, y la otra contraseña está en el historial).
- **Del lado del agente:** las herramientas MCP `change_password_url`, `rotate_password`, `rotate_confirm` y `rotate_cancel`, y en Rust `klav_sdk::rotate`, hacen las llamadas de cada etapa ([`cli.md`](cli.md), `klav mcp`). Si `klavd` no rellena y no se pidió `submit`, o se pidió pero `klavd` no guardó la pendiente, el runtime cancela en el acto el cambio que acaba de empezar, para no dejar el elemento ocupado con un `409`, y el error dice hasta dónde llegó esa cancelación: hecha, registrada sin respuesta de `klavd`, innecesaria porque el servidor ya tenía el cambio cerrado (un `409` con el otro resultado), quizá no llegó (sin respuesta del servidor), o rechazada. Si no llegó y `klavd` no tiene pendiente, el cambio sigue `started` hasta que la tarea termine (`end_task` libera el elemento, pero termina también los otros sitios de la tarea, y seguir con ellos pide una tarea nueva a la persona).

### 8.7 Proxy de credenciales (`klav-proxy`)

`klav-proxy` (ADR [0036](decisiones/0036-sandboxes-de-agentes.md), capa 3) es un agente con un grant por elemento (especificación §13.4) que pone la credencial de un perfil en cada petición sin devolverla a quien llama, y la redacta si el proveedor la repite (la redacción es una red para ecos accidentales, no una barrera: modelo de amenazas, T149). Su interfaz no es la de este servidor: escucha solo en `127.0.0.1` (puerto 8790 por defecto) y la usan las herramientas de la misma máquina. Cómo emparejarlo y servirlo: [self-hosting.md](self-hosting.md) §9.

- **Modo (a), URL base:** `METODO http://127.0.0.1:8790/<perfil>/<ruta>[?consulta]` se manda como `METODO https://<upstream del perfil>/<ruta>[?consulta]`, con la credencial en la cabecera del perfil (`prefix` + valor). La consulta va tal cual, byte a byte, y no entra en la política ni en la aprobación; se rechaza una que nombra el método (`_method`, `x-http-method-override`, `x-http-method`, `x-method-override`, con el nombre decodificado hasta tres veces solo para esta comprobación, también como base de un arreglo, `_method[]`, o como última clave entre corchetes, `a[_method]`, y un nombre que sigue escapado tras tres decodificaciones). Un `_method` en un cuerpo de formulario no se revisa.
- **El valor que se inyecta:** el campo `field` del perfil. Sin `field`, el secreto principal: `password` en un elemento de tipo `login` y `api_key` en uno de tipo `api_key`; en cualquier otro tipo, el perfil tiene que nombrar el campo. Nunca una semilla TOTP ni un campo vacío.
- **Por cada petición**, el proxy hace `POST /v1/agent/access` (§8.3) con `permission: proxy`, el elemento del perfil, el host del `upstream`, el método y la ruta, y no guarda la autorización. Un `ask` deja la aprobación en el servidor (§8.4); el reintento del mismo método, host y ruta usa la decisión.
- **Solo programas de la máquina:** una petición que lleva el `Origin` o el `Sec-Fetch-Site` de un navegador, o cuyo `Host` no es exactamente `127.0.0.1:<puerto>` o `localhost:<puerto>`, recibe `403 klav_not_allowed` antes de todo lo demás. `Sec-Fetch-Mode` solo, que manda el `fetch` de Node, pasa.
- **Con `--no-local-calls`** ([self-hosting.md](self-hosting.md) §9.2, ADR [0042](decisiones/0042-sandboxes-for-daily-use.md) §3), toda llamada de modo (a) al *listener* de `127.0.0.1` recibe `403 klav_not_allowed` antes de todo lo demás, también antes de la comprobación del navegador y del `Host`, y sin preguntar al servidor. La API firmada del emisor (§8.9) y el canal de los sandboxes (§8.10) no cambian.
- **Antes de preguntar al servidor** rechaza, con `403 klav_not_allowed`: un perfil que el grant no tiene, un método que no sea de 1 a 16 letras mayúsculas, `CONNECT`, `TRACE`, una URI absoluta, y una ruta que no esté en su única forma canónica (§13.4) o que lleve `"`, que el servidor rechaza (§8.3). En ese caso, el `message` dice qué escape o carácter rechazó y por qué (`%2C` escapa `,`, que una ruta lleva tal cual), sin repetir el resto de la ruta, y no se registra. El proxy manda exactamente los bytes de ruta que comprobó.
- **Las peticiones** pierden `Authorization`, `Cookie`, `Proxy-Authorization`, la cabecera del perfil, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `Host`, las de salto a salto (y las que nombra `Connection`), `Forwarded`, `X-Forwarded` y todas las `X-Forwarded-*`, `X-Original-URL`, `X-Original-URI`, `X-Original-Host`, `X-Host`, `X-Rewrite-URL`, `Via`, las de la IP del cliente (`X-Real-IP`, `Client-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Fastly-Client-IP`, `X-Cluster-Client-IP`), todas las `X-Envoy-*`, `Proxy-*` y `Klav-*`, y llevan `Accept-Encoding: identity`. El cuerpo se lee entero, hasta `--max-body` (32 MiB por defecto), con cada trozo en 10 s y todo dentro del tiempo de espera de la petición (si no, `403 klav_not_allowed`, sin preguntar al servidor), con 32 peticiones a la vez como mucho, 12 de ellas de un mismo sandbox (la siguiente recibe `429`), y 64 conexiones abiertas. Los cuerpos de todas las peticiones en curso suman como mucho 128 MiB: uno que pasaría de ahí recibe `503 klav_proxy_backlog` mientras llega (ADR 0058 §4). El tiempo de espera es el de `--timeout` (120 s por defecto) o el `request_timeout_secs` que firma el perfil (hasta 600 s); la llamada de un sandbox nunca espera más de lo que su reenviador mantiene una conexión callada: 30 s menos que el `relay_idle_secs` de su reclamo (630 s con el `klav-forward` actual) y 200 s con un reenviador anterior, que no lo manda.
- **Las respuestas** no siguen redirecciones (un `304` pasa, sin cuerpo), y bloquean un `Content-Encoding` que no sea `identity` y un `Transfer-Encoding` que no sea un solo `chunked` (`chunked, chunked` también se bloquea). Pierden las cabeceras de salto a salto, las `Klav-*` del proveedor y las `Access-Control-*`. El tiempo de espera de la petición (`--timeout`, 120 s por defecto) cubre las cabeceras de toda respuesta. Cuando el cuerpo ya empezó, una respuesta que no es un *stream* puede seguir mientras lleguen trozos, hasta 15 minutos como mucho contados desde que el proxy tomó el valor, y se corta tras 60 s sin un trozo del proveedor o sin que quien llama tome el anterior; también se corta al terminar su sandbox o al pausar los agentes. Después de un corte, o si el proveedor la corta a medias, la respuesta termina en un error: la transferencia queda rota y nunca parece completa.
- **Un *stream*** (ADR 0036 §7, nota del 2026-11-19: la puerta MCP) es una respuesta con `Content-Type: text/event-stream`, con o sin parámetros. Para él, el tiempo de espera de la petición cubre solo las cabeceras; después puede seguir abierto 60 minutos como mucho, contados desde que el proxy tomó el valor, y se corta tras 5 minutos sin un trozo del proveedor o sin que quien llama tome el anterior (hasta 10 minutos si el perfil firma un `request_timeout_secs` mayor). Cuando quien llama lleva 30 s sin recibir nada (el proveedor calla, o la redacción retiene una línea que aún no termina), el proxy manda un comentario, `: ` y una línea vacía, solo entre dos eventos (antes del primer byte o tras la línea vacía que cierra uno, con fin de línea LF, CR LF o CR), nunca dentro de un evento ni de una línea; lo sigue sobre los bytes que salen, después de la redacción y de la puerta MCP, y nunca cuenta como trozo del proveedor, así que no alarga esos 5 minutos (ADR 0058 §4). Si un comentario salió antes del primer byte del proveedor, el proxy quita el BOM con que empiece el *stream*: a mitad del *stream* ya no sería el primero y estropearía la primera línea. Por una puerta MCP, una petición reenviada sigue esperando su respuesta 15 minutos como mucho (`PENDING_TTL`), aunque el *stream* dure 60: una respuesta posterior se descarta. Quien llama y se va antes de las cabeceras del proveedor no libera su llamada en el acto: ocupa su sitio (entre las 32 y entre las 12 de su sandbox) hasta que el proveedor responde o vence el tiempo de espera de la llamada (como mucho 600 s). La redacción emite en cada trozo todo hasta el último fin de línea (CR o LF) y retiene solo lo que sigue, así que un evento sale con el trozo que lo termina; una línea de más de 1 MiB corta la respuesta. Mientras está abierto ocupa su sitio entre las 32 peticiones (y entre las 12 de su sandbox). Se corta, siempre con un error y nunca con un final limpio, cuando su sandbox termina por cualquier motivo y cuando la persona pausa los agentes (§8.10). Un programa de esta máquina que la persona pausa también pierde sus llamadas en curso, *stream* o no. El valor inyectado **entero**, tal cual o en sus codificaciones (base64, hex, URL, JSON), se reemplaza en las cabeceras y en el cuerpo, también cuando llega partido entre dos trozos de la respuesta. Un pedazo del valor no se reemplaza: así la respuesta a «¿esto es un pedazo del token?» es la misma con una adivinanza buena que con una mala. Eso vale para los pedazos: una adivinanza del valor **entero** sí se nota (se reemplaza), así que un valor corto o fácil de adivinar se puede confirmar adivinándolo entero; el proxy es para valores de mucha entropía (modelo de amenazas, T149). El proxy cuenta por perfil los pedazos de 12 caracteres o más que deja pasar; la persona los ve en el registro y en `klav-proxy status` (`redactions` en `--json`). Un sandbox, que llama por el canal y no puede leer el *home* ni el registro del proxy, no lo nota de ninguna forma. Un programa de la misma máquina, con el mismo usuario que el proxy, sí puede leer esas cuentas (el archivo `<home>/agents/<nombre>.redactions`, `klav-proxy status` o el registro) y usarlas como el oráculo que esto le quita a un sandbox.

- **Su memoria** (ADR [0044](decisiones/0044-proxy-key-at-rest.md) §3, con las decisiones de Omar del 2026-11-19): antes de leer o crear su llave, el proxy apaga los volcados de memoria (`RLIMIT_CORE` a `(0, 0)`), en Linux se vuelve no volcable (`PR_SET_DUMPABLE` a 0) y no arranca si falla cualquiera de los dos. Después, solo si el límite de `memlock` no tiene tope o puede quitárselo, bloquea su memoria al tocarla con `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)` (Linux 4.4 o posterior) y lo comprueba leyendo `VmLck`; si no, arranca sin bloquearla y lo avisa, salvo con `--require-memory-lock` o `KLAV_PROXY_REQUIRE_MEMORY_LOCK=1`. Un bloqueo que tomó, no se lee de vuelta y `munlockall` no puede deshacer no impide arrancar: queda `locked: false` con `lock_not_undone: true` y el motivo, y con el requisito no arranca (ADR 0044, decisión 19). Esa forma del campo es la elección propia L21, que Omar aceptó el 2026-11-19 (decisión 28), y con ella, que un registro que dice a la vez `locked: true` y `lock_not_undone: true` se lea como ese estado, con `locked: false`. `--no-memory-lock` o `KLAV_PROXY_MEMORY_LOCK=off` arranca sin intentarlo, y con el requisito no arranca. La cabecera con el valor se construye sobre un búfer que se borra cuando se suelta la última copia (`Bytes::from_owner` y `HeaderValue::from_maybe_shared`, sin la copia de `from_bytes`). `klav-proxy status --json` lo muestra en `memory`: `{core_dumps: "off", dumpable: false|null, locked, lock_turned_off?, vm_lck_kib?, why?, lock_not_undone?, since}`, lo que registró el `klav-proxy serve` que escribió el registro por última vez (`<home>/agents/<nombre>.memory`, 0600, `v: 1`, que un `serve` escribe en cuanto escucha y quita al pararse si sigue siendo el suyo; uno que falla antes de escuchar, o que escucha y no logra escribirlo, deja el de antes), y `memory_error` si no se puede leer; sin `memory` cuando no hay registro. `status` no sabe si ese `serve` sigue corriendo. En Linux, `status` escribe además en stderr una línea sobre la memoria de su propio proceso, nunca de un `serve` (decisión 26; que en macOS no la escriba y que vaya antes de leer el agente o llamar al servidor son las elecciones propias L25 y L26 de la capa, que Omar aceptó el mismo día, decisión 30); su salida estándar, en texto y en `--json`, no cambia ([self-hosting.md](self-hosting.md) §9.2).

Los errores llevan la cabecera `Klav-Error: <error>` y un JSON `{ "error", "message", "next" }`, con los códigos del ADR 0036 §10. Ninguno contiene un valor, una cabecera ni la ruta pedida:

| `error` | HTTP | Cuándo |
|---|---|---|
| `klav_server_unreachable` | 503 | El proxy no llega al servidor de Klav |
| `klav_agents_paused` | 423 | La persona pausó los agentes, también mientras la llamada esperaba al proveedor (el proxy se entera en su siguiente consulta del grant, cada 30 s, o al rechazar el servidor otra llamada) |
| `klav_not_allowed` | 403 | Una llamada local con el proxy arrancado con `--no-local-calls`; una petición de una página web o para otro host; perfil desconocido; método, ruta o consulta que la política no puede juzgar; el servidor lo deniega (su política o un proxy revocado, que el servidor responde igual) o no acepta la firma del proxy (`401`); o lo que devolvió no se puede verificar (firma o *rollback*) |
| `klav_approval_pending` | 409 | `ask`: con `approval_id` y `expires_at`; el reintento de la misma petición recibe la decisión |
| `klav_approval_denied` | 403 | La persona dijo que no |
| `klav_rate_limited` | 429 | Pasó el `rate_per_minute` del perfil o el de su sandbox, o ya hay 16 peticiones en curso (o 4 de su sandbox): con `retry_after` en segundos y la cabecera `Retry-After` |
| `klav_upstream_blocked` | 502 | Una dirección que no es pública, una redirección (salvo `304`), una respuesta comprimida, un proveedor que no responde o un cuerpo que no se puede revisar |
| `klav_sandbox_revoked` | 401 | Solo por el canal (§8.10): el servidor rechaza el sandbox (terminado, vencido, o su emisor ya no lo es), o terminó mientras la llamada esperaba al servidor o al proveedor |
| `klav_sandbox_expired` | 401 | Solo por el canal (§8.10): el sandbox venció, también mientras la llamada esperaba al servidor |

**Una llamada que el servidor deniega** recibe `403 klav_not_allowed` con el mensaje general («outside what the person allowed»), salvo cuando el proxy sabe qué parte quedó fuera por la política del grant: si hay reglas `proxy` vigentes que permiten o preguntan para ese elemento y ese host, y ninguna cubre a la vez el método y la ruta, el `message` dice si quedó fuera la ruta («This call's path…»), el método («This call's method…») o ese método en esa ruta («This call's method on this path…»). Nunca nombra las reglas, lo que sí se permite ni la ruta pedida. Sin una regla para ese host, o si una lo cubre (el servidor denegó por otra cosa, como un proxy revocado), el mensaje es el general.

**Lo que queda abierto.** El servidor guarda una aprobación de `proxy` por elemento, host, método y ruta, sin la consulta, y reutiliza una aprobada para el mismo destino: una petición con otra consulta puede gastar una aprobación de una sola vez (el proxy solo recuerda la suya con la consulta exacta). Una API que nombra la acción en la consulta, o GraphQL por `GET`, no queda limitada por `ask`, y la tarjeta de la aprobación muestra la ruta sin la consulta. Un pedazo real del valor que un servicio devuelva por accidente pasa sin redactar, y un eco en una forma que la redacción no cubre pasa entero (modelo de amenazas, T149).

### 8.8 La vida de un sandbox (el proxy de credenciales)

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) §4, §9 y E3.3. El proxy de credenciales registra cada paso de un sandbox con una petición firmada (§8.2) **con cuerpo**, que la bitácora guarda (§9). Ninguna de estas rutas recibe el secreto del sandbox, su resumen ni el paquete. Las cinco escrituras del proxy (emitir, reclamar, terminar, la época y el latido) vuelven a mirar bajo el cerrojo de la cuenta que el proxy sigue activo, así que una petición que pasó la comprobación de §8.2 antes de que la persona revocara el proxy, y llega al cerrojo después, recibe el mismo `403 forbidden`, y la ruta no escribe ni registra nada detrás de `agent.revoked`.

| Método y ruta | Cuerpo | Respuesta | Evento |
|---|---|---|---|
| `POST /v1/agent/sandboxes` | `{ sandbox_id, issuer_id, label, profiles, expires_at }` | `204` | `sandbox.issued` |
| `POST /v1/agent/sandboxes/{id}/claimed` | `{ channel_key_sha256 }` | `204` | `sandbox.claimed` |
| `POST /v1/agent/sandboxes/{id}/revoked` | `{ reason, at? }` | `204` | `sandbox.revoked` (`outcome` = `reason`) |
| `GET /v1/agent/sandboxes/revocations?since=` | — | `{ revocations: [{ seq, proxy_id, scope, at, signature, sandbox_ids }], more }` | — |

- **Emitir** (antes de que el proxy le dé el paquete al emisor; si el servidor lo rechaza, no hay paquete):
  - `label` de 1 a 64 caracteres, sin espacios a los lados ni caracteres de control o invisibles; `profiles`, de 1 a 6, sin repetir; `issuer_id` distinto del proxy (`400`);
  - el emisor está en `issuers` del grant del proxy, firmado por la cuenta, y su propio grant nombra a este proxy en `sandbox.proxy`; es un agente activo de la cuenta (`403 not_issuer`) y no está en pausa (`403 agents_paused`);
  - cada perfil está entre los del emisor (`403 profile_not_allowed`);
  - `expires_at` es posterior a ahora y no pasa de `max_ttl_secs` del emisor más la ventana de reloj de 5 min (`400`);
  - el emisor tiene menos sandboxes vivos (sin fin registrado, sin vencer y sin revocar por la persona) que su `max_live` en este proxy (`409 too_many_sandboxes`);
  - el `sandbox_id` no se usó antes (`409`).
- **Reclamar** (antes de que el proxy dé el secreto por gastado; el reenviador que lo llama llega con la capa 6): `channel_key_sha256` es el SHA-256 del SPKI de la llave Ed25519 del canal (especificación §13.10). Solo un sandbox que emitió este proxy (`404` para cualquier otro, también para el de otro proxy), sin fin registrado, sin vencer y sin revocar por la persona, con su emisor todavía emisor (`403 sandbox_revoked`) y sin pausa (`403 agents_paused`), y una sola vez (`409 sandbox_claimed`).
- **Terminar:** `reason` es `stop` (lo paró el emisor), `ttl`, `inactivity`, `theft`, `released` o `issuer_removed`; otro valor es un `400`. Los motivos de la persona: `person` (responde a una revocación de la persona y lleva su `at`) se acepta desde la capa 5a, y necesita una revocación de la persona registrada para ese proxy, con ese `at`, que cubra el sandbox (otra, `409`; sin `at`, `400`). `person_local` (la persona por el socket local del proxy, E3.5) se acepta desde la capa 11 (el socket local del proxy en el Mac, §8.14): no responde a ninguna revocación, así que no lleva `at`, y solo vale como `{"reason":"person_local"}`; con `at`, otro campo, en forma de arreglo, como mapa de una clave (`{"reason":{"person_local":null}}`) o con la clave repetida es un `400`, sin registrar nada. Solo lo firma la llave del proxy (riesgo residual 64). Hasta la capa 11 era un `400`; todo `klav log verify` publicado ya lo comprueba (el verificador de la capa 5a, especificación §13.7). `at` va solo con `person` y es un número (`null` o `1.0` son un `400`), así que los cuerpos de los demás motivos no cambian. El cuerpo es un objeto JSON: la forma de arreglo (`["stop"]`), que el lector de JSON también acepta, es un `400` con cualquier motivo. `theft` y `released` solo tras un reclamo (`409`). Una sola vez: el segundo recibe `403 sandbox_revoked`, para que el proxy deje de reintentarlo. Terminar solo quita acceso, así que vale con el sandbox vencido y con el emisor quitado o en pausa.
- **Todas las comprobaciones** se hacen con el cerrojo de la cuenta, el mismo que toman la bitácora y la pausa, así que una pausa o una revocación escrita antes se ve.
- **Un sandbox desconocido** en `claimed` o `revoked` (que este proxy no emitió, también el de otro proxy) recibe `404 sandbox_not_found`, no el `not_found` genérico.
- **La segunda barrera** (E3.3, capa 5a): un `POST /v1/agent/access` con `permission: proxy` puede nombrar el sandbox para el que es la llamada (`sandbox`, fuera de `claims`, así que la solicitud que firma la persona no cambia, aunque el sandbox sí cuenta en el mismo destino, §8.3; con otro permiso, `400`). Antes de evaluar nada ni registrar nada, y con el cerrojo de la cuenta, el servidor lo rechaza con `403 sandbox_revoked` si este proxy no lo emitió, si su fin ya está registrado, si la persona lo revocó, si venció, o si su emisor ya no está en el grant del proxy o ya no es emisor (revocado, denegado, vencido, o su grant ya no nombra a este proxy); y con `403 agents_paused` si su emisor está en pausa, que al reanudarse vuelve a dejarlo pasar. Una llamada permitida lo comprueba **otra vez** en la transacción que la registra, con el cerrojo de la cuenta tomado antes (capa 5a): un fin o una revocación de la persona confirmados antes de ese cerrojo se ven, así que la bitácora nunca muestra una llamada permitida de un sandbox después de su revocación, y el proxy no recibe el valor (`403 sandbox_revoked`, sin evento). Sin `sandbox`, el acceso es el de siempre.
- **Los emisores que ya no lo son:** el `GET /v1/agent/me` de un proxy trae `gone_issuers`, los emisores de su grant que el servidor ya no cuenta como emisores de ese proxy (por las mismas razones; uno en pausa no está). El proxy termina sus sandboxes vivos con `issuer_removed` (Q-C; T156). Falta en la respuesta de cualquier otro agente, y los servidores anteriores no lo mandan.
- **Leer las revocaciones de la persona** (capa 5a): `GET /v1/agent/sandboxes/revocations?since=` trae las de este proxy (de ningún otro agente) cuya posición `seq` es mayor que `since` (por defecto `0`), de la más vieja a la más nueva, como mucho 100; `more` dice si hay más, y se pide otra vez desde el `seq` de la última. `seq` es la posición de su `sandbox.revoke_requested` en la bitácora de la cuenta. El servidor da esa posición y confirma la revocación con el cerrojo de la cuenta, así que se confirman en orden y una lectura nunca ve una sin las anteriores: el cursor no salta ninguna. `signature` es la de la cuenta (especificación §13.11), que el proxy comprueba con la identidad de la cuenta que fijó en su primer `GET /v1/agent/me` (cada `me` después debe traer la misma), nunca una que trae otra respuesta; `sandbox_ids` son los sandboxes que cubre (el servidor los lee del registro para `all`, sin firma de la cuenta). Un proxy en pausa no las lee (como toda ruta salvo `me`), pero el servidor ya bloquea sus sandboxes. Un `since` que no es un número es un `400`.
- **Cómo las lee el proxy** (capa 5a): antes de servir, en un barrido que espera como mucho 15 s (si el servidor responde a `me` pero no a las revocaciones, sirve igual, porque sin ese servidor sus sandboxes no reciben acceso; sin servidor el proxy no arranca), y después en cada barrido (cada 30 s), mientras tenga sandboxes vivos o arranques en curso, pide las que siguen a su cursor, de página en página (hasta 10 por barrido). Comprueba cada una con la identidad de la cuenta que fijó en su primer `me` (la firma de §13.11 de la especificación, que sea suya, que esté después del cursor, que un sandbox nombrado sea el que se firmó y que la lista de un `all` esté ordenada y sin repetidos); una que no pasa (lo registra como error, sin el texto de la página), o un error del servidor (también la pausa), deja el cursor donde estaba y no termina nada más. La página se lee con un límite de 16 MiB. Una página mayor deja el cursor donde estaba en cada barrido y tras reiniciar (retener, como el `seq` enorme). Termina cada sandbox vivo que cubren con `person` y el `at` de la primera que lo cubre. Si una cubre un sandbox cuyo arranque aún espera al servidor, termina los vivos que cubre y el cursor se detiene antes de ella hasta el barrido siguiente. Desde que el barrido lo termina (al acabar su lectura), el proxy no sirve ese sandbox, aunque el servidor aún no haya tomado su fin. El cursor avanza solo después de terminar lo que cubren: un barrido cortado a medias (el límite de 15 s, con una página que no llega) no avanza nada, y el siguiente las vuelve a leer. Los fines de ese primer barrido se mandan después, sin retrasar el arranque. El cursor vive en memoria: tras reiniciarse las lee todas otra vez y salta las de sandboxes que ya no tiene.
- **Lo que el servidor puede hacer con ellas** (T168, T169): la lista de un `all` no la firma la cuenta, y el proxy termina lo que nombra sin compararla con su almacén, así que el servidor puede añadir sandboxes vivos a la lista (el proxy los termina) o dejar fuera alguno (el proxy no lo termina, y un servidor que miente así puede seguir dándole acceso). `klav log verify` rehace la lista de la cadena y rechaza una alterada. `seq` tampoco va firmado: una revocación válida con un `seq` enorme lleva el cursor ahí y esconde las siguientes hasta que el proxy se reinicie. No hay un límite barato, porque la posición crece con cada evento de la bitácora; es retener, que el servidor ya puede hacer, y que dura hasta el reinicio.
- **Lo que no hace todavía** (capa 5a): no hay latido, ni `sandbox.store_reset`, ni avisos de la persona sobre sandboxes; el proxy no recibe la revocación por su *socket* local (`person_local`, E3.5), ni la app ni la CLI revocan todavía (las capas siguientes de la pila).

#### La persona revoca sandboxes

| Método y ruta | Cuerpo | Respuesta | Evento |
|---|---|---|---|
| `POST /v1/sandboxes/revoke` | `{ proxy_id, scope, at, signature }` | `200 { seq, proxy_id, scope, at, signature, sandbox_ids }` | `sandbox.revoke_requested` |

Con la sesión de la persona (§3). `scope` es un `sandbox_id` o `all`; `signature`, la de la cuenta sobre `klav/v1/sig/sandbox-revoke` (especificación §13.11).

- `at` a 5 min o menos del reloj del servidor (`400`), y la firma tiene que verificar con la identidad de la cuenta (`400`).
- `proxy_id` es un agente de la cuenta, en cualquier estado y aunque esté en pausa (`404 not_found` para el de otra cuenta, igual que para uno que no existe). Con un `sandbox_id`, un sandbox que ese proxy emitió, terminado o no (`404 sandbox_not_found` para cualquier otro).
- `at` mayor que el de la última revocación del mismo proxy y alcance; si no, `409` con `last_at`, el de esa última, y el dispositivo firma otra con un `at` posterior. Así no se puede repetir un `all` viejo sobre sandboxes emitidos después.
- `all` cubre los sandboxes de ese proxy emitidos antes, sin fin registrado y con `expires_at > at − 5 min` (el `at` firmado, con la ventana del reloj, no la hora del servidor; especificación §13.11), leídos con el cerrojo de la cuenta y ordenados; también los que la persona ya revocó y el proxy aún no terminó, y los que vencieron dentro de esa ventana. Así un dispositivo con el reloj adelantado hasta 5 min no deja fuera ninguno que el servidor cuente como vivo. Uno emitido después no queda cubierto. Una revocación de un sandbox ya revocado o ya terminado se acepta y se registra: solo quita acceso.
- La comprobación, el evento, la revocación y las filas de la barrera van en una transacción, con el cerrojo de la cuenta. Desde que se confirma, el servidor rechaza el acceso y el reclamo, y los sandboxes cubiertos dejan de contar para `max_live`. El proxy los terminará con `person` al leerlos (capas siguientes).

#### La época del almacén y el latido

Desde la capa 5a (latido): los formatos y la comprobación del dispositivo con la primera mitad, las dos rutas y `sandbox_state` con la segunda. La forma exacta y lo que comprueba cada dispositivo (la época del último `sandbox.store_reset` de ese proxy en la cadena verificada, un `seq` que no baja dentro de ella y la edad desde `sent_at_ms`) están en la especificación, §13.12.

| Método y ruta | Cuerpo | Respuesta | Evento |
|---|---|---|---|
| `POST /v1/agent/sandboxes/epochs` | `{ store_epoch }` | `204` | `sandbox.store_reset` |
| `PUT /v1/agent/sandboxes/state` | `{ v, store_epoch, seq, sent_at_ms, sandboxes: [{ id, connected, last_seen_at? }] }` | `204` | ninguno: el servidor guarda solo el último de cada proxy |

- Las dos son peticiones firmadas del proxy (§8.2) **con cuerpo**, bajo el cerrojo de la cuenta. `store_epoch` son 16 bytes al azar, uno por almacén del proxy, también el primero, registrado antes de su primer latido y nunca dos veces. El latido nombra como mucho 100 sandboxes (decidido por Omar el 2026-11-13 (ADR 0036, «El latido de la capa 5a (2026-11-13)»)): subir el tope después es caro, porque un dispositivo que lee un latido con más lo rechaza como error de seguridad («no es un latido»).
- **La ruta de la época** (decidido por Omar el 2026-11-13 (ADR 0036, «El latido de la capa 5a (2026-11-13)»)): `POST /v1/agent/sandboxes/epochs`, con el cuerpo exacto `{store_epoch}`, y `sandbox.store_reset` sin `outcome`.
- **Firmadas para la ruta exacta:** con una consulta, aunque sea un `?` solo, son un `400` y no se registra ni se guarda nada, porque el verificador exige la ruta exacta. Una época cuya firma queda a más de 5 min de la hora que llevaría su evento (un cuerpo que tardó en llegar) es un `401` y tampoco se registra: el verificador la rechazaría.
- **Quién las llama** (decidido por Omar el 2026-11-13, ADR 0036, «Las preguntas abiertas de la capa 5a (2026-11-13)»; una declaración firmada que nombre al proxy queda para después de la primera prueba real): un agente activo de la cuenta cuyo grant, firmado por la cuenta, tiene perfiles del proxy o emisores; si no, `403 forbidden`. En pausa no (`403 agents_paused`), como toda ruta salvo `me`: el proxy guarda su último latido y lo manda al reanudarse. La elección de proxy de la cuenta es una preferencia cifrada que el servidor no lee, así que no puede exigir más; cada dispositivo mira solo el proxy que nombra esa preferencia.
- **La época:** una que este proxy ya usó es un `409`; si no, el servidor registra `sandbox.store_reset` y guarda la época con la posición de su evento. Un cuerpo con otro campo, o una época que no mide 16 bytes, es un `400`. El cuerpo es un objeto JSON: la forma de arreglo (`["<época>"]`), que el lector de JSON también acepta, es un `400` antes de guardar o registrar nada, porque el verificador la rechaza.
- **El latido:** un cuerpo que no es un objeto JSON (la forma de arreglo, como en la época), que no pasa la forma de §13.12, un `seq` mayor que 2⁶³ − 1 o un `sent_at_ms` más de 5 min por delante del reloj del servidor es un `400`. Una época que no es la del último `sandbox.store_reset` de este proxy (o ninguno todavía), o un `seq` que no crece dentro de ella, es un `409`. Si no, sustituye al anterior de ese proxy, con su petición firmada tal cual. No va a la bitácora.
- **Ante un `409`** (valor por defecto aceptado por Omar el 2026-11-15, ADR 0036, «Las preguntas abiertas de la capa 5a»): el proxy empieza una época nueva y nunca repite un `seq`. Un intento manda como mucho dos `sandbox.store_reset` y un latido, y los intentos van a un minuto o más uno de otro (salvo si el reloj del proxy retrocede más allá del último intento: entonces toca uno enseguida), así que nunca entra en un bucle. Dos procesos con la misma identidad de proxy se quitan la época uno al otro y registran un `sandbox.store_reset` en cada intento: corre uno solo por proxy.
- **En pausa**, el servidor rechaza el latido (`403 agents_paused`) y el proxy lo guarda en su archivo; al reanudarse lo manda tal cual, con su `seq` y su `sent_at_ms`, y uno nuevo un minuto después. Si el servidor rechaza ese guardado con un `400` (su `sent_at_ms` quedó adelantado, por ejemplo), el proxy lo descarta y el siguiente intento manda uno nuevo.
- **`GET /v1/sync`** trae `sandbox_state`: `[{ proxy_id, proof, received_at }]`, el último latido de cada proxy activo de la cuenta (no los revocados, denegados ni pendientes; el de un proxy en pausa sigue saliendo y envejece), con la petición firmada (`proof`, con el cuerpo) para que el dispositivo la compruebe. `received_at` es la hora del servidor y no está firmada. Falta si no hay ninguno.

### 8.9 La API del emisor en el proxy (`/_klav/sandboxes`)

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) §4, E1.3 y E3.3. No es una ruta del servidor: la sirve `klav-proxy serve` en su escucha local, `http://127.0.0.1:<puerto>/_klav/sandboxes`, y solo para programas de la misma máquina (las reglas de origen y `Host` de §8.7). Con `klav-proxy serve --no-local-calls` sigue igual, aunque el proxy rechace toda llamada local a un perfil (ADR [0042](decisiones/0042-sandboxes-for-daily-use.md) §3). Ningún perfil puede llamarse `_klav`: un nombre de perfil empieza por una minúscula. El emisor firma cada petición como una al servidor (§8.2: las mismas cabeceras y el mismo mensaje, con la ruta y la consulta tal como se mandan), y el proxy la comprueba con la identidad del emisor que dice **su propio grant** (`issuers[].public_identity`, firmado por la cuenta), nunca con una que le dé el servidor.

**Cada ruta lleva la consulta `?port=<puerto>`**, el puerto en el que el emisor espera al proxy, y va dentro de lo firmado. El proxy rechaza otro puerto, o ninguno, con `403 klav_not_allowed`. Así, lo que escuche en un puerto no puede pasarle la petición a un proxy en otro: puede cambiar `Host`, pero no la consulta firmada.

**En el proxy de Klav Cloud** (ADR [0051](decisiones/0051-hosted-nitro-enclave-proxy.md) §6.4) las mismas tres rutas, y solo esas, se sirven en el canal fijado de cada cuenta (`a<agent_id en hex>.<dominio>:443`, §8.10), con TLS 1.3 que termina dentro del enclave: el anfitrión que pasa los bytes nunca ve el secreto de la respuesta a un arranque. Nunca en la API pública del enclave, cuyo TLS termina en el balanceador. En vez de `?port=`, cada ruta lleva **`?channel=a<agent_id en hex>.<dominio>`**, el nombre del canal de esa cuenta, dentro de lo firmado: el proxy rechaza otro nombre, un `?port=`, o ninguno, con `403 klav_not_allowed`, y también un `Host` que no sea ese nombre (con o sin puerto) o una cabecera de navegador (`Origin`, `Sec-Fetch-Site`). La llave de cliente de la conexión es una llave de canal nueva, nunca la de un sandbox: una conexión cuya llave está o estuvo atada a un sandbox recibe `403 klav_not_allowed`, y el emisor se autentica solo con su firma. La comprobación de la firma, los *nonces*, los límites y las respuestas son las de abajo, sobre el mismo estado del proxy de esa cuenta que su escucha de *loopback* dentro del enclave: un *nonce* tomado en una entrada vale para las dos. El proxy de una cuenta arranca con la primera conexión que nombra su canal, y no toma nada firmado antes de arrancar, así que la primera petición a una cuenta inactiva puede recibir un `401 klav_not_allowed` y el emisor la firma de nuevo (`klav sandbox` lo hace hasta dos veces; otro `401` del canal, el de su *fallback*, no se repite). Cada cuenta arranca su proxy como mucho 12 veces por minuto. El *fallback* del canal sigue siendo el de §8.10: solo sirve llamadas de un sandbox atado, así que una conexión de emisor nunca llega a un proveedor (`401`). El canal de un proxy propio (`klav-proxy serve --channel`) no sirve estas rutas.

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /_klav/sandboxes` | `{ label, profiles, ttl_secs? }` | `200 { sandbox_id, secret, expires_at }` (`Cache-Control: no-store`) |
| `GET /_klav/sandboxes` | — | `200 { sandboxes: [ { sandbox_id, label, profiles, issued_at, expires_at, claimed } ], mcp: [ { profile, endpoint } ], sandbox_view: true }`, solo los del emisor que firma; `mcp` (ADR 0049, capa 5) son los perfiles MCP del proxy que el emisor puede dar, con su *endpoint*, para las líneas de `klav sandbox start`; `sandbox_view` (ADR 0053 §4, capa 5) dice que el proxy sirve la vista del sandbox en el canal (§8.10), para que `klav sandbox start` añada las líneas de `klav-sandbox`. Un proxy anterior no los manda y un `klav` anterior los ignora |
| `POST /_klav/sandboxes/{id}/stop` | — | `200 { logged }`: `logged` dice si el servidor ya tiene el fin |

- **Firma:** un agente que el grant del proxy no lista recibe el mismo `401 klav_not_allowed` que una firma mala, así que nadie sin llave averigua quién es emisor; la marca de tiempo a ±5 min del reloj del proxy y no anterior a su arranque (los *nonces* vistos viven en memoria, así que una petición firmada antes de un reinicio no vale); cada *nonce* una sola vez por emisor, guardado solo tras comprobar la firma, y como mucho 4096 a la vez y 1024 de un mismo emisor, para que uno solo no llene la memoria de los demás (`429 klav_rate_limited` si no cabe otro). Cuerpo de 4 KiB como mucho.
- **Empezar:** cada perfil es del emisor y el proxy lo tiene (`403 klav_profile_not_allowed`); `ttl_secs` no pasa del `max_ttl_secs` del emisor, y sin él vale 8 h o ese máximo (`400 klav_bad_request`); el emisor tiene menos sandboxes vivos que su `max_live` (`409 klav_too_many_sandboxes`), contando los arranques que esperan al servidor, así que dos a la vez no pasan de `max_live`; el emisor que el servidor ya no cuenta como tal (`gone_issuers`, §8.8) recibe `403 klav_not_issuer`. Cada emisor pide como mucho 30 arranques por minuto, contados tras comprobar la firma y antes de escribir nada (`429 klav_rate_limited`). Con 256 fines esperando al servidor, ningún sandbox empieza (`503 klav_proxy_backlog`; hasta la capa 6 era `klav_server_unreachable`, y una CLI anterior muestra el mensaje y el `next` del proxy y sale con 1 igual que antes): ningún fin se descarta para hacer sitio. El cerrojo del almacén solo se toma para leerlo o cambiarlo, nunca mientras se espera al servidor: `GET`, `stop` y el barrido no esperan a un arranque.
  - **Antes de preguntar al servidor,** guarda en el almacén el fin (`stop`) de ese sandbox. Si no puede, responde `500 klav_proxy_store` y el servidor no se entera.
  - **Después registra `sandbox.issued`** (§8.8). Si el servidor lo rechaza, no hay sandbox ni secreto y el fin se borra (`423 klav_agents_paused`, o el código del servidor). Si no responde, o responde 5xx o `429`, el proxy no sabe si lo registró: responde `503 klav_server_unreachable` y deja el fin, que el barrido manda cuando el servidor vuelva (el `404 sandbox_not_found` del servidor que nunca lo tuvo lo descarta). Mientras el arranque espera, su fin pendiente no se manda. Lo mismo si el proceso muere entre la respuesta del servidor y el guardado.
  - **Guarda el sandbox** con el resumen del secreto (especificación §13.10), nunca el secreto, y quita el fin pendiente. Si no puede guardarlo, el fin sigue en el archivo: termina el sandbox en el servidor con `stop` y responde `500 klav_proxy_store` sin secreto.
- **`secret`** es el secreto de un solo uso en base64url. El emisor arma el paquete `ksb1_` con él y con la dirección y el pin del proxy que dice **su** grant (§13.10), no con lo que diga la respuesta.
- **Parar** surte efecto en cuanto el proxy guarda el fin, también en pausa y también mientras otro arranque espera al servidor. Si no puede guardarlo, el sandbox sigue vivo y responde `500 klav_proxy_store`. Un sandbox de otro emisor, o que no existe, recibe el mismo `404 klav_sandbox_not_found`.
- **El barrido** (cada 30 s, y al arrancar) termina un sandbox vencido (`ttl`), uno sin reclamar una hora después de empezar, o reclamado y sin ninguna llamada por su canal durante una hora (`inactivity`; la hora de un sandbox reclamado cuenta desde su última llamada, su reclamo o el arranque del proxy, lo último), y, con `issuer_removed`, uno cuyo emisor dejó el grant del proxy, perdió uno de los perfiles del sandbox o está en `gone_issuers` del último `GET /v1/agent/me` del proxy (revocado, o su grant ya no nombra a este proxy; el proxy lo pregunta cada 30 s mientras su grant tiene emisores).
- **Los fines que el servidor no tomó** esperan en el almacén, en orden, y salen en el barrido siguiente, mandados de uno en uno y sin tener el cerrojo. Sin red, en pausa, con un 5xx, un `429`, un `401` (un reloj desfasado) o un `403 forbidden`, el envío para y sigue en el barrido siguiente. Si el servidor rechaza solo ese fin (un `404` genérico, que da un servidor sin estas rutas o una dirección equivocada, o un `400`), lo guarda y sigue con los demás. Solo se descarta uno que el servidor ya tiene (`403 sandbox_revoked`), uno de un sandbox que nunca tuvo (`404 sandbox_not_found`, nunca un `404` genérico) o uno cuyo motivo nunca tomará (`409`). Un proxy así necesita un servidor con `sandbox_not_found`: con uno anterior, el fin de un arranque que el servidor nunca registró se queda esperando.
- **El almacén** es un archivo 0600 del usuario del proxy junto a su registro (`<home>/agents/<nombre>.sandbox-store`, con `v: 1`; no termina en `.json`, que es lo que la CLI lista como agentes), reemplazado de forma atómica. El proxy no arranca con uno que no puede leer, de otra versión o más abierto que 0600: no empieza de cero solo, porque olvidaría sandboxes que todavía tiene que terminar. `klav-proxy status` lo lee con las mismas comprobaciones y muestra los sandboxes vivos (ID, etiqueta, perfiles, emisor, vencimiento y si se reclamó, nunca el resumen del secreto) y cuántos fines esperan al servidor. Un fin `person` pendiente guarda además el `at` de la revocación a la que responde; un proxy anterior a la capa 5a (segunda parte) no lee un almacén que tenga uno: hay que esperar a que el servidor lo tome o mover el almacén y parar los sandboxes a mano.
- **Los fines `theft` y `released`** necesitan el reclamo registrado (§8.8). Si el proxy tiene en el archivo de canales un reclamo que el servidor quizá no registró, primero lo manda, con su llave, y después el fin.

### 8.10 El canal de los sandboxes (`klav-proxy serve --channel`)

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) §5, §6, §10 y E3.3. Tampoco es una ruta del servidor: la sirve `klav-proxy serve --channel HOST:PUERTO`, la dirección a la que apunta el `tls://` que la persona firmó para el emisor (`klav proxy issuer add --url`). Es TLS 1.3 con llaves Ed25519 en bruto en los dos extremos (especificación §13.10): el proxy presenta la de su identidad, que el paquete fija, y el reenviador una llave del canal suya. Una conexión sin llave de cliente, con TLS 1.2 o con otra llave que no firma lo que presenta no termina el *handshake*. **Quién llama lo dice la llave que probó el *handshake*** (`SHA-256` de su SPKI), nunca la petición.

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /_klav/claim` | `{ sandbox_id, secret, relay_idle_secs? }` | `200 { sandbox_id, label, profiles, expires_at, hosts, pg? }` |
| `GET /_klav/status` | — | `200` con lo mismo, si la llave reclamó un sandbox vivo |
| `POST /_klav/release` | — | `200 { logged }`: termina el sandbox con `released`; `logged` dice si el servidor ya tiene el fin |
| `GET /_klav/sandbox` | — | `200 { v, sandbox_id, label, expires_at, paused, profiles, pending_requests? }`: la vista del sandbox (ADR [0053](decisiones/0053-sandbox-mcp.md) §2, abajo) |
| `POST /_klav/secret-requests` | `{ reason, proposal }` | `200 { v, request_id, status, expires_at, already_open?, next }`: una solicitud de secreto del sandbox (ADR 0053 §3, abajo) |
| `GET /_klav/secret-requests/{id}?wait=N` | — | `200 { v, request_id, status, expires_at, field?, proxy_profile?, attached, profile?, next }`: su resultado verificado |
| `CONNECT host:puerto` | — | `200` y la conexión pasa al modo (b) (ADR [0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §1, abajo) |
| `POST /_klav/pg/<perfil>` con `Upgrade: klav-pg/1` | — | `101` y la conexión pasa al protocolo de Postgres (§8.17) |

- **`hosts`** (ADR 0052 §1, capa 5) son los *hosts* del modo (b) de los perfiles del sandbox, ordenados y sin repetir: el de cada `upstream` como `host`, o `host:puerto` si su puerto no es 443, y cada *host* de túnel tal como se firmó (`*.base` para una etiqueta), siempre en 443. Un perfil MCP no tiene: solo se sirve en su URL base. Un reenviador anterior lo ignora; uno nuevo que no lo encuentra sabe que el proxy es anterior al modo (b).
- **`pg`** (ADR 0052 §7, capa 15), solo si el sandbox tiene perfiles de Postgres: `[{ profile, databases, transport, extensions }]`, ordenados por perfil. `transport` es `direct HOST:PUERTO` o `Northflank addon PROYECTO/ADDON`, para la persona; `extensions` dice, por base, las extensiones `dblink` o `postgres_fdw` que vio el proxy al abrir una sesión. Sin perfiles de Postgres, la clave no aparece y la respuesta es la de antes byte a byte. La lista de sandboxes del emisor (`GET /_klav/sandboxes/...`) añade del mismo modo `pg: [{ profile, databases }]`, para que `klav sandbox start` no deje fuera esos perfiles.
- **El modo (b)** (ADR 0052 §1–§4, capa 5): el reenviador manda `CONNECT host:puerto` por el canal para un *host* de `hosts`. El proxy elige el perfil solo por ese *host*: el `upstream` de un perfil del sandbox en su propio puerto, o uno de sus *hosts* de túnel en 443 (T286). Un *host* que no es de ningún perfil del sandbox, otro puerto, uno que nombran dos perfiles, el de un perfil MCP o, con los túneles apagados, un *host* de túnel reciben `403 klav_not_allowed`; un `Host` en el `CONNECT` que no sea el mismo, `421`. Tras el `200`, el reenviador abre el TLS de la herramienta y pasa por la misma conexión el HTTP/1.1 descifrado, que el proxy sirve con las mismas comprobaciones del canal:
  - cada petición lleva en `Host` ese *host*, con o sin su puerto, o recibe `421 klav_not_allowed` sin que salga nada; el `Origin` de un navegador no se rechaza aquí, porque ningún navegador confía en la CA del modo (b) (ADR 0052 §1.1);
  - a un *host* de API, las mismas llamadas que el modo (a) (§8.7), con la ruta entera; un `Upgrade: websocket` recibe `403 klav_not_allowed`;
  - a un *host* de túnel, solo un *handshake* WebSocket (`GET`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, sin cuerpo) bajo el `path_prefix` del túnel; cualquier otra cosa recibe `403 klav_not_allowed`. El *handshake* es un acceso (`claims.upgrade: "websocket"`, Q6), con su aprobación si la regla pide, y solo mientras el interruptor `proxy_tunnels` de la cuenta está encendido (el proxy lo lee de `GET /v1/agent/me`). El proxy arma el *handshake* del proveedor él mismo, por HTTP/1.1: la credencial real, una llave propia, nunca una extensión, y los subprotocolos que ofreció la herramienta. Un `101` del proveedor con una extensión, un protocolo que la herramienta no ofreció o una llave de aceptación equivocada es `502 klav_upstream_blocked`; otra respuesta vuelve como en el modo (a), redactada y sin `Set-Cookie` ni `WWW-Authenticate`. El `101` a la herramienta solo lleva `Upgrade`, `Connection`, su `Sec-WebSocket-Accept` y el protocolo elegido;
  - el relevo es por trama, con el proxy como extremo WebSocket de los dos lados: exige la máscara a la herramienta, mensajes y tramas de 16 MiB como mucho, y un error de protocolo cierra los dos lados con `1002`. Manda un *ping* a los dos lados cada 60 s; cierra con `1000 klav_tunnel_idle` tras `idle_secs` sin una trama de datos (los *pongs* no cuentan), con `1000 klav_tunnel_max_time` a los `max_secs`, y con `1008 klav_sandbox_expired` al vencer el sandbox. Se registra en los cortes antes del acceso: se cierra con `1008 klav_sandbox_revoked` al momento cuando el sandbox termina (o en el barrido de 30 s), y con `1008 klav_agents_paused` con la pausa;
  - lo que manda el proveedor se busca con el valor inyectado y sus codificaciones, también partido entre tramas, sin retener nada: la trama que lo completa no sale, los dos lados se cierran con `1008 klav_redacted_cut`, el proxy lo cuenta en `klav-proxy status` y lo anota sin el valor. Pueden llegar antes a la herramienta menos bytes que el valor entero (riesgo 115);
  - como mucho 8 túneles a la vez por sandbox y 32 por proxy (16 por cuenta en Klav Cloud, cuyos bytes cuentan en el tráfico del día), aparte de las llamadas; uno más recibe `429 klav_rate_limited` con `retry_after`.

- **La vista del sandbox** (`GET /_klav/sandbox`, ADR 0053 §2, capa 5) es lo que se le dio al sandbox atado a la llave, para la herramienta `sandbox_info` de `klav-forward mcp` (capa 6). No toma nada de la petición: una consulta o un cuerpo que nombre otro sandbox no cambia nada. Responde `200` con `Cache-Control: no-store` y:
  - `v` (`1`), `sandbox_id`, `label` (la del emisor), `expires_at` y `paused`, que dice si el último refresco del *grant* encontró los agentes en pausa (la vista responde igual; `status` responde `423`);
  - `profiles`, solo los del sandbox, en el orden con que empezó y después los que la persona le añadió desde una solicitud de secreto (abajo): `name`, `kind` (`http`, `tunnel`, `mcp` o `pg`), `local_path` (`/<perfil>`, sin el puerto, que pone el reenviador; no en Postgres), `upstream_host` (`host`, o `host:puerto` fuera del 443; no en Postgres), `mcp: { endpoint }`, `tunnel: { hosts, path_prefix, idle_secs, max_secs }`, `pg: { databases, transport }`, `rules` y, solo en uno añadido, `attached: true` y el `request_id` de la solicitud que lo añadió;
  - `pending_requests` (capa 7), solo si el sandbox levantó alguna: `[{ request_id, status, expires_at }]`, de la más nueva a la más vieja, con el último estado que leyó el proxy (`pending`, `fulfilled`, `denied` o `expired`; una pendiente ya vencida se muestra `expired`). Sin solicitudes, la clave no aparece y la respuesta es la de la capa 5 byte a byte;
  - `rules` son las reglas `proxy` firmadas en vigor que pueden aplicar a ese perfil (en uno de Postgres, también las de su ítem de escritura): `effect` (`allow`, `ask`, `deny`), `once`, `hosts` (solo los *hosts* de ese perfil que cubre la regla; nunca en Postgres), `methods`, `paths`, `tools`, `upgrades`, `sql_classes`, `expires_at` y `conditional` (la regla depende además de horas, bóveda, proyecto o etiqueta, que no se muestran). Un sandbox puede así saber qué herramientas piden aprobación y cuáles se niegan, lo mismo que aprendería probando (riesgo 126);
  - nunca un ID, título o campo de ítem, la bóveda, el proyecto o una etiqueta, otro perfil del proxy, un *host* que solo alcanza otro perfil, otro sandbox, la identidad o los límites del emisor ni la versión del *grant* (T301, T302). No hay ruta para buscar, listar o leer la bóveda;
  - es una ruta propia del canal: no ocupa ninguno de los 4 lugares de llamada del sandbox (Q10) ni cuenta en su ritmo, y cuenta como actividad, como `status`. En Klav Cloud, la vista y las dos rutas de solicitudes de secreto cuentan además en las peticiones por minuto de la cuenta (ADR 0053 §8, capa 7), como una llamada a un perfil; `claim`, `status`, `release` y la lista del emisor no cuentan. Un sandbox terminado o vencido recibe el `401` de siempre;
  - **un proxy anterior** no tiene la ruta y responde desde su *fallback*, como a un perfil `_klav`: `403 klav_not_allowed` («no profile with that name») con el `Host` de *loopback* que pasa el reenviador, y `401 klav_sandbox_revoked` a una llave sin sandbox.
- **Las solicitudes de secreto del sandbox** (ADR 0053 §3–§7, capa 7). Un sandbox pide a la persona un secreto que falta o hay que cambiar sin verlo nunca: la persona lo escribe en su Mac o su iPhone, el proxy recibe solo el resultado firmado y, si ella lo decide, el perfil nuevo queda añadido a ese sandbox. Las dos rutas responden con `Cache-Control: no-store` y nunca llevan un ID de ítem, bóveda, proyecto o grant, otro sandbox, otro perfil del proxy ni la firma.
  - **Quién pide** lo dice solo la llave del canal (`claims::bound`), nunca el cuerpo (T299): no hay campo para nombrar un sandbox, y uno que lo intente recibe `400`. Antes de buscar el sandbox, la guarda de páginas de abajo (T303).
  - **`POST /_klav/secret-requests`**, cuerpo JSON de 16 KiB como mucho y en 10 s: `{ reason, proposal }`, sin otros campos. `proposal` es la `SecretRequestProposal` del ADR 0046 (§8.12, `POST /v1/agent/secret-requests`) **sin** `vault_id`, `project_id`, `target_item_id` ni `sandbox_id`: `v?` (`1`), `mode` (`create` o `update`), `kind?`, `title?`, `profile?`, `field`, `placeholder?`, `setup_url?`, `base_url?`, `urls`, `notes?` y `proxy_proposal?`. En `update`, `profile` nombra un perfil **de este sandbox** (emitido o añadido) y el proxy lo traduce al ítem de ese perfil en su grant; un perfil que el sandbox no tiene, también uno del proxy que es de otro sandbox, recibe el mismo `404 klav_not_found` que un nombre que no existe (T302). En `create`, `profile` no va. El proxy comprueba, en este orden, que el interruptor `sandbox_secret_requests` de la cuenta está encendido (`403 klav_secret_requests_off`), que no está en pausa (`423 klav_agents_paused`), que la persona dejó pedir al emisor del sandbox (`klav proxy issuer add --secret-requests`; si no, `403 klav_secret_requests_off`), y `validate_for_sandbox`; sella la propuesta para la cuenta (`0x25`, especificación §13.14) con `proposal.sandbox_id` puesto por él, y la manda con `sandbox`. Antes de mandarla mira el tope de 6 creadas por sandbox y hora con lo que él mismo levantó (`429 klav_rate_limited` con `Retry-After`); los de 2 pendientes por sandbox y 10 por proxy los mira el servidor, con el candado de la cuenta (su `429` llega igual). Una propuesta idéntica a una pendiente del mismo sandbox vuelve con el ID de esa y `already_open: true`, sin contar en el tope; el proxy comprueba que esa solicitud es de este sandbox, de este proxy y del mismo `proposal_digest` antes de darla (si no, `502 klav_not_allowed`). La respuesta es `200 { v: 1, request_id, status: "pending", expires_at, already_open?, next }`.
  - **`GET /_klav/secret-requests/{id}?wait=N`**: `wait` son segundos en dígitos (5 como mucho; otra cosa es `400 klav_bad_request`), y más de 25 se recorta a 25; sin `wait`, responde al momento. El proxy lee la solicitud del servidor (`GET /v1/agent/secret-requests/{id}`) y solo contesta si es de este proxy y su `sandbox_id` es el sandbox atado a la llave: una de otro sandbox, una que no existe y un ID mal formado reciben el mismo `404 klav_not_found` al momento, sin esperar (T311). Es sin estado a propósito: no depende de lo que el proxy recuerde, así que un reinicio o el traspaso del enclave no pierde ninguna. Mientras está pendiente y hay `wait`, espera al servidor sin retener la sesión; cada sandbox tiene **una espera a la vez**, y una segunda recibe `429 klav_rate_limited` con `Retry-After: 1` (una lectura sin `wait` pasa igual). Al terminar la espera vuelve a mirar el sandbox: si terminó mientras tanto, recibe su `401`. Después verifica la decisión con la identidad de la cuenta fijada al emparejar el proxy: la firma de la cuenta sobre el ID, el agente, el `proposal_digest` (el que selló, si lo guarda) y los bytes de la decisión, `attach_sandbox` incluido (T306). Una decisión que no verifica no se usa: `502 klav_not_allowed`. La respuesta es `200 { v: 1, request_id, status, expires_at, field?, proxy_profile?, attached, profile?, next }`:
    - `status` es `pending`, `fulfilled`, `denied` o `expired`; `next` dice en una frase qué hacer;
    - `field` (el campo que guardó la persona) y `proxy_profile` (el perfil que concedió al proxy), solo en `fulfilled`;
    - `attached` es `true` si la decisión firmada añade `proxy_profile` a este sandbox y el proxy ya lo tiene en su grant: desde esa respuesta el sandbox lo llama en `/<perfil>/…` de su reenviador, y la vista lo muestra. Solo se añade un perfil de URL base (ni MCP, ni túnel, ni Postgres, Q6); uno de otro tipo queda concedido al proxy, `attached: false`, y `next` pide un sandbox nuevo que lo incluya. Si el grant del proxy aún no lo trae, el proxy lo refresca (como mucho cada 5 s) y, si sigue sin llegar, responde `attached: false` con un `next` que pide leer otra vez en unos segundos;
    - `profile`, solo en `update`: el perfil del sandbox cuya credencial cambió; su siguiente llamada ya usa el valor nuevo.
  - **Un perfil añadido** sirve solo a ese sandbox, solo mientras sigue vivo y solo mientras el grant del proxy lo trae como perfil de URL base (T301, T308): al terminar el sandbox, por cualquier motivo, se olvida en el barrido siguiente, y una llamada a él recibe el `401` del sandbox. Cuenta en los 4 lugares y el ritmo del sandbox como los demás. La lista del emisor (`GET /_klav/sandboxes/...`) muestra los nombres añadidos de cada sandbox en `attached` (solo si hay), y `klav sandbox ls` los marca `(added)`.
  - **Pausa.** Con el proxy en pausa, las dos rutas reciben `423 klav_agents_paused`, también la lectura: el servidor rechaza toda ruta de agente de un agente en pausa salvo `me`. Al reanudar, la lectura vuelve a responder, y una solicitud sigue su curso en el servidor mientras tanto.
  - **Ritmo y lugares.** Las dos rutas no ocupan ninguno de los 4 lugares de llamada del sandbox ni cuentan en su ritmo de llamadas (Q10 (a)): tienen el suyo, 30 por minuto por sandbox entre las dos (`429 klav_rate_limited` con `Retry-After`).
  - **El archivo de solicitudes** es `<home>/agents/<nombre>.sandbox-requests` (0600, `v: 1`, reemplazado de forma atómica), junto al almacén y aparte de él, para que el almacén siga en el formato que lee un proxy anterior: los perfiles añadidos (sandbox, perfil, solicitud y cuándo) y, de las 16 últimas solicitudes de cada sandbox, su ID, el `proposal_digest` que selló, cuándo la creó, cuándo vence y el último estado que leyó. Nunca un valor, la razón ni la propuesta. Lo de un sandbox terminado se borra en el barrido. En Klav Cloud viaja en el traspaso del enclave (clave `requests` del almacén, que no aparece si está vacío, así que un almacén sin solicitudes es el de antes byte a byte; una imagen anterior rechaza uno que la trae).
  - **Un proxy anterior** no tiene estas rutas y responde como a un perfil `_klav` (`403 klav_not_allowed`), que `klav-forward mcp` traduce a «el proxy es más viejo que este reenviador».
- **`status`, `release`, la vista y las solicitudes de secreto no aceptan una página web.** El puerto local del reenviador no tiene TLS y lo alcanza cualquier página que abra un navegador dentro del sandbox: sin esta regla, un formulario de otro sitio (`POST` sin *preflight*) terminaría el sandbox, y una página con *DNS rebinding* leería su estado (ID, etiqueta, perfiles y vencimiento). Por eso estas rutas rechazan con `403 klav_not_allowed` una petición con el `Origin` o el `Sec-Fetch-Site` de un navegador, o con un `Host` que no sea exactamente `klav-proxy` (el que mandan el reenviador y `klav-forward status`), `127.0.0.1:<puerto>` o `localhost:<puerto>`. Una página que cambia su nombre a `127.0.0.1` sigue mandando su nombre en el `Host`, también en un motor que no manda `Origin` en un `GET` del mismo origen. El rechazo llega antes de mirar el sandbox: no lo termina, no gasta nada y no cuenta como actividad. `claim` no lo necesita: sin el secreto, que la página no tiene, un reclamo no tiene efecto (`401 klav_sandbox_revoked`, o `400` con un cuerpo de formulario). **Lo que queda abierto:** un motor anterior a *Fetch Metadata* que además no mande `Origin` en el `POST` de un formulario de otro sitio no trae ninguna de las dos cabeceras, y contra `127.0.0.1:<puerto>` su `Host` es válido: esa página puede terminar el sandbox, y su `GET` a ciegas a `status` cuenta como actividad (el mismo hueco que la nota de `modelo-de-amenazas.md` §5.17 nombra para el puerto local). Y si `klav-proxy` resuelve a una dirección local dentro del sandbox y el reenviador escucha en el puerto 80, un `GET` a ciegas de otro sitio a `http://klav-proxy/_klav/status` pasa también en un navegador actual, porque ese nombre no es un origen de confianza y no lleva `Sec-Fetch-Site`: no lee la respuesta ni termina el sandbox, pero cuenta como actividad y lo mantiene vivo hasta su vencimiento.

- **Por qué terminó un sandbox.** A la llave que lo reclamó, `status` y las llamadas le responden el `401` con un `message` que dice el motivo que el proxy ya conoce: lo paró su emisor, se acabó su tiempo (`klav_sandbox_expired`), pasó una hora sin una conexión suya, la señal de robo, su reenviador lo soltó (`klav-forward down`), la persona quitó o revocó a su emisor, o la persona lo revocó. El código es `klav_sandbox_revoked` salvo con el tiempo acabado. El `next` es el mismo de siempre. El motivo vive en la memoria del proxy (los 1024 últimos fines): tras reiniciarlo, y para cualquier llave que no reclamó ese sandbox, la respuesta es la general, la misma que recibe un sandbox que no existe o un secreto equivocado, así que el motivo no le dice nada a quien no tiene la llave. `claim` no mira la llave de un sandbox terminado: responde siempre el texto general, salvo en la señal de robo, donde las dos llaves reciben el mismo texto, que dice que fue un segundo reclamo y no dice cuál reclamó primero.
- **`status` con los agentes en pausa.** Si la última respuesta del servidor al refresco del grant del proxy (cada 30 s) fue `agents_paused`, `status` de un sandbox vivo responde `423 klav_agents_paused`, y vuelve a `200` con el primer refresco bueno. Solo ese refresco lo decide: no nombra a ningún emisor, así que dice si el proxy mismo está en pausa (todos los agentes, o el proxy). La pausa de **un** emisor la recibe solo en sus llamadas, del servidor, y su `status` sigue diciendo que está vivo (pendiente). La pausa no termina el sandbox, y `status` cuenta como actividad también entonces, así que una pausa larga no lo termina por inactividad.
- **El reclamo** (`secret` en base64url, 1 KiB de cuerpo como mucho):
  - un sandbox que no existe, ya terminado o un secreto equivocado reciben el mismo `401 klav_sandbox_revoked`; uno vencido, `401 klav_sandbox_expired`;
  - el proxy anota la llave en el archivo de canales **antes** de pedir al servidor `sandbox.claimed` (§8.8) con su `channel_key_sha256`, y solo con la respuesta da el secreto por gastado y liga el sandbox a la llave;
  - si el servidor rechaza el **primer** intento, no registró nada: la llave se olvida y el secreto no se gasta (`423 klav_agents_paused`, `401 klav_sandbox_revoked` o `403 klav_not_allowed`). Un `404` sin código, de un servidor sin esta ruta, es `403 klav_not_allowed` con el mensaje de que el servidor es más viejo que el proxy;
  - si no responde, o responde 5xx o `429`, el proxy no sabe si lo registró: responde `503 klav_server_unreachable`, deja la llave anotada y **solo esa llave** puede volver a reclamar. Desde ahí la llave sigue anotada hasta que el sandbox termine, **aunque el servidor rechace un reintento**: el rechazo de un reintento (una pausa, que el servidor mira antes que el reclamo) no dice nada del intento cuya respuesta se perdió;
  - un `409 sandbox_claimed` del servidor para una llave que ya estaba anotada cuenta como registrado: solo esa llave se le mandó para ese sandbox. Para una llave que este mismo intento anotó, el servidor tiene el reclamo de una llave de la que el proxy no sabe nada: es la señal de robo;
  - una llave ya anotada para **otro** sandbox no puede reclamar este: recibe `401 klav_sandbox_revoked` y el secreto no se gasta. Cada reenviador tiene una llave del canal y un sandbox (ADR 0036 §5), y una llamada corre siempre como el sandbox para el que el servidor la autorizó: si al mirarlo otra vez (abajo) la llave resulta ser de otro, recibe `401 klav_sandbox_revoked`;
  - la misma llave otra vez, con el sandbox ya ligado, recibe el mismo `200` sin registrar nada nuevo; otro reclamo del mismo sandbox mientras uno espera al servidor recibe `429 klav_rate_limited` con `Retry-After: 1`.
- **La señal de robo:** el secreto correcto desde **otra** llave, cuando ya hay una anotada, termina el sandbox con `theft` al momento, y las dos llaves reciben desde ahí `401 klav_sandbox_revoked` con el mismo mensaje, que dice que fue la señal de robo, sin saber cuál perdió. Lo mismo si el almacén dice que el sandbox se reclamó pero el archivo de canales no tiene su llave (se perdió), y si el servidor responde `409 sandbox_claimed` a una llave recién anotada: no se sabe qué llave registró el servidor. El aviso a la persona (*push* `sandbox_theft`) llega con la migración 0019 (capa 5a).
- **Un robo que el proxy no puede confirmar:** el fin `theft` sale después del reclamo pendiente. Si el servidor rechaza uno de los dos porque el sandbox ya acabó para él (venció, su emisor ya no lo es, ya tiene un fin) o no lo conoce, el proxy no sabe si el robo llegó a la bitácora: esa respuesta es la misma cuando el servidor nunca recibió el fin que cuando lo registró y la respuesta se perdió. El proxy no lo descarta en silencio: lo deja en el archivo de canales (los 32 últimos), lo escribe en su registro como aviso y `klav-proxy status` lo muestra (en `--json`, `unconfirmed_thefts`) para que la persona mire su bitácora.
- **Las llamadas a los perfiles** van por el canal como el modo (a) en la escucha local (§8.7): `METODO /<perfil>/<ruta>[?consulta]`, con las mismas reglas y límites. Además:
  - quién llama lo dice la llave, y que no es una página web lo dicen las cabeceras, como en la escucha local: con el `Origin` o el `Sec-Fetch-Site` de un navegador, o con un `Host` que no sea exactamente `127.0.0.1:<puerto>` o `localhost:<puerto>`, recibe `403 klav_not_allowed` antes de todo lo demás, sin gastar nada ni terminar el sandbox. El proxy no sabe en qué puerto escucha el reenviador, así que vale cualquiera; sin `Host`, con dos, sin puerto o con `[::1]` (el reenviador solo escucha en `127.0.0.1`) se rechaza. El reenviador pasa los bytes sin mirarlos, así que esta comprobación es del proxy, en cada petición de una conexión que sigue abierta. Así una página en un navegador que un agente maneja dentro del sandbox no usa los perfiles, tampoco cambiando su nombre a `127.0.0.1` (*DNS rebinding*);
  - solo una llave ligada a un sandbox vivo llama (`401 klav_sandbox_revoked`, o `401 klav_sandbox_expired`), y solo a los perfiles con que empezó el sandbox (otro recibe `403 klav_not_allowed`, como un perfil que el proxy no tiene);
  - cada sandbox tiene su propio ritmo, 60 llamadas por minuto entre todos sus perfiles, además del de cada perfil (`429 klav_rate_limited` con `retry_after`). Una llamada que pasa de uno de los dos no cuenta en ninguno: un sandbox sobre su ritmo no gasta el del perfil, que comparten los demás. Los ritmos se miran después de tomar sitio y leer el cuerpo, así que una llamada rechazada por falta de sitio o por un cuerpo que se detiene tampoco los gasta;
  - un sandbox ocupa como mucho 4 de las 16 peticiones a la vez (la siguiente recibe `429` con `retry_after: 1`). Al terminar el sandbox se cierran sus conexiones (ver **Límites**) y sus peticiones en curso se cortan al momento, con un error, y sueltan lo que ocupan: también un *stream* abierto (§8.7). El proxy se entera del fin al momento cuando lo decide él (`stop`, robo, `released`) o en su barrido, cada 30 s (TTL, inactividad, emisor quitado y las revocaciones de la persona); una revocación también la sabe en la siguiente llamada que el servidor rechaza. Una pausa corta las llamadas en curso de todos sus sandboxes cuando el proxy la lee al refrescar su grant (cada 30 s); la pausa de un solo emisor, cuando el servidor rechaza una llamada de uno de sus sandboxes con `agents_paused`;
  - la respuesta pierde además `Set-Cookie` y `Set-Cookie2`: una cookie del proveedor es una credencial suya, que serviría sin el proxy y después del sandbox. También pierde `WWW-Authenticate` (ADR 0036 §7, nota del 2026-11-19; T148): con ella, un cliente MCP empezaría un inicio de sesión OAuth con el proveedor y obtendría un token que sirve sin el proxy. Un programa de este Mac las sigue recibiendo;
  - cada `POST /v1/agent/access` lleva `sandbox` (§8.3), y el servidor lo rechaza si el sandbox terminó, venció o su emisor ya no lo es o está en pausa. El proxy responde entonces `401 klav_sandbox_revoked` (o `423 klav_agents_paused`) sin descifrar nada. Si el emisor ya no lo es, o el sandbox terminó en el servidor, el proxy lo termina en su barrido siguiente; una pausa no lo termina, y al reanudarse el sandbox vuelve a llamar;
  - una llamada en `ask` recibe `409 klav_approval_pending` con su aprobación, y el proxy la recuerda por sandbox. El servidor identifica la aprobación por su **mismo destino** (§8.3), que para `proxy` incluye el método, el host, la ruta sin la consulta y el `sandbox`: la solicitud del sandbox A, pendiente o aprobada, nunca sirve al sandbox B ni a una llamada de este Mac, y cada uno pide la suya;
  - si el sandbox termina o vence mientras su llamada espera al servidor, el proxy lo mira otra vez antes de poner la credencial y responde `401 klav_sandbox_revoked` o `401 klav_sandbox_expired`, sin llamar al proveedor.
- **Toda llamada por el canal** de una llave ligada cuenta para la inactividad (§8.9).
- **El archivo de canales** es `<home>/agents/<nombre>.sandbox-channels` (0600, `v: 1`, reemplazado de forma atómica), junto al almacén y aparte de él, para que el almacén siga en el formato que lee un proxy anterior. Guarda el `SHA-256` de cada llave del canal y si el servidor ya registró el reclamo, y los robos que no pudo confirmar (el ID del sandbox y cuándo); nunca una llave ni un secreto. El proxy no arranca con uno que no puede leer. Una llave se borra cuando su sandbox terminó y el servidor tiene el fin.
- **El archivo del latido** (decidido por Omar el 2026-11-13, ADR 0036, «Las preguntas abiertas de la capa 5a (2026-11-13)»; se aparta de E3.3, que pone `seq` en el almacén del proxy) es `<home>/agents/<nombre>.sandbox-heartbeat` (0600, `v: 1`, reemplazado de forma atómica), junto al almacén y aparte de él por la misma razón: `{ v, store_epoch, logged, seq, kept? }`, la época del almacén, si el servidor ya tomó su `sandbox.store_reset`, el último `seq` usado (guardado antes de mandarlo) y el latido que una pausa retuvo, que sale tal cual al reanudarse (§8.8). Uno que falta, no se lee o es de otra versión no impide arrancar: empieza una época nueva, que solo registra otro `sandbox.store_reset`.
- **Límites.** Cualquiera que llegue al puerto puede terminar un *handshake* con una llave desechable, así que nada de lo que haga antes de ligarse a un sandbox retiene al proxy mucho tiempo:
  - 3 s por *handshake*, cada uno aparte, y 64 a la vez (el siguiente espera en la cola del sistema);
  - 256 conexiones abiertas en total y 16 por llave: un sandbox no puede ocupar las de los demás. La que pasa del límite de su llave se cierra tras el *handshake*;
  - de ellas, 32 como mucho con una llave sin sandbox (reclamos en curso, sondeos). Cuando están todas, la más vieja se cierra para dejar sitio a la nueva (con los 5 s de gracia del apagado, para que salga una respuesta en camino), así que retenerlas pide un chorro constante de conexiones, y un reclamo nuevo entra igual. Una conexión que aún no mandó ni un byte se cierra al momento, sin gracia: un chorro de 32 *handshakes* o más entre el de un reenviador y la cabecera de su reclamo hace fallar el reclamo mientras dure, y el reenviador reintenta. Un reclamo en curso de la conexión cerrada termina igual: corre aparte, con el plazo del cliente HTTP de Klav para llegar al servidor (10 s para conectar, 60 s en total), y un reintento con la misma llave recibe entretanto `429` y después el `200`. Con el `200` de un reclamo, todas las conexiones de esa llave dejan de contar como sin sandbox en ese mismo momento, así que ninguna se puede cerrar para hacer sitio;
  - la cabecera de cada petición debe llegar en 20 s, y una conexión ociosa se cierra a los 20 s; una respuesta en la que el proxy sigue trabajando (una aprobación que espera) no cuenta;
  - el canal acepta el semicierre (`half_close`), para que el reenviador pase el fin de envío de quien llama y reciba igual la respuesta. A cambio, el proxy ya no nota que quien llama se fue a mitad de una petición: la llamada al proveedor sigue hasta su fin, ocupando uno de los 4 sitios del sandbox y un turno del reenviador hasta los 120 s del plazo del proveedor, o hasta los límites de un *stream* (§8.7). Una conexión que se cierra del todo suelta su respuesta en cuanto el proxy intenta escribirle (el siguiente trozo del proveedor), o al límite de inactividad;
  - una conexión cuya llave no se liga a ningún sandbox en 30 s se cierra, aunque siga pidiendo cosas;
  - una conexión ligada comprueba cada 5 s que su sandbox sigue vivo: al pararlo, revocarlo o vencer, sus conexiones se cierran, aunque sigan pidiendo cosas. Una conexión nueva de esa llave recibe `401` con las reglas de una sin sandbox;
  - lo que queda: los *handshakes* se comparten, y quien llegue al puerto puede retrasar los de todos abriendo conexiones TCP calladas. Por eso el puerto del canal no debería estar abierto a internet si se puede evitar (§9.2 de `self-hosting.md`);
  - el cuerpo de un reclamo, 1 KiB como mucho (`413 klav_bad_request`, sin leer el resto) y en 10 s;
  - al apagarse, cada conexión tiene 5 s para terminar y luego se corta.
- **Registro:** los rechazos que puede causar cualquiera (secreto equivocado, sandbox desconocido o vencido, cuerpo inválido) van a nivel `debug`, para que nadie llene el registro desde fuera; los que solo causa quien tiene el secreto, a `info`.

### 8.11 El reenviador (`klav-forward`)

ADR [0036](decisiones/0036-sandboxes-de-agentes.md) §5, §7 modo (a) y §10. Corre dentro del sandbox y no tiene código de la bóveda: no descifra nada ni firma como agente. El modo (a), con URL base; la puerta MCP (modo c) es un perfil del modo (a) con los límites de un *stream* del proxy (§8.7), y `HTTPS_PROXY` (modo b, [ADR 0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §1.1, capa 6) abajo.

- **`klav-forward up [--daemon] [--port 8790] [--state-dir DIR] [--profile-file RUTA] [--no-skill] [--json]`:**
  1. lee el paquete de `KLAV_SANDBOX`, mira si ya hay algo que hacer con él (**Antes de arrancar**, abajo) y se lo pasa a un proceso hijo suyo por una tubería, nunca por sus argumentos ni su entorno (el hijo arranca sin `KLAV_SANDBOX`);
  2. el hijo abre `127.0.0.1:PUERTO` (un puerto ocupado falla con `klav_forward_port_in_use` antes de enviar el reclamo. Para decir quién lo tiene, pregunta antes `GET /_klav/status` en ese puerto: otro reenviador, `klav-proxy` (cuyo puerto por defecto también es 8790), otro programa, o no se sabe. Con otro reenviador, el `next` manda a `klav-forward status`, nunca a otro `up` con el mismo paquete ni a otro puerto: puede ser el reenviador de este mismo sandbox, y otro reclamo el proxy lo tomaría por un robo. Con `klav-proxy` u otro programa, dice que esta ejecución no reclamó nada, así que no gastó el paquete, y manda a `up --port <un puerto libre>` o a mover el otro programa, `klav-proxy serve --port <otro puerto>`. Con uno que no respondió a tiempo, que podría ser un reenviador de este mismo sandbox, manda a `klav-forward status` y a decir a la persona qué tiene el puerto, nunca a otro puerto. Ningún `next` manda a reintentar en bucle), escribe la **marca de reclamo** (abajo) antes del primer byte del reclamo, genera en memoria la llave del canal y reclama el sandbox por el canal (§8.10). Mientras el proxy o el servidor de Klav no respondan (`klav_proxy_unreachable` tras conectar, los códigos `klav_channel_*` transitorios de DNS, TCP o TLS, `klav_server_unreachable`, `klav_rate_limited`), guarda el secreto en memoria y reintenta hasta 120 s; una llave TLS rechazada por el pin (`klav_channel_pin_mismatch`) no se reintenta, y cualquier otro rechazo es definitivo;
  3. con el reclamo hecho o rechazado, olvida el secreto;
  4. escribe, sin secretos: su estado (`state.json`, 0600, `v: 1`, con su PID, su puerto y lo que el proxy dijo del sandbox; si el reenviador sale porque el proxy revocó el sandbox, el rechazo va aparte, en `ended.json`, abajo) en `$KLAV_FORWARD_HOME` o `~/.klav-forward` (0700 si `up` lo crea), y las líneas de *shell* con `KLAV_FORWARD_URL` y `KLAV_FORWARD_<PERFIL>_URL` en `/etc/profile.d/klav-forward.sh`, o en `~/.klav-forward/env.sh` si no puede escribir ahí (sin ser *root*), y lo dice. Reemplaza `/etc/profile.d/klav-forward.sh` aunque no lo haya escrito él: todavía no comprueba de quién es (pendiente);
  5. instala la skill de Klav en `~/.claude/skills/klav/` y `~/.agents/skills/klav/` si no hay una, o reemplaza una copia sin cambios de una versión publicada anterior; una editada, ajena, igual o más nueva no la toca (ADR 0036 E1.4);
  6. con `--daemon`, el hijo sigue en segundo plano, en su propio grupo de procesos, con su registro en `forward.log` (0600); sin él, `up` espera a que el hijo termine. `SIGTERM` (o Ctrl-C) lo para **sin soltar el sandbox**; `SIGHUP` no lo para. Solo `klav-forward down` (abajo) lo suelta en el proxy. Al vencer el sandbox, el reenviador tampoco sale solo: lo anota en su registro y sigue escuchando, y cada herramienta recibe `401 klav_sandbox_expired` con su `next` (las dos cosas, decididas por Omar el 2026-11-13, ADR 0036). Un sandbox revocado, en cambio, no vuelve: cuando el `GET /_klav/status` de cada 5 minutos (**El relevo**, abajo) responde `klav_sandbox_revoked` más de 10 minutos antes de su `expires_at` (más cerca, puede ser el fin por su tiempo de un proxy que se reinició o es anterior, que lo dice así), el reenviador lo anota en su registro, guarda el rechazo en `ended.json` si `state.json` sigue siendo suyo, cierra su *socket* de control, deja libre el puerto y sale con `5`. `state.json` no cambia: queda tal como lo lee cualquier versión de `v: 1`. `ended.json` (0600) es `{ "v": 1, "sandbox_id", "refusal": { "status", "error", "message", "next" } }`, sin secretos. Se lee así:
     - `status`, y `up` con el mismo paquete, primero preguntan en el puerto: si un reenviador responde, vale su respuesta y `ended.json` no cuenta. Si ninguno responde y `ended.json` es del sandbox de `state.json`, dicen su rechazo, con `5`;
     - un `ended.json` de otro sandbox no cuenta;
     - uno con otro `v`, o que no se puede leer, no cuenta para `up`, que sigue al paso de la marca de reclamo y responde `klav_forward_already_claimed`: nunca reclama otra vez. `status` responde `klav_forward_not_running` (`1`) diciendo que el reenviador paró y que el archivo es de otra versión o no se puede leer;
     - `down` no lo toca: no hay nada que parar. `down --if-other-package` con el mismo paquete tampoco. El reenviador de un paquete nuevo lo borra en cuanto escribe su `state.json`.

     Tras la salida, una herramienta que llama al puerto del reenviador recibe «conexión rechazada», sin `Klav-Error`: eso quiere decir correr `klav-forward status`, que dice por qué. Con los agentes en pausa (`423`) sigue corriendo. Al vencer, sigue preguntando cada 5 minutos, para que el proxy no lo termine por inactividad, pero lo anota en su registro una sola vez.
- **El relevo:** cada conexión local abre una conexión propia del canal y pasa los bytes tal cual, en los dos sentidos; el proxy lee la petición, aplica el perfil y responde cada rechazo con su `Klav-Error` (§8.10). Los límites (constantes de `klav_forward::forward`, también en `self-hosting.md` §9.2):
  - una conexión local no toma turno hasta su primer byte, que tiene que llegar en 20 s (`FIRST_BYTE`); una que no manda nada se cierra sin ocupar nada;
  - 12 turnos para llamadas (`MAX_RELAYED`, por debajo de las 16 conexiones por llave del proxy) y 2 aparte para `GET /_klav/status` (`STATUS_LANE`), así que `klav-forward status` nunca espera a una llamada;
  - una llamada espera un turno 10 s como mucho (`TURN_WAIT`), y como mucho 64 conexiones esperan a la vez (`MAX_WAITING`). Pasado eso, el reenviador responde él mismo `503` con `Klav-Error: klav_forward_busy` y `{error, message, next}`: nunca se queda colgada;
  - cuando el proxy cierra su lado (por ejemplo, tras sus 20 s sin petición en una conexión que un cliente guarda abierta), el reenviador cierra el lado local enseguida y el turno vuelve; si quien llama cierra su lado de envío, el proxy lo sabe, responde y cierra;
  - **al cerrar una conexión local** (tras la respuesta del proxy, tras su propio `503` o al pasar de `MAX_WAITING`), el reenviador termina su lado de envío y lee y descarta durante 1 s como mucho (`DRAIN`) lo que quien llama siga mandando, hasta que cierre el suyo. Un *socket* que se cierra con datos sin leer se reinicia (RST), y el reinicio puede llevarse una respuesta que quien llama aún no leyó. El turno y la conexión del canal vuelven antes de esa espera. Las conexiones que pasan de `MAX_WAITING` se cierran así hasta 64 a la vez; más allá, reciben el `503` sin esperar y su cierre puede reiniciarlas;
  - una conexión sin un byte en ninguno de los dos sentidos durante 660 s se cierra (`RELAY_IDLE`, más que los 60 s del servidor de Klav y los hasta 600 s del proveedor que el proxy puede esperar), y las conexiones del canal llevan *keepalive* de TCP (60 s sin tráfico, luego una sonda cada 15 s). El reclamo dice ese límite (`relay_idle_secs: 660`, ADR 0058 §4) y el proxy lo guarda con la llave: así nunca espera a un proveedor más de 630 s por ese sandbox. Un proxy anterior rechaza el campo con `400 klav_bad_request` antes de mirar el secreto, y el reenviador reclama otra vez sin él; el actual rechaza igual un `relay_idle_secs` menor de 60 o mayor de 86 400. El proxy guarda el campo en su archivo de canales, que un proxy anterior no lee: antes de volver a un proxy anterior al ADR 0058 hay que terminar los sandboxes que reclamaron reenviadores actuales (la llave se borra cuando el sandbox terminó y el servidor tiene el fin). Una respuesta lenta que sigue llegando no se corta. Cada 5 minutos el reenviador pregunta `GET /_klav/status`, que cuenta como actividad, para que el proxy no termine por inactividad un sandbox que solo está callado. Si la respuesta es `klav_sandbox_revoked`, el reenviador sale (paso 6 de `up`).
- **Cuando no llega al proxy,** responde él mismo, después de leer la cabecera de la petición, y cierra la conexión. Un fallo al abrir el canal dice su etapa con su propio código: `klav_channel_dns_failed` (DNS), `klav_channel_tcp_timeout` o `klav_channel_tcp_failed` (TCP), y `klav_channel_tls_timeout`, `klav_channel_tls_failed` o `klav_channel_pin_mismatch` (TLS; este último solo cuando la verificación TLS rechazó la llave presentada). Todos son `503` con `Klav-Error` y `{error, message, next}`. `klav_proxy_unreachable` queda para las llamadas propias del reenviador, la subida de Postgres y el `CONNECT` del modo (b) cuando la respuesta se pierde tras conectar; una respuesta retransmitida que se corta cierra el flujo de quien llama y deja `relay cut:` en el registro. Cada fallo de apertura deja además una línea sin secretos en `forward.log` con su tipo y los milisegundos transcurridos.
- **Antes de arrancar,** `up` mira tres cosas, en este orden, sin conectarse al proxy por su cuenta:
  1. un reenviador de este directorio de estado que responda por este sandbox: `state.json` con el ID del paquete y, en su puerto, un `GET /_klav/status` que responde `200` con ese ID. Si lo hay, ya corre: `up` lo dice («already running… nothing to do»; con `--json`, `{"status": "running", sandbox, url}`) y sale con `0` sin reclamar. Si ese reenviador responde con un rechazo que lleva en `Klav-Error` un código de Klav (el sandbox revocado o vencido, los agentes en pausa, el proxy o el servidor sin responder, el reenviador ocupado), `up` lo dice como `status`, con su código. Cualquier otra cosa en ese puerto (una respuesta sin código de Klav, como el `404` de un servidor de desarrollo, una cortada o ninguna en 15 s, el plazo de conexión del reenviador más 5 s) no cuenta como reenviador: pasa al paso siguiente;
  2. si ningún reenviador responde, si el sandbox ya se reclamó desde aquí: su marca de reclamo (cualquier cosa salvo «sin archivo», también una que no se puede leer) o un `state.json` que lo nombra, que solo se escribe tras un reclamo con éxito. Así se ve también un directorio de antes de la marca, pero solo mientras su `state.json` siga ahí y se pueda leer: un reenviador que paró de forma normal lo borra, y uno que no se puede leer cuenta como ausente. Si es así, `up` responde `klav_forward_already_claimed` y sale con `1`: el paquete ya se usó desde aquí y otro reclamo terminaría el sandbox como un robo. El `next` manda a pedir un sandbox nuevo (`klav sandbox start`), nunca a otro `up`. El mensaje nombra el sandbox, nunca el paquete ni nada de su secreto. La marca se lee aunque el directorio no sea privado: una marca plantada solo puede hacer que `up` se niegue;
  3. solo de camino a un reclamo nuevo, que el directorio de estado, y `claimed/` si existe, sean privados de este usuario: suyos, y sin permiso de escritura para el grupo ni para otros. Si no, `up` responde `klav_forward_state_not_private` y sale con `1`, sin reclamar; el `next` dice cómo arreglar ese mismo directorio (`chmod 700` del que falla, el de estado o `claimed/`) y que esta ejecución no reclamó nada. Nunca dice que el paquete no se usó, porque no lo miró, ni manda al agente a otro directorio: otro `--state-dir` lo elige solo la persona, y solo si el paquete no se usó desde ningún sitio. Va después de los otros dos a propósito: un reenviador que ya corre en un directorio así no se rompe (`up` otra vez sigue diciendo que corre), y un paquete ya reclamado desde ahí, o desde un `claimed/` de otro usuario que este no puede leer, recibe `klav_forward_already_claimed`, nunca una invitación a reclamarlo desde otro directorio. Un directorio que `up` creó con #317 tiene el modo que daba la `umask` (0755 con la habitual, que pasa; 0775 con una `umask` de 002, que se rechaza).

  Solo cuenta como vivo un reenviador que responde, así que un `state.json` que quedó, un demonio muerto u otro programa en su puerto pasan al segundo paso: nada en el primero hace parecer sin reclamar un sandbox reclamado. Si `state.json` nombra a otro sandbox (otro `up` lo reescribió en el mismo directorio) o no se pudo guardar, un reenviador vivo de este sandbox no se ve desde aquí, y el mensaje lo dice así: ningún reenviador responde por él **desde este directorio de estado**.
- **La marca de reclamo** es `<estado>/claimed/<sandbox_id>`: JSON `{ "v": 1, "sandbox_id": "…", "at": <Unix ms> }`, con `at` el momento en que empezó a reclamar. No es secreta: nunca lleva el secreto, un *hash* de él ni el paquete. El archivo va con modo 0600, y `claimed/` y el directorio de estado con 0700 cuando `up` los crea; si ya existían, conservan su modo. **El directorio de estado tiene que ser privado de este usuario:** en uno donde otro usuario puede escribir, ese usuario puede borrar la marca (y un `up` posterior vuelve a reclamar, lo que el proxy toma por un robo) o plantar una para un ID de sandbox que conozca (y `up` se niega a arrancar). Por eso `up` rechaza uno que no lo es antes de un reclamo nuevo (paso 3), y el hijo lo vuelve a mirar antes de escribir la marca (`klav_forward_cannot_record` si no). La marca se escribe de una vez:
  - un archivo temporal nuevo (`O_EXCL`, con un nombre aleatorio, así que nada que estuviera ya en ese nombre se escribe a través), sincronizado, que se enlaza a su nombre solo si no hay otra marca. Donde el sistema de archivos no tiene enlaces duros, un `rename` tras comprobarlo; ahí dos `up` en el mismo instante (cada uno con su `--port`) pueden poner los dos su marca y reclamar los dos, porque un `rename` no ve el del otro. Un corte deja una marca entera o ninguna con ese nombre;
  - después se sincronizan `claimed/` y el directorio de estado, para que un apagón tras el reclamo no se lleve la marca ni `claimed/`. Si una de esas sincronizaciones falla, la marca puede no ser durable: el hijo no reclama (`klav_forward_cannot_record`) y quita la marca si la enlazó él. Si la marca queda (puesta con `rename`, o de otro intento), el `next` no dice que el paquete no se usó: dice dónde está y que solo la persona, si sabe que ningún otro `up` corrió con ese paquete, puede borrarla.

  Al leerla:
  - sin archivo, el sandbox no se reclamó desde aquí;
  - con `v: 1`, se reclamó;
  - con otro `v`, cuenta como reclamado y el mensaje dice el formato (de otra versión de `klav-forward`): nunca se lee como ausente;
  - un archivo que no se puede leer o no es una marca cuenta como reclamado.

  El hijo la escribe antes del primer byte del reclamo, porque una respuesta que no llega puede haber ligado ya la llave. Solo la borra si **ningún** intento escribió un byte de su petición (falló la conexión TCP o el *handshake* TLS en todos, o la dirección del paquete no sirve) y si la enlazó él: entonces el proxy no recibió nada, el paquete no se usó, y el `next` dice que `up` puede volver a correr cuando el proxy responda. Una marca puesta con el `rename` no se borra nunca: otro `up` en el mismo instante pudo poner la suya y estar reclamando con ella. Entonces el `next` dice que esta ejecución no usó el paquete, dónde queda la marca y que solo la persona, si sabe que ningún otro `up` corrió con él, puede borrarla; si no, hace falta `klav sandbox start`. Si algún intento llegó a escribir la petición, la marca queda para siempre. Un corte entre la marca y el reclamo (el hijo muere, la máquina se apaga) también la deja: el paquete queda gastado aunque no se haya reclamado, el lado prudente. Si no puede escribirla, no reclama: `klav_forward_cannot_record`, sale con `1` y el paquete sigue sin usar. La marca es del directorio de estado: otro usuario del sandbox, u otro `--state-dir`, no la ve.
- **`klav-forward status [--json]`** pregunta al proxy por el puerto local y sale con `0` si el sandbox está vivo, `5` si fue revocado, `6` si venció, `7` con los agentes en pausa y `1` en lo demás, con el `message` y el `next` del rechazo (`klav_forward_not_running` si no hay reenviador). Si ningún reenviador responde y el suyo salió porque el proxy revocó el sandbox, responde el rechazo que quedó en `ended.json`, con `5`.
- **`klav-forward env [--json]`** imprime las líneas de *shell* (solo URL de `127.0.0.1`). Con `--json`, una sola línea con lo mismo: `{"url": "http://127.0.0.1:PUERTO", "profiles": {"<perfil>": "<url>"…}, "env": {"KLAV_FORWARD_URL": …, "KLAV_FORWARD_<PERFIL>_URL": …}}` (`url` se llama igual que en `up --json`; un perfil cuyo nombre no da una variable falta en los tres, como en las líneas). Sin estado, sale con `1`: el texto de siempre en stderr, o con `--json` el JSON de `klav_forward_not_running` en stdout. La salida sin `--json` no cambió. Las variables no llevan valores de mentira; el único es el de la línea de `northflank login` que `klav sandbox start` da para un sandbox con el perfil `northflank`, después de `eval "$(klav-forward env)"` y con `--host "$KLAV_FORWARD_NORTHFLANK_URL"` ([cli.md](cli.md), `klav sandbox start`; ADR 0036 §5, decisión del 2026-11-16): el proxy quita ese token y pone el real, y el perfil tiene que dejar pasar `GET /v1/login` sin aprobación.
- **`klav-forward mcp [--state-dir DIR]`** (ADR [0053](decisiones/0053-sandbox-mcp.md) §4 y §6, capas 6 y 8) es el servidor MCP del sandbox, por stdio, que las líneas de `klav sandbox start` registran como `klav-sandbox` ([cli.md](cli.md)). No tiene llave ni secreto ni abre un canal propio:
  - **El marco:** JSON-RPC 2.0, un mensaje por línea de 4 MiB como mucho, como `klav mcp`; stdout solo lleva JSON-RPC. Algo que no es JSON (o no es UTF-8, o es más largo) recibe `-32700`; JSON que no es un objeto o un `id` que no es texto ni número, `-32600`; un método desconocido (también el `server/discover` con el que Claude Code prueba primero), `-32601`; una herramienta desconocida, `-32602`. Ninguno lo termina; termina al cerrarse stdin, con `0`. Responde `initialize` con `2025-06-18` o `2025-11-25`, la que pida el cliente, y con `2025-11-25` a cualquier otra; además `ping`, `tools/list` y listas vacías de recursos y *prompts*. `initialize` y `tools/list` funcionan sin reenviador.
  - **`sandbox_info`** (sin argumentos, de solo lectura) lee en cada llamada `state.json` y pide `GET /_klav/sandbox` (§8.10) al reenviador en `127.0.0.1:<puerto>`, con `Host: 127.0.0.1:<puerto>` y sin cabeceras de navegador; el reenviador la pasa al proxy como cualquier llamada. A la vista le añade, sin secretos: `url` (la del reenviador), por perfil `local_url` y `env` (`KLAV_FORWARD_<PERFIL>_URL`; nada si el nombre no da variable o la ruta no es `/<perfil>`), en uno MCP `mcp.url` y `mcp.client_setup` (las mismas dos líneas que `klav sandbox start`, con la URL local en vez de la variable; ninguna si el *endpoint* tiene caracteres que una línea de órdenes leería distinto), en uno de Postgres `pg.port`, `pg.urls` por base, `pg.env` y `pg.psql` de `pg.json` (o `pg.off` con el motivo), y `mode_b` (`https_proxy`, *hosts*, *shims*) de `mode-b/state.json`. Solo cuentan los archivos del sandbox de `state.json`. También `label_by`, `expires_in_minutes`, `scope` («This sandbox can use only the profiles below. It cannot search, list or read the person's vault.») y `next`. Con los agentes en pausa, `paused: true` y un `next` que lo dice.
  - **Los errores** salen con `isError` y `{error, message, next}`: `klav_forward_not_running` (sin `state.json`, nada en su puerto, o un puerto que responde por otro sandbox; si el reenviador salió porque el proxy terminó el sandbox, el rechazo de su `ended.json`); el rechazo del proxy o del reenviador tal cual (`klav_sandbox_revoked`, `klav_sandbox_expired`, `klav_proxy_unreachable`, `klav_forward_busy`…), pero solo si su `Klav-Error` es uno de los conocidos y su cuerpo lo repite; si no, `klav_forward_unexpected_answer` con texto propio. Un proxy anterior a la vista responde con su *fallback* `403 klav_not_allowed`; como un `klav-proxy` en ese puerto respondería igual, pregunta además `GET /_klav/status`: si responde por este sandbox, da `klav_forward_proxy_too_old` («update klav-proxy») con `local`, las URL de `klav-forward env --json`; si no, `klav_forward_not_running`. `klav_forward_no_answer` si el puerto no da una respuesta entera en 30 s, `klav_forward_view_newer` con una vista de otro `v`.
  - **`sandbox_info` desde la capa 8** muestra también lo que la capa 7 añadió a la vista: un perfil que la persona añadió al sandbox desde una solicitud de secreto lleva `attached: true`, el `request_id` que lo añadió (solo si es un ID de solicitud) y `added_by`, con su `local_url` y su `env` como los demás; y `pending_requests`, si la vista las trae: `[{request_id, status, expires_at}]`, solo las que tienen un ID de solicitud y un estado conocido (`pending`, `fulfilled`, `denied`, `expired`). Sin solicitudes, la clave no aparece.
  - **`request_secret`** (capa 8) pide a la persona un secreto que falta o cambió, por `POST /_klav/secret-requests` (§8.10) al reenviador, con la misma cabecera `Host` de *loopback*, sin cabeceras de navegador y con su `content-length` exacto. Sus argumentos: `reason` (obligatorio), `mode` (`create`, por omisión, o `update`), `type` (o `kind`: `api_key`, por omisión, `login`, `note`, `ssh_key` o `totp`; solo en `create`), `title`, `profile` (solo en `update`, y obligatorio ahí: el nombre de un perfil de este sandbox), `field` (por omisión el del tipo, como `api_key` o `password`; obligatorio en `update`), `placeholder`, `setup_url`, `base_url`, `urls`, `notes`, `proxy_proposal` (`preset`, `profile`, `upstream`, `header`, `prefix`, `methods`, `ask_methods`, `path_prefixes`, `rate_per_minute`) y `wait_seconds` (60 por omisión, 600 como mucho). Cualquier otra clave se rechaza **antes de enviar nada**, con `klav_forward_bad_arguments`: así un valor pegado en un campo que no existe nunca sale del proceso. Las que nombran una bóveda, un proyecto, un ítem, un sandbox o un valor (`vault_id`, `project_id`, `item_id`, `sandbox_id`, `value`, `secret`…) dicen por qué no caben; el mensaje nombra la clave solo si parece un nombre de argumento (minúsculas y `_`, 32 caracteres como mucho) y nunca repite su valor. Un cuerpo de más de 16 KiB también se rechaza aquí. El resto lo comprueba el proxy (`validate_for_sandbox`) con sus propias palabras. Un `POST` nunca se reintenta.
  - **`request_proxy_access`** (ADR [0068](decisiones/0068-one-click-setup.md) §8) pide acceso a un servicio, no un valor: `reason` (obligatorio), `preset` (`northflank`, `maple`, `anthropic`, `openai`, `github` o `github-git`) o `upstream`, nunca los dos, y opcionales `profile`, `header`, `prefix`, `methods` (`GET` por omisión, o los del *preset*), `ask_methods`, `path_prefixes`, `setup_url`, `future_sandboxes` y `wait_seconds`. No hay ruta ni formato nuevos: es una solicitud `create` de una `api_key` con su `proxy_proposal`, así que un proxy, un servidor y una app anteriores la entienden. `future_sandboxes` solo añade una frase a `reason`. Rechaza lo mismo que `request_secret` y con la misma regla, y la respuesta nunca dice si la persona ya tenía la credencial.
  - **`get_secret_request`** (capa 8) lee una solicitud de este sandbox con `GET /_klav/secret-requests/{id}[?wait=N]`: `request_id` (un ID de solicitud; otra cosa se rechaza sin enviar nada) y `wait_seconds` (0 por omisión, 600 como mucho).
  - **Las esperas** son lecturas cortas: el `wait_seconds` de una herramienta se gasta en lecturas de 25 s como mucho cada una (el tope del proxy), y ninguna pide más de `?wait=25`. Mientras la solicitud sigue pendiente y queda tiempo, lee otra vez, con al menos 1 s entre el comienzo de dos lecturas. Un `429 klav_rate_limited` en una lectura (otra espera del mismo sandbox, por ejemplo la de `secret-request wait` en segundo plano, o su ritmo de 30 por minuto) se espera según su `Retry-After` (de 1 a 60 s) si cabe en el tiempo que queda, y desde ahí lee sin `?wait` cada 5 s, que el proxy siempre atiende y que cabe en ese ritmo junto a la otra espera. Si ya no queda tiempo, responde pendiente con lo último que leyó, o el `429` si nunca leyó nada. Cada lectura tiene 20 s más que su espera para responder, porque el proxy verifica la decisión y puede refrescar su grant antes de añadir un perfil.
  - **Lo que responden.** De la respuesta del proxy solo pasan sus claves (`request_id`, `status`, `expires_at`, `field`, `proxy_profile`, `profile`, `attached`, `next`); cualquier otra se descarta. Un `next` del proxy pasa tal cual (1 KiB como mucho, sin caracteres de control), porque es el único que distingue «aún no llega al proxy», «no es de URL base» y «no a este sandbox». A eso le añade:
    - **pendiente:** `status: "pending"`, `request_id`, `expires_at`, `attached: false`, `wait_command` (`klav-forward secret-request wait <id> --timeout 10m --json`, con `--state-dir '<dir>'` si no es el de omisión) y un `next` propio: decirle a la persona qué pidió, correr `wait_command` en segundo plano y llamar a `get_secret_request` cuando salga con `0`. `already_open: true` y una nota si el proxy la juntó con una idéntica abierta;
    - **cumplida y añadida** (`attached: true`): `local_url` (`http://127.0.0.1:<puerto>/<perfil>`), `env` (`KLAV_FORWARD_<PERFIL>_URL`), `env_command` y una nota: la variable no está en los *shells* que ya corrían;
    - **cumplida en `update`:** el `local_url` y `env` del perfil que cambió;
    - **cumplida y no añadida**, **rechazada** o **vencida:** el `next` del proxy, sin URL.
  - **Sus errores** salen como los de `sandbox_info`, y además pasan tal cual `klav_secret_requests_off` (`403`: el interruptor de la cuenta o el permiso del emisor), `klav_not_found` (`404`), `klav_bad_request` (`400`), `klav_agents_paused` (`423`) y `klav_rate_limited` (`429`, con `retry_after`). Un proxy anterior a las solicitudes responde con su *fallback* `403 klav_not_allowed` «Klav's credential proxy has no profile with that name.»; con ese texto exacto, y si `GET /_klav/status` responde por este sandbox, sale `klav_forward_proxy_too_old`; un `403 klav_not_allowed` con otro texto (el servidor rechazó al proxy, o es anterior a estas solicitudes) pasa tal cual. Un error después de crear la solicitud lleva su `request_id`.
- **`klav-forward secret-request wait <ID> [--timeout DURACIÓN] [--state-dir DIR] [--json]`** (ADR 0053 §4, capa 8) espera, con las mismas lecturas que `get_secret_request`, a que la persona decida, hasta `--timeout` (`90`, `30s`, `10m` por omisión, `1h`; un día como mucho). Con `--json`, una línea con la misma respuesta que la herramienta (o el error); sin ella, el ID y el estado, el campo, el perfil y si se añadió a este sandbox, y su URL local en stdout, y el `next` en stderr. Nunca imprime un valor. Sale con `0` cumplida, `4` todavía pendiente, `5` rechazada (o el sandbox revocado), `6` vencida (o el sandbox vencido), `7` con los agentes en pausa, `2` si el ID no es de una solicitud (sin repetirlo) y `1` lo demás.
- **`klav-forward down [--state-dir DIR] [--json] [--if-other-package]`** suelta el sandbox en el proxy y para el reenviador de ese directorio de estado, que libera su puerto (nota del 2026-11-12 en el ADR 0036 §14):
  - **El socket de control.** Antes de responder a `up`, el hijo abre `<estado>/down.sock` (un *socket* Unix, 0600, en el directorio de estado, que tiene que ser privado de este usuario) y solo atiende a un proceso de su mismo uid, ni siquiera a *root*. `down` le manda una línea `{"v":1,"op":"down"}`, el reenviador responde `{"v":1,"op":"ready"}` y `down` confirma con `{"v":1,"op":"commit"}`. Solo con esa confirmación el reenviador deja de escuchar en su puerto, pide `POST /_klav/release` por el canal (§8.10) **una sola vez y con 10 s como mucho en total** (`RELEASE_TIMEOUT`, la conexión incluida, sin reintentos), borra su `state.json` y su *socket*, responde una línea con el resultado y sale. `down` nunca manda una señal ni confía en el PID de `state.json`, que tras un reinicio puede ser de otro proceso. El *socket* hace que parar el proceso pida el mismo usuario que una señal (un puerto de *loopback* lo dejaría a cualquier usuario del sandbox); soltar el sandbox, en cambio, ya lo puede pedir cualquier programa local por el puerto en claro (`POST /_klav/release`, arriba), y `down` no cambia eso. La confirmación hace que el resultado sea seguro en los dos lados: un `down` que se rinde antes de `ready` (5 s) nunca confirma, y una petición sin su confirmación nunca se atiende, aunque sus bytes sigan en el *socket* tras irse el cliente; una confirmada sí, aunque el cliente se vaya antes de la respuesta. Esto vale en Linux igual que en macOS. Tras confirmar, `down` espera la respuesta 20 s, más que los 10 s de la liberación. El reenviador lee cada conexión por separado, hasta 16 a la vez y hasta 10 s cada una (5 s para la petición y 5 s para la confirmación): unas pocas conexiones calladas no retienen a `down`. Con 16 abiertas a la vez, la siguiente se cierra en el acto; `down` vuelve a conectarse cada 100 ms durante 5 s y, si en ese tiempo no hay sitio, responde `klav_forward_cannot_stop` (código `1`), con un `next` que dice probar `down` otra vez en unos segundos. Un programa del mismo usuario que las mantenga ocupadas puede impedir `down` todo el tiempo que quiera, igual que podría parar el reenviador con una señal: el *socket* no protege contra el mismo usuario. El reenviador más nuevo de un directorio de estado toma el *socket*: uno anterior que siga vivo ahí ya no se para con `down`. Mientras el hijo todavía reclama, aún no hay *socket*, y `down` dice que no hay nada que parar. Si el hijo no puede abrir el *socket* (una ruta de más de 103 bytes en macOS o de 107 en Linux, por ejemplo), sigue sin él, lo dice en `forward.log` y `up` lo avisa en stderr: a ese reenviador `down` no lo puede parar ni soltar su sandbox, y responde `klav_forward_cannot_stop`; solo una señal lo para, sin soltarlo. Un `--state-dir` más corto lo evita.
  - **Lo que `down` comprueba.** Solo habla con un *socket* de un directorio de estado privado de su dueño, cuyo archivo y cuyo proceso son de ese mismo uid. Cuando el *socket* responde que el reenviador paró, `down` comprueba además que nada escucha ya en el puerto de la respuesta, ni el reenviador de `state.json` en el suyo; si alguno sigue ocupado, responde `klav_forward_cannot_stop` (código `1`) en vez de decir que el puerto quedó libre. Si quien lo ocupa es un reenviador más nuevo del mismo directorio de estado (otro `down` y otro `up` corrieron mientras tanto), lo dice, con su sandbox y con el resultado de la liberación del reenviador que sí paró. Si el reenviador cierra la conexión sin responder (otro `down` lo paró en ese mismo momento) o no confirma a tiempo, `down` mira el estado y el puerto como si no hubiera *socket*: dos `down` a la vez salen los dos con `0`, y el sandbox se suelta una sola vez. Solo si confirmó y no llegó respuesta en 20 s responde `klav_forward_cannot_stop` sin afirmar que el reenviador sigue vivo: puede estar parando o ya haber parado.
  - **El resultado** (`release` en `--json`): `released` (el proxy lo terminó con `released` y su plaza de `--max-live` queda libre; `logged` dice si el servidor de Klav ya lo tiene), `already_ended` (el proxy dijo `klav_sandbox_revoked` o `klav_sandbox_expired`: el emisor lo paró, venció o se revocó), `not_released` (el proxy no recibió la petición o la rechazó: el sandbox sigue vivo en el proxy, aunque nada lo puede usar, hasta `klav sandbox stop`, su TTL o 1 hora sin llamadas) o `unknown` (la petición salió y la respuesta no llegó a tiempo: el proxy termina el sandbox antes de avisar al servidor, así que lo más probable es que sí, y `klav sandbox ls` lo dice). En los cuatro el reenviador queda parado y el puerto libre. Con `--json`: `{"status": "stopped", "sandbox", "url", "release", "logged"?, "release_error"?}`, con el código y el mensaje del rechazo en `release_error` (`{"error", "message"}`), sin su `next`: era para una llamada que falló, y `down` no falló (un «para» ahí cortaría el *setup script* justo antes de su `up`).
  - **Sin reenviador** (sin directorio de estado, que no crea; uno vacío; un `state.json` cuyo PID murió o es de otro proceso; un *socket* que nadie atiende): sale con `0` y dice que no hay nada que parar (`{"status": "not_running", "message"}`), sin crear ni borrar nada. Un `state.json` que no se puede leer o no se entiende sale con `1` y `klav_forward_cannot_stop`: así no se sabe si algo corre. Para saber si el puerto lo tiene un reenviador sin *socket*, hace la misma comprobación que `up` (**Antes de arrancar**, paso 1): si en el puerto de `state.json` responde un reenviador, sale con `1` y `klav_forward_cannot_stop` (puede ser de otra versión de `klav-forward`), sin parar ni soltar nada; su `next` deja a la persona pararlo a mano. `klav_forward_cannot_stop` también sale si el reenviador recibió la petición y no respondió.
  - **Lo que queda después:** la marca de reclamo (el paquete ya se gastó: reclamarlo otra vez sería un robo para el proxy) y las líneas de *shell* (`/etc/profile.d/klav-forward.sh` o `env.sh`, sin secretos; el siguiente `up` las reescribe). Tras cualquier parada, con `down` o con una señal, el sandbox ya no se puede usar: la llave del canal solo vivía en la memoria del reenviador. **Un reenviador nuevo necesita siempre un paquete nuevo de `klav sandbox start`**, y `up` con ese paquete en el mismo puerto y el mismo directorio de estado funciona. Con el mismo paquete, `up` responde `klav_forward_already_claimed`.
  - **`--if-other-package`**, la primera línea del *setup script* de `klav sandbox start` desde el 2026-11-15 ([cli.md](cli.md), `klav sandbox start`; nota de esa fecha en el ADR 0036 §14), para solo el reenviador de **otro** paquete. Lee de `KLAV_SANDBOX` solo el ID del sandbox, igual que `up`, y nunca imprime, registra ni guarda nada más del paquete, tampoco en un error. Decide en este orden, sin contactar, soltar, escribir ni borrar nada antes: el paquete, el `state.json`, si este nombra el sandbox del paquete, la marca de reclamo de ese sandbox y, solo al final, lo de `down`:

    | Caso | Qué hace | Sale con | Línea (`status` en `--json`) |
    |---|---|---|---|
    | El `state.json` de este directorio de estado nombra el sandbox de `KLAV_SANDBOX` (el *script* corre otra vez con el mismo paquete) | Nada: ni el *socket*, ni la liberación, ni un archivo, esté su reenviador vivo, ocupado o muerto. El `up` siguiente hace lo mismo que sin esta línea: dice que ya corre; pasa el rechazo del proxy para ese sandbox con su código (`5` revocado o no permitido, `6` vencido, `7` con los agentes en pausa, `1` lo demás); o, si su reenviador murió, se niega con `klav_forward_already_claimed` (`1`) | `0` | «The forwarder of this state directory is for this package's sandbox «…» (…): left alone, nothing stopped.» (`same_package`, con `sandbox`) |
    | `KLAV_SANDBOX` no está, está vacía o no es un paquete | Nada: no sabe qué reenviador es el de este paquete. El `up` siguiente da su propio error | `0` | «KLAV_SANDBOX is not set, so …» o «KLAV_SANDBOX does not hold a Klav sandbox package, so … nothing stopped.» (`no_package`) |
    | El `state.json` no se puede leer | Nada, por lo mismo | `0` | «This state directory's state.json cannot be read (…), so … nothing stopped.» (`unreadable_state`) |
    | Ninguno de los anteriores, pero la marca de reclamo de este paquete está en este directorio de estado (cualquiera menos ninguna: una que no se lee o de otra versión cuenta, como en `up`). Es el caso de un paquete viejo repetido sobre el reenviador de uno más nuevo, o del reenviador de este paquete vivo sin `state.json` | Nada: el paquete ya se gastó aquí, así que el `up` siguiente se niega con `klav_forward_already_claimed` (`1`), igual que sin esta línea, y el reenviador que corre sigue | `0` | «This package's sandbox (…) was already claimed from this state directory: nothing stopped; `klav-forward up` says what to do.» (`already_claimed_here`) |
    | No hay `state.json`, o nombra otro sandbox, y este paquete no se reclamó aquí | Lo mismo que `down` sin la opción, en todos los casos de arriba: suelta ese sandbox y para su reenviador, o no hay nada que parar | lo de `down` | lo de `down` |

    En el último caso termina pronto (10 s como mucho si el proxy no responde, 15 s si otro programa tiene el puerto de un `state.json` viejo y no contesta) y, salvo `klav_forward_cannot_stop`, con `0`. Ese `1` viene del reenviador de otro paquete, que tiene el puerto: con `set -e` para el *script* antes de `up`, que con el puerto ocupado tampoco arrancaría. Sin la opción, `down` no mira `KLAV_SANDBOX` y para el reenviador de este mismo paquete: en un *setup script* que se repite, el `up` siguiente se negaría con `klav_forward_already_claimed`. Un `klav-forward` anterior a esta opción sale con `2` (`unexpected argument '--if-other-package' found`, o `unrecognized subcommand 'down'` si es anterior a `down`), sin tocar nada.
- **El modo (b)** ([ADR 0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §1, §1.1 y §3; capa 6), para las herramientas que no aceptan una URL base (`northflank forward` y su WebSocket):
  - **Cuándo.** Solo si la respuesta al reclamo trae `hosts` no vacío (§8.10): el `upstream` de cada perfil (`host`, o `host:puerto` fuera del 443) y sus *tunnel hosts* (`*.base` para una etiqueta). Un proxy anterior no manda `hosts`: el modo (b) queda apagado y `status` dice que el proxy es anterior. Una entrada que no es un nombre (una IP) se deja fuera y pasa sin tocar.
  - **Los certificados.** Tras el reclamo, el hijo pide a `klav-core` (`sandbox_ca::issue`, *feature* `sandbox-ca`) la CA efímera y su única hoja para esos nombres, válidas desde 5 minutos antes hasta el `expires_at` del sandbox y nunca más de 24 h. La llave de la CA se borra dentro de `klav-core` antes de volver, así que antes de que corra ninguna herramienta; la de la hoja queda en la memoria del hijo como un `TlsSigner`, que solo firma el `CertificateVerify` de un servidor TLS 1.3.
  - **El puerto** `127.0.0.1:8791` (`--mode-b-port`; `0` toma uno libre) se abre después del reclamo. Si está ocupado, el modo (b) queda apagado con el motivo y el modo (a) sigue igual: nunca impide un reclamo.
  - **Los archivos,** sin secretos, en el directorio de estado: `mode-b/ca.pem` (0644, `NODE_EXTRA_CA_CERTS`), `mode-b/bundle.pem` (0644: el *bundle* del sistema, de `SSL_CERT_FILE` al arrancar o de su sitio habitual en Debian, Fedora, openSUSE, Alpine o macOS, y después `ca.pem`; para `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` y `CURL_CA_BUNDLE`), `mode-b/state.json` (0600, `v: 1`: PID, sandbox, puerto, `hosts`, *shims* y el *bundle* del sistema usado), `mode-b/seen.json` (lo que vio el puerto) y los *shims* de la tabla de `klav-forward` en `bin/`: `northflank` si un perfil se llama así (la convención del borrador 0043 §1) y `gh` si un perfil abre `api.github.com` en el 443, se llame como se llame (ADR [0068](decisiones/0068-one-click-setup.md) §5). Nunca el almacén de confianza del sistema (T285). `state.json` sigue siendo `v: 1` y sin `hosts`. Los borran `down`, una señal o el fin del sandbox, y `down` cuando no responde ningún reenviador; el `cannot_stop` no los toca.
  - **Las líneas de *shell*** solo añaden, si hay *shims*, `export PATH='<estado>/bin':"$PATH"`. Nunca exportan `HTTPS_PROXY`: lo ponen solo `klav-forward run [--profile P] -- COMANDO` y los *shims*, para un comando cada vez, con `HTTPS_PROXY` y `https_proxy`, `NO_PROXY` y `no_proxy` (`127.0.0.1,localhost`), `NODE_USE_ENV_PROXY=1` y las variables de confianza de arriba; `HTTP_PROXY` nunca. El *shim* busca el comando real en `PATH` sin su propio directorio. El de `gh` pone además `GH_TOKEN=klav-placeholder`, sin el que `gh` no llama y que gana a cualquier token que ya hubiera en el sandbox, y `GIT_SSL_CAINFO` con `bundle.pem`, para el `git` que `gh` ejecuta. `run` sale con `1` (`klav_forward_mode_b_off`) si el modo (b) no está encendido o nadie escucha en su puerto, `2` con un perfil que el sandbox no tiene, `127` sin el comando.
  - **El puerto** lee una sola cabecera `CONNECT host:puerto` (8 KiB en 20 s como mucho; lo que la herramienta mande detrás se conserva) y responde `405 klav_not_allowed` a cualquier otra cosa y `400 klav_bad_request` a un destino que no es `host:puerto`. Luego:
    - **un host que el proxy nombró** (exacto con su puerto, o una etiqueta bajo un comodín en el 443) toma un turno de los mismos 12 del modo (a) y abre su conexión del canal con el mismo `CONNECT`. El rechazo del proxy llega a la herramienta tal cual lo escribió; si falla al abrir el canal, `503` con el código `klav_channel_*` que corresponde (o `503 klav_proxy_unreachable` si la respuesta del `CONNECT` se pierde tras conectar). Con el `200` del proxy, responde `200 Connection Established`, termina el TLS de la herramienta (TLS 1.3, ALPN solo `http/1.1`, la hoja) y pasa los bytes descifrados sin leerlos: el único que interpreta HTTP es el `hyper` del proxy. Un SNI que no es el host del `CONNECT`, o ninguno, recibe la alerta `unrecognized_name` sin certificado (T286); un cliente solo HTTP/2 recibe `no_application_protocol` (riesgo 120);
    - **cualquier otro host** pasa sin tocar por una conexión TCP directa desde el sandbox, sin descifrar nada (64 a la vez, 15 minutos sin un byte; `502 klav_forward_unreachable` si no llega).
  - **`status`** dice el puerto, los hosts, los *shims*, lo que vio (conexiones por el proxy, pasadas, rechazadas con el último código, TLS fallidos y los últimos hosts que pasaron sin tocar, donde aparece un `targetDomain` que cambió) y la advertencia del riesgo 120. Si el proxy nombra después un host que el certificado no tiene, `status` y el registro lo dicen: pasa sin tocar hasta un sandbox nuevo. Con `--json`, `mode_b` (`state`, `url`, `hosts`, `shims`, `bin`, `env`, `seen`, `missing_hosts`, `caveat`, o `state: off` y `reason`); con `hosts` vacío, ni la línea ni la clave. `env --json` añade `mode_b` cuando está encendido, y `up --json` cuando el proxy nombró hosts (encendido o apagado, con el motivo).
- **La escucha de Postgres** ([ADR 0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) §7, capa 15): por cada perfil de `pg`, el hijo abre tras el reclamo `127.0.0.1:PUERTO`, desde `15432` (`--pg-port`; `0` toma uno libre) y en el orden de los nombres de perfil. Cada conexión de la herramienta abre su propia conexión del canal con `POST /_klav/pg/<perfil>` y `Upgrade: klav-pg/1` y, tras el `101`, pasa los bytes sin leerlos: el proxy es el único que habla el protocolo, inicia sesión en la base y clasifica cada sentencia (§8.17). Como mucho 8 sesiones a la vez, en un semáforo aparte de las llamadas; una sesión sin un byte en 16 minutos se cierra. Si el proxy rechaza la mejora o no responde, el reenviador lee el primer paquete de la herramienta (responde `N` a un `SSLRequest` o `GSSENCRequest`) y contesta un `ErrorResponse` `FATAL` con SQLSTATE `08004`, `M` «Klav: … (código)» y en `H` el `next`, así que `psql` muestra el motivo. Un perfil cuyo puerto está ocupado queda apagado con su motivo y nunca impide el reclamo.
  - **Las líneas de *shell*** añaden `export KLAV_FORWARD_<PERFIL>_DATABASE_URL='postgresql://klav@127.0.0.1:PUERTO/BASE?sslmode=disable'` (la primera base del perfil; el nombre del perfil en mayúsculas y con `_` en lugar de `-`). Nunca llevan contraseña: el sandbox no tiene ninguna, el proxy inicia sesión con el elemento.
  - **El archivo** `pg.json` (0600, `v: 1`: PID, sandbox y cada escucha con perfil, bases, transporte, puerto o motivo), sin secretos, en el directorio de estado. Lo borran `down`, una señal o el fin del sandbox.
  - **`status`** añade una línea por perfil (puerto, bases, transporte, o apagado con el motivo) y la advertencia de `dblink` o `postgres_fdw` si el proxy las vio; con `--json`, `pg: [...]`, y `pg_missing` si `pg.json` nombra una escucha que ya no responde. `env --json` y `up --json` añaden `pg` cuando hay escuchas.
- **`up` sale** con `0` al reclamar o si su reenviador ya corre, `1` con `klav_forward_already_claimed`, `klav_forward_state_not_private` o `klav_forward_cannot_record`, `2` sin paquete o con uno que no es un paquete (sin repetirlo) o si no puede crear ni alcanzar su directorio de estado (el `next` no ofrece otro: puede ser donde otro usuario ya reclamó este paquete, y entonces hace falta `klav sandbox start`), y con los códigos de `status` si el proxy rechaza el reclamo.

### 8.13 La pasarela MCP (ADR 0049, capas 1–4)

El [ADR 0049](decisiones/0049-mcp-gateway.md) hace de `klav-proxy` una pasarela hacia servidores MCP remotos, con reglas por herramienta firmadas en el grant. El servidor conoce sus campos (capas 1–3) y el proxy sirve los perfiles MCP (capa 4, «El proxy» abajo); la CLI para firmarlos llega con la capa 5.

**El interruptor de la cuenta.** Los campos nuevos rompen la lista de aprobaciones y el `klav log verify` de un dispositivo anterior, así que van detrás de un interruptor por cuenta, `mcp_gateway`, apagado por defecto (como el de ADR 0041 §5.6):

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/mcp-gateway` | la persona (sesión) | `{ mcp_gateway, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/mcp-gateway` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`. No hay ruta para apagarlo |

- **Apagado:** el servidor rechaza con `400 mcp_gateway_off` un `POST /v1/agent/access` con `claims.mcp_tool`, `claims.mcp_args` o `local_client`, antes de evaluar o registrar nada. Toda otra respuesta es la de antes byte a byte: `GET /v1/agent/me` no trae `mcp_gateway` y ninguna aprobación trae `caller`.
- **Encendido:** `GET /v1/agent/me` trae `mcp_gateway: true`. Encenderlo no deja evento en la bitácora.

**Los campos** (`POST /v1/agent/access`, solo con `permission: proxy`; con otro permiso, o en las demás rutas del agente, `400`):

- `claims.mcp_tool`: la herramienta de un `tools/call`, de 1 a 128 bytes de `A-Z a-z 0-9 _ - .` (T260). Va siempre con `claims.mcp_args`.
- `claims.mcp_args`: el resumen de los argumentos, 32 bytes en base64url sin relleno, con una sola escritura (especificación §13.16). El servidor nunca ve los argumentos.
- `local_client` (fuera de `claims`, como `sandbox`): el cliente MCP del Mac de la persona para el que es la llamada, de 1 a 32 bytes de `a-z 0-9 -`. El servidor lo acepta solo si el grant del proxy tiene ese cliente para el perfil MCP del elemento (`local_clients`, especificación §13.4); si no, `400`, sin registrar nada. Una llamada es de un sandbox o de un cliente local, nunca de los dos.
- Con cualquiera de los tres, `claims.path` mide como mucho 64 bytes (el *endpoint* del perfil).

Fuera de esas gramáticas, el servidor responde `400` sin guardar ni registrar nada, así que ninguna tarjeta ni línea de la bitácora contiene otra cosa. El dispositivo de la persona lo comprueba otra vez antes de mostrar nada.

**La política.** Con `mcp_tool`, una regla de `proxy` sin `mcp_tools` solo cuenta si deniega, y ningún valor por defecto deja pasar una herramienta: la que ninguna regla nombra se deniega (ADR 0049 Q3).

**Aprobaciones** (§8.3, «Mismo destino»). Después del método, la ruta y el `sandbox`, el destino gana una parte fija `["mcp", herramienta, argumentos, cliente local]` (`""` si falta). Una petición sin esos campos conserva su destino de siempre.

- **«Una vez»** sirve al destino completo: la misma herramienta con **los mismos argumentos** (T261). Nombrada para otros argumentos, `409`.
- **«Por un rato»** sirve además a la llave de arrendamiento, el mismo destino sin los argumentos: la misma herramienta con cualquier argumento, del mismo llamador. Nunca otra herramienta ni otro llamador.
- La aprobación guarda las dos llaves (`lease_key`, columna nueva, migración 0022).
- **`caller`.** Con el interruptor encendido, la solicitud que firma la persona (`ApprovalRequest`, especificación §13.5) gana `caller`, `{ sandbox_id }` o `{ local_client }`, cuando la llamada es de un sandbox o de un cliente local. Con el interruptor apagado, o sin llamador, no aparece.

**El proxy** (capa 4, ADR 0049 §5). Un perfil MCP se sirve en `http://127.0.0.1:<puerto>/<perfil><endpoint>` (y por el canal de los sandboxes, §8.10) y no reenvía nada más: otra ruta, una consulta u otro método que `POST`, `GET` y `DELETE` reciben `403 klav_not_allowed` antes de preguntar al servidor. En orden:

- **Quién llama.** En el *listener* de `127.0.0.1`, un cliente local con `Authorization: Bearer klc1_…` cuyo resumen está en `local_clients` del grant del proxy y que puede usar ese perfil; sin token, con uno desconocido o con dos cabeceras, `401 klav_local_client_unknown`; con un perfil que no es suyo, `403 klav_not_allowed`. Un sandbox, por su llave del canal. Las páginas web se rechazan como en §8.7.
- **Las cabeceras.** `MCP-Session-Id` tiene que ser una sesión que este mismo llamador abrió (el proxy la ata a él al ver la respuesta de su `initialize`, en memoria); otra, o una que el proxy no vio (tras un reinicio), recibe `404 klav_mcp_session_unknown`, que hace que el cliente abra otra sesión (T266). `MCP-Protocol-Version` `2025-06-18` o `2025-11-25` en todo salvo `initialize`; un `POST` con `Content-Type: application/json` y sin `Content-Encoding`. Si no, `400 klav_mcp_refused`.
- **El cuerpo de un `POST`:** hasta 1 MiB, UTF-8 sin BOM, un solo valor JSON sin nada detrás, profundidad 64 como mucho, sin claves repetidas en ningún nivel (comparadas después de quitar los escapes) y sin sustitutos sueltos; un objeto JSON-RPC 2.0, nunca un lote. Si no, `400` con un error JSON-RPC de `id` `null` (T254, T255). Se reenvían los bytes recibidos, sin volver a serializarlos.
- **El método,** comparado byte a byte tras quitar los escapes: `initialize`, `notifications/initialized`, `notifications/cancelled`, `tools/list` y `tools/call` se reenvían; el `ping` del cliente lo contesta el proxy (`{}`), sin credencial, sin servidor y sin bitácora; cualquier otro método recibe `-32601` (`klav_mcp_method_refused`). `tools/call` necesita `id`, `params.name` en la gramática, `params.arguments` objeto o ausente, y nada más que `_meta`; como notificación, `400`. Otras notificaciones y respuestas del cliente, `400`, salvo la respuesta `{}` a un `ping` del servidor que el proxy le pasó a ese llamador.
- **El interruptor.** El proxy lee `mcp_gateway` de `GET /v1/agent/me` al arrancar y con cada refresco del grant (30 s). Apagado (o un servidor anterior), un `tools/call` recibe un error JSON-RPC `klav_mcp_gateway_off` y el resto funciona sin los campos nuevos; encendido, manda `mcp_tool` y `mcp_args` en cada `tools/call` y `local_client` en cada mensaje de un cliente local.

Una negativa del proxy a una petición con `id` es HTTP `200` con un error JSON-RPC (`code` `-32000`, salvo `-32601`, `-32600`, `-32602` y `-32700`), la cabecera `Klav-Error` y `error.data.klav_error` con el mismo código; `approval_id`, `expires_at`, `retry_after` y `next` van en `error.data`. Las de un `GET` o un `DELETE` son las de §8.7.

**La respuesta.** Después del redactor, un cuerpo JSON (hasta 4 MiB) o cada evento SSE (hasta 4 MiB, cada línea hasta 1 MiB, lo que retiene el redactor) tiene que ser un mensaje JSON-RPC; si no, la respuesta se corta. Un fin de línea `CR` suelto corta el flujo. Los comentarios, `retry`, `id` y el evento de cebado (`data` vacío) pasan tal cual. Una respuesta pasa una sola vez y solo si un mensaje de ese llamador en esa sesión la espera, venga en el `POST`, en su flujo o en un `GET` reanudado con `Last-Event-ID`; la de `tools/list` se filtra donde llegue (T264). El filtro quita las herramientas que la política deniega (y las que ninguna regla nombra) y los nombres fuera de la gramática, y deja las de `allow` y `ask` byte a byte; una lista con un nombre repetido se cambia entera por un error JSON-RPC `klav_mcp_tools_refused`, que va en el cuerpo y no en la cabecera, que ya salió. Un `ping` del servidor pasa; `sampling/createMessage`, `elicitation/create`, `roots/list` y cualquier otra petición del servidor se descartan (T262), como las notificaciones fuera de `tools/list_changed`, `progress`, `message` y `cancelled`; de un evento descartado queda solo su `id`. `WWW-Authenticate` nunca pasa, a ningún llamador (T265), y un `401` del servidor MCP se convierte en `klav_upstream_blocked` con el mensaje de OAuth. Cuando una definición cambia tras el mismo nombre, el proxy escribe una línea con el perfil y la herramienta, nunca la definición.

| `error` | HTTP | Cuándo |
|---|---|---|
| `klav_local_client_unknown` | 401 | Una llamada local a un perfil MCP sin un token de cliente local del grant |
| `klav_mcp_session_unknown` | 404 | Una `MCP-Session-Id` de otro llamador, o que el proxy no vio abrir |
| `klav_mcp_refused` | 400 | Cabeceras, cuerpo o forma que el proxy no reenvía (y `200` para los parámetros de un `tools/call`) |
| `klav_mcp_method_refused` | 200 | Un método fuera de la tabla (`-32601`) |
| `klav_mcp_gateway_off` | 200 | Un `tools/call` con el interruptor de la cuenta apagado |
| `klav_mcp_tools_refused` | 200 | En el cuerpo: una lista de herramientas con un nombre repetido, o sin lista |

### 8.12 Solicitudes de secreto

ADR [0046](decisiones/0046-agent-secret-requests.md). Un agente activo que no sea un proxy de credenciales pide a la persona que añada un elemento que falta (`mode: "create"`) o actualice un campo secreto de uno existente (`mode: "update"`). La propuesta viaja cifrada con HPKE a la identidad X25519 de la cuenta (`proposal_blob`, tipo `0x25`, especificación §13.14); por estas rutas nunca pasa un valor secreto.

> **Solicitudes de permisos (ADR [0067](decisiones/0067-agent-permission-requests.md)).** Usan estas mismas rutas, con `mode: "create"` y otra forma de la propuesta dentro del `0x25` (especificación §13.14). El servidor no las distingue: no ve qué piden, y sus topes, avisos y eventos son los de una solicitud de secreto.

**El agente** (peticiones firmadas, §8.2):

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /v1/agent/secret-requests` | `{ id, mode, target_item_id?, reason, proposal_digest, proposal_blob, sandbox? }` | `202 { request_id, expires_at }` · `400` · `403` · `404` · `409` · `429` |
| `GET /v1/agent/secret-requests/{id}?wait=N` | — | `SecretRequestInfo` (sin `proposal_blob`; con `wait`, *long-poll* de hasta 30 s, como §8.3) |

- El agente elige `id` (`SecretRequestId`) antes de sellar `proposal_blob`, porque `id` va en el contexto HPKE (especificación §13.14). Un `id` ya usado responde `409`.
- Un agente cuyo grant lo hace proxy de credenciales (perfiles, emisores o reglas `proxy`) recibe `403` si pide para sí mismo (sin `sandbox`, o con un cuerpo que no se lee): solo pide a nombre de uno de sus sandboxes vivos (abajo). Cualquier otro agente activo puede pedir secretos aunque su grant no tenga `create` ni `update`; si manda `sandbox`, recibe `400` (`sandbox_secret_requests_off` mientras el interruptor está apagado).
- `proposal_digest` mide 32 bytes; `proposal_blob` lleva la cabecera `0x01 0x25` y mide entre 51 y 8192 bytes, o la cabecera `0x02 0x25` (v2, ADR [0057](decisiones/0057-post-quantum-cryptography.md) capa 08) y mide entre 1139 y 9280 bytes; otra versión, otro tipo o la longitud de la otra versión dan `400`, y también una propuesta v1 con el piso de la cuenta en `2` (§5.5, comprobado bajo el candado de la cuenta). El cuerpo entero mide como mucho 16 KiB (`400`). El agente sella en v2 con la misma regla que el proxy de Postgres (§8.17): la identidad v2 de la cuenta verificada con la que fijó y todos los dispositivos activos en v2; si no, en v1, y nada si la identidad listada no verifica. El dispositivo abre las dos versiones; una más nueva le pide actualizar Klav. `reason` es obligatorio (1–500 caracteres sin caracteres invisibles).
- Con `mode: "create"`, `target_item_id` debe faltar (`400`). Con `mode: "update"`, `target_item_id` es obligatorio (`400`) y debe ser un elemento vivo (sin papelera, sin purgar, en bóveda activa) dentro de un proyecto del grant del agente; fuera del grant o inexistente responden ambos `404` (T236).
- Como máximo 5 solicitudes pendientes por agente (`429`). Cada solicitud vence a la hora (`expires_at`).
- Con APNs, cada solicitud nueva avisa a los teléfonos con `type: "secret_request"` y el ID (sin texto ni motivo, §3), y `GET /v1/events` emite el evento SSE `secret_request` (`{ request_id, status }`).

**La persona:**

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/secret-requests` | — | `{ secret_requests: [SecretRequestInfo] }` (las 100 más recientes) |
| `GET /v1/secret-requests/{id}` | — | `SecretRequestInfo` |
| `POST /v1/secret-requests/{id}/decide` | `{ decision, signature, decided_at }` | `SecretRequestInfo` |

- **`SecretRequestInfo`:** `id`, `agent_id`, `agent_name`, `mode` (`create` · `update`), `target_item_id?`, `reason`, `proposal_digest`, `proposal_blob?` (presente solo mientras está `pending` para los dispositivos de la persona), `status` (`pending` · `fulfilled` · `denied` · `expired`), `created_at`, `expires_at`, `decided_at?`, `decision?`, `signature?`, y en la solicitud de un sandbox `sandbox_id` y `sandbox_label?` (la etiqueta que el proxy firmó en `sandbox.issued`, copia del servidor; falta en sandboxes emitidos antes de la capa 3). Los dos últimos faltan en toda otra solicitud, y un lector anterior los ignora.
- **`decide`:** comprueba que la solicitud siga `pending` y sin vencer (`409`), que el agente siga activo (`409`), que `decided_at` esté a ±5 min (`400`), que `decision` sea un `SecretRequestDecision` válido para esa solicitud y ese agente (`400`; con las reglas de `validate_for` del sandbox de la solicitud, especificación §13.14), y que `signature` verifique con la identidad de la cuenta (especificación §13.14, `400`). Al guardar la decisión borra `proposal_blob` (`NULL`) en la misma transacción.
- **Limpieza y revocación:** al revocar el agente o al vencer el plazo de una hora (en consultas o en el barrido periódico), las solicitudes pendientes pasan a `expired` y pierden `proposal_blob`.
- **En la bitácora (§9):** `secret_request.created` (actor `agent`, con `secret_request_id`, `proposal_digest`, `item_id?`, `reason` y la petición firmada **sin cuerpo**, para no conservar `proposal_blob`) y `secret_request.decided` (actor `person`, con `device_id`, `agent_id`, `secret_request_id`, `proposal_digest`, `vault_id?`, `project_id?`, `item_id?`, `outcome` = `fulfilled` o `denied`, `decided_at`, `signed` = `decision` y `account_signature`).

**Solicitudes desde un sandbox** ([ADR 0053](decisiones/0053-sandbox-mcp.md) §3.2, §5, §7 y §9, capa 3). El proxy de credenciales pide a nombre de uno de sus sandboxes vivos, con el campo `sandbox` y firmando como sí mismo; la propuesta va sellada a la cuenta con `agent_id` del proxy, y no lleva `vault_id` ni `project_id`.

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/sandbox-secret-requests` | la persona (sesión) | `{ sandbox_secret_requests, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/sandbox-secret-requests` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`. No hay ruta para apagarlo, y encenderlo no deja evento en la bitácora |

- **El interruptor `sandbox_secret_requests`**, apagado por defecto en toda cuenta, vieja o nueva. **Apagado:** una solicitud con `sandbox`, una decisión con `attach_sandbox` y un grant `v: 6` reciben `400 sandbox_secret_requests_off`, antes de guardar nada, y toda otra respuesta es la de antes byte a byte: `GET /v1/agent/me` no trae `sandbox_secret_requests`, y ninguna `SecretRequestInfo` trae `sandbox_id`. **Encendido:** `GET /v1/agent/me` trae `sandbox_secret_requests: true`, y el servidor acepta lo de abajo.
- **Lo que comprueba**, bajo el candado de la cuenta y en este orden: el interruptor (`400`); que el proxy siga activo y sin pausa (`403 agents_paused`); la barrera del sandbox de §8.8: que este proxy lo emitió, no terminó, la persona no lo revocó, no venció y su emisor sigue siéndolo y no está en pausa (`403 sandbox_revoked` o `403 agents_paused`; un sandbox de otro proxy responde como uno desconocido); que el emisor tenga `secret_requests` en el grant firmado del proxy (`403`); y en `mode: "update"`, que `target_item_id` sea un elemento vivo de `grant.items` del proxy (fuera de él o inexistente, `404` los dos, T236).
- **Una propuesta repetida es la misma tarjeta:** si el sandbox ya tiene una solicitud pendiente con el mismo `proposal_digest`, la respuesta es `202` con el `request_id` y el `expires_at` de esa, que pueden no ser los que mandó el proxy, y no se guarda nada ni se registra evento.
- **Topes** (`429`): 2 pendientes por sandbox, 10 pendientes por proxy entre todos sus sandboxes y 6 creadas por sandbox en una hora (decididas o no; `Retry-After` dice cuándo cabe la siguiente). El tope de 5 por agente de arriba no se aplica a estas.
- **Vencimiento:** una solicitud de un sandbox vence con él a más tardar (`expires_at` es el menor entre una hora y el fin del sandbox). Cuando el proxy registra el fin del sandbox (`sandbox.revoked`) o la persona lo revoca (`sandbox.revoke_requested`, uno o `all`), sus solicitudes pendientes pasan a `expired` y pierden `proposal_blob` en la misma transacción.
- **`attach_sandbox`** solo en la decisión de una solicitud de un sandbox, cumplida, con `proxy_profile` e igual a su `sandbox_id` (`400`); además, el sandbox tiene que seguir vivo, comprobado bajo el candado de la cuenta (`409`: la persona puede decidir sin él). En la decisión de un sandbox, `in_grant` es `false` (`400`).
- **En la bitácora:** el `secret_request.created` de un sandbox lleva además `sandbox_id`. El cuerpo firmado no se guarda (como en toda solicitud), así que ese campo lo atestigua el servidor; un `klav log verify` anterior a la capa 4 lo da por manipulado (T309), como advierte la hoja del interruptor.

### 8.14 El *socket* local del proxy (ADR 0036 E3.5, capa 11)

No es una ruta HTTP: `klav-proxy serve` escucha en un *socket* Unix,
`<KLAV_HOME>/agents/<nombre>.sock` (o `--control-socket`), modo 0600, y
solo atiende a un proceso de su mismo uid (`root` tampoco). Lo usan la app
de Mac (`DaemonEngine::local_proxy`, `local_proxy_revoke`) y `klav proxy
local`. Los tipos y el cliente están en `klav_client::local_proxy`; el lado
del proxy, en `crates/klav-proxy/src/local.rs`.

- **Una línea JSON por conexión**, de 1 KiB como mucho, en 5 s; una línea
  de respuesta, y el proxy cierra. Como mucho 16 conexiones a la vez; una
  más se cierra sin respuesta.
- **`{"v":1,"op":"sandboxes"}`** → `{"v":1,"proxy_id","port","local_calls",
  "channel","mcp_gateway","mcp_profiles":[…],"sandboxes":[{"sandbox_id",
  "issuer_id","label","profiles","issued_at","expires_at","claimed",
  "connected","last_seen_at"}],"unsent_ends"}`: los sandboxes vivos (sin
  vencer), del más nuevo al más viejo, con su conexión real (`connected`:
  su reenviador tiene el canal abierto ahora). `label` la escribió el
  emisor: las apps la muestran como tal. Nunca el resumen del secreto ni
  la llave del canal.
- **`{"v":1,"op":"revoke","scope":"<sandbox_id>"|"all"}`** → `{"v":1,
  "revoked":[…],"logged":bool}`: termina ese sandbox, o todos los vivos,
  de cualquier emisor, al momento y sin firma, como `stop` para un emisor
  (lo saca del almacén, guarda su fin, corta sus llamadas en curso y cierra
  su canal en la siguiente). El fin es `sandbox.revoked` con `person_local`
  (§8.8); el proxy espera como mucho 5 s a que el servidor lo tome
  (`logged`) y si no lo manda en sus barridos. Un arranque que todavía
  espera al servidor no está vivo y `all` no lo cubre.
- **Errores:** `{"v":1,"error":"bad_request"|"sandbox_not_found"|"store",
  "message"}`. `store`: no pudo guardar su almacén y no terminó nada.
- **Un servidor anterior a la capa 11** contesta `400` a `person_local`:
  el fin se queda en la cola del proxy hasta que el servidor se actualice,
  y el proxy no sirve ese sandbox mientras tanto.

### 8.15 El proxy alojado de Klav Cloud (ADR 0051, capa 4)

El [ADR 0051](decisiones/0051-hosted-nitro-enclave-proxy.md) corre `klav-proxy` en un enclave de AWS Nitro. Para el servidor, cada cuenta que lo usa tiene un agente proxy normal; lo nuevo es un derecho por cuenta y una marca en los agentes que registró el enclave (§8 del ADR). Nada de esto cambia la respuesta de ningún otro agente ni cliente.

**El derecho de la cuenta.** `hosted_proxy`, apagado por defecto. Solo lo cambia quien opera el servidor, con `klav-server hosted-proxy enable|disable|ls` ([`self-hosting.md`](self-hosting.md) §2.7); ninguna ruta lo escribe y no deja evento en la bitácora.

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/hosted-proxy` | la persona (sesión) | `{ entitled }`; un servidor anterior responde `404` |

**El registro del enclave.** El enclave registra el agente de cada cuenta con `POST /v1/agents/register` y añade `hosted: { account_id, generation, signature }`. `signature` es la marca Ed25519 de su llave de servicio, derivada de su semilla (especificación §15.8):

```
tuple("klav/v1/sig/hosted-proxy-registration", account_id(16), agent_id(16),
      agent_ed25519_pub(32), agent_x25519_pub(32), u32_be(generation))
```

- El servidor la comprueba con `KLAV_HOSTED_PROXY_SERVICE_KEY` (la llave pública Ed25519 de la llave de servicio) antes de leer nada de la base. El correo no va firmado. Después exige que el correo sea de una cuenta, que esa cuenta sea `account_id`, que no se esté borrando y que tenga el derecho (leído con el cerrojo de la cuenta). Si todo se cumple, guarda el agente pendiente como cualquier otro y lo marca `hosted` con su `generation`; la persona lo aprueba como siempre.
- Cualquier otro caso responde `403 forbidden`, con un solo mensaje para todas las razones: sin llave configurada (todo servidor propio), firma que no verifica, correo desconocido, otra cuenta, borrado pedido, cuenta sin derecho o demasiadas solicitudes pendientes. No se guarda nada.
- Un registro sin `hosted` funciona como antes: `202` para todo correo. Un servidor anterior rechaza `hosted` como campo desconocido (`400`), en vez de guardar el agente sin marca.
- La marca es contabilidad del servidor, no una frontera de seguridad: lo que hace confiable al proxy alojado es la atestación que cada dispositivo verifica antes de envolverle nada (ADR 0051 §2.2). `AgentInfo` no la muestra.

**En `GET /v1/agent/me`.** Solo un agente marcado `hosted` recibe `hosted_proxy: { entitled }`, con el derecho actual de la cuenta; el enclave deja de servir la cuenta cuando ve `entitled: false` (ADR 0051 §3.5). Cualquier otro agente, también un proxy propio de una cuenta con el derecho, recibe la respuesta de antes byte a byte.

**El tráfico diario (ADR [0063](decisiones/0063-hosted-traffic-policy.md)).** Quien opera el servidor pone límites por cuenta con `KLAV_HOSTED_PROXY_DAILY_TRAFFIC` ([`self-hosting.md`](self-hosting.md) §2.7). El agente marcado `hosted` de una cuenta con el derecho y con una entrada recibe `hosted_proxy: { entitled: true, daily_traffic }`, con `daily_traffic` igual a `{ "limit_bytes": N }` (`N > 0`) o `{ "unlimited": true }`, nunca los dos. Se busca con la cuenta que autenticó la firma del agente. Sin entrada, la respuesta es la de antes byte a byte y el enclave aplica su valor por defecto (10 GiB); lo que el enclave no sepa leer cuenta como ausente, nunca como `unlimited`, y no impide leer el resto de `me`.

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `PUT /v1/agent/hosted-proxy/traffic` | el agente `hosted` (firmado), activo, sin pausa y de una cuenta con el derecho | `204`. Cuerpo `{ v: 1, account_id, proxy_id, used_bytes, limit_bytes? \| unlimited?, resets_in_ms }` (`deny_unknown_fields`; `resets_in_ms` entre 1 y 86 400 000). `account_id` y `proxy_id` deben ser la cuenta y el agente de la firma (si no, `403 forbidden`); un formato que no vale es `400`; un agente que no es `hosted`, de una cuenta sin el derecho, pendiente o revocado es `403 forbidden`, y uno en pausa `403 agents_paused`. Guarda solo el último informe de cada agente, sin evento en la bitácora |

`GET /v1/account/hosted-proxy` añade, mientras la cuenta tiene el derecho, `traffic`: el último informe de cada agente `hosted` activo de la cuenta de la sesión (8 como mucho, el más nuevo primero), cada uno `{ account_id, proxy_id, used_bytes, limit_bytes? \| unlimited?, resets_at_ms, reported_at_ms }`, con las dos horas del reloj del servidor. Nunca trae `daily_traffic`. Un servidor anterior responde `{ entitled }`. El cliente guarda solo el informe de su cuenta y del agente que nombran sus preferencias, si tiene a lo más 20 minutos y su ventana no terminó; si no, el uso es desconocido. Es solo informativo: nada lo lee para permitir o rechazar algo.

### 8.16 Túneles WebSocket (ADR 0052, capa 4)

El [ADR 0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) deja que `klav-proxy` abra túneles WebSocket con la credencial del perfil (parte 1). El servidor conoce el interruptor, la afirmación y el grant `v: 5` (capa 4); el proxy, el reenviador y la CLI llegan con las capas 5–7.

**El interruptor de la cuenta.** `claims.upgrade` y un grant `v: 5` rompen la lista de aprobaciones y el `klav log verify` de un dispositivo anterior, así que van detrás de un interruptor por cuenta, `proxy_tunnels`, apagado por defecto en toda cuenta, vieja o nueva (como `mcp_gateway`, §8.13):

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/proxy-tunnels` | la persona (sesión) | `{ proxy_tunnels, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/proxy-tunnels` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`. No hay ruta para apagarlo, y encenderlo no deja evento en la bitácora |

- **Apagado:** el servidor rechaza con `400 proxy_tunnels_off`, antes de evaluar o registrar nada, un `POST /v1/agent/access` con `claims.upgrade` y un `POST /v1/agents/{id}/grant` cuyo grant usa túneles (un perfil con `tunnel` o una regla con `upgrades`). Toda otra respuesta es la de antes byte a byte: `GET /v1/agent/me` no trae `proxy_tunnels`.
- **Encendido:** `GET /v1/agent/me` trae `proxy_tunnels: true`, y el servidor acepta los grants `v: 5` y los *handshakes*.

**La afirmación** (`claims.upgrade: "websocket"`), en su gramática en toda ruta del agente, con el interruptor encendido o apagado; fuera de ella, `400` antes de evaluar o registrar nada:

- solo con `permission: proxy` y `method: "GET"`; nunca con `mcp_tool` o `mcp_args`, ni con `local_client`;
- contra el grant del proxy: el host (`claims.domain`) es un host de túnel de un perfil del elemento y la ruta está bajo el `path_prefix` de ese túnel. Y al revés, una llamada sin `upgrade` a un host de túnel también es `400`: un host de túnel no es un host de API.

**La política y las aprobaciones.** El servidor evalúa el *handshake* con `Request.upgrade` (spec §13.4): solo una regla con `upgrades: [websocket]` lo deja pasar o pedir aprobación. La aprobación lleva `upgrade` en `claims`, bajo la firma de la persona, y su `target_key` añade la parte `["upgrade", "websocket"]` después del sandbox, así que una aprobación (una vez o con permiso por un tiempo) de un *handshake* nunca sirve a una llamada normal al mismo método y ruta, ni al revés. Las claves sin `upgrade` siguen siendo las de antes byte a byte.

**La bitácora.** El evento `agent.access` de un *handshake* guarda el cuerpo firmado con `upgrade`; `klav log verify` lo acepta solo en la gramática de arriba, y da por manipulado un cuerpo o una aprobación con `upgrade` fuera de ella, o en una ruta que no es `access`.

### 8.17 El proxy de Postgres (ADR 0052, capas 10 y 14)

La parte 2 del [ADR 0052](decisiones/0052-websocket-tunnels-and-postgres-sql-guard.md) añade al grant `v: 5` los perfiles de Postgres (`ProxyProfile.pg`) y las reglas con `sql_classes`, y a `claims` las afirmaciones `pg_database`, `pg_class`, `pg_verbs` y `pg_sql` (especificación §13.4 y §13.17). El servidor conoce el interruptor, las afirmaciones, sus claves y la ruta del blob sellado (capa 14); el proxy sirve los transportes `direct` y `northflank-addon` (capas 11–13), y el reenviador y la CLI llegan con la capa 15 (§8.11, [cli.md](cli.md)). Faltan las apps (capa 16). El proxy lee `pg_guard` de `GET /v1/agent/me` al arrancar y en cada refresco: mientras no lo ve, rechaza toda sesión con `403 klav_not_allowed`.

**El interruptor de la cuenta.** Las afirmaciones `pg_*`, los grants con un perfil de Postgres y la ruta del blob sellado rompen la lista de aprobaciones y el `klav log verify` de un dispositivo anterior, así que van detrás de un interruptor por cuenta, `pg_guard`, apagado por defecto en toda cuenta, vieja o nueva, aparte de `proxy_tunnels` (§8.16):

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/pg-guard` | la persona (sesión) | `{ pg_guard, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/pg-guard` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`. No hay ruta para apagarlo, y encenderlo no deja evento en la bitácora |

- **Apagado:** el servidor rechaza con `400 pg_guard_off`, antes de evaluar o registrar nada, un `POST /v1/agents/{id}/grant` cuyo grant tiene un perfil de Postgres o una regla con `sql_classes` (con `proxy_tunnels` encendido o apagado), y toda petición del agente con cualquier afirmación `pg_*`, con cualquier permiso. Toda otra respuesta es la de antes byte a byte: `GET /v1/agent/me` no trae `pg_guard`, y ninguna `ApprovalInfo` trae `sealed_blob`.
- **Encendido:** `GET /v1/agent/me` trae `pg_guard: true`, y el servidor acepta esos grants y las afirmaciones en su gramática.

**Las afirmaciones**, en su gramática en toda ruta del agente; fuera de ella, `400` antes de evaluar o registrar nada:

- solo con `permission: proxy`, con `claims.domain` (el host de la base) y `pg_database`, y sin `method`, `path`, `upgrade`, `mcp_tool` ni `mcp_args`; nunca con `local_client`;
- el acceso de una sesión lleva solo la base, y se evalúa como `read`;
- el de una sentencia que no es `read` añade `pg_class` (`write`, `ddl`, `admin` o `unknown`), de 1 a 8 `pg_verbs` del vocabulario cerrado y el resumen `pg_sql` en su única escritura.

**La política y las aprobaciones.** El servidor evalúa con `Request.sql_class` (spec §13.4). El `target_key` de una aprobación añade, después del sandbox, la parte `["pg", base, clase, pg_sql]` (`""` si falta), así que «una vez» es la misma sentencia con los mismos parámetros en la misma base (T292), y una aprobación de una sentencia nunca sirve a la sesión ni a una llamada HTTP. Un permiso por un tiempo sobre `write` o `ddl` sirve a la misma clase y el mismo primer verbo, en la misma base y el mismo sandbox, con cualquier SQL (clave `["pg-lease", base, clase, verbo]`). `admin` y `unknown` piden aprobación cada vez: `decide` rechaza con `400` un permiso por un tiempo sobre ellas (ADR 0052 §13 #11). Una sentencia nunca pasa por una tarea. La solicitud firmada lleva `caller` con el sandbox. Las claves sin afirmaciones `pg_*` siguen siendo las de antes byte a byte.

**El blob sellado** (la forma genérica de la ruta del [ADR 0041](decisiones/0041-presence-for-values-and-the-inject-card.md) §5.3, que reutilizarán el ADR 0041 con `0x24` y el ADR 0049 con `0x27`). La aprobación de una sentencia (con `pg_class`) espera el blob `0x29` con el SQL exacto, sellado con HPKE a la identidad de la cuenta (spec §13.17):

- **Oculta hasta que llega:** no aparece en `GET /v1/approvals`, `GET /v1/approvals/{id}` y `decide` responden `404`, y no se manda la notificación. Si el blob no llega, vence a los 10 minutos sin mostrarse nunca. El agente la sigue con `GET /v1/agent/approvals/{id}` como cualquier otra.
- **`PUT /v1/agent/approvals/{id}/sealed`**, firmado por el agente; el cuerpo es el blob en bruto, no JSON (un cuerpo JSON no empieza con el byte de versión y es `400`):
  - solo el agente que pidió la aprobación: la de otro agente, o una desconocida, es `404`;
  - solo una aprobación que espera un blob (`400` si no), del tipo que espera: el servidor lee solo el byte de versión, el de tipo y la longitud, sin abrirlo. Para `0x29`, en v1 (`0x01`) de 51 a 65 586 bytes (`header(2) ‖ enc(32) ‖ ciphertext ‖ tag(16)`, con hasta 64 KiB de texto en claro) y en v2 (`0x02`, ADR [0057](decisiones/0057-post-quantum-cryptography.md) capa 08) de 1139 a 66 674 bytes (`header(2) ‖ enc(1120) ‖ ciphertext ‖ tag(16)`, con el mismo tope), o exactamente `0x01 0x29`, que dice que la sentencia pasaba de 64 KiB y no se selló, en cualquier versión: la tarjeta dice «demasiado grande para mostrar» y solo ofrece denegar (riesgo 119). Otra versión, otro tipo o la longitud de la otra versión es `400`, y también un `0x29` en v1 con el piso de la cuenta en `2` (§5.5; `0x01 0x29` solo sigue valiendo);
  - una vez y mientras está pendiente: una segunda subida, o una después de decidirse o vencer, es `409` y no cambia nada;
  - responde `204` y no deja evento en la bitácora (es una entrega, no una acción; el `agent.access` con `pg_sql` se registró al pedirla).
- **Después:** la aprobación aparece en los dispositivos de la persona con `sealed_blob`, y se manda la notificación de aprobación de siempre, con texto fijo y sin la sentencia (T294). El dispositivo abre el blob (v1 o v2, según su encabezado), recalcula `pg_sql` y muestra una tarjeta de seguridad si no coincide; uno de una versión más nueva le pide actualizar Klav, sin tarjeta de seguridad.
- **Versión** (ADR 0057, capa 08): el proxy sella en v2 solo si la identidad v2 de la cuenta que lista `/v1/agent/me` verifica con la identidad de la cuenta que fijó y todos los dispositivos activos leen v2 (`formats.oldest_device_format_version` ≥ 2, §8.2); si no, en v1, para que cualquier dispositivo pueda revisarla. Una identidad v2 listada que no verifica hace que no selle nada.
- **Borrado:** el servidor borra el blob al decidirse la aprobación (aprobada o denegada), al vencer o al revocarse el agente o cambiar su grant, y la purga periódica borra el de una que venció sin leerse. Después, `sealed_blob` ya no aparece.

**La bitácora.** El evento `agent.access` de una sesión o de una sentencia guarda el cuerpo firmado con sus afirmaciones; `klav log verify` las acepta solo en la gramática de arriba, y da por manipulado un cuerpo o una aprobación con afirmaciones `pg_*` fuera de ella, en una ruta que no es `access`, o una aprobación con permiso por un tiempo sobre `admin` o `unknown`.

### 8.18 Puentes privados (ADR 0058, capa 3)

El [ADR 0058](decisiones/0058-private-bridge-and-long-streaming.md) añade el grant `v: 7` (los `bridges` del proxy, los perfiles de puente y los `auth_none`, especificación §13.4), las afirmaciones `claims.bridge_id` y `claims.bridge_target`, y dos informes del proxy sobre sus puentes (§13.19). El servidor conoce todo eso desde la capa 3; el proxy los sirve desde la capa 5 y `klav-bridge` llega con la capa 6. El puente nunca habla con el servidor: el proxy verifica su `attach` y lo reenvía firmado.

**El interruptor de la cuenta.** El grant `v: 7`, los accesos sin elemento y los informes de los puentes rompen el lector de grants y el `klav log verify` de un dispositivo anterior, así que van detrás de un interruptor por cuenta, `private_bridges`, apagado por defecto en toda cuenta, vieja o nueva (migración `0033_private_bridges.sql`):

| Método y ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/private-bridges` | la persona (sesión) | `{ private_bridges, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/private-bridges` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`. No hay ruta para apagarlo, y encenderlo no deja evento en la bitácora. La app y la CLI piden antes «actualiza todos los dispositivos» (`--every-device-is-updated`) |

- **Apagado:** el servidor rechaza con `400 private_bridges_off`, antes de guardar, evaluar o registrar nada, un `POST /v1/agents/{id}/grant` `v: 7`, todo `POST /v1/agent/access` sin `item_id` o con `claims.bridge_*` (con cualquier permiso; también en las demás rutas del agente que llevan `claims`), y los dos informes de abajo. Toda otra respuesta es la de antes byte a byte: `GET /v1/agent/me` no trae `private_bridges`, y ningún evento trae `bridge_id` ni `bridge_target`.
- **Encendido:** `GET /v1/agent/me` trae `private_bridges: true`, y el servidor acepta lo de abajo.

**El grant `v: 7`.** Además de las reglas del formato (§13.4), cada puente de `bridges` tiene que ser un agente **activo** de la cuenta, con la identidad pública que registró, byte a byte (`400` si no): el proxy verifica cada `attach` con la copia del grant, nunca con la del servidor. Un puente revocado o denegado sale del grant; un puente pendiente se aprueba antes, con su propio grant `v: 7` sin llaves (abajo).

**El grant del propio puente** (`v: 7`, ADR 0058 §2.1): `bridge: { proxy }`, con el proxy al que se conecta (o `null` mientras no tiene uno), y nada más: ni proyectos, ni elementos, ni perfiles, ni emisores, ni `sandbox`, ni clientes locales, ni `bridges`, ni reglas en la política (`400` si no, por el formato). Así el puente queda aprobado (activo) sin una sola llave de bóveda, proyecto o elemento. El `proxy`, si lo hay, tiene que ser un agente de la cuenta (`400` si no), y nunca el propio puente. Con el interruptor apagado es `400 private_bridges_off`, como todo grant `v: 7`. Tampoco necesita elemento ni proyecto el grant de un proxy con `bridges`: uno que solo tiene perfiles `auth_none` no comparte ningún elemento.

**Los informes del proxy**, firmados por el proxy como toda petición de agente (§8.2) y registrados con su cuerpo:

| Método y ruta | Cuerpo | Respuesta | Evento |
|---|---|---|---|
| `POST /v1/agent/bridge/attached` | `{ attach, channel_name, channel_key_sha256 }` (el `attach` del puente tal cual, §13.19) | `204` | `bridge.connected` |
| `POST /v1/agent/bridge/conflict` | `{ bridge_agent_id, live_instance_id, new_instance_id }` | `204` | `bridge.conflict` |

- **`attached`**, todo bajo el bloqueo de la cuenta: un cuerpo que no es un objeto JSON o no sigue su formato es `400`; un `at_ms` a más de 5 min del reloj del servidor, `400`; el proxy tiene que seguir activo y sin pausa, y la cuenta sin borrado pedido; el puente tiene que estar en los `bridges` del grant vigente del proxy (`403`), ser un agente activo de la cuenta (`403 bridge_revoked`) y no estar en pausa, solo o con todos (`403 agents_paused`); la firma del puente tiene que verificar con la identidad del grant, para esta cuenta y este proxy (`403`), y al menos un destino del `attach` tiene que estar en los del grant para ese puente (`403` si ninguno lo está). El proxy sirve solo los destinos del `attach` que el grant lista: un destino que la persona quitó del grant no impide que el puente se conecte con los demás (ADR 0058 §2.3, paso 3). El *nonce* del `attach` es de un solo uso por puente (tabla `bridge_attach_nonces`, guardado 10 min y purgado después): uno repetido es `409`, así que ni el proxy puede registrar dos veces el mismo `attach`. El evento lleva `agent_id` (el proxy), `bridge_id` y la petición firmada con el cuerpo, que trae la firma del puente: `klav log verify` comprueba las dos.
- **`conflict`**: dos instancias distintas (`400` si no), de un puente del grant del proxy y de la cuenta (`403` si no). Se registra aunque el puente esté en pausa o revocado (es un aviso), y manda a los teléfonos de la persona una notificación `bridge` con el ID del puente y nada más: ni la etiqueta, ni los destinos, ni direcciones.

**Lo que el proxy lee en `GET /v1/agent/me`.** Mientras el interruptor está encendido y el grant del proxy tiene `bridges`, la respuesta trae `gone_bridges`, los puentes de ese grant revocados, denegados, vencidos o que ya no son agentes de la cuenta, y `paused_bridges`, los que están en pausa, solos o con todos los agentes (uno revocado y en pausa solo está en `gone_bridges`). Los dos van en el orden del grant y faltan cuando están vacíos, así que con el interruptor apagado, sin puentes o con todos vivos la respuesta es la de antes byte a byte. El proxy los lee en cada refresco del grant (30 s) y corta los flujos de esos puentes sin esperar a una llamada.

**Las llamadas por un puente** (`POST /v1/agent/access`, solo `proxy`):

- **Con elemento**, por un perfil cuyo `bridge` (o transporte `PgTransport::Bridge`) nombra un destino de un puente, también con el `write_item_id` de un perfil de Postgres así: la petición no lleva `claims.bridge_*` (un elemento con ellas es `400`) y se juzga por su elemento, como siempre. Antes de evaluar nada, el servidor exige que el puente del perfil siga activo (`403 bridge_revoked`) y sin pausa (`403 agents_paused`), y lo comprueba otra vez bajo el bloqueo de la cuenta al registrar una llamada permitida. El evento no cambia.
- **Sin elemento** (perfil `auth_none`): `claims.bridge_id` y `claims.bridge_target` juntos, con el host, el método y la ruta, y sin etiquetas, MCP, *upgrade*, Postgres, `approval_id`, `task_id`, adjuntos, `items` ni `local_client` (`400` si no). El grant tiene que tener ese puente, ese destino entre los suyos y un perfil `auth_none` para él (`404` si no, como un elemento que el grant no tiene), y el puente tiene que estar activo y sin pausa, como arriba. La política se evalúa sin elemento, bóveda ni proyecto y con `Request::bridge_target`: solo `allow` o `deny`, nunca `ask` ni una aprobación. Se registra `agent.access` con `item_id`, `vault_id` y `project_id` vacíos, `bridge_id`, `bridge_target`, el resultado y la petición firmada. Permitida responde `200 {}` (sin `item`); denegada, `403`.
- La regla con `bridge_targets` nunca deja pasar una llamada con elemento, aunque nombre su host y su ruta; la llamada se registra como denegada.

**La bitácora** (§9, especificación §13.7): `bridge.connected` y `bridge.conflict` llevan `agent_id` (el proxy) y `bridge_id`, y nada de elemento, permiso, razón, host ni resultado. `klav log verify` exige que el puente esté en los `bridges` del último grant del proxy que avaló la firma de la cuenta; en `bridge.connected`, además, la firma del puente con la identidad de ese grant, un `at_ms` a no más de 5 min del evento, al menos un destino del grant y un *nonce* que ningún `attach` anterior de ese puente usó. Un `agent.access` sin elemento solo vale como la llamada de arriba, y su `bridge_id` y `bridge_target` tienen que ser los firmados. `bridge_id` o `bridge_target` en cualquier otra acción es manipulación. Un `klav log verify` anterior falla ante el primero de estos eventos, como advierte la hoja del interruptor.

### 8.19 Perfiles OAuth2 y llamadores de orquestador (ADR 0059, capas 2–4)

El [ADR 0059](decisiones/0059-oauth2-profiles-and-orchestrator-callers.md) añade dos interruptores de cuenta, independientes y de un solo sentido. Mientras están apagados, las respuestas antiguas no cambian byte a byte; los campos nuevos se rechazan antes de evaluar o registrar nada:

| Ruta | Quién | Respuesta |
|---|---|---|
| `GET /v1/account/oauth-profiles` | la persona (sesión) | `{ oauth_profiles, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/oauth-profiles` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`; no hay ruta para apagarlo |
| `GET /v1/account/proxy-callers` | la persona (sesión) | `{ proxy_callers, since? }`; un servidor anterior responde `404` |
| `POST /v1/account/proxy-callers` | la persona (sesión) | Lo enciende y responde como el `GET`. Repetirlo conserva el primer `since`; no hay ruta para apagarlo |

**Estado de los llamadores en `GET /v1/agent/me`.** Solo mientras `proxy_callers` está encendido, y solo para un agente cuyo grant firmado tiene `callers`, la respuesta puede llevar `gone_callers` y `paused_callers`. Ambos van en el orden del grant y se omiten cuando están vacíos (y siempre mientras el interruptor está apagado, para que la respuesta anterior no cambie byte a byte). `gone_callers` nombra las entradas que ya no son agentes activos de la cuenta —revocadas, denegadas, vencidas o inexistentes— para que el proxy corte sus enlaces en el siguiente refresco sin esperar otra llamada; `paused_callers` nombra las pausadas, solas o con todos los agentes. Son una aceleración del refresco: cada acceso sigue comprobando interruptor, grant, identidad, estado y pausa en el servidor.

**Estado de tokens rotados.** Un perfil OAuth con `rotating_refresh` guarda en `item_oauth_state` solo el blob cifrado `0x17` (`oauth_epoch`, `seq` y ciphertext), nunca el token. El proxy coordina la rotación con estas rutas firmadas de agente:

- `POST /v1/agent/proxy/oauth-state/{item_id}/lease`, cuerpo `{ oauth_epoch, expected_seq, ttl_secs, current_access_expires_at? }`. Un TTL omitido o `0` usa 30 s; el máximo es 120 s. Responde `200` con `{ state, lease_id?, recovery?, current?, retry_after_secs? }` al tomar el arrendamiento; `409` con el estado actual si el servidor tiene una secuencia mayor que `expected_seq`; `409 conflict` sin `current` si `oauth_epoch` ya no es la época fijada del elemento (así nunca se confunde con un conflicto de secuencia cuando la reconexión dejó ciphertext nulo); `409 oauth_reauth_required` si el arrendamiento único de recuperación ya se usó; y `423` con `retry_after_secs` si otro arrendamiento está vivo o indeterminado.
- `POST /v1/agent/proxy/oauth-state/{item_id}/commit`, cuerpo `{ lease_id, oauth_epoch, seq, blob, access_expires_at }`. Solo el titular puede confirmar, exactamente con la secuencia guardada más uno y un sobre versión 1 de tipo `0x17` de como mucho 16 KiB de texto claro. Responde `204`, devuelve la fila a `idle` y registra `oauth.committed`.
- `POST /v1/agent/proxy/oauth-state/{item_id}/release`, cuerpo `{ lease_id, oauth_epoch }`. Suelta un arrendamiento vivo sin tocar el blob y responde `204`; en `indeterminate`, el titular original también puede soltarlo y la fila vuelve a `idle` con su ciphertext intacto.
- `POST /v1/agent/proxy/oauth-state/{item_id}/reauth-required`, cuerpo `{ oauth_epoch }`. Si la época coincide con la fila guardada (o no hay fila), responde `204`. La primera vez fija `reauth_required_at`, registra `oauth.reauth_required` y avisa a los dispositivos por push; repetirla mientras siga fijada es idempotente (`204`, sin otro evento ni otro push). Un commit o una reconexión limpia el cerrojo.
- `POST /v1/account/items/{item_id}/oauth-lease/release`, cuerpo `{ lease_id, oauth_epoch }` (ruta del dispositivo de la persona). Suelta el arrendamiento que ese dispositivo tomó para re-sellar `0x17` y responde `204`.

Cuando un arrendamiento vence sin commit, la fila queda `indeterminate` al siguiente intento. Otro replica no puede tomarla hasta `max(indeterminate_since + 60 s, last_access_expires_at)`, pero el commit lento del `lease_id` original sigue aceptándose con `seq + 1`. Pasado ese plazo, el siguiente arrendamiento es de recuperación (`recovery: true`), se usa una sola vez (`recovery_used`) y reemplaza al anterior; si ya se usó, el servidor responde `409 oauth_reauth_required`. Todas estas rutas exigen una fila viva del elemento: papelera, expiración, purga, bóveda borrada o cuenta borrada la eliminan de verdad.

**Ediciones y rotación de llave.** El servidor fija además la época en `items.oauth_epoch` cuando crea la primera fila o la reconexión la cambia, y la conserva cuando la papelera borra `item_oauth_state`: tras restaurar, un `oauth_epoch` viejo recibe `409` sin crear fila, evento ni push. Una edición ordinaria de `UpdateItem` no toca la fila `0x17`. Una reconexión (`reset_oauth_state: true`, con un `oauth_epoch` nuevo autenticado dentro de `details`) exige además ese mismo epoch en `reset_oauth_epoch` y reemplaza la fila en la misma transacción con estado `idle`, `seq = 0` y ciphertext nulo; un epoch viejo recibe `409`. `reset_oauth_epoch` está prohibido sin `reset_oauth_state`, y `reset_oauth_state` y `oauth_state` nunca van juntos. Si el `ItemKey` rota (`attachment_keys` presente), el dispositivo de la persona toma antes `POST /v1/account/items/{item_id}/oauth-lease` (con la misma máquina de arrendamiento, incluido `409 oauth_reauth_required` si ya se agotó la recuperación única) y `UpdateItem` lleva `oauth_state: { lease_id, oauth_epoch, expected_seq, seq, blob }`; el servidor exige ese arrendamiento sin agente titular, la secuencia exacta y `seq = expected_seq + 1`, y confirma elemento y `0x17` re-sellado en la misma transacción o nada.

**Acceso y refresco directo.** En un acceso `proxy` por un perfil OAuth, `AccessGranted.oauth_state` trae el blob actual si existe. Con `claims.oauth_refresh`, la petición nunca puede ir a un sandbox ni a un llamador, nunca se convierte en `ask` y tiene que ser exactamente `POST` al host HTTPS, puerto y ruta del `token_url` firmado en `OAuthProfile` (el puerto 443 puede omitirse; otro puerto explícito, por ejemplo `:8443`, tiene que coincidir exactamente); cualquier otra coincidencia se rechaza con `403`. Ninguna regla de alcance puede autorizar ni debilitar ese cotejo. Además, un acceso de proxy que no sea `oauth_refresh` hacia ese host:puerto y ruta se rechaza siempre con `403`, así ningún sandbox ni llamador hereda `POST token_url`. Un `token_url` de puente privado no es un refresco directo.

**Llamadores.** `AccessRequest.caller` solo vale con `permission: proxy`, sin `sandbox` ni `local_client` y con el interruptor `proxy_callers` encendido. El agente tiene que estar en `grant.callers`, seguir activo con la misma identidad pública firmada y tener autorizado el perfil del elemento. Su pausa responde `423 agents_paused` con el objeto `paused`; la pausa del propio proxy sigue respondiendo `403`. Una aprobación de esa llamada queda ligada al llamador en su `target_key`, y la solicitud firmada usa la tercera variante de `ApprovalCaller`. Los perfiles `caller_only` nunca entran en un sandbox: `sandbox.issued` los rechaza con `403 profile_not_allowed`. Si el grant cambia mientras un `ask` del llamador está en vuelo, el acceso responde `409 conflict` y el proxy reintenta contra el grant nuevo tras recargarlo.

## 9. Bitácora

Cada cuenta tiene una cadena de eventos con hash (especificación §13.7). El
servidor añade un evento por cada decisión sobre un agente **antes** de
responder, así que ningún agente recibe un secreto sin que quede
registrado.

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /v1/audit?after=&limit=` | — | `{ entries: [ { seq, event, hash } ], head_seq }` (hasta 1000 por página, en orden) |
| `GET /v1/audit/heads` | — | `{ heads: [ { seq, hash, signature, device_id, signed_at } ] }` (las 100 más recientes y la última de cada dispositivo, de la más nueva a la más vieja; como mucho 1 100) |
| `POST /v1/audit/heads` | `{ seq, hash, signature }` | `204` (no guarda nada si el dispositivo ya tiene esa cabeza o una posterior) · `409` si no coincide con la cadena · `400` firma inválida |
| `POST /v1/audit/person` | `{ action, item_id, agent_id?, task_id? }` | `204` · `400` acción que no es de persona, campos de más, o `agent_id` sin `task_id` (o al revés, o de otro agente) · `404` elemento o tarea ajenos o inexistentes · `429` |

- **`event`** son los bytes JSON de un `AuditEvent`:
  - `v`, `seq`, `at`, `actor` (`person` · `agent`), `device_id?`, `agent_id?`;
  - `action`: `agent.registered`, `agent.granted`, `agent.denied`,
    `agent.revoked`, `agent.access`, `agent.create`, `agent.update`,
    `agent.trash`, `agent.ask`, `approval.decided`, `task.requested`,
    `task.decided`, `task.ended`, `rotate.started`, `rotate.confirmed`,
    `rotate.cancelled`, `item.created`, `item.updated`, `item.trashed`,
    `item.restored`, `item.purged`, `project.rotated`, `passkey.used`,
    `agents.paused`, `agents.resumed`, `sandbox.issued`, `sandbox.claimed`,
    `sandbox.revoked`, `sandbox.revoke_requested`, `sandbox.store_reset`,
    `secret_request.created`, `secret_request.decided`, `device.linked`,
    `bridge.connected`, `bridge.conflict`, `oauth.committed`,
    `oauth.reauth_required`,
    `vault.key_rotated` (la rotación de una llave de bóveda a la envoltura
    sola, con `vault_id` y `outcome` `generation N, P projects, I items`,
    §4.1) o `account.format_floor_raised` (el piso de la cuenta, con
    `outcome` `format version N`, §5.5); estos dos los atestigua el servidor,
    como `project.rotated`;
  - `vault_id?`, `project_id?`, `item_id?`, `permission?`;
  - `bridge_id?` y `bridge_target?` (solo en los informes de un puente y en
    el `agent.access` sin elemento de un perfil `auth_none`, §8.18);
  - `outcome?`: `allow`, `ask` o `deny` (la política), o `approve`/`deny`
    (una decisión);
  - `reason?` y `domain?` (lo que declaró el agente), `method?` y `path?`
    (solo en un `agent.access` de `proxy`, lo que firmó el agente),
    `approval_id?`,
    `task_id?` (la tarea del evento, o la que dejó pasar el uso),
    `lease_until?`, `decided_at?`, `until?`; en `task.ended`, `outcome` dice
    quién la terminó (`person`, `agent`, `expiry` o `revocation`). En
    `agents.paused` y `agents.resumed`, `agent_id` es el agente (ninguno:
    todos), `decided_at` el `at` firmado y `until` el fin firmado (solo en
    una pausa que lo tiene);
  - `alerts`: `first_use` (primer uso de los secretos de ese elemento por
    ese agente), `burst` (20 o más accesos en un minuto) y `denied`;
  - `agent_proof?`: la petición firmada del agente (§8.2), con su cuerpo si
    mide hasta 16 KiB. `POST /v1/agent/access`, `POST /v1/agent/tasks`,
    `POST /v1/agent/tasks/{id}/end`, `POST /v1/agent/rotations` y
    `POST /v1/agent/rotations/{id}/confirm` (y `/cancel`) y las tres rutas
    de §8.8 rechazan con `400` un cuerpo mayor, para que su evento siempre
    lo lleve (ADR 0030 §4);
  - `signed?` y `account_signature?`: los bytes que firmó la cuenta (grant,
    solicitud decidida, decisión de una tarea o revocación) y la firma. La
    revocación y la pausa no llevan `signed`: su mensaje se rehace con los
    campos del evento (especificación §13.6 y §13.9). En `device.linked`,
    `device_id` es el dispositivo nuevo, `signed` son los bytes exactos de la
    tupla `klav/v1/sig/device-link` y `account_signature` la firma verificada
    al subir el paquete. Además el evento nombra por separado
    `approved_by_device_id`, `new_device_id` y `link_id`, los mismos tres
    datos que van firmados en la tupla;
    `task_request?`, en `task.decided`, la solicitud de la tarea, para
    comprobar la firma con ese evento solo (vacía en una tarea ofrecida). El fin de una tarea por la
    persona lleva su firma (`task-end`); el vencimiento lo atestigua solo el
    servidor.
- Los lectores ignoran campos desconocidos: el hash cubre los bytes
  guardados.
- **`POST /v1/audit/person`** ([ADR 0020](decisiones/0020-passkeys.md) §10)
  registra lo que solo pasó en un dispositivo de la persona. Hoy la única
  acción es `passkey.used`: iniciar sesión con una passkey firma en el
  dispositivo y no escribe nada en el servidor.
  - Solo con la sesión de un dispositivo; un agente no llega (`401`).
  - El elemento tiene que estar en una bóveda de la cuenta y sin purgar. El
    servidor añade `vault_id`, `project_id` y `device_id`; `actor` es
    `person`.
  - `agent_id` y `task_id` van juntos, cuando un agente usó la passkey dentro
    de su tarea (§9 del ADR): la tarea es de la cuenta y de ese agente.
  - Sin sitio: el evento no lleva `rp_id` ni `domain`.
  - Además del límite de la cuenta, 60 por minuto por dispositivo (ráfaga de
    30).
  - Lo atestigua solo el servidor, como los cambios de la persona
    (modelo de amenazas, riesgo 23).
- La razón y el dominio van **en claro**: el servidor los necesita para
  mostrar la solicitud y calcular alertas (modelo de amenazas, T20).
- `klav log verify` recorre la cadena, comprueba las firmas y las cabezas
  firmadas y sube una cabeza nueva. Lo que exige a cada evento (la tabla de
  acciones, los campos sacados de lo firmado, las llaves de agente avaladas
  por la cadena, los nonces y la ventana de tiempo) está en la
  especificación §13.7. Cada página debe empezar en `after + 1`, sin huecos. Una cabeza solo se acepta si su hash es
  el guardado en esa posición y la firma verifica con la identidad de la
  cuenta.
- `GET /v1/audit/heads` trae las 100 cabezas más recientes de la cuenta y,
  además, la última de cada dispositivo (la de `seq` más alto, no la que
  subió al final), así que un dispositivo que verifica a menudo no saca de
  la lista la cabeza de otro. Una cuenta no tiene
  límite de dispositivos (cada instalación nueva suma uno, y los revocados
  se quedan), así que la respuesta lleva como mucho 1 100 cabezas: las 100
  más recientes y la última de los 1 000 dispositivos cuya última cabeza es
  más nueva. Si hay más, las que faltan son las de los dispositivos que
  llevan más tiempo sin firmar. Un servidor anterior trae solo las 100 más
  recientes.
- `POST /v1/audit/heads` responde `204` sin guardar nada si el dispositivo
  ya subió esa cabeza o una posterior: verificar en bucle no hace crecer la
  tabla. Una cabeza en la misma posición con otro hash no llega a ese
  punto: la ruta la compara antes con la cadena guardada (`409`). Dos
  subidas de la misma cabeza en el mismo instante pueden guardarse las dos,
  lo que solo deja una fila repetida. Las filas que un servidor anterior ya
  guardó repetidas no se borran.

## 10. Fuera de esta versión

Estas funciones llegan en fases posteriores (ver el [roadmap](roadmap.md)):

- compartir bóvedas con otras cuentas;
- cambio de contraseña y rotación del Secret Key;
- paginación de `changes`, cuotas por cuenta y almacenamiento S3.
