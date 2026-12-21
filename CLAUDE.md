# Klav — guía para agentes que trabajan en este repo

Gestor de contraseñas open source, cifrado de extremo a extremo y pensado para agentes. Antes de tocar código, lee:

1. [`docs/diseno.md`](docs/diseno.md): el qué y el porqué (aprobado).
2. [`docs/roadmap.md`](docs/roadmap.md): en qué fase vamos y qué sigue. **Trabaja solo en la fase en curso.**
3. [`docs/decisiones/`](docs/decisiones/): ADRs. Si tu cambio contradice el diseño, escribe primero un ADR nuevo.
4. `docs/especificacion-cripto.md` y `docs/modelo-de-amenazas.md` (cuando existan).

## Reglas que no se negocian

- **La criptografía vive solo en `crates/klav-core`.** Ningún otro crate o app implementa primitivas; todos llaman al core.
- **Nada de criptografía propia.** Solo RustCrypto (`chacha20poly1305`, `argon2`, `x25519-dalek`, `ed25519-dalek`, `hkdf`, `sha2`), `hpke` y `opaque-ke`. Para añadir una dependencia criptográfica hace falta un ADR.
  - `aws-lc-rs` es solo para transporte, nunca para la bóveda ni en `klav-core`. `ring` está prohibido.
  - Las demás dependencias aprobadas, con sus versiones, features y condiciones, están en [`docs/approved-dependencies.md`](docs/approved-dependencies.md). Léelo antes de añadir o subir una dependencia, cambiar sus features o editar `deny.toml`, y anota ahí cada aprobación nueva en el mismo PR.
- **Los secretos nunca se loguean ni se imprimen.** Tipos en `secrecy::SecretBox`/`zeroize`; nada de `Debug`/`Display` derivados en tipos con secretos; nada de `println!` de secretos en tests.
- **Por defecto, los agentes reciben acciones, no valores.** Cualquier ruta nueva que devuelva un secreto en claro debe pasar por el permiso `reveal`.
- **Los formatos binarios llevan versión** desde el primer byte y quedan documentados en la especificación con vectores de prueba en `docs/vectores/`.
- **`unsafe`** está prohibido salvo en `klav-ffi` y en el shim de Touch ID, siempre con un comentario `// SAFETY:`.

## Flujo de trabajo

- Commits: `<type>: <description>` or `<type>(<scope>): <description>` (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`), in English. The DCO `Signed-off-by:` line (ADR 0031, P3) starts when the repository goes public, and a person adds it: agents never sign for Omar.
- Los PRs de una fase van en pila con `gh stack`, una rama por capa. Omar mergea. En el plan de pruebas del PR, solo casillas marcadas (lo que de verdad se corrió).
- Antes de dar algo por hecho: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Al terminar un entregable, marca su casilla en `docs/roadmap.md` dentro del mismo PR y actualiza **Estado actual** si cambia la fase.
- A PR that changes user-visible behavior updates its page in the public docs site (`apps/docs`) in the same PR; `docs/features.md` decides which section may mention a feature ([ADR 0039](docs/decisiones/0039-public-docs-site.md) §3).
- Everything in the repository is in English: docs, ADRs, the roadmap, code, identifiers, comments, commit messages, PR titles and bodies, and review comments. Use the terms in [`docs/glossary.md`](docs/glossary.md); if a term is missing, add it in the same PR.
- The UI ships in English and Spanish. User-facing strings live in `apps/ios/Shared/Localizable.xcstrings` and `apps/extension/_locales/{en,es}`; write each language natively, never as a literal translation.
- While a document is still in Spanish (translation waves, ADR 0031 §3), edit it in Spanish and leave the translation to its wave. New documents are written in English.
- Never translate the `cases` in `docs/vectores/*.json` or edit an existing SQL migration: both are bytes that tests or databases check.
- Contributions follow [`CONTRIBUTING.md`](CONTRIBUTING.md): one problem per PR, evidence of what you ran, and the model and harness that did the work named in the PR and in `Co-Authored-By`.
- Espacio en disco:
  - `target/` puede ser un enlace simbólico a un disco externo: no lo reemplaces ni apuntes `CARGO_TARGET_DIR` al disco interno.
  - No crees directorios de compilación extra en `/tmp` o `$TMPDIR`; si hace falta uno aparte (verificar en limpio, MSRV), ponlo junto al `target/` real y bórralo al terminar.
  - Corre `scripts/dev/espacio.sh` al empezar cada fase o capa y tras corridas largas de pruebas; si falla, detente.
  - Las pruebas (e2e incluidas) borran sus directorios temporales al terminar, también si fallan.

## CI

La CI corre en Boat, en `boat-large` ([ADR 0034](docs/decisiones/0034-ci-en-boat.md); el diseño viene del [ADR 0023](docs/decisiones/0023-ci-en-celesto.md)): un solo job `ci` en `.github/workflows/ci.yml`. Boat cobra un arranque por cada job que recibe máquina, también si después se cancela. Ese job lanza ocho tareas en paralelo (lista en `.github/ci-tasks.json`) y cada una publica su propio check: `fmt`, `clippy`, `test`, `test (postgres)`, `docker`, `extension`, `cargo-deny` y `docs`.

- **Para ver por qué falló**, lee primero el check de la tarea y después el log del job:
  ```
  gh pr checks <pr>
  gh api repos/OmarAlex24/klav/check-runs/<id> --jq .output.text
  ```
  El log completo de cada tarea está en el artefacto `ci-task-logs-<intento>`.
- **Para reintentar**, usa solo `gh run rerun <id> --failed`, que salta las tareas que ya pasaron sobre el mismo código. Nunca «Re-run all jobs»: sobre una corrida verde paga un arranque para nada. Para correr todo otra vez, haz un push nuevo.
- **Una tarea nueva** necesita tres cosas que se llamen igual: su entrada en `.github/ci-tasks.json`, sus pasos `start` y `result` en el workflow y su nombre de check en `CI_TASK_CHECK_NAMES`. Las pruebas del motor se corren con `cd .github/boated-ci && bun test`.
- **Un comando que pueda fallar** va dentro del script de su tarea, no en un paso aparte: en un reintento, un paso aparte se saltaría junto con la tarea.
- **In a Boat sandbox, build through the CI cache** so the PR's CI reuses what you compile (details: the `ci-cache` skill). A Boat sandbox has `BOAT_ID` set and a `~/.ci-cache/` directory; anywhere else, skip this. From `/home/user/klav`, before the first build:
  ```
  bash ~/.ci-cache/install-sccache.sh && bash ~/.ci-cache/ci-cache-env.sh
  ```
  Start every shell that runs `cargo` with `source ~/.ci-cache.env`. Run `ci-cache-env.sh` again after switching branches and every 6 h: the session belongs to one branch and expires. Build on the PR's head branch, rebase onto `origin/main` right before the final build, and don't override `RUSTFLAGS` or `CARGO_*`: the sandbox already matches CI.
