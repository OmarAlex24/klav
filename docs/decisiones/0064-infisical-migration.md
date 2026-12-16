# 0064. Move environment delivery from Infisical to Klav

**Status:** staged implementation requested on 2026-12-15. Only an isolated rehearsal is authorized. Changing live writers, revoking a key or closing the subscription requires a separate decision by the owner.

## Why

A running service may receive a variable through a platform secret group, a service override, a CI job or more than one of these paths. A successful import into a vault proves none of them. The device needs to be able to account for each path and preserve shared sources. [ADR 0032](0032-entornos-por-repositorio.md) provides the protected environment and its existing approval rules. [ADR 0038](0038-deployed-services.md) targets services that can call through a proxy. Some existing consumers need a value in their platform environment.

## Decisions

1. Discover projects and environments with the operator's existing Infisical session. Inspect only sync and rotation metadata. Treat every label as data, pick fields explicitly and keep the report local. An incomplete read fails the whole snapshot. Output is sensitive infrastructure metadata. A snapshot cannot authorize an operation.
2. Keep source organization, project, environment and folder identities separate. Preserve one source feeding several targets. Treat a paused connection, cross-environment target, missing scope, broad recursive folder, ambiguous mapping or unsupported destination as a blocker. A successful previous run cannot lift a blocker. Inventory by itself cannot discover runtime fetches or service overrides.
3. Import on a trusted device through the environment review path. Do not create plaintext export files. Resolve references, aliases and personal overrides explicitly. Never silently replace an existing entry. Never lower production protection for unattended delivery.
4. Rehearse against an isolated target using synthetic data. A live connection requires a separate approval that binds the exact source, selected keys, version, destination, permitted operations and rollback. A name is insufficient. Require one writer, no implicit deletion, version checks before changes and a read after an uncertain result. Do not replace a complete remote map from a partial list. Do not log content, hashes of low-entropy secrets, provider response bodies or credentials.
5. For production, approved material must remain usable when the Mac is offline. Require independent review of the execution boundary, per-connection grants, expiry and revocation before implementing a worker in the hosted enclave (ADR 0051). The control service must not receive the vault key or a plaintext export. A platform receiving a value can read it. Explain that boundary to the person. This decision adds no server API, cryptography, grants or exemption from presence.
6. Separate repository secret delivery from short-lived CI identity. PRs and trusted deployments need distinct grants. GitHub OIDC validation still needs the decision reserved by ADR 0038 §3.7. Scheduled rotations for R2 and OpenRouter also require separate scoped provider authority. Keep a working version through validation, then retire the old credential only after every consumer confirms. Preserve separate reader and writer scopes.

## Exit conditions

Rehearse a failed update, an ambiguous reply, a retry, revocation and rollback for each provider. Demonstrate a cold start, a deployment, a restricted pull request and a rotation without Infisical and with the Mac offline. Check audit and recovery requirements and remaining callers before retiring any integration. A count of successful syncs is never an exit signal.
