# 0062 · Get started in the Mac app

- Status: proposed
- Date: 2026-12-12
- Amends the sidebar in [ADR 0055 §3.1](0055-vault-and-sentinel-architecture.md).

## Context

On a new account the Agents group is hidden. Someone who wants to connect
a remote MCP server or prepare a sandbox has to know where to find Sentinel
before the app explains what they need. Passwords work independently.

## Decision

Give the unlocked window one optional **Get started** entry above All items,
also available in Go. Keep All items as the default and offer a way into the
guide from an empty vault. Remove the entry when the account is deleted.

Show the vault first. Offer saving and importing passwords independently of
Sentinel. Explain how to choose where Sentinel runs, then show the next
action for remote MCP servers and sandboxes. Keep local clients under
Connect apps. Each action goes to the existing owner for review.

Derive the steps from the same reads as their panes. A failed or stale
read cannot establish readiness. For sandboxes, an active, unpaused
issuer with an address must have a profile that Sentinel actually holds.
That establishes a configured permission. A live project checkout still
needs its own check.

## Consequences

The guide adds a sidebar entry even for people who only use passwords.
It has no required sequence, completion preference or separate copies of
the five Sentinel tabs. Opening it grants no access, provisions no machines
and leaves the existing Cloud entitlement and confirmation steps in place.
