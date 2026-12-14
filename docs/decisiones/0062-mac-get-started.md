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

## Proposed amendment, 2026-12-14 · First sandbox issuer

When Sentinel already has a profile, Setup lets the person choose the
registered agent that starts their sandboxes. Show pending registrations
separately from active agents and identify each by ID as well as name.
Do not preselect an agent or a profile. The person still runs the
orchestrator on their own infrastructure.

Reuse the issuer editor and signed preview from ADR 0036. Show the
destination of each profile so the GitHub API and Git over HTTPS can
be distinguished. For a pending registration, require the person to
compare the six words with the machine they registered. This approves
the agent without granting it any projects. Keep the existing version
checks, device compatibility confirmation and presence check. When the
preview reports that the agent may inject without approval, offer the
existing `inject: ask` option. Request a new preview and clear both
confirmations when the person selects it.

Do not offer a new issuer from a failed or invalidated read. The action
does not create a VM, register a remote machine, change a project's
configuration or assert that GitHub accepted a clone.

## Proposed amendment, 2026-12-14 · First credential

An empty vault must let the person continue from **Allow credential** or
**Add MCP server**. Offer the vault's existing API key editor in the same
sheet. Cancel returns to the draft. Saving selects the new item by ID and
keeps it in the vault even if the person cancels the connection later.

Only item metadata returns to the picker. A vault save must never grant a
profile, turn on a gateway or approve an issuer. Each action keeps its own
review and confirmation. Show existing profiles in both pickers so people
can save a separate item instead of replacing a working connection.
Distinguish the GitHub API preset from Git over HTTPS.

A failed read cannot establish Cloud eligibility or an empty vault. Offer
a retry in place. Keep the invitation for accounts without beta access.
