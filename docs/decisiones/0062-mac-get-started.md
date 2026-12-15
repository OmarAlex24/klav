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

## Proposed amendment, 2026-12-15 · GitHub access for sandboxes

A person may have an issuer and a working GitHub API connection and still
be unable to clone a repository. Let them inspect GitHub access from Get
started and Sentinel's Sandboxes tab without creating a machine.

Use the existing credential and issuer read. A profile for
`https://github.com` is a candidate for Git over HTTPS. The API destination
`https://api.github.com` serves a separate purpose. A profile's name, the
title of its vault item and the issuer's display name prove neither the
destination nor the grant. Check the actual profile against each issuer's
grants. Distinguish agents with the same display name by their IDs.

Require fresh data before reporting a configured permission. A paused or
inactive issuer, a missing address or a failed Cloud verification requires
attention. Reuse the existing setup and permission reviews for changes.
Refreshing the panel must never grant or replace a profile.

The grant alone cannot tell us whether a project requested the profile,
whether the GitHub token covers the repository or whether the checkout
finished. Leave that result with the orchestrator. Keep its control key
and administrative session out of the Mac app.

## Proposed amendment, 2026-12-15 · Review Git access in place

When Sentinel holds a Git profile and the person has an issuer, let
them open the existing sandbox profile editor from the GitHub check.
Identify the profile by its name and destination and the issuer by
its ID. Two issuers can share a display name. Never infer the intended
issuer from the order of the list.

Only offer a Git action on a fresh read for `https://github.com`.
Keep the GitHub API separate. Opening the editor changes only a draft.
The signed preview, limits and confirmation are the same as in
Credentials. Canceling leaves the issuer and the project untouched.

## Proposed amendment, 2026-12-15 · First MCP server

Offer **Add MCP server…** in Get started when Sentinel can accept a
credential and the account has no server yet or the gateway is off.
Use the same window sheet as Sentinel. If the gateway is off, explain
that confirming the first server also enables the gateway. Keep the
existing review of the endpoint, tool permissions and compatibility
with other devices. Opening or canceling the draft changes no grants.

Require current reads of both Sentinel and the MCP server list. A stale
button can refresh these reads but cannot open the editor from old data.
Keep **Open MCP servers** for managing the gateway independently.
