# 0025 · Parent site: offer a login saved for a subdomain on its parent domain's page, only when the person picks it

- Status: accepted; amended on 2026-12-08 with related sites (§5) and saved email addresses (§6), proposed in UX PR 1 (smart browser autofill) at Omar's request
- Date: 2026-11-05

## Context
In the first real use (2026-11-04), Omar opened `1password.com` in Safari. The login was saved for `my.1password.com`, the way 1Password exports it.

- **iOS offered Omar the login on the keyboard (QuickType).** Klav registers each site with `ASCredentialServiceIdentifier(type: .domain)`, and iOS suggests it across the whole registrable domain.
- **When Omar opened the list, Klav said "No login is for 1password.com."** `klav-core::site` only accepts the item's exact host or a subdomain of it (ADR 0017 §5, T61 and T73), and `1password.com` is the **parent** of `my.1password.com`, not a subdomain.

The case is common. Password managers export the host of the page where the account was saved (`my.`, `accounts.`, `login.`, `signin.`, `id.`), and the person comes back through the site's home page. Today the only way out is to edit the item and add the domain by hand.

The strict rule is there against *phishing*, and Klav doesn't consult the *Public Suffix List* for site matching (ADR 0006, and ADR 0020 §6, which only allows it for the passkeys' rpId).

## Proposed decision
### 1. The page can be the parent of the saved site, and only in that direction
A page with host `P` matches an item with host `H` if `H` ends in `.P` **and** `P` has at least two labels: `1password.com` yes; `com` never, because it isn't a page.

- **What works today doesn't change:** the item's exact host and its subdomains keep matching as always.
- **Siblings still don't match:** `mail.example.com` doesn't get the `accounts.example.com` login. That would need the PSL, and it would open up `user1.github.io` versus `user2.github.io`. *(Amended by §5: the hosts of one company in a curated table, such as `accounts.google.com` and `mail.google.com`, are now a separate **related site** relation, offered only when the person picks it. Every other sibling still doesn't match, `accounts.example.com` and `mail.example.com` included.)*
- **No PSL.** The remaining risk is a parent page that belongs to a different owner than the saved subdomain. For example, `github.io` would get the `ana.github.io` login. But those parents are controlled by the suffix operator (GitHub, Google, Shopify), not by an attacker: an attacker can't serve a page on `github.io` or on `blogspot.com`. In addition, the person has to pick the login by hand (§2).

### 2. Only when the person picks it, never for agents or without interaction
- **Extension and iOS:** the parent site's logins appear in a separate group, "Saved for a subdomain", with the saved host in view (for example `my.1password.com`). They are never filled on their own: the person picks them, as with logins from other sites from the search today.
- **iOS without interaction:** `provideCredentialWithoutUserInteraction`, the QuickType suggestion that fills directly, keeps the strict rule. If the page is the parent, it asks for the interface (`ASExtensionError.userInteractionRequired`) and the list shows it in that group.
- **Agents** (`fill_login`, SDK, MCP and assisted password change): **strict rule, unchanged.** There is no person looking at the page there, and *prompt* injection can take the agent to any URL (T21).
- **When it is picked,** the extension and the app offer "Add 1password.com to this item?", one tap so that next time it matches exactly.

### 3. Order: whatever matches exactly comes first, always
When several logins work for a page, they are offered by their relation to the page's host, and that order overrides any other (recent use, name):

1. **Exact:** the saved host is the page's host.
2. **Subdomain:** the item is for a domain and the page is a subdomain of it, for example one for `1password.com` on `my.1password.com`.
3. **Parent:** the item is for a subdomain and the page is its parent (§1), in its separate group.

- **Never the other way around.** On `my.1password.com`, if the person has a login for `my.1password.com` and another for `1password.com`, the `my.1password.com` one goes first. Omar asked for this on 2026-11-05.
- What gets filled without interaction (the first in the list in the extension, QuickType or `provideCredentialWithoutUserInteraction` on iOS) is always the best one in that order, and never a **Parent** one (§2).
- The rule applies to the *popup*, the in-page menu, `klavd`'s `suggest` and `autofill`, `klav-wasm` and the iOS Credential Provider (`klav-ffi`), which today can mix exact matches and subdomains.

### 4. Where it lives
- `klav-core::site` gains `host_relation(host, item_urls) -> Exact | Subdomain | Parent | None` (and `Related` since §5). `host_matches` and `page_matches` still return only `Exact | Subdomain`, which is what agents use.
- `klavd` (`suggest`), `klav-wasm` and `klav-ffi` (the Credential Provider's suggestions) expose the new group.
- `autofill` in `klavd` accepts `Parent` only if the request comes from the person (the menu or the popup), never through the agent channel.

### 5. Related sites (amendment, 2026-12-08)
In real use the strict rule and the parent group still miss the commonest brand case: a login saved on `accounts.google.com` (or `gmail.com`, the way other managers export it) is not offered on `mail.google.com`, `drive.google.com`, `console.cloud.google.com`, `gemini.google.com`, `aistudio.google.com`, `youtube.com`, or on `accounts.google.com` itself when a Google OAuth redirect starts from a login saved for Gmail. The same happens with Microsoft (`live.com`, `microsoftonline.com`, `outlook.com`), Apple (`apple.com`, `icloud.com`) and Amazon's stores.

`klav-core::site` gains a fourth relation, `HostRelation::Related`, ordered after `Parent`. **It is allowlist-only and fails closed.** A page is a **related site** of an item host, when it is none of exact, subdomain or parent, only when both hosts are under the domains of one group of a curated table, and neither is one of that group's user-content hosts. A host outside the table relates to nothing: there is no rule for domains Klav doesn't list.

- **The table.** `site::EQUIVALENT_DOMAINS` is a list of groups, one per company that signs people in with one account across several domains, compiled into `klav-core`, offline, with no new crate and no network call. Each group has its `domains`, each covering its subdomains, so a login saved on a member domain or on one of its sign-in hosts (`accounts.google.com`, `login.live.com`, `id.atlassian.com`) is related on the company's other domains and subdomains. The groups: Google (`google.com` and the country domains in the table, among them `google.com.sg` and `google.co.id`, `gmail.com`, `googlemail.com`, `youtube.com`, `ai.google.dev`), Apple (`apple.com`, `icloud.com`, `me.com`, `mac.com`), Microsoft (`microsoft.com`, `microsoftonline.com`, `live.com`, `outlook.com`, `hotmail.com`, `office.com`, `office365.com`, `microsoft365.com`, `cloud.microsoft`, `portal.azure.com`, `xbox.com`), Amazon (`amazon.com` and its store domains, `primevideo.com`; AWS sign-in lives at `signin.aws.amazon.com`), Meta (`facebook.com`, `instagram.com`, `messenger.com`, `threads.net`, `threads.com`, `meta.com`), X (`x.com`, `twitter.com`), OpenAI (`openai.com`, `chatgpt.com`), Anthropic (`anthropic.com`, `claude.ai`, `claude.com`), Atlassian (`atlassian.com`, `bitbucket.org`, `trello.com`), Steam, Proton, Stack Exchange and eBay. Exact names only, never a pattern: `amazon.co.jp` is in the table, `amazon.*` is not, `ai.google.dev` is, `google.dev` is not, and `yahoo.co.jp` (another company) is not Yahoo.
- **The known user-content hosts of each company.** Each group also lists its `user_content` hosts: hosts of the company where its customers or anyone else publish pages, forms or files. Nothing on one is related, on either side, even when it is under a listed domain: Google's `docs.google.com` (Docs and Google Forms), `sites.google.com`, `script.google.com`, `usercontent.google.com` (Drive downloads such as `drive.usercontent.google.com`), `storage.cloud.google.com`, `lookerstudio.google.com` and `datastudio.google.com`; Microsoft's `forms.office.com`, `forms.microsoft.com`, `forms.cloud.microsoft`, `sway.office.com`, `sway.cloud.microsoft`, `customervoice.microsoft.com`, `cloudapp.azure.com` (customers' virtual machines) and `logic.azure.com` (Logic Apps endpoints). The group also names the company's hosting suffixes outside its domains (`googleusercontent.com`, `appspot.com`, `blogspot.com`, `web.app`, `firebaseapp.com`, `sharepoint.com`, `azurewebsites.net`, `amazonaws.com`, `cloudfront.net`, `atlassian.net`…), and a test keeps every listed domain off them. The exclusions cover the user-content hosts Klav knows of; a company can open a new one, and the table is changed (with its test) when that happens.
- **Hygiene.** A test checks that every name is lowercase with at least two labels, every domain appears once and isn't under another listed domain or on a user-content host, and every user-content host under a listed domain belongs to the group of that domain. A login saved for a user-content host, or for a domain outside the table, still matches it exactly or as a subdomain, as before.
- **Nothing outside the table.** A login saved for `login.example.com` is nothing to `app.example.com`, and neither is a sibling in any other direction. An earlier draft of this amendment also related the siblings of any sign-in host (`accounts.`, `login.`, `signin.`, `auth.`, `id.`, `sso.`) on any domain, minus a list of shared hosts. The review rejected it: that rule failed open on the many multi-tenant, university and SaaS hosts no list can keep up with (`evil.squarespace.com` for `login.squarespace.com`, `web.stanford.edu/~evil/` for `login.stanford.edu`, `evil.deno.dev`, `evil.ngrok.app`, `evil.webflow.io`, `login.uk.com` against `evil.uk.com`…), offering the person's password there on one click.

**Exactly as a parent, everywhere else:**
- **Only when the person picks it.** `suggest` returns them in their own list, `related`, each with `relation: "related"` and the saved host in `site`. The menu, the search and the popup show them in a group of their own, "Related sites", after "Saved for a subdomain", with "Saved for accounts.google.com" under the username, and only in the top frame. The sign-in card, the first fill and every fill without a click use only `logins`. When the person picks one, the background checks that `klavd` offered it as `related` for that page and that `klav-wasm` (`hostRelation`) says `related` of the item's URLs, then asks for `autofill` with `chosen: true`. `klavd` fills a related login only with that mark. It presses no buttons, follows no steps and doesn't type the code alone; afterwards the save bar offers "Add mail.google.com to this item?".
- **Agents stay strict.** `HostRelation::matches()` is still only `Exact | Subdomain`, and `host_matches`, `url_matches` and `page_matches` (what `fill_login`, the SDK, `klav mcp` and the assisted change use) never accept a related site. There is no person looking at the page there, and prompt injection can take an agent to any URL (T21). The table is a convenience for a person who reads the saved host before picking, not proof that a page is the site.
- **Order:** exact, subdomain, parent, related. A related login never comes before a login that matches, and is never what fills without a click.
- **iOS doesn't change yet.** `klav-ffi` maps `Related` to no relation (`site_relation` returns `None`) and `check_site` refuses it even with `chosen`, because the Credential Provider's sheet has no group for it. Offering the group there is a later change of its own.

### 6. Saved email addresses on a field that takes the account (amendment, 2026-12-08)
Sign-in in steps (the address first, then the password) and third-party sign-up forms ask for an email address on sites where no login matches. Typing it is the only step Klav can help with there without crossing the phishing rule.

- **`suggest` returns `emails`:** the email addresses saved in the vault (the usernames of logins that look like an address, wherever those logins are for, and the `email` field of identities), as they were saved, each once whatever its case (the casing first seen is kept, so the field gets what the person saved), the most used first, at most five (so per-site masked addresses never push out the person's own). Usernames are metadata that `list` already shows; no password, code or other value is read for it, and a page Klav never fills (`http` on another machine) gets none.
- **Only in the top frame or a frame of its own site.** A frame inside the page gets the addresses only when its host is the top page's host, a subdomain of it or its parent domain (klav-core's rule, no Public Suffix List); someone else's frame inside the page (an ad's form from `ads.tracker.example` inside `news.example`) gets none, and `menu_email` from it finds no address to type.
- **Only on a field that takes the account.** The content script marks the menu with `email` when the focused field is a username or an e-mail box in a form without a password box (a step that asks only for the account), or one that says it wants an e-mail (`type=email`, `autocomplete=email`). The menu then shows "Saved email addresses" after every login group, without the addresses a login offered there already has, each with "Email only, no password".
- **Only the text, only into that field.** Picking one sends `menu_email`. The background checks that the page leaves the menu alone (T62), that the menu was opened on such a field, and that `klavd` offers that address for that frame, and only then sends `fill_email`. The content script types it into the menu's own field, never into a password box, and presses nothing. No item is filled and no `autofill` or `view` is called: on a site no login matches, Klav never fills or reveals a password, and an agent never gets this path.

## Rejected alternatives
- **Using the PSL to match by registrable domain**, like iOS: it would make siblings match (`user1.github.io` with `user2.github.io` without an up-to-date list) and would add the PSL to every client's rule, against ADR 0006.
- **Leaving it as it is:** the person has to know they must add the domain by hand, and the iOS keyboard would keep offering a login that the list then refuses.
- **Registering only the exact host on iOS:** iOS matches by domain with both `.domain` and `.URL`, so it doesn't avoid the inconsistency.
- **(§5) Treating the related sites as matches for agents or for a fill without a click:** the table can be wrong or out of date, and an agent can't read the saved host; the strict rule is what keeps a page an agent was steered to from getting a password.
- **(§5) Downloading a list of equivalent domains (like Bitwarden's) or using the PSL:** a network call, and a list Klav doesn't control deciding where a password may go. A small table in `klav-core`, changed with a test, is reviewed like code.
- **(§5) A pattern per brand (`amazon.*`, `google.*`):** any new top-level domain would join the group, and the same name under another suffix can be another company (`yahoo.co.jp`).
- **(§5) Relating the siblings of any sign-in host (`accounts.`, `login.`, `signin.`, `auth.`, `id.`, `sso.`) on any domain, minus a list of shared hosts:** without a Public Suffix List, Klav can't tell a site from a host where many people publish (a SaaS with a subdomain per customer, a university with a page per person under `~name`, a registry's second-level domain such as `uk.com`), and a deny list of such hosts is never complete. It failed open in review; only an allowlist fails closed.
- **(§5) Relating a page called `login.` (or `id.`, `sso.`…) to every login of its domain:** on a service with a subdomain per customer anyone can name theirs that way and get the person's logins for the others offered on it.
- **(§6) Offering a login's password, or filling the whole login, on a site it isn't saved for:** that is the phishing the rule is there for. Only the address is typed.

## Amendment open questions (2026-12-08)
For Omar to confirm in the review of UX PR 1, on top of the request itself:

| # | Question | Proposed answer |
|---|---|---|
| S2 | Should related sites come only from the curated table (no rule for the siblings of a sign-in host outside it)? | Yes: the review showed that a generic sibling rule fails open on multi-tenant and university hosts; only an allowlist fails closed |
| S3 | Should iOS keep the strict rule (no "Related sites" group, and `chosen` doesn't open one) until a change of its own adds the group to the Credential Provider? | Yes |

## Consequences
- **Threat model:**
  - T61 and T73 are updated with the "parent" direction, chosen by the person.
  - New residual risk: a parent page with a different owner (a shared suffix like `github.io`) can receive, if the person picks it, a subdomain's login.
- **`docs/extension.md` §4 and `ios.md`:** the new group and the "Add this site" button.
- **Tests in `klav-core::site`:**
  - the Exact, Subdomain and Parent order (§3);
  - `1password.com` versus `my.1password.com` gives `Parent`;
  - `com` never;
  - siblings, no;
  - the agent channel rejects `Parent`.
- **QuickType inconsistency:** it resolves itself, because what iOS suggests now appears in the list.
- **(§5, §6) Threat model:** T61 adds the related sites and the saved addresses; residual risk 29 adds a related site with another owner (a user-content host of a listed company that is missing from its group's `user_content`).
- **(§5, §6) Tests:** `klav-core::site` (the four relations and their order, the table's groups and hygiene, the user-content hosts, nothing related outside the table, including `login.squarespace.com` on `evil.squarespace.com`, `login.stanford.edu` on `web.stanford.edu`, `auth.deno.dev` on `evil.deno.dev` and `login.uk.com` on `evil.uk.com`, the port rule), `klav-client::fill` (what is an address, the most used first, one address in any case), `klavd` end to end (`related` apart with its host, `chosen` required, a sibling outside the table refused even when chosen, Google Forms, Drive downloads and look-alikes refused even when chosen, `emails`), `klav-ffi` (iOS unchanged) and the extension (the menu's, palette's and popup's groups, `takesEmail`, `menu_email` and `fill_email`, no addresses in another site's frame).

## Omar's answer (2026-11-05)
| # | Question | Answer |
|---|---|---|
| S1 | Offer subdomain logins on the parent page, only if the person picks them and never to agents? | Yes, with the order in §3: the exact match first, never the main domain's one before it |
