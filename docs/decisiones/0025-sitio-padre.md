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
- **Siblings still don't match:** `mail.example.com` doesn't get the `accounts.example.com` login. That would need the PSL, and it would open up `user1.github.io` versus `user2.github.io`. *(Amended by §5: the siblings of a sign-in host such as `accounts.example.com`, and the domains of one company in a curated table, are now a separate **related site** relation, offered only when the person picks it. Other siblings still don't match.)*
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
In real use the strict rule and the parent group still miss the commonest brand case: a login saved on `accounts.google.com` (or `gmail.com`, the way other managers export it) is not offered on `mail.google.com`, `drive.google.com`, `console.cloud.google.com`, `gemini.google.com`, `aistudio.google.com`, `youtube.com`, or on `accounts.google.com` itself when a Google OAuth redirect starts from a login saved for Gmail. The same happens with Microsoft (`live.com`, `microsoftonline.com`, `outlook.com`), Apple (`apple.com`, `icloud.com`), Amazon's stores and the sign-in hosts of any site (`login.example.com` versus `app.example.com`).

`klav-core::site` gains a fourth relation, `HostRelation::Related`, ordered after `Parent`. A page is a **related site** of an item host, when it is none of exact, subdomain or parent, in two cases, and only those:

1. **Equivalent domains.** Both are in one group of `site::EQUIVALENT_DOMAINS`: a short table of the domains one company signs in to with the same account, compiled into `klav-core`, offline, with no new crate and no network call. Each domain covers its subdomains. The groups: Google (`google.com` and the country domains in the table, `gmail.com`, `youtube.com`), Apple (`apple.com`, `icloud.com`, `me.com`, `mac.com`), Microsoft (`microsoft.com`, `microsoftonline.com`, `live.com`, `outlook.com`, `hotmail.com`, `office.com`, `office365.com`, `microsoft365.com`, `azure.com`, `xbox.com`), Amazon (`amazon.com` and its store domains, `primevideo.com`; AWS sign-in lives at `signin.aws.amazon.com`), Meta (`facebook.com`, `instagram.com`, `messenger.com`, `threads.net`, `threads.com`, `meta.com`), X (`x.com`, `twitter.com`), OpenAI (`openai.com`, `chatgpt.com`), Anthropic (`anthropic.com`, `claude.ai`, `claude.com`), Atlassian (`atlassian.com`, `bitbucket.org`, `trello.com`), Steam, Proton, Stack Exchange and eBay. Exact names only, never a pattern: `amazon.co.jp` is in the table, `amazon.*` is not, and `yahoo.co.jp` (another company) is not Yahoo. A test checks that every name is lowercase, appears once, has at least two labels, isn't under another listed name, and isn't a shared host.
2. **Siblings of a sign-in host.** The item was saved for a host whose first label is `accounts`, `login`, `signin`, `auth`, `id` or `sso`, and the page is under the domain that host serves: a login saved for `login.example.com` is related on `app.example.com`, `www.example.com` and `a.b.example.com` (`example.com` itself stays a parent). The domain must have at least two labels and must not look like a country's suffix (a country code after `co`, `com`, `org`, `gob`… as in `co.uk` or `com.mx`): `login.co.uk` serves no site, and `id.me` or `login.gov` are sites of their own. **Only in that direction.** A page called `login.example.com` gets nothing of `app.example.com`'s login: on a service that gives each customer a subdomain, anyone can name theirs `login`, while nobody can plant a login the person saved.

**Never a host where anyone can publish a page.** Nothing on a host in `site::SHARED_HOSTS` is related, by the table or as a sibling, on either side: hosting suffixes (`github.io`, `gitlab.io`, `vercel.app`, `pages.dev`, `workers.dev`, `netlify.app`, `herokuapp.com`, `appspot.com`, `googleusercontent.com`, `web.app`, `firebaseapp.com`, `blogspot.com`, `cloudfront.net`, `amazonaws.com`, `azurewebsites.net`, `atlassian.net`, `myshopify.com`…), services that give each customer a subdomain with its own sign-in page (`okta.com`, `auth0.com`, `onelogin.com`, `b2clogin.com`, `my.salesforce.com`, `zendesk.com`…), and the hosts of a listed company that serve other people's pages or forms (`docs.google.com` for Google Forms, `sites.google.com`, `script.google.com`, `forms.office.com`, `sway.office.com`, and the customers' virtual machines under `cloudapp.azure.com`). A login saved for one of those hosts still matches it exactly or as a subdomain, as before.

**Exactly as a parent, everywhere else:**
- **Only when the person picks it.** `suggest` returns them in their own list, `related`, each with `relation: "related"` and the saved host in `site`. The menu, the search and the popup show them in a group of their own, "Related sites", after "Saved for a subdomain", with "Saved for accounts.google.com" under the username, and only in the top frame. The sign-in card, the first fill and every fill without a click use only `logins`. When the person picks one, the background checks that `klavd` offered it as `related` for that page and that `klav-wasm` (`hostRelation`) says `related` of the item's URLs, then asks for `autofill` with `chosen: true`. `klavd` fills a related login only with that mark. It presses no buttons, follows no steps and doesn't type the code alone; afterwards the save bar offers "Add mail.google.com to this item?".
- **Agents stay strict.** `HostRelation::matches()` is still only `Exact | Subdomain`, and `host_matches`, `url_matches` and `page_matches` (what `fill_login`, the SDK, `klav mcp` and the assisted change use) never accept a related site. There is no person looking at the page there, and prompt injection can take an agent to any URL (T21). The table is a convenience for a person who reads the saved host before picking, not proof that a page is the site.
- **Order:** exact, subdomain, parent, related. A related login never comes before a login that matches, and is never what fills without a click.
- **iOS doesn't change yet.** `klav-ffi` maps `Related` to no relation (`site_relation` returns `None`) and `check_site` refuses it even with `chosen`, because the Credential Provider's sheet has no group for it. Offering the group there is a later change of its own.

### 6. Saved email addresses on a field that takes the account (amendment, 2026-12-08)
Sign-in in steps (the address first, then the password) and third-party sign-up forms ask for an email address on sites where no login matches. Typing it is the only step Klav can help with there without crossing the phishing rule.

- **`suggest` returns `emails`:** the email addresses saved in the vault (the usernames of logins that look like an address, wherever those logins are for, and the `email` field of identities), lowercase, each once, the most used first, at most five (so per-site masked addresses never push out the person's own). Usernames are metadata that `list` already shows; no password, code or other value is read for it, and a page Klav never fills (`http` on another machine) gets none.
- **Only on a field that takes the account.** The content script marks the menu with `email` when the focused field is a username or an e-mail box in a form without a password box (a step that asks only for the account), or one that says it wants an e-mail (`type=email`, `autocomplete=email`). The menu then shows "Saved email addresses" after every login group, without the addresses a login offered there already has, each with "Email only, no password".
- **Only the text, only into that field.** Picking one sends `menu_email`. The background checks that the page leaves the menu alone (T62), that the menu was opened on such a field, and that `klavd` offers that address for that frame, and only then sends `fill_email`. The content script types it into the menu's own field, never into a password box, and presses nothing. No item is filled and no `autofill` or `view` is called: on a site no login matches, Klav never fills or reveals a password, and an agent never gets this path.

## Rejected alternatives
- **Using the PSL to match by registrable domain**, like iOS: it would make siblings match (`user1.github.io` with `user2.github.io` without an up-to-date list) and would add the PSL to every client's rule, against ADR 0006.
- **Leaving it as it is:** the person has to know they must add the domain by hand, and the iOS keyboard would keep offering a login that the list then refuses.
- **Registering only the exact host on iOS:** iOS matches by domain with both `.domain` and `.URL`, so it doesn't avoid the inconsistency.
- **(§5) Treating the related sites as matches for agents or for a fill without a click:** the table can be wrong or out of date, and an agent can't read the saved host; the strict rule is what keeps a page an agent was steered to from getting a password.
- **(§5) Downloading a list of equivalent domains (like Bitwarden's) or using the PSL:** a network call, and a list Klav doesn't control deciding where a password may go. A small table in `klav-core`, changed with a test, is reviewed like code.
- **(§5) A pattern per brand (`amazon.*`, `google.*`):** any new top-level domain would join the group, and the same name under another suffix can be another company (`yahoo.co.jp`).
- **(§5) Relating a page called `login.` (or `id.`, `sso.`…) to every login of its domain:** on a service with a subdomain per customer anyone can name theirs that way and get the person's logins for the others offered on it.
- **(§6) Offering a login's password, or filling the whole login, on a site it isn't saved for:** that is the phishing the rule is there for. Only the address is typed.

## Amendment open questions (2026-12-08)
For Omar to confirm in the review of UX PR 1, on top of the request itself:

| # | Question | Proposed answer |
|---|---|---|
| S2 | Should a sign-in host's siblings be related only in that direction (the login saved for `login.example.com` on `app.example.com`, never `app.example.com`'s on `login.example.com`)? | Yes: the other direction would let anyone who can name a subdomain `login` on a shared service reach the logins of its other customers |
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
- **(§5, §6) Threat model:** T61 adds the related sites and the saved addresses; residual risk 29 adds a related site with another owner (a host of a listed company that serves other people's pages and is missing from `SHARED_HOSTS`, or a sign-in host of a shared service that is missing from it).
- **(§5, §6) Tests:** `klav-core::site` (the four relations and their order, the table's groups and hygiene, the sign-in labels in one direction, the shared hosts, the port rule), `klav-client::fill` (what is an address, the most used first), `klavd` end to end (`related` apart with its host, `chosen` required, Google Forms and look-alikes refused even when chosen, `emails`), `klav-ffi` (iOS unchanged) and the extension (the menu's groups, `takesEmail`, `menu_email` and `fill_email`).

## Omar's answer (2026-11-05)
| # | Question | Answer |
|---|---|---|
| S1 | Offer subdomain logins on the parent page, only if the person picks them and never to agents? | Yes, with the order in §3: the exact match first, never the main domain's one before it |
