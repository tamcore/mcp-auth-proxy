# Usage

## Users and invites

The instance is multi-user. Usernames are declared in the config (`users:`); admins only via `admins:`. A configured user missing from the database is created on start with a **single-use invite link** (`{base_url}/invite/{token}`, logged on every start until used) through which they set their own password — no passwords are handed over in plaintext. Only the newest link per user is valid, invite tokens are stored as hashes only, and links never appear in the web UI except once, right after an admin mints one.

Admins (`/admin`) can temporarily disable users (their keys stop working immediately, and all their web and key sessions end; after an enable the user logs in again and each key needs a new code), see which users still have an invite pending, and mint new invite links; for a user who already has a password the link resets it and removes their passkeys when it is used. A new link replaces the earlier one, is shown once and does not come back after a refresh. The page also shows activity for the instance and per user: last active, last successful tool call, last granted and denied authorization, tool calls (audit log entries, so within `audit.retention`), granted/denied/expired/superseded authorization counts, pending requests, and active/revoked keys. The values come from the database and survive restarts. The authorization counts and the last granted and denied times also cover `audit.retention`: a request counts until that time has passed since its code expired. If you remove a revoked key, its requests no longer count.

On start and then every hour, the proxy removes what nobody can use any more:

| Data | Removed |
|------|---------|
| OAuth access tokens, invite links | after they expire |
| authorization requests | `audit.retention` after their code expired |
| keys of OAuth clients | revoked at the earliest one hour after `oauth.authorize_code_ttl` has passed since the consent, and only if they have no valid access token. Removed when their last use and all their requests are older than `audit.retention`. Keys created in the portal or with the CLI are never revoked or removed by this. |
| records of used forms | after 30 days, or later if their key still exists |

With `audit.retention` below an hour, this runs more often.

### Account lifecycle

The proxy compares the stored accounts with the config on every start:

| Config change | Effect on the next start |
|---|---|
| name added to `users` | the account is created, with an invite link |
| name added to `admins` (it must also be in `users`) | the account gets the admin role |
| name removed from `admins` | the account loses the admin role and keeps its access as a normal user |
| name removed from `users` and `admins` | the account loses the admin role; **login, keys and history stay** |
| name added again | the same account continues: same password, keys and history; the admin role follows `admins` |

The `admins` list is the only source of the admin role, for every stored account. The disabled state is separate: a start never sets or clears it. To offboard someone, disable the account in `/admin`, then remove the name from the config. To restore it, add the name again and enable the account in `/admin`. Keep at least one enabled account in `admins`; the config cannot enable a disabled account.

## Web portal

At `{base_url}/login` a user logs in with username and password, or with a passkey, and reaches a self-contained portal (same-origin CSS and JS only, no external assets; light, dark, or auto theme, auto follows the system and is the default) to:

- create API keys for the globally configured MCP servers available to them, and change a key's servers later; optionally set a per-key session TTL (1m to 168h in whole seconds, e.g. `90s` or `1h30m`; empty follows `session_ttl`; a change applies from the next authorization); each key is one row with its servers, when it was last seen and when its sessions end; **Manage** on the row has everything else: authorize, edit and revoke;
- run the OAuth flow for registered clients;
- revoke keys, delete own servers, unlink accounts and delete passkeys; the portal asks for a confirmation that names the target and the keys it affects. Removing something that is already gone returns to the list;
- add their **own** MCP servers (stored in the database, visible only to them); a URL server must answer MCP `initialize` and `tools/list` before the proxy saves a new or changed URL; an own server takes precedence over a configured one with the same name, and the portal lists each name once with the server that is used. After an own server is deleted, keys that have its name use the configured one, or show the name as unavailable if there is none;
- link their own account at an OAuth upstream ("Link my account");
- view their **audit log**: which client called which tool with which parameters and how the call ended: success, an error from the tool, or no answer from the server (responses optional via `audit.log_responses`). The log and the counts on the admin page cover the same time, `audit.retention` (default 30 days). Older entries are removed on start and then every hour, or more often for a retention below an hour. The log has 100 calls per page.

Config upstreams may be global or restricted via `users: [alice]`; a user's own upstreams always win over same-named global ones.

To move your own server, open **MCP servers → Edit URL** and enter the full endpoint. Choose how to authenticate before selecting **Save URL**.

- To reuse a saved bearer token, select **Preserve credentials**, leave the token field blank and enter your **current portal password**. The proxy confirms your password before it reads the token or contacts the destination. The same limit on wrong passwords applies as for a password change. The proxy sends the token to the new URL during the check, even if the check fails. Verify the destination first. Plain HTTP does not encrypt the token.
- To replace the token, enter the new token without the `Bearer` prefix and leave **Preserve credentials** unchecked.
- To use no token, leave the field blank and the checkbox unchecked.

If the check fails, the old address and token stay in use. The form clears both password fields and resets the checkbox. To preserve the token on a retry, select the option again and confirm your password.

Your keys keep the same server name and use the new endpoint on their next request. Active sessions keep their original expiry times. Whitelist rules carry over with the same keys, tool names, patterns and conditions, so only move to a server you trust. The move closes pending requests for the old endpoint. Their codes and links stop working, and the next call that needs approval can request a new code immediately. Deleting a server and adding another with the same name does not transfer permissions.

Links right below the open requests go to the form for a new key and to the servers. After a change, the portal goes back to the row of the key. On a narrow screen, the tables of the audit log and the admin page show each row as a list of labelled values.

Open requests are always listed at the top of the portal with their code and Approve/Deny buttons; the list updates itself when requests appear or resolve, without a page reload, also while you fill in a form or have a dialog open. The oldest request is first, so a new one does not move the others. When something on the page moved, for example because a request went away, a click on a moved button in the second after that sends nothing, and the page says so. If the proxy does not answer, the page says that the list may be out of date. After a logout in another tab, the page goes to the login. Approving in the portal is equivalent to the Approve button in the push. **Always allow** is only here, see [Tool whitelist](#tool-whitelist).

### Connect a client with a new key

After you select **Create key**, copy the setup for your client from **New key, copy it now** before leaving the page. The portal shows the token only once.

- **Claude Code** and **Vibe** provide a command to run in your terminal.
- For **Codex**, paste the TOML block into `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`). Replace any existing `[mcp_servers.mcp-auth-proxy]` section. The `http_headers` setting supplies the bearer token.
- For another client that supports Streamable HTTP, copy **Endpoint** and **Header** into its connection settings.

The commands and the TOML block contain the token in plain text. Keep your client configuration private and check whether your shell saves commands in its history. Use the URL with the token in it only if the client cannot set a header, because URLs can appear in logs and browser history.

### Filter the audit log

On **Audit log**, select a key, server, tool or result and choose **Apply filters**. You can combine filters. The choices for keys and tools come from all your retained calls, including calls made with deleted keys. The log stores the full tool name, so **Server** uses the part before the first `__`.

Pick a recorded tool or type a case-sensitive pattern. Use `*` for any number of characters. A pattern with `__` matches the full name, so `github__list_*` finds list calls on GitHub. A pattern without `__` matches only the tool part, so `list_*` finds list calls across servers.

If a recorded tool name contains a literal `*`, the picker adds `=` before the full name for an exact match. For example, `=github__list_*` selects only the tool named `github__list_*`.

**Arguments or response** looks for a literal substring in either field. It ignores case for ASCII letters. Only saved responses are searchable. Search text stays out of the URL. **Older calls** and **Newest calls** keep your filters. **Clear filters** returns to the latest calls.

## Tool whitelist

A whitelist rule lets clients call tools without a one-time code, even without a session. A schedule can limit this permission to certain times. Use it for jobs that run while nobody can approve, for example a daily summary of issues. On the **Whitelist** page you see, add, edit and remove all your rules. A rule has:

- **AI clients**: selected keys, or **All my clients**. The second one covers every current and future key of your account, also a client that you connect later; the OAuth consent page then names the tools, the patterns for future tools and the conditions and any schedules that apply to the new client. If this list changes while the page is open, nothing is granted, and the page shows the new list. Selecting each key covers only these keys. A client is its key: models that share a key share the permission, and equal labels do not matter.
- **Tools**: exact tools of exact servers, with any arguments unless you add conditions. New tools of a server are never added by themselves, except with a pattern for future tools, see below.
- **Schedule** is optional. Leave **Any time** selected for a rule that can apply at all times. Existing rules keep this setting after an upgrade.

Open the count in **Tools** to review a long list. The totals count saved tool and pattern entries, including those under each condition group. The full list is scrollable and works without JavaScript.

With JavaScript enabled, **Search rules** filters the list by rule name, client label, server or tool name, including names inside closed lists. Search matches the displayed text, ignoring case. Search for `All my clients` to find rules that apply to every key. Matching rules keep their full lists. Clearing the search shows every rule again.

If a rule changes while its editor or removal confirmation is open, the portal refuses the old submission. Reload **Whitelist** and review the current clients, tools and schedule before trying again. Moving a selected server with **Edit URL** or permanently removing a selected key also invalidates the old form.

### Schedule whitelist access

Open **Whitelist → Add schedule**. Give the window a name, choose a local start date and time, and set its duration in minutes (1 to 1440). Pick **Once**, **Daily**, **Weekly** or **Yearly**. Choose an IANA time zone such as `Europe/Berlin` or `UTC`. The form suggests the browser’s time zone when available and otherwise uses UTC. The proxy rejects file paths and host-specific names such as `Local` and `localtime`. If an existing schedule uses one, its rules cannot skip approval until you correct the zone.

In **Add rule** or **Edit**, choose the schedule, select the keys and tools, then save. One schedule can serve multiple rules. A rule has one schedule. For a second window, create a second rule. The rules and schedules link to each other on the whitelist page. Editing a schedule affects every linked rule on the next call. Remove or reassign those rules before deleting the schedule. Choosing **Any time** removes the time restriction. If the schedule or its linked rules change while you have a form open, reload the page and review the changes before saving or deleting. This includes moving a linked server with **Edit URL**.

**Require read-only tools** is on by default for new schedules. The tool registered with the proxy must declare `readOnlyHint: true`, including for wildcard matches and tools added later. The proxy relies on this hint only if it successfully read the current connection’s tool list less than a minute ago. Otherwise it waits up to 15 seconds for a fresh list before sending the call, even on a server without sessions. If the check fails, the hint is missing or false, or the schedule has ended, the call needs normal approval unless another grant covers it. A hint is the server’s claim about the tool. A misleading hint cannot prevent a write, so choose trusted servers and specific tools or argument conditions.

| Job | Example schedule | Rule |
|---|---|---|
| Garmin year in review | Once on 31 December at 22:00 for 30 minutes | Choose the report client and the Garmin activity and statistics tools it needs. Choose **Yearly** to repeat on that date. |
| GitHub digest | Daily at 12:00 for 15 minutes | Choose the digest client and the tools for listing issues and pull requests. Limit repository arguments where supported. |

Your job runner starts the report or digest. The proxy checks each call from the start of the window up to, but excluding, its end. At 12:15 the example digest rule stops applying. Outside a window the usual approval flow applies. An independent rule, an existing session or a pre-authorized network may still allow the call.

Repeats follow the local clock in the chosen zone. Weekly windows use the start weekday. Yearly windows use the same month and day and skip years without that date. A missing local time during a clock change skips that occurrence. A repeated time starts the window only on its first occurrence. Duration always counts elapsed minutes.

### Select tools

**Select by pattern** ticks many tools at once. Enter the name of one of your servers, two underscores and a pattern for the tool; `*` stands for any characters, also none, and everything else is literal:

| Pattern | Selects |
|---------|---------|
| `kb__*`, or short `kb_*` | all tools of the server `kb`, also those that write and delete |
| `github__list_*` | tools of `github` whose names start with `list_` |
| `github__*_read` | tools of `github` whose names end with `_read` |
| `github__get_file_contents` | one tool |

The server cannot have a wildcard. **Select matches** shows the tools and marks those that the server does not call read-only (that is the claim of the server). It saves nothing: check the selection, clear what you do not want, then save.

- By default, the rule has only the tools that you see selected. A tool that the server adds later is not part of it, also if it matches.
- **Include future matching tools** is a separate choice for each pattern. Future matches must still meet the rule’s argument conditions, schedule and read-only requirements. Without a read-only restriction, a pattern can also cover tools that change or delete data. The list marks such a rule with "and future tools". In the form, each tool that such a pattern allows is marked "allowed by …", also if its own box is clear. To take the access away, clear the choice at the pattern; the tools with a ticked box stay. This choice is independent of **All my clients**, which is about future keys.
- When you save, the proxy asks the server again. If the matches changed, or the server does not answer, it saves nothing and shows what changed. To give more clients to a rule, everything that the rule has must be available and seen like this too. Renaming the rule, or removing clients or tools, also works while a server is away.

**Conditions** limit a pattern or a tool to calls with matching arguments. Put them in parentheses after it:

| Pattern | Allows |
|---------|--------|
| `github__pull_request_read(owner="me", repo="proxy", method="get_diff")` | one tool, one repository, one method |
| `github__list_*(owner="me", repo~="mcp-*")` | list tools for repositories whose names start with `mcp-` |
| `kb__bm_read(project="notes")` | reads in one project |

- `=` compares the whole text exactly, also a `*` in it. `~=` compares with a pattern in which `*` stands for any characters. Case matters in both. The text is a JSON string in double quotes. All conditions must hold for the same call, and there can be up to 8.
- A condition works only on a top-level field that the tool declares as text. If a call leaves the field out, or sends it as `null`, a number or a list, it does not match. It does not match either if any object in the arguments has a field twice. After **Select matches** without conditions, the form names the fields that the tools have.
- The form shows which tools always have the fields, which can leave them out, and which do not have them. The last ones are left out: these conditions do not allow them. It saves exactly the tools that are ticked under **Tools with conditions**. **Include future tools** works as for other patterns, but a new tool must have the same fields too. Each tool in the list is marked with the patterns that allow it, also if its own box is clear.
- **Try a call** compares arguments that you enter with the open form and explains the result for this rule alone. It sends and saves nothing. After a change, compare again.
- Entries do not mix: a call must meet all conditions of one entry. A tool that is also allowed without conditions, in this or in another rule, stays allowed with any arguments. The form marks that, for another rule with its name and its clients. **Always allow** always means one tool with any arguments.

> **A match does not prove what a call affects.** The proxy compares only the arguments; the server decides what to do with them. For example, `pull_request_review_write` of the GitHub server finds the thread for `resolve_thread` and `unresolve_thread` by `threadId` alone and ignores `owner` and `repo`, `fork_repository` can write to another organization, and `bm_move` of Basic Memory can write to another `destination_project`. The form lists the fields that are not compared for each tool that is not read-only. Select single tools rather than `*`, and add a condition for the method.

**Editing an entry.** Open **Whitelist**, choose **Edit** on the rule and find the entry you want to change.

- **Edit conditions** updates the checked tools and future patterns in one group. For example, change `(owner="me", repo="old")` to `(owner="me", repo="new")`. Tools you left out stay unchecked.
- **Edit tool** changes one checked tool and its conditions. **Edit pattern** changes one pattern that includes future tools. Separately checked tools and other patterns still apply, even if they overlap.
- Choose **Preview changes** to check the result, then **Save changes** to apply it. **Cancel edit** discards the replacement and returns to the rest of the form. If a checked tool cannot use the new conditions, the whole group keeps its previous conditions.

How a rule applies:

- One rule must cover both the key and the tool. The proxy never combines the client of one rule with the tool of another one. Several rules add up, so a tool stays allowed while another rule covers it.
- A rule covers the server that you selected, not its name. If another server takes the name, for example an own server that replaces a configured one, or a configured server with a new address, command or header, the rule does not cover it, and the page marks the tools as unavailable. They stay in the rule until you clear them. A header can hold a credential, and the proxy cannot know whether a new one is for the same account. So an ordinary change of a token in `headers` also needs a new decision: edit the rules and select the tools again. The same applies to all configured servers after `sign.secret` was replaced.
- At an OAuth server, a rule also belongs to the link of your account. A token refresh keeps it. After you link again, also the same account, or after a change of the issuer, the rule does not cover the server any more: edit it and select the tools again.
- A rule gives no access. Revoked keys, disabled accounts, the networks and the servers of a key and the link to an OAuth server count as before. Keys without an owner have no rules.
- The proxy reads the rules on every call, so a change applies to the next call. If it cannot read them, the call needs a code.
- An allowed call never starts or extends a session and never touches an open request. Every other call follows the approval rules below.

An OAuth client that signs in again gets a new key, and a rule for selected clients does not cover it. Select the new key, or use a static key for unattended jobs.

**Always allow** on an open request in the portal saves a rule for exactly the key and the tool on that card, and ends the request without a session: its code and links stop working. Tell the client to try again; the proxy never repeats a blocked call. If an unscheduled rule already covers that key and tool with any arguments, no second one is added. A scheduled rule alone never counts as **Always allow**. The button is missing if the server or the linked account changed after the request. Codes and the links in notifications cannot make a rule.

The service log has a line `gate skipped: tool whitelist` with the rule ID, the key ID and the tool for every allowed call, and a line for every saved or removed rule. The audit log shows the calls like all others.

## Push notifications

Push notifications are per user. Under **Settings** every user enters their own ntfy server, topic and optional access token. When a target is changed, the user chooses to keep the saved token, use a new one, or use none; a saved token is only ever sent to the server it was saved for. A refused change leaves the saved target in use. The proxy does not follow redirects: a notification that is redirected counts as failed, and an address that redirects cannot be saved. Saving checks that the URL is https (plain http only for loopback), that `/v1/health` reports a healthy ntfy server, and sends a test push. Without an ntfy target and without a device, codes appear only in the portal. A restart of the proxy removes the code of an open request from the portal; Approve and Deny still work. Each open request in the portal says which channels took its notification and which did not; a channel that took it may still fail to show it. A notification names the end of the code with date and UTC, the portal shows it in the browser's time zone. Keys created with the CLI without `--user` have no owner; their codes and Approve/Deny URLs are logged. A failed publish is logged at WARN. ntfy and the devices get a request at the same time, and all sends together take at most 10 seconds. The client is told that no notification went out only if none of them took it.

Codes can also go **directly to browsers and phones** via Web Push, in addition to ntfy and without any app or account. Under **Settings → This browser and other devices**, "Enable on this device" asks for notification permission, subscribes the browser, and sends a test push through it; the device is stored only if that test push succeeds, so the endpoint is proven to be a real push service. The page then says that this device gets notifications. Every auth request then goes to all subscribed devices, end-to-end encrypted (RFC 8291): the browser vendor's push service (Google, Mozilla, Apple) sees only ciphertext. Approve/Deny buttons in the notification work on Android and on desktop Chrome, Edge and Firefox; Safari shows the notification without buttons, and a tap opens the portal. After a button press, a second notification shows the result: approved, denied, no longer open, failed, or no answer from the proxy. A decision is sent once and never repeated; a tap on the result opens the portal with the current state. The portal is an installable web app: where the browser supports it (Chrome, Edge, Android), an "Install as app" button appears next to it. On iPhone and iPad (iOS 16.4+), push works only in the Home Screen app; the page shows how to add it (Share, then Add to Home Screen). Devices the push service reports as gone are removed automatically; others are removed under Settings. The proxy signs its pushes with a VAPID key pair it creates once in `{state_dir}/vapid.json` (mode 0600); losing that file invalidates all subscriptions, and each device has to be enabled again.

## Settings and passkeys

Under **Settings** (`/settings`) users change their password (all their other browser sessions are logged out), manage **passkeys** (add, see last use, delete) and set their push target. A new passkey needs a confirmation: the current password, or a passkey that the user already has. Five wrong current passwords in a row, there or in the password form, block both for a minute; the login is not affected. A password change keeps the passkeys: the page names those that still log in and can delete them. The login page offers "Sign in with a passkey" (discoverable credentials, no username needed; the authenticator must verify the user with a PIN or biometric). Logging out ends every web session of the user, on all devices. Five failed password logins in a row lock that username for a minute for the client address they came from (an IPv6 /64 counts as one address). All addresses together get 30 attempts per username, and then one every 5 seconds: a login over that waits up to 10 seconds for its turn, and only when the line is full it is refused with the advice to try again. Both limits apply whether or not the user exists, so the responses do not reveal which usernames exist. A browser in which the user logged in within the last 180 days has its own limit, so attempts by others do not slow it down; a cookie that only serves this purpose marks it until the password changes. Passkey logins have no such limit. At most four password checks run at a time; further logins wait. The passkey relying party is derived from `base_url`: its host is the RP ID, so `base_url` must use https and a host name, and must not change once passkeys exist.

## The OTP contract (what your AI client sees)

1. The client calls a proxied tool (`{upstream}__{tool}`). `tools/list` and the `auth` tool are never gated; every proxied tool call is.
2. Without a live session, a pre-authorized network or a [whitelist rule](#tool-whitelist) for it, the call returns an error-shaped result:

   > Blocked: tool "echo__echo" on key "claude-laptop" requires a one-time code. Ask the owner for the 5-digit code from their phone notification or the web portal (expires …). Then call the `auth` tool with that code (argument `otp`) and retry this exact tool call. The code covers the server "echo" only; tools of other servers need their own.

3. You get an ntfy push with the 5-digit code (3-minute expiry, 3 attempts) and Approve/Deny buttons; the portal shows the same request. The code and the notification’s Approve button both authorize the key for **one server**, the one of the tool that asked, for the session length of the key. Until then, the client can use every tool of the key on this server, also those that write or delete. To approve all servers of the key at once, use **Approve all servers** in the portal; a code, a notification or a link never does this. A key has one open request: while you have not decided about one server, a call to another server is blocked without a request of its own, and the message tells the client to wait. An opened Approve or Deny link first shows the key, the tool, the server, the expiry and the session length, and decides nothing until you confirm. A decision that is sent again names the earlier one, "Already approved" or "Already denied", and changes nothing. A new blocked call within 30s does not push again, also if the request was denied or its attempts are used up.

   In the portal, choose **Duration** once per pending request, then press **Approve … only** or **Approve all servers**. Both buttons use the same selection, initially the key default. A preset can shorten or extend this session, starting when you approve. It leaves the key default and whitelist unchanged. The result shows the scope and expiry. The server checks your choice against [`approval_durations`](configuration.md). Codes and signed links always use the key default.

   Wrong codes also count for the key, over all its requests, until it gets a session, also one for another server. After every 3 wrong codes (`otp.attempts`), the key gets no new request and no code is accepted for a time: 1 minute, then twice as long each time, up to 24 hours. The client and the portal name the end of this time. The owner can authorize the key in the portal, or with the Approve button of an open request, at any time.
4. The client calls `auth` with `{"otp": "12345"}`. On success:

   > Session authorized until 2025-01-01T20:00:00Z. It covers the server "echo" only. Retry the tool call you were blocked on.

5. The client retries the original call — it now runs. The session allows further calls until it expires (`session_ttl`, default 8h; per-key override in the portal or with `key create --ttl`; keys without one follow a later change of `session_ttl`. Keys that an older version created through OAuth or with `key create` have the old value stored as an override: empty the field under **Edit session TTL** to remove it). 

**Sessions in the portal.** Under **Manage** on a key you see every open session with its end:

- **Authorize now** skips the code before a call. Choose one server or **All servers on this key**; nothing is chosen for you if the key has more than one. **Authorize for a custom time** does the same for a given duration or until a given local time (up to 168h) without changing the key's TTL. It is a form of its own: **Authorize now** always uses the key's TTL.
- Each server has its own session. You can renew or end one without touching the others, or end all.
- A session for all servers covers everything until it ends, also if you authorize one server beside it. To narrow it, choose the server and tick **End the session for all servers**.
- A session belongs to the exact server and, with OAuth, to your linked account, like a [whitelist rule](#tool-whitelist). Using **Edit URL** on your own server moves the session with it. Replacing the server, changing an address, command or header in the config, or linking again makes the old session unusable. If you take a server from a key, its session ends. A request is checked the same way when you approve it.
- A session supersedes the open request of the key if it covers its server: the code and the Approve/Deny links stop working. A session for another server leaves the request open.

An update from a version without sessions for one server keeps the open sessions: they cover all servers until they end. Requests that are open during the update end, because their notifications promised the whole key; the client gets a new one with its next call. Keys without an owner (CLI) get sessions for one server too; their sessions can only be ended with `key revoke`.

Per key, **Manage → Edit networks** in the portal sets two optional lists of CIDRs or addresses:

- **Only allow from**: requests from any other network get a 403, `tools/list` included. Empty allows any network.
- **Pre-authorized from**: tool calls from these networks run without a one-time code; calls from elsewhere ask for one as usual.

If the networks of the key changed after the page was opened, for example in another tab, saving is refused: the page shows the saved networks and keeps your input.

The client address is the TCP peer, or, behind a reverse proxy listed in `trusted_proxies`, the rightmost `X-Forwarded-For` entry. The login limit uses the same address: without `trusted_proxies`, all users behind a reverse proxy count as one address. Never pre-authorize a network that other clients share through a proxy or tunnel, e.g. the cluster pod network.

Before it forwards a call on a reused HTTP upstream session, the proxy pings the upstream (10 s limit; a pending OAuth token refresh can delay it). If the ping fails (for example, the upstream restarted and forgot the session) and the client is still waiting, the proxy opens a new session first; an upstream that does not support ping counts as alive. Stdio upstreams are not pinged before a call. If a call to one ends without an answer, because its client left or its time was over, the proxy checks the server in the background and replaces its process if there is no answer within 30 s. It sends a ping or, for protocol versions from 2026-07-28 that have no ping, requests the first page of tools. If a call finds that the upstream forgot the session (HTTP 404), the proxy drops it, and the next call opens a new one. When a new session brings a changed tool list, the key's tool list follows on the next request, or up to 30 s later while another upstream of the key is failing. When a user changes their servers or linked accounts, new calls use the change at once. A call that still runs can finish on the old connection; a stdio server gets about 15 s for that. The proxy also reads the tool list of a connected upstream again when a client uses it and the list is older than 5 minutes. This happens in the background, so the client sees a change with a later request. A failed check keeps the last list. A key's tool list waits at most 15 s per upstream. A call ends when its client closes the connection, or after 30 minutes without an answer from the upstream. The proxy never retries a tool call after a connection error, and the proxy does not follow redirects from an upstream (they would carry the upstream credentials and could resend a call); the only resend is the one after an OAuth token refresh on HTTP 401. If the call fails, the client gets the upstream name and a fixed reason, never the upstream's URL, headers or payload: `authentication rejected (HTTP 401/403)`, `connection closed`, `timed out`, or `see the proxy log`. The full error is in the `upstream call failed` log line. A tool error that the upstream itself returns (`isError`) goes to the client unchanged.

Instead of the code you can tap **Approve** in the notification; the button URL is `{base_url}/approve/{id}?sig=hmac-sha256(id, sign.secret)` (the signing secret lives at `{state_dir}/sign.secret`, mode 0600). A wrong or missing signature is a 403. Opening the URL in a browser (GET) only shows a confirmation button; only the POST acts, so link previews cannot approve.

## Register an OAuth client

Admins can open **Admin → Manage OAuth clients** to register a public client for all accounts without restarting the proxy.

1. Choose a unique, case-sensitive client ID of up to 128 ASCII letters, digits, dots, underscores or hyphens. Enter the name users should see when they consent.
2. Enter one exact redirect URI per line, up to 16. Use HTTPS or, for a native app, HTTP on a loopback IP or the exact hostname `localhost`. Verify each address with the client vendor. The port and path must match. Omit credentials and fragments.
3. Select **Register client**. Configure the app with `{base_url}/mcp` and the same client ID. For example, for Vibe CLI you can register `vibe` with `http://127.0.0.1:47823/callback` and set `client_id` to `vibe` in its MCP configuration. Adjust the port if you changed it in Vibe. Clients that try to register themselves will still fail.
4. Sign in and review the consent page. This uses authorization code with PKCE S256. A token grants an identity. The same tool approval rules apply.

**Edit** changes the name or redirect URIs. Existing tokens keep working, but anyone in the middle of signing in must start again. If another admin has already changed the registration, review the new values before saving. To change the ID, register a new client and remove the old one.

**Delete** immediately revokes the client's identity keys for every account, deletes access tokens, ends sessions and closes pending requests. The service log records each registration, edit and deletion with the admin username and client ID. When `audit.enabled` is on, the admin who made the change also sees it in their portal **Audit log**. These entries follow the audit retention period and are excluded from tool call counts. Change clients marked **Managed in config** in [the configuration](configuration.md#client-facing-oauth).

## Upstream OAuth

Every user links their **own** upstream account in the portal; tokens are stored and refreshed per user and never shared. A token belongs to the `url`, the `token_url` and the expected issuer (see below) of the upstream: if one of them changes in the configuration, the proxy does not send the old token, and the portal shows the account as not linked. Tokens from a version before this check get the server that is configured at the first start of `serve` after the update. So do not change the name, the `url`, the `token_url` or the issuer of an upstream together with that update, and do not leave one out: users of an upstream that is missing at that start must link their account again. A key only reaches an OAuth upstream with its owner's token. Register `{base_url}/portal/upstream/callback` as redirect URI at the upstream's authorization server. All upstreams use this one address. If the answer of a server names its issuer (`iss`, RFC 9207), it must be exactly the expected one; otherwise the link is refused. The expected issuer is the scheme and host of `authorize_url`, for example `https://idp.example.com`. If your server has another issuer, for example with the path of a tenant or a trailing slash, set `oauth.issuer` to exactly that value: then every answer must name it. The metadata of the server shows it as `issuer`. A server that does not send `iss` works without this setting. The CLI `upstream link` (loopback redirect) links the slot used by keys without a user. It prints the address, opens it in the default browser on Linux and macOS, and says in the browser whether the account is linked; the terminal shows the reason if not.

## Tool definitions

A client sees each upstream tool under its namespaced name with this part of the upstream's definition:

| Field | Passed on |
|---|---|
| name | as `{upstream}__{tool}` |
| title (or the title in the annotations) | with the upstream's name in front, e.g. `weather: Forecast` |
| description, input schema, output schema | unchanged; a missing or empty input schema becomes one without arguments. A tool whose input schema does not have the type `object` is left out, with a warning in the log |
| behavior hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) | unchanged |
| `_meta`, icons | not passed on: icons would make the client load addresses that the upstream chooses |

The hints are claims of the upstream. A hint alone never grants access. A [schedule that requires read-only tools](#schedule-whitelist-access) uses `readOnlyHint: true` as an additional requirement. Other hints do not affect approval. The Tools dialog in the portal shows titles, hints and the input schema.

Structured results pass through, but integers beyond ±2^53 in them lose precision, because the MCP library decodes them as floating point. The text content of the same result is not affected.

## Commands

```
mcp-auth-proxy serve                          # run the proxy
mcp-auth-proxy key create --label L [--user U] [--upstreams a,b] [--ttl 8h] [--json]
mcp-auth-proxy key list
mcp-auth-proxy key revoke <id>                # kills session + pending challenge
mcp-auth-proxy upstream list|status
mcp-auth-proxy upstream link <name>           # one-time OAuth linking flow
mcp-auth-proxy doctor                         # checks config, state dir, sign secret, database and users; changes nothing
mcp-auth-proxy dev-echo                       # tiny stdio MCP echo server (fake upstream)
mcp-auth-proxy version
```

A command that did not do everything it was asked exits with a code other than 0, for example after a mistyped subcommand, an unknown upstream name, or an upstream that does not answer `upstream status` within 15 s. `upstream status` cannot check an OAuth upstream without a link from `upstream link` and says so. `doctor` also passes before the first start.

`key create` without `--upstreams` gives the key all upstreams that its user may use, their own ones included. `--ttl` takes whole seconds. It prints the token exactly once. If that output cannot be written (for example a closed pipe), the command fails and names the stored key: revoke it and create a new one.
