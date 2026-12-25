# Configuration

[config.example.yaml](../config.example.yaml) documents every key. Every scalar key has an environment override prefixed `MCP_PROXY_` (dots become underscores), e.g. `MCP_PROXY_SESSION_TTL=4h` or `MCP_PROXY_OTP_DIGITS=6`. `users` and `admins` take a space-separated list (`MCP_PROXY_USERS="alice bob"`). `upstreams` and `oauth.clients` are set in the file only.

The proxy does not start if the file has a setting that it does not know, for example a misspelled one. The error names each one. This applies to the top level, to sections and to the entries of `upstreams` and `oauth.clients`. The removed `ntfy` section is still ignored with a warning. Unknown `MCP_PROXY_` environment variables are ignored.

A duration needs a unit, for example `90s`, `30m` or `720h`. There is no unit for days. The proxy does not start with a plain number, also not with `0`, or with a value below the minimum: one minute for `audit.retention`, one second for `session_ttl`, `otp.expiry`, `oauth.token_ttl` and `oauth.authorize_code_ttl`, and `0s` for `otp.renotify_floor`. Check these six settings before you upgrade from a version that accepted other values: `0` for `otp.renotify_floor` becomes `0s`.

Use `true` or `false` for `egress_restrict`, `audit.enabled` and `audit.log_responses`. `1` and `0` also work. The proxy rejects `yes`, `on` and quoted empty strings. A YAML key with no value uses its default unless overridden by the environment. The `starting` log entry of `serve` shows all three effective values.

| Key | Default | Meaning |
|-----|---------|---------|
| `base_url` | `http://127.0.0.1:8080` | canonical public URL (button URLs, MCP URL, passkey RP ID) |
| `listen_addr` | `127.0.0.1:8080` | HTTP listen address |
| `ops_listen_addr` | `127.0.0.1:9090` | ops listener: `/metrics`, `/healthz`, `/readyz` |
| `state_dir` | `./data` | holds `proxy.db`, `sign.secret` and `vapid.json` (each 0600; `sign.secret` and `vapid.json` must be regular files, a symlink is refused); `serve` creates or tightens the directory to 0700 before it opens anything in it, or logs a warning if it does not own it (e.g. a Kubernetes `fsGroup` volume root) |
| `session_ttl` | `8h` | session lifetime after auth |
| `egress_restrict` | `false` | SSRF guard for users' own upstreams, ntfy servers and Web Push endpoints. Off by default, because users are trusted; turn it on when they are not. |
| `egress_allow` | `[]` | with `egress_restrict`, destinations that users' own upstreams, ntfy servers and Web Push endpoints may reach although they are not public. An entry is a CIDR prefix (`192.168.1.0/24`) or an exact host name (`ntfy.example.com`); a listed host name skips the address check whatever it resolves to, so it keeps working when its IP changes. With `egress_restrict`, all other such destinations must resolve to public addresses (checked after DNS, on every connection, redirects included). Upstreams in this file are not restricted. |
| `trusted_proxies` | `[]` | CIDRs of the HTTP reverse proxies in front of the app. When the TCP peer is one of them, the client address for per-key networks and the login limit is the rightmost `X-Forwarded-For` entry (the address that connected to that proxy); entries further left are client-controlled and ignored. One proxy layer only. Empty: the peer address is the client. Every peer in these ranges is trusted to name the client, so no other workload in them may reach the app port directly: list only the proxies, or isolate the app (chart `networkPolicy`). A TCP tunnel that ends at the proxy cannot forge an address, because the proxy appends the tunnel's own address; all of the tunnel's clients then share that address, so never pre-authorize it. |
| `otp.digits` / `expiry` / `attempts` / `renotify_floor` | `5` / `3m` / `3` / `30s` | OTP gate tuning |
| `users` / `admins` | – | user names (at most 64 bytes, unique case-insensitively); the admin role is set only here, for all stored accounts, on every start (see [account lifecycle](usage.md#account-lifecycle)) |
| `audit.enabled` / `log_responses` / `retention` | `true` / `false` / `720h` | per-user audit log of tool calls; `retention` covers the database, not the service log (see [What the audit log records](deployment.md#what-the-audit-log-records)). It is also the period of the authorization counts on the admin page and of unused OAuth keys (see [usage](usage.md)) |
| `upstreams[]` | – | `name` + exactly one of `url` / `command`, optional `users`, `headers`, `oauth` (`authorize_url`, `token_url` and `client_id`, optional `scopes`, `resource` and `issuer`) |
| `oauth.token_ttl` | `24h` | `map_` access token lifetime (no refresh tokens in v1) |
| `oauth.authorize_code_ttl` | `10m` | single-use authorization code lifetime |
| `oauth.clients[]` | – | registered AS clients: `client_id` and `redirect_uris`, optional `name`; `confidential` can only be false |

## Upstreams

Each upstream has exactly one of `url` (Streamable HTTP) or `command` (stdio). Tools are exposed to clients as `{name}__{tool}`. When the process of a `command` upstream ends, the service log has its exit status, the number of lines of its error output and a cause such as `missing program, file or module`, `no permission` or `network` if the proxy recognizes one. The text itself is never in the log, because it can have secrets: to see it, run the command by hand. `users` restricts an upstream to those users; omit it for a global upstream. A `command` runs as the user of the proxy: it inherits all environment variables of the proxy and can read the same files, the configuration included, so configure only programs that you trust. With `oauth`, each user links their own account in the portal (see [usage](usage.md#upstream-oauth)). A query string in `oauth.authorize_url` (e.g. a tenant or policy parameter) is kept; the proxy's own authorization parameters replace any of the same name.

## Client-facing OAuth

The proxy is an OAuth authorization server (authorization code + PKCE S256) for the clients in `oauth.clients`. A client either uses a static `mak_…` key or obtains a `map_…` access token through this flow. A client that follows the MCP authorization specification needs only the address `{base_url}/mcp` and its registered client ID: the 401 answer names the metadata, and the metadata names the endpoints. There is no dynamic client registration, so each client must be in `oauth.clients`, and its redirect address must match exactly. Claude uses `https://claude.ai/api/mcp/auth_callback` and may change to `https://claude.com/api/mcp/auth_callback`; enter the client ID in the advanced settings of the connector. Either one is an identity only: every proxied tool call still needs the one-time code. A client removed from `oauth.clients` is unregistered at the next start: its access tokens are deleted and the identity keys they belong to are revoked.
