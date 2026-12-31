# Deployment

Work through the checklist in [SECURITY.md](../SECURITY.md#deployment-checklist) before you expose an instance.

## Release artifacts

In the commands below, `<version>` is a version without `v`, for example `0.0.12`. The tags of the release and of the image have the `v`, the names of the archives and the version of the chart do not.

Each release has archives for linux and darwin (amd64, arm64), a multi-arch image `ghcr.io/tamcore/mcp-auth-proxy`, and the Helm chart at `oci://ghcr.io/tamcore/charts/mcp-auth-proxy`. The checksum file and every image are signed keylessly with cosign by the release workflow. Verify a download with:

```sh
cosign verify-blob --bundle mcp-auth-proxy_<version>_SHA256SUMS.bundle \
  --certificate-identity-regexp '^https://github\.com/tamcore/mcp-auth-proxy/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  mcp-auth-proxy_<version>_SHA256SUMS
sha256sum --ignore-missing -c mcp-auth-proxy_<version>_SHA256SUMS
```

Verify an image the same way, and deploy it by digest:

```sh
cosign verify ghcr.io/tamcore/mcp-auth-proxy:v<version> \
  --certificate-identity-regexp '^https://github\.com/tamcore/mcp-auth-proxy/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Container image

The image is distroless, runs as `65532:65532`, has no shell, and works with a read-only root filesystem. All state lives in `/data`; mount a directory there that `65532` can write.

```sh
mkdir -p data && sudo chown 65532:65532 data
docker run -d -p 8080:8080 \
  -v "$PWD/config.yaml:/etc/mcp-auth-proxy/config.yaml:ro" \
  -v "$PWD/data:/data" \
  -e MCP_PROXY_LISTEN_ADDR=0.0.0.0:8080 -e MCP_PROXY_STATE_DIR=/data \
  ghcr.io/tamcore/mcp-auth-proxy:v<version> \
  serve --config /etc/mcp-auth-proxy/config.yaml
```

## Kubernetes

The Helm chart in [charts/mcp-auth-proxy](../charts/mcp-auth-proxy) runs a single-replica `Recreate` deployment (one SQLite database, one signing secret) with a PVC for `/data` (an `emptyDir` with `persistence.enabled=false`, which loses all state on restart) and the config in a Secret, because upstream headers in it are credentials. The Secret is mounted as a read-only file; the environment of the container has only its path (`MCP_PROXY_CONFIG`). A change of the config restarts the pod.

```sh
helm install mcp-auth-proxy oci://ghcr.io/tamcore/charts/mcp-auth-proxy \
  --set config.baseURL=https://mcp.example.com \
  --set 'config.users[0]=alice' --set 'config.admins[0]=alice'
```

The values under `config` set every key of the [configuration](configuration.md) except `state_dir` (always `/data`) and `ops_listen_addr` (always port 9090). Direct children of `config` use camel case, for example `config.sessionTTL`, `config.oauthTokenTTL`, `config.oauthAuthorizeCodeTTL` and `config.oauthClients`. Nested fields under `otp`, `audit`, `upstreams` and `oauthClients` keep their configuration-file spelling, including `renotify_floor`, `log_responses`, `client_id` and `redirect_uris`. The chart rejects unknown configuration keys, wrong types and durations without units.

`extraEnv` adds environment variables to the container, for example a token from a Secret for an upstream with a `command`. Helm checks that `extraEnv` is a list of objects. Kubernetes validates each entry. A `MCP_PROXY_*` variable takes precedence over `config`; do not use one for `listen_addr`, `ops_listen_addr` or `state_dir`, because the ports and the volume do not follow it.

The container port follows the port of `config.listenAddr` (default 8080), and the Service and the NetworkPolicy refer to it by name. `service.port` is independent of it. The chart refuses an address that the Service cannot reach, such as a loopback address, and port 9090, which the ops listener uses.

`/mcp` answers any `Host` header, because each request needs a secret key. A reverse proxy or tunnel on the same host can therefore keep the public host name.

Passkeys need https. With `httpRoute.httpsRedirect.enabled` the chart adds a permanent http → https redirect on the gateway's http listener, and the proxy sends HSTS whenever `base_url` is https. Pin `httpRoute.parentRefs[].sectionName` to the https listener; otherwise the app route also serves plain http.

Behind a reverse proxy, set `config.trustedProxies` to the proxy pods' CIDR so per-key networks see the real client address, and enable `networkPolicy` with `httpFrom` selecting only those proxy pods: pod IPs change, so the CIDR is usually the whole pod network, and every other pod in it could otherwise forge `X-Forwarded-For`.

The image trusts only public CAs. If a user's ntfy server or an upstream uses a private CA, pass its root certificate: `--set-file extraCACerts=root-ca.crt` (added to the system roots via `SSL_CERT_DIR`).

The ServiceMonitor uses a separate `ClusterIP` Service for the ops port regardless of `service.type`. Its name is normally `<fullname>-ops`. The chart shortens long names to fit the 63-character limit and uses `-metrics` if the result would match the app Service name. The Helm notes show the exact name.

Earlier chart versions exposed the ops port on the app Service. After upgrading, update custom scrape targets and any alerts that use the `job` or `service` labels.

## HTTP routes

App listener (`listen_addr`): `POST|GET /mcp` (Bearer auth), `/mcp/{token}` (path auth), `/oauth/authorize`, `/oauth/consent`, `/oauth/token`, the OAuth metadata under `/.well-known/` (only with clients registered in config or the portal), `/approve/{id}?sig=`, `/deny/{id}?sig=`, and the web UI.

Ops listener (`ops_listen_addr`): `/metrics`, `/healthz`, and `/readyz` (the database file can be read within a second) only. Never expose it.

## Metrics

`/metrics` carries the standard Go and process metrics, `mcp_proxy_build_info{version,commit}`, and per-key series. `user` is the key owner's username and `key` the key label, both lowercase; a key without an owner has `user=""`, and an owner that could not be read `user="unknown"`. Label values are cut at 64 characters, and invalid UTF-8 is replaced.

| Metric | Labels | Meaning |
|--------|--------|---------|
| `mcp_proxy_tool_calls_total` | `user`, `key`, `upstream`, `tool`, `outcome` | proxied calls; outcome `success`, `tool_error` (the upstream answered with an error), `upstream_error`, `blocked` |
| `mcp_proxy_tool_duration_seconds` | `upstream`, `tool` | latency of calls sent to the upstream (including transport errors), not of blocked calls |
| `mcp_proxy_auth_events_total` | `user`, `key`, `result` | `auth` tool calls; result `granted`, `wrong_code`, `expired`, `exhausted`, `no_challenge`, `waiting` (too many wrong codes, not checked), `error` |
| `mcp_proxy_challenges_total` | `user`, `key` | one-time-code challenges created |
| `mcp_proxy_cached_key_servers` | | keys whose MCP server with its tool list is in memory; one that is unused for an hour is removed when another is built |
| `mcp_proxy_audit_purge_last_success_timestamp_seconds` | – | last time expired audit entries were removed without an error; 0 if never |
| `mcp_proxy_key_last_seen_timestamp_seconds` | `user`, `key` | last authenticated request |
| `mcp_proxy_key_last_success_timestamp_seconds` | `user`, `key` | last successful tool call |
| `mcp_proxy_key_last_authorized_timestamp_seconds` | `user`, `key` | start of the session that ends last, for one server or for all |
| `mcp_proxy_key_authorized_until_timestamp_seconds` | `user`, `key` | end of the session that ends last |
| `mcp_proxy_key_authorized` | `user`, `key` | 1 while any session is live |
| `mcp_proxy_key_auth_pending` | `user`, `key` | 1 while a one-time code is open |

The `mcp_proxy_key_*` gauges are read from the database on every scrape, so they are right after a restart; revoked keys are not reported, and a timestamp that never happened is left out. Keys of one user with the same label share their series. At most 500 distinct upstream/tool pairs get their own series; further ones count as `upstream="other"`, `tool="other"`, so neither renamed tools nor new upstream names grow the series without bound. Arguments, results, one-time codes and the proxy's tokens are never labels; key labels and names are whatever users and upstreams chose.

## Logs

`serve` logs JSON to stdout: one `http request` line per request (credential path segments redacted, no query string) and one `tool call` line per audit entry, with its `outcome` (`success`, `tool_error`, or `failed` when the server gave no answer). Every other command logs to stderr.

Failed requests to upstreams, ntfy and push services are logged with the server (scheme and host only) and the reason, without paths, queries, tokens or session IDs. Pages name one of a few causes, for example "it refused the connection" or "it answered 403 Forbidden", and show a server as scheme and host or as the name of its program.

### What the audit log records

| Setting | Database and `tool call` log line |
|---------|-----------------------------------|
| `audit.enabled: false` | nothing |
| `audit.enabled: true` | tool, outcome and the **full arguments** of each call |
| `audit.enabled: true`, `audit.log_responses: true` | also the `content` of the result, in full (not `structuredContent`) |

This is intended and not redacted: a secret that a client passes as an argument, or that a tool returns in `content`, is recorded. `audit.retention` removes old entries only from the database. How long the service log keeps its copy depends on your log collection. Calls of keys without an owner are not recorded.

## Upgrades and backups

Schema migrations run on start and are forward-only. Before it migrates an existing database, the proxy writes a snapshot `proxy.db.pre-v<N>.bak` next to it; prune old snapshots by hand. A build refuses a database newer than itself, and one whose recorded migrations (name and checksum) differ from its own. Each upgrade writes a new snapshot of the current data and replaces an older one of the same version step. Back up `proxy.db`, `sign.secret` and `vapid.json` together.

To return to an older version, stop the proxy, move `proxy.db` with its `-wal` and `-shm` files away, copy the snapshot to `proxy.db`, and start the older version. Everything that changed after the upgrade is only in the files that you moved away. The next upgrade replaces the snapshot, so copy it first if you still need it.
