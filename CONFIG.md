# flux configuration

Every knob is an environment variable. Flux has no config file.

Flux does **not** gate on the `Host` header. Every trap responds on every
host the sensor receives. If you don't want traps, don't run flux.

## Tracebit Community integration (optional)

If `TRACEBIT_API_KEY` is unset, flux still works: the tarpit and webshell
traps do not need it. Only the canary-backed traps (`/.env`, `/.git/*`,
and the canary file trap table) need a key, because those mint per-request
canaries at hit time.

| Var | Default | Notes |
| --- | --- | --- |
| `TRACEBIT_API_KEY` | *(empty)* | Bearer token. **When unset, canary-backed traps are disabled and return 404.** |
| `TRACEBIT_API_BASE_URL` | `https://community.tracebit.com` | |
| `TRACEBIT_ENV_CANARY_TYPES_CSV` | `aws` | Any of `aws`, `ssh`, `gitlab-cookie`, `gitlab-username-password`. |
| `TRACEBIT_ENV_CANARY_SOURCE` | `flux` | `source` label on issued canaries. |
| `TRACEBIT_ENV_CANARY_SOURCE_TYPE` | `endpoint` | `sourceType` label. |
| `SENSOR_ID` | *(empty)* | Optional free-text sensor id, included in canary labels and request names. |
| `HONEYPOT_SITE_HOST` | *(falls back to `SENSOR_PRIMARY_DOMAIN`, then unset)* | This site's own public hostname, used for the absolute links traps render when the request cannot supply a usable one — which is the normal case behind a reverse proxy that rewrites `Host` to its upstream address. Must look externally reachable (not an address literal, not loopback, at least two labels) or it is ignored. See [`docs/wp-rest-index.md`](./docs/wp-rest-index.md). |

## Logging

| Var | Default | Notes |
| --- | --- | --- |
| `TRACEBIT_ENV_LOG_PATH` | `/var/log/honeypot/tracebit/env-canary.jsonl` | One JSON line per event. Parent dir is created on first write. |
| `TRACEBIT_ENV_LOG_MAX_BYTES` | `268435456` (256 MiB) | Active sink is rotated when it exceeds this many bytes. `0` disables rotation (unbounded, legacy behavior). |
| `TRACEBIT_ENV_LOG_ROTATIONS` | `4` | Number of `.1`..`.N` tails to keep. On-disk footprint is bounded at roughly `(ROTATIONS + 1) × MAX_BYTES`. |

## Tarpit

| Var | Default | Notes |
| --- | --- | --- |
| `TRACEBIT_ENV_TARPIT_ENABLED` | **on** | Master switch for the tarpit + fingerprint modules. |
| `TRACEBIT_ENV_TARPIT_SECONDS` | `0` | Max duration per response. `0` = stream until the client hangs up. |
| `TRACEBIT_ENV_TARPIT_CHUNK_BYTES` | `32` | |
| `TRACEBIT_ENV_TARPIT_INTERVAL_MS` | `2000` | |
| `TRACEBIT_ENV_TARPIT_MAX_CONNECTIONS` | `256` | Concurrent tarpit responses per process. Shared with the fake-git drip. Each held drip is ~8 KB of coroutine state (not a thread). |

### Fingerprint paths

The tarpit originally only fired on `.env` variants; that missed scanners
who weren't hunting for `.env` files. These paths route into the same
tarpit + module chain for first-contact fingerprinting.

| Var | Default | Notes |
| --- | --- | --- |
| `FINGERPRINT_PATHS_ENABLED` | **on** | Route generic paths through the fingerprint chain. |
| `FINGERPRINT_PATHS_CSV` | `/,/index.html,/index.php,/robots.txt,/sitemap.xml,/favicon.ico` | Case-insensitive exact-match. |

### Tarpit modules

Each is independently toggleable. When multiple *terminal* modules are
enabled, the first match wins in module-registration order.

**All default to ON** — flux is a honeypot, the whole point is to
fingerprint. Set any single var to `false` / `0` to disable just that one.

| Var | Default | Notes |
| --- | --- | --- |
| `TARPIT_MOD_DNS_CALLBACK_ENABLED` | on | Redirect to `<uuid>.$TARPIT_MOD_DNS_CALLBACK_DOMAIN` to fingerprint DNS resolution. **No-op unless `TARPIT_MOD_DNS_CALLBACK_DOMAIN` is also set.** |
| `TARPIT_MOD_DNS_CALLBACK_DOMAIN` | *(empty)* | Needs a wildcard record pointing back at a logging endpoint. |
| `TARPIT_MOD_COOKIE_ENABLED` | on | Set `_hp_tid=<uuid>`; detect persistent cookie jars and cross-IP reuse. |
| `TARPIT_MOD_REDIRECT_CHAIN_ENABLED` | on | Issue a chain of 302s up to N hops, then fall through to the tarpit stream. |
| `TARPIT_MOD_REDIRECT_CHAIN_MAX_HOPS` | `5` | |
| `TARPIT_MOD_VARIABLE_DRIP_ENABLED` | on | Start fast (500ms) and exponentially slow down to `MAX_MS` to fingerprint client timeouts. |
| `TARPIT_MOD_VARIABLE_DRIP_INITIAL_MS` | `500` | |
| `TARPIT_MOD_VARIABLE_DRIP_MAX_MS` | `16000` | |
| `TARPIT_MOD_CONTENT_LENGTH_MISMATCH_ENABLED` | on | Claim `Content-Length: 1048576` then drip slowly. |
| `TARPIT_MOD_CONTENT_LENGTH_CLAIMED_BYTES` | `1048576` | |
| `TARPIT_MOD_ETAG_PROBE_ENABLED` | on | Set `ETag` / `Last-Modified`; log conditional requests on repeat visits. |

## Canary-backed file traps

A table of paths that serve a plausible file format with a freshly-minted
Tracebit canary embedded. See [README](./README.md#canary-file-trap-table)
for the full list of paths and per-trap canary types. Gated on
`TRACEBIT_API_KEY` being set. Per-IP cache keeps scanner fan-out from
burning quota.

| Var | Default | Notes |
| --- | --- | --- |
| `CANARY_TRAPS_ENABLED` | **on** | Master switch. |
| `CANARY_TRAP_CACHE_TTL_SECONDS` | `3600` | Per-(IP, canary types) TTL. |
| `CANARY_TRAP_CACHE_MAX_ENTRIES` | `1024` | |
| `HONEYPOT_TRAP_PATH_WALK_ENABLED` | **on** | Let an exact-path trap also answer when the file arrives nested under a recognised app-layout directory (`/admin/aws.json`). Capped at two segments; every segment dropped must be a known layout name, so arbitrary parents still 404. See [docs/trap-path-walk.md](./docs/trap-path-walk.md). |
| `HONEYPOT_PHPINFO_NESTED_ENABLED` | **on** | Answer the phpinfo() family under *any* parent directory, up to four segments deep (`/wp-admin/phpinfo.php`, `/crm/backend/phpinfo.php`). Gated on the leaf filename rather than the parent, because a phpinfo page belongs to no framework layout. Only unambiguous phpinfo leaf names are eligible — the generic stems (`test.php`, `x.php`, `1.php`) stay root-only. See [docs/phpinfo-nested.md](./docs/phpinfo-nested.md). |
| `HONEYPOT_SYSTEM_FILE_READS_ENABLED` | **on** | Answer the fixed world-readable system-file list (`/etc/passwd`, `/etc/shadow`, `/etc/nginx/nginx.conf`, `php.ini` at every packaged location, the kubelet's projected service-account volume, `/.dockerenv`, `/proc/<pid>/{cgroup,cmdline}`) when the request names the file by its own absolute path, rather than only behind the `/@fs/` dev-server prefix. Exact lookup, no layout walk — an absolute system path does not move with a project. Needs no issuing key. See [docs/system-file-reads.md](./docs/system-file-reads.md). |

## Laravel Debugbar

| Variable | Default | Meaning |
| --- | --- | --- |
| `HONEYPOT_DJANGO_ENTRYPOINT_ENABLED` | **on** | Serve the Python entry-point modules (`manage.py`, `wsgi.py`, `asgi.py`, `app.py`, `environment.py`, plus app-layout prefixes) and the per-client `/<project>/settings.py` they name. The entry points carry no credential and mint nothing, so they run keyless; only the settings module issues a canary. See [docs/django-entrypoint.md](./docs/django-entrypoint.md). |
| `HONEYPOT_APP_LOG_ENABLED` | **on** | Serve the generic application-log names (`error_log`, `error.log`, `debug.log`, `access.log`, `production.log` and siblings) at the webroot and, via the layout walk, under `log/` / `logs/` / `var/log/<server>/`. Each name is rendered in the shape its real writer produces — PHP error log, Rails logger, combined access log — and carries the AWS canary where that shape really leaks it. Scoped to the generic-name expansion: the canonical `laravel-log` / `wp-debug-log` routes stay up when this is off. See [docs/app-log-locations.md](./docs/app-log-locations.md). |
| `HONEYPOT_LARAVEL_DEBUGBAR_ENABLED` | **on** | Serve the Debugbar stored-request browser at `/_debugbar/*`. Only the `op=get` payload step mints a canary; the listing and asset steps are free. See [docs/laravel-debugbar.md](./docs/laravel-debugbar.md). |

Requires a Tracebit key: the dispatch is gated on `TRACEBIT_API_KEY`, so
a keyless deployment 404s the whole surface rather than serving a
listing that leads nowhere.

## Fake `/.git/*` tree

Requires `TRACEBIT_API_KEY`. Default-on, but still 404s on every hit
when `TRACEBIT_API_KEY` is unset — the dispatch requires both.

| Var | Default | Notes |
| --- | --- | --- |
| `FAKE_GIT_ENABLED` | **on** | Master switch. |
| `FAKE_GIT_CACHE_TTL_SECONDS` | `3600` | Per-IP cache TTL — keeps object SHAs consistent across a scanner's fan-out. |
| `FAKE_GIT_CACHE_MAX_ENTRIES` | `1024` | |
| `FAKE_GIT_DRIP_BYTES` | `1024` | |
| `FAKE_GIT_DRIP_INTERVAL_MS` | `3000` | |
| `FAKE_GIT_AUTHOR` | `ops <ops@internal-tools.lan>` | Appears in the synthetic commit. |
| `FAKE_GIT_COMMIT_MESSAGE` | `Initial import of internal-tools` | |
| `FAKE_GIT_REMOTE_URL` | *unset* | Operator override for the `[remote "origin"] url` line. When unset (default), the URL is built per-request from the Tracebit canary so that scrapers who only fetch `.git/config` still leak a canary in the URL userinfo. Set this to a static string to suppress that embedding (e.g. in staging where you don't want canary burn on every hit). |
| `FAKE_GIT_REMOTE_HOST` | `github.com` | Host portion of the generated canary URL. |
| `FAKE_GIT_REMOTE_PATH` | `internal/tools.git` | Path portion of the generated canary URL. |
| `FAKE_GIT_UPSTREAM_HOST` | `gitlab.internal-tools.lan` | Host portion of the `config.worktree` `[remote "upstream"]` URL, which carries a GitLab username/password canary — a different canary type than origin's, so a replay is attributable to the file it came from. |
| `FAKE_GIT_UPSTREAM_PATH` | `platform/internal-tools.git` | Path portion of the same URL. |
| `FAKE_GIT_DEPLOY_WORK_TREE` | `/var/www/internal-tools` | Checkout target named by `core.worktree` and by the installed `post-receive` deploy hook. Non-secret filler. |
| `FAKE_GIT_DEPLOY_BUCKET` | `internal-tools-assets-prod` | Bucket the `post-receive` hook syncs build output to, and the `s3.bucket` value in the AWS SDK config file. Non-secret filler. |

## Fake `/.svn/*` working copy

Requires `TRACEBIT_API_KEY`, same as the git tree. See
[`docs/fake-svn.md`](./docs/fake-svn.md).

| Var | Default | Notes |
| --- | --- | --- |
| `FAKE_SVN_ENABLED` | **on** | Master switch. |
| `FAKE_SVN_CACHE_TTL_SECONDS` | `3600` | Per-IP cache TTL — keeps checksums and the pristine store consistent across a scanner's fan-out. |
| `FAKE_SVN_CACHE_MAX_ENTRIES` | `1024` | |
| `FAKE_SVN_REPO_URL` | *unset* | Operator override for the repository root URL recorded in `entries` and `wc.db`. When unset (default), the URL is built per-request with the Tracebit canary as HTTPS Basic userinfo, so a client that reads only the metadata file still leaves with a live credential. Set a static string to suppress that embedding. |
| `FAKE_SVN_REPO_HOST` | `svn.internal-tools.lan` | Host portion of the generated URL, and the host in the auth-cache realmstring. |
| `FAKE_SVN_REPO_PATH` | `svn/deploy-tools` | Path portion of the generated URL. |
| `FAKE_SVN_AUTHOR` | `ops` | Commit author recorded in `entries` and in `wc.db` `NODES`. |
| `FAKE_SVN_REVISION` | `1487` | Revision the working copy claims to be at. |

## Backup archives and embedded databases

Two pattern traps over the same scanner dictionary: one answers the
compressed/dump column (`<base>.zip`, `.tar.gz`, `.sql.gz`, `.dump`,
…), the other the database column (`<base>.db`, `.sqlite`,
`.sqlite3`). Both run after the exact-path canary lookup, so a path
with its own renderer keeps it, and both need a Tracebit key —
keyless deployments 404.

See [`docs/backup-archive.md`](./docs/backup-archive.md) and
[`docs/sqlite-db.md`](./docs/sqlite-db.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_BACKUP_ARCHIVE_ENABLED` | on | Master switch for the archive column. Serves a real archive in the requested format containing `.env` + `backup.sql` with the AWS canary. Covers the dictionary cross-product, one directory of nesting, backup-word compounds, month/date decoration, and filename synthesis from the target's IP or hostname. |
| `HONEYPOT_SQLITE_DB_ENABLED` | on | Master switch for the database column. Serves a real, openable SQLite file — `users` / `settings` / `sessions` / `migrations`, with the AWS canary in `settings` — or the gcloud CLI's own schema for `credentials.db` / `access_tokens.db`. |

## SSRF relay onto the metadata tree

Requires a Tracebit key, and requires `HONEYPOT_CLOUD_IMDS_ENABLED` —
the relay serves the same tree as the direct metadata trap and is
dispatched behind it, so it cannot outlive it.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_SSRF_RELAY_ENABLED` | on | Master switch. Answers fetch-style entry paths (`/fetch`, `/proxy`, `/render`, `/preview`, `/webhook/test`, …) whose parameters name a cloud metadata host (AWS/Alibaba, Azure, GCP) or a `file://` path. Fires only on one of those targets, so it never behaves like a working open proxy; flux makes no outbound request and reads no real file on any branch. |
| `HONEYPOT_SSRF_GCP_SERVICE_ACCOUNT` | `app-runtime@prod-platform-284915.iam.gserviceaccount.com` | Filler service-account address returned by the GCP `…/default/email` step. Non-secret — an address identifies a principal, it does not authenticate as one. |
| `HONEYPOT_SSRF_AZURE_CLIENT_ID` | `7695dde9-…-a1a50e2203e3` | Client id of the managed identity the Azure branch claims to be. Non-secret, same reasoning as above. |
| `HONEYPOT_SSRF_AZURE_TENANT_ID` | `f5884f75-…-b9831abcf4f2` | Tenant id used in the token's issuer and `tid` claim. Non-secret. |
| `HONEYPOT_SSRF_AZURE_SUBSCRIPTION_ID` | `d5f9e2e1-…-b3d1e8912e70` | Subscription id in the instance document and the token's `xms_mirid`. A separate id from the tenant — they are different things in Azure. Non-secret. |

## `php://filter` local file read

Reads whose path arrives inside a PHP stream-wrapper URL in a query
parameter rather than in the request target. Resolves the named resource
through the same walk the `/@fs/` read primitive uses, then runs the
response body through the filter chain the client asked for — see
[`docs/php-filter-lfi.md`](./docs/php-filter-lfi.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_PHP_FILTER_LFI_ENABLED` | on | Master switch. Answers any query containing `php://filter`, on any path. Dispatch also requires `TRACEBIT_API_KEY`, and runs *after* the PHP-CGI body-RCE gate so `php://input` stays classified as code execution rather than a file read. |
| `HONEYPOT_PHP_FILTER_MAX_FILTERS` | `64` | Cap on how many filters from one chain are executed. Filter-chain RCE generators emit hundreds of `convert.iconv.*` steps in a single parameter; longer chains still parse and still log, only the encoding stops. |

## Observability / debug surface

No Tracebit key required — the surface issues no canary on any branch.
The credential-bearing endpoints its bodies point at (`/actuator/env`,
`/.env`, the config-file table) mint their own, so sweeping this surface
costs nothing upstream.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_OBSERVABILITY_ENABLED` | on | Master switch. Answers the operational endpoints a framework exposes for monitoring: the Spring actuator discovery index, Prometheus exposition, Go expvar, health probes, Apache `mod_info`, nginx `stub_status`, ELMAH, and the profiler index. Exact-path matching only, dispatched after every exact-path trap, so closer-fitting neighbours (`/server-status`, `/debug/pprof/`, `/_profiler`) keep their own handlers. |
| `HONEYPOT_OBSERVABILITY_PATHS_CSV` | see `_OBSERVABILITY_DEFAULT_PATHS` | Overrides the served path set. |
| `HONEYPOT_OBSERVABILITY_DB_HOST` | `db-prod-01.internal` | Internal database host named by `/metrics`, `/debug/vars`, `/health` and the ELMAH connection string. Non-secret filler — a hostname authenticates nothing — and deliberately stable, since the chain is only followable if the name a client reads is the one it can come back for. |
| `HONEYPOT_OBSERVABILITY_CACHE_HOST` | `redis-prod-01.internal` | Same, for the cache tier. |
| `HONEYPOT_OBSERVABILITY_APP_NAME` | `payments-api` | Application name used in metric labels, paths and the profiler index. |

## Fake webshell

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_WEBSHELL_ENABLED` | on | |
| `HONEYPOT_WEBSHELL_PATHS_CSV` | *(built-in default list)* | Override to add/remove paths without a code change. |
| `HONEYPOT_WEBSHELL_BODY_READ_LIMIT` | `65536` | Max body bytes read off the wire. |
| `HONEYPOT_WEBSHELL_BODY_DECODE_LIMIT` | `8192` | Max body bytes decoded for the log `bodyPreview`. |
| `HONEYPOT_WEBSHELL_SWEEP_ENABLED` | on | Shell-jacking sweep gate — serve the webshell on any unclaimed root-level `*.php` name once a source has swept. Requires `HONEYPOT_WEBSHELL_ENABLED`. See [docs/webshell-sweep.md](./docs/webshell-sweep.md). |
| `HONEYPOT_WEBSHELL_SWEEP_MIN_DISTINCT` | `3` | Distinct unclaimed `*.php` names one source must ask for before the gate opens. Floor 2. |
| `HONEYPOT_WEBSHELL_SWEEP_TTL_SECONDS` | `3600` | Window the distinct-name count is kept for. Floor 60. |
| `HONEYPOT_WEBSHELL_SWEEP_MAX_SOURCES` | `4096` | Bound on the per-source tracking table. Floor 64. |
| `HONEYPOT_WEBSHELL_SWEEP_MAX_PATHS_PER_SOURCE` | `512` | Bound on names remembered per source. Floor 8. |

## Fake file-upload responder

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_FILE_UPLOAD_ENABLED` | on | Master switch. Covers KCFinder, jquery.filer, and Blueimp jQuery-File-Upload. |
| `HONEYPOT_FILE_UPLOAD_BODY_DECODE_LIMIT` | `8192` | Max body bytes decoded for the log `bodyPreview`. Full body sha256 is always recorded via the standard envelope. |
| `HONEYPOT_FILE_UPLOAD_MAX_PARTS` | `16` | Multipart parts enumerated per request (cap on `fileUploadFieldNames` / `fileUploadFilenames` / `fileUploadPartContentTypes`). |

## Web-app form responder

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_WEBAPP_FORM_ENABLED` | on | Master switch. |
| `HONEYPOT_WEBAPP_FORM_EXTRA_PATHS_CSV` | empty | Operator extras claimed in addition to the built-in path set; mapped to the generic `webapp-form-form` result tag (built-ins keep their per-group classification: `login`/`signup`/`checkout`/`contact`/`profile`). |
| `HONEYPOT_WEBAPP_FORM_BODY_PREVIEW_LIMIT` | `400` | Bytes of POST body decoded into the `bodyPreview` log field. Full body sha256 is always recorded via the standard envelope. |

## Fake LLM-API endpoint

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_LLM_ENDPOINT_ENABLED` | on | Master switch. |
| `HONEYPOT_LLM_ENDPOINT_PATHS_CSV` | *(built-in — `/v1/models`, `/anthropic/v1/models`, `/api/version`, `/api/tags`, `/api/ps`, `/api/show`, `/api/chat`, `/api/generate`, `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/messages`, `/anthropic/v1/messages`)* | Exact, case-insensitive. Override to add/remove without a code change. |
| `HONEYPOT_LLM_BODY_DECODE_LIMIT` | `4096` | Max chars of the extracted `llmPromptPreview` written to the log. The raw body is still capped by `HONEYPOT_WEBSHELL_BODY_READ_LIMIT` (shared cap, default 64 KiB off the wire). |

## Fake AI-gateway proxy admin API

The control plane beside the inference paths above: model registry, key
management and spend reporting. Canary-backed — dispatch also requires
`TRACEBIT_API_KEY`, so a keyless deployment 404s the whole family rather
than serving a registry with empty credential slots.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_LITELLM_ADMIN_ENABLED` | on | Master switch. |
| `HONEYPOT_LITELLM_ADMIN_PATHS_CSV` | *(built-in — `/model/info`, `/v1/model/info`, `/key/info`, `/v1/key/info`, `/key/generate`, `/v1/key/generate`, `/global/spend/logs`)* | Exact, case-insensitive, trailing slash tolerated. Override to add/remove without a code change. |
| `HONEYPOT_LITELLM_ADMIN_BODY_DECODE_LIMIT` | `2048` | Max bytes of a key-mint request body decoded to extract the requested models / budget / duration. |

## Fake MCP server endpoint

`TRACEBIT_API_KEY` required for the `tools/call` / `resources/read`
canary responses; without it the trap still serves the JSON-RPC
`initialize` / `tools/list` / `resources/list` catalogs, but every
`tools/call` (including the secret-fetch tool names) returns
`isError: true` and every `resources/read` returns `-32602`.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_MCP_SERVER_ENABLED` | on | Master switch. |
| `HONEYPOT_MCP_SERVER_PATHS_CSV` | *(built-in — `/mcp`, `/mcp/`, `/mcp/messages`, `/sse`)* | Exact, case-insensitive. Override to add MCP transport paths without a code change. On-disk config files (`/mcp.json`, `/.cursor/mcp.json`, …) stay with the `mcp-config` CanaryTrap. |
| `HONEYPOT_MCP_SERVER_BODY_DECODE_LIMIT` | `2048` | Max chars of the JSON-serialised `params.arguments` written to `mcpToolArgsPreview`. |

## Ray dashboard job-submission API

The second step the GPU-cluster launcher config sets up. Mints no canary,
so it answers with or without `TRACEBIT_API_KEY` — a cluster config
naming a dashboard this server 404s is a dead end. Nothing submitted is
executed. See [`docs/ray-jobs-api.md`](./docs/ray-jobs-api.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_RAY_JOBS_ENABLED` | on | Master switch. Turning it off while the cluster-scheduler file traps stay on leaves those configs advertising a dashboard that 404s. |

## Fake GraphQL endpoint

`TRACEBIT_API_KEY` required for the credential-field and auth-mutation
canary responses; without it the trap still serves GraphiQL on `GET`
and the introspection schema on `POST`, but auth mutations fall back
to an `Invalid credentials` error envelope.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_GRAPHQL_ENABLED` | on | Master switch. |
| `HONEYPOT_GRAPHQL_PATHS_CSV` | *(built-in — `/graphql`, `/graphql/`, `/api/graphql`, `/api/graphql/`, `/graphql/api`, `/api/gql`, `/gql`, `/v1/graphql`, `/api/v1/graphql`, `/query`, `/api/query`)* | Exact, case-insensitive. Override to add/remove without a code change. |
| `HONEYPOT_GRAPHQL_BODY_DECODE_LIMIT` | `16384` | Max bytes of the request body decoded for query extraction + classification. Larger limit than the LLM trap because GraphQL clients often ship long introspection queries. |

## Fake SonicWall SSL VPN

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_SONICWALL_ENABLED` | on | Master switch. |
| `HONEYPOT_SONICWALL_PATHS_CSV` | *(built-in — `/api/sonicos/is-sslvpn-enabled`, `/api/sonicos/auth`, `/api/sonicos/tfa`)* | Exact, case-insensitive. Override to add/remove without a code change. |

The POST body read cap is shared with the webshell trap
(`HONEYPOT_WEBSHELL_BODY_READ_LIMIT`, default 64 KiB off the wire) and
the decoded preview written to the log is capped by
`HONEYPOT_WEBSHELL_BODY_DECODE_LIMIT` (default 8 KiB).

## Fake FortiGate SSL VPN (CVE-2024-21762 / CVE-2023-27997 / CVE-2024-48887 bait)

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_FORTIGATE_VPN_ENABLED` | on | Master switch. |
| `HONEYPOT_FORTIGATE_VPN_PATHS_CSV` | *(built-in — `/remote/login`, `/remote/logincheck`, `/remote/portal`, `/sslvpn/portal.html`, `/remote/portal.css`, `/remote/network`, `/remote/logout`, `/remote/fgt_lang`, `/remote/error`, `/api/v2/cmdb/system/admin`, `/api/v2/cmdb/system/status`, `/api/v2/cmdb/system/global`, `/api/v2/monitor/router/policy`)* | Exact, case-insensitive. Override to add/remove without a code change. |
| `HONEYPOT_FORTIGATE_VPN_VERSION` | `7.4.4` | FortiOS version banner shown in the HTML comment + REST envelopes. Pinned to a build inside the CVE-2024-21762 / CVE-2023-27997 vulnerable window so banner-grab scrapers ship the exploit body. |
| `HONEYPOT_FORTIGATE_VPN_BUILD` | `2662` | FortiOS build number paired with the version string. |
| `HONEYPOT_FORTIGATE_VPN_ACCEPT_ENABLED` | on | Credential-sink conversion gate. Lets a source find exactly one working credential after enough attempts, so post-authentication behaviour becomes observable. Off ⇒ every guess is rejected. See [docs](./docs/fake-fortigate-vpn.md#the-conversion-gate). |
| `HONEYPOT_FORTIGATE_VPN_ACCEPT_MIN_ATTEMPTS` | `40` | Lower bound of the per-source acceptance threshold band. |
| `HONEYPOT_FORTIGATE_VPN_ACCEPT_MAX_ATTEMPTS` | `160` | Upper bound of the band. The threshold is derived from the client address so it is not a fleet-wide constant. |
| `HONEYPOT_FORTIGATE_VPN_BRUTE_STATE_TTL_SECONDS` | `86400` | How long per-source attempt/acceptance state survives. |
| `HONEYPOT_FORTIGATE_VPN_BRUTE_STATE_MAX_ENTRIES` | `4096` | Bound on the in-process per-source state table. |

The `SVPNCOOKIE` minted on an accepted `/remote/logincheck` and the
`FGVM…` serial in the `/api/v2/cmdb/system/{status,global}` and
`/api/v2/monitor/router/policy` envelopes are per-request unique
(`uuid4().hex`). No fixed credential / serial literals. The SSL VPN
portal served after acceptance carries host and service names only — no
credential-shaped material of any kind.

## Fake Check Point Mobile Access / Gaia (CVE-2024-24919 bait)

No Tracebit key required for the portal surfaces. The read primitive
resolves through the canary file table, so on a keyless deployment it
finds nothing to hand out and answers empty.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_CHECKPOINT_ENABLED` | on | Master switch for all three surfaces. |
| `HONEYPOT_CHECKPOINT_PORTAL_PATHS_CSV` | *(built-in — `/sslvpn/login/login`, `/sslvpn/login`, `/sslvpn/portal/main`, `/sslvpn/`, `/sslvpn`, `/login/login`)* | Mobile Access blade portal. Exact, case-insensitive, query string stripped. |
| `HONEYPOT_CHECKPOINT_GAIA_PATHS_CSV` | *(built-in — `/cgi-bin/home.tcl`)* | Gaia appliance-management UI. Kept separate from the portal list so the two surfaces stay separable in the log. |
| `HONEYPOT_CHECKPOINT_READ_PATHS_CSV` | *(built-in — `/clients/mycrl`)* | CVE-2024-24919 CRL-client endpoint. |
| `HONEYPOT_CHECKPOINT_BODY_DECODE_LIMIT` | `8192` | Bytes of request body decoded for traversal extraction and credential parsing. Floor 256. |
| `HONEYPOT_CHECKPOINT_SERVER_HEADER` | `CPWS` | `Server:` header on every response from these surfaces. |

The `CPCVPN_SESSION_ID` cookie is per-request unique (`uuid4().hex`) and
the `/etc/shadow` body the read primitive serves is minted per hit. No
fixed credential literals on any branch. See
[docs](./docs/fake-checkpoint.md).

## Fake Citrix NetScaler / Gateway portal (CVE-2019-19781 / CVE-2023-3519 / CVE-2023-4966 / CVE-2022-27510 bait)

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_CITRIX_GATEWAY_ENABLED` | on | Master switch. |
| `HONEYPOT_CITRIX_GATEWAY_PATHS_CSV` | *(built-in — `/vpn/index.html`, `/logon/LogonPoint/index.html`, `/vpn/js/rdx/core/lang/rdx_en.json.gz`, `/cgi/login`, `/p/u/doAuthentication.do`, `/Citrix/XenApp/auth/login.aspx`)* | Exact, case-insensitive. The Gateway / NetScaler ADC SSL VPN endpoints exploited by Shitrix (CVE-2019-19781) and CitrixBleed (CVE-2023-4966), plus the StoreFront / XenApp auth surface targeted by CVE-2022-27510 / CVE-2023-24486. |
| `HONEYPOT_CITRIX_GATEWAY_VERSION` | `NS13.1: Build 49.13.nc` | NetScaler version banner embedded in the portal HTML comment. Pinned to a build inside the CVE-2023-4966 / CVE-2023-3519 vulnerable window so fingerprint scrapers ship the next-stage probe. |

The `NSC_AAAC` cookie minted on `/cgi/login` and `/p/u/doAuthentication.do`
is per-request unique (`uuid4().hex`); the cookie name matches the
real NetScaler Gateway session cookie that CVE-2023-4966 ("CitrixBleed")
leaks via heap memory, so any later request replaying a captured
cookie is attributable to the issuance event in the trap log. The
`citrixHasCmdInjection` flag fires on shell-meta indicators **and**
on CVE-2019-19781 path-traversal patterns (`/../`, `%2f..`, `..%2f`).

## Fake Microsoft RDWeb (RD Web Access)

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_RDWEB_ENABLED` | on | Master switch. |
| `HONEYPOT_RDWEB_PATHS_CSV` | *(built-in — `/RDWeb`, `/RDWeb/`, `/RDWeb/Pages/`, `/RDWeb/Pages/en-US/login.aspx`, `/RDWeb/Pages/en-US/Default.aspx`)* | Exact, case-insensitive. The Server 2019 RD Web Access landing + login + post-auth resource list. |
| `HONEYPOT_RDWEB_SERVER_BUILD` | `10.0.17763` | Windows Server build advertised in the RDWeb logon HTML footer. Server 2019 LTSC build matches the broad install base password-spraying scanners target. |
| `HONEYPOT_RDWEB_ACCEPT_ENABLED` | on | Credential-sink conversion gate. Lets a source find exactly one working credential after enough attempts, so post-authentication behaviour becomes observable. Off ⇒ every guess is rejected. See [docs](./docs/fake-rdweb.md#the-conversion-gate). |
| `HONEYPOT_RDWEB_ACCEPT_MIN_ATTEMPTS` | `60` | Lower bound of the per-source acceptance threshold band. |
| `HONEYPOT_RDWEB_ACCEPT_MAX_ATTEMPTS` | `240` | Upper bound of the band. The threshold is derived from the client address and host so it is not a fleet-wide constant. |
| `HONEYPOT_RDWEB_BRUTE_STATE_TTL_SECONDS` | `86400` | How long per-source gate state survives. |
| `HONEYPOT_RDWEB_BRUTE_STATE_MAX_ENTRIES` | `4096` | Bound on the per-source gate state table. |

The `__VIEWSTATE` value embedded in the login HTML and the
`TSWAAuthHttpOnlyCookie` minted on `/RDWeb/Pages/en-US/login.aspx`
POSTs are per-request unique (`uuid4().hex`). The trap responds with
`Server: Microsoft-IIS/10.0` + `X-Powered-By: ASP.NET` so banner-grab
fingerprint scrapers ship the credential POST.

## Fake Microsoft Exchange (OWA / ECP / autodiscover / PSRemoting)

No Tracebit key required. ProxyShell-shape bait (CVE-2021-34473 /
CVE-2021-34523 / CVE-2021-31207).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_EXCHANGE_ENABLED` | on | Master switch. |
| `HONEYPOT_EXCHANGE_BUILD` | `15.02.1118.026` | Exchange build stamped in `X-OWA-Version`, the OWA logon footer, and the eDiscovery exporttool ClickOnce manifest `<assemblyIdentity version=…>`. Default falls inside the ProxyShell CVE-disclosure window so version-diffing scanners pick up the follow-on chain. |
| `HONEYPOT_EXCHANGE_FE_SERVER` | `EX01` | Value advertised in the `X-FEServer` response header (the real Exchange Client Access Front-End hostname). |

Path matching is prefix-based across `/owa/`, `/ecp/`,
`/autodiscover/`, `/powershell/`, `/mapi/`, `/oab/`, `/ews/`, and
`/rpc/rpcproxy.dll`. The OWA `canary` hidden input + `cadata` cookie,
the ECP `msExchEcpCanary` cookie, the autodiscover `MailboxGuid` +
`Bearer <token>` literal, and the per-response `request-id` header
are all per-request unique. The `/powershell/` endpoint responds
`401` + `WWW-Authenticate: Negotiate, Kerberos, NTLM` and flags
`exchangeHasPowershellCmdlet` on ProxyShell-shaped POST bodies
(`New-MailboxExportRequest`, `Import-Module`, `Invoke-Command`,
`IEX(`, `DownloadString`, …). The literal `?@<spoof>` query shape
flips a dedicated `exchange-autodiscover-proxyshell-ssrf` result
tag for fast triage.

## Fake ColdFusion admin / component browser

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_COLDFUSION_ENABLED` | on | Master switch. |
| `HONEYPOT_COLDFUSION_PATHS_CSV` | *(built-in — `/indice.cfm`, `/menu.cfm`, `/base.cfm`, `/CFIDE/componentutils/`, `/CFIDE/administrator/index.cfm`, `/CFIDE/adminapi/administrator.cfc`)* | Exact, case-insensitive seeds. The handler also serves subpaths under `/CFIDE/componentutils/`, `/CFIDE/administrator/`, and `/CFIDE/adminapi/`. |
| `HONEYPOT_COLDFUSION_VERSION` | `2021.0.05` | Version string shown in HTML/XML responses. |

The POST body read cap is shared with the webshell trap
(`HONEYPOT_WEBSHELL_BODY_READ_LIMIT`, default 64 KiB off the wire).
ColdFusion log previews are capped at 512 chars for exploit triage.

## Fake Atlassian Confluence (CVE-2022-26134 OGNL RCE bait)

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_CONFLUENCE_ENABLED` | on | Master switch. |
| `HONEYPOT_CONFLUENCE_PATHS_CSV` | *(built-in — `/login.action`, `/pages/createpage-entervariables.action`, `/pages/doenterpagevariables.action`, `/templates/editor-preload-container`, `/users/user-dark-features` plus the same set under `/confluence/` and `/wiki/` deployment prefixes)* | Exact, case-insensitive seeds. The handler also matches any path containing `${@...}` or its URL-encoded form `%24%7B%40...` — those are the canonical CVE-2022-26134 OGNL injection payloads, embedded in the request path itself. |
| `HONEYPOT_CONFLUENCE_VERSION` | `7.18.1` | Version banner shown in the login page and `meta` tags. Pinned to a build in the public-disclosure window for CVE-2022-26134 so the scanner ships the exploit body instead of bailing on a patched banner. |

The handler decodes URL-encoded payloads and lifts any OAST-family
callback hostname (`oast.me`, `oast.fun`, `interact.sh`, `dnslog.cn`,
`burpcollaborator.net`, `ceye.io`, `requestbin.net`, `pipedream.net`,
…) into the `confluenceOastCallback` log field. The same callback
hostname recurring across sensors is a strong attribution signal
regardless of source IP rotation.

### Fake SAP NetWeaver Visual Composer MetadataUploader

No Tracebit key required.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_SAP_METADATAUPLOADER_ENABLED` | on | Master switch. Covers `/developmentserver/metadatauploader` (CVE-2025-31324 unauth file-upload + CVE-2017-9844 XXE) under the bare, `/irj/`, `/nwa/`, and `/sap/` webroot prefixes. |
| `HONEYPOT_SAP_METADATAUPLOADER_BODY_DECODE_LIMIT` | `8192` | Max bytes of the request body decoded into `bodyPreview` and scanned for the JSP / XXE / cmd-injection indicator flags. The full body is still hashed via `bodySha256`. |
| `HONEYPOT_TELERIK_RAU_ENABLED` | on | Master switch. Covers `/Telerik.Web.UI.WebResource.axd?type=rau` — the RadAsyncUpload handler-registration fingerprint (CVE-2019-18935 / CVE-2017-11317 bait) — plus the upload `POST` that follows it. A path hit without `type=rau` is a deliberate 404. |
| `HONEYPOT_TELERIK_RAU_BODY_DECODE_LIMIT` | `8192` | Max bytes of the request body decoded into `bodyPreview` and scanned for the gadget-chain indicator flags. The full body is still hashed via `bodySha256`. |

The handler always advertises `Server: SAP NetWeaver Application Server / ABAP (7.50)`
on responses — pinned to a build in the CVE-2025-31324 public-disclosure
window so scanners deciding whether to ship the upload body don't bail
on a patched banner.

### Fake Drupal user-registration + settings.php

Settings.php canary requires `TRACEBIT_API_KEY`; the
`/user/register` handler runs keyless.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_DRUPAL_ENABLED` | on | Master switch. Covers `/user/register` (CVE-2018-7600 Drupalgeddon2) handler + the `/sites/default/settings.php` CanaryTrap family. |
| `HONEYPOT_DRUPAL_VERSION` | `9.5.11` | Version string emitted in the `X-Generator` response header and `<meta>` tag. Drupal-specific scanners check this to decide whether to ship the Drupalgeddon2 payload. |
| `HONEYPOT_DRUPAL_BODY_DECODE_LIMIT` | `8192` | Max bytes of the request body decoded into `bodyPreview` and scanned for the Drupalgeddon2 / PHP-exec indicator flags. The full body is still hashed via `bodySha256`. |

### Fake Joomla 4 public-config disclosure

Per-hit AWS canary in the `filesystem.s3.*` slots requires
`TRACEBIT_API_KEY`. Without the key the access-denied branch and the
disclosure branch both still render; the s3 slots just go empty.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_JOOMLA4_CONFIG_ENABLED` | on | Master switch. Covers `/api/index.php/v1/config/application` plus the per-component `/api/index.php/v1/config/com_*` variants (CVE-2023-23752 unauth WebService config disclosure). |
| `HONEYPOT_JOOMLA4_CONFIG_VERSION` | `4.2.6` | Logged in `joomla4ConfigVersion`; not embedded in the response body. Pinned inside the CVE-2023-23752 public-disclosure window. |

The handler always advertises `X-Powered-By: PHP/8.1.27` so
version-gated scanners that diff the PHP banner don't bail.

### Tomcat `/..;/env.*` path-normalization bypass

Requires `TRACEBIT_API_KEY` — the env.js body embeds an AWS canary in
`REACT_APP_AWS_*` / `VITE_AWS_*` / `NEXT_PUBLIC_AWS_*` slots scrapers
grep on.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_TOMCAT_PATH_BYPASS_ENABLED` | on | Master switch. Matches `/..;/env.{js,dev.js,prod.js,production.js,development.js}` (case-insensitive, any depth) — the Tomcat-style path-parameter bypass shape combined with a frontend env-file harvest. F5 BIG-IP TMUI `/..;/` bypass shapes (`/tmui/...`) continue to route to the F5 handler. |

The handler always advertises `Server: Apache-Coyote/1.1` so
version-gated Tomcat scanners don't bail.

### Fake Spring Cloud Gateway Actuator extension

Requires `TRACEBIT_API_KEY` — the route-list response embeds an AWS
canary in the `metadata.adminApiKey` slot.

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_SPRING_GATEWAY_ENABLED` | on | Master switch. Covers `/actuator/gateway/{routes,routes/{id},refresh,globalfilters,routefilters,routepredicates}` plus the `/manage`, `/management`, `/api/actuator` reverse-proxy aliases that the existing `actuator-env` trap already serves (CVE-2022-22947 SpEL-injection bait). |
| `HONEYPOT_SPRING_GATEWAY_BODY_DECODE_LIMIT` | `8192` | Max bytes of the request body decoded into `bodyPreview` and scanned for the SpEL indicator set. The full body is still hashed via `bodySha256`. |

The handler always advertises `Server: Spring Cloud Gateway/3.1.0` —
pinned inside the CVE-2022-22947 public-disclosure window so scanners
deciding whether to ship the SpEL body don't bail on a patched banner.

## Fake phpMyAdmin login page

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_PHPMYADMIN_ENABLED` | on | Master switch. Covers the classic install-path aliases (`/phpmyadmin/`, `/phpMyAdmin/`, `/PMA/`, `/myadmin/`, `/dbadmin/`, `/mysql/`, `/admin/phpmyadmin/`, …) plus per-version directories (`/phpmyadmin4.8.1/`). Keyless — the trap captures already-submitted creds and issues no canary, so it adds no Tracebit API cost. |
| `HONEYPOT_PHPMYADMIN_PATHS_CSV` | *(built-in alias list — see `_PHPMYADMIN_DEFAULT_PATHS` in `flux/server.py`)* | Path PREFIXES (not exact paths). Any request equal to a prefix, equal to `<prefix>/`, or starting with `<prefix>/` dispatches here. Per-version aliases (`/phpmyadminN.N/`, `/pmaYYYY/`) are matched separately by regex. |
| `HONEYPOT_PHPMYADMIN_VERSION` | `5.2.1` | Version string advertised in the page `<meta name="generator">`, theme CSS query string, and `X-Powered-By` header. Pinned to a recent PMA release so brute fleets don't bail on a patched banner. |
| `HONEYPOT_PHPMYADMIN_BODY_DECODE_LIMIT` | `4096` | Max bytes of the credential POST body decoded into `bodyPreview`. Larger values are wasteful — PMA login bodies are typically under 200 bytes. |

The handler logs `phpmyadmin-login` (bare GET/HEAD), `phpmyadmin-setup-probe`
(any `/setup/` GET — separable so the setup-page fanout doesn't drown
the main login signal), and `phpmyadmin-credential-post` (POST). On
credential POST it records `phpMyAdminUsername`, `phpMyAdminHasPwd`,
`phpMyAdminPwdLen` (length only — never the password value), the
submitted `token`, the `server` selector, and whether a prior
`phpMyAdmin` session cookie was replayed. Both the per-request hidden
form `token` and the issued `phpMyAdmin=<session>` cookie are
`uuid4().hex` randomness so no fixed credential-shaped literal is ever
shipped across the sensor fleet.

## Canary-echo observer

Notices an AWS access key id arriving back in a later request and
classifies it. Serves no route and never alters a response — see
[`docs/canary-echo.md`](./docs/canary-echo.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_CANARY_ECHO_ENABLED` | on | Master switch. Issues nothing, spends no upstream quota, and changes no byte of any response — it only adds `canaryEcho*` log fields when a key id is present. |
| `HONEYPOT_CANARY_ECHO_MAX_KEYS` | `4096` | Issued key ids remembered per process for exact (`own`) matching. Re-serving a key refreshes its position, so a credential still in use is not the one evicted. Account prefixes are never evicted, so `account` matching is unaffected by this bound. |
| `HONEYPOT_CANARY_ECHO_BODY_SCAN_LIMIT` | `8192` | Bytes of request body scanned. Bounds the regex, not the read — the body is already read and capped upstream. |
| `HONEYPOT_CANARY_ECHO_MAX_REPORTED` | `8` | Distinct key ids named on one log line, so a request pasting a whole harvest file cannot produce an unbounded row. `canaryEchoCount` still reports the true total, and the most interesting keys are reported first so the cap cannot drop an `own` match. |

There is deliberately **no** var for the issuing account. Recognition is
learned at runtime from credentials actually served; a configured or
committed prefix would let anyone test a credential for canary-ness
offline against this public repository.

The scan covers **every** request header, not the subset whose values
`LOG_HEADER_NAMES` writes to the log. Those are different questions, and
answering them with one list meant a key sent as a bearer token — the
leading example in the feature's own documentation — never matched.

## Fake Tomcat Manager

Answers the Tomcat Manager / Host Manager / JBoss console vocabulary with
a Basic challenge instead of a 404, accepts any credential, and captures
what gets deployed. See [`docs/fake-tomcat-manager.md`](./docs/fake-tomcat-manager.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_TOMCAT_MANAGER_ENABLED` | on | Master switch. Only the `jmxproxy` surface spends a canary and it goes through the per-IP cache, so the challenge and credential-capture steps cost nothing upstream. The whole trap is additionally gated on the issuing key, so a keyless deployment 404s every surface rather than answering some and not others. |
| `HONEYPOT_TOMCAT_MANAGER_REALM` | `Tomcat Manager Application` | Basic realm in the `WWW-Authenticate` challenge. Tomcat's stock value; change it only to match a specific deployment being imitated. |
| `HONEYPOT_TOMCAT_MANAGER_VERSION` | `9.0.65.0` | Version reported by the HTML footer, the 401 page and `text/serverinfo` alike — a client that reads two surfaces must not see two Tomcats. |
| `HONEYPOT_TOMCAT_MANAGER_UPLOAD_SCAN_LIMIT` | `65536` | Bytes of an uploaded application hashed. Bounds the hash, not the read. |

## Interpolation-payload observer

Notices an expression the server was expected to evaluate — Log4Shell
`${jndi:…}`, Log4j `${env:…}` lookups, OGNL, SpEL — in the target, any
header, or the body head. Serves no route and never alters a response;
see [`docs/interpolation-probe.md`](./docs/interpolation-probe.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_INTERPOLATION_PROBE_ENABLED` | on | Master switch. Issues nothing, spends no upstream quota, and changes no byte of any response — it only adds `interpolation*` log fields when a payload is present. |
| `HONEYPOT_INTERPOLATION_PROBE_BODY_SCAN_LIMIT` | `8192` | Bytes of request body scanned. Bounds the regex, not the read. |
| `HONEYPOT_INTERPOLATION_PROBE_MAX_REPORTED` | `8` | Distinct callbacks, lookup keys and samples named on one log line, so a sender pasting a whole payload dictionary into one header cannot produce an unbounded row. `interpolationCallbackCount` still reports the true total. |
| `HONEYPOT_INTERPOLATION_PROBE_SAMPLE_LIMIT` | `180` | Characters of each payload kept verbatim in `interpolationSamples` — enough to read the shape, short enough that it cannot be used to pad the log. |

Header count, header value length and de-obfuscation passes are bounded
in the source rather than by env var; all three are inputs a sender
controls, and the ceilings sit far above anything a real client sends.

## Inbound webhook receiver

Acknowledges webhook deliveries instead of 404ing them, keeping the
payload — see [`docs/webhook-receiver.md`](./docs/webhook-receiver.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_WEBHOOK_RECEIVER_ENABLED` | on | Master switch. Matches `/api/[vN/]webhook[s]/<token>/{event,events,callback,delivery,deliveries}`. The acknowledgement contains no canary, so this trap needs no `TRACEBIT_API_KEY`. |
| `HONEYPOT_WEBHOOK_RECEIVER_BODY_PREVIEW_LIMIT` | `512` | Bytes of the delivery body kept in `webhookBodyPreview`. |

## Billing / payment-method API

Accepts an unauthenticated write to a stored-payment-method endpoint
instead of 404ing it — see [`docs/payment-api.md`](./docs/payment-api.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_PAYMENT_API_ENABLED` | on | Master switch. Matches billing leaf names (`payment-methods`, `cards`, `update-card`, `change_payment`, …) on path alone; generic owner spellings (`/api/v1/account`) only when the body carries a card. The response contains no canary, so this trap needs no `TRACEBIT_API_KEY`. |
| `HONEYPOT_PAYMENT_API_BODY_PREVIEW_LIMIT` | `512` | Bytes of the submitted body kept in `paymentBodyPreview`, after card numbers are redacted to their last four. |

## Jolokia JMX-over-HTTP operations

Answers the `read` / `exec` / `write` / `search` / `version` follow-ups
the MBean listing invites — see
[`docs/jolokia-jmx.md`](./docs/jolokia-jmx.md).

| Var | Default | Notes |
| --- | --- | --- |
| `HONEYPOT_JOLOKIA_PROTOCOL_ENABLED` | on | Master switch. Matches operations beneath any Jolokia mount point; the bare mount and `<mount>/list` stay with the exact-path listing trap. Needs `TRACEBIT_API_KEY` — the MBean tree carries the canary — so a keyless deployment 404s it regardless. |
| `HONEYPOT_JOLOKIA_AGENT_VERSION` | `1.7.2` | Agent version reported by `<mount>/version`. |

## Bind address / port

Flux listens on `127.0.0.1:18081` (aiohttp). To change, edit
`flux/server.py`:`main()` — there's no env var because this is always a
local backend behind a reverse proxy in our use.

## Trap-family allow-list

| Var | Default | Notes |
| --- | --- | --- |
| `FLUX_TRAP_FAMILIES` | *(empty: every family)* | Comma-separated families to serve, for example `wp_login,wp_xmlrpc`. A request whose path no listed family claims is answered exactly as an unrecognised path (404 `not found`, logged with `result: "not-handled"` and `trapFamilyFiltered: true`) before any trap sees it. A family is named after its `is_<family>_path(path)` predicate in `flux/server.py`; an unknown name stops start-up with the list of known ones. A listed family still obeys its own `*_ENABLED` switch, path list and `TRACEBIT_API_KEY` requirement. The pre-dispatch observers (canary echo, interpolation and soft-404 probes) still run on every request. |

## Concurrency model

Single-process aiohttp event loop. Slow-drip traps (tarpit + fake-git)
share a connection cap of `TRACEBIT_ENV_TARPIT_MAX_CONNECTIONS` (default
256) — the 257th concurrent drip gets a 503. Because the event loop is
cooperative, each drip costs ~8 KB of coroutine state, not an OS thread,
so raising the cap another 10× is usually cheap if a real burst trips it.

Non-drip traps (webshell, canary file traps, /.env canary, /.git/* cache
hit) return immediately; they're not subject to the cap.

The Tracebit API client is one shared `aiohttp.ClientSession` per
process, created lazily on first use and closed on shutdown. TCP + TLS
connections to `community.tracebit.com` get pooled across cache-miss
bursts.
