# episki sensor wire protocol (v1)

This is the contract between `episki-sensor` and an episki server. Everything
is JSON over HTTPS under `/api/sensor/v1`. The client in
`internal/protocol` implements exactly this; `internal/fakecore` is a test
double of the server side.

## Transport

- **HTTPS only.** The sensor refuses any server that is not `https://host[:port]`
  (no path, query or credentials). `http://` is accepted only for
  `localhost` / `127.0.0.1` / `::1`, and only with `--insecure-localhost`
  (development against a local episki).
- TLS 1.2 minimum, system trust store, `HTTPS_PROXY` honoured.
- **Redirects are never followed.** A 3xx is treated as an error.
- `User-Agent: episki-sensor/<version> (<os>; <arch>)`.
- Request bodies are sent with `Content-Length` (never chunked), so the server
  can refuse an oversized body before reading it.
- **gzip.** `POST /cluster` always, and `POST /checkin` when it carries
  `software` or `containers`, are sent with `Content-Encoding: gzip`. The
  4 MiB cap applies to the bytes on the wire (the compressed body), and the
  server inflates at most 32 MiB (`SENSOR_MAX_DECODED_BYTES`; more is a 413).
  The sensor checks both before sending. A server that answers a gzip body
  with 415 `sensor_unsupported_encoding`, or with a 400 naming no field (how
  a core from before gzip support fails to parse it), gets the same body
  again uncompressed, under the 4 MiB cap, and every later body
  uncompressed until its config (`policy_version`) changes. No other
  encoding is ever sent.
- Responses larger than 4 MiB are refused by the client.

## Credentials

| Credential | Shape | Issued by | Used for |
|---|---|---|---|
| Enrollment token | `epe_` + 43 base64url chars | an episki admin (Assets > Sensors); expires within 30 days, limited uses | `POST /enroll` body only |
| Deployment key | `epd_` + 43 base64url chars | an episki admin (Assets > Sensors > Deploy); no expiry and no use limit unless the admin sets them; revocable | `POST /enroll` body only, exactly like a token. What MDM profiles, Group Policy and installers carry ([deployment.md](deployment.md)) |
| Device code | `epc_` + 43 base64url chars | the server, in `/device/start`; expires in 15 minutes, single use | `POST /device/token` body only, to collect a browser approval |
| Sensor secret | `eps_` + 43 base64url chars | the server, once, in the `/enroll` response; afterwards the sensor generates each replacement itself (`/rotate` `next_secret`) | `Authorization: Bearer eps_…` on every other route |

The server stores only the SHA-256 of each. The sensor never logs any of
them; any `eps_…` / `epe_…` / `epd_…` (and `epc_…`, a browser-approval device
code) string in a log line or error is replaced with `<prefix>_[REDACTED]`
(`internal/redact`).

**Rotation grace.** After `POST /rotate`, the secret that authenticated the
rotation becomes the *previous* secret and keeps authenticating every route
for 10 minutes. Only the *current* secret may change the secret; the previous
one may only confirm, without a change, the rotation that replaced it.

## Errors

Errors use Nitro's JSON error shape:

```json
{ "statusCode": 413, "statusMessage": "Payload too large", "message": "…",
  "data": { "code": "sensor_payload_too_large", "max_bytes": 4194304 } }
```

The sensor branches on the HTTP status and, where present, `data.code`:

| Status | `data.code` | Meaning | Sensor behaviour |
|---|---|---|---|
| 400 | – (`data.field` names the field) | body failed validation | log, wait a normal interval (no hammering) |
| 401 | – | missing, malformed, unknown, revoked or expired credential; token unknown/expired/revoked/used up. Deliberately the same for every cause. | try the pending secret (an unfinished rotation), then the previous one if inside its grace window; else mark "credentials rejected", log "re-enroll", retry hourly, reload credentials from disk each time |
| 404 | – | route absent, **or** the `asset-inventory` feature is off for this sensor's workspace | log, retry hourly |
| 404 | `collection_profile_not_found` | a collection names a profile that was removed or no longer applies | stop that run, drop its report, refetch the config |
| 422 | `collection_path_refused` (`data.reason`) | the server's own check refused a collected path for its profile | skip the file with that reason |
| 409 | `sensor_rotate_requires_current_secret` | `/rotate` authenticated by the previous secret naming a `next_secret` that is not the current one, or a concurrent rotation won | discard the pending secret, log, retry rotation in an hour |
| 409 | `sensor_not_cluster` | `POST /cluster` from a sensor whose asset is not a `k8s_cluster` | log, keep checking in, try the report again in 6 hours |
| 415 | `sensor_unsupported_encoding` | a gzip body to a server that does not take it | resend uncompressed; stay uncompressed until the server's config changes |
| 413 | `sensor_payload_too_large` | check-in body over 4 MiB on the wire, or over 32 MiB inflated | resend this check-in **without** `software` and `containers` (heartbeat); try them again when their queries next run |
| 413 | `sensor_payload_too_large` | `POST /cluster` body over 4 MiB on the wire, or over 32 MiB inflated | log, keep checking in, try the report again in 6 hours |
| 429 | – | enroll rate limit (20/min per IP) | enroll retries with backoff |
| 501 | `sensor_results_not_implemented` | `/results` on a server from before EAOS-317 | stop sending results; try again after the server's `policy_version` changes |
| 5xx / network | – | – | exponential backoff with jitter (10 s doubling to 30 min) |

## Routes

### `POST /api/sensor/v1/enroll`

No `Authorization`. The token is the credential: an enrollment token
(`epe_…`) or a deployment key (`epd_…`); the server tells them apart.

```json
{
  "token": "epe_…",
  "host": { …HostFacts… },
  "sensor_version": "1.0.0",
  "osquery_version": "5.13.1"
}
```

`osquery_version` is `null` when osqueryi is unavailable.

Response `200`:

```json
{ "sensor_id": "uuid", "secret": "eps_…", "asset_id": "uuid",
  "config_url": "https://<origin>/api/sensor/v1/config" }
```

The secret is shown once. The sensor validates its shape, stores
`{server, sensor_id, asset_id, secret}` (see *Credential storage*) and ignores
`config_url` (it only ever talks to the origin it enrolled with).

Enrolling hardware that already has a live sensor in the workspace (same
`host.hardware_uuid`) revokes the earlier sensor and carries its asset over.

**Self-enrollment.** `episki-sensor run` with no stored credentials looks for
a key on every cycle (about once a minute), in this order, the first present
winning: macOS managed preferences (`com.episki.sensor`: `DeploymentKey`,
`Server`), the Windows registry (`HKLM\SOFTWARE\Policies\episki\Sensor`,
then `HKLM\SOFTWARE\episki\Sensor`), `<state dir>/enroll.json`
(`{"deployment_key", "server"}`), then `EPISKI_SENSOR_ENROLL_TOKEN`. A source
that is present but unusable (malformed, writable by a non-administrator, or,
for `enroll.json`, readable by anyone but the sensor's user) is reported in
`status` and never skipped in favour of a lower one. The server is the one
the source names, else the configured `server`, else `https://app.episki.com`.
On `401` it waits an hour before trying again (re-reading the key). It never
enrolls while it holds credentials, even ones the server rejects: a revoked
sensor stays revoked.

### Browser approval: `POST /api/sensor/v1/device/start`, `POST /device/token`

For a person installing the sensor on their own device, with no key: the
sensor gets a short code, the person signs in to episki in a browser and
approves the device into a workspace, and the sensor, polling, receives its
identity. The device is owned by the person who approved it. The flow is
RFC 8628's device authorization grant. Neither route takes `Authorization`.

`POST /device/start`, body: only what lets a person recognise their machine
(no hardware ids, serials or addresses):

```json
{ "host": { "hostname": "jdoe-mbp", "os_family": "macos",
            "os_name": "macOS", "os_version": "26.1", "hardware_model": "Mac16,7" } }
```

Response `200`:

```json
{ "device_code": "epc_…", "user_code": "WXYZ-2345",
  "verification_uri": "https://<origin>/sensors/activate",
  "verification_uri_complete": "https://<origin>/sensors/activate?code=WXYZ-2345",
  "expires_in": 900, "interval": 5 }
```

The sensor refuses a response whose verification URIs are not on the origin
it asked, so it never points anyone elsewhere. `429` is the per-IP limit.

`POST /device/token`, body: the device code with the same `host`,
`sensor_version` and `osquery_version` as `/enroll`. Until the device is
approved the answer is `400` with `data.code`:

| `data.code` | Meaning | Sensor behaviour |
|---|---|---|
| `authorization_pending` | nobody has approved it yet | poll again after `interval` |
| `slow_down` | polled faster than `interval` | add 5 s to the interval for good |
| `access_denied` | the person denied it | stop; forget the code |
| `expired_token` | expired, already used, or unknown | stop; forget the code |

Once approved, the first poll gets `200` with exactly `/enroll`'s response
(`sensor_id`, `secret`, `asset_id`, `config_url`); the code is then spent.

`episki-sensor activate` runs the whole flow in the terminal (URL, code,
wait). `activate --begin` only starts it, saving the pending approval as
`<state dir>/pending-activation.json` (protected like the credentials, since
the device code is a credential until it expires) and printing the URL and
code as JSON; the service then polls it whenever it has no credentials and no
deployment key, and deletes it when the approval succeeds, is denied or
expires. The installers use `--begin` (see [deployment.md](deployment.md)).
On Windows `--begin` also writes `activation-url.txt` beside it, readable by
Users, for `activate --open-url` run as the installing user; it holds only the
URL.

### `GET /api/sensor/v1/config`

```json
{
  "sensor_id": "uuid",
  "checkin_interval_seconds": 900,
  "osquery": {
    "pack": "episki-baseline",
    "schedule": [
      { "name": "system_info", "query": "SELECT * FROM system_info;",
        "interval": 3600, "platform": "all", "description": "…" }
    ]
  },
  "collection_profiles": [
    { "id": "uuid", "name": "Time sync", "os_family": "linux",
      "allow": ["/etc/ntp.conf", "/etc/chrony/*.conf"], "deny": [],
      "interval_seconds": 86400 }
  ],
  "policy_version": "episki-baseline-<16 hex>"
}
```

- `platform` is `darwin`, `linux`, `windows` or `all`.
- `interval` is seconds between runs of that query (the sensor floors it at 60).
- `run_as` (optional) is `console_user`: run the query as the user logged in
  at the console, in their login session, instead of as the sensor (macOS
  only; [queries.md](queries.md#queries-run-as-the-logged-in-user)). It only
  lowers privilege. Any other value, or `console_user` off macOS, refuses the
  query. With nobody logged in the query counts as run, with no rows.
- `policy_version` is a digest of the whole config. The sensor caches the
  config and refetches only when a check-in response carries a different
  `policy_version`.
- `collection_profiles` are the files this sensor's workspace asks it to
  collect ([collection.md](collection.md)). The server sends only profiles for
  the sensor's OS (`linux`, `macos`, `windows`); the sensor still ignores one
  for another OS, and refuses a profile with any invalid pattern whole (a run
  reported with the skip `invalid_profile`). Every profile runs under the
  compiled-in hard deny and the host policy, which the server cannot widen.
  `interval_seconds` is floored at 300.

Every query is checked by the local guard before it runs
([queries.md](queries.md)); a refused query is skipped and reported in
`episki-sensor status` / `queries`, it never stops the check-in.

### `POST /api/sensor/v1/checkin`

```json
{
  "host": { …HostFacts… },
  "sensor_version": "1.0.0",
  "osquery_version": "5.13.1",
  "software": [
    { "name": "curl", "version": "8.5.0", "publisher": "Ubuntu Developers",
      "installed_at": "2024-01-15T00:00:00Z" }
  ],
  "containers": [
    { "id": "<64 hex>", "name": "/web", "image": "nginx:1.27",
      "image_id": "sha256:…", "state": "running", "privileged": false,
      "started_at": "2026-11-28T10:11:12Z",
      "ports": [ { "port": 80, "protocol": "tcp", "host_ip": "0.0.0.0", "host_port": 8080 } ] }
  ]
}
```

- **`software` omitted** = heartbeat; the server leaves the package list alone.
- **`software` present (even `[]`)** = the full package set; the server
  replaces the asset's sensor-sourced packages with it. The sensor therefore
  sends it only when every software query for this platform has just run
  successfully, and never sends an empty list because osquery is missing or a
  query failed.
- At most 20 000 items; `name` ≤ 500, `version` ≤ 200, `publisher` ≤ 200
  characters; `installed_at` RFC 3339 with offset.
- Linux packages also carry what matching security advisories needs
  (advisories are keyed by source package): `source` (the source package,
  only when it differs from `name`: deb `Source`, or the name in rpm's
  `SOURCERPM`), `source_version` (deb only, when the source's version differs,
  e.g. a binNMU), `epoch` (rpm only, when non-zero; a deb `version` already
  includes its epoch) and `arch`. A server that does not know them ignores
  them. The body ≤ 4 MiB as sent
  (gzipped, see *Transport*) and ≤ 32 MiB inflated.
- **`containers`** (EAOS-320) follows the same rule: omitted = untouched; a
  list (even `[]`) = every Docker container on the host, and whatever it no
  longer names is marked stale server-side. See *Docker containers* below for
  when the sensor sends it.
- **`cluster`** is sent only by a cluster sensor, on every check-in: see
  *Kubernetes (`episki-sensor k8s`)*.

Response `200`:

```json
{ "ok": true, "asset_id": "uuid", "software_count": 412, "container_count": 3,
  "next_checkin_seconds": 900, "policy_version": "episki-baseline-…" }
```

`software_count` is `null` for a heartbeat; `container_count` is present only
when `containers` was sent. The next check-in is scheduled after
`next_checkin_seconds` (±10 % jitter, floored at 60 s, capped at 24 h; a local
`checkin_interval_seconds` may lengthen but never shorten it).

#### Docker containers

From the pack's `docker_containers` / `docker_containers_darwin` (`SELECT id,
name, image, image_id, state, privileged, started_at FROM docker_containers`)
joined by `id` with `docker_container_ports` / `docker_container_ports_darwin`
(`SELECT id, type, port, host_ip, host_port FROM docker_container_ports`),
Linux and macOS.

| Field | From | Notes |
|---|---|---|
| `id` (required) | `id` | 12–64 hex, lowercased; a row without one is dropped |
| `name` ≤ 255, `image` ≤ 500, `image_id` ≤ 200, `state` ≤ 32 | same columns | omitted when empty |
| `privileged` | `privileged` | osquery's `1` / `0` as a boolean; anything else omitted |
| `started_at` | `started_at` | RFC 3339 UTC; Docker's string or unix seconds; the zero time (never started) omitted |
| `ports` ≤ 64 | the ports query | `port`, `protocol` (`type`), `host_ip`, `host_port` (omitted when 0: not published); duplicates dropped |
| `network_mode` | – | not collected, never sent |

The two queries run together, as one collection: when the containers query
is due, the ports query runs right after it in the same cycle, whatever its
own interval, so a list is never joined with ports from another run. A
config change (`policy_version`) discards any collection not yet sent and
runs the queries again. The list is sent after a collection when:

1. the containers query succeeded (a failed or refused one means no list,
   and the query runs again next cycle);
2. **a Docker daemon answered on `/var/run/docker.sock` (the socket osquery
   reads) both before and after the queries ran.** osquery's docker tables
   return no rows, not an error, when there is no daemon, so without this a
   host without Docker would send `[]` and mark every container it ever
   reported stale. The sensor connects and closes at once, sending nothing.
   A daemon that stopped or started while the queries ran discards the
   collection, and it is taken again next cycle;
3. the host has at most 2 000 containers. Over that, nothing is sent (a
   truncated list would mark the rest stale) and a warning is logged.

`ports` is filled only from a ports query that ran successfully in the same
collection. When it failed, was refused or is not in the schedule, the list
still goes out with no `ports` on any container, which the server reads as
"ports not reported", not "no ports".

The local guard refuses `env_variables` and `SELECT *` on `docker_containers`
([queries.md](queries.md)), so container environments can never be read.

### `POST /api/sensor/v1/rotate`

```json
{ "next_secret": "eps_…" }
```

`next_secret` is optional on the server; this sensor always sends it. It is a
secret the sensor generated (`eps_` + base64url of 32 random bytes, no
padding) and **saved before calling**. It must differ from the current secret
(else 400).

Response `200`:

```json
{ "rotated_at": "RFC 3339", "previous_valid_until": "RFC 3339 (rotated_at + 10 min)" }
```

No `secret` is returned when the sensor proposed one (the server returns
`secret` only when it minted the replacement itself, i.e. when `next_secret`
was omitted; if a server ever does return one, the sensor adopts it).

Authentication and outcomes:

| Authenticated by | `next_secret` | Result |
|---|---|---|
| current secret | new value | rotates: `next_secret` becomes current, the presenting secret previous (10-minute grace) |
| current secret | equal to the current secret | 400 |
| previous secret, inside its grace window | equal to the server's current secret | 200 with the original `rotated_at`, nothing changes (a retry after a lost response) |
| previous secret, inside its grace window | anything else | 409 `sensor_rotate_requires_current_secret` |
| previous secret past its grace window, revoked, unknown | – | 401 |

Sensor procedure (every 24 hours by default, `rotate_interval_hours`):

1. Generate the next secret and store it as `pending_secret` in the
   credentials file (atomically: temp file, fsync, rename; DPAPI on Windows).
   If that save fails, do not call `/rotate`.
2. Call `/rotate` with `{ "next_secret": pending }`, authenticated by the
   current secret.
3. On success, promote: pending becomes current, the old current becomes
   `previous_secret` (with `previous_valid_until`), pending is cleared, and
   the file is saved. On the first request the new secret authenticates, the
   previous secret is dropped.
4. On a lost response or timeout, keep pending and retry `/rotate` on the
   next cycle with the same `next_secret`, authenticated by the old secret.
   Inside the grace window the server confirms without a change; the sensor
   then promotes as in step 3.
5. On any route, a 401 with the current secret while a pending secret exists
   makes the sensor try the pending secret; if it works, it is promoted. This
   covers a lost response whose grace window ran out before the retry, and a
   process that restarted in between (pending is on disk).
6. If storing a promotion fails, the sensor keeps the new secret in memory,
   keeps working, and retries the store every cycle.

Because every secret the server might consider current is on disk before the
server hears of it, no interruption leaves the sensor without a working
secret.

### `POST /api/sensor/v1/results`

Posture check results (EAOS-317), sent after a successful check-in whenever a
posture query has run since the last report, and at least hourly.

```json
{ "results": [
    { "check_id": "disk_encryption", "status": "fail",
      "details": "FileVault is off.", "observed": { "filevault": "off" },
      "observed_at": "2026-11-28T12:00:00Z" },
    { "check_id": "screen_lock", "status": "pass",
      "observed": { "lock_enabled": true, "timeout_seconds": 605, "managed": true },
      "observed_at": "2026-11-28T12:00:00Z" }
  ],
  "policy_version": "episki-baseline-…" }
```

- One result per check the sensor evaluates (see *Posture checks* below),
  every time: a check the OS does not support is `na`; a check whose queries
  have not all run successfully (osquery missing, a query failed or was
  refused by the local guard, not in the schedule) is `error`.
- `status` is `pass`, `fail`, `na` or `error`. `details` ≤ 4000 characters.
  `observed` is a flat object of at most 32 facts: numbers, booleans, strings
  (≤ 200) and string lists (≤ 50 items). `observed_at` is when the rows the
  check read were collected. At most 500 results.
- The server applies the workspace's thresholds to the facts, not the sensor:
  `screen_lock` needs `timeout_seconds`, `local_admins` `admin_count`,
  `antivirus` `third_party_count`. A `pass` without its fact is stored as an
  `error`, so the sensor reports `error` itself when it cannot read the fact.
- An `error` never clears a failure on the server: the device keeps its last
  conclusive result, and its finding stays open, until a check passes.

Response `200`:

```json
{ "ok": true, "asset_id": "uuid", "accepted": 7, "skipped": 0, "ignored": [] }
```

`ignored` names check ids the server does not know (a newer sensor against an
older server); they are not stored. `skipped` counts results older than what
the server already holds. A 409 `sensor_asset_missing` means the sensor must
check in first.

#### Posture checks

The list is episki core's (`shared/utils/endpointPosture.ts`); this repo
mirrors it in `internal/posture` and pins it with
`internal/posture/testdata/core_checks.json`, a copy of core's
`tests/fixtures/endpointPostureChecks.json`.

| check_id | macOS | Windows | Linux |
|---|---|---|---|
| `disk_encryption` | `disk_encryption` + `mounts_darwin` (FileVault on for the volume mounted at `/System/Volumes/Data`, else `/`; no such mount or no row for its device is `error`) | `bitlocker_info` (protection on for C:) | `disk_encryption_linux` + `mounts_linux` (root's own device encrypted, LVM on LUKS included when osquery ties the LV to its crypt device; a stacked root it cannot tie to one while another device is encrypted is `error`) |
| `screen_lock` | `managed_policies` + `screenlock` + `screensaver_idle` + `display_sleep`. Password required (MDM profile, else the logged-in user's `screenlock`), then `timeout_seconds` = the earlier of the screen saver's idle time (MDM, else the user's ByHost `idleTime`) and display sleep (the worst power source), plus the grace period (MDM delay, else `screenlock.grace_period`). Each fact is the MDM profile's when it sets it, independently of the others, else the user's; a fact neither has is unknown, never assumed (no grace period known is `error`). One known trigger bounds it; both off is `fail`; neither known, or nobody logged in and no MDM profile, is `error`. `screensaver_idle` and `display_sleep` are optional inputs: missing from the schedule (an older server) or failed, they count as unknown triggers rather than failing the check | na | na |
| `antivirus` | `processes` + `xprotect_meta` (a known AV/EDR process, or XProtect as built-in) | `windows_security_products` (an antivirus product On); without Security Center (Windows Server), or with a known AV / EDR process running: a known AV / EDR process (`processes_windows`), or Defender running (`windows_posture_services`) with real-time protection on (`windows_posture_registry`); neither confirmed while either one's input is missing is `error` | `processes_linux` (a known AV/EDR process) |
| `password_manager` | `apps` (exact bundle id, or app name) | `programs` (product name, alone or followed by a version) | `deb_packages` + `rpm_packages` (exact package name) |
| `os_updates` | `managed_policies` + `software_update_prefs` (automatic check and security updates on) | `windows_security_center` (`autoupdate` Good); without Security Center: `wuauserv` reported and not disabled, and no Group Policy `NoAutoUpdate` or notify-only `AUOptions` (1, 2); no `wuauserv` row is `error` | na |
| `firewall` | `alf` (global_state 1 or 2) | `windows_security_center` (`firewall` Good); without Security Center: `MpsSvc` reported running and every profile's `EnableFirewall` on, Group Policy over the local value; no `MpsSvc` row is `error` | `iptables` (INPUT drops by default, or traffic reaches an unconditional DROP / REJECT before any unconditional ACCEPT, following jumps; LOG, NFLOG and conditional rules do not count; an unreadable verdict such as NFQUEUE is `error`) |
| `local_admins` | `users` + `groups` + `user_groups` (members of admin, minus root and `_` service accounts) | same (Administrators, minus the built-in RID 500 account) | same (sudo / wheel / admin, minus root) |
| `os_supported` | decided by the server from its end-of-life data; the sensor never reports it | | |
| `os_current` | decided by the server: macOS against the latest release of its version, Windows (`os_build`.`os_revision`) against the latest security update for its build; the sensor never reports it | | |
| `os_packages_current` | | | decided by the server: the packages (`source`, version, `epoch`) against security advisories (OSV) for the distribution (`os_platform`); the sensor never reports it |

### `POST /api/sensor/v1/files/prepare`, the upload, `POST /files/complete`

How a collected file becomes evidence: one versioned evidence record per
device and path. The bytes never pass through an episki function: `prepare`
mints a signed upload URL, the sensor PUTs the bytes to it, and `complete`
makes the server read them back and hash them itself.

```json
{ "name": "ntp.conf", "mime_type": "text/plain", "size_bytes": 120,
  "checksum": "<sha-256 hex>",
  "collection": { "profile_id": "uuid", "path": "/etc/ntp.conf",
                  "real_path": "/private/etc/ntp.conf" } }
```

`path` is the normalised path as found, `real_path` its normalised real path
(see [collection.md](collection.md#paths)). The server checks both against the
profile itself and answers one of:

- `{ "unchanged": true, "evidence_id": "uuid" }` — it already holds exactly
  these bytes for this device and path. The sensor does **not** upload; the
  record's "last verified" moves forward.
- `{ "artifact_id", "storage_path", "upload_url", "upload_token",
  "content_type" }` — upload, then complete.

The upload is `PUT <upload_url>` with the raw bytes, `Content-Type:
text/plain` and `x-upsert: false`. `upload_url` is on episki's storage origin,
not the enrolled one, so it gets its own request: https only (http only to a
loopback host with `--insecure-localhost`), redirects never followed, and the
sensor's `Authorization` header is **never** sent (the URL's token is the
credential). Errors never echo the URL.

`complete` repeats `artifact_id`, `name`, `mime_type`, `checksum` and
`collection`, and returns `{ "ok": true, "artifact_id", "evidence_id",
"outcome": "new" | "changed" | "unchanged", "version" }`.

Errors: `404 collection_profile_not_found` (the profile was removed or no
longer applies to this device: the run stops and the config is refetched),
`422 collection_path_refused` with `data.reason` (the server's own check
refused the path; reported as that skip reason). Any other failure for one
file is the skip `upload_failed` with a short detail; it never stops the run.

Without `collection`, the pair records a single file as before (unused by the
sensor).

### `POST /api/sensor/v1/collections`

One report per profile run, after its files:

```json
{ "profile_id": "uuid",
  "started_at": "RFC 3339", "finished_at": "RFC 3339",
  "host_policy": "none" | "applied" | "invalid" | "disabled",
  "collected": [ { "path": "/etc/ntp.conf", "outcome": "unchanged", "evidence_id": "uuid" } ],
  "skipped": [ { "path": "/etc/x.conf", "reason": "hard_deny",
                 "real_path": "/etc/shadow", "pattern": "/etc/shadow" } ],
  "skipped_total": 1,
  "policy_version": "…" }
```

`collected` holds at most 256 entries (the per-run file cap), `skipped` at most
500 (`skipped_total` counts them all), `detail` at most 500 characters. A
whole-run skip (`host_policy_invalid`, `host_disabled`, `invalid_profile`) has
`path: ""`. Returns `{ "ok": true, "run_id": "uuid" }`; `404
collection_profile_not_found` drops the report.

### `POST /api/sensor/v1/cluster`

Sent by a cluster sensor (`episki-sensor k8s`) after each successful
check-in: the cluster's full node and workload sets, which become child
assets of the cluster's asset. Whatever a report no longer lists is marked
stale, so a report is only ever sent whole.

```json
{ "nodes": [
    { "uid": "uuid", "name": "ip-10-0-1-2.ec2.internal",
      "provider_id": "aws:///us-east-1a/i-0abc…", "os_image": "Amazon Linux 2023",
      "kernel_version": "6.1.0", "kubelet_version": "v1.30.4-eks-a737599",
      "container_runtime": "containerd://1.7.11", "architecture": "amd64",
      "internal_ips": ["10.0.1.2"], "ready": true } ],
  "workloads": [
    { "uid": "uuid", "kind": "Deployment", "namespace": "payments", "name": "api",
      "images": ["registry.example.com/api:1.2"], "replicas": 3,
      "service_account": "api", "privileged": false, "host_network": false,
      "host_pid": false, "host_ipc": false } ] }
```

- At most 5 000 nodes and 15 000 workloads; the body is gzipped, ≤ 4 MiB as
  sent and ≤ 32 MiB inflated. Over any of these the sensor sends nothing
  that cycle and logs why.
- `uid` is the object's Kubernetes UID. Node strings: `provider_id` ≤ 1024,
  `os_image` ≤ 200, `kernel_version` ≤ 100, `kubelet_version` ≤ 64,
  `container_runtime` ≤ 100, `architecture` ≤ 32, `internal_ips` ≤ 16
  (InternalIP addresses only).
- `kind` is `Deployment`, `StatefulSet`, `DaemonSet`, `CronJob`, `Job` (not
  owned by a CronJob), `ReplicaSet` (owned by nothing) or `Pod` (owned by
  nothing: a mirror pod is owned by its Node). `images` ≤ 50, unique, from
  init, regular and ephemeral containers; `privileged` is true when any of
  them sets `securityContext.privileged`; `replicas` is `spec.replicas`
  (default 1) or, for a DaemonSet, `status.desiredNumberScheduled`;
  `service_account` falls back to `default`.

Response `200`: `{ "ok": true, "nodes": 2, "workloads": 7, "stale": 0 }`.
`409 sensor_not_cluster` when the sensor's asset is not a `k8s_cluster`.

### Kubernetes (`episki-sensor k8s`)

One sensor per cluster, running in the cluster (`packaging/helm`), reading
the API with a read-only ServiceAccount. It does not run osquery, posture
checks or file collection; the server's `/config` is used only for the
check-in interval and `policy_version`.

Its `host` is the cluster:

| Field | Value |
|---|---|
| `hostname` | the configured cluster name (Helm `cluster.name`) |
| `hardware_uuid` | the `kube-system` namespace's UID: stable for the cluster's life, and what re-enrollment keys on |
| `hardware_type` | `k8s_cluster` |
| `os_family` | `other` |
| `cloud_resource_id` | Helm `cluster.cloudResourceId` (EKS cluster ARN, AKS resource id), when set; checked against the server's pattern at startup |

and every check-in carries `cluster`:

```json
{ "version": "v1.30.4-eks-a737599", "platform": "eks",
  "node_count": 12, "workload_count": 140,
  "privileged_workloads": 3, "host_network_workloads": 2,
  "namespaces_without_network_policy": ["default", "kube-system"],
  "cluster_admin_subjects": ["Group:system:masters", "ServiceAccount:ci/deployer"] }
```

- `version` is `/version`'s `gitVersion` (≤ 64); `platform` (`eks`, `gke`,
  `aks`) is omitted when neither the version nor the nodes' provider ids say.
- Counts cover every workload as defined above, even past the report's cap.
- `namespaces_without_network_policy`: namespaces with no NetworkPolicy,
  sorted, at most 100. `cluster_admin_subjects`: subjects of
  ClusterRoleBindings to `cluster-admin` or `admin` and of RoleBindings to
  `cluster-admin`, as `User:name`, `Group:name` or
  `ServiceAccount:namespace/name`, sorted, at most 100, each ≤ 300.
- The summary is sent only when every input to it (version, nodes, every
  workload kind, namespaces, network policies, both binding kinds) was read.
  Otherwise the check-in still goes out, without `cluster`, and the server
  keeps the last summary it stored: stale for a cycle rather than wrong. The
  problem is logged and shown in `status`.
- If the cluster's identity cannot be read, there is no check-in that cycle
  (backoff). If it differs from the one the credentials were issued for, the
  sensor refuses to report.

**Enrollment.** With no stored credentials the sensor enrolls itself with the
token mounted from a Kubernetes Secret (re-read every attempt), as the
cluster. It never re-enrolls while it holds credentials, even ones the server
rejects: a revoked sensor stays revoked. A refused token is retried hourly.
See the chart README for where credentials are kept and what that means for
the token's expiry and use count.

## HostFacts

| Field | Type | Source (osquery → native fallback) |
|---|---|---|
| `hostname` (required, ≤ 255) | string | `system_info.hostname` → `os.Hostname()` |
| `hardware_uuid` (required, ≤ 128) | string | `system_info.uuid` → Linux `/sys/class/dmi/id/product_uuid`, `/etc/machine-id`; Windows `MachineGuid`; else the id stored at enrollment (a random `episki-sensor-<hex>` minted when nothing else exists, e.g. macOS without osquery) |
| `serial_number` | string? | `system_info.hardware_serial` (placeholders like "To be filled by O.E.M." dropped) |
| `os_family` | `macos`/`windows`/`linux`/`other` | Go's `runtime.GOOS` |
| `os_name`, `os_version`, `os_build` (≤ 100) | string? | `os_version` → `/etc/os-release`, `SystemVersion.plist`, registry `CurrentVersion` |
| `os_revision` (≤ 100) | string? | Windows only: the update build revision (UBR), i.e. the cumulative update installed, so `os_build`.`os_revision` is the full OS build (26100.9974). `os_version.revision` → registry `CurrentVersion\UBR` (64-bit view) |
| `os_edition`, `os_installation_type` (≤ 100) | string? | Windows only: registry `CurrentVersion\EditionID` (Professional, Enterprise, ServerStandard…) and `InstallationType` (Client, Server, Server Core). Windows 11 24H2 and Server 2025 share build 26100 but get different updates |
| `os_platform` (≤ 100) | string? | Linux only: the distribution id. `os_version.platform` → `/etc/os-release` `ID` (ubuntu, debian, rocky…) |
| `kernel_version` (≤ 100) | string? | the running kernel: `kernel_info.version` → `uname -r`. Compared with the newest installed kernel package, it shows a pending reboot |
| `hardware_type` | `laptop`/`desktop`/`server`/`compute_instance`/`k8s_cluster`? | derived from model/vendor (MacBook → laptop; Linux on a cloud/VM vendor → compute_instance, else server); omitted otherwise |
| `hardware_vendor`, `hardware_model` (≤ 200) | string? | `system_info` |
| `mac_addresses` (≤ 64) | string[] | `interface_details.mac` → Go `net.Interfaces()`; all-zero/broadcast dropped |
| `ip_addresses` (≤ 128) | string[] | `interface_addresses.address` → Go `net.Interfaces()`; loopback, link-local, multicast dropped; zone ids stripped |
| `cloud_resource_id` (≤ 1024) | string? | cluster sensor only (see *Kubernetes*) |

Unknown optional fields are omitted, never sent empty.

## Credential storage

| OS | Where | Protection |
|---|---|---|
| Linux, containers, Kubernetes | `/var/lib/episki-sensor/credentials.json` (the chart: `/var/lib/episki-sensor/state/`, on a PVC or emptyDir) | file `0600`, dir `0700`, owned by the sensor's user; refused if group/world-readable, a symlink, or owned by someone else |
| macOS | `/Library/Application Support/episki-sensor/credentials.json` | same as Linux (root). The sensor runs as a launchd daemon, which has no login keychain; the System keychain needs cgo or `/usr/bin/security`, and v1 does neither (see README *Security model*). |
| Windows | `%ProgramData%\episki-sensor\credentials.dpapi` | directory and file owned by Administrators, DACL SYSTEM + Administrators only (protected, not inherited); a directory owned by another user or a junction is refused, as is a file anyone else may read or change; content encrypted with DPAPI (machine scope, fixed entropy) |

A saved deployment key (`enroll.json`, beside the credentials) has the same
protection on every OS. `EPISKI_SENSOR_STATE_DIR` moves all of it.

## Open server items

None at the moment: file collection (EAOS-318), posture results (EAOS-317)
and containers / Kubernetes (EAOS-320) are all specified above.

## Future: tasks (not in v1)

Remote actions on a host (remediation) are a possible future feature. If they
come, they will be off by default per host, approval-gated in episki, signed
by the server and verified by the sensor, and blockable by local policy that
the server cannot override. v1 contains no code for them: the only program the
sensor runs is osquery, in shell mode (`-S`), with a fixed argv (on macOS,
`run_as: console_user` queries run it behind the fixed system wrappers
`/bin/launchctl asuser` and `/usr/bin/sudo -n`).
