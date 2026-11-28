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
- Responses larger than 4 MiB are refused by the client.

## Credentials

| Credential | Shape | Issued by | Used for |
|---|---|---|---|
| Enrollment token | `epe_` + 43 base64url chars | an episki admin (Assets > Sensors) | `POST /enroll` body only |
| Sensor secret | `eps_` + 43 base64url chars | the server, once, in the `/enroll` response; afterwards the sensor generates each replacement itself (`/rotate` `next_secret`) | `Authorization: Bearer eps_…` on every other route |

The server stores only the SHA-256 of each. The sensor never logs either; any
`eps_…` / `epe_…` string in a log line or error is replaced with
`eps_[REDACTED]` (`internal/redact`).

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
| 409 | `sensor_rotate_requires_current_secret` | `/rotate` authenticated by the previous secret naming a `next_secret` that is not the current one, or a concurrent rotation won | discard the pending secret, log, retry rotation in an hour |
| 413 | `sensor_payload_too_large` | check-in body over 4 MiB | resend this check-in **without** `software` (heartbeat); try the snapshot again when the software queries next run |
| 429 | – | enroll rate limit (20/min per IP) | enroll retries with backoff |
| 501 | `sensor_results_not_implemented` | `/results` on a server from before EAOS-317 | stop sending results; try again after the server's `policy_version` changes |
| 5xx / network | – | – | exponential backoff with jitter (10 s doubling to 30 min) |

## Routes

### `POST /api/sensor/v1/enroll`

No `Authorization`. The token is the credential.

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
  "collection_profiles": [],
  "policy_version": "episki-baseline-<16 hex>"
}
```

- `platform` is `darwin`, `linux`, `windows` or `all`.
- `interval` is seconds between runs of that query (the sensor floors it at 60).
- `policy_version` is a digest of the whole config. The sensor caches the
  config and refetches only when a check-in response carries a different
  `policy_version`.
- `collection_profiles` is always `[]` until file collection ships
  (EAOS-318). A non-empty list is logged and ignored (default deny).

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
  characters; `installed_at` RFC 3339 with offset. The whole body ≤ 4 MiB.

Response `200`:

```json
{ "ok": true, "asset_id": "uuid", "software_count": 412,
  "next_checkin_seconds": 900, "policy_version": "episki-baseline-…" }
```

`software_count` is `null` for a heartbeat. The next check-in is scheduled
after `next_checkin_seconds` (±10 % jitter, floored at 60 s, capped at 24 h;
a local `checkin_interval_seconds` may lengthen but never shorten it).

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
| `screen_lock` | `managed_policies` + `screenlock` (MDM profile: password required, idle time + delay as `timeout_seconds`) | na | na |
| `antivirus` | `processes` + `xprotect_meta` (a known AV/EDR process, or XProtect as built-in) | `windows_security_products` (an antivirus product On) | `processes_linux` (a known AV/EDR process) |
| `password_manager` | `apps` (exact bundle id, or app name) | `programs` (product name, alone or followed by a version) | `deb_packages` + `rpm_packages` (exact package name) |
| `os_updates` | `managed_policies` + `software_update_prefs` (automatic check and security updates on) | `windows_security_center` (`autoupdate` Good) | na |
| `firewall` | `alf` (global_state 1 or 2) | `windows_security_center` (`firewall` Good) | `iptables` (INPUT drops by default, or traffic reaches an unconditional DROP / REJECT before any unconditional ACCEPT, following jumps; LOG, NFLOG and conditional rules do not count; an unreadable verdict such as NFQUEUE is `error`) |
| `local_admins` | `users` + `groups` + `user_groups` (members of admin, minus root and `_` service accounts) | same (Administrators, minus the built-in RID 500 account) | same (sudo / wheel / admin, minus root) |
| `os_supported` | decided by the server from its end-of-life data; the sensor never reports it | | |

### `POST /api/sensor/v1/files/prepare` and `/files/complete` (not used in v1)

Two-step upload of a small text file (≤ 1 MiB, `text/plain`, `text/csv`,
`text/markdown`) collected on the device: `prepare {name, mime_type,
size_bytes, checksum}` → `{artifact_id, storage_path, upload_token,
content_type}`; the bytes go to Storage directly; `complete {artifact_id,
name, mime_type, checksum, description?}` → `{ok, artifact_id, evidence_id}`.

v1 ships **no client for these routes**: nothing schedules a collection
(`collection_profiles` is always empty), so the code would be dead, and
`prepare` does not return its `upload_url` yet (see *Open server items*).
File collection arrives with EAOS-318, behind a compiled-in
allowlist.

## HostFacts

| Field | Type | Source (osquery → native fallback) |
|---|---|---|
| `hostname` (required, ≤ 255) | string | `system_info.hostname` → `os.Hostname()` |
| `hardware_uuid` (required, ≤ 128) | string | `system_info.uuid` → Linux `/sys/class/dmi/id/product_uuid`, `/etc/machine-id`; Windows `MachineGuid`; else the id stored at enrollment (a random `episki-sensor-<hex>` minted when nothing else exists, e.g. macOS without osquery) |
| `serial_number` | string? | `system_info.hardware_serial` (placeholders like "To be filled by O.E.M." dropped) |
| `os_family` | `macos`/`windows`/`linux`/`other` | Go's `runtime.GOOS` |
| `os_name`, `os_version`, `os_build` (≤ 100) | string? | `os_version` → `/etc/os-release`, `SystemVersion.plist`, registry `CurrentVersion` |
| `hardware_type` | `laptop`/`desktop`/`server`/`compute_instance`? | derived from model/vendor (MacBook → laptop; Linux on a cloud/VM vendor → compute_instance, else server); omitted otherwise |
| `hardware_vendor`, `hardware_model` (≤ 200) | string? | `system_info` |
| `mac_addresses` (≤ 64) | string[] | `interface_details.mac` → Go `net.Interfaces()`; all-zero/broadcast dropped |
| `ip_addresses` (≤ 128) | string[] | `interface_addresses.address` → Go `net.Interfaces()`; loopback, link-local, multicast dropped; zone ids stripped |

Unknown optional fields are omitted, never sent empty.

## Credential storage

| OS | Where | Protection |
|---|---|---|
| Linux, containers | `/var/lib/episki-sensor/credentials.json` | file `0600`, dir `0700`, owned by the sensor's user; refused if group/world-readable, a symlink, or owned by someone else |
| macOS | `/Library/Application Support/episki-sensor/credentials.json` | same as Linux (root). The sensor runs as a launchd daemon, which has no login keychain; the System keychain needs cgo or `/usr/bin/security`, and v1 does neither (see README *Security model*). |
| Windows | `%ProgramData%\episki-sensor\credentials.dpapi` | directory and file owned by Administrators, DACL SYSTEM + Administrators only (protected, not inherited); a directory owned by another user or a junction is refused, as is a file anyone else may read or change; content encrypted with DPAPI (machine scope, fixed entropy) |

`EPISKI_SENSOR_STATE_DIR` moves all of it.

## Open server items

1. **`files/prepare` upload URL.** The server will return `upload_url` (the
   signed Storage URL) from `files/prepare`; the sensor's files client
   (EAOS-318) will PUT the bytes there.

## Future: tasks (not in v1)

Remote actions on a host (remediation) are a possible future feature. If they
come, they will be off by default per host, approval-gated in episki, signed
by the server and verified by the sensor, and blockable by local policy that
the server cannot override. v1 contains no code for them: the only process the
sensor starts is `osqueryi`, with a fixed argv.
