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
| Sensor secret | `eps_` + 43 base64url chars | the server, once, in `/enroll` and `/rotate` responses | `Authorization: Bearer eps_…` on every other route |

The server stores only the SHA-256 of each. The sensor never logs either; any
`eps_…` / `epe_…` string in a log line or error is replaced with
`eps_[REDACTED]` (`internal/redact`).

**Rotation grace.** After `POST /rotate`, the secret that authenticated the
rotation becomes the *previous* secret and keeps authenticating every route
except `/rotate` for 10 minutes. Only the *current* secret may rotate.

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
| 401 | – | missing, malformed, unknown, revoked or expired credential; token unknown/expired/revoked/used up. Deliberately the same for every cause. | try the previous secret if inside its grace window; else mark "credentials rejected", log "re-enroll", retry hourly, reload credentials from disk each time |
| 404 | – | route absent, **or** the `asset-inventory` feature is off for this sensor's workspace | log, retry hourly |
| 409 | `sensor_rotate_requires_current_secret` | `/rotate` with the previous secret, or a concurrent rotation won | log; do not retry rotation for an hour |
| 413 | `sensor_payload_too_large` | check-in body over 4 MiB | resend this check-in **without** `software` (heartbeat); try the snapshot again when the software queries next run |
| 429 | – | enroll rate limit (20/min per IP) | enroll retries with backoff |
| 501 | `sensor_results_not_implemented` | `/results` until EAOS-317 | the sensor does not call `/results` in v1 |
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

Body `{}`. Must be authenticated with the **current** secret.

```json
{ "secret": "eps_…", "rotated_at": "RFC 3339",
  "previous_valid_until": "RFC 3339 (rotated_at + 10 min)" }
```

Sensor procedure (default every 7 days, `rotate_interval_hours`):

1. Call `/rotate` with the current secret.
2. Store `{secret: new, previous_secret: old, previous_valid_until}`
   atomically (temp file, fsync, rename).
3. Use the new secret for the next request. On its first success, drop the
   previous secret and store again. If the new secret is rejected but the
   previous one still works, revert to the previous one.
4. If storing fails, keep the new secret in memory, keep working, and retry
   the store every cycle.

### `POST /api/sensor/v1/results` (not used in v1)

```json
{ "results": [ { "check_id": "disk.encryption", "status": "pass|fail|na",
                 "details": "…", "observed_at": "RFC 3339" } ],
  "policy_version": "…" }
```

Answers `501 sensor_results_not_implemented` until EAOS-317. The sensor does
not call it; posture queries in the pack run and only their row counts are
kept locally.

### `POST /api/sensor/v1/files/prepare` and `/files/complete` (not used in v1)

Two-step upload of a small text file (≤ 1 MiB, `text/plain`, `text/csv`,
`text/markdown`) collected on the device: `prepare {name, mime_type,
size_bytes, checksum}` → `{artifact_id, storage_path, upload_token,
content_type}`; the bytes go to Storage directly; `complete {artifact_id,
name, mime_type, checksum, description?}` → `{ok, artifact_id, evidence_id}`.

v1 ships **no client for these routes**: nothing schedules a collection
(`collection_profiles` is always empty), so the code would be dead, and
`prepare` does not yet return a URL the sensor can upload to (see *Known
server issues*). File collection arrives with EAOS-318, behind a compiled-in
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
| Windows | `%ProgramData%\episki-sensor\credentials.dpapi` | directory DACL: SYSTEM + Administrators only (protected, not inherited); content encrypted with DPAPI (machine scope, fixed entropy) |

`EPISKI_SENSOR_STATE_DIR` moves all of it.

## Known server issues (episki/core #1066)

1. **A lost `/rotate` response locks the sensor out.** The server mints the
   new secret and returns it once. If the response is lost after the server
   committed, the sensor still holds only the old secret, which is now the
   *previous* one: `/rotate` with it answers 409, and it stops authenticating
   10 minutes later, so the sensor needs re-enrollment. Suggested fix: let the
   sensor propose the next secret (`{ "next_secret_hash": "<sha256>" }`, the
   sensor persists the plaintext as *pending* before calling), making a retry
   with either secret safe. The sensor rotates rarely (7 days) to keep this
   rare until then.
2. **`files/prepare` returns no upload URL.** It returns `upload_token` and
   `storage_path` but not `signedUrl`, and the sensor does not (and should
   not) know the Storage origin. Return the signed upload URL.
3. **No mapping from pack queries to `results.check_id`.** Defined with
   EAOS-317.

## Future: tasks (not in v1)

Remote actions on a host (remediation) are a possible future feature. If they
come, they will be off by default per host, approval-gated in episki, signed
by the server and verified by the sensor, and blockable by local policy that
the server cannot override. v1 contains no code for them: the only process the
sensor starts is `osqueryi`, with a fixed argv.
