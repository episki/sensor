# Collecting local files

episki admins can ask a sensor to collect configuration files as evidence:
`/etc/ntp.conf` for time synchronisation, `sshd_config` for remote access,
`C:\Windows\System32\drivers\etc\hosts`. The admin writes a **collection
profile** in episki (an OS, allow patterns, deny patterns, a schedule); the
sensor receives it in `GET /config` and does the reading. This page is what
the sensor will and will not read, and how a host owner narrows it further.

Collection is **default deny**: nothing is read unless it matches an allow
pattern, and a deny in any layer always wins. The spec below is shared with
episki core (`shared/utils/collectionPolicy.ts`); both implementations run the
same golden vectors (`internal/collect/testdata/collection_policy_vectors.json`,
a byte-identical copy of core's `tests/fixtures/collectionPolicyVectors.json`).

## Three layers

A file is read only when it matches a **profile allow**, passes the **host
allow** (when the host has one), and matches **no deny in any layer**.

1. **Hard deny** — compiled into the sensor; nothing on the server or the host
   can lift it. Shadow and account databases, SSH and private keys
   (`**/.ssh/**`, `*.pem`, `*.key`, …), cloud and package-manager credentials,
   keychains and credential stores (DPAPI, Credential Manager, the SAM /
   SECURITY / SYSTEM hives), browser profiles, `.env` files, shell history,
   `/proc`, `/sys`, `/dev`. The full list is `HardDeny` in
   [internal/collect/spec.go](../internal/collect/spec.go). The sensor's own
   files are hard-denied too, wherever they are configured: its state
   directory (credentials, their rotation temp files, state, cached server
   config, logs, a saved deployment key) and its config file, as configured
   and with symlinks resolved; and, anywhere, any file named
   `com.episki.sensor.plist` (the managed preferences an MDM profile writes,
   which can hold a deployment key) or `episki-sensor.json` (the key file
   placed next to the macOS installer).
2. **Host policy** (optional) — a file the host's owner pins locally. It can
   only **narrow**: its `allow` intersects the profile's, its `deny` is added.
3. **Profile** — the admin's allow and deny patterns.

## Paths

Paths are absolute: `/…` on Linux and macOS, `X:\…` (or `X:/…`) on Windows.
UNC and device paths (`\\server\share`, `\\?\C:\…`) and anything relative are
refused. Before matching, `\` becomes `/` on Windows, the drive letter is
upper-cased, and `.`, `..` and empty segments are resolved.

Each file is then resolved to its **real path** (symlinks followed). Deny is
checked against the path as found **and** the real path; allow against the
real path only. So `/etc/x.conf → /etc/shadow` is skipped (hard deny), and a
link out of the allowlist is skipped too ("resolves outside the profile
allowlist"). On macOS `/etc`, `/var` and `/tmp` live under `/private`; both
spellings are tried.

## Patterns

- `*` matches any run of characters within one path segment (a leading dot
  included). Everything else is literal: there is no `?`, `[…]` or `{…}`.
- `**` is a whole segment and matches zero or more segments. In an allow
  pattern it spans at most **8** segments; in a deny pattern it is unbounded.
- An allow pattern is absolute and starts with a named directory (`/etc/…`,
  `C:\ProgramData\…`; never `/**` or `/*/x`). A deny pattern is absolute or
  starts with `**/` (anywhere).
- Deny matching ignores case on every OS. Allow matching ignores case on
  Windows and macOS, and is exact on Linux.

## Limits

- At most **256** files per profile run, chosen in sorted path order; the rest
  are skipped as `file_cap`.
- At most **1 MiB** per file (`too_large`), text only (a NUL byte is
  `not_text`), regular files only (`not_regular`).
- The walk examines at most 50 000 directory entries per run (`walk_cap`),
  and stops reading a directory as soon as it passes what is left.
- A profile or host policy list holds at most **100** patterns; a longer one
  is invalid.
- One cycle spends at most 5 minutes collecting. When that is used up, the run
  in progress stops filing (the rest of its files are skipped as
  `upload_failed`, and the run is still reported) and further due profiles
  wait for the next cycle. Three upload failures in a row stop a run too.
- A symlinked directory is followed only when the pattern names it literally
  (macOS's `/etc` is one); one reached through `*` or `**` is never descended.
- Files are opened read-only, from exactly the real path that was decided on
  (a symlink at any component fails the open), without blocking on a FIFO,
  and must be the same regular file the path resolved to. The sensor runs no
  commands and writes nothing.

## What is sent

For each collected file: its name, size, SHA-256, its path and real path, and
the bytes, uploaded straight to episki's storage through a signed URL (the
server re-hashes them). When the bytes are unchanged since the last run,
nothing is uploaded and episki only records that the file was verified again.
Each run then reports what it collected and **every file it skipped, with the
reason** (for example `host_deny: /etc/ssh/ssh_host_rsa_key.pub`). See
[protocol.md](protocol.md#post-apisensorv1filesprepare-the-upload-post-filescomplete).

## The host policy file

| OS | Path |
|---|---|
| Linux, macOS | `/etc/episki/sensor-policy.yaml` |
| Windows | `%ProgramData%\episki\sensor-policy.yaml` |

```yaml
# Pinned by the host owner. episki cannot change or override this file.
version: 1
collection:
  enabled: true          # false: collect nothing on this host
  allow:                 # absent: no narrowing. [] : nothing at all
    - /etc/ntp.conf
    - /etc/chrony/*.conf
  deny:
    - /etc/ssh/ssh_host_*
```

The format is a strict subset of YAML (JSON is accepted too): only `version:
1` and the `collection` keys above, block lists of scalars or `[]`, comments.
Quote any value YAML would read as something else, including patterns that
start with `*`: `- "**/sshd_config"`. In double quotes a backslash is written
`\\` (`"C:\\Windows\\System32\\drivers\\etc\\hosts"`); single quotes take it
as is. Host patterns follow the deny-pattern rules (absolute or `**/`).

**It fails closed.** If the file exists but cannot be read or parsed, has an
unknown key, a tab, an invalid pattern, a `null` where a list or boolean
belongs, is a symlink, or (on Linux and macOS) is not owned by root, is group-
or world-writable, or sits below a directory someone other than root could
change, the sensor collects **nothing** and reports `host_policy_invalid`
until it is fixed. A *missing* policy counts as "no policy" only when no one
but root could have removed it: its nearest existing directory and every one
above must pass the same check. On Windows the same rules are read from
owners and ACLs: the file and every directory from its own up to the drive
root must not be reparse points (junctions, symlinks) and must be owned by
SYSTEM, Administrators or TrustedInstaller; nobody else may write, delete or
change the permissions of the file, or delete, rename or re-ACL an entry of
any of those directories. Creating new entries is allowed, as `%ProgramData%`
allows it by default; a policy someone else created fails the owner check. A
missing policy counts as "no policy" only when its nearest existing directory
passes. The file is re-read on
every run, so an edit takes effect on the next one. `episki-sensor status`
shows each profile's last run and the host policy state (`none`, `applied`,
`invalid`, `disabled`).

## Skip reasons

| reason | meaning |
|---|---|
| `invalid_path` | not an absolute path |
| `host_policy_invalid` | the host policy cannot be read or trusted (nothing collected) |
| `host_disabled` | the host policy turned collection off |
| `invalid_profile` | the profile has an invalid pattern (nothing collected) |
| `hard_deny` | matched the compiled-in hard deny |
| `host_deny` | matched the host policy's deny |
| `profile_deny` | matched the profile's deny |
| `not_allowed` | its real path is outside the profile's allowlist |
| `host_not_allowed` | outside the host policy's allowlist |
| `not_regular` | not a regular file |
| `not_text` | contains a NUL byte |
| `too_large` | over 1 MiB |
| `unreadable` | could not be resolved or read |
| `file_cap` | past the per-run file limit |
| `walk_cap` | the search stopped at its limit |
| `upload_failed` | prepare, upload or complete failed |
