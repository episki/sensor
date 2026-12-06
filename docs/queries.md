# What the sensor runs

## The query pack

The server sends the pack in `GET /api/sensor/v1/config`; `episki-sensor
queries` prints exactly what this host has and whether each query runs here.
Today it is `episki-baseline`:

| name | query | every | platform | used for |
|---|---|---|---|---|
| system_info | `SELECT * FROM system_info;` | 1 h | all | hostname, hardware UUID, serial, model |
| os_version | `SELECT * FROM os_version;` | 1 h | all | OS name, version, build |
| interface_addresses | `SELECT * FROM interface_addresses;` | 1 h | all | IP addresses |
| interface_details | `SELECT * FROM interface_details;` | 1 h | all | MAC addresses |
| apps | `SELECT * FROM apps;` | 6 h | darwin | installed applications |
| programs | `SELECT * FROM programs;` | 6 h | windows | installed programs |
| deb_packages | `SELECT * FROM deb_packages;` | 6 h | linux | installed packages |
| rpm_packages | `SELECT * FROM rpm_packages;` | 6 h | linux | installed packages |
| kernel_info | `SELECT version FROM kernel_info;` | 1 h | linux | running kernel (a newer installed kernel means a pending reboot) |
| disk_encryption, disk_encryption_linux | `SELECT * FROM disk_encryption;` | 1 h | darwin; linux | FileVault / LUKS (posture) |
| mounts_linux | `SELECT * FROM mounts;` | 1 h | linux | which device holds `/` (posture) |
| mounts_darwin | `SELECT * FROM mounts;` | 1 h | darwin | which volume is mounted at `/System/Volumes/Data` (posture) |
| bitlocker_info | `SELECT * FROM bitlocker_info;` | 1 h | windows | BitLocker (posture) |
| screenlock | `SELECT * FROM screenlock;` | 1 h | darwin, **as the logged-in user** | screen lock: password required, grace period (posture) |
| screensaver_idle | `SELECT key, value, host FROM preferences WHERE domain = 'com.apple.screensaver';` | 1 h | darwin, **as the logged-in user** | seconds idle before the screen saver starts (posture) |
| display_sleep | `SELECT key, subkey, value FROM preferences WHERE domain = '/Library/Preferences/com.apple.PowerManagement';` | 1 h | darwin | minutes idle before the display sleeps, per power source (posture) |
| managed_policies | `SELECT * FROM managed_policies;` | 1 h | darwin | MDM-managed screen-lock and update settings (posture) |
| software_update_prefs | `SELECT * FROM preferences WHERE domain = 'com.apple.SoftwareUpdate';` | 1 h | darwin | automatic update settings (posture) |
| alf | `SELECT * FROM alf;` | 1 h | darwin | application firewall (posture) |
| windows_security_center | `SELECT * FROM windows_security_center;` | 1 h | windows | firewall / update health (posture) |
| windows_security_products | `SELECT * FROM windows_security_products;` | 1 h | windows | antivirus products and state (posture) |
| windows_posture_services | `SELECT name, start_type, status FROM services WHERE name IN ('MpsSvc', 'WinDefend', 'wuauserv');` | 1 h | windows | firewall, Defender and Windows Update service state, where Security Center is absent (posture) |
| windows_posture_registry | the [pinned registry query](#pinned-queries) | 1 h | windows | firewall, Defender real-time protection and Windows Update policy switches, where Security Center is absent (posture) |
| processes_windows | `SELECT name, path FROM processes;` | 1 h | windows | running AV / EDR where Security Center is absent (posture; names and paths only) |
| iptables | `SELECT * FROM iptables;` | 1 h | linux | firewall rules (posture) |
| processes, processes_linux | `SELECT name, path FROM processes;` | 1 h | darwin; linux | running AV / EDR (posture; names and paths only, never command lines) |
| xprotect_meta | `SELECT * FROM xprotect_meta;` | 6 h | darwin | built-in XProtect present (posture) |
| users, groups, user_groups | `SELECT * FROM users;` etc. | 1 h | all | local administrator accounts (posture) |
| docker_containers, docker_containers_darwin | `SELECT id, name, image, image_id, state, privileged, started_at FROM docker_containers;` | 1 h | linux; darwin | Docker containers (named columns: never `env_variables`) |
| docker_container_ports, docker_container_ports_darwin | `SELECT id, type, port, host_ip, host_port FROM docker_container_ports;` | 1 h | linux; darwin | ports each container publishes |

Before enrollment there is no server config, so the sensor runs four
compiled-in identity queries (the first four rows above) to give the server a
hardware UUID. They pass the same guard.

What leaves the host is what the check-in carries (the host facts, the
software list and the Docker container list) and, for posture, one result per check: its status, a sentence
of details and a few observed facts (a timeout, a count, product names, the
local administrator usernames), all described in [protocol.md](protocol.md).
The rows of posture queries never leave the host; `internal/posture` reduces
them to that result on the device.

## How queries run

One process per query: `<osquery> -S --json --disable_extensions=true "<sql>"`
(`-S` is osquery's shell mode; the packages bundle osquery's `osqueryd`
binary, which would otherwise start as a daemon), 60 s timeout (configurable),
32 MiB output cap, minimal environment, working directory and `$HOME` under
the state dir. osquery extensions are disabled, so only built-in tables exist.
osquery is looked for next to the sensor binary, then at the packages' bundled
copy, then in osquery's standard install locations, never on `$PATH`
([docs/packaging.md](packaging.md#bundled-osquery)). Whether found
or configured, it is refused unless only root (or the sensor's own user) can
change what the path names: on Unix the binary, every directory from `/` down
and every symlink followed must have a trusted owner and not be writable by
group or others (a sticky directory such as `/tmp` is allowed when the entry
taken from it has a trusted owner); on Windows the binary, the directory
holding it (DLLs load from there) and every directory above, along both the
configured and the reparse-resolved path, must be owned by SYSTEM,
Administrators or TrustedInstaller with no ACE letting anyone else replace
them. The resolved path is what runs. Without osqueryi the sensor still checks
in with native facts and `osquery_version: null`.

### Queries run as the logged-in user

A few macOS settings are readable only inside the logged-in user's session.
Run from the sensor's launchd daemon, osquery's `screenlock` table returns
nothing, and `preferences` reads root's defaults rather than the user's (the
screen saver's idle time is a per-user ByHost preference). The server marks
those queries `run_as: console_user`, and the sensor runs them as:

```
/bin/launchctl asuser <uid> /usr/bin/sudo -n -u #<uid> -- <osquery> -S --json --disable_extensions=true "<sql>"
```

- `<uid>` is the owner of `/dev/console`. Below 500 (root at the login
  window, Setup Assistant's `_mbsetupuser`) means nobody is logged in: the
  query is not run and counts as run with no rows, and a check that needs it
  reports `error`.
- `launchctl asuser` joins the user's login session, which `screenlock`
  needs; `sudo -n -u` then drops to the user, which `preferences` needs.
  Both are SIP-protected system binaries named by absolute path. `sudo`
  resolves the user's groups through Open Directory (directory accounts
  included) and never prompts (`-n`); root needs no password under the
  default sudoers.
- The same guard and binary check apply, and osquery's output comes back to
  the sensor over a pipe: the user cannot hand the sensor a result.
- The chain runs in its own process group, which a timeout kills whole.
- `run_as` only ever lowers privilege. Any other value, or `console_user`
  off macOS, refuses the query rather than running it as the sensor.

## The local guard (default deny)

Every query, from the server or built in, passes `internal/sqlguard` first.
The guard is compiled in and changes only through a reviewed release. A query
is refused unless:

- it is a single statement starting with `SELECT` or `WITH` (no leading
  comment, so it can never look like an osqueryi flag);
- it contains no write or control keyword (`INSERT`, `UPDATE`, `DELETE`,
  `REPLACE INTO`, `CREATE`, `DROP`, `ALTER`, `ATTACH`, `DETACH`, `PRAGMA`,
  `VACUUM`, transactions…), no bound parameters, and no `load_extension`,
  `readfile` or `writefile`;
- it names no denied table anywhere: `FROM`, `JOIN`, subqueries, CTEs, quoted
  (`"file"`, `` `file` ``, `[file]`, `'file'` in table position),
  schema-qualified (`main.file`), any casing, with comments between tokens.

Denied tables:

- **network egress:** `curl`, `curl_certificate`, `prometheus_metrics`,
  `ec2_instance_metadata`, `ec2_instance_tags`, `azure_instance_metadata`,
  `azure_instance_tags`
- **arbitrary file content / paths:** `file`, `hash`, `magic`, `yara`,
  `augeas`, `plist`, `extended_attributes`, `carves`, `carve`, `registry`
  (except the one [pinned query](#pinned-queries))
- **secrets and credentials:** `keychain_items`, `keychain_acls`,
  `process_envs`, `docker_container_envs`, `shell_history`,
  `authorized_keys`, `user_ssh_keys`, `known_hosts`, `ssh_configs`,
  `kernel_keys`, `shadow`, `process_memory_map`
- **log contents:** `unified_log`, `asl`, `windows_eventlog`, `syslog`
- **families:** `*_events` (process, file, socket, PowerShell… event
  tables), `*_envs`, `*history*` (browser and shell history), `*cookies*`,
  `*password*`, `*credential*`, `*secret*`, `pragma_*`, `sqlite_*`

Denied columns: `env_variables` anywhere (`docker_containers` carries each
container's environment in it), and `*` in any query that names
`docker_containers`, which must list its columns. `count(*)` is refused there
too; the match is coarse on purpose.

`authorized_keys` is denied outright in v1: the table returns key material,
and "metadata only" cannot be enforced at the table level. A metadata-only
view would be a separate, reviewed addition.

The match is deliberately coarse: an identifier equal to a denied table name
refuses the query even when it is a column alias. A false positive costs one
query; a false negative could cost the host's secrets.

### Pinned queries

One query may name a denied table: its whole text is compiled into the guard
(`internal/sqlguard/pinned.go`), and the server's query runs only when it
equals that text byte for byte. A different path, an extra path, a pattern,
other columns, a second statement, even other spacing makes it an ordinary
query again, and the guard refuses it for naming `registry`. So the server
can read these values and no other part of the registry.

`windows_posture_registry` reads twelve machine-wide DWORD switches, for the
Windows posture checks where Windows Security Center does not exist
(Windows Server). No user hive, no secret, no wildcard:

| Value under `HKEY_LOCAL_MACHINE\` | Used for |
|---|---|
| `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{DomainProfile,StandardProfile,PublicProfile}\EnableFirewall` | each firewall profile on or off |
| `SOFTWARE\Policies\Microsoft\WindowsFirewall\{DomainProfile,PrivateProfile,PublicProfile}\EnableFirewall` | the same, set by Group Policy (wins over the local value) |
| `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring` | Defender real-time protection off |
| `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring` | the same, by Group Policy |
| `SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware` | Defender turned off by Group Policy |
| `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\{NoAutoUpdate,AUOptions,UseWUServer}` | automatic updates off, notify-only, or managed by WSUS |

`episki-sensor queries` prints the exact text.
