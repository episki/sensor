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
| screenlock | `SELECT * FROM screenlock;` | 1 h | darwin | screen lock (posture) |
| managed_policies | `SELECT * FROM managed_policies;` | 1 h | darwin | MDM-managed screen-lock and update settings (posture) |
| software_update_prefs | `SELECT * FROM preferences WHERE domain = 'com.apple.SoftwareUpdate';` | 1 h | darwin | automatic update settings (posture) |
| alf | `SELECT * FROM alf;` | 1 h | darwin | application firewall (posture) |
| windows_security_center | `SELECT * FROM windows_security_center;` | 1 h | windows | firewall / update health (posture) |
| windows_security_products | `SELECT * FROM windows_security_products;` | 1 h | windows | antivirus products and state (posture) |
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
