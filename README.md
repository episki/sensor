# episki sensor

`episki-sensor` is episki's open-source endpoint program. It reports a
device's **inventory** (hardware identity, OS, network addresses, installed
software) to your episki workspace, using [osquery](https://osquery.io)
read-only underneath. It is Apache-2.0 so you can read every line of what you
install on your fleet.

## The transparency promise

- **Read-only.** The only program the sensor ever runs is osquery, in shell
  mode with a fixed argument list, to run a `SELECT`. Every package bundles a
  pinned, checksum-verified osquery, so there is nothing else to install. It
  executes no commands, scripts or updates, and opens no listening port. On
  macOS, the two queries macOS answers only inside a user's session (screen
  lock, screen-saver idle time) run osquery as the logged-in user, through
  the system's own `/bin/launchctl asuser` and `/usr/bin/sudo -n`: less
  privilege, never more ([queries.md](docs/queries.md)).
- **Files only under a default-deny allowlist.** When an episki admin asks for
  configuration files as evidence, the sensor reads only what a profile
  allows, never anything on its compiled-in hard deny (keys, shadow files,
  keychains, browser profiles, `.env`, registry hives), and never more than
  your own host policy file allows ([docs/collection.md](docs/collection.md)).
- **You can see every query.** `episki-sensor queries` prints the exact pack
  this host runs, which ones it refused, and the denylist. The pack is
  documented in [docs/queries.md](docs/queries.md).
- **The host has a veto.** A compiled-in guard refuses any query that touches
  file contents, secrets, shell or browser history, process environments, or
  makes network requests, or that is anything but a single `SELECT`, whatever
  the server sends ([docs/queries.md](docs/queries.md#the-local-guard-default-deny)).
- **What it sends** is listed field by field in
  [docs/protocol.md](docs/protocol.md#hostfacts): host facts, the installed
  software list and posture results, to the one episki origin you enrolled with, over HTTPS.
- **In Kubernetes, read-only and never Secrets.** `episki-sensor k8s` reads
  the cluster through a ClusterRole that grants only get / list / watch on
  the objects it reports, never Secrets or ConfigMaps, and a test fails the
  build if that ever changes ([packaging/helm](packaging/helm/episki-sensor/README.md)).
- **No remote actions.** Remediation, if it ever ships, will be off by
  default, approval-gated, signed, and blockable by local policy
  ([docs/protocol.md](docs/protocol.md#future-tasks-not-in-v1)).

## What it collects

| Data | From | Sent |
|---|---|---|
| hostname, hardware UUID, serial, vendor, model | `system_info` | every check-in (15 min) |
| OS name, version, build | `os_version` | every check-in |
| IP and MAC addresses (loopback / link-local dropped) | `interface_addresses`, `interface_details` | every check-in |
| installed software: name, version, publisher, install date | `apps` (macOS), `programs` (Windows), `deb_packages` / `rpm_packages` (Linux) | every 6 h |
| sensor and osquery versions | the binaries | every check-in |
| configuration files a collection profile names (text, ≤ 1 MiB each) | the file, read-only, under the hard deny and your host policy | on the profile's schedule; unchanged files are not re-sent |
| posture results (status, details, facts such as a timeout or an admin count) | the posture queries, evaluated on the host | hourly |
| Docker containers: id, name, image, state, privileged, start time, published ports (never their environment) | `docker_containers`, `docker_container_ports` (Linux, macOS), only when a Docker daemon answers | hourly |

It also reports **posture**: disk encryption, screen lock, antivirus / EDR,
password manager, automatic OS updates, firewall and local administrator
accounts, each as one result (pass, fail, not applicable, or error) with a
sentence of details and a few observed facts, every hour. The query rows stay
on the host. Which checks run on which OS, and exactly what each reads, is in
[docs/protocol.md](docs/protocol.md#posture-checks).

## Install

Every package includes osquery; there is nothing else to install. Download
from [Releases](https://github.com/episki/sensor/releases) (the latest
release's files are always at
`https://github.com/episki/sensor/releases/latest/download/<name>`) and verify
against `checksums.txt`. Each file it lists also has a GitHub build
attestation (`gh attestation verify <file> --repo episki/sensor`), and
`checksums.txt` has a Sigstore signature; see
[Verify a download](docs/packaging.md#verify-a-download). To push the sensor
to many devices with Intune, SCCM, BigFix, Group Policy, Jamf or another MDM,
see [docs/deployment.md](docs/deployment.md).

**Windows:** run `episki-sensor-windows-x64.msi` (or `-arm64.msi`). It installs
`episki-sensor.exe` and the bundled `osqueryi.exe` under
`%ProgramFiles%\episki-sensor` and the `episki-sensor` service. Unattended:
`msiexec /i episki-sensor-windows-x64.msi /qn DEPLOYMENT_KEY=epd_…`.

**macOS:** open `episki-sensor-macos.pkg`. It installs
`/opt/episki-sensor/bin/episki-sensor`, osquery's own signed `osquery.app`
under `/opt/episki-sensor/lib/`, and a launchd daemon (`com.episki.sensor`).
`episki-sensor-macos-uninstall.pkg` removes it.

**macOS or Linux, one line:**

```sh
curl -fsSL https://github.com/episki/sensor/releases/latest/download/install.sh | sudo EPISKI_DEPLOYMENT_KEY=epd_… sh
```

**Linux** (deb/rpm, systemd), by hand:

```sh
sudo apt install ./episki-sensor-linux-amd64.deb   # or: sudo dnf install ./episki-sensor-linux-amd64.rpm
```

The package installs its own pinned osquery at
`/opt/episki-sensor/lib/osqueryd` (see [docs/packaging.md](docs/packaging.md#bundled-osquery)).

**Docker:** `ghcr.io/episki/sensor:<version>` (distroless, non-root). Run as
`run` it reports the container's own facts; for a host's inventory install the
package on the host. The same image runs the Kubernetes collector.

**Kubernetes:** one sensor per cluster, from the Helm chart in
[`packaging/helm/episki-sensor`](packaging/helm/episki-sensor/README.md). It
runs `episki-sensor k8s` as a single-replica Deployment with a read-only
ServiceAccount and reports the cluster (version, platform, a security
summary), its nodes and its workloads (images, replicas, service account,
privileged / host network / host PID / host IPC). The cluster becomes one
asset in episki, its nodes and workloads its children.

```sh
kubectl -n episki create secret generic episki-enrollment --from-file=token=./token
helm install episki-sensor ./packaging/helm/episki-sensor -n episki \
  --set episki.url=https://<your episki origin> --set cluster.name=prod \
  --set enrollment.existingSecret=episki-enrollment
```

## Enroll

**On your own device:** open the installer. When it finishes, episki opens in
your browser; sign in, check it is your computer, and click **Approve**. The
device is enrolled and listed as yours. Without a browser (a server, an SSH
session), run `sudo episki-sensor activate`: it prints a link and a code to
approve from any browser, and waits.

**Across a fleet:** a sensor with no credentials **enrolls itself** as soon
as it finds a deployment key, so a package pushed with a key needs no further
step. In
episki, open **Assets > Sensors > Deploy** and create a **deployment key**
(`epd_…`: long-lived, revocable, for any number of devices). Then give it to
the device in one of these ways (the first one found wins):

| How | Typical use |
|---|---|
| macOS configuration profile: preference domain `com.episki.sensor`, keys `DeploymentKey` (and `Server` if not `https://app.episki.com`) | Jamf, Kandji, Intune, Mosyle, any MDM |
| Windows registry `HKLM\SOFTWARE\Policies\episki\Sensor` (Group Policy, Intune), or `HKLM\SOFTWARE\episki\Sensor`; values `DeploymentKey`, `Server` | GPO, Intune, SCCM, BigFix |
| `echo 'epd_…' \| sudo episki-sensor set-deployment-key` (saves `<state dir>/enroll.json`, root only) | scripts, RMM tools, by hand |
| Linux packages: `sudo EPISKI_DEPLOYMENT_KEY=epd_… apt install ./episki-sensor….deb` | Ansible, cloud-init, BigFix |
| macOS pkg: an `episki-sensor.json` (`{"deployment_key": "epd_…"}`, root-owned, `0600`, in a root-only folder) next to the pkg when it is installed | scripts, Munki |

[docs/deployment.md](docs/deployment.md) has the step-by-step for each
management tool. The service enrolls within a minute of finding a key; a key
episki refuses (revoked, expired) is retried hourly, and a replaced key is
picked up on the next try. Installers default to `https://app.episki.com`.

To enroll by hand instead, with a deployment key or a one-off enrollment
token (`epe_…`):

```sh
echo 'epd_…' > /tmp/key && chmod 600 /tmp/key
sudo episki-sensor enroll --token-file /tmp/key     # --server https://… for another episki
rm /tmp/key
```

(`--token epd_…` also works, but command lines are visible to other users.
`EPISKI_SENSOR_ENROLL_TOKEN` is the third option.) The service picks the
credentials up within a minute.

```sh
sudo episki-sensor status     # enrollment, last check-in, osquery, errors
sudo episki-sensor queries    # the exact queries in use, and the denylist
episki-sensor version
```

## Uninstall

```sh
sudo episki-sensor uninstall-credentials   # deletes this sensor's secret and saved deployment key
```

then remove the package (Linux: `apt purge episki-sensor` / `dnf remove
episki-sensor`; macOS: install `episki-sensor-macos-uninstall.pkg`, or `sudo sh
macos/uninstall.sh` from the release archive; Windows: uninstall "episki sensor"
from Settings, or `msiexec /x episki-sensor-windows-x64.msi /qn PURGE=1`, where
`PURGE=1` also deletes the credentials and saved key) and revoke the sensor in
episki under **Assets > Sensors**.

A key delivered by MDM or Group Policy is not the device's to delete: remove
the profile or policy too, or the sensor enrolls itself again if reinstalled.

## Configuration

Optional JSON file (unknown keys are rejected). Because it can name the
osqueryi binary and the state directory, the sensor refuses to start with a
config file that someone other than an administrator could have written: on
Linux and macOS the file and every directory above it must be owned by root
(or the sensor's user) and not be group- or world-writable; on Windows it
must be owned by SYSTEM or Administrators, writable by no one else, and not
a symlink or junction.

| OS | Path |
|---|---|
| Linux | `/etc/episki-sensor/config.json` |
| macOS | `/Library/Application Support/episki-sensor/config.json` |
| Windows | `%ProgramData%\episki-sensor\config.json` |

```json
{
  "server": "https://app.example.com",
  "log_level": "info",
  "log_format": "json",
  "osqueryi_path": "/usr/bin/osqueryi",
  "checkin_interval_seconds": 3600,
  "rotate_interval_hours": 24,
  "query_timeout_seconds": 60,
  "state_dir": "/var/lib/episki-sensor"
}
```

Each key has an environment override: `EPISKI_SENSOR_SERVER`,
`EPISKI_SENSOR_LOG_LEVEL`, `EPISKI_SENSOR_LOG_FORMAT`, `EPISKI_SENSOR_OSQUERYI`,
`EPISKI_SENSOR_CHECKIN_INTERVAL`, `EPISKI_SENSOR_ROTATE_INTERVAL_HOURS`,
`EPISKI_SENSOR_QUERY_TIMEOUT`, `EPISKI_SENSOR_STATE_DIR`, plus
`EPISKI_SENSOR_CONFIG` for the file itself.

`checkin_interval_seconds` can only **lengthen** the server's interval (for
metered links); a value shorter than the server's is ignored. Nothing in the
local config can add queries or relax the guard.

## Security model

- The sensor authenticates with a per-device secret (`eps_…`) issued at
  enrollment and rotated every 24 hours; the server stores only its hash.
  The sensor generates each replacement itself and saves it before asking the
  server to switch, so a rotation interrupted at any point (lost response,
  crash, restart) is finished on the next cycle instead of locking it out.
  Revoking the sensor in episki stops it at the next check-in.
- Credentials are stored per OS as described in
  [docs/protocol.md](docs/protocol.md#credential-storage): a root-only `0600`
  file on Linux and macOS, a SYSTEM/Administrators-only, DPAPI-encrypted file
  on Windows. macOS Keychain was considered: a launchd daemon has no login
  keychain, and the System keychain needs cgo or shelling out to
  `/usr/bin/security`, both of which v1 avoids.
- Logs never contain secrets, tokens or keys (`eps_…`, `epe_…`, `epd_…`
  and `epc_…` are redacted).
- A deployment key can only enroll a device into its workspace; it reads
  nothing. Delivered by MDM or Group Policy it is readable by local users of
  the device (macOS makes managed preferences world-readable, and the
  Policies registry key is readable by Users), so a local user could enroll
  another device, or re-enroll this one under its hardware UUID, which
  replaces the sensor on that asset. That is the same trust episki places in
  any enrollment token, for longer: rotate a key by creating a new one,
  pushing it, then revoking the old one, and watch its use count and the
  devices it enrolled under **Assets > Sensors**. Keys saved with
  `set-deployment-key` or by the installers are readable by root only.
- Offline or failing, the sensor backs off with jitter and keeps running; it
  never crash-loops.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Building

Go 1.25+:

```sh
make test     # go vet, staticcheck, go test -race
make build    # ./bin/episki-sensor
make cross    # linux/darwin/windows × amd64/arm64
```

Packaging status per platform: [docs/packaging.md](docs/packaging.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
