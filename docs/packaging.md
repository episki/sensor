# Packaging status

| Platform | Artifact | Status |
|---|---|---|
| macOS (Intel + Apple silicon) | universal binary (GoReleaser) | done |
| macOS | distribution `.pkg` (productbuild; one hidden component, startup disk only, Intel + Apple silicon, macOS 12+) installing `/opt/episki-sensor/bin/episki-sensor`, the bundled `osquery.app` + `/Library/LaunchDaemons/com.episki.sensor.plist` (`packaging/macos/build-pkg.sh`) | done, unsigned unless `APPLE_INSTALLER_*` secrets are set |
| macOS | payload-free uninstall `.pkg` for MDM uninstall policies (`packaging/macos/build-uninstall-pkg.sh`) | done, signed like the installer |
| macOS | configuration profile template carrying the deployment key (`packaging/macos/episki-sensor.mobileconfig`; [deployment.md](deployment.md)) | done |
| macOS | binary signing + notarization (GoReleaser `notarize.macos`, quill) | wired, gated on `APPLE_SIGN_P12*` / `APPLE_NOTARY_*` |
| macOS | `.pkg` notarization + stapling (`xcrun notarytool`), both packages | wired, gated on secrets |
| Windows amd64/arm64 | `.exe` + bundled `osqueryi.exe` in a zip; runs as a Windows service (SCM protocol implemented) | done, unsigned |
| Windows x64/arm64 | MSI (`packaging/windows/episki-sensor.wxs`, WiX 6.0.2 pinned in `build-msi.sh`): service, bundled osquery, `DEPLOYMENT_KEY` / `SERVER` / `NO_BROWSER` / `PURGE` properties, "Connect to episki" page for interactive installs. Built by release.yml's `windows-msi` job; CI's `windows msi` job builds it and does a real silent install / uninstall on the runner | done, unsigned |
| Windows | Group Policy template (`packaging/windows/admx/`, release asset `episki-sensor-admx.zip`) | done |
| Windows | `sc.exe` install script (`packaging/windows/install-service.ps1`), the no-MSI fallback | done |
| Windows | Authenticode signing (exes and MSIs) with Azure Artifact Signing | **TODO** (EAOS-321): gated placeholder steps in `windows-msi`, off unless `vars.WINDOWS_SIGNING_ENABLED` |
| all | `install.sh` (macOS, Linux) and `install.ps1` (Windows): download, verify against `checksums.txt`, install, save the deployment key | done |
| all | stable asset names (`releases/latest/download/<name>`, listed in [deployment.md](deployment.md#downloads)) and one `checksums.txt` covering every asset, written by release.yml's `checksums` job | done |
| Linux amd64/arm64 | binaries, `.deb`, `.rpm` (nfpm) with the bundled osquery and a hardened systemd unit | done |
| Docker | `ghcr.io/episki/sensor` multi-arch, distroless/static, non-root | done; `run` reports the container's own facts (no osqueryi in the image) |
| Kubernetes | Helm chart `packaging/helm/episki-sensor` running the image as `episki-sensor k8s` (one per cluster) | done in-repo; not yet published to a chart repository. `go test ./packaging/helm/` checks the ClusterRole and renders the templates; run `helm lint` before a chart release |

## Bundled osquery

Every package carries its own osquery, so a device needs nothing else
installed. The version and the SHA-256 of each upstream asset are pinned in
[`packaging/osquery.lock`](../packaging/osquery.lock);
`scripts/fetch-osquery.sh` downloads them from osquery's GitHub release and
refuses any that do not match. GoReleaser's `before` hooks fetch the Linux and
Windows copies, and the release's `macos-pkg` job fetches the macOS one.

| Platform | Installed at | From |
|---|---|---|
| macOS | `/opt/episki-sensor/lib/osquery.app` (binary `Contents/MacOS/osqueryd`) | `osquery-<v>_1.macos_arm64.tar.gz` (universal). Shipped unmodified with osquery's own Developer ID signature; `build-pkg.sh` verifies the signature and osquery's team id (`OSQUERY_DARWIN_TEAM_ID`) and marks the bundle non-relocatable, so Installer never redirects it to another copy of `io.osquery.agent` |
| Linux | `/opt/episki-sensor/lib/osqueryd` | `osquery-<v>_1.linux_{x86_64,aarch64}.tar.gz` |
| Windows | `osqueryi.exe` next to `episki-sensor.exe` | `osquery-<v>.windows_{x86_64,arm64}.zip` |

On macOS and Linux osquery's binary is `osqueryd`; the sensor always passes
`-S`, which selects the shell whatever the file is called. The sensor looks
for osquery in this order and never on `$PATH`: `osqueryi` next to its own
binary, the bundled copy (relative to its binary, then at the packaged path
above), then osquery's own install locations (`/usr/local/bin/osqueryi`,
`/usr/bin/osqueryi`, `/opt/osquery/bin/osqueryi`,
`C:\Program Files\osquery\osqueryi.exe`). `osqueryi_path` in the config
overrides all of them.

osquery is licensed `Apache-2.0 OR GPL-2.0-only`; we redistribute it under
Apache-2.0, and its license texts ship in
`/opt/episki-sensor/share/licenses/osquery/` (`licenses/osquery/` in the
Windows zip).

To upgrade: change `packaging/osquery.lock` (the comment at its top shows how
to get the digests), run `scripts/fetch-osquery.sh all`, and let CI's
`bundled osquery` jobs run the new binaries.

## Signing secrets (none required)

| Secret | Used by |
|---|---|
| `APPLE_SIGN_P12`, `APPLE_SIGN_P12_PASSWORD` | GoReleaser binary signing (Developer ID Application, base64 p12) |
| `APPLE_NOTARY_ISSUER_ID`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_KEY` | notarization (App Store Connect API key) |
| `APPLE_INSTALLER_P12`, `APPLE_INSTALLER_P12_PASSWORD`, `APPLE_INSTALLER_IDENTITY` | `.pkg` signing (Developer ID Installer) |
| `vars.WINDOWS_SIGNING_ENABLED` | placeholder gate for EAOS-321 |

Releases are created as drafts; a maintainer publishes after checking them.
