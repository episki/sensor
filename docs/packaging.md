# Packaging status

| Platform | Artifact | Status |
|---|---|---|
| macOS (Intel + Apple silicon) | universal binary (GoReleaser) | done |
| macOS | `.pkg` installing `/opt/episki-sensor/bin/episki-sensor` + `/Library/LaunchDaemons/com.episki.sensor.plist` (`packaging/macos/build-pkg.sh`) | done, unsigned unless `APPLE_INSTALLER_*` secrets are set |
| macOS | binary signing + notarization (GoReleaser `notarize.macos`, quill) | wired, gated on `APPLE_SIGN_P12*` / `APPLE_NOTARY_*` |
| macOS | `.pkg` notarization + stapling (`xcrun notarytool`) | wired, gated on secrets |
| Windows amd64/arm64 | `.exe` in a zip; runs as a Windows service (SCM protocol implemented) | done, unsigned |
| Windows | `sc.exe` install script (`packaging/windows/install-service.ps1`) | done |
| Windows | MSI (`packaging/windows/episki-sensor.wxs`, WiX v4) | **TODO**: skeleton only, not built in CI |
| Windows | Authenticode signing | **TODO** (EAOS-321); a gated placeholder step exists |
| Linux amd64/arm64 | binaries, `.deb`, `.rpm` (nfpm) with a hardened systemd unit | done |
| Docker | `ghcr.io/episki/sensor` multi-arch, distroless/static, non-root | done; `run` reports the container's own facts (no osqueryi in the image) |
| Kubernetes | Helm chart `packaging/helm/episki-sensor` running the image as `episki-sensor k8s` (one per cluster) | done in-repo; not yet published to a chart repository. `go test ./packaging/helm/` checks the ClusterRole and renders the templates; run `helm lint` before a chart release |

## osqueryi

The sensor does not embed osquery. It runs an `osqueryi` binary found next to
itself, or in osquery's standard locations (`/usr/bin/osqueryi`,
`/opt/osquery/bin/osqueryi`, `/usr/local/bin/osqueryi`,
`C:\Program Files\osquery\osqueryi.exe`). Bundling a **pinned,
checksum-verified** osqueryi in each package is a TODO: the deb/rpm currently
declare `Recommends: osquery` (osquery's own repositories), the macOS pkg
accepts `OSQUERYI=/path/to/osqueryi` at build time, and the MSI skeleton has a
placeholder component.

## Signing secrets (none required)

| Secret | Used by |
|---|---|
| `APPLE_SIGN_P12`, `APPLE_SIGN_P12_PASSWORD` | GoReleaser binary signing (Developer ID Application, base64 p12) |
| `APPLE_NOTARY_ISSUER_ID`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_KEY` | notarization (App Store Connect API key) |
| `APPLE_INSTALLER_P12`, `APPLE_INSTALLER_P12_PASSWORD`, `APPLE_INSTALLER_IDENTITY` | `.pkg` signing (Developer ID Installer) |
| `vars.WINDOWS_SIGNING_ENABLED` | placeholder gate for EAOS-321 |

Releases are created as drafts; a maintainer publishes after checking them.
