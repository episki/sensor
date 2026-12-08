# Packaging status

| Platform | Artifact | Status |
|---|---|---|
| macOS (Intel + Apple silicon) | universal binary (GoReleaser) | done |
| macOS | distribution `.pkg` (productbuild; one hidden component, startup disk only, Intel + Apple silicon, macOS 12+) installing `/opt/episki-sensor/bin/episki-sensor`, the bundled `osquery.app` + `/Library/LaunchDaemons/com.episki.sensor.plist` (`packaging/macos/build-pkg.sh`) | done; signed (Developer ID Installer), notarized and stapled on every final release |
| macOS | payload-free uninstall `.pkg` for MDM uninstall policies (`packaging/macos/build-uninstall-pkg.sh`) | done, signed like the installer |
| macOS | configuration profile template carrying the deployment key (`packaging/macos/episki-sensor.mobileconfig`; [deployment.md](deployment.md)) | done |
| macOS | binary signing + notarization (GoReleaser `notarize.macos`, quill), verified for team `652X3X3JGK` | done; required on final releases |
| macOS | `.pkg` notarization + stapling (`xcrun notarytool`), both packages, checked with `pkgutil --check-signature`, `stapler validate` and `spctl` | done; required on final releases |
| Windows amd64/arm64 | `.exe` + bundled `osqueryi.exe` in a zip; runs as a Windows service (SCM protocol implemented) | done; the zip is rebuilt with the signed exe on releases |
| Windows x64/arm64 | MSI (`packaging/windows/episki-sensor.wxs`, WiX 6.0.2 pinned in `build-msi.sh`): service, bundled osquery, `DEPLOYMENT_KEY` / `SERVER` / `NO_BROWSER` / `PURGE` properties, "Connect to episki" page for interactive installs. Built by release.yml's `windows-msi` job; CI's `windows msi` job builds it and does a real silent install / uninstall on the runner | done; signed on final releases |
| Windows | Group Policy template (`packaging/windows/admx/`, release asset `episki-sensor-admx.zip`) | done |
| Windows | `sc.exe` install script (`packaging/windows/install-service.ps1`), the no-MSI fallback | done |
| Windows | Authenticode signing (`episki-sensor.exe`, both MSIs) with Azure Artifact Signing, RFC 3161 timestamped, checked with `Get-AuthenticodeSignature`; `osqueryi.exe` keeps osquery's own signature | done; required on final releases |
| all | `install.sh` (macOS, Linux) and `install.ps1` (Windows): download, verify against `checksums.txt`, install, save the deployment key | done |
| all | supply-chain proof without signing credentials: GitHub artifact attestation (SLSA build provenance) for every asset and a keyless Sigstore signature of `checksums.txt` (`checksums.txt.sigstore.json`), made by the `checksums` job ([Verify a download](#verify-a-download)) | done |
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

## Installer branding

Opened by hand, both installers show episki's logo and, before installing,
that installing accepts episki's
[Terms of Service](https://episki.com/terms) and
[Privacy Policy](https://episki.com/privacy) (linked, never a copy, so they
are always the current ones):

- **macOS** (`packaging/macos/resources/`): the wordmark in the Installer
  sidebar (light and dark), a welcome page (what the sensor reads, the terms)
  and a conclusion page (approve in the browser, or nothing to do).
- **Windows** (`packaging/windows/`): episki's banner and welcome artwork in
  place of WiX's, the terms on the *Connect to episki* page, and the episki
  icon and site in Add/Remove Programs.

MDM, Intune, Group Policy and other silent installs show no installer pages.
The artwork is drawn from the brand sources in `packaging/branding/` (copied
from episki/core) by `packaging/branding/render.sh`; the outputs are
committed, so building a package needs no image tools.

## Signing

A **final release** (tag `vX.Y.Z`) is signed on every platform or not built:
release.yml's `signing-preflight` job fails the run, before anything is
built, if any secret below is missing. A **prerelease** (`vX.Y.Z-rc.1`)
signs what it has credentials for and warns about the rest. Each signature
is verified in the workflow before upload.

The Apple secrets have the same names and values as in `episki/desktop`
(add them to this repository, or make them organization secrets shared by
both).

| Secret | Used by |
|---|---|
| `MAC_CSC_LINK`, `MAC_CSC_KEY_PASSWORD` | the binary: Developer ID Application certificate as a base64 `.p12`, and its password |
| `MAC_INSTALLER_CSC_LINK`, `MAC_INSTALLER_CSC_KEY_PASSWORD` | the `.pkg` files: **Developer ID Installer** certificate (a separate certificate; only the Apple account holder can create it), base64 `.p12` and password |
| `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER` | notarization of the binary and both packages: App Store Connect API key (Developer role) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | Windows: the Entra app registration allowed to sign (granted the certificate profile signer role on the signing account) |
| `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_SIGNING_PROFILE` | Windows: the Azure Artifact Signing account's regional endpoint (e.g. `https://eus.codesigning.azure.net/`), account name and public-trust certificate profile |

The Apple team id the workflow expects is `APPLE_TEAM_ID` at the top of
release.yml (`652X3X3JGK`, episki LLC).

Releases are created as drafts; a maintainer publishes after checking them.

### Verify a download

Every release also carries proof that its files were built by this
repository's release workflow from a `v*` tag. It needs no credentials of
ours, so it is there on every release, including those built before the
Apple and Azure signing secrets exist, and it is independent of them. The
`checksums` job makes both from the files as they are in the release:

- a **GitHub artifact attestation** (SLSA build provenance) for every file
  in `checksums.txt` and for `checksums.txt` itself;
- `checksums.txt.sigstore.json`: a keyless **Sigstore** signature of
  `checksums.txt`, whose certificate names `release.yml` at the tag.

Check any one file with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify episki-sensor-linux-amd64.deb --repo episki/sensor
```

Or check `checksums.txt` with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/),
then every file you downloaded against it:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/episki/sensor/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum -c --ignore-missing checksums.txt   # older macOS: shasum -a 256 -c --ignore-missing checksums.txt
```

`install.sh` and `install.ps1` check the package's SHA-256 against
`checksums.txt` but do not verify its signature; that stays a manual step.
