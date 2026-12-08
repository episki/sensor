# Deploying the sensor

**One device, by its owner:** open the installer (macOS pkg or Windows MSI)
and approve the device in the browser window that opens afterwards; or run
`sudo episki-sensor activate` and approve the link it prints. Nothing else is
needed. The rest of this page is for rolling the sensor out with a management
tool, where nobody is at the screen.

The sensor needs no separate osquery install and no per-device step: every
package bundles osquery ([packaging.md](packaging.md#bundled-osquery)), and a
sensor without credentials enrolls itself as soon as it finds a **deployment
key**. Mass deployment is therefore two things your management tool already
does: install a package, and deliver one setting.

1. In episki, open **Assets > Sensors > Deploy** and create a deployment key
   (`epd_…`). Give it a name per rollout (for example "Intune – laptops"), and
   optionally a default owner, owner group and tags for the devices it enrolls.
   It does not expire and has no use limit unless you set them; you can revoke
   it at any time, which stops new enrollments with it (sensors already
   enrolled keep reporting).
2. Push the package and the key with your tool, as below.
3. Devices appear under **Assets > Sensors** within a minute or two of the
   install. `sudo episki-sensor status` (Windows: `episki-sensor.exe status`
   from an elevated prompt) on a device says whether it found the key, where,
   and any reason it could not use it.

## Downloads

Every release has the installers under fixed names, so a link to the latest
release never changes:

`https://github.com/episki/sensor/releases/latest/download/<name>`

| Name | What |
|---|---|
| `episki-sensor-macos.pkg` | macOS installer (Intel and Apple silicon, macOS 12+) |
| `episki-sensor-macos-uninstall.pkg` | macOS uninstaller, for MDM uninstall policies |
| `episki-sensor-windows-x64.msi`, `episki-sensor-windows-arm64.msi` | Windows installer |
| `episki-sensor-admx.zip` | Group Policy template (`episki.admx`, `en-US\episki.adml`) |
| `episki-sensor-linux-amd64.deb`, `-arm64.deb`, `-amd64.rpm`, `-arm64.rpm` | Linux packages |
| `install.sh`, `install.ps1` | one-line install scripts |
| `episki-sensor.mobileconfig` | macOS configuration profile template |
| `checksums.txt` | SHA-256 of every file in the release |
| `checksums.txt.sigstore.json` | Sigstore signature of `checksums.txt` ([how to verify](packaging.md#verify-a-download)) |

Each release also carries the same files under versioned names
(`episki-sensor_<version>_…`). For a specific version use
`https://github.com/episki/sensor/releases/download/v<version>/<name>`.

## Where the key comes from

The sensor uses the first of these that is present:

| Source | Set by |
|---|---|
| macOS managed preferences, domain `com.episki.sensor`, keys `DeploymentKey`, `Server` | a configuration profile from your MDM |
| Windows `HKLM\SOFTWARE\Policies\episki\Sensor`, values `DeploymentKey`, `Server` (REG_SZ) | Group Policy (the ADMX template), Intune |
| Windows `HKLM\SOFTWARE\episki\Sensor`, same values | a script of your own |
| `<state dir>/enroll.json` (root / Administrators only) | the MSI's `DEPLOYMENT_KEY` and `SERVER` properties, `episki-sensor set-deployment-key`, `install.sh`, the Linux packages, the macOS pkg |
| `EPISKI_SENSOR_ENROLL_TOKEN` | the service's environment |

`Server` is needed only for an episki other than `https://app.episki.com`.

A device enrolled with a deployment key is enrolled once. Re-installing, or
pushing the package again, re-uses the same asset in episki (devices are
matched by hardware UUID). Revoking a device under **Assets > Sensors** stops
it for good; the key will not re-enroll it.

## Windows

### The MSI

```bat
msiexec /i episki-sensor-windows-x64.msi /qn DEPLOYMENT_KEY=epd_…
```

| Property | Meaning |
|---|---|
| `DEPLOYMENT_KEY` | the key; saved to `%ProgramData%\episki-sensor\enroll.json`, readable by SYSTEM and Administrators only, and never written to the MSI log. A malformed key fails the install. A later upgrade or repair without it keeps the saved key |
| `SERVER` | only for an episki other than `https://app.episki.com` |
| `NO_BROWSER=1` | an interactive install never opens the browser |
| `PURGE=1` | on uninstall, also delete `%ProgramData%\episki-sensor` (credentials, state) and the saved key |

It installs `episki-sensor.exe` and the bundled `osqueryi.exe` under
`%ProgramFiles%\episki-sensor` and runs the `episki-sensor` service as
LocalSystem, started automatically and restarted after any failure. Use the
arm64 MSI on Windows on Arm.

An upgrade (a newer MSI, with or without `DEPLOYMENT_KEY`) keeps the saved
key and the device's enrollment. A plain uninstall leaves the key and
`%ProgramData%\episki-sensor` too, so a reinstall picks up where it left off;
add `PURGE=1` to remove them, and revoke the device in episki.

Double-clicking the MSI asks how to connect: **Approve this PC in my browser
after installing** (episki opens when setup finishes; sign in and approve, and
the PC is reported as yours) or **Enter a deployment key**. Silent installs
(`/qn`, `/qb`) never show this page or open a browser.

A machine that has the service from `install-service.ps1` (the no-MSI
fallback) needs `uninstall-service.ps1` run first; the MSI cannot take over a
service it did not create.

### Intune

- **Win32 app** (recommended): wrap the MSI with the
  [Win32 Content Prep Tool](https://learn.microsoft.com/en-us/intune/app-management/deployment/win32),
  install command `msiexec /i episki-sensor-windows-x64.msi /qn DEPLOYMENT_KEY=epd_…`,
  uninstall command `msiexec /x {ProductCode} /qn`, install behaviour
  *System*, detection rule *MSI* (Intune reads the product code from the
  package). Add a second app with the arm64 MSI and an architecture
  requirement if you have Arm devices.
- **Line-of-business app**: upload the MSI; Intune allows one command-line
  argument, so put `DEPLOYMENT_KEY=epd_…` there. Or upload it with no
  argument and deliver the key by policy (next point).
- **Key by policy instead**: import the ADMX template (*Devices >
  Configuration > Import ADMX*), then create an *Imported Administrative
  templates* profile setting **episki > Sensor > Deployment key**.

### SCCM / ConfigMgr

Create an application with a *Windows Installer (\*.msi file)* deployment
type, installation program
`msiexec /i "episki-sensor-windows-x64.msi" /qn DEPLOYMENT_KEY=epd_…`,
install for system, whether or not a user is logged on. The MSI product code
is the detection method. Deploy as *Required* to a device collection.

### BigFix, PDQ Deploy, RMM tools

Run the same `msiexec /i … /qn DEPLOYMENT_KEY=epd_…` as SYSTEM, or run
`install.ps1`, which downloads the latest MSI for the machine's architecture
and verifies it against `checksums.txt` first:

```powershell
$env:EPISKI_DEPLOYMENT_KEY = 'epd_…'
& ([scriptblock]::Create((irm https://github.com/episki/sensor/releases/latest/download/install.ps1)))
```

### Group Policy

1. Copy `episki.admx` and `en-US\episki.adml` from `episki-sensor-admx.zip`
   to the Central Store (`\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`).
2. In a GPO linked to the computers: *Computer Configuration > Policies >
   Software Settings > Software installation > New > Package*, the MSI on a
   share the computers can read, *Assigned*. (GPO cannot pass MSI properties,
   which is why the key comes from step 3.)
3. *Computer Configuration > Policies > Administrative Templates > episki >
   Sensor > Deployment key*: Enabled, with the key. Add **episki server** only
   for an episki other than `https://app.episki.com`.

The policy can also deliver the key to sensors installed any other way.

## macOS (Jamf Pro, Kandji / Iru, Intune, Mosyle, Addigy, …)

1. **Package**: upload `episki-sensor-macos.pkg` and deploy it as a package /
   custom app to the Macs. It is a signed, notarized distribution package
   (once release signing is configured, see [packaging.md](packaging.md)).
   For Intune, add it as a *macOS app (PKG)*.
2. **Key**: deploy a configuration profile that sets the preference domain
   `com.episki.sensor`:
   - Jamf Pro: *Configuration Profiles > Application & Custom Settings >
     Upload*, preference domain `com.episki.sensor`, property list:

     ```xml
     <dict>
       <key>DeploymentKey</key>
       <string>epd_…</string>
     </dict>
     ```

   - Intune: *Devices > macOS > Configuration > Create > Templates >
     Preference file*, preference domain name `com.episki.sensor`, and a
     `.plist` file with the dict above.
   - Kandji / Iru, Mosyle, others: upload a custom profile. Start from
     `episki-sensor.mobileconfig` (put the key in, give both `PayloadUUID`s
     fresh values with `uuidgen`), or download one already filled in from
     episki's Deploy dialog.

The order does not matter: a sensor installed before its profile arrives
enrolls when it does.

**Uninstall**: deploy `episki-sensor-macos-uninstall.pkg` (it stops the
service and removes the sensor, its credentials and its receipt), remove the
key's profile, and revoke the device in episki.

Without an MDM, use the script (it downloads the pkg, checks it against
`checksums.txt`, installs it and saves the key):

```sh
curl -fsSL https://github.com/episki/sensor/releases/latest/download/install.sh | sudo EPISKI_DEPLOYMENT_KEY=epd_… sh
```

or, for Munki and similar tools that install the pkg themselves, put an
`episki-sensor.json` next to the pkg before installing it. The installer uses
it only if root owns it, no one else can read it (mode `0600`), and only root
can write the folder holding it and every folder above, so a file someone else
left next to a package in a shared place is never trusted. MDM and Munki
caches qualify; your Downloads folder does not. For example:

```sh
sudo install -d -m 0700 -o root /var/root/episki
sudo cp episki-sensor-macos.pkg /var/root/episki/
sudo sh -c 'umask 077; printf "{\"deployment_key\": \"%s\"}\n" "$1" > /var/root/episki/episki-sensor.json' _ "$EPISKI_KEY"
sudo installer -pkg /var/root/episki/episki-sensor-macos.pkg -target /
sudo rm -rf /var/root/episki
```

or install first and then run
`echo "$EPISKI_KEY" | sudo /opt/episki-sensor/bin/episki-sensor set-deployment-key`.

## Linux (Ansible, Puppet, Chef, Salt, cloud-init, BigFix, RMM)

The script picks the deb or rpm for the machine, checks it against
`checksums.txt`, installs it and saves the key:

```sh
curl -fsSL https://github.com/episki/sensor/releases/latest/download/install.sh | sudo EPISKI_DEPLOYMENT_KEY=epd_… sh
```

(`sh -s -- --key epd_… --server https://… --version 1.2.3` also work.)

Or pass the key in the environment of the package install, and the package
saves it (root only) for the sensor:

```sh
sudo EPISKI_DEPLOYMENT_KEY=epd_… apt install ./episki-sensor-linux-amd64.deb
sudo EPISKI_DEPLOYMENT_KEY=epd_… dnf install ./episki-sensor-linux-amd64.rpm
```

or, after installing, `echo "$EPISKI_KEY" | sudo episki-sensor set-deployment-key`.
Configuration-management tools can instead template
`/var/lib/episki-sensor/enroll.json` (`{"deployment_key": "epd_…"}`, owner
root, mode `0600`).

## Rotating or revoking a key

To rotate, create a new key, push it the same way, then revoke the old one in
episki. Enrolled sensors are unaffected either way: a key is only used to
enroll. A device that has not enrolled yet and still holds a revoked key logs
the refusal and tries again hourly, re-reading the key each time.

## What a key can do

A deployment key can only enroll a device into its workspace: it cannot read
anything from episki. Delivered by MDM or Group Policy it is readable by local
users of the device, so someone with a key could enroll other devices, or
re-enroll a device under its hardware UUID, which replaces the sensor on that
asset. Watch each key's use count and the devices it enrolled in **Assets >
Sensors**, and rotate it if it leaks. A key passed as an MSI property is on
`msiexec`'s command line while the install runs (visible to administrators);
the MSI keeps it out of its log and saves it readable by administrators only.
