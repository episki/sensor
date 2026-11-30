# Deploying the sensor

**One device, by its owner:** open the installer (macOS pkg) and approve the
device in the browser window that opens afterwards; or run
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

The key reaches the sensor through the first of these that is present:

| Source | Set by |
|---|---|
| macOS managed preferences, domain `com.episki.sensor`, keys `DeploymentKey`, `Server` | a configuration profile from your MDM |
| Windows `HKLM\SOFTWARE\Policies\episki\Sensor`, values `DeploymentKey`, `Server` (REG_SZ) | Group Policy, Intune |
| Windows `HKLM\SOFTWARE\episki\Sensor`, same values | a script or installer |
| `<state dir>/enroll.json` (root / Administrators only) | `episki-sensor set-deployment-key`, the Linux packages, the macOS pkg |
| `EPISKI_SENSOR_ENROLL_TOKEN` | the service's environment |

`Server` is needed only for an episki other than `https://app.episki.com`.

A device enrolled with a deployment key is enrolled once. Re-installing, or
pushing the package again, re-uses the same asset in episki (devices are
matched by hardware UUID). Revoking a device under **Assets > Sensors** stops
it for good; the key will not re-enroll it.

## macOS (Jamf Pro, Kandji / Iru, Intune, Mosyle, Addigy, …)

1. **Package**: upload `episki-sensor_<version>_darwin_universal.pkg` from
   the release and deploy it as a package / custom app to the Macs.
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
     [`packaging/macos/episki-sensor.mobileconfig`](../packaging/macos/episki-sensor.mobileconfig)
     (put the key in, give both `PayloadUUID`s fresh values with `uuidgen`),
     or download one already filled in from episki's Deploy dialog.

The order does not matter: a sensor installed before its profile arrives
enrolls when it does.

Without an MDM profile, for a script or Munki, put an `episki-sensor.json` next
to the pkg before installing it. The installer uses it only if root owns it,
no one else can read it (mode `0600`), and only root can write the folder
holding it and every folder above, so a file someone else left next to a
package in a shared place is never trusted. MDM and Munki caches qualify; your
Downloads folder does not. For example:

```sh
sudo install -d -m 0700 -o root /var/root/episki
sudo cp episki-sensor_<version>_darwin_universal.pkg /var/root/episki/
sudo sh -c 'umask 077; printf "{\"deployment_key\": \"%s\"}\n" "$1" > /var/root/episki/episki-sensor.json' _ "$EPISKI_KEY"
sudo installer -pkg /var/root/episki/episki-sensor_<version>_darwin_universal.pkg -target /
sudo rm -rf /var/root/episki
```

or install first and then run
`echo "$EPISKI_KEY" | sudo /opt/episki-sensor/bin/episki-sensor set-deployment-key`.

## Windows (Intune, SCCM / ConfigMgr, BigFix, PDQ, Group Policy, RMM)

1. **Package**: deploy the release's `episki-sensor_<version>_windows_<arch>.zip`
   contents and run `windows\install-service.ps1` from them as SYSTEM or an
   administrator (Intune: a Win32 app wrapping the folder; SCCM / BigFix /
   PDQ: a script deployment).
2. **Key**, either:
   - **Group Policy or Intune**: set `DeploymentKey` (REG_SZ) under
     `HKLM\SOFTWARE\Policies\episki\Sensor`. GPO: *Computer Configuration >
     Preferences > Windows Settings > Registry*. Intune: a PowerShell
     platform script or a custom (OMA-URI) setting writing that value.
   - **In the install script**: as SYSTEM or an administrator,

     ```powershell
     $key = 'epd_…'
     $key | & "$env:ProgramFiles\episki-sensor\episki-sensor.exe" set-deployment-key
     ```

     which saves it, protected, under `%ProgramData%\episki-sensor`.

## Linux (Ansible, Puppet, Chef, Salt, cloud-init, BigFix, RMM)

Pass the key in the environment of the package install, and the package saves
it (root only) for the sensor:

```sh
sudo EPISKI_DEPLOYMENT_KEY=epd_… apt install ./episki-sensor_<version>_linux_amd64.deb
sudo EPISKI_DEPLOYMENT_KEY=epd_… dnf install ./episki-sensor-<version>.x86_64.rpm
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
Sensors**, and rotate it if it leaks.
