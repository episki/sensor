# Security policy

`episki-sensor` runs as root / SYSTEM on customer devices, so we treat any
weakness in it as serious.

## Reporting a vulnerability

Email **security@episki.com**. Please do not open a public issue or pull
request for a vulnerability. Include:

- the version (`episki-sensor version`) and OS,
- what an attacker can do and what they need (local user, network position,
  a compromised episki server…),
- steps or a proof of concept.

We acknowledge reports within 3 business days, keep you informed, and credit
you in the release notes unless you prefer otherwise.

## In scope

Especially interesting:

- running anything other than osquery (in shell mode) with its fixed
  arguments, or any write through osquery;
- a server-supplied query that reaches a denied table or bypasses the local
  guard (`internal/sqlguard`);
- disclosure of the sensor secret or enrollment token (files, logs, process
  arguments, errors);
- sending data to anywhere other than the enrolled origin, or over plain HTTP
  outside `--insecure-localhost`;
- privilege escalation via the installed files, service definitions or
  osqueryi lookup.

## Supported versions

The latest release receives fixes.
