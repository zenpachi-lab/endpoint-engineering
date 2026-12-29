# Standalone

Scripts that run by themselves on a workstation or device and touch neither
Intune nor a tenant: text and log handling, installer inspection, diagnostics,
one-off utilities. Anything delivered through Intune belongs in `Intune/`, and
anything that talks to Graph belongs in `Graph/`.

| Script | Purpose |
| --- | --- |
| `Add-TimeGuard.ps1` | Adds TimeGuard to a detection and remediation script pair, so their heavy work runs at most once per interval. |
| `Add-TimeGuard.Tests.ps1` | Pester tests for it. CI runs them on every push. |
| `Invoke-TextScrub.ps1` | Replaces identifying values in text with consistent placeholders, and puts them back. |
| `Invoke-TextScrub.Tests.ps1` | Pester tests for it. CI runs them on every push. |
| `Packaging/` | Preparing Intune Win32 apps: what an installer holds, and what it writes when it runs. See its README. |

## Add-TimeGuard.ps1

Intune starts a remediation package more often than its schedule suggests. For
a heavy check, such as a full disk scan, that is a problem;
[TimeGuard](../Templates/Remediation/README.md#timeguard-limiting-heavy-work)
makes the scripts keep a minimum interval themselves. This script adds it to a
pair that is already written, whoever wrote it.

It writes guarded copies to another folder. The originals are never changed,
and neither script is run.

### Prerequisites

| Requirement | Detail |
| --- | --- |
| PowerShell | 5.1 or later |
| Modules | None |
| Graph scopes | None |
| Admin consent | Not applicable |
| Licensing | None to run it. Remediations themselves require Windows Enterprise E3/E5, Windows Education A3/A5, or Windows VDA per user, plus Intune |
| Role | None to run it. The guarded scripts must run as SYSTEM, because they record their runs under `HKLM` |

### Examples

```powershell
# Check at most every 14 days, and again after every remediation
.\Add-TimeGuard.ps1 -DetectionPath .\detect.ps1 -RemediationPath .\remediate.ps1 `
    -Name DiskScan -IntervalDays 14 -OutputDirectory .\Guarded

# Make every check and say what would be written, writing nothing
.\Add-TimeGuard.ps1 -DetectionPath .\detect.ps1 -RemediationPath .\remediate.ps1 `
    -Name DiskScan -IntervalDays 14 -OutputDirectory .\Guarded -WhatIf
```

`-Name` is the registry key the pair shares, so give every package its own.
`-RemediationIntervalDays` limits the repairs too; by default every repair runs.
Compare the copies with the originals, and test them on a device, before
uploading them.

### When to use it

- **Only for heavy checks.** Guarding a quick one only delays finding the
  problem.
- **Only for a pair.** With the detection alone guarded, the check Intune makes
  after a remediation would be skipped, and the device reported as fixed
  without anyone having looked. The script therefore asks for both.
- **Not for a detection-only package.** A finding would be reported once, then
  hidden by skips.

### Where the guard goes

| Script | Guard |
| --- | --- |
| Holds the template's `#region Detect` (detection) or `#region Repair` (remediation), at the top level or directly inside its `try` | Just before that line, so the script's own quick checks still run every time |
| Any other | Straight after the `param` block, or before the first statement. The whole script counts as heavy work |

The output's `Placement` property says which was used. Encoding, line endings
and everything else in the script stay as they were.

It refuses a script that does not parse, is signed, already has TimeGuard, or
uses `begin`, `process`, `end` or `dynamicparam` blocks. Nothing is written
unless both scripts pass.

### What the guarded scripts report

| Script | Exit | Output | Meaning |
| --- | --- | --- | --- |
| Detection | `0` | `Skipped by TimeGuard: last full check <date> UTC.` | Checked within the interval, so not checked this time |
| Remediation | `1` | `Skipped by TimeGuard: last repair <date> UTC.` | Only with `-RemediationIntervalDays`. Nothing was repaired |
| Either | the script's own | A `WARNING:` line, then the script's own output | TimeGuard's state could not be read or written, so the script ran |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | A script was refused and nothing was written, or writing failed. The message says why |

### Limits

- **A device that is still broken can look fine.** When a remediation fails and
  the check after it finds the issue again, later detections are skipped with
  exit `0` until the interval has passed. Only the `Skipped by TimeGuard` line
  shows that nothing was checked. Keep the interval as short as the check
  allows.
- **A run counts from its start**, even if the script then fails, because the
  guard cannot see how the script ends.
- To force a check, delete the package's key under
  `HKLM\SOFTWARE\EndpointEngineering\TimeGuard` on the device.

### Tests

```powershell
Invoke-Pester -Path .\Standalone\Add-TimeGuard.Tests.ps1 -Output Detailed
```

They guard small pairs and the remediation template, then run the copies in
Windows PowerShell 5.1 as Intune does, with TimeGuard's state pointed at a
temporary key under `HKCU`.

## Invoke-TextScrub.ps1

Shares only what the reader needs. Replaces identifiers in a log, an export, a
script or the clipboard with consistent placeholders, so the text still reads
coherently: device 001 failed after user 003 signed in. `-Restore` puts the
real values back into whatever comes back.

Useful wherever data is shared, inside the organisation or out: tickets and
wikis, vendor and Microsoft support cases, approved AI tools, documentation and
training material. Being allowed to share something is not the same as needing
to share all of it; the recipient loses no diagnostic value, only identity.

### Prerequisites

| Requirement | Detail |
| --- | --- |
| PowerShell | 7.0 or later. A workstation utility, never deployed through Intune, so not held to 5.1 |
| Modules | None |
| Graph scopes | None |
| Admin consent | Not applicable |
| Licensing | None |
| Role | None. Runs as the signed-in user |
| Platform | Written for Windows. On Linux, `-Clipboard` needs `xclip` |

### Examples

```powershell
# Once: a template config to fill in with your domains, host name patterns and terms
.\Invoke-TextScrub.ps1 -NewConfig

# See what would be replaced, and with what, writing nothing
.\Invoke-TextScrub.ps1 -Path .\IntuneManagementExtension.log -ReportOnly |
    Format-Table Category, Original, Placeholder, Occurrences

# Scrub files; each becomes <name>.scrubbed<ext>
.\Invoke-TextScrub.ps1 -Path .\export.csv, .\error.txt -OutputDirectory C:\Temp\Out

# Scrub the clipboard in place, ready to paste
.\Invoke-TextScrub.ps1 -Clipboard

# Put the real values back into an answer
.\Invoke-TextScrub.ps1 -Path .\Answer.ps1 -Restore
```

### What it replaces

| Category | Example placeholder | Restorable |
| --- | --- | --- |
| Private keys, JWTs, bearer tokens, `password=` style values | `[REDACTED-JWT]`, `[REDACTED]` | No, never stored |
| E-mail addresses and UPNs | `user001@example.com` | Yes |
| GUIDs, also several written back to back | `00000000-0000-0000-0000-000000000001` | Yes |
| SIDs, MAC addresses, SHA-1 thumbprints | `S-1-5-21-0-0-0-1001`, `00-00-5E-00-53-01`, `THUMBPRINT-001` | Yes |
| Tenant names in `*.onmicrosoft.com`, `*.sharepoint.com` | `tenant001` | Yes |
| Configured domains, and every host under them | `corp001.example`, `host001.corp001.example` | Yes |
| UNC server names, user profile folders | `SERVER-001`, `C:\Users\USER-001` | Yes |
| Host name patterns, literal terms, extra patterns from config | `DEVICE-001`, `TERM-001`, `SERIAL-001` | Yes |
| ServiceNow-style record numbers | `INC0000001` | Yes |
| IPv4 addresses | `192.0.2.1` | Yes |

Placeholders come from values reserved for documentation (RFC 2606 domains,
RFC 5737 addresses, the RFC 7042 MAC block), so they cannot collide with
anything real. Well-known Microsoft application IDs, such as Microsoft Graph's,
are left readable. The machine name, the signed-in user name and the logon
domain are added to the literal terms unless `-SkipLocalIdentity` is used.

Scrubbing is idempotent: scrubbing scrubbed text changes nothing, and a later
step never rewrites an earlier step's placeholder.

### config.json and map.json stay on the device

Both live in `-DataDirectory`, by default `%LOCALAPPDATA%\TextScrub`.

| File | Holds |
| --- | --- |
| `config.json` | Your domains, host name patterns and literal terms: real values once filled in |
| `map.json` | Every real value and its placeholder. `-Restore` reads it; without it, earlier output cannot be restored |
| `scrub.log` | File names and counts only. Never a value |

The script warns when either file sits inside a git working tree. The map is
saved before any output is written, and replaced atomically, so a failed run
cannot leave behind output that has no map to restore it from.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | The run failed. Nothing is written after the failure |
| `2` | Output was written, but a value already in the map is still in it |

Exit code `2` usually means a value inside a longer token, such as a configured
term `Acme` inside `Acmecorp`, which the word boundaries skip. The warning gives
the line and the placeholder, never the value, because console output is
exactly what gets pasted. The check is a deliberate substring search, so a
short or common term, `user` for example, also matches inside ordinary words
such as `Users`. Keep literal terms distinctive.

### Limits

Regular expressions cannot recognise a person's name in free text, a street
address, or anything the config does not describe. **Read the output before it
leaves the device.**

- IPv6 addresses are not recognised.
- Four-part version numbers match the IPv4 pattern. Use `-SkipIPv4` for text
  full of them.
- MAC and IPv4 placeholders come from documentation ranges holding 256 and 762
  values. A map that needs more stops with an error rather than reusing a
  placeholder; use a separate `-DataDirectory`.
- An 8 MB log with 100,000 identifiers takes under 20 seconds to scrub and a
  few seconds to restore.

### Tests

```powershell
Install-Module Pester -Scope CurrentUser -SkipPublisherCheck   # once; Pester 5.5 or later
Invoke-Pester -Path .\Standalone -Output Detailed
```

The tests build every identifier-shaped value at run time, random GUIDs and a
JWT assembled from parts, so the test file passes
`Tools/Test-SensitiveContent.ps1` like any other file.
