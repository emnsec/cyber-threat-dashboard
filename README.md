<p>
  <a href="https://emnsecurity.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="brands/emnsecurity/logo-on-dark.png">
      <img src="brands/emnsecurity/logo-on-light.png" alt="EMN Security" width="260">
    </picture>
  </a>
</p>

<img src="assets/icon-256.png" alt="" width="96" align="right">

# Cyber Threat Dashboard

A Windows dashboard that pulls cybersecurity news, data breaches, actively exploited
vulnerabilities and new High/Critical CVEs into one page — no Python, no installs.

**Built by [EMN Security](https://emnsecurity.com).** Open source under the
[MIT License](LICENSE). The EMN Security name and logos are trademarks and are not covered
by the license — see [Trademarks](#trademarks).

## Editions and branding

Releases contain the **EMN Security** edition (`CyberThreatDashboard-EMNSecurity.zip`): the
emn. wordmark, near-black and mint palette, and DM Sans / DM Mono fonts (embedded,
[OFL-licensed](brands/emnsecurity/fonts/OFL.txt)). The scripts in `powershell/` run as a plain
**Standard** edition with no logo.

Each edition's branding lives in `brands/<edition>/brand.json` plus its logo, icon and font
files; `build/Build-Edition.ps1` stamps it into the programs at build time. Every value is
validated, so a brand file can't inject code. To make your own edition, copy
`brands/emnsecurity`, replace the name, logos, icons and colors with your own (please don't
ship the EMN Security marks — see [Trademarks](#trademarks)), and push: the build makes a zip
for every folder in `brands/`.

## What it shows

| Tab | Sources |
|---|---|
| **News** | BleepingComputer, The Hacker News, Krebs on Security, The Record, SecurityWeek, Dark Reading, Schneier on Security, SANS ISC, **CISA ICS and IT advisories** |
| **Data Breaches** | DataBreaches.net, latest Have I Been Pwned additions, breach stories from the news feeds |
| **Exploited Vulns** | CISA Known Exploited Vulnerabilities (KEV) added in the last 30 days |
| **New CVEs** | NVD CVEs from the last 3 days scored 7.0+, with KEV matches flagged |

Search, filter by source or tag (Ransomware, Zero-day, Education, Healthcare…), sort by
severity, and see what's new since your last visit.

CISA advisories come from CISA's official machine-readable feeds
([cisagov/CSAF](https://github.com/cisagov/CSAF)): the latest ICS/OT and IT advisories from
the last 30 days, with CISA's summary, the CVEs involved, the highest CVSS score, affected
sectors, and a link to the advisory on cisa.gov. Advisories covering an actively exploited
CVE are flagged **Exploited (KEV)**. (cisa.gov's advisories RSS feed blocks automated
readers, so the dashboard doesn't use it.)

## Get it

**Option A — the .exe (easiest):** from the [Releases](../../releases) page, download the zip
for your edition, extract it to a folder, and double-click `CyberThreatDashboard.exe`.

**Option B — the script:** download the `powershell` folder and double-click
`Cyber Dashboard.cmd`.

Either way the dashboard opens in its own Edge window. Run it again for fresh data.

### Automatic updates (on by default)
The first time you open `CyberThreatDashboard.exe`, it turns on automatic updates: every
30 minutes while you're logged in, the data is refreshed silently in the background (the
program has no console window, so nothing pops up), and an open dashboard window reloads
itself. Replacing the .exe with a newer version updates the background copy automatically
the next time you open it. No admin rights needed.

- Turn off: `CyberThreatDashboard.exe -Unschedule` (it stays off until you turn it back on)
- Turn back on, or change the interval: `CyberThreatDashboard.exe -Schedule -ScheduleMinutes 60`

Script version: double-click `Turn On Auto-Update.cmd` / `Turn Off Auto-Update.cmd`.

### Verify your download
Each release has a `SHA256SUMS.txt` for the zips, and each zip has one for its files:
```powershell
Get-FileHash .\CyberThreatDashboard-EMNSecurity.zip -Algorithm SHA256
```
Once code signing is set up, right-click the .exe → **Properties → Digital Signatures**
shows the verified publisher.

### Options
| Switch | Effect |
|---|---|
| `-NoOpen` | rebuild the page without opening a window |
| `-Schedule [-ScheduleMinutes 30]` | turn automatic updates on / change the interval (15–1440 min) |
| `-Unschedule` | turn automatic updates off (stays off) |

Set an `NVD_API_KEY` environment variable for faster NVD pulls
([free key](https://nvd.nist.gov/developers/request-an-api-key)).

Sources, look-back windows and the CVSS threshold are in the **CONFIG** block at the top
of `powershell/CyberDashboard.ps1`.

## Emailing articles to your groups (Mailer)

`CyberDashboardMailer.exe` (or `Cyber Dashboard Mailer.cmd`) opens a window where you
choose what to send, when, and to whom:

1. **Settings… (first time):** enter your internal mail relay (it must allow your PC's IP
   address), the From address, your own address for tests, the **allowed recipient
   domains** (e.g. `yourcompany.com`), your **recipient groups** (a name plus addresses), and
   optionally an **email logo** (PNG or JPEG) shown at the top of every briefing.
2. **Pick articles:** filter by category, tag (Education, Ransomware…), CVE severity, date,
   or search, then tick the articles to include.
3. **Pick recipients:** choose a group and/or add addresses; optionally add a note and a
   subject, and choose Bcc to hide recipients from each other.
4. **Preview** the email, **Send test to me**, then **Send…**. You always get a confirmation
   listing what will go out and to whom.

Keep the Mailer in the same folder as `CyberThreatDashboard.exe` (or the scripts together)
so **Refresh data** can pull the latest sources. Articles already sent to a group are
greyed out and hidden by default, so nothing goes out twice by accident. Every send is
recorded in `mailer.log` in the edition's data folder
(`%LOCALAPPDATA%\EMNSecurityThreatDashboard` for the EMN Security edition).

## Building and releases

Every push to `main` builds and tests every edition in `brands/` on GitHub's Windows runners
(`.github/workflows/build.yml`): static analysis, live runs on Windows PowerShell 5.1, and
for each edition: windowless programs, credit in the file properties, a live run with the
edition's branding, a Mailer self-test that sends a real email (with the edition's logo) to
a local test mail server, and automatic updates end to end. A final test installs all
editions side by side, then SHA-256 checksums are written.

**To publish a release:** **Releases → Draft a new release**, create a new tag such as
`v1.2.0`, and publish. A few minutes later the release has
`CyberThreatDashboard-EMNSecurity.zip` and `SHA256SUMS.txt` attached — signed, once code
signing is set up.

## Code signing

Release builds are signed with **Azure Artifact Signing** when these repository variables
exist (**Settings → Secrets and variables → Actions → Variables**): `AZURE_CLIENT_ID`,
`AZURE_TENANT_ID`, `ARTIFACT_SIGNING_ENDPOINT`, `ARTIFACT_SIGNING_ACCOUNT`,
`ARTIFACT_SIGNING_PROFILE`. Until then, releases are published unsigned.

No secret is stored: the `sign` job gets a short-lived identity token from GitHub (OIDC),
Azure trusts it through a federated credential on an app registration limited to the
`release` environment of this repository, and the signing key never leaves Microsoft's
hardware security modules. Every signature is timestamped and verified before release.

## Security

See [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. Please keep changes small and focused, run the
script you changed once on Windows PowerShell 5.1, and describe what you tested. Pull
requests are built and tested automatically. Report security problems privately (see
[SECURITY.md](SECURITY.md#reporting)), not in a public issue.

## Trademarks

"EMN Security", the emn. logo and the EMN Security app icons are trademarks of EMN Security
LLC. The MIT License covers the code and documentation in this repository, not these marks:
if you publish a modified version, give it your own name and branding. Third-party names
(CISA, NVD, Have I Been Pwned and the news sites) belong to their owners and are used only to
identify the public sources the dashboard reads.

## License

[MIT](LICENSE) © 2026 EMN Security LLC. See [NOTICE](NOTICE) for the trademark and font notes.
