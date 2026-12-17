# Security

## Threat model
The dashboard downloads content from third-party websites and renders it on your PC.
All downloaded content is treated as **untrusted**: a compromised or malicious feed must
not be able to run code, read local files, or reach other systems through this tool.

## Controls

**Network**
- HTTPS only. Non-HTTPS sources are rejected at start-up, and any response that ends up
  off HTTPS (for example, a redirect downgrade) is refused.
- TLS 1.2+ (pinned on Windows PowerShell 5.1). Certificate validation is always on and is
  never bypassed.
- No cookies; at most 3 redirects; a 90-second timeout and a 64 MB size cap per download.
- Requests that carry the optional NVD API key never follow redirects, so the key can't be
  forwarded to another host.
- The User-Agent is generic — no personal or machine details are sent.

**Parsing**
- XML: DTD processing ignored, no XML resolver, entity-expansion limits → no XXE or
  "billion laughs".
- JSON: parsed without type resolution → no deserialization gadget chains.
- Input text is length-bounded and stripped of HTML and control characters before use.
- CISA advisories: entries in CISA's change lists are accepted only if they are plain
  `year/file.json` paths (no `../` or other locations), advisory IDs must be well-formed,
  and an advisory's link is used only if it points to `www.cisa.gov`; otherwise it links
  to the file in CISA's GitHub repository.
- Links are kept only if they are absolute `http`/`https` URLs. CVE IDs must match
  `CVE-YYYY-NNNN…` before they are used to build links.

**Output page**
- All text is HTML-escaped on render; links are re-checked in the browser.
- Data is embedded as an inert `application/json` block with `<`, `>` and `&` escaped.
- Strict Content-Security-Policy using SHA-256 hashes: no `unsafe-inline` script,
  `default-src 'none'` (the page cannot make any network requests), `base-uri` and
  `form-action` set to `'none'`, and images limited to inline `data:` (used only for the
  window icon).
- Links open with `noopener noreferrer`, and the page sets a no-referrer policy.
- The page is written atomically, so a half-written file is never shown.

**Mailer (emailing articles)**
- No listener: the Mailer is a desktop window, so nothing on the network, and no web page,
  can make it send. Every send requires your click and a confirmation that lists the
  articles and recipients. The dashboard page itself still cannot send anything.
- Recipients must be plain addresses (no display names or extra headers), are checked
  against the **allowed domains** you set (sub-domains included, look-alikes such as
  `yourcompany.com.evil.com` refused), and are de-duplicated. Line breaks and control characters
  are stripped from the subject and sender name, which prevents header injection.
- Email content: all article text is HTML-encoded; only absolute `http(s)` links are
  linked; no scripts, remote images or tracking. A plain-text version is included.
- Email logo (optional): must be a PNG or JPEG (checked from the file's contents, not its
  name), under 512 KB, 16-4000 px per side. It is copied into the app folder and embedded
  in the email as an attachment (`cid:`), so it is never fetched from the internet and
  can't be used to track who opens the email. Its description text is HTML-encoded.
- Relay connection: STARTTLS with full certificate validation is required by default.
  Turning it off needs an explicit confirmation. The relay is IP-allowed, so no password
  is stored anywhere.
- An audit log (`mailer.log`, one line per send, control characters stripped) and a send
  history (which articles went to which group) are kept in your profile.
- Tested: header-injection and look-alike domain attempts, hostile article content, a
  relay without TLS and a relay with an untrusted certificate (both refused when TLS is
  required).

**Privileges and secrets**
- No admin rights are required or used. The auto-update task runs as you, only while
  you're logged on, with a limited token, and won't start overlapping runs.
- The auto-update task runs a private copy in `%LOCALAPPDATA%\CyberThreatDashboard\app`,
  not whatever is in your Downloads folder. `-Unschedule` removes the task and the copy.
- The optional `NVD_API_KEY` is sent only to `services.nvd.nist.gov` and is never written
  to the page, to disk, or to the task definition.
- The `.cmd` launchers start Windows PowerShell by its full path, so a `powershell.exe`
  placed next to them (for example in a Downloads folder) is never run instead.

**Build pipeline**
- GitHub Actions runs with read-only permissions by default; only the release job can
  write.
- Checkout credentials are not persisted.
- Every third-party action is pinned to an exact commit SHA, and the PowerShell modules
  (PSScriptAnalyzer, ps2exe) are pinned to exact versions from the PowerShell Gallery.
  Dependabot proposes updates as pull requests to review, so nothing changes silently.
- Builds have timeouts, don't run concurrently on the same branch, run static analysis and
  live tests, and publish SHA-256 checksums.

**Code signing**
- Release programs are signed with Azure Artifact Signing (when configured). The `sign` job
  uses GitHub OIDC: no client secret or certificate is stored in GitHub, the Azure app
  registration only trusts this repository's `release` environment, and it only holds the
  *Artifact Signing Certificate Profile Signer* role.
- The signing key lives in Microsoft's HSMs; certificates are short-lived and every
  signature is RFC 3161 timestamped, then verified (`Valid` + timestamp) before release.
- Signing tools (SignTool, Artifact Signing client) are pinned to exact NuGet versions.

**Editions (branding)**
- Brand files are treated as untrusted input to the build: colors must be `#RRGGBB`, fonts
  and names are character-restricted, URLs must be `https://`, logos must be real PNGs
  under 300 KB, embedded fonts must be real WOFF/WOFF2 files under 200 KB. The programs
  re-check colors and fonts at run time; the page's policy allows fonts only from the
  page itself (`font-src data:`), never from the internet.
- Each edition has its own data folder and scheduled task name, so editions can't overwrite
  each other's data or background copy.

**Repository settings**
- Actions: only GitHub-created actions may run, and every action must be pinned to a
  full-length commit SHA (enforced by GitHub, not just by convention).
- Workflow token: read-only by default; Actions cannot create or approve pull requests.
- Dependency graph, Dependabot alerts, Dependabot security updates, and Dependabot
  version updates are enabled.
- The wiki is disabled.

## Known limitations
- **Unsigned binary.** The `.exe` is not code-signed, so SmartScreen will warn you, and
  some antivirus products flag ps2exe-built executables generically. Verify the SHA-256
  against the release checksums, or sign it with your own code-signing certificate
  (`Set-AuthenticodeSignature`).
- **ExecutionPolicy Bypass.** The `.cmd` launchers use `-ExecutionPolicy Bypass` for this
  one process so that unsigned scripts run. If you sign the script, you can remove it and
  rely on `AllSigned`/`RemoteSigned`.
- **Content accuracy.** The tool protects you from the feeds, but it can't vouch for what
  they say. Treat headlines as leads to verify.
- **Local profile.** The page and its private copy live in your user profile. Anything
  already running as you could modify them — that is inherent to any per-user tool.

## Reporting

Please don't report security problems in public issues. Use GitHub's
**Security → Report a vulnerability** (private vulnerability reporting) on this repository,
or email **hello@emnsecurity.com** with "Security" in the subject. Include what you found,
how to reproduce it, and the version (release tag). You'll get an answer within a few
business days; fixes are released as a new version and credited if you wish.

## Supported versions

Only the latest release is supported with security fixes.
