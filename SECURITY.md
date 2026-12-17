# Security

## Report vulnerabilities privately

Do not post vulnerabilities, exploit details, transcripts, credentials, or
sensitive logs in public issues or pull requests.

Use the repository's
[GitHub private vulnerability reporting form](https://github.com/aigentrail/gentrail-local/security/advisories/new)
if enabled. If it is unavailable, ask a repository maintainer for a private
reporting channel without including vulnerability details in the public request.
No security email address or response-time commitment is published here.

Include the affected commit or version, platform, impact, and minimal
reproduction using synthetic data. Describe expected and observed behavior.
Remove personal data, tokens, local paths, and unrelated configuration. Share
any sensitive reproduction material only through the agreed private channel.

There is no published supported-release matrix. Report the exact revision
involved rather than assuming a release is supported.

## Security boundaries

- Hooks fail open on operational errors. Observe mode does not block actions,
  and enforce mode depends on explicitly supplied rules. Neither mode is an
  agent sandbox.
- PII detection and redaction cover a limited set of patterns. No matches, or
  masked output, do not establish that content is safe to share.
- Scans read local agent data. Protect transcript files, local audit records,
  saved summaries, and terminal output. Aggregate counters and timestamps may
  also be sensitive.
- Summary upload requires an explicit HTTPS destination and consent. Review the
  payload and receiver before sending. Update commands and confirmed TUI update
  checks contact GitHub. See
  [networking and privacy](README.md#what-leaves-your-machine).
- Update checksums come from the same release source as the archive. They are
  not an independent signature or guarantee of publisher identity.

Build tools may fetch dependencies independently of the application's network
controls. Review dependencies and source before building or running untrusted
changes.
