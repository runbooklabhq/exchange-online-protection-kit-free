# Changelog: Exchange Online Protection Kit (Runbook Lab)

## 1.0.1 (2026-12-17)
- Correction, EX18 (Complete) and README: SMTP AUTH Basic authentication is turned off by default in a gradual rollout that begins toward the end of January 2027 (Exchange Team blog, 16 December 2026). Version 1.0 said the end of December 2026 (message center post MC786329, which still says so). EX18 now names the self-service diagnostic (aka.ms/SMTPBasicAuthDiag, up to 50 mailboxes until 31 March 2027) and says that SmtpClientAuthenticationDisabled $false does not keep Basic auth after the change.
- No read-only check changed.

## 1.0 (2026-10-28)
- First release.
