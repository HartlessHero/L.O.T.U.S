# Security policy

Lotus Bearer is pre-release and has not completed an external security audit.
Do not use it with production credentials or regulated data.

## Reporting a vulnerability

Use GitHub private vulnerability reporting:

<https://github.com/hodlhart/lotusbearer/security/advisories/new>

Do not open a public issue for a vulnerability, and do not include live
credentials, vault data, or audit keys in a report. Use a disposable test vault
and redact secrets.

Please include:

- the affected version, commit, or release;
- a description of the issue and its impact;
- reproduction steps or a proof of concept;
- any suggested fix or mitigation.

## Scope

In scope: the daemon, the broker (`lotus-mcp`), the executor, the CLI, the
browser GUI, the agent protocol, the cryptographic envelope and vault format,
the audit log, and the backup/restore path.

Out of scope: findings that require a compromised host with the vault unlocked,
social engineering, denial of service from an already-authorized agent, and
issues in third-party dependencies that are already public (report those
upstream).

## Disclosure

Reports are handled on a best-effort basis. There is no bug bounty. Please give
the maintainers a reasonable window to ship a fix before publishing details.
