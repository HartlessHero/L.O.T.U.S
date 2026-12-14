# Legal notice

**Status: pre-release engineering artifact. Legal review is pending.**

This document describes the current position; it is not legal advice and does
not create a license or a warranty.

## Production use

Lotus Bearer is under active development and has not completed an external
security audit or penetration test. Do not use it with production credentials,
regulated data, or in a production environment. The schema, APIs, storage
format, and security properties may change without notice.

## License

Lotus Bearer is proprietary software. Copyright © 2026 the Lotus Bearer
authors. All rights reserved. No license is granted to use, copy, modify,
distribute, sublicense, sell, host, or create derivative works except under a
separate written agreement. See [LICENSE](LICENSE).

## No warranty

The software is provided "as is", without warranty of any kind. The authors and
copyright holders are not liable for any claim, damages, or other liability
arising from the software or its use. This summary is qualified by the LICENSE
file.

## Security review

There has been no external threat-model review, code audit, or GUI/API
penetration test. The local audit chain is tamper-evident only against edits
inside the retained log; the off-host anchor is not implemented. A compromised
host with an unlocked vault can read what the daemon can read. Do not represent
the software as audited, certified, or production-ready.

## Export control and cryptography

The software implements post-quantum cryptography and uses encryption. Export,
import, and use of cryptographic software are regulated in many jurisdictions.
Users are responsible for determining and complying with the laws that apply to
them, including export-control and sanctions rules.

## Third-party components

Third-party Rust crates remain under their own licenses. The dependency graph is
recorded in `Cargo.lock`; the policy configuration is in `deny.toml`. A
dependency-license review is part of the pending legal review and is not
complete merely because the build passes.

## Data protection

The vault stores credential metadata and encrypted secrets. Audit records
contain sensitive metadata such as who accessed what and when, even when event
bodies are encrypted. Operators are responsible for lawful basis, retention,
access control, breach notification, and any sector-specific obligations that
apply to their use.

## Names and marks

"Lotus Bearer" and the project logo are used as project identifiers. No
trademark license is granted. Do not imply endorsement or certification by the
authors.

## Review checklist

Before any production or commercial use, complete at least:

- External threat-model review and GUI/API penetration test.
- License and dependency review, including attribution obligations.
- Export-control and sanctions review for the intended jurisdictions.
- Privacy and retention review for the audit metadata.
- A written license or commercial agreement with the copyright holder.

Contact the repository owner through GitHub for licensing or review questions.
