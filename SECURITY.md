# Security policy

LTS is security software, so vulnerabilities in LTS itself are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting instead:
**Security → Report a vulnerability** in this repository
([direct link](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/security/advisories/new)).

Please include the affected version (`lts --version` or *Settings → About LTS*), the platform and the steps to
reproduce. You will get an answer within a few days; fixes are released as a new version with a short advisory.

## Supported versions

Only the latest release receives fixes. The desktop app and `lts self-update` update automatically.

## Scope

In scope, for example: code execution or privilege escalation through LTS, bypassing update signature checks,
files escaping the quarantine, path traversal in archive scanning, leaking the abuse.ch key.

Not in scope: malware that LTS does not detect (signatures and rules only find known threats – please report the
sample to [MalwareBazaar](https://bazaar.abuse.ch) instead), and findings of the network check in networks you do
not own.
