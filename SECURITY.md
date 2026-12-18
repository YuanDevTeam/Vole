# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and included in subsequent releases.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories on this repository so they can be triaged, reproduced, and fixed before public disclosure.

When reporting an issue, please include:

- Affected component, target platform, and commit or release version
- Clear reproduction steps or a minimal proof of concept
- Expected impact (for example, traffic leak, memory corruption, sandbox bypass, or credential disclosure)

## Scope

Security reports are especially welcome for:

- Traffic routing leaks, DNS leaks, or TUN isolation bypasses
- Outbound or inbound protocol parsing, framing, and TLS/ECH/REALITY verification issues
- Memory safety, unbounded resource growth, or FFI/JNI boundary vulnerabilities
- Credential or private key disclosure in logs, diagnostics, or error responses

We aim to acknowledge reports within 7 days and coordinate disclosure after a fix is verified.
