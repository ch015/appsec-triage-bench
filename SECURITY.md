# Security policy

## Reporting a problem in this project

Please report vulnerabilities in appsec-triage-bench itself (for example unsafe
archive extraction in `atb fetch`) privately. Use GitHub's private vulnerability
reporting ("Security" tab → "Report a vulnerability") if it is enabled for the
repository. If it is not, open an issue that asks for a private contact and leave
out the details. Do not post the details publicly.

## Vulnerabilities found in benchmark targets (DESIGN §11-4)

This project analyses public open-source code. If a result looks like an
unknown vulnerability in a real project:

1. Check whether it is still present in the project's latest version.
2. If it is, report it privately through that project's own security policy
   (its SECURITY.md or advisory process), not here.
3. Keep the finding out of any public data or report until it is fixed and
   disclosed.

v0.1 analyses only OWASP Benchmark Java (intentionally vulnerable test code) and
a synthetic sample, so this case is not expected before v0.4 (real OSS).

## Scope of what the code does

- `atb fetch` is the only command that uses the network. It downloads public files
  pinned by URL and SHA-256 and refuses mismatches.
- No command executes downloaded code, runs analysis tools or calls paid APIs in v0.1.
