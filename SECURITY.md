# Security policy

## Reporting a vulnerability in appsec-triage-bench

Please report vulnerabilities in this project privately through **GitHub private
vulnerability reporting**: open the repository's **Security** tab and choose **Report a
vulnerability** (https://github.com/ch015/appsec-triage-bench/security/advisories/new).
Do not open a public issue, pull request or discussion with the details.

Useful to include: the affected version or commit, the command and input that trigger
the problem (a minimal SARIF file is ideal), what happens, and what you expected.

What counts, for example:
- `atb triage` reading files outside `--repo` because of a crafted SARIF URI, or writing
  outside `--out-dir`;
- script or markup injection through SARIF text into `report.html` or `report.md`;
- `atb fetch` / `atb tools fetch` accepting a download whose SHA-256 does not match, or
  an archive that writes outside its target directory;
- a scan container that gets network access or a writable source mount although the
  documentation says it does not.

You should get a first answer within 14 days. Fixes are released with a CHANGELOG entry
and, where it helps users, a GitHub security advisory crediting the reporter (unless
you prefer not to be named).

Supported versions: the latest release on `main`. This is a small project without a
long-term support branch.

## Vulnerabilities found in analysed projects (DESIGN §11-4)

This project scans public open-source code (benchmarks, and the projects in
docs/real-world-validation.md). If a result looks like an unknown vulnerability in a
real project:

1. Check whether it is still present in the project's latest version.
2. If it is, report it privately through that project's own security policy (its
   SECURITY.md or advisory process), not here.
3. Keep the finding out of any public data or report until it is fixed and disclosed.

No result in this repository has been judged to be an unknown vulnerability; the tools'
output was not reviewed by a person for exploitability.

## What the code does on your machine

- `atb triage` reads the SARIF, baseline, decisions and KEV files you give it and the
  source files under `--repo`; it writes only into `--out-dir` and uses no network.
  Reports contain the tools' messages; review them before sharing if a scanner may have
  put secrets into its output.
- Network is used only by `atb fetch`, `atb tools fetch` and `atb deps resolve`. Every
  download is pinned (URL plus SHA-256, a hash-locked requirements file, or the Go
  checksum database); archives are extracted with path checks.
- `atb scan` runs analysis tools in containers with `--network none`, the source mounted
  read-only, images pinned by digest. It never executes the scanned code; the Java
  build for SpotBugs (`atb deps resolve --maven-build`) does run the project's Maven build
  on a copy, with network, so only use it on code you trust to build.
- No command calls a paid API unless you opt in explicitly (README, LLM section).
