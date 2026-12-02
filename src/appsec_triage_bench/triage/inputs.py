"""Read SARIF 2.1.0 logs from real tools into triage items.

Handled producers (checked against real output, see docs/real-world-validation.md):
Semgrep CE, CodeQL, Bandit, SpotBugs (+ Find Security Bugs), gosec and Trivy. Any other
SARIF 2.1.0 producer is read through the generic fields (ruleId, level, locations,
``security-severity``, CWE tags/taxa). ``.sarif.gz`` / ``.json.gz`` files are accepted.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..normalize.sarif import (
    PLACEHOLDER_FINGERPRINTS,
    _descriptor,
    effective_level,
    extract_cwes,
    structural_errors,
)
from ..util import sha256_bytes

MAX_INPUT_BYTES = 2 * 1024 ** 3  # refuse > 2 GiB uncompressed: almost surely a mistake

_VULN_ID = re.compile(r"^(CVE-\d{4}-\d+|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|"
                      r"GO-\d{4}-\d+|RUSTSEC-\d{4}-\d+|OSV-\d{4}-\d+)$", re.I)
_PKG_FIELDS = {"package": re.compile(r"(?im)^\s*Package:\s*(.+?)\s*$"),
               "installed": re.compile(r"(?im)^\s*Installed Version:\s*(.+?)\s*$"),
               "fixed": re.compile(r"(?im)^\s*Fixed Version:\s*(.*?)\s*$")}
_CONF_TAG = re.compile(r"(?i)^(high|medium|low) confidence$")

# Known tool CWE choices that hide agreement between tools. Bandit 1.9.4 tags these
# rules with a broader CWE than the weakness they detect (its SARIF, checked
# 2026-12-02): eval/exec as CWE-78 (OS command), yaml.load and the XML parser checks as
# CWE-20 (input validation). Triage reads them as the specific weakness so that, e.g.,
# Bandit B307 and another tool's eval finding on the same line merge. The original
# CWEs stay in ``tool_cwe``. Same table as specs/cwe/benchmark-python.yaml.
CWE_CORRECTIONS: dict[tuple[str, str], list[int]] = {
    **{("bandit", r): [94] for r in ("B102", "B307")},
    ("bandit", "B506"): [502],
    **{("bandit", f"B{n}"): [611] for n in (*range(313, 321), *range(405, 411))},
}


class InputError(ValueError):
    """A user input is unusable; the message says which file and why."""


@dataclass
class Item:
    """One result of one tool, with the fields triage needs."""

    key: str                     # "<input>:<run>:<result>" (stable within one triage)
    input_index: int
    run_index: int
    result_index: int
    tool: str
    tool_version: str | None
    rule_id: str
    rule_name: str | None
    rule_text: str | None
    help_uri: str | None
    kind: str                    # sast | sca | secret | config
    level: str
    security_severity: float | None
    tool_severity: str | None    # tool's own wording (Bandit HIGH, Trivy CRITICAL, ...)
    confidence: str | None       # high | medium | low (normalised), None if unknown
    cwe: list[int]
    tool_cwe: list[int]          # as the tool wrote it (before CWE_CORRECTIONS)
    raw_uri: str | None
    uri: str | None              # repo-relative POSIX path when resolvable
    path_status: str             # ok | suffix | missing | no-repo | absolute | none
    start_line: int | None
    end_line: int | None
    start_col: int | None
    message: str
    flow_steps: int
    suppressed: str | None       # SARIF suppressions[].kind when present
    native_fingerprints: dict[str, str]
    snippet: str | None
    vuln_id: str | None = None
    package: str | None = None
    installed: str | None = None
    fixed: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class Input:
    path: str
    sha256: str
    size: int
    tools: list[str]
    results: int
    run_count: int
    automation_ids: list[str]


def read_sarif(path: str | Path) -> tuple[dict[str, Any], bytes]:
    p = Path(path)
    if not p.is_file():
        raise InputError(f"{path}: no such file")
    with p.open("rb") as fh:
        gz = fh.read(2) == b"\x1f\x8b"
    try:
        # Read at most MAX+1 bytes, also when decompressing, so a small .gz cannot make
        # the process allocate gigabytes before the size check.
        with (gzip.open(p, "rb") if gz else p.open("rb")) as fh:
            raw = fh.read(MAX_INPUT_BYTES + 1)
    except (OSError, EOFError) as exc:
        raise InputError(f"{path}: not a valid gzip file ({exc})") from exc
    if len(raw) > MAX_INPUT_BYTES:
        raise InputError(f"{path}: more than {MAX_INPUT_BYTES} bytes uncompressed; the limit "
                         f"is {MAX_INPUT_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise InputError(f"{path}: not UTF-8 text ({exc.reason} at byte {exc.start})") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: not JSON: {exc.msg} at line {exc.lineno} "
                         f"column {exc.colno}") from exc
    errs = structural_errors(doc)
    if errs:
        more = f" (+{len(errs) - 3} more)" if len(errs) > 3 else ""
        raise InputError(f"{path}: not a usable SARIF 2.1.0 log: {'; '.join(errs[:3])}{more}")
    return doc, raw


def _list(v: Any) -> list:
    """SARIF arrays; a lone string (a common producer mistake) is one element."""
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return v
    raise TypeError(f"expected an array, got {type(v).__name__}")


def _dict(v: Any) -> dict:
    if v is None:
        return {}
    if isinstance(v, dict):
        return v
    raise TypeError(f"expected an object, got {type(v).__name__}")


def _props(obj: dict | None) -> dict[str, Any]:
    p = (obj or {}).get("properties")
    return p if isinstance(p, dict) else {}


def _float(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 10.0 else None


def _confidence(tool: str, res: dict, desc: dict | None) -> str | None:
    rp, dp = _props(res), _props(desc)
    for v in (rp.get("issue_confidence"), rp.get("confidence"), dp.get("confidence")):
        if isinstance(v, str) and v.lower() in ("high", "medium", "low"):
            return v.lower()
    for tag in [*_list(dp.get("tags")), *_list(rp.get("tags"))]:
        m = _CONF_TAG.match(str(tag))
        if m:
            return m.group(1).lower()
    prec = dp.get("precision")
    # Semgrep writes precision "very-high" on every rule whatever its confidence, so
    # precision is only read for producers that set it per rule.
    if isinstance(prec, str) and not tool.lower().startswith("semgrep"):
        return {"very-high": "high", "high": "high", "medium": "medium",
                "low": "low"}.get(prec.lower())
    return None


def _tool_severity(res: dict, desc: dict | None) -> str | None:
    rp, dp = _props(res), _props(desc)
    for v in (rp.get("issue_severity"), rp.get("severity"), dp.get("problem.severity")):
        if isinstance(v, str):
            return v.upper()
    for tag in _list(dp.get("tags")):
        if str(tag).upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            return str(tag).upper()
    return None


def _text(v: Any) -> str | None:
    if isinstance(v, dict):
        t = v.get("text")
        return t if isinstance(t, str) else None
    return None


def _flow_steps(res: dict) -> int:
    best = 0
    for flow in _list(res.get("codeFlows")):
        for tf in _list(_dict(flow).get("threadFlows")):
            best = max(best, len(_list(_dict(tf).get("locations"))))
    return best


def _kind(tool: str, rule_id: str, tags: list[str], message: str) -> str:
    low = {t.lower() for t in tags}
    if _VULN_ID.match(rule_id) or "vulnerability" in low or "Installed Version:" in message:
        return "sca"
    if "secret" in low or tool.lower() in ("gitleaks", "trufflehog"):
        return "secret"
    if "misconfiguration" in low or "iac" in low:
        return "config"
    return "sast"


def _int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def load_items(paths: list[str], resolver) -> tuple[list[Item], list[Input], list[str]]:
    """Read every SARIF file. ``resolver(raw_uri, base_id, run) -> (uri, status)``."""
    items: list[Item] = []
    inputs: list[Input] = []
    warnings: list[str] = []
    for i, path in enumerate(paths):
        doc, raw = read_sarif(path)
        tools, n, autos = [], 0, []
        for r_i, run in enumerate(doc["runs"]):
            driver = run["tool"]["driver"]
            tool = str(driver["name"])
            tools.append(tool)
            auto = (run.get("automationDetails") or {}).get("id")
            if auto:
                autos.append(str(auto))
            version = driver.get("semanticVersion") or driver.get("version")
            for j, res in enumerate(run.get("results") or []):
                if not isinstance(res, dict):
                    raise InputError(f"{path}: runs[{r_i}].results[{j}] is not an object")
                n += 1
                try:
                    items.append(_item(i, r_i, j, res, run, tool, version, resolver,
                                       warnings, path))
                except (AttributeError, TypeError, ValueError, KeyError,
                        IndexError) as exc:
                    raise InputError(f"{path}: runs[{r_i}].results[{j}] does not have the "
                                     f"SARIF 2.1.0 structure ({type(exc).__name__}: {exc})"
                                     ) from exc
        inputs.append(Input(path=str(path), sha256=sha256_bytes(raw), size=len(raw),
                            tools=sorted(set(tools)), results=n, run_count=len(doc["runs"]),
                            automation_ids=autos))
    return items, inputs, warnings


def _item(i: int, r_i: int, j: int, res: dict, run: dict, tool: str, version: Any,
          resolver, warnings: list[str], path: str) -> Item:
    desc = _descriptor(res, run)
    rule_id = (res.get("ruleId") or (res.get("rule") or {}).get("id")
               or (desc or {}).get("id") or "<no rule id>")
    level, _ = effective_level(res, run)
    msg = _text(res.get("message")) or str((res.get("message") or {}).get("id") or "")
    dp, rp = _props(desc), _props(res)
    tags = [str(t) for t in [*_list(dp.get("tags")), *_list(rp.get("tags"))]]
    sev = _float(rp.get("security-severity"))
    if sev is None:
        sev = _float(dp.get("security-severity"))
    tool_cwe = extract_cwes(res, run)
    cwe = CWE_CORRECTIONS.get((tool.lower(), str(rule_id)), tool_cwe)
    locs = _list(res.get("locations"))
    phys = _dict(_dict(locs[0]).get("physicalLocation")) if locs else {}
    art = _dict(phys.get("artifactLocation"))
    raw_uri, base = art.get("uri"), art.get("uriBaseId")
    idx = art.get("index")
    artifacts = run.get("artifacts") or []
    if raw_uri is None and isinstance(idx, int) and 0 <= idx < len(artifacts):
        a_loc = (artifacts[idx] or {}).get("location") or {}
        raw_uri, base = a_loc.get("uri"), a_loc.get("uriBaseId", base)
    uri, status = resolver(raw_uri, base, run) if raw_uri else (None, "none")
    region = _dict(phys.get("region"))
    start = _int(region.get("startLine"))
    end = _int(region.get("endLine")) or start
    snippet = _text(region.get("snippet"))
    natives = {}
    for k, v in {**_dict(res.get("partialFingerprints")),
                 **_dict(res.get("fingerprints"))}.items():
        if str(v).strip().lower() not in PLACEHOLDER_FINGERPRINTS:
            natives[str(k)] = str(v)
    supp = None
    for s in res.get("suppressions") or []:
        if isinstance(s, dict) and s.get("status", "accepted") == "accepted":
            supp = str(s.get("kind") or "external")
            break
    kind = _kind(tool, str(rule_id), tags, msg)
    item = Item(
        key=f"{i}:{r_i}:{j}", input_index=i, run_index=r_i, result_index=j, tool=tool,
        tool_version=str(version) if version is not None else None, rule_id=str(rule_id),
        rule_name=(desc or {}).get("name"),
        rule_text=_text((desc or {}).get("shortDescription")),
        help_uri=(desc or {}).get("helpUri"), kind=kind, level=level,
        security_severity=sev, tool_severity=_tool_severity(res, desc),
        confidence=_confidence(tool, res, desc), cwe=cwe, tool_cwe=tool_cwe,
        raw_uri=raw_uri, uri=uri,
        path_status=status, start_line=start, end_line=end,
        start_col=_int(region.get("startColumn")), message=msg,
        flow_steps=_flow_steps(res), suppressed=supp, native_fingerprints=natives,
        snippet=snippet, tags=tags)
    if kind == "sca":
        fields = {k: (m.group(1) if (m := rx.search(msg)) else None)
                  for k, rx in _PKG_FIELDS.items()}
        item.package, item.installed = fields["package"], fields["installed"]
        item.fixed = fields["fixed"] or None
        item.vuln_id = str(rule_id).upper() if _VULN_ID.match(str(rule_id)) else None
    return item
