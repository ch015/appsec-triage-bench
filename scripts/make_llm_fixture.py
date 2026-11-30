"""(Re)generate the mock LLM fixture for the sample experiment.

The responses come from ``synthetic_responder`` in ``triagers/llm.py``, a fixed
rule. They are NOT language-model output. They exist so that the LLM code path
(prompt building, provider interface, parsing, caching, scoring) can be tested
offline.

Usage (from the repository root):
    uv run python scripts/make_llm_fixture.py            # rewrite the fixture
    uv run python scripts/make_llm_fixture.py --check    # exit 1 if it would change
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import yaml

from appsec_triage_bench.pipeline import run

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "sample" / "llm" / "mock-responses.jsonl"
EXP = ROOT / "experiments" / "sample-llm-mock.yaml"


def generate(target: Path) -> None:
    exp = yaml.safe_load(EXP.read_text())
    for m in exp["methods"]:
        if m["id"] == "fp-llm-0shot":
            m["params"]["fixture"] = str(target)
            m["params"]["record_fixture"] = True
    with tempfile.TemporaryDirectory() as tmp:
        e = Path(tmp) / "exp.yaml"
        e.write_text(yaml.safe_dump(exp))
        for phase in ("dev", "test"):
            run(str(e), str(Path(tmp) / "r"), phase=phase, data_dir=str(Path(tmp) / "d"))
    rows = sorted({json.loads(x)["request_sha256"]: x for x in
                   target.read_text().splitlines() if x}.items())
    target.write_text("".join(r + "\n" for _, r in rows))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp) / "f.jsonl"
            generate(t)
            same = FIXTURE.is_file() and FIXTURE.read_text() == t.read_text()
        print("fixture matches" if same else "fixture differs", file=sys.stderr)
        return 0 if same else 1
    if FIXTURE.exists():
        FIXTURE.unlink()
    generate(FIXTURE)
    print(f"wrote {FIXTURE.relative_to(ROOT)} ({len(FIXTURE.read_text().splitlines())} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
