"""Optional online check (deselected by default): `uv run pytest -m network`."""

import pytest

from appsec_triage_bench.datasets.fetch import fetch


@pytest.mark.network
def test_fetch_sarif_schema(repo_root, tmp_path):
    rep = fetch("specs/standards/sarif-2.1.0-schema.yaml", tmp_path)
    assert rep.verified["files"]["sarif-schema-2.1.0.json"]
