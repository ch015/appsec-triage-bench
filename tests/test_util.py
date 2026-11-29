import math

import pytest

from appsec_triage_bench.util import canonical_json, stable_hash_int, tree_sha256


def test_canonical_json_sorts_rounds_and_rejects_nan():
    assert canonical_json({"b": 1, "a": 0.1234567891}) == '{\n  "a": 0.123457,\n  "b": 1\n}\n'
    assert canonical_json({"x": -0.0}) == '{\n  "x": 0.0\n}\n'
    with pytest.raises(ValueError):
        canonical_json({"x": math.nan})


def test_tree_hash_ignores_mtime_and_depends_on_content(tmp_path):
    (tmp_path / "a.txt").write_text("1")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_text("2")
    h1, n1 = tree_sha256(tmp_path)
    (tmp_path / "a.txt").write_text("1")  # rewrite, same content
    assert tree_sha256(tmp_path) == (h1, n1) and n1 == 2
    (tmp_path / "a.txt").write_text("changed")
    assert tree_sha256(tmp_path)[0] != h1


def test_stable_hash_int_is_process_independent():
    assert stable_hash_int("a", 1) == stable_hash_int("a", 1)
    # Pinned value: Python's built-in hash() would change between processes.
    assert stable_hash_int("a", 1) == 9484037261928657086
