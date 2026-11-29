import io
import tarfile
import zipfile

import pytest
import yaml

from appsec_triage_bench.datasets.fetch import VerificationError, fetch
from appsec_triage_bench.util import sha256_bytes, sha256_file, tree_sha256


def make_tar(path, files, top="proj-abc"):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def write_spec(tmp_path, archive, files, tree_dir="src", kind="tar.gz", archive_sha=None):
    staging = tmp_path / "expected"
    for name, data in files.items():
        p = staging / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    tree_hash, count = tree_sha256(staging / tree_dir)
    spec = {"name": "demo", "source": {"kind": kind, "url": archive.as_uri(),
                                        "sha256": archive_sha or sha256_file(archive),
                                        "strip_components": 1},
            "verify": {"files": {"data.csv": sha256_bytes(files["data.csv"])},
                       "trees": {tree_dir: {"files": count, "sha256": tree_hash}}}}
    sp = tmp_path / "spec.yaml"
    sp.write_text(yaml.safe_dump(spec))
    return sp


FILES = {"data.csv": b"a,b\n", "src/A.java": b"class A {}\n", "src/B.java": b"class B {}\n"}


def test_fetch_file_url_and_verify(tmp_path):
    archive = tmp_path / "demo.tar.gz"
    make_tar(archive, FILES)
    spec = write_spec(tmp_path, archive, FILES)
    rep = fetch(spec, tmp_path / "data")
    assert not rep.archive_drift
    assert (tmp_path / "data" / "demo" / "src" / "A.java").read_bytes() == b"class A {}\n"
    assert rep.verified["trees"]["src"]["files"] == 2
    # Second call re-verifies the existing copy without downloading.
    archive.unlink()
    assert fetch(spec, tmp_path / "data").verified == rep.verified


def test_tampered_content_fails(tmp_path):
    archive = tmp_path / "demo.tar.gz"
    make_tar(archive, FILES)
    spec = write_spec(tmp_path, archive, FILES)
    make_tar(archive, {**FILES, "src/A.java": b"class A { evil(); }\n"})
    with pytest.raises(VerificationError, match="archive sha256"):
        fetch(spec, tmp_path / "data")
    with pytest.raises(VerificationError, match="tree src"):
        fetch(spec, tmp_path / "data", allow_archive_drift=True)


def test_archive_drift_allowed_when_content_matches(tmp_path):
    archive = tmp_path / "demo.tar.gz"
    make_tar(archive, FILES)
    spec = write_spec(tmp_path, archive, FILES, archive_sha="0" * 64)
    with pytest.raises(VerificationError):
        fetch(spec, tmp_path / "data")
    rep = fetch(spec, tmp_path / "data", allow_archive_drift=True)
    assert rep.archive_drift is True


def test_tar_path_traversal_rejected(tmp_path):
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    spec = tmp_path / "spec.yaml"
    spec.write_text(yaml.safe_dump({"name": "evil", "source": {
        "kind": "tar.gz", "url": archive.as_uri(), "sha256": sha256_file(archive)},
        "verify": {"files": {}}}))
    with pytest.raises(tarfile.TarError):
        fetch(spec, tmp_path / "data")
    assert not (tmp_path / "data" / "escape.txt").exists()


def test_zip_slip_rejected(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../escape.txt", "x")
    spec = tmp_path / "spec.yaml"
    spec.write_text(yaml.safe_dump({"name": "evilzip", "source": {
        "kind": "zip", "url": archive.as_uri(), "sha256": sha256_file(archive)},
        "verify": {"files": {}}}))
    with pytest.raises(VerificationError, match="escapes"):
        fetch(spec, tmp_path / "data")


def test_local_dataset_is_verified_in_place(repo_root):
    rep = fetch("specs/datasets/sample.yaml")
    assert rep.verified["trees"]["src/cases"]["files"] == 288
