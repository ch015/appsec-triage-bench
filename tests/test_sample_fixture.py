import subprocess
import sys


def test_committed_sample_matches_generator(repo_root):
    r = subprocess.run([sys.executable, "-I", "scripts/make_sample_fixture.py", "--check"],
                       capture_output=True, text=True, cwd=repo_root)
    assert r.returncode == 0, r.stderr
