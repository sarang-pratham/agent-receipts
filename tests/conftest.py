import subprocess

import pytest


@pytest.fixture
def repo(tmp_path):
    def git(*args) -> str:
        return subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True).stdout

    def commit(files: dict[str, str]) -> str:
        for path, text in files.items():
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_text(text)
        git("add", "-A")
        git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "change")
        return git("rev-parse", "HEAD").strip()

    git("init", "-q")
    return tmp_path, commit
