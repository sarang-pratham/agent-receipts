import subprocess
from pathlib import Path


class GitError(Exception):
    pass


class GitRepo:
    def __init__(self, root: Path):
        self.root = root

    def _git(self, *args: str) -> bytes:
        result = subprocess.run(["git", *args], cwd=self.root, capture_output=True)
        if result.returncode != 0:
            message = result.stderr.decode(errors="replace").strip()
            raise GitError(f"git {' '.join(args)}: {message}")
        return result.stdout

    def resolve(self, revision: str) -> str:
        return self._git("rev-parse", "--verify", f"{revision}^{{commit}}").decode().strip()

    def changed_since(self, sha: str) -> list[str]:
        # Compared with the files on disk rather than HEAD, so a local run
        # also sees uncommitted edits. In a Chainguard run the two are the same.
        tracked = self._git("diff", "--name-only", "-z", "--no-renames", sha)
        untracked = self._git("ls-files", "-z", "--others", "--exclude-standard")
        return sorted({p for p in (tracked + untracked).decode().split("\0") if p})


class Revision:
    """Files as they were at a commit, such as the pull request's base."""

    def __init__(self, repo: GitRepo, revision: str):
        self.repo = repo
        self.sha = repo.resolve(revision)

    def paths(self) -> list[str]:
        out = self.repo._git("ls-tree", "-r", "-z", "--name-only", self.sha)
        return [p for p in out.decode().split("\0") if p]

    def read(self, path: str) -> bytes | None:
        try:
            return self.repo._git("cat-file", "blob", f"{self.sha}:{path}")
        except GitError:
            return None


class WorkTree:
    """Files on disk. In a Chainguard run this is the pull request merged into its base."""

    def __init__(self, repo: GitRepo):
        self.repo = repo

    def paths(self) -> list[str]:
        # Untracked files count too, so a local run sees new files before
        # they are committed.
        out = self.repo._git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
        return sorted({p for p in out.decode().split("\0") if p})

    def read(self, path: str) -> bytes | None:
        try:
            return (self.repo.root / path).read_bytes()
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return None
