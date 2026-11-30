"""Delivery must work from the depth-1 checkout that rebuild_git_from_remote leaves."""
from __future__ import annotations

import os
import subprocess

import pytest

from src.services import git_push

_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
}


def _git(*args: str, cwd) -> str:
    out = subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
        env={**os.environ, **_ENV},
    )
    return out.stdout.strip()


@pytest.fixture
def shallow_checkout(tmp_path):
    """An upstream with history, a depth-1 clone of it (what the rebuild produces) with
    one fix branch on top, and a full bare repository standing in for the remote."""
    up = tmp_path / "upstream"
    up.mkdir()
    _git("init", "-q", "-b", "master", cwd=up)
    for i in range(3):
        (up / "a.txt").write_text(f"{i}\n" * (i + 1))
        _git("add", "-A", cwd=up)
        _git("commit", "-qm", f"c{i}", cwd=up)
    remote = tmp_path / "remote.git"
    _git("clone", "-q", "--bare", str(up), str(remote), cwd=tmp_path)
    repo = tmp_path / "repo"
    _git("clone", "-q", "--depth=1", "--single-branch", f"file://{up}", str(repo), cwd=tmp_path)
    assert _git("rev-parse", "--is-shallow-repository", cwd=repo) == "true"
    _git("checkout", "-q", "-b", "fix/VG-001", cwd=repo)
    (repo / "a.txt").write_text("fixed\n")
    _git("commit", "-qam", "fix", cwd=repo)
    tip = _git("rev-parse", "HEAD", cwd=repo)
    _git("checkout", "-q", "master", cwd=repo)
    return repo, remote, tip


async def test_branch_of_a_shallow_checkout_is_staged(shallow_checkout, tmp_path, monkeypatch):
    repo, remote, tip = shallow_checkout
    pushed = {}

    async def fake_push(bare, push_url, ref, token):
        pushed["ref"] = ref
        # a real push from the staged repository to the full-history remote
        # plain git: the hardened env of _run_git only allows https
        out = subprocess.run(
            ["git", "push", str(remote), f"{ref}:{ref}"], cwd=bare,
            capture_output=True, text=True,
        )
        return out.returncode, out.stderr

    monkeypatch.setattr(git_push, "_push_ref", fake_push)
    tmp = tmp_path / "push-tmp"
    tmp.mkdir()
    rc, err = await git_push._push_from_clean_repo(
        str(repo), str(tmp), "https://example.invalid/x.git", "fix/VG-001", tip, "tok")
    assert rc == 0, err
    assert pushed["ref"] == "refs/heads/fix/VG-001"
    assert _git("rev-parse", "refs/heads/fix/VG-001", cwd=remote) == tip


async def test_unstaged_branch_is_not_reported_as_a_concurrent_change(tmp_path, monkeypatch):
    """When git stages nothing, the message names a staging failure."""
    calls = []

    async def fake_run_git(args, cwd, token=None, timeout=300, protocols=None):
        calls.append(args[1])
        if args[1] == "init":
            os.makedirs(args[-1], exist_ok=True)
            return 0, "", ""
        if args[1] == "fetch":
            return 0, "", "warning: rejected refs/heads/fix/X because of reasons"
        return 128, "", "fatal: Needed a single revision"

    monkeypatch.setattr(git_push, "_run_git", fake_run_git)
    rc, err = await git_push._push_from_clean_repo(
        str(tmp_path), str(tmp_path), "https://example.invalid/x.git", "fix/X", "a" * 40, "tok")
    assert rc == 1
    assert "could not stage fix/X" in err and "rejected" in err
    assert "changed while" not in err
