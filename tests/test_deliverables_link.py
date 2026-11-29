"""_ensure_deliverables_link keeps <repo>/deliverables on the run's own workspace."""
from __future__ import annotations

from src.temporal.activities import ActivityInput, _ensure_deliverables_link


def _setup(tmp_path):
    repo = tmp_path / "job" / "repo"
    ws = repo / ".vigilo" / "s1" / "deliverables"
    ws.mkdir(parents=True)
    other = tmp_path / "other" / "deliverables"
    other.mkdir(parents=True)
    ai = ActivityInput(repo_path=str(repo), workflow_id="w", session_id="s1")
    return repo, ws, other, ai


def test_correct_link_is_left_alone(tmp_path):
    repo, ws, _other, ai = _setup(tmp_path)
    (repo / "deliverables").symlink_to(ws)
    assert _ensure_deliverables_link(ai) is False
    assert (repo / "deliverables").resolve() == ws.resolve()


def test_link_to_another_run_is_repointed(tmp_path):
    repo, ws, other, ai = _setup(tmp_path)
    (repo / "deliverables").symlink_to(other)
    assert _ensure_deliverables_link(ai) is True
    assert (repo / "deliverables").resolve() == ws.resolve()


def test_missing_link_is_created(tmp_path):
    repo, ws, _other, ai = _setup(tmp_path)
    assert _ensure_deliverables_link(ai) is True
    assert (repo / "deliverables").resolve() == ws.resolve()


def test_real_directory_is_never_touched(tmp_path):
    repo, _ws, _other, ai = _setup(tmp_path)
    (repo / "deliverables").mkdir()
    (repo / "deliverables" / "keep.txt").write_text("x")
    assert _ensure_deliverables_link(ai) is False
    assert (repo / "deliverables" / "keep.txt").read_text() == "x"


def test_no_workspace_means_no_link(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    ai = ActivityInput(repo_path=str(repo), workflow_id="w", session_id="nope")
    assert _ensure_deliverables_link(ai) is False
    assert not (repo / "deliverables").exists()
