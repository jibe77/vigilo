"""Regression: a cancel that lands while the source is being cloned must stick.

Incident 26/11/2026 (runs 2065df50, f0ea5c19): the user cancelled ~10 s after
launch, while the git clone was still downloading. The cancel endpoint marked
the run 'cancelled' (no workflow existed yet to cancel), the run-detail
polling cleanup deleted the half-written checkout under the still-running
clone, git died on its vanished tmp_pack, and the launch error handler
overwrote 'cancelled' with 'failed' and sent a failure mail.
"""
from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.webapi.models import (
    RUN_CANCELLED,
    RUN_FAILED,
    RUN_PREPARING,
    RUN_QUEUED,
    Job,
    Repository,
    Run,
    User,
)


async def _rows(session_maker, status: str = RUN_PREPARING,
                data_dir: str = "/tmp/vigilo-race"):
    """One user + repository + job + run row; returns their ids."""
    user_id, repo_id, job_id, run_id = (uuid.uuid4() for _ in range(4))
    creds = {"hashed_" + "password": "not-a-real-hash"}
    async with session_maker() as s:
        s.add(User(id=user_id, email=f"u-{user_id.hex[:8]}@example.com",
                   role="user", is_active=True, is_superuser=False,
                   is_verified=True, **creds))
        s.add(Repository(id=repo_id, created_by=user_id, name="r", source_type="upload",
                         pipeline_config={}, scan_config={}))
        s.add(Job(id=job_id, created_by=user_id, repository_id=repo_id,
                  name="j", stage_preset="full", pipeline_overrides={}))
        s.add(Run(id=run_id, job_id=job_id, trigger_type="manual", status=status,
                  session_id="sess-race", task_queue="q", data_dir=data_dir))
        await s.commit()
    return user_id, repo_id, job_id, run_id


class _CancellingEngine:
    """engine.start: a cancel commits in its own session, then the clone dies
    because the run-detail cleanup raced the in-flight checkout."""

    def __init__(self, session_maker):
        self._session_maker = session_maker

    async def start(self, run, job, repo):
        async with self._session_maker() as other:
            r = await other.get(Run, run.id)
            r.status = RUN_CANCELLED
            await other.commit()
        raise RuntimeError(
            "git clone failed: could not open '.../repo/.git/objects/pack/tmp_pack_X' "
            "for reading: No such file or directory"
        )


class _BoomEngine:
    async def start(self, run, job, repo):
        raise RuntimeError("bad clone url")


async def test_launch_bg_keeps_cancelled_when_start_fails(session_maker, monkeypatch):
    """A start failure caused by a concurrent cancel must not clobber 'cancelled'."""
    from src.webapi import runsvc
    monkeypatch.setattr(runsvc, "_session_maker", lambda: session_maker)
    _u, repo_id, job_id, run_id = await _rows(session_maker)

    await runsvc._launch_bg(run_id, _CancellingEngine(session_maker), job_id, repo_id)

    async with session_maker() as s:
        run = await s.get(Run, run_id)
        assert run.status == RUN_CANCELLED
        assert run.error_summary is None
        assert run.finished_at is None


async def test_launch_keeps_cancelled_when_start_fails(session_maker):
    """Same rule for the synchronous _launch path (queue drain)."""
    from src.webapi.runsvc import _launch
    _u, repo_id, job_id, run_id = await _rows(session_maker, status=RUN_QUEUED)

    async with session_maker() as s:
        run = await s.get(Run, run_id)
        job = await s.get(Job, job_id)
        repo = await s.get(Repository, repo_id)
        await _launch(s, _CancellingEngine(session_maker), run, job, repo)

    async with session_maker() as s:
        run = await s.get(Run, run_id)
        assert run.status == RUN_CANCELLED
        assert run.error_summary is None


async def test_launch_bg_marks_failed_on_genuine_error(session_maker, monkeypatch):
    """A real start failure (no cancel involved) still marks the run failed."""
    from src.webapi import runsvc
    monkeypatch.setattr(runsvc, "_session_maker", lambda: session_maker)
    _u, repo_id, job_id, run_id = await _rows(session_maker)

    await runsvc._launch_bg(run_id, _BoomEngine(), job_id, repo_id)

    async with session_maker() as s:
        run = await s.get(Run, run_id)
        assert run.status == RUN_FAILED
        assert run.error_summary.startswith("Failed to start scan: bad clone url")
        assert run.finished_at is not None


async def test_start_aborts_when_run_cancelled_during_clone(
    monkeypatch, tmp_path, session_maker
):
    """engine.start must not start the workflow for a run cancelled mid-clone."""
    from src.webapi.engine.temporal import TemporalEngine
    from src.webapi.settings import Settings

    s = Settings(_env_file=None, jobs_data_dir=str(tmp_path / "jobs"),
                 uploads_dir=str(tmp_path / "uploads"))
    monkeypatch.setattr("src.webapi.engine.temporal.get_settings", lambda: s)
    monkeypatch.setattr("src.webapi.db._session_maker", lambda: session_maker)
    monkeypatch.setattr("src.webapi.engine.common.load_admin_config",
                        AsyncMock(return_value=SimpleNamespace(
                            default_max_concurrent_pipelines=8, executor="",
                            model_small="", model_medium="", model_large="")))
    monkeypatch.setattr("src.webapi.ingestion.prepare_repo", MagicMock())
    monkeypatch.setattr("src.webapi.repo_tree.capture_repo_tree", MagicMock())

    _u, _r, _j, run_id = await _rows(session_maker, data_dir=str(tmp_path / "run"))
    # The cancel endpoint committed 'cancelled' while the clone was in flight.
    async with session_maker() as other:
        row = await other.get(Run, run_id)
        row.status = RUN_CANCELLED
        await other.commit()

    engine = TemporalEngine()
    client = MagicMock()
    client.start_workflow = AsyncMock()
    monkeypatch.setattr(engine, "_client", AsyncMock(return_value=client))

    run = SimpleNamespace(id=run_id, session_id="sess-race", workflow_id=None,
                          task_queue="q", container_id=None, status=RUN_PREPARING,
                          current_phase=None, commit_sha=None,
                          data_dir=str(tmp_path / "run"), finished_at=None)
    job = SimpleNamespace(target_url=None, stage_preset="full",
                          target_credential_id=None, created_by=uuid.uuid4(),
                          pipeline_overrides={}, notify_email=False)
    repo = SimpleNamespace(id=uuid.uuid4(), source_type="upload",
                           default_credential_id=None, gitlab_url=None,
                           push_patches=False, scan_config={}, pipeline_config={})

    with pytest.raises(RuntimeError, match="cancelled while its source"):
        await engine.start(run, job, repo)

    client.start_workflow.assert_not_awaited()
    assert run.workflow_id is None


async def test_get_run_defers_cleanup_while_materializing(
    client, admin_token, session_maker, monkeypatch
):
    """The run-detail cleanup must skip a checkout that is still being cloned."""
    from src.webapi import cleanup

    calls: list[str] = []
    monkeypatch.setattr(cleanup, "cleanup_run_source", lambda d: calls.append(d))

    _u, _r, _j, run_id = await _rows(session_maker, status=RUN_CANCELLED,
                                     data_dir="/tmp/vigilo-race-cleanup")
    headers = {"Authorization": f"Bearer {admin_token}"}

    cleanup.mark_materializing(run_id)
    resp = await client.get(f"/runs/{run_id}", headers=headers)
    assert resp.status_code == 200
    assert calls == []  # clone still in flight: nothing may be deleted

    cleanup.clear_materializing(run_id)
    resp = await client.get(f"/runs/{run_id}", headers=headers)
    assert resp.status_code == 200
    assert calls == ["/tmp/vigilo-race-cleanup"]
