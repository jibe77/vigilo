"""Resume a failed run: reset point, secret re-issue, source restore, API endpoint."""
from __future__ import annotations

import hashlib
import os
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from temporalio.api.enums.v1 import EventType as ET
from temporalio.api.history.v1 import HistoryEvent
from temporalio.converter import DataConverter

from src.webapi.engine.base import ResumeError
from src.webapi.engine.common import pick_reset_event_id, secrets_key_from_history
from src.webapi.models import RUN_FAILED, RUN_RUNNING, ROLE_USER, Run, RunSecret
from src.webapi.settings import Settings
from tests.webapi.conftest import _make_user, _token

# --------------------------------------------------------------------------- history


def _ev(event_id: int, event_type) -> HistoryEvent:
    return HistoryEvent(event_id=event_id, event_type=event_type)


def _activity_failed(event_id: int, scheduled: int) -> HistoryEvent:
    ev = _ev(event_id, ET.EVENT_TYPE_ACTIVITY_TASK_FAILED)
    ev.activity_task_failed_event_attributes.scheduled_event_id = scheduled
    return ev


def _child_failed(event_id: int, initiated: int) -> HistoryEvent:
    ev = _ev(event_id, ET.EVENT_TYPE_CHILD_WORKFLOW_EXECUTION_FAILED)
    ev.child_workflow_execution_failed_event_attributes.initiated_event_id = initiated
    return ev


def _started(input_obj) -> HistoryEvent:
    ev = _ev(1, ET.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED)
    payloads = DataConverter.default.payload_converter.to_payloads([input_obj])
    ev.workflow_execution_started_event_attributes.input.payloads.extend(payloads)
    return ev


# A run that failed in its last step (the reporter), as in a real history.
FAILED_REPORTER = [
    _ev(1, ET.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED),
    _ev(4, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
    _ev(5, ET.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED),          # an earlier, successful step
    _ev(8, ET.EVENT_TYPE_ACTIVITY_TASK_COMPLETED),
    _ev(10, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
    _ev(11, ET.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED),         # the reporter
    _activity_failed(14, scheduled=11),
    _ev(17, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
    _ev(18, ET.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED),         # log_workflow_complete
    _ev(19, ET.EVENT_TYPE_ACTIVITY_TASK_COMPLETED),
    _ev(22, ET.EVENT_TYPE_WORKFLOW_EXECUTION_FAILED),
]


class TestPickResetEvent:
    def test_resets_to_the_task_that_scheduled_the_failed_activity(self):
        # Not 17 (after the failure) and not 4 (an older task): the one right before 11.
        assert pick_reset_event_id(FAILED_REPORTER) == 10

    def test_child_workflow_failure(self):
        events = [
            _ev(1, ET.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED),
            _ev(6, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
            _ev(7, ET.EVENT_TYPE_START_CHILD_WORKFLOW_EXECUTION_INITIATED),
            _child_failed(12, initiated=7),
            _ev(20, ET.EVENT_TYPE_WORKFLOW_EXECUTION_FAILED),
        ]
        assert pick_reset_event_id(events) == 6

    def test_takes_the_last_failure(self):
        events = [
            _ev(3, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
            _ev(4, ET.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED),
            _activity_failed(6, scheduled=4),               # an optional step, tolerated
            _ev(9, ET.EVENT_TYPE_WORKFLOW_TASK_COMPLETED),
            _ev(10, ET.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED),
            _activity_failed(12, scheduled=10),             # the one that ended the run
            _ev(15, ET.EVENT_TYPE_WORKFLOW_EXECUTION_FAILED),
        ]
        assert pick_reset_event_id(events) == 9

    def test_no_failed_step_is_refused(self):
        with pytest.raises(ResumeError):
            pick_reset_event_id([_ev(1, ET.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED)])


class TestSecretsKey:
    def test_key_comes_from_the_original_input(self):
        events = [_started({"secrets": {"ref": "r", "key": "k-123"}, "web_url": "x"})]
        assert secrets_key_from_history(events) == "k-123"

    def test_none_when_the_run_held_no_secret(self):
        assert secrets_key_from_history([_started({"web_url": "x"})]) is None


# --------------------------------------------------------------------------- engine


def _settings(**kw) -> Settings:
    return Settings(_env_file=None, **kw)


def _run(tmp_path) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(), session_id="sess-abc123", workflow_id="sess-abc123", task_queue=None,
        container_id=None, status=RUN_FAILED, current_phase="report", commit_sha=None,
        data_dir=str(tmp_path / "run"), finished_at="then", error_summary="boom",
        notified=True, notify_attempts=3,
    )


def _job(**kw) -> SimpleNamespace:
    base = dict(target_url="http://target.test", stage_preset="full",
                target_credential_id=None, created_by=uuid.uuid4())
    base.update(kw)
    return SimpleNamespace(**base)


def _repo(**kw) -> SimpleNamespace:
    base = dict(
        id=uuid.uuid4(), source_type="upload", default_credential_id=None,
        gitlab_url=None, push_patches=False, scan_config={}, pipeline_config={},
    )
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture(autouse=True)
def _db(monkeypatch, session_maker):
    monkeypatch.setattr("src.webapi.db._session_maker", lambda: session_maker)


@pytest.fixture
def stage_calls(monkeypatch):
    """prepare_repo stands in for a clone/extract: it just writes a file."""
    calls: list[str] = []

    def _prepare(*, source_type, repo_dir, **kw):
        os.makedirs(repo_dir, exist_ok=True)
        with open(os.path.join(repo_dir, "app.py"), "w") as fh:
            fh.write("print('hi')\n")
        calls.append(repo_dir)
        return repo_dir

    monkeypatch.setattr("src.webapi.ingestion.prepare_repo", _prepare)
    return calls


def _engine(monkeypatch, tmp_path, *, status=3, events=FAILED_REPORTER, reset=None):
    from src.webapi.engine.temporal import TemporalEngine

    monkeypatch.setattr(
        "src.webapi.engine.temporal.get_settings",
        lambda: _settings(jobs_data_dir=str(tmp_path / "jobs"), uploads_dir=str(tmp_path / "up")),
    )
    engine = TemporalEngine()

    async def _history():
        for e in events:
            yield e

    handle = MagicMock()
    handle.describe = AsyncMock(return_value=SimpleNamespace(status=SimpleNamespace(value=status)))
    handle.fetch_history_events = MagicMock(side_effect=lambda: _history())
    client = MagicMock()
    client.namespace = "default"
    client.get_workflow_handle = MagicMock(return_value=handle)
    client.workflow_service.reset_workflow_execution = reset or AsyncMock()
    monkeypatch.setattr(engine, "_client", AsyncMock(return_value=client))
    return engine, client, handle


class TestTemporalResume:
    async def test_resets_the_workflow_and_marks_the_run_running(
        self, monkeypatch, tmp_path, stage_calls
    ):
        engine, client, _ = _engine(monkeypatch, tmp_path)
        run = _run(tmp_path)
        await engine.resume(run, _job(), _repo())

        req = client.workflow_service.reset_workflow_execution.call_args.args[0]
        assert req.workflow_execution.workflow_id == "sess-abc123"
        assert req.workflow_task_finish_event_id == 10
        assert req.namespace == "default"
        assert run.status == RUN_RUNNING
        assert run.error_summary is None and run.finished_at is None
        assert run.notified is False and run.notify_attempts == 0

    async def test_restores_the_reclaimed_source_next_to_the_outputs(
        self, monkeypatch, tmp_path, stage_calls
    ):
        engine, _, _ = _engine(monkeypatch, tmp_path)
        run = _run(tmp_path)
        vigilo = os.path.join(run.data_dir, "repo", ".vigilo", "sess")
        os.makedirs(vigilo)  # what a finished run keeps
        await engine.resume(run, _job(), _repo())
        assert os.path.isfile(os.path.join(run.data_dir, "repo", "app.py"))
        assert os.path.isdir(vigilo)  # outputs untouched
        assert not os.path.exists(os.path.join(run.data_dir, "repo.resume"))

    async def test_keeps_a_checkout_that_is_still_there(
        self, monkeypatch, tmp_path, stage_calls
    ):
        engine, _, _ = _engine(monkeypatch, tmp_path)
        run = _run(tmp_path)
        os.makedirs(os.path.join(run.data_dir, "repo"))
        with open(os.path.join(run.data_dir, "repo", "kept.py"), "w") as fh:
            fh.write("x")
        await engine.resume(run, _job(), _repo())
        assert stage_calls == []

    async def test_reissues_secrets_under_the_original_key(
        self, monkeypatch, tmp_path, stage_calls, session_maker
    ):
        events = [_started({"secrets": {"ref": "r", "key": "orig-key"}}), *FAILED_REPORTER[1:]]
        engine, _, _ = _engine(monkeypatch, tmp_path, events=events)
        monkeypatch.setattr(engine, "_resolve_token", AsyncMock(return_value="glpat-secret"))
        run = _run(tmp_path)
        repo = _repo(source_type="gitlab", gitlab_url="https://gl.example/g/x.git",
                     default_credential_id=uuid.uuid4(), push_patches=True)
        await engine.resume(run, _job(), repo)
        async with session_maker() as s:
            rec = await s.get(RunSecret, run.id)
        assert rec is not None
        # the replayed workflow presents "orig-key": the record must answer to it
        assert rec.key_hash == hashlib.sha256(b"orig-key").hexdigest()

    @pytest.mark.parametrize("status", [1, 2, 4])
    async def test_only_failed_runs_are_resumable(self, monkeypatch, tmp_path, status):
        engine, client, _ = _engine(monkeypatch, tmp_path, status=status)
        run = _run(tmp_path)
        with pytest.raises(ResumeError, match="failed run"):
            await engine.resume(run, _job(), _repo())
        client.workflow_service.reset_workflow_execution.assert_not_awaited()

    async def test_expired_history_is_a_clear_error(self, monkeypatch, tmp_path):
        engine, _, handle = _engine(monkeypatch, tmp_path)
        handle.describe = AsyncMock(side_effect=RuntimeError("workflow not found"))
        with pytest.raises(ResumeError, match="no longer available"):
            await engine.resume(_run(tmp_path), _job(), _repo())

    async def test_failed_reset_leaves_no_secret_and_no_status_change(
        self, monkeypatch, tmp_path, stage_calls, session_maker
    ):
        events = [_started({"secrets": {"ref": "r", "key": "k"}}), *FAILED_REPORTER[1:]]
        engine, _, _ = _engine(
            monkeypatch, tmp_path, events=events,
            reset=AsyncMock(side_effect=RuntimeError("temporal said no")),
        )
        monkeypatch.setattr(engine, "_resolve_token", AsyncMock(return_value="tok"))
        run = _run(tmp_path)
        repo = _repo(source_type="gitlab", gitlab_url="https://gl.example/g/x.git",
                     default_credential_id=uuid.uuid4(), push_patches=True)
        with pytest.raises(ResumeError, match="temporal said no"):
            await engine.resume(run, _job(), repo)
        assert run.status == RUN_FAILED and run.error_summary == "boom"
        async with session_maker() as s:
            assert await s.get(RunSecret, run.id) is None

    async def test_run_without_workflow_is_refused(self, monkeypatch, tmp_path):
        engine, _, _ = _engine(monkeypatch, tmp_path)
        run = _run(tmp_path)
        run.workflow_id = None
        with pytest.raises(ResumeError, match="never started"):
            await engine.resume(run, _job(), _repo())


# --------------------------------------------------------------------------- API


async def _failed_run(client, token, session_maker) -> dict:
    h = {"Authorization": f"Bearer {token}"}
    repo = (await client.post("/repositories", headers=h,
                              json={"name": "acme", "source_type": "upload"})).json()
    job = (await client.post("/jobs", headers=h, json={
        "repository_id": repo["id"], "name": "j", "stage_preset": "vuln"})).json()
    run = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    async with session_maker() as s:
        row = await s.get(Run, uuid.UUID(run["id"]))
        row.status = RUN_FAILED
        row.error_summary = "OutputValidationError: Agent reporter failed"
        await s.commit()
    return run


class TestResumeEndpoint:
    async def test_resumes_a_failed_run(self, client, user_token, session_maker, fake_engine):
        run = await _failed_run(client, user_token, session_maker)
        resp = await client.post(f"/runs/{run['id']}/resume",
                                 headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "running"
        assert resp.json()["error_summary"] is None
        assert fake_engine.resumed == [run["id"]]

    async def test_running_run_cannot_be_resumed(self, client, user_token, fake_engine):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = (await client.post("/repositories", headers=h,
                                  json={"name": "a", "source_type": "upload"})).json()
        job = (await client.post("/jobs", headers=h, json={
            "repository_id": repo["id"], "name": "j", "stage_preset": "vuln"})).json()
        run = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
        resp = await client.post(f"/runs/{run['id']}/resume", headers=h)
        assert resp.status_code == 409
        assert fake_engine.resumed == []

    async def test_unrelated_user_is_refused(self, client, user_token, session_maker, fake_engine):
        run = await _failed_run(client, user_token, session_maker)
        await _make_user(session_maker, "nope@example.com", "noppass123", ROLE_USER)
        other = await _token(client, "nope@example.com", "noppass123")
        resp = await client.post(f"/runs/{run['id']}/resume",
                                 headers={"Authorization": f"Bearer {other}"})
        assert resp.status_code == 403
        assert fake_engine.resumed == []

    async def test_engine_refusal_is_a_409_and_the_run_stays_failed(
        self, client, user_token, session_maker, fake_engine
    ):
        run = await _failed_run(client, user_token, session_maker)
        fake_engine.resume = AsyncMock(side_effect=ResumeError("history expired"))
        resp = await client.post(f"/runs/{run['id']}/resume",
                                 headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 409
        assert resp.json()["detail"] == "history expired"
        again = await client.get(f"/runs/{run['id']}",
                                 headers={"Authorization": f"Bearer {user_token}"})
        assert again.json()["status"] == "failed"

    async def test_unknown_run_is_404(self, client, user_token):
        resp = await client.post(f"/runs/{uuid.uuid4()}/resume",
                                 headers={"Authorization": f"Bearer {user_token}"})
        assert resp.status_code == 404
