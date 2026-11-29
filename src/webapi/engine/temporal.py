"""Temporal-client execution engine (persistent-worker model).

The API ingests the repo onto a shared volume, then starts the white-box workflow
(``WhiteboxEngineWorkflow``) on the shared task queue via the Temporal client. A
persistent worker (compose service running
``python -m src.temporal.worker --serve --task-queue vigilo-pipeline``) executes it
and writes outputs to ``{data_dir}/repo/.vigilo/{session}/`` on the same shared
volume, which the API tails for logs/report.

Temporal workflows are durable, so this engine is ``durable`` (reconciliation
re-attaches rather than fails on restart).
"""
from __future__ import annotations

import asyncio
import logging
import os
import uuid

from src.webapi.engine.common import (
    build_run_extras,
    build_workflow_input,
    capture_source_info,
    drop_run_secrets,
    refresh_run,
)
from src.webapi.engine.common import (
    unwrap_failure as _unwrap_failure,  # noqa: F401  (re-export)
)
from src.webapi.engine.common import unwrap_failure
from src.webapi.models import (
    RUN_CANCELLED,
    RUN_PREPARING,
    RUN_RUNNING,
    Job,
    Repository,
    Run,
)
from src.webapi.settings import get_settings

logger = logging.getLogger(__name__)

# WorkflowExecutionStatus values a run can be resumed from: FAILED, TERMINATED, TIMED_OUT.
# (COMPLETED needs no resume; CANCELED is a deliberate stop.)
_RESUMABLE_STATUS_VALUES = frozenset({3, 5, 7})


class TemporalEngine:
    durable = True

    async def _client(self):
        from temporalio.client import Client
        return await Client.connect(get_settings().temporal_address)

    async def _resolve_token(self, credential_id, repo) -> str | None:
        """Decrypt the repository owner's GitLab token. Re-checks owner, kind and host
        binding right before decrypting; a failing check aborts the run start."""
        from src.webapi.db import _session_maker
        from src.webapi.credential_guard import CredentialRejected, validate_gitlab_credential
        from src.webapi.models import Credential
        from src.webapi.security.vault import build_vault
        async with _session_maker()() as session:
            cred = await session.get(Credential, credential_id)
            if cred is None:
                return None
            try:
                validate_gitlab_credential(cred, repo.created_by, repo.gitlab_url)
            except CredentialRejected as exc:
                raise RuntimeError(f"Repository credential refused: {exc}") from exc
            return build_vault(get_settings()).decrypt(cred.secret_enc)

    async def start(self, run: Run, job: Job, repo: Repository) -> None:
        from src.webapi.ingestion import (
            prepare_repo,
            upload_archive_path,
            upload_tree_dir,
        )
        settings = get_settings()
        repo_dir = os.path.join(run.data_dir, "repo")
        os.makedirs(repo_dir, exist_ok=True)

        # Materialize the source (clone GitLab / extract-or-copy upload) into the
        # shared volume the worker also mounts.
        token = None
        upload_path = None
        if repo.source_type == "gitlab" and repo.default_credential_id:
            token = await self._resolve_token(repo.default_credential_id, repo)
        if repo.source_type == "upload":
            archive = upload_archive_path(settings.uploads_dir, str(repo.id))
            tree = upload_tree_dir(settings.uploads_dir, str(repo.id))
            upload_path = archive if os.path.isfile(archive) else tree
        run.status = RUN_PREPARING
        prepare_repo(
            source_type=repo.source_type, repo_dir=repo_dir,
            upload_path=upload_path, gitlab_url=repo.gitlab_url, token=token,
        )
        # Commit SHA + persistent browse-only file tree (best-effort).
        capture_source_info(run, repo, repo_dir)
        # The API writes the checkout as root; the worker runs as a different uid on
        # the shared volume. Make the run dir writable so the worker can create
        # .vigilo/ outputs inside it.
        for base, dirs, fnames in os.walk(run.data_dir):
            try:
                os.chmod(base, 0o777)
                for f in fnames:
                    os.chmod(os.path.join(base, f), 0o666)
            except OSError:
                pass

        # Everything per-run that is not a secret goes into the workflow input; the
        # GitLab token (push) and the job's cookie header are stored as an encrypted
        # per-run record and only a redemption reference travels in the input.
        input_data = await build_workflow_input(run, job, repo, repo_dir, token)
        from temporalio.common import WorkflowIDConflictPolicy

        # USE_EXISTING: if a workflow with this id is already running (e.g. start() is
        # re-fired after a transient error / retry), adopt it instead of raising
        # "Workflow execution already started" — which would mark this run failed while
        # the real execution keeps running as an untracked zombie.
        workflow_type = "WhiteboxEngineWorkflow"
        try:
            client = await self._client()
            await client.start_workflow(
                workflow_type,
                input_data,
                id=run.session_id,
                task_queue=settings.temporal_task_queue,
                id_conflict_policy=WorkflowIDConflictPolicy.USE_EXISTING,
            )
        except Exception:
            await drop_run_secrets(run)
            raise
        run.workflow_id = run.session_id
        run.status = RUN_RUNNING
        run.current_phase = "preflight"
        logger.info(
            "Started %s %s on %s", workflow_type, run.session_id, settings.temporal_task_queue
        )

    async def refresh(self, run: Run) -> None:
        await refresh_run(run, self._client)

    async def _stage_source(
        self, run: Run, repo: Repository, token: str | None,
    ) -> str | None:
        """Re-materialize the source checkout into a staging directory when the run's
        own was reclaimed (a finished run keeps only ``.vigilo``). Returns the staging
        path, or None when the checkout is still in place. The slow part (clone /
        extract) happens here; :meth:`_install_source` then moves it in place in one
        quick step, so the status poll cannot reclaim a half-written checkout."""
        import shutil
        import subprocess

        from src.webapi.ingestion import prepare_repo, upload_archive_path, upload_tree_dir

        repo_dir = os.path.join(run.data_dir, "repo")
        if os.path.isdir(repo_dir) and any(e != ".vigilo" for e in os.listdir(repo_dir)):
            return None
        upload_path = None
        if repo.source_type == "upload":
            settings = get_settings()
            archive = upload_archive_path(settings.uploads_dir, str(repo.id))
            tree = upload_tree_dir(settings.uploads_dir, str(repo.id))
            upload_path = archive if os.path.isfile(archive) else tree
        staging = os.path.join(run.data_dir, "repo.resume")

        def _stage() -> None:
            shutil.rmtree(staging, ignore_errors=True)
            prepare_repo(
                source_type=repo.source_type, repo_dir=staging, upload_path=upload_path,
                gitlab_url=repo.gitlab_url, token=token,
            )
            if repo.source_type == "gitlab" and run.commit_sha:
                out = subprocess.run(
                    ["git", "-C", staging, "checkout", "--detach", run.commit_sha],
                    capture_output=True, text=True, timeout=120,
                )
                if out.returncode != 0:
                    logger.warning(
                        "resume %s: commit %s not checked out, using the default branch head",
                        run.id, run.commit_sha,
                    )

        await asyncio.to_thread(_stage)
        return staging

    @staticmethod
    def _install_source(run: Run, staging: str) -> None:
        import shutil

        repo_dir = os.path.join(run.data_dir, "repo")
        os.makedirs(repo_dir, exist_ok=True)
        for entry in os.listdir(staging):
            if entry != ".vigilo":
                shutil.move(os.path.join(staging, entry), os.path.join(repo_dir, entry))
        shutil.rmtree(staging, ignore_errors=True)
        # Same as start(): the worker runs as another uid on the shared volume.
        for base, _dirs, fnames in os.walk(run.data_dir):
            try:
                os.chmod(base, 0o777)
                for f in fnames:
                    os.chmod(os.path.join(base, f), 0o666)
            except OSError:
                pass

    async def resume(self, run: Run, job: Job, repo: Repository) -> None:
        """Re-run a failed run from the step that failed (Temporal *reset*): the steps
        that already completed are kept, only the failed one and what follows run
        again. Needs the workflow history, so it is bounded by the Temporal namespace
        retention."""
        import shutil

        from temporalio.api.common.v1 import WorkflowExecution
        from temporalio.api.workflowservice.v1 import ResetWorkflowExecutionRequest

        from src.webapi.engine.base import ResumeError
        from src.webapi.engine.common import pick_reset_event_id, secrets_key_from_history

        if not run.workflow_id:
            raise ResumeError("This run never started a workflow; there is nothing to resume.")
        client = await self._client()
        handle = client.get_workflow_handle(run.workflow_id)
        try:
            desc = await handle.describe()
            events = [e async for e in handle.fetch_history_events()]
        except Exception as exc:
            logger.warning("resume %s: history unavailable: %s", run.id, exc)
            raise ResumeError(
                "The workflow history is no longer available (Temporal retention); "
                "this run cannot be resumed."
            ) from exc
        if getattr(desc.status, "value", None) not in _RESUMABLE_STATUS_VALUES:
            raise ResumeError("Only a failed run can be resumed.")
        event_id = pick_reset_event_id(events)
        key = secrets_key_from_history(events)

        token = None
        if repo.source_type == "gitlab" and repo.default_credential_id:
            token = await self._resolve_token(repo.default_credential_id, repo)
        staging = await self._stage_source(run, repo, token)
        try:
            # The run's secrets were dropped when it failed; the replayed workflow still
            # carries the original redemption key, so store a new record under it.
            if key:
                await build_run_extras(run, job, repo, token, key=key)
            if staging:
                self._install_source(run, staging)
            await client.workflow_service.reset_workflow_execution(
                ResetWorkflowExecutionRequest(
                    namespace=client.namespace,
                    workflow_execution=WorkflowExecution(workflow_id=run.workflow_id),
                    reason=f"resumed from the platform (run {run.id})",
                    workflow_task_finish_event_id=event_id,
                    request_id=str(uuid.uuid4()),
                )
            )
        except Exception as exc:
            await drop_run_secrets(run)
            if staging:
                shutil.rmtree(staging, ignore_errors=True)
            logger.warning("resume %s: reset failed: %s", run.id, exc)
            raise ResumeError(f"Could not resume the run: {unwrap_failure(exc)}") from exc
        run.status = RUN_RUNNING
        run.error_summary = None
        run.finished_at = None
        run.notified = False
        run.notify_attempts = 0
        logger.info("Resumed run %s from workflow event %d", run.id, event_id)

    async def cancel(self, run: Run) -> None:
        if not run.workflow_id:
            await drop_run_secrets(run)
            run.status = RUN_CANCELLED
            return
        try:
            client = await self._client()
            await client.get_workflow_handle(run.workflow_id).terminate(
                reason="cancelled via platform"
            )
        except Exception as exc:  # pragma: no cover
            logger.warning("terminate failed for %s: %s", run.id, exc)
        await drop_run_secrets(run)
        run.status = RUN_CANCELLED
