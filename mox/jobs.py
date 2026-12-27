"""Background scan jobs for the UI launcher: concurrent worker pool, bounded memory, live SSE events."""
import itertools
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import auth, db, scanner

MAX_CONCURRENT_SCANS = max(1, int(os.environ.get("MOX_MAX_CONCURRENT_SCANS", "4")))
MAX_RETAINED_JOBS = max(10, int(os.environ.get("MOX_MAX_RETAINED_JOBS", "100")))
MAX_EVENTS_PER_JOB = 2000
KEEPALIVE_S = 15

_lock = threading.Lock()
_executor = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_SCANS, thread_name_prefix="mox-scan")
_jobs: dict[int, dict] = {}
_ids = itertools.count(1)


class JobError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def _emit(job: dict, kind: str, data) -> None:
    """Append one event to the job log (caller holds _lock) and wake only this job's SSE streams."""
    job["seq"] += 1
    events = job["events"]
    events.append({"seq": job["seq"], "type": kind, "data": data})
    if len(events) > MAX_EVENTS_PER_JOB:
        for idx, ev in enumerate(events):
            if ev["type"] == "progress":
                del events[idx]
                break
        else:
            del events[0]
    job["cond"].notify_all()


def _prune_jobs_unlocked() -> None:
    """Keep memory bounded by removing oldest completed/errored jobs above MAX_RETAINED_JOBS."""
    if len(_jobs) <= MAX_RETAINED_JOBS:
        return
    finished_ids = sorted(
        jid for jid, j in _jobs.items() if j["state"] in ("done", "error")
    )
    excess = len(_jobs) - MAX_RETAINED_JOBS
    for jid in finished_ids[:excess]:
        _jobs.pop(jid, None)


def _run(job: dict, user: str, settings: dict, overrides: dict) -> None:
    with _lock:
        job["state"] = "running"
        _emit(job, "state", {"state": "running"})

    def on_stage(ev):
        with _lock:
            job["stages"].append(ev)
            _emit(job, "stage", ev)

    def on_progress(planes):
        with _lock:
            _emit(job, "progress", planes)

    try:
        conn = db.connect()
        try:
            source_ref = (job.get("source_meta") or {}).get("source_ref")
            s = scanner.scan(
                job["path"],
                conn=conn,
                settings=settings,
                overrides=overrides,
                on_stage=on_stage,
                planes=job["planes"],
                probe=job["probe"],
                probes=job.get("probes"),
                tls_authorized=job.get("tls_authorized", False),
                on_progress=on_progress,
                project_id=job.get("project_id"),
                source_ref=source_ref,
            )
            detail = f"{job['path']} -> {s['findings']} findings, {s['assets']} assets"
            if job.get("tls_authorized") and s.get("probes"):
                detail += f"; TLS probe authorised for {len(s['probes'])} endpoint(s)"
            meta = job.get("source_meta") or {}
            if meta.get("source_kind") and meta["source_kind"] != "folder":
                detail += f"; source={meta['source_kind']}"
                if meta.get("source_ref"):
                    detail += f" ({meta['source_ref']})"
            if meta.get("commit"):
                detail += f"; commit {meta['commit'][:12]}"
            auth.audit(conn, user, "scan", detail)
        finally:
            conn.close()
        with _lock:
            job.update(state="done", scan_id=s["scan_id"], result=s)
            _emit(
                job,
                "done",
                {
                    "scan_id": s["scan_id"],
                    "net": s["net"],
                    "errors": s["errors"][:20],
                    "bytes_read": s["bytes_read"],
                },
            )
            _prune_jobs_unlocked()
    except Exception as e:  # surface to the UI; never kill the server
        with _lock:
            job.update(state="error", error=str(e))
            _emit(job, "error", {"error": str(e)})
            _prune_jobs_unlocked()
    finally:
        cleanup = job.get("cleanup")
        if cleanup:
            cleanup()


def _probe(raw: str | None) -> str | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.startswith("["):
        end = s.find("]")
        if end == -1 or end + 1 >= len(s) or s[end + 1] != ":":
            raise JobError(400, "TLS endpoint must be host:port or [ipv6]:port")
        host = s[1:end]
        port = s[end + 2:]
    else:
        host, sep, port = s.rpartition(":")
        if not sep:
            raise JobError(400, "TLS endpoint must be host:port, e.g. 127.0.0.1:8443")
    if not host or "/" in host or not port.isdigit() or not 0 < int(port) < 65536:
        raise JobError(400, "TLS endpoint must be host:port, e.g. 127.0.0.1:8443")
    return s


def _probes(raw: list[str] | None) -> list[str]:
    return [_probe(p) for p in (raw or []) if (p or "").strip()]


def start(
    path: Path,
    user: str,
    settings: dict,
    overrides: dict,
    planes: list[str] | None = None,
    probe: str | None = None,
    probes: list[str] | None = None,
    tls_authorized: bool = False,
    project_id: int | None = None,
    cleanup=None,
    source_meta: dict | None = None,
) -> dict:
    """`path` must already be a resolved, existing directory (mox/source.py resolves every source kind
    to one). Multiple scans run concurrently via the bounded worker pool."""
    known = {p.NAME for p in scanner.ALL_PLANES}
    if planes is not None and not set(planes) <= known:
        raise JobError(400, f"unknown plane(s): {', '.join(sorted(set(planes) - known))}")
    probe = _probe(probe)
    probe_list = _probes(probes)
    with _lock:
        job = {
            "id": next(_ids),
            "path": str(path),
            "state": "queued",
            "stages": [],
            "scan_id": None,
            "error": None,
            "result": None,
            "events": [],
            "seq": 0,
            "cond": threading.Condition(_lock),
            "probe": probe,
            "probes": probe_list,
            "tls_authorized": tls_authorized,
            "project_id": project_id,
            "cleanup": cleanup,
            "source_meta": source_meta,
            "planes": set(planes) if planes is not None else None,
        }
        _jobs[job["id"]] = job
        _prune_jobs_unlocked()
    _executor.submit(_run, job, user, settings, overrides)
    return status(job["id"])


def stream(job_id: int, after: int = 0):
    """SSE body: replay events after `after` (Last-Event-ID), then follow live until done/error."""
    with _lock:
        if job_id not in _jobs:
            raise JobError(404, "scan job not found")
    sent = after
    while True:
        with _lock:
            job = _jobs.get(job_id)
            if not job:
                return
            new = [ev for ev in job["events"] if ev["seq"] > sent]
            finished = job["state"] in ("done", "error")
            if not new and not finished:
                job["cond"].wait(KEEPALIVE_S)
                job = _jobs.get(job_id)
                if not job:
                    return
                new = [ev for ev in job["events"] if ev["seq"] > sent]
                finished = job["state"] in ("done", "error")
        if not new:
            if finished:
                return
            yield ": keepalive\n\n"
            continue
        for ev in new:
            yield f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {json.dumps(ev['data'])}\n\n"
            sent = ev["seq"]
            if ev["type"] in ("done", "error"):
                return


def status(job_id: int) -> dict:
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            raise JobError(404, "scan job not found")
        out = {k: v for k, v in job.items() if k not in ("events", "cleanup", "cond", "seq")}
        return {
            **out,
            "stages": list(job["stages"]),
            "running": job["state"] in ("queued", "running"),
            "planes": sorted(job["planes"]) if job["planes"] is not None else None,
        }


def list_jobs() -> list[dict]:
    with _lock:
        ids = sorted(_jobs.keys(), reverse=True)
    result = []
    for jid in ids:
        try:
            result.append(status(jid))
        except JobError:
            continue
    return result