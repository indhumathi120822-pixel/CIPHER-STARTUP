"""Git repository source (docs/MOX_V2_BUILD_PLAN.md Phase 2, D1 "Git repository"). A local clone path
scans like a local folder, plus records the checked-out commit SHA. A remote URL clone is opt-in and is
one of the only outbound network paths in the product (with the D7 git push and the live TLS probe); it
goes through netguard and is counted (AGENTS.md "Air-gap").
"""
import os
import re
import subprocess
from pathlib import Path

_ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)
_ALLOWED_SCHEMES = ("https://", "http://", "ssh://")
_SCP_GIT_RE = re.compile(r"^git@[A-Za-z0-9._-]+:[A-Za-z0-9._/-]+$")


class GitError(Exception):
    """A clear, user-facing reason a git operation was refused or failed."""


def _safe_env() -> dict[str, str]:
    """Minimal allowlisted environment so secrets like MOX_SECRET are never leaked to git subprocesses."""
    env = {k: os.environ[k] for k in _ALLOWED_ENV_KEYS if k in os.environ}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_PROTOCOL_FROM_USER"] = "0"
    return env


def _validate_remote_url(url: str) -> str:
    clean = (url or "").strip()
    if not clean or any(c in clean for c in ("\x00", "\n", "\r")):
        raise GitError("invalid git remote URL")
    if clean.startswith("-"):
        raise GitError("invalid git remote URL")
    lower = clean.lower()
    if lower.startswith(("file://", "ext::", "git::")):
        raise GitError(f"unsupported or unsafe git URL scheme: {clean}")
    if lower.startswith(_ALLOWED_SCHEMES):
        return clean
    if _SCP_GIT_RE.match(clean):
        return clean
    raise GitError(f"unsupported git remote URL (allowed: https://, http://, ssh://, git@host:repo): {clean}")


def commit_sha(path: Path) -> str | None:
    """The checked-out commit of a local clone, or None if `path` is not inside a git working tree."""
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            env=_safe_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def clone_remote(url: str, dest: Path, authorized: bool) -> str | None:
    """Clone `url` into `dest` (must not already exist). Opt-in only: `authorized` must be explicitly
    True. Counted via netguard.record_external before the attempt, so a refused or failed clone still
    shows as an outbound call. Returns the cloned commit SHA."""
    from . import netguard

    if not authorized:
        raise GitError("cloning a remote repository is an outbound network call; it needs explicit authorisation")
    clean_url = _validate_remote_url(url)

    netguard.record_external(clean_url)
    try:
        out = subprocess.run(
            ["git", "clone", "--depth", "1", "--", clean_url, str(dest)],
            capture_output=True,
            text=True,
            timeout=120,
            env=_safe_env(),
        )
    except subprocess.TimeoutExpired as e:
        raise GitError(f"git clone timed out: {e}") from e
    except OSError as e:
        raise GitError(f"could not run git: {e}") from e
    if out.returncode != 0:
        raise GitError(f"git clone failed: {out.stderr.strip()[:300]}")
    return commit_sha(dest)