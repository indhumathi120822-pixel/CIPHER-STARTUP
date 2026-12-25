"""Plane 1 - Enterprise Source Code Scanner (Multi-line, Constant-aware, 15+ Languages)."""
import json
import re
from functools import lru_cache
from pathlib import Path

from ..db import ROOT
from ..models import Finding
from ..nist import norm_curve
from . import read_text

NAME = "code"
EXTS = {
    ".py", ".java", ".kt", ".js", ".ts", ".jsx", ".tsx",
    ".go", ".c", ".cpp", ".h", ".cs", ".php", ".rb", ".rs", ".swift"
}

_SKIP = re.compile(
    r"""^(?:import\s|from\s+\S+\s+import\s|using\s|package\s|\#\s*include\b
    |(?:const|let|var)\s+.*=\s*require\(|(?:\w+\s+)?"[\w./@-]+"\s*,?$)""",
    re.X,
)
_COMMENT_PREFIX = ("#", "//", "/*", "*", "--")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_PY_DOCSTRING = re.compile(r'(""".*?"""|\'\'\'.*?\'\'\')', re.S)
_CONST_INT = re.compile(r"^\s*(?:final\s+|const\s+|static\s+|val\s+)?([A-Z][A-Z0-9_]{2,})\s*[:=]\s*(\d{3,5})\b")
_MIN_SIZE = 512


@lru_cache(maxsize=1)
def _rules():
    out = []
    for r in json.loads((ROOT / "data" / "rules.json").read_text(encoding="utf-8"))["code"]:
        out.append({
            **r,
            "_re": re.compile(r["pattern"]),
            "_size": re.compile(r["size"]) if r.get("size") else None,
            "_mode": re.compile(r["mode_re"]) if r.get("mode_re") else None,
            "_curve": re.compile(r["curve_re"]) if r.get("curve_re") else None,
            "_req": re.compile(r["file_requires"]) if r.get("file_requires") else None,
        })
    return out


def wants(path: Path) -> bool:
    return path.suffix.lower() in EXTS


def _strip_block_comments(text: str, ext: str) -> str:
    """வரி எண்கள் மாறாமல் பெரிய கமெண்ட் பிளாக்குகளை மட்டும் நீக்கும்."""
    rx = _PY_DOCSTRING if ext == ".py" else _BLOCK_COMMENT
    return rx.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def _extract_constants(lines: list[str]) -> dict[str, int]:
    """ஃபைலில் உள்ள KEY_SIZE = 2048 போன்ற Constant மதிப்புகளைச் சேகரிக்கும்."""
    consts = {}
    for line in lines:
        if m := _CONST_INT.match(line):
            val = int(m.group(2))
            if _MIN_SIZE <= val and val != 65537:
                consts[m.group(1)] = val
    return consts


def _code_part(line: str, ext: str) -> str | None:
    s = line.strip()
    if not s or s.startswith(_COMMENT_PREFIX) or _SKIP.match(s):
        return None
    marker = r"\s#[^'\"]*$" if ext == ".py" else r"\s//[^'\"]*$"
    return re.sub(marker, "", line)
def _resolve_size(rx, window: str, consts: dict[str, int]) -> int | None:
    if rx:
        vals = [int(m) for m in rx.findall(window) if _MIN_SIZE <= int(m) and int(m) != 65537]
        if vals:
            return vals[-1]
    for name, val in consts.items():
        if re.search(rf"\b{re.escape(name)}\b", window):
            return val
    return None


def _statement_window(clean_lines: list[str | None], idx: int) -> str:
    """அடைப்புக்குறி திறந்திருந்தால் அடுத்த 4 வரிகளை இணைத்து முழு ஃபங்ஷனையும் படிக்கும்."""
    base = clean_lines[idx] or ""
    if base.count("(") <= base.count(")"):
        return base
    parts = [base]
    balance = base.count("(") - base.count(")")
    for nxt in clean_lines[idx + 1 : idx + 5]:
        if not nxt:
            continue
        parts.append(nxt.strip())
        balance += nxt.count("(") - nxt.count(")")
        if balance <= 0:
            break
    return " ".join(parts)


def scan(path: Path, rel: str, ctx) -> list[Finding]:
    text = read_text(path)
    if text is None:
        return []
    suffix = path.suffix.lower()
    ext = suffix[1:]
    stripped = _strip_block_comments(text, suffix)
    raw_lines = stripped.splitlines()
    clean_lines = [_code_part(l, suffix) for l in raw_lines]
    consts = _extract_constants(raw_lines)

    rules = [r for r in _rules() if "langs" not in r or ext in r["langs"]]
    out, seen = [], set()

    for i, line in enumerate(clean_lines):
        if line is None:
            continue
        window = _statement_window(clean_lines, i)
        for r in rules:
            if not r["_re"].search(line) or (r["_req"] and not r["_req"].search(stripped)):
                continue
            size = _resolve_size(r["_size"], window, consts)
            if r.get("size_required") and size is None:
                continue
            curve = None
            if r["_curve"] and (m := r["_curve"].search(window)):
                curve = norm_curve(m.group(1))
                size = int(curve[2:]) if curve and re.fullmatch(r"P-\d+", curve) else size
            mode = r.get("mode")
            if r["_mode"] and (m := r["_mode"].search(window)):
                mode = m.group(1).upper()

            conf = "high" if (size or curve or mode) else "medium"
            f = Finding(
                NAME, r["algorithm"], rel, i + 1, size, mode, curve,
                raw_lines[i].strip(), confidence=conf, detector=r["id"]
            )
            if f.dedupe_key() not in seen:
                seen.add(f.dedupe_key())
                out.append(f)
    return out