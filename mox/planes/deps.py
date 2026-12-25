"""Plane 2 - Government & Enterprise CBOM Dependency & Lockfile Scanner."""
import json
import re
from functools import lru_cache
from pathlib import Path

from ..db import ROOT
from ..models import Finding
from . import read_text

NAME = "dependencies"

DIRECT_FILES = {
    "requirements.txt", "pyproject.toml", "pipfile",
    "package.json", "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "cargo.toml", "composer.json", "gemfile", "packages.config",
}

LOCK_FILES = {
    "package-lock.json", "yarn.lock", "poetry.lock", "pipfile.lock",
    "go.sum", "cargo.lock", "composer.lock", "gemfile.lock",
}

ALL_FILES = DIRECT_FILES | LOCK_FILES

_GRADLE_DEP = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*\(?\s*['"]([\w.-]+):([\w.-]+)(?::([\w.-]+))?['"]""",
    re.I,
)
_GO_MOD_LINE = re.compile(r"^\s*(?:require\s+)?([a-z0-9._-]+(?:/[a-z0-9._-]+)+)\s+(v[\w.+-]+)", re.I)
_CARGO_TOML_LINE = re.compile(r"""^\s*([a-z0-9_-]+)\s*=\s*(?:['"]([^'"]+)['"]|\{[^}]*version\s*=\s*['"]([^'"]+)['"])""", re.I)
_YARN_LOCK_HDR = re.compile(r"""^['"]?(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)@[^:]+:""", re.I)
_GEMFILE_LINE = re.compile(r"""^\s*gem\s+['"]([\w.-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", re.I)
_CSPROJ_REF = re.compile(r"""<(?:PackageReference|package)\s+(?:Include|id)\s*=\s*['"]([\w.-]+)['"](?:\s+Version\s*=\s*['"]([^'"]+)['"])?""", re.I)


@lru_cache(maxsize=1)
def _libs() -> dict[str, str]:
    raw = json.loads((ROOT / "data" / "rules.json").read_text(encoding="utf-8"))["deps"]
    return {k.lower(): v for k, v in raw.items()}


def wants(path: Path) -> bool:
    low = path.name.lower()
    return low in ALL_FILES or low.endswith(".csproj")


def _make_finding(
    rel: str,
    lib: str,
    version: str | None,
    line: int,
    evidence: str,
    note: str,
    ecosystem: str,
    transitive: bool = False,
) -> Finding:
    conf = "medium" if transitive else "high"
    return Finding(
        NAME,
        lib,
        rel,
        line,
        evidence=evidence.strip()[:240],
        confidence=conf,
        detector="dep-lockfile" if transitive else "dep-manifest",
        meta={
            "kind": "library",
            "ecosystem": ecosystem,
            "version": version or "unspecified",
            "transitive": transitive,
            "note": note,
        },
    )


def _match_lib(candidate: str, libs: dict[str, str]) -> str | None:
    low = candidate.lower().strip()
    if low in libs:
        return low
    short = low.split("/")[-1].split(":")[-1]
    if short in libs:
        return short
    return None
def _scan_json_manifest(text: str, lines: list[str], rel: str, name: str, libs: dict[str, str]) -> list[Finding]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out: list[Finding] = []
    if name in ("package.json", "composer.json"):
        eco = "npm" if name == "package.json" else "php-composer"
        sections = (
            ("dependencies", False),
            ("devDependencies", False),
            ("peerDependencies", False),
            ("require", False),
            ("require-dev", False),
        )
        for sec, is_trans in sections:
            block = data.get(sec)
            if not isinstance(block, dict):
                continue
            for pkg, ver in block.items():
                matched = _match_lib(pkg, libs)
                if matched:
                    ln = next((i for i, l in enumerate(lines, 1) if f'"{pkg}"' in l), 0)
                    out.append(_make_finding(rel, matched, str(ver), ln, f'"{pkg}": "{ver}"', libs[matched], eco, is_trans))
    elif name == "package-lock.json":
        packages = data.get("packages") or data.get("dependencies") or {}
        if isinstance(packages, dict):
            for pkg_path, info in packages.items():
                if not pkg_path or not isinstance(info, dict):
                    continue
                pkg_name = pkg_path.split("node_modules/")[-1]
                matched = _match_lib(pkg_name, libs)
                if matched:
                    ver = str(info.get("version") or "")
                    ln = next((i for i, l in enumerate(lines, 1) if pkg_name in l), 0)
                    out.append(_make_finding(rel, matched, ver, ln, f"{pkg_name}@{ver}", libs[matched], "npm", True))
    elif name == "pipfile.lock":
        for sec in ("default", "develop"):
            block = data.get(sec)
            if not isinstance(block, dict):
                continue
            for pkg, info in block.items():
                matched = _match_lib(pkg, libs)
                if matched and isinstance(info, dict):
                    ver = str(info.get("version") or "").lstrip("=")
                    ln = next((i for i, l in enumerate(lines, 1) if f'"{pkg}"' in l), 0)
                    out.append(_make_finding(rel, matched, ver, ln, f"{pkg}=={ver}", libs[matched], "python", True))
    elif name == "composer.lock":
        for sec in ("packages", "packages-dev"):
            for entry in data.get(sec, []):
                if not isinstance(entry, dict):
                    continue
                pkg = str(entry.get("name") or "")
                matched = _match_lib(pkg, libs)
                if matched:
                    ver = str(entry.get("version") or "")
                    ln = next((i for i, l in enumerate(lines, 1) if pkg in l), 0)
                    out.append(_make_finding(rel, matched, ver, ln, f"{pkg} {ver}", libs[matched], "php-composer", True))
    return out


def _scan_xml_or_csproj(text: str, rel: str, name: str, libs: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    if name == "pom.xml":
        for m in re.finditer(r"<artifactId>\s*([\w.-]+)\s*</artifactId>(?:\s*<version>\s*([^<\s]+))?", text):
            matched = _match_lib(m.group(1), libs)
            if matched:
                ln = text.count("\n", 0, m.start()) + 1
                ev = f"{m.group(1)}:{m.group(2)}" if m.group(2) else m.group(1)
                out.append(_make_finding(rel, matched, m.group(2), ln, ev, libs[matched], "maven", False))
    else:
        for m in _CSPROJ_REF.finditer(text):
            matched = _match_lib(m.group(1), libs)
            if matched:
                ln = text.count("\n", 0, m.start()) + 1
                out.append(_make_finding(rel, matched, m.group(2), ln, m.group(0), libs[matched], "dotnet", False))
    return out


def _scan_line_based(lines: list[str], rel: str, name: str, libs: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    is_trans = name in LOCK_FILES
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("#", "//")):
            continue
        if name in ("build.gradle", "build.gradle.kts"):
            for m in _GRADLE_DEP.finditer(s):
                for grp_or_art in (f"{m.group(1)}:{m.group(2)}", m.group(2)):
                    matched = _match_lib(grp_or_art, libs)
                    if matched:
                        out.append(_make_finding(rel, matched, m.group(3), i, s, libs[matched], "gradle", False))
                        break
            continue
        if name in ("go.mod", "go.sum"):
            if m := _GO_MOD_LINE.match(s):
                matched = _match_lib(m.group(1), libs)
                if matched:
                    out.append(_make_finding(rel, matched, m.group(2), i, s, libs[matched], "go", is_trans))
            continue
        if name == "cargo.toml":
            if m := _CARGO_TOML_LINE.match(s):
                matched = _match_lib(m.group(1), libs)
                if matched:
                    ver = m.group(2) or m.group(3)
                    out.append(_make_finding(rel, matched, ver, i, s, libs[matched], "rust-cargo", False))
            continue
        if name == "gemfile":
            if m := _GEMFILE_LINE.match(s):
                matched = _match_lib(m.group(1), libs)
                if matched:
                    out.append(_make_finding(rel, matched, m.group(2), i, s, libs[matched], "ruby", False))
            continue
        if name == "yarn.lock":
            if m := _YARN_LOCK_HDR.match(s):
                matched = _match_lib(m.group(1), libs)
                if matched:
                    ver = None
                    if i < len(lines) and (vm := re.search(r'version\s+"([^"]+)"', lines[i])):
                        ver = vm.group(1)
                    out.append(_make_finding(rel, matched, ver, i, s, libs[matched], "npm", True))
            continue

        # General parser for requirements.txt, pyproject.toml, Pipfile, poetry.lock, Cargo.lock, Gemfile.lock
        for lib, note in libs.items():
            m = re.search(rf"(?<![\w.-]){re.escape(lib)}(?![\w-])\s*(?:[=<>~!^:]+|\s)*\s*v?([\w.\-]*)", s, re.I)
            if m:
                out.append(_make_finding(rel, lib, m.group(1) or None, i, s, note, "manifest", is_trans))
    return out


def scan(path: Path, rel: str, ctx) -> list[Finding]:
    text = read_text(path)
    if text is None:
        return []
    libs = _libs()
    name = path.name.lower()
    lines = text.splitlines()

    if name in ("package.json", "package-lock.json", "composer.json", "composer.lock", "pipfile.lock"):
        raw_findings = _scan_json_manifest(text, lines, rel, name, libs)
    elif name in ("pom.xml", "packages.config") or name.endswith(".csproj"):
        raw_findings = _scan_xml_or_csproj(text, rel, name, libs)
    else:
        raw_findings = _scan_line_based(lines, rel, name, libs)

    # Deduplicate same library+version within the same manifest file
    out, seen = [], set()
    for f in raw_findings:
        key = (f.algorithm, f.meta.get("version"))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out