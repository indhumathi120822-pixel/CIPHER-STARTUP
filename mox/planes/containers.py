"""Plane 6 - Enterprise & Government-Grade Container Scanner (Docker/OCI tars & Dockerfiles)."""
import io
import json
import re
import tarfile
import tempfile
from pathlib import Path

from ..models import Finding
from . import read_text

NAME = "containers"
MAX_EXTRACT = 1024 * 1024 * 1024  # 1 GB total layer extraction limit
MAX_MEMBER_BYTES = 128 * 1024 * 1024  # 128 MB max single file in memory

_CRYPTO_PKG = re.compile(
    r"\b(openssl|libssl|gnutls|wolfssl|mbedtls|boringssl|nss|openssh(?:-server|-client)?)"
    r"(?:\S*?[=\s-]+|[-_ ]?)(\d+\.\d+(?:\.\d+)?[a-z0-9.-]*)",
    re.I,
)
_LEGACY_BASE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([a-z0-9._/-]+:(?:16\.04|18\.04|20\.04|3\.1[0-5]|buster|stretch|jessie|7|8|11))\b",
    re.I,
)


def wants(path: Path) -> bool:
    low = path.name.lower()
    return path.suffix.lower() == ".tar" or low.startswith(("dockerfile", "containerfile"))


def _dockerfile(path: Path, rel: str) -> list[Finding]:
    text = read_text(path) or ""
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if bm := _LEGACY_BASE.match(s):
            img = bm.group(1)
            out.append(Finding(
                NAME, "Legacy-TLS-Stack", rel, i, evidence=s, confidence="medium",
                detector="dockerfile-base", meta={"kind": "container-base-image", "image": img}
            ))
        for m in _CRYPTO_PKG.finditer(s):
            pkg, ver = m.group(1), m.group(2)
            alg = f"OpenSSL {ver}" if pkg.lower() in ("openssl", "libssl") else f"{pkg} {ver}"
            out.append(Finding(
                NAME, alg, rel, i, evidence=s, confidence="medium",
                detector="dockerfile-pkg", meta={"kind": "container-package", "package": pkg, "version": ver}
            ))
    return out


def _tag(findings: list[Finding], layer: int, image: str | None) -> list[Finding]:
    for f in findings:
        f.meta.update(origin_plane=f.plane, layer=layer, image=image)
        f.plane = NAME
    return findings


def scan(path: Path, rel: str, ctx) -> list[Finding]:
    low = path.name.lower()
    if low.startswith(("dockerfile", "containerfile")):
        return _dockerfile(path, rel)
    if ctx.depth >= 2:
        return []
    out = []
    try:
        with tarfile.open(path, "r:*") as image:
            try:
                manifest = json.load(image.extractfile("manifest.json"))
            except (KeyError, ValueError, AttributeError):
                return []
            total = 0
            for entry in manifest:
                tags = entry.get("RepoTags") or [None]
                for n, layer in enumerate(entry.get("Layers", [])):
                    member = image.extractfile(layer)
                    if member is None or member.size > MAX_MEMBER_BYTES:
                        continue
                    with tempfile.TemporaryDirectory(prefix="mox-layer-") as tmp:
                        with tarfile.open(fileobj=io.BytesIO(member.read()), mode="r:*") as lt:
                            for m in lt:
                                if not (m.isfile() or m.isdir()):
                                    continue
                                if Path(m.name).name.startswith(".wh."):
                                    continue
                                total += m.size if m.isfile() else 0
                                if total > MAX_EXTRACT:
                                    raise OSError("image extraction limit exceeded")
                                lt.extract(m, tmp, filter="data")
                        found = ctx.scan_tree(Path(tmp), prefix=f"{rel}!/", depth=ctx.depth + 1)
                        out += _tag(found, n, tags[0])
    except (tarfile.TarError, OSError, KeyError) as exc:
        ctx.errors.append(f"could not read container image {rel}: {exc}")
    return out