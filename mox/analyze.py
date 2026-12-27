"""Enterprise & Government-Grade Correlation, Mosca Risk Scoring, Verdicts & Analytics (100% On-Premise)."""
import json
from collections import Counter
from pathlib import Path

from . import db, nist
from .correlate import _meta, correlate
from .score import score_asset
from .verdict import decide

PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
TIER_ORDER = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}

_PQC_PREFIXES = (
    "ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "HQC",
    "XMSS", "LMS", "KYBER", "DILITHIUM", "SPHINCS", "FALCON",
    "X25519MLKEM", "SECP256R1MLKEM", "X448MLKEM",
)


def _count(assets: list[dict], key: str, names) -> dict:
    return {n: sum(a.get(key) == n for a in assets) for n in names}


def _is_pqc_algorithm(alg: str | None) -> bool:
    if not alg:
        return False
    up = alg.upper().strip()
    return any(up.startswith(p) or p in up for p in _PQC_PREFIXES)


def _size_key_transport(conn, asset: dict) -> None:
    """Resolve key size for static-RSA cipher suites (mode key-transport) from correlated certificate SPKI."""
    keys = [
        f for f in asset.get("findings", [])
        if f.get("algorithm") == "RSA" and f.get("fingerprint") and f.get("key_size")
    ]
    if not keys:
        return
    size = keys[0]["key_size"]
    source_file = keys[0].get("file", "certificate")
    for f in asset.get("findings", []):
        if f.get("algorithm") == "RSA" and f.get("mode") == "key-transport" and not f.get("key_size"):
            n = nist.lookup("RSA", size)
            meta = dict(_meta(f), key_size_from=f"SPKI of {source_file}")
            f.update(
                key_size=size,
                nist_now=n["now"],
                nist_2030=n["after_2030"],
                nist_2035=n["after_2035"],
                nist_source=n["source"],
                nist_notes=n["notes"],
                meta=json.dumps(meta),
            )
            if f.get("id") is not None:
                conn.execute(
                    "UPDATE findings SET key_size=?, nist_now=?, nist_2030=?, nist_2035=?, nist_source=?, "
                    "nist_notes=?, meta=? WHERE id=?",
                    (size, n["now"], n["after_2030"], n["after_2035"], n["source"], n["notes"], f["meta"], f["id"]),
                )


def _enrich_asset_context(asset: dict) -> None:
    """Aggregate plane coverage, confidence, and deployment context across all correlated findings."""
    findings = asset.get("findings") or []
    planes = sorted({f.get("plane", "unknown") for f in findings if f.get("plane")})
    confidences = [f.get("confidence", "low") for f in findings]

    best_conf = "low"
    if "high" in confidences:
        best_conf = "high"
    elif "medium" in confidences:
        best_conf = "medium"

    has_downgrade = any(
        "downgrade" in (f.get("evidence") or "").lower()
        for f in findings
    )
    has_key_transport = any(
        f.get("mode") == "key-transport"
        for f in findings
    )

    asset["planes"] = planes
    asset["plane_count"] = len(planes)
    asset["finding_count"] = len(findings)
    asset["confidence"] = best_conf
    asset["verify_first"] = all(c == "low" for c in confidences) if confidences else True
    asset["is_pqc"] = _is_pqc_algorithm(asset.get("algorithm"))
    asset["has_legacy_downgrade"] = has_downgrade
    asset["has_static_rsa_kex"] = has_key_transport


def determine_priority(asset: dict) -> tuple[str, str]:
    """Determine P1-P4 remediation priority and clear human-readable reason for Frontend UI."""
    override = asset.get("priority_override")
    if override in ("P1", "P2", "P3", "P4"):
        return override, f"Analyst override ({override})"

    wave_val = asset.get("wave")
    breakdown = asset.get("breakdown") or {}
    mosca = breakdown.get("mosca") or {}
    exp = mosca.get("exposure")
    qv = bool(breakdown.get("quantum_vulnerable"))
    verdict = asset.get("verdict")
    status = breakdown.get("base_status", "")

    if asset.get("is_pqc") or status == "quantum-safe":
        return "P4", "Quantum-safe (NIST PQC approved)"

    if wave_val == 1 or status == "disallowed":
        if asset.get("has_legacy_downgrade"):
            return "P1", "Disallowed legacy TLS downgrade supported (Wave 1)"
        if status == "disallowed":
            return "P1", "Disallowed today by NIST policy (Wave 1)"
        return "P1", "Wave 1: immediate remediation required"

    if exp is not None and exp > 0 and qv:
        sign = f"+{exp}" if exp > 0 else f"{exp}"
        if asset.get("has_static_rsa_kex"):
            return "P2", f"HNDL exposed (Static RSA key transport, Mosca {sign} yrs)"
        return "P2", f"Quantum-exposed: Mosca {sign} yrs"

    if verdict in ("MIGRATE", "CONTAIN"):
        return "P3", f"Planned {verdict.lower()} (Wave {wave_val or 3})"

    if not mosca.get("applies", True):
        return "P4", "Dependency/package reference only — verify usage"
    if verdict == "ACCEPT":
        return "P4", "Accepted risk / monitor next scan"
    return "P4", "Low risk / monitor"


def assign_priority(asset: dict) -> None:
    prio, reason = determine_priority(asset)
    asset["priority"] = prio
    asset["priority_reason"] = reason


def summarize_assets(assets: list[dict]) -> dict:
    """Compute complete dashboard metrics for Frontend UI & Government Audit Reports."""
    total = len(assets)
    by_priority = _count(assets, "priority", ("P1", "P2", "P3", "P4"))
    by_tier = _count(assets, "tier", ("Critical", "High", "Medium", "Low"))
    by_verdict = _count(assets, "verdict", ("MIGRATE", "CONTAIN", "ACCEPT"))
    by_wave = {
        f"Wave {w}": sum(a.get("wave") == w for a in assets)
        for w in (1, 2, 3, 4)
    }

    pqc_count = sum(1 for a in assets if a.get("is_pqc"))
    qv_count = sum(
        1 for a in assets
        if (a.get("breakdown") or {}).get("quantum_vulnerable") and not a.get("is_pqc")
    )
    hndl_count = sum(
        1 for a in assets
        if (((a.get("breakdown") or {}).get("mosca") or {}).get("exposure") or 0)) > 0
        and (a.get("breakdown") or {}).get("quantum_vulnerable")
    )

    alg_counter: Counter[str] = Counter()
    plane_counter: Counter[str] = Counter()
    for a in assets:
        alg_counter[a.get("algorithm") or "Unknown"] += 1
        for p in a.get("planes") or []:
            plane_counter[p] += 1

    # Quantum readiness percentage across identified cryptographic assets
    cryptographic_total = max(total, 1)
    safe_assets = sum(
        1 for a in assets
        if a.get("is_pqc") or a.get("verdict") == "ACCEPT"
    )
    readiness_pct = round((safe_assets / cryptographic_total) * 100, 1) if total else 100.0
    avg_score = round(sum(a.get("score", 0) for a in assets) / total, 1) if total else 0.0

    return {
        "total_assets": total,
        "average_risk_score": avg_score,
        "quantum_readiness_pct": readiness_pct,
        "pqc_safe_assets": pqc_count,
        "quantum_vulnerable_assets": qv_count,
        "hndl_exposed_assets": hndl_count,
        "by_priority": by_priority,
        "by_tier": by_tier,
        "by_verdict": by_verdict,
        "by_wave": by_wave,
        "by_algorithm": dict(alg_counter.most_common()),
        "by_plane": dict(plane_counter.most_common()),
    }


def analyze(
    scan_id: int,
    conn=None,
    settings: dict | None = None,
    overrides: dict | None = None,
    mark=None,
) -> list[dict]:
    """Run local correlation + Mosca risk scoring + verdicts for a scan and persist assets.
    100% On-Premise: writes strictly to local SQLite database with zero external network calls."""
    own = conn is None
    conn = conn or db.connect()
    mark = mark or (lambda *a: None)

    scan_row = conn.execute("SELECT target, project_id FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan_row:
        if own:
            conn.close()
        return []

    root = scan_row["target"]
    project = db.get_project(conn, scan_row["project_id"])
    settings = dict(settings or {})
    if project:
        if project.get("criticality") is not None:
            settings.setdefault("project_criticality", project["criticality"])
        if project.get("shelf_life_years") is not None:
            settings.setdefault("project_shelf_life", project["shelf_life_years"])

    # Preserve existing analyst overrides if none were explicitly passed
    merged_overrides = dict(overrides or {})
    if not merged_overrides:
        prev_rows = conn.execute("SELECT data FROM assets WHERE scan_id=?", (scan_id,)).fetchall()
        for pr in prev_rows:
            try:
                pdata = json.loads(pr["data"])
                akey = pdata.get("key")
                if akey and (pdata.get("priority_override") or pdata.get("override")):
                    saved = dict(pdata.get("override") or {})
                    if pdata.get("priority_override"):
                        saved["priority_override"] = pdata["priority_override"]
                    merged_overrides[akey] = saved
            except (ValueError, TypeError):
                continue

    rows = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,))]
    conn.execute("DELETE FROM asset_locations WHERE asset_id IN (SELECT id FROM assets WHERE scan_id=?)", (scan_id,))
    conn.execute("DELETE FROM assets WHERE scan_id=?", (scan_id,))

    assets = correlate(rows, root if root and Path(root).is_dir() else None)
    for a in assets:
        _size_key_transport(conn, a)
        _enrich_asset_context(a)
    mark("Correlate", len(assets), {"findings": len(rows), "assets": len(assets)})

    for a in assets:
        ov = merged_overrides.get(a["key"])
        if ov and ov.get("priority_override"):
            a["priority_override"] = ov["priority_override"]
        a.update(score_asset(a, settings, ov))
    mark("Score", len(assets), _count(assets, "tier", ("Critical", "High", "Medium", "Low")))

    for a in assets:
        a.update(decide(a, a))
    mark("Verdict", len(assets), _count(assets, "verdict", ("MIGRATE", "CONTAIN", "ACCEPT")))

    for a in assets:
        assign_priority(a)

    out: list[dict] = []
    for a in assets:
        data = {k: v for k, v in a.items() if k != "findings"}
        cur = conn.execute(
            "INSERT INTO assets(scan_id,label,algorithm,key_size,fingerprint,data) VALUES(?,?,?,?,?,?)",
            (scan_id, a["label"], a["algorithm"], a["key_size"], a["fingerprint"], json.dumps(data)),
        )
        a["id"] = cur.lastrowid
        conn.executemany(
            "INSERT INTO asset_locations(asset_id,finding_id) VALUES(?,?)",
            [(a["id"], i) for i in a["finding_ids"]],
        )
        out.append(a)

    conn.commit()
    if own:
        conn.close()

    return sorted(
        out,
        key=lambda a: (
            -a.get("score", 0),
            PRIORITY_ORDER.get(a.get("priority", "P4"), 9),
            TIER_ORDER.get(a.get("tier", "Low"), 9),
            a.get("label", ""),
        ),
    )