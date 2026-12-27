import React, { useState } from "react";

const WN = {
  1: "Now — already broken or disallowed",
  2: "Quantum-exposed data (Mosca > 0)",
  3: "High risk",
  4: "Medium risk",
  5: "Accepted — verify next scan",
};

const PRIORITY_MAP = {
  P1: { code: "P1", pill: "p1" },
  P2: { code: "P2", pill: "p2" },
  P3: { code: "P3", pill: "p3" },
  P4: { code: "P4", pill: "p4" },
};

const PRIORITY_ORDER = { P1: 1, P2: 2, P3: 3, P4: 4 };

const WAVES_ORDER = [1, 2, 3, 4, 5];
const VISIBLE_PER_WAVE = 6;

// Normalize wave: accept number or numeric string; 0/invalid falls back by verdict.
function waveOf(a) {
  const w = Number(a.wave);
  if (w >= 1 && w <= 5) return w;
  return a.verdict === "ACCEPT" ? 5 : 1;
}

// Strip only a trailing ":<line>" — never split on drive-letter colons (C:\...).
function locationOf(a) {
  const raw =
    a.primary_location ||
    (Array.isArray(a.files) && a.files[0]) ||
    "—";
  return String(raw).replace(/:\d+$/, "");
}

function repl(a) {
  if (a.replacement) return [a.replacement];
  if (a.replacements && a.replacements[0])
    return [a.replacements[0].to, a.replacements[0].note || ""];

  const x = a.algorithm || a.label?.split(" ")[0] || "RSA";
  const loc = locationOf(a);

  if (x === "RSA")
    return [
      "ML-KEM-768 (FIPS 203) for key exchange · ML-DSA-65 (FIPS 204) for signatures",
      "Hybrid X25519MLKEM768 in TLS during transition",
    ];
  if (x === "ECDSA")
    return [
      "ML-DSA-65 (FIPS 204)",
      "Hybrid ECDSA + ML-DSA certificates during transition",
    ];
  if (["DES", "3DES", "RC4"].includes(x))
    return ["AES-256-GCM", "Grover halves key strength — 256-bit keys stay safe"];
  if (x === "AES")
    return [
      "AES-256-GCM (authenticated mode, 256-bit key)",
      "Grover halves key strength",
    ];
  if (x === "MD5" && loc.includes("passwords"))
    return ["Argon2id for password hashing", "Never use a fast hash for passwords"];
  if (x === "MD5" || x === "SHA-1")
    return ["SHA-256 / SHA3-256", "Collision-resistant, NIST approved"];
  if (x.startsWith("OpenSSL"))
    return ["OpenSSL 3.5+ (ships ML-KEM and ML-DSA)", "Rebuild the image / binary"];
  return [
    "Pin a current version and confirm which algorithms it calls",
    "Library name only — usage not yet proven",
  ];
}

function assetKey(a, idx) {
  return (
    a.id ??
    `${a.algorithm || a.label || "alg"}-${locationOf(a)}-${a.key_size || ""}-${idx}`
  );
}

export default function Remediation({ role, assets = [], onOpenAsset }) {
  const canEdit = role === "admin" || role === "analyst";
  const [expanded, setExpanded] = useState(() => new Set());

  const toggleWave = (w) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(w)) next.delete(w);
      else next.add(w);
      return next;
    });
  };

  const hasAssets = Array.isArray(assets) && assets.length > 0;

  return (
    <section className="page on" id="p-rem">
      <div className="ph">
        <div>
          <h1>Remediation Roadmap</h1>
          <p>
            What to change first, and what to change it to. Waves are ordered by
            NIST status, risk and Mosca exposure.
            {!canEdit && " Click a location to inspect findings (read-only)."}
          </p>
        </div>
      </div>

      <div className="card">
        {!hasAssets ? (
          <div
            style={{
              padding: "36px 20px",
              textAlign: "center",
              color: "var(--mut)",
            }}
          >
            <p
              style={{
                margin: 0,
                fontSize: "14px",
                fontWeight: 600,
                color: "var(--ink)",
              }}
            >
              No cryptographic assets detected
            </p>
            <p style={{ margin: "6px 0 0", fontSize: "13px" }}>
              Run a scan on code, certificates, or endpoints to generate
              migration waves and recommendations.
            </p>
          </div>
        ) : (
          WAVES_ORDER.map((w) => {
            const waveAssets = assets
              .filter((a) => waveOf(a) === w)
              .sort((a, b) => {
                const pa = PRIORITY_ORDER[a.priority] || 4;
                const pb = PRIORITY_ORDER[b.priority] || 4;
                if (pa !== pb) return pa - pb;
                return (b.score || 0) - (a.score || 0);
              });

            if (waveAssets.length === 0) return null;

            const isExpanded = expanded.has(w);
            const visible = isExpanded
              ? waveAssets
              : waveAssets.slice(0, VISIBLE_PER_WAVE);
            const hiddenCount = waveAssets.length - visible.length;

            return (
              <div key={w} className="wave">
                <div className="wn">
                  Wave {w}
                  <small>{WN[w]}</small>
                  <small>
                    <b>{waveAssets.length}</b>{" "}
                    {waveAssets.length === 1 ? "asset" : "assets"}
                  </small>
                </div>

                <div>
                  {visible.map((a, idx) => {
                    const cfg = PRIORITY_MAP[a.priority] || PRIORITY_MAP.P4;
                    const alg = a.algorithm || a.label?.split(" ")[0] || "RSA";
                    const keySize = a.key_size ? `-${a.key_size}` : "";
                    const loc = locationOf(a);
                    const r = repl(a);
                    const note = r[1] || "";
                    const canOpen = Boolean(onOpenAsset && a.id != null);

                    return (
                      <div key={assetKey(a, idx)} className="ai">
                        <span
                          className={`pill ${cfg.pill}`}
                          title={a.priority_reason || ""}
                          aria-label={`Priority ${cfg.code}${
                            a.priority_reason ? `: ${a.priority_reason}` : ""
                          }`}
                        >
                          {cfg.code}
                        </span>
                        <b style={{ minWidth: "150px" }}>
                          {alg}
                          {keySize}
                        </b>
                        <span className="arr">→</span>
                        <span
                          style={{ color: "var(--ok)", fontWeight: 600 }}
                          title={note}
                        >
                          {r[0]}
                        </span>
                        {note && (
                          <span
                            style={{
                              fontSize: "11.5px",
                              color: "var(--mut)",
                              marginLeft: "8px",
                            }}
                          >
                            ({note})
                          </span>
                        )}
                        {canOpen ? (
                          <button
                            type="button"
                            className="mono"
                            onClick={() => onOpenAsset(a.id)}
                            title={
                              canEdit
                                ? "Open in Code Edit to review and remediate"
                                : "Open in Code Edit (read-only)"
                            }
                            style={{
                              marginLeft: "auto",
                              fontSize: "11.5px",
                              color: "#0B7C99",
                              background: "none",
                              border: "none",
                              padding: "2px 4px",
                              cursor: "pointer",
                              textDecoration: "underline",
                            }}
                          >
                            {loc}
                          </button>
                        ) : (
                          <span
                            className="mono"
                            style={{
                              marginLeft: "auto",
                              fontSize: "11.5px",
                              color: "var(--mut)",
                            }}
                          >
                            {loc}
                          </span>
                        )}
                      </div>
                    );
                  })}

                  {hiddenCount > 0 && (
                    <div
                      style={{
                        fontSize: "12px",
                        color: "var(--mut)",
                        marginTop: "6px",
                      }}
                    >
                      + {hiddenCount} more
                    </div>
                  )}

                  {waveAssets.length > VISIBLE_PER_WAVE && (
                    <button
                      type="button"
                      onClick={() => toggleWave(w)}
                      style={{
                        marginTop: "8px",
                        fontSize: "12px",
                        fontWeight: 600,
                        color: "#0B7C99",
                        background: "none",
                        border: "none",
                        padding: 0,
                        cursor: "pointer",
                        textDecoration: "underline",
                      }}
                    >
                      {isExpanded
                        ? "Show fewer"
                        : `Show all ${waveAssets.length}`}
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}