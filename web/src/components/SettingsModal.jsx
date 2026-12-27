import React, { useState, useEffect } from "react";
import { api } from "../api";
import { X, Check, Lock } from "lucide-react";

export default function SettingsModal({
  isOpen,
  role,
  onClose,
  onSaved,
  showToast,
}) {
  const isAdmin = role === "admin";
  const [horizon, setHorizon] = useState(10);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!isOpen) return;

    let active = true;
    setLoading(true);
    api
      .settings()
      .then((res) => {
        if (active && res && res.threat_horizon) {
          setHorizon(Number(res.threat_horizon));
        }
      })
      .catch((err) => {
        console.warn("Failed to load settings:", err);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e) => {
      if (e.key === "Escape" && !saving) onClose();
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, saving, onClose]);

  const handleSave = async () => {
    if (!isAdmin) return;

    const parsed = Number(horizon);
    if (!Number.isFinite(parsed) || parsed < 1 || parsed > 40) {
      if (showToast) {
        showToast("Threat horizon must be between 1 and 40 years.");
      }
      return;
    }

    setSaving(true);
    try {
      await api.setSettings({ threat_horizon: parsed });
      if (onSaved) onSaved(parsed);
      onClose();
    } catch (err) {
      if (showToast) showToast(err.message || "Failed to save settings");
      else console.error("Failed to save settings:", err);
    } finally {
      setSaving(false);
    }
  };

  if (!isOpen) return null;

  const controlsDisabled = !isAdmin || loading || saving;

  return (
    <div
      className="modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="mox-settings-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving) onClose();
      }}
    >
      <div className="mc" style={{ width: "500px" }}>
        <div className="row" style={{ marginBottom: "14px" }}>
          <b id="mox-settings-title" style={{ fontSize: "16px" }}>
            Organisation Settings
          </b>
          <button
            type="button"
            className="ib"
            aria-label="Close settings"
            style={{ marginLeft: "auto", color: "var(--mut)" }}
            onClick={onClose}
            disabled={saving}
          >
            <X size={18} />
          </button>
        </div>

        <p
          style={{
            color: "var(--mut)",
            fontSize: "13px",
            margin: "0 0 16px",
          }}
        >
          Organisation-wide cryptographic assumptions that drive risk and Mosca
          exposure calculations.
        </p>

        {!isAdmin && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              padding: "10px 12px",
              borderRadius: "8px",
              background: "#F8FAFC",
              border: "1px solid var(--bd)",
              color: "var(--mut)",
              fontSize: "12px",
              marginBottom: "16px",
            }}
          >
            <Lock size={14} style={{ flexShrink: 0 }} />
            <span>
              Read-only view. Only <b>admin</b> accounts can change the
              organisation threat horizon.
            </span>
          </div>
        )}

        <div style={{ marginBottom: "16px" }}>
          <label className="f" htmlFor="mox-threat-horizon-num">
            Quantum Threat Horizon (Z in years)
          </label>
          <div className="row" style={{ gap: "12px", alignItems: "center" }}>
            <input
              type="range"
              min="1"
              max="30"
              value={Math.min(30, Math.max(1, Number(horizon) || 1))}
              onChange={(e) => setHorizon(Number(e.target.value))}
              disabled={controlsDisabled}
              style={{ flex: 1 }}
            />
            <input
              id="mox-threat-horizon-num"
              type="number"
              className="in mono"
              value={horizon}
              onChange={(e) => setHorizon(e.target.value)}
              disabled={controlsDisabled}
              style={{ width: "70px", textAlign: "center" }}
              min="1"
              max="40"
            />
            <span style={{ fontSize: "13px", color: "var(--mut)" }}>years</span>
          </div>
        </div>

        <div className="box why" style={{ marginBottom: "16px" }}>
          <h4 style={{ color: "var(--p3)" }}>
            Mosca&apos;s Theorem: (X + Y) − Z
          </h4>
          <div
            style={{ fontSize: "12px", color: "var(--ink)", lineHeight: 1.5 }}
          >
            If the shelf-life of your confidential data (<b>X</b>) plus your
            system migration time (<b>Y</b>) exceeds the estimated arrival of a
            cryptanalytically relevant quantum computer (<b>Z = {horizon} yrs</b>
            ), your data is already vulnerable to &ldquo;harvest now, decrypt
            later&rdquo; attacks today.
          </div>
        </div>

        <div
          className="row"
          style={{ justifyContent: "flex-end", marginTop: "18px" }}
        >
          <button
            type="button"
            className="btn"
            onClick={onClose}
            disabled={saving}
          >
            {isAdmin ? "Cancel" : "Close"}
          </button>
          {isAdmin && (
            <button
              type="button"
              className="btn pri"
              onClick={handleSave}
              disabled={controlsDisabled}
            >
              <Check size={15} /> {saving ? "Saving…" : "Save Settings"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}