import React from "react";
import { Settings, LogOut, Menu } from "lucide-react";

export default function Header({
  scans = [],
  selectedScanId,
  onSelectScan,
  netstat,
  onOpenSettings,
  username,
  role,
  onLogout,
  onOpenMenu,
  sidebarOpen = true,
}) {
  const formatDate = (isoStr) => {
    if (!isoStr) return "";

    try {
      const d = new Date(isoStr);
      return d.toLocaleDateString("en-GB", {
        day: "numeric",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (e) {
      return String(isoStr).slice(0, 16).replace("T", " ");
    }
  };

  const isAdmin = role === "admin";

  return (
    <header>
      <button
        type="button"
        className="ib"
        title={sidebarOpen ? "Close sidebar" : "Open sidebar"}
        aria-label={sidebarOpen ? "Close sidebar" : "Open sidebar"}
        aria-expanded={Boolean(sidebarOpen)}
        onClick={onOpenMenu}
        style={{
          flexShrink: 0,
          marginRight: "8px",
        }}
      >
        <Menu size={21} />
      </button>

      <img
        src="/mox-icon.svg"
        alt=""
        width="40"
        height="40"
        style={{ borderRadius: "10px", boxShadow: "0 0 0 1px #0EA5C9" }}
      />

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
          gap: "4px",
          height: "40px",
        }}
      >
        <div className="t" style={{ lineHeight: 0, margin: 0 }}>
          <img
            src="/mox-wordmark.svg"
            alt="MOX"
            height="20"
            style={{ display: "block" }}
          />
        </div>
        <div className="s" style={{ lineHeight: 1.2, margin: 0 }}>
          Cryptographic discovery &amp; PQC readiness
        </div>
      </div>

      {scans.length > 0 && (
        <div className="hdr-scan-selector" style={{ marginLeft: "20px" }}>
          <select
            className="hdr-select"
            value={selectedScanId || (scans[0] ? scans[0].id : "")}
            onChange={(e) => onSelectScan(Number(e.target.value))}
            title="Switch active project scan"
          >
            {scans.map((s) => {
              const pName =
                s.project_name ||
                s.target?.split(/[\\/]/).pop() ||
                "Project";
              const date = formatDate(s.started_at);

              return (
                <option key={s.id} value={s.id}>
                  {pName} · scan #{s.id} · {date}
                </option>
              );
            })}
          </select>
        </div>
      )}

      <div className="r">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            marginLeft: "10px",
          }}
        >
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              alignItems: "flex-end",
              lineHeight: 1.4,
            }}
          >
            <span
              style={{
                color: "#E2E8F0",
                fontSize: "12px",
                fontWeight: 600,
              }}
            >
              {username || "User"}
            </span>
            <span
              style={{
                color: "#94A3B8",
                fontSize: "10px",
                textTransform: "capitalize",
              }}
            >
              {role || "user"}
            </span>
          </div>

          <button
            type="button"
            className="ib"
            title={
              isAdmin
                ? "Organisation settings"
                : "Organisation settings (read-only)"
            }
            aria-label={
              isAdmin
                ? "Organisation settings"
                : "Organisation settings (read-only)"
            }
            onClick={onOpenSettings}
          >
            <Settings size={17} />
          </button>

          <button
            type="button"
            className="ib"
            title="Logout"
            aria-label="Logout"
            onClick={onLogout}
            style={{ color: "#FCA5A5" }}
          >
            <LogOut size={17} />
          </button>
        </div>
      </div>
    </header>
  );
}