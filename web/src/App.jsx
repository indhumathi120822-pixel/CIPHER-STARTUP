import React, { useState, useEffect, useCallback } from "react";
import { api } from "./api";
import Header from "./components/Header";
import Sidebar from "./components/Sidebar";
import Splash from "./components/Splash";
import Toast from "./components/Toast";
import SettingsModal from "./components/SettingsModal";
import Login from "./Login";

import Scan from "./pages/Scan";
import Dashboard from "./pages/Dashboard";
import CodeEdit from "./pages/CodeEdit";
import History from "./pages/History";
import Cbom from "./pages/Cbom";
import Remediation from "./pages/Remediation";
import Users from "./pages/Users";

export default function App() {
  const [authStatus, setAuthStatus] = useState("checking");
  const [user, setUser] = useState(null);
  const [authError, setAuthError] = useState("");

  const [currentPage, setCurrentPage] = useState("scan");
  const [selectedAssetId, setSelectedAssetId] = useState(null);

  const [scansList, setScansList] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [latestScan, setLatestScan] = useState(null);
  const [assets, setAssets] = useState([]);
  const [netstat, setNetstat] = useState(null);

  const [showSettings, setShowSettings] = useState(false);
  const [toastMessage, setToastMessage] = useState(null);

  const [sidebarOpen, setSidebarOpen] = useState(true);

  const showToast = useCallback((msg) => {
    setToastMessage(msg);
  }, []);

  useEffect(() => {
    if (!toastMessage) return;

    const timer = setTimeout(() => {
      setToastMessage(null);
    }, 3000);

    return () => clearTimeout(timer);
  }, [toastMessage]);

  const loadScanDetails = useCallback(async (scanId) => {
    if (!scanId) {
      setLatestScan(null);
      setAssets([]);
      setNetstat(null);
      setSelectedScanId(null);
      return;
    }

    try {
      const [lat, asts, net] = await Promise.all([
        api.latest(scanId),
        api.assets(scanId),
        api.netstat(),
      ]);

      setLatestScan(lat);

      if (Array.isArray(asts)) {
        const priorityOrder = {
          P1: 1,
          P2: 2,
          P3: 3,
          P4: 4,
        };

        const sorted = [...asts].sort((a, b) => {
          const pa = priorityOrder[a.priority] || 4;
          const pb = priorityOrder[b.priority] || 4;

          if (pa !== pb) return pa - pb;

          return (b.score || 0) - (a.score || 0);
        });

        setAssets(sorted);
      }

      setNetstat(net);
      setSelectedScanId(scanId);
    } catch (err) {
      console.error("Failed to load scan details:", err);

      if (err.status === 401) {
        setUser(null);
        setAuthStatus("unauthenticated");
      }
    }
  }, []);

  const loadAllScans = useCallback(
    async (preferredScanId) => {
      try {
        const hist = await api.history();
        const scans = Array.isArray(hist) ? hist : [];

        setScansList(scans);

        let activeId = null;

        if (preferredScanId && scans.some((s) => s.id === preferredScanId)) {
          activeId = preferredScanId;
        } else if (
          selectedScanId &&
          scans.some((s) => s.id === selectedScanId)
        ) {
          activeId = selectedScanId;
        } else if (scans.length > 0) {
          activeId = scans[0].id;
        }

        await loadScanDetails(activeId);

        return activeId;
      } catch (err) {
        console.error("Failed to load scan history:", err);

        if (err.status === 401) {
          setUser(null);
          setAuthStatus("unauthenticated");
        }

        return null;
      }
    },
    [selectedScanId, loadScanDetails]
  );

  // Check existing login session.
  useEffect(() => {
    let active = true;

    api
      .me()
      .then(async (sessionUser) => {
        if (!active) return;

        setUser(sessionUser);

        await loadAllScans();

        if (active) {
          setAuthStatus("authenticated");
        }
      })
      .catch((err) => {
        if (!active) return;

        if (err.status === 401) {
          setUser(null);
          setAuthStatus("unauthenticated");
        } else {
          setAuthError(err.message || "Unable to connect to MOX server.");
          setAuthStatus("error");
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const handleLogin = async (username, password) => {
    const loggedInUser = await api.login(username, password);

    setUser(loggedInUser);
    setAuthError("");
    setCurrentPage("scan");
    setSidebarOpen(true);

    setSelectedAssetId(null);
    setSelectedScanId(null);
    setScansList([]);
    setLatestScan(null);
    setAssets([]);
    setNetstat(null);

    setAuthStatus("authenticated");

    await loadAllScans();

    return loggedInUser;
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch (err) {
      console.error("Logout request failed:", err);
      showToast("Logout request failed. Please try again.");
      return;
    }

    setUser(null);
    setAuthStatus("unauthenticated");

    setSelectedAssetId(null);
    setScansList([]);
    setSelectedScanId(null);
    setLatestScan(null);
    setAssets([]);
    setNetstat(null);

    setShowSettings(false);
    setCurrentPage("scan");
    setSidebarOpen(true);
  };

  const handleSelectScan = useCallback(
    async (scanId) => {
      setSelectedScanId(scanId);
      await loadScanDetails(scanId);
    },
    [loadScanDetails]
  );

  const determinePageFromLocation = useCallback(() => {
    const hash = window.location.hash.replace("#", "").toLowerCase();
    const pathname = window.location.pathname.toLowerCase();

    if (hash) {
      if (
        ["scan", "dash", "code", "hist", "cbom", "rem", "users"].includes(hash)
      ) {
        return hash;
      }

      if (hash === "dashboard") return "dash";
      if (hash === "history" || hash === "reports") return "hist";
      if (hash === "remediation") return "rem";
    }

    if (pathname.includes("dash")) return "dash";
    if (
      pathname.includes("code") ||
      pathname.includes("fix") ||
      pathname.includes("asset")
    )
      return "code";

    if (
      pathname.includes("hist") ||
      pathname.includes("report") ||
      pathname.includes("audit")
    )
      return "hist";

    if (pathname.includes("cbom")) return "cbom";
    if (pathname.includes("rem") || pathname.includes("roadmap")) return "rem";

    return null;
  }, []);

  useEffect(() => {
    if (authStatus !== "authenticated") return;

    const page = determinePageFromLocation();
    if (page) {
      setCurrentPage(page);
    } else if (selectedScanId) {
      setCurrentPage("dash");
    } else {
      setCurrentPage("scan");
    }
  }, [authStatus, determinePageFromLocation, selectedScanId]);

  useEffect(() => {
    if (authStatus !== "authenticated") return;

    const handleHash = () => {
      const page = determinePageFromLocation();
      if (page) {
        setCurrentPage(page);
      }
    };

    window.addEventListener("hashchange", handleHash);

    return () => {
      window.removeEventListener("hashchange", handleHash);
    };
  }, [authStatus, determinePageFromLocation]);

  const handleNavigate = (page) => {
    setCurrentPage(page);
    window.location.hash = page;
    window.scrollTo(0, 0);
  };

  const handleOpenAsset = (assetId) => {
    setSelectedAssetId(assetId);
    handleNavigate("code");
  };

  const handleScanFinished = async (newScanId) => {
    await loadAllScans(newScanId);
    handleNavigate("dash");
  };

  const handleScanDeleted = async () => {
    await loadAllScans();
  };

  if (authStatus === "checking") {
    return <Splash />;
  }

  if (authStatus === "error") {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "grid",
          placeItems: "center",
          padding: "24px",
          background: "var(--bg)",
          color: "var(--ink)",
        }}
      >
        <div
          className="card"
          style={{
            width: "100%",
            maxWidth: "440px",
            textAlign: "center",
            padding: "32px 28px",
            margin: 0,
            boxShadow: "0 4px 12px rgba(15, 23, 42, 0.06)",
          }}
        >
          <img
            src="/mox-icon.svg"
            alt="MOX"
            width="44"
            height="44"
            style={{
              borderRadius: "10px",
              marginBottom: "14px",
              boxShadow: "0 0 0 1px rgba(14, 165, 201, 0.35)",
            }}
          />
          <h2
            style={{
              margin: "0 0 8px",
              fontSize: "18px",
              fontWeight: 800,
              color: "var(--ink)",
            }}
          >
            MOX server unavailable
          </h2>
          <p
            style={{
              margin: "0 0 20px",
              fontSize: "13px",
              color: "var(--mut)",
              lineHeight: 1.55,
            }}
          >
            {authError || "Unable to connect to the local MOX service."}
          </p>
          <button
            type="button"
            className="btn pri"
            onClick={() => window.location.reload()}
          >
            Retry connection
          </button>
        </div>
      </div>
    );
  }

  if (authStatus === "unauthenticated") {
    return <Login onLogin={handleLogin} />;
  }

  const userRole = user?.role;

  return (
    <>
      <Header
        scans={scansList}
        selectedScanId={selectedScanId}
        onSelectScan={handleSelectScan}
        netstat={netstat}
        onOpenSettings={() => setShowSettings(true)}
        username={user?.username}
        role={userRole}
        onLogout={handleLogout}
        sidebarOpen={sidebarOpen}
        onOpenMenu={() => setSidebarOpen((open) => !open)}
      />

      {sidebarOpen && (
        <Sidebar
          currentPage={currentPage}
          onNavigate={handleNavigate}
          latestScan={latestScan}
          role={userRole}
        />
      )}

      <main
        style={{
          marginLeft: sidebarOpen ? "220px" : "0px",
          transition: "margin-left 0.18s ease",
        }}
      >
        {currentPage === "scan" && (
          <Scan
            role={userRole}
            onScanComplete={handleScanFinished}
            showToast={showToast}
          />
        )}

        {currentPage === "dash" && (
          <Dashboard
            role={userRole}
            latestScan={latestScan}
            assets={assets}
            onNavigate={handleNavigate}
            onOpenAsset={handleOpenAsset}
          />
        )}

        {currentPage === "code" && (
          <CodeEdit
            role={userRole}
            assets={assets}
            selectedAssetId={selectedAssetId}
            selectedScanId={selectedScanId}
            latestScan={latestScan}
            onTriggerRescan={() => loadScanDetails(selectedScanId)}
            showToast={showToast}
          />
        )}

        {currentPage === "hist" && (
          <History
            role={userRole}
            selectedScanId={selectedScanId}
            onSelectScan={handleSelectScan}
            onScanDeleted={handleScanDeleted}
            onNavigate={handleNavigate}
            showToast={showToast}
          />
        )}

        {currentPage === "cbom" && (
          <Cbom
            role={userRole}
            selectedScanId={selectedScanId}
            assets={assets}
            onAssetUpdated={() => loadScanDetails(selectedScanId)}
            showToast={showToast}
          />
        )}

        {currentPage === "rem" && (
          <Remediation
            role={userRole}
            assets={assets}
            selectedScanId={selectedScanId}
            onOpenAsset={handleOpenAsset}
          />
        )}

        {currentPage === "users" && (
          <Users currentUser={user} showToast={showToast} />
        )}
      </main>

      <SettingsModal
        isOpen={showSettings}
        role={userRole}
        onClose={() => setShowSettings(false)}
        showToast={showToast}
        onSaved={() => {
          loadScanDetails(selectedScanId);
          showToast("Settings updated");
        }}
      />

      <Toast message={toastMessage} />
    </>
  );
}