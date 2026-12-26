import React, { useState } from "react";

export default function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    if (!username.trim() || !password) {
      setError("Enter your username and password.");
      return;
    }

    setLoading(true);
    try {
      await onLogin(username.trim(), password);
    } catch (err) {
      setError(err.message || "Login failed. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main style={{
      minHeight: "100vh",
      display: "grid",
      placeItems: "center",
      padding: "24px",
      background: "#07111f",
      color: "#e2e8f0",
      fontFamily: "Arial, sans-serif"
    }}>
      <form onSubmit={handleSubmit} style={{
        width: "100%",
        maxWidth: "390px",
        padding: "32px",
        border: "1px solid #26384d",
        borderRadius: "16px",
        background: "#101d2d",
        boxSizing: "border-box",
        boxShadow: "0 20px 60px rgba(0,0,0,.3)"
      }}>
        <div style={{ textAlign: "center", marginBottom: "28px" }}>
          <img
            src="/mox-icon.svg"
            alt="MOX"
            width="54"
            height="54"
            style={{ borderRadius: "12px" }}
          />
          <h1 style={{ margin: "16px 0 6px", fontSize: "25px" }}>
            MOX Login
          </h1>
          <p style={{ color: "#94a3b8", fontSize: "13px", margin: 0 }}>
            Cryptographic Discovery & PQC Readiness
          </p>
        </div>

        <label style={{ display: "block", marginBottom: "8px", fontSize: "14px" }}>
          Username
        </label>
        <input
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          autoFocus
          disabled={loading}
          placeholder="Enter username"
          style={inputStyle}
        />

        <label style={{ display: "block", margin: "18px 0 8px", fontSize: "14px" }}>
          Password
        </label>
        <div style={{ position: "relative" }}>
          <input
            type={showPassword ? "text" : "password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            disabled={loading}
            placeholder="Enter password"
            style={{ ...inputStyle, paddingRight: "75px" }}
          />
          <button
            type="button"
            onClick={() => setShowPassword((v) => !v)}
            style={{
              position: "absolute",
              right: "10px",
              top: "50%",
              transform: "translateY(-50%)",
              background: "transparent",
              border: 0,
              color: "#38bdf8",
              cursor: "pointer"
            }}
          >
            {showPassword ? "Hide" : "Show"}
          </button>
        </div>

        {error && (
          <p role="alert" style={{
            color: "#fca5a5",
            background: "#451d29",
            borderRadius: "8px",
            padding: "10px",
            fontSize: "13px",
            marginTop: "16px"
          }}>
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={loading}
          style={{
            width: "100%",
            marginTop: "24px",
            padding: "13px",
            border: 0,
            borderRadius: "8px",
            background: loading ? "#38627a" : "#0891b2",
            color: "white",
            fontWeight: 700,
            fontSize: "15px",
            cursor: loading ? "wait" : "pointer"
          }}
        >
          {loading ? "Signing in..." : "Sign In"}
        </button>

        <p style={{
          color: "#64748b",
          textAlign: "center",
          fontSize: "11px",
          marginTop: "22px",
          marginBottom: 0
        }}>
          Authorized users only
        </p>
      </form>
    </main>
  );
}

const inputStyle = {
  width: "100%",
  boxSizing: "border-box",
  padding: "12px",
  border: "1px solid #334155",
  borderRadius: "8px",
  background: "#07111f",
  color: "#f1f5f9",
  outline: "none",
  fontSize: "14px"
};