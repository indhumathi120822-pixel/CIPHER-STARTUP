import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import "./Users.css";

export default function Users({ currentUser, showToast }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState("");
  const [tableError, setTableError] = useState("");
  const [search, setSearch] = useState("");
  const [form, setForm] = useState({
    username: "",
    password: "",
    role: "analyst"
  });

  // Inline password reset & delete confirmation state (no native dialogs)
  const [resetTarget, setResetTarget] = useState(null);
  const [resetPassword, setResetPassword] = useState("");
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);

  const isAdmin = currentUser?.role === "admin";

  const isActiveUser = (item) =>
    item.is_active !== false && item.is_active !== 0;

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setTableError("");

    try {
      const result = await api.users();
      setUsers(Array.isArray(result) ? result : []);
    } catch (err) {
      console.error("Unable to load users:", err);
      setTableError(
        err.message || "Unable to load users. Please try again."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isAdmin) {
      loadUsers();
    } else {
      setLoading(false);
    }
  }, [isAdmin, loadUsers]);

  const handleChange = (event) => {
    const { name, value } = event.target;

    setForm((previous) => ({
      ...previous,
      [name]: value
    }));
  };

  const handleCreateUser = async (event) => {
    event.preventDefault();

    const username = form.username.trim();

    if (!username) {
      setError("Enter a username.");
      return;
    }

    if (username.length > 64) {
      setError("Username cannot exceed 64 characters.");
      return;
    }

    if (form.password.length < 8 || form.password.length > 128) {
      setError("Password must be between 8 and 128 characters.");
      return;
    }

    setCreating(true);
    setError("");

    try {
      await api.createUser({
        username,
        password: form.password,
        role: form.role
      });

      setForm({
        username: "",
        password: "",
        role: "analyst"
      });

      await loadUsers();

      if (showToast) {
        showToast("User created successfully.");
      }
    } catch (err) {
      console.error("User creation failed:", err);
      setError(
        err.message || "Unable to create user. Please try again."
      );
    } finally {
      setCreating(false);
    }
  };

  const handleRoleChange = async (item, newRole) => {
    if (newRole === item.role) return;
    setBusyId(item.id);
    setTableError("");

    try {
      await api.updateUser(item.id, { role: newRole });
      await loadUsers();
      if (showToast) {
        showToast(`Updated role for ${item.username} to ${newRole}.`);
      }
    } catch (err) {
      console.error("Role update failed:", err);
      setTableError(err.message || "Unable to update user role.");
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleActive = async (item) => {
    const nextActive = !isActiveUser(item);
    setBusyId(item.id);
    setTableError("");

    try {
      await api.updateUser(item.id, { is_active: nextActive });
      await loadUsers();
      if (showToast) {
        showToast(
          nextActive
            ? `Enabled account ${item.username}.`
            : `Disabled account ${item.username}.`
        );
      }
    } catch (err) {
      console.error("Status toggle failed:", err);
      setTableError(err.message || "Unable to update account status.");
    } finally {
      setBusyId(null);
    }
  };

  const handleOpenReset = (item) => {
    setResetTarget(item);
    setResetPassword("");
    setConfirmDeleteId(null);
    setTableError("");
  };

  const handleResetPasswordSubmit = async (event) => {
    event.preventDefault();
    if (!resetTarget) return;

    if (resetPassword.length < 8 || resetPassword.length > 128) {
      setTableError("New password must be between 8 and 128 characters.");
      return;
    }

    setBusyId(resetTarget.id);
    setTableError("");

    try {
      await api.resetUserPassword(resetTarget.id, resetPassword);
      if (showToast) {
        showToast(`Password reset for ${resetTarget.username}.`);
      }
      setResetTarget(null);
      setResetPassword("");
    } catch (err) {
      console.error("Password reset failed:", err);
      setTableError(err.message || "Unable to reset password.");
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteUser = async (item) => {
    setBusyId(item.id);
    setTableError("");

    try {
      await api.deleteUser(item.id);
      setConfirmDeleteId(null);
      if (resetTarget?.id === item.id) {
        setResetTarget(null);
        setResetPassword("");
      }
      await loadUsers();
      if (showToast) {
        showToast(`Deleted user ${item.username}.`);
      }
    } catch (err) {
      console.error("Delete user failed:", err);
      setTableError(err.message || "Unable to delete user.");
    } finally {
      setBusyId(null);
    }
  };

  const filteredUsers = users.filter((item) => {
    const statusText = isActiveUser(item) ? "active" : "disabled";
    return `${item.username} ${item.role} ${statusText}`
      .toLowerCase()
      .includes(search.toLowerCase());
  });

  if (!isAdmin) {
    return (
      <section className="users-page">
        <div className="users-access-denied">
          <div className="users-lock">🔒</div>
          <h2>Admin Access Required</h2>
          <p>
            You do not have permission to manage users.
            Contact your system administrator.
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="users-page">
      <div className="users-heading">
        <div>
          <div className="users-eyebrow">ADMINISTRATION</div>
          <h1>Users &amp; Roles</h1>
          <p>
            Manage system accounts and control user access.
          </p>
        </div>

        <button
          type="button"
          className="users-refresh"
          onClick={loadUsers}
          disabled={loading}
        >
          ↻ Refresh
        </button>
      </div>

      <div className="users-stats">
        <div className="users-stat-card">
          <span>Total Users</span>
          <strong>{users.length}</strong>
        </div>

        <div className="users-stat-card">
          <span>Administrators</span>
          <strong>
            {users.filter((item) => item.role === "admin").length}
          </strong>
        </div>

        <div className="users-stat-card">
          <span>Analysts</span>
          <strong>
            {users.filter((item) => item.role === "analyst").length}
          </strong>
        </div>

        <div className="users-stat-card">
          <span>Viewers</span>
          <strong>
            {users.filter((item) => item.role === "viewer").length}
          </strong>
        </div>
      </div>

      <div className="users-content">
        <div className="users-panel users-create-panel">
          <div className="users-panel-heading">
            <div>
              <h2>Create New User</h2>
              <p>Add an account to your MOX installation.</p>
            </div>
            <span className="users-plus">+</span>
          </div>

          <form onSubmit={handleCreateUser}>
            <label htmlFor="new-username">Username</label>
            <input
              id="new-username"
              name="username"
              type="text"
              value={form.username}
              onChange={handleChange}
              placeholder="Enter username"
              maxLength={64}
              autoComplete="off"
              required
            />

            <label htmlFor="new-password">Password</label>
            <input
              id="new-password"
              name="password"
              type="password"
              value={form.password}
              onChange={handleChange}
              placeholder="Minimum 8 characters"
              minLength={8}
              maxLength={128}
              autoComplete="new-password"
              required
            />

            <label htmlFor="new-role">User Role</label>
            <select
              id="new-role"
              name="role"
              value={form.role}
              onChange={handleChange}
            >
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
            </select>

            {error && (
              <div className="users-error" role="alert">
                {error}
              </div>
            )}

            <button
              type="submit"
              className="users-create-button"
              disabled={creating}
            >
              {creating ? "Creating..." : "+ Create User"}
            </button>
          </form>
        </div>

        <div className="users-panel users-list-panel">
          <div className="users-panel-heading">
            <div>
              <h2>System Users</h2>
              <p>Accounts registered in this installation.</p>
            </div>
            <span className="users-count">{users.length} users</span>
          </div>

          <input
            className="users-search"
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search username, role, or status..."
          />

          {tableError && (
            <div className="users-error users-table-error" role="alert">
              {tableError}
            </div>
          )}

          {resetTarget && (
            <form className="users-reset-panel" onSubmit={handleResetPasswordSubmit}>
              <div className="users-reset-info">
                Reset password for <strong>{resetTarget.username}</strong>
              </div>
              <div className="users-reset-controls">
                <input
                  type="password"
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  placeholder="New password (8-128 chars)"
                  minLength={8}
                  maxLength={128}
                  autoComplete="new-password"
                  required
                />
                <button
                  type="submit"
                  className="users-btn users-btn-primary"
                  disabled={busyId === resetTarget.id}
                >
                  Save
                </button>
                <button
                  type="button"
                  className="users-btn"
                  onClick={() => {
                    setResetTarget(null);
                    setResetPassword("");
                  }}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {loading ? (
            <div className="users-message">Loading users...</div>
          ) : filteredUsers.length === 0 ? (
            <div className="users-message">
              No users found.
            </div>
          ) : (
            <div className="users-table-wrap">
              <table className="users-table">
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredUsers.map((item) => {
                    const isSelf = item.username === currentUser?.username;
                    const active = isActiveUser(item);
                    const isBusy = busyId === item.id;

                    return (
                      <tr key={item.id} className={active ? "" : "users-row-disabled"}>
                        <td>
                          <div className="users-identity">
                            <span className="users-avatar">
                              {item.username?.charAt(0).toUpperCase()}
                            </span>
                            <span>{item.username}</span>
                            {isSelf && (
                              <span className="users-you">YOU</span>
                            )}
                          </div>
                        </td>

                        <td>
                          <select
                            className={`users-role-select users-role-${item.role}`}
                            value={item.role}
                            disabled={isSelf || isBusy}
                            title={isSelf ? "You cannot change your own admin role" : "Change role"}
                            onChange={(e) => handleRoleChange(item, e.target.value)}
                          >
                            <option value="admin">admin</option>
                            <option value="analyst">analyst</option>
                            <option value="viewer">viewer</option>
                          </select>
                        </td>

                        <td>
                          <span
                            className={`users-status ${active ? "users-status-active" : "users-status-disabled"}`}
                          >
                            {active ? "Active" : "Disabled"}
                          </span>
                        </td>

                        <td>
                          {item.created_at
                            ? new Date(item.created_at).toLocaleDateString()
                            : "—"}
                        </td>

                        <td>
                          <div className="users-actions">
                            <button
                              type="button"
                              className="users-btn"
                              disabled={isBusy}
                              onClick={() => handleOpenReset(item)}
                            >
                              Reset Password
                            </button>

                            <button
                              type="button"
                              className="users-btn"
                              disabled={isSelf || isBusy}
                              title={isSelf ? "You cannot disable your own account" : undefined}
                              onClick={() => handleToggleActive(item)}
                            >
                              {active ? "Disable" : "Enable"}
                            </button>

                            {confirmDeleteId === item.id ? (
                              <>
                                <button
                                  type="button"
                                  className="users-btn users-btn-danger"
                                  disabled={isSelf || isBusy}
                                  onClick={() => handleDeleteUser(item)}
                                >
                                  Confirm
                                </button>
                                <button
                                  type="button"
                                  className="users-btn"
                                  onClick={() => setConfirmDeleteId(null)}
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="users-btn users-btn-danger"
                                disabled={isSelf || isBusy}
                                title={isSelf ? "You cannot delete your own account" : undefined}
                                onClick={() => setConfirmDeleteId(item.id)}
                              >
                                Delete
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}