import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import "./Users.css";

export default function Users({ currentUser, showToast }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");

  const [form, setForm] = useState({
    username: "",
    password: "",
    role: "analyst"
  });

  const isAdmin = currentUser?.role === "admin";

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const result = await api.users();
      setUsers(Array.isArray(result) ? result : []);
    } catch (err) {
      console.error("Unable to load users:", err);
      setError(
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

  const filteredUsers = users.filter((item) =>
    `${item.username} ${item.role}`
      .toLowerCase()
      .includes(search.toLowerCase())
  );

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
            placeholder="Search username or role..."
          />

          {loading ? (
            <div className="users-message">Loading users...</div>
          ) : error && users.length === 0 ? (
            <div className="users-message users-error">
              {error}
            </div>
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
                    <th>Created</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredUsers.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <div className="users-identity">
                          <span className="users-avatar">
                            {item.username?.charAt(0).toUpperCase()}
                          </span>
                          <span>{item.username}</span>
                          {item.username === currentUser?.username && (
                            <span className="users-you">YOU</span>
                          )}
                        </div>
                      </td>

                      <td>
                        <span
                          className={`users-role users-role-${item.role}`}
                        >
                          {item.role}
                        </span>
                      </td>

                      <td>
                        {item.created_at
                          ? new Date(item.created_at).toLocaleDateString()
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}