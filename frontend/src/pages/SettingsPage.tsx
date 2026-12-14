import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Lock, Settings2, Shield, Users } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { RuntimeSecuritySettings, SessionInfo, User, UserRole } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import { Button, Card, Input, Select } from "../components/ui/primitives";

export function SettingsPage() {
  const { user, refreshProfile } = useAuth();
  const isAdmin = user?.role === "Administrator";

  const [fullName, setFullName] = useState(user?.full_name || "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");

  // MFA enrollment/disable state
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; provisioning_uri: string } | null>(
    null,
  );
  const [mfaCode, setMfaCode] = useState("");
  const [disableMfaPassword, setDisableMfaPassword] = useState("");
  const [disableMfaCode, setDisableMfaCode] = useState("");

  // Sessions, Runtime Security Config & Admin User Directory
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [secConfig, setSecConfig] = useState<RuntimeSecuritySettings | null>(null);
  const [adminUsers, setAdminUsers] = useState<User[]>([]);

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadSettingsData = useCallback(async () => {
    try {
      const [sessResp, cfgResp] = await Promise.all([
        apiRequest<SessionInfo[]>("/auth/sessions"),
        apiRequest<RuntimeSecuritySettings>("/settings/security"),
      ]);
      setSessions(sessResp);
      setSecConfig(cfgResp);
      if (isAdmin) {
        const usersResp = await apiRequest<User[]>("/admin/users");
        setAdminUsers(usersResp);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load settings.");
    }
  }, [isAdmin]);

  useEffect(() => {
    setFullName(user?.full_name || "");
    void loadSettingsData();
  }, [user, loadSettingsData]);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest("/users/me", {
        method: "PATCH",
        body: JSON.stringify({ full_name: fullName }),
      });
      await refreshProfile();
      setNotice("Profile updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update profile.");
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest("/auth/password/change", {
        method: "POST",
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      setCurrentPassword("");
      setNewPassword("");
      setNotice("Password rotated with Argon2id hashing.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Password change failed.");
    }
  };

  const handleBeginMfa = async () => {
    setError(null);
    setNotice(null);
    try {
      const resp = await apiRequest<{ secret: string; provisioning_uri: string }>(
        "/auth/mfa/enroll",
        { method: "POST" },
      );
      setMfaSetup(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not initialize MFA.");
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest("/auth/mfa/verify-enrollment", {
        method: "POST",
        body: JSON.stringify({ totp_code: mfaCode }),
      });
      setMfaSetup(null);
      setMfaCode("");
      await refreshProfile();
      setNotice("TOTP multi-factor authentication is now active on your account.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid TOTP verification code.");
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest("/auth/mfa/disable", {
        method: "POST",
        body: JSON.stringify({
          password: disableMfaPassword,
          totp_code: disableMfaCode,
        }),
      });
      setDisableMfaPassword("");
      setDisableMfaCode("");
      await refreshProfile();
      setNotice("Multi-factor authentication disabled.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to disable MFA.");
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setError(null);
    try {
      await apiRequest(`/auth/sessions/${sessionId}`, { method: "DELETE" });
      await loadSettingsData();
      setNotice("Refresh token session revoked.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke session.");
    }
  };

  const handleSaveRuntimeConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secConfig) return;
    setError(null);
    setNotice(null);
    try {
      const updated = await apiRequest<RuntimeSecuritySettings>("/settings/security", {
        method: "PUT",
        body: JSON.stringify(secConfig),
      });
      setSecConfig(updated);
      setNotice("Runtime rate-limiting and security testing configuration saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update security settings.");
    }
  };

  const handleRoleChange = async (targetUser: User, newRole: UserRole, isActive: boolean) => {
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/admin/users/${targetUser.id}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role: newRole, is_active: isActive }),
      });
      await loadSettingsData();
      setNotice(`Updated @${targetUser.username} (${newRole}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Role update failed.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-white">
          Platform &amp; Identity Security Settings
        </h1>
        <p className="text-xs text-slate-400">
          Manage your profile, Argon2id credentials, TOTP MFA, active sessions, Redis rate limits,
          and isolated training fixtures.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* User Profile & Password */}
        <Card className="p-5 space-y-5">
          <form onSubmit={(e) => void handleProfileSave(e)} className="space-y-3 text-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Lock className="h-4 w-4 text-sky-400" />
              Identity Profile
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-slate-400">Username</label>
                <Input value={user?.username || ""} disabled />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Assigned RBAC Role</label>
                <Input value={user?.role || ""} disabled />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Display Name</label>
              <Input value={fullName} onChange={(e) => setFullName(e.target.value)} required />
            </div>
            <Button type="submit" variant="secondary">
              Update Profile
            </Button>
          </form>

          <form
            onSubmit={(e) => void handlePasswordChange(e)}
            className="space-y-3 border-t border-slate-800 pt-4 text-xs"
          >
            <div className="font-semibold text-slate-200">Rotate Account Password</div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <Input
                type="password"
                placeholder="Current password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
              <Input
                type="password"
                placeholder="New strong password (12+ chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </div>
            <Button type="submit" variant="secondary">
              Change Password
            </Button>
          </form>
        </Card>

        {/* TOTP Multi-Factor Authentication */}
        <Card className="p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <KeyRound className="h-4 w-4 text-sky-400" />
              TOTP Multi-Factor Authentication
            </div>
            <span
              className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                user?.mfa_enabled
                  ? "bg-emerald-500/15 text-emerald-300"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              {user?.mfa_enabled ? "ENABLED" : "NOT ENROLLED"}
            </span>
          </div>
          <p className="text-slate-400">
            Protects interactive sign-in using RFC 6238 6-digit Time-Based One-Time Passwords with
            encrypted secret storage and Redis replay blocking.
          </p>

          {!user?.mfa_enabled ? (
            !mfaSetup ? (
              <Button onClick={() => void handleBeginMfa()}>Enroll TOTP Authenticator</Button>
            ) : (
              <form onSubmit={(e) => void handleVerifyMfa(e)} className="space-y-3">
                <div className="rounded border border-slate-800 bg-[#090c12] p-3 space-y-1.5">
                  <div className="text-[11px] text-slate-400">Base32 Secret Key:</div>
                  <div className="font-mono text-xs font-semibold text-sky-300 break-all">
                    {mfaSetup.secret}
                  </div>
                  <div className="text-[10px] text-slate-500 break-all">
                    URI: {mfaSetup.provisioning_uri}
                  </div>
                </div>
                <div className="flex gap-2">
                  <Input
                    placeholder="Enter 6-digit TOTP code"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    maxLength={6}
                    required
                  />
                  <Button type="submit">Verify &amp; Activate</Button>
                </div>
              </form>
            )
          ) : (
            <form onSubmit={(e) => void handleDisableMfa(e)} className="space-y-2.5">
              <div className="text-slate-300 font-medium">Step-Up Verification to Disable MFA</div>
              <Input
                type="password"
                placeholder="Confirm account password"
                value={disableMfaPassword}
                onChange={(e) => setDisableMfaPassword(e.target.value)}
                required
              />
              <Input
                placeholder="Current 6-digit TOTP code"
                value={disableMfaCode}
                onChange={(e) => setDisableMfaCode(e.target.value)}
                maxLength={6}
                required
              />
              <Button type="submit" variant="danger">
                Disable MFA
              </Button>
            </form>
          )}
        </Card>
      </div>

      {/* Rate Limiting, Brute-Force Lockout, and Isolated Training Fixture Configuration */}
      {secConfig && (
        <Card className="p-5">
          <form onSubmit={(e) => void handleSaveRuntimeConfig(e)} className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Settings2 className="h-4 w-4 text-sky-400" />
                Rate-Limiting, Lockout &amp; Security Testing Configuration
              </div>
              {!isAdmin && (
                <span className="font-mono text-[11px] text-slate-400">
                  Read-only (Administrator required to modify)
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label className="mb-1 block text-slate-400">Per-IP Rate Limit (req/min)</label>
                <Input
                  type="number"
                  disabled={!isAdmin}
                  value={secConfig.rate_limit_default_per_minute}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      rate_limit_default_per_minute: Number(e.target.value),
                    })
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Per-User Rate Limit (req/min)</label>
                <Input
                  type="number"
                  disabled={!isAdmin}
                  value={secConfig.rate_limit_user_per_minute}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      rate_limit_user_per_minute: Number(e.target.value),
                    })
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Auth Endpoint Limit (req/min)</label>
                <Input
                  type="number"
                  disabled={!isAdmin}
                  value={secConfig.rate_limit_auth_per_minute}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      rate_limit_auth_per_minute: Number(e.target.value),
                    })
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Failed Login Lockout Threshold</label>
                <Input
                  type="number"
                  disabled={!isAdmin}
                  value={secConfig.max_failed_login_attempts}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      max_failed_login_attempts: Number(e.target.value),
                    })
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Lockout Duration (minutes)</label>
                <Input
                  type="number"
                  disabled={!isAdmin}
                  value={secConfig.account_lockout_minutes}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      account_lockout_minutes: Number(e.target.value),
                    })
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Scanner HTTP Timeout (sec)</label>
                <Input
                  type="number"
                  step="0.5"
                  disabled={!isAdmin}
                  value={secConfig.scanner_request_timeout_seconds}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      scanner_request_timeout_seconds: Number(e.target.value),
                    })
                  }
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 rounded border border-slate-800 bg-[#090c12] p-3.5 md:grid-cols-3">
              <label className="flex items-center gap-2 text-slate-200">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={secConfig.rate_limit_enabled}
                  onChange={(e) =>
                    setSecConfig({ ...secConfig, rate_limit_enabled: e.target.checked })
                  }
                />
                Enforce Redis Rate Limiting
              </label>

              <label className="flex items-center gap-2 text-amber-300">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={secConfig.enable_training_fixtures}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      enable_training_fixtures: e.target.checked,
                    })
                  }
                />
                Enable Isolated BOLA Training Fixture (Local Only)
              </label>

              <label className="flex items-center gap-2 text-emerald-300">
                <input
                  type="checkbox"
                  disabled={!isAdmin || !secConfig.enable_training_fixtures}
                  checked={secConfig.training_bola_patched}
                  onChange={(e) =>
                    setSecConfig({
                      ...secConfig,
                      training_bola_patched: e.target.checked,
                    })
                  }
                />
                Enforce Ownership Patch on Training Fixture
              </label>
            </div>

            {isAdmin && (
              <div className="flex justify-end">
                <Button type="submit">Save Security Configuration</Button>
              </div>
            )}
          </form>
        </Card>
      )}

      {/* Active Refresh Sessions */}
      <Card className="p-5">
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <Shield className="h-4 w-4 text-sky-400" />
          Rotating Refresh Token Sessions
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2">Session ID</th>
                <th className="px-3 py-2">IP Address</th>
                <th className="px-3 py-2">Created</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {sessions.slice(0, 8).map((s) => (
                <tr key={s.id}>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-300">
                    {s.id.slice(0, 12)}…
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-400">
                    {s.ip_address || "127.0.0.1"}
                  </td>
                  <td className="px-3 py-2 text-[11px] text-slate-400">
                    {formatTimestamp(s.created_at)}
                  </td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[10px] ${
                        s.is_revoked
                          ? "bg-slate-800 text-slate-400"
                          : "bg-emerald-500/15 text-emerald-300"
                      }`}
                    >
                      {s.is_revoked ? "REVOKED / ROTATED" : "ACTIVE"}
                    </span>
                  </td>
                  <td className="px-3 py-2">
                    {!s.is_revoked && (
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() => void handleRevokeSession(s.id)}
                      >
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Administrator RBAC User Directory */}
      {isAdmin && (
        <Card className="p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Users className="h-4 w-4 text-sky-400" />
            RBAC User Directory (Administrator Only)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3 py-2">User</th>
                  <th className="px-3 py-2">Email</th>
                  <th className="px-3 py-2">MFA</th>
                  <th className="px-3 py-2">Role</th>
                  <th className="px-3 py-2">Account State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {adminUsers.map((u) => (
                  <tr key={u.id}>
                    <td className="px-3 py-2 font-medium text-slate-100">
                      {u.full_name}{" "}
                      <span className="font-mono text-[11px] text-slate-400">(@{u.username})</span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-300">{u.email}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400">
                      {u.mfa_enabled ? "TOTP ON" : "OFF"}
                    </td>
                    <td className="px-3 py-2">
                      <Select
                        disabled={u.id === user?.id}
                        value={u.role}
                        onChange={(e) =>
                          void handleRoleChange(u, e.target.value as UserRole, u.is_active)
                        }
                      >
                        <option value="Administrator">Administrator</option>
                        <option value="Security Analyst">Security Analyst</option>
                        <option value="Developer">Developer</option>
                        <option value="Viewer">Viewer</option>
                      </Select>
                    </td>
                    <td className="px-3 py-2">
                      <Button
                        size="sm"
                        variant={u.is_active ? "secondary" : "danger"}
                        disabled={u.id === user?.id}
                        onClick={() => void handleRoleChange(u, u.role, !u.is_active)}
                      >
                        {u.is_active ? "Active" : "Disabled"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
