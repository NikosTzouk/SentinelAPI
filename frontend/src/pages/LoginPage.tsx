import React, { useState } from "react";
import { Navigate } from "react-router-dom";
import { KeyRound, Lock, Shield, UserPlus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Button, Card, Input } from "../components/ui/primitives";

const DEMO_ACCOUNTS = [
  { role: "Administrator", username: "admin", password: "Admin#Sentinel2026!" },
  { role: "Security Analyst", username: "analyst", password: "Analyst#Sentinel2026!" },
  { role: "Developer", username: "developer", password: "Dev#Sentinel2026!" },
  { role: "Viewer", username: "viewer", password: "Viewer#Sentinel2026!" },
];

export function LoginPage() {
  const { user, login, verifyMfaLogin, register } = useAuth();
  const [mode, setMode] = useState<"login" | "register" | "reset">("login");
  const [identifier, setIdentifier] = useState("analyst");
  const [password, setPassword] = useState("Analyst#Sentinel2026!");
  const [mfaChallenge, setMfaChallenge] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState("");

  // Registration state
  const [regEmail, setRegEmail] = useState("");
  const [regUsername, setRegUsername] = useState("");
  const [regFullName, setRegFullName] = useState("");
  const [regPassword, setRegPassword] = useState("");

  // Password reset state
  const [resetEmail, setResetEmail] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [resetNewPassword, setResetNewPassword] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (user) {
    return <Navigate to="/" replace />;
  }

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await login(identifier, password);
      if (res.mfaRequired && res.challengeToken) {
        setMfaChallenge(res.challengeToken);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaChallenge) return;
    setError(null);
    setBusy(true);
    try {
      await verifyMfaLogin(mfaChallenge, totpCode);
    } catch (err) {
      setError(err instanceof Error ? err.message : "MFA verification failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await register({
        email: regEmail,
        username: regUsername,
        full_name: regFullName,
        password: regPassword,
      });
      setIdentifier(regUsername);
      setPassword(regPassword);
      setMode("login");
      setNotice("Account registered with least-privilege Viewer role. You may now sign in.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleRequestReset = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const resp = await apiRequest<{ message: string; dev_reset_token?: string }>(
        "/auth/password-reset/request",
        {
          method: "POST",
          body: JSON.stringify({ email: resetEmail }),
        },
        false,
      );
      if (resp.dev_reset_token) {
        setResetToken(resp.dev_reset_token);
        setNotice("Local dev reset token populated below for out-of-band demonstration.");
      } else {
        setNotice(resp.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset request failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const resp = await apiRequest<{ message: string }>(
        "/auth/password-reset/confirm",
        {
          method: "POST",
          body: JSON.stringify({
            reset_token: resetToken,
            new_password: resetNewPassword,
          }),
        },
        false,
      );
      setNotice(resp.message);
      setMode("login");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Password reset failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#07090e] px-4 py-10">
      <div className="w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Shield className="h-5 w-5" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-white">SentinelAPI</h1>
          <p className="mt-1 text-xs text-slate-400">
            API Security Engineering, Control Verification &amp; Monitoring Platform
          </p>
        </div>

        <Card className="p-6">
          {!mfaChallenge && (
            <div className="mb-5 grid grid-cols-3 gap-1 rounded-md border border-slate-800 bg-[#090c12] p-1 text-xs">
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
                className={`rounded py-1.5 font-medium transition-colors ${
                  mode === "login"
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("register");
                  setError(null);
                }}
                className={`rounded py-1.5 font-medium transition-colors ${
                  mode === "register"
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Register
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("reset");
                  setError(null);
                }}
                className={`rounded py-1.5 font-medium transition-colors ${
                  mode === "reset"
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Reset Password
              </button>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mb-4 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
            >
              {error}
            </div>
          )}
          {notice && (
            <div className="mb-4 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
              {notice}
            </div>
          )}

          {mfaChallenge ? (
            <form onSubmit={(e) => void handleMfaSubmit(e)} className="space-y-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-medium text-white">
                  <KeyRound className="h-4 w-4 text-sky-400" />
                  TOTP Multi-Factor Verification
                </div>
                <p className="text-xs text-slate-400">
                  Enter the 6-digit verification code from your authenticator app.
                </p>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="totp-input">
                  6-Digit Authenticator Code
                </label>
                <Input
                  id="totp-input"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                  maxLength={6}
                  required
                />
              </div>
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  className="flex-1"
                  onClick={() => {
                    setMfaChallenge(null);
                    setTotpCode("");
                  }}
                >
                  Back
                </Button>
                <Button type="submit" className="flex-1" disabled={busy}>
                  {busy ? "Verifying..." : "Verify & Sign In"}
                </Button>
              </div>
            </form>
          ) : mode === "login" ? (
            <form onSubmit={(e) => void handleLogin(e)} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="login-identifier">
                  Username or Email
                </label>
                <Input
                  id="login-identifier"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="analyst@sentinelapi.example.com"
                  autoComplete="username"
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="login-password">
                  Password
                </label>
                <Input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
              <Button type="submit" size="lg" className="w-full" disabled={busy}>
                <Lock className="h-3.5 w-3.5" />
                {busy ? "Authenticating..." : "Authenticate"}
              </Button>
            </form>
          ) : mode === "register" ? (
            <form onSubmit={(e) => void handleRegister(e)} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reg-fullname">
                  Full Name
                </label>
                <Input
                  id="reg-fullname"
                  value={regFullName}
                  onChange={(e) => setRegFullName(e.target.value)}
                  placeholder="Jordan Rivera"
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reg-username">
                  Username
                </label>
                <Input
                  id="reg-username"
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  placeholder="jrivera"
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reg-email">
                  Email Address
                </label>
                <Input
                  id="reg-email"
                  type="email"
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  placeholder="jrivera@sentinelapi.example.com"
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reg-password">
                  Strong Password (12+ chars, upper/lower/digit/symbol)
                </label>
                <Input
                  id="reg-password"
                  type="password"
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  placeholder="Secure#Pass2026!"
                  required
                />
              </div>
              <Button type="submit" size="lg" className="w-full" disabled={busy}>
                <UserPlus className="h-3.5 w-3.5" />
                {busy ? "Creating Account..." : "Create Account"}
              </Button>
            </form>
          ) : (
            <form onSubmit={(e) => void handleConfirmReset(e)} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reset-email">
                  Account Email
                </label>
                <div className="flex gap-2">
                  <Input
                    id="reset-email"
                    type="email"
                    value={resetEmail}
                    onChange={(e) => setResetEmail(e.target.value)}
                    placeholder="developer@sentinelapi.example.com"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => void handleRequestReset()}
                    disabled={busy || !resetEmail}
                  >
                    Issue Token
                  </Button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reset-token">
                  Reset Token
                </label>
                <Input
                  id="reset-token"
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="<token_id>.<secret>"
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-300" htmlFor="reset-new-pw">
                  New Password
                </label>
                <Input
                  id="reset-new-pw"
                  type="password"
                  value={resetNewPassword}
                  onChange={(e) => setResetNewPassword(e.target.value)}
                  placeholder="Rotated#Password2026!"
                  required
                />
              </div>
              <Button type="submit" size="lg" className="w-full" disabled={busy}>
                Confirm Password Reset
              </Button>
            </form>
          )}
        </Card>

        {!mfaChallenge && mode === "login" && (
          <Card className="p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Local Demo RBAC Identities
              </span>
              <span className="font-mono text-[10px] text-slate-500">Click to populate</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {DEMO_ACCOUNTS.map((acct) => (
                <button
                  key={acct.username}
                  type="button"
                  onClick={() => {
                    setIdentifier(acct.username);
                    setPassword(acct.password);
                  }}
                  className="flex flex-col items-start rounded border border-slate-800 bg-[#090c12] px-2.5 py-2 text-left transition-colors hover:border-sky-500/40 hover:bg-slate-900"
                >
                  <span className="text-xs font-medium text-slate-200">{acct.role}</span>
                  <span className="font-mono text-[10px] text-slate-400">@{acct.username}</span>
                </button>
              ))}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
