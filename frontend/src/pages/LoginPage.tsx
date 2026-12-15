import React, { useRef, useState } from "react";
import { Navigate } from "react-router-dom";
import { KeyRound, Lock, UserPlus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { useStaggerEntrance } from "../hooks/useMotion";
import { apiRequest } from "../services/api";
import { AlertBanner, Button, Card, Input } from "../components/ui/primitives";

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

  const containerRef = useRef<HTMLDivElement>(null);
  useStaggerEntrance(containerRef, "[data-login-reveal]", true, {
    duration: 420,
    staggerMs: 60,
    translateY: 12,
  });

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
    <div className="sentinel-atmosphere flex min-h-screen flex-col items-center justify-center px-4 py-12">
      <div ref={containerRef} className="relative z-10 w-full max-w-[420px] space-y-5">
        {/* Brand Header */}
        <div data-login-reveal className="flex flex-col items-center text-center">
          <div className="mb-3.5 flex h-11 w-11 items-center justify-center rounded-xl border border-[#6C8CFF]/30 bg-[#6C8CFF]/[0.11] text-[#8CA6FF] shadow-[0_0_28px_-6px_rgba(108,140,255,0.5)]">
            <svg viewBox="0 0 24 24" fill="none" className="h-5 w-5" aria-hidden="true">
              <path
                d="M12 2.75L4.5 5.85V11.6C4.5 16.45 7.68 20.68 12 22C16.32 20.68 19.5 16.45 19.5 11.6V5.85L12 2.75Z"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinejoin="round"
              />
              <path
                d="M9.2 12.1L11.15 14.05L15.1 9.9"
                stroke="currentColor"
                strokeWidth="1.65"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <h1 className="text-[22px] font-semibold tracking-[-0.025em] text-[#F1F3F7]">
            SentinelAPI
          </h1>
          <p className="mt-1 text-xs text-[#929AAA]">
            API Security Engineering, Control Verification &amp; Monitoring
          </p>
        </div>

        {/* Auth Glass Card */}
        <Card data-login-reveal className="p-6">
          {!mfaChallenge && (
            <div className="mb-5 grid grid-cols-3 gap-1 rounded-lg border border-white/[0.065] bg-[#090B10]/70 p-1 text-xs">
              {(
                [
                  { id: "login", label: "Sign In" },
                  { id: "register", label: "Register" },
                  { id: "reset", label: "Reset Password" },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setMode(tab.id);
                    setError(null);
                  }}
                  className={`rounded-md py-1.5 text-[11px] font-medium transition-all ${
                    mode === tab.id
                      ? "bg-white/[0.08] text-[#F1F3F7] shadow-[0_1px_0_rgba(255,255,255,0.06)_inset]"
                      : "text-[#929AAA] hover:text-[#F1F3F7]"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          )}

          {error && (
            <AlertBanner variant="error" className="mb-4" onDismiss={() => setError(null)}>
              {error}
            </AlertBanner>
          )}
          {notice && (
            <AlertBanner variant="success" className="mb-4" onDismiss={() => setNotice(null)}>
              {notice}
            </AlertBanner>
          )}

          {mfaChallenge ? (
            <form onSubmit={(e) => void handleMfaSubmit(e)} className="space-y-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold text-[#F1F3F7]">
                  <KeyRound className="h-4 w-4 text-[#8CA6FF]" />
                  TOTP Multi-Factor Verification
                </div>
                <p className="text-xs leading-relaxed text-[#929AAA]">
                  Enter the 6-digit verification code from your authenticator app.
                </p>
              </div>
              <div>
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="totp-input">
                  6-Digit Authenticator Code
                </label>
                <Input
                  id="totp-input"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                  maxLength={6}
                  className="font-mono tracking-[0.2em]"
                  required
                />
              </div>
              <div className="flex gap-2 pt-1">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="login-identifier">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="login-password">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reg-fullname">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reg-username">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reg-email">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reg-password">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reset-email">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reset-token">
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
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="reset-new-pw">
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
          <Card data-login-reveal className="p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <span className="text-[10px] font-medium uppercase tracking-[0.08em] text-[#929AAA]">
                Local Demo RBAC Identities
              </span>
              <span className="font-mono text-[10px] text-[#626D7E]">Click to fill</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {DEMO_ACCOUNTS.map((acct) => {
                const selected = identifier === acct.username;
                return (
                  <button
                    key={acct.username}
                    type="button"
                    onClick={() => {
                      setIdentifier(acct.username);
                      setPassword(acct.password);
                    }}
                    className={`flex flex-col items-start rounded-lg border px-3 py-2 text-left transition-all ${
                      selected
                        ? "border-[#6C8CFF]/40 bg-[#6C8CFF]/[0.08]"
                        : "border-white/[0.065] bg-[#090B10]/55 hover:border-white/[0.14] hover:bg-white/[0.03]"
                    }`}
                  >
                    <span className="text-xs font-medium text-[#F1F3F7]">{acct.role}</span>
                    <span className="font-mono text-[10px] text-[#626D7E]">@{acct.username}</span>
                  </button>
                );
              })}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
