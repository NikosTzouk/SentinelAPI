import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { apiRequest, tokenStorage } from "../services/api";
import type { AuthTokenResponse, User } from "../types/api";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (
    identifier: string,
    password: string,
  ) => Promise<{ mfaRequired: boolean; challengeToken?: string }>;
  verifyMfaLogin: (challengeToken: string, totpCode: string) => Promise<void>;
  register: (payload: {
    email: string;
    username: string;
    full_name: string;
    password: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const refreshProfile = useCallback(async () => {
    const access = tokenStorage.getAccess();
    if (!access) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const me = await apiRequest<User>("/users/me");
      setUser(me);
    } catch {
      tokenStorage.clear();
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshProfile();
  }, [refreshProfile]);

  const login = async (identifier: string, password: string) => {
    const resp = await apiRequest<AuthTokenResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ identifier, password }),
      },
      false,
    );
    if (resp.mfa_required && resp.mfa_challenge_token) {
      return { mfaRequired: true, challengeToken: resp.mfa_challenge_token };
    }
    tokenStorage.setTokens({
      access: resp.access_token,
      refresh: resp.refresh_token,
      csrf: resp.csrf_token,
    });
    if (resp.user) {
      setUser(resp.user);
    } else {
      await refreshProfile();
    }
    return { mfaRequired: false };
  };

  const verifyMfaLogin = async (challengeToken: string, totpCode: string) => {
    const resp = await apiRequest<AuthTokenResponse>(
      "/auth/mfa/verify-login",
      {
        method: "POST",
        body: JSON.stringify({
          mfa_challenge_token: challengeToken,
          totp_code: totpCode,
        }),
      },
      false,
    );
    tokenStorage.setTokens({
      access: resp.access_token,
      refresh: resp.refresh_token,
      csrf: resp.csrf_token,
    });
    if (resp.user) {
      setUser(resp.user);
    } else {
      await refreshProfile();
    }
  };

  const register = async (payload: {
    email: string;
    username: string;
    full_name: string;
    password: string;
  }) => {
    await apiRequest<User>(
      "/auth/register",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false,
    );
  };

  const logout = async () => {
    try {
      await apiRequest(
        "/auth/logout",
        {
          method: "POST",
          body: JSON.stringify({
            refresh_token: tokenStorage.getRefresh(),
          }),
        },
        false,
      );
    } catch {
      // always clear local session tokens
    } finally {
      tokenStorage.clear();
      setUser(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{ user, loading, login, verifyMfaLogin, register, logout, refreshProfile }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
