import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./hooks/useAuth";
import { AppShell } from "./layouts/AppShell";
import { EndpointsPage } from "./pages/EndpointsPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RemediationPage } from "./pages/RemediationPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SecurityEventsPage } from "./pages/SecurityEventsPage";
import { SecurityTestsPage } from "./pages/SecurityTestsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { VulnerabilitiesPage } from "./pages/VulnerabilitiesPage";
import { VulnerabilityDetailPage } from "./pages/VulnerabilityDetailPage";

function ProtectedRoutes() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="sentinel-atmosphere flex min-h-screen flex-col items-center justify-center gap-3 text-xs text-[#929AAA]">
        <div className="h-6 w-6 animate-spin rounded-full border-2 border-[#6C8CFF]/25 border-t-[#6C8CFF]" />
        <span className="tracking-tight">Verifying session integrity...</span>
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <AppShell />;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<ProtectedRoutes />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/tests" element={<SecurityTestsPage />} />
        <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
        <Route path="/vulnerabilities/:id" element={<VulnerabilityDetailPage />} />
        <Route path="/events" element={<SecurityEventsPage />} />
        <Route path="/remediation" element={<RemediationPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/endpoints" element={<EndpointsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
