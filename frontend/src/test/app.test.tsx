import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../hooks/useAuth";
import { LoginPage } from "../pages/LoginPage";
import { OverviewPage } from "../pages/OverviewPage";
import { ReportsPage } from "../pages/ReportsPage";
import { SecurityTestsPage } from "../pages/SecurityTestsPage";
import { VulnerabilitiesPage } from "../pages/VulnerabilitiesPage";
import { tokenStorage } from "../services/api";

const ANALYST_USER = {
  id: "u-analyst-1",
  email: "analyst@sentinelapi.example.com",
  username: "analyst",
  full_name: "Marcus Chen (Security Analyst)",
  role: "Security Analyst",
  is_active: true,
  mfa_enabled: false,
  last_login_at: "2026-12-13T16:00:00Z",
  created_at: "2026-12-13T15:00:00Z",
};

function renderWithProviders(ui: React.ReactElement, initialRoute = "/") {
  return render(
    <AuthProvider>
      <MemoryRouter initialEntries={[initialRoute]}>{ui}</MemoryRouter>
    </AuthProvider>,
  );
}

describe("SentinelAPI Frontend Security Console", () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("handles authentication login flow and MFA second-factor challenge transition", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          mfa_required: true,
          mfa_challenge_token: "challenge-jwt-token-xyz",
          token_type: "bearer",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    renderWithProviders(<LoginPage />, "/login");
    const user = userEvent.setup();

    await user.click(screen.getByRole("button", { name: /Authenticate/i }));

    await waitFor(() => {
      expect(screen.getByText(/TOTP Multi-Factor Verification/i)).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("renders Overview Dashboard metrics strictly from backend API payload", async () => {
    tokenStorage.setTokens({ access: "test-access-jwt" });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/users/me")) {
        return new Response(JSON.stringify(ANALYST_USER), { status: 200 });
      }
      if (url.endsWith("/dashboard/overview")) {
        return new Response(
          JSON.stringify({
            metrics: {
              security_score: 94,
              total_endpoints: 27,
              registered_security_tests: 19,
              last_run_total_tests: 19,
              passed_tests: 18,
              failed_tests: 0,
              skipped_tests: 1,
              open_vulnerabilities: 0,
              critical_vulnerabilities: 0,
              total_vulnerabilities: 1,
              verified_remediations: 1,
              remediation_progress_pct: 100,
              security_events_total: 42,
            },
            severity_distribution: [
              { severity: "Critical", count: 0, open: 0 },
              { severity: "High", count: 1, open: 0 },
            ],
            test_results_by_category: [
              { category: "Authentication", passed: 5, failed: 0, skipped: 0 },
            ],
            recent_findings: [],
            recent_events: [],
            remediation_activity: [],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    renderWithProviders(<OverviewPage />);

    await waitFor(() => {
      expect(screen.getByText("94")).toBeInTheDocument();
      expect(screen.getByText("27")).toBeInTheDocument();
      expect(screen.getByText(/42 recorded security audit events/i)).toBeInTheDocument();
    });
  });

  it("filters vulnerability findings by severity via backend query parameters", async () => {
    tokenStorage.setTokens({ access: "test-access-jwt" });
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith("/users/me")) {
        return new Response(JSON.stringify(ANALYST_USER), { status: 200 });
      }
      return new Response(
        JSON.stringify([
          {
            id: "f-1",
            finding_code: "SAPI-2026-0001",
            source_test_id: "TRAIN-BOLA-001",
            is_automated_finding: true,
            title: "Training Fixture BOLA Exposure",
            description: "Cross-user access detected",
            category: "Authorization",
            affected_endpoint: "/api/v1/training/bola-fixture/patients/{patient_id}",
            http_method: "GET",
            severity: "High",
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            cvss_score: 6.5,
            cwe_id: "CWE-639",
            owasp_category: "API1:2023",
            technical_evidence: "{}",
            reproduction_steps: "1. Call endpoint",
            business_impact: "Record disclosure",
            remediation_recommendation: "Enforce ownership check",
            status: "Open",
            is_technically_verified: false,
            assigned_to_user_id: null,
            assigned_to_username: null,
            target_base_url: "http://127.0.0.1:8000",
            discovered_at: "2026-12-13T16:00:00Z",
            last_verified_at: null,
            updated_at: "2026-12-13T16:00:00Z",
          },
        ]),
        { status: 200 },
      );
    });

    renderWithProviders(<VulnerabilitiesPage />, "/vulnerabilities");
    await waitFor(() => {
      expect(screen.getByText("SAPI-2026-0001")).toBeInTheDocument();
    });

    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText("Filter by severity"), "High");

    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes("severity=High"))).toBe(true);
    });
  });

  it("renders test registry and triggers live API test suite execution", async () => {
    tokenStorage.setTokens({ access: "test-access-jwt" });
    let runTriggered = false;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/users/me")) {
        return new Response(JSON.stringify(ANALYST_USER), { status: 200 });
      }
      if (url.endsWith("/security/tests/registry")) {
        return new Response(
          JSON.stringify([
            {
              test_id: "AUTH-001",
              category: "Authentication",
              title: "Unauthenticated Request Rejection",
              description: "Reject missing Bearer header",
              target_endpoint: "/api/v1/patients",
              http_method: "GET",
              methodology: "GET without auth",
              severity: "Critical",
              owasp_category: "API2:2023",
              cwe_id: "CWE-306",
              remediation_guidance: "Require auth",
              targets_training_fixture: false,
              last_status: "PASS",
              last_executed_at: "2026-12-13T16:00:00Z",
            },
          ]),
          { status: 200 },
        );
      }
      if (url.includes("/security/tests/runs")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/security/zap/status")) {
        return new Response(JSON.stringify({ connected: false, zap_url: "http://zap:8090" }), {
          status: 200,
        });
      }
      if (url.endsWith("/security/tests/run") && init?.method === "POST") {
        runTriggered = true;
        return new Response(
          JSON.stringify({
            id: "run-1",
            target_base_url: "http://127.0.0.1:8000",
            total_tests: 1,
            passed_tests: 1,
            failed_tests: 0,
            error_tests: 0,
            skipped_tests: 0,
            findings_generated: 0,
            duration_ms: 12,
            started_at: "2026-12-13T16:00:00Z",
            completed_at: "2026-12-13T16:00:01Z",
            results: [],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    renderWithProviders(<SecurityTestsPage />, "/tests");
    await waitFor(() => {
      expect(screen.getByText("AUTH-001")).toBeInTheDocument();
    });

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Run All Safe Tests/i }));

    await waitFor(() => {
      expect(runTriggered).toBe(true);
    });
  });

  it("executes PDF security report generation workflow", async () => {
    tokenStorage.setTokens({ access: "test-access-jwt" });
    URL.createObjectURL = vi.fn(() => "blob:sentinel-report");
    URL.revokeObjectURL = vi.fn();
    let pdfRequested = false;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/users/me")) {
        return new Response(JSON.stringify(ANALYST_USER), { status: 200 });
      }
      if (url.endsWith("/reports/history")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/reports/generate/pdf")) {
        pdfRequested = true;
        return new Response(new Blob(["%PDF-1.4 mock"], { type: "application/pdf" }), {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="SentinelAPI-Test.pdf"',
          },
        });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    renderWithProviders(<ReportsPage />, "/reports");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Generate & Download PDF/i })).toBeInTheDocument();
    });

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Generate & Download PDF/i }));

    await waitFor(() => {
      expect(pdfRequested).toBe(true);
    });
  });
});
