export type UserRole = "Administrator" | "Security Analyst" | "Developer" | "Viewer";

export type SeverityLevel = "Critical" | "High" | "Medium" | "Low" | "Informational";

export type FindingStatus =
  "Open" | "In Progress" | "Fixed" | "Verified" | "Reopened" | "Accepted Risk";

export interface User {
  id: string;
  email: string;
  username: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  mfa_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AuthTokenResponse {
  access_token?: string | null;
  refresh_token?: string | null;
  csrf_token?: string | null;
  token_type: string;
  expires_in?: number | null;
  mfa_required: boolean;
  mfa_challenge_token?: string | null;
  user?: User | null;
}

export interface SessionInfo {
  id: string;
  token_family_id: string;
  ip_address: string | null;
  user_agent: string | null;
  is_revoked: boolean;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
}

export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  environment: string;
  redis_connected: boolean;
  redis_mode: string;
  docs_exposed: boolean;
}

export interface DashboardOverview {
  metrics: {
    security_score: number;
    total_endpoints: number;
    registered_security_tests: number;
    last_run_total_tests: number;
    passed_tests: number;
    failed_tests: number;
    skipped_tests: number;
    open_vulnerabilities: number;
    critical_vulnerabilities: number;
    total_vulnerabilities: number;
    verified_remediations: number;
    remediation_progress_pct: number;
    security_events_total: number;
  };
  severity_distribution: Array<{
    severity: SeverityLevel;
    count: number;
    open: number;
  }>;
  test_results_by_category: Array<{
    category: string;
    passed: number;
    failed: number;
    skipped: number;
  }>;
  recent_findings: VulnerabilityFinding[];
  recent_events: SecurityEventItem[];
  remediation_activity: VerificationHistoryItem[];
}

export interface TestCaseDescriptor {
  test_id: string;
  category: string;
  title: string;
  description: string;
  target_endpoint: string;
  http_method: string;
  methodology: string;
  severity: SeverityLevel;
  owasp_category: string;
  cwe_id: string;
  remediation_guidance: string;
  targets_training_fixture: boolean;
  last_status: "PASS" | "FAIL" | "ERROR" | "SKIPPED" | null;
  last_executed_at: string | null;
}

export interface TestResultItem {
  id: string;
  test_id: string;
  category: string;
  title: string;
  target_endpoint: string;
  http_method: string;
  status: "PASS" | "FAIL" | "ERROR" | "SKIPPED";
  severity: SeverityLevel;
  duration_ms: number;
  evidence: Record<string, unknown>;
  remediation_guidance: string;
  executed_at: string;
}

export interface TestRunResponse {
  id: string;
  target_base_url: string;
  total_tests: number;
  passed_tests: number;
  failed_tests: number;
  error_tests: number;
  skipped_tests: number;
  findings_generated: number;
  duration_ms: number;
  started_at: string;
  completed_at: string | null;
  results: TestResultItem[];
}

export interface VerificationHistoryItem {
  id: string;
  finding_id?: string;
  finding_code?: string;
  verification_type: "AUTOMATED_RETEST" | "MANUAL_STATUS_CHANGE";
  test_id_executed: string | null;
  previous_status: string;
  new_status: string;
  test_execution_status: string | null;
  evidence_summary: string;
  notes?: string | null;
  verified_at: string;
}

export interface RemediationTaskItem {
  id: string;
  finding_id: string;
  finding_code?: string;
  finding_severity?: SeverityLevel;
  finding_status?: FindingStatus;
  is_technically_verified?: boolean;
  source_test_id?: string | null;
  title: string;
  assignee_user_id: string | null;
  assignee_username?: string | null;
  notes: string;
  status: "Pending" | "In Progress" | "Ready for Retest" | "Verified" | "Failed Retest";
  due_date: string | null;
  created_at: string;
  updated_at?: string;
}

export interface VulnerabilityFinding {
  id: string;
  finding_code: string;
  source_test_id: string | null;
  is_automated_finding: boolean;
  title: string;
  description: string;
  category: string;
  affected_endpoint: string;
  http_method: string;
  severity: SeverityLevel;
  cvss_vector: string | null;
  cvss_score: number | null;
  cwe_id: string | null;
  owasp_category: string;
  technical_evidence: string;
  reproduction_steps: string;
  business_impact: string;
  remediation_recommendation: string;
  status: FindingStatus;
  is_technically_verified: boolean;
  assigned_to_user_id: string | null;
  assigned_to_username: string | null;
  target_base_url: string;
  discovered_at: string;
  last_verified_at: string | null;
  updated_at: string;
  verification_history?: VerificationHistoryItem[];
  remediation_tasks?: RemediationTaskItem[];
}

export interface DetectionRule {
  rule_id: string;
  name: string;
  trigger_event: string;
  threshold: number;
  window_seconds: number;
  alert_severity: SeverityLevel;
  description: string;
}

export interface SecurityEventItem {
  id: string;
  event_type: string;
  severity: SeverityLevel;
  source_ip: string | null;
  user_id?: string | null;
  endpoint: string;
  http_method: string;
  description: string;
  detection_rule_id: string | null;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface SecurityEventsResponse {
  aggregations: {
    total_events: number;
    active_alerts: number;
    by_severity: Record<string, number>;
    by_type: Record<string, number>;
    detection_rules: DetectionRule[];
  };
  events: SecurityEventItem[];
}

export interface RuntimeSecuritySettings {
  rate_limit_enabled: boolean;
  rate_limit_default_per_minute: number;
  rate_limit_user_per_minute: number;
  rate_limit_auth_per_minute: number;
  max_failed_login_attempts: number;
  account_lockout_minutes: number;
  enable_training_fixtures: boolean;
  training_bola_patched: boolean;
  scanner_request_timeout_seconds: number;
}

export interface ReportHistoryItem {
  id: string;
  title: string;
  overall_score: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  scope_target: string;
  includes_non_automated_findings: boolean;
  created_at: string;
}

export interface EndpointCatalogItem {
  method: string;
  path: string;
  name: string;
  tags: string[];
  requires_auth: boolean;
  is_training_fixture: boolean;
}

export interface PatientRecord {
  id: string;
  medical_record_number: string;
  owner_user_id: string;
  assigned_clinician_id: string | null;
  full_name: string;
  date_of_birth: string;
  blood_type: string;
  allergies_summary: string;
  clinical_notes: string;
  is_synthetic: boolean;
  created_at: string;
  updated_at: string;
}
