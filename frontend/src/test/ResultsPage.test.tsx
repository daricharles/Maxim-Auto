import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ResultsPage } from "../pages/ResultsPage";
import type { EngagementsIpcClient } from "../lib/engagementsIpc";
import { AppThemeProvider } from "../theme/ThemeProvider";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ENG = "33333333-3333-4333-8333-333333333333";
const ASSESS = "11111111-1111-4111-8111-111111111111";
const EXEC = "22222222-2222-4222-8222-222222222222";
const EVID = "77777777-7777-4777-8777-777777777777";
const TARGET = "44444444-4444-4444-8444-444444444444";

const engagementsClient = {
  listEngagements: async () => ({
    ok: true,
    data: {
      items: [
        {
          id: ENG,
          name: "Acme Engagement",
          description: null,
          status: "active",
          createdAt: "2026-12-18T12:00:00+00:00",
          updatedAt: "2026-12-18T12:00:00+00:00",
        },
      ],
      total: 1,
      limit: 100,
      offset: 0,
    },
  }),
} as unknown as EngagementsIpcClient;

const assessmentDto = {
  id: ASSESS,
  engagementId: ENG,
  targetId: TARGET,
  name: "Baseline Scan",
  description: null,
  status: "policy_verified",
  checkpointAOutcome: "allow",
  checkpointAReasonCodes: [],
  checkpointASnapshotId: null,
  allowsExecution: false,
  cancelledAt: null,
  cancellationReason: null,
  createdAt: "2026-12-18T12:00:00+00:00",
  updatedAt: "2026-12-18T12:00:00+00:00",
};

function report(overrides: Record<string, unknown> = {}) {
  const finding = {
    id: "88888888-8888-4888-8888-888888888888",
    execution_id: EXEC,
    title: "[SIMULATED] Missing Security Header Baseline",
    description: "Simulated finding.",
    severity: "medium",
    affected_asset: "app.example.com",
    source_tool: "mock-scanner",
    source_tool_version: "1.0.0",
    is_simulated: true,
    evidence_id: EVID,
    verification_status: "simulated",
  };
  return {
    schema_version: "1.0",
    generated_at: "2026-12-18T12:05:00+00:00",
    overview: {
      assessment_id: ASSESS,
      name: "Baseline Scan",
      description: null,
      status: "policy_verified",
      created_at: "2026-12-18T12:00:00+00:00",
      execution_attempts: 1,
      latest_outcome: "completed",
      finding_total: 1,
      simulated_finding_total: 1,
    },
    target_and_scope: {
      engagement_id: ENG,
      engagement_name: "Acme Engagement",
      target_id: TARGET,
      target_name: "Web Target",
      target_type: "hostname",
      target_value: "app.example.com",
    },
    authorization_and_policy: {
      checkpoint_a_outcome: "allow",
      checkpoint_a_reason_codes: ["SCOPE_MATCHED_OFFLINE"],
      checkpoint_a_snapshot_id: null,
      checkpoints_b: [
        {
          execution_id: EXEC,
          outcome: "allow",
          reason_codes: [],
          snapshot_id: ENG,
        },
      ],
    },
    tools: [{ tool_id: "mock-scanner", tool_version: "1.0.0" }],
    executions: [
      {
        execution_id: EXEC,
        attempt_number: 1,
        tool_id: "mock-scanner",
        tool_version: "1.0.0",
        status: "completed",
        exit_code: 0,
        cleanup_status: "verified",
        timeout_seconds: 60,
        started_at: "2026-12-18T12:00:01+00:00",
        finished_at: "2026-12-18T12:00:03+00:00",
        cancellation_reason: null,
      },
    ],
    findings_by_severity: {
      critical: [],
      high: [],
      medium: [finding],
      low: [],
      info: [],
    },
    severity_counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    evidence: [
      {
        id: EVID,
        execution_id: EXEC,
        artifact_kind: "structured_output",
        content_type: "application/json",
        size_bytes: 9,
        hash_algorithm: "sha256",
        sha256_digest: "c".repeat(64),
        integrity_verified: true,
      },
    ],
    notice:
      "Findings marked is_simulated come from the deterministic mock scanner.",
    ...overrides,
  };
}

function findingDto() {
  return {
    id: "88888888-8888-4888-8888-888888888888",
    stableKey: "k",
    executionId: EXEC,
    assessmentId: ASSESS,
    engagementId: ENG,
    targetId: TARGET,
    scannerId: "mock-scanner",
    scannerVersion: "1.0.0",
    title: "[SIMULATED] Missing Security Header Baseline",
    description: "Simulated finding.",
    severity: "medium",
    affectedAsset: "app.example.com",
    isSimulated: true,
    evidenceId: EVID,
    metadata: {},
    createdAt: "2026-12-18T12:00:03+00:00",
  };
}

function renderPage(view: "reports" | "findings", search = "") {
  return render(
    <AppThemeProvider>
      <MemoryRouter initialEntries={[`/${view}${search}`]}>
        <ResultsPage view={view} engagementsClient={engagementsClient} />
      </MemoryRouter>
    </AppThemeProvider>,
  );
}

const DEEP = `?engagementId=${ENG}&assessmentId=${ASSESS}`;

function backend(handlers: Record<string, unknown>) {
  mockInvoke.mockImplementation(async (cmd: string) => {
    if (!(cmd in handlers)) throw new Error(`Unexpected invoke: ${cmd}`);
    const value = handlers[cmd];
    if (value instanceof Error) throw value;
    return value;
  });
}

describe("ResultsPage", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("shows the empty selection state before an assessment is chosen", () => {
    backend({});
    renderPage("reports");
    expect(screen.getByTestId("results-empty")).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "get_assessment_report",
      expect.anything(),
    );
  });

  it("renders every required report section from the persisted report", async () => {
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      get_assessment_report: { report: report() },
    });
    renderPage("reports", DEEP);
    const body = await screen.findByTestId("report-body");
    for (const heading of [
      "Assessment overview",
      "Target and scope",
      "Authorization and policy",
      "Tools and execution outcome",
      "Findings by severity",
      "Evidence references",
    ]) {
      expect(body).toHaveTextContent(heading);
    }
    expect(body).toHaveTextContent("app.example.com");
    expect(body).toHaveTextContent("SCOPE_MATCHED_OFFLINE");
    expect(body).toHaveTextContent("mock-scanner 1.0.0");
    expect(screen.getByTestId("report-severity-medium")).toHaveTextContent(
      "[SIMULATED] Missing Security Header Baseline",
    );
    expect(screen.getByTestId("report-severity-critical")).toHaveTextContent(
      "0 finding(s)",
    );
    expect(screen.getByTestId("report-notice")).toHaveTextContent(
      /mock scanner/i,
    );
    expect(body).toHaveTextContent("c".repeat(64));
    expect(body).toHaveTextContent("SHA-256 verified");
    expect(mockInvoke).toHaveBeenCalledWith("get_assessment_report", {
      request: { assessmentId: ASSESS },
    });
  });

  it("tells a real run from a simulation and states the HTTPS hostname-scope limit", async () => {
    const base = report().executions[0];
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      get_assessment_report: {
        report: report({
          executions: [
            { ...base, execution_class: "simulation", network_mode: "none" },
            {
              ...base,
              execution_id: "99999999-9999-4999-8999-999999999999",
              attempt_number: 2,
              tool_id: "http-probe",
              execution_class: "real",
              network_mode: "internal_only",
              hostname_scope_basis: "attested_dedicated_ip",
              hostname_scope_notice:
                "HTTPS hostname scope is not technically enforced; IP scope only",
            },
          ],
        }),
      },
    });
    renderPage("reports", DEEP);
    await screen.findByTestId("report-body");
    expect(screen.getByTestId("report-class-simulation")).toHaveTextContent(
      "SIMULATION",
    );
    expect(screen.getByTestId("report-class-real")).toHaveTextContent(
      "REAL RUN",
    );
    expect(
      screen.getByTestId("report-hostname-scope-notice"),
    ).toHaveTextContent(
      "HTTPS hostname scope is not technically enforced; IP scope only",
    );
  });

  it("exports a new report file and shows where it was written", async () => {
    backend({
      list_assessments: { items: [assessmentDto], total: 1, limit: 100, offset: 0 },
      get_assessment_report: { report: report() },
      export_assessment_report: {
        filename: "cybersentinel_mock_no-llm_app_20261224T000000Z_ab12cd34.json",
        directory: "/home/u/Desktop",
        sha256: "d".repeat(64),
        sizeBytes: 321,
        exportedAt: "2026-12-24T00:00:00Z",
        schemaVersion: "1.0",
      },
    });
    renderPage("reports", DEEP);
    fireEvent.click(await screen.findByTestId("report-export"));
    const ok = await screen.findByTestId("report-export-success");
    expect(ok).toHaveTextContent("/home/u/Desktop/cybersentinel_mock_no-llm_app");
    expect(ok).toHaveTextContent("d".repeat(64));
    expect(mockInvoke).toHaveBeenCalledWith("export_assessment_report", {
      request: { assessmentId: ASSESS },
    });
  });

  it("disables export while running and points to Settings when no folder exists", async () => {
    let reject!: (e: unknown) => void;
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_assessments") {
        return { items: [assessmentDto], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === "get_assessment_report") return { report: report() };
      return new Promise((_res, rej) => {
        reject = rej;
      });
    });
    renderPage("reports", DEEP);
    const button = await screen.findByTestId("report-export");
    fireEvent.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    reject({
      code: "report_destination_required",
      message: "No report folder is set. Choose one in Settings.",
    });
    const err = await screen.findByTestId("report-export-error");
    expect(err).toHaveTextContent(/choose one in settings/i);
    expect(screen.getByRole("link", { name: /open settings/i })).toHaveAttribute(
      "href",
      "/settings",
    );
    expect(screen.getByTestId("report-export")).toBeEnabled();
  });

  it("shows a failed integrity check instead of silently trusting evidence", async () => {
    const r = report();
    (r.evidence[0] as { integrity_verified: boolean }).integrity_verified =
      false;
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      get_assessment_report: { report: r },
    });
    renderPage("reports", DEEP);
    expect(
      await screen.findByText("Integrity check failed"),
    ).toBeInTheDocument();
  });

  it("shows an error with retry, then recovers", async () => {
    let calls = 0;
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_assessments") {
        return { items: [assessmentDto], total: 1, limit: 100, offset: 0 };
      }
      calls += 1;
      if (calls === 1) {
        throw { code: "backend_unavailable", message: "Backend offline" };
      }
      return { report: report() };
    });
    renderPage("reports", DEEP);
    expect(await screen.findByTestId("results-error")).toHaveTextContent(
      "Backend offline",
    );
    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByTestId("report-body")).toBeInTheDocument();
  });

  it("rejects malformed report payloads", async () => {
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      get_assessment_report: { report: {} },
    });
    renderPage("reports", DEEP);
    expect(await screen.findByTestId("results-error")).toHaveTextContent(
      /malformed report/i,
    );
  });

  it("lists findings with mock labelling, assessment link and integrity verification", async () => {
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      list_assessment_findings: {
        items: [findingDto()],
        total: 1,
        limit: 200,
        offset: 0,
      },
      verify_execution_evidence: {
        evidenceId: EVID,
        executionId: EXEC,
        sha256Digest: "c".repeat(64),
        sizeBytes: 9,
        verified: true,
        detail: "ok",
      },
    });
    renderPage("findings", DEEP);
    const list = await screen.findByTestId("findings-list");
    expect(list).toHaveTextContent(
      "[SIMULATED] Missing Security Header Baseline",
    );
    expect(list).toHaveTextContent("MOCK SCANNER · SIMULATED");
    expect(list).toHaveTextContent("app.example.com");
    const link = screen.getByRole("link", {
      name: /open assessment & execution/i,
    });
    expect(link).toHaveAttribute(
      "href",
      `/assessments?engagementId=${ENG}&assessmentId=${ASSESS}`,
    );
    fireEvent.click(
      screen.getByTestId(
        "verify-finding-evidence-88888888-8888-4888-8888-888888888888",
      ),
    );
    expect(
      await screen.findByText("Evidence verified (SHA-256)"),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("verify_execution_evidence", {
        request: { executionId: EXEC, evidenceId: EVID },
      }),
    );
  });

  it("shows an empty findings state without inventing findings", async () => {
    backend({
      list_assessments: {
        items: [assessmentDto],
        total: 1,
        limit: 100,
        offset: 0,
      },
      list_assessment_findings: { items: [], total: 0, limit: 200, offset: 0 },
    });
    renderPage("findings", DEEP);
    expect(await screen.findByTestId("findings-empty")).toBeInTheDocument();
  });

  it("ignores malformed deep-link identifiers", () => {
    backend({});
    renderPage("reports", "?engagementId=../../etc&assessmentId=nope");
    expect(screen.getByTestId("results-empty")).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "get_assessment_report",
      expect.anything(),
    );
  });
});
