import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AssessmentExecutionPanel } from "../components/assessments/AssessmentExecutionPanel";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ASSESSMENT_ID = "11111111-1111-4111-8111-111111111111";
const EXECUTION_ID = "22222222-2222-4222-8222-222222222222";
const EVIDENCE_ID = "77777777-7777-4777-8777-777777777777";
const OTHER = "33333333-3333-4333-8333-333333333333";

function execution(status: string, extra: Record<string, unknown> = {}) {
  return {
    id: EXECUTION_ID,
    assessmentId: ASSESSMENT_ID,
    engagementId: OTHER,
    targetId: OTHER,
    attemptNumber: 2,
    checkpointASnapshotId: OTHER,
    checkpointBSnapshotId: OTHER,
    checkpointBOutcome: "allow",
    checkpointBReasonCodes: [],
    allowsExecution: false,
    toolId: "mock-scanner",
    toolVersion: "1.0.0",
    toolImageDigest: null,
    toolConfig: {},
    status,
    workerId: null,
    containerId: null,
    exitCode: status === "failed" ? 3 : null,
    cleanupStatus: "verified",
    timeoutSeconds: 60,
    cancellationRequestedAt: null,
    cancellationReason: null,
    startedAt: "2026-12-18T12:00:01+00:00",
    finishedAt: "2026-12-18T12:00:04+00:00",
    createdAt: "2026-12-18T12:00:00+00:00",
    updatedAt: "2026-12-18T12:00:04+00:00",
    runId: null,
    toolSlotIndex: null,
    runtimeKind: "rootless",
    daemonId: null,
    ...extra,
  };
}

function logs(verified: boolean) {
  return {
    executionId: EXECUTION_ID,
    streams: [
      {
        kind: "stderr_raw",
        evidenceId: EVIDENCE_ID,
        sizeBytes: 12,
        sha256Digest: "a".repeat(64),
        integrityVerified: verified,
        truncated: false,
        content: verified ? "scanner exploded" : null,
      },
    ],
  };
}

function backend(handlers: Record<string, unknown>) {
  mockInvoke.mockImplementation(async (cmd: string) => {
    if (cmd in handlers) {
      const value = handlers[cmd];
      if (value instanceof Error) throw value;
      return value;
    }
    throw new Error(`Unexpected invoke: ${cmd}`);
  });
}

describe("AssessmentExecutionPanel monitoring", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("restores the latest attempt from the backend and shows failure details and verified logs", async () => {
    backend({
      list_assessment_executions: {
        items: [execution("failed")],
        total: 1,
        limit: 1,
        offset: 0,
      },
      get_execution: execution("failed"),
      get_execution_logs: logs(true),
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);

    expect(await screen.findByText("FAILED")).toBeInTheDocument();
    expect(screen.getByTestId("execution-outcome-message")).toHaveTextContent(
      /failed with exit code 3/i,
    );
    expect(screen.getByTestId("execution-timing")).toHaveTextContent(
      /Elapsed: 3s/,
    );
    expect(screen.getByTestId("execution-timing")).toHaveTextContent(
      "mock-scanner 1.0.0",
    );
    const logBox = await screen.findByTestId("execution-logs");
    await waitFor(() => expect(logBox).toHaveTextContent("scanner exploded"));
    expect(logBox).toHaveTextContent("SHA-256 verified");
    expect(
      screen.queryByTestId("execution-panel-error"),
    ).not.toBeInTheDocument();
  });

  it("withholds log content whose integrity check failed", async () => {
    backend({
      list_assessment_executions: {
        items: [execution("failed")],
        total: 1,
        limit: 1,
        offset: 0,
      },
      get_execution: execution("failed"),
      get_execution_logs: logs(false),
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    const logBox = await screen.findByTestId("execution-logs");
    await waitFor(() =>
      expect(logBox).toHaveTextContent(/Integrity check failed/),
    );
    expect(logBox).not.toHaveTextContent("scanner exploded");
  });

  it("reports log loading errors without fabricating output", async () => {
    backend({
      list_assessment_executions: {
        items: [execution("timed_out")],
        total: 1,
        limit: 1,
        offset: 0,
      },
      get_execution: execution("timed_out"),
      get_execution_logs: Object.assign(new Error("x"), {
        code: "backend_unavailable",
        message: "Backend offline",
      }),
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    expect(await screen.findByText("TIMED_OUT")).toBeInTheDocument();
    expect(screen.getByTestId("execution-outcome-message")).toHaveTextContent(
      /60s time limit/,
    );
    await waitFor(() =>
      expect(screen.getByTestId("execution-logs")).toHaveTextContent(
        /Logs could not be loaded: Backend offline/,
      ),
    );
  });

  it("shows an empty state when nothing was captured and offers the results link", async () => {
    const onViewResults = vi.fn();
    backend({
      list_assessment_executions: {
        items: [
          execution("cancelled", { cancellationReason: "Operator stop" }),
        ],
        total: 1,
        limit: 1,
        offset: 0,
      },
      get_execution: execution("cancelled", {
        cancellationReason: "Operator stop",
      }),
      get_execution_logs: { executionId: EXECUTION_ID, streams: [] },
    });
    render(
      <AssessmentExecutionPanel
        assessmentId={ASSESSMENT_ID}
        onViewResults={onViewResults}
      />,
    );
    await waitFor(() =>
      expect(screen.getByTestId("execution-logs")).toHaveTextContent(
        /No output was captured/,
      ),
    );
    expect(screen.getByTestId("execution-outcome-message")).toHaveTextContent(
      "Operator stop",
    );
    fireEvent.click(screen.getByTestId("view-results-button"));
    expect(onViewResults).toHaveBeenCalledTimes(1);
  });

  it("verifies evidence integrity on demand", async () => {
    backend({
      list_assessment_executions: {
        items: [execution("completed")],
        total: 1,
        limit: 1,
        offset: 0,
      },
      get_execution: execution("completed"),
      get_execution_logs: { executionId: EXECUTION_ID, streams: [] },
      list_execution_findings: { items: [], total: 0, limit: 100, offset: 0 },
      list_execution_evidence: {
        items: [
          {
            id: EVIDENCE_ID,
            executionId: EXECUTION_ID,
            assessmentId: ASSESSMENT_ID,
            engagementId: OTHER,
            artifactKind: "structured_output",
            contentType: "application/json",
            sizeBytes: 5,
            hashAlgorithm: "sha256",
            sha256Digest: "b".repeat(64),
            createdAt: "2026-12-18T12:00:03+00:00",
          },
        ],
        total: 1,
        limit: 50,
        offset: 0,
      },
      verify_execution_evidence: {
        evidenceId: EVIDENCE_ID,
        executionId: EXECUTION_ID,
        sha256Digest: "b".repeat(64),
        sizeBytes: 5,
        verified: false,
        detail: "mismatch",
      },
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(
      await screen.findByTestId(`verify-evidence-${EVIDENCE_ID}`),
    );
    expect(await screen.findByText("Integrity failed")).toBeInTheDocument();
    expect(mockInvoke).toHaveBeenCalledWith("verify_execution_evidence", {
      request: { executionId: EXECUTION_ID, evidenceId: EVIDENCE_ID },
    });
  });

  it("keeps start available and shows the Checkpoint B notice when history is unavailable", async () => {
    backend({ list_assessment_executions: new Error("offline") });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    expect(screen.getByTestId("checkpoint-b-notice")).toHaveTextContent(
      /explicit Checkpoint B/,
    );
    await waitFor(() => expect(mockInvoke).toHaveBeenCalled());
    expect(screen.getByTestId("start-execution-button")).toBeEnabled();
    expect(
      screen.queryByTestId("execution-status-card"),
    ).not.toBeInTheDocument();
  });

  it("surfaces a Checkpoint B denial instead of pretending the run started", async () => {
    backend({
      list_assessment_executions: { items: [], total: 0, limit: 1, offset: 0 },
      prepare_execution: {
        checkpointOutcome: "deny",
        checkpointSnapshotId: null,
        reasonCodes: ["EMERGENCY_STOP_ACTIVE"],
        explanation: "Emergency stop is active.",
        queuedForFutureWorker: false,
        allowsRuntimeLaunch: false,
        execution: null,
      },
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(screen.getByTestId("start-execution-button"));
    expect(
      await screen.findByTestId("execution-panel-error"),
    ).toHaveTextContent("Emergency stop is active.");
    expect(
      screen.queryByTestId("execution-status-card"),
    ).not.toBeInTheDocument();
  });
});
