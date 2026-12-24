import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  ExecutionIpcError,
  getAssessmentReport,
  getExecutionLogs,
  listAssessmentExecutions,
  listAssessmentFindings,
  verifyExecutionEvidence,
} from "../lib/executionsIpc";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ID = "11111111-1111-4111-8111-111111111111";
const ID2 = "22222222-2222-4222-8222-222222222222";

describe("execution results IPC wrappers", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("rejects invalid identifiers before calling the backend", async () => {
    for (const bad of ["", "nope", "../../etc/passwd", `${ID}/../x`]) {
      await expect(listAssessmentExecutions(bad)).rejects.toMatchObject({
        code: "invalid_request",
      });
      await expect(listAssessmentFindings(bad)).rejects.toBeInstanceOf(
        ExecutionIpcError,
      );
      await expect(getExecutionLogs(bad)).rejects.toBeInstanceOf(
        ExecutionIpcError,
      );
      await expect(getAssessmentReport(bad)).rejects.toBeInstanceOf(
        ExecutionIpcError,
      );
      await expect(verifyExecutionEvidence(bad, ID)).rejects.toBeInstanceOf(
        ExecutionIpcError,
      );
      await expect(verifyExecutionEvidence(ID, bad)).rejects.toBeInstanceOf(
        ExecutionIpcError,
      );
    }
    expect(mockInvoke).not.toHaveBeenCalled();
  });

  it("sends camelCase requests to the closed command names", async () => {
    mockInvoke.mockResolvedValue({ items: [], total: 0, limit: 1, offset: 0 });
    await listAssessmentExecutions(ID, 5, 2);
    expect(mockInvoke).toHaveBeenLastCalledWith("list_assessment_executions", {
      request: { assessmentId: ID, limit: 5, offset: 2 },
    });
    await listAssessmentFindings(ID);
    expect(mockInvoke).toHaveBeenLastCalledWith("list_assessment_findings", {
      request: { assessmentId: ID, limit: 100, offset: 0 },
    });
    mockInvoke.mockResolvedValue({ executionId: ID, streams: [] });
    await getExecutionLogs(ID);
    expect(mockInvoke).toHaveBeenLastCalledWith("get_execution_logs", {
      request: { executionId: ID },
    });
    mockInvoke.mockResolvedValue({ verified: true });
    await verifyExecutionEvidence(ID, ID2);
    expect(mockInvoke).toHaveBeenLastCalledWith("verify_execution_evidence", {
      request: { executionId: ID, evidenceId: ID2 },
    });
  });

  it("enforces the allowsExecution=false invariant on listed executions", async () => {
    mockInvoke.mockResolvedValue({
      items: [{ allowsExecution: true }],
      total: 1,
      limit: 1,
      offset: 0,
    });
    await expect(listAssessmentExecutions(ID)).rejects.toMatchObject({
      code: "invalid_backend_response",
    });
  });

  it("rejects reports without a schema version and normalizes backend errors", async () => {
    mockInvoke.mockResolvedValue({ report: {} });
    await expect(getAssessmentReport(ID)).rejects.toMatchObject({
      code: "invalid_backend_response",
    });
    mockInvoke.mockRejectedValue({
      code: "not_found",
      message: "Assessment not found.",
    });
    await expect(getAssessmentReport(ID)).rejects.toMatchObject({
      code: "not_found",
    });
    mockInvoke.mockImplementation(async () => {
      throw new Error("boom");
    });
    await expect(getExecutionLogs(ID)).rejects.toMatchObject({
      code: "backend_unavailable",
    });
  });
});
