import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  exportAssessmentReport,
  getReportDestination,
  ReportIpcError,
  updateReportDestination,
} from "../lib/reportsIpc";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ID = "11111111-1111-4111-8111-111111111111";
const destination = {
  configuredDirectory: null,
  effectiveDirectory: "/home/u/Desktop",
  source: "desktop_default",
  updatedAt: null,
};
const exported = {
  filename: "cybersentinel_a.json",
  directory: "/home/u/Desktop",
  sha256: "a".repeat(64),
  sizeBytes: 12,
  exportedAt: "2026-12-24T00:00:00Z",
  schemaVersion: "1.0",
};

describe("report export IPC wrappers", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("rejects bad identifiers and folders before calling the backend", async () => {
    for (const bad of ["", "nope", `${ID}/../x`]) {
      await expect(exportAssessmentReport(bad)).rejects.toMatchObject({
        code: "invalid_request",
      });
    }
    for (const bad of ["", "   ", "a".repeat(4097), "a\0b"]) {
      await expect(updateReportDestination(bad)).rejects.toBeInstanceOf(
        ReportIpcError,
      );
    }
    expect(mockInvoke).not.toHaveBeenCalled();
  });

  it("sends closed command names with camelCase payloads", async () => {
    mockInvoke.mockResolvedValueOnce(destination);
    await getReportDestination();
    expect(mockInvoke).toHaveBeenLastCalledWith("get_report_destination");

    mockInvoke.mockResolvedValueOnce(destination);
    await updateReportDestination("  /home/u/Reports  ");
    expect(mockInvoke).toHaveBeenLastCalledWith("update_report_destination", {
      request: { directory: "/home/u/Reports" },
    });

    mockInvoke.mockResolvedValueOnce(destination);
    await updateReportDestination(null);
    expect(mockInvoke).toHaveBeenLastCalledWith("update_report_destination", {
      request: { directory: null },
    });

    mockInvoke.mockResolvedValueOnce(exported);
    await exportAssessmentReport(ID.toUpperCase());
    expect(mockInvoke).toHaveBeenLastCalledWith("export_assessment_report", {
      request: { assessmentId: ID },
    });
  });

  it("rejects malformed responses", async () => {
    mockInvoke.mockResolvedValueOnce({ ...destination, source: "elsewhere" });
    await expect(getReportDestination()).rejects.toMatchObject({
      code: "invalid_backend_response",
    });
    mockInvoke.mockResolvedValueOnce({ ...exported, sha256: "xyz" });
    await expect(exportAssessmentReport(ID)).rejects.toMatchObject({
      code: "invalid_backend_response",
    });
  });

  it("keeps known error codes and hides unknown failures", async () => {
    mockInvoke.mockRejectedValueOnce({
      code: "report_destination_required",
      message: "Choose a folder.",
    });
    await expect(exportAssessmentReport(ID)).rejects.toMatchObject({
      code: "report_destination_required",
    });
    mockInvoke.mockRejectedValueOnce(new Error("/secret/path leaked"));
    const err = await exportAssessmentReport(ID).catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "backend_unavailable" });
    expect((err as Error).message).not.toContain("secret");
  });
});
