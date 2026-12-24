import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ReportDestinationCard } from "../components/settings/ReportDestinationCard";
import { AppThemeProvider } from "../theme/ThemeProvider";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const desktop = {
  configuredDirectory: null,
  effectiveDirectory: "/home/u/Desktop",
  source: "desktop_default",
  updatedAt: null,
};
const custom = {
  configuredDirectory: "/home/u/Reports",
  effectiveDirectory: "/home/u/Reports",
  source: "configured",
  updatedAt: "2026-12-24T00:00:00Z",
};

function renderCard() {
  return render(
    <AppThemeProvider>
      <ReportDestinationCard />
    </AppThemeProvider>,
  );
}

describe("ReportDestinationCard", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("shows the Desktop default and disables clearing", async () => {
    mockInvoke.mockResolvedValue(desktop);
    renderCard();
    expect(await screen.findByTestId("report-destination-effective")).toHaveTextContent(
      "/home/u/Desktop",
    );
    expect(screen.getByTestId("report-destination-status")).toHaveTextContent(
      /desktop default/i,
    );
    expect(screen.getByTestId("report-destination-clear")).toBeDisabled();
    expect(screen.getByTestId("report-destination-save")).toBeDisabled();
  });

  it("saves a typed folder and then returns to the default", async () => {
    mockInvoke.mockResolvedValueOnce(desktop);
    renderCard();
    const input = await screen.findByTestId("report-destination-input");
    fireEvent.change(input, { target: { value: "/home/u/Reports" } });
    mockInvoke.mockResolvedValueOnce(custom);
    fireEvent.click(screen.getByTestId("report-destination-save"));
    expect(await screen.findByTestId("report-destination-saved")).toBeInTheDocument();
    expect(mockInvoke).toHaveBeenLastCalledWith("update_report_destination", {
      request: { directory: "/home/u/Reports" },
    });
    expect(screen.getByTestId("report-destination-status")).toHaveTextContent(
      /custom folder/i,
    );

    mockInvoke.mockResolvedValueOnce(desktop);
    fireEvent.click(screen.getByTestId("report-destination-clear"));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenLastCalledWith("update_report_destination", {
        request: { directory: null },
      }),
    );
  });

  it("surfaces a refused folder without claiming it was saved", async () => {
    mockInvoke.mockResolvedValueOnce(desktop);
    renderCard();
    const input = await screen.findByTestId("report-destination-input");
    fireEvent.change(input, { target: { value: "/etc" } });
    mockInvoke.mockRejectedValueOnce({
      code: "report_destination_invalid",
      message: "The report folder was refused or is no longer usable.",
    });
    fireEvent.click(screen.getByTestId("report-destination-save"));
    expect(await screen.findByTestId("report-destination-error")).toHaveTextContent(
      /refused/i,
    );
    expect(screen.queryByTestId("report-destination-saved")).not.toBeInTheDocument();
  });

  it("warns when the chosen folder has gone missing", async () => {
    mockInvoke.mockResolvedValue({
      configuredDirectory: "/gone",
      effectiveDirectory: null,
      source: "unavailable",
      updatedAt: null,
    });
    renderCard();
    expect(await screen.findByTestId("report-destination-status")).toHaveTextContent(
      /unavailable/i,
    );
    expect(screen.getByTestId("report-destination-clear")).toBeEnabled();
  });

  it("shows a load error with retry", async () => {
    mockInvoke.mockRejectedValueOnce({
      code: "backend_unavailable",
      message: "Backend offline",
    });
    renderCard();
    expect(await screen.findByTestId("report-destination-load-error")).toHaveTextContent(
      "Backend offline",
    );
    mockInvoke.mockResolvedValueOnce(desktop);
    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByTestId("report-destination-input")).toBeInTheDocument();
  });
});
