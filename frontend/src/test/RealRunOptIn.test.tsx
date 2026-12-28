import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  blockingReasons,
  CATEGORY_LABEL,
  describeBlockingReason,
  RealLaunchBlockers,
} from "../components/assessments/RealLaunchBlockers";
import { RealRunControl } from "../components/assessments/RealRunControl";
import {
  PermittedClassesSection,
  REAL_RUN_CONFIRMATION,
} from "../components/engagements/PermittedClassesSection";
import type { IpcResult } from "../lib/engagementsIpc";
import {
  parseLaunchDecisions,
  parsePermittedClasses,
  tauriRealRunIpcClient,
  type RealRunIpcClient,
} from "../lib/realRunIpc";
import { AppThemeProvider } from "../theme/ThemeProvider";
import type {
  ExecutionDto,
  LaunchDecisionDto,
  PermittedClassesDto,
} from "../types/ipc";

const invokeMock = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke: invokeMock }));

const ENG = "11111111-2222-4333-8444-555555555555";
const EXEC = "33333333-4444-4555-8666-777777777777";
const WARNING =
  "Permit them only for an engagement whose targets you are authorized to test.";

const SIM_ONLY: PermittedClassesDto = {
  engagementId: ENG,
  classes: ["simulation"],
  realPermitted: false,
  warning: WARNING,
};
const WITH_REAL: PermittedClassesDto = {
  engagementId: ENG,
  classes: ["simulation", "real"],
  realPermitted: true,
  warning: WARNING,
};

const ok = <T,>(data: T): IpcResult<T> => ({ ok: true, data });

function decision(over: Partial<LaunchDecisionDto> = {}): LaunchDecisionDto {
  return {
    stage: "prelaunch",
    outcome: "denied",
    reasonCodes: ["required_controls_unmet"],
    executionClass: "real",
    hostnameScopeBasis: "not_enforced",
    decidedAt: "2026-12-28T12:00:00Z",
    ...over,
  };
}

function client(
  initial: PermittedClassesDto,
  over: Partial<RealRunIpcClient> = {},
): RealRunIpcClient {
  return {
    getPermittedClasses: vi.fn().mockResolvedValue(ok(initial)),
    setPermittedClasses: vi.fn().mockResolvedValue(ok(WITH_REAL)),
    listLaunchDecisions: vi.fn().mockResolvedValue(ok({ items: [] })),
    ...over,
  };
}

function themed(node: React.ReactNode) {
  return render(<AppThemeProvider>{node}</AppThemeProvider>);
}

afterEach(() => {
  cleanup();
  invokeMock.mockReset();
});

describe("permitted classes and launch decision parsing", () => {
  it("accepts a consistent record and rejects every closed-set violation", () => {
    expect(parsePermittedClasses(WITH_REAL, ENG)).toEqual(WITH_REAL);
    expect(
      parsePermittedClasses(WITH_REAL, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
    ).toBeNull();
    for (const bad of [
      { ...WITH_REAL, classes: ["real"] },
      { ...WITH_REAL, classes: ["simulation", "unclassified"] },
      { ...WITH_REAL, classes: ["simulation", "simulation"] },
      { ...WITH_REAL, realPermitted: false },
      { ...SIM_ONLY, realPermitted: true },
      { ...WITH_REAL, extra: 1 },
      { ...WITH_REAL, warning: "" },
    ]) {
      expect(parsePermittedClasses(bad)).toBeNull();
    }
  });

  it("validates the launch decision list strictly", () => {
    expect(parseLaunchDecisions({ items: [decision()] })?.items).toHaveLength(
      1,
    );
    expect(
      parseLaunchDecisions({
        items: [decision({ outcome: "maybe" as never })],
      }),
    ).toBeNull();
    expect(
      parseLaunchDecisions({ items: [decision({ reasonCodes: [""] })] }),
    ).toBeNull();
    expect(
      parseLaunchDecisions({ items: [{ ...decision(), hash: "x" }] }),
    ).toBeNull();
    expect(
      parseLaunchDecisions({ items: Array(9).fill(decision()) }),
    ).toBeNull();
  });
});

describe("real run IPC client", () => {
  it("never sends real without the explicit confirmation", async () => {
    const refused = await tauriRealRunIpcClient.setPermittedClasses({
      engagementId: ENG,
      classes: ["simulation", "real"],
    });
    expect(refused.ok).toBe(false);
    expect(invokeMock).not.toHaveBeenCalled();
    for (const classes of [
      [],
      ["real"],
      ["simulation", "simulation"],
      ["simulation", "x"],
    ]) {
      const bad = await tauriRealRunIpcClient.setPermittedClasses({
        engagementId: ENG,
        classes: classes as never,
        confirmRealNetworkActions: true,
      });
      expect(bad.ok).toBe(false);
    }
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("sends only the three narrow commands and flags malformed answers", async () => {
    invokeMock.mockResolvedValueOnce(WITH_REAL);
    const set = await tauriRealRunIpcClient.setPermittedClasses({
      engagementId: ENG,
      classes: ["simulation", "real"],
      confirmRealNetworkActions: true,
    });
    expect(set.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith("set_permitted_classes", {
      request: {
        engagementId: ENG,
        classes: ["simulation", "real"],
        confirmRealNetworkActions: true,
      },
    });
    invokeMock.mockResolvedValueOnce(SIM_ONLY);
    await tauriRealRunIpcClient.getPermittedClasses({ engagementId: ENG });
    expect(invokeMock).toHaveBeenLastCalledWith("get_permitted_classes", {
      request: { engagementId: ENG },
    });
    invokeMock.mockResolvedValueOnce({ items: [decision()] });
    const list = await tauriRealRunIpcClient.listLaunchDecisions(EXEC);
    expect(list.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith("list_launch_decisions", {
      request: { executionId: EXEC },
    });
    invokeMock.mockResolvedValueOnce({ nope: true });
    expect((await tauriRealRunIpcClient.listLaunchDecisions(EXEC)).ok).toBe(
      false,
    );
    expect(
      (await tauriRealRunIpcClient.listLaunchDecisions("not-a-uuid")).ok,
    ).toBe(false);
  });
});

describe("PermittedClassesSection", () => {
  it("shows the default as simulation only and the standing notice", async () => {
    themed(
      <PermittedClassesSection engagementId={ENG} client={client(SIM_ONLY)} />,
    );
    expect(screen.getByTestId("permitted-classes-loading")).toBeInTheDocument();
    expect(
      await screen.findByTestId("permitted-classes-state"),
    ).toHaveTextContent("simulation runs only");
    expect(screen.getByTestId("permitted-classes-notice")).toHaveTextContent(
      REAL_RUN_CONFIRMATION,
    );
  });

  it("permits real only after an explicit confirmation naming the network risk", async () => {
    const c = client(SIM_ONLY);
    themed(<PermittedClassesSection engagementId={ENG} client={c} />);
    fireEvent.click(await screen.findByTestId("permit-real-button"));
    expect(
      within(screen.getByRole("dialog")).getByText(
        /act on the network within the authorized scope/,
      ),
    ).toBeInTheDocument();
    const confirm = screen.getByTestId("confirm-permit-real");
    expect(confirm).toBeDisabled();
    expect(c.setPermittedClasses).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox", { name: "I confirm" }));
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(c.setPermittedClasses).toHaveBeenCalledWith({
        engagementId: ENG,
        classes: ["simulation", "real"],
        confirmRealNetworkActions: true,
      }),
    );
    expect(
      await screen.findByText(
        "This engagement permits simulation and real runs.",
      ),
    ).toBeInTheDocument();
  });

  it("withdraws real with a confirmation and no consent flag", async () => {
    const setPermittedClasses = vi.fn().mockResolvedValue(ok(SIM_ONLY));
    const c = client(WITH_REAL, { setPermittedClasses });
    themed(<PermittedClassesSection engagementId={ENG} client={c} />);
    fireEvent.click(await screen.findByTestId("withdraw-real-button"));
    expect(setPermittedClasses).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("confirm-withdraw-real"));
    await waitFor(() =>
      expect(setPermittedClasses).toHaveBeenCalledWith({
        engagementId: ENG,
        classes: ["simulation"],
        confirmRealNetworkActions: undefined,
      }),
    );
    expect(await screen.findByTestId("permit-real-button")).toBeInTheDocument();
  });

  it("shows the backend refusal (for example a run in progress) and keeps the old state", async () => {
    const setPermittedClasses = vi.fn().mockResolvedValue({
      ok: false,
      error: {
        code: "conflict",
        message: "Cannot change while a run is in flight.",
      },
    });
    themed(
      <PermittedClassesSection
        engagementId={ENG}
        client={client(SIM_ONLY, { setPermittedClasses })}
      />,
    );
    fireEvent.click(await screen.findByTestId("permit-real-button"));
    fireEvent.click(screen.getByRole("checkbox", { name: "I confirm" }));
    fireEvent.click(screen.getByTestId("confirm-permit-real"));
    expect(
      await screen.findByTestId("permitted-classes-action-error"),
    ).toHaveTextContent("Cannot change while a run is in flight.");
    expect(screen.getByTestId("permitted-classes-state")).toHaveTextContent(
      "simulation runs only",
    );
  });

  it("shows a load error with retry", async () => {
    const getPermittedClasses = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        error: { code: "backend_unavailable", message: "down" },
      })
      .mockResolvedValueOnce(ok(SIM_ONLY));
    themed(
      <PermittedClassesSection
        engagementId={ENG}
        client={client(SIM_ONLY, { getPermittedClasses })}
      />,
    );
    expect(
      await screen.findByTestId("permitted-classes-error"),
    ).toHaveTextContent("down");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByTestId("permitted-classes-state"),
    ).toBeInTheDocument();
  });
});

describe("blocking reasons are shown in words with a category, one test per reason", () => {
  const CASES: [string, keyof typeof CATEGORY_LABEL][] = [
    ["required_controls_unmet", "controls"],
    ["real_launch_not_supported", "controls"],
    ["execution_class_not_eligible", "engagement"],
    ["execution_class_not_permitted_by_engagement", "engagement"],
    ["engagement_permissions_invalid", "engagement"],
    ["persisted_class_differs_from_registry", "engagement"],
    ["checkpoint_b_not_allow", "scope"],
    ["policy_snapshot_no_longer_valid", "scope"],
    ["authority_unavailable", "scope"],
    ["insufficient_remaining_time", "scope"],
    ["https_hostname_enforcement_unavailable", "https"],
    ["tls_intercept_unavailable", "https"],
    ["attestation_missing", "https"],
    ["attestation_expired", "https"],
    ["attestation_revoked", "https"],
    ["attestation_changed", "https"],
    ["attestation_hostname_not_covered", "https"],
    ["attestation_ip_not_covered", "https"],
    ["emergency_stop_active", "stop"],
    ["cancellation_requested", "stop"],
    ["sidecar_unsupported", "tool"],
    ["llm_broker_declared", "tool"],
    ["something_new_and_unknown", "other"],
  ];

  it.each(CASES)("%s is shown under its category", (code, category) => {
    render(
      <AppThemeProvider>
        <RealLaunchBlockers decisions={[decision({ reasonCodes: [code] })]} />
      </AppThemeProvider>,
    );
    const row = screen.getByTestId(`real-blocker-${code}`);
    expect(row).toHaveTextContent(CATEGORY_LABEL[category]);
    expect(describeBlockingReason(code).category).toBe(category);
    expect(screen.getByTestId("real-blockers")).toHaveTextContent("Blocked");
    if (category === "other") expect(row).toHaveTextContent(code); // shown verbatim, never hidden
  });

  it("lists each distinct reason of every denied decision once and ignores authorizing ones", () => {
    const codes = blockingReasons([
      decision({
        reasonCodes: ["required_controls_unmet", "attestation_expired"],
      }),
      decision({ stage: "fence", reasonCodes: ["required_controls_unmet"] }),
      decision({
        outcome: "provision_authorized",
        reasonCodes: ["should_not_show"],
      }),
    ]);
    expect(codes).toEqual(["required_controls_unmet", "attestation_expired"]);
  });

  it("shows nothing when nothing was denied and a plain message when the read failed", () => {
    const { rerender } = render(
      <AppThemeProvider>
        <RealLaunchBlockers
          decisions={[decision({ outcome: "provision_authorized" })]}
        />
      </AppThemeProvider>,
    );
    expect(screen.queryByTestId("real-blockers")).toBeNull();
    rerender(
      <AppThemeProvider>
        <RealLaunchBlockers decisions={null} error="down" />
      </AppThemeProvider>,
    );
    expect(screen.getByTestId("real-blockers-error")).toHaveTextContent("down");
  });
});

describe("RealRunControl with recorded decisions", () => {
  const EXECUTION = {
    id: EXEC,
    status: "queued",
    executionClass: "real",
    networkMode: "internal_only",
    runtimeKind: null,
    cleanupStatus: "not_started",
    startedAt: null,
    finishedAt: null,
  } as unknown as ExecutionDto;

  it("shows why a queued real run is blocked next to the launch button", () => {
    themed(
      <RealRunControl
        execution={EXECUTION}
        onLaunch={vi.fn().mockResolvedValue(undefined)}
        isLaunching={false}
        launchError={null}
        decisions={[
          decision({
            reasonCodes: ["required_controls_unmet", "attestation_missing"],
          }),
        ]}
      />,
    );
    expect(screen.getByTestId("real-run-launch-button")).toBeInTheDocument();
    expect(
      screen.getByTestId("real-blocker-required_controls_unmet"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("real-blocker-attestation_missing"),
    ).toBeInTheDocument();
  });
});
