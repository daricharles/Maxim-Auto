import { Alert, Box, Button, Typography } from "@mui/material";
import { useEffect, useState } from "react";
import type {
  CleanupStatus,
  ExecutionDto,
  ExecutionStatus,
  LaunchDecisionDto,
} from "../../types/ipc";
import type { CrystallineTint } from "../../theme/crystallineMuiTheme.js";
import { StatusBadge } from "../StatusBadge";
import { RealLaunchBlockers } from "./RealLaunchBlockers";

export interface RealRunControlProps {
  execution: ExecutionDto;
  /** Hands the queued run to the backend's fenced launch path. Rejects with a safe message. */
  onLaunch: () => Promise<void>;
  isLaunching: boolean;
  launchError: string | null;
  /** The backend's recorded launch decisions; null until read. Reasons are shown, never inferred. */
  decisions?: readonly LaunchDecisionDto[] | null;
  decisionsError?: string | null;
}

/** What the backend has recorded, in words. Nothing here is inferred or simulated. */
const STAGE: Record<ExecutionStatus, string> = {
  queued: "Queued. Nothing has been created or started.",
  preparing: "Preparing the isolated environment.",
  running: "Running.",
  cancelling:
    "Stopping. Termination has not been confirmed yet; the run is not reported stopped until it is.",
  completed: "Finished. Output was harvested and recorded.",
  failed: "Failed. See the reason below.",
  cancelled: "Stopped and confirmed.",
  timed_out: "Timed out.",
  policy_blocked: "Blocked by policy before launch.",
};

const CLEANUP: Record<CleanupStatus, { tint: CrystallineTint; text: string }> = {
  not_started: { tint: "slate", text: "Cleanup not started" },
  pending: {
    tint: "amber",
    text: "Cleanup pending: waiting for the reaper's signed attestation",
  },
  verified: { tint: "mint", text: "Cleanup verified by the reaper's attestation" },
  failed: {
    tint: "red",
    text: "Cleanup failed or could not be attributed: an operator must check the host",
  },
};

const ACTIVE: ReadonlySet<ExecutionStatus> = new Set(["preparing", "running", "cancelling"]);

export function isRealExecution(execution: ExecutionDto): boolean {
  return execution.executionClass === "real";
}

/** A real run in flight cannot be cancelled per run: only the global emergency stop reaches it. */
export function isActiveRealRun(execution: ExecutionDto): boolean {
  return isRealExecution(execution) && ACTIVE.has(execution.status);
}

function elapsed(execution: ExecutionDto, nowMs: number): string | null {
  if (!execution.startedAt) return null;
  const start = Date.parse(execution.startedAt);
  const end = execution.finishedAt ? Date.parse(execution.finishedAt) : nowMs;
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return null;
  const total = Math.floor((end - start) / 1000);
  const mm = String(Math.floor(total / 60)).padStart(2, "0");
  const ss = String(total % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function RealRunControl({
  execution,
  onLaunch,
  isLaunching,
  launchError,
  decisions = null,
  decisionsError = null,
}: RealRunControlProps) {
  const running = ACTIVE.has(execution.status) && execution.finishedAt === null;
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return undefined;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [running]);

  const cleanup = CLEANUP[execution.cleanupStatus];
  const time = elapsed(execution, now);
  const canLaunch = execution.status === "queued";

  return (
    <Box
      data-testid="real-run-card"
      sx={{
        p: "12px",
        borderRadius: "10px",
        border: "1px solid",
        borderColor: "divider",
        display: "flex",
        flexDirection: "column",
        gap: "8px",
      }}
    >
      <Box sx={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
        <StatusBadge label="REAL RUN" tint="indigo" size="small" />
        <Typography
          variant="caption"
          sx={{ fontFamily: "var(--font-mono)" }}
          data-testid="real-run-mode"
        >
          network: {execution.networkMode ?? "unrecorded"} · runtime:{" "}
          {execution.runtimeKind ?? "unrecorded"}
        </Typography>
      </Box>

      <Typography variant="body2" data-testid="real-run-stage">
        {STAGE[execution.status]}
        {time ? ` Elapsed ${time}.` : ""}
      </Typography>

      <Box sx={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
        <StatusBadge label={cleanup.text} tint={cleanup.tint} size="small" />
      </Box>

      {canLaunch ? (
        <Box sx={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <Button
            size="small"
            variant="contained"
            disabled={isLaunching}
            onClick={() => void onLaunch()}
            data-testid="real-run-launch-button"
          >
            {isLaunching ? "Launching…" : "Launch run"}
          </Button>
          <Typography variant="caption" color="text.secondary">
            The backend re-checks authorization, scope and its safety controls and refuses the
            launch if any is not met.
          </Typography>
        </Box>
      ) : null}

      <RealLaunchBlockers decisions={decisions} error={decisionsError} />

      {launchError ? (
        <Alert severity="error" data-testid="real-run-launch-error">
          {launchError}
        </Alert>
      ) : null}

      {ACTIVE.has(execution.status) ? (
        <Alert severity="warning" data-testid="real-run-stop-guidance">
          A run in progress is stopped with <strong>Emergency Stop</strong> (top bar), which stops
          all work. It shows as stopping until the stop is confirmed.
        </Alert>
      ) : null}
    </Box>
  );
}

/** A safe, specific sentence for a refused or failed launch request; never a raw backend body. */
export function describeLaunchError(code: string): string {
  switch (code) {
    case "conflict":
      return "The backend refused to launch this run. Authorization, scope or a safety control is not met; the reason is in the audit log.";
    case "backend_not_ready":
    case "backend_starting":
    case "backend_unavailable":
      return "The backend is not available right now. Nothing was launched.";
    case "emergency_stop_active":
      return "Emergency stop is active. Reset it before launching.";
    case "not_found":
      return "The execution no longer exists.";
    case "outcome_unknown":
      return "The launch request may or may not have reached the backend. Refresh to see the recorded state before trying again.";
    default:
      return "The launch request failed. Nothing is reported as started.";
  }
}
