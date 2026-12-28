import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  MenuItem,
  TextField,
  Typography,
} from "@mui/material";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  cancelExecution,
  ExecutionIpcError,
  getExecution,
  getExecutionLogs,
  listAssessmentExecutions,
  listExecutionEvidence,
  listExecutionFindings,
  prepareExecution,
  requestRealLaunch,
  verifyExecutionEvidence,
} from "../../lib/executionsIpc";
import { formatUtcTimestamp } from "../../lib/engagementsModel";
import { tauriRealRunIpcClient } from "../../lib/realRunIpc";
import type {
  EvidenceDto,
  EvidenceIntegrityResponse,
  ExecutionDto,
  ExecutionLogsResponse,
  ExecutionStatus,
  FindingDto,
  FindingSeverity,
  PrepareExecutionRequest,
  LaunchDecisionDto,
} from "../../types/ipc";
import { IconAlertTriangle, IconInfoCircle, IconRefresh } from "../Icons";
import { StatusBadge } from "../StatusBadge";
import {
  describeLaunchError,
  isActiveRealRun,
  isRealExecution,
  RealRunControl,
} from "./RealRunControl";
import { RerunExecutionDialog } from "./RerunExecutionDialog";
import type { CrystallineTint } from "../../theme/crystallineMuiTheme.js";

export interface AssessmentExecutionPanelProps {
  assessmentId: string;
  /** Opens the persisted report/findings for this assessment (provided by the page). */
  onViewResults?: () => void;
  /** Notifies the parent when the assessment has an active execution lifecycle state. */
  onActiveExecutionChange?: (hasActive: boolean) => void;
}

const TERMINAL_STATUSES: ReadonlySet<ExecutionStatus> = new Set([
  "completed",
  "failed",
  "cancelled",
  "timed_out",
  "policy_blocked",
]);

const REAL_RUN_POLL_MS = 3000;

const LOG_LABELS: Record<string, string> = {
  structured_output: "Scanner output (captured stdout)",
  stdout_raw: "Standard output (captured)",
  stderr_raw: "Standard error (captured)",
};

function describeFailure(execution: ExecutionDto): string | null {
  switch (execution.status) {
    case "failed":
      return `The scanner run failed${
        execution.exitCode !== null
          ? ` with exit code ${execution.exitCode}`
          : ""
      }. No findings were recorded from this attempt; see the captured logs below.`;
    case "timed_out":
      return `The run exceeded its ${execution.timeoutSeconds}s time limit and was terminated.`;
    case "cancelled":
      return execution.cancellationReason
        ? `Cancelled: ${execution.cancellationReason}`
        : "This execution was cancelled before completing.";
    case "policy_blocked":
      return `Blocked by policy: ${execution.checkpointBReasonCodes.join(", ") || "no reason recorded"}.`;
    default:
      return null;
  }
}

function formatDuration(
  startIso: string | null,
  endIso: string | null,
): string | null {
  if (!startIso) return null;
  const start = Date.parse(startIso);
  const end = endIso ? Date.parse(endIso) : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return null;
  return `${Math.round((end - start) / 1000)}s`;
}

const ACTIVE_STATUSES: ReadonlySet<ExecutionStatus> = new Set([
  "queued",
  "preparing",
  "running",
  "cancelling",
]);

function getExecutionStatusTint(status: ExecutionStatus): CrystallineTint {
  switch (status) {
    case "completed":
      return "mint";
    case "queued":
    case "preparing":
    case "running":
      return "indigo";
    case "cancelling":
    case "policy_blocked":
      return "amber";
    case "failed":
    case "timed_out":
      return "red";
    case "cancelled":
      return "slate";
  }
}

function getSeverityTint(severity: FindingSeverity): CrystallineTint {
  switch (severity) {
    case "critical":
    case "high":
      return "red";
    case "medium":
      return "amber";
    case "low":
      return "indigo";
    case "info":
      return "slate";
  }
}

export function AssessmentExecutionPanel({
  assessmentId,
  onViewResults,
  onActiveExecutionChange,
}: AssessmentExecutionPanelProps) {
  const [scenario, setScenario] = useState<"baseline" | "empty" | "fail">(
    "baseline",
  );
  const [findingCount, setFindingCount] = useState<number>(2);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [rerunOpen, setRerunOpen] = useState(false);
  const [rerunError, setRerunError] = useState<string | null>(null);
  const [isCancelling, setIsCancelling] = useState(false);
  const [isLaunching, setIsLaunching] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [decisions, setDecisions] = useState<LaunchDecisionDto[] | null>(null);
  const [decisionsError, setDecisionsError] = useState<string | null>(null);
  const [decisionsTick, setDecisionsTick] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [execution, setExecution] = useState<ExecutionDto | null>(null);
  const [findings, setFindings] = useState<FindingDto[]>([]);
  const [evidence, setEvidence] = useState<EvidenceDto[]>([]);
  const [logs, setLogs] = useState<ExecutionLogsResponse | null>(null);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [integrity, setIntegrity] = useState<
    Record<string, EvidenceIntegrityResponse | "checking" | "error">
  >({});
  const userStartedRef = useRef(false);

  const isActive =
    execution !== null &&
    (ACTIVE_STATUSES.has(execution.status) ||
      execution.cleanupStatus === "pending" ||
      execution.cleanupStatus === "failed");

  useEffect(() => {
    onActiveExecutionChange?.(isActive);
  }, [isActive, onActiveExecutionChange]);


  const loadExecutionDetails = useCallback(async (execId: string) => {
    setIsRefreshing(true);
    try {
      const latest = await getExecution(execId);
      setExecution(latest);
      if (
        TERMINAL_STATUSES.has(latest.status) &&
        latest.status !== "policy_blocked"
      ) {
        try {
          setLogs(await getExecutionLogs(execId));
          setLogsError(null);
        } catch (err) {
          setLogs(null);
          setLogsError(
            err instanceof ExecutionIpcError
              ? err.message
              : "Logs unavailable.",
          );
        }
      }
      if (latest.status === "completed") {
        const [fResp, eResp] = await Promise.all([
          listExecutionFindings(execId),
          listExecutionEvidence(execId),
        ]);
        setFindings(fResp.items);
        setEvidence(eResp.items);
      }
      setError(null);
    } catch (err) {
      setError(
        err instanceof ExecutionIpcError
          ? err.message
          : "Unable to refresh execution.",
      );
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  // A real run is driven by the backend, not by this window: follow the recorded state.
  const executionId = execution?.id ?? null;
  const followRealRun =
    execution !== null && isRealExecution(execution) && isActive;
  useEffect(() => {
    if (!followRealRun || executionId === null) return undefined;
    const timer = window.setInterval(() => {
      void loadExecutionDetails(executionId);
    }, REAL_RUN_POLL_MS);
    return () => window.clearInterval(timer);
  }, [followRealRun, executionId, loadExecutionDetails]);

  // The recorded launch decisions explain a denied real run; read again after every attempt.
  const realExecutionId = execution && isRealExecution(execution) ? execution.id : null;
  const realExecutionStatus = execution?.status ?? null;
  useEffect(() => {
    if (realExecutionId === null) return undefined;
    let cancelled = false;
    void (async () => {
      const result = await tauriRealRunIpcClient.listLaunchDecisions(realExecutionId);
      if (cancelled) return;
      if (result.ok) {
        setDecisions(result.data.items);
        setDecisionsError(null);
      } else {
        setDecisionsError(result.error.message);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [realExecutionId, realExecutionStatus, decisionsTick]);

  async function handleRealLaunch() {
    if (!execution || isLaunching) return;
    setIsLaunching(true);
    setLaunchError(null);
    try {
      await requestRealLaunch(execution.id);
    } catch (err) {
      setLaunchError(
        describeLaunchError(err instanceof ExecutionIpcError ? err.code : ""),
      );
    } finally {
      setIsLaunching(false);
      // Whatever happened, the backend's recorded state is what is shown.
      await loadExecutionDetails(execution.id);
      setDecisionsTick((tick) => tick + 1);
    }
  }

  // The backend is the source of truth: restore the latest attempt after reopen/refresh.
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const resp = await listAssessmentExecutions(assessmentId, 1, 0);
        const latest = resp.items[0];
        if (cancelled || userStartedRef.current || !latest) return;
        setExecution(latest);
        await loadExecutionDetails(latest.id);
      } catch {
        // History is optional context; starting a new run does not depend on it.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [assessmentId, loadExecutionDetails]);

  async function handleVerify(ev: EvidenceDto) {
    setIntegrity((prev) => ({ ...prev, [ev.id]: "checking" }));
    try {
      const result = await verifyExecutionEvidence(ev.executionId, ev.id);
      setIntegrity((prev) => ({ ...prev, [ev.id]: result }));
    } catch {
      setIntegrity((prev) => ({ ...prev, [ev.id]: "error" }));
    }
  }

  // Poll status while execution is active
  useEffect(() => {
    if (!execution || !ACTIVE_STATUSES.has(execution.status)) {
      return;
    }
    const timer = window.setInterval(() => {
      void loadExecutionDetails(execution.id);
    }, 1500);
    return () => window.clearInterval(timer);
  }, [execution, loadExecutionDetails]);

  /** Queues one new attempt; returns a user-facing error message, or null on success. */
  async function launch(
    request: Omit<PrepareExecutionRequest, "assessmentId">,
  ): Promise<string | null> {
    if (isSubmitting || isActive) {
      return null;
    }
    userStartedRef.current = true;
    setIsSubmitting(true);
    setError(null);
    setFindings([]);
    setEvidence([]);
    setLogs(null);
    setLogsError(null);
    setIntegrity({});
    setConfirmCancel(false);
    try {
      const resp = await prepareExecution({ assessmentId, ...request });
      if (resp.execution) {
        setExecution(resp.execution);
        return null;
      }
      return (
        resp.explanation || "Execution could not be queued by Checkpoint B."
      );
    } catch (err) {
      return err instanceof ExecutionIpcError
        ? err.message
        : "Failed to start execution.";
    } finally {
      setIsSubmitting(false);
    }
  }

  async function handleStartExecution() {
    const message = await launch({
      toolId: "mock-scanner",
      toolVersion: "1.0.0",
      toolConfig: {
        scenario,
        finding_count: scenario === "empty" ? 0 : findingCount,
      },
      timeoutSeconds: 60,
    });
    if (message) setError(message);
  }

  async function handleConfirmRerun() {
    if (!execution) return;
    setRerunError(null);
    const message = await launch({
      toolId: execution.toolId,
      toolVersion: execution.toolVersion,
      toolConfig: execution.toolConfig,
      timeoutSeconds: execution.timeoutSeconds,
    });
    if (message) {
      setRerunError(message);
    } else {
      setRerunOpen(false);
    }
  }

  async function handleConfirmCancel() {
    if (!execution || isCancelling) {
      return;
    }
    setIsCancelling(true);
    setError(null);
    try {
      const updated = await cancelExecution({
        executionId: execution.id,
        reason: "Operator requested cancellation from desktop UI",
      });
      setExecution(updated);
      setConfirmCancel(false);
    } catch (err) {
      setError(
        err instanceof ExecutionIpcError
          ? err.message
          : "Failed to request cancellation.",
      );
    } finally {
      setIsCancelling(false);
    }
  }

  return (
    <Box
      sx={{ display: "flex", flexDirection: "column", gap: "16px" }}
      data-testid="assessment-execution-panel"
    >
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
          Controlled Scanner Execution
        </Typography>
        <Chip
          size="small"
          data-tint="blue"
          label="Approved: mock-scanner 1.0.0 (Simulated)"
          sx={{ fontFamily: "var(--font-mono)", fontSize: 12 }}
        />
      </Box>

      <Alert severity="info" icon={<IconInfoCircle />}>
        <Typography
          variant="caption"
          sx={{ color: "inherit", display: "block" }}
        >
          Runs the deterministic Mock Scanner inside an isolated,
          network-disabled Docker container after fresh prelaunch authorization.
          Findings are simulated and never contact the target.
        </Typography>
      </Alert>

      <Typography
        variant="caption"
        color="text.secondary"
        data-testid="checkpoint-b-notice"
      >
        Starting a run is your explicit Checkpoint B approval. Authorization,
        scope, emergency-stop state and runtime readiness are re-verified
        immediately before launch; the run is blocked if any check fails.
      </Typography>

      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: { xs: "1fr", sm: "1fr 140px auto" },
          gap: "12px",
          alignItems: "center",
        }}
      >
        <TextField
          select
          size="small"
          label="Mock Scenario"
          value={scenario}
          disabled={isSubmitting || isActive}
          onChange={(e) =>
            setScenario(e.target.value as "baseline" | "empty" | "fail")
          }
          inputProps={{ "data-testid": "execution-scenario-select" }}
        >
          <MenuItem value="baseline">Baseline (Simulated Findings)</MenuItem>
          <MenuItem value="empty">Empty (Zero Findings)</MenuItem>
          <MenuItem value="fail">Controlled Failure Test</MenuItem>
        </TextField>

        <TextField
          select
          size="small"
          label="Findings"
          value={scenario === "empty" ? 0 : findingCount}
          disabled={isSubmitting || isActive || scenario === "empty"}
          onChange={(e) => setFindingCount(Number(e.target.value))}
          inputProps={{ "data-testid": "execution-finding-count-select" }}
        >
          {[0, 1, 2, 3, 4, 5].map((n) => (
            <MenuItem key={n} value={n}>
              {n}
            </MenuItem>
          ))}
        </TextField>

        <Button
          variant="contained"
          disabled={isSubmitting || isActive}
          onClick={() => void handleStartExecution()}
          data-testid="start-execution-button"
        >
          {isSubmitting ? "Queueing..." : "Run Mock Scanner"}
        </Button>
      </Box>

      {error ? (
        <Alert
          severity="error"
          icon={<IconAlertTriangle />}
          data-testid="execution-panel-error"
        >
          {error}
        </Alert>
      ) : null}

      {execution ? (
        <Box
          sx={{
            p: "14px",
            borderRadius: "10px",
            border: "1px solid",
            borderColor: "divider",
            display: "flex",
            flexDirection: "column",
            gap: "12px",
          }}
          data-testid="execution-status-card"
        >
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "8px",
            }}
          >
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <StatusBadge
                label={execution.status.toUpperCase()}
                tint={getExecutionStatusTint(execution.status)}
              />
              <Typography
                variant="caption"
                sx={{ fontFamily: "var(--font-mono)" }}
              >
                Attempt #{execution.attemptNumber} · Cleanup:{" "}
                {execution.cleanupStatus}
              </Typography>
            </Box>
            <Box sx={{ display: "flex", gap: "8px" }}>
              <Button
                size="small"
                variant="outlined"
                startIcon={<IconRefresh />}
                disabled={isRefreshing}
                onClick={() => void loadExecutionDetails(execution.id)}
                data-testid="refresh-execution-button"
              >
                Refresh
              </Button>
              {!isActive && TERMINAL_STATUSES.has(execution.status) ? (
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<IconRefresh />}
                  disabled={isSubmitting}
                  onClick={() => {
                    setRerunError(null);
                    setRerunOpen(true);
                  }}
                  data-testid="rerun-execution-button"
                >
                  Rerun
                </Button>
              ) : null}
              {isActive && !confirmCancel && !isActiveRealRun(execution) ? (
                <Button
                  size="small"
                  variant="outlined"
                  color="error"
                  onClick={() => setConfirmCancel(true)}
                  data-testid="request-cancel-execution-button"
                >
                  Cancel Execution
                </Button>
              ) : null}
            </Box>
          </Box>

          {isRealExecution(execution) ? (
            <RealRunControl
              execution={execution}
              onLaunch={handleRealLaunch}
              isLaunching={isLaunching}
              launchError={launchError}
              decisions={decisions}
              decisionsError={decisionsError}
            />
          ) : null}

          {confirmCancel && isActive ? (
            <Alert
              severity="warning"
              action={
                <Box sx={{ display: "flex", gap: "8px" }}>
                  <Button
                    size="small"
                    variant="outlined"
                    onClick={() => setConfirmCancel(false)}
                    disabled={isCancelling}
                  >
                    Keep Running
                  </Button>
                  <Button
                    size="small"
                    variant="contained"
                    color="error"
                    disabled={isCancelling}
                    onClick={() => void handleConfirmCancel()}
                    data-testid="confirm-cancel-execution-button"
                  >
                    {isCancelling ? "Cancelling..." : "Confirm Cancel"}
                  </Button>
                </Box>
              }
            >
              Confirm cancellation of execution attempt #
              {execution.attemptNumber}?
            </Alert>
          ) : null}

          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}
          >
            Execution ID: {execution.id} · Updated:{" "}
            {formatUtcTimestamp(execution.updatedAt)}
          </Typography>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ fontFamily: "var(--font-mono)" }}
            data-testid="execution-timing"
          >
            Tool: {execution.toolId} {execution.toolVersion} · Queued:{" "}
            {formatUtcTimestamp(execution.createdAt)} · Started:{" "}
            {execution.startedAt
              ? formatUtcTimestamp(execution.startedAt)
              : "not started"}{" "}
            · Finished:{" "}
            {execution.finishedAt
              ? formatUtcTimestamp(execution.finishedAt)
              : "—"}
            {formatDuration(execution.startedAt, execution.finishedAt)
              ? ` · Elapsed: ${formatDuration(execution.startedAt, execution.finishedAt)}`
              : ""}
            {execution.exitCode !== null
              ? ` · Exit code: ${execution.exitCode}`
              : ""}
          </Typography>

          {describeFailure(execution) ? (
            <Alert
              severity={execution.status === "cancelled" ? "info" : "error"}
              data-testid="execution-outcome-message"
            >
              {describeFailure(execution)}
            </Alert>
          ) : null}

          {TERMINAL_STATUSES.has(execution.status) &&
          execution.status !== "policy_blocked" ? (
            <Box data-testid="execution-logs">
              <Typography
                variant="subtitle2"
                sx={{ fontWeight: 700, mb: "6px" }}
              >
                Captured logs
              </Typography>
              {logsError ? (
                <Typography variant="body2" color="text.secondary">
                  Logs could not be loaded: {logsError}
                </Typography>
              ) : logs === null ? (
                <Typography variant="body2" color="text.secondary">
                  Loading captured logs…
                </Typography>
              ) : logs.streams.length === 0 ? (
                <Typography variant="body2" color="text.secondary">
                  No output was captured for this execution. Logs are recorded
                  when the run finishes; nothing is streamed live.
                </Typography>
              ) : (
                logs.streams.map((stream) => (
                  <Box key={stream.evidenceId} sx={{ mb: "10px" }}>
                    <Box
                      sx={{
                        display: "flex",
                        gap: "8px",
                        alignItems: "center",
                        mb: "4px",
                      }}
                    >
                      <Typography variant="caption" sx={{ fontWeight: 600 }}>
                        {LOG_LABELS[stream.kind] ?? stream.kind}
                      </Typography>
                      <Chip
                        size="small"
                        data-tint={stream.integrityVerified ? "mint" : "red"}
                        label={
                          stream.integrityVerified
                            ? "SHA-256 verified"
                            : "Integrity check failed — content withheld"
                        }
                      />
                    </Box>
                    {stream.content !== null ? (
                      <Box
                        component="pre"
                        sx={{
                          m: 0,
                          p: "10px",
                          maxHeight: 220,
                          overflow: "auto",
                          borderRadius: "8px",
                          border: "1px solid",
                          borderColor: "divider",
                          fontFamily: "var(--font-mono)",
                          fontSize: 12,
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-word",
                        }}
                      >
                        {stream.content}
                      </Box>
                    ) : null}
                    {stream.truncated ? (
                      <Typography variant="caption" color="text.secondary">
                        Display truncated; the full output is preserved as
                        evidence.
                      </Typography>
                    ) : null}
                  </Box>
                ))
              )}
            </Box>
          ) : null}

          {onViewResults && TERMINAL_STATUSES.has(execution.status) ? (
            <Box>
              <Button
                size="small"
                variant="outlined"
                onClick={onViewResults}
                data-testid="view-results-button"
              >
                View findings &amp; report
              </Button>
            </Box>
          ) : null}

          {execution.status === "completed" ? (
            <>
              <Divider />
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                Simulated Findings ({findings.length})
              </Typography>
              {findings.length === 0 ? (
                <Typography variant="body2" color="text.secondary">
                  No findings were emitted by this execution.
                </Typography>
              ) : (
                <Box
                  sx={{ display: "flex", flexDirection: "column", gap: "8px" }}
                  data-testid="execution-findings-list"
                >
                  {findings.map((f) => (
                    <Box
                      key={f.id}
                      sx={{
                        p: "10px",
                        borderRadius: "8px",
                        border: "1px solid",
                        borderColor: "divider",
                      }}
                    >
                      <Box
                        sx={{
                          display: "flex",
                          alignItems: "center",
                          gap: "8px",
                          mb: "4px",
                        }}
                      >
                        <StatusBadge
                          label={f.severity.toUpperCase()}
                          tint={getSeverityTint(f.severity)}
                        />
                        {f.isSimulated ? (
                          <Chip
                            size="small"
                            data-tint="amber"
                            label="SIMULATED"
                          />
                        ) : null}
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {f.title}
                        </Typography>
                      </Box>
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block" }}
                      >
                        {f.description}
                      </Typography>
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{
                          fontFamily: "var(--font-mono)",
                          display: "block",
                          mt: "4px",
                        }}
                      >
                        Asset: {f.affectedAsset} · Scanner: {f.scannerId}{" "}
                        {f.scannerVersion}
                      </Typography>
                    </Box>
                  ))}
                </Box>
              )}

              <Divider />
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                Evidence Metadata ({evidence.length})
              </Typography>
              {evidence.length === 0 ? (
                <Typography variant="body2" color="text.secondary">
                  No evidence artifacts recorded.
                </Typography>
              ) : (
                <Box
                  sx={{ display: "flex", flexDirection: "column", gap: "6px" }}
                  data-testid="execution-evidence-list"
                >
                  {evidence.map((ev) => {
                    const check = integrity[ev.id];
                    return (
                      <Box
                        key={ev.id}
                        sx={{
                          display: "flex",
                          gap: "8px",
                          alignItems: "center",
                        }}
                      >
                        <Typography
                          variant="caption"
                          sx={{
                            fontFamily: "var(--font-mono)",
                            wordBreak: "break-all",
                          }}
                        >
                          {ev.artifactKind} ({ev.contentType}, {ev.sizeBytes} B)
                          · SHA-256: {ev.sha256Digest}
                        </Typography>
                        <Button
                          size="small"
                          disabled={check === "checking"}
                          onClick={() => void handleVerify(ev)}
                          data-testid={`verify-evidence-${ev.id}`}
                        >
                          Verify integrity
                        </Button>
                        {check === "error" ? (
                          <Chip
                            size="small"
                            data-tint="amber"
                            label="Check unavailable"
                          />
                        ) : check && check !== "checking" ? (
                          <Chip
                            size="small"
                            data-tint={check.verified ? "mint" : "red"}
                            label={
                              check.verified ? "Verified" : "Integrity failed"
                            }
                          />
                        ) : null}
                      </Box>
                    );
                  })}
                </Box>
              )}
            </>
          ) : null}
        </Box>
      ) : null}
      <RerunExecutionDialog
        open={rerunOpen}
        execution={execution}
        isSubmitting={isSubmitting}
        error={rerunError}
        onClose={() => setRerunOpen(false)}
        onConfirm={() => void handleConfirmRerun()}
      />
    </Box>
  );
}
