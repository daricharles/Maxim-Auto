import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  MenuItem,
  TextField,
  Typography,
} from "@mui/material";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import {
  IconAlertTriangle,
  IconInfoCircle,
  IconRefresh,
} from "../components/Icons";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { listAssessments } from "../lib/assessmentsIpc";
import { loadAllEngagementsBounded } from "../lib/assessmentsModel";
import {
  tauriEngagementsIpcClient,
  type EngagementsIpcClient,
} from "../lib/engagementsIpc";
import { formatUtcTimestamp } from "../lib/engagementsModel";
import {
  ExecutionIpcError,
  getAssessmentReport,
  listAssessmentFindings,
  verifyExecutionEvidence,
} from "../lib/executionsIpc";
import { exportAssessmentReport, ReportIpcError } from "../lib/reportsIpc";
import type { CrystallineTint } from "../theme/crystallineMuiTheme.js";
import type {
  AssessmentDto,
  AssessmentReport,
  EngagementDto,
  EvidenceIntegrityResponse,
  FindingDto,
  FindingSeverity,
  ReportExportResponse,
} from "../types/ipc";

export type ResultsView = "reports" | "findings";

type IntegrityState = Record<
  string,
  EvidenceIntegrityResponse | "checking" | "error"
>;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SEVERITY_ORDER: readonly FindingSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

function severityTint(severity: FindingSeverity): CrystallineTint {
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

function outcomeTint(status: string | null): CrystallineTint {
  switch (status) {
    case "completed":
      return "mint";
    case "failed":
    case "timed_out":
      return "red";
    case "cancelled":
      return "slate";
    default:
      return "amber";
  }
}

function paramUuid(params: URLSearchParams, key: string): string {
  const value = params.get(key)?.trim() ?? "";
  return UUID_PATTERN.test(value) ? value.toLowerCase() : "";
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof ExecutionIpcError || err instanceof Error
    ? err.message
    : fallback;
}

function verificationLabel(status: string, simulated: boolean): string {
  if (simulated) return "Simulated · mock scanner";
  return status === "verified" ? "Verified" : "Unverified";
}

export interface ResultsPageProps {
  view: ResultsView;
  engagementsClient?: EngagementsIpcClient;
}

export function ResultsPage({
  view,
  engagementsClient = tauriEngagementsIpcClient,
}: ResultsPageProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const engagementId = paramUuid(searchParams, "engagementId");
  const assessmentId = paramUuid(searchParams, "assessmentId");

  const [engagements, setEngagements] = useState<EngagementDto[]>([]);
  const [engagementsError, setEngagementsError] = useState<string | null>(null);
  const [assessments, setAssessments] = useState<AssessmentDto[]>([]);
  const [listError, setListError] = useState<string | null>(null);

  const [result, setResult] = useState<{
    key: string;
    report: AssessmentReport | null;
    findings: FindingDto[];
    error: string | null;
  } | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);
  const requestKey = `${assessmentId}|${view}|${reloadNonce}`;
  const current = result?.key === requestKey ? result : null;
  const loading = assessmentId !== "" && current === null;
  const report = current?.report ?? null;
  const findings = current?.findings ?? [];
  const loadError = current?.error ?? null;
  const [integrity, setIntegrity] = useState<IntegrityState>({});

  const select = useCallback(
    (nextEngagement: string, nextAssessment: string) => {
      const next = new URLSearchParams();
      if (nextEngagement) next.set("engagementId", nextEngagement);
      if (nextAssessment) next.set("assessmentId", nextAssessment);
      setSearchParams(next, { replace: true });
    },
    [setSearchParams],
  );

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await loadAllEngagementsBounded(
        engagementsClient,
        () => cancelled,
      );
      if (cancelled) return;
      if (result.ok) {
        setEngagements(result.items);
        setEngagementsError(null);
      } else {
        setEngagementsError(result.error.message);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [engagementsClient]);

  useEffect(() => {
    if (!engagementId) {
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const resp = await listAssessments({
          engagementId,
          limit: 100,
          offset: 0,
        });
        if (!cancelled) {
          setAssessments(resp.items);
          setListError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setAssessments([]);
          setListError(errorMessage(err, "Unable to load assessments."));
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [engagementId]);

  useEffect(() => {
    if (!assessmentId) return;
    let cancelled = false;
    void (async () => {
      try {
        if (view === "reports") {
          const resp = await getAssessmentReport(assessmentId);
          if (!cancelled) {
            setResult({
              key: requestKey,
              report: resp.report,
              findings: [],
              error: null,
            });
          }
        } else {
          const resp = await listAssessmentFindings(assessmentId, 200, 0);
          if (!cancelled) {
            setResult({
              key: requestKey,
              report: null,
              findings: resp.items,
              error: null,
            });
          }
        }
      } catch (err) {
        if (!cancelled) {
          setResult({
            key: requestKey,
            report: null,
            findings: [],
            error: errorMessage(err, "Unable to load results."),
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [assessmentId, view, requestKey]);

  async function handleVerify(finding: FindingDto) {
    if (!finding.evidenceId) return;
    const key = finding.evidenceId;
    setIntegrity((prev) => ({ ...prev, [key]: "checking" }));
    try {
      const result = await verifyExecutionEvidence(finding.executionId, key);
      setIntegrity((prev) => ({ ...prev, [key]: result }));
    } catch {
      setIntegrity((prev) => ({ ...prev, [key]: "error" }));
    }
  }

  function handleDownload() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `assessment-report-${report.overview.assessment_id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  const visibleAssessments = engagementId ? assessments : [];
  const query = assessmentId
    ? `?engagementId=${engagementId}&assessmentId=${assessmentId}`
    : "";
  const isReports = view === "reports";

  return (
    <Box data-testid={isReports ? "reports-page" : "findings-page"}>
      <PageHeader
        eyebrow={isReports ? "Deliverables" : "Analysis"}
        title={isReports ? "Reports" : "Findings"}
        description={
          isReports
            ? "Review the report built from persisted assessment results: scope, authorization, execution outcome, findings and evidence."
            : "Review the findings stored for an assessment, with their evidence and source execution."
        }
        action={
          <Box sx={{ display: "flex", gap: "8px" }}>
            <Button
              component={RouterLink}
              to={`/reports${query}`}
              variant={isReports ? "contained" : "outlined"}
              size="small"
            >
              Report
            </Button>
            <Button
              component={RouterLink}
              to={`/findings${query}`}
              variant={isReports ? "outlined" : "contained"}
              size="small"
            >
              Findings
            </Button>
          </Box>
        }
      />

      <Card sx={{ mb: "24px" }}>
        <CardContent
          sx={{
            display: "grid",
            gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
            gap: "16px",
          }}
        >
          <TextField
            select
            size="small"
            label="Engagement"
            value={
              engagements.some((e) => e.id === engagementId) ? engagementId : ""
            }
            onChange={(e) => select(e.target.value, "")}
            inputProps={{ "data-testid": "results-engagement-select" }}
          >
            {engagements.map((e) => (
              <MenuItem key={e.id} value={e.id}>
                {e.name}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            select
            size="small"
            label="Assessment"
            value={
              visibleAssessments.some((a) => a.id === assessmentId)
                ? assessmentId
                : ""
            }
            disabled={!engagementId}
            onChange={(e) => select(engagementId, e.target.value)}
            inputProps={{ "data-testid": "results-assessment-select" }}
          >
            {visibleAssessments.map((a) => (
              <MenuItem key={a.id} value={a.id}>
                {a.name}
              </MenuItem>
            ))}
          </TextField>
          {engagementsError ? (
            <Alert
              severity="error"
              icon={<IconAlertTriangle />}
              sx={{ gridColumn: "1 / -1" }}
            >
              Unable to load engagements: {engagementsError}
            </Alert>
          ) : null}
          {listError ? (
            <Alert
              severity="error"
              icon={<IconAlertTriangle />}
              sx={{ gridColumn: "1 / -1" }}
            >
              {listError}
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      {!assessmentId ? (
        <Alert
          severity="info"
          icon={<IconInfoCircle />}
          data-testid="results-empty"
        >
          Select an engagement and an assessment to view its{" "}
          {isReports ? "report" : "findings"}. Results appear after an execution
          has been run from the Assessments page.
        </Alert>
      ) : loading ? (
        <Box
          sx={{ display: "flex", gap: "12px", alignItems: "center" }}
          data-testid="results-loading"
        >
          <CircularProgress size={20} />
          <Typography variant="body2">Loading persisted results…</Typography>
        </Box>
      ) : loadError ? (
        <Alert
          severity="error"
          icon={<IconAlertTriangle />}
          data-testid="results-error"
          action={
            <Button
              size="small"
              startIcon={<IconRefresh />}
              onClick={() => setReloadNonce((n) => n + 1)}
            >
              Retry
            </Button>
          }
        >
          {loadError}
        </Alert>
      ) : isReports ? (
        report ? (
          <ReportBody
            report={report}
            onDownload={handleDownload}
            query={query}
          />
        ) : null
      ) : (
        <FindingsBody
          findings={findings}
          integrity={integrity}
          onVerify={(f) => void handleVerify(f)}
        />
      )}
    </Box>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card>
      <CardContent
        sx={{ display: "flex", flexDirection: "column", gap: "8px" }}
      >
        <Typography variant="h3">{title}</Typography>
        {children}
      </CardContent>
    </Card>
  );
}

function Row({ label, value }: { label: string; value: ReactNode }) {
  return (
    <Box sx={{ display: "flex", gap: "12px", flexWrap: "wrap" }}>
      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ minWidth: 160 }}
      >
        {label}
      </Typography>
      <Typography
        variant="body2"
        component="div"
        sx={{ wordBreak: "break-word" }}
      >
        {value}
      </Typography>
    </Box>
  );
}

type ExportState =
  | { kind: "idle" }
  | { kind: "exporting" }
  | { kind: "done"; result: ReportExportResponse }
  | { kind: "error"; message: string; needsFolder: boolean };

function ReportExport({ assessmentId }: { assessmentId: string }) {
  const [state, setState] = useState<ExportState>({ kind: "idle" });
  const [prevId, setPrevId] = useState(assessmentId);
  if (prevId !== assessmentId) {
    setPrevId(assessmentId);
    setState({ kind: "idle" });
  }

  async function handleExport() {
    setState({ kind: "exporting" });
    try {
      const result = await exportAssessmentReport(assessmentId);
      setState({ kind: "done", result });
    } catch (err) {
      const code = err instanceof ReportIpcError ? err.code : null;
      setState({
        kind: "error",
        message: errorMessage(err, "Unable to export the report."),
        needsFolder:
          code === "report_destination_required" ||
          code === "report_destination_invalid",
      });
    }
  }

  return (
    <Box
      sx={{
        display: "flex",
        flexDirection: "column",
        alignItems: "flex-end",
        gap: "8px",
      }}
    >
      <Button
        size="small"
        variant="contained"
        onClick={() => void handleExport()}
        disabled={state.kind === "exporting"}
        data-testid="report-export"
      >
        {state.kind === "exporting" ? "Exporting..." : "Export report"}
      </Button>
      <Box role="status" aria-live="polite" sx={{ maxWidth: 520 }}>
        {state.kind === "done" ? (
          <Alert severity="success" data-testid="report-export-success">
            <Typography variant="body2" sx={{ color: "inherit", fontWeight: 600 }}>
              Report saved as a new file
            </Typography>
            <Typography
              variant="caption"
              sx={{ color: "inherit", display: "block", wordBreak: "break-all" }}
            >
              {state.result.directory}/{state.result.filename} ·{" "}
              {state.result.sizeBytes} bytes · SHA-256 {state.result.sha256}
            </Typography>
          </Alert>
        ) : null}
        {state.kind === "error" ? (
          <Alert
            severity="error"
            icon={<IconAlertTriangle />}
            data-testid="report-export-error"
            action={
              state.needsFolder ? (
                <Button
                  component={RouterLink}
                  to="/settings"
                  size="small"
                  variant="outlined"
                >
                  Open Settings
                </Button>
              ) : undefined
            }
          >
            {state.message}
          </Alert>
        ) : null}
      </Box>
    </Box>
  );
}

function ReportBody({
  report,
  onDownload,
  query,
}: {
  report: AssessmentReport;
  onDownload: () => void;
  query: string;
}) {
  const o = report.overview;
  const t = report.target_and_scope;
  const a = report.authorization_and_policy;
  return (
    <Box
      sx={{ display: "flex", flexDirection: "column", gap: "16px" }}
      data-testid="report-body"
    >
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          flexWrap: "wrap",
          gap: "12px",
        }}
      >
        <Typography variant="caption" color="text.secondary">
          Report schema {report.schema_version} · generated{" "}
          {formatUtcTimestamp(report.generated_at)}
        </Typography>
        <Box sx={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <Button
            component={RouterLink}
            to={`/assessments?engagementId=${t.engagement_id}&assessmentId=${o.assessment_id}`}
            size="small"
            variant="outlined"
          >
            Open assessment
          </Button>
          <Button
            component={RouterLink}
            to={`/compare?engagementId=${t.engagement_id}&assessmentId=${o.assessment_id}`}
            size="small"
            variant="outlined"
            data-testid="report-compare"
          >
            Compare attempts
          </Button>
          <Button
            size="small"
            variant="outlined"
            onClick={onDownload}
            data-testid="report-download"
          >
            Download JSON
          </Button>
          <ReportExport assessmentId={o.assessment_id} />
        </Box>
      </Box>

      {report.notice ? (
        <Alert severity="warning" data-testid="report-notice">
          {report.notice}
        </Alert>
      ) : null}

      <Section title="Assessment overview">
        <Row label="Name" value={o.name} />
        <Row label="Assessment status" value={o.status} />
        <Row
          label="Latest execution outcome"
          value={
            o.latest_outcome ? (
              <StatusBadge
                label={o.latest_outcome.toUpperCase()}
                tint={outcomeTint(o.latest_outcome)}
              />
            ) : (
              "No execution has been run"
            )
          }
        />
        <Row label="Execution attempts" value={o.execution_attempts} />
        <Row
          label="Findings"
          value={`${o.finding_total} total (${o.simulated_finding_total} simulated)`}
        />
      </Section>

      <Section title="Target and scope">
        <Row label="Engagement" value={t.engagement_name} />
        <Row label="Target" value={`${t.target_name} (${t.target_type})`} />
        <Row label="Authorized value" value={t.target_value} />
      </Section>

      <Section title="Authorization and policy">
        <Row
          label="Checkpoint A"
          value={`${a.checkpoint_a_outcome} · ${
            a.checkpoint_a_reason_codes.join(", ") || "no reason codes"
          }`}
        />
        {a.checkpoints_b.length === 0 ? (
          <Row
            label="Checkpoint B"
            value="No execution approval has been requested."
          />
        ) : (
          a.checkpoints_b.map((c) => (
            <Row
              key={c.execution_id}
              label={`Checkpoint B (${c.execution_id.slice(0, 8)})`}
              value={`${c.outcome} · ${c.reason_codes.join(", ") || "no reason codes"}`}
            />
          ))
        )}
      </Section>

      <Section title="Tools and execution outcome">
        {report.executions.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No executions recorded.
          </Typography>
        ) : (
          report.executions.map((e) => (
            <Box
              key={e.execution_id}
              sx={{ display: "flex", flexDirection: "column", gap: "4px" }}
            >
              <Box sx={{ display: "flex", gap: "8px", alignItems: "center" }}>
                <StatusBadge
                  label={e.status.toUpperCase()}
                  tint={outcomeTint(e.status)}
                />
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Attempt #{e.attempt_number} · {e.tool_id} {e.tool_version}
                </Typography>
                {e.execution_class === "real" ? (
                  <Chip
                    size="small"
                    data-tint="indigo"
                    data-testid="report-class-real"
                    label="REAL RUN"
                  />
                ) : e.execution_class === "simulation" ? (
                  <Chip
                    size="small"
                    data-tint="amber"
                    data-testid="report-class-simulation"
                    label="SIMULATION"
                  />
                ) : null}
              </Box>
              {e.hostname_scope_notice ? (
                <Typography
                  variant="caption"
                  data-testid="report-hostname-scope-notice"
                  sx={{ fontWeight: 600 }}
                >
                  {e.hostname_scope_notice}
                </Typography>
              ) : null}
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ fontFamily: "var(--font-mono)" }}
              >
                Started{" "}
                {e.started_at ? formatUtcTimestamp(e.started_at) : "never"} ·
                Finished{" "}
                {e.finished_at ? formatUtcTimestamp(e.finished_at) : "—"} · Exit{" "}
                {e.exit_code ?? "—"} · Cleanup {e.cleanup_status}
              </Typography>
            </Box>
          ))
        )}
      </Section>

      <Section title="Findings by severity">
        {SEVERITY_ORDER.map((sev) => (
          <Box key={sev} data-testid={`report-severity-${sev}`}>
            <Box
              sx={{
                display: "flex",
                gap: "8px",
                alignItems: "center",
                mb: "4px",
              }}
            >
              <StatusBadge label={sev.toUpperCase()} tint={severityTint(sev)} />
              <Typography variant="caption">
                {report.severity_counts[sev]} finding(s)
              </Typography>
            </Box>
            {report.findings_by_severity[sev].map((f) => (
              <Box key={f.id} sx={{ pl: "12px", mb: "8px" }}>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {f.title}
                </Typography>
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ display: "block" }}
                >
                  {f.description}
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ fontFamily: "var(--font-mono)" }}
                >
                  Asset: {f.affected_asset} ·{" "}
                  {verificationLabel(f.verification_status, f.is_simulated)} ·
                  Source: {f.source_tool} {f.source_tool_version}
                </Typography>
              </Box>
            ))}
          </Box>
        ))}
        <Button
          component={RouterLink}
          to={`/findings${query}`}
          size="small"
          sx={{ alignSelf: "flex-start" }}
        >
          Open findings view
        </Button>
      </Section>

      <Section title="Evidence references">
        {report.evidence.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No evidence artifacts were stored.
          </Typography>
        ) : (
          report.evidence.map((e) => (
            <Box
              key={e.id}
              sx={{
                display: "flex",
                gap: "8px",
                alignItems: "center",
                flexWrap: "wrap",
              }}
            >
              <Chip
                size="small"
                data-tint={e.integrity_verified ? "mint" : "red"}
                label={
                  e.integrity_verified
                    ? "SHA-256 verified"
                    : "Integrity check failed"
                }
              />
              <Typography
                variant="caption"
                sx={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}
              >
                {e.artifact_kind} ({e.content_type}, {e.size_bytes} B) ·{" "}
                {e.hash_algorithm}: {e.sha256_digest}
              </Typography>
            </Box>
          ))
        )}
      </Section>
    </Box>
  );
}

function FindingsBody({
  findings,
  integrity,
  onVerify,
}: {
  findings: FindingDto[];
  integrity: IntegrityState;
  onVerify: (finding: FindingDto) => void;
}) {
  if (findings.length === 0) {
    return (
      <Alert
        severity="info"
        icon={<IconInfoCircle />}
        data-testid="findings-empty"
      >
        No findings are stored for this assessment. Either no execution has
        completed or the scanner reported none.
      </Alert>
    );
  }
  const sorted = [...findings].sort(
    (x, y) =>
      SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity),
  );
  return (
    <Box
      sx={{ display: "flex", flexDirection: "column", gap: "12px" }}
      data-testid="findings-list"
    >
      {sorted.map((f) => {
        const check = f.evidenceId ? integrity[f.evidenceId] : undefined;
        return (
          <Card key={f.id}>
            <CardContent
              sx={{ display: "flex", flexDirection: "column", gap: "6px" }}
            >
              <Box
                sx={{
                  display: "flex",
                  gap: "8px",
                  alignItems: "center",
                  flexWrap: "wrap",
                }}
              >
                <StatusBadge
                  label={f.severity.toUpperCase()}
                  tint={severityTint(f.severity)}
                />
                {f.isSimulated ? (
                  <Chip
                    size="small"
                    data-tint="amber"
                    label="MOCK SCANNER · SIMULATED"
                  />
                ) : (
                  <Chip size="small" data-tint="slate" label="UNVERIFIED" />
                )}
                <Typography variant="body1" sx={{ fontWeight: 600 }}>
                  {f.title}
                </Typography>
              </Box>
              <Typography variant="body2">{f.description}</Typography>
              <Typography
                variant="caption"
                sx={{ fontFamily: "var(--font-mono)" }}
              >
                Affected target: {f.affectedAsset} · Source: {f.scannerId}{" "}
                {f.scannerVersion}
              </Typography>
              <Divider />
              <Box
                sx={{
                  display: "flex",
                  gap: "8px",
                  alignItems: "center",
                  flexWrap: "wrap",
                }}
              >
                <Button
                  component={RouterLink}
                  size="small"
                  to={`/assessments?engagementId=${f.engagementId}&assessmentId=${f.assessmentId}`}
                >
                  Open assessment &amp; execution
                </Button>
                {f.evidenceId ? (
                  <Button
                    size="small"
                    disabled={check === "checking"}
                    onClick={() => onVerify(f)}
                    data-testid={`verify-finding-evidence-${f.id}`}
                  >
                    Verify evidence integrity
                  </Button>
                ) : (
                  <Typography variant="caption" color="text.secondary">
                    No linked evidence
                  </Typography>
                )}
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
                      check.verified
                        ? "Evidence verified (SHA-256)"
                        : "Evidence integrity failed"
                    }
                  />
                ) : null}
              </Box>
            </CardContent>
          </Card>
        );
      })}
    </Box>
  );
}
