import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  MenuItem,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type ReactNode } from "react";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import { AttemptPicker } from "../components/assessments/AttemptPicker";
import { IconAlertTriangle, IconInfoCircle } from "../components/Icons";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { listAssessments } from "../lib/assessmentsIpc";
import { loadAllEngagementsBounded } from "../lib/assessmentsModel";
import {
  compareFindings,
  comparisonCaveats,
  durationSeconds,
  loadAttemptFindings,
  SEVERITIES,
  severityCounts,
  type ComparisonCaveat,
  type FindingComparison,
} from "../lib/comparisonModel";
import {
  tauriEngagementsIpcClient,
  type EngagementsIpcClient,
} from "../lib/engagementsIpc";
import { formatUtcTimestamp } from "../lib/engagementsModel";
import type { CrystallineTint } from "../theme/crystallineMuiTheme.js";
import type {
  AssessmentDto,
  EngagementDto,
  ExecutionDto,
  FindingDto,
  FindingSeverity,
} from "../types/ipc";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const CAVEAT_TEXT: Record<ComparisonCaveat, string> = {
  same_attempt:
    "Both sides are the same attempt, so nothing can differ. Choose two different attempts.",
  different_target:
    "These attempts ran against different targets. Findings are matched per target, so most will appear added or removed.",
  baseline_incomplete:
    "The baseline attempt did not complete. Its findings may be partial, so added findings may not be new.",
  other_incomplete:
    "The comparison attempt did not complete. It may not have finished looking, so removed findings cannot be read as fixed.",
  different_tool:
    "The attempts used different tools or versions. A finding missing from one may simply not be detectable by the other.",
  truncated:
    "An attempt has more findings than could be loaded. The comparison is partial.",
};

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

function outcomeTint(status: string): CrystallineTint {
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

function formatDuration(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

interface Loaded {
  key: string;
  baseline: FindingDto[];
  other: FindingDto[];
  truncated: boolean;
  error: string | null;
}

export interface ComparisonPageProps {
  engagementsClient?: EngagementsIpcClient;
}

export function ComparisonPage({
  engagementsClient = tauriEngagementsIpcClient,
}: ComparisonPageProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const engagementId = paramUuid(searchParams, "engagementId");
  const presetAssessment = paramUuid(searchParams, "assessmentId");

  const [engagements, setEngagements] = useState<EngagementDto[]>([]);
  const [engagementsError, setEngagementsError] = useState<string | null>(null);
  const [assessments, setAssessments] = useState<AssessmentDto[]>([]);
  const [listError, setListError] = useState<string | null>(null);

  const [assessmentA, setAssessmentA] = useState(presetAssessment);
  const [assessmentB, setAssessmentB] = useState(presetAssessment);
  const [baseline, setBaseline] = useState<ExecutionDto | null>(null);
  const [other, setOther] = useState<ExecutionDto | null>(null);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const requestKey =
    baseline && other ? `${baseline.id}|${other.id}|${reloadNonce}` : "";
  const current = loaded?.key === requestKey ? loaded : null;
  const loading = requestKey !== "" && current === null;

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
    if (!engagementId) return;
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
          setListError(
            err instanceof Error ? err.message : "Unable to load assessments.",
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [engagementId]);

  useEffect(() => {
    if (!baseline || !other) return;
    let cancelled = false;
    const key = `${baseline.id}|${other.id}|${reloadNonce}`;
    void (async () => {
      try {
        const [a, b] = await Promise.all([
          loadAttemptFindings(baseline.id),
          loadAttemptFindings(other.id),
        ]);
        if (!cancelled) {
          setLoaded({
            key,
            baseline: a.items,
            other: b.items,
            truncated: a.truncated || b.truncated,
            error: null,
          });
        }
      } catch (err) {
        if (!cancelled) {
          setLoaded({
            key,
            baseline: [],
            other: [],
            truncated: false,
            error:
              err instanceof Error ? err.message : "Unable to load findings.",
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [baseline, other, reloadNonce]);

  function chooseEngagement(next: string) {
    const params = new URLSearchParams();
    if (next) params.set("engagementId", next);
    setSearchParams(params, { replace: true });
    setAssessments([]);
    setAssessmentA("");
    setAssessmentB("");
    setBaseline(null);
    setOther(null);
  }

  const visibleAssessments = engagementId ? assessments : [];
  const ready = current && !current.error && baseline && other;
  const comparison: FindingComparison | null = ready
    ? compareFindings(current.baseline, current.other)
    : null;
  const caveats =
    ready && baseline && other
      ? comparisonCaveats(baseline, other, current.truncated)
      : baseline && other && baseline.id === other.id
        ? (["same_attempt"] as ComparisonCaveat[])
        : [];

  return (
    <Box data-testid="comparison-page">
      <PageHeader
        eyebrow="Analysis"
        title="Stats & Comparison"
        description="Compare two attempts finding by finding. Attempts are never changed; this view only reads saved results."
        action={
          <Button
            component={RouterLink}
            to={
              engagementId
                ? `/reports?engagementId=${engagementId}`
                : "/reports"
            }
            size="small"
            variant="outlined"
          >
            Back to reports
          </Button>
        }
      />

      <Card sx={{ mb: "24px" }}>
        <CardContent
          sx={{ display: "flex", flexDirection: "column", gap: "16px" }}
        >
          {engagementsError ? (
            <Alert severity="error" icon={<IconAlertTriangle />}>
              {engagementsError}
            </Alert>
          ) : null}
          {listError ? (
            <Alert severity="error" icon={<IconAlertTriangle />}>
              {listError}
            </Alert>
          ) : null}
          <TextField
            select
            size="small"
            label="Engagement"
            value={engagements.some((e) => e.id === engagementId) ? engagementId : ""}
            onChange={(e) => chooseEngagement(e.target.value)}
            slotProps={{ htmlInput: { "data-testid": "compare-engagement" } }}
          >
            {engagements.map((e) => (
              <MenuItem key={e.id} value={e.id}>
                {e.name}
              </MenuItem>
            ))}
          </TextField>
          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
              gap: "24px",
            }}
          >
            <AttemptPicker
              label="Baseline (earlier)"
              testId="compare-baseline"
              assessments={visibleAssessments}
              assessmentId={assessmentA}
              autoPick={presetAssessment ? "previous" : undefined}
              selected={baseline}
              onAssessmentChange={setAssessmentA}
              onSelect={setBaseline}
            />
            <AttemptPicker
              label="Comparison (later)"
              testId="compare-other"
              assessments={visibleAssessments}
              assessmentId={assessmentB}
              autoPick={presetAssessment ? "newest" : undefined}
              selected={other}
              onAssessmentChange={setAssessmentB}
              onSelect={setOther}
            />
          </Box>
        </CardContent>
      </Card>

      {!baseline || !other ? (
        <Alert severity="info" icon={<IconInfoCircle />} data-testid="compare-empty">
          Choose an engagement, then a baseline and a comparison attempt.
          Rerun an assessment to get a second attempt to compare.
        </Alert>
      ) : loading ? (
        <Box sx={{ display: "flex", gap: "12px", alignItems: "center" }} role="status">
          <CircularProgress size={18} />
          <Typography variant="body2">Loading findings...</Typography>
        </Box>
      ) : current?.error ? (
        <Alert
          severity="error"
          icon={<IconAlertTriangle />}
          data-testid="compare-error"
          action={
            <Button size="small" variant="outlined" onClick={() => setReloadNonce((n) => n + 1)}>
              Retry
            </Button>
          }
        >
          {current.error}
        </Alert>
      ) : comparison && current ? (
        <Box sx={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          {caveats.map((c) => (
            <Alert
              key={c}
              severity="warning"
              icon={<IconAlertTriangle />}
              data-testid={`compare-caveat-${c}`}
            >
              {CAVEAT_TEXT[c]}
            </Alert>
          ))}

          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
              gap: "16px",
            }}
          >
            <AttemptStats
              title="Baseline"
              testId="stats-baseline"
              execution={baseline}
              findings={current.baseline}
            />
            <AttemptStats
              title="Comparison"
              testId="stats-other"
              execution={other}
              findings={current.other}
            />
          </Box>

          <Card>
            <CardContent
              sx={{ display: "flex", flexDirection: "column", gap: "8px" }}
            >
              <Typography variant="h3">Difference</Typography>
              <Box
                sx={{ display: "flex", gap: "8px", flexWrap: "wrap" }}
                data-testid="compare-summary"
              >
                <StatusBadge label={`${comparison.added.length} added`} tint="red" />
                <StatusBadge label={`${comparison.removed.length} removed`} tint="mint" />
                <StatusBadge label={`${comparison.changed.length} severity changed`} tint="amber" />
                <StatusBadge label={`${comparison.unchanged.length} unchanged`} tint="slate" />
              </Box>
            </CardContent>
          </Card>

          <FindingGroup
            title="Added in comparison"
            testId="compare-added"
            findings={comparison.added}
          />
          <FindingGroup
            title="Removed since baseline"
            testId="compare-removed"
            findings={comparison.removed}
          />
          <Section title="Severity changed" testId="compare-changed">
            {comparison.changed.length === 0 ? (
              <Typography variant="body2">None.</Typography>
            ) : (
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Finding</TableCell>
                    <TableCell>Asset</TableCell>
                    <TableCell>Severity</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {comparison.changed.map((c) => (
                    <TableRow key={c.stableKey}>
                      <TableCell>{c.after.title}</TableCell>
                      <TableCell>{c.after.affectedAsset}</TableCell>
                      <TableCell>
                        <Box sx={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                          <StatusBadge label={c.before.severity.toUpperCase()} tint={severityTint(c.before.severity)} size="small" />
                          <span aria-hidden="true">→</span>
                          <StatusBadge label={c.after.severity.toUpperCase()} tint={severityTint(c.after.severity)} size="small" />
                          <Typography variant="caption">
                            {c.direction === "worse" ? "worse" : "better"}
                          </Typography>
                        </Box>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Section>
          <FindingGroup
            title="Unchanged"
            testId="compare-unchanged"
            findings={comparison.unchanged}
          />
        </Box>
      ) : null}
    </Box>
  );
}

function Section({
  title,
  testId,
  children,
}: {
  title: string;
  testId: string;
  children: ReactNode;
}) {
  return (
    <Card data-testid={testId}>
      <CardContent sx={{ display: "flex", flexDirection: "column", gap: "8px" }}>
        <Typography variant="h3">{title}</Typography>
        {children}
      </CardContent>
    </Card>
  );
}

function FindingGroup({
  title,
  testId,
  findings,
}: {
  title: string;
  testId: string;
  findings: FindingDto[];
}) {
  return (
    <Section title={`${title} (${findings.length})`} testId={testId}>
      {findings.length === 0 ? (
        <Typography variant="body2">None.</Typography>
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Finding</TableCell>
              <TableCell>Asset</TableCell>
              <TableCell>Severity</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {findings.map((f) => (
              <TableRow key={f.id}>
                <TableCell>{f.title}</TableCell>
                <TableCell>{f.affectedAsset}</TableCell>
                <TableCell>
                  <StatusBadge label={f.severity.toUpperCase()} tint={severityTint(f.severity)} size="small" />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Section>
  );
}

function AttemptStats({
  title,
  testId,
  execution,
  findings,
}: {
  title: string;
  testId: string;
  execution: ExecutionDto;
  findings: FindingDto[];
}) {
  const counts = severityCounts(findings);
  const simulated = findings.filter((f) => f.isSimulated).length;
  return (
    <Card data-testid={testId}>
      <CardContent sx={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <Typography variant="eyebrow">{title}</Typography>
        <Box sx={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
          <StatusBadge
            label={execution.status.toUpperCase()}
            tint={outcomeTint(execution.status)}
            size="small"
          />
          <Typography variant="caption" sx={{ fontFamily: "var(--font-mono)" }}>
            Attempt #{execution.attemptNumber} · {execution.toolId} {execution.toolVersion}
          </Typography>
        </Box>
        <Typography variant="caption" color="text.secondary">
          Finished {formatUtcTimestamp(execution.finishedAt)} · took{" "}
          {formatDuration(durationSeconds(execution))}
        </Typography>
        <Typography variant="body2" data-testid={`${testId}-total`}>
          {findings.length} finding(s)
          {simulated > 0 ? ` · ${simulated} simulated` : ""}
        </Typography>
        <Box sx={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
          {SEVERITIES.map((s) => (
            <StatusBadge
              key={s}
              label={`${s.toUpperCase()} ${counts[s]}`}
              tint={counts[s] === 0 ? "slate" : severityTint(s)}
              size="small"
            />
          ))}
        </Box>
      </CardContent>
    </Card>
  );
}
