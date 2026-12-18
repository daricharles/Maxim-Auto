import {
  IconAlertTriangle,
  IconBook,
  IconClipboardText,
  IconFileText,
  IconSettings,
  IconTargetScope,
} from '../components/Icons';
import { PlaceholderPage } from '../components/PlaceholderPage';

export function NewAssessmentPage() {
  return (
    <PlaceholderPage
      eyebrow="Guided Assessment Workflow"
      title="New Assessment"
      description="Configure target, scope, authorization, ready pentesting tools, and launch an authorized multi-tool assessment in one continuous workflow."
      plannedPhase="Milestone 4"
      icon={<IconTargetScope />}
      details="The 6-stage guided New Assessment wizard will connect engagements, targets, authorization, and ready tools from the Tool Library once environment preparation and generalized execution are completed."
    />
  );
}

export function AssessmentsPage() {
  return (
    <PlaceholderPage
      eyebrow="Operations"
      title="Assessments"
      description="Create, monitor, and safely stop explicitly authorized security assessment runs."
      plannedPhase="Phase 3 & Phase 7"
      icon={<IconClipboardText />}
      details="Engagement configuration, deterministic scope checks, live SSE telemetry, and Emergency Stop controls will be implemented in upcoming phases."
    />
  );
}

export function TargetsPage() {
  return (
    <PlaceholderPage
      eyebrow="Scope & Authorization"
      title="Targets"
      description="Define authorized targets, boundaries, exclusions, and rules of engagement."
      plannedPhase="Phase 3"
      icon={<IconTargetScope />}
      details="Target definitions and default-deny scope policy validation will be introduced before any security tool execution is enabled."
    />
  );
}

export function FindingsPage() {
  return (
    <PlaceholderPage
      eyebrow="Analysis"
      title="Findings"
      description="Review normalized security findings separated by severity, confidence, and verification status."
      plannedPhase="Phase 8"
      icon={<IconAlertTriangle />}
      details="Evidence-backed findings analysis and raw output inspection will appear here after the results analyzer is implemented."
    />
  );
}

export function ReportsPage() {
  return (
    <PlaceholderPage
      eyebrow="Deliverables"
      title="Reports"
      description="Generate schema-validated JSON and sanitized HTML reports saved to your local directory."
      plannedPhase="Phase 8"
      icon={<IconFileText />}
      details="Atomic report generation, artifact hashing, and cross-run comparison tools are scheduled for later phases."
    />
  );
}

export function ActivityLogPage() {
  return (
    <PlaceholderPage
      eyebrow="Governance"
      title="Activity Log"
      description="Inspect the append-only security and lifecycle audit trail recorded by the local backend."
      plannedPhase="Phase 2C / Phase 3"
      icon={<IconBook />}
      details="Read-only audit event streaming from the FastAPI backend will be wired once backend lifecycle integration is added in Phase 2C."
    />
  );
}

export function SettingsPage() {
  return (
    <PlaceholderPage
      eyebrow="Configuration"
      title="Settings"
      description="Manage local workspace paths, LLM provider configuration, and desktop preferences."
      plannedPhase="Phase 2C & Phase 4"
      icon={<IconSettings />}
      details="Backend-synced theme preferences, Desktop report output paths, and opt-in LLM provider controls will be configured here."
    />
  );
}
