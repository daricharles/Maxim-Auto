import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import type { EngagementStatus, IpcErrorCode, TargetType } from '../types/ipc';

export const ENGAGEMENT_STATUS_OPTIONS: readonly EngagementStatus[] = [
  'draft',
  'active',
  'completed',
  'archived',
];

export const TARGET_TYPE_OPTIONS: readonly TargetType[] = ['hostname', 'ip', 'cidr', 'url'];

export function isBackendUnavailableError(code: IpcErrorCode): boolean {
  return (
    code === 'backend_unavailable' ||
    code === 'backend_starting' ||
    code === 'backend_shutting_down' ||
    code === 'backend_exited_unexpectedly'
  );
}

export function getEngagementStatusPresentation(status: EngagementStatus): {
  label: string;
  tint: CrystallineTint;
} {
  switch (status) {
    case 'draft':
      return { label: 'Draft', tint: 'slate' };
    case 'active':
      return { label: 'Active', tint: 'indigo' };
    case 'completed':
      return { label: 'Completed', tint: 'mint' };
    case 'archived':
      return { label: 'Archived', tint: 'locked' };
  }
}

export function getTargetTypePresentation(targetType: TargetType): {
  label: string;
  tint: CrystallineTint;
  placeholder: string;
  hint: string;
} {
  switch (targetType) {
    case 'hostname':
      return {
        label: 'Hostname',
        tint: 'indigo',
        placeholder: 'e.g. staging.example.com',
        hint: 'DNS hostname (IDNA2008 supported, no wildcards, ports, or paths).',
      };
    case 'ip':
      return {
        label: 'IP Address',
        tint: 'slate',
        placeholder: 'e.g. 192.0.2.10 or 2001:db8::1',
        hint: 'Single canonical IPv4 or IPv6 literal without zone identifiers or CIDR mask.',
      };
    case 'cidr':
      return {
        label: 'CIDR Range',
        tint: 'amber',
        placeholder: 'e.g. 192.0.2.0/24 or 2001:db8::/64',
        hint: 'Strict network address with no host bits set (IPv4 /16–/32, IPv6 /64–/128).',
      };
    case 'url':
      return {
        label: 'URL',
        tint: 'mint',
        placeholder: 'e.g. https://staging.example.com/api',
        hint: 'Explicit http:// or https:// URL without embedded credentials or fragments.',
      };
  }
}

export type AuthorizationValidityKind =
  | 'within_window'
  | 'upcoming'
  | 'expired'
  | 'unscheduled'
  | 'invalid';

export interface AuthorizationValidityPresentation {
  kind: AuthorizationValidityKind;
  label: string;
  tint: CrystallineTint;
  detail: string;
}

function parseIsoTimestamp(value: string | null): number | null {
  if (value === null || value.trim().length === 0) {
    return null;
  }
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? Number.NaN : ms;
}

/**
 * Classifies an authorization record's persisted validity dates strictly for display.
 *
 * IMPORTANT: This is informational date classification ONLY and does NOT authorize
 * assessment execution. Execution eligibility belongs strictly to Phase 3B's backend
 * deterministic scope and authorization policy engine.
 */
export function classifyAuthorizationValidity(
  validFrom: string | null,
  validUntil: string | null,
  nowMs: number = Date.now(),
): AuthorizationValidityPresentation {
  const fromMs = parseIsoTimestamp(validFrom);
  const untilMs = parseIsoTimestamp(validUntil);

  if (
    (fromMs !== null && Number.isNaN(fromMs)) ||
    (untilMs !== null && Number.isNaN(untilMs))
  ) {
    return {
      kind: 'invalid',
      label: 'Invalid Dates',
      tint: 'red',
      detail: 'One or more persisted timestamps could not be parsed.',
    };
  }

  if (fromMs !== null && untilMs !== null && untilMs <= fromMs) {
    return {
      kind: 'invalid',
      label: 'Invalid Range',
      tint: 'red',
      detail: 'Recorded end timestamp is not later than start timestamp.',
    };
  }

  if (fromMs === null && untilMs === null) {
    return {
      kind: 'unscheduled',
      label: 'No Window Recorded',
      tint: 'slate',
      detail: 'No start or end validity timestamps are recorded on this entry.',
    };
  }

  if (fromMs !== null && nowMs < fromMs) {
    return {
      kind: 'upcoming',
      label: 'Not Yet Valid',
      tint: 'amber',
      detail: 'Current time is before the recorded start timestamp.',
    };
  }

  if (untilMs !== null && nowMs >= untilMs) {
    return {
      kind: 'expired',
      label: 'Expired',
      tint: 'red',
      detail: 'Current time is past the recorded expiration timestamp.',
    };
  }

  return {
    kind: 'within_window',
    label: 'Within Recorded Window',
    tint: 'mint',
    detail: 'Current time falls within the documented validity period (documentation only).',
  };
}

export function formatUtcTimestamp(isoTimestamp: string | null): string {
  if (!isoTimestamp) {
    return '—';
  }
  const date = new Date(isoTimestamp);
  if (Number.isNaN(date.getTime())) {
    return isoTimestamp;
  }
  return `${date.toISOString().replace('T', ' ').slice(0, 16)} UTC`;
}

/**
 * Convert an ISO-8601 UTC timestamp to `YYYY-MM-DDTHH:mm` for `<input type="datetime-local">` (UTC).
 */
export function isoToUtcDateTimeInput(isoTimestamp: string | null): string {
  if (!isoTimestamp) {
    return '';
  }
  const date = new Date(isoTimestamp);
  if (Number.isNaN(date.getTime())) {
    return '';
  }
  return date.toISOString().slice(0, 16);
}

/**
 * Convert a `YYYY-MM-DDTHH:mm` input string (interpreted as UTC) to canonical ISO-8601 UTC.
 * Returns `null` for empty input, or `'invalid'` if malformed.
 */
export function utcDateTimeInputToIso(raw: string): string | null | 'invalid' {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const normalized = trimmed.endsWith('Z') ? trimmed : `${trimmed}:00Z`;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return 'invalid';
  }
  return parsed.toISOString();
}
