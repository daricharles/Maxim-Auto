import { Alert, Box, Typography } from '@mui/material';
import type { LaunchDecisionDto } from '../../types/ipc';
import { IconAlertTriangle } from '../Icons';

/** Why a real launch is blocked, grouped so the reader sees what kind of thing must change. */
export type BlockerCategory =
  | 'controls'
  | 'engagement'
  | 'scope'
  | 'https'
  | 'stop'
  | 'tool'
  | 'other';

export const CATEGORY_LABEL: Record<BlockerCategory, string> = {
  controls: 'Safety controls',
  engagement: 'Engagement permission',
  scope: 'Scope and authorization',
  https: 'HTTPS hostname scope',
  stop: 'Stop requested',
  tool: 'Tool requirements',
  other: 'Other',
};

interface Described {
  category: BlockerCategory;
  text: string;
}

const KNOWN: Readonly<Record<string, Described>> = {
  required_controls_unmet: {
    category: 'controls',
    text: 'The real-run safety controls are not all in place yet, so real runs stay off.',
  },
  real_launch_not_supported: {
    category: 'controls',
    text: 'Real launch is not enabled on this installation.',
  },
  execution_class_not_eligible: {
    category: 'engagement',
    text: 'This run class is not eligible to launch yet.',
  },
  execution_class_not_permitted_by_engagement: {
    category: 'engagement',
    text: 'The engagement does not permit real runs. Permit them on the engagement page.',
  },
  engagement_permissions_invalid: {
    category: 'engagement',
    text: 'The engagement’s permitted classes are missing or invalid, so the launch is denied.',
  },
  persisted_class_differs_from_registry: {
    category: 'engagement',
    text: 'The recorded class does not match the tool registry.',
  },
  checkpoint_b_not_allow: {
    category: 'scope',
    text: 'The scope and authorization check did not allow this target.',
  },
  policy_snapshot_no_longer_valid: {
    category: 'scope',
    text: 'The scope or authorization changed after the check; it must be evaluated again.',
  },
  authority_unavailable: {
    category: 'scope',
    text: 'The authorization window is not available or has expired.',
  },
  insufficient_remaining_time: {
    category: 'scope',
    text: 'Not enough authorized time remains to run safely.',
  },
  https_hostname_enforcement_unavailable: {
    category: 'https',
    text: 'HTTPS to a hostname is refused: hostname scope cannot be enforced without an attestation.',
  },
  tls_intercept_unavailable: {
    category: 'https',
    text: 'TLS interception is not available, so HTTPS hostname scope cannot be enforced.',
  },
  emergency_stop_active: {
    category: 'stop',
    text: 'Emergency stop is active. Reset it before launching.',
  },
  cancellation_requested: {
    category: 'stop',
    text: 'A cancellation was requested for this run.',
  },
  sidecar_unsupported: {
    category: 'tool',
    text: 'This tool needs a sidecar container, which real runs do not support.',
  },
  llm_broker_declared: {
    category: 'tool',
    text: 'This tool needs a model broker, which is not available for real runs yet.',
  },
};

const ATTESTATION: Readonly<Record<string, string>> = {
  attestation_missing: 'No hostname attestation exists for this IP address.',
  attestation_expired: 'The hostname attestation has expired.',
  attestation_revoked: 'The hostname attestation was revoked.',
  attestation_not_yet_valid: 'The hostname attestation is not valid yet.',
  attestation_changed: 'The hostname attestation changed after the first check.',
  attestation_hostname_not_covered: 'A requested hostname is not covered by the attestation.',
  attestation_ip_not_covered: 'The pinned IP address is not covered by the attestation.',
  attestation_evidence_missing: 'The hostname attestation has no evidence.',
  attestation_engagement_mismatch: 'The attestation belongs to a different engagement.',
};

/** A reason code in words. An unknown code is shown verbatim; nothing is hidden or guessed. */
export function describeBlockingReason(code: string): Described {
  const known = KNOWN[code];
  if (known) return known;
  if (code.startsWith('attestation_')) {
    return {
      category: 'https',
      text: ATTESTATION[code] ?? 'The hostname attestation check did not pass.',
    };
  }
  return { category: 'other', text: `Denied: ${code}` };
}

/** Distinct blocking reasons of every denied decision, in the order first recorded. */
export function blockingReasons(decisions: readonly LaunchDecisionDto[]): string[] {
  const seen = new Set<string>();
  for (const decision of decisions) {
    if (decision.outcome !== 'denied') continue;
    for (const code of decision.reasonCodes) seen.add(code);
  }
  return [...seen];
}

export interface RealLaunchBlockersProps {
  decisions: readonly LaunchDecisionDto[] | null;
  error?: string | null;
}

/**
 * Shows the recorded reasons a real launch was denied. Words and a category label carry the
 * meaning, never colour alone. Reasons come from the backend's recorded decision only.
 */
export function RealLaunchBlockers({ decisions, error = null }: RealLaunchBlockersProps) {
  if (error) {
    return (
      <Alert severity="warning" data-testid="real-blockers-error">
        Could not read the recorded launch decisions: {error}
      </Alert>
    );
  }
  if (decisions === null) return null;
  const codes = blockingReasons(decisions);
  if (codes.length === 0) return null;
  const described = codes.map((code) => ({ code, ...describeBlockingReason(code) }));
  return (
    <Alert
      severity="error"
      icon={<IconAlertTriangle />}
      role="alert"
      data-testid="real-blockers"
    >
      <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 700 }}>
        Blocked: this real run cannot launch
      </Typography>
      <Box component="ul" sx={{ m: 0, mt: '4px', pl: '18px' }}>
        {described.map((reason) => (
          <li key={reason.code} data-testid={`real-blocker-${reason.code}`}>
            <Typography variant="caption" sx={{ color: 'inherit', fontWeight: 700 }}>
              {CATEGORY_LABEL[reason.category]}:
            </Typography>{' '}
            <Typography variant="caption" sx={{ color: 'inherit' }}>
              {reason.text}
            </Typography>
          </li>
        ))}
      </Box>
    </Alert>
  );
}
