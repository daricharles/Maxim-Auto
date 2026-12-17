import { Chip } from '@mui/material';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';

export interface StatusBadgeProps {
  label: string;
  tint: CrystallineTint;
  size?: 'small' | 'medium';
}

/**
 * Accessible Crystalline badge/chip using `data-tint` (MUI 7 compatible).
 * Always renders explicit text so color is never the sole status indicator.
 */
export function StatusBadge({ label, tint, size = 'medium' }: StatusBadgeProps) {
  return <Chip data-tint={tint} label={label} size={size} />;
}
