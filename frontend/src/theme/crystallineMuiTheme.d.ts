import type { SxProps, Theme, ThemeOptions } from '@mui/material/styles';

export type ThemeMode = 'light' | 'dark';

export type BadgeTint =
  | 'mint'
  | 'amber'
  | 'slate'
  | 'locked'
  | 'red'
  | 'indigo'
  | 'purple';

export type SeverityTint = 'critical' | 'high' | 'medium' | 'low' | 'minimal';

export type CrystallineTint = BadgeTint | SeverityTint;

export type CrystallineColorTokens = Record<string, string>;

export interface CrystallineTokenCollection {
  light: CrystallineColorTokens;
  dark: CrystallineColorTokens;
  space: Record<1 | 2 | 3 | 4 | 5 | 6, number>;
  radius: {
    base: number;
    card: number;
    badge: number;
    chip: number;
  };
  font: {
    family: string;
    mono: string;
  };
}

export interface TokenPatches {
  light?: Record<string, string>;
  dark?: Record<string, string>;
}

export interface CrystallineThemeOptionsParams {
  mode?: ThemeMode;
  tokens?: Record<string, string> | TokenPatches;
  emitCssVariables?: boolean;
  glassCards?: boolean;
}

export interface ThemeCookieOptions {
  cookie?: string;
  event?: string;
}

export const crystallineTokens: CrystallineTokenCollection;
export const BADGE_TINTS: readonly BadgeTint[];
export const SEVERITY_TINTS: readonly SeverityTint[];
export const THEME_COOKIE: string;
export const THEME_CHANGE_EVENT: string;

export function cssVar(name: string): string;
export function token(mode: ThemeMode, name: string): string | undefined;
export function crystallineCssVarsObject(
  patches?: TokenPatches,
): Record<string, Record<string, string>>;
export function crystallineCssVarsText(patches?: TokenPatches): string;
export function crystallineThemeOptions(opts?: CrystallineThemeOptionsParams): ThemeOptions;

export const crystallineSx: {
  eyebrow: (mode?: ThemeMode) => SxProps<Theme>;
  microLabel: (mode?: ThemeMode) => SxProps<Theme>;
  glassCard: (mode?: ThemeMode) => SxProps<Theme>;
  focusRing: (mode?: ThemeMode) => SxProps<Theme>;
  badge: (tint: CrystallineTint, mode?: ThemeMode) => SxProps<Theme>;
};

export function readThemeCookie(opts?: Pick<ThemeCookieOptions, 'cookie'>): string | null;
export function resolveInitialMode(opts?: Pick<ThemeCookieOptions, 'cookie'>): ThemeMode;
export function applyThemeMode(mode: ThemeMode, opts?: ThemeCookieOptions): ThemeMode;
export function themeInitSnippet(
  opts?: TokenPatches & Pick<ThemeCookieOptions, 'cookie'>,
): string;
