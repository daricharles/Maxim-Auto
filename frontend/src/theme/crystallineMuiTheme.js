/* Bureau Veritas — Crystalline Design System
 * Material UI theme options.
 *
 * A plain ES module with ZERO imports. Every tint MUI's alpha() or darken()
 * would derive already exists as a token, so nothing here needs @mui/material:
 * the test suite runs without node_modules, and a server-rendered project can
 * import this file to emit its CSS custom properties.
 *
 * The values below mirror tokens.css one for one, with var() aliases
 * resolved per theme -- MUI's alpha() and getContrastRatio() cannot parse a
 * var() string, so this side carries values where the CSS carries references.
 * tests/bv-redesign/run_tests.mjs diffs the two and fails on any drift — edit
 * tokens.css and re-run it, never edit only one side.
 *
 * This module exports theme OPTIONS, not a theme. The application calls
 * createTheme, which is also how it merges its own options on top:
 *
 *   const theme = useMemo(
 *     () => createTheme(crystallineThemeOptions({ mode }), appOptions),
 *     [mode],
 *   );
 *
 * See reference/mui-theme.md for the merge shapes and the MUI 7 caveats.
 */

/* Keys are CSS custom-property names minus the leading `--`, so
 * crystallineTokens.light['color-brand'] and var(--color-brand) are greppably
 * the same thing across both tracks. */
export const crystallineTokens = {
  light: {
    'color-bg': '#fcf9f8',
    'color-surface': '#f8fafc',
    'color-surface-glass': 'rgba(255, 255, 255, 0.8)',
    'color-surface-hover': 'rgba(238, 242, 255, 0.3)',
    'color-surface-active': 'rgba(238, 242, 255, 0.5)',
    'color-surface-subtle': 'rgba(248, 250, 252, 0.5)',
    'color-card': 'rgba(255, 255, 255, 0.8)',
    'color-card-border': 'rgba(255, 255, 255, 0.3)',
    'color-card-opaque': '#ffffff',
    'color-border': '#e2e8f0',
    'color-border-subtle': '#f1f5f9',
    'color-border-input': 'transparent',
    'color-text': '#1b1c1c',
    'color-text-heading': '#1e1b4b',
    'color-text-secondary': '#454654',
    'color-text-muted': '#64748b',
    'color-text-faint': '#657288',
    'color-text-placeholder': '#5f6a7e',
    'color-brand': '#000261',
    'color-brand-dark': '#312e81',
    'color-brand-indigo': '#4f46e5',
    'color-brand-active': '#4338ca',
    'color-brand-teal': '#007580',
    'color-link': '#4f46e5',
    'color-input-bg': '#f0eded',
    'color-input-bg-alt': '#f1f5f9',
    'color-btn-cancel-bg': '#eae7e7',
    'color-btn-cancel-text': '#454654',
    'color-btn-cancel-hover': '#ddd',
    'color-btn-secondary-hover': '#f8fafc',
    'color-btn-primary-bg': '#000261',
    'color-btn-primary-hover': '#4f46e5',
    'color-btn-primary-text': '#ffffff',
    'color-danger': '#dc2626',
    'color-danger-hover': '#b91c1c',
    'color-on-danger': '#ffffff',
    'color-btn-success-bg': '#047857',
    'color-btn-success-hover': '#065f46',
    'color-btn-success-text': '#ffffff',
    'color-user-bg': '#e2e8f0',
    'color-tooltip-bg': '#1e1b4b',
    'color-tooltip-text': '#ffffff',
    'color-backdrop': 'rgba(15, 15, 26, 0.5)',
    'color-shadow': 'rgba(0, 2, 97, 0.05)',
    'color-shadow-md': 'rgba(0, 2, 97, 0.1)',
    'color-shadow-lg': 'rgba(0, 2, 97, 0.15)',
    'color-shadow-btn': 'rgba(0, 2, 97, 0.2)',
    'color-alert-shadow': 'rgba(0, 0, 0, 0.15)',
    'color-focus-ring': 'rgba(79, 70, 229, 0.2)',
    'color-focus-ring-lg': 'rgba(79, 70, 229, 0.1)',
    'color-standalone-blob1': 'rgba(0, 163, 178, 0.05)',
    'color-standalone-blob2': 'rgba(0, 2, 97, 0.05)',
    'color-login-bar': 'linear-gradient(90deg, #000261, #007580, #000261)',
    'color-login-bar-accent': '#000261',
    'color-confirm-icon-bg': '#fef3c7',
    'color-confirm-icon': '#b45309',
    'color-error-page-icon': '#c7d2fe',
    'color-badge-mint-bg': '#d1fae5',
    'color-badge-mint-text': '#065f46',
    'color-badge-amber-bg': '#fef3c7',
    'color-badge-amber-text': '#92400e',
    'color-badge-slate-bg': '#e2e8f0',
    'color-badge-slate-text': '#475569',
    'color-badge-locked-bg': '#fffbeb',
    'color-badge-locked-text': '#b45309',
    'color-badge-red-bg': '#fee2e2',
    'color-badge-red-text': '#991b1b',
    'color-badge-indigo-bg': '#e0e7ff',
    'color-badge-indigo-text': '#3730a3',
    'color-badge-purple-bg': '#f3e8ff',
    'color-badge-purple-text': '#6b21a8',
    'color-sev-critical-bg': '#f3e8ff',
    'color-sev-critical-text': '#6b21a8',
    'color-sev-high-bg': '#fee2e2',
    'color-sev-high-text': '#991b1b',
    'color-sev-medium-bg': '#fef3c7',
    'color-sev-medium-text': '#92400e',
    'color-sev-low-bg': '#ecfccb',
    'color-sev-low-text': '#3f6212',
    'color-sev-minimal-bg': '#cffafe',
    'color-sev-minimal-text': '#155e75',
    'color-error-bg': '#fef2f2',
    'color-error-border': '#fecaca',
    'color-error-text': '#c81e1e',
    'color-error-text-dark': '#991b1b',
    'color-info-bg': '#eff6ff',
    'color-info-text': '#1e40af',
    'color-info-border': '#bfdbfe',
    'color-success-bg': '#d1fae5',
    'color-success-text': '#065f46',
    'color-success-border': '#a7f3d0',
    'color-success-icon': '#059669',
    'color-warning-bg': '#fffbeb',
    'color-warning-text': '#b45309',
    'color-warning-border': '#fde68a',
    'color-bar-bg': '#e2e8f0',
    'color-bar-green': '#047857',
    'color-bar-amber': '#b45309',
    'color-bar-red': '#ba1a1a',
    'color-bar-green-text': '#047857',
    'color-bar-amber-text': '#b45309',
    'color-bar-red-text': '#ba1a1a',
  },
  dark: {
    'color-bg': '#111118',
    'color-surface': '#16161f',
    'color-surface-glass': 'rgba(28, 28, 39, 0.9)',
    'color-surface-hover': 'rgba(99, 102, 241, 0.08)',
    'color-surface-active': 'rgba(99, 102, 241, 0.12)',
    'color-surface-subtle': 'rgba(34, 34, 46, 0.5)',
    'color-card': 'rgba(28, 28, 39, 0.85)',
    'color-card-border': 'rgba(45, 45, 61, 0.5)',
    'color-card-opaque': '#1c1c27',
    'color-border': '#2d2d3d',
    'color-border-subtle': '#22222e',
    'color-border-input': '#2d2d3d',
    'color-text': '#e2e4ea',
    'color-text-heading': '#e2e4ea',
    'color-text-secondary': '#a0a3b5',
    'color-text-muted': '#8b90a8',
    'color-text-faint': '#8288a8',
    'color-text-placeholder': '#8b90a8',
    'color-brand': '#8b8eff',
    'color-brand-dark': '#a5a3f0',
    'color-brand-indigo': '#6c63ff',
    'color-brand-active': '#6c63ff',
    'color-brand-teal': '#00c4d6',
    'color-link': '#8b8eff',
    'color-input-bg': '#22222e',
    'color-input-bg-alt': '#22222e',
    'color-btn-cancel-bg': '#2d2d3d',
    'color-btn-cancel-text': '#a0a3b5',
    'color-btn-cancel-hover': '#383850',
    'color-btn-secondary-hover': '#1c1c27',
    'color-btn-primary-bg': '#5b52e8',
    'color-btn-primary-hover': '#4f46e5',
    'color-btn-primary-text': '#ffffff',
    'color-danger': '#dc2626',
    'color-danger-hover': '#b91c1c',
    'color-on-danger': '#ffffff',
    'color-btn-success-bg': '#34d399',
    'color-btn-success-hover': '#6ee7b7',
    'color-btn-success-text': '#062e22',
    'color-user-bg': '#2d2d3d',
    'color-tooltip-bg': '#2d2d3d',
    'color-tooltip-text': '#e2e4ea',
    'color-backdrop': 'rgba(0, 0, 0, 0.6)',
    'color-shadow': 'rgba(0, 0, 0, 0.2)',
    'color-shadow-md': 'rgba(0, 0, 0, 0.3)',
    'color-shadow-lg': 'rgba(0, 0, 0, 0.4)',
    'color-shadow-btn': 'rgba(0, 0, 0, 0.4)',
    'color-alert-shadow': 'rgba(0, 0, 0, 0.4)',
    'color-focus-ring': 'rgba(108, 99, 255, 0.3)',
    'color-focus-ring-lg': 'rgba(108, 99, 255, 0.15)',
    'color-standalone-blob1': 'rgba(0, 196, 214, 0.05)',
    'color-standalone-blob2': 'rgba(139, 142, 255, 0.05)',
    'color-login-bar': 'linear-gradient(90deg, #8b8eff, #00c4d6, #8b8eff)',
    'color-login-bar-accent': '#8b8eff',
    'color-confirm-icon-bg': 'rgba(217, 119, 6, 0.15)',
    'color-confirm-icon': '#fbbf24',
    'color-error-page-icon': '#3730a3',
    'color-badge-mint-bg': 'rgba(6, 95, 70, 0.2)',
    'color-badge-mint-text': '#6ee7b7',
    'color-badge-amber-bg': 'rgba(146, 64, 14, 0.2)',
    'color-badge-amber-text': '#fcd34d',
    'color-badge-slate-bg': 'rgba(71, 85, 105, 0.2)',
    'color-badge-slate-text': '#94a3b8',
    'color-badge-locked-bg': 'rgba(180, 83, 9, 0.15)',
    'color-badge-locked-text': '#fbbf24',
    'color-badge-red-bg': 'rgba(153, 27, 27, 0.2)',
    'color-badge-red-text': '#fca5a5',
    'color-badge-indigo-bg': 'rgba(55, 48, 163, 0.3)',
    'color-badge-indigo-text': '#a5b4fc',
    'color-badge-purple-bg': 'rgba(107, 33, 168, 0.25)',
    'color-badge-purple-text': '#d8b4fe',
    'color-sev-critical-bg': 'rgba(107, 33, 168, 0.25)',
    'color-sev-critical-text': '#d8b4fe',
    'color-sev-high-bg': 'rgba(153, 27, 27, 0.2)',
    'color-sev-high-text': '#fca5a5',
    'color-sev-medium-bg': 'rgba(146, 64, 14, 0.2)',
    'color-sev-medium-text': '#fcd34d',
    'color-sev-low-bg': 'rgba(63, 98, 18, 0.25)',
    'color-sev-low-text': '#bef264',
    'color-sev-minimal-bg': 'rgba(21, 94, 117, 0.25)',
    'color-sev-minimal-text': '#67e8f9',
    'color-error-bg': 'rgba(220, 38, 38, 0.1)',
    'color-error-border': 'rgba(220, 38, 38, 0.25)',
    'color-error-text': '#f87171',
    'color-error-text-dark': '#fca5a5',
    'color-info-bg': 'rgba(30, 64, 175, 0.1)',
    'color-info-text': '#93c5fd',
    'color-info-border': 'rgba(30, 64, 175, 0.25)',
    'color-success-bg': 'rgba(5, 150, 105, 0.15)',
    'color-success-text': '#6ee7b7',
    'color-success-border': 'rgba(5, 150, 105, 0.3)',
    'color-success-icon': '#34d399',
    'color-warning-bg': 'rgba(180, 83, 9, 0.15)',
    'color-warning-text': '#fbbf24',
    'color-warning-border': 'rgba(180, 83, 9, 0.3)',
    'color-bar-bg': '#2d2d3d',
    'color-bar-green': '#10b981',
    'color-bar-amber': '#f59e0b',
    'color-bar-red': '#f87171',
    'color-bar-green-text': '#34d399',
    'color-bar-amber-text': '#fbbf24',
    'color-bar-red-text': '#f87171',
  },
  /* mode independent */
  space: { 1: 4, 2: 8, 3: 12, 4: 16, 5: 24, 6: 32 },
  radius: { base: 4, card: 8, badge: 2, chip: 12 },
  font: {
    family: 'Arial, Helvetica, sans-serif',
    mono: 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace',
  },
};

/* A var() string, for anything MUI does not own. A third-party widget styled
 * with these follows [data-theme] with no re-render, which matters because
 * islands are often mounted by their own createRoot with no shared provider.
 * Never pass one to MUI itself: alpha() and getContrastRatio() cannot parse it. */
export const cssVar = (name) => `var(--${name})`;

export const token = (mode, name) => crystallineTokens[mode][name];

/* ------------------------------------------------------------------ CSS vars */

/* Derived from crystallineTokens.space / radius / font, so the scale has one
 * JS source; tests/bv-redesign/run_tests.mjs diffs it against tokens.css. */
const SCALE_VARS = {
  ...Object.fromEntries(Object.entries(crystallineTokens.space)
    .map(([step, px]) => [`--space-${step}`, `${px}px`])),
  ...Object.fromEntries(Object.entries(crystallineTokens.radius)
    .map(([name, px]) => [name === 'base' ? '--radius' : `--radius-${name}`, `${px}px`])),
  '--font-sans': crystallineTokens.font.family,
  '--font-mono': crystallineTokens.font.mono,
};

const varsFor = (mode, patch = {}) => {
  const block = { colorScheme: mode };
  Object.entries({ ...crystallineTokens[mode], ...patch }).forEach(([key, value]) => {
    block[`--${key}`] = value;
  });
  return block;
};

/* The :root and [data-theme="dark"] blocks, as an sx-shaped object. Emitted
 * from MuiCssBaseline by default so plain CSS in a React application reads the
 * same palette MUI does. Emit them from exactly ONE place: a static tokens.css
 * link AND this block means two sources of truth, and the later injection wins.
 *
 * Takes one token patch per mode, the same shape themeInitSnippet takes:
 * crystallineCssVarsObject({ light: lightPatch, dark: darkPatch }). */
export const crystallineCssVarsObject = ({ light = {}, dark = {} } = {}) => ({
  ':root': { ...varsFor('light', light), ...SCALE_VARS },
  '[data-theme="dark"]': varsFor('dark', dark),
});

/* The same thing as CSS text, for a project that wants to write tokens.css from
 * this module rather than ship a second copy. */
export const crystallineCssVarsText = ({ light = {}, dark = {} } = {}) => {
  const render = (selector, block) =>
    `${selector} {\n` +
    Object.entries(block)
      .map(([key, value]) =>
        key === 'colorScheme' ? `  color-scheme: ${value};` : `  ${key}: ${value};`)
      .join('\n') +
    '\n}';
  return [
    render(':root', { ...varsFor('light', light), ...SCALE_VARS }),
    render('[data-theme="dark"]', varsFor('dark', dark)),
  ].join('\n\n');
};

/* ---------------------------------------------------------------- typography */

/* The signature pair: headings carry negative tracking, micro-labels carry
 * heavy positive tracking. Exported as sx fragments for the places a typography
 * variant cannot reach (a TableCell, a ListSubheader, a FormLabel).
 *
 * Every length in a fragment that also reaches sx is a px STRING. sx multiplies
 * a bare number on a spacing key (margin, padding, gap) by theme.spacing and on
 * borderRadius by shape.borderRadius, so `gap: 6` renders 48px there while the
 * same object in styleOverrides renders 6px. A string means the same everywhere. */
const eyebrowSx = (t) => ({
  display: 'block',
  fontSize: 10,
  fontWeight: 700,
  lineHeight: 1.4,
  letterSpacing: '3px',
  textTransform: 'uppercase',
  color: t['color-brand-teal'],
  marginBottom: '4px',
});

const microLabelSx = (t) => ({
  display: 'block',
  fontSize: 11,
  fontWeight: 700,
  lineHeight: 1.4,
  letterSpacing: '2.2px',
  textTransform: 'uppercase',
  color: t['color-text'],
});

const typographyOptions = (t) => ({
  fontFamily: crystallineTokens.font.family,
  /* rebases MUI's rem arithmetic; without it every unstyled component drifts
   * back to a 16px scale and the 14px body reads as an exception */
  fontSize: 14,
  htmlFontSize: 16,
  h1: { fontSize: 30, fontWeight: 900, letterSpacing: '-0.75px', lineHeight: 1.2, color: t['color-brand'] },
  h2: { fontSize: 26, fontWeight: 900, letterSpacing: '-0.7px', lineHeight: 1.2, color: t['color-text-heading'] },
  h3: { fontSize: 22, fontWeight: 800, letterSpacing: '-0.6px', lineHeight: 1.25, color: t['color-text-heading'] },
  h4: { fontSize: 20, fontWeight: 700, letterSpacing: '-0.5px', lineHeight: 1.3, color: t['color-text-heading'] },
  h5: { fontSize: 18, fontWeight: 700, letterSpacing: '-0.45px', lineHeight: 1.3, color: t['color-text-heading'] },
  h6: { fontSize: 16, fontWeight: 700, lineHeight: 1.4, color: t['color-text-heading'] },
  subtitle1: { fontSize: 13, color: t['color-text-muted'] },
  subtitle2: { fontSize: 13, fontWeight: 600, color: t['color-text-secondary'] },
  body1: { fontSize: 14, lineHeight: 1.5, color: t['color-text'] },
  body2: { fontSize: 13, lineHeight: 1.5, color: t['color-text-secondary'] },
  caption: { fontSize: 12, color: t['color-text-muted'] },
  button: { fontSize: 14, fontWeight: 600, textTransform: 'none' },
  /* overline is repurposed as the 11px micro-label; eyebrow is a custom variant,
   * which plain JS allows without any module augmentation */
  overline: microLabelSx(t),
  eyebrow: eyebrowSx(t),
});

/* ------------------------------------------------------------------- palette */

/* The topbar. 12px of blur, not 6px: the shell reads through it at a distance
 * the cards do not. */
const headerPalette = (t) => ({
  background: t['color-surface-glass'],
  backgroundOpaque: t['color-surface'],
  text: t['color-brand'],
  border: t['color-border'],
  blur: 'blur(12px)',
  height: 64,
});

const sidebarPalette = (t) => ({
  background: t['color-surface'],
  app: t['color-brand'],
  page: t['color-brand-active'],
  pageColor: t['color-btn-primary-text'],
  activeBackground: t['color-surface-active'],
  hoverBackground: t['color-surface-hover'],
  textActive: t['color-brand-dark'],
  textInactive: t['color-text-muted'],
  textSection: t['color-text-faint'],
  textSectionInactive: t['color-text-faint'],
  divider: t['color-border'],
  iconActive: t['color-brand-dark'],
  iconInactive: t['color-text-muted'],
  chevronOpen: t['color-text-muted'],
  chevronClosed: t['color-text-faint'],
  scrollbarThumb: t['color-text-faint'],
  width: 256,
});

export const BADGE_TINTS = ['mint', 'amber', 'slate', 'locked', 'red', 'indigo', 'purple'];
export const SEVERITY_TINTS = ['critical', 'high', 'medium', 'low', 'minimal'];

/* ---------------------------------------------------------------- components */

const R = crystallineTokens.radius;

const glassCardSx = (t, glass) => ({
  backgroundColor: t['color-card'],
  backgroundImage: 'none',
  border: `1px solid ${t['color-card-border']}`,
  borderRadius: `${R.card}px`,
  boxShadow: `0 25px 50px -12px ${t['color-shadow']}`,
  display: 'flex',
  flexDirection: 'column',
  position: 'relative',
  ...(glass
    ? {
        backdropFilter: 'blur(6px)',
        WebkitBackdropFilter: 'blur(6px)',
        '@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))': {
          backgroundColor: t['color-card-opaque'],
        },
      }
    : { backgroundColor: t['color-card-opaque'] }),
});

/* The one universal focus ring. Every focusable surface in the system uses
 * exactly this; a second focus treatment anywhere is a bug. */
const focusRingSx = (t) => ({
  borderColor: t['color-brand-indigo'],
  boxShadow: `0 0 0 3px ${t['color-focus-ring']}`,
});

const badgeSx = (t) => (tint) => ({
  display: 'inline-flex',
  alignItems: 'center',
  gap: '6px',
  height: 'auto',
  padding: '2px 8px',
  borderRadius: `${R.badge}px`,
  fontSize: 10,
  fontWeight: 700,
  lineHeight: 1.6,
  letterSpacing: '1px',
  textTransform: 'uppercase',
  backgroundColor: t[`color-badge-${tint}-bg`] || t[`color-sev-${tint}-bg`],
  color: t[`color-badge-${tint}-text`] || t[`color-sev-${tint}-text`],
});

const componentOptions = (t, { emitCssVariables, glassCards, patches }) => ({
  MuiCssBaseline: {
    styleOverrides: {
      ...(emitCssVariables ? crystallineCssVarsObject(patches) : {}),
      html: { scrollbarGutter: 'stable' },
      body: {
        backgroundColor: t['color-bg'],
        color: t['color-text'],
        fontFamily: crystallineTokens.font.family,
        fontSize: 14,
        lineHeight: 1.5,
        margin: 0,
      },
      /* no webfont anywhere in the system, and every native control inherits
       * the family rather than falling back to the UA's */
      'button, input, select, textarea': { fontFamily: 'inherit' },
      a: { color: t['color-link'], textDecoration: 'none' },
      'a:hover': { textDecoration: 'underline' },
      code: { fontFamily: crystallineTokens.font.mono },
    },
  },

  MuiCard: {
    defaultProps: { elevation: 0 },
    styleOverrides: { root: glassCardSx(t, glassCards) },
  },

  /* Paper stays opaque on purpose. It backs Dialog, Menu, Popover and
   * Autocomplete, and a blurred ancestor creates a stacking context that traps
   * position:fixed descendants — the same trap .card:has(.modal.show) works
   * around in the CSS track. Glass belongs on Card, never here. */
  MuiPaper: {
    styleOverrides: {
      root: { backgroundImage: 'none', backgroundColor: t['color-card-opaque'] },
      rounded: { borderRadius: R.card },
    },
  },

  MuiCardHeader: {
    /* slotProps, not the titleTypographyProps / subheaderTypographyProps pair
     * MUI 7 deprecates. Needs @mui/material >= 6.4; see reference/mui-theme.md
     * for what that does to a per-instance titleTypographyProps. */
    defaultProps: {
      slotProps: {
        title: { variant: 'h5' },
        subheader: { variant: 'subtitle1' },
      },
    },
    styleOverrides: {
      root: { padding: '20px 24px', borderBottom: `1px solid ${t['color-border-subtle']}` },
    },
  },
  MuiCardContent: { styleOverrides: { root: { padding: 24, '&:last-child': { paddingBottom: 24 } } } },
  MuiCardActions: { styleOverrides: { root: { padding: '16px 24px', gap: 8 } } },

  MuiButton: {
    defaultProps: { variant: 'contained', disableElevation: true },
    styleOverrides: {
      root: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: 8,
        padding: '8px 16px',
        borderRadius: R.base,
        fontSize: 14,
        fontWeight: 600,
        lineHeight: 1.4,
        textTransform: 'none',
        whiteSpace: 'nowrap',
        border: '1px solid transparent',
        transition: 'all 0.15s ease',
        '& svg': { width: 18, height: 18 },
        '&.Mui-disabled': { opacity: 0.5, pointerEvents: 'none' },
      },
      contained: {
        backgroundColor: t['color-btn-cancel-bg'],
        color: t['color-btn-cancel-text'],
        boxShadow: 'none',
        '&:hover': { backgroundColor: t['color-btn-cancel-hover'], boxShadow: 'none' },
      },
      containedPrimary: {
        backgroundColor: t['color-btn-primary-bg'],
        color: t['color-btn-primary-text'],
        fontWeight: 700,
        boxShadow: `0 10px 15px -3px ${t['color-shadow-md']}, 0 4px 6px -4px ${t['color-shadow-md']}`,
        '&:hover': {
          backgroundColor: t['color-btn-primary-hover'],
          boxShadow: `0 20px 25px -5px ${t['color-shadow-lg']}, 0 8px 10px -6px ${t['color-shadow-lg']}`,
        },
        '&.Mui-disabled': {
          backgroundColor: t['color-btn-primary-bg'],
          color: t['color-btn-primary-text'],
          opacity: 0.5,
        },
      },
      containedError: {
        backgroundColor: t['color-danger'],
        color: t['color-on-danger'],
        '&:hover': { backgroundColor: t['color-danger-hover'] },
      },
      /* the dark theme's success fill is a light mint: the label darkens with
       * the theme rather than the fill losing its semantic hue */
      containedSuccess: {
        backgroundColor: t['color-btn-success-bg'],
        color: t['color-btn-success-text'],
        '&:hover': { backgroundColor: t['color-btn-success-hover'] },
      },
      outlined: {
        backgroundColor: 'transparent',
        color: t['color-brand-dark'],
        borderColor: t['color-border'],
        '&:hover': {
          backgroundColor: t['color-btn-secondary-hover'],
          borderColor: t['color-text-faint'],
        },
      },
      text: { color: t['color-link'] },
    },
    variants: [
      {
        props: { size: 'small' },
        style: {
          padding: '6px 12px',
          fontSize: 11,
          fontWeight: 700,
          letterSpacing: '1px',
          textTransform: 'uppercase',
          '& svg': { width: 14, height: 14 },
        },
      },
    ],
  },

  MuiIconButton: {
    styleOverrides: {
      root: {
        borderRadius: R.card,
        color: t['color-text-muted'],
        transition: 'all 0.15s ease',
        '&:hover': { backgroundColor: t['color-surface-hover'], color: t['color-brand-dark'] },
        '&.Mui-focusVisible': focusRingSx(t),
      },
    },
  },

  MuiOutlinedInput: {
    styleOverrides: {
      root: {
        backgroundColor: t['color-input-bg'],
        borderRadius: R.base,
        transition: 'border-color 0.15s ease, box-shadow 0.15s ease',
        '& .MuiOutlinedInput-notchedOutline': {
          borderColor: t['color-border-input'],
          borderWidth: 1,
          /* labels sit above the field, so there is no notch to cut */
          '& legend': { display: 'none' },
        },
        '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: t['color-border-input'] },
        '&.Mui-focused': {
          boxShadow: `0 0 0 3px ${t['color-focus-ring']}`,
          '& .MuiOutlinedInput-notchedOutline': {
            borderColor: t['color-brand-indigo'],
            /* MUI thickens the outline to 2 on focus; the system does not */
            borderWidth: 1,
          },
        },
        '&.Mui-error.Mui-focused': { boxShadow: `0 0 0 3px ${t['color-error-border']}` },
        '&.Mui-disabled': { opacity: 0.6 },
      },
      input: {
        padding: '10px 14px',
        fontSize: 15,
        color: t['color-text'],
        '&::placeholder': { color: t['color-text-placeholder'], opacity: 1 },
      },
    },
  },

  /* the micro-label above the field, never a floating label */
  MuiInputLabel: {
    defaultProps: { shrink: true },
    styleOverrides: {
      root: {
        ...microLabelSx(t),
        position: 'static',
        transform: 'none',
        marginBottom: 8,
        '&.Mui-focused': { color: t['color-text'] },
      },
    },
  },
  MuiFormLabel: { styleOverrides: { root: microLabelSx(t) } },
  MuiFormHelperText: {
    styleOverrides: { root: { marginLeft: 0, fontSize: 12, color: t['color-text-muted'] } },
  },
  MuiTextField: { defaultProps: { variant: 'outlined', fullWidth: true } },

  /* MUI 7 validates unknown palette colours, so the tints key on a data
   * attribute, which is always forwarded and never validated. crystallineSx
   * .badge(tint) is the escape hatch where an attribute cannot be set. */
  MuiChip: {
    styleOverrides: {
      root: {
        ...badgeSx(t)('slate'),
        '& .MuiChip-label': { padding: 0 },
      },
      sizeSmall: { padding: '1px 6px', fontSize: 9 },
    },
    variants: [...BADGE_TINTS, ...SEVERITY_TINTS].map((tint) => ({
      props: { 'data-tint': tint },
      style: badgeSx(t)(tint),
    })),
  },

  MuiTableHead: { styleOverrides: { root: { backgroundColor: t['color-surface-subtle'] } } },
  MuiTableCell: {
    styleOverrides: {
      head: {
        fontSize: 10,
        fontWeight: 700,
        letterSpacing: '2px',
        textTransform: 'uppercase',
        color: t['color-text-faint'],
        padding: '12px 24px',
        border: 'none',
      },
      body: {
        padding: '16px 24px',
        fontSize: 14,
        color: t['color-text-secondary'],
        borderTop: `1px solid ${t['color-border-subtle']}`,
        borderBottom: 'none',
      },
    },
  },
  MuiTableRow: {
    styleOverrides: {
      root: {
        transition: 'background 0.15s ease',
        '&:hover': { backgroundColor: t['color-surface-hover'] },
      },
    },
  },

  MuiAlert: {
    defaultProps: { variant: 'standard' },
    styleOverrides: {
      root: {
        padding: '12px 16px',
        borderRadius: R.card,
        fontSize: 14,
        alignItems: 'flex-start',
        gap: 10,
        border: '1px solid',
      },
      icon: { padding: 0, marginRight: 0, '& svg': { width: 20, height: 20 } },
      standardInfo: {
        backgroundColor: t['color-info-bg'],
        color: t['color-info-text'],
        borderColor: t['color-info-border'],
      },
      standardSuccess: {
        backgroundColor: t['color-success-bg'],
        color: t['color-success-text'],
        borderColor: t['color-success-border'],
        '& .MuiAlert-icon': { color: t['color-success-icon'] },
      },
      standardWarning: {
        backgroundColor: t['color-warning-bg'],
        color: t['color-warning-text'],
        borderColor: t['color-warning-border'],
      },
      standardError: {
        backgroundColor: t['color-error-bg'],
        color: t['color-error-text-dark'],
        borderColor: t['color-error-border'],
      },
    },
  },

  MuiDialog: {
    styleOverrides: {
      paper: ({ theme }) => ({
        backgroundColor: t['color-card-opaque'],
        border: `1px solid ${t['color-card-border']}`,
        borderRadius: R.card,
        boxShadow: `0 25px 50px -12px ${t['color-shadow-lg']}`,
        backgroundImage: 'none',
        /* a dialog must not lose its margins on a phone */
        [theme.breakpoints.down('md')]: {
          marginLeft: 8,
          marginRight: 8,
          maxWidth: 'calc(100% - 16px)',
        },
      }),
    },
  },
  /* `invisible` restates MUI's own rule: Menu, Select and Popover render an
   * invisible backdrop, and a root colour alone would outrank it and dim the
   * page behind every dropdown. */
  MuiBackdrop: {
    styleOverrides: {
      root: { backgroundColor: t['color-backdrop'] },
      invisible: { backgroundColor: 'transparent' },
    },
  },
  MuiDialogTitle: {
    styleOverrides: {
      root: {
        fontSize: 16,
        fontWeight: 700,
        color: t['color-text-heading'],
        padding: '16px 24px',
        borderBottom: `1px solid ${t['color-border-subtle']}`,
      },
    },
  },
  MuiDialogContent: { styleOverrides: { root: { padding: 24 } } },
  MuiDialogActions: {
    styleOverrides: {
      root: { padding: '16px 24px', gap: 8, borderTop: `1px solid ${t['color-border-subtle']}` },
    },
  },

  MuiMenu: {
    styleOverrides: {
      paper: {
        minWidth: 180,
        padding: '6px 0',
        backgroundColor: t['color-card-opaque'],
        border: `1px solid ${t['color-border']}`,
        borderRadius: R.card,
        boxShadow: `0 10px 30px -5px ${t['color-shadow-lg']}`,
      },
      list: { padding: 0 },
    },
  },
  MuiMenuItem: {
    styleOverrides: {
      root: {
        padding: '8px 16px',
        fontSize: 14,
        gap: 8,
        color: t['color-text-secondary'],
        '&:hover, &.Mui-focusVisible': {
          backgroundColor: t['color-surface-hover'],
          color: t['color-brand-dark'],
        },
        '&.Mui-selected': { backgroundColor: t['color-surface-active'] },
      },
    },
  },

  MuiTabs: {
    styleOverrides: {
      root: { minHeight: 40, borderBottom: `1px solid ${t['color-border']}` },
      indicator: { height: 2, backgroundColor: t['color-brand-indigo'] },
    },
  },
  MuiTab: {
    styleOverrides: {
      root: {
        minHeight: 40,
        padding: '8px 16px',
        fontSize: 13,
        fontWeight: 600,
        textTransform: 'none',
        color: t['color-text-muted'],
        '&:hover': { color: t['color-link'] },
        '&.Mui-selected': { color: t['color-link'] },
      },
    },
  },

  MuiListItemButton: {
    styleOverrides: {
      root: {
        padding: '14px 24px',
        fontSize: 14,
        color: t['color-text-secondary'],
        '&:hover': { backgroundColor: t['color-surface-hover'] },
        '&.Mui-selected': {
          backgroundColor: t['color-surface-active'],
          color: t['color-link'],
          boxShadow: `inset 3px 0 0 ${t['color-brand-active']}`,
        },
      },
    },
  },

  MuiTooltip: {
    styleOverrides: {
      tooltip: {
        backgroundColor: t['color-tooltip-bg'],
        /* not --color-card-opaque: that token is dark in dark mode, which put
           near-black text on the near-black tooltip chip */
        color: t['color-tooltip-text'],
        borderRadius: R.base,
        fontSize: 12,
        padding: '8px 12px',
        boxShadow: `0 10px 30px -5px ${t['color-shadow-lg']}`,
      },
      arrow: { color: t['color-tooltip-bg'] },
    },
  },
  MuiDivider: { styleOverrides: { root: { borderColor: t['color-border-subtle'] } } },
  MuiLinearProgress: {
    styleOverrides: {
      root: { height: 8, borderRadius: R.badge, backgroundColor: t['color-bar-bg'] },
      bar: { backgroundColor: t['color-bar-green'] },
    },
  },
  MuiAvatar: {
    styleOverrides: {
      root: {
        width: 32,
        height: 32,
        borderRadius: R.chip,
        backgroundColor: t['color-user-bg'],
        color: t['color-text-secondary'],
        fontSize: 13,
        fontWeight: 700,
      },
    },
  },
  MuiTypography: { defaultProps: { variantMapping: { eyebrow: 'div' } } },
});

/* --------------------------------------------------------------- the factory */

/**
 * Crystalline theme options.
 *
 * @param {object}  [opts]
 * @param {'light'|'dark'} [opts.mode='light']
 * @param {object}  [opts.tokens]   token patch, e.g. { 'color-brand': '#1A3E7D' };
 *                                  the whole palette and the emitted CSS
 *                                  variables re-derive from it. A flat patch
 *                                  is for `mode` only; { light, dark } patches
 *                                  each mode, and both emitted blocks.
 * @param {boolean} [opts.emitCssVariables=true]  emit :root / [data-theme] from
 *                                  CssBaseline. Pass false when a static
 *                                  tokens.css is already linked, or when
 *                                  CssBaseline is scoped — then use
 *                                  crystallineCssVarsObject() in GlobalStyles.
 * @param {boolean} [opts.glassCards=true]
 * @returns {object} ThemeOptions — NOT a Theme. The caller runs createTheme.
 */
export const crystallineThemeOptions = ({
  mode = 'light',
  tokens: patch = {},
  emitCssVariables = true,
  glassCards = true,
} = {}) => {
  /* a flat patch belongs to the mode being built; that mode's block is the only
   * one the page reads while it is active */
  const patches = ('light' in patch || 'dark' in patch)
    ? { light: patch.light || {}, dark: patch.dark || {} }
    : { [mode]: patch };
  const t = { ...crystallineTokens[mode], ...patches[mode] };
  return {
    palette: {
      mode,
      primary: {
        main: t['color-brand'],
        dark: t['color-brand-dark'],
        light: t['color-brand-indigo'],
        contrastText: t['color-btn-primary-text'],
      },
      secondary: { main: t['color-brand-teal'], contrastText: t['color-btn-primary-text'] },
      error: { main: t['color-danger'] },
      warning: { main: t['color-warning-text'] },
      info: { main: t['color-info-text'] },
      success: { main: t['color-btn-success-bg'] },
      background: { default: t['color-bg'], paper: t['color-card-opaque'] },
      text: {
        primary: t['color-text'],
        secondary: t['color-text-secondary'],
        disabled: t['color-text-faint'],
      },
      divider: t['color-border'],
      /* two slots MUI does not define; the shell reads them instead of
       * branching on palette.mode in every component */
      sidebar: sidebarPalette(t),
      header: headerPalette(t),
      /* the resolved token bag, for one-off sx without re-importing */
      crystalline: t,
    },
    shape: { borderRadius: crystallineTokens.radius.base },
    /* no `spacing` key on purpose: MUI's default 8px unit stays, so an
     * application's existing p: 2 and <Stack spacing={2}> keep their size */
    typography: typographyOptions(t),
    components: componentOptions(t, { emitCssVariables, glassCards, patches }),
  };
};

/* sx fragments for the places a variant or a slot cannot reach.
 *
 * The mode is read from <html data-theme> when it is not passed: these
 * fragments are used far from the mode state (a TableCell, a one-off Box), and
 * a hard 'light' default paints light glass and light badge tints into a dark
 * page with nothing to show why. Pass the mode explicitly where it is to hand. */
const modeFrom = (mode) => {
  if (mode === 'light' || mode === 'dark') return mode;
  if (typeof document !== 'undefined'
      && document.documentElement.dataset.theme === 'dark') return 'dark';
  return 'light';
};

export const crystallineSx = {
  eyebrow: (mode) => eyebrowSx(crystallineTokens[modeFrom(mode)]),
  microLabel: (mode) => microLabelSx(crystallineTokens[modeFrom(mode)]),
  glassCard: (mode) => glassCardSx(crystallineTokens[modeFrom(mode)], true),
  focusRing: (mode) => focusRingSx(crystallineTokens[modeFrom(mode)]),
  badge: (tint, mode) => badgeSx(crystallineTokens[modeFrom(mode)])(tint),
};

/* ---------------------------------------------------------------- dark mode */

/* These two strings are the only thing a project renames in this file: give the
 * cookie the application's own prefix so two apps on one host do not fight over
 * it, and namespace the event the same way. If the repository already has a
 * theme cookie, adopt that name instead of introducing a second one.
 *
 * They must match theme-init.js and theme-toggle.js wherever both tracks run
 * on one page; tests/bv-redesign/run_tests.mjs fails when the three disagree.
 * Every function below also takes { cookie, event } options defaulting to
 * these, for a project that vendors this file unedited. */
export const THEME_COOKIE = 'cybersentinel_theme';
export const THEME_CHANGE_EVENT = 'cybersentinel:themechange';

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const readThemeCookie = ({ cookie = THEME_COOKIE } = {}) => {
  if (typeof document === 'undefined') return null;
  const found = document.cookie.match(new RegExp(`(?:^|;\\s*)${escapeRegExp(cookie)}=(\\w+)`));
  return found ? found[1] : null;
};

/* cookie, then the OS preference, then light. Never localStorage: the theme has
 * to be readable by the server so the first rendered paint already agrees. */
export const resolveInitialMode = ({ cookie = THEME_COOKIE } = {}) => {
  const stored = readThemeCookie({ cookie });
  if (stored === 'dark' || stored === 'light') return stored;
  if (typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
};

/* The single source of truth is the attribute; React observes it rather than
 * owning it, so a toggle fired outside React still re-themes everything. */
export const applyThemeMode = (mode, { cookie = THEME_COOKIE, event = THEME_CHANGE_EVENT } = {}) => {
  const next = mode === 'dark' ? 'dark' : 'light';
  /* the two readers above guard the same way: a toggle reached during
     server-side rendering returns the mode instead of throwing */
  if (typeof document === 'undefined' || typeof window === 'undefined') return next;
  document.documentElement.dataset.theme = next;
  /* Secure only on https: an unconditional Secure flag is silently dropped on a
   * plain-http development server, and the theme stops persisting locally. */
  const secure = window.location.protocol === 'https:' ? ';Secure' : '';
  document.cookie = `${cookie}=${next};path=/;max-age=31536000;SameSite=Lax${secure}`;
  document.dispatchEvent(new CustomEvent(event, { detail: { theme: next } }));
  return next;
};

/* Paste into index.html inside <head>, BEFORE the module bundle. It must be
 * blocking: deferred or end-of-body and the page paints light first.
 *
 * This snippet paints both modes, so it takes one patch per mode -- the same
 * { light, dark } shape crystallineThemeOptions' `tokens` and
 * crystallineCssVarsObject accept: themeInitSnippet({ light: lightPatch,
 * dark: darkPatch }). Without them the
 * !important background here keeps painting the stock page colour over the
 * patched one.
 *
 * The accompanying <style> is not redundant. CssBaseline paints the body from
 * palette.background.default through a style element Emotion injects after this
 * one, so without it the first paint is the wrong colour even though the
 * attribute is already correct. */
export const themeInitSnippet = ({ light = {}, dark = {}, cookie = THEME_COOKIE } = {}) => `<style>
  html[data-theme='dark'], html[data-theme='dark'] body { background-color: ${dark['color-bg'] ?? crystallineTokens.dark['color-bg']} !important; }
  html[data-theme='light'], html[data-theme='light'] body { background-color: ${light['color-bg'] ?? crystallineTokens.light['color-bg']} !important; }
</style>
<script>
  (function () {
    var m = document.cookie.match(/(?:^|;\\s*)${escapeRegExp(cookie)}=(\\w+)/);
    var mode = m ? m[1]
      : (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = mode === 'dark' ? 'dark' : 'light';
  })();
</script>`;
