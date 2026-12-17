# ADR-002: CyberSentinelAI Branding with Crystalline Design System

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

The repository includes `bv-redesign/`, which defines the **Crystalline** visual design system (palette, glass cards, typography pairing, 256px sidebar + 64px sticky glass topbar, WCAG 2.1 AA contrast-verified light/dark tokens, inline Tabler SVGs, and Material UI theme options).

However, `bv-redesign/` also ships Bureau Veritas logo files (`bureauveritas_logo_light.png`, `bureauveritas_logo_dark.png`), a strict logo policy (`bv-redesign/assets/LOGO-USAGE.md`), and `"© Bureau Veritas"` footer templates. CyberSentinelAI is an independent security assessment application and should not display Bureau Veritas trademarks, logos, or copyright notices.

## Decision

Adopt the **Crystalline design system (`react-mui` track)** as CyberSentinelAI's sole UI visual system while applying **CyberSentinelAI-native branding**:

1. **Retain Crystalline Visual System In Full:** Use `bv-redesign/assets/crystallineMuiTheme.js` (with TypeScript module augmentation), the Crystalline palette (`#000261` / `#8b8eff` brand navy/indigo, `#007580` / `#00c4d6` teal eyebrows, `#fcf9f8` / `#111118` backgrounds), glass cards with `@supports not` opaque fallbacks, negative-tracked headings paired with positive-tracked uppercase micro-labels, 256px `Drawer` + 64px sticky `Box` header, severity/status `<Chip data-tint="..." />` badges, and zero external CSS frameworks, webfonts, or icon packages.
2. **Exclude Bureau Veritas Brand Assets:** Do **not** copy or render `bureauveritas_logo_light.png`, `bureauveritas_logo_dark.png`, Bureau Veritas trademarks, or `"© Bureau Veritas"` footer text anywhere in CyberSentinelAI.
3. **CyberSentinelAI Brand Identity:** Render a CyberSentinelAI brand tile (custom inline SVG emblem following the Crystalline 24×24 Tabler outline contract + `"CyberSentinelAI"` title and security-focused subtitle/footer) inside the Crystalline sidebar brand slot.
4. **Preserve `bv-redesign/` Unmodified:** Keep `bv-redesign/` untouched in the workspace as the read-only design reference and verification toolkit (`contrast_check.py`, `audit_frontend.py`, `gotchas.md`).

## Alternatives Considered

- **Display Bureau Veritas Logos and Copyright Footer:** Rejected because CyberSentinelAI does not carry Bureau Veritas corporate branding, and `bv-redesign/assets/LOGO-USAGE.md` forbids co-branded lockups or unauthorized mark adaptation.
- **Create a Custom Generic Dark Security Dashboard (e.g., Tailwind + custom palette):** Rejected because `AGENTS.md` and task directives designate the Crystalline design system as the visual source of truth and prohibit introducing competing styling frameworks.

## Consequences

- **Positive:** Immediate access to a cohesive, desktop-first, WCAG 2.1 AA-verified light/dark design system with built-in severity badges (`critical`, `high`, `medium`, `low`, `minimal`) and zero trademark conflicts.
- **Negative:** Requires creating a clean CyberSentinelAI inline SVG emblem conforming to the Tabler outline contract and ensuring any future token extensions are added to both `:root` and `[data-theme="dark"]` and verified with `bv-redesign/scripts/contrast_check.py`.
