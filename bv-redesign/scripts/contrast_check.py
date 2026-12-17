#!/usr/bin/env python3
"""
WCAG 2.1 contrast check of a Crystalline token file, in every theme it defines.

Template of the bv-redesign skill. It reads a CSS file, resolves the design
tokens the way a browser would -- per theme, after inheritance, with var()
aliases followed and rgba() composited over the surface it actually sits on --
and reports the contrast ratio of every pair in reference/contrast-pairs.json.

Run it from the repository root:

    python3 <skill>/scripts/contrast_check.py static/css/tokens.css
    python3 .../contrast_check.py static/css/tokens.css --format json > contrast.json
    python3 .../contrast_check.py static/css/tokens.css --no-allow --strict

The report goes to stdout (it is the artifact); progress and warnings go to
stderr. With --format json, stdout is a single JSON document.

Exit codes
    0  no unwaived failure (and, under --strict, no WARN and no structural
       warning)
    1  at least one unwaived contrast failure; under --strict a WARN counts
    2  refusal: usage error, unreadable or non-UTF-8 file, parse error, a pair
       naming an undefined token (without --skip-unknown-pairs), or no pair
       evaluated at all in some theme
    3  --strict only: no contrast failure, but at least one structural warning
       (a colour with no dark counterpart, an ignored conditional block)

--skip-unknown-pairs skips, per theme, every pair whose foreground or any
background layer names a --token that theme does not define (or an alias whose
var() target is undefined and has no fallback). Any other pair error is still a
refusal. The skipped pairs are counted and named in the summary; they are not
structural warnings and do not change the exit code, unless every pair of a
theme was skipped -- then nothing was measured and the run exits 2.

This script only reads. It never writes to the file it checks.
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

# ----------------------------------------------------------------- PARAMETERS
# Ratio required for each kind of pair. WCAG 2.1 SC 1.4.3 and 1.4.11.
THRESHOLD_NORMAL = 4.5   # text below 18.66px/700 and below 24px
THRESHOLD_LARGE = 3.0    # >= 24px, or >= 18.66px at weight >= 700
THRESHOLD_UI = 3.0       # SC 1.4.11 non-text contrast
# A pass this close to its threshold is reported WARN: one token nudge away
# from failing.
WARN_MARGIN = 0.10
# ------------------------------------------------------------- END PARAMETERS

DEFAULT_PAIRS = "contrast-pairs.json"
DEFAULT_ALLOW = "contrast-allowlist.json"

# The 148 CSS named colours would be dead weight here; these are the ones that
# appear in hand-written token files. An unknown name is reported, not guessed.
NAMED_COLORS = {
    "white": (255, 255, 255, 1.0),
    "black": (0, 0, 0, 1.0),
    "transparent": (0, 0, 0, 0.0),
    "red": (255, 0, 0, 1.0),
    "silver": (192, 192, 192, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
}


class ParseRefusal(Exception):
    """Raised for anything that makes the token file unusable (exit 2)."""


class UnknownToken(ParseRefusal):
    """A pair names a token the theme does not define.

    The one refusal --skip-unknown-pairs downgrades to a skip: in an app's own
    stylesheet a missing token is a finding, whereas a malformed pair is a bug
    in the pair file and still refuses.
    """


# --------------------------------------------------------------------- CSS


def strip_comments(text):
    """Remove /* ... */ comments without being fooled by '*/' inside a url()."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            stop = n if end == -1 else end + 2
            # replay the comment's newlines so line numbers stay honest
            out.append("\n" * text.count("\n", i, stop))
            i = stop
            continue
        out.append(ch)
        i += 1
    return "".join(out)


CONDITIONAL_AT_RULE_RE = re.compile(r"@(media|supports|container)\b[^{]*\{", re.I)
TOKEN_DECL_RE = re.compile(r"--[\w-]+\s*:")


def strip_conditional_blocks(css):
    """Drop @media / @supports / @container blocks, and say what was dropped.

    A :root nested in a conditional at-rule is not a theme. The parser below is
    flat -- it cannot tell an at-rule's :root from the file's own -- so left in,
    the conditional declarations land on the light theme and OVERWRITE it: the
    light column is then measured against values that apply only under that
    condition, and every real light failure is reported as a pass.

    A prefers-color-scheme block is the common case and gets its own wording
    because it is usually the whole dark palette of a pre-migration file.
    """
    notes = []
    while True:
        found = CONDITIONAL_AT_RULE_RE.search(css)
        if not found:
            return css, sorted(set(notes))
        depth = 1
        index = found.end()
        while index < len(css) and depth:
            if css[index] == "{":
                depth += 1
            elif css[index] == "}":
                depth -= 1
            index += 1
        block = css[found.start():index]
        if TOKEN_DECL_RE.search(block):
            prelude = " ".join(block[:block.index("{")].split())
            if re.search(r"prefers-color-scheme", prelude, re.I):
                notes.append(
                    "a @media (prefers-color-scheme) block was ignored: it cannot be "
                    "attributed to a theme, and this file's themes are selected by "
                    "[data-theme]. Check the tokens it overrides by hand.")
            else:
                notes.append(
                    "a conditional at-rule declaring tokens was ignored: '%s'. Its "
                    "declarations apply only under that condition, so they are not "
                    "part of any theme. Check them by hand." % prelude)
        # keep the line numbering honest
        css = css[:found.start()] + "\n" * block.count("\n") + css[index:]



BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]*)\}", re.S)
DECL_RE = re.compile(r"(--[\w-]+)\s*:\s*([^;]+?)\s*(?:;|$)")


def parse_token_blocks(css):
    """Return {theme_name: {token: raw_value}} for :root and [data-theme=...]."""
    blocks = {}
    for match in BLOCK_RE.finditer(css):
        # A prelude can carry statement at-rules ahead of the selector:
        # '@charset "utf-8"; @import url(base.css); :root'. At top level only a
        # statement at-rule ends in ';', so the selector is what follows the last.
        prelude = match.group(1).rsplit(";", 1)[-1]
        selectors = [s.strip() for s in prelude.split(",")]
        decls = dict(DECL_RE.findall(match.group(2)))
        if not decls:
            continue
        for selector in selectors:
            theme = theme_of_selector(selector)
            if theme is None:
                continue
            blocks.setdefault(theme, {}).update(decls)
    return blocks


THEME_SELECTOR_RE = re.compile(r"""\[data-theme\s*=\s*["']?([\w-]+)["']?\]""")


def theme_of_selector(selector):
    """'light' for :root, the theme name for [data-theme="x"], else None."""
    selector = selector.strip()
    if selector in (":root", "html"):
        return "light"
    if re.search(r":not\([^)]*data-theme", selector):
        # ':root:not([data-theme="light"])' names every theme but one; it is
        # not a definition of the theme it excludes
        return None
    found = THEME_SELECTOR_RE.search(selector)
    if found:
        return found.group(1)
    return None


VAR_RE = re.compile(r"var\(\s*(--[\w-]+)\s*(?:,\s*(.+?)\s*)?\)$")


def resolve_tokens(raw, theme):
    """Follow var() aliases within one theme. Raises on a cycle."""
    resolved = {}

    def resolve(name, seen):
        if name in resolved:
            return resolved[name]
        if name in seen:
            chain = " -> ".join(list(seen) + [name])
            raise ParseRefusal(
                "var() cycle in theme '%s': %s" % (theme, chain))
        if name not in raw:
            return None
        value = raw[name].strip()
        match = VAR_RE.match(value)
        if match:
            target, fallback = match.group(1), match.group(2)
            seen.append(name)
            out = resolve(target, seen)
            seen.pop()
            if out is None:
                out = fallback
        else:
            out = value
        resolved[name] = out
        return out

    for token in raw:
        resolve(token, [])
    return resolved


def build_themes(blocks, wanted):
    """Each non-light theme starts as a copy of light, then overlays its block.

    The dark block redefines only part of the set; without the copy, spacing,
    radii, the font stack and every alias silently disappear in dark mode.
    """
    if "light" not in blocks:
        raise ParseRefusal("no :root block found; this is not a token file")
    themes = {}
    for name in wanted:
        if name != "light" and name not in blocks:
            raise ParseRefusal("theme '%s' is not defined in this file" % name)
        raw = dict(blocks["light"])
        if name != "light":
            raw.update(blocks[name])
        themes[name] = resolve_tokens(raw, name)
    return themes


# ------------------------------------------------------------------ COLOUR


def parse_color(value):
    """Return (r, g, b, alpha) or None when the value is not a colour."""
    if value is None:
        return None
    value = value.strip().lower()
    if value in NAMED_COLORS:
        return NAMED_COLORS[value]
    if value.startswith("#"):
        digits = value[1:]
        if len(digits) == 3:
            digits = "".join(c * 2 for c in digits)
        if len(digits) == 4:
            digits = "".join(c * 2 for c in digits)
        if len(digits) not in (6, 8) or not re.fullmatch(r"[0-9a-f]+", digits):
            return None
        r, g, b = (int(digits[i:i + 2], 16) for i in (0, 2, 4))
        alpha = int(digits[6:8], 16) / 255 if len(digits) == 8 else 1.0
        return (r, g, b, alpha)
    match = re.fullmatch(r"rgba?\((.+)\)", value)
    if match:
        parts = re.split(r"[\s,/]+", match.group(1).strip())
        parts = [p for p in parts if p]
        if len(parts) < 3:
            return None
        try:
            rgb = [channel(p) for p in parts[:3]]
        except ValueError:
            return None
        alpha = alpha_value(parts[3]) if len(parts) > 3 else 1.0
        return (rgb[0], rgb[1], rgb[2], alpha)
    match = re.fullmatch(r"hsla?\((.+)\)", value)
    if match:
        return parse_hsl(match.group(1))
    return None


def channel(part):
    if part.endswith("%"):
        return round(float(part[:-1]) * 255 / 100)
    return round(float(part))


def alpha_value(part):
    if part.endswith("%"):
        return float(part[:-1]) / 100
    return float(part)


def parse_hsl(body):
    parts = [p for p in re.split(r"[\s,/]+", body.strip()) if p]
    if len(parts) < 3:
        return None
    try:
        hue = float(re.sub(r"deg$", "", parts[0])) % 360 / 360
        sat = float(parts[1].rstrip("%")) / 100
        light = float(parts[2].rstrip("%")) / 100
    except ValueError:
        return None
    alpha = alpha_value(parts[3]) if len(parts) > 3 else 1.0
    if sat == 0:
        rgb = (light, light, light)
    else:
        q = light * (1 + sat) if light < 0.5 else light + sat - light * sat
        p = 2 * light - q
        rgb = tuple(hue_to_rgb(p, q, hue + offset)
                    for offset in (1 / 3, 0, -1 / 3))
    return (round(rgb[0] * 255), round(rgb[1] * 255), round(rgb[2] * 255), alpha)


def hue_to_rgb(p, q, t):
    t = t % 1
    if t < 1 / 6:
        return p + (q - p) * 6 * t
    if t < 1 / 2:
        return q
    if t < 2 / 3:
        return p + (q - p) * (2 / 3 - t) * 6
    return p


def composite(fg, bg):
    """Source-over of fg (with alpha) onto an opaque bg."""
    alpha = fg[3]
    return tuple(round(fg[i] * alpha + bg[i] * (1 - alpha)) for i in range(3)) + (1.0,)


def relative_luminance(color):
    def linear(value):
        srgb = value / 255
        return srgb / 12.92 if srgb <= 0.03928 else ((srgb + 0.055) / 1.055) ** 2.4
    r, g, b = (linear(color[i]) for i in range(3))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg, bg):
    lum = sorted((relative_luminance(fg), relative_luminance(bg)), reverse=True)
    return (lum[0] + 0.05) / (lum[1] + 0.05)


# ------------------------------------------------------------------- PAIRS


def token_or_literal(spec, tokens, theme, where):
    """A pair entry is either a --token name or a literal colour."""
    if spec.startswith("--"):
        if spec not in tokens:
            raise UnknownToken(
                "pair %s names --%s, which theme '%s' does not define"
                % (where, spec.lstrip("-"), theme))
        value = tokens[spec]
        if value is None:
            # an alias whose var() target is undefined and has no fallback
            raise UnknownToken(
                "pair %s names %s, an alias of a token theme '%s' does not define"
                % (where, spec, theme))
    else:
        value = spec
    color = parse_color(value)
    if color is None:
        raise ParseRefusal(
            "pair %s: '%s' does not resolve to a colour in theme '%s' (got %r)"
            % (where, spec, theme, value))
    return color


def resolve_chain(chain, tokens, theme, where):
    """Composite a surface chain root-first into one opaque colour."""
    result = None
    for spec in chain:
        layer = token_or_literal(spec, tokens, theme, where)
        if result is None:
            # the root of a chain must be opaque, otherwise there is nothing to
            # measure against; assume white rather than silently flattering it.
            # It has to happen HERE, not after the loop: composite() assumes an
            # opaque destination, so a translucent root left unflattened is
            # folded away by the next layer and the guard never fires.
            result = layer if layer[3] >= 1.0 else composite(
                layer, (255, 255, 255, 1.0))
        else:
            result = composite(layer, result)
    if result is None:
        raise ParseRefusal("pair %s has an empty background chain" % where)
    return result


def threshold_for(pair):
    if pair.get("kind") in ("ui", "ui-advisory"):
        return THRESHOLD_UI
    return THRESHOLD_LARGE if pair.get("size") == "large" else THRESHOLD_NORMAL


def evaluate(pair, tokens, theme):
    where = pair["id"]
    background = pair.get("bg_by_theme", {}).get(theme, pair.get("bg"))
    if background is None:
        raise ParseRefusal("pair %s has no background for theme '%s'" % (where, theme))
    if isinstance(background, str):
        background = [background]
    bg = resolve_chain(background, tokens, theme, where)
    fg_spec = pair.get("fg_by_theme", {}).get(theme, pair.get("fg"))
    if fg_spec is None:
        raise ParseRefusal("pair %s has no foreground for theme '%s'" % (where, theme))
    fg = token_or_literal(fg_spec, tokens, theme, where)
    if fg[3] < 1.0:
        fg = composite(fg, bg)
    ratio = contrast_ratio(fg, bg)
    required = threshold_for(pair)
    if pair.get("kind") in ("info", "ui-advisory"):
        status = "info" if pair.get("kind") == "info" else (
            "pass" if ratio >= required else "warn")
    elif ratio < required:
        status = "fail"
    elif ratio < required * (1 + WARN_MARGIN):
        status = "warn"
    else:
        status = "pass"
    return {
        "pair": where,
        "what": pair.get("what", ""),
        "fg": fg_spec,
        "bg": background,
        "fg_resolved": to_hex(fg),
        "bg_resolved": to_hex(bg),
        "ratio": shown_ratio(ratio, required),
        "ratio_exact": ratio,
        "required": required,
        "kind": pair.get("kind", "text"),
        "status": status,
    }


def shown_ratio(ratio, limit):
    """The ratio to two decimals, never rounded up onto the limit it misses.

    4.4995 rounds to 4.50, and 'FAIL 4.50 : 1 (need 4.50)' reads as a checker
    bug. Below the limit the value is floored instead, so it prints 4.49.
    """
    shown = round(ratio, 2)
    if ratio < limit <= shown:
        shown = math.floor(ratio * 100) / 100
    return shown


def to_hex(color):
    return "#%02x%02x%02x" % color[:3]


# --------------------------------------------------------------- ALLOWLIST


def load_allowlist(path):
    if not path.exists():
        return {}
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ParseRefusal("allowlist %s is not valid JSON: %s" % (path, exc))
    if isinstance(entries, dict):
        entries = entries.get("waivers", [])
    table = {}
    for entry in entries:
        for field in ("pair", "theme", "why", "max_regression"):
            if not entry.get(field):
                raise ParseRefusal(
                    "allowlist entry %r is missing '%s'. A waiver must say why "
                    "it exists and the ratio it is allowed to drop to."
                    % (entry.get("pair", "?"), field))
        table[(entry["pair"], entry["theme"])] = entry
    return table


# ------------------------------------------------------------------ INPUT


def read_css(path):
    """The file as text. UTF-8, with or without a BOM; anything else refuses.

    An uncaught UnicodeDecodeError exits 1, which is the contrast-failure code,
    so a latin-1 byte would read as a failing palette.
    """
    data = path.read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        line = data.count(b"\n", 0, exc.start) + 1
        raise ParseRefusal(
            "%s is not UTF-8: byte 0x%02x at line %d. Re-save it as UTF-8."
            % (path.name, data[exc.start], line))


# ------------------------------------------------------------- STRUCTURE


def structural_warnings(blocks, themes):
    """Colour tokens defined in light with no counterpart in a dark theme."""
    problems = []
    light = blocks["light"]
    for theme in themes:
        if theme == "light":
            continue
        for token, value in light.items():
            if token in blocks[theme]:
                continue
            if VAR_RE.match(value.strip()):
                continue  # an alias follows its base; that is the point
            if parse_color(value) is None:
                continue  # spacing, radii, font stacks are mode independent
            problems.append(
                "%s is a colour on :root with no counterpart under theme '%s'"
                % (token, theme))
    return problems


# -------------------------------------------------------------------- MAIN


def main(argv=None):
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="WCAG AA contrast check of a Crystalline token file.",
        epilog="exit codes: 0 pass; 1 contrast failure (a WARN too under "
               "--strict); 2 refusal (usage, unreadable or non-UTF-8 file, parse "
               "error, undefined token, nothing measured); 3 --strict and "
               "structural warnings but no failure.")
    parser.add_argument("cssfile")
    parser.add_argument("--themes", default="light,dark",
                        help="comma separated theme names (default light,dark)")
    parser.add_argument("--pairs", default=None,
                        help="pair definitions (default reference/%s)" % DEFAULT_PAIRS)
    parser.add_argument("--allow", default=None,
                        help="allowlist (default reference/%s)" % DEFAULT_ALLOW)
    parser.add_argument("--no-allow", action="store_true",
                        help="ignore the allowlist and report every failure")
    parser.add_argument("--strict", action="store_true",
                        help="a WARN pair counts as a failure (exit 1), and a "
                             "structural warning with no failure exits 3")
    parser.add_argument("--skip-unknown-pairs", action="store_true",
                        help="skip, per theme, pairs naming a token this file does "
                             "not define, instead of refusing; they are counted in "
                             "the summary. Still exits 2 if a theme has no pair "
                             "left to measure. For an app's own stylesheet or one "
                             "from before the migration, where missing tokens are "
                             "the finding rather than an error.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--dump-tokens", action="store_true",
                        help="print the resolved tokens per theme and exit")
    parser.add_argument("--root", default=None,
                        help="reject a cssfile outside this directory "
                             "(default: the current directory)")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path.cwd().resolve()
    css_path = Path(args.cssfile).resolve()
    try:
        css_path.relative_to(root)
    except ValueError:
        sys.stderr.write(
            "contrast_check: refusing %s: outside %s. Pass --root to widen it.\n"
            % (args.cssfile, root))
        return 2
    if not css_path.is_file():
        sys.stderr.write("contrast_check: %s is not a file\n" % args.cssfile)
        return 2

    pairs_path = Path(args.pairs) if args.pairs else here.parent / "reference" / DEFAULT_PAIRS
    allow_path = Path(args.allow) if args.allow else here.parent / "reference" / DEFAULT_ALLOW

    try:
        css = strip_comments(read_css(css_path))
        css, media_notes = strip_conditional_blocks(css)
        blocks = parse_token_blocks(css)
        wanted = [t.strip() for t in args.themes.split(",") if t.strip()]
        themes = build_themes(blocks, wanted)
        if args.dump_tokens:
            json.dump({t: themes[t] for t in wanted}, sys.stdout,
                      indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if not pairs_path.is_file():
            raise ParseRefusal("pair definitions not found: %s" % pairs_path)
        try:
            pairs = json.loads(pairs_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ParseRefusal("pair definitions %s are not valid JSON: %s"
                               % (pairs_path, exc))
        if isinstance(pairs, dict):
            pairs = pairs.get("pairs", [])
        allow = {} if args.no_allow else load_allowlist(allow_path)
        results = {}
        skipped = []
        for theme in wanted:
            rows = []
            for pair in pairs:
                try:
                    rows.append(evaluate(pair, themes[theme], theme))
                except UnknownToken:
                    if not args.skip_unknown_pairs:
                        raise
                    skipped.append({"pair": pair["id"], "theme": theme})
            if not rows:
                # a theme with nothing measured would otherwise report
                # '0 failures' and exit 0: a pass nobody earned
                raise ParseRefusal(
                    "no pair could be evaluated in theme '%s' (%d of %d skipped "
                    "as naming undefined tokens); nothing was measured"
                    % (theme, skipped_in(skipped, theme), len(pairs)))
            results[theme] = rows
    except ParseRefusal as exc:
        sys.stderr.write("contrast_check: %s\n" % exc)
        return 2

    failures = 0
    for theme, rows in results.items():
        for row in rows:
            waiver = allow.get((row["pair"], theme))
            row["waiver"] = None
            if row["status"] == "fail" and waiver:
                floor = float(waiver["max_regression"])
                if row["ratio_exact"] >= floor:
                    row["status"] = "waived"
                    row["waiver"] = waiver["why"]
                else:
                    row["waiver"] = (
                        "waiver void: %.2f is below the recorded floor %.2f"
                        % (shown_ratio(row["ratio_exact"], floor), floor))
            if row["status"] == "fail":
                failures += 1
            elif args.strict and row["status"] == "warn":
                failures += 1

    warnings = structural_warnings(blocks, themes) + media_notes
    report(results, warnings, skipped, css_path, failures, args)
    if failures:
        return 1
    if args.strict and warnings:
        return 3
    return 0


def report(results, warnings, skipped, css_path, failures, args):
    if args.format == "json":
        json.dump({
            "file": str(css_path),
            "structural_warnings": warnings,
            "skipped_unknown": skipped,
            "themes": {
                theme: {
                    "summary": summarise(rows),
                    "skipped_unknown": skipped_in(skipped, theme),
                    "results": rows,
                } for theme, rows in results.items()
            },
            "failures": failures,
            "strict": args.strict,
        }, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return

    total = sum(len(rows) for rows in results.values())
    out = sys.stdout
    out.write("contrast_check: %s — themes %s — %d pairs\n\n"
              % (css_path.name, ", ".join(results), total // max(len(results), 1)))
    for warning in warnings:
        out.write("  STRUCTURE  %s\n" % warning)
    if warnings:
        out.write("\n")
    for theme, rows in results.items():
        counts = summarise(rows)
        counts["skipped"] = skipped_in(skipped, theme)
        out.write("%s\n  %s\n" % (theme.upper(), "   ".join(
            "%s %d" % (key.upper(), value) for key, value in counts.items() if value)))
        for row in rows:
            if row["status"] in ("pass",):
                continue
            label = {"fail": "FAIL", "warn": "WARN", "waived": "WAIV",
                     "info": "INFO"}[row["status"]]
            out.write("  %-5s %-28s %s on %s  %5.2f : 1  (need %.2f)%s\n" % (
                label, row["pair"], row["fg_resolved"], row["bg_resolved"],
                row["ratio"], row["required"],
                "  — %s" % row["waiver"] if row["waiver"] else ""))
        out.write("\n")
    if skipped:
        out.write("  SKIPPED  %d pair(s) name tokens this file does not define: %s\n\n"
                  % (len(skipped), ", ".join(
                      "%s (%s)" % (s["pair"], s["theme"]) for s in skipped[:6])
                     + (", ..." if len(skipped) > 6 else "")))
    out.write("result: %d failure%s" % (failures, "" if failures == 1 else "s"))
    if skipped:
        out.write(", %d skipped as unknown" % len(skipped))
    if args.strict and warnings:
        out.write(", %d structural warning%s (--strict: exit 3)"
                  % (len(warnings), "" if len(warnings) == 1 else "s"))
    out.write("\n")


def skipped_in(skipped, theme):
    return sum(1 for entry in skipped if entry["theme"] == theme)


def summarise(rows):
    counts = {"pass": 0, "warn": 0, "fail": 0, "waived": 0, "info": 0}
    for row in rows:
        counts[row["status"]] += 1
    return counts


if __name__ == "__main__":
    sys.exit(main())
