#!/usr/bin/env python3
"""
Inventory a repository's frontend so the bv-redesign skill can choose a track
and write its ISSUE-<n>-redesign.md.

Template of the bv-redesign skill. Detection only: this script never writes,
moves or deletes anything in the repository it audits.

Run it from the repository root:

    python3 <skill>/scripts/audit_frontend.py .
    python3 .../audit_frontend.py . --issue-number 42 > audit.json
    python3 .../audit_frontend.py . --json-only        # stderr stays quiet
    python3 .../audit_frontend.py . --baseline audit.json > audit-after.json

--baseline takes a report saved from an earlier run and adds a "baseline"
section: for frameworks used, icon packages, icon-font glyph files, webfonts,
dark mode, crystalline_present, orphan templates and surfaces, what was added
and what was removed since. It is how a re-run shows what the migration
changed, without anyone diffing two JSON documents by eye.

One JSON document goes to stdout; the human summary and every warning go to
stderr, so the output can be piped and parsed even while the scan logs.

Every fact carries the file and line it was read from. Nothing is asserted
without evidence -- that is what makes the resulting issue document reviewable,
and what stops a redesign deleting something on a guess.

Exit 0 audit complete, 1 usage or IO error (an unreadable --baseline included),
2 refusal (unsafe root), 3 no frontend surface found (track.decision "none":
no React, no template and no .css file). An ambiguous track is NOT an error:
it exits 0 with track.decision "ask" and the reason in track.questions, because
the reason is the part a human needs.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------- PARAMETERS
SCHEMA_VERSION = "1"

# Directories that never hold evidence about the project's own frontend. This
# list is load-bearing: a vendored package.json or a stale build directory
# otherwise makes the audit describe somebody else's stack.
EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components",
    "venv", ".venv", "env", "site-packages", "__pycache__",
    "dist", "build", ".next", ".nuxt", "out", ".output", ".parcel-cache",
    ".cache", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "staticfiles", "static_root", "collected_static",
    "coverage", "htmlcov", ".nyc_output",
    "contrib", "vendor", "vendors", "third_party", "thirdparty",
    ".idea", ".vscode", ".gradle", "target",
    # agent and CI tooling: a pinned copy of this very skill under
    # .claude/skills/ ships Crystalline tokens and a data-theme template, and
    # read as the project's own it reports a migration that never happened
    ".claude", ".gitlab-ci-local",
}
MAX_FILE_BYTES = 2_000_000      # a bundle is not evidence
DEFAULT_MAX_FILES = 20_000

TEXT_SUFFIXES = {
    ".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig", ".vue", ".svelte",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".css", ".scss", ".sass", ".less",
    ".py", ".json", ".toml", ".cfg", ".txt", ".md", ".yml", ".yaml",
}
ASSET_SUFFIXES = {".woff", ".woff2", ".ttf", ".otf", ".eot", ".svg", ".png"}
# ------------------------------------------------------------- END PARAMETERS


class Refusal(Exception):
    """The root is unsafe to walk (exit 2)."""


def evidence(path, root, line=0, snippet=""):
    return {
        "file": str(Path(path).relative_to(root)),
        "line": line,
        "snippet": snippet.strip()[:160],
    }


class Scan:
    """One pass over the repository, holding the file list and their text."""

    def __init__(self, root, max_files, extra_excludes, forced_includes):
        self.root = root
        self.files = []
        self.assets = []
        self.skipped = 0
        self.truncated = False
        self._text = {}
        excludes = (EXCLUDE_DIRS | set(extra_excludes)) - set(forced_includes)
        # what was ACTUALLY skipped: --include-dir removes a default from the
        # set, and a report that still lists it says the opposite of the truth
        self.excluded = sorted(excludes)
        # A subdirectory with its own .git entry is another checkout: a worktree
        # or a submodule (both use a .git FILE), or a cloned dependency. Its
        # frontend is not this one. The root itself is exempt -- it is the
        # checkout -- and --include-dir <name> forces one back in.
        self.nested_repositories = []
        for dirpath, dirnames, filenames in os.walk(root):
            kept = []
            for d in sorted(dirnames):
                if d in excludes:
                    continue
                nested = Path(dirpath) / d
                if d not in forced_includes and os.path.lexists(nested / ".git"):
                    self.nested_repositories.append(str(nested.relative_to(root)))
                    continue
                kept.append(d)
            dirnames[:] = kept
            for name in sorted(filenames):
                path = Path(dirpath) / name
                suffix = path.suffix.lower()
                if suffix in ASSET_SUFFIXES:
                    self.assets.append(path)
                    continue
                if suffix not in TEXT_SUFFIXES and name != "manage.py":
                    continue
                if len(self.files) >= max_files:
                    self.truncated = True
                    return
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        self.skipped += 1
                        continue
                except OSError:
                    self.skipped += 1
                    continue
                self.files.append(path)

    def text(self, path):
        if path not in self._text:
            try:
                self._text[path] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._text[path] = ""
        return self._text[path]

    def by_suffix(self, *suffixes):
        lowered = {s.lower() for s in suffixes}
        return [p for p in self.files if p.suffix.lower() in lowered]

    def named(self, *names):
        return [p for p in self.files if p.name in names]

    def search(self, pattern, paths=None, flags=0, limit=8):
        """Evidence entries for each matching line, capped at `limit`."""
        regex = re.compile(pattern, flags)
        found = []
        for path in (paths if paths is not None else self.files):
            for number, line in enumerate(self.text(path).split("\n"), 1):
                if regex.search(line):
                    found.append(evidence(path, self.root, number, line))
                    if len(found) >= limit:
                        return found
        return found

    def count_matches(self, pattern, paths=None, flags=0):
        regex = re.compile(pattern, flags)
        return sum(len(regex.findall(self.text(p)))
                   for p in (paths if paths is not None else self.files))


# --------------------------------------------------------------- manifests


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def node_manifests(scan):
    """package.json files describing THIS project, nearest the root first."""
    out = []
    for path in scan.named("package.json"):
        data = read_json(path)
        if not data:
            continue
        out.append({"path": path, "data": data,
                    "depth": len(path.relative_to(scan.root).parts)})
    out.sort(key=lambda m: m["depth"])
    return out


def dependency(manifests, name):
    """(section, version, manifest_path) for the first manifest declaring it."""
    for manifest in manifests:
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            deps = manifest["data"].get(section) or {}
            if name in deps:
                return section, deps[name], manifest["path"]
    return None, None, None


def all_dependencies(manifests):
    names = set()
    for manifest in manifests:
        for section in ("dependencies", "devDependencies"):
            names.update(manifest["data"].get(section) or {})
    return names


def python_requirements(scan):
    """{package: [evidence]} from requirements*.txt, pyproject.toml, Pipfile."""
    found = {}
    candidates = [p for p in scan.files
                  if p.name.startswith("requirements") and p.suffix == ".txt"]
    candidates += scan.named("pyproject.toml", "Pipfile", "setup.cfg")
    for path in candidates:
        for number, line in enumerate(scan.text(path).split("\n"), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(r'["\']?([A-Za-z0-9_.-]+)', stripped)
            if match:
                found.setdefault(match.group(1).lower(), []).append(
                    evidence(path, scan.root, number, line))
    return found


# --------------------------------------------------------------- the stack


REACT_IMPORT_RE = re.compile(r"""from\s+['"]react['"]|require\(\s*['"]react['"]\s*\)""")
JSX_RE = re.compile(r"""return\s*\(?\s*<[A-Za-z>]|<[A-Z][\w.]*[\s/>]""")


def jsx_sources(scan):
    """Every file holding JSX: .jsx and .tsx, plus .js that imports React and
    contains a tag. Create React App and many webpack setups keep their
    components in .js, and counting only the extension calls those SPAs mixed.
    .ts is left out: TypeScript refuses JSX outside .tsx, and useState<User>()
    has exactly the shape of a tag.
    """
    found = scan.by_suffix(".jsx", ".tsx")
    for path in scan.by_suffix(".js"):
        text = scan.text(path)
        if REACT_IMPORT_RE.search(text) and JSX_RE.search(text):
            found.append(path)
    return found


def detect_react(scan, manifests):
    """Scored, never OR-ed: a build-tooling mention is not a React frontend."""
    section, version, manifest_path = dependency(manifests, "react")
    tooling = [name for name in ("@types/react", "@babel/preset-react",
                                 "eslint-plugin-react", "eslint-config-next",
                                 "@vitejs/plugin-react")
               if dependency(manifests, name)[0]]
    jsx_files = jsx_sources(scan)
    mounts = scan.search(
        r"ReactDOM\.createRoot|ReactDOM\.render|createRoot\(|from ['\"]react['\"]",
        paths=scan.by_suffix(".js", ".ts", ".mjs", ".jsx", ".tsx"))

    runtime = section == "dependencies"
    sources = bool(jsx_files) or bool(mounts)
    present = runtime or sources

    note = None
    confidence = "high"
    if not present and tooling:
        note = ("react appears only in build tooling (%s); there is no runtime "
                "dependency and no JSX source, so this is not a React frontend"
                % ", ".join(sorted(tooling)))
    if runtime and not sources:
        confidence = "low"
        note = ("react is a runtime dependency but no JSX source or mount call was "
                "found; confirm the frontend is really built from it before "
                "choosing the React track")

    return {
        "present": present,
        "runtime_dependency": runtime,
        "devDependency_only": bool(tooling or section == "devDependencies") and not present,
        "version": version,
        "declared_in": str(manifest_path.relative_to(scan.root)) if manifest_path else None,
        "jsx_files": len(jsx_files),
        "jsx_in_js_files": sum(1 for p in jsx_files if p.suffix.lower() == ".js"),
        "tooling_packages": sorted(tooling),
        "evidence": mounts[:4],
        "note": note,
        "confidence": confidence,
    }


def detect_mui(scan, manifests):
    packages = {}
    for name in ("@mui/material", "@mui/icons-material", "@mui/lab", "@mui/system",
                 "@mui/x-date-pickers", "@mui/x-data-grid",
                 "@emotion/react", "@emotion/styled", "@emotion/cache"):
        section, version, path = dependency(manifests, name)
        if section:
            packages[name] = {"version": version,
                              "declared_in": str(path.relative_to(scan.root))}
    return {
        "present": "@mui/material" in packages,
        "packages": packages,
        "theme_files": scan.search(r"createTheme\s*\(", limit=6),
        "emotion": any(name.startswith("@emotion/") for name in packages),
    }


def detect_bundler(scan, manifests):
    """A config file or a build directory is not a bundler; the dependency is."""
    result = {"name": None, "evidence": [], "artifacts_only": []}
    checks = [
        ("vite", ["vite.config.js", "vite.config.ts", "vite.config.mjs"], "vite"),
        ("next", ["next.config.js", "next.config.mjs", "next.config.ts"], "next"),
        ("webpack", ["webpack.config.js", "webpack.config.ts"], "webpack"),
        ("rollup", ["rollup.config.js"], "rollup"),
        ("parcel", [], "parcel"),
        ("esbuild", [], "esbuild"),
    ]
    for name, configs, package in checks:
        section, _, manifest_path = dependency(manifests, package)
        config_files = scan.named(*configs) if configs else []
        if section and (config_files or not configs):
            result["name"] = name
            source = config_files[0] if config_files else manifest_path
            result["evidence"].append(evidence(source, scan.root, 0, source.name))
            break
        if config_files and not section:
            result["artifacts_only"].append(str(config_files[0].relative_to(scan.root)))
    return result


EXTENDS_RE = re.compile(r"""{%-?\s*extends\s+["']([^"']+)["']""")


def detect_templates(scan):
    html = scan.by_suffix(".html", ".htm", ".jinja", ".jinja2", ".j2")
    if not html:
        return {"engine": None, "count": 0, "roots": [], "bases": [],
                "extends_graph": {}, "orphans": []}

    django_markers = scan.search(r"{%\s*(load|url|csrf_token|static)\b",
                                 paths=html, limit=3)
    jinja_markers = scan.search(r"{%\s*(extends|block|for|if)\b", paths=html, limit=3)
    if scan.named("manage.py") or django_markers:
        engine = "django"
    elif jinja_markers:
        engine = "jinja"
    else:
        engine = "html"

    def template_name(path):
        parts = path.relative_to(scan.root).parts
        if "templates" in parts:
            index = len(parts) - 1 - parts[::-1].index("templates")
            return "/".join(parts[index + 1:])
        return str(path.relative_to(scan.root))

    graph = {}
    for path in html:
        match = EXTENDS_RE.search(scan.text(path))
        if match:
            graph[template_name(path)] = match.group(1)

    extended = {}
    for parent in graph.values():
        extended[parent] = extended.get(parent, 0) + 1

    # Every candidate ships, not just the winner: a repository legitimately has
    # a second shell (a legacy area, a print view) and the user has to see it to
    # say whether it is in scope.
    bases = []
    for path in html:
        if re.search(r"<html\b", scan.text(path), re.I):
            name = template_name(path)
            bases.append({"template": name,
                          "path": str(path.relative_to(scan.root)),
                          "extended_by": extended.get(name, 0)})
    bases.sort(key=lambda b: (-b["extended_by"], b["template"]))
    if bases:
        bases[0]["role"] = "primary"

    orphans = [b["template"] for b in bases
               if b["extended_by"] == 0 and b["template"] not in graph]

    return {
        "engine": engine,
        "count": len(html),
        "roots": sorted({str(p.parent.relative_to(scan.root))
                         for p in html if "templates" in p.parts}),
        "bases": bases,
        "extends_graph": graph,
        "orphans": orphans,
    }


# ------------------------------------------------------------ frameworks


def framework_record(declared_in, used, usage_evidence, extra=None):
    record = {"declared": bool(declared_in), "declared_in": declared_in,
              "used": used, "usage_evidence": usage_evidence}
    if extra:
        record.update(extra)
    return record


def detect_frameworks(scan, manifests, markup):
    requirements = python_requirements(scan)
    css_files = scan.by_suffix(".css", ".scss", ".sass", ".less")
    result = {}

    def declarations(packages, css_patterns, python_names=()):
        where = []
        for name in packages:
            section, version, path = dependency(manifests, name)
            if section:
                where.append({"kind": "npm", "package": name, "version": version,
                              "section": section,
                              "file": str(path.relative_to(scan.root))})
        for pattern in css_patterns:
            for path in css_files:
                if re.search(pattern, path.name, re.I):
                    where.append({"kind": "vendored",
                                  "file": str(path.relative_to(scan.root))})
        for name in python_names:
            if name in requirements:
                hit = requirements[name][0]
                where.append({"kind": "python", "package": name,
                              "file": hit["file"], "line": hit["line"]})
        return where

    def cdn_declarations(name):
        out = []
        for hit in cdn:
            if re.search(name, hit["snippet"], re.I):
                # from the whole line: the snippet is capped and cuts long URLs
                line = scan.text(scan.root / hit["file"]).split("\n")[hit["line"] - 1]
                url = re.search(r"""https?://[^"'\s]+""", line)
                out.append({"kind": "cdn", "file": hit["file"], "line": hit["line"],
                            "url": url.group(0) if url else None})
        return out

    cdn = scan.search(
        r"""(?:href|src)=["']https?://[^"']*"""
        r"""(?:cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|bootstrapcdn|use\.fontawesome)""",
        paths=markup, flags=re.I)

    # Bootstrap: the stylesheet and the behavioural bundle are separate
    # decisions. The dependency policy deletes the CSS and keeps the JS.
    # django-crispy-forms and django-widget-tweaks are form renderers, not
    # Bootstrap: only the crispy-bootstrapN template packs tie them to it.
    bootstrap_where = declarations(
        ["bootstrap"], [r"^bootstrap[.\-]", r"^adminlte"],
        ["django-bootstrap3", "django-bootstrap4", "django-bootstrap5",
         "django-bootstrap-form", "crispy-bootstrap3", "crispy-bootstrap4",
         "crispy-bootstrap5", "django-adminlte2", "django-adminlte3"])
    bootstrap_where += cdn_declarations(r"bootstrap")
    bootstrap_classes = scan.search(
        r"""class=["'][^"']*\b(col-(?:xs|sm|md|lg|xl)-\d+|navbar|btn-primary|"""
        r"""modal-dialog|card-body|form-group)\b""", paths=markup, flags=re.I)
    # The class names alone prove nothing after a migration: crystalline.css,
    # crystalline-bootstrap.css and crystalline-grid-compat.css define
    # btn-primary, card-body, modal-dialog and col-*, on purpose, so migrated
    # markup keeps them. Used means the markup carries them AND something
    # still declares Bootstrap itself.
    bootstrap_used = bool(bootstrap_classes) and bool(bootstrap_where)
    result["bootstrap"] = framework_record(
        bootstrap_where, bootstrap_used, bootstrap_classes,
        {"note": ("Bootstrap-shaped class names with nothing declaring Bootstrap: "
                  "the Crystalline stylesheets define several of them, so this is "
                  "not Bootstrap usage" if bootstrap_classes and not bootstrap_where
                  else None)})

    behavioural = scan.search(r"data-bs-(toggle|target|dismiss|parent|slide)",
                              paths=markup)
    bundle = [p for p in scan.files if re.match(r"^bootstrap.*\.js$", p.name, re.I)]
    result["bootstrap_js"] = {
        "present": bool(behavioural) or bool(bundle),
        "attributes_found": bool(behavioural),
        "bundle": [str(p.relative_to(scan.root)) for p in bundle[:4]],
        "evidence": behavioural[:4],
        "recommendation": (
            "keep the bundle, delete the Bootstrap stylesheet, install "
            "crystalline-bootstrap.css" if behavioural else
            "no data-bs-* markup: the bundle can go with the stylesheet"),
    }

    # Tabler: inline SVGs carrying icon-tabler-* class names are the DESIRED end
    # state, not a dependency. Requiring a package, a stylesheet or a layout
    # class is what stops the audit "removing" a system already in place.
    tabler_where = declarations(["@tabler/core", "tabler-ui"], [r"^tabler"])
    tabler_layout = scan.search(
        r"""class=["'][^"']*\b(page-wrapper|page-body|page-header-title|navbar-vertical)\b""",
        paths=markup, flags=re.I)
    icon_classes = scan.count_matches(r"icon-tabler-[\w-]+", paths=markup)
    icons_only = bool(icon_classes) and not tabler_where and not tabler_layout
    result["tabler"] = framework_record(
        tabler_where, bool(tabler_where) or bool(tabler_layout), tabler_layout,
        {"framework_present": bool(tabler_where) or bool(tabler_layout),
         "icon_class_names": icon_classes,
         "icon_classes_only": icons_only,
         "note": ("icon-tabler-* class names appear on inline SVGs with no Tabler "
                  "stylesheet or layout class: that is the target state, not a "
                  "dependency to remove" if icons_only else None)})

    # Tailwind: a config file is not usage.
    tailwind_where = declarations(["tailwindcss"], [])
    tailwind_where += [{"kind": "config", "file": str(p.relative_to(scan.root))}
                       for p in scan.files if p.name.startswith("tailwind.config")]
    directives = scan.search(r"@tailwind\b|@import\s+[\"']tailwindcss", paths=css_files)
    # Whole class names only. Bootstrap's own utilities contain Tailwind-shaped
    # substrings -- align-items-center ends in "items-center", and
    # justify-content-between in "justify-content" -- so a substring search
    # reports Tailwind in repositories that never installed it.
    utility_re = re.compile(
        r"^(?:flex|grid|hidden|p[xytrbl]?-\d+|m[xytrbl]?-\d+|space-[xy]-\d+|"
        r"text-(?:xs|sm|base|lg|xl|\d?xl)|bg-\w+-\d{2,3}|text-\w+-\d{2,3}|"
        r"rounded(?:-\w+)?|w-\d+|h-\d+|gap-\d+|items-(?:start|end|center|baseline|stretch)|"
        r"justify-(?:start|end|center|between|around|evenly))$")
    utilities = set()
    # and only when something actually declares Tailwind: a utility count alone
    # can never prove a framework that is not installed
    if tailwind_where:
        for path in markup:
            for match in re.finditer(r"""class(?:Name)?=["']([^"']+)["']""", scan.text(path)):
                utilities.update(name for name in match.group(1).split()
                                 if utility_re.match(name))
    tailwind_used = bool(directives) or len(utilities) >= 20
    result["tailwind"] = framework_record(
        tailwind_where, tailwind_used, directives,
        {"distinct_utilities": len(utilities),
         "note": ("tailwind is declared but there is no @tailwind directive and "
                  "only %d distinct utility classes; confirm it is really in use "
                  "before removing anything" % len(utilities)
                  if tailwind_where and not tailwind_used else None)})

    result["cdn_links"] = cdn
    return result


# ------------------------------------------------------- theme, icons, fonts


def detect_dark_mode(scan, markup):
    # deduplicated: a .js component is in markup already
    code = list(dict.fromkeys(
        markup + scan.by_suffix(".js", ".jsx", ".ts", ".tsx", ".css")))
    # every one of these is scoped to `code`. Unscoped they also read .md, .py,
    # .json and .txt, and a sentence in a README -- "we should support
    # prefers-color-scheme one day" -- reports dark mode as already present.
    attribute = scan.search(r"data-theme", paths=code)
    media = scan.search(r"prefers-color-scheme", paths=code)
    mui_mode = scan.search(r"""palette\s*:\s*\{[^}]*\bmode\b|\bmode\s*:\s*['"](?:light|dark)['"]""",
                           paths=code)
    class_toggle = scan.search(r"""classList\.(?:toggle|add)\(\s*['"]dark['"]""",
                               paths=code)
    cookie = scan.search(r"""cookie\s*=\s*[`'"]?\$?\{?[\w-]*theme""",
                         paths=code, flags=re.I)
    storage = scan.search(r"""localStorage\.(?:get|set)Item\(\s*['"][\w-]*theme""",
                          paths=code, flags=re.I)

    # a quoted literal is the cookie's real name; a bare identifier next to the
    # assignment is just the constant holding it, which tells the reader nothing
    cookie_name = None
    for hit in cookie:
        literal = re.search(r"""['"`]([A-Za-z0-9_-]*theme[A-Za-z0-9_-]*)=""",
                            hit["snippet"], re.I)
        if literal:
            cookie_name = literal.group(1)
            break
    if cookie_name is None:
        for hit in cookie:
            found = re.search(r"([A-Za-z0-9_-]*theme[A-Za-z0-9_-]*)\s*=",
                              hit["snippet"], re.I)
            if found and found.group(1):
                cookie_name = found.group(1) + " (identifier, not a literal)"
                break

    if attribute:
        mechanism = "data-theme"
    elif class_toggle:
        mechanism = "class"
    elif mui_mode:
        mechanism = "mui-palette-mode"
    elif media:
        mechanism = "media-only"
    else:
        mechanism = "none"

    anti_flash = any(anti_flash_script(scan, path, code) for path in markup)

    return {
        "present": mechanism != "none",
        "mechanism": mechanism,
        "persistence": "cookie" if cookie else ("localStorage" if storage else "none"),
        "cookie_name": cookie_name,
        "anti_flash_script": anti_flash,
        "evidence": (attribute or class_toggle or mui_mode or media)[:4],
    }


THEME_READ_RE = re.compile(
    r"""document\.cookie[\s\S]*theme|theme[\s\S]*document\.cookie|"""
    r"""localStorage\.getItem\(\s*['"`][\w-]*theme|prefers-color-scheme""", re.I)
THEME_APPLY_RE = re.compile(
    r"""data-theme|dataset\.theme|classList\.(?:add|toggle)\(\s*['"]dark['"]""")


def anti_flash_script(scan, path, code):
    """A blocking <head> script that reads the saved theme and applies it.

    Any document.cookie in <head> is not enough: a CSRF getCookie() helper
    lives there too, and counting it reports protection that does not exist.
    The script has to read a theme preference AND set the theme, and it has to
    block -- deferred, it runs after first paint and the page still flashes.
    """
    head = re.search(r"<head\b(.*?)(?:</head>|$)", scan.text(path), re.I | re.S)
    if not head:
        return False
    for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", head.group(1),
                             re.I | re.S):
        attributes, body = match.groups()
        if re.search(r"""\b(?:defer|async)\b|type=["']module""", attributes, re.I):
            continue
        src = re.search(r"""\bsrc=["'].*?([\w.-]+\.m?js)\b""", attributes, re.I)
        if not src:
            if THEME_READ_RE.search(body) and THEME_APPLY_RE.search(body):
                return True
            continue
        name = src.group(1)
        # the shipped init script, by name; anything else has to prove itself
        # by what the file it names actually does
        if re.search(r"theme[-_.]?init\b", name, re.I):
            return True
        for candidate in code:
            if candidate.name == name:
                text = scan.text(candidate)
                if THEME_READ_RE.search(text) and THEME_APPLY_RE.search(text):
                    return True
    return False


ICON_PACKAGES = (
    "@fortawesome/fontawesome-free", "@fortawesome/react-fontawesome",
    "font-awesome", "bootstrap-icons", "material-icons", "@mui/icons-material",
    "react-icons", "@tabler/icons", "@tabler/icons-react", "feather-icons",
)


def detect_icons_and_fonts(scan, manifests, markup):
    css_files = scan.by_suffix(".css", ".scss", ".less")
    icon_packages = [name for name in ICON_PACKAGES if dependency(manifests, name)[0]]
    glyphs = scan.search(
        r"""<i\s[^>]*class=["'][^"']*\b(fa[srlbd]?|bi|glyphicon|material-icons)\b""",
        paths=markup, flags=re.I)
    font_files = [str(p.relative_to(scan.root)) for p in scan.assets
                  if p.suffix.lower() in (".woff", ".woff2", ".ttf", ".otf", ".eot")]
    face = scan.search(r"@font-face", paths=css_files)
    google = scan.search(r"fonts\.googleapis\.com|fonts\.gstatic\.com",
                         paths=markup + css_files)
    fontsource = sorted(name for name in all_dependencies(manifests)
                        if name.startswith("@fontsource"))

    webfonts = [{**hit, "removable": "unknown"} for hit in face + google]
    webfonts += [{"file": "package.json", "line": 0, "snippet": name,
                  "removable": "unknown"} for name in fontsource]

    return {
        "icon_packages": icon_packages,
        "icon_font_glyphs": glyphs,
        "inline_svg": scan.count_matches(r"<svg\b", paths=markup),
        "font_files": font_files[:10],
        "font_file_count": len(font_files),
        "webfonts": webfonts,
        # A self-hosted font is sometimes there to satisfy a CSP rather than for
        # design. Reporting the hit and asking beats removing it and breaking the
        # page in production only.
        "note": ("a self-hosted font is sometimes present to satisfy a CSP rather "
                 "than for design; read the surrounding comment before removing one"
                 if webfonts else None),
    }


CRYSTALLINE_BRAND = ("#000261", "#8b8eff")


def detect_css_variables(scan):
    css_files = scan.by_suffix(".css", ".scss", ".less")
    declarations = {}
    in_root = 0
    in_dark = 0
    files = []
    brand = None
    for path in css_files:
        text = scan.text(path)
        names = re.findall(r"(--[\w-]+)\s*:", text)
        if not names:
            continue
        files.append(str(path.relative_to(scan.root)))
        for name in names:
            declarations[name] = declarations.get(name, 0) + 1
        root_block = re.search(r":root\s*\{(.*?)\n\}", text, re.S)
        dark_block = re.search(r"""\[data-theme\s*=\s*["']?dark["']?\]\s*\{(.*?)\n\}""",
                               text, re.S)
        if root_block:
            in_root += len(re.findall(r"--[\w-]+\s*:", root_block.group(1)))
        if dark_block:
            in_dark += len(re.findall(r"--[\w-]+\s*:", dark_block.group(1)))
        if brand is None:
            found = re.search(r"--color-brand\s*:\s*([^;]+);", text)
            if found:
                brand = found.group(1).strip()

    colour_tokens = [name for name in declarations if name.startswith("--color-")]
    return {
        "total": len(declarations),
        "in_root": in_root,
        "in_dark_block": in_dark,
        "color_tokens": len(colour_tokens),
        "files": files[:10],
        "brand_token": brand,
        # what makes "a re-run proposes no material change" checkable up front
        "crystalline_present": len(colour_tokens) >= 30 and brand in CRYSTALLINE_BRAND,
    }


def count_routes(scan):
    url_files = [p for p in scan.by_suffix(".py") if "url" in p.name]
    return {
        "django": scan.count_matches(r"\b(?:path|re_path|url)\s*\(", paths=url_files),
        "react": scan.count_matches(r"<Route\b|createBrowserRouter\(",
                                    paths=scan.by_suffix(".jsx", ".tsx", ".js", ".ts")),
    }


# ------------------------------------------------------------------- track


def decide_track(react, templates, scan):
    react_views = react["jsx_files"]
    template_views = templates["count"]
    signals = {"react_view_files": react_views, "template_view_files": template_views}

    if not react["present"] and not template_views and not scan.by_suffix(".css"):
        return {"decision": "none", "confidence": "high", "signals": signals,
                "rationale": "no templates, no components and no stylesheets",
                "questions": []}

    if not react["present"]:
        return {"decision": "vanilla", "confidence": "high", "signals": signals,
                "rationale": "no React runtime and no JSX sources; the pages are "
                             "server rendered or static",
                "questions": []}

    total = react_views + template_views
    share = react_views / total if total else 1.0
    if share >= 0.6:
        return {"decision": "react-mui", "confidence": "high", "signals": signals,
                "rationale": "React owns %d of %d view files" % (react_views, total),
                "questions": []}
    if share <= 0.25 and template_views >= 5:
        return {"decision": "vanilla+island", "confidence": "high", "signals": signals,
                "rationale": "%d templates against %d React view files: the shell is "
                             "server rendered and React is an island"
                             % (template_views, react_views),
                "questions": []}
    return {
        "decision": "ask", "confidence": "low", "signals": signals,
        "rationale": "React holds %.0f%% of the view files; neither track is "
                     "clearly right" % (share * 100),
        "questions": ["This repository has %d React view files and %d templates. "
                      "Restyle the React application only, the server-rendered "
                      "pages only, or both?" % (react_views, template_views)],
    }


# ------------------------------------------------------------------ report


def build_report(scan, args):
    manifests = node_manifests(scan)
    markup = scan.by_suffix(".html", ".htm", ".jinja", ".jinja2", ".j2",
                            ".vue", ".svelte") + jsx_sources(scan)
    react = detect_react(scan, manifests)
    templates = detect_templates(scan)
    frameworks = detect_frameworks(scan, manifests, markup)
    icons = detect_icons_and_fonts(scan, manifests, markup)
    variables = detect_css_variables(scan)
    track = decide_track(react, templates, scan)

    surfaces = []
    if templates["count"]:
        surfaces.append({"kind": "%s-templates" % templates["engine"],
                         "roots": templates["roots"],
                         "count": templates["count"],
                         "bases": templates["bases"][:6],
                         "orphans": templates["orphans"][:10]})
    if react["present"]:
        surfaces.append({"kind": "react-app" if track["decision"] == "react-mui"
                                 else "react-island",
                         "components": react["jsx_files"],
                         "declared_in": react["declared_in"]})

    removals = []
    if frameworks["bootstrap"]["used"]:
        for where in frameworks["bootstrap"]["declared_in"]:
            # the bundle from a CDN is the behaviour the policy keeps
            if (where.get("url") or "").endswith(".js") and \
                    frameworks["bootstrap_js"]["attributes_found"]:
                continue
            # what is removed, then where it is declared: a manifest or a
            # template is where the line lives, never the thing that goes
            removals.append({
                "what": where.get("package") or where.get("url") or where["file"],
                "where": ("%s:%d" % (where["file"], where["line"])
                          if where.get("line") else where["file"]),
                "kind": where["kind"],
                "why": "the design system replaces the Bootstrap stylesheet",
                "risk": "low" if where["kind"] == "cdn" else "medium",
            })
    for package in icons["icon_packages"]:
        removals.append({"what": package, "why": "icons ship as inline SVGs",
                         "risk": "medium"})
    for font in icons["webfonts"]:
        removals.append({"what": font.get("snippet") or font.get("file"),
                         "why": "the system uses Arial and ships no webfont",
                         "risk": "high"})

    report = {
        "schema_version": SCHEMA_VERSION,
        "tool": "audit_frontend.py",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(scan.root),
        "issue": {"number": args.issue_number},
        "scan": {"files_seen": len(scan.files), "files_skipped": scan.skipped,
                 "truncated": scan.truncated, "excluded_dirs": scan.excluded,
                 "nested_repositories": scan.nested_repositories},
        "track": track,
        "surfaces": surfaces,
        "stack": {
            "react": react,
            "mui": detect_mui(scan, manifests),
            "bundler": detect_bundler(scan, manifests),
            "templates": templates,
            "node_manifests": [str(m["path"].relative_to(scan.root)) for m in manifests],
        },
        "frameworks": frameworks,
        "dark_mode": detect_dark_mode(scan, markup),
        "icons_and_fonts": icons,
        "css_variables": variables,
        "counts": {
            "templates": templates["count"],
            "components": react["jsx_files"],
            "routes": count_routes(scan),
            "css_files": len(scan.by_suffix(".css", ".scss", ".less")),
            "colour_literals": scan.count_matches(
                r"#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)",
                paths=scan.by_suffix(".css", ".scss", ".less")),
        },
        "removals_proposed": removals,
        "baseline": None,
        "warnings": [],
        "questions": list(track["questions"]),
    }

    if scan.truncated:
        report["warnings"].append("the scan hit --max-files; the inventory is incomplete")
    if scan.nested_repositories:
        report["warnings"].append(
            "skipped %d nested checkout(s) with their own .git (%s); if one is "
            "this project's frontend as a submodule, re-run with --include-dir"
            % (len(scan.nested_repositories), ", ".join(scan.nested_repositories[:4])))
    for note in (react["note"], frameworks["bootstrap"].get("note"),
                 frameworks["tabler"].get("note"), frameworks["tailwind"].get("note")):
        if note:
            report["warnings"].append(note)
    if frameworks["tailwind"]["declared"] and not frameworks["tailwind"]["used"]:
        report["questions"].append(
            "Tailwind is declared but appears unused. Confirm before removing it.")
    if icons["webfonts"]:
        report["questions"].append(
            "%d webfont declarations found. Confirm each one before removal: a "
            "self-hosted font may be satisfying a CSP rather than styling anything."
            % len(icons["webfonts"]))
    if len(templates["bases"]) > 1:
        report["questions"].append(
            "There are %d base templates (%s). Confirm which are in scope."
            % (len(templates["bases"]),
               ", ".join(b["template"] for b in templates["bases"][:4])))
    if variables["crystalline_present"]:
        report["warnings"].append(
            "this repository already carries the Crystalline tokens; treat the run "
            "as a re-run and report drift rather than reinstalling")
    return report


# ---------------------------------------------------------------- baseline


def baseline_view(report):
    """The parts of a report a re-run is compared on, as sets of strings.

    Line numbers are left out on purpose: an edit above a hit moves it, and a
    diff listing every moved line buries the one change that matters. Missing
    keys read as empty, so an older report still compares.
    """
    frameworks = report.get("frameworks") or {}
    icons = report.get("icons_and_fonts") or {}
    dark = report.get("dark_mode") or {}
    templates = (report.get("stack") or {}).get("templates") or {}
    return {
        "frameworks_used": {name for name, record in frameworks.items()
                            if isinstance(record, dict)
                            and (record.get("used") or record.get("present"))},
        "icon_packages": set(icons.get("icon_packages") or []),
        "icon_font_files": {hit["file"] for hit in icons.get("icon_font_glyphs") or []},
        "webfonts": {"%s: %s" % (hit.get("file"), hit.get("snippet"))
                     for hit in icons.get("webfonts") or []},
        "dark_mode": {"%s=%s" % (field, dark.get(field))
                      for field in ("present", "mechanism", "persistence",
                                    "cookie_name", "anti_flash_script")},
        "crystalline_present": {"%s" % bool(
            (report.get("css_variables") or {}).get("crystalline_present"))},
        "orphan_templates": set(templates.get("orphans") or []),
        "surfaces": {"%s (%s)" % (s.get("kind"), s.get("count", s.get("components")))
                     for s in report.get("surfaces") or []},
    }


def compare_to_baseline(report, baseline, path):
    """{section: {added, removed}} between a saved audit and this one."""
    before, after = baseline_view(baseline), baseline_view(report)
    changes = {key: {"added": sorted(after[key] - before[key]),
                     "removed": sorted(before[key] - after[key])}
               for key in after}
    return {
        "file": str(path),
        "generated_at": baseline.get("generated_at"),
        "schema_version": baseline.get("schema_version"),
        "changed": sorted(key for key, diff in changes.items()
                          if diff["added"] or diff["removed"]),
        "changes": changes,
    }


def write_summary(report, stream):
    write = stream.write
    frameworks = report["frameworks"]
    dark = report["dark_mode"]
    variables = report["css_variables"]
    icons = report["icons_and_fonts"]
    react = report["stack"]["react"]

    write("audit_frontend: root %s\n" % report["root"])
    write("  surfaces      %s\n" % (", ".join(
        "%s (%s)" % (s["kind"], s.get("count", s.get("components")))
        for s in report["surfaces"]) or "none"))
    write("  track         %-15s (%s) — %s\n" % (
        report["track"]["decision"], report["track"]["confidence"],
        report["track"]["rationale"]))
    write("  react         %s        bundler %s\n" % (
        "%s (%s)" % (react["version"] or "unversioned",
                     "runtime" if react["runtime_dependency"] else "sources")
        if react["present"] else "absent",
        report["stack"]["bundler"]["name"] or "none"))
    write("  frameworks    bootstrap css: %s | bootstrap js: %s | tabler: %s | tailwind: %s\n" % (
        "used" if frameworks["bootstrap"]["used"] else
        ("declared, unused" if frameworks["bootstrap"]["declared"] else "absent"),
        "present" if frameworks["bootstrap_js"]["present"] else "absent",
        "framework" if frameworks["tabler"]["framework_present"] else
        ("icon names only (%d)" % frameworks["tabler"]["icon_class_names"]
         if frameworks["tabler"]["icon_class_names"] else "absent"),
        "used" if frameworks["tailwind"]["used"] else
        ("declared, unused" if frameworks["tailwind"]["declared"] else "absent")))
    write("  dark mode     %s\n" % (
        "%s, %s%s, anti-flash %s" % (
            dark["mechanism"], dark["persistence"],
            " (%s)" % dark["cookie_name"] if dark["cookie_name"] else "",
            "yes" if dark["anti_flash_script"] else "no")
        if dark["present"] else "absent"))
    write("  tokens        %d custom properties, %d --color-*%s\n" % (
        variables["total"], variables["color_tokens"],
        "  -> Crystalline already present" if variables["crystalline_present"] else ""))
    write("  icons         inline svg %d, icon packages %d, webfonts %d, font files %d\n"
          % (icons["inline_svg"], len(icons["icon_packages"]),
             len(icons["webfonts"]), icons["font_file_count"]))
    write("  counts        %d templates, %d components, %d css files, %d colour literals\n"
          % (report["counts"]["templates"], report["counts"]["components"],
             report["counts"]["css_files"], report["counts"]["colour_literals"]))
    baseline = report.get("baseline")
    if baseline:
        write("  baseline      %s against %s (%s)\n" % (
            "%d sections changed" % len(baseline["changed"]) if baseline["changed"]
            else "no change", baseline["file"], baseline["generated_at"]))
        for key in baseline["changed"]:
            diff = baseline["changes"][key]
            write("    %-17s %s\n" % (key, "; ".join(
                ["+ %s" % item for item in diff["added"]]
                + ["- %s" % item for item in diff["removed"]])))
    write("  questions     %d\n" % len(report["questions"]))
    for warning in report["warnings"]:
        write("  ! %s\n" % warning)
    write("audit_frontend: %d files scanned, %d skipped, JSON on stdout\n"
          % (report["scan"]["files_seen"], report["scan"]["files_skipped"]))


def check_root(root):
    resolved = Path(root).resolve()
    if not resolved.is_dir():
        raise Refusal("%s is not a directory" % root)
    if resolved == Path(resolved.anchor):
        raise Refusal("refusing to walk the filesystem root")
    if resolved == Path.home():
        raise Refusal("refusing to walk the home directory")
    unsafe = {"node_modules", "site-packages", ".git"} & set(resolved.parts)
    if unsafe:
        raise Refusal("refusing a root inside %s" % ", ".join(sorted(unsafe)))
    return resolved


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inventory a repository's frontend for a Crystalline redesign.")
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--json-only", action="store_true",
                        help="suppress the human summary on stderr")
    parser.add_argument("--issue-number", default=None,
                        help="ticket number, echoed into the report so the skill "
                             "can name ISSUE-<n>-redesign.md")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--include-dir", action="append", default=[],
                        help="scan a directory the defaults would skip")
    parser.add_argument("--exclude-dir", action="append", default=[])
    parser.add_argument("--baseline", metavar="AUDIT_JSON", default=None,
                        help="a report saved from an earlier run; the output gains "
                             "a baseline section listing what was added or removed "
                             "per section (frameworks used, icon packages and "
                             "glyphs, webfonts, dark mode, crystalline_present, "
                             "orphan templates, surfaces)")
    args = parser.parse_args(argv)

    try:
        root = check_root(args.root)
    except Refusal as exc:
        sys.stderr.write("audit_frontend: %s\n" % exc)
        return 2

    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            sys.stderr.write("audit_frontend: cannot read baseline %s: %s\n"
                             % (args.baseline, exc))
            return 1
        if not isinstance(baseline, dict) or baseline.get("tool") != "audit_frontend.py":
            sys.stderr.write("audit_frontend: %s is not an audit_frontend.py report\n"
                             % args.baseline)
            return 1

    try:
        scan = Scan(root, args.max_files, args.exclude_dir, args.include_dir)
        report = build_report(scan, args)
    except OSError as exc:
        sys.stderr.write("audit_frontend: %s\n" % exc)
        return 1

    if baseline is not None:
        report["baseline"] = compare_to_baseline(report, baseline, args.baseline)
        if baseline.get("schema_version") != SCHEMA_VERSION:
            report["warnings"].append(
                "the baseline is schema %s and this report is %s; sections the "
                "older one lacks compare as empty"
                % (baseline.get("schema_version"), SCHEMA_VERSION))

    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    if not args.json_only:
        write_summary(report, sys.stderr)
    return 3 if report["track"]["decision"] == "none" else 0


if __name__ == "__main__":
    sys.exit(main())
