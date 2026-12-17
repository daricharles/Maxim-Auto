# Audit checklist

Step 1 of the workflow, and the only step that always happens. It produces
`ISSUE-<n>-redesign.md` in the repository root from
`templates/ISSUE-redesign.md`.

`scripts/audit_frontend.py` does the inventory. This file says what to do with
it: what to confirm by hand, what belongs in each section of the document, and
how to read the detection traps. When to stop and ask is decided in one place,
the gates list in `SKILL.md` step 1.

## Run it

```bash
python3 <skill>/scripts/audit_frontend.py . --issue-number 42 > ISSUE-42-redesign.audit.json
```

JSON on stdout, a summary on stderr. Exit 0 audit complete, 1 IO error,
2 refusal, 3 no frontend found. Keep the JSON beside the document: the verify
step and any re-run compare against it with `--baseline`.

## Confirm by hand

The script informs the audit; it does not replace reading the code. Five things
are worth a minute each, because a wrong answer here costs a day later:

1. **Open the base template, or the layout component.** The script reports which
   one is extended most often. Read it. Where the stylesheets are linked, what
   the script order is, and what blocks exist decides how the shell fits.
2. **Check the second base template.** Repositories legitimately have more than
   one — a legacy area, a print view, an admin surface. The script reports all
   of them with their extend counts. Decide, in writing, which are in scope.
3. **Look at one real page of each kind** — a list, a form, a detail page. That
   tells you what the migration actually involves, which a class-name count
   does not.
4. **Check anything reported `confidence: low` or carrying a note.** Those are
   the cases the script deliberately refused to guess.
5. **Check `scan.nested_repositories`.** The script skips `.claude/` and every
   subdirectory with its own `.git` — worktrees, pinned copies, vendored
   checkouts. If one of them is the project's real frontend, a submodule for
   instance, re-run with `--include-dir <name>`.

## Filling the document

**Background** — what the frontend is today, from the audit. Facts, not
adjectives. The stack, how pages are assembled, where the styling comes from.

**Audit** — the table, from the JSON. Every row, including the ones that say
"absent"; a reviewer needs to know a thing was looked for.

**Scope** — one row per template or route, all `todo`. This table is the
progress record and the thing that makes a large diff reviewable. Derive it from
`surfaces[].bases` and the extends graph, or from the route inventory. Mark
anything deliberately excluded here, with its reason, rather than leaving it
out — a missing row reads as an oversight.

**Deliverable** — what gets added, what gets removed, what is kept on purpose.
The removals come from `removals_proposed` with the risk levels; anything marked
`high` goes into the step 1 scope question before it is deleted.

**Open questions** — every question with its answer, or the assumption made and
why. This is the first section a reviewer should read.

## Reading the traps

The script defuses four detection traps and says so in `warnings`. Do not undo
them by hand:

- **React in build tooling only.** `@types/react` and `eslint-plugin-react` with
  no runtime dependency and no JSX is not a React frontend.
- **Stale build output.** A `.next/` directory is not a framework; the
  dependency is.
- **Tailwind declared but unused.** A config file is not usage. This becomes a
  question, never a removal.
- **`icon-tabler-*` class names with no Tabler stylesheet.** Those are inline
  SVGs, which is the target state. Removing "Tabler" there would remove the
  thing the redesign is meant to produce.
