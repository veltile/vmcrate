#!/usr/bin/env python3
"""Documentation checker for the vmcrate release candidate.

Run from the worktree root as:  python3 -I scripts/check-docs.py

Exit status 0 = clean, 1 = errors printed.

Rules over every tracked ``*.md`` file:

1.  Every relative Markdown link must resolve on disk. Skipped targets:
    ``http(s)://``, ``mailto:``, pure ``#anchor``; the ``#anchor`` part is
    stripped before checking. Links may point at files or directories.
2.  No unknown or removed CLI verb is advertised. Every occurrence of
    ``vmcrate <word>`` in a command-invocation position (backticks, fenced
    code, or start of a line after an optional ``$``/``>`` prompt) must have
    ``<word>`` in {project, --help, -h, --version, -V}. In prose, the exact
    removed verbs (the round-2 gate list) are still flagged wherever they
    appear, substring-wise, so e.g. ``vmcrate stops`` is caught just like the
    gate grep catches it. ``__net-holder`` must not appear at all.
    Both rules skip the history/archive/test paths: ``docs/releases/``,
    ``docs/adr/``, ``docs/migration/``, ``tests/`` — release notes and ADRs
    legitimately describe superseded surfaces.
3.  ``README.md`` and ``README.ru.md`` must show the same set of ``vmcrate …``
    command lines (compared as a normalized set, prompts stripped).

Standard library only.
"""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
import sys

# Paths rule (2) skips (task D7); rule (1) skips them for the same reason —
# they legitimately reference files that were deleted with the old surface.
SKIP_PREFIXES = (
    "docs/releases/",
    "docs/adr/",
    "docs/migration/",
    "tests/",
)

ALLOWED_TOKENS = {"project", "--help", "-h", "--version", "-V"}

# The removed verbs, verbatim from the round-2 gate grep.
REMOVED_VERBS = (
    "create", "start", "stop", "ps", "ls", "rm", "compose", "run", "init",
    "doctor", "logs", "stats", "exec", "info", "cp", "sync", "delegate",
    "sandboxes", "build",
)

REMOVED_VERB_RE = re.compile(
    r"vmcrate\s+(?:" + "|".join(re.escape(verb) for verb in REMOVED_VERBS) + r")"
)
# Next token after "vmcrate " up to whitespace or a backtick.
TOKEN_RE = re.compile(r"vmcrate[ \t]+([^\s`]+)")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]*)\)")
PROMPT_RE = re.compile(r"^(?:[$>]\s+)+")


def tracked_markdown_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "*.md"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return sorted(line for line in out.splitlines() if line)


def is_skipped(path: str) -> bool:
    normalized = path.replace(os.sep, "/")
    return any(normalized.startswith(prefix) for prefix in SKIP_PREFIXES)


def link_errors(path: str, lines: list[str]) -> list[str]:
    errors: list[str] = []
    base_dir = posixpath.dirname(path)
    for number, line in enumerate(lines, start=1):
        # Deliberately light parsing: a link-shaped pattern inside a code
        # block is still checked, which errs towards strictness.
        for match in LINK_RE.finditer(line):
            target = match.group(1).strip()
            if not target or target.startswith("#"):
                continue
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1].strip()
                if not target or target.startswith("#"):
                    continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            if posixpath.isabs(target):
                resolved = posixpath.normpath(target.lstrip("/"))
            else:
                resolved = posixpath.normpath(posixpath.join(base_dir, target))
            if not os.path.lexists(resolved):
                errors.append(
                    f"{path}:{number}: broken link: {match.group(1)!r} "
                    f"(resolves to {resolved!r})"
                )
    return errors


def verb_errors(path: str, lines: list[str]) -> list[str]:
    errors: list[str] = []
    in_fence = False
    for number, line in enumerate(lines, start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        # Removed verbs are flagged in every context, substring-wise.
        for match in REMOVED_VERB_RE.finditer(line):
            errors.append(
                f"{path}:{number}: removed CLI verb advertised: {match.group(0)!r}"
            )
        if "__net-holder" in line:
            errors.append(f"{path}:{number}: internal helper '__net-holder' in documentation")
        if in_fence or "`" in line:
            contexts: list[str] = []
            if in_fence:
                contexts.append(line)
            contexts.extend(span for span in line.split("`")[1::2] if span)
            for context in contexts:
                stripped = PROMPT_RE.sub("", context.strip())
                if not stripped.startswith("vmcrate") and "vmcrate" not in context:
                    continue
                for match in TOKEN_RE.finditer(stripped):
                    token = match.group(1)
                    if token not in ALLOWED_TOKENS:
                        errors.append(
                            f"{path}:{number}: unknown CLI verb after vmcrate: "
                            f"{match.group(0)!r} (allowed: project, --help, -h, "
                            "--version, -V)"
                        )
    return errors


def extract_command_lines(path: str, lines: list[str]) -> set[str]:
    """Command lines a README shows: line-start or backticked vmcrate runs."""
    commands: set[str] = set()
    for line in lines:
        stripped = PROMPT_RE.sub("", line.strip())
        candidates: list[str] = []
        if stripped.startswith("vmcrate"):
            candidates.append(stripped)
        for span in line.split("`")[1::2]:
            span = PROMPT_RE.sub("", span.strip())
            if span.startswith("vmcrate"):
                candidates.append(span)
        for candidate in candidates:
            run = TOKEN_RE.match(candidate)
            if run:
                # Normalise internal whitespace so wrapped lines compare equal.
                commands.add(re.sub(r"\s+", " ", candidate).strip())
    return commands


def main() -> int:
    files = tracked_markdown_files()
    errors: list[str] = []
    for path in files:
        try:
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError as error:
            errors.append(f"{path}:0: cannot read: {error}")
            continue
        errors.extend(link_errors(path, lines) if not is_skipped(path) else [])
        if not is_skipped(path):
            errors.extend(verb_errors(path, lines))

    readme_en = {"README.md": None, "README.ru.md": None}
    for path in readme_en:
        if path in files:
            with open(path, encoding="utf-8") as handle:
                readme_en[path] = extract_command_lines(path, handle.read().splitlines())
    if readme_en["README.md"] is not None and readme_en["README.ru.md"] is not None:
        en, ru = readme_en["README.md"], readme_en["README.ru.md"]
        for label, extra in (
            ("only in README.md", en - ru),
            ("only in README.ru.md", ru - en),
        ):
            for command in sorted(extra):
                errors.append(
                    "README command mismatch: "
                    f"{label}: {command!r}"
                )

    if errors:
        for error in errors:
            print(error)
        print(f"check-docs: {len(errors)} error(s) over {len(files)} tracked .md files")
        return 1
    print(f"check-docs: OK ({len(files)} tracked .md files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
