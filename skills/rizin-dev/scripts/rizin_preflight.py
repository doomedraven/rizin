#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Deterministic pre-commit preflight checker for rizinorg/rizin worktrees.

Inspects `git status` and added lines in `git diff <base>` (plus untracked
files) for high-signal recurring defects and prints the exact triggered
`test/db/` suites and linters based on changed paths.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import subprocess
import sys


@dataclass
class Finding:
    """Single preflight diagnostic."""

    level: str  # "ERROR" or "WARN"
    code: str
    path: str
    line: int
    message: str


_CONTAINER_TYPES = r"(?:RzPVector|RzList|RzVector|Ht(?:PP|UP|SP|UU|PU|SS))"
_RE_CONTAINER_DECL = re.compile(
    rf"^(?:static\s+)?(?:RZ_API\s+)?(?:RZ_IPI\s+)?"
    rf"(?:(?:RZ_(?:OWN|BORROW|NULLABLE|NONNULL)|const)\s+)*{_CONTAINER_TYPES}\s*\*"
)
_RE_FUNC_DEF = re.compile(
    r"^(?:static\s+|RZ_API\s+|RZ_IPI\s+)?[\w\s\*]+?\b([a-zA-Z_]\w*)\s*\([^;]*\)\s*\{?\s*$"
)
_RE_UNCHECKED_INSERT = re.compile(
    r"^\s*(?:ht_(?:pp|up|sp|uu|pu|ss)_(?:insert|update)|"
    r"rz_(?:list_append|pvector_push|vector_push))\s*\("
)
_RE_INLINE_ALLOC = re.compile(r"\b(?:rz_str_dup|RZ_NEW\w*|malloc|calloc|strdup)\s*\(")
_RE_UT64_LOOP = re.compile(r"\bfor\s*\(\s*ut64\s+(\w+)\s*=[^;]+;\s*\1\s*\+[^;]+<=")
_RE_XTR_BOGUS_ARCH = re.compile(
    r'meta->arch\s*=\s*rz_str_dup\s*\(\s*"(?:Assembly|NativeBinary|Script|Unknown|DepsJson|Symbols)'
)


def _git(repo: Path, args: list[str], check: bool = True) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()}"
        )
    return res.stdout


def _parse_added_lines(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Return {rel_path: [(new_lineno, line_text), ...]} for added diff lines."""
    added: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:]
            added.setdefault(cur_file, [])
        elif raw.startswith("+++ /dev/null"):
            cur_file = None
        elif raw.startswith("@@ "):
            match = re.search(r"\+(\d+)", raw)
            if match:
                cur_line = int(match.group(1))
        elif cur_file is not None:
            if raw.startswith("+") and not raw.startswith("+++"):
                added[cur_file].append((cur_line, raw[1:]))
                cur_line += 1
            elif not raw.startswith("-"):
                cur_line += 1
    return added


def _collect_untracked_lines(repo: Path, rel_path: str) -> list[tuple[int, str]]:
    full = repo / rel_path
    if not full.is_file() or full.is_symlink():
        return []
    try:
        text = full.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [(idx + 1, line) for idx, line in enumerate(text.splitlines())]


def _check_status(repo: Path, findings: list[Finding]) -> tuple[list[str], list[str]]:
    """Inspect `git status --porcelain`; return (changed_paths, untracked_paths)."""
    out = _git(repo, ["status", "--porcelain"])
    changed: list[str] = []
    untracked: list[str] = []
    for raw in out.splitlines():
        if len(raw) < 4:
            continue
        code = raw[:2]
        path = raw[3:]
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        if path == "AGENTS.md":
            findings.append(
                Finding(
                    "ERROR", "AGENTS_MD", path, 0, "AGENTS.md must never be edited."
                )
            )
        if path == "test/bins" or path.startswith("subprojects/"):
            if (repo / path).is_symlink():
                findings.append(
                    Finding(
                        "ERROR",
                        "STRAY_SYMLINK",
                        path,
                        0,
                        "Worktree dep symlink present; run rizin_worktree_deps.py unlink.",
                    )
                )
            continue
        if path == ".sync_disk_db":
            findings.append(
                Finding(
                    "ERROR",
                    "STRAY_ARTIFACT",
                    path,
                    0,
                    "Untracked .sync_disk_db from test_sdb_sdb; remove it.",
                )
            )
            continue
        if code == "??":
            untracked.append(path)
        else:
            changed.append(path)
    return changed, untracked


def _check_unit_test_file(
    path: str, lines: list[tuple[int, str]], findings: list[Finding]
) -> None:
    core_cmd_lines: list[int] = []
    for lineno, text in lines:
        if text.strip().startswith(("//", "/*", "*")):
            continue
        if re.search(r'"[^"]*bins/[^"]*"', text):
            findings.append(
                Finding(
                    "ERROR",
                    "UNIT_TEST_BINS",
                    path,
                    lineno,
                    "test/unit/ references `bins/...` (move to test/integration/ with `../unit/minunit.h`).",
                )
            )
        if re.search(r"\brz_core_cmd(?:0|_str)\s*\(", text):
            core_cmd_lines.append(lineno)
    if core_cmd_lines:
        findings.append(
            Finding(
                "WARN",
                "UNIT_TEST_CORE_CMD",
                path,
                core_cmd_lines[0],
                f"{len(core_cmd_lines)} rz_core_cmd* call(s) in test/unit/ "
                "(prefer direct C APIs or test/integration/).",
            )
        )


def _check_xtr_line(
    path: str, lineno: int, text: str, cur_func: str, findings: list[Finding]
) -> None:
    in_oneshot = cur_func.startswith(("oneshot", "extract"))
    if in_oneshot and "bin->cur->xtr_obj" in text:
        findings.append(
            Finding(
                "WARN",
                "XTR_SHARED_OBJ",
                path,
                lineno,
                f"Avoid caching bin->cur->xtr_obj inside {cur_func}(); parse locally and free.",
            )
        )
    if re.search(r"meta->libname\s*=\s*rz_str_dup\s*\(", text):
        findings.append(
            Finding(
                "WARN",
                "XTR_UNSANITIZED_LIBNAME",
                path,
                lineno,
                "Sanitize meta->libname (flatten '/', '\\\\', '..', ':', '?') for rz-bin -x.",
            )
        )
    if _RE_XTR_BOGUS_ARCH.search(text):
        findings.append(
            Finding(
                "ERROR",
                "XTR_BOGUS_ARCH",
                path,
                lineno,
                "meta->arch overwrites o->info->arch; do not store entry-type labels.",
            )
        )


def _check_io_and_bounds(
    path: str,
    idx: int,
    lines: list[tuple[int, str]],
    findings: list[Finding],
) -> None:
    lineno, text = lines[idx]
    if "rz_io_read_at_mapped" in text:
        window = "\n".join(t for _, t in lines[max(0, idx - 8) : idx + 1])
        if re.search(r"\b(?:malloc|RZ_NEWS)\s*\(", window):
            findings.append(
                Finding(
                    "WARN",
                    "IO_READ_MAPPED_UNINIT",
                    path,
                    lineno,
                    "rz_io_read_at_mapped() skips memset when !io->ff; use RZ_NEWS0 or rz_io_nread_at().",
                )
            )
        elif re.search(r"\but8\s+\w+\s*\[[^\]]+\]\s*;", window):
            findings.append(
                Finding(
                    "WARN",
                    "IO_READ_MAPPED_STACK_UNINIT",
                    path,
                    lineno,
                    "rz_io_read_at_mapped() skips memset when !io->ff; zero-init stack buffer (`= { 0 }`).",
                )
            )
        if re.search(r"rz_io_read_at_mapped\s*\([^)]*,\s*\(int\)", text):
            findings.append(
                Finding(
                    "ERROR",
                    "INT_LEN_CAST",
                    path,
                    lineno,
                    "Do not cast rz_io_read_at_mapped() length through `(int)` (sign-extends to size_t).",
                )
            )
    if re.search(r"rz_analysis_op\s*\([^)]*,\s*\(int\)", text):
        findings.append(
            Finding(
                "WARN",
                "INT_LEN_CAST",
                path,
                lineno,
                "Avoid casting rz_analysis_op() length through `(int)` (takes ut64).",
            )
        )
    if _RE_UT64_LOOP.search(text):
        findings.append(
            Finding(
                "WARN",
                "UT64_LOOP_WRAP",
                path,
                lineno,
                "Loop condition `cur + step <= end` can wrap near UT64_MAX; use subtraction or UT64_ADD_OVFCHK.",
            )
        )


_GROUPED_MESSAGES = (
    (
        "BINDGEN_ANNOTATION",
        "{n} container function signature(s) without `/*<Type *>*/` "
        "(checked by bindgen-linter on static helpers too).",
    ),
    (
        "UNCHECKED_BUF_APPEND",
        "{n} unchecked rz_buf_append_bytes() call(s) (returns false on OOM).",
    ),
    (
        "GET_ARG_IDX_HAZARD",
        "{n} rz_analysis_function_get_arg_idx() call(s); verify librz/arch/fcn.c "
        "frees args and checks index >= len.",
    ),
)


def _is_unannotated_container_sig(text: str, stripped: str) -> bool:
    return (
        _RE_CONTAINER_DECL.match(text) is not None
        and "/*<" not in text
        and "=" not in stripped
        and "(" in stripped
        and not stripped.endswith("\\")
    )


def _emit_grouped_findings(
    path: str, grouped: dict[str, list[int]], findings: list[Finding]
) -> None:
    for code, msg_tpl in _GROUPED_MESSAGES:
        hits = grouped.get(code)
        if hits:
            findings.append(
                Finding("WARN", code, path, hits[0], msg_tpl.format(n=len(hits)))
            )


def _check_c_file(
    path: str, lines: list[tuple[int, str]], findings: list[Finding]
) -> None:
    full_added = "\n".join(text for _, text in lines)
    in_xtr_plugin = path.startswith("librz/bin/p/bin_xtr_")
    in_librz = path.startswith("librz/")
    cur_func = ""
    grouped: dict[str, list[int]] = {}

    for idx, (lineno, text) in enumerate(lines):
        stripped = text.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue

        if not text.startswith(("\t", " ")):
            fmatch = _RE_FUNC_DEF.match(text)
            if fmatch:
                cur_func = fmatch.group(1)

        if re.search(r"\bRZ_BORROW\s+const\b", text):
            findings.append(
                Finding(
                    "ERROR",
                    "RZ_BORROW_CONST",
                    path,
                    lineno,
                    "Drop `RZ_BORROW` before `const` (`const` already implies borrow).",
                )
            )

        _check_io_and_bounds(path, idx, lines, findings)

        if re.search(r"\brz_analysis_class_(?:vtable|base)_set\s*\(", text):
            window = "\n".join(t for _, t in lines[idx : min(len(lines), idx + 12)])
            if not re.search(
                r"(?:rz_analysis_class_(?:vtable|base)_fini|free\s*\([^)]*\.id\s*\))",
                window,
            ):
                findings.append(
                    Finding(
                        "WARN",
                        "CLASS_ID_LEAK",
                        path,
                        lineno,
                        "rz_analysis_class_{vtable,base}_set() allocates ->id when NULL; call *_fini() or free(*.id).",
                    )
                )

        if (
            _RE_UNCHECKED_INSERT.match(text)
            and not re.search(r"\bNULL\s*\)\s*;", text)
            and _RE_INLINE_ALLOC.search(text)
        ):
            findings.append(
                Finding(
                    "WARN",
                    "UNCHECKED_CONTAINER_INSERT",
                    path,
                    lineno,
                    "Unchecked container insert/push with inline allocation leaks on OOM/failure.",
                )
            )

        if re.match(r"^\s*rz_buf_append_bytes\s*\(", text):
            grouped.setdefault("UNCHECKED_BUF_APPEND", []).append(lineno)

        if re.search(r"\brz_p?vector_pop_front\s*\(", text):
            findings.append(
                Finding(
                    "WARN",
                    "POP_FRONT_QUADRATIC",
                    path,
                    lineno,
                    "rz_p?vector_pop_front() is O(N) memmove; avoid inside loops.",
                )
            )

        if "rz_analysis_function_get_arg_idx" in text and path != "librz/arch/fcn.c":
            grouped.setdefault("GET_ARG_IDX_HAZARD", []).append(lineno)

        if re.search(r'\bstrcmp\s*\([^,]+,\s*"__', text):
            findings.append(
                Finding(
                    "WARN",
                    "MACHO_BARE_SECTNAME",
                    path,
                    lineno,
                    "Mach-O sections are formatted `<idx>.<segname>.<sectname>`; prefer suffix check over strcmp.",
                )
            )

        if re.search(r"\brz_strf\s*\(\s*[a-zA-Z_]\w*\s*->", text):
            findings.append(
                Finding(
                    "WARN",
                    "RZ_STRF_PTR",
                    path,
                    lineno,
                    "rz_strf() requires a fixed-size stack char array (never a pointer).",
                )
            )

        if in_librz and _is_unannotated_container_sig(text, stripped):
            grouped.setdefault("BINDGEN_ANNOTATION", []).append(lineno)

        if in_xtr_plugin:
            _check_xtr_line(path, lineno, text, cur_func, findings)

    _emit_grouped_findings(path, grouped, findings)

    if "rz_analysis_function_set_var" in full_added:
        findings.append(
            Finding(
                "WARN",
                "SET_VAR_BORROW",
                path,
                0,
                "Verify rz_analysis_function_set_var() `type` arg (RZ_BORROW) is freed on both success and failure.",
            )
        )

    if in_librz and "rz_buf_size(" in full_added and "UT64_MAX" not in full_added:
        findings.append(
            Finding(
                "WARN",
                "BUF_SIZE_UT64_MAX",
                path,
                0,
                "rz_buf_size() can return UT64_MAX on error; verify it is rejected before arithmetic.",
            )
        )

    if (
        "rz_type_db_update_base_type" in full_added
        and "->name = rz_str_dup" in full_added
    ):
        findings.append(
            Finding(
                "WARN",
                "BASE_TYPE_NULL_NAME",
                path,
                0,
                "rz_type_db_update_base_type() does not free `type` when `type->name == NULL`; verify OOM check.",
            )
        )


def _check_added_content(
    added: dict[str, list[tuple[int, str]]], findings: list[Finding]
) -> None:
    """Run static pattern checks on added lines."""
    for path, lines in sorted(added.items()):
        if not lines:
            continue
        if path == "AGENTS.md":
            findings.append(
                Finding(
                    "ERROR", "AGENTS_MD", path, 0, "AGENTS.md must never be edited."
                )
            )
            continue
        if path.startswith("test/unit/") and path.endswith((".c", ".h")):
            _check_unit_test_file(path, lines, findings)
        if not path.endswith((".c", ".h", ".inc")):
            continue
        if path in (
            "librz/core/cmd_descs/cmd_descs.c",
            "librz/core/cmd_descs/cmd_descs.h",
        ):
            continue
        _check_c_file(path, lines, findings)


def _check_commit(repo: Path, findings: list[Finding]) -> None:
    msg = _git(repo, ["log", "-1", "--format=%B"])
    if "Co-authored-by agent:" not in msg:
        findings.append(
            Finding(
                "ERROR",
                "MISSING_TRAILER",
                "HEAD",
                0,
                "HEAD commit message is missing `Co-authored-by agent: <AGENT>/<MODEL>` trailer.",
            )
        )
    subject = msg.splitlines()[0] if msg.splitlines() else ""
    if re.match(r"^(?:feat|fix|chore|docs|refactor|test|ci)(?:\([^)]*\))?:", subject):
        findings.append(
            Finding(
                "WARN",
                "CONVENTIONAL_PREFIX",
                "HEAD",
                0,
                f"Commit subject uses prefix `{subject[:20]}...`; use capitalized imperative subject.",
            )
        )
    if len(subject) > 100:
        findings.append(
            Finding(
                "WARN",
                "SUBJECT_TOO_LONG",
                "HEAD",
                0,
                f"Commit subject is {len(subject)} chars (keep <= 100).",
            )
        )


def _triggered_checks(all_paths: set[str]) -> list[str]:
    checks: list[str] = []
    if "librz/bin/meson.build" in all_paths or any(
        p.startswith("librz/bin/p/") for p in all_paths
    ):
        checks.append("rz-test: db/cmd/cmd_list db/tools/rz_bin")
    if any(re.match(r"librz/arch/types/cc-.*\.sdb\.txt$", p) for p in all_paths):
        checks.append("rz-test (installed prefix): db/cmd/cmd_k")
    if any(p.startswith(("librz/arch/types/", "librz/type/")) for p in all_paths):
        checks.append(
            "rz-test (installed prefix): db/cmd/types db/analysis/vars db/cmd/dwarf"
        )
    if any(
        (
            p
            in (
                "librz/arch/vtable.c",
                "librz/arch/no_rtti.c",
                "librz/arch/class.c",
                "librz/arch/rtti.c",
            )
            or "rtti" in p
        )
        for p in all_paths
        if p.startswith("librz/arch/")
    ):
        checks.append(
            "rz-test: db/cmd/cmd_acll db/cmd/cmd_ac db/analysis/classes db/abi/"
        )
    if any(
        p.startswith("librz/core/cmd_descs/") and p.endswith(".yaml") for p in all_paths
    ):
        checks.append(
            "cmd_descs: yamllint, cmd_descs_generate.py, "
            "python3 sys/check_cmd_json_modes.py --base origin/dev, "
            "rz-test db/cmd/cmd_help db/json/json4"
        )
    if any(p.endswith(".py") for p in all_paths):
        checks.append("python: black --check, pylint --disable=R1737")
    if any(p.startswith("test/unit/") for p in all_paths):
        checks.append(
            "unit: unlink test/bins FIRST, then `meson test --suite unit --no-rebuild`"
        )
    return checks


def main() -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Path to git worktree")
    parser.add_argument("--base", default="origin/dev", help="Base ref for diff")
    parser.add_argument(
        "--check-commit",
        action="store_true",
        help="Also validate HEAD commit message trailer and subject style",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as errors",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output",
    )
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    findings: list[Finding] = []

    changed, untracked = _check_status(repo, findings)
    added = _parse_added_lines(_git(repo, ["diff", "--unified=0", args.base]))
    for rel in untracked:
        added[rel] = _collect_untracked_lines(repo, rel)

    _check_added_content(added, findings)
    if args.check_commit:
        _check_commit(repo, findings)

    errors = [f for f in findings if f.level == "ERROR"]
    warns = [f for f in findings if f.level == "WARN"]
    triggered = _triggered_checks(set(changed) | set(untracked) | set(added.keys()))

    if args.as_json:
        print(
            json.dumps(
                {
                    "errors": len(errors),
                    "warnings": len(warns),
                    "findings": [asdict(f) for f in errors + warns],
                    "triggered": triggered,
                },
                indent=2,
            )
        )
    else:
        for item in errors + warns:
            loc = f"{item.path}:{item.line}" if item.line else item.path
            print(f"[{item.level}] {item.code} {loc} — {item.message}")
        if triggered:
            print("\nTriggered checks for changed paths:")
            for chk in triggered:
                print(f"  - {chk}")
        print(f"\nSummary: {len(errors)} error(s), {len(warns)} warning(s)")

    if errors or (args.strict and warns):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
