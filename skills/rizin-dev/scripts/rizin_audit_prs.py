#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Audit open GitHub pull requests for CI status, merge conflicts, stacks, and diff hygiene.

Avoids `gh pr list --json statusCheckRollup` HTTP 504 timeouts on large PR sets by
fetching PR metadata first and querying REST check-runs + commit statuses in parallel.
Conflict file discovery uses read-only 3-argument `git merge-tree` (no writes to `.git`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

# Common non-magic literals skipped by --check-magic
COMMON_SAFE_NUMS = {
    "0",
    "1",
    "2",
    "8",
    "16",
    "32",
    "64",
    "128",
    "0x0",
    "0x1",
    "0x00",
    "0x01",
    "0xff",
    "0xffff",
    "0xffffffff",
    "0xffffffffffffffff",
}
SHORT_HEX_MASKS = {"0x0f", "0x1f", "0x3f", "0x7f", "0x80", "0xf0", "0xfe"}
FAIL_CONCLUSIONS = {"failure", "timed_out", "action_required", "startup_failure"}
PENDING_STATUSES = {"queued", "in_progress", "waiting", "pending", "requested"}
MAX_PR_RANGE = 500
MAX_VIEW_PR_DIRECT = 20

DEPENDS_RE = re.compile(r"depends\s+on\s+#(\d+)", re.IGNORECASE)
NUM_LITERAL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(0[xX][0-9A-Fa-f]+[uUlL]*|[0-9]+[uUlL]*)(?![A-Za-z0-9_])"
)
STRING_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


@dataclass(frozen=True)
class AuditConfig:
    """Shared read-only configuration passed to per-PR audit workers."""

    repo: str
    repo_dir: Path | None
    base_ref: str
    worktrees: dict[str, str]
    ignore_cancelled: set[str]
    skip_ci: bool
    check_magic: bool
    check_trailers: str | None
    check_all_conflicts: bool


def run_cmd(
    cmd: list[str], cwd: Path | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess capturing UTF-8 stdout/stderr."""
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        check=check,
    )


def detect_repo_dir(explicit: str | None) -> Path | None:
    """Locate the git toplevel directory if inside a git repository."""
    start = Path(explicit).resolve() if explicit else Path.cwd()
    res = run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=start, check=False)
    if res.returncode == 0 and res.stdout.strip():
        return Path(res.stdout.strip())
    return None


def detect_github_repo(repo_dir: Path | None) -> str:
    """Detect GitHub OWNER/REPO from git origin remote or `gh repo view`."""
    if repo_dir:
        res = run_cmd(["git", "remote", "get-url", "origin"], cwd=repo_dir, check=False)
        if res.returncode == 0:
            match = re.search(
                r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", res.stdout.strip()
            )
            if match:
                return match.group(1)
    res = run_cmd(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        cwd=repo_dir,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    raise RuntimeError("Could not auto-detect GitHub repo; pass --repo OWNER/REPO")


def detect_author() -> str:
    """Detect the authenticated GitHub user login via `gh api user`."""
    res = run_cmd(["gh", "api", "user", "-q", ".login"], check=False)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    raise RuntimeError("Could not auto-detect GitHub user; pass --author LOGIN")


def detect_base_ref(repo_dir: Path | None, explicit: str | None) -> str:
    """Detect the default upstream base ref (e.g., origin/dev or origin/main)."""
    if explicit:
        return explicit
    if not repo_dir:
        return "origin/dev"
    for candidate in ("origin/dev", "origin/main", "origin/master"):
        res = run_cmd(
            ["git", "rev-parse", "--verify", "--quiet", candidate],
            cwd=repo_dir,
            check=False,
        )
        if res.returncode == 0:
            return candidate
    res = run_cmd(
        ["git", "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
        cwd=repo_dir,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip().removeprefix("refs/remotes/")
    return "origin/dev"


def parse_pr_specs(specs: list[str] | None) -> set[int] | None:
    """Parse PR selectors like ['7108,7261', '7386-7390', '#7399'] into PR numbers."""
    if not specs:
        return None
    nums: set[int] = set()
    for raw in specs:
        for token in raw.split(","):
            part = token.strip().lstrip("#")
            if not part:
                continue
            if "-" in part:
                bounds = part.split("-", 1)
                a_str = bounds[0].strip().lstrip("#")
                b_str = bounds[1].strip().lstrip("#")
                if not (a_str.isdigit() and b_str.isdigit()):
                    raise ValueError(f"Invalid PR range: {token!r}")
                start, end = int(a_str), int(b_str)
                if start > end:
                    raise ValueError(f"Inverted PR range: {token!r}")
                if end - start > MAX_PR_RANGE:
                    raise ValueError(f"PR range too large (>{MAX_PR_RANGE}): {token!r}")
                nums.update(range(start, end + 1))
            elif part.isdigit():
                nums.add(int(part))
            else:
                raise ValueError(f"Invalid PR number: {token!r}")
    return nums


def fetch_open_prs(
    repo: str, author: str | None, pr_filter: set[int] | None, limit: int
) -> list[dict[str, Any]]:
    """Fetch open PR metadata without statusCheckRollup."""
    fields = (
        "number,title,author,headRefName,headRefOid,baseRefName,"
        "isDraft,mergeable,reviewDecision,updatedAt,body"
    )
    if pr_filter and len(pr_filter) <= MAX_VIEW_PR_DIRECT:
        prs: list[dict[str, Any]] = []
        for num in sorted(pr_filter):
            res = run_cmd(
                ["gh", "pr", "view", str(num), "--repo", repo, "--json", fields],
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                prs.append(json.loads(res.stdout))
        return prs

    cmd = [
        "gh",
        "pr",
        "list",
        "--repo",
        repo,
        "--state",
        "open",
        "--limit",
        str(limit),
        "--json",
        fields,
    ]
    if author:
        cmd.extend(["--author", author])
    prs = json.loads(run_cmd(cmd).stdout)
    if pr_filter:
        prs = [pr for pr in prs if pr["number"] in pr_filter]
    return prs


def _collect_check_runs(
    repo: str, sha: str, ignore_cancelled: set[str]
) -> tuple[int, int, list[str], list[str]]:
    """Query GitHub Actions / App check-runs for a commit."""
    failed: list[str] = []
    pending: list[str] = []
    passed = 0
    total = 0

    res = run_cmd(
        ["gh", "api", f"repos/{repo}/commits/{sha}/check-runs?per_page=100"],
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return total, passed, failed, pending

    latest: dict[str, dict[str, Any]] = {}
    for run in json.loads(res.stdout).get("check_runs", []):
        name = run.get("name", "unknown")
        prev = latest.get(name)
        if not prev or run.get("id", 0) > prev.get("id", 0):
            latest[name] = run

    for name, run in latest.items():
        status = (run.get("status") or "").lower()
        conclusion = (run.get("conclusion") or "").lower()
        if status in PENDING_STATUSES:
            total += 1
            pending.append(name)
        elif conclusion in ("skipped", "neutral"):
            continue
        elif conclusion == "cancelled":
            if name.lower() not in ignore_cancelled:
                total += 1
                failed.append(f"{name} (cancelled)")
        elif conclusion in FAIL_CONCLUSIONS:
            total += 1
            failed.append(f"{name} ({conclusion})")
        else:
            total += 1
            if conclusion == "success":
                passed += 1
    return total, passed, failed, pending


def _collect_commit_statuses(
    repo: str, sha: str
) -> tuple[int, int, list[str], list[str]]:
    """Query legacy commit statuses (e.g., Codecov, AppVeyor) for a commit."""
    failed: list[str] = []
    pending: list[str] = []
    passed = 0
    total = 0

    res = run_cmd(["gh", "api", f"repos/{repo}/commits/{sha}/status"], check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return total, passed, failed, pending

    for status_item in json.loads(res.stdout).get("statuses", []):
        ctx = status_item.get("context", "status")
        state = (status_item.get("state") or "").lower()
        total += 1
        if state in ("failure", "error"):
            desc = (status_item.get("description") or "").strip()
            suffix = f": {desc[:60]}" if desc else ""
            failed.append(f"{ctx}{suffix}")
        elif state == "pending":
            pending.append(ctx)
        elif state == "success":
            passed += 1
    return total, passed, failed, pending


def fetch_commit_ci(repo: str, sha: str, ignore_cancelled: set[str]) -> dict[str, Any]:
    """Query both check-runs and commit statuses for a commit SHA."""
    runs = _collect_check_runs(repo, sha, ignore_cancelled)
    statuses = _collect_commit_statuses(repo, sha)
    total = runs[0] + statuses[0]
    passed = runs[1] + statuses[1]
    failed = sorted(runs[2] + statuses[2])
    pending = sorted(runs[3] + statuses[3])

    if failed:
        summary = "FAIL"
    elif pending:
        summary = "PENDING"
    elif total == 0:
        summary = "NONE"
    else:
        summary = "PASS"

    return {
        "summary": summary,
        "total": total,
        "passed": passed,
        "failed": failed,
        "pending": pending,
    }


def list_worktrees(repo_dir: Path | None) -> dict[str, str]:
    """Return a mapping of local branch name -> worktree path."""
    if not repo_dir:
        return {}
    res = run_cmd(["git", "worktree", "list", "--porcelain"], cwd=repo_dir, check=False)
    if res.returncode != 0:
        return {}
    mapping: dict[str, str] = {}
    cur_wt: str | None = None
    for line in res.stdout.splitlines():
        if line.startswith("worktree "):
            cur_wt = line.split(" ", 1)[1]
        elif line.startswith("branch refs/heads/") and cur_wt:
            branch = line.split("refs/heads/", 1)[1]
            mapping[branch] = cur_wt
    return mapping


def git_resolve_ref(repo_dir: Path, sha: str, branch: str) -> str | None:
    """Resolve a commit object locally, accepting a branch fallback only if its OID matches sha."""
    for ref in (sha, f"fork/{branch}", branch):
        res = run_cmd(
            ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            cwd=repo_dir,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            resolved = res.stdout.strip()
            if not sha or resolved.startswith(sha) or sha.startswith(resolved):
                return resolved
    return None


def local_branch_oid(repo_dir: Path, branch: str) -> str | None:
    """Return the local branch tip SHA if refs/heads/<branch> exists."""
    res = run_cmd(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"],
        cwd=repo_dir,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def find_conflict_files_readonly(
    repo_dir: Path, base_ref: str, target_oid: str
) -> list[str]:
    """Read-only 3-argument `git merge-tree` (works even when `.git` is read-only)."""
    mb_res = run_cmd(
        ["git", "merge-base", base_ref, target_oid], cwd=repo_dir, check=False
    )
    if mb_res.returncode != 0 or not mb_res.stdout.strip():
        return []
    mt_res = run_cmd(
        ["git", "merge-tree", mb_res.stdout.strip(), base_ref, target_oid],
        cwd=repo_dir,
        check=False,
    )
    if mt_res.returncode != 0:
        return []
    conflicts: list[str] = []
    cur_file: str | None = None
    expect_path = False
    for line in mt_res.stdout.splitlines():
        if line.startswith("changed in both"):
            expect_path = True
            cur_file = None
        elif expect_path and line.strip().startswith(("base ", "our ", "their ")):
            parts = line.split()
            if len(parts) >= 4:
                cur_file = parts[-1]
                expect_path = False
        elif line.startswith("+<<<<<<<"):
            if cur_file and cur_file not in conflicts:
                conflicts.append(cur_file)
    return conflicts


def _is_scannable_prod_file(path: str) -> bool:
    if not path.endswith((".c", ".h", ".inc")):
        return False
    if path.startswith(("test/", "subprojects/", "doc/")):
        return False
    return not path.endswith(("cmd_descs.c", "cmd_descs.h"))


def _extract_magic_literals(stripped: str) -> list[str]:
    if stripped.startswith(
        ("//", "*", "#define", "#if", "#elif", "#include", "#pragma", "#undef")
    ):
        return []
    no_str = STRING_LIT_RE.sub('""', stripped)
    no_cmt = re.sub(r"/\*.*?\*/", "", re.sub(r"//.*$", "", no_str))
    if re.match(r"^[A-Z0-9_]+\s*=\s*", no_cmt):
        return []
    no_base = re.sub(r"\bstrto[a-z]+\s*\([^)]*\)", "", no_cmt)
    hits: list[str] = []
    for match in NUM_LITERAL_RE.finditer(no_base):
        tok = match.group(1)
        norm = tok.lower().rstrip("ul")
        if norm in COMMON_SAFE_NUMS or norm in SHORT_HEX_MASKS:
            continue
        hits.append(tok)
    return hits


def scan_diff_for_magic_numbers(diff_text: str) -> list[dict[str, Any]]:
    """Heuristic scan of added production C/H lines for unexplained numeric literals."""
    findings: list[dict[str, Any]] = []
    cur_file: str | None = None
    cur_line = 0
    in_block_comment = False

    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:]
            in_block_comment = False
            continue
        if raw.startswith("@@ "):
            match = re.search(r"\+(\d+)", raw)
            cur_line = int(match.group(1)) - 1 if match else 0
            continue
        if not cur_file or (raw.startswith("-") and not raw.startswith("---")):
            continue
        if raw.startswith(" "):
            cur_line += 1
            continue
        if not raw.startswith("+") or raw.startswith("+++"):
            continue

        cur_line += 1
        if not _is_scannable_prod_file(cur_file):
            continue
        stripped = raw[1:].strip()
        if not stripped:
            continue
        if in_block_comment:
            in_block_comment = "*/" not in stripped
            continue
        if stripped.startswith("/*"):
            in_block_comment = "*/" not in stripped
            continue

        hits = _extract_magic_literals(stripped)
        if hits:
            findings.append(
                {
                    "file": cur_file,
                    "line": cur_line,
                    "literals": hits,
                    "code": stripped[:100],
                }
            )
    return findings


def check_commit_trailers(
    repo_dir: Path, base_ref: str, target_oid: str, trailer_prefix: str
) -> list[str]:
    """Check commits authored by the PR head's author for the required trailer."""
    head_auth = run_cmd(
        ["git", "show", "-s", "--format=%ae", target_oid],
        cwd=repo_dir,
        check=False,
    )
    head_email = head_auth.stdout.strip().lower() if head_auth.returncode == 0 else ""

    res = run_cmd(
        ["git", "log", "--format=%h%x1f%ae%x1f%B%x1e", f"{base_ref}..{target_oid}"],
        cwd=repo_dir,
        check=False,
    )
    if res.returncode != 0:
        return []
    missing: list[str] = []
    for entry in res.stdout.split("\x1e"):
        entry = entry.strip()
        if not entry or entry.count("\x1f") < 2:
            continue
        sha, email, body = entry.split("\x1f", 2)
        if head_email and email.strip().lower() != head_email:
            continue
        if trailer_prefix.lower() not in body.lower():
            missing.append(sha)
    return missing


def fetch_pr_diff(cfg: AuditConfig, pr_number: int, resolved_oid: str | None) -> str:
    """Obtain unified diff locally when available, falling back to `gh pr diff`."""
    if cfg.repo_dir and resolved_oid:
        res = run_cmd(
            ["git", "diff", f"{cfg.base_ref}...{resolved_oid}"],
            cwd=cfg.repo_dir,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout
    res = run_cmd(["gh", "pr", "diff", str(pr_number), "--repo", cfg.repo], check=False)
    return res.stdout if res.returncode == 0 else ""


def _inspect_local_git(
    cfg: AuditConfig, pr: dict[str, Any]
) -> tuple[str | None, str | None, list[str], int | None, list[str]]:
    if not cfg.repo_dir:
        return None, None, [], None, []
    branch = pr["headRefName"]
    resolved_oid = git_resolve_ref(cfg.repo_dir, pr["headRefOid"], branch)
    loc_oid = local_branch_oid(cfg.repo_dir, branch)
    conflict_files: list[str] = []
    commit_count: int | None = None
    missing_trailers: list[str] = []
    if resolved_oid:
        rc = run_cmd(
            ["git", "rev-list", "--count", f"{cfg.base_ref}..{resolved_oid}"],
            cwd=cfg.repo_dir,
            check=False,
        )
        if rc.returncode == 0 and rc.stdout.strip().isdigit():
            commit_count = int(rc.stdout.strip())
        if pr.get("mergeable") == "CONFLICTING" or cfg.check_all_conflicts:
            conflict_files = find_conflict_files_readonly(
                cfg.repo_dir, cfg.base_ref, resolved_oid
            )
        if cfg.check_trailers:
            missing_trailers = check_commit_trailers(
                cfg.repo_dir, cfg.base_ref, resolved_oid, cfg.check_trailers
            )
    return resolved_oid, loc_oid, conflict_files, commit_count, missing_trailers


def audit_pr(pr: dict[str, Any], cfg: AuditConfig) -> dict[str, Any]:
    """Audit a single PR for CI, conflicts, drift, magic numbers, and trailers."""
    branch = pr["headRefName"]
    gh_oid = pr["headRefOid"]
    ci = (
        {"summary": "SKIPPED", "total": 0, "passed": 0, "failed": [], "pending": []}
        if cfg.skip_ci
        else fetch_commit_ci(cfg.repo, gh_oid, cfg.ignore_cancelled)
    )
    resolved_oid, loc_oid, conflict_files, commit_count, missing_trailers = (
        _inspect_local_git(cfg, pr)
    )
    magic_hits = (
        scan_diff_for_magic_numbers(fetch_pr_diff(cfg, pr["number"], resolved_oid))
        if cfg.check_magic
        else []
    )

    wt_path = cfg.worktrees.get(branch)
    if wt_path and cfg.repo_dir:
        try:
            wt_path = str(Path(wt_path).relative_to(cfg.repo_dir))
        except ValueError:
            pass

    author_obj = pr.get("author") or {}
    pr_author = (
        author_obj.get("login", "") if isinstance(author_obj, dict) else str(author_obj)
    )

    return {
        "number": pr["number"],
        "title": pr["title"],
        "author": pr_author,
        "base_ref": pr.get("baseRefName") or "",
        "branch": branch,
        "head_oid": gh_oid[:10],
        "local_oid": loc_oid[:10] if loc_oid else None,
        "local_drift": bool(loc_oid and loc_oid != gh_oid),
        "worktree": wt_path,
        "is_draft": pr["isDraft"],
        "mergeable": pr["mergeable"],
        "conflict_files": conflict_files,
        "review": pr.get("reviewDecision") or "",
        "depends_on": sorted(
            {int(m) for m in DEPENDS_RE.findall(pr.get("body") or "")}
        ),
        "commits": commit_count,
        "ci": ci,
        "magic_hits": magic_hits,
        "missing_trailers": missing_trailers,
    }


def _has_conflict(item: dict[str, Any]) -> bool:
    return item["mergeable"] == "CONFLICTING" or bool(item["conflict_files"])


def _has_problem(item: dict[str, Any]) -> bool:
    return (
        _has_conflict(item)
        or item["ci"]["summary"] == "FAIL"
        or item["review"] == "CHANGES_REQUESTED"
    )


def _format_issue_row(item: dict[str, Any]) -> str:
    state = "Draft" if item["is_draft"] else "Ready"
    rev = item["review"] or "-"
    issues: list[str] = []
    if _has_conflict(item):
        cfiles = (
            ", ".join(f"`{f}`" for f in item["conflict_files"])
            or "conflict (fetch base/fork to list files)"
        )
        issues.append(f"CONFLICT: {cfiles}")
    if item["ci"]["summary"] == "FAIL":
        fails = ", ".join(item["ci"]["failed"][:3])
        if len(item["ci"]["failed"]) > 3:
            fails += f" (+{len(item['ci']['failed']) - 3} more)"
        issues.append(f"CI FAIL: {fails}")
    elif item["ci"]["summary"] == "PENDING":
        issues.append(f"CI PENDING ({len(item['ci']['pending'])})")
    if item["review"] == "CHANGES_REQUESTED":
        issues.append("CHANGES_REQUESTED")
    if item["depends_on"]:
        issues.append("deps: " + ", ".join(f"#{d}" for d in item["depends_on"]))
    if item["local_drift"]:
        issues.append(f"drift(local `{item['local_oid']}`!=gh `{item['head_oid']}`)")
    summary = " ; ".join(issues) or "OK"
    return (
        f"| `#{item['number']}` | {state} | `{rev}` | `{item['branch']}` | {summary} |"
    )


def _append_table_section(
    lines: list[str], title: str, items: list[dict[str, Any]]
) -> None:
    if not items:
        return
    lines.extend(
        [
            f"### {title} ({len(items)})",
            "| PR | State | Review | Branch | Issues |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in sorted(items, key=lambda x: x["number"]):
        lines.append(_format_issue_row(item))
    lines.append("")


def _append_magic_section(lines: list[str], results: list[dict[str, Any]]) -> bool:
    magic_prs = [item for item in results if item["magic_hits"]]
    if not magic_prs:
        return False
    lines.extend(
        [
            f"### Magic-Number Heuristic Hits ({len(magic_prs)} PRs)",
            "| PR | State | Hits | Files & Sample Literals |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for item in sorted(magic_prs, key=lambda x: -len(x["magic_hits"])):
        by_file: dict[str, list[str]] = {}
        for hit in item["magic_hits"]:
            by_file.setdefault(hit["file"], []).extend(hit["literals"])
        sample = "; ".join(
            f"`{path}` ({', '.join(dict.fromkeys(lits[:5]))})"
            for path, lits in list(by_file.items())[:3]
        )
        state = "Draft" if item["is_draft"] else "Ready"
        lines.append(
            f"| `#{item['number']}` | {state} | {len(item['magic_hits'])} | {sample} |"
        )
    lines.append("")
    return True


def render_markdown(
    results: list[dict[str, Any]], repo: str, author: str | None, base_ref: str
) -> str:
    """Format audit results as a compact prioritized Markdown report."""
    ready = [r for r in results if not r["is_draft"]]
    draft = [r for r in results if r["is_draft"]]
    counts = (
        f"- **Base:** `{base_ref}` | **Open:** {len(results)} "
        f"(`{len(ready)}` ready, `{len(draft)}` draft) | "
        f"**Approved:** {sum(r['review'] == 'APPROVED' for r in results)} | "
        f"**Conflicts:** {sum(_has_conflict(r) for r in results)} | "
        f"**CI Failures:** {sum(r['ci']['summary'] == 'FAIL' for r in results)} | "
        f"**Changes Requested:** {sum(r['review'] == 'CHANGES_REQUESTED' for r in results)}"
    )
    lines = [
        f"## PR Audit: `{repo}`" + (f" (`author:{author}`)" if author else ""),
        counts,
        "",
    ]

    approved_blocked = [
        r
        for r in results
        if r["review"] == "APPROVED"
        and (_has_conflict(r) or r["ci"]["summary"] == "FAIL")
    ]
    approved_ids = {r["number"] for r in approved_blocked}
    ready_problems = [
        r for r in ready if r["number"] not in approved_ids and _has_problem(r)
    ]
    draft_problems = [
        r for r in draft if r["number"] not in approved_ids and _has_problem(r)
    ]

    _append_table_section(lines, "Priority 1 — Approved PRs Blocked", approved_blocked)
    _append_table_section(
        lines, "Priority 2 — Ready PRs Needing Attention", ready_problems
    )
    _append_table_section(
        lines, "Priority 3 — Draft PRs Needing Attention", draft_problems
    )
    has_magic = _append_magic_section(lines, results)

    trailer_prs = [r for r in results if r["missing_trailers"]]
    if trailer_prs:
        lines.append(f"### Missing Commit Trailers ({len(trailer_prs)} PRs)")
        for item in sorted(trailer_prs, key=lambda x: x["number"]):
            lines.append(
                f"- `#{item['number']}` (`{item['branch']}`): missing trailer on "
                + ", ".join(f"`{s}`" for s in item["missing_trailers"])
            )
        lines.append("")

    if not (
        approved_blocked or ready_problems or draft_problems or has_magic or trailer_prs
    ):
        lines.append(
            "All audited PRs are clean (0 conflicts, 0 CI failures, 0 changes requested)."
        )
    return "\n".join(lines)


def build_rebase_request_comment(item: dict[str, Any], custom_msg: str | None) -> str:
    """Build a factual rebase-request comment mentioning the PR author."""
    mention = f"@{item['author']} " if item.get("author") else ""
    base = item.get("base_ref") or "dev"
    head_oid = item.get("head_oid") or ""
    if custom_msg:
        body = f"{mention}{custom_msg.strip()}"
    else:
        body = (
            f"{mention}This PR currently has merge conflicts against `{base}` "
            f"(head `{head_oid}`). Could you rebase onto `{base}` and resolve "
            f"the conflicts so review/work can proceed?"
        )
    if item.get("conflict_files"):
        files_md = "\n".join(f"- `{f}`" for f in item["conflict_files"])
        body += f"\n\nConflicting files:\n{files_md}"
    if head_oid:
        body += f"\n\n<!-- rizin-audit-rebase:{head_oid} -->"
    return body


def has_recent_rebase_request(repo: str, pr_number: int, head_oid: str) -> bool:
    """Avoid duplicate rebase pings if a rebase request already exists for this head SHA."""
    res = run_cmd(
        ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", "comments"],
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return False
    marker = f"<!-- rizin-audit-rebase:{head_oid.lower()} -->"
    for comment in json.loads(res.stdout).get("comments") or []:
        text = (comment.get("body") or "").lower()
        if marker in text or (
            head_oid.lower() in text and "rebase" in text and "conflict" in text
        ):
            return True
    return False


def process_rebase_requests(
    repo: str,
    results: list[dict[str, Any]],
    apply_changes: bool,
    custom_msg: str | None,
) -> list[str]:
    """Preview or post rebase-request comments on conflicting PRs."""
    targets = [r for r in results if _has_conflict(r)]
    if not targets:
        return ["\n### Rebase Requests\nNo conflicting PRs to notify."]
    mode = "APPLIED" if apply_changes else "DRY-RUN (pass --apply to post)"
    lines = [f"\n### Rebase Requests — {mode} ({len(targets)} PRs)"]
    for item in targets:
        num = item["number"]
        who = item["author"] or "unknown"
        if has_recent_rebase_request(repo, num, item["head_oid"]):
            lines.append(
                f"- `#{num}` (@{who}): skipped (already notified for `{item['head_oid']}`)"
            )
            continue
        comment = build_rebase_request_comment(item, custom_msg)
        if apply_changes:
            res = run_cmd(
                ["gh", "pr", "comment", str(num), "--repo", repo, "--body", comment],
                check=False,
            )
            if res.returncode == 0:
                lines.append(
                    f"- `#{num}` (@{who}): posted rebase request ({res.stdout.strip()})"
                )
            else:
                lines.append(f"- `#{num}` (@{who}): FAILED ({res.stderr.strip()})")
        else:
            preview = comment.replace("\n", " | ")
            lines.append(f"- `#{num}` (@{who}): would post -> {preview}")
    return lines


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Audit open GitHub PRs for CI failures, merge conflicts, stacks, and diff hygiene."
        )
    )
    parser.add_argument("--repo", help="GitHub OWNER/REPO (auto-detected from origin)")
    parser.add_argument(
        "--author",
        help="Filter by PR author login (defaults to authenticated `gh` user; 'all' for everyone)",
    )
    parser.add_argument(
        "--repo-dir",
        help="Path to local git checkout for read-only conflict files and worktree mapping",
    )
    parser.add_argument(
        "--base", help="Base ref for merge-tree/diff (default: auto-detect origin/dev)"
    )
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Run `git fetch origin <base-branch>` before local conflict/diff checks",
    )
    parser.add_argument(
        "--pr",
        action="append",
        help="PR selector(s): single (7261), comma list (7108,7261), range (7386-7394), or repeated",
    )
    parser.add_argument(
        "--limit", type=int, default=300, help="Max PRs to fetch (default: 300)"
    )
    parser.add_argument(
        "--only-ready", action="store_true", help="Only include non-draft PRs"
    )
    parser.add_argument(
        "--only-draft", action="store_true", help="Only include draft PRs"
    )
    parser.add_argument(
        "--only-problems",
        action="store_true",
        help="In --json mode, emit only PRs with conflicts, CI failures, reviews, or scan hits",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Enable all checks (--fetch --check-magic --check-trailers --check-all-conflicts)",
    )
    parser.add_argument(
        "--skip-ci", action="store_true", help="Skip REST CI check-run queries"
    )
    parser.add_argument(
        "--check-all-conflicts",
        action="store_true",
        help="Run local merge-tree even when GitHub mergeable != CONFLICTING",
    )
    parser.add_argument(
        "--check-magic",
        action="store_true",
        help="Scan added production C/H diff lines for unexplained numeric literals",
    )
    parser.add_argument(
        "--check-trailers",
        nargs="?",
        const="Co-authored-by agent:",
        default=None,
        help="Check local commits for trailer prefix (default: 'Co-authored-by agent:')",
    )
    parser.add_argument(
        "--ignore-cancelled",
        default="triage",
        help="Comma-separated check names to ignore when cancelled (default: triage)",
    )
    parser.add_argument(
        "--request-rebase",
        action="store_true",
        help="Request PR author(s) to resolve merge conflicts (dry-run unless --apply is set)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually post comments when used with --request-rebase",
    )
    parser.add_argument(
        "--rebase-message",
        help="Optional custom message body appended after @author for --request-rebase",
    )
    parser.add_argument(
        "--workers", type=int, default=12, help="Parallel API workers (default: 12)"
    )
    parser.add_argument(
        "--json", dest="as_json", action="store_true", help="Output JSON"
    )
    return parser


def main() -> int:
    """CLI entry point."""
    args = build_arg_parser().parse_args()
    if args.all:
        args.fetch = True
        args.check_magic = True
        args.check_all_conflicts = True
        if args.check_trailers is None:
            args.check_trailers = "Co-authored-by agent:"

    try:
        pr_filter = parse_pr_specs(args.pr)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    repo_dir = detect_repo_dir(args.repo_dir)
    repo = args.repo or detect_github_repo(repo_dir)
    author = None if args.author == "all" else (args.author or detect_author())
    base_ref = detect_base_ref(repo_dir, args.base)
    if args.fetch and repo_dir and "/" in base_ref:
        run_cmd(["git", "fetch", *base_ref.split("/", 1)], cwd=repo_dir, check=False)

    prs = fetch_open_prs(repo, author, pr_filter, args.limit)
    if args.only_ready:
        prs = [p for p in prs if not p["isDraft"]]
    elif args.only_draft:
        prs = [p for p in prs if p["isDraft"]]

    cfg = AuditConfig(
        repo=repo,
        repo_dir=repo_dir,
        base_ref=base_ref,
        worktrees=list_worktrees(repo_dir),
        ignore_cancelled={
            s.strip().lower() for s in args.ignore_cancelled.split(",") if s.strip()
        },
        skip_ci=args.skip_ci,
        check_magic=args.check_magic,
        check_trailers=args.check_trailers,
        check_all_conflicts=args.check_all_conflicts,
    )

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [pool.submit(audit_pr, pr, cfg) for pr in prs]
        for fut in as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda r: r["number"])
    if args.only_problems:
        results = [
            r
            for r in results
            if _has_problem(r) or r["magic_hits"] or r["missing_trailers"]
        ]

    if args.as_json:
        print(json.dumps(results, indent=2))
    else:
        out = render_markdown(results, repo, author, base_ref)
        if args.request_rebase:
            out += "\n" + "\n".join(
                process_rebase_requests(repo, results, args.apply, args.rebase_message)
            )
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
