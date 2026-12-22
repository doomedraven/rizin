---
name: rizin-dev
description: >-
  Private standalone development, pre-code planning, bug/leak prevention,
  preflight checking, and PR workflow for rizinorg/rizin. Replaces the public
  rizin-dev skill locally. Use when developing, reviewing, or fixing Rizin
  C/YAML/Python/test changes, managing isolated git worktrees, selecting real
  rizin-testbins fixtures, running meson/rz-test/ASan/LSan/linters, or auditing
  PRs and Codecov patch coverage. Don't use for reverse engineering malware
  binaries with Rizin (use rizin-analysis instead).
license: LGPL-3.0-only
---

# Rizin Private Development Skill (`rizinorg/rizin`)

Standalone private workflow for contributing to `rizinorg/rizin`. Always verify symbols, ownership, and invariants against live `origin/dev` `.c` files, headers, `CONTRIBUTING.md`, `DEVELOPERS.md`, and `AGENTS.md`.

Companion files (resolve relative to this skill's directory, `<skill-dir>`):
- Module map, `cmd_descs`, `bindgen-linter`, `librz/bin` design, and CI test order: [architecture-and-testing.md](references/architecture-and-testing.md)
- Verified `librz` utilities, macros, `RzBuffer`, endian, Unicode, JSON, and XML idioms (read before writing generic C): [rizin-utils-and-macros.md](references/rizin-utils-and-macros.md)
- Verified `librz` ownership, I/O, ABI, compiler, sanitizer, and CodeQL traps (read the matching section when editing that subsystem): [api-and-ci-traps.md](references/api-and-ci-traps.md)
- Real-binary-first test policy, curated `test/bins/` fixture catalog, and `rz-test` commands: [testbins-and-test-suites.md](references/testbins-and-test-suites.md)
- Adversarial pre-commit self-review checklist: [review-checklist.md](references/review-checklist.md)
- Deterministic pre-commit static & snapshot-trigger checker (`--check-commit`, `--strict`, `--json`): [rizin_preflight.py](scripts/rizin_preflight.py)
- Worktree `subprojects/*` & `test/bins` symlink helper: [rizin_worktree_deps.py](scripts/rizin_worktree_deps.py)
- Local `gcov -b` diff coverage & Codecov PR audit script: [rizin_check_coverage.py](scripts/rizin_check_coverage.py)
- Local read-only bulk PR auditor (CI, conflicts, stacks, diff hygiene): [rizin_audit_prs.py](scripts/rizin_audit_prs.py)

---

## 1. Pre-Code Contract (Write Before Editing)

Before touching `.c` files in a new PR, lock down a brief 5-point plan:

1. **Split pre-existing bugs first**: Any leak, crash, or bounds bug found in existing `dev` code gets its own standalone Draft PR off `origin/dev` (tracked in `rizinorg/rizin#7120`) before the feature PR stacks on it.
2. **Cite specs, headers, and live callers**: Never write struct offsets, flag bitmasks, vtable slot tables, or ISA operand indices from memory. Verify against the authoritative header/spec and the live `librz` caller/decoder (e.g., `analysis_*_cs.c`, `mach0.c`, `netfw.h`).
3. **Check `.c` ownership contracts**: For every `librz` allocator, setter, or container insert/update you call, read its `.c` implementation (not only `.h`) to confirm `RZ_OWN` vs `RZ_BORROW`, whether it frees on error, whether it allocates into an `RZ_INOUT` struct field, and whether it zero-fills on partial reads.
4. **Bound untrusted arithmetic & resources**:
   - Guard every `off + len > size` and `ut64` loop increment with `UT64_ADD_OVFCHK` or subtraction (prevent wraparound near `UT64_MAX`).
   - Reject `rz_buf_size() == UT64_MAX` and avoid narrowing `size_t`/`ut64` through `int` when passing lengths to `rz_io_*` or `rz_analysis_op`.
   - Enforce both **per-entry** and **aggregate** byte caps on scans, decompression, entry counts, and recursion; check `rz_cons_is_breaked()` / `rz_interrupt` on full-section scans.
5. **Define negative & non-target tests**: Every new heuristic or extractor must be tested on at least one **non-target** binary (e.g., plain C binary for C++ RTTI, non-IOKit Mach-O for IOKit, `librz_bin.so` or decoy-magic buffer for `xtr`, multi-entry v1 + v2 archive, nested `a/b/../c` path, `UT64_MAX`-adjacent section).

---

## 2. Contribution, Git Hygiene & Style

1. **AI Policy (`CONTRIBUTING.md` & `AGENTS.md`)**:
   - **Never** use AI tools on issues labeled `good first issue`.
   - Every AI-assisted commit **must** end with `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>` (`AGENTS.md` must never be edited).
   - Keep public PR descriptions and comments concise and human-editable; never expose local paths, usernames, or private sample hashes.
2. **Git Hygiene & Scope**:
   - Keep the main checkout on `dev`; work in isolated worktrees under `$MAIN/.worktrees/<slug>` (add `.worktrees/` to `.git/info/exclude`).
   - Always `git rebase origin/dev` (or `git rebase --onto <new-base> <old-base>` for stacks) and `git push --force-with-lease`. Never merge `dev` into a PR branch.
   - Keep each PR focused on one logical bug, feature, or subsystem.
3. **Code Style (`DEVELOPERS.md`)**:
   - SPDX headers on new files, `snake_case`, no unexplained magic numbers, Doxygen `/** \brief ... */` in `.c` files (trailing `///<` on struct members in `.h`), braces on all `if`/`while`, and `<= 100` columns.
   - Annotate pointer parameters/returns consistently across `.h` and `.c` (`RZ_OWN`, `RZ_BORROW`, `RZ_NONNULL`, `RZ_NULLABLE`, `RZ_OUT`, `RZ_INOUT`). Note that `const` on a returned pointer already implies borrow (do not write `RZ_BORROW const`).

---

## 3. Search `librz` & Verify Contracts Before Writing C

Before writing raw libc calls, manual byte/string loops, ad-hoc parsers, or custom containers, search `librz/include/rz_util/` and `librz/include/` (`git grep` / reading headers directly) and check adjacent code in the same subsystem. Avoid `RZ_DEPRECATE` APIs.

Key header areas:
- **Buffers (`RzBuffer`)**: `<rz_util/rz_buf.h>` — typed endian `rz_buf_read_{le,be,ble}{16,32,64}_offset()` (prefer over `ut8 raw[N]` + `rz_read_*`), slices, LEB128, sparse buffers, compression.
- **Endianness, bits & memory**: `<rz_endian.h>`, `<rz_util/rz_mem.h>`, `<rz_util/rz_bits.h>`, `<rz_util/rz_uleb128.h>`, `<rz_util/rz_bitvector.h>`.
- **Strings & stack formatting**: `<rz_util/rz_str.h>` (`RZ_STR_EQ`/`RZ_STR_NE`; `rz_strf()` for fixed-size stack arrays only — never `char *`), `<rz_util/rz_strbuf.h>`, `<rz_util/rz_str_util.h>`.
- **Unicode & encodings**: `<rz_util/rz_unicode.h>`, `rz_utf8.h`, `rz_utf16.h`, `rz_utf32.h`, `rz_ebcdic.h`, `rz_punycode.h`, `rz_str_search.h`.
- **JSON & XML**: `<rz_util/rz_pj.h>`, `<rz_util/rz_json.h>`, `<rz_util/rz_structured_data.h>`, `<rz_util/rz_print.h>`, `<yxml.h>` (`yxml_dep`), `<rz_util/rz_axml.h>`.
- **Containers, regex, files, time, interrupts, overflow**: `<rz_vector.h>`, `<rz_list.h>`, `<rz_util/ht_*.h>`, `<rz_util/rz_set.h>`, `<rz_util/rz_itv.h>`, `<rz_util/rz_regex.h>`, `<rz_util/rz_file.h>`, `<rz_util/rz_subprocess.h>`, `<rz_util/rz_time.h>`, `<rz_util/rz_interrupt.h>`, `<rz_types_overflow.h>`, `<rz_util/rz_assert.h>`, `<rz_util/rz_log.h>`.

When touching any subsystem with subtle API semantics (I/O, `RzBuffer`, `xtr`, `RzAnalysisClass`, `RzAnalysisVar`, `Ht*`, compression, Mach-O, ARM/Capstone, SDB, or Windows/macOS/CodeQL), check the matching section in [api-and-ci-traps.md](references/api-and-ci-traps.md).

---

## 4. Worktree & Build Setup

Fresh worktrees lack pre-fetched `subprojects/*` and `test/bins`. Link them with `rizin_worktree_deps.py`, and **unlink before running `--suite unit`, `git status`, or `git commit`**:

```bash
MAIN="$(git rev-parse --show-toplevel)"
WT="$MAIN/.worktrees/<slug>"
DEPS="python3 <skill-dir>/scripts/rizin_worktree_deps.py"

git -C "$MAIN" fetch origin dev
git -C "$MAIN" worktree add -b <branch> "$WT" origin/dev
$DEPS link "$WT"
```

Always pass `-Dsubprojects_check=false` to `meson setup` locally.

| Profile | Meson Setup Command |
|---|---|
| **Codecov / Pre-PR** | `meson setup <build> "$WT" -Dbuildtype=debug -Db_coverage=true -Dchecks_level=3 -Dsubprojects_check=false -Denable_tests=true -Denable_rz_test=true` |
| **Fast Debug** | `meson setup <build> "$WT" -Dbuildtype=debug -Dchecks_level=3 -Dsubprojects_check=false -Denable_tests=true -Denable_rz_test=true` |
| **ASan + UBSan** | `CFLAGS="-DASAN=1 -DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup <build> "$WT" -Dbuildtype=debugoptimized -Db_sanitize=address,undefined -Dsubprojects_check=false` |
| **LSan** | `CFLAGS="-DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup <build> "$WT" -Dbuildtype=debug -Db_sanitize=leak -Dsubprojects_check=false` |
| **Installed prefix (SDB/data tests)** | `meson setup <build> "$WT" --prefix=<prefix> -Dsubprojects_check=false && ninja -C <build> install` |

---

## 5. Test Placement & Verification Gate

> **Draft-PR CI blindspot**: Draft PRs skip `ci.yml`, `linter.yml`, `leaks.yml`, `codecov`, and `bindgen-linter`. Only `ubuntu-tcc-test` runs (and `tcc.yml` checks out `test/bins` before unit tests). Run **all** local gates below even for Draft PRs.

### Where to Put Tests

| What You Are Testing | Where to Put It | Include for `minunit.h` | Why |
|---|---|---|---|
| CLI commands, output modes, format/arch/disasm/IL on real binaries | `test/db/{cmd,formats,asm,rzil}/*` | — | Runs via `rz-test` after `rizin-testbins` checkout. |
| C API tests opening `bins/...`, or `RzCore` integration | `test/integration/test_*.c` | `#include "../unit/minunit.h"` | `--suite integration` runs **after** `rizin-testbins` checkout. |
| Pure non-binary APIs, overflow/NULL/OOM guards, wire/plugin mocks | `test/unit/test_*.c` | `#include "minunit.h"` | `--suite unit` runs **before** `rizin-testbins` checkout; **zero `bins/...` paths allowed**. |

### Mandatory Pre-Commit Steps (In Order)

1. **Integration & `rz-test` (while `deps` are linked)**:
   ```bash
   meson test -C <build> --suite integration <target> --print-errorlogs
   BINDIRS=$(printf "%s:" <build>/binrz/*)
   (cd "$WT/test" && PATH="${BINDIRS}${PATH}" <build>/binrz/rz-test/rz-test -L <suites>)
   ```
   - Build all `binrz/*` tools (at least `rz-ar`, `rz-bin`, `rizin`, `rz-test`) or `rz-test` will skip/abort on missing `rz-ar -v`.
   - **Installed prefix rule**: Running `rz-test` against an uninstalled build dir yields false `unknown_t` / missing-`pfn` diffs whenever `types`/`format`/`cc` SDBs are read (e.g. `db/cmd/cmd_open`, `db/formats/mach0/swift`, `db/cmd/cmd_avD`). Install to `--prefix` when validating SDB-dependent suites.
   - **Triggered `test/db/` suites by changed path**:
     - `librz/bin/meson.build` (`bin_plugins_list` / `bin_xtr_plugins_list`) -> `db/cmd/cmd_list`, `db/tools/rz_bin`
     - `librz/arch/types/cc-*.sdb.txt` -> `db/cmd/cmd_k`
     - `librz/arch/types/*.sdb.txt` or `librz/type/` -> `db/cmd/types`, `db/analysis/vars`, `db/cmd/dwarf`
     - `librz/arch/*rtti*`, `vtable.c`, `no_rtti.c`, `class.c` -> `db/cmd/cmd_acll`, `db/cmd/cmd_ac`, `db/analysis/classes`, `db/abi/`
     - `librz/core/cmd_descs/*.yaml` -> `db/cmd/cmd_help`, `db/json/json4` (and regenerate `cmd_descs.{c,h}` + run `python3 sys/check_cmd_json_modes.py --base origin/dev`)

2. **LSan on every affected test binary (and real fixture if applicable)**:
   ```bash
   LD_PRELOAD="$(gcc -print-file-name=liblsan.so)" LSAN_OPTIONS="print_suppressions=0" \
     <build>/test/unit/test_<name>
   ```
   For exact `leaks.yml` parity, use an LSan build with `LSAN_OPTIONS="log_path=<dir>/leaks"` and run `"$WT/sys/lsan_check.py" <diff> <dir>`.

3. **Unlink deps, then run `--suite unit`**:
   ```bash
   $DEPS unlink "$WT"
   meson test -C <build> --suite unit <target> --print-errorlogs
   ```
   Running unit tests **after** unlinking `test/bins` guarantees they do not silently depend on `rizin-testbins` (matches `ci.yml`). Note: if `test/unit/` triggers a meson reconfigure that needs `subprojects/*`, link only during build and remove `test/bins` symlink (or pass `--no-rebuild` after `unlink`).

4. **Format & linters (`linter.yml`)**:
   - `clang-format --style=file:"$WT/.clang-format" -i <modified_c_h_files>`
   - `cmd_descs/*.yaml`: `yamllint -d "{rules: {line-length: {max: 120}}}" <files.yaml>`
   - Python files: `black --check <files.py>` and `pylint --disable=R1737 <files.py>` (and `isort --check` if imports changed).
   - Missing local Python linters: `uv tool install yamllint` and `uv tool install black`.

5. **Run deterministic preflight script**:
   ```bash
   python3 <skill-dir>/scripts/rizin_preflight.py --repo "$WT" --base origin/dev
   ```
   Fix all `ERROR` findings and inspect every `WARN` and triggered test suite.

6. **Coverage (`gcov -b`, when using the coverage build)**:
   ```bash
   python3 <skill-dir>/scripts/rizin_check_coverage.py \
     --repo "$WT" --build <cov-build> --base origin/dev
   ```
   Target `>= 80%` strict patch coverage on non-error logic; inspect `MISS`/`PARTIAL` lines.

7. **Commit & push**:
   - Confirm `git -C "$WT" status -sb` has only intended files (no `subprojects/*` or `test/bins` symlinks).
   - Re-run `rizin_preflight.py --repo "$WT" --base origin/dev --check-commit` after committing.
   - Capitalized imperative subject, no `feat:`/`fix:` prefixes, `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>`.
   - Always finish `git push` (and verify remote SHA/state) before editing PR descriptions or posting comments.

---

## 6. Adversarial Self-Review, Stacked PRs & PR Template

1. **Adversarial self-review**: For any non-trivial change, walk through [review-checklist.md](references/review-checklist.md) against `git diff origin/dev` after `rizin_preflight.py` passes (especially ownership, `ut64` wraparound, ABI offsets, `xtr` isolation, and non-target negative tests).
2. **Stacked PRs**:
   - Restack children using `GIT_EDITOR=true git -C "$CHILD_WT" rebase --onto <new-base-sha> <old-base-sha>`.
   - Put `> **Depends on #<N>**` at the top of `**Detailed description**` in each child PR.
   - Never use GitHub's "Update branch" (`Merge branch 'dev' into ...`) — `get_real_pr_shas.yml` inflates `pr_changes.diff` and breaks LSan attribution.
3. **PR creation & updates**:
   - Fill the full `.github/PULL_REQUEST_TEMPLATE.md` (`**Your checklist for this pull request**` with all 6 boxes, `**Detailed description**`, `**Test plan**`, `**Closing issues**`), or CI `triage` fails.
   - Keep `**Detailed description**` concise: optional `> **Depends on #<N>**`, brief Context & Root cause (never expose private sample hashes), 2–3 brief bullets, and a 1-line `AI disclosure:` footer (`Antigravity` / `Gemini-4-Carbon`).
   - For genuine unresolved design/API trade-offs, put 1–2 concise bullets (Option A vs Option B + chosen default) under `### Open questions for reviewers`.
   - Keep Draft PRs in Draft state unless maintainers explicitly ask to mark Ready for Review; do not post PR comments when pushing review fixes.
   - Store persistent builds and prefixes under `~/.cache/rizin-builds/` (never `/tmp`).
   - In sandboxed builds: pass `CCACHE_DISABLE=1`; run `git add`/`commit`/`rebase`/`push` and `unit - rizin:socket` outside the sandbox.
