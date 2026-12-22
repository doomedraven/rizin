# Rizin API, Platform & CI Traps (On-Demand Reference)

Verified against `rizinorg/rizin` `dev` (`v0.10.0`). Read only the section(s) matching the subsystem you are editing. Always double-check against live `.c` source before assuming a trap is unchanged.

---

## 1. Ownership & Memory Leaks

| API / Pattern | Trap | Fix |
|---|---|---|
| `rz_analysis_class_vtable_set()` / `rz_analysis_class_base_set_raw()` | Allocates `malloc(16)` into `->id` when `id == NULL` for the caller to free. | Call `rz_analysis_class_vtable_fini(&vt)` / `rz_analysis_class_base_fini(&base)`. If `base.class_name` is borrowed, call `free(base.id)` only. |
| `rz_analysis_function_set_var()` vs `rz_analysis_var_set_type()` | `set_var` takes `RZ_BORROW const RzType *` and clones via `rz_type_clone_shallow()`; `var_set_type` takes `RZ_OWN RzType *`. | Free `type` unconditionally after `rz_analysis_function_set_var()`; transfer ownership to `rz_analysis_var_set_type()`. |
| `rz_analysis_function_get_arg_idx()` / `rz_analysis_function_args()` | On `dev` (tracked in `#7552`), `get_arg_idx` leaks `RzPVector *args` and has an off-by-one `len < index`; `function_args` inflates `fcn->argnum++` without resetting it. | Check live `librz/arch/fcn.c` or iterate `fcn->vars` directly until fixed upstream. |
| `ht_*_insert()` / `ht_*_update()`, `rz_list_append()`, `rz_pvector_push()`, `rz_vector_push()` | Do **not** free the value/element on failure (`false`/`NULL`, e.g. OOM or duplicate key). | Always check the return value and free the allocated object on failure. |
| `ht_*_new(NULL, free)` with borrowed pointers | Calling `ht_*_free()` frees borrowed strings/structs (double-free). | Pass `NULL` as the value-free callback when values are borrowed (or `rz_str_dup` every value). |
| `rz_type_db_update_base_type()` | Returns `false` without freeing `type` if `type->name == NULL`. | Check `type->name = rz_str_dup(...)` immediately and call `rz_type_base_type_free(type)` on `NULL`. |
| `rz_bin_xtrdata_new()` | Does **not** free `metadata` when `RZ_NEW0(RzBinXtrData)` fails on OOM. | Free `metadata` (and its duplicated strings) if `rz_bin_xtrdata_new()` returns `NULL`. |
| `rz_cmd_desc_details_free()` | Dereferences its argument unconditionally without a `NULL` check. | Guard `if (!detail) { return; }`. |
| Self-aliasing in setters & copy APIs | `free(obj->str)` before `rz_str_dup(s)` causes UAF if `s == obj->str` (and clears field on OOM). | Duplicate into a local variable and check for `NULL` before freeing the old field; guard `if (dst == src) { return true; }` in copy helpers. |
| Manual `RzList` link zeroing | Zeroing `list->head = list->tail = NULL; list->length = 0;` before `rz_list_free()` leaks every `RzListIter` node. | Use `rz_list_join()` or move ownership without clearing internal links. |
| Stale `core->graph->is_il` | After `agI`, `core->graph->is_il` remains `true`, leaking `RzANode` entries and dropping nodes from SDB graph prints. | Reset `core->graph->is_il = false` when building non-IL graphs. |
| `rz_pvector_pop_front()` / `rz_vector_pop_front()` | Calls `memmove` on all remaining elements (`O(N^2)` in drain loops). | Iterate forward by index (or drain with `rz_pvector_pop()` from the back). |
| `lsan_check.py` attribution | Matches leak frames by filename basename (`Path.name`) and `git diff --unified=0` lines. | Avoid touching lines wrapping pre-existing leaky paths unnecessarily; rebase onto `origin/dev`. |

---

## 2. I/O, Buffers, Arithmetic & Compression

| API / Pattern | Trap | Fix |
|---|---|---|
| `rz_io_read_at_mapped()` | Skips `memset` when `io->ff == false` and returns `true` whenever `> 0` bytes are mapped (leaving unmapped gaps uninitialized). | Zero-initialize buffers (`RZ_NEWS0` / `= { 0 }`), or use `rz_io_nread_at()` and check the exact returned byte count. |
| `rz_io_nread_at()` / `rz_buf_read_at()` short reads | In physical mode (`io->va == false`), unread tail bytes are not zeroed when `0 < nr < len`. | Always capture the returned `st64` count, reject `< 0`, and bound parsing by bytes actually read. |
| `rz_io_*` / `rz_analysis_op` length casts | Narrowing `ut64`/`size_t` via `(int)` sign-extends values with bit 31 set (`>= 2 GiB`) to huge `size_t`/`ut64` (heap overflow in `memset`). | Clamp lengths to an explicit small cap (`<= SIZE_MAX`) and never cast through `int`. |
| `rz_buf_size()` | Returns `UT64_MAX` on failure (e.g. non-seekable `lseek`). | Always reject `size == UT64_MAX` before arithmetic or loops. |
| `ut64` scan loops & bounds | `off + len > size` and `for (cur = start; cur + step <= end; cur += step)` wrap near `UT64_MAX` (OOB or infinite loop). | Use `UT64_ADD_OVFCHK` or iterate offsets `off <= len - step` after checking `len >= step`. Guard skip-ahead increments (`cur += delta`) too. |
| Signed relative pointer arithmetic | Adding `st64` offsets or negating `ST64_MIN` or left-shifting negative `st64` is UB in C. | Perform addition/shifts in `ut64` (`addr + (ut64)(st64)rel32`) and negate via unsigned arithmetic. |
| `rz_buf_append_bytes()` | Returns `bool` (ignore on OOM -> silent truncation); `O(N^2)` reallocation in streaming loops on `RZ_BUFFER_BYTES`. | Always check the `bool` return; append into a pre-reserved/doubling buffer or bounded chunk buffer, then wrap. |
| `rz_inflate()` | Ignores caller's expected `ulen` and expands up to `MAXOUT` (256 MiB) per call (zip-bomb OOM across many entries or duplicate offsets). | Use bounded streaming inflation and enforce both per-entry (`ulen` / cap) and aggregate byte budgets; handle valid 0-byte compressed entries cleanly. |
| `ZSTD_decompressStream()` | Can consume all input (`input.pos == input.size`) while filling output (`output.pos == output.size`) with `ret > 0` buffered inside `dstream`. | Drain while `ret > 0 && (input.pos < input.size || output.pos == output.size)`; free and return `NULL` on `ZSTD_isError(ret)`. |
| Unvalidated length into stack buffer | Passing a parsed `ptrsize`/`field_size` directly into a read targeting `ut8 buf[sizeof(ut64)]` risks stack overflow. | Validate `len <= sizeof(buf)` locally right before the read; prefer `rz_buf_read_{le,be,ble}{16,32,64}_offset()`. |
| `memchr()` / `strlen()` on untrusted tables | Repeated `memchr` on an unterminated string table is `O(N*M)` DoS; `strlen` on non-NUL buffers reads OOB. | Validate trailing NUL once up front (or bound/cache) before scanning string tables. |

---

## 3. `librz/bin`, `xtr` Plugins & Sections

| Area | Trap | Fix |
|---|---|---|
| `bin->cur->xtr_obj` in `oneshot*` callbacks | `rz_bin_open_buf()` (on `dev`, tracked in `#7553`) does not `break` after a matching `xtr` plugin, and `rz_bin_file_xtr_load_buffer()` leaves `bin->cur` unchanged when another file is open. Caching in `bin->cur->xtr_obj` causes leaks (when `curxtr == NULL`) and type confusion across overlapping plugins. | Parse into a local archive struct and free it before returning in `oneshot_buffer` / `oneshotall_buffer`. In `load()`, free any prior `xtr_obj` before overwriting. |
| `xtr` `check_buffer()` hijacking | If `check_buffer()` returns `true` and `extractall_from_buffer()` returns `NULL`, `rz_bin_open_buf()` may skip fallback to `rz_bin_file_new_from_buffer()`, leaving `bf->o == NULL` (`bin.usextr` defaults to `true`). | Validate full container layout (not just a magic scan) in `check_buffer()`, cap scan length, and mask/split literal magic arrays so `librz_bin.so` cannot match itself. |
| `RzBinXtrMetadata->libname` | `rz-bin -x` formats `outfile = "%s/%s.%s.%s_%i.%d"` without creating subdirectories (`ENOENT` on nested paths; traversal on Windows with `..`). | Sanitize `libname`: flatten `/`, `\`, strip drive prefixes / `..` / Windows-invalid chars (`:`, `?`, `*`, `"`, `<`, `>`, `\|`). |
| `RzBinXtrMetadata->arch` / `bits` | `rz_bin_file_set_xtr_data_as_current_obj()` unconditionally overwrites `o->info->arch` and `o->info->bits` from `meta`. | Never store entry-type labels (e.g. `"Assembly"`) in `meta->arch` or language versions in `meta->bits`; leave unset unless it is real CPU metadata. |
| Mach-O section names | `librz/bin/format/mach0/mach0.c` formats section names as `<idx>.<segname>.<sectname>` (not bare `__sectname`). | Match by suffix / dot-delimited component (e.g. `rz_str_endswith`), never exact `strcmp(name, "__...")`. |
| Rebased binary addresses | `rz_bin_set_baddr` sets `o->baddr_shift = baddr - file_baddr`. Doing `if (vaddr < baddr) return baddr + vaddr` double-adds `file_baddr` and maps `0` to `baddr`. | Skip `0` / `UT64_MAX` and use `rz_bin_object_addr_with_base()` / `rz_bin_object_get_vaddr()` (or compare against `file_baddr = baddr - baddr_shift`). |
| `rz_bin_open_buf()` `bopt.filename` & `bin->binxtrs` | `rz_bin_options_init()` zeroes `filename`; `rz_bin_file_new_from_buffer()` fails `rz_return_val_if_fail(file, NULL)`. Standalone `rz_bin_new()` also leaves `bin->use_xtr = false`, and `bin->binxtrs` is an `HtSP` (hash-order iteration). | Always set non-`NULL` `bopt.filename`, set `bin->use_xtr = true` when testing `xtr` plugins directly, and in multi-plugin tests assert `calls_a + calls_b == 1` (never which plugin ran first). |
| `rz_type_db_load_sdb()` | Uses `ht_sp_update()`, unconditionally overwriting richer DWARF/user types. | Use non-overwriting merge semantics in runtime type backfill loaders; verify `db/cmd/dwarf`. |
| Appending failed sub-parsers | Pushing wrapper structs without checking `!wrapper->bin` leaves `NULL` inner objects. | Check `!wrapper->bin \|\| !rz_list_append(...)` and free wrapper on either failure. |

---

## 4. `librz/arch`, ISA & Calling Conventions

| Area | Trap | Fix |
|---|---|---|
| `rz_analysis_get_address_bits()` | Returns `32` for ARM Thumb (`asm.bits == 16`) because pointers remain 32-bit. | Check `analysis->bits` (not address bits) before running fixed-width ARM32 decoders. |
| `rz_analysis_cc_arg()` | Falls back to `cc.<conv>.argn` (`"stack"` or `"stack_rev"`) for stack-based CCs (`cdecl`, `stdcall`, `pascal`, `m68k`). | Guard `!rz_str_startswith(reg, "stack")` before constructing `RZ_ANALYSIS_VAR_STORAGE_REG`. |
| ARM64 `adrp` + `add` | Immediate in `add xd, xn, #imm` is operand index **2** (not 1), and `xd` may differ from `xn`. | Read operand 2 (or `aop.val`) and add to `regs[xn]`, not `regs[xd]`. |
| ARM64 `movz` / `movk` | Capstone leaves `op->imm` unshifted with shift in `op->shift.value`; both map to `RZ_ANALYSIS_OP_TYPE_MOV`. | Apply `lsl` shift on `movz` even on fresh registers (zeroing other lanes); distinguish `movk` (including `shift == 0`) from `movz`; check `shift.type == "lsl"` and `shift < 64`. |
| ARM64 `stp` / `ldp` / `stxr` | 3-operand `[reg0, reg1, mem]` where `ops[1]` is a register — a naive 2-op check falls into reg-to-reg `mov` handling. | Handle 3-operand pair/exclusive loads & stores explicitly (or invalidate both destination regs). |
| Capstone `< 6` vs `>= 6` | Capstone `< 6` puts post-index immediates in `IMM(mem_idx + 1)` with `MEMDISP == 0`, and passes indexed vector lanes to `MOV`. | Gate behind `#if CS_NEXT_VERSION >= 6` and check `INSOP64(0).vector_index == -1` for scalar SIMD regs. |
| RTTI / no-RTTI heuristics | Running ungated synthesis when `!had_classes` (or `ctor_targets == 0`) creates bogus classes on plain C binaries or suppresses Itanium RTTI on non-IOKit Mach-O. | Gate on C++/target language or strict structural/symbol evidence; test on `bins/abi_bins/pe/compilers/echo_64_pelleC.exe` and non-IOKit Mach-O. |
| SDB method/class strings | Commas delimit SDB arrays; writing unescaped commas in `real_name` truncates entries. | Sanitize/escape commas before writing back to SDB, and handle overloaded methods / C1/C2/D1/D2 collisions. |

---

## 5. Compiler, Platform, Sanitizer & CodeQL Traps

| Trap | Mechanism | Fix |
|---|---|---|
| GCC `-O2` ASan `-Werror=array-bounds` | `mu_fail()` in `minunit.h` does not `return` when `mu_test_status == MU_TEST_BROKEN`; `calloc` + `mu_assert_notnull` + deref trips `-Werror=array-bounds`. | Use stack arrays or explicit `if (!p) { ... return false; }` before dereferencing heap pointers in unit tests. |
| macOS Clang `-Werror,-Wunused-function` | `static` helpers used only under `#if __linux__` fail on macOS/ARM64. | Put platform-gated `static` helpers inside the exact matching `#if` block. |
| macOS `TMPDIR` double slash | `TMPDIR` ends with `/`; `rz_file_temp()` emits `.../T//prefix`, breaking `zip://` URI parsing (`strstr("//")`). | Collapse `//` when constructing URI paths from `rz_file_temp()`. |
| Windows AppVeyor `debug` crash | Calling `rz_debug_use(dbg, "native")` before `rz_io_bind()` leaves `get_w32dbg_wrap == NULL`. | Always call `rz_io_bind()` before `rz_debug_use()`. |
| Windows CRLF & POSIX portability | `rz-test` outputs `\r\n` on Windows; host arch may be ARM64 macOS. | Use `rz_test_crlf2lf_buf()`, `PFMTSZu`, `PFMT64x`/`PFMT64u`, `_close` under `__WINDOWS__`, and explicit `e asm.arch=...; e asm.bits=...` in tests. |
| 32-bit signed `time_t` | Casting `st64`/`ut64` directly to `time_t` truncates out-of-range timestamps on 32-bit targets. | Guard with `(time_t)val != val` before `gmtime`/`rz_ctime_r`. |
| `bool` helper returning `-1` | `-1` evaluates to `true` in C99, silently masking errors. | Return explicit `false` on error paths. |
| CodeQL `cpp/toctou` | Calling `chmod()` on a path after using it in tests triggers TOCTOU alerts. | Use `rz_file_rm()` to simulate reopen failure. |
| CodeQL `cpp/use-after-free` on struct fields | `RZ_FREE(ctx->sub.field)` before repopulating via an out-param helper triggers false-positive critical UAF alerts. | Build into a local pointer first, then swap `free(ctx->sub.field); ctx->sub.field = local;`. |
| Multi-include `.inc` `gcov` clobber | Sequential `gcov` overwrites `*.inc.gcov` when two TUs include the same `.inc`. | Run `gcov` in separate temp dirs per `.gcda` and merge counts. |
| `FUNC_ATTR_WARN_UNUSED_RESULT` | `librz/include/rz_types.h:162` provides `__attribute__((warn_unused_result))`; unchecked fallible helpers silently drop errors/leaks. | Annotate new fallible ownership/append helpers with `FUNC_ATTR_WARN_UNUSED_RESULT` where appropriate. |
| `labeler.yml` (`triage`) cancellations | `concurrency.group` keys on base branch `refs/heads/dev` with `cancel-in-progress: true`; pushing multiple PRs rapidly cancels prior `triage` runs. | Do not mistake cancelled/failed `triage` during batch pushes for a code error. |
| `clang-format` version skew | CI uses `clang-format-20` (`python3 sys/clang-format.py --check --verbose`); host `/usr/bin/clang-format` may differ slightly. | Run `clang-format --style=file:"$WT/.clang-format" -i` and re-check against `clang-format-20` if available or on CI. |

---

## 6. Tests & `RzCore`

| Trap | Mechanism | Fix |
|---|---|---|
| `rz_interrupt_break_timeout()` nesting | `rz_interrupt_break_pop()` does not clear `intr->timeout`; arming when `intr->timeout != 0` zeroes an outer deadline. | Arm only when `!intr->timeout`, track a local flag, and clear with `rz_interrupt_break_timeout(intr, 0)` before popping. |
| `rz_analysis_new(NULL)` `intr` / `binb` / `iob` | Standalone `rz_analysis_new(NULL)` leaves `intr == NULL`, `binb.bin == NULL`, `iob.io == NULL`. | Guard `analysis->binb.bin` and `analysis->iob.io` in public `RZ_API` entrypoints; allocate/free `intr` manually in unit tests that exercise interrupts. |
| `io.cache` + `oba` false-green tests | `rz_bin_open` reads directly from `RzIODesc`, bypassing `io.cache` on read-only `FILE=bins/...` fixtures. | Use `FILE=malloc://...` or `test/integration/` (`rz_file_slurp` + `rz_buf_new_with_bytes` + `rz_bin_open_buf`) and verify negative tests fail without the fix. |
| `rz_core_bin_load()` + `rz_meta_rebase()` | `rz_core_bin_load()` inserts metadata at `new_base`; calling `rz_meta_rebase()` afterward double-shifts it. | Swap out meta before `rz_core_bin_load()` and merge rebased prior meta afterward. |
| Standalone `rizin -q -c` ANSI color | Emits ANSI escapes unless disabled (`UNCOLORIZE_NONTTY` is `0`). | Pass `-escr.color=0 -N -q` in scripted/LSan invocations. |
| Deterministic interrupt testing | `sleep()` races are flaky in CI. | Use `rz_core_task_enqueue_oneshot()` + `core->tasks.ctx_switch` to trigger `core->intr` deterministically. |
| Socket/RSP mock tests (`rzgdb`) | Each `rz_socket_read()` counts against `g->num_retries`. | Send `$payload#xx` in a single contiguous `send()` on `AF_UNIX` `socketpair` with `num_retries >= 16`. |
| `test_sdb_sdb` CWD side effect | Running `test_sdb_sdb` from repo root creates an untracked `.sync_disk_db` file. | Run via `meson test` (not directly from repo root) and remove `.sync_disk_db` if created. |
| `REGEXP_FILTER_OUT` spacing | Compiles with `RZ_REGEX_EXTENDED` (PCRE2 `/x`, ignoring unescaped spaces). | Escape literal spaces (`\ `) or omit them in `REGEXP_FILTER_OUT`. |
| `aezv`/`ar` 80-bit truncation | Parses numeric values via `rz_num_math` (`ut64` max), truncating 80-bit x87 floats. | In `db/rzil/x86`, write 10 LE bytes to memory and execute `fld tbyte [rsi]` (`db 2e`). |
| `git` / `ccache` / `socket` sandbox limits | `.git/worktrees/.../index.lock` and ccache temp dirs are read-only in Standard Sandbox; `unit - rizin:socket` fails with `EINTR` on `bind()`. | Pass `CCACHE_DISABLE=1` when building sandboxed; run `git add`/`commit`/`rebase`/`push` and `socket` test outside sandbox; pass `GIT_EDITOR=true` for `git rebase --continue`. |
