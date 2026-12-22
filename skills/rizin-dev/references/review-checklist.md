# Adversarial Pre-Commit Self-Review Checklist

Run this pass over `git diff origin/dev` (plus untracked files) **before** committing any non-trivial PR. Every item targets a verified defect class from prior Rizin PR audits.

---

## 1. Memory Safety & Ownership
- [ ] Every allocation (`RZ_NEW*`, `malloc`, `rz_str_dup`, `rz_str_newf`, `rz_buf_new*`, `rz_list_new*`, `rz_pvector_new`, `ht_*_new`) is checked for `NULL` and freed on **every** error, early return, `continue`, and `break`.
- [ ] Every `ht_*_insert`/`update`, `rz_list_append`, `rz_pvector_push`, `rz_vector_push` storing a newly allocated pointer checks its return value and frees on failure.
- [ ] Every `rz_analysis_class_vtable_set()` / `rz_analysis_class_base_set()` calls `*_fini()` (or `free(base.id)` when `class_name` is borrowed).
- [ ] Every `rz_analysis_function_set_var()` caller frees `type` unconditionally (it is `RZ_BORROW`); `rz_analysis_var_set_type()` takes `RZ_OWN`.
- [ ] Every `rz_type_db_update_base_type()` checks `type->name != NULL` before calling; every `rz_bin_xtrdata_new()` frees `metadata` on `NULL`.
- [ ] No `ht_*_new(..., free)` holding borrowed pointers (e.g. `class->name`).
- [ ] No `rz_str_dup` self-aliasing (`free` before `dup`) and no dangling pointers into `RzVector` after `rz_vector_push()`.

## 2. Bounds, Overflow & UB
- [ ] Every `off + len > size` uses `UT64_ADD_OVFCHK` or subtraction (`len <= size && off <= size - len`).
- [ ] Every `ut64` scan loop (`cur + step <= end`, `cur += delta`) cannot wrap around near `UT64_MAX` (including when `end == UT64_MAX`).
- [ ] `rz_buf_size()` is checked against `UT64_MAX` before arithmetic or allocation.
- [ ] No narrowing cast of `size_t`/`ut64` through `int` when calling `rz_io_*` or `rz_analysis_op()`.
- [ ] Relative pointer math (`st32`/`st64` offsets, `ST64_MIN` negation, negative left shifts) is done in unsigned `ut64`.
- [ ] `rz_io_read_at_mapped()` targets zero-initialized buffers (`RZ_NEWS0` / `= { 0 }`), or uses `rz_io_nread_at()` with exact byte-count check (and handles `< 0`).
- [ ] Fixed stack buffer reads validate `len <= sizeof(buf)` locally right before reading.
- [ ] No `strlen()`/`strcmp()` on untrusted non-NUL-terminated bytes; no `rz_strf()` on a `char *`.

## 3. DoS & Algorithmic Complexity
- [ ] Every untrusted loop/scan, entry count, recursion depth, and decompression has both a **per-item** and an **aggregate** byte cap (no duplicate-offset zip bombs via `rz_inflate` `MAXOUT`).
- [ ] `rz_buf_append_bytes()` checks its `bool` return and is not called in an `O(N^2)` streaming loop on `RZ_BUFFER_BYTES`.
- [ ] `ZSTD_decompressStream()` drains while `ret > 0 && (input.pos < input.size || output.pos == output.size)` and returns `NULL` on `ZSTD_isError(ret)`.
- [ ] No `rz_pvector_pop_front()` / `rz_vector_pop_front()` inside loops; no repeated unbounded `memchr()` on an unterminated string table.
- [ ] Long section scans check `rz_cons_is_breaked()` / `rz_interrupt` where appropriate.

## 4. Spec, ABI & Architecture Fidelity
- [ ] Every struct offset, flag bitmask, vtable slot list, and ISA operand index was verified against a live header/spec or `librz` decoder (not written from memory).
- [ ] Mach-O section names match by suffix (`<idx>.<segname>.<sectname>`), never bare `strcmp(name, "__...")`.
- [ ] Rebased binary addresses use `rz_bin_object_addr_with_base()` / `file_baddr = baddr - baddr_shift` and skip `0` / `UT64_MAX`.
- [ ] ARM32 decoders gate on `analysis->bits == 32` (not `rz_analysis_get_address_bits()`, which returns `32` for Thumb).
- [ ] Stack-based CCs (`rz_analysis_cc_arg()` returning `"stack"` / `"stack_rev"`) are excluded before building `RZ_ANALYSIS_VAR_STORAGE_REG`.
- [ ] Endianness, 32-bit `size_t`/`time_t`, and format specifiers (`PFMT64x`, `PFMTSZu`) are portable.

## 5. `xtr` Plugins & Heuristics (When Applicable)
- [ ] `oneshot_buffer` / `oneshotall_buffer` parse locally and free before returning (no `bin->cur->xtr_obj` caching); `load()` frees any prior `xtr_obj`.
- [ ] `check_buffer()` validates full container structure, caps scan size, and masks literal magic bytes so `librz_bin.so` does not match itself.
- [ ] `meta->libname` is sanitized (`/`, `\`, `..`, `:`, `?`, `*`, `"`, `<`, `>`, `|`); `meta->arch`/`bits` are left unset unless real CPU metadata.
- [ ] New heuristics (RTTI, no-RTTI, language detection, `xtr`) are gated so they do **not** fire on plain C binaries (`echo_64_pelleC.exe`), non-target Mach-O/ELF/PE binaries, or `librz_bin.so`.

## 6. Tests, Build & Hygiene
- [ ] Zero `bins/...` references inside `test/unit/`; `--suite unit` passed **after** unlinking `test/bins`.
- [ ] Unit tests assert real behavioral invariants (not leak-only) and do not duplicate `test/db/` suites.
- [ ] All triggered `test/db/` suites (`cmd_list`, `cmd_k`, `cmd_acll`, `db/abi/`, `json4`, `types`, `dwarf`) ran and passed (using installed prefix if SDBs were touched).
- [ ] `LD_PRELOAD=liblsan.so` passed with `0` leaks on modified code paths.
- [ ] `clang-format`, `yamllint`/`cmd_descs_generate.py`/`check_cmd_json_modes.py`, `black`/`pylint`, and `rizin_preflight.py` all pass.
- [ ] Container declarations (including `static` helpers in `librz/*.c`) carry `/*<Type *>*/` annotations for `bindgen-linter`.
- [ ] `AGENTS.md` is untouched, existing comments/docstrings are preserved, `Co-authored-by agent:` trailer is present, and all `subprojects/*` / `test/bins` symlinks are unlinked.
