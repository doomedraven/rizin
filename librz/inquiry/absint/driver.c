// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Interpreter Driver
 *
 * Main loop spawning and serving interpreter threads,
 * as well as integrating results as they are emitted.
 *
 * Threads:
 * - rz_absint_driver_run is the entrypoint and contains the single main loop that has access to all of rizin.
 * - n interpreter threads are started that take care of the actual interpretation and analysis work.
 *   When the active architecture plugin is isolated and an immutable IO snapshot is available, workers
 *   perform IL block lifting and constant IO reads locally against a sharded concurrent IL cache,
 *   eliminating main-thread starvation and per-block channel round-trips. Otherwise, workers communicate
 *   with the main loop through a lightweight RPC queue whenever they need information from rizin.
 * - Completed results are applied on the main thread in deterministic entry-point order so multi-threaded
 *   runs match single-threaded runs bit-for-bit, and result/IL-cache cleanup runs in parallel across workers.
 */

#include <rz_inquiry/rz_absint.h>
#include <rz_core.h>
#include "absint_priv.h"

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
#define ABSINT_HAVE_GCC_ATOMICS 1
#endif

#define ABSINT_IL_CACHE_SHARDS       64
#define ABSINT_IO_SNAPSHOT_MAX_BYTES (128ULL * 1024 * 1024)

typedef struct interp_thread InterpThread;

typedef enum {
	ABSINT_RPC_NONE = 0,
	ABSINT_RPC_IO_READ,
	ABSINT_RPC_LIFT_BLOCK,
} AbsintRpcType;

#define DRIVER_MAIN_CH_MIN_SIZE 16
#define DRIVER_MAIN_CH_ELEM_SZ  32

/**
 * \brief Compute the legacy main channel capacity for \p n_threads workers.
 */
RZ_API size_t rz_absint_driver_main_ch_size(size_t n_threads) {
	if (n_threads > SIZE_MAX / (2 * DRIVER_MAIN_CH_ELEM_SZ)) {
		return SIZE_MAX / DRIVER_MAIN_CH_ELEM_SZ;
	}
	return RZ_MAX(DRIVER_MAIN_CH_MIN_SIZE, n_threads * 2);
}

typedef enum {
	ENTRY_PENDING = 0,
	ENTRY_DONE_OK = 1,
	ENTRY_DONE_BREAK = 2,
} AbsintEntryState;

/**
 * \brief One contiguous mapped segment in an immutable IO snapshot.
 */
typedef struct {
	ut64 addr; ///< Virtual start address.
	ut64 size; ///< Mapped interval length.
	size_t valid_len; ///< Bytes actually read into \p data (<= size).
	int perm; ///< Map permissions (RZ_PERM_*).
	ut8 *data; ///< Borrowed slice inside AbsintIOSnapshot.backing (NULL if unreadable).
} AbsintIOSeg;

/**
 * \brief Read-only snapshot of RzIO virtual memory taken before spawning workers.
 */
typedef struct {
	AbsintIOSeg *segs;
	size_t n_segs;
	ut8 *backing;
	bool io_ff;
	ut8 io_oxff;
	bool p_cache;
} AbsintIOSnapshot;

/**
 * \brief One shard of the concurrent IL block cache.
 */
typedef struct {
	RzThreadLock *lock;
	HtUP /*<ut64, RzILCacheBlock *>*/ *cache;
} AbsintILCacheShard;

/**
 * \brief Sharded concurrent IL block cache shared across workers and destroyed in parallel.
 */
typedef struct {
	AbsintILCacheShard shards[ABSINT_IL_CACHE_SHARDS];
} AbsintShardedILCache;

typedef struct interp_driver_t {
	ut64 *entries; ///< Flat array of entry points in deterministic iteration order.
	size_t n_entries; ///< Total number of entry points.
	size_t next_entry; ///< Next unclaimed index into \p entries (protected by state_lock).

	RzAbsIntResult **results; ///< Per-entry results indexed by entry index.
	ut8 *entry_done; ///< Per-entry completion state (AbsintEntryState).

	RzThreadLock *state_lock; ///< Leaf lock protecting scheduling, RPC queue, and phase transitions.
	RzThreadCond *main_cond; ///< Signaled when RPC arrives, next_apply finishes, or workers finish Phase 1.
	RzThreadCond *cleanup_cond; ///< Broadcast once main finishes applying results so workers enter Phase 2.
	bool main_waiting;
	size_t main_waiting_idx;
	bool rpc_closed;
	bool any_break;
	size_t workers_phase1_done;
	bool cleanup_ready;

	InterpThread *rpc_head; ///< Intrusive FIFO of workers awaiting main-thread RPC replies.
	InterpThread *rpc_tail;

	bool stopped;
#ifndef ABSINT_HAVE_GCC_ATOMICS
	RzThreadLock *stop_lock;
#endif

	AbsintIOSnapshot *io_snap; ///< Immutable IO snapshot (NULL if unavailable / ineligible).
	AbsintShardedILCache il_cache; ///< Sharded IL cache borrowing blocks owned by creator thread.
	RzPVector /*<RzILCacheBlock *>*/ main_owned_blocks; ///< Blocks allocated on the main thread (fallback RPC mode).
	RzILCacheConfig il_cache_config;
	bool parallel_lift; ///< True if workers lift IL blocks directly using worker-local RzAnalysis.

	/**
	 * \brief Flags of result types the interpreters collect.
	 */
	RzAbsIntResultDimen dimens;
	/**
	 * \brief Flags for what is logged.
	 */
	RzAbsIntTraceOptions trace_opts;
	/**
	 * \brief Shared by all interpreters, owned by the driver config.
	 */
	const RzAbsIntMemPolicy *mem_policy;
	/**
	 * \brief Value domain used by interpreter threads.
	 */
	const RzAbsIntValueDomain *val_domain;
} InterpDriver;

struct interp_thread {
	InterpDriver *driver;
	RzThread *th;
	RzAbsIntInstance *inst;
	RzAnalysis *worker_analysis; ///< Isolated per-worker RzAnalysis when parallel_lift is enabled.

	/**
	 * \brief Worker-local cache of lifted IL blocks borrowed from the driver's sharded IL cache.
	 * Avoids lock acquisitions and channel round-trips when multiple functions visit the same block.
	 */
	HtUP /*<ut64, const RzILCacheBlock *>*/ *il_block_cache;
	RzPVector /*<RzILCacheBlock *>*/ owned_blocks; ///< IL blocks allocated by this worker, freed on this worker for arena affinity.
	RzPVector /*<RzAbsIntResult *>*/ owned_results; ///< Results allocated by this worker, freed on this worker in Phase 2.

	// Fallback RPC state (protected by driver->state_lock).
	RzThreadCond *reply_cond;
	InterpThread *rpc_next;
	AbsintRpcType rpc_type;
	RzAbsIntIOReadRequest *rpc_io_req;
	ut64 rpc_lift_addr;
	RzAbsIntIOReadResult rpc_io_res;
	const RzILCacheBlock *rpc_lift_res;
	bool rpc_done;
} /* InterpThread */;

static const RzILCacheBlock il_lift_failed_sentinel;

static inline bool driver_is_stopped(InterpDriver *driver) {
#ifdef ABSINT_HAVE_GCC_ATOMICS
	return __atomic_load_n(&driver->stopped, __ATOMIC_ACQUIRE);
#else
	rz_th_lock_enter(driver->stop_lock);
	bool stopped = driver->stopped;
	rz_th_lock_leave(driver->stop_lock);
	return stopped;
#endif
}

static inline void driver_set_stopped(InterpDriver *driver) {
#ifdef ABSINT_HAVE_GCC_ATOMICS
	__atomic_store_n(&driver->stopped, true, __ATOMIC_RELEASE);
#else
	rz_th_lock_enter(driver->stop_lock);
	driver->stopped = true;
	rz_th_lock_leave(driver->stop_lock);
#endif
}

static inline size_t il_cache_shard_idx(ut64 addr) {
	return (size_t)((addr ^ (addr >> 7) ^ (addr >> 14)) & (ABSINT_IL_CACHE_SHARDS - 1));
}

static bool sharded_il_cache_init(AbsintShardedILCache *sc) {
	memset(sc, 0, sizeof(*sc));
	for (size_t i = 0; i < ABSINT_IL_CACHE_SHARDS; i++) {
		sc->shards[i].lock = rz_th_lock_new(false);
		sc->shards[i].cache = ht_up_new(NULL, NULL);
		if (!sc->shards[i].lock || !sc->shards[i].cache) {
			return false;
		}
	}
	return true;
}

static void sharded_il_cache_fini(AbsintShardedILCache *sc) {
	for (size_t i = 0; i < ABSINT_IL_CACHE_SHARDS; i++) {
		ht_up_free(sc->shards[i].cache);
		sc->shards[i].cache = NULL;
		rz_th_lock_free(sc->shards[i].lock);
		sc->shards[i].lock = NULL;
	}
}

static const AbsintIOSeg *io_snapshot_find_seg(const AbsintIOSnapshot *snap, ut64 addr, RZ_NULLABLE RZ_OUT size_t *idx_out) {
	size_t lo = 0;
	size_t hi = snap->n_segs;
	while (lo < hi) {
		size_t mid = lo + ((hi - lo) >> 1);
		if (snap->segs[mid].addr <= addr) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	if (lo == 0) {
		return NULL;
	}
	size_t idx = lo - 1;
	const AbsintIOSeg *seg = &snap->segs[idx];
	if (addr - seg->addr < seg->size) {
		if (idx_out) {
			*idx_out = idx;
		}
		return seg;
	}
	return NULL;
}

static bool io_snapshot_is_exec_cb(ut64 addr, void *user) {
	const AbsintIOSnapshot *snap = user;
	const AbsintIOSeg *seg = io_snapshot_find_seg(snap, addr, NULL);
	return seg && (seg->perm & RZ_PERM_X);
}

static int io_snapshot_nread_cb(ut64 addr, RZ_OUT ut8 *buf, size_t len, void *user) {
	const AbsintIOSnapshot *snap = user;
	if (len == 0) {
		return 0;
	}
	if (len > INT_MAX) {
		len = INT_MAX;
	}
	if (snap->io_ff) {
		memset(buf, snap->io_oxff, len);
	}
	size_t idx = 0;
	const AbsintIOSeg *seg = io_snapshot_find_seg(snap, addr, &idx);
	if (!seg) {
		return 0;
	}
	size_t total = 0;
	ut64 cur = addr;
	while (total < len && idx < snap->n_segs) {
		seg = &snap->segs[idx];
		if (cur < seg->addr || cur - seg->addr >= seg->size) {
			break;
		}
		if (!seg->data || (!(seg->perm & RZ_PERM_R) && !snap->p_cache)) {
			break;
		}
		ut64 off = cur - seg->addr;
		if (off >= seg->valid_len) {
			break;
		}
		ut64 avail = seg->valid_len - off;
		size_t chunk = (size_t)RZ_MIN((ut64)(len - total), avail);
		memcpy(buf + total, seg->data + off, chunk);
		total += chunk;
		if (off + chunk < seg->size) {
			break;
		}
		if (UT64_ADD_OVFCHK(cur, chunk)) {
			break;
		}
		cur += chunk;
		idx++;
	}
	return (int)total;
}

/**
 * \brief Serve a constant IO word load from the immutable snapshot with exact rz_il_loadw_into() semantics.
 *
 * Returns true if handled (writing \p res_out), or false to fall back to the main-thread RPC.
 */
static bool io_snapshot_loadw_into(const AbsintIOSnapshot *snap, RzAbsIntIOReadRequest *io_req, RZ_OUT RzAbsIntIOReadResult *res_out) {
	if (rz_bv_len(io_req->addr) == 64 && rz_bv_msb(io_req->addr)) {
		// TODO: remove this when not needed anymore
		// https://github.com/rizinorg/rizin/issues/5806
		RZ_LOG_ERROR("Due to the Unix seek() implementation, addresses with the "
			     "63 bit set can't be addresses.\n");
		*res_out = RZ_ABSINT_IO_READ_RESULT_TOP;
		return true;
	}
	ut64 address = rz_bv_to_ut64(io_req->addr);
	if (address > (ut64)ST64_MAX) {
		RZ_LOG_INFO("rz_il_loadw_into: OOB read from invalid address: 0x%" PFMT64x "\n", address);
		*res_out = RZ_ABSINT_IO_READ_RESULT_TOP;
		return true;
	}
	ut32 bv_len = rz_bv_len(io_req->ld_data);
	ut32 bit_size = RZ_MIN((ut32)io_req->n_bits, bv_len);
	if (bit_size == 0 || bit_size != bv_len || (bit_size % 8) != 0) {
		return false;
	}
	ut32 byte_size = bit_size / 8;
	if (UT64_ADD_OVFCHK(address, byte_size)) {
		return false;
	}

	// Fast path: full word lies inside a single readable snapshot segment.
	size_t idx = 0;
	const AbsintIOSeg *seg = io_snapshot_find_seg(snap, address, &idx);
	if (seg && seg->data && ((seg->perm & RZ_PERM_R) || snap->p_cache)) {
		ut64 off = address - seg->addr;
		if (off < seg->valid_len && seg->valid_len - off >= byte_size) {
			rz_bv_set_from_bytes_ble(io_req->ld_data, seg->data + off, 0, bit_size, io_req->big_endian);
			*res_out = RZ_ABSINT_IO_READ_RESULT_OK;
			return true;
		}
	}

	// Slow path: matches rz_io_read_at_mapped() + rz_il_loadw_into() across gaps/multiple maps.
	ut8 stack_bytes[64];
	ut8 *heap_bytes = NULL;
	ut8 *bytes = stack_bytes;
	if (byte_size > sizeof(stack_bytes)) {
		heap_bytes = malloc(byte_size);
		if (!heap_bytes) {
			return false;
		}
		bytes = heap_bytes;
	}
	memset(bytes, snap->io_ff ? snap->io_oxff : 0, byte_size);

	ut64 end_addr = address + byte_size;
	// Find first segment with seg->addr + seg->size > address.
	size_t lo = 0;
	size_t hi = snap->n_segs;
	while (lo < hi) {
		size_t mid = lo + ((hi - lo) >> 1);
		if (snap->segs[mid].addr + snap->segs[mid].size <= address) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	for (size_t i = lo; i < snap->n_segs; i++) {
		const AbsintIOSeg *s = &snap->segs[i];
		if (s->addr >= end_addr) {
			break;
		}
		if (!s->data || (!(s->perm & RZ_PERM_R) && !snap->p_cache)) {
			continue;
		}
		ut64 seg_valid_end = s->addr + s->valid_len;
		ut64 copy_start = RZ_MAX(address, s->addr);
		ut64 copy_end = RZ_MIN(end_addr, seg_valid_end);
		if (copy_end > copy_start) {
			memcpy(bytes + (copy_start - address), s->data + (copy_start - s->addr), (size_t)(copy_end - copy_start));
		}
	}

	rz_bv_set_from_bytes_ble(io_req->ld_data, bytes, 0, bit_size, io_req->big_endian);
	free(heap_bytes);
	*res_out = RZ_ABSINT_IO_READ_RESULT_OK;
	return true;
}

static void io_snapshot_free(RZ_OWN RZ_NULLABLE AbsintIOSnapshot *snap) {
	if (!snap) {
		return;
	}
	free(snap->backing);
	free(snap->segs);
	free(snap);
}

static RZ_OWN AbsintIOSnapshot *io_snapshot_new(RZ_NONNULL RzIO *io) {
	if (!io->va) {
		return NULL;
	}
	if ((io->cached & RZ_PERM_R) && !rz_pvector_empty(&io->cache)) {
		return NULL;
	}
	const RzVector *skyline = &io->map_skyline.v;
	size_t n_parts = rz_vector_len(skyline);
	if (!n_parts) {
		return NULL;
	}

	ut64 total_bytes = 0;
	size_t valid_segs = 0;
	for (size_t i = 0; i < n_parts; i++) {
		const RzSkylineItem *part = rz_vector_index_ptr(skyline, i);
		const RzIOMap *map = part->user;
		if (!map || !part->itv.size) {
			continue;
		}
		if (UT64_ADD_OVFCHK(part->itv.addr, part->itv.size)) {
			return NULL;
		}
		valid_segs++;
		if ((map->perm & RZ_PERM_R) || io->p_cache) {
			if (UT64_ADD_OVFCHK(total_bytes, part->itv.size) || total_bytes + part->itv.size > ABSINT_IO_SNAPSHOT_MAX_BYTES) {
				return NULL;
			}
			total_bytes += part->itv.size;
		}
	}
	if (!valid_segs) {
		return NULL;
	}

	AbsintIOSnapshot *snap = RZ_NEW0(AbsintIOSnapshot);
	if (!snap) {
		return NULL;
	}
	snap->segs = RZ_NEWS0(AbsintIOSeg, valid_segs);
	if (!snap->segs) {
		io_snapshot_free(snap);
		return NULL;
	}
	if (total_bytes > 0) {
		snap->backing = malloc((size_t)total_bytes);
		if (!snap->backing) {
			io_snapshot_free(snap);
			return NULL;
		}
	}
	snap->io_ff = io->ff;
	snap->io_oxff = io->Oxff;
	snap->p_cache = io->p_cache != 0;

	ut8 *cursor = snap->backing;
	size_t out_idx = 0;
	for (size_t i = 0; i < n_parts; i++) {
		const RzSkylineItem *part = rz_vector_index_ptr(skyline, i);
		const RzIOMap *map = part->user;
		if (!map || !part->itv.size) {
			continue;
		}
		AbsintIOSeg *seg = &snap->segs[out_idx++];
		seg->addr = part->itv.addr;
		seg->size = part->itv.size;
		seg->perm = map->perm;
		if ((map->perm & RZ_PERM_R) || io->p_cache) {
			seg->data = cursor;
			int n = rz_io_nread_at(io, seg->addr, seg->data, (size_t)seg->size);
			seg->valid_len = (n > 0) ? (size_t)n : 0;
			cursor += seg->size;
		}
	}
	snap->n_segs = out_idx;
	return snap;
}

static bool has_any_arch_hint_cb(ut64 addr, RZ_NULLABLE const char *arch, void *user) {
	(void)addr;
	(void)arch;
	*(bool *)user = true;
	return false;
}

static bool has_any_bits_hint_cb(ut64 addr, int bits, void *user) {
	(void)addr;
	(void)bits;
	*(bool *)user = true;
	return false;
}

/**
 * \brief Return true if worker threads can safely lift RzIL blocks in parallel using cloned RzAnalysis instances.
 *
 * Restricted to audited pure-plugin-data RzIL plugins when no per-address arch/bits hints or
 * section overrides can cause coreb.archbits() to switch modes dynamically.
 */
static bool can_parallel_lift(RZ_NONNULL RzAnalysis *analysis) {
	const RzAnalysisPlugin *cur = rz_analysis_plugin_current(analysis);
	if (!cur || !cur->op || !cur->arch) {
		return false;
	}
	int cur_bits = rz_analysis_get_bits(analysis);
	bool plugin_safe = RZ_STR_EQ(cur->arch, "x86") ||
		(RZ_STR_EQ(cur->arch, "arm") && cur_bits == 64) ||
		RZ_STR_EQ(cur->arch, "riscv") ||
		RZ_STR_EQ(cur->arch, "ppc") ||
		RZ_STR_EQ(cur->arch, "m68k") ||
		RZ_STR_EQ(cur->arch, "tricore");
	if (!plugin_safe) {
		return false;
	}

	bool has_hint = false;
	rz_analysis_arch_hints_foreach(analysis, has_any_arch_hint_cb, &has_hint);
	if (has_hint) {
		return false;
	}
	rz_analysis_bits_hints_foreach(analysis, has_any_bits_hint_cb, &has_hint);
	if (has_hint) {
		return false;
	}

	RzBinBind *binb = rz_analysis_get_bin_bind(analysis);
	if (binb && binb->bin && binb->get_bin_object && binb->get_sections) {
		RzBinObject *obj = binb->get_bin_object(binb->bin);
		const RzPVector *sections = obj ? binb->get_sections(obj) : NULL;
		if (sections) {
			void **it;
			rz_pvector_foreach (sections, it) {
				RzBinSection *s = *it;
				if (!s) {
					continue;
				}
				if (RZ_STR_ISNOTEMPTY(s->arch) && !RZ_STR_EQ(s->arch, cur->arch)) {
					return false;
				}
				if (s->bits) {
					int sbits = 0;
					switch (s->bits) {
					case RZ_SYS_BITS_16:
					case RZ_SYS_BITS_32:
					case RZ_SYS_BITS_64:
						sbits = s->bits * 8;
						break;
					default:
						break;
					}
					if (sbits && sbits != cur_bits) {
						return false;
					}
				}
			}
		}
	}
	return true;
}

static bool main_io_is_exec_cb(ut64 addr, void *user) {
	RzIO *io = user;
	RzIOMap *map = rz_io_map_get(io, addr);
	return map && (map->perm & RZ_PERM_X);
}

static int main_io_nread_cb(ut64 addr, RZ_OUT ut8 *buf, size_t len, void *user) {
	return rz_io_nread_at((RzIO *)user, addr, buf, len);
}

static const RzILCacheBlock *sharded_il_cache_lift_main(
	InterpDriver *driver,
	RzAnalysis *analysis,
	RzIO *io,
	RzILCacheConfig cfg,
	ut64 addr) {
	AbsintILCacheShard *shard = &driver->il_cache.shards[il_cache_shard_idx(addr)];
	rz_th_lock_enter(shard->lock);
	bool found = false;
	const RzILCacheBlock *cached = ht_up_find(shard->cache, addr, &found);
	rz_th_lock_leave(shard->lock);
	if (found) {
		return cached == &il_lift_failed_sentinel ? NULL : cached;
	}
	RzILCacheBlock *lifted = rz_il_cache_lift_block_with_reader(analysis, cfg, addr, main_io_is_exec_cb, main_io_nread_cb, io);
	if (lifted && !rz_pvector_reserve(&driver->main_owned_blocks, rz_pvector_len(&driver->main_owned_blocks) + 1)) {
		rz_il_cache_block_free(lifted);
		return NULL;
	}
	void *to_store = lifted ? (void *)lifted : (void *)&il_lift_failed_sentinel;
	rz_th_lock_enter(shard->lock);
	bool existed = false;
	const RzILCacheBlock *existing = ht_up_find(shard->cache, addr, &existed);
	if (existed) {
		rz_th_lock_leave(shard->lock);
		rz_il_cache_block_free(lifted);
		return existing == &il_lift_failed_sentinel ? NULL : existing;
	}
	if (!ht_up_insert(shard->cache, addr, to_store)) {
		rz_th_lock_leave(shard->lock);
		rz_il_cache_block_free(lifted);
		return NULL;
	}
	rz_th_lock_leave(shard->lock);
	if (lifted) {
		rz_pvector_push(&driver->main_owned_blocks, lifted);
	}
	return lifted;
}

static const RzILCacheBlock *sharded_il_cache_lift_worker(InterpThread *th, ut64 addr) {
	InterpDriver *driver = th->driver;
	AbsintILCacheShard *shard = &driver->il_cache.shards[il_cache_shard_idx(addr)];
	rz_th_lock_enter(shard->lock);
	bool found = false;
	const RzILCacheBlock *cached = ht_up_find(shard->cache, addr, &found);
	rz_th_lock_leave(shard->lock);
	if (found) {
		return cached == &il_lift_failed_sentinel ? NULL : cached;
	}

	RzILCacheBlock *lifted = rz_il_cache_lift_block_with_reader(
		th->worker_analysis, driver->il_cache_config, addr,
		io_snapshot_is_exec_cb, io_snapshot_nread_cb, driver->io_snap);
	if (lifted && !rz_pvector_reserve(&th->owned_blocks, rz_pvector_len(&th->owned_blocks) + 1)) {
		rz_il_cache_block_free(lifted);
		return NULL;
	}
	void *to_store = lifted ? (void *)lifted : (void *)&il_lift_failed_sentinel;

	rz_th_lock_enter(shard->lock);
	bool existed = false;
	const RzILCacheBlock *existing = ht_up_find(shard->cache, addr, &existed);
	if (existed) {
		rz_th_lock_leave(shard->lock);
		rz_il_cache_block_free(lifted);
		return existing == &il_lift_failed_sentinel ? NULL : existing;
	}
	if (!ht_up_insert(shard->cache, addr, to_store)) {
		rz_th_lock_leave(shard->lock);
		rz_il_cache_block_free(lifted);
		return NULL;
	}
	rz_th_lock_leave(shard->lock);
	if (lifted) {
		rz_pvector_push(&th->owned_blocks, lifted);
	}
	return lifted;
}

static bool driver_submit_rpc(InterpThread *th) {
	InterpDriver *driver = th->driver;
	rz_th_lock_enter(driver->state_lock);
	if (driver->rpc_closed) {
		rz_th_lock_leave(driver->state_lock);
		return false;
	}
	th->rpc_done = false;
	th->rpc_next = NULL;
	if (driver->rpc_tail) {
		driver->rpc_tail->rpc_next = th;
	} else {
		driver->rpc_head = th;
	}
	driver->rpc_tail = th;
	if (driver->main_waiting) {
		rz_th_cond_signal(driver->main_cond);
	}
	while (!th->rpc_done && !driver->rpc_closed) {
		rz_th_cond_wait(th->reply_cond, driver->state_lock);
	}
	bool ok = th->rpc_done;
	rz_th_lock_leave(driver->state_lock);
	return ok;
}

static RzAbsIntIOReadResult send_io_read(RZ_NONNULL RzAbsIntIOReadRequest *req, void *user) {
	InterpThread *th = user;
	InterpDriver *driver = th->driver;
	if (driver_is_stopped(driver)) {
		return RZ_ABSINT_IO_READ_RESULT_BREAK;
	}
	if (driver->io_snap && req->mem_idx < rz_vector_len(&th->inst->il_ctx->memory)) {
		RzAnalysisILMem *mem = rz_vector_index_ptr(&th->inst->il_ctx->memory, req->mem_idx);
		if (mem->type == RZ_ANALYSIS_IL_MEM_TYPE_IO && mem->base_buf) {
			RzAbsIntIOReadResult snap_res;
			if (io_snapshot_loadw_into(driver->io_snap, req, &snap_res)) {
				return snap_res;
			}
		}
	}
	th->rpc_type = ABSINT_RPC_IO_READ;
	th->rpc_io_req = req;
	if (!driver_submit_rpc(th)) {
		return RZ_ABSINT_IO_READ_RESULT_BREAK;
	}
	return th->rpc_io_res;
}

static RzAbsIntLiftBlockResult send_lift_il_block(ut64 addr, const RzILCacheBlock **block_out, void *user) {
	InterpThread *th = user;
	InterpDriver *driver = th->driver;
	if (driver_is_stopped(driver)) {
		return RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK;
	}
	bool found = false;
	const RzILCacheBlock *cached = ht_up_find(th->il_block_cache, addr, &found);
	if (found) {
		if (cached == &il_lift_failed_sentinel) {
			return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
		}
		*block_out = cached;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}

	const RzILCacheBlock *block = NULL;
	if (driver->parallel_lift) {
		block = sharded_il_cache_lift_worker(th, addr);
	} else {
		th->rpc_type = ABSINT_RPC_LIFT_BLOCK;
		th->rpc_lift_addr = addr;
		if (!driver_submit_rpc(th)) {
			return RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK;
		}
		block = th->rpc_lift_res;
	}

	if (block) {
		ht_up_insert(th->il_block_cache, addr, (void *)block);
		*block_out = block;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	ht_up_insert(th->il_block_cache, addr, (void *)&il_lift_failed_sentinel);
	return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
}

static void *interp_th(void *user) {
	InterpThread *ctx = user;
	InterpDriver *driver = ctx->driver;
	RzAbsIntInstance *inst = ctx->inst;
	RzAbsIntResultDimen run_dimens = driver->dimens | RZ_ABSINT_RESULT_DIMEN_NO_ENTRY_STATES;

	// Phase 1: Claim and interpret entry points dynamically.
	while (!driver_is_stopped(driver)) {
		rz_th_lock_enter(driver->state_lock);
		if (driver->next_entry >= driver->n_entries) {
			rz_th_lock_leave(driver->state_lock);
			break;
		}
		size_t idx = driver->next_entry++;
		rz_th_lock_leave(driver->state_lock);

		ut64 entry_point_val = driver->entries[idx];
		RzAbsIntResult *res = NULL;
		RzAbsIntResultCode code = rz_absint_run(inst, entry_point_val, run_dimens, &res);
		if (res && !rz_pvector_push(&ctx->owned_results, res)) {
			rz_absint_result_free(inst, res);
			res = NULL;
		}

		rz_th_lock_enter(driver->state_lock);
		driver->results[idx] = res;
		driver->entry_done[idx] = (code == RZ_ABSINT_RESULT_BREAK) ? ENTRY_DONE_BREAK : ENTRY_DONE_OK;
		if (code == RZ_ABSINT_RESULT_BREAK) {
			driver->any_break = true;
		}
		if (driver->main_waiting && (idx == driver->main_waiting_idx || code == RZ_ABSINT_RESULT_BREAK)) {
			rz_th_cond_signal(driver->main_cond);
		}
		rz_th_lock_leave(driver->state_lock);

		if (code == RZ_ABSINT_RESULT_BREAK) {
			break;
		}
	}

	// Barrier: wait until main thread finishes applying results and opens Phase 2 cleanup.
	rz_th_lock_enter(driver->state_lock);
	driver->workers_phase1_done++;
	if (driver->main_waiting) {
		rz_th_cond_signal(driver->main_cond);
	}
	while (!driver->cleanup_ready) {
		rz_th_cond_wait(driver->cleanup_cond, driver->state_lock);
	}
	rz_th_lock_leave(driver->state_lock);

	// Phase 2: Free thread-owned results, IL blocks, and local state on the allocating thread's arena.
	void **it;
	rz_pvector_foreach (&ctx->owned_results, it) {
		rz_absint_result_free(inst, *it);
	}
	rz_pvector_fini(&ctx->owned_results);
	rz_pvector_fini(&ctx->owned_blocks);

	ht_up_free(ctx->il_block_cache);
	ctx->il_block_cache = NULL;
	rz_analysis_free(ctx->worker_analysis);
	ctx->worker_analysis = NULL;
	rz_absint_instance_free(ctx->inst);
	ctx->inst = NULL;
	return NULL;
}

static InterpThread *interp_thread_prepare(RzAnalysis *analysis, InterpDriver *driver) {
	InterpThread *ctx = RZ_NEW0(InterpThread);
	if (!ctx) {
		return NULL;
	}
	ctx->driver = driver;
	rz_pvector_init(&ctx->owned_blocks, (RzPVectorFree)rz_il_cache_block_free);
	rz_pvector_init(&ctx->owned_results, NULL);
	ctx->il_block_cache = ht_up_new(NULL, NULL);
	if (!ctx->il_block_cache) {
		goto err_ctx;
	}
	ctx->reply_cond = rz_th_cond_new();
	if (!ctx->reply_cond) {
		goto err_cache;
	}
	if (driver->parallel_lift) {
		ctx->worker_analysis = rz_analysis_clone_for_op(analysis);
		if (!ctx->worker_analysis) {
			goto err_cond;
		}
	}
	RzAbsIntConfig interp_config = {
		.val_domain = driver->val_domain,
		.trace_opts = driver->trace_opts,
		.mem_policy = driver->mem_policy,
		.cb_user = ctx,
		.io_read = send_io_read,
		.lift_block = send_lift_il_block
	};
	ctx->inst = rz_absint_instance_new(analysis, &interp_config);
	if (!ctx->inst) {
		goto err_worker_analysis;
	}
	return ctx;
err_worker_analysis:
	rz_analysis_free(ctx->worker_analysis);
err_cond:
	rz_th_cond_free(ctx->reply_cond);
err_cache:
	ht_up_free(ctx->il_block_cache);
err_ctx:
	free(ctx);
	return NULL;
}

static void interp_thread_free(InterpThread *th) {
	if (!th) {
		return;
	}
	if (th->th) {
		rz_th_wait(th->th);
		rz_th_free(th->th);
	}
	rz_th_cond_free(th->reply_cond);
	void **it;
	rz_pvector_foreach (&th->owned_results, it) {
		rz_absint_result_free(th->inst, *it);
	}
	rz_pvector_fini(&th->owned_results);
	rz_pvector_fini(&th->owned_blocks);
	rz_absint_instance_free(th->inst);
	rz_analysis_free(th->worker_analysis);
	ht_up_free(th->il_block_cache);
	free(th);
}

static RzAbsIntIOReadResult handle_io_request(const RzAnalysisILContext *il_ctx, RzAbsIntIOReadRequest *io_req) {
	RZ_LOG_DEBUG("inquiry: Received IO read request: mem:%" PFMTSZd " 0x%" PFMT64x "\n",
		io_req->mem_idx,
		rz_bv_to_ut64(io_req->addr));
	RzILMemIndex mem_idx = io_req->mem_idx;
	if (mem_idx >= rz_vector_len(&il_ctx->memory)) {
		rz_warn_if_reached();
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	if (rz_bv_len(io_req->addr) == 64 && rz_bv_msb(io_req->addr)) {
		// TODO: remove this when not needed anymore
		// https://github.com/rizinorg/rizin/issues/5806
		RZ_LOG_ERROR("Due to the Unix seek() implementation, addresses with the "
			     "63 bit set can't be addresses.\n");
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	RzAnalysisILMem *mem = rz_vector_index_ptr(&il_ctx->memory, mem_idx);
	if (!mem->base_buf) {
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	// TODO: here only memory should be read that can be assumed to be constant!
	// https://github.com/rizinorg/rizin/issues/6655
	bool ok = rz_il_loadw_into(mem->base_buf, io_req->ld_data, io_req->addr, io_req->n_bits, io_req->big_endian);
	RZ_LOG_DEBUG("inquiry: Sent IO read result. Success = %s.\n", rz_str_bool(ok));
	return ok ? RZ_ABSINT_IO_READ_RESULT_OK : RZ_ABSINT_IO_READ_RESULT_TOP;
}

static void apply_driver_result_keep(RZ_NONNULL RzAbsIntDriverConfig *config, ut64 entry, RZ_NULLABLE RzAbsIntResult *res) {
	if (res) {
		char *name = config->choose_fcn_name ? config->choose_fcn_name(res->entry, config->choose_fcn_name_priv_data) : NULL;
		if (!rz_absint_result_apply_to_analysis(res, config->analysis, name)) {
			RZ_LOG_WARN("Failed to apply to analysis\n");
		}
		free(name);
	} else {
		RZ_LOG_WARN("Failed to analyze entry point 0x%" PFMT64x "\n", entry);
	}
}

static void apply_driver_result(RZ_NONNULL RzAbsIntDriverConfig *config, RZ_NONNULL RzAbsIntInstance *inst, ut64 entry, RZ_OWN RZ_NULLABLE RzAbsIntResult *res) {
	apply_driver_result_keep(config, entry, res);
	rz_absint_result_free(inst, res);
}

typedef struct {
	RzILCache *il_cache;
	RzInterrupt *intr;
	RzAbsIntInstance *inst;
} DirectDriverCtx;

static RzAbsIntIOReadResult direct_io_read(RZ_NONNULL RzAbsIntIOReadRequest *req, void *user) {
	DirectDriverCtx *ctx = user;
	if (rz_interrupt_is_breaked(ctx->intr)) {
		return RZ_ABSINT_IO_READ_RESULT_BREAK;
	}
	return handle_io_request(ctx->inst->il_ctx, req);
}

static RzAbsIntLiftBlockResult direct_lift_il_block(ut64 addr, const RzILCacheBlock **block_out, void *user) {
	DirectDriverCtx *ctx = user;
	if (rz_interrupt_is_breaked(ctx->intr)) {
		return RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK;
	}
	const RzILCacheBlock *block = rz_il_cache_lift_il_block(ctx->il_cache, addr);
	if (block) {
		*block_out = block;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
}

static bool driver_run_single_threaded(RZ_NONNULL RzAbsIntDriverConfig *config, RZ_NONNULL RzILCache *il_cache) {
	DirectDriverCtx dctx = {
		.il_cache = il_cache,
		.intr = config->intr,
		.inst = NULL
	};
	const RzAbsIntValueDomain *vdom = rz_absint_builtin_value_domain(config->val_domain);
	if (!vdom) {
		return false;
	}
	RzAbsIntConfig interp_config = {
		.val_domain = vdom,
		.trace_opts = config->trace_opts,
		.mem_policy = &config->mem_policy,
		.cb_user = &dctx,
		.io_read = direct_io_read,
		.lift_block = direct_lift_il_block
	};
	dctx.inst = rz_absint_instance_new(config->analysis, &interp_config);
	if (!dctx.inst) {
		return false;
	}

	RzIterator it = (RzIterator){ 0 };
	if (!rz_set_u_as_iter(config->fcn_entry_points, &it)) {
		rz_absint_instance_free(dctx.inst);
		return false;
	}

	bool breaked = false;
	RzAbsIntResultDimen run_dimens = config->dimens | RZ_ABSINT_RESULT_DIMEN_NO_ENTRY_STATES;
	rz_interrupt_break_push(config->intr, NULL, NULL);

	ut64 *entry;
	rz_iterator_foreach(&it, entry) {
		if (rz_interrupt_is_breaked(config->intr)) {
			breaked = true;
			break;
		}
		RzAbsIntResult *res = NULL;
		RzAbsIntResultCode code = rz_absint_run(dctx.inst, *entry, run_dimens, &res);
		if (code == RZ_ABSINT_RESULT_BREAK) {
			rz_absint_result_free(dctx.inst, res);
			breaked = true;
			break;
		}
		apply_driver_result(config, dctx.inst, *entry, res);
	}

	rz_interrupt_break_pop(config->intr);
	rz_iterator_fini(&it);
	rz_absint_instance_free(dctx.inst);
	return !breaked;
}

/**
 * \brief The main loop of multi-threaded abstract interpretation.
 * It initialises: The IL cache, immutable IO snapshot (when eligible), and interpreter workers
 * and collects the entry points to analyze.
 * It then spawns n interpreter threads, applying their results in deterministic entry-point order
 * and running result and IL-cache cleanup in parallel across workers.
 *
 * \param config Borrowed, except for config->mem_policy: its range sets are finalized before returning,
 *               on success and on failure, so they must not be used by the caller afterwards.
 */
RZ_API bool rz_absint_driver_run(RZ_NONNULL RZ_BORROW RzAbsIntDriverConfig *config) {
	rz_return_val_if_fail(config && config->analysis && config->io && config->fcn_entry_points && config->n_threads > 0, false);

	size_t n_entries = rz_set_u_size(config->fcn_entry_points);
	if (n_entries == 0) {
		rz_absint_mem_policy_fini(&config->mem_policy);
		return true;
	}

	RzILCacheConfig il_cache_config = RZ_IL_CACHE_CONFIG_NOP_UNLIFTED;
	if (config->trace_opts & RZ_ABSINT_TRACE_IL_BLOCK) {
		il_cache_config |= RZ_IL_CACHE_CONFIG_TRACE;
	}

	if (config->n_threads == 1 || n_entries == 1) {
		RzILCache *il_cache = rz_il_cache_new(config->analysis, config->io, il_cache_config);
		if (!il_cache) {
			rz_absint_mem_policy_fini(&config->mem_policy);
			return false;
		}
		bool ok = driver_run_single_threaded(config, il_cache);
		rz_il_cache_free(il_cache);
		rz_absint_mem_policy_fini(&config->mem_policy);
		return ok;
	}

	// Ensure rz_log's internal mutex is initialized before any worker thread logs.
	(void)rz_log_get_level();

	const RzAbsIntValueDomain *vdom = rz_absint_builtin_value_domain(config->val_domain);
	if (!vdom) {
		rz_absint_mem_policy_fini(&config->mem_policy);
		return false;
	}

	bool return_code = false;
	bool breaked = false;
	size_t n_workers = RZ_MIN(config->n_threads, n_entries);
	size_t n_prepared = 0;
	size_t n_spawned = 0;
	InterpThread **threads = NULL;

	InterpDriver driver = {
		.n_entries = n_entries,
		.il_cache_config = il_cache_config,
		.dimens = config->dimens,
		.trace_opts = config->trace_opts,
		.mem_policy = &config->mem_policy,
		.val_domain = vdom
	};
	rz_pvector_init(&driver.main_owned_blocks, (RzPVectorFree)rz_il_cache_block_free);

	driver.entries = RZ_NEWS(ut64, n_entries);
	driver.results = RZ_NEWS0(RzAbsIntResult *, n_entries);
	driver.entry_done = RZ_NEWS0(ut8, n_entries);
	if (!driver.entries || !driver.results || !driver.entry_done) {
		goto err_driver;
	}

	// Collect all entry points in deterministic set iteration order.
	RzIterator it = (RzIterator){ 0 };
	if (!rz_set_u_as_iter(config->fcn_entry_points, &it)) {
		goto err_driver;
	}
	size_t entry_idx = 0;
	ut64 *entry;
	rz_iterator_foreach(&it, entry) {
		if (entry_idx < n_entries) {
			driver.entries[entry_idx++] = *entry;
		}
	}
	rz_iterator_fini(&it);
	driver.n_entries = entry_idx;
	n_entries = entry_idx;
	if (n_entries == 0) {
		return_code = true;
		goto err_driver;
	}
	n_workers = RZ_MIN(n_workers, n_entries);

	driver.state_lock = rz_th_lock_new(false);
	driver.main_cond = rz_th_cond_new();
	driver.cleanup_cond = rz_th_cond_new();
#ifndef ABSINT_HAVE_GCC_ATOMICS
	driver.stop_lock = rz_th_lock_new(false);
	if (!driver.stop_lock) {
		goto err_driver;
	}
#endif
	if (!driver.state_lock || !driver.main_cond || !driver.cleanup_cond) {
		goto err_driver;
	}
	if (!sharded_il_cache_init(&driver.il_cache)) {
		goto err_driver;
	}

	driver.io_snap = io_snapshot_new(config->io);
	driver.parallel_lift = driver.io_snap != NULL && can_parallel_lift(config->analysis);

	threads = RZ_NEWS0(InterpThread *, n_workers);
	if (!threads) {
		goto err_driver;
	}

	// Prepare all worker contexts on the main thread before spawning any thread so all
	// reads of config->analysis happen-before thread creation.
	for (size_t i = 0; i < n_workers; i++) {
		threads[i] = interp_thread_prepare(config->analysis, &driver);
		if (!threads[i]) {
			goto err_threads;
		}
		n_prepared++;
	}

	// Spawn all workers.
	for (size_t i = 0; i < n_prepared; i++) {
		threads[i]->th = rz_th_new(interp_th, threads[i]);
		if (!threads[i]->th) {
			goto err_threads;
		}
		n_spawned++;
	}

	rz_interrupt_break_push(config->intr, NULL, NULL);

	// Serve fallback RPCs (if any) and apply results in deterministic entry-point order.
	size_t next_apply = 0;
	while (next_apply < n_entries) {
		if (rz_interrupt_is_breaked(config->intr)) {
			breaked = true;
			break;
		}

		rz_th_lock_enter(driver.state_lock);
		InterpThread *rpc_th = driver.rpc_head;
		if (rpc_th) {
			driver.rpc_head = rpc_th->rpc_next;
			if (!driver.rpc_head) {
				driver.rpc_tail = NULL;
			}
			rpc_th->rpc_next = NULL;
			AbsintRpcType rpc_type = rpc_th->rpc_type;
			RzAbsIntIOReadRequest *io_req = rpc_th->rpc_io_req;
			ut64 lift_addr = rpc_th->rpc_lift_addr;
			rz_th_lock_leave(driver.state_lock);

			if (rpc_type == ABSINT_RPC_IO_READ) {
				RzAbsIntIOReadResult r = handle_io_request(rpc_th->inst->il_ctx, io_req);
				rz_th_lock_enter(driver.state_lock);
				rpc_th->rpc_io_res = r;
				rpc_th->rpc_done = true;
				rz_th_cond_signal(rpc_th->reply_cond);
				rz_th_lock_leave(driver.state_lock);
			} else if (rpc_type == ABSINT_RPC_LIFT_BLOCK) {
				const RzILCacheBlock *block = sharded_il_cache_lift_main(
					&driver, config->analysis, config->io, il_cache_config, lift_addr);
				rz_th_lock_enter(driver.state_lock);
				rpc_th->rpc_lift_res = block;
				rpc_th->rpc_done = true;
				rz_th_cond_signal(rpc_th->reply_cond);
				rz_th_lock_leave(driver.state_lock);
			} else {
				rz_warn_if_reached();
			}
			continue;
		}

		if (driver.entry_done[next_apply] != ENTRY_PENDING) {
			ut8 state = driver.entry_done[next_apply];
			RzAbsIntResult *res = driver.results[next_apply];
			rz_th_lock_leave(driver.state_lock);

			if (state == ENTRY_DONE_BREAK) {
				breaked = true;
				break;
			}
			apply_driver_result_keep(config, driver.entries[next_apply], res);
			next_apply++;
			continue;
		}

		if (driver.any_break) {
			rz_th_lock_leave(driver.state_lock);
			breaked = true;
			break;
		}

		driver.main_waiting = true;
		driver.main_waiting_idx = next_apply;
		rz_th_cond_wait(driver.main_cond, driver.state_lock);
		driver.main_waiting = false;
		rz_th_lock_leave(driver.state_lock);
	}

	return_code = true;
	rz_interrupt_break_pop(config->intr);

err_threads:
	if (n_spawned > 0) {
		driver_set_stopped(&driver);
		rz_th_lock_enter(driver.state_lock);
		driver.rpc_closed = true;
		for (size_t i = 0; i < n_spawned; i++) {
			rz_th_cond_signal(threads[i]->reply_cond);
		}
		while (driver.workers_phase1_done < n_spawned) {
			if (driver.any_break) {
				rz_th_lock_leave(driver.state_lock);
				breaked = true;
				break;
			}

			driver.main_waiting = true;
			rz_th_cond_wait(driver.main_cond, driver.state_lock);
			driver.main_waiting = false;
		}
		driver.cleanup_ready = true;
		rz_th_cond_signal_all(driver.cleanup_cond);
		rz_th_lock_leave(driver.state_lock);
	}
	if (threads) {
		for (size_t i = 0; i < n_prepared; i++) {
			interp_thread_free(threads[i]);
		}
		free(threads);
	}
err_driver:
	io_snapshot_free(driver.io_snap);
	sharded_il_cache_fini(&driver.il_cache);
	rz_pvector_fini(&driver.main_owned_blocks);
	rz_th_cond_free(driver.cleanup_cond);
	rz_th_cond_free(driver.main_cond);
	rz_th_lock_free(driver.state_lock);
#ifndef ABSINT_HAVE_GCC_ATOMICS
	rz_th_lock_free(driver.stop_lock);
#endif
	free(driver.entry_done);
	free(driver.results);
	free(driver.entries);
	rz_absint_mem_policy_fini(&config->mem_policy);
	return return_code && !breaked;
}
