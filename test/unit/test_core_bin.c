// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_bin_dwarf.h>
#include "minunit.h"

// --------------------------

static bool check_buffer(RzBuffer *b) {
	// match everything
	return true;
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static RzBinInfo *info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = strdup(bf->file);
	ret->has_va = 1;
	return ret;
}

static RzPVector *virtual_files(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);

	RzBinVirtualFile *vfile = RZ_NEW0(RzBinVirtualFile);
	vfile->name = strdup("vfile0");
	vfile->buf = rz_buf_new_with_bytes((const ut8 *)"\xc0\xff\xee", 3);
	vfile->buf_owned = true;
	rz_pvector_push(ret, vfile);

	vfile = RZ_NEW0(RzBinVirtualFile);
	vfile->name = strdup("vfile1");
	vfile->buf = rz_buf_new_with_bytes((const ut8 *)"rizin123", 8);
	vfile->buf_owned = true;
	rz_pvector_push(ret, vfile);

	return ret;
}

static RzPVector *maps(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);

	RzBinMap *map = RZ_NEW0(RzBinMap);
	map->name = strdup("direct map");
	map->paddr = 2;
	map->vaddr = 0x100;
	map->psize = 2;
	map->vsize = 2;
	map->perm = RZ_PERM_RX;
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("direct map with zeroes");
	map->paddr = 2;
	map->vaddr = 0x200;
	map->psize = 2;
	map->vsize = 0x30;
	map->perm = RZ_PERM_R;
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("vfile map");
	map->paddr = 4;
	map->vaddr = 0x300;
	map->psize = 4;
	map->vsize = 4;
	map->perm = RZ_PERM_RWX;
	map->vfile_name = strdup("vfile1");
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("vfile map with zeroes");
	map->paddr = 0;
	map->vaddr = 0x400;
	map->psize = 3;
	map->vsize = 4;
	map->perm = RZ_PERM_R;
	map->vfile_name = strdup("vfile0");
	rz_pvector_push(ret, map);

	return ret;
}

RzBinPlugin mock_plugin = {
	.name = "mock",
	.desc = "Testing Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.virtual_files = &virtual_files,
	.maps = maps,
	.info = info,
};

// --------------------------

bool test_map(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	RzIOMap *map = rz_pvector_at(&core->io->maps, 4);
	mu_assert_streq(map->name, "mmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x403, "map addr");
	mu_assert_eq(map->itv.size, 1, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	RzCoreIOMapInfo *info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_R, "map info perm");

	map = rz_pvector_at(&core->io->maps, 5);
	mu_assert_streq(map->name, "vmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x400, "map addr");
	mu_assert_eq(map->itv.size, 3, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");

	map = rz_pvector_at(&core->io->maps, 3);
	mu_assert_streq(map->name, "vmap.vfile map", "io map name");
	mu_assert_eq(map->delta, 4, "map delta");
	mu_assert_eq(map->itv.addr, 0x300, "map addr");
	mu_assert_eq(map->itv.size, 4, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_RWX, "map info perm");

	map = rz_pvector_at(&core->io->maps, 1);
	mu_assert_streq(map->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x202, "map addr");
	mu_assert_eq(map->itv.size, 0x2e, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_R, "map info perm");

	map = rz_pvector_at(&core->io->maps, 2);
	mu_assert_streq(map->name, "fmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 2, "map delta");
	mu_assert_eq(map->itv.addr, 0x200, "map addr");
	mu_assert_eq(map->itv.size, 2, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");

	map = rz_pvector_at(&core->io->maps, 0);
	mu_assert_streq(map->name, "fmap.direct map", "io map name");
	mu_assert_eq(map->delta, 2, "map delta");
	mu_assert_eq(map->itv.addr, 0x100, "map addr");
	mu_assert_eq(map->itv.size, 2, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RX, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_RX, "map info perm");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "unmapped read");
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\x13\x37\xff\xff\xff\xff", 8, "direct map read");
	r = rz_io_read_at_mapped(core->io, 0x1fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\x13\x37\x00\x00\x00\x00", 8, "direct map read with zeroes");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\x00\x00\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end");

	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffn123\xff\xff", 8, "virtual file read");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");

	// first vfile mapped as readonly at 0x400, write should fail and change nothing
	RzBinVirtualFile *vf = rz_pvector_at(bf->o->vfiles, 0);
	ut8 red = rz_buf_read_at(vf->buf, 0, buf, 3);
	mu_assert_eq(red, 3, "pre-sanity check buf read size");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee", 3, "pre-sanity check buf contents");
	r = rz_io_write_at(core->io, 0x400, (const ut8 *)"zir", 3);
	mu_assert_false(r, "io write");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");
	red = rz_buf_read_at(vf->buf, 0, buf, 3);
	mu_assert_eq(red, 3, "buf read size");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee", 3, "nothing changed in buf");

	// second vfile mapped as rw at 0x300, write should succeed and change the buffer
	vf = rz_pvector_at(bf->o->vfiles, 1);
	red = rz_buf_read_at(vf->buf, 0, buf, 8);
	mu_assert_eq(red, 8, "pre-sanity check buf read size");
	mu_assert_memeq(buf, (const ut8 *)"rizin123", 8, "pre-sanity check buf contents");
	r = rz_io_write_at(core->io, 0x301, (const ut8 *)"izi", 3);
	mu_assert_true(r, "io write");
	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffnizi\xff\xff", 8, "virtual file read");
	red = rz_buf_read_at(vf->buf, 0, buf, 8);
	mu_assert_eq(red, 8, "buf read size");
	mu_assert_memeq(buf, (const ut8 *)"rizinizi", 8, "buf written");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing a single RzCoreFile
bool test_cfile_close(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "binfile deleted");

	// all maps related to the file, including zero-mmaps, should be closed
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	RzList *descs = rz_id_storage_list(core->io->files);
	mu_assert_true(rz_list_empty(descs), "no files left");
	rz_list_free(descs);

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "direct map read after close");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end after close");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when another one is present at the same time
bool test_cfile_close_multiple(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f0 = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f0, "load core file");
	mu_assert_ptreq(core->file, f0, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");

	RzCoreFile *f1 = rz_core_file_open(core, "hex://c0ffeec0ffee", RZ_PERM_R, 0);
	mu_assert_notnull(f1, "load another core file");
	mu_assert_ptreq(core->file, f1, "current file");
	r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "binfile loaded");
	RzBinFile *bf1 = rz_bin_file_find_by_fd(core->bin, f1->fd);
	mu_assert_notnull(bf1, "binfile");

	mu_assert_ptreq(core->file, f1, "current file");
	mu_assert_eq(rz_list_length(core->files), 2, "core files count");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "bin files count");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 12, "io maps count");

	rz_core_file_close(f0);
	mu_assert_ptreq(core->file, f1, "closed non-current file");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "other file still has its extra file refs");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_true(rz_list_contains(core->bin->binfiles, bf1), "other binfile still there");

	// all maps related to the file, including zero-mmaps, should be closed
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	RzList *descs = rz_id_storage_list(core->io->files);
	mu_assert_eq(rz_list_length(descs), 5, "files left");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "remaining core file files");

	// f1 should still be alive and happy
	RzIODesc *desc = rz_io_desc_get(core->io, f1->fd);
	mu_assert_true(rz_list_contains(descs, desc), "remaining main file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 0)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 1)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 2)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 3)), "remaining extra file");
	rz_list_free(descs);

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xee\xc0\xff\xff\xff\xff", 8, "direct map read");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\x00\x00\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end");

	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffn123\xff\xff", 8, "virtual file read");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when the underlying mappings have been changed manually
bool test_cfile_close_manual_maps(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	RzIOMap *map0 = rz_io_map_get(core->io, 0x100);
	mu_assert_streq(map0->name, "fmap.direct map", "io map name");
	mu_assert_eq(map0->delta, 2, "map delta");
	mu_assert_eq(map0->itv.addr, 0x100, "map addr");
	mu_assert_eq(map0->itv.size, 2, "map size");
	mu_assert_eq(map0->perm, RZ_PERM_RX, "io map perm");

	RzIOMap *map1 = rz_io_map_get(core->io, 0x200);
	mu_assert_streq(map1->name, "fmap.direct map with zeroes", "io map name");
	mu_assert_eq(map1->delta, 2, "map delta");
	mu_assert_eq(map1->itv.addr, 0x200, "map addr");
	mu_assert_eq(map1->itv.size, 2, "map size");
	mu_assert_eq(map1->perm, RZ_PERM_R, "io map perm");

	RzIOMap *map2 = rz_io_map_get(core->io, 0x202);
	mu_assert_streq(map2->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map2->delta, 0, "map delta");
	mu_assert_eq(map2->itv.addr, 0x202, "map addr");
	mu_assert_eq(map2->itv.size, 0x2e, "map size");
	mu_assert_eq(map2->perm, RZ_PERM_R, "io map perm");

	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 6, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map1), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map2), "core file ref to map");

	// manually delete some of the maps
	rz_io_map_del(core->io, map1->id);
	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 5, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map2), "core file ref to map");
	rz_io_map_del(core->io, map2->id);
	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 4, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	// and add a new one, unrelated to the core file
	RzIOMap *map3;
	RzIODesc *mdesc = rz_io_open_at(core->io, "hex://c0ffee", 0644, RZ_PERM_R, 0x8000, &map3);
	mu_assert_notnull(mdesc, "manual io file");
	mu_assert_eq(map3->itv.addr, 0x8000, "manual map addr");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 5, "io maps count");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// all maps related to the file, including zero-mmaps, should be closed, but not the ones we created manually
	mu_assert_eq(rz_pvector_len(&core->io->maps), 1, "io maps count");
	mu_assert_ptreq(rz_pvector_at(&core->io->maps, 0), map3, "remaining manual map");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "untouched manual map");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when the underlying fd has been closed manually
bool test_cfile_close_manual_fd(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	// manually close the low-level io fd
	rz_io_fd_close(core->io, f->fd);
	// io behavior: all maps directly from the fd are automatically closed with it
	// The zero-mmapped one stays because core is the one who tracks it
	mu_assert_eq(rz_pvector_len(&core->io->maps), 4, "io maps count");
	RzIOMap *map = rz_io_map_get(core->io, 0x202);
	mu_assert_streq(map->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x202, "map addr");
	mu_assert_eq(map->itv.size, 0x2e, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x403);
	mu_assert_streq(map->name, "mmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x403, "map addr");
	mu_assert_eq(map->itv.size, 1, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x400);
	mu_assert_streq(map->name, "vmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x400, "map addr");
	mu_assert_eq(map->itv.size, 3, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x300);
	mu_assert_streq(map->name, "vmap.vfile map", "io map name");
	mu_assert_eq(map->delta, 4, "map delta");
	mu_assert_eq(map->itv.addr, 0x300, "map addr");
	mu_assert_eq(map->itv.size, 4, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "io map perm");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing the core file when there have been additional vfile fds/maps created manually outside of it
bool test_cfile_close_manual_vfile_fd(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	// the bf->id value should not be seen as a specification but it has to be consistent with the vfile uri below.
	mu_assert_eq(bf->id, 0, "binfile id");
	RzIOMap *map;
	RzIODesc *desc = rz_io_open_at(core->io, "vfile://0/vfile0", 0644, RZ_PERM_R, 0x8000, &map);
	mu_assert_notnull(desc, "vfile open");
	int vfd = desc->fd; // remember fd, desc should be freed later

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone, including the vfile which indirectly pointed into the core file
	desc = rz_io_desc_get(core->io, vfd);
	mu_assert_null(desc, "vfile closed");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing the core file when there have been additional maps into its vfiles created manually outside of it
bool test_cfile_close_manual_vfile_map(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "extra files count");
	RzIODesc *desc = rz_pvector_at(&f->extra_files, 3);
	mu_assert_streq(desc->name, "vfile://0/vfile0", "vfile desc name");

	RzIOMap *map = rz_io_map_add(core->io, desc->fd, RZ_PERM_R, 0, 0x8000, 0x3);
	mu_assert_notnull(map, "map added");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone, including the vfile map which indirectly pointed into the core file's vfile fd
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile with manual vfile maps added when another one is present at the same time
bool test_cfile_close_manual_cfile_map_multiple(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f0 = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f0, "load core file");
	mu_assert_ptreq(core->file, f0, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_eq(rz_pvector_len(&f0->binfiles), 1, "binfile in core file");
	RzBinFile *bf0 = rz_pvector_at(&f0->binfiles, 0);
	mu_assert_notnull(bf0, "binfile");
	mu_assert_eq(bf0->fd, f0->fd, "binfile fd");

	RzCoreFile *f1 = rz_core_file_open(core, "hex://c0ffeec0ffee", RZ_PERM_R, 0);
	mu_assert_notnull(f1, "load another core file");
	mu_assert_ptreq(core->file, f1, "current file");
	r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "binfile loaded");
	mu_assert_eq(rz_pvector_len(&f1->binfiles), 1, "binfile in core file");
	RzBinFile *bf1 = rz_pvector_at(&f1->binfiles, 0);
	mu_assert_notnull(bf1, "binfile");
	mu_assert_eq(bf1->fd, f1->fd, "binfile fd");

	// the bf->id values should not be seen as a specification but it has to be consistent with the vfile uri below.
	mu_assert_eq(bf0->id, 0, "binfile id");
	mu_assert_eq(bf1->id, 1, "binfile id");
	RzIOMap *vmap0;
	RzIODesc *vdesc0 = rz_io_open_at(core->io, "vfile://0/vfile0", 0644, RZ_PERM_R, 0x8000, &vmap0);
	mu_assert_notnull(vdesc0, "vfile open");
	mu_assert_notnull(vmap0, "vfile mapped");
	RzIOMap *vmap1;
	RzIODesc *vdesc1 = rz_io_open_at(core->io, "vfile://1/vfile0", 0644, RZ_PERM_R, 0x9000, &vmap1);
	mu_assert_notnull(vdesc1, "vfile open");
	mu_assert_notnull(vmap1, "vfile mapped");
	int vfd0 = vdesc0->fd; // remember fds, desc should be freed later
	int vfd1 = vdesc1->fd;

	rz_core_file_close(f0);
	mu_assert_ptreq(core->file, f1, "closed non-current file");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "other file still has its extra file refs");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_true(rz_list_contains(core->bin->binfiles, bf1), "other binfile still there");

	vdesc0 = rz_io_desc_get(core->io, vfd0);
	mu_assert_null(vdesc0, "vdesc backed by closed binfile should be gone");
	vdesc1 = rz_io_desc_get(core->io, vfd1);
	mu_assert_notnull(vdesc1, "vdesc backed by unclosed binfile should be there");

	rz_core_free(core);
	mu_end;
}

bool test_bin_set_export_info(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");

	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	Sdb *sdb = sdb_ns(bf->sdb, "info", 0);

	sdb_set(sdb, "my_item.offset", "0x200");
	sdb_set(sdb, "my_item.format", "test_struct");
	sdb_set(sdb, "my_item.size", "8");

	rz_core_bin_set_export_info(core);

	rz_flag_space_set(core->flags, "format");
	RzFlagItem *fi = rz_flag_get(core->flags, "my_item");
	mu_assert_notnull(fi, "flag 'my_item' should exist");
	mu_assert_eq(fi->offset, 0x200, "flag offset");
	mu_assert_eq(fi->size, 8, "flag size");

	rz_core_free(core);
	mu_end;
}

static void emit_x64_go_lea_mov(ut8 *code, ut64 pc, ut64 str_addr, ut32 str_len) {
	st32 disp = (st32)((st64)str_addr - (st64)(pc + 7));
	code[0] = 0x48;
	code[1] = 0x8d;
	code[2] = 0x05;
	rz_write_le32(code + 3, (ut32)disp);
	code[7] = 0xbb;
	rz_write_le32(code + 8, str_len);
}

bool test_golang_oversized_bb_strings(void) {
	const size_t total = 0x12000;
	ut8 *mem = malloc(total);
	if (!mem) {
		mu_fail("alloc synthetic go buffer");
		return false;
	}
	memset(mem, 0x90, total);
	mem[0] = 0x31;
	mem[1] = 0xc0;

	const char *s1 = "BEFORE_64K_OK";
	const char *s2 = "AFTER_64K_OK";
	const ut64 s1_addr = 0x11800;
	const ut64 s2_addr = 0x11840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	emit_x64_go_lea_mov(mem + 0x100, 0x100, s1_addr, (ut32)strlen(s1));
	emit_x64_go_lea_mov(mem + 0x10200, 0x10200, s2_addr, (ut32)strlen(s2));
	mem[0x10210] = 0xc3;

	RzCore *core = rz_core_new();
	if (!core) {
		free(mem);
		mu_fail("rz_core_new");
		return false;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x12000", RZ_PERM_RWX, 0);
	if (!cf) {
		free(mem);
		rz_core_free(core);
		mu_fail("open malloc://0x12000");
		return false;
	}
	rz_core_bin_load(core, "malloc://0x12000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin file/object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		rz_core_free(core);
		mu_fail("alloc section");
		return false;
	}
	sec->name = rz_str_dup(".rodata");
	sec->vaddr = 0;
	sec->paddr = 0;
	sec->vsize = total;
	sec->size = total;
	sec->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, sec);
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.go.main.big", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, 0x10211);
	if (!fcn || !bb) {
		rz_analysis_block_unref(bb);
		rz_core_free(core);
		mu_fail("create function/block");
		return false;
	}
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "string before 64KB recovered");
	mu_assert_streq(f1->name, "str.BEFORE_64K_OK", "before 64KB string name");
	mu_assert_notnull(f2, "string after 64KB recovered despite ut16 op_pos cap");
	mu_assert_streq(f2->name, "str.AFTER_64K_OK", "after 64KB string name");

	ut64 msz1 = 0, msz2 = 0;
	RzAnalysisMetaItem *m1 = rz_meta_get_at(core->analysis, s1_addr, RZ_META_TYPE_STRING, &msz1);
	RzAnalysisMetaItem *m2 = rz_meta_get_at(core->analysis, s2_addr, RZ_META_TYPE_STRING, &msz2);
	mu_assert_notnull(m1, "string before 64KB registers string metadata");
	mu_assert_eq(msz1, strlen(s1), "string before 64KB metadata length");
	mu_assert_eq(m1->subtype, RZ_STRING_ENC_UTF8, "string before 64KB metadata encoding");
	mu_assert_streq(m1->str, s1, "string before 64KB metadata text");
	mu_assert_notnull(m2, "string after 64KB registers string metadata");
	mu_assert_eq(msz2, strlen(s2), "string after 64KB metadata length");
	mu_assert_streq(m2->str, s2, "string after 64KB metadata text");

	rz_core_free(core);
	mu_end;
}

static RzCore *create_synthetic_go_core_ex(const char *arch, ut32 bits, bool big_endian,
	const ut8 *mem, size_t total, ut64 sec_vaddr, ut64 sec_size, ut64 code_addr, ut64 code_size) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	char uri[64];
	rz_strf(uri, "malloc://0x%" PFMT64x, (ut64)total);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	if (!cf) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, uri, 0);
	rz_io_write_at(core->io, 0, mem, (int)total);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	rz_core_arch_configure(core, arch, bits, NULL, NULL, NULL);
	rz_config_set_b(core->config, "cfg.bigendian", big_endian);
	if (!bf || !bf->o) {
		rz_core_free(core);
		return NULL;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		rz_core_free(core);
		return NULL;
	}
	sec->name = rz_str_dup(".rodata");
	sec->vaddr = sec_vaddr;
	sec->paddr = sec_vaddr;
	sec->vsize = sec_size;
	sec->size = sec_size;
	sec->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, sec);
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.go.main.test", code_addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, code_addr, code_size);
	if (!fcn || !bb) {
		rz_analysis_block_unref(bb);
		rz_core_free(core);
		return NULL;
	}
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);
	return core;
}

static RzCore *create_synthetic_go_core(const char *arch, ut32 bits, const ut8 *mem, size_t total,
	ut64 code_addr, ut64 code_size) {
	return create_synthetic_go_core_ex(arch, bits, false, mem, total, 0, total, code_addr, code_size);
}

static bool has_go_string_xref(RzCore *core, ut64 from, ut64 to) {
	RzList /*<RzAnalysisXRef *>*/ *refs = rz_analysis_xrefs_get_from(core->analysis, from);
	bool found = false;
	RzListIter *it;
	RzAnalysisXRef *ref;
	rz_list_foreach (refs, it, ref) {
		if (ref->to == to && ref->type == RZ_ANALYSIS_XREF_TYPE_STRING) {
			found = true;
			break;
		}
	}
	rz_list_free(refs);
	return found;
}

static size_t emit_x64_lea_rip(ut8 *buf, ut64 pc, ut8 rex, ut8 modrm, ut64 target) {
	st32 disp = (st32)((st64)target - (st64)(pc + 7));
	buf[0] = rex;
	buf[1] = 0x8d;
	buf[2] = modrm;
	rz_write_le32(buf + 3, (ut32)disp);
	return 7;
}

bool test_golang_x64_disp32_stack_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "SL_DISCOVERY";
	const char *s2 = "FWD_DISP32_OK";
	const char *s3 = "HEAP_SLOT_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	const ut64 s3_addr = 0x1880;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));

	ut64 pc = 0x100;
	// 1) Reversed SIB disp32: mov qword [rsp+0x3b0], 12; lea rdx, [s1]; mov [rsp+0x3a8], rdx
	static const ut8 mov_rsp_3b0_imm12[] = {
		0x48, 0xc7, 0x84, 0x24, 0xb0, 0x03, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3b0_imm12, sizeof(mov_rsp_3b0_imm12));
	pc += sizeof(mov_rsp_3b0_imm12);
	ut64 xref1 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s1_addr); // lea rdx, [rip+disp]
	static const ut8 mov_rsp_3a8_rdx[] = {
		0x48, 0x89, 0x94, 0x24, 0xa8, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3a8_rdx, sizeof(mov_rsp_3a8_rdx));
	pc += sizeof(mov_rsp_3a8_rdx);

	// 2) Forward non-SIB [rbp+disp32] + REX.R r8: lea r8, [s2]; mov [rbp+0x200], r8; mov [rbp+0x208], 13
	ut64 xref2 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x4c, 0x05, s2_addr); // lea r8, [rip+disp]
	static const ut8 mov_rbp_200_r8[] = {
		0x4c, 0x89, 0x85, 0x00, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rbp_200_r8, sizeof(mov_rbp_200_r8));
	pc += sizeof(mov_rbp_200_r8);
	static const ut8 mov_rbp_208_imm13[] = {
		0x48, 0xc7, 0x85, 0x08, 0x02, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rbp_208_imm13, sizeof(mov_rbp_208_imm13));
	pc += sizeof(mov_rbp_208_imm13);

	// 3) Non-SIB [rax+disp32] with intervening nop: lea rcx, [s3]; mov [rax+0x100], rcx; nop; mov [rax+0x108], 13
	ut64 xref3 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x0d, s3_addr); // lea rcx, [rip+disp]
	static const ut8 mov_rax_100_rcx[] = {
		0x48, 0x89, 0x88, 0x00, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rax_100_rcx, sizeof(mov_rax_100_rcx));
	pc += sizeof(mov_rax_100_rcx);
	mem[pc++] = 0x90; // nop
	static const ut8 mov_rax_108_imm13[] = {
		0x48, 0xc7, 0x80, 0x08, 0x01, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rax_108_imm13, sizeof(mov_rax_108_imm13));
	pc += sizeof(mov_rax_108_imm13);

	// 4) Second distinct load of s1 in the same basic block must still receive its own xref:
	static const ut8 mov_rsp_3c8_imm12[] = {
		0x48, 0xc7, 0x84, 0x24, 0xc8, 0x03, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3c8_imm12, sizeof(mov_rsp_3c8_imm12));
	pc += sizeof(mov_rsp_3c8_imm12);
	ut64 xref1_second = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s1_addr); // lea rdx, [rip+disp]
	static const ut8 mov_rsp_3c0_rdx[] = {
		0x48, 0x89, 0x94, 0x24, 0xc0, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3c0_rdx, sizeof(mov_rsp_3c0_rdx));
	pc += sizeof(mov_rsp_3c0_rdx);
	mem[pc++] = 0xc3; // ret

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	mu_assert_notnull(f1, "x64 reversed disp32 stack literal recovered");
	mu_assert_streq(f1->name, "str.SL_DISCOVERY", "x64 reversed disp32 string name");
	mu_assert_eq(f1->size, strlen(s1), "x64 reversed disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x64 reversed disp32 xref on lea");
	mu_assert_true(has_go_string_xref(core, xref1_second, s1_addr), "second distinct load of same string in same BB gets xref");

	mu_assert_notnull(f2, "x64 forward non-SIB r8 disp32 literal recovered");
	mu_assert_streq(f2->name, "str.FWD_DISP32_OK", "x64 forward disp32 string name");
	mu_assert_eq(f2->size, strlen(s2), "x64 forward disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x64 forward disp32 xref on lea r8");

	mu_assert_notnull(f3, "x64 non-SIB rax disp32 literal recovered");
	mu_assert_streq(f3->name, "str.HEAP_SLOT_STR", "x64 heap slot disp32 string name");
	mu_assert_eq(f3->size, strlen(s3), "x64 heap slot disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "x64 heap slot disp32 xref on lea rcx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_x86_disp32_stack_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "SL_DISCOVERY";
	const char *s2 = "X86_NONSIB_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));

	ut64 pc = 0x100;
	// 1) Reversed SIB: mov dword [esp+0x218], 12; lea eax, [0x1800]; mov dword [esp+0x214], eax
	static const ut8 mov_esp_218_imm12[] = {
		0xc7, 0x84, 0x24, 0x18, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_esp_218_imm12, sizeof(mov_esp_218_imm12));
	pc += sizeof(mov_esp_218_imm12);
	ut64 xref1 = pc;
	mem[pc++] = 0x8d;
	mem[pc++] = 0x05; // lea eax, [disp32]
	rz_write_le32(mem + pc, (ut32)s1_addr);
	pc += 4;
	static const ut8 mov_esp_214_eax[] = {
		0x89, 0x84, 0x24, 0x14, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, mov_esp_214_eax, sizeof(mov_esp_214_eax));
	pc += sizeof(mov_esp_214_eax);

	// 2) Forward non-SIB: lea edx, [0x1840]; mov dword [ebp+0x120], edx; mov dword [ebp+0x124], 14
	ut64 xref2 = pc;
	mem[pc++] = 0x8d;
	mem[pc++] = 0x15; // lea edx, [disp32]
	rz_write_le32(mem + pc, (ut32)s2_addr);
	pc += 4;
	static const ut8 mov_ebp_120_edx[] = {
		0x89, 0x95, 0x20, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, mov_ebp_120_edx, sizeof(mov_ebp_120_edx));
	pc += sizeof(mov_ebp_120_edx);
	static const ut8 mov_ebp_124_imm14[] = {
		0xc7, 0x85, 0x24, 0x01, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_ebp_124_imm14, sizeof(mov_ebp_124_imm14));
	pc += sizeof(mov_ebp_124_imm14);
	mem[pc++] = 0xc3; // ret

	RzCore *core = create_synthetic_go_core("x86", 32, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x86-32 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "x86-32 reversed SIB disp32 literal recovered");
	mu_assert_streq(f1->name, "str.SL_DISCOVERY", "x86-32 reversed disp32 string name");
	mu_assert_eq(f1->size, strlen(s1), "x86-32 reversed disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x86-32 reversed disp32 xref on lea eax");

	mu_assert_notnull(f2, "x86-32 forward non-SIB disp32 literal recovered");
	mu_assert_streq(f2->name, "str.X86_NONSIB_STR", "x86-32 forward disp32 string name");
	mu_assert_eq(f2->size, strlen(s2), "x86-32 forward disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x86-32 forward disp32 xref on lea edx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_x64_separated_regpair_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "exit status 14";
	const char *s2 = "TAIL_CALL_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));

	ut64 pc = 0x100;
	// 1) Separated Go ABIInternal pair (rbx, rcx):
	//    mov ecx, 0x0e; mov rdi, rax; mov rsi, rbx; xor eax, eax; lea rbx, [s1]; call +0x500
	static const ut8 prefix_seq[] = {
		0xb9,
		0x0e,
		0x00,
		0x00,
		0x00, // mov ecx, 14
		0x48,
		0x89,
		0xc7, // mov rdi, rax
		0x48,
		0x89,
		0xde, // mov rsi, rbx
		0x31,
		0xc0, // xor eax, eax
	};
	memcpy(mem + pc, prefix_seq, sizeof(prefix_seq));
	pc += sizeof(prefix_seq);
	ut64 xref1 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, s1_addr); // lea rbx, [rip+disp]
	mem[pc++] = 0xe8; // call rel32 (+0x500)
	rz_write_le32(mem + pc, 0x500);
	pc += 4;

	// 2) Register copy propagation (rdx -> r8) + tail-call jmp outside function (r8, r9):
	ut64 xref2 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s2_addr); // lea rdx, [rip+disp]
	static const ut8 copy_and_tail[] = {
		0x41,
		0xb9,
		0x0d,
		0x00,
		0x00,
		0x00, // mov r9d, 13
		0x49,
		0x89,
		0xd0, // mov r8, rdx
		0xe9,
		0x00,
		0x05,
		0x00,
		0x00, // jmp +0x500 (outside function)
	};
	memcpy(mem + pc, copy_and_tail, sizeof(copy_and_tail));
	pc += sizeof(copy_and_tail);

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x64 regpair core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "x64 separated regpair (rbx, rcx) recovered");
	mu_assert_streq(f1->name, "str.exit_status_14", "x64 separated regpair string name");
	mu_assert_eq(f1->size, strlen(s1), "x64 separated regpair exact 14-byte length");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x64 separated regpair xref on lea rbx");

	mu_assert_notnull(f2, "x64 reg-copy + tail-call (r8, r9) recovered");
	mu_assert_streq(f2->name, "str.TAIL_CALL_STR", "x64 tail-call string name");
	mu_assert_eq(f2->size, strlen(s2), "x64 tail-call string length");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x64 tail-call xref on lea rdx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_arm64_separated_regpair_and_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "ARM64_PAIR_ONE";
	const char *s2 = "ARM64_PAIR_TWO";
	const char *s3 = "ARM64_STP_STR";
	const char *s4 = "ARM64_SHIFT_NO";
	const char *s5 = "ARM64_CAS_CLOB";
	const char *s6 = "ARM64_LSE_CLOB";
	const ut64 s1_addr = 0x2080;
	const ut64 s2_addr = 0x2100;
	const ut64 s3_addr = 0x2180;
	const ut64 s4_addr = 0x2200;
	const ut64 s5_addr = 0x2280;
	const ut64 s6_addr = 0x2300;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s5_addr, s5, strlen(s5));
	memcpy(mem + s6_addr, s6, strlen(s6));

	// Code placed at 0x1000 so adrp +1 page reaches 0x2000.
	static const ut32 insns[] = {
		0xb0000008U, // 0x1000: adrp x8, 0x2000
		0xd28001c1U, // 0x1004: movz x1, #14
		0xd503201fU, // 0x1008: nop
		0x91020100U, // 0x100c: add  x0, x8, #0x80 (xd != xn -> s1)
		0xb27f0be3U, // 0x1010: orr  x3, xzr, #14
		0x91040102U, // 0x1014: add  x2, x8, #0x100 (reuses adrp x8 -> s2)
		0x94000100U, // 0x1018: bl   0x1418
		0xb0000004U, // 0x101c: adrp x4, 0x2000 (xd == xn -> xref at adrp)
		0xd28001a5U, // 0x1020: movz x5, #13
		0xd503201fU, // 0x1024: nop
		0x91060084U, // 0x1028: add  x4, x4, #0x180 (s3)
		0xa90117e4U, // 0x102c: stp  x4, x5, [sp, #0x10]
		0xb0000000U, // 0x1030: adrp x0, 0x2000 (negative: shifted movz lsl #16, separated by 2 nops)
		0x91080000U, // 0x1034: add  x0, x0, #0x200 (s4)
		0xd503201fU, // 0x1038: nop
		0xd503201fU, // 0x103c: nop
		0xd2a001c1U, // 0x1040: movz x1, #14, lsl #16 (0xe0000 > GO_MAX_STRING_SIZE)
		0x94000100U, // 0x1044: bl   0x1444
		0xb0000008U, // 0x1048: adrp x8, 0x2000 (negative: casal clobbers Rs=x1)
		0xd28001c1U, // 0x104c: movz x1, #14
		0xd503201fU, // 0x1050: nop
		0x910a0100U, // 0x1054: add  x0, x8, #0x280 (s5)
		0xc8e1fc82U, // 0x1058: casal x1, x2, [x4]
		0x94000100U, // 0x105c: bl   0x145c
		0xb0000008U, // 0x1060: adrp x8, 0x2000 (negative: ldaddal clobbers Rt=x1)
		0xd28001c1U, // 0x1064: movz x1, #14
		0xd503201fU, // 0x1068: nop
		0x910c0100U, // 0x106c: add  x0, x8, #0x300 (s6)
		0xf8e20081U, // 0x1070: ldaddal x2, x1, [x4]
		0x94000100U, // 0x1074: bl   0x1474
		0xd65f03c0U, // 0x1078: ret
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(insns); i++) {
		rz_write_le32(mem + 0x1000 + i * 4, insns[i]);
	}

	RzCore *core = create_synthetic_go_core("arm", 64, mem, sizeof(mem), 0x1000, RZ_ARRAY_SIZE(insns) * 4);
	mu_assert_notnull(core, "create synthetic arm64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	RzFlagItem *f5 = rz_flag_get_i(core->flags, s5_addr);
	RzFlagItem *f6 = rz_flag_get_i(core->flags, s6_addr);
	mu_assert_notnull(f1, "arm64 separated (x0, x1) with xd != xn recovered");
	mu_assert_streq(f1->name, "str.ARM64_PAIR_ONE", "arm64 x0/x1 string name");
	mu_assert_eq(f1->size, strlen(s1), "arm64 x0/x1 string size");
	mu_assert_true(has_go_string_xref(core, 0x100c, s1_addr), "arm64 x0/x1 xref on add");

	mu_assert_notnull(f2, "arm64 separated (x2, x3) with orr imm recovered");
	mu_assert_streq(f2->name, "str.ARM64_PAIR_TWO", "arm64 x2/x3 string name");
	mu_assert_eq(f2->size, strlen(s2), "arm64 x2/x3 string size");
	mu_assert_true(has_go_string_xref(core, 0x1014, s2_addr), "arm64 x2/x3 xref on add");

	mu_assert_notnull(f3, "arm64 stp stack-slot literal recovered");
	mu_assert_streq(f3->name, "str.ARM64_STP_STR", "arm64 stp string name");
	mu_assert_eq(f3->size, strlen(s3), "arm64 stp string size");
	mu_assert_true(has_go_string_xref(core, 0x101c, s3_addr), "arm64 stp xref on adrp");

	mu_assert_null(f4, "arm64 shifted movz lsl #16 must not recover string");
	mu_assert_null(f5, "arm64 casal clobbering length reg must not recover string");
	mu_assert_null(f6, "arm64 ldaddal clobbering length reg must not recover string");

	rz_core_free(core);
	mu_end;
}

bool test_golang_string_tracker_negatives(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s_clob = "CLOBBERED_LEN";
	const char *s_nonadj = "NON_ADJACENT";
	const char *s_zero1 = "ZERO_REG_LEN";
	const char *s_zero2 = "ZERO_STK_LEN";
	const char *s_precall = "PRE_CALL_REG";
	const char *s_gap = "NON_ADJ_SLOT";
	const char *s_movups_hi = "MOVUPS_HI_INV";
	const char *s_movups_lo = "MOVUPS_LO_INV";
	const char *s_subword = "SUBWORD_INVLD";
	const ut64 a_clob = 0x1800;
	const ut64 a_nonadj = 0x1840;
	const ut64 a_zero1 = 0x1880;
	const ut64 a_zero2 = 0x18c0;
	const ut64 a_precall = 0x1900;
	const ut64 a_gap = 0x1940;
	const ut64 a_movups_hi = 0x1980;
	const ut64 a_movups_lo = 0x19c0;
	const ut64 a_subword = 0x1a00;
	memcpy(mem + a_clob, s_clob, strlen(s_clob));
	memcpy(mem + a_nonadj, s_nonadj, strlen(s_nonadj));
	memcpy(mem + a_zero1, s_zero1, strlen(s_zero1));
	memcpy(mem + a_zero2, s_zero2, strlen(s_zero2));
	memcpy(mem + a_precall, s_precall, strlen(s_precall));
	memcpy(mem + a_gap, s_gap, strlen(s_gap));
	memcpy(mem + a_movups_hi, s_movups_hi, strlen(s_movups_hi));
	memcpy(mem + a_movups_lo, s_movups_lo, strlen(s_movups_lo));
	memcpy(mem + a_subword, s_subword, strlen(s_subword));

	ut64 pc = 0x100;
	// 1) Clobbered length register before call: mov ebx, 13; nop; lea rax, [s_clob]; xor ebx, ebx; call
	static const ut8 seq1_pre[] = { 0xbb, 0x0d, 0x00, 0x00, 0x00, 0x90 };
	memcpy(mem + pc, seq1_pre, sizeof(seq1_pre));
	pc += sizeof(seq1_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x05, a_clob);
	static const ut8 seq1_post[] = { 0x31, 0xdb, 0xe8, 0x00, 0x05, 0x00, 0x00 }; // xor ebx, ebx; call
	memcpy(mem + pc, seq1_post, sizeof(seq1_post));
	pc += sizeof(seq1_post);

	// 2) Non-adjacent pair (rax, rcx): lea rax, [s_nonadj]; nop; mov ecx, 12; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x05, a_nonadj);
	static const ut8 seq2_post[] = { 0x90, 0xb9, 0x0c, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x05, 0x00, 0x00 };
	memcpy(mem + pc, seq2_post, sizeof(seq2_post));
	pc += sizeof(seq2_post);

	// 3) imm == 0 in register pair: lea rbx, [s_zero1]; nop; mov ecx, 0; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, a_zero1);
	static const ut8 seq3_post[] = { 0x90, 0xb9, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x05, 0x00, 0x00 };
	memcpy(mem + pc, seq3_post, sizeof(seq3_post));
	pc += sizeof(seq3_post);

	// 4) imm == 0 in stack slot: mov qword [rsp+0x108], 0; lea rdx, [s_zero2]; mov [rsp+0x100], rdx
	static const ut8 seq4_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq4_pre, sizeof(seq4_pre));
	pc += sizeof(seq4_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_zero2);
	static const ut8 seq4_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, seq4_post, sizeof(seq4_post));
	pc += sizeof(seq4_post);

	// 5) Register state cleared across call: lea rbx, [s_precall]; nop; call; mov ecx, 12; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, a_precall);
	static const ut8 seq5_post[] = {
		0x90,
		0xe8,
		0x00,
		0x05,
		0x00,
		0x00,
		0xb9,
		0x0c,
		0x00,
		0x00,
		0x00,
		0xe8,
		0x00,
		0x05,
		0x00,
		0x00,
	};
	memcpy(mem + pc, seq5_post, sizeof(seq5_post));
	pc += sizeof(seq5_post);

	// 6) Non-adjacent stack slots ([rsp+0x200] and [rsp+0x210], gap 16 != 8):
	static const ut8 seq6_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x10, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq6_pre, sizeof(seq6_pre));
	pc += sizeof(seq6_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_gap);
	static const ut8 seq6_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, seq6_post, sizeof(seq6_post));
	pc += sizeof(seq6_post);

	// 7a) 16-byte MOVUPS X15, [rsp+0x300] invalidates upper slot [rsp+0x308]:
	//     mov qword [rsp+0x308], 13; movups [rsp+0x300], xmm15; lea rdx, [s_movups_hi]; mov [rsp+0x300], rdx
	static const ut8 seq7a_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x08, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
		0x44, 0x0f, 0x11, 0xbc, 0x24, 0x00, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, seq7a_pre, sizeof(seq7a_pre));
	pc += sizeof(seq7a_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_movups_hi);
	static const ut8 seq7a_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, seq7a_post, sizeof(seq7a_post));
	pc += sizeof(seq7a_post);

	// 7b) 16-byte MOVUPS X15, [rsp+0x320] invalidates lower slot [rsp+0x320]:
	//     lea rdx, [s_movups_lo]; mov [rsp+0x320], rdx; movups [rsp+0x320], xmm15; mov qword [rsp+0x328], 13
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_movups_lo);
	static const ut8 seq7b_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x20, 0x03, 0x00, 0x00,
		0x44, 0x0f, 0x11, 0xbc, 0x24, 0x20, 0x03, 0x00, 0x00,
		0x48, 0xc7, 0x84, 0x24, 0x28, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq7b_post, sizeof(seq7b_post));
	pc += sizeof(seq7b_post);

	// 8) Sub-word store at [rsp+0x344] invalidates overlapping slot [rsp+0x340]:
	//    lea rdx, [s_subword]; mov [rsp+0x340], rdx; mov dword [rsp+0x344], eax; mov qword [rsp+0x348], 13
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_subword);
	static const ut8 seq8_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x40, 0x03, 0x00, 0x00,
		0x89, 0x84, 0x24, 0x44, 0x03, 0x00, 0x00,
		0x48, 0xc7, 0x84, 0x24, 0x48, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
		0xc3
	};
	memcpy(mem + pc, seq8_post, sizeof(seq8_post));
	pc += sizeof(seq8_post);

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic negative core");
	rz_core_analysis_resolve_golang_strings(core);

	mu_assert_null(rz_flag_get_i(core->flags, a_clob), "clobbered length reg must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_nonadj), "non-adjacent (rax, rcx) must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_zero1), "zero length reg must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_zero2), "zero length stack slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_precall), "pre-call reg must not pair after call");
	mu_assert_null(rz_flag_get_i(core->flags, a_gap), "non-adjacent stack slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_movups_hi), "movups [rsp+disp], xmm15 must invalidate disp+8");
	mu_assert_null(rz_flag_get_i(core->flags, a_movups_lo), "movups [rsp+disp], xmm15 must invalidate disp");
	mu_assert_null(rz_flag_get_i(core->flags, a_subword), "sub-word store at disp+4 must invalidate disp");

	rz_core_free(core);
	mu_end;
}

static ut32 emit_arm32_ldr_pc(ut32 rt, ut64 pc, ut64 pool_addr) {
	ut64 pc8 = pc + 8;
	if (pool_addr >= pc8) {
		ut32 imm = (ut32)(pool_addr - pc8);
		return 0xe59f0000U | ((rt & 0xfU) << 12) | (imm & 0xfffU);
	}
	ut32 imm = (ut32)(pc8 - pool_addr);
	return 0xe51f0000U | ((rt & 0xfU) << 12) | (imm & 0xfffU);
}

static ut32 emit_arm32_movw(ut32 rd, ut16 imm16) {
	return 0xe3000000U | (((ut32)(imm16 & 0xf000U)) << 4) | ((rd & 0xfU) << 12) | (imm16 & 0xfffU);
}

static ut32 emit_arm32_movt(ut32 rd, ut16 imm16) {
	return 0xe3400000U | (((ut32)(imm16 & 0xf000U)) << 4) | ((rd & 0xfU) << 12) | (imm16 & 0xfffU);
}

bool test_golang_arm32_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "ARM32_REUSED_LEN";
	const char *s2 = "ARM32_SECOND_STR";
	const char *s3 = "ARM32_MOVWT_OK";
	const char *s4 = "ARM32_ADR_POOL";
	const char *s_clob = "ARM32_CLOBBER";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	const ut64 s3_addr = 0x1880;
	const ut64 s4_addr = 0x10a0;
	const ut64 s_clob_addr = 0x18c0;
	const ut64 pool_base = 0x10c0;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));

	rz_write_le32(mem + pool_base + 0x0, (ut32)s1_addr);
	rz_write_le32(mem + pool_base + 0x4, (ut32)s2_addr);
	rz_write_le32(mem + pool_base + 0x8, (ut32)strlen(s4)); // 14 (outside .rodata [0x1000, 0x3000))
	rz_write_le32(mem + pool_base + 0xc, (ut32)s_clob_addr);

	ut64 pc = 0x1000;
	// 1) Reused length register across separated stack slots (s1 + s2)
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(0, pc, pool_base + 0x0));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d0010U); // str r0, [sp, #0x10]
	pc += 4;
	rz_write_le32(mem + pc, 0xe3a04010U); // mov r4, #16
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d4014U); // str r4, [sp, #0x14]
	pc += 4;
	rz_write_le32(mem + pc, 0xe320f000U); // nop
	pc += 4;
	ut64 xref2 = pc;
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(1, pc, pool_base + 0x4));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d1018U); // str r1, [sp, #0x18]
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d401cU); // str r4, [sp, #0x1c] (reuses r4 == 16)
	pc += 4;

	// 2) Reversed stack order + MOVW/MOVT pointer + MOVW immediate length (s3)
	rz_write_le32(mem + pc, emit_arm32_movw(6, (ut16)strlen(s3)));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d6024U); // str r6, [sp, #0x24]
	pc += 4;
	ut64 xref3 = pc;
	rz_write_le32(mem + pc, emit_arm32_movw(7, (ut16)(s3_addr & 0xffffU)));
	pc += 4;
	rz_write_le32(mem + pc, emit_arm32_movt(7, (ut16)(s3_addr >> 16)));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d7020U); // str r7, [sp, #0x20]
	pc += 4;

	// 3) ADR (add r2, pc, #imm) + reg copy (mov r3, r2) + literal-pool length (s4)
	ut64 xref4 = pc;
	rz_write_le32(mem + pc, 0xe28f2000U | (ut32)(s4_addr - (pc + 8))); // add r2, pc, #imm
	pc += 4;
	rz_write_le32(mem + pc, 0xe1a03002U); // mov r3, r2
	pc += 4;
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(5, pc, pool_base + 0x8)); // ldr r5, [pool] -> 14
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d3028U); // str r3, [sp, #0x28]
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d502cU); // str r5, [sp, #0x2c]
	pc += 4;

	// 4) Negative: clobbered length register (eor r5, r5, r5) before str
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(0, pc, pool_base + 0xc));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d0040U); // str r0, [sp, #0x40]
	pc += 4;
	rz_write_le32(mem + pc, 0xe320f000U); // nop (avoid stateless ldr+str+mov signature)
	pc += 4;
	rz_write_le32(mem + pc, 0xe3a0500dU); // mov r5, #13
	pc += 4;
	rz_write_le32(mem + pc, 0xe0255005U); // eor r5, r5, r5
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d5044U); // str r5, [sp, #0x44]
	pc += 4;
	rz_write_le32(mem + pc, 0xe12fff1eU); // bx lr
	pc += 4;

	ut64 code_sz = pc - 0x1000;
	RzCore *core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm32 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	mu_assert_notnull(f1, "arm32 first string recovered");
	mu_assert_streq(f1->name, "str.ARM32_REUSED_LEN", "arm32 s1 name");
	mu_assert_notnull(f2, "arm32 reused-length second string recovered");
	mu_assert_streq(f2->name, "str.ARM32_SECOND_STR", "arm32 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "arm32 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "arm32 s2 xref on ldr");
	mu_assert_notnull(f3, "arm32 reversed movw+movt string recovered");
	mu_assert_streq(f3->name, "str.ARM32_MOVWT_OK", "arm32 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "arm32 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "arm32 s3 xref on movw");
	mu_assert_notnull(f4, "arm32 adr + copy + pool-length string recovered");
	mu_assert_streq(f4->name, "str.ARM32_ADR_POOL", "arm32 s4 name");
	mu_assert_eq(f4->size, strlen(s4), "arm32 s4 size");
	mu_assert_true(has_go_string_xref(core, xref4, s4_addr), "arm32 s4 xref on add pc");
	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "arm32 clobbered length reg must not recover");
	rz_core_free(core);

	// Thumb-16 global guard: arm:16 must NOT run ARM32 tracker
	core = create_synthetic_go_core_ex("arm", 16, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm16 core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "arm16 must not recover ARM32 strings");
	mu_assert_null(rz_flag_get_i(core->flags, s3_addr), "arm16 must not recover movw+movt strings");
	rz_core_free(core);

	// Per-block Thumb-16 hint guard inside arm:32 binary + truncated BB safety
	core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm32 thumb-hint core");
	rz_analysis_hint_set_bits(core->analysis, 0x1000, 16);
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "thumb-hinted block must skip ARM32 tracker");
	mu_assert_null(rz_flag_get_i(core->flags, s3_addr), "thumb-hinted block must skip movw+movt");
	rz_core_free(core);

	core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, 2);
	mu_assert_notnull(core, "create synthetic arm32 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 2-byte ARM32 BB must not crash or recover");
	rz_core_free(core);

	// Unmapped / partially mapped literal pool with io.ff=true must not fabricate a pointer
	{
		ut8 pool_mem[0x2ffe];
		memset(pool_mem, 0, sizeof(pool_mem));
		const char *s_unmap = "ARM32_UNMAPPED";
		const ut64 s_unmap_addr = 0x1840;
		memcpy(pool_mem + s_unmap_addr, s_unmap, strlen(s_unmap));
		// Only 2 bytes mapped at 0x2ffc..0x2ffd; io.0xff=0x00 would pad to 0x00001840 if partial read were accepted
		pool_mem[0x2ffc] = (ut8)(s_unmap_addr & 0xffU);
		pool_mem[0x2ffd] = (ut8)((s_unmap_addr >> 8) & 0xffU);

		ut64 upc = 0x2f00;
		rz_write_le32(pool_mem + upc, emit_arm32_ldr_pc(0, upc, 0x2ffc)); // partial pool read (nread == 2)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d0010U); // str r0, [sp, #0x10]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe320f000U); // nop (avoid stateless ldr+str+mov signature)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe3a0400eU); // mov r4, #14
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d4014U); // str r4, [sp, #0x14]
		upc += 4;
		rz_write_le32(pool_mem + upc, emit_arm32_ldr_pc(1, upc, 0x3020)); // fully unmapped pool (nread == 0)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d1018U); // str r1, [sp, #0x18]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d401cU); // str r4, [sp, #0x1c]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe12fff1eU); // bx lr
		upc += 4;

		core = create_synthetic_go_core_ex("arm", 32, false, pool_mem, sizeof(pool_mem), 0x1000, 0x1f00, 0x2f00, upc - 0x2f00);
		mu_assert_notnull(core, "create synthetic arm32 unmapped pool core");
		rz_config_set_b(core->config, "io.ff", true);
		rz_config_set_i(core->config, "io.0xff", 0x00);
		rz_core_analysis_resolve_golang_strings(core);
		mu_assert_null(rz_flag_get_i(core->flags, s_unmap_addr), "arm32 partial/unmapped literal pool must not fabricate pointer");
		rz_core_free(core);
	}

	mu_end;
}

static ut32 rv64_auipc(ut32 rd, ut32 hi20) {
	return ((hi20 & 0xfffffU) << 12) | ((rd & 0x1fU) << 7) | 0x17U;
}

static ut32 rv64_addi(ut32 rd, ut32 rs1, st32 imm12) {
	return (((ut32)imm12 & 0xfffU) << 20) | ((rs1 & 0x1fU) << 15) | ((rd & 0x1fU) << 7) | 0x13U;
}

static ut32 rv64_sb(ut32 rs2, ut32 rs1, st32 imm12) {
	ut32 u = (ut32)imm12 & 0xfffU;
	return ((u >> 5) << 25) | ((rs2 & 0x1fU) << 20) | ((rs1 & 0x1fU) << 15) | ((u & 0x1fU) << 7) | 0x23U;
}

static ut16 rvc_li(ut32 rd, ut32 imm5) {
	return (ut16)((2U << 13) | ((rd & 0x1fU) << 7) | ((imm5 & 0x1fU) << 2) | 1U);
}

static ut16 rvc_mv(ut32 rd, ut32 rs2) {
	return (ut16)((4U << 13) | ((rd & 0x1fU) << 7) | ((rs2 & 0x1fU) << 2) | 2U);
}

static ut16 rvc_sdsp(ut32 rs2, ut32 uimm_aligned) {
	return (ut16)((7U << 13) | (((uimm_aligned >> 3) & 7U) << 10) | (((uimm_aligned >> 6) & 7U) << 7) | ((rs2 & 0x1fU) << 2) | 2U);
}

bool test_golang_riscv64_regpair_and_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "RV64_PAIR_ONE!";
	const char *s2 = "RV64_A7S0_BND!";
	const char *s3 = "RV64_RVC_STK!";
	const char *s4 = "RV64_TAIL_OK!";
	const char *s_clob = "RV64_CLOBBER!";
	const ut64 s1_addr = 0x2080;
	const ut64 s2_addr = 0x2100;
	const ut64 s3_addr = 0x2180;
	const ut64 s4_addr = 0x2200;
	const ut64 s_clob_addr = 0x2280;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));

	ut64 pc = 0x1000;
	// 1) Separated Go ABIInternal (a0, a1) with rd != rs1 + boundary (a7, s0) reusing auipc t0
	rz_write_le32(mem + pc, rv64_auipc(5, 1)); // 0x1000: auipc t0, 1 -> 0x2000
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(11, 0, (st32)strlen(s1))); // li a1, 14
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(0, 0, 0)); // nop
	pc += 4;
	ut64 xref1 = pc;
	rz_write_le32(mem + pc, rv64_addi(10, 5, (st32)(s1_addr - 0x2000))); // addi a0, t0, 0x80
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(8, (ut32)strlen(s2))); // c.li s0 (x8), 14
	pc += 2;
	ut64 xref2 = pc;
	rz_write_le32(mem + pc, rv64_addi(17, 5, (st32)(s2_addr - 0x2000))); // addi a7, t0, 0x100
	pc += 4;
	rz_write_le32(mem + pc, (0x200U << 21) | (1U << 7) | 0x6fU); // jal ra, +0x400
	pc += 4;

	// 2) Reversed RVC stack slot + intervening sb zero, 0x20(sp) (must not wipe [sp+0x18])
	rz_write_le16(mem + pc, rvc_li(7, (ut32)strlen(s3))); // c.li t2, 13
	pc += 2;
	rz_write_le16(mem + pc, rvc_sdsp(7, 0x18)); // c.sdsp t2, 0x18(sp)
	pc += 2;
	ut64 xref3 = pc;
	ut64 base3 = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(6, 1)); // auipc t1, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(6, 6, (st32)(s3_addr - base3))); // addi t1, t1, lo
	pc += 4;
	rz_write_le32(mem + pc, rv64_sb(0, 2, 0x20)); // sb zero, 0x20(sp)
	pc += 4;
	rz_write_le16(mem + pc, rvc_sdsp(6, 0x10)); // c.sdsp t1, 0x10(sp)
	pc += 2;

	// 3) Negative: clobbered length reg before call (xor a1, a1, a1)
	ut64 base_c = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(10, 1)); // auipc a0, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(10, 10, (st32)(s_clob_addr - base_c)));
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(11, (ut32)strlen(s_clob))); // c.li a1, 13
	pc += 2;
	rz_write_le32(mem + pc, (11U << 20) | (11U << 15) | (4U << 12) | (11U << 7) | 0x33U); // xor a1, a1, a1
	pc += 4;
	rz_write_le32(mem + pc, (0x200U << 21) | (1U << 7) | 0x6fU); // jal ra, +0x400
	pc += 4;

	// 4) Register copy c.mv + c.j tail-call outside function (a2, a3)
	ut64 xref4 = pc;
	ut64 base4 = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(7, 1)); // auipc t2, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(7, 7, (st32)(s4_addr - base4)));
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(13, (ut32)strlen(s4))); // c.li a3, 13
	pc += 2;
	rz_write_le16(mem + pc, rvc_mv(12, 7)); // c.mv a2, t2
	pc += 2;
	// c.j +0x300 (imm[9:8]=3 -> bits 10..9 = 3)
	rz_write_le16(mem + pc, (ut16)((5U << 13) | (3U << 9) | 1U));
	pc += 2;

	ut64 code_sz = pc - 0x1000;
	RzCore *core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic riscv64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	mu_assert_notnull(f1, "riscv64 separated (a0, a1) with rd != rs1 recovered");
	mu_assert_streq(f1->name, "str.RV64_PAIR_ONE", "riscv64 s1 name");
	mu_assert_eq(f1->size, strlen(s1), "riscv64 s1 size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "riscv64 s1 xref on addi");

	mu_assert_notnull(f2, "riscv64 boundary (a7, s0) with c.li recovered");
	mu_assert_streq(f2->name, "str.RV64_A7S0_BND", "riscv64 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "riscv64 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "riscv64 s2 xref on addi");

	mu_assert_notnull(f3, "riscv64 reversed RVC c.sdsp stack slot recovered");
	mu_assert_streq(f3->name, "str.RV64_RVC_STK", "riscv64 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "riscv64 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "riscv64 s3 xref on auipc");

	mu_assert_notnull(f4, "riscv64 c.mv + c.j tail-call (a2, a3) recovered");
	mu_assert_streq(f4->name, "str.RV64_TAIL_OK", "riscv64 s4 name");
	mu_assert_eq(f4->size, strlen(s4), "riscv64 s4 size");
	mu_assert_true(has_go_string_xref(core, xref4, s4_addr), "riscv64 s4 xref on auipc");

	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "riscv64 clobbered a1 must not recover");
	rz_core_free(core);

	// ABI0 (stack ABI) must skip register pairs while still recovering stack-slot literals
	core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic riscv64 abi0 core");
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "riscv64 abi0 fcn");
	fcn->cc = "golang_abi0";
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "riscv64 abi0 must not recover regpair (a0, a1)");
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "riscv64 abi0 must not recover regpair (a7, s0)");
	mu_assert_notnull(rz_flag_get_i(core->flags, s3_addr), "riscv64 abi0 must still recover stack-slot literal");
	rz_core_free(core);

	// Truncated 1-byte BB safety
	core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, 1);
	mu_assert_notnull(core, "create synthetic riscv64 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 1-byte riscv64 BB must not crash or recover");
	rz_core_free(core);

	// C.LUI ra (rd == 1) as the sole pointer source in the basic block
	{
		const size_t clui_total = 0x6000;
		ut8 *clui_mem = calloc(1, clui_total);
		mu_assert_notnull(clui_mem, "alloc synthetic riscv64 c.lui ra buffer");
		const char *s_clui = "RV64_CLUI_RA!";
		const ut64 s_clui_addr = 0x5100; // > GO_MAX_STRING_SIZE (0x4000)
		memcpy(clui_mem + s_clui_addr, s_clui, strlen(s_clui));

		ut64 cpc = 0x1000;
		ut64 xref_clui = cpc;
		// c.lui ra (x1), 5 -> 0x5000
		rz_write_le16(clui_mem + cpc, (ut16)((3U << 13) | (1U << 7) | (5U << 2) | 1U));
		cpc += 2;
		rz_write_le32(clui_mem + cpc, rv64_addi(1, 1, 0x100)); // addi ra, ra, 0x100 -> 0x5100
		cpc += 4;
		rz_write_le16(clui_mem + cpc, rvc_li(7, (ut32)strlen(s_clui))); // c.li t2, 13
		cpc += 2;
		rz_write_le16(clui_mem + cpc, rvc_sdsp(1, 0x10)); // c.sdsp ra, 0x10(sp)
		cpc += 2;
		rz_write_le16(clui_mem + cpc, rvc_sdsp(7, 0x18)); // c.sdsp t2, 0x18(sp)
		cpc += 2;

		core = create_synthetic_go_core_ex("riscv", 64, false, clui_mem, clui_total, 0x5000, 0x1000, 0x1000, cpc - 0x1000);
		free(clui_mem);
		mu_assert_notnull(core, "create synthetic riscv64 c.lui ra core");
		rz_core_analysis_resolve_golang_strings(core);
		RzFlagItem *f_clui = rz_flag_get_i(core->flags, s_clui_addr);
		mu_assert_notnull(f_clui, "riscv64 c.lui ra pointer recovered");
		mu_assert_streq(f_clui->name, "str.RV64_CLUI_RA", "riscv64 c.lui ra name");
		mu_assert_eq(f_clui->size, strlen(s_clui), "riscv64 c.lui ra size");
		mu_assert_true(has_go_string_xref(core, xref_clui, s_clui_addr), "riscv64 c.lui ra xref on c.lui");
		rz_core_free(core);
	}

	mu_end;
}

static bool check_golang_ppc64_strings(bool big_endian) {
	const size_t total = 0x12000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc synthetic ppc64 buffer");
		return false;
	}

	const char *s1 = "PPC64_PAIR_ONE";
	const char *s2 = "PPC64_ORI_BND!";
	const char *s3 = "PPC64_STK_REV";
	const char *s_clob = "PPC64_CLOBBER";
	const char *s_stdu = "PPC64_STDU_NO";
	const char *s_stdx = "PPC64_STDX_NO";
	const char *s_dcbz = "PPC64_DCBZ_NO";
	const ut64 s1_addr = 0x11000;
	const ut64 s2_addr = 0x11040;
	const ut64 s3_addr = 0x11080;
	const ut64 s_clob_addr = 0x110c0;
	const ut64 s_stdu_addr = 0x11100;
	const ut64 s_stdx_addr = 0x11140;
	const ut64 s_dcbz_addr = 0x11180;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));
	memcpy(mem + s_stdu_addr, s_stdu, strlen(s_stdu));
	memcpy(mem + s_stdx_addr, s_stdx, strlen(s_stdx));
	memcpy(mem + s_dcbz_addr, s_dcbz, strlen(s_dcbz));

	ut64 pc = 0x1000;
	// 1) Separated Go ABIInternal (r4, r5) across intervening addi/li/mr
	ut64 xref1 = pc;
	const ut32 seq[] = {
		(15U << 26) | (4U << 21) | (0U << 16) | 1U, // lis r4, 1 (0x10000)
		(14U << 26) | (4U << 21) | (4U << 16) | 0x1000U, // addi r4, r4, 0x1000 -> s1
		(14U << 26) | (6U << 21) | (1U << 16) | 0x68U, // addi r6, r1, 0x68
		(14U << 26) | (7U << 21) | (0U << 16) | 1U, // li r7, 1
		(31U << 26) | (7U << 21) | (8U << 16) | (7U << 11) | (444U << 1), // mr r8, r7
		(14U << 26) | (5U << 21) | (0U << 16) | 14U, // li r5, 14
		(18U << 26) | 0x400U | 1U, // bl +0x400

		// 2) Boundary (r10, r14) via lis + ori + mr + mtlr + blrl
		(15U << 26) | (9U << 21) | (0U << 16) | 1U, // lis r9, 1 (xref2 = 0x101c)
		(24U << 26) | (9U << 21) | (9U << 16) | 0x1040U, // ori r9, r9, 0x1040 -> s2
		(31U << 26) | (9U << 21) | (10U << 16) | (9U << 11) | (444U << 1), // mr r10, r9
		(14U << 26) | (14U << 21) | (0U << 16) | 14U, // li r14, 14
		(31U << 26) | (12U << 21) | (8U << 16) | (467U << 1), // mtlr r12 (must not clobber r10/r14)
		(19U << 26) | (20U << 21) | (16U << 1) | 1U, // blrl

		// 3) Reversed stack-slot literal via std on r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x38U, // std r6, 0x38(r1)
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1 (xref3 = 0x103c)
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1080U, // addi r7, r7, 0x1080 -> s3
		(62U << 26) | (7U << 21) | (1U << 16) | 0x30U, // std r7, 0x30(r1)

		// 4) Negative: clobbered length r4 (xor r4, r4, r4) before bl
		(15U << 26) | (3U << 21) | (0U << 16) | 1U, // lis r3, 1
		(14U << 26) | (3U << 21) | (3U << 16) | 0x10c0U, // addi r3, r3, 0x10c0 -> s_clob
		(24U << 26), // nop (avoid stateless lis+addi+[any]+li signatures)
		(24U << 26), // nop
		(14U << 26) | (4U << 21) | (0U << 16) | 13U, // li r4, 13
		(31U << 26) | (4U << 21) | (4U << 16) | (4U << 11) | (316U << 1), // xor r4, r4, r4
		(18U << 26) | 0x400U | 1U, // bl +0x400

		// 5) Negative: stdu invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1100U, // addi r7, r7, 0x1100 -> s_stdu
		(62U << 26) | (7U << 21) | (1U << 16) | 0x40U, // std r7, 0x40(r1)
		(62U << 26) | (31U << 21) | (1U << 16) | (ut32)((-0x80) & 0xfffc) | 1U, // stdu r31, -0x80(r1)
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x48U, // std r6, 0x48(r1)
		(24U << 26), // nop (break stateless li+std+lis+addi across cases)

		// 6) Negative: stdx r5, r3, r1 (base in rb=r1) invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1140U, // addi r7, r7, 0x1140 -> s_stdx
		(62U << 26) | (7U << 21) | (1U << 16) | 0x50U, // std r7, 0x50(r1)
		(31U << 26) | (5U << 21) | (3U << 16) | (1U << 11) | (149U << 1), // stdx r5, r3, r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x58U, // std r6, 0x58(r1)
		(24U << 26), // nop (break stateless li+std+lis+addi across cases)

		// 7) Negative: dcbz r3, r1 (base in rb=r1) invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1180U, // addi r7, r7, 0x1180 -> s_dcbz
		(62U << 26) | (7U << 21) | (1U << 16) | 0x60U, // std r7, 0x60(r1)
		(31U << 26) | (0U << 21) | (3U << 16) | (1U << 11) | (1014U << 1), // dcbz r3, r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x68U, // std r6, 0x68(r1)
		(19U << 26) | (20U << 21) | (16U << 1), // blr
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(seq); i++) {
		rz_write_ble32(mem + pc + i * 4, seq[i], big_endian);
	}
	ut64 xref2 = 0x1000 + 7 * 4;
	ut64 xref3 = 0x1000 + 15 * 4;
	ut64 code_sz = RZ_ARRAY_SIZE(seq) * 4;

	RzCore *core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, code_sz);
	if (!core) {
		free(mem);
		mu_fail("create synthetic ppc64 core");
		return false;
	}
	mu_assert_eq(rz_asm_is_big_endian_set(core->rasm), big_endian, "ppc64 endianness configured");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	mu_assert_notnull(f1, "ppc64 separated (r4, r5) recovered");
	mu_assert_streq(f1->name, "str.PPC64_PAIR_ONE", "ppc64 s1 name");
	mu_assert_eq(f1->size, strlen(s1), "ppc64 s1 size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "ppc64 s1 xref on lis");

	mu_assert_notnull(f2, "ppc64 boundary (r10, r14) via lis+ori+mr+blrl recovered");
	mu_assert_streq(f2->name, "str.PPC64_ORI_BND", "ppc64 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "ppc64 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "ppc64 s2 xref on lis");

	mu_assert_notnull(f3, "ppc64 reversed std stack-slot literal recovered");
	mu_assert_streq(f3->name, "str.PPC64_STK_REV", "ppc64 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "ppc64 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "ppc64 s3 xref on lis");

	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "ppc64 clobbered r4 must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_stdu_addr), "ppc64 stdu-invalidated r1 slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_stdx_addr), "ppc64 stdx-invalidated r1 (rb) slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_dcbz_addr), "ppc64 dcbz-invalidated r1 (rb) slot must not recover");
	rz_core_free(core);

	// ABI0 must skip regpairs while keeping stack slots
	core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, code_sz);
	if (!core) {
		free(mem);
		mu_fail("create synthetic ppc64 abi0 core");
		return false;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "ppc64 abi0 fcn");
	fcn->cc = "golang_abi0";
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "ppc64 abi0 must not recover regpair (r4, r5)");
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "ppc64 abi0 must not recover regpair (r10, r14)");
	mu_assert_notnull(rz_flag_get_i(core->flags, s3_addr), "ppc64 abi0 must still recover stack-slot literal");
	rz_core_free(core);

	// Truncated 2-byte BB safety
	core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, 2);
	free(mem);
	mu_assert_notnull(core, "create synthetic ppc64 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 2-byte ppc64 BB must not crash or recover");
	rz_core_free(core);
	return true;
}

bool test_golang_ppc64_le_and_be_strings(void) {
	mu_assert_true(check_golang_ppc64_strings(false), "ppc64le tracker");
	mu_assert_true(check_golang_ppc64_strings(true), "ppc64be tracker");
	mu_end;
}

bool test_dwarf_rnglists_startx(void) {
	ut8 *addr_data = malloc(16);
	mu_assert_notnull(addr_data, "alloc addr_data");
	rz_write_le64(addr_data + 0, 0x1000);
	rz_write_le64(addr_data + 8, 0x1080);
	RzBinEndianReader *addr_r = RZ_NEW0(RzBinEndianReader);
	mu_assert_notnull(addr_r, "alloc addr_r");
	addr_r->data = addr_data;
	addr_r->owned = true;
	addr_r->length = 16;

	// Offset 0: valid DW_RLE_startx_endx(0,1) + DW_RLE_startx_length(0,0x40) + end
	// Offset 7: DW_RLE_startx_endx(0,9 OOB) + end
	// Offset 11: DW_RLE_startx_length(9 OOB,0x10) + end
	// Offset 15: DW_RLE_startx_endx(9 OOB,0) + end
	static const ut8 raw_rng[] = {
		DW_RLE_startx_endx,
		0,
		1,
		DW_RLE_startx_length,
		0,
		0x40,
		DW_RLE_end_of_list,
		DW_RLE_startx_endx,
		0,
		9,
		DW_RLE_end_of_list,
		DW_RLE_startx_length,
		9,
		0x10,
		DW_RLE_end_of_list,
		DW_RLE_startx_endx,
		9,
		0,
		DW_RLE_end_of_list,
	};
	ut8 *rng_data = malloc(sizeof(raw_rng));
	mu_assert_notnull(rng_data, "alloc rng_data");
	memcpy(rng_data, raw_rng, sizeof(raw_rng));
	RzBinEndianReader *rng_r = RZ_NEW0(RzBinEndianReader);
	mu_assert_notnull(rng_r, "alloc rng_r");
	rng_r->data = rng_data;
	rng_r->owned = true;
	rng_r->length = sizeof(raw_rng);

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "alloc dw");
	dw->addr = rz_bin_dwarf_addr_new(addr_r);
	dw->rnglists = rz_bin_dwarf_rnglists_new(rng_r, NULL);
	mu_assert_notnull(dw->addr, "dwarf addr new");
	mu_assert_notnull(dw->rnglists, "dwarf rnglists new");

	RzBinDwarfCompUnit cu = { 0 };
	cu.hdr.encoding.version = 5;
	cu.hdr.encoding.address_size = 8;
	cu.addr_base = 0;

	RzBinDwarfRngList *valid = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 0);
	mu_assert_notnull(valid, "valid startx rnglist parsed");
	mu_assert_eq(rz_pvector_len(&valid->entries), 2, "startx_endx and startx_length parsed cleanly");
	RzBinDwarfRange *r0 = rz_pvector_at(&valid->entries, 0);
	mu_assert_notnull(r0, "startx_endx range");
	mu_assert_eq(r0->begin, 0x1000, "startx_endx begin");
	mu_assert_eq(r0->end, 0x1080, "startx_endx end");
	RzBinDwarfRange *r1 = rz_pvector_at(&valid->entries, 1);
	mu_assert_notnull(r1, "startx_length range");
	mu_assert_eq(r1->begin, 0x1000, "startx_length begin");
	mu_assert_eq(r1->end, 0x1040, "startx_length end");

	// Out-of-bounds address index must fail convert_raw without leaking RzBinDwarfRange
	RzBinDwarfRngList *oob1 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 7);
	mu_assert_notnull(oob1, "oob startx_endx returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob1->entries), 0, "oob startx_endx has no valid range");

	RzBinDwarfRngList *oob2 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 11);
	mu_assert_notnull(oob2, "oob startx_length returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob2->entries), 0, "oob startx_length has no valid range");

	RzBinDwarfRngList *oob3 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 15);
	mu_assert_notnull(oob3, "oob startx_endx begin returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob3->entries), 0, "oob startx_endx begin has no valid range");

	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool add_mock_string(RzBinFile *bf, const char *text, ut64 vaddr, ut32 size) {
	RzBinString *bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		return false;
	}
	bstr->string = strdup(text);
	if (!bstr->string) {
		free(bstr);
		return false;
	}
	bstr->vaddr = vaddr;
	bstr->paddr = vaddr;
	bstr->size = size;
	bstr->length = (ut32)strlen(text);
	bstr->type = RZ_STRING_ENC_8BIT;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		free(bstr->string);
		free(bstr);
		return false;
	}
	return true;
}

bool test_bin_apply_strings_duplicates_and_fallbacks(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_notnull(bf->o->strings, "bin strings db");

	mu_assert_true(add_mock_string(bf, "duplicate_me", 0x100, 13), "add duplicate 1");
	mu_assert_true(add_mock_string(bf, "duplicate_me", 0x200, 13), "add duplicate 2");
	mu_assert_true(add_mock_string(bf, "a+b", 0x300, 4), "add colliding 1");
	mu_assert_true(add_mock_string(bf, "a/b", 0x310, 4), "add colliding 2");
	mu_assert_true(add_mock_string(bf, "   ", 0x400, 4), "add spaces");
	mu_assert_true(add_mock_string(bf, "\t\n", 0x410, 3), "add tabs");
	mu_assert_true(add_mock_string(bf, "___", 0x420, 4), "add underscores 1");
	mu_assert_true(add_mock_string(bf, "___", 0x430, 4), "add underscores 2");
	mu_assert_true(add_mock_string(bf, "---", 0x440, 4), "add punctuation");
	mu_assert_true(add_mock_string(bf, "...", 0x450, 4), "add dots");
	mu_assert_true(add_mock_string(bf, ":::", 0x460, 4), "add colons");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi = rz_flag_get(core->flags, "str.duplicate_me");
	mu_assert_notnull(fi, "first duplicate flag");
	mu_assert_eq(fi->offset, 0x100, "first duplicate keeps original address");
	fi = rz_flag_get(core->flags, "str.duplicate_me.200");
	mu_assert_notnull(fi, "second duplicate gets address suffix");
	mu_assert_eq(fi->offset, 0x200, "second duplicate address");

	fi = rz_flag_get(core->flags, "str.a_b");
	mu_assert_notnull(fi, "first colliding filtered flag");
	mu_assert_eq(fi->offset, 0x300, "first colliding keeps original address");
	fi = rz_flag_get(core->flags, "str.a_b.310");
	mu_assert_notnull(fi, "second colliding gets address suffix");
	mu_assert_eq(fi->offset, 0x310, "second colliding address");

	mu_assert_null(rz_flag_get(core->flags, "str."), "bare str. must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str.___"),
		"underscore-only flag must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str...."),
		"dot-only flag must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str.:::"),
		"colon-only flag must not be created");

	fi = rz_flag_get(core->flags, "str.00000400");
	mu_assert_notnull(fi, "spaces fallback flag");
	mu_assert_eq(fi->offset, 0x400, "spaces fallback offset");
	fi = rz_flag_get(core->flags, "str.00000410");
	mu_assert_notnull(fi, "tabs fallback flag");
	mu_assert_eq(fi->offset, 0x410, "tabs fallback offset");
	fi = rz_flag_get(core->flags, "str.00000420");
	mu_assert_notnull(fi, "underscores 1 fallback flag");
	mu_assert_eq(fi->offset, 0x420, "underscores 1 fallback offset");
	fi = rz_flag_get(core->flags, "str.00000430");
	mu_assert_notnull(fi, "underscores 2 fallback flag");
	mu_assert_eq(fi->offset, 0x430, "underscores 2 fallback offset");
	fi = rz_flag_get(core->flags, "str.00000440");
	mu_assert_notnull(fi, "punctuation fallback flag");
	mu_assert_eq(fi->offset, 0x440, "punctuation fallback offset");
	fi = rz_flag_get(core->flags, "str.00000450");
	mu_assert_notnull(fi, "dots fallback flag");
	mu_assert_eq(fi->offset, 0x450, "dots fallback offset");
	fi = rz_flag_get(core->flags, "str.00000460");
	mu_assert_notnull(fi, "colons fallback flag");
	mu_assert_eq(fi->offset, 0x460, "colons fallback offset");

	int flags_before = rz_flag_count(core->flags, NULL);
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "re-apply strings idempotently");
	int flags_after = rz_flag_count(core->flags, NULL);
	mu_assert_eq(flags_after, flags_before, "re-apply should not add duplicate flags");
	mu_assert_null(rz_flag_get(core->flags, "str.duplicate_me.0"), "no .0 suffix on re-apply");

	rz_core_free(core);
	mu_end;
}

bool test_bin_apply_strings_prefix(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_notnull(bf->o->strings, "bin strings db");

	char *orig_prefix = core->bin->prefix;
	core->bin->prefix = strdup("sub");
	mu_assert_notnull(core->bin->prefix, "dup prefix");

	mu_assert_true(add_mock_string(bf, "hello", 0x500, 6), "add prefixed 1");
	mu_assert_true(add_mock_string(bf, "hello", 0x510, 6), "add prefixed 2");
	mu_assert_true(add_mock_string(bf, "___", 0x520, 4), "add prefixed underscores");
	mu_assert_true(add_mock_string(bf, "   ", 0x530, 4), "add prefixed spaces");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply prefixed strings");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi = rz_flag_get(core->flags, "sub.str.hello");
	mu_assert_notnull(fi, "first prefixed duplicate");
	mu_assert_eq(fi->offset, 0x500, "first prefixed offset");
	fi = rz_flag_get(core->flags, "sub.str.hello.510");
	mu_assert_notnull(fi, "second prefixed duplicate");
	mu_assert_eq(fi->offset, 0x510, "second prefixed offset");

	mu_assert_null(rz_flag_get(core->flags, "sub.str."), "bare prefixed str. must not exist");
	mu_assert_null(rz_flag_get(core->flags, "sub.str.___"),
		"underscore prefixed str.___ must not exist");

	fi = rz_flag_get(core->flags, "sub.str.00000520");
	mu_assert_notnull(fi, "prefixed underscore fallback");
	mu_assert_eq(fi->offset, 0x520, "prefixed underscore fallback offset");
	fi = rz_flag_get(core->flags, "sub.str.00000530");
	mu_assert_notnull(fi, "prefixed spaces fallback");
	mu_assert_eq(fi->offset, 0x530, "prefixed spaces fallback offset");

	free(core->bin->prefix);
	core->bin->prefix = rz_str_dup("my-mod");
	mu_assert_notnull(core->bin->prefix, "dup filtered prefix");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with filtered prefix");
	fi = rz_flag_get(core->flags, "my_mod.str.hello");
	mu_assert_notnull(fi, "first filtered-prefix duplicate");
	mu_assert_eq(fi->offset, 0x500, "first filtered-prefix offset");
	fi = rz_flag_get(core->flags, "my_mod.str.hello.510");
	mu_assert_notnull(fi, "second filtered-prefix duplicate");
	mu_assert_eq(fi->offset, 0x510, "second filtered-prefix offset");
	fi = rz_flag_get(core->flags, "my_mod.str.00000520");
	mu_assert_notnull(fi, "filtered-prefix underscore fallback");
	mu_assert_eq(fi->offset, 0x520, "filtered-prefix underscore fallback offset");
	fi = rz_flag_get(core->flags, "my_mod.str.00000530");
	mu_assert_notnull(fi, "filtered-prefix spaces fallback");
	mu_assert_eq(fi->offset, 0x530, "filtered-prefix spaces fallback offset");

	int flags_before = rz_flag_count(core->flags, NULL);
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "re-apply filtered-prefix strings");
	int flags_after = rz_flag_count(core->flags, NULL);
	mu_assert_eq(flags_after, flags_before, "filtered-prefix re-apply should be idempotent");

	// Empty prefix behaves like no prefix
	free(core->bin->prefix);
	core->bin->prefix = rz_str_dup("");
	mu_assert_notnull(core->bin->prefix, "dup empty prefix");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with empty prefix");
	mu_assert_notnull(rz_flag_get(core->flags, "str.hello"), "empty prefix creates unprefixed flag");

	free(core->bin->prefix);
	core->bin->prefix = orig_prefix;
	rz_core_free(core);
	mu_end;
}

static int core_file_type(RzBinFile *bf) {
	return RZ_BIN_TYPE_CORE;
}

static int exec_file_type(RzBinFile *bf) {
	return RZ_BIN_TYPE_DEFAULT;
}

static RzPVector /*<RzBinString *>*/ *mock_plugin_strings(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!ret) {
		return NULL;
	}
	RzBinString *s = RZ_NEW0(RzBinString);
	if (!s) {
		rz_pvector_free(ret);
		return NULL;
	}
	s->string = rz_str_dup("plugin_str");
	s->paddr = 0;
	s->vaddr = 0;
	s->size = 11;
	s->length = 10;
	s->type = RZ_STRING_ENC_8BIT;
	rz_pvector_push(ret, s);
	return ret;
}

static RzBinInfo *core_info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (ret) {
		ret->arch = strdup("x86");
		ret->bits = 64;
	}
	return ret;
}

static RzBinPlugin mock_core_plugin = {
	.name = "mock_core",
	.desc = "Mock Core Dump Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = core_file_type,
};

static RzBinPlugin mock_core_with_strings_plugin = {
	.name = "mock_core_strings",
	.desc = "Mock Core Dump Plugin With Strings Callback",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = core_file_type,
	.strings = mock_plugin_strings,
};

static RzBinPlugin mock_exec_plugin = {
	.name = "mock_exec",
	.desc = "Mock Sectionless Exec Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = exec_file_type,
};

bool test_bin_apply_strings_core_dump_raw_mode(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_core_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_strings(bf->o)), 1, "raw strings scanned");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "auto mode skips core flagging");
	mu_assert_eq(rz_flag_count(core->flags, "str.*"), 0, "no auto str flags on core");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0), "no auto meta");

	// NULL sections vector is also treated as sectionless in auto mode
	RzPVector *orig_sections = bf->o->sections;
	bf->o->sections = NULL;
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "auto mode skips core flagging with NULL sections");
	bf->o->sections = orig_sections;

	// Missing plugin returns false cleanly
	RzBinPlugin *orig_plugin = bf->o->plugin;
	bf->o->plugin = NULL;
	mu_assert_false(rz_core_bin_apply_strings(core, bf), "apply strings fails cleanly with NULL plugin");
	bf->o->plugin = orig_plugin;

	mu_assert_true(rz_config_set(core->config, "str.search.mode", "raw"), "set raw mode");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "raw mode applies core strings");
	RzFlagItem *fi = rz_flag_get(core->flags, "str.hello_world");
	mu_assert_notnull(fi, "raw mode creates str.hello_world");
	mu_assert_eq(fi->offset, 0, "raw mode flag offset");

	rz_core_free(core);

	// Sectionless core plugin WITH dedicated strings callback is NOT skipped in auto mode
	core = rz_core_new();
	mu_assert_notnull(core, "create core for core-with-strings");
	rz_bin_plugin_add(core->bin, &mock_core_with_strings_plugin);
	f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open core-with-strings file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load core-with-strings");
	bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "core-with-strings binfile");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with dedicated callback");
	mu_assert_notnull(rz_flag_get(core->flags, "str.plugin_str"), "plugin string flagged");
	rz_core_free(core);

	// Sectionless non-core plugin (file_type != RZ_BIN_TYPE_CORE) is NOT skipped in auto mode
	core = rz_core_new();
	mu_assert_notnull(core, "create core for sectionless exec");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open exec file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load exec");
	bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "exec binfile");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings for non-core plugin");
	mu_assert_notnull(rz_flag_get(core->flags, "str.hello_world"), "non-core string flagged");
	rz_core_free(core);

	mu_end;
}

bool test_analysis_string_xref_flags_and_flagspace(void) {
	// x86_64 code at 0x0:
	//   0x00: 48 8d 05 09 00 00 00   lea rax, [rip + 9]    -> 0x10 ("dup_xref")
	//   0x07: 48 8d 1d 12 00 00 00   lea rbx, [rip + 0x12] -> 0x20 ("dup_xref")
	//   0x0e: 90 90                  nop; nop
	//   0x10: "dup_xref\0"
	//   0x20: "dup_xref\0"
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);

	RzCoreFile *f = rz_core_file_open(
		core,
		"hex://488d0509000000488d1d120000009090"
		"6475705f787265660000000000000000"
		"6475705f787265660000000000000000",
		RZ_PERM_RWX, 0);
	mu_assert_notnull(f, "open xref code+strings buffer");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load bin for xref test");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// Clear initial flags and select a non-strings flagspace to verify push/pop preservation
	rz_flag_unset_all(core->flags);
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_FUNCTIONS);

	// Exercise set_new_xref() -> rz_core_bin_set_string_flag() from non-strings flagspace
	rz_core_seek(core, 0, true);
	rz_core_analysis_refs(core, 0x10);
	const RzSpace *cur = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur, "flagspace preserved");
	mu_assert_streq(cur->name, RZ_FLAGS_FS_FUNCTIONS, "active flagspace still functions");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi1 = rz_flag_get(core->flags, "str.dup_xref");
	mu_assert_notnull(fi1, "first xref string flag created");
	mu_assert_eq(fi1->offset, 0x10, "first xref string flag offset");
	RzFlagItem *fi2 = rz_flag_get(core->flags, "str.dup_xref.20");
	mu_assert_notnull(fi2, "second duplicate xref string flag suffixed");
	mu_assert_eq(fi2->offset, 0x20, "second xref string flag offset");

	// Exercise rz_core_add_string_ref() via ESIL analysis
	rz_flag_unset_all(core->flags);
	rz_config_set_b(core->config, "analysis.strings", true);
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_FUNCTIONS);
	rz_core_analysis_esil(core, 0, 0x10, NULL);
	cur = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur, "flagspace preserved after esil");
	mu_assert_streq(cur->name, RZ_FLAGS_FS_FUNCTIONS, "active flagspace still functions after esil");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	fi1 = rz_flag_get(core->flags, "str.dup_xref");
	mu_assert_notnull(fi1, "esil first string flag created");
	mu_assert_eq(fi1->offset, 0x10, "esil first string flag offset");
	fi2 = rz_flag_get(core->flags, "str.dup_xref.20");
	mu_assert_notnull(fi2, "esil second duplicate string flag suffixed");
	mu_assert_eq(fi2->offset, 0x20, "esil second string flag offset");

	rz_core_free(core);
	mu_end;
}

bool test_bin_apply_strings_cfstring_guards(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");

	RzBinSection seg_sec = { 0 };
	seg_sec.name = "__DATA.__cfstring";
	seg_sec.is_segment = true;
	seg_sec.paddr = 0x100;
	seg_sec.size = 0x200;
	seg_sec.vaddr = 0x100;
	seg_sec.vsize = 0x200;

	RzBinSection unnamed_sec = { 0 };
	unnamed_sec.paddr = 0x200;
	unnamed_sec.size = 0x20;
	unnamed_sec.vaddr = 0x200;
	unnamed_sec.vsize = 0x20;

	RzBinSection cstring_sec = { 0 };
	cstring_sec.name = "__TEXT.__cstring";
	cstring_sec.paddr = 0x240;
	cstring_sec.size = 0x20;
	cstring_sec.vaddr = 0x240;
	cstring_sec.vsize = 0x20;

	RzBinSection cf_sec = { 0 };
	cf_sec.name = "__DATA.__cfstring";
	cf_sec.paddr = 0x100;
	cf_sec.size = 0x40;
	cf_sec.vaddr = 0x100;
	cf_sec.vsize = 0x40;

	RzPVector /*<RzBinSection *>*/ *sections = rz_pvector_new(NULL);
	mu_assert_notnull(sections, "alloc sections");
	rz_pvector_push(sections, &seg_sec);
	rz_pvector_push(sections, &unnamed_sec);
	rz_pvector_push(sections, &cstring_sec);
	rz_pvector_push(sections, &cf_sec);

	mu_assert_true(add_mock_string(bf, "cstr.hello", 0x100, 10), "add cfstring");
	mu_assert_true(add_mock_string(bf, "plain", 0x120, 5), "add non-cstr in cfstring");
	mu_assert_true(add_mock_string(bf, "cstr.unnamed", 0x200, 12), "add cstr in unnamed section");
	mu_assert_true(add_mock_string(bf, "cstr.regular", 0x240, 12), "add cstr in non-cfstring section");
	mu_assert_true(add_mock_string(bf, "cstr.nosec", 0x300, 10), "add cstr outside sections");

	RzPVector *orig_sections = bf->o->sections;
	RzBinInfo *orig_info = bf->o->info;

	// NULL o->sections safely skips cfstring detection and applies normal string metadata.
	bf->o->sections = NULL;
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with NULL o->sections");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x100), "cstr.hello", "NULL sections keeps string meta");
	rz_meta_del(core->analysis, RZ_META_TYPE_ANY, 0, UT64_MAX);

	bf->o->sections = sections;
	bf->o->info = NULL;

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with NULL o->info");

	bf->o->sections = orig_sections;
	bf->o->info = orig_info;
	rz_pvector_free(sections);

	for (ut64 k = 0; k < 4; k++) {
		ut64 sz = 0;
		RzAnalysisMetaItem *mi = rz_meta_get_at(core->analysis, 0x100 + k * 4, RZ_META_TYPE_DATA, &sz);
		mu_assert_notnull(mi, "cfstring data meta with NULL o->info");
		mu_assert_eq(sz, 4, "cfstring defaults to 4-byte word when o->info is NULL");
	}
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x100), "cstr.hello", "cfstring comment");
	mu_assert_null(rz_meta_get_at(core->analysis, 0x100, RZ_META_TYPE_STRING, NULL), "cfstring not string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x120), "plain", "non-cstr stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x200), "cstr.unnamed", "unnamed section stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x240), "cstr.regular", "non-cfstring section stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x300), "cstr.nosec", "sectionless stays string meta");

	rz_core_free(core);
	mu_end;
}
static bool test_esil_switch_paths(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	// Each leaf loads a different address so its xref records the visit.
	RzCoreFile *file = rz_core_file_open(core,
		"hex://9090488d0507000000488d1d08000000"
		"74617267657431007461726765743200",
		RZ_PERM_RWX, 0);
	mu_assert_notnull(file, "open switch code");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load switch code");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "dispatch", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	const ut64 starts[] = { 0, 1, 2, 9, 16 };
	RzAnalysisBlock *blocks[RZ_ARRAY_SIZE(starts) - 1];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(blocks); i++) {
		blocks[i] = rz_analysis_create_block(core->analysis, starts[i], starts[i + 1] - starts[i]);
		mu_assert_notnull(blocks[i], "create block");
		rz_analysis_function_add_block(fcn, blocks[i]);
		rz_analysis_block_unref(blocks[i]);
	}
	rz_analysis_block_add_switch_case(blocks[0], 0, 1, 1);
	rz_analysis_block_add_switch_case(blocks[0], 0, 2, 1);
	rz_analysis_block_add_switch_case(blocks[0], 0, 3, 9);
	rz_analysis_block_add_switch_case(blocks[1], 1, 1, 8);
	rz_analysis_block_add_switch_case(blocks[1], 1, 2, 2);
	blocks[2]->jump = 0;
	blocks[3]->switch_op = rz_analysis_switch_op_new(9, 0, 0, 0);
	mu_assert_notnull(blocks[3]->switch_op, "empty switch");

	for (size_t pass = 0; pass < 2; pass++) {
		mu_assert_true(rz_analysis_xrefs_init(core->analysis), "reset xrefs");
		rz_core_analysis_esil(core, 0, 16, fcn);
		mu_assert_eq(rz_pvector_len(fcn->bbs), RZ_ARRAY_SIZE(blocks), "preserve function blocks");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(blocks); i++) {
			mu_assert_ptreq(rz_pvector_at(fcn->bbs, i), blocks[i], "preserve block order");
		}
		for (size_t i = 2; i < RZ_ARRAY_SIZE(blocks); i++) {
			RzList *refs = rz_analysis_xrefs_get_from(core->analysis, starts[i]);
			mu_assert_false(rz_list_empty(refs), "reach both switch leaves");
			rz_list_free(refs);
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_esil_switch_target_ref(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "open code");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load code");
	rz_core_arch_configure(core, "arm", 32, NULL, NULL, NULL);
	// ldrls pc, [pc, r0, lsl 2] reads the first table entry at 0x108.
	const ut8 code[] = { 0x00, 0xf1, 0x9f, 0x97, 0, 0, 0, 0, 0x10, 0x01, 0, 0 };
	mu_assert_true(rz_io_write_at(core->io, 0x100, code, sizeof(code)), "write switch");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "dispatch", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0x100, 4);
	mu_assert_notnull(fcn, "create function");
	mu_assert_notnull(bb, "create dispatch block");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_add_switch_case(bb, 0x100, 0, 0x110);
	rz_analysis_block_unref(bb);
	rz_analysis_xrefs_set(core->analysis, 0x100, 0x110, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_core_analysis_esil(core, 0x100, 4, fcn);
	RzList *refs = rz_analysis_xrefs_get_from(core->analysis, 0x100);
	bool table = false;
	bool target = false;
	RzListIter *it;
	RzAnalysisXRef *ref;
	rz_list_foreach (refs, it, ref) {
		table |= ref->to == 0x108 && ref->type == RZ_ANALYSIS_XREF_TYPE_DATA;
		target |= ref->to == 0x110 && ref->type == RZ_ANALYSIS_XREF_TYPE_CODE;
	}
	rz_list_free(refs);
	rz_core_free(core);
	mu_assert_true(table, "record the table read");
	mu_assert_true(target, "keep the case target as code");
	mu_end;
}

static bool setup_synthetic_go_pclntab_core(RzCore **out_core, RzBinFile **out_bf, const ut8 *pcln, size_t pcln_len, ut64 text_vaddr, ut64 pcln_vaddr) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	rz_config_set_b(core->config, "scr.prompt", false);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x3000", RZ_PERM_RWX, 0);
	if (!cf) {
		rz_core_free(core);
		return false;
	}
	rz_core_bin_load(core, "malloc://0x3000", 0);
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_pclntab";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		return false;
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	if (!rz_io_write_at(core->io, pcln_vaddr, pcln, (int)pcln_len)) {
		rz_core_free(core);
		return false;
	}

	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	RzBinSection *text_sec = RZ_NEW0(RzBinSection);
	RzBinSection *pcln_sec = RZ_NEW0(RzBinSection);
	if (!text_sec || !pcln_sec) {
		rz_bin_section_free(text_sec);
		rz_bin_section_free(pcln_sec);
		rz_core_free(core);
		return false;
	}
	text_sec->name = rz_str_dup(".text");
	text_sec->vaddr = text_vaddr;
	text_sec->paddr = text_vaddr;
	text_sec->vsize = 0x100;
	text_sec->size = 0x100;
	text_sec->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, text_sec);

	pcln_sec->name = rz_str_dup(".gopclntab");
	pcln_sec->vaddr = pcln_vaddr;
	pcln_sec->paddr = pcln_vaddr;
	pcln_sec->vsize = pcln_len;
	pcln_sec->size = pcln_len;
	pcln_sec->perm = RZ_PERM_R;
	rz_pvector_push(bf->o->sections, pcln_sec);

	*out_core = core;
	*out_bf = bf;
	return true;
}

static void build_valid_go120_pclntab(ut8 *buf, size_t len, ut64 text_start) {
	memset(buf, 0, len);
	// Go 1.20+ LE header (magic 0xfffffff1, pad 0,0, quantum=1, ptrsize=8)
	rz_write_le32(buf + 0, 0xfffffff1U);
	buf[6] = 1;
	buf[7] = 8;
	rz_write_le64(buf + 8 + 0 * 8, 2); // nfunc
	rz_write_le64(buf + 8 + 1 * 8, 2); // nfile
	rz_write_le64(buf + 8 + 2 * 8, text_start); // textStart
	rz_write_le64(buf + 8 + 3 * 8, 0x50); // funcnameOffset
	rz_write_le64(buf + 8 + 4 * 8, 0x80); // cuOffset
	rz_write_le64(buf + 8 + 5 * 8, 0x90); // filetabOffset
	rz_write_le64(buf + 8 + 6 * 8, 0xc0); // pctabOffset
	rz_write_le64(buf + 8 + 7 * 8, 0xf0); // pclnOffset (functab + funcdata)

	// funcnametab at 0x50
	memcpy(buf + 0x50, "main.main", 10);
	memcpy(buf + 0x5a, "main.helper", 12);

	// cutab at 0x80: 4 u32 entries
	rz_write_le32(buf + 0x80 + 0, 0); // "pkg/main.go"
	rz_write_le32(buf + 0x80 + 4, 12); // "pkg/inline.go"
	rz_write_le32(buf + 0x80 + 8, UT32_MAX); // missing file sentinel
	rz_write_le32(buf + 0x80 + 12, 0);

	// filetab at 0x90
	memcpy(buf + 0x90 + 0, "pkg/main.go", 12);
	memcpy(buf + 0x90 + 12, "pkg/inline.go", 14);

	// pctab at 0xc0 (byte 0 reserved as 0)
	// func 0 pcfile at +1: file 0 [0..0x10), file 1 [0x10..0x20), file 0 [0x20..0x30)
	static const ut8 f0_pcfile[] = { 0x02, 0x10, 0x02, 0x10, 0x01, 0x10, 0x00 };
	memcpy(buf + 0xc0 + 1, f0_pcfile, sizeof(f0_pcfile));

	// func 0 pcln at +8:
	//   line 10 (+11 -> uv=22=0x16) on [0..0x08)
	//   line 11 (+1  -> uv=2)       on [0x08..0x10)
	//   line 100 (+89 -> uv=178=0xb2,0x01) on [0x10..0x20)
	//   line 12 (-88 -> uv=175=0xaf,0x01)  on [0x20..0x30)
	static const ut8 f0_pcln[] = { 0x16, 0x08, 0x02, 0x08, 0xb2, 0x01, 0x10, 0xaf, 0x01, 0x10, 0x00 };
	memcpy(buf + 0xc0 + 8, f0_pcln, sizeof(f0_pcln));

	// func 1 pcfile at +20: file 0 [0x40..0x50)
	static const ut8 f1_pcfile[] = { 0x02, 0x10, 0x00 };
	memcpy(buf + 0xc0 + 20, f1_pcfile, sizeof(f1_pcfile));

	// func 1 pcln at +24: line 30 (+31 -> uv=62=0x3e) on [0x40..0x50)
	static const ut8 f1_pcln[] = { 0x3e, 0x10, 0x00 };
	memcpy(buf + 0xc0 + 24, f1_pcln, sizeof(f1_pcln));

	// functab at 0xf0: 2 entries + sentinel
	rz_write_le32(buf + 0xf0 + 0, 0x00); // func 0 entryOff
	rz_write_le32(buf + 0xf0 + 4, 0x20); // func 0 _func offset from 0xf0 -> 0x110
	rz_write_le32(buf + 0xf0 + 8, 0x40); // func 1 entryOff (leaves gap 0x1030..0x1040)
	rz_write_le32(buf + 0xf0 + 12, 0x50); // func 1 _func offset from 0xf0 -> 0x140
	rz_write_le32(buf + 0xf0 + 16, 0x50); // sentinel maxpc

	// _func 0 at 0x110
	rz_write_le32(buf + 0x110 + 0, 0x00); // entryOff
	rz_write_le32(buf + 0x110 + 4, 0); // nameOff ("main.main")
	rz_write_le32(buf + 0x110 + 20, 1); // pcfile
	rz_write_le32(buf + 0x110 + 24, 8); // pcln
	rz_write_le32(buf + 0x110 + 32, 0); // cuOffset
	rz_write_le32(buf + 0x110 + 36, 10); // startLine

	// _func 1 at 0x140
	rz_write_le32(buf + 0x140 + 0, 0x40); // entryOff
	rz_write_le32(buf + 0x140 + 4, 10); // nameOff ("main.helper")
	rz_write_le32(buf + 0x140 + 20, 20); // pcfile
	rz_write_le32(buf + 0x140 + 24, 24); // pcln
	rz_write_le32(buf + 0x140 + 32, 0); // cuOffset
	rz_write_le32(buf + 0x140 + 36, 30); // startLine
}

bool test_golang_pclntab_source_lines_go120(void) {
	ut8 pcln[0x200];
	build_valid_go120_pclntab(pcln, sizeof(pcln), 0x1000);

	RzCore *core = NULL;
	RzBinFile *bf = NULL;
	mu_assert_true(setup_synthetic_go_pclntab_core(&core, &bf, pcln, sizeof(pcln), 0x1000, 0x2000), "setup synthetic go core");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover golang functions and lines");
	mu_assert_notnull(bf->o->lines, "bf->o->lines populated");
	mu_assert_true(bf->o->lines->samples_count >= 6, "expected source line samples");

	const RzBinSourceLineSample *s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1000);
	mu_assert_notnull(s, "sample at 0x1000");
	mu_assert_streq(s->file, "pkg/main.go", "file at 0x1000");
	mu_assert_eq(s->line, 10, "line at 0x1000");

	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1004);
	mu_assert_notnull(s, "mid-interval sample at 0x1004");
	mu_assert_streq(s->file, "pkg/main.go", "file at 0x1004");
	mu_assert_eq(s->line, 10, "line at 0x1004");

	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1008);
	mu_assert_notnull(s, "sample at 0x1008");
	mu_assert_streq(s->file, "pkg/main.go", "file at 0x1008");
	mu_assert_eq(s->line, 11, "line at 0x1008");

	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1014);
	mu_assert_notnull(s, "inlined file switch sample at 0x1014");
	mu_assert_streq(s->file, "pkg/inline.go", "inlined file at 0x1014");
	mu_assert_eq(s->line, 100, "inlined line at 0x1014");

	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1022);
	mu_assert_notnull(s, "post-inline sample at 0x1022");
	mu_assert_streq(s->file, "pkg/main.go", "returned file at 0x1022");
	mu_assert_eq(s->line, 12, "negative delta line at 0x1022");

	mu_assert_null(rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1030), "closed at 0x1030 gap");

	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1040);
	mu_assert_notnull(s, "second function sample at 0x1040");
	mu_assert_streq(s->file, "pkg/main.go", "second function file");
	mu_assert_eq(s->line, 30, "second function line");

	mu_assert_null(rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1050), "closed at function end 0x1050");

	char file_buf[128] = { 0 };
	int line_num = 0;
	mu_assert_true(rz_bin_source_line_addr2line(bf->o->lines, 0x1010, file_buf, sizeof(file_buf), &line_num), "addr2line exact match at 0x1010");
	mu_assert_streq(file_buf, "pkg/inline.go", "addr2line inline file");
	mu_assert_eq(line_num, 100, "addr2line inline line");

	RzDebugInfoOption opt = { 0 };
	opt.abspath = true;
	char *text = rz_bin_source_line_addr2text(bf->o->lines, 0x1010, opt);
	mu_assert_notnull(text, "addr2text output");
	mu_assert_streq(text, "pkg/inline.go:100", "addr2text formatted file:line");
	free(text);

	rz_core_free(core);
	mu_end;
}

bool test_golang_pclntab_preserves_existing_dwarf_lines(void) {
	ut8 pcln[0x200];
	build_valid_go120_pclntab(pcln, sizeof(pcln), 0x1000);

	RzCore *core = NULL;
	RzBinFile *bf = NULL;
	mu_assert_true(setup_synthetic_go_pclntab_core(&core, &bf, pcln, sizeof(pcln), 0x1000, 0x2000), "setup synthetic go core");

	RzBinSourceLineInfoBuilder b;
	rz_bin_source_line_info_builder_init(&b);
	rz_bin_source_line_info_builder_push_sample(&b, 0x1000, 777, 5, "dwarf_orig.go");
	bf->o->lines = rz_bin_source_line_info_builder_build_and_fini(&b);
	mu_assert_notnull(bf->o->lines, "pre-existing dwarf lines");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover golang functions");
	mu_assert_eq(bf->o->lines->samples_count, 1, "existing DWARF sample count preserved");
	const RzBinSourceLineSample *s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1000);
	mu_assert_notnull(s, "existing DWARF sample preserved");
	mu_assert_streq(s->file, "dwarf_orig.go", "DWARF filename not clobbered");
	mu_assert_eq(s->line, 777, "DWARF line not clobbered");
	mu_assert_eq(s->column, 5, "DWARF column not clobbered");

	// Empty bf->o->lines (samples_count == 0) is replaced cleanly without leak
	rz_bin_source_line_info_free(bf->o->lines);
	RzBinSourceLineInfoBuilder empty_b;
	rz_bin_source_line_info_builder_init(&empty_b);
	bf->o->lines = rz_bin_source_line_info_builder_build_and_fini(&empty_b);
	mu_assert_notnull(bf->o->lines, "empty lines allocated");
	mu_assert_eq(bf->o->lines->samples_count, 0, "empty lines has 0 samples");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover golang functions replacing empty lines");
	mu_assert_true(bf->o->lines->samples_count > 0, "empty lines replaced with pclntab lines");
	s = rz_bin_source_line_info_get_first_at(bf->o->lines, 0x1000);
	mu_assert_notnull(s, "recovered sample at 0x1000");
	mu_assert_streq(s->file, "pkg/main.go", "recovered filename after replacing empty lines");

	rz_core_free(core);
	mu_end;
}

bool test_golang_pclntab_source_lines_malformed(void) {
	ut8 pcln[0x200];
	build_valid_go120_pclntab(pcln, sizeof(pcln), 0x1000);

	// Corrupt func 0 with truncated varint (all continuation bytes) in pctab
	memset(pcln + 0xc0 + 1, 0x80, 0x2f);
	// Corrupt func 1 with out-of-bounds cuOffset and filetab offset
	rz_write_le32(pcln + 0x140 + 32, 0x1000); // OOB cuOffset
	rz_write_le32(pcln + 0x80 + 0, 0x9999); // OOB filetab offset

	RzCore *core = NULL;
	RzBinFile *bf = NULL;
	mu_assert_true(setup_synthetic_go_pclntab_core(&core, &bf, pcln, sizeof(pcln), 0x1000, 0x2000), "setup malformed go core");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "symbols still recover on malformed pcvalue");
	mu_assert_null(bf->o->lines, "malformed pcvalue/cutab produces no bogus lines");

	// Also test UT64_MAX-adjacent text_start overflow guard in func_start/func_end
	rz_core_free(core);
	build_valid_go120_pclntab(pcln, sizeof(pcln), UT64_MAX - 0x10);
	mu_assert_true(setup_synthetic_go_pclntab_core(&core, &bf, pcln, sizeof(pcln), UT64_MAX - 0x10, 0x2000), "setup overflow text_start core");
	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "handles UT64_MAX-adjacent text_start safely");
	mu_assert_null(bf->o->lines, "overflowing func_start/func_end skipped without crash");

	rz_core_free(core);
	mu_end;
}

bool test_core_bin_info_print_null_object(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBinFile bf = { 0 };
	RzCmdStateOutput state;
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, NULL);
	mu_assert_false(rz_core_bin_info_print(core, &bf, &state), "NULL bf->o returns false safely");

	RzBinObject obj = { 0 };
	bf.o = &obj;
	mu_assert_false(rz_core_bin_info_print(core, &bf, &state), "non-NULL bf->o with NULL info returns false safely");

	rz_cmd_state_output_fini(&state);
	rz_core_free(core);
	mu_end;
}

bool test_bin_classes_lazy_sort(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "binfile");
	RzBinObject *o = bf->o;

	mu_assert_null(rz_bin_object_find_class(o, "Missing"), "missing class returns NULL");

	mu_assert_notnull(rz_bin_object_add_class(o, "Zeta", NULL, 0x300), "add Zeta");
	mu_assert_notnull(rz_bin_object_add_class(o, "Alpha", NULL, 0x100), "add Alpha");
	mu_assert_notnull(rz_bin_object_add_class(o, "Mid", NULL, 0x200), "add Mid");
	RzBinClass *empty = rz_bin_object_add_class(o, "Empty", NULL, 0x150);
	mu_assert_notnull(empty, "add Empty");
	rz_list_free(empty->methods);
	empty->methods = NULL;
	rz_list_free(empty->fields);
	empty->fields = NULL;

	mu_assert_notnull(rz_bin_object_add_method(o, "Alpha", "m2", 0x20, 0x120), "add m2");
	mu_assert_notnull(rz_bin_object_add_method(o, "Alpha", "m1", 0x10, 0x110), "add m1");
	mu_assert_notnull(rz_bin_object_add_field(o, "Alpha", "f2", 0x40, 0x140), "add f2");
	mu_assert_notnull(rz_bin_object_add_field(o, "Alpha", "f1", 0x30, 0x130), "add f1");
	mu_assert_notnull(rz_bin_object_add_method(o, "Mid", "mm2", 0x60, 0x220), "add Mid mm2");
	mu_assert_notnull(rz_bin_object_add_method(o, "Mid", "mm1", 0x50, 0x210), "add Mid mm1");
	mu_assert_notnull(rz_bin_object_add_field(o, "Mid", "mf2", 0x80, 0x240), "add Mid mf2");
	mu_assert_notnull(rz_bin_object_add_field(o, "Mid", "mf1", 0x70, 0x230), "add Mid mf1");

	mu_assert_ptreq(rz_bin_object_find_class(o, "Empty"), empty, "find class with NULL members");

	RzBinClass *found = rz_bin_object_find_class(o, "Alpha");
	mu_assert_notnull(found, "find Alpha");
	mu_assert_eq(rz_list_length(found->methods), 2, "2 methods");
	RzBinSymbol *m0 = rz_list_first_val(found->methods);
	RzBinSymbol *m1 = rz_list_last_val(found->methods);
	mu_assert_streq(m0->name, "m1", "first method sorted by vaddr");
	mu_assert_streq(m1->name, "m2", "second method sorted by vaddr");
	RzBinClassField *f0 = rz_list_first_val(found->fields);
	RzBinClassField *f1 = rz_list_last_val(found->fields);
	mu_assert_streq(f0->name, "f1", "first field sorted by vaddr");
	mu_assert_streq(f1->name, "f2", "second field sorted by vaddr");

	const RzPVector *classes = rz_bin_object_get_classes(o);
	mu_assert_eq(rz_pvector_len(classes), 4, "4 classes");
	RzBinClass *c0 = rz_pvector_at(classes, 0);
	RzBinClass *c1 = rz_pvector_at(classes, 1);
	RzBinClass *c2 = rz_pvector_at(classes, 2);
	RzBinClass *c3 = rz_pvector_at(classes, 3);
	mu_assert_streq(c0->name, "Alpha", "class 0 sorted");
	mu_assert_streq(c1->name, "Empty", "class 1 sorted");
	mu_assert_streq(c2->name, "Mid", "class 2 sorted");
	mu_assert_streq(c3->name, "Zeta", "class 3 sorted");
	mu_assert_eq(rz_list_length(c2->methods), 2, "Mid has 2 methods");
	mu_assert_streq(((RzBinSymbol *)rz_list_first_val(c2->methods))->name, "mm1", "Mid first method sorted");
	mu_assert_streq(((RzBinSymbol *)rz_list_last_val(c2->methods))->name, "mm2", "Mid second method sorted");
	mu_assert_eq(rz_list_length(c2->fields), 2, "Mid has 2 fields");
	mu_assert_streq(((RzBinClassField *)rz_list_first_val(c2->fields))->name, "mf1", "Mid first field sorted");
	mu_assert_streq(((RzBinClassField *)rz_list_last_val(c2->fields))->name, "mf2", "Mid second field sorted");

	// Second call when already sorted takes the clean fast path.
	mu_assert_ptreq(rz_bin_object_get_classes(o), classes, "already sorted classes");

	// Apply classes to core flags, and verify NULL bin object handling.
	mu_assert_true(rz_core_bin_apply_classes(core, bf), "apply classes");
	RzBinFile empty_bf = { 0 };
	mu_assert_false(rz_core_bin_apply_classes(core, &empty_bf), "apply classes with NULL bin object");

	// Demangle hook re-sorts classes if needed.
	rz_bin_demangle_with_flags(core->bin, RZ_DEMANGLER_FLAG_ENABLE_ALL);

	// NULL classes vector returns NULL cleanly.
	RzPVector *saved_classes = o->classes;
	o->classes = NULL;
	mu_assert_null(rz_bin_object_get_classes(o), "NULL classes vector");
	o->classes = saved_classes;

	rz_core_free(core);
	mu_end;
}

typedef struct trycatch_collect_ctx_t {
	ut64 handlers[64];
	size_t count;
	size_t stop_after;
} TrycatchCollectCtx;

static bool collect_trycatch_cb(RZ_NONNULL RzBinTrycatch *tc, RZ_NULLABLE void *user) {
	TrycatchCollectCtx *ctx = user;
	if (ctx->count < RZ_ARRAY_SIZE(ctx->handlers)) {
		ctx->handlers[ctx->count++] = tc->handler;
	}
	if (ctx->stop_after && ctx->count >= ctx->stop_after) {
		return false;
	}
	return true;
}

bool test_bin_trycatch_index(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch vector");

	// Empty query succeeds with 0 matches.
	TrycatchCollectCtx ctx = { 0 };
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1050, false, collect_trycatch_cb, &ctx), "empty query");
	mu_assert_eq(ctx.count, 0, "no matches");

	// Mirror Windows SEH inner-before-outer ordering:
	// idx 0: inner [0x104c, 0x1066) -> handler 0x1066
	// idx 1: outer [0x1022, 0x1076) -> handler 0x1076
	// idx 2: same-from [0x104c, 0x1060) -> handler 0x1060
	// idx 3: disjoint [0x2000, 0x2050) -> handler 0x2050
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1010, 0x104c, 0x1066, 0x1066, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1010, 0x1022, 0x1076, 0x1076, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1010, 0x104c, 0x1060, 0x1060, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x2000, 0x2000, 0x2050, 0x2050, 0));

	// Exact from match at 0x104c returns idx 0 then idx 2.
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x104c, true, collect_trycatch_cb, &ctx), "exact 0x104c");
	mu_assert_eq(ctx.count, 2, "2 exact matches");
	mu_assert_eq(ctx.handlers[0], 0x1066, "exact match 0");
	mu_assert_eq(ctx.handlers[1], 0x1060, "exact match 1");

	// Exact from match at last entry (0x2000), miss in middle (0x1050), and past end (0x9000).
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x2000, true, collect_trycatch_cb, &ctx), "exact last entry");
	mu_assert_eq(ctx.count, 1, "1 exact match at last entry");
	mu_assert_eq(ctx.handlers[0], 0x2050, "last entry handler");

	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1050, true, collect_trycatch_cb, &ctx), "exact middle miss");
	mu_assert_eq(ctx.count, 0, "0 exact matches in middle");

	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x9000, true, collect_trycatch_cb, &ctx), "exact past end");
	mu_assert_eq(ctx.count, 0, "0 exact matches past end");

	// Early stop on exact match.
	memset(&ctx, 0, sizeof(ctx));
	ctx.stop_after = 1;
	mu_assert_false(rz_bin_file_trycatch_foreach_at(bf, 0x104c, true, collect_trycatch_cb, &ctx), "exact early stop");
	mu_assert_eq(ctx.count, 1, "stopped after 1");

	// Range match at 0x1050 preserves original order: idx 0, idx 1, idx 2.
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1050, false, collect_trycatch_cb, &ctx), "range 0x1050");
	mu_assert_eq(ctx.count, 3, "3 range matches");
	mu_assert_eq(ctx.handlers[0], 0x1066, "inner handler first");
	mu_assert_eq(ctx.handlers[1], 0x1076, "outer handler second");
	mu_assert_eq(ctx.handlers[2], 0x1060, "third handler third");

	// Early stop on range match.
	memset(&ctx, 0, sizeof(ctx));
	ctx.stop_after = 1;
	mu_assert_false(rz_bin_file_trycatch_foreach_at(bf, 0x1050, false, collect_trycatch_cb, &ctx), "range early stop");
	mu_assert_eq(ctx.count, 1, "range stopped after 1");

	// Range match at 0x1070 skips ended inner intervals (addr >= tc->to) while matching outer [0x1022, 0x1076).
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1070, false, collect_trycatch_cb, &ctx), "range 0x1070");
	mu_assert_eq(ctx.count, 1, "1 match at 0x1070");
	mu_assert_eq(ctx.handlers[0], 0x1076, "outer handler after ended inner");

	// Range match inside outer only (0x1030), before all (0x500), and miss between intervals (0x1500).
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1030, false, collect_trycatch_cb, &ctx), "range 0x1030");
	mu_assert_eq(ctx.count, 1, "1 match at 0x1030");
	mu_assert_eq(ctx.handlers[0], 0x1076, "outer handler");

	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x500, false, collect_trycatch_cb, &ctx), "range before all");
	mu_assert_eq(ctx.count, 0, "0 matches before all");

	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x1500, false, collect_trycatch_cb, &ctx), "range miss");
	mu_assert_eq(ctx.count, 0, "0 matches at 0x1500");

	// >32 overlapping records exercises both malloc (16->32) and realloc (32->64) plus qsort restoration.
	for (ut64 i = 0; i < 36; i++) {
		rz_pvector_push(tcs, rz_bin_trycatch_new(0x3000, 0x3000 + (35 - i), 0x3100, 0x4000 + i, 0));
	}
	memset(&ctx, 0, sizeof(ctx));
	mu_assert_true(rz_bin_file_trycatch_foreach_at(bf, 0x3050, false, collect_trycatch_cb, &ctx), "36 overlapping");
	mu_assert_eq(ctx.count, 36, "all 36 matches");
	mu_assert_eq(ctx.handlers[0], 0x4000, "orig_idx 0 preserved after qsort");
	mu_assert_eq(ctx.handlers[35], 0x4023, "orig_idx 35 preserved after qsort");

	// Early stop on heap-allocated match list frees buffer cleanly.
	memset(&ctx, 0, sizeof(ctx));
	ctx.stop_after = 2;
	mu_assert_false(rz_bin_file_trycatch_foreach_at(bf, 0x3050, false, collect_trycatch_cb, &ctx), "heap early stop");
	mu_assert_eq(ctx.count, 2, "heap stopped after 2");

	rz_core_free(core);
	mu_end;
}

bool test_analysis_trycatch_handlers(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	rz_config_set_bool(core->config, "analysis.trycatch", true);
	rz_config_set_bool(core->config, "analysis.nopskip", false);

	RzIODesc *code_desc = rz_io_open_at(core->io, "malloc://0x200", RZ_PERM_RWX, 0, 0x1000, NULL);
	mu_assert_notnull(code_desc, "open code buffer");

	// 0x1000: nop; call 0x1080 (noreturn CALL)
	const ut8 fcn_call[] = { 0x90, 0xe8, 0x7a, 0x00, 0x00, 0x00 };
	// 0x1010: nop; call 0x1080 (for overlapped block analysis)
	const ut8 fcn_ovlp[] = { 0x90, 0xe8, 0x6a, 0x00, 0x00, 0x00 };
	// 0x1020: jmp 0x1080 (noreturn JMP)
	const ut8 fcn_jmp[] = { 0xe9, 0x5b, 0x00, 0x00, 0x00 };
	// 0x1030: call qword [rip + 0x4a] -> 0x1036 + 0x4a = 0x1080 (noreturn UCALL)
	const ut8 fcn_ucall[] = { 0xff, 0x15, 0x4a, 0x00, 0x00, 0x00 };
	const ut8 ret_op[] = { 0xc3 };
	rz_io_write_at(core->io, 0x1000, fcn_call, sizeof(fcn_call));
	rz_io_write_at(core->io, 0x1010, fcn_ovlp, sizeof(fcn_ovlp));
	rz_io_write_at(core->io, 0x1020, fcn_jmp, sizeof(fcn_jmp));
	rz_io_write_at(core->io, 0x1030, fcn_ucall, sizeof(fcn_ucall));
	rz_io_write_at(core->io, 0x1040, ret_op, sizeof(ret_op));
	rz_io_write_at(core->io, 0x1050, ret_op, sizeof(ret_op));
	rz_io_write_at(core->io, 0x1060, ret_op, sizeof(ret_op));
	rz_io_write_at(core->io, 0x1080, ret_op, sizeof(ret_op));
	rz_analysis_noreturn_add(core->analysis, NULL, 0x1080);

	// 1. No current binfile: analysis succeeds without trycatch handlers.
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn without binfile");
	rz_analysis_function_delete(fcn);

	// 2. Loaded binfile with empty trycatch vector.
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open mock bin");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");

	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn with empty trycatch");
	rz_analysis_function_delete(fcn);

	// 3. Loaded binfile with temporarily NULL bf->o.
	RzBinFile *bf = rz_bin_cur(core->bin);
	RzBinObject *saved_o = bf->o;
	bf->o = NULL;
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn with NULL bf->o");
	rz_analysis_function_delete(fcn);
	bf->o = saved_o;

	// 4. Populate trycatch records covering zero-handler, filter+handler, second handler, JMP, UCALL, and overlap.
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch vector");
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1000, 0x1000, 0x1008, 0, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1000, 0x1000, 0x1008, 0x1040, 0x1060));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1000, 0x1000, 0x1008, 0x1050, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1010, 0x1010, 0x1018, 0x1040, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1020, 0x1020, 0x1028, 0x1040, 0));
	rz_pvector_push(tcs, rz_bin_trycatch_new(0x1030, 0x1030, 0x1038, 0x1040, 0));

	// Noreturn CALL at 0x1001 with op-start trycatch at 0x1000.
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn at 0x1000");
	RzAnalysisBlock *bb0 = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(bb0, "bb at 0x1000");
	mu_assert_eq(bb0->jump, 0x1040, "first non-zero handler sets bb->jump");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x1040), "handler1 block analyzed");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x1050), "handler2 block analyzed");
	RzList *xrefs = rz_analysis_xrefs_get_from(core->analysis, 0x1000);
	mu_assert_notnull(xrefs, "xrefs from 0x1000");
	mu_assert_true(rz_list_length(xrefs) >= 2, "filter and handler xrefs created");
	rz_list_free(xrefs);

	// Overlapped block hitting noreturn CALL at 0x1011.
	rz_core_analysis_fcn(core, 0x1011, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_core_analysis_fcn(core, 0x1010, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1010), "overlapped fcn at 0x1010");

	// Noreturn JMP at 0x1020.
	rz_core_analysis_fcn(core, 0x1020, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *bb_jmp = rz_analysis_get_block_at(core->analysis, 0x1020);
	mu_assert_notnull(bb_jmp, "bb at 0x1020");
	mu_assert_eq(bb_jmp->jump, 0x1040, "noreturn jmp routes to trycatch handler");

	// Noreturn UCALL at 0x1030.
	rz_core_analysis_fcn(core, 0x1030, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *bb_ucall = rz_analysis_get_block_at(core->analysis, 0x1030);
	mu_assert_notnull(bb_ucall, "bb at 0x1030");
	mu_assert_eq(bb_ucall->jump, 0x1040, "noreturn ucall routes to trycatch handler");

	// Missing bin binding (binb.bin == NULL) skips trycatch cleanly.
	rz_analysis_function_delete_address(core->analysis, 0x1020);
	RzBinBind *binb = rz_analysis_get_bin_bind(core->analysis);
	RzBin *saved_bin = binb->bin;
	binb->bin = NULL;
	rz_core_analysis_fcn(core, 0x1020, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *bb_nobin = rz_analysis_get_block_at(core->analysis, 0x1020);
	mu_assert_notnull(bb_nobin, "bb at 0x1020 without bin");
	mu_assert_eq(bb_nobin->jump, UT64_MAX, "binb.bin == NULL skips trycatch handler");
	binb->bin = saved_bin;

	rz_core_free(core);
	mu_end;
}

bool test_bin_set_obj_closes_vfiles(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "binfile");
	mu_assert_eq(bf->id, 0, "binfile id");

	RzIOMap *vmap = NULL;
	RzIODesc *vdesc = rz_io_open_at(core->io, "vfile://0/vfile0", 0644, RZ_PERM_R, 0x8000, &vmap);
	mu_assert_notnull(vdesc, "vfile open");
	mu_assert_notnull(vmap, "vfile mapped");
	int vfd = vdesc->fd;

	RzBinObject *replacement = RZ_NEW0(RzBinObject);
	mu_assert_notnull(replacement, "alloc replacement object");
	replacement->info = RZ_NEW0(RzBinInfo);
	mu_assert_notnull(replacement->info, "alloc replacement info");
	mu_assert_true(rz_bin_file_set_obj(bf, replacement), "replace bin object");

	mu_assert_null(rz_io_desc_get(core->io, vfd), "vfile desc closed on RZ_EVENT_BIN_OBJECT_REPLACED");

	rz_core_free(core);
	mu_end;
}

static bool test_vtable_api_and_edge_cases(void) {
	rz_analysis_vtable_info_free(NULL);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_string(core->config, "asm.arch", "x86");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://16", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://16");
	mu_assert_notnull(rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0, 16), "map malloc://16");
	const ut8 bytes[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	mu_assert_true(rz_io_write_at(core->io, 0, bytes, sizeof(bytes)), "write test bytes");

	static const struct {
		int bits;
		ut8 ws;
		ut64 le;
		ut64 be;
	} cases[] = {
		{ 8, 1, 0x01ULL, 0x01ULL },
		{ 16, 2, 0x0201ULL, 0x0102ULL },
		{ 32, 4, 0x04030201ULL, 0x01020304ULL },
		{ 64, 8, 0x0807060504030201ULL, 0x0102030405060708ULL },
	};

	RVTableContext ctx = { 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_true(rz_analysis_set_bits(core->analysis, cases[i].bits), "set_bits");
		rz_analysis_set_big_endian(core->analysis, false);
		mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable_begin LE");
		mu_assert_eq(ctx.word_size, cases[i].ws, "word_size LE");
		ut64 val = 0;
		mu_assert_true(ctx.read_addr(core->analysis, 0, &val), "read_addr LE");
		mu_assert_eq(val, cases[i].le, "read_addr LE value");
		mu_assert_false(ctx.read_addr(core->analysis, 0x1000, &val), "read_addr OOB");

		rz_analysis_set_big_endian(core->analysis, true);
		mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable_begin BE");
		mu_assert_true(ctx.read_addr(core->analysis, 0, &val), "read_addr BE");
		mu_assert_eq(val, cases[i].be, "read_addr BE value");
	}

	mu_assert_true(rz_analysis_set_bits(core->analysis, 64), "set_bits 64");
	rz_analysis_set_big_endian(core->analysis, false);
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable_begin 64");

	RVTableInfo info = { 0 };
	rz_vector_init(&info.methods, sizeof(RVTableMethodInfo), NULL, NULL);
	mu_assert_eq(rz_analysis_vtable_info_get_size(&ctx, &info), 0, "empty vtable size");
	RVTableMethodInfo m = { .addr = 0x1000, .vtable_offset = 0 };
	rz_vector_push(&info.methods, &m);
	m.vtable_offset = 8;
	rz_vector_push(&info.methods, &m);
	mu_assert_eq(rz_analysis_vtable_info_get_size(&ctx, &info), 16, "2-method vtable size");
	rz_vector_fini(&info.methods);

	mu_assert_null(rz_analysis_vtable_parse_at(&ctx, 0x1000), "parse_at unmapped returns NULL");

	/* No bin object loaded -> sections == NULL */
	mu_assert_null(rz_analysis_vtable_search(&ctx), "search without bin sections returns NULL");

	/* NULL analysis guard */
	RVTableContext empty_ctx = { 0 };
	mu_assert_null(rz_analysis_vtable_search(&empty_ctx), "search with NULL analysis returns NULL");

	rz_core_free(core);
	mu_end;
}

static RzBinSection *make_mock_section(const char *name, ut64 paddr, ut64 size, ut32 perm, bool is_segment) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return NULL;
	}
	sec->name = name ? rz_str_dup(name) : NULL;
	sec->paddr = paddr;
	sec->size = size;
	sec->vsize = size;
	sec->perm = perm;
	sec->is_segment = is_segment;
	return sec;
}

#define MOCK_RUSTC_SEC_SIZE     16
#define MOCK_LOADADDR           0x1000
#define RUST_SCAN_CHUNK_SZ      (64 * 1024)
#define RUST_BOUNDARY_BUF_EXTRA 128
#define RUST_BOUNDARY_PRE_BYTES 6

static bool test_rust_lang_detect_api_edges(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* Loaded mock bin with non-ELF/PE/Mach-O format */
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open mock bin");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_eq(rz_bin_language_detect(bf), RZ_BIN_LANGUAGE_UNKNOWN, "non-elf/pe/macho unknown lang");
	rz_core_free(core);

	/* Direct Rust section heuristic edge cases on RzBinFile fixtures */
	RzBinInfo info = { 0 };
	RzBinObject obj = { 0 };
	RzBinFile stub_bf = { 0 };
	obj.info = &info;
	obj.imports = rz_pvector_new(NULL);
	obj.libs = rz_pvector_new(NULL);
	obj.symbols = rz_pvector_new(NULL);
	obj.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	stub_bf.o = &obj;

	/* 1. .rustc / Mach-O __rustc metadata sections (even with libstdc++ linked; segments ignored) */
	info.rclass = "elf";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, true));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "segment named .rustc ignored without buf");
	rz_pvector_clear(obj.sections);

	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, ".rustc section detects rust");
	mu_assert_streq(info.lang, "rust", ".rustc sets lang=rust");
	rz_pvector_clear(obj.sections);

	info.rclass = "mach0";
	info.lang = NULL;
	rz_pvector_push(obj.libs, (void *)"libc++.1.dylib");
	rz_pvector_push(obj.sections, make_mock_section("3.__LLVM.__rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "Mach-O __rustc overrides libc++");
	rz_pvector_clear(obj.libs);
	rz_pvector_clear(obj.sections);

	/* 2. Fallback exclusions (.debug*, .rsrc, exec, segments) and out-of-range .rodata fallback */
	const char *fb_marker = "decoy ` : y k w /library/core/src/panicking.rs end";
	stub_bf.buf = rz_buf_new_with_bytes((const ut8 *)fb_marker, strlen(fb_marker));
	info.rclass = "elf";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".debug_str", 0, strlen(fb_marker), RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".rsrc", 0, strlen(fb_marker), RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".text", 0, strlen(fb_marker), RZ_PERM_RX, false));
	rz_pvector_push(obj.sections, make_mock_section("LOAD0", 0, strlen(fb_marker), RZ_PERM_R, true));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "excluded fallback sections skipped");

	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", strlen(fb_marker), MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".custom_ro", 0, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "fallback readable section detects rust");
	rz_pvector_clear(obj.sections);

	/* 3. Mach-O __TEXT fallback skips __text/__stubs but scans renamed __TEXT data */
	info.rclass = "mach0";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section("0.__TEXT.__text", 0, strlen(fb_marker), RZ_PERM_RX, false));
	rz_pvector_push(obj.sections, make_mock_section("1.__TEXT.__stubs", 0, strlen(fb_marker), RZ_PERM_RX, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "Mach-O code sections skipped in fallback");
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section("2.__TEXT.__custom", 0, strlen(fb_marker), RZ_PERM_RX, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "Mach-O __TEXT renamed data scanned");
	rz_pvector_clear(obj.sections);

	/* 4. Non-zero loadaddr rebases section paddr into sliced binfile->buf */
	info.rclass = "elf";
	info.lang = NULL;
	obj.opts.loadaddr = MOCK_LOADADDR;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", 0, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "paddr below loadaddr skipped");
	rz_pvector_clear(obj.sections);
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", MOCK_LOADADDR, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "paddr - loadaddr reads sliced buf");
	obj.opts.loadaddr = 0;
	rz_buf_free(stub_bf.buf);
	stub_bf.buf = NULL;
	rz_pvector_clear(obj.sections);

	/* 5. Marker spanning the 64 KiB chunk boundary in .rodata (with decoy anchor bytes) */
	size_t big_sz = RUST_SCAN_CHUNK_SZ + RUST_BOUNDARY_BUF_EXTRA;
	ut8 *big_buf = calloc(1, big_sz);
	if (!big_buf) {
		rz_pvector_free(obj.imports);
		rz_pvector_free(obj.libs);
		rz_pvector_free(obj.symbols);
		rz_pvector_free(obj.sections);
		mu_fail("alloc chunk-boundary buffer");
		return false;
	}
	memset(big_buf, 'w', MOCK_RUSTC_SEC_SIZE);
	const char *boundary_marker = "rust_begin_unwind";
	memcpy(big_buf + RUST_SCAN_CHUNK_SZ - RUST_BOUNDARY_PRE_BYTES, boundary_marker, strlen(boundary_marker));
	stub_bf.buf = rz_buf_new_with_pointers(big_buf, big_sz, true);
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", 0, big_sz, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "marker spanning chunk boundary detects rust");

	/* 6. C++ runtime library (!has_cpp_lib exclusion) prevents marker-only Rust false positive */
	info.lang = NULL;
	rz_pvector_push(obj.libs, (void *)"libstdc++.so.6");
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_CXX, "libstdc++ excludes Rust section heuristic");
	rz_pvector_clear(obj.libs);

	rz_buf_free(stub_bf.buf);
	rz_pvector_free(obj.imports);
	rz_pvector_free(obj.libs);
	rz_pvector_free(obj.symbols);
	rz_pvector_free(obj.sections);
	mu_end;
}

#undef MOCK_RUSTC_SEC_SIZE
#undef MOCK_LOADADDR
#undef RUST_SCAN_CHUNK_SZ
#undef RUST_BOUNDARY_BUF_EXTRA
#undef RUST_BOUNDARY_PRE_BYTES

static RzBinSection *make_mock_vsection(const char *name, ut64 vaddr, ut64 size, ut32 perm) {
	RzBinSection *sec = make_mock_section(name, 0, size, perm, false);
	if (sec) {
		sec->vaddr = vaddr;
	}
	return sec;
}

static bool push_mock_reloc(RzPVector /*<RzBinReloc *>*/ *vec, ut64 vaddr, ut64 type) {
	RzBinReloc *rel = RZ_NEW0(RzBinReloc);
	if (!rel) {
		return false;
	}
	rel->vaddr = vaddr;
	rel->type = type;
	if (!rz_pvector_push(vec, rel)) {
		rz_bin_reloc_free(rel);
		return false;
	}
	return true;
}

#define RUST_RTTI_BITS        64
#define RUST_RTTI_WORD        8
#define RUST_RTTI_BASE        0x10000
#define RUST_RTTI_HIGH_BASE   0x20000
#define RUST_RTTI_MAP_SZ      0x300
#define RUST_RTTI_TEXT_SZ     0x100
#define RUST_RTTI_DATA_VA     0x10100
#define RUST_RTTI_DATA_SZ     0x40
#define RUST_RTTI_CUSTOM_VA   0x10140
#define RUST_RTTI_CUSTOM_SZ   0x130
#define RUST_RTTI_EOF_VA      0x10270
#define RUST_RTTI_EOF_SZ      0x38
#define RUST_RTTI_EOF_TAIL_SZ 4
#define RUST_RTTI_FN_A_DROP   0x10010
#define RUST_RTTI_FN_A0       0x10020
#define RUST_RTTI_FN_B_DROP   0x10030
#define RUST_RTTI_FN_B0       0x10040
#define RUST_RTTI_FN_C_DROP   0x10050
#define RUST_RTTI_FN_D_DROP   0x10060
#define RUST_RTTI_FN_D0       0x10070
#define RUST_RTTI_FN_S0       0x10080
#define RUST_RTTI_VT_A_SZ     0x20
#define RUST_RTTI_VT_B_SZ     0x28
#define RUST_RTTI_VT_B_M0_OFF 0x20
#define RUST_RTTI_VT_S_VA     0x101e0
#define RUST_RTTI_VT_S_M0_RVA 0x1f8
#define RUST_RTTI_VT_S2_M0_VA 0x10268
#define RUST_RTTI_VT_G_SZ     0x20
#define RUST_RTTI_UNALIGNED   0x10144
#define RUST_RTTI_SENTINEL    0xdeadbeef
#define RUST_RTTI_OBJ_SZ      16
#define RUST_RTTI_OBJ_ALIGN   8
#define RUST_RTTI_OVERSIZE    0x200000
#define RUST_RTTI_PE_ABS      0
#define RUST_RTTI_PE_DIR64    10
#define RUST_RTTI_BASE_COUNT  3

static bool write_le64_words(RzIO *io, ut64 addr, const ut64 *words, size_t count) {
	ut8 raw[RUST_RTTI_CUSTOM_SZ];
	if (count * RUST_RTTI_WORD > sizeof(raw)) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le64(raw + (i * RUST_RTTI_WORD), words[i]);
	}
	return rz_io_write_at(io, addr, raw, (int)(count * RUST_RTTI_WORD));
}

static bool test_rust_rtti_api_edges(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* No bin loaded: rz_analysis_rtti_rust must be a clean no-op */
	rz_analysis_rtti_rust(core->analysis);
	RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(classes ? rz_pvector_len(classes) : 0, 0, "no classes without bin");
	rz_pvector_free(classes);

	/* Loaded mock bin with no vtable sections */
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "malloc://0x300", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open mock bin");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	rz_analysis_set_bits(core->analysis, RUST_RTTI_BITS);
	rz_analysis_set_big_endian(core->analysis, false);

	rz_analysis_rtti_rust(core->analysis);
	classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(classes ? rz_pvector_len(classes) : 0, 0, "no classes on mock bin");
	rz_pvector_free(classes);

	/* Map memory and attach fallback sections (empty .rodata must not suppress fallback) */
	RzIOMap *map = rz_io_map_add(core->io, f->fd, RZ_PERM_RW, 0, RUST_RTTI_BASE, RUST_RTTI_MAP_SZ);
	mu_assert_notnull(map, "map mock rtti memory");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "cur bin object");
	mu_assert_notnull(obj->sections, "bin sections");

	rz_pvector_push(obj->sections, make_mock_vsection(".text", RUST_RTTI_BASE, RUST_RTTI_TEXT_SZ, RZ_PERM_RX));
	rz_pvector_push(obj->sections, make_mock_vsection(".rodata", RUST_RTTI_DATA_VA, 0, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".data", RUST_RTTI_DATA_VA, RUST_RTTI_DATA_SZ, RZ_PERM_RW));
	rz_pvector_push(obj->sections, make_mock_vsection(".debug_info", RUST_RTTI_DATA_VA, RUST_RTTI_DATA_SZ, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".custom", RUST_RTTI_CUSTOM_VA, RUST_RTTI_CUSTOM_SZ, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".custom_eof", RUST_RTTI_EOF_VA, RUST_RTTI_EOF_SZ + RUST_RTTI_EOF_TAIL_SZ, RZ_PERM_R));

	const ut64 excluded_vt[] = { RUST_RTTI_FN_A_DROP, RUST_RTTI_OBJ_SZ, RUST_RTTI_OBJ_ALIGN, RUST_RTTI_FN_A0 };
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_DATA_VA, excluded_vt, RZ_ARRAY_SIZE(excluded_vt)), "write excluded vtable");

	const ut64 custom_words[] = {
		/* Vtable A at 0x10140 (size 0x20) */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		/* Adjacent vtable B at 0x10160 starting with supertrait pointer (size 0x28) */
		RUST_RTTI_FN_B_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_VT_S_VA,
		RUST_RTTI_FN_B0,
		/* Adjacent drop-only marker vtable C at 0x10188 (must not append into B) */
		RUST_RTTI_FN_C_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
		/* Vacant-slot overflow candidate D at 0x101a0 (3 vacant slots > limit 2) */
		RUST_RTTI_FN_D_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
		0,
		0,
		0,
		RUST_RTTI_FN_D0,
		0,
		/* Single-method drop == 0 vtable S at 0x101e0 (method slot at 0x101f8) */
		0,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_S0,
		RUST_RTTI_SENTINEL,
		/* Oversized candidate E at 0x10208 */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OVERSIZE,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		/* Unaligned supertrait pointer candidate F at 0x10228 */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_UNALIGNED,
		RUST_RTTI_FN_A0,
		/* Single-method drop == 0 vtable S2 at 0x10250 (method slot at 0x10268) */
		0,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_S0,
	};
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_CUSTOM_VA, custom_words, RZ_ARRAY_SIZE(custom_words)), "write custom vtables");

	const ut64 eof_words[] = {
		/* Vtable G at 0x10270 followed by drop-only header ending at section end */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		RUST_RTTI_FN_C_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
	};
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_EOF_VA, eof_words, RZ_ARRAY_SIZE(eof_words)), "write eof vtable");
	const ut8 eof_tail[RUST_RTTI_EOF_TAIL_SZ] = { 0xde, 0xad, 0xbe, 0xef };
	mu_assert_true(rz_io_write_at(core->io, RUST_RTTI_EOF_VA + RUST_RTTI_EOF_SZ, eof_tail, sizeof(eof_tail)), "write unaligned eof tail");

	/* PE with only IMAGE_REL_BASED_ABSOLUTE padding rejects single-method drop == 0 vtable S */
	free(obj->info->rclass);
	obj->info->rclass = rz_str_dup("pe");
	obj->opts.baseaddr = RUST_RTTI_BASE;
	obj->baddr_shift = 0;
	RzPVector *relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_ABS), "push pe pad reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);

	rz_analysis_rtti_rust(core->analysis);
	classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(rz_pvector_len(classes), RUST_RTTI_BASE_COUNT, "only vtables A, B, and G recovered");
	rz_pvector_free(classes);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x10100_as_trait_0x10100"), "excluded .data skipped");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe padding-only reloc ignored");

	RzVector *vts_a = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10140_as_trait_0x10140");
	mu_assert_notnull(vts_a, "vtable A present");
	mu_assert_eq(rz_vector_len(vts_a), 1, "one vtable for A");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_a, 0))->size, RUST_RTTI_VT_A_SZ, "vtable A stops before B");
	rz_vector_free(vts_a);

	RzVector *vts_b = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10160_as_trait_0x10160");
	mu_assert_notnull(vts_b, "vtable B present");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_b, 0))->size, RUST_RTTI_VT_B_SZ, "vtable B keeps supertrait and stops before C");
	rz_vector_free(vts_b);
	RzVector *methods_b = rz_analysis_class_method_get_all(core->analysis, "impl_anon_0x10160_as_trait_0x10160");
	mu_assert_notnull(methods_b, "methods B present");
	mu_assert_eq(rz_vector_len(methods_b), 1, "vtable B does not swallow C drop");
	mu_assert_eq(((RzAnalysisMethod *)rz_vector_index_ptr(methods_b, 0))->vtable_offset, RUST_RTTI_VT_B_M0_OFF, "vtable B method offset");
	rz_vector_free(methods_b);

	/* PE with ABSOLUTE padding + DIR64 at same RVA accepts S, unless addr < baddr */
	relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_ABS), "push pe pad reloc");
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_DIR64), "push pe dir64 reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);
	obj->opts.baseaddr = RUST_RTTI_HIGH_BASE;
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe addr below baddr rejected");

	obj->opts.baseaddr = RUST_RTTI_BASE;
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe dir64 reloc past padding accepted");

	RzVector *vts_g = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10270_as_trait_0x10270");
	mu_assert_notnull(vts_g, "vtable G present");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_g, 0))->size, RUST_RTTI_VT_G_SZ, "vtable G stops before EOF drop-only header");
	rz_vector_free(vts_g);

	/* Non-PE rclass containing "pe" ("pef") uses unshifted vaddr and does not skip type 0 */
	free(obj->info->rclass);
	obj->info->rclass = rz_str_dup("pef");
	relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S2_M0_VA, RUST_RTTI_PE_ABS), "push pef reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_anon_0x10250_as_trait_0x10250"), "pef not treated as pe");

	rz_core_free(core);
	mu_end;
}

#undef RUST_RTTI_BITS
#undef RUST_RTTI_WORD
#undef RUST_RTTI_BASE
#undef RUST_RTTI_HIGH_BASE
#undef RUST_RTTI_MAP_SZ
#undef RUST_RTTI_TEXT_SZ
#undef RUST_RTTI_DATA_VA
#undef RUST_RTTI_DATA_SZ
#undef RUST_RTTI_CUSTOM_VA
#undef RUST_RTTI_CUSTOM_SZ
#undef RUST_RTTI_EOF_VA
#undef RUST_RTTI_EOF_SZ
#undef RUST_RTTI_EOF_TAIL_SZ
#undef RUST_RTTI_FN_A_DROP
#undef RUST_RTTI_FN_A0
#undef RUST_RTTI_FN_B_DROP
#undef RUST_RTTI_FN_B0
#undef RUST_RTTI_FN_C_DROP
#undef RUST_RTTI_FN_D_DROP
#undef RUST_RTTI_FN_D0
#undef RUST_RTTI_FN_S0
#undef RUST_RTTI_VT_A_SZ
#undef RUST_RTTI_VT_B_SZ
#undef RUST_RTTI_VT_B_M0_OFF
#undef RUST_RTTI_VT_S_VA
#undef RUST_RTTI_VT_S_M0_RVA
#undef RUST_RTTI_VT_S2_M0_VA
#undef RUST_RTTI_VT_G_SZ
#undef RUST_RTTI_UNALIGNED
#undef RUST_RTTI_SENTINEL
#undef RUST_RTTI_OBJ_SZ
#undef RUST_RTTI_OBJ_ALIGN
#undef RUST_RTTI_OVERSIZE
#undef RUST_RTTI_PE_ABS
#undef RUST_RTTI_PE_DIR64
#undef RUST_RTTI_BASE_COUNT

static bool test_core_analysis_esil_cleanup(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	RzCoreFile *f = rz_core_file_open(core, "hex://90909090c3", RZ_PERM_RWX, 0);
	mu_assert_notnull(f, "open code buffer");
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn.test", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, 5);
	mu_assert_notnull(bb, "create basic block");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	// Normal function traversal: get_next_i() frees and NULLs IterCtx lists
	rz_core_analysis_esil(core, 0, 5, fcn);

	// Early loop break via data meta after IterCtx lists are allocated
	rz_meta_set(core->analysis, RZ_META_TYPE_DATA, 1, 1, NULL);
	rz_core_analysis_esil(core, 0, 4, fcn);

	// Missing PC register takes out_pop_regs without leaking buf or leaving dangling ESIL hooks
	RzReg *rreg = rz_analysis_get_reg(core->analysis);
	mu_assert_true(rz_reg_set_profile_string(rreg, "=SP rsp\ngpr rax .64 0 0\ngpr rsp .64 8 0\n"), "set no-pc profile");
	rz_core_analysis_esil(core, 0, 4, NULL);
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_notnull(esil, "esil initialized");
	mu_assert_null(esil->user, "esil->user cleared on missing PC");
	mu_assert_null(esil->cb.hook_mem_read, "esil hook_mem_read cleared on missing PC");

	rz_core_free(core);
	mu_end;
}

bool test_bin_function_ranges_print(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *f = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load raw bin");

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_notnull(bf->o, "cur bin object");
	if (bf->o->info) {
		bf->o->info->has_va = true;
	}

	/* 1. bf->o == NULL returns false */
	RzBinFile bf_no_obj = { 0 };
	RzCmdStateOutput state;
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init table");
	mu_assert_false(rz_core_bin_function_ranges_print(core, &bf_no_obj, &state), "bf->o == NULL fails");
	rz_cmd_state_output_fini(&state);

	/* 2. Populate maps and edge-case virtual function ranges */
	if (!bf->o->maps) {
		bf->o->maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
		mu_assert_notnull(bf->o->maps, "alloc maps");
	}
	RzBinMap *m0 = RZ_NEW0(RzBinMap);
	RzBinMap *m1 = RZ_NEW0(RzBinMap);
	if (!m0 || !m1) {
		rz_bin_map_free(m0);
		rz_bin_map_free(m1);
		rz_core_free(core);
		mu_fail("alloc maps");
		return false;
	}
	m0->vaddr = 0x1000;
	m0->vsize = 0x200;
	m0->paddr = 0x10;
	m0->psize = 0x200;
	m0->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->maps, m0);

	m1->vaddr = 0x2000;
	m1->vsize = 0x200;
	m1->paddr = UT64_MAX - 0x10;
	m1->psize = 0x200;
	m1->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->maps, m1);

	bool range_is_vaddr = false;
	mu_assert_notnull(rz_bin_file_get_function_ranges(bf, &range_is_vaddr), "function ranges vector");
	bf->o->function_ranges_is_vaddr = true;
	const RzInterval va_entries[] = {
		{ .addr = UT64_MAX, .size = 0x50 },
		{ .addr = 0x1000, .size = 0x40 },
		{ .addr = 0x1080, .size = 0 },
		{ .addr = 0x10c0, .size = 0 },
		{ .addr = 0x2000, .size = 0x100 },
		{ .addr = 0x9000, .size = 0x20 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(va_entries); i++) {
		rz_vector_push(bf->o->function_ranges, (void *)&va_entries[i]);
	}

	/* 3. rz_core_bin_print() dispatch: mask=0, unsupported mode, standard, table, quiet, JSON */
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init mask=0");
	mu_assert_true(rz_core_bin_print(core, bf, 0, NULL, &state, NULL), "mask=0 succeeds");
	rz_cmd_state_output_fini(&state);

	rz_cons_reset(core->cons);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIETEST, core), "init quietest");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"unsupported QUIETEST mode ignored");
	rz_cmd_state_output_fini(&state);
	mu_assert_true(RZ_STR_ISEMPTY(rz_cons_get_buffer(core->cons)), "unsupported QUIETEST emits nothing");

	rz_cons_reset(core->cons);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, core), "init standard");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"STANDARD mode renders table");
	rz_cmd_state_output_fini(&state);
	const char *buf = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(buf, "[Function_ranges]"), "standard mode emits table header");
	mu_assert_notnull(strstr(buf, "0x00001000"), "standard mode contains valid range");

	rz_cons_reset(core->cons);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init table dispatch");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"table dispatch succeeds");
	rz_cmd_state_output_fini(&state);
	buf = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(buf, "[Function_ranges]"), "table header emitted");
	mu_assert_notnull(strstr(buf, "0x00001000"), "table contains valid range");
	rz_cons_reset(core->cons);

	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, core), "init quiet dispatch");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"quiet dispatch succeeds");
	rz_cmd_state_output_fini(&state);
	buf = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(buf, "0x00001000 64\n"), "quiet contains valid range");
	mu_assert_notnull(strstr(buf, "0x00001080 0\n"), "quiet emits 0 size for unbounded range");
	rz_cons_reset(core->cons);

	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init json dispatch");
	pj_o(state.d.pj);
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"json dispatch succeeds");
	pj_end(state.d.pj);
	const char *exp_va_json =
		"{\"function_ranges\":["
		"{\"start\":4096,\"end\":4160,\"size\":64},"
		"{\"start\":4224,\"size\":0},"
		"{\"start\":4288,\"size\":0},"
		"{\"start\":8192,\"end\":8448,\"size\":256},"
		"{\"start\":36864,\"end\":36896,\"size\":32}]}";
	mu_assert_streq(pj_string(state.d.pj), exp_va_json, "va json output matches");
	rz_cmd_state_output_fini(&state);

	/* 4. io.va=false: unmapped v2p skipped, paddr+size overflow omits end */
	rz_config_set_bool(core->config, "io.va", false);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init pa json");
	mu_assert_true(rz_core_bin_function_ranges_print(core, bf, &state), "pa json succeeds");
	const char *exp_pa_json =
		"["
		"{\"start\":16,\"end\":80,\"size\":64},"
		"{\"start\":144,\"size\":0},"
		"{\"start\":208,\"size\":0},"
		"{\"start\":18446744073709551599,\"size\":256}]";
	mu_assert_streq(pj_string(state.d.pj), exp_pa_json, "pa json skips unmapped and handles overflow");
	rz_cmd_state_output_fini(&state);

	/* 5. Debugger mode (io.va=false, is_debugger=true) still emits virtual addresses */
	bin->is_debugger = true;
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init debugger json");
	pj_o(state.d.pj);
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"debugger json succeeds");
	pj_end(state.d.pj);
	mu_assert_streq(pj_string(state.d.pj), exp_va_json, "debugger mode prints virtual addresses");
	rz_cmd_state_output_fini(&state);
	bin->is_debugger = false;

	/* 6. Physical ranges (range_is_vaddr=false): p2v+base under io.va=true, raw paddr under io.va=false */
	rz_vector_clear(bf->o->function_ranges);
	bf->o->function_ranges_is_vaddr = false;
	const RzInterval pa_entries[] = {
		{ .addr = 0x10, .size = 0x40 },
		{ .addr = 0x9999, .size = 0x20 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pa_entries); i++) {
		rz_vector_push(bf->o->function_ranges, (void *)&pa_entries[i]);
	}

	rz_config_set_bool(core->config, "io.va", true);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init p2v json");
	mu_assert_true(rz_core_bin_function_ranges_print(core, bf, &state), "p2v json succeeds");
	mu_assert_streq(pj_string(state.d.pj),
		"[{\"start\":4096,\"end\":4160,\"size\":64}]",
		"physical ranges map to virtual addresses and skip unmapped under io.va=true");
	rz_cmd_state_output_fini(&state);

	rz_config_set_bool(core->config, "io.va", false);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init raw pa json");
	mu_assert_true(rz_core_bin_function_ranges_print(core, bf, &state), "raw pa json succeeds");
	mu_assert_streq(pj_string(state.d.pj),
		"[{\"start\":16,\"end\":80,\"size\":64},{\"start\":39321,\"end\":39353,\"size\":32}]",
		"physical ranges pass through directly under io.va=false");
	rz_cmd_state_output_fini(&state);

	rz_core_free(core);
	mu_end;
}

static RzPVector *sections_plain_with_segment(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	RzBinSection *seg = RZ_NEW0(RzBinSection);
	seg->name = rz_str_dup("LOAD");
	seg->vaddr = 0x1000;
	seg->vsize = 0x100;
	seg->is_segment = true;
	seg->bits = RZ_SYS_BITS_16;
	seg->arch = "arm";
	rz_pvector_push(ret, seg);
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	sec->name = rz_str_dup(".text");
	sec->vaddr = 0x1000;
	sec->vsize = 0x100;
	rz_pvector_push(ret, sec);
	return ret;
}

static RzPVector *sections_with_override(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	sec->name = rz_str_dup(".code16");
	sec->vaddr = 0x1000;
	sec->vsize = 0x100;
	sec->bits = RZ_SYS_BITS_16;
	sec->arch = "arm";
	rz_pvector_push(ret, sec);
	return ret;
}

static bool test_core_arch_bits_section_cache(void) {
	static RzBinPlugin plain_plugin = {
		.name = "mock_plain_sec",
		.desc = "Plain sections",
		.license = "LGPL3",
		.load_buffer = load_buffer,
		.check_buffer = check_buffer,
		.sections = sections_plain_with_segment,
		.info = info,
	};
	static RzBinPlugin ov_plugin = {
		.name = "mock_ov_sec",
		.desc = "Override sections",
		.license = "LGPL3",
		.load_buffer = load_buffer,
		.check_buffer = check_buffer,
		.sections = sections_with_override,
		.info = info,
	};

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_bin_plugin_add(core->bin, &plain_plugin);
	mu_assert_notnull(rz_core_file_open(core, "hex://90909090", RZ_PERM_R, 0), "open plain");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load plain");
	RzBinObject *o = rz_bin_cur_object(core->bin);
	mu_assert_notnull(o, "bin object");
	mu_assert_eq(o->section_arch_bits_state, 0, "cache starts unknown");

	// Early exit when both outputs are fixed/NULL does not scan sections.
	core->fixedbits = true;
	core->fixedarch = true;
	int bits = 64;
	const char *arch = "x86";
	rz_core_arch_bits_at(core, 0x1000, &bits, &arch);
	mu_assert_eq(o->section_arch_bits_state, 0, "fixed arch/bits skips scan");
	core->fixedbits = false;
	core->fixedarch = false;

	// Segments with arch/bits are ignored by rz_bin_get_section_at.
	rz_core_arch_bits_at(core, 0x1000, &bits, &arch);
	mu_assert_eq(o->section_arch_bits_state, 1, "cached as no section overrides");
	mu_assert_eq(bits, 64, "bits unchanged");
	mu_assert_streq(arch, "x86", "arch unchanged");
	rz_core_free(core);

	core = rz_core_new();
	mu_assert_notnull(core, "core2");
	rz_bin_plugin_add(core->bin, &ov_plugin);
	mu_assert_notnull(rz_core_file_open(core, "hex://90909090", RZ_PERM_R, 0), "open ov");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load ov");
	o = rz_bin_cur_object(core->bin);
	mu_assert_notnull(o, "bin object 2");
	bits = 64;
	arch = "x86";
	rz_core_arch_bits_at(core, 0x1000, &bits, &arch);
	mu_assert_eq(o->section_arch_bits_state, 2, "cached as override present");
	mu_assert_eq(bits, 16, "section bits applied");
	mu_assert_streq(arch, "arm", "section arch applied");
	rz_core_free(core);
	mu_end;
}

static RzBinSection *make_vtable_test_section(const char *name, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return NULL;
	}
	sec->name = rz_str_dup(name);
	sec->vaddr = vaddr;
	sec->vsize = vsize;
	sec->size = vsize;
	sec->paddr = vaddr;
	sec->perm = perm;
	return sec;
}

static bool test_vtable_plt_code_and_rebased_sections(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);

	const ut64 baddr_shift = 0x100000;
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, baddr_shift + 0x1000);
	mu_assert_notnull(cf, "open malloc://0x100");
	mu_assert_true(rz_core_bin_load(core, NULL, baddr_shift + 0x1000), "load mock bin");
	rz_config_set_b(core->config, "io.va", true);
	mu_assert_notnull(rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, baddr_shift + 0x1000, 0x100), "map rebased buffer");

	// Append a null:// BSS tail right after the backed buffer to verify chunk_all_mapped stays conservative.
	RzIODesc *null_desc = rz_io_open_at(core->io, "null://0x40", RZ_PERM_R, 0, baddr_shift + 0x1100, NULL);
	mu_assert_notnull(null_desc, "open null:// BSS tail");

	rz_config_set_string(core->config, "asm.arch", "x86");
	mu_assert_true(rz_analysis_set_bits(core->analysis, 64), "set_bits 64");
	rz_analysis_set_big_endian(core->analysis, false);

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_notnull(bf->o, "cur binobject");
	bf->o->baddr_shift = baddr_shift;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	mu_assert_notnull(bf->o->sections, "sections vector");
	rz_pvector_push(bf->o->sections, make_vtable_test_section(".rodata", 0x1000, 0x140, RZ_PERM_R));
	rz_pvector_push(bf->o->sections, make_vtable_test_section(".plt", 0x2000, 0x20, RZ_PERM_RX));
	rz_pvector_push(bf->o->sections, make_vtable_test_section("CODE", 0x2020, 0x20, RZ_PERM_RX));
	rz_pvector_push(bf->o->sections, make_vtable_test_section("__stubs", 0x2040, 0x20, RZ_PERM_RX));

	// Write an Itanium vtable at rebased .rodata (0x101000) with methods in .plt, CODE, and __stubs.
	ut8 vtable_bytes[48] = { 0 };
	rz_write_le64(vtable_bytes + 0, 0); // offset_to_top
	rz_write_le64(vtable_bytes + 8, 0); // rtti (NULL)
	rz_write_le64(vtable_bytes + 16, baddr_shift + 0x2000); // .plt
	rz_write_le64(vtable_bytes + 24, baddr_shift + 0x2020); // CODE
	rz_write_le64(vtable_bytes + 32, baddr_shift + 0x2040); // __stubs
	rz_write_le64(vtable_bytes + 40, 0); // terminator
	mu_assert_true(rz_io_write_at(core->io, baddr_shift + 0x1000, vtable_bytes, sizeof(vtable_bytes)), "write vtable");

	RVTableContext ctx = { 0 };
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable_begin");
	RzList *vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vtables, "rebased vtable found");
	mu_assert_eq(rz_list_length(vtables), 1, "exactly 1 vtable found");
	RVTableInfo *vt = rz_list_first_val(vtables);
	mu_assert_notnull(vt, "first vtable");
	mu_assert_eq(vt->saddr, baddr_shift + 0x1010, "vtable start address rebased by baddr_shift");
	mu_assert_eq(rz_vector_len(&vt->methods), 3, "all 3 methods in .plt/CODE/__stubs accepted");
	RVTableMethodInfo *m0 = rz_vector_index_ptr(&vt->methods, 0);
	RVTableMethodInfo *m1 = rz_vector_index_ptr(&vt->methods, 1);
	RVTableMethodInfo *m2 = rz_vector_index_ptr(&vt->methods, 2);
	mu_assert_eq(m0->addr, baddr_shift + 0x2000, "method 0 in .plt");
	mu_assert_eq(m1->addr, baddr_shift + 0x2020, "method 1 in CODE");
	mu_assert_eq(m2->addr, baddr_shift + 0x2040, "method 2 in __stubs");

	rz_list_free(vtables);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_rtti_chunked_and_rebased(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	const ut64 raw_text = 0x10000;
	const ut64 raw_rodata = 0x11000;
	const ut64 rodata_sz = 0x12000;
	const ut64 shift = 0x10000;
	const ut64 map_base = raw_text + shift;
	const ut64 map_sz = 0x14000;

	RzCoreFile *f = rz_core_file_open(core, "malloc://0x14000", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc://0x14000");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	rz_analysis_set_bits(core->analysis, 64);
	rz_analysis_set_big_endian(core->analysis, false);

	RzIOMap *map = rz_io_map_add(core->io, f->fd, RZ_PERM_RW, 0, map_base, map_sz);
	mu_assert_notnull(map, "map rebased memory");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "cur bin object");
	mu_assert_notnull(obj->sections, "bin sections");
	obj->baddr_shift = shift;

	RzBinSection *s_text = RZ_NEW0(RzBinSection);
	RzBinSection *s_ro = RZ_NEW0(RzBinSection);
	mu_assert_notnull(s_text, "alloc .text");
	mu_assert_notnull(s_ro, "alloc .rodata");
	s_text->name = rz_str_dup(".text");
	s_text->vaddr = raw_text;
	s_text->size = 0x1000;
	s_text->vsize = 0x1000;
	s_text->perm = RZ_PERM_RX;
	s_ro->name = rz_str_dup(".rodata");
	s_ro->vaddr = raw_rodata;
	s_ro->size = rodata_sz;
	s_ro->vsize = rodata_sz;
	s_ro->perm = RZ_PERM_R;
	rz_pvector_push(obj->sections, s_text);
	rz_pvector_push(obj->sections, s_ro);

	// Place a named trait vtable straddling the 64 KiB chunk boundary in rebased .rodata
	const ut64 rebased_rodata = raw_rodata + shift;
	const ut64 vt_addr = rebased_rodata + 0xfff8;
	const ut64 fn_drop = raw_text + shift + 0x20;
	const ut64 fn_speak_raw = raw_text + 0x40;
	const ut64 fn_speak = fn_speak_raw + shift;
	ut8 raw[32];
	rz_write_le64(raw + 0, fn_drop);
	rz_write_le64(raw + 8, 16);
	rz_write_le64(raw + 16, 8);
	rz_write_le64(raw + 24, fn_speak);
	mu_assert_true(rz_io_write_at(core->io, vt_addr, raw, sizeof(raw)), "write chunk-boundary vtable");

	if (!obj->symbols) {
		obj->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	RzBinSymbol *sym = rz_bin_symbol_new("_ZN11RebasedType5speakE", fn_speak_raw, fn_speak_raw);
	mu_assert_notnull(sym, "alloc symbol");
	sym->dname = rz_str_dup("<RebasedType as MyTrait>::speak::h0123456789abcdef");
	rz_pvector_push(obj->symbols, sym);

	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_RebasedType_as_MyTrait"),
		"rebased chunk-boundary named Rust vtable recovered");
	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, "impl_RebasedType_as_MyTrait");
	mu_assert_notnull(vts, "recovered vtables");
	mu_assert_eq(rz_vector_len(vts), 1, "one vtable recovered");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts, 0))->addr, vt_addr, "vtable addr matches rebased chunk boundary");
	rz_vector_free(vts);

	// Exercise overlapping executable section fallback with a second vtable
	RzBinSection *s_overlap = RZ_NEW0(RzBinSection);
	mu_assert_notnull(s_overlap, "alloc overlap section");
	s_overlap->name = rz_str_dup(".text.overlap");
	s_overlap->vaddr = raw_text + 0x10;
	s_overlap->size = 0x100;
	s_overlap->vsize = 0x100;
	s_overlap->perm = RZ_PERM_RX;
	rz_pvector_push(obj->sections, s_overlap);

	const ut64 vt2_addr = rebased_rodata + 0x40;
	const ut64 fn_overlap_raw = raw_text + 0x60;
	const ut64 fn_overlap = fn_overlap_raw + shift;
	rz_write_le64(raw + 0, fn_drop);
	rz_write_le64(raw + 8, 16);
	rz_write_le64(raw + 16, 8);
	rz_write_le64(raw + 24, fn_overlap);
	mu_assert_true(rz_io_write_at(core->io, vt2_addr, raw, sizeof(raw)), "write overlap vtable");
	RzBinSymbol *sym2 = rz_bin_symbol_new("_ZN11OverlapType5speakE", fn_overlap_raw, fn_overlap_raw);
	mu_assert_notnull(sym2, "alloc overlap symbol");
	sym2->dname = rz_str_dup("<OverlapType as MyTrait>::speak::h0123456789abcdef");
	rz_pvector_push(obj->symbols, sym2);

	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_OverlapType_as_MyTrait"),
		"overlap fallback recovered named Rust vtable");

	rz_core_free(core);
	mu_end;
}

static bool test_rust_rtti_anon_chunked_and_rebased(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	const ut64 raw_text = 0x10000;
	const ut64 raw_rodata = 0x11000;
	const ut64 rodata_sz = 0x12000;
	const ut64 shift = 0x20000;
	const ut64 map_base = raw_text + shift;
	const ut64 map_sz = 0x14000;

	RzCoreFile *f = rz_core_file_open(core, "malloc://0x14000", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc://0x14000");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	rz_analysis_set_bits(core->analysis, 64);
	rz_analysis_set_big_endian(core->analysis, false);

	RzIOMap *map = rz_io_map_add(core->io, f->fd, RZ_PERM_RW, 0, map_base, map_sz);
	mu_assert_notnull(map, "map rebased anon memory");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "cur bin object");
	mu_assert_notnull(obj->sections, "bin sections");
	obj->baddr_shift = shift;

	rz_pvector_push(obj->sections, make_mock_vsection(".text", raw_text, 0x1000, RZ_PERM_RX));
	rz_pvector_push(obj->sections, make_mock_vsection(".rodata", raw_rodata, rodata_sz, RZ_PERM_R));

	// Place an anonymous trait vtable straddling the 64 KiB chunk boundary in rebased .rodata
	const ut64 rebased_rodata = raw_rodata + shift;
	const ut64 vt_addr = rebased_rodata + 0xfff8;
	const ut64 fn_drop = raw_text + shift + 0x20;
	const ut64 fn_m0 = raw_text + shift + 0x40;
	ut8 raw[32];
	rz_write_le64(raw + 0, fn_drop);
	rz_write_le64(raw + 8, 16);
	rz_write_le64(raw + 16, 8);
	rz_write_le64(raw + 24, fn_m0);
	mu_assert_true(rz_io_write_at(core->io, vt_addr, raw, sizeof(raw)), "write anon chunk-boundary vtable");

	rz_analysis_rtti_rust(core->analysis);
	char cls[64];
	rz_strf(cls, "impl_anon_0x%" PFMT64x "_as_trait_0x%" PFMT64x, vt_addr, vt_addr);
	mu_assert_true(rz_analysis_class_exists(core->analysis, cls),
		"rebased chunk-boundary anonymous Rust vtable recovered");
	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, cls);
	mu_assert_notnull(vts, "anon vtable present");
	mu_assert_eq(rz_vector_len(vts), 1, "one anon vtable");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts, 0))->size, 0x20, "anon vtable size");
	rz_vector_free(vts);

	rz_core_free(core);
	mu_end;
}

static void write_x86_64_lea_rax(RzCore *core, ut64 pc, ut64 target) {
	ut8 insn[7] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0 };
	rz_write_le32(insn + 3, (ut32)(target - (pc + sizeof(insn))));
	rz_io_write_at(core->io, pc, insn, sizeof(insn));
}

bool test_core_get_string_at_encodings_and_non_strings(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);

	RzCoreFile *f = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0);
	mu_assert_notnull(f, "open malloc buffer");
	// Disable bin.strings so rz_core_get_string_at() exercises find_string_at() directly
	rz_config_set_b(core->config, "bin.strings", false);
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load bin");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.strings", true);

	// Data payloads
	static const ut8 s_ascii[] = "hello_ascii";
	static const ut8 s_utf8[] = "caf\xc3\xa9_utf8";
	static const ut8 s_utf16le[] = { 'W', 0, 'i', 0, 'd', 0, 'e', 0, 'L', 0, 'E', 0, 0, 0 };
	static const ut8 s_utf16be[] = { 0, 'W', 0, 'i', 0, 'd', 0, 'e', 0, 'B', 0, 'E', 0, 0 };
	static const ut8 s_utf32le[] = { 'U', 0, 0, 0, '3', 0, 0, 0, '2', 0, 0, 0, 'L', 0, 0, 0, 'E', 0, 0, 0, 0, 0, 0, 0 };
	static const ut8 s_utf32be[] = { 0, 0, 0, 'U', 0, 0, 0, '3', 0, 0, 0, '2', 0, 0, 0, 'B', 0, 0, 0, 'E', 0, 0, 0, 0 };
	static const ut8 s_binary[] = { 0xff, 0x01, 0xfe, 0x02, 0x80, 0x81, 0x82, 0x83, 0x10, 0x00, 0x7f, 0xaa };
	static const ut8 s_later[] = "\xff\x01\x02\x03later_only_str";
	static const ut8 s_off1[] = "\xffoffset1_only_str";
	ut8 ptr_buf[8] = { 0 };
	rz_write_le64(ptr_buf, 0x100);

	rz_io_write_at(core->io, 0x100, s_ascii, sizeof(s_ascii));
	rz_io_write_at(core->io, 0x120, s_utf8, sizeof(s_utf8));
	rz_io_write_at(core->io, 0x140, s_utf16le, sizeof(s_utf16le));
	rz_io_write_at(core->io, 0x160, s_utf16be, sizeof(s_utf16be));
	rz_io_write_at(core->io, 0x180, s_utf32le, sizeof(s_utf32le));
	rz_io_write_at(core->io, 0x1c0, s_utf32be, sizeof(s_utf32be));
	rz_io_write_at(core->io, 0x200, s_binary, sizeof(s_binary));
	rz_io_write_at(core->io, 0x240, s_later, sizeof(s_later));
	rz_io_write_at(core->io, 0x280, s_off1, sizeof(s_off1));
	rz_io_write_at(core->io, 0x2c0, ptr_buf, sizeof(ptr_buf));

	// Code referencing ASCII, UTF-8, UTF-16LE, UTF-32LE, binary, offset>0, and pointer-to-string
	write_x86_64_lea_rax(core, 0x00, 0x100);
	write_x86_64_lea_rax(core, 0x07, 0x120);
	write_x86_64_lea_rax(core, 0x0e, 0x140);
	write_x86_64_lea_rax(core, 0x15, 0x180);
	write_x86_64_lea_rax(core, 0x1c, 0x200);
	write_x86_64_lea_rax(core, 0x23, 0x240);
	write_x86_64_lea_rax(core, 0x2a, 0x280);
	write_x86_64_lea_rax(core, 0x31, 0x2c0);
	ut8 ret_op = 0xc3;
	rz_io_write_at(core->io, 0x38, &ret_op, 1);

	rz_core_analysis_esil(core, 0x00, 0x39, NULL);

	ut64 msize = 0;
	RzAnalysisMetaItem *m = rz_meta_get_at(core->analysis, 0x100, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "ASCII string detected");
	mu_assert_streq(m->str, "hello_ascii", "ASCII string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_8BIT, "ASCII encoding");

	m = rz_meta_get_at(core->analysis, 0x120, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "UTF-8 string detected");
	mu_assert_streq(m->str, "caf\xc3\xa9_utf8", "UTF-8 string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_UTF8, "UTF-8 encoding");

	m = rz_meta_get_at(core->analysis, 0x140, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "UTF-16LE string detected");
	mu_assert_streq(m->str, "WideLE", "UTF-16LE string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_UTF16LE, "UTF-16LE encoding");

	m = rz_meta_get_at(core->analysis, 0x180, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "UTF-32LE string detected");
	mu_assert_streq(m->str, "U32LE", "UTF-32LE string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_UTF32LE, "UTF-32LE encoding");

	m = rz_meta_get_at(core->analysis, 0x200, RZ_META_TYPE_STRING, &msize);
	mu_assert_null(m, "binary non-string data rejected");

	m = rz_meta_get_at(core->analysis, 0x240, RZ_META_TYPE_STRING, &msize);
	mu_assert_null(m, "string at offset +4 does not match offset 0");

	m = rz_meta_get_at(core->analysis, 0x280, RZ_META_TYPE_STRING, &msize);
	mu_assert_null(m, "string at offset +1 does not match offset 0");

	m = rz_meta_get_at(core->analysis, 0x2c0, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "pointer-to-string indirection detected");
	mu_assert_streq(m->str, "hello_ascii", "pointer-to-string content");

	// UTF-16BE via explicit encoding setting
	write_x86_64_lea_rax(core, 0x40, 0x160);
	rz_io_write_at(core->io, 0x47, &ret_op, 1);
	rz_config_set(core->config, "str.encoding", "utf16be");
	rz_core_analysis_esil(core, 0x40, 0x08, NULL);
	m = rz_meta_get_at(core->analysis, 0x160, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "UTF-16BE string detected");
	mu_assert_streq(m->str, "WideBE", "UTF-16BE string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_UTF16BE, "UTF-16BE encoding");

	// UTF-32BE via explicit encoding setting
	write_x86_64_lea_rax(core, 0x50, 0x1c0);
	rz_io_write_at(core->io, 0x57, &ret_op, 1);
	rz_config_set(core->config, "str.encoding", "utf32be");
	rz_core_analysis_esil(core, 0x50, 0x08, NULL);
	m = rz_meta_get_at(core->analysis, 0x1c0, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "UTF-32BE string detected");
	mu_assert_streq(m->str, "U32BE", "UTF-32BE string content");
	mu_assert_eq(m->subtype, RZ_STRING_ENC_UTF32BE, "UTF-32BE encoding");

	rz_core_free(core);
	mu_end;
}

bool test_core_analysis_esil_multi_bb_and_switch(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);

	RzCoreFile *f = rz_core_file_open(core, "malloc://0x300", RZ_PERM_RWX, 0);
	mu_assert_notnull(f, "open malloc buffer");
	rz_config_set_b(core->config, "bin.strings", false);
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load bin");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.strings", true);

	ut8 nops[0x80];
	memset(nops, 0x90, sizeof(nops));
	rz_io_write_at(core->io, 0x00, nops, sizeof(nops));

	// Function 1: diamond + loop back-edge to entry BB
	//   BB0 (0x00, 0x08): jump -> BB2 (0x20), fail -> BB1 (0x10)
	//   BB1 (0x10, 0x08): jump -> BB3 (0x30), fail -> UT64_MAX
	//   BB2 (0x20, 0x08): jump -> BB0 (0x00, back-edge), fail -> UT64_MAX
	//   BB3 (0x30, 0x08): jump -> UT64_MAX, fail -> UT64_MAX
	rz_io_write_at(core->io, 0x100, (const ut8 *)"bb0_str", 8);
	rz_io_write_at(core->io, 0x120, (const ut8 *)"bb1_str", 8);
	rz_io_write_at(core->io, 0x140, (const ut8 *)"bb2_str", 8);
	rz_io_write_at(core->io, 0x160, (const ut8 *)"bb3_str", 8);
	write_x86_64_lea_rax(core, 0x00, 0x100);
	write_x86_64_lea_rax(core, 0x10, 0x120);
	write_x86_64_lea_rax(core, 0x20, 0x140);
	write_x86_64_lea_rax(core, 0x30, 0x160);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_multi_bb", 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create multi-bb function");
	RzAnalysisBlock *bb0 = rz_analysis_create_block(core->analysis, 0x00, 0x08);
	RzAnalysisBlock *bb1 = rz_analysis_create_block(core->analysis, 0x10, 0x08);
	RzAnalysisBlock *bb2 = rz_analysis_create_block(core->analysis, 0x20, 0x08);
	RzAnalysisBlock *bb3 = rz_analysis_create_block(core->analysis, 0x30, 0x08);
	mu_assert_true(bb0 && bb1 && bb2 && bb3, "create blocks");
	bb0->jump = 0x20;
	bb0->fail = 0x10;
	bb1->jump = 0x30;
	bb2->jump = 0x00;
	rz_analysis_function_add_block(fcn, bb0);
	rz_analysis_function_add_block(fcn, bb1);
	rz_analysis_function_add_block(fcn, bb2);
	rz_analysis_function_add_block(fcn, bb3);
	rz_analysis_block_unref(bb0);
	rz_analysis_block_unref(bb1);
	rz_analysis_block_unref(bb2);
	rz_analysis_block_unref(bb3);

	rz_core_analysis_esil(core, 0x00, 0x38, fcn);

	ut64 msize = 0;
	RzAnalysisMetaItem *m = rz_meta_get_at(core->analysis, 0x100, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "bb0 visited");
	mu_assert_streq(m->str, "bb0_str", "bb0 string");
	m = rz_meta_get_at(core->analysis, 0x120, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "bb1 fail branch visited after backtrack");
	mu_assert_streq(m->str, "bb1_str", "bb1 string");
	m = rz_meta_get_at(core->analysis, 0x140, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "bb2 jump branch visited");
	mu_assert_streq(m->str, "bb2_str", "bb2 string");
	m = rz_meta_get_at(core->analysis, 0x160, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "bb3 merge block visited");
	mu_assert_streq(m->str, "bb3_str", "bb3 string");

	// Function 2: switch-table traversal across 3 cases
	rz_io_write_at(core->io, 0x180, (const ut8 *)"case0_str", 10);
	rz_io_write_at(core->io, 0x1a0, (const ut8 *)"case1_str", 10);
	rz_io_write_at(core->io, 0x1c0, (const ut8 *)"case2_str", 10);
	write_x86_64_lea_rax(core, 0x50, 0x180);
	write_x86_64_lea_rax(core, 0x60, 0x1a0);
	write_x86_64_lea_rax(core, 0x70, 0x1c0);

	RzAnalysisFunction *fcn_sw = rz_analysis_create_function(core->analysis, "fcn_switch", 0x40, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn_sw, "create switch function");
	RzAnalysisBlock *sw_head = rz_analysis_create_block(core->analysis, 0x40, 0x08);
	RzAnalysisBlock *sw_c0 = rz_analysis_create_block(core->analysis, 0x50, 0x08);
	RzAnalysisBlock *sw_c1 = rz_analysis_create_block(core->analysis, 0x60, 0x08);
	RzAnalysisBlock *sw_c2 = rz_analysis_create_block(core->analysis, 0x70, 0x08);
	mu_assert_true(sw_head && sw_c0 && sw_c1 && sw_c2, "create switch blocks");
	sw_head->switch_op = rz_analysis_switch_op_new(0x40, 0, 2, 0x50);
	mu_assert_notnull(sw_head->switch_op, "create switch_op");
	mu_assert_notnull(rz_analysis_switch_op_add_case(sw_head->switch_op, 0x40, 0, 0x50), "add case 0");
	mu_assert_notnull(rz_analysis_switch_op_add_case(sw_head->switch_op, 0x40, 1, 0x60), "add case 1");
	mu_assert_notnull(rz_analysis_switch_op_add_case(sw_head->switch_op, 0x40, 2, 0x70), "add case 2");
	rz_analysis_function_add_block(fcn_sw, sw_head);
	rz_analysis_function_add_block(fcn_sw, sw_c0);
	rz_analysis_function_add_block(fcn_sw, sw_c1);
	rz_analysis_function_add_block(fcn_sw, sw_c2);
	rz_analysis_block_unref(sw_head);
	rz_analysis_block_unref(sw_c0);
	rz_analysis_block_unref(sw_c1);
	rz_analysis_block_unref(sw_c2);

	rz_core_analysis_esil(core, 0x40, 0x38, fcn_sw);

	m = rz_meta_get_at(core->analysis, 0x180, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "switch case 0 visited");
	mu_assert_streq(m->str, "case0_str", "case 0 string");
	m = rz_meta_get_at(core->analysis, 0x1a0, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "switch case 1 visited");
	mu_assert_streq(m->str, "case1_str", "case 1 string");
	m = rz_meta_get_at(core->analysis, 0x1c0, RZ_META_TYPE_STRING, &msize);
	mu_assert_notnull(m, "switch case 2 visited");
	mu_assert_streq(m->str, "case2_str", "case 2 string");

	// Early-exit break path (block jumps beyond mapped buffer -> iter_ctx_fini frees HtUP/lists without leak)
	RzAnalysisFunction *fcn_early = rz_analysis_create_function(core->analysis, "fcn_early_exit", 0x80, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn_early, "create early-exit function");
	RzAnalysisBlock *e0 = rz_analysis_create_block(core->analysis, 0x80, 0x08);
	RzAnalysisBlock *e1 = rz_analysis_create_block(core->analysis, 0x400, 0x08);
	mu_assert_true(e0 && e1, "create early-exit blocks");
	e0->jump = 0x400;
	rz_analysis_function_add_block(fcn_early, e0);
	rz_analysis_function_add_block(fcn_early, e1);
	rz_analysis_block_unref(e0);
	rz_analysis_block_unref(e1);
	rz_core_analysis_esil(core, 0x80, 0x388, fcn_early);

	rz_core_free(core);
	mu_end;
}

bool test_golang_symbol_bind_local_and_skip_buildid(void) {
	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x2000;
	const size_t total = 0x3000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc synthetic go image");
		return false;
	}

	// Code bytes: dummy bytes for go:buildid (text_va + 0) and go.buildid (text_va + 0x08),
	// ret (0xc3) for main.main at text_va + 0x10.
	mem[text_va + 0] = 0x67;
	mem[text_va + 1] = 0x6f;
	mem[text_va + 0x08] = 0x67;
	mem[text_va + 0x09] = 0x6f;
	mem[text_va + 0x10] = 0xc3;

	// Go 1.20+ 64-bit LE pclntab with 3 entries: go:buildid, go.buildid, and main.main.
	const ut64 fnname_off = 0x80;
	const ut64 functab_off = 0x100;
	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1; // quantum
	mem[pcln_va + 7] = 8; // ptrsize
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 3); // nfunc
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 0); // nfiles
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va); // textStart
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, fnname_off + 0x40);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, fnname_off + 0x40);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, fnname_off + 0x40);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);

	const char *n0 = "go:buildid";
	const char *n1 = "go.buildid";
	const char *n2 = "main.main";
	memcpy(mem + pcln_va + fnname_off, n0, strlen(n0) + 1);
	ut32 n1_rel = (ut32)(strlen(n0) + 1);
	memcpy(mem + pcln_va + fnname_off + n1_rel, n1, strlen(n1) + 1);
	ut32 n2_rel = n1_rel + (ut32)(strlen(n1) + 1);
	memcpy(mem + pcln_va + fnname_off + n2_rel, n2, strlen(n2) + 1);

	const ut32 f0_off = 0x40;
	const ut32 f1_off = 0x60;
	const ut32 f2_off = 0x80;
	rz_write_le32(mem + pcln_va + functab_off + 0, 0x0); // go:buildid entryOff
	rz_write_le32(mem + pcln_va + functab_off + 4, f0_off);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x08); // go.buildid entryOff
	rz_write_le32(mem + pcln_va + functab_off + 12, f1_off);
	rz_write_le32(mem + pcln_va + functab_off + 16, 0x10); // main.main entryOff
	rz_write_le32(mem + pcln_va + functab_off + 20, f2_off);
	rz_write_le32(mem + pcln_va + functab_off + 24, 0x20); // sentinel

	rz_write_le32(mem + pcln_va + functab_off + f0_off + 0, 0x0);
	rz_write_le32(mem + pcln_va + functab_off + f0_off + 4, 0);
	rz_write_le32(mem + pcln_va + functab_off + f1_off + 0, 0x08);
	rz_write_le32(mem + pcln_va + functab_off + f1_off + 4, n1_rel);
	rz_write_le32(mem + pcln_va + functab_off + f2_off + 0, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + f2_off + 4, n2_rel);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x3000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x3000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_bind";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}

	RzBinSection *stext = rz_bin_section_new(".text");
	stext->vaddr = text_va;
	stext->vsize = 0x100;
	stext->paddr = text_va;
	stext->size = 0x100;
	stext->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, stext);

	RzBinSection *spcln = rz_bin_section_new(".gopclntab");
	spcln->vaddr = pcln_va;
	spcln->vsize = 0x200;
	spcln->paddr = pcln_va;
	spcln->size = 0x200;
	spcln->perm = RZ_PERM_R;
	rz_pvector_push(bf->o->sections, spcln);

	// Pre-existing real DLL export must stay GLOBAL.
	RzBinSymbol *exp = rz_bin_symbol_new("Start", text_va + 0x10, text_va + 0x10);
	exp->bind = RZ_BIN_BIND_GLOBAL_STR;
	exp->type = RZ_BIN_TYPE_FUNC_STR;
	rz_pvector_push(bf->o->symbols, exp);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", true);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go functions");

	bool saw_main = false;
	bool saw_buildid = false;
	bool saw_dot_buildid = false;
	ut32 export_count = 0;
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		RzBinSymbol *sym = *it;
		if (rz_core_sym_is_export(sym)) {
			export_count++;
		}
		if (RZ_STR_EQ(sym->name, "main.main")) {
			saw_main = true;
			mu_assert_streq(sym->bind, RZ_BIN_BIND_LOCAL_STR, "main.main must be LOCAL");
			mu_assert_streq(sym->type, RZ_BIN_TYPE_FUNC_STR, "main.main must be FUNC");
		} else if (RZ_STR_EQ(sym->name, "go:buildid")) {
			saw_buildid = true;
			mu_assert_streq(sym->bind, RZ_BIN_BIND_LOCAL_STR, "go:buildid must be LOCAL");
			mu_assert_streq(sym->type, RZ_BIN_TYPE_OBJECT_STR, "go:buildid must be OBJECT");
		} else if (RZ_STR_EQ(sym->name, "go.buildid")) {
			saw_dot_buildid = true;
			mu_assert_streq(sym->bind, RZ_BIN_BIND_LOCAL_STR, "go.buildid must be LOCAL");
			mu_assert_streq(sym->type, RZ_BIN_TYPE_OBJECT_STR, "go.buildid must be OBJECT");
		}
	}
	mu_assert_true(saw_main, "main.main recovered");
	mu_assert_true(saw_buildid, "go:buildid recovered");
	mu_assert_true(saw_dot_buildid, "go.buildid recovered");
	mu_assert_eq(export_count, 1, "only real DLL export counted as export");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, text_va), "go:buildid must not create a function");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, text_va + 0x08), "go.buildid must not create a function");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, text_va + 0x10), "main.main function created");

	rz_core_free(core);
	mu_end;
}

static size_t write_go_abi_name_varint(ut8 *buf, ut8 flags, const char *s) {
	size_t slen = strlen(s);
	buf[0] = flags;
	buf[1] = (ut8)slen;
	memcpy(buf + 2, s, slen);
	return 2 + slen;
}

static void add_mock_section(RzBinObject *obj, const char *name, ut64 vaddr, ut64 size, ut32 perm) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return;
	}
	sec->name = rz_str_dup(name);
	sec->vaddr = vaddr;
	sec->paddr = vaddr;
	sec->vsize = size;
	sec->size = size;
	sec->perm = perm;
	rz_pvector_push(obj->sections, sec);
}

static bool test_golang_rtti_seq_127_layout(void) {
	// Synthetic Go 1.27+ 64-bit LE image with sequential typedesclen + itaboffset/itabsize,
	// UncommonType methods, itab classes/vtables/xrefs, and typed nested/pointer struct fields.
	const ut32 total = 0x6000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1200;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	// pcHeader (GO_1_20 LE, quantum=1, ptrsize=8, nfunc=1)
	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1); // nfunctab
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1); // nfiletab
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va); // textStart
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);

	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	// functab[0]: entryoff=0, funcoff=0x20; _func at functab+0x20: entryoff=0, nameoff=0
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	// Types block at 0x2000..0x3500
	const ut64 types_va = 0x2000;
	const ut64 names_off = 0xc00;
	ut64 ncur = names_off;

	const ut64 n_bool = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "bool");
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_str = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "string");
	const ut64 n_pu32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*uint32");
	const ut64 n_arr = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "[4]uint32");
	const ut64 n_inner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Inner");
	const ut64 n_pinner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Inner");
	const ut64 n_emb = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Embedded");
	const ut64 n_anon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "struct { X uint32 }");
	const ut64 n_panon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*struct { X uint32 }");
	const ut64 n_pcfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Config");
	const ut64 n_cfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Config");
	const ut64 n_pre = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.PreExisting");
	const ut64 n_state = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.TunnelState");
	const ut64 n_hmap = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Headers");
	const ut64 n_runner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Runner");
	const ut64 n_f_active = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Active");
	const ut64 n_f_count = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Count");
	const ut64 n_f_tag = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Tag");
	const ut64 n_f_name = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Name");
	const ut64 n_f_blank = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x00, "_");
	const ut64 n_f_inner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Inner");
	const ut64 n_f_emb = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Embedded");
	const ut64 n_f_next = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Next");
	const ut64 n_f_anon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Anon");
	const ut64 n_f_anonp = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "AnonPtr");
	const ut64 n_f_val = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Val");
	const ut64 n_m_init = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Init");
	const ut64 n_m_run = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Run");
	const ut64 n_m_stop = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Stop");
	const ut64 n_m_dead = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Dead");
	const ut64 n_m_string = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "String");
	const ut64 n_m_lookup = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Lookup");

	// Sequential type descriptors starting at types_va + 8
	ut64 td = types_va + 8;

	// 1) bool (48 bytes)
	const ut64 td_bool = td;
	rz_write_le64(mem + td + 0, 1);
	mem[td + 20] = 0x04; // TFlagNamed
	mem[td + 23] = 1; // KindBool
	rz_write_le32(mem + td + 40, (ut32)n_bool);
	td += 48;

	// 2) uint32 (48 bytes)
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	// 3) string (48 bytes)
	const ut64 td_str = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 24; // KindString
	rz_write_le32(mem + td + 40, (ut32)n_str);
	td += 48;

	// 4) *uint32 (56 bytes)
	const ut64 td_pu32 = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22; // KindPointer
	rz_write_le32(mem + td + 40, (ut32)n_pu32);
	rz_write_le64(mem + td + 48, td_u32);
	td += 56;

	// 5) [4]uint32 (72 bytes)
	const ut64 td_arr = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 23] = 17; // KindArray
	rz_write_le32(mem + td + 40, (ut32)n_arr);
	rz_write_le64(mem + td + 48, td_u32);
	rz_write_le64(mem + td + 64, 4);
	td += 72;

	// 6) main.Inner struct (80 + 1*24 = 104 bytes)
	const ut64 td_inner = td;
	const ut64 inner_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04; // TFlagNamed
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_inner);
	rz_write_le64(mem + td + 56, inner_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + inner_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + inner_fields + 8, td_u32);
	rz_write_le64(mem + inner_fields + 16, 0);
	td += 80 + 24;

	// 7) *main.Inner PtrType (56 bytes)
	const ut64 td_pinner = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22; // KindPointer
	rz_write_le32(mem + td + 40, (ut32)n_pinner);
	rz_write_le64(mem + td + 48, td_inner);
	td += 56;

	// 8) main.Embedded struct (80 + 1*24 = 104 bytes)
	const ut64 td_emb = td;
	const ut64 emb_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_emb);
	rz_write_le64(mem + td + 56, emb_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + emb_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + emb_fields + 8, td_u32);
	rz_write_le64(mem + emb_fields + 16, 0);
	td += 80 + 24;

	// 9) Unnamed anonymous struct { X uint32 } (80 + 1*24 = 104 bytes)
	const ut64 td_anon = td;
	const ut64 anon_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x00; // NOT named
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_anon);
	rz_write_le64(mem + td + 56, anon_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + anon_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + anon_fields + 8, td_u32);
	rz_write_le64(mem + anon_fields + 16, 0);
	td += 80 + 24;

	// 10) *struct { X uint32 } (56 bytes)
	const ut64 td_panon = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22;
	rz_write_le32(mem + td + 40, (ut32)n_panon);
	rz_write_le64(mem + td + 48, td_anon);
	td += 56;

	// 11) *main.Config PtrType (56 bytes, forward-populated Elem after td_cfg is placed)
	const ut64 td_pcfg = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22;
	rz_write_le32(mem + td + 40, (ut32)n_pcfg);
	td += 56;

	// 12) main.Config struct WITH UncommonType (80 + 16 + 10*24 + 4*16 = 400 bytes)
	const ut64 td_cfg = td;
	rz_write_le64(mem + td_pcfg + 48, td_cfg); // wire self-referential *main.Config
	const ut64 cfg_uoff = td + 80;
	const ut64 cfg_fields = td + 96;
	const ut64 cfg_methods = cfg_fields + 10 * 24;
	rz_write_le64(mem + td + 0, 96); // Size
	mem[td + 20] = 0x04 | 0x02 | 0x01; // TFlagNamed | TFlagExtraStar | TFlagUncommon
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_cfg);
	rz_write_le64(mem + td + 56, cfg_fields);
	rz_write_le64(mem + td + 64, 10);
	rz_write_le64(mem + td + 72, 10);
	// UncommonType at td + 80: mcount=4, xcount=4, moff=cfg_methods - cfg_uoff
	rz_write_le16(mem + cfg_uoff + 4, 4);
	rz_write_le16(mem + cfg_uoff + 6, 4);
	rz_write_le32(mem + cfg_uoff + 8, (ut32)(cfg_methods - cfg_uoff));
	const ut64 fnames[10] = { n_f_active, n_f_count, n_f_tag, n_f_name, n_f_blank,
		n_f_inner, n_f_emb, n_f_next, n_f_anon, n_f_anonp };
	const ut64 ftyps[10] = { td_bool, td_pu32, td_arr, td_str, td_u32,
		td_pinner, td_emb, td_pcfg, td_anon, td_panon };
	const ut64 foffs[10] = { 0, 8, 16, 32, 48, 56, 64, 72, 80, 88 };
	for (ut32 i = 0; i < 10; i++) {
		rz_write_le64(mem + cfg_fields + i * 24 + 0, types_va + fnames[i]);
		rz_write_le64(mem + cfg_fields + i * 24 + 8, ftyps[i]);
		rz_write_le64(mem + cfg_fields + i * 24 + 16, foffs[i]);
	}
	// Method 0: Init (Tfn = 0x20 -> text_va + 0x20)
	rz_write_le32(mem + cfg_methods + 0 * 16 + 0, (ut32)n_m_init);
	rz_write_le32(mem + cfg_methods + 0 * 16 + 8, 0xffffffffU);
	rz_write_le32(mem + cfg_methods + 0 * 16 + 12, 0x20);
	// Method 1: Run (Tfn = 0x40 -> text_va + 0x40, also in itab Fun[0])
	rz_write_le32(mem + cfg_methods + 1 * 16 + 0, (ut32)n_m_run);
	rz_write_le32(mem + cfg_methods + 1 * 16 + 8, 0x40);
	rz_write_le32(mem + cfg_methods + 1 * 16 + 12, 0x40);
	// Method 2: Stop (Tfn = -1, Ifn = 0x60 -> fallback to Ifn)
	rz_write_le32(mem + cfg_methods + 2 * 16 + 0, (ut32)n_m_stop);
	rz_write_le32(mem + cfg_methods + 2 * 16 + 8, 0x60);
	rz_write_le32(mem + cfg_methods + 2 * 16 + 12, 0xffffffffU);
	// Method 3: Dead (Tfn = -1, Ifn = -1 -> must be skipped)
	rz_write_le32(mem + cfg_methods + 3 * 16 + 0, (ut32)n_m_dead);
	rz_write_le32(mem + cfg_methods + 3 * 16 + 8, 0xffffffffU);
	rz_write_le32(mem + cfg_methods + 3 * 16 + 12, 0xffffffffU);
	td += 80 + 16 + 10 * 24 + 4 * 16;

	// 13) main.PreExisting struct (80 + 1*24 = 104 bytes) — must not overwrite existing typedb entry
	const ut64 pre_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_pre);
	rz_write_le64(mem + td + 56, pre_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + pre_fields + 0, types_va + n_f_active);
	rz_write_le64(mem + pre_fields + 8, td_u32);
	rz_write_le64(mem + pre_fields + 16, 0);
	td += 80 + 24;

	// 14) Named basic type main.TunnelState (int) with UncommonType (48 + 16 + 1*16 = 80 bytes)
	const ut64 td_state = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 20] = 0x04 | 0x01; // TFlagNamed | TFlagUncommon
	mem[td + 23] = 2; // KindInt
	rz_write_le32(mem + td + 40, (ut32)n_state);
	rz_write_le16(mem + td + 48 + 4, 1); // mcount
	rz_write_le16(mem + td + 48 + 6, 1); // xcount
	rz_write_le32(mem + td + 48 + 8, 16); // moff
	rz_write_le32(mem + td + 64 + 0, (ut32)n_m_string);
	rz_write_le32(mem + td + 64 + 8, 0xffffffffU);
	rz_write_le32(mem + td + 64 + 12, 0x80);
	td += 48 + 16 + 16;

	// 15) Named Go 1.27+ MapType main.Headers with UncommonType (136 + 16 + 1*16 = 168 bytes)
	const ut64 td_hmap = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 20] = 0x04 | 0x01; // TFlagNamed | TFlagUncommon
	mem[td + 23] = 21; // KindMap
	rz_write_le32(mem + td + 40, (ut32)n_hmap);
	rz_write_le64(mem + td + 48, td_str); // Key
	rz_write_le64(mem + td + 56, td_str); // Elem
	rz_write_le16(mem + td + 136 + 4, 1); // mcount
	rz_write_le16(mem + td + 136 + 6, 1); // xcount
	rz_write_le32(mem + td + 136 + 8, 16); // moff
	rz_write_le32(mem + td + 152 + 0, (ut32)n_m_lookup);
	rz_write_le32(mem + td + 152 + 8, 0xffffffffU);
	rz_write_le32(mem + td + 152 + 12, 0xa0);
	td += 136 + 16 + 16;

	// 16) main.Runner interface with 2 Imethods: Run, Stop (80 + 2*8 = 96 bytes)
	const ut64 td_runner = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 20; // KindInterface
	rz_write_le32(mem + td + 40, (ut32)n_runner);
	rz_write_le64(mem + td + 56, td + 80);
	rz_write_le64(mem + td + 64, 2);
	rz_write_le64(mem + td + 72, 2);
	rz_write_le32(mem + td + 80 + 0, (ut32)n_m_run);
	rz_write_le32(mem + td + 80 + 8, (ut32)n_m_stop);
	td += 80 + 16;

	const ut64 typedesclen = td - types_va;
	const ut64 itaboffset = 0x1000;
	const ut64 itabsize = 40; // 32 + (2 - 1) * 8
	const ut64 etypes_va = types_va + itaboffset + itabsize;

	// Sequential ITab at types_va + itaboffset: main.Config implements main.Runner
	const ut64 itab_va = types_va + itaboffset;
	rz_write_le64(mem + itab_va + 0, td_runner);
	rz_write_le64(mem + itab_va + 8, td_cfg);
	rz_write_le64(mem + itab_va + 24, text_va + 0x40); // Fun[0] -> Run
	rz_write_le64(mem + itab_va + 32, text_va + 0x60); // Fun[1] -> Stop

	// moduledata in writable .noptrdata at 0x4000
	const ut64 md_va = 0x4000;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2); // nfunc + 1
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 22 * 8, text_va); // text
	rz_write_le64(mem + md_va + 23 * 8, text_va + 0x100); // etext
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, itaboffset);
	rz_write_le64(mem + md_va + 41 * 8, itabsize);
	rz_write_le64(mem + md_va + 42 * 8, types_va); // rodata
	rz_write_le64(mem + md_va + 46 * 8, 1); // textsectmap.len
	rz_write_le64(mem + md_va + 47 * 8, 1); // textsectmap.cap

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x6000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x6000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_127";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1500, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	// Pre-populate main.PreExisting with 0 members to verify RTTI does not overwrite it.
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *pre = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(pre, "pre base type");
	pre->name = rz_str_dup("main.PreExisting");
	pre->size = 64;
	mu_assert_true(rz_type_db_save_base_type(typedb, pre), "save pre base type");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go 1.27 functions + rtti");

	RzFlagItem *f_cfg = rz_flag_get(core->flags, "go.type.main.Config");
	mu_assert_notnull(f_cfg, "go.type.main.Config flag");
	mu_assert_eq(f_cfg->offset, td_cfg, "go.type.main.Config addr");

	RzFlagItem *f_runner = rz_flag_get(core->flags, "go.type.main.Runner");
	mu_assert_notnull(f_runner, "go.type.main.Runner flag");
	mu_assert_eq(f_runner->offset, td_runner, "go.type.main.Runner addr");

	RzFlagItem *f_state = rz_flag_get(core->flags, "go.type.main.TunnelState");
	mu_assert_notnull(f_state, "go.type.main.TunnelState flag");
	mu_assert_eq(f_state->offset, td_state, "go.type.main.TunnelState addr");

	RzFlagItem *f_hmap = rz_flag_get(core->flags, "go.type.main.Headers");
	mu_assert_notnull(f_hmap, "go.type.main.Headers flag");
	mu_assert_eq(f_hmap->offset, td_hmap, "go.type.main.Headers addr");

	RzFlagItem *f_itab = rz_flag_get(core->flags, "go.itab.main.Config.main.Runner");
	mu_assert_notnull(f_itab, "go.itab.main.Config.main.Runner flag");
	mu_assert_eq(f_itab->offset, itab_va, "go.itab addr");

	// Verify typed nested & pointer-to-struct members (including self-referential *main.Config).
	RzBaseType *cfg_bt = rz_type_db_get_struct(typedb, "main.Config");
	mu_assert_notnull(cfg_bt, "main.Config struct registered");
	mu_assert_eq(cfg_bt->size, 96 * 8, "main.Config bit size");
	mu_assert_eq(rz_vector_len(&cfg_bt->struct_data.members), 10, "main.Config member count");
	RzTypeStructMember *m0 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 0);
	RzTypeStructMember *m1 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 1);
	RzTypeStructMember *m2 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 2);
	RzTypeStructMember *m3 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 3);
	RzTypeStructMember *m4 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 4);
	RzTypeStructMember *m5 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 5);
	RzTypeStructMember *m6 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 6);
	RzTypeStructMember *m7 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 7);
	RzTypeStructMember *m8 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 8);
	RzTypeStructMember *m9 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 9);
	mu_assert_streq(m0->name, "Active", "m0 name");
	mu_assert_eq(m0->offset, 0, "m0 offset");
	mu_assert_streq(m1->name, "Count", "m1 name");
	mu_assert_eq(m1->offset, 8, "m1 offset");
	mu_assert_eq(m1->type->kind, RZ_TYPE_KIND_POINTER, "m1 is pointer");
	mu_assert_streq(m2->name, "Tag", "m2 name");
	mu_assert_eq(m2->offset, 16, "m2 offset");
	mu_assert_eq(m2->type->kind, RZ_TYPE_KIND_ARRAY, "m2 is array");
	mu_assert_eq(m2->type->array.count, 4, "m2 array count");
	mu_assert_streq(m3->name, "Name", "m3 name");
	mu_assert_eq(m3->offset, 32, "m3 offset");
	mu_assert_streq(m4->name, "field_4", "blank field renamed to field_4");
	mu_assert_eq(m4->offset, 48, "m4 offset");

	// *main.Inner -> RZ_TYPE_KIND_POINTER -> RZ_TYPE_IDENTIFIER_KIND_STRUCT("main.Inner")
	mu_assert_streq(m5->name, "Inner", "m5 name");
	mu_assert_eq(m5->type->kind, RZ_TYPE_KIND_POINTER, "m5 is pointer");
	mu_assert_eq(m5->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m5 inner is identifier");
	mu_assert_eq(m5->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m5 inner is struct");
	char *m5_str = rz_type_as_string(typedb, m5->type);
	mu_assert_streq(m5_str, "struct main.Inner *", "m5 renders as struct main.Inner *");
	free(m5_str);

	// main.Embedded -> RZ_TYPE_KIND_IDENTIFIER(RZ_TYPE_IDENTIFIER_KIND_STRUCT, "main.Embedded")
	mu_assert_streq(m6->name, "Embedded", "m6 name");
	mu_assert_eq(m6->type->kind, RZ_TYPE_KIND_IDENTIFIER, "m6 is identifier");
	mu_assert_eq(m6->type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m6 is struct");
	char *m6_str = rz_type_as_string(typedb, m6->type);
	mu_assert_streq(m6_str, "struct main.Embedded", "m6 renders as struct main.Embedded");
	free(m6_str);

	// Self-referential *main.Config -> struct main.Config * without cycle/crash
	mu_assert_streq(m7->name, "Next", "m7 name");
	mu_assert_eq(m7->type->kind, RZ_TYPE_KIND_POINTER, "m7 is pointer");
	mu_assert_eq(m7->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m7 inner is identifier");
	mu_assert_eq(m7->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m7 inner is struct");
	char *m7_str = rz_type_as_string(typedb, m7->type);
	mu_assert_streq(m7_str, "struct main.Config *", "m7 renders as struct main.Config *");
	free(m7_str);

	// Anonymous embedded struct falls back to uint8_t[4]; anonymous *struct falls back to void *
	mu_assert_streq(m8->name, "Anon", "m8 name");
	mu_assert_eq(m8->type->kind, RZ_TYPE_KIND_ARRAY, "m8 anonymous struct fallback is array");
	mu_assert_streq(m9->name, "AnonPtr", "m9 name");
	mu_assert_eq(m9->type->kind, RZ_TYPE_KIND_POINTER, "m9 anonymous ptr fallback is pointer");
	mu_assert_eq(m9->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m9 inner is identifier");
	mu_assert_streq(m9->type->pointer.type->identifier.name, "void", "m9 anonymous ptr fallback is void *");

	// Verify C declaration and pf format rendering on main.Config without cycle or crash.
	char *tsc_out = rz_type_db_base_type_as_pretty_string(typedb, cfg_bt,
		RZ_TYPE_PRINT_MULTILINE | RZ_TYPE_PRINT_END_NEWLINE | RZ_TYPE_PRINT_ANONYMOUS, 1);
	mu_assert_notnull(tsc_out, "pretty struct decl output");
	mu_assert_notnull(strstr(tsc_out, "struct main.Inner *"), "decl shows struct main.Inner *");
	mu_assert_notnull(strstr(tsc_out, "struct main.Embedded"), "decl shows struct main.Embedded");
	mu_assert_notnull(strstr(tsc_out, "struct main.Config *"), "decl shows self-ref struct main.Config *");
	free(tsc_out);

	char *fmt_out = rz_type_format(typedb, "main.Config");
	mu_assert_notnull(fmt_out, "rz_type_format main.Config output");
	mu_assert_notnull(strstr(fmt_out, "main.Inner"), "pf format shows main.Inner");
	mu_assert_notnull(strstr(fmt_out, "main.Embedded"), "pf format shows main.Embedded");
	free(fmt_out);

	// Verify Go RTTI classes, interfaces, bases, vtables, UncommonType + itab methods, and xrefs.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Config"), "class main.Config exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Runner"), "interface main.Runner exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.TunnelState"), "basic type class main.TunnelState exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Headers"), "map type class main.Headers exists");

	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "main.Config");
	mu_assert_notnull(bases, "main.Config bases");
	mu_assert_eq(rz_vector_len(bases), 1, "main.Config has 1 interface base");
	RzAnalysisBaseClass *b0 = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(b0->class_name, "main_Runner", "main.Config implements main.Runner");
	mu_assert_eq(b0->offset, 0, "interface base offset 0");
	rz_vector_free(bases);

	RzVector *vtables = rz_analysis_class_vtable_get_all(core->analysis, "main.Config");
	mu_assert_notnull(vtables, "main.Config vtables");
	mu_assert_eq(rz_vector_len(vtables), 1, "main.Config has 1 itab vtable");
	RzAnalysisVTable *vt0 = rz_vector_index_ptr(vtables, 0);
	mu_assert_eq(vt0->addr, itab_va + 24, "itab Fun[] vtable address");
	mu_assert_eq(vt0->size, 16, "itab Fun[] vtable size (2 * 8)");
	rz_vector_free(vtables);

	RzVector *methods = rz_analysis_class_method_get_all(core->analysis, "main.Config");
	mu_assert_notnull(methods, "main.Config methods");
	mu_assert_eq(rz_vector_len(methods), 3, "main.Config has 3 live methods (Dead skipped)");
	bool saw_init = false, saw_run = false, saw_stop = false;
	RzAnalysisMethod *meth;
	rz_vector_foreach (methods, meth) {
		if (!strcmp(meth->real_name, "Init")) {
			saw_init = true;
			mu_assert_eq(meth->addr, text_va + 0x20, "Init addr");
			mu_assert_eq(meth->vtable_offset, -1, "Init non-virtual");
		} else if (!strcmp(meth->real_name, "Run")) {
			saw_run = true;
			mu_assert_eq(meth->addr, text_va + 0x40, "Run addr");
			mu_assert_eq(meth->vtable_offset, 0, "Run vtable slot 0");
			mu_assert_eq(meth->method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "Run virtual");
		} else if (!strcmp(meth->real_name, "Stop")) {
			saw_stop = true;
			mu_assert_eq(meth->addr, text_va + 0x60, "Stop addr");
			mu_assert_eq(meth->vtable_offset, 8, "Stop vtable slot 1");
			mu_assert_eq(meth->method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "Stop virtual");
		}
	}
	rz_vector_free(methods);
	mu_assert_true(saw_init && saw_run && saw_stop, "recovered Init, Run, Stop methods");

	// Verify UncommonType on named basic type (TunnelState) and Go 1.27+ MapType (Headers).
	RzAnalysisMethod state_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.TunnelState", "String", &state_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "TunnelState.String recovered");
	mu_assert_eq(state_m.addr, text_va + 0x80, "TunnelState.String addr");
	rz_analysis_class_method_fini(&state_m);

	RzAnalysisMethod map_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Headers", "Lookup", &map_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Go 1.27 MapType Headers.Lookup recovered");
	mu_assert_eq(map_m.addr, text_va + 0xa0, "Headers.Lookup addr");
	rz_analysis_class_method_fini(&map_m);

	// Verify xrefs from itab Fun[0] and Fun[1] slots to concrete methods.
	RzList *xrefs0 = rz_analysis_xrefs_get_from(core->analysis, itab_va + 24);
	mu_assert_notnull(xrefs0, "itab Fun[0] xref exists");
	RzAnalysisXRef *xr0 = rz_list_first_val(xrefs0);
	mu_assert_notnull(xr0, "xref0 item");
	mu_assert_eq(xr0->to, text_va + 0x40, "Fun[0] xref points to Run");
	mu_assert_eq(xr0->type, RZ_ANALYSIS_XREF_TYPE_DATA, "Fun[0] xref type DATA");
	rz_list_free(xrefs0);

	RzList *xrefs1 = rz_analysis_xrefs_get_from(core->analysis, itab_va + 32);
	mu_assert_notnull(xrefs1, "itab Fun[1] xref exists");
	RzAnalysisXRef *xr1 = rz_list_first_val(xrefs1);
	mu_assert_notnull(xr1, "xref1 item");
	mu_assert_eq(xr1->to, text_va + 0x60, "Fun[1] xref points to Stop");
	rz_list_free(xrefs1);

	RzBaseType *pre_after = rz_type_db_get_struct(typedb, "main.PreExisting");
	mu_assert_notnull(pre_after, "pre-existing struct retained");
	mu_assert_eq(pre_after->size, 64, "pre-existing struct size untouched");
	mu_assert_eq(rz_vector_len(&pre_after->struct_data.members), 0, "pre-existing struct not overwritten");

	// Idempotent second run must not duplicate bases, vtables, or methods.
	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "idempotent second rtti run");
	bases = rz_analysis_class_base_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(bases), 1, "no duplicate base after rerun");
	rz_vector_free(bases);
	vtables = rz_analysis_class_vtable_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(vtables), 1, "no duplicate vtable after rerun");
	rz_vector_free(vtables);
	methods = rz_analysis_class_method_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(methods), 3, "no duplicate methods after rerun");
	rz_vector_free(methods);

	rz_core_free(core);
	mu_end;
}

static bool test_golang_rtti_126_epclntab_bfs_and_bounds(void) {
	// Synthetic Go 1.25/1.26 32-bit LE image with epclntab shift (typelinks at w[45], itablinks at w[48]),
	// BFS discovery of a struct referenced only via PtrType.Elem, and 32-bit itab Fun[0] at +16.
	const ut32 total = 0x4000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x60;
	const ut64 cutab_off = 0x80;
	const ut64 filetab_off = 0x90;
	const ut64 pctab_off = 0xa0;
	const ut64 functab_off = 0xc0;

	// pcHeader (GO_1_20 LE, quantum=1, ptrsize=4, nfunc=1)
	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 4;
	rz_write_le32(mem + pcln_va + 8 + 0 * 4, 1);
	rz_write_le32(mem + pcln_va + 8 + 1 * 4, 1);
	rz_write_le32(mem + pcln_va + 8 + 2 * 4, (ut32)text_va);
	rz_write_le32(mem + pcln_va + 8 + 3 * 4, (ut32)fnname_off);
	rz_write_le32(mem + pcln_va + 8 + 4 * 4, (ut32)cutab_off);
	rz_write_le32(mem + pcln_va + 8 + 5 * 4, (ut32)filetab_off);
	rz_write_le32(mem + pcln_va + 8 + 6 * 4, (ut32)pctab_off);
	rz_write_le32(mem + pcln_va + 8 + 7 * 4, (ut32)functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x10, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x14, 0);

	const ut64 types_va = 0x2000;
	const ut64 etypes_va = 0x2800;
	ut64 ncur = 0x400;
	const ut64 n_i32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "int32");
	const ut64 n_hidden = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Hidden");
	const ut64 n_ptr = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Hidden");
	const ut64 n_runner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Runner");
	const ut64 n_f_id = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "ID");
	const ut64 n_m_exec = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Execute");
	const ut64 n_m_reset = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Reset");

	// 32-bit abi.Type (32 bytes): Size(0), TFlag(12), Kind(15), Str(24)
	const ut64 td_i32 = types_va + 0x20;
	rz_write_le32(mem + td_i32 + 0, 4);
	mem[td_i32 + 12] = 0x04;
	mem[td_i32 + 15] = 5; // KindInt32
	rz_write_le32(mem + td_i32 + 24, (ut32)n_i32);

	// Unlinked struct main.Hidden (only reachable via PtrType.Elem)
	const ut64 td_hidden = types_va + 0x60;
	const ut64 hidden_fields = td_hidden + 48;
	rz_write_le32(mem + td_hidden + 0, 4);
	mem[td_hidden + 12] = 0x04;
	mem[td_hidden + 15] = 25; // KindStruct
	rz_write_le32(mem + td_hidden + 24, (ut32)n_hidden);
	rz_write_le32(mem + td_hidden + 36, (ut32)hidden_fields);
	rz_write_le32(mem + td_hidden + 40, 1);
	rz_write_le32(mem + td_hidden + 44, 1);
	rz_write_le32(mem + hidden_fields + 0, (ut32)(types_va + n_f_id));
	rz_write_le32(mem + hidden_fields + 4, (ut32)td_i32);
	rz_write_le32(mem + hidden_fields + 8, 0);

	// PtrType *main.Hidden (linked in typelinks) WITH UncommonType (36 + 16 + 16)
	const ut64 td_ptr = types_va + 0xc0;
	rz_write_le32(mem + td_ptr + 0, 4);
	mem[td_ptr + 12] = 0x01; // TFlagUncommon on pointer receiver *main.Hidden
	mem[td_ptr + 15] = 22; // KindPointer
	rz_write_le32(mem + td_ptr + 24, (ut32)n_ptr);
	rz_write_le32(mem + td_ptr + 32, (ut32)td_hidden);
	rz_write_le16(mem + td_ptr + 36 + 4, 1); // mcount
	rz_write_le16(mem + td_ptr + 36 + 6, 1); // xcount
	rz_write_le32(mem + td_ptr + 36 + 8, 16); // moff
	rz_write_le32(mem + td_ptr + 52 + 0, (ut32)n_m_reset);
	rz_write_le32(mem + td_ptr + 52 + 8, 0xffffffffU);
	rz_write_le32(mem + td_ptr + 52 + 12, 0x40); // Reset at text_va + 0x40

	// Interface main.Runner with 1 Imethod: Execute (48 + 8)
	const ut64 td_runner = types_va + 0x120;
	rz_write_le32(mem + td_runner + 0, 8);
	mem[td_runner + 12] = 0x04;
	mem[td_runner + 15] = 20; // KindInterface
	rz_write_le32(mem + td_runner + 24, (ut32)n_runner);
	rz_write_le32(mem + td_runner + 36, (ut32)(td_runner + 48));
	rz_write_le32(mem + td_runner + 40, 1);
	rz_write_le32(mem + td_runner + 44, 1);
	rz_write_le32(mem + td_runner + 48 + 0, (ut32)n_m_exec);

	// typelinks ([]int32) at 0x2600 containing ONLY td_ptr
	const ut64 tl_va = 0x2600;
	rz_write_le32(mem + tl_va, (ut32)(td_ptr - types_va));

	// 32-bit Go <= 1.26 itab at 0x2620: Inter(0), Type(4), Hash(8), _[4](12), Fun[0](16)
	const ut64 itab_va = 0x2620;
	rz_write_le32(mem + itab_va + 0, (ut32)td_runner);
	rz_write_le32(mem + itab_va + 4, (ut32)td_hidden);
	rz_write_le32(mem + itab_va + 16, (ut32)(text_va + 0x20)); // Fun[0] -> Execute
	const ut64 il_va = 0x2640;
	rz_write_le32(mem + il_va, (ut32)itab_va);

	// Go 1.25/1.26 moduledata at 0x3000 (w[41]=epclntab, w[42..44]=textsectmap, w[45..47]=typelinks, w[48..50]=itablinks)
	const ut64 md_va = 0x3000;
	rz_write_le32(mem + md_va + 0 * 4, (ut32)pcln_va);
	rz_write_le32(mem + md_va + 1 * 4, (ut32)(pcln_va + fnname_off));
	rz_write_le32(mem + md_va + 16 * 4, (ut32)(pcln_va + functab_off));
	rz_write_le32(mem + md_va + 17 * 4, 2);
	rz_write_le32(mem + md_va + 18 * 4, 2);
	rz_write_le32(mem + md_va + 37 * 4, (ut32)types_va);
	rz_write_le32(mem + md_va + 38 * 4, (ut32)etypes_va);
	rz_write_le32(mem + md_va + 39 * 4, (ut32)types_va); // rodata
	rz_write_le32(mem + md_va + 41 * 4, (ut32)(pcln_va + 0x200)); // epclntab
	rz_write_le32(mem + md_va + 42 * 4, (ut32)0x2660); // textsectmap.ptr
	rz_write_le32(mem + md_va + 43 * 4, 1);
	rz_write_le32(mem + md_va + 44 * 4, 1);
	rz_write_le32(mem + md_va + 45 * 4, (ut32)tl_va);
	rz_write_le32(mem + md_va + 46 * 4, 1);
	rz_write_le32(mem + md_va + 47 * 4, 1);
	rz_write_le32(mem + md_va + 48 * 4, (ut32)il_va);
	rz_write_le32(mem + md_va + 49 * 4, 1);
	rz_write_le32(mem + md_va + 50 * 4, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x4000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x4000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_126";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x200, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x800, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 32);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go 1.26 32-bit rtti");

	RzFlagItem *f_hidden = rz_flag_get(core->flags, "go.type.main.Hidden");
	mu_assert_notnull(f_hidden, "BFS discovered unlinked main.Hidden flag");
	mu_assert_eq(f_hidden->offset, td_hidden, "main.Hidden flag addr");
	ut64 meta_sz = 0;
	mu_assert_notnull(rz_meta_get_at(core->analysis, td_hidden, RZ_META_TYPE_DATA, &meta_sz),
		"go.type.* registers RZ_META_TYPE_DATA");
	mu_assert_eq(meta_sz, 32, "32-bit abi.Type data meta size");

	RzFlagItem *f_itab = rz_flag_get(core->flags, "go.itab.main.Hidden.main.Runner");
	mu_assert_notnull(f_itab, "go.itab.main.Hidden.main.Runner flag");
	mu_assert_eq(f_itab->offset, itab_va, "itab flag addr");
	meta_sz = 0;
	mu_assert_notnull(rz_meta_get_at(core->analysis, itab_va, RZ_META_TYPE_DATA, &meta_sz),
		"go.itab.* registers RZ_META_TYPE_DATA");
	mu_assert_eq(meta_sz, 20, "32-bit Go <=1.26 1-method itab data meta size (16 + 4)");

	// Verify 32-bit Go 1.26 class, base interface, Fun[0] vtable at +16, methods, and xref.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Hidden"), "main.Hidden class");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Runner"), "main.Runner interface");
	RzVector *hbases = rz_analysis_class_base_get_all(core->analysis, "main.Hidden");
	mu_assert_eq(rz_vector_len(hbases), 1, "main.Hidden implements 1 interface");
	RzAnalysisBaseClass *hb0 = rz_vector_index_ptr(hbases, 0);
	mu_assert_streq(hb0->class_name, "main_Runner", "main.Hidden base is main_Runner");
	rz_vector_free(hbases);

	RzVector *hvts = rz_analysis_class_vtable_get_all(core->analysis, "main.Hidden");
	mu_assert_eq(rz_vector_len(hvts), 1, "main.Hidden has 1 vtable");
	RzAnalysisVTable *hvt0 = rz_vector_index_ptr(hvts, 0);
	mu_assert_eq(hvt0->addr, itab_va + 16, "32-bit Go <=1.26 Fun[0] at itab + 16");
	mu_assert_eq(hvt0->size, 4, "32-bit 1-method vtable size == 4");
	rz_vector_free(hvts);

	RzAnalysisMethod exec_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Hidden", "Execute", &exec_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "itab Execute method recovered");
	mu_assert_eq(exec_m.addr, text_va + 0x20, "Execute addr");
	mu_assert_eq(exec_m.vtable_offset, 0, "Execute vtable_offset 0");
	rz_analysis_class_method_fini(&exec_m);

	RzAnalysisMethod reset_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Hidden", "Reset", &reset_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "pointer-receiver UncommonType Reset method recovered");
	mu_assert_eq(reset_m.addr, text_va + 0x40, "Reset addr");
	mu_assert_eq(reset_m.vtable_offset, -1, "Reset non-virtual");
	rz_analysis_class_method_fini(&reset_m);

	RzList *hxrefs = rz_analysis_xrefs_get_from(core->analysis, itab_va + 16);
	mu_assert_notnull(hxrefs, "32-bit itab Fun[0] xref exists");
	RzAnalysisXRef *hxr = rz_list_first_val(hxrefs);
	mu_assert_eq(hxr->to, text_va + 0x20, "32-bit Fun[0] xref points to Execute");
	rz_list_free(hxrefs);

	// Verify disasm suppresses raw-byte string previews on RZ_META_TYPE_DATA RTTI targets.
	ut8 printable_sz[4];
	rz_write_le32(printable_sz, 0x50); // byte 0 == 'P'
	rz_io_write_at(core->io, td_hidden, printable_sz, sizeof(printable_sz));
	// mov eax, imm32 (b8 <td_hidden>) at text_va
	ut8 insn[5] = { 0xb8, 0, 0, 0, 0 };
	rz_write_le32(insn + 1, (ut32)td_hidden);
	rz_io_write_at(core->io, text_va, insn, sizeof(insn));
	char *dis = rz_core_cmd_strf(core, "pd 1 @ 0x%" PFMT64x, text_va);
	mu_assert_notnull(dis, "pd 1 output");
	mu_assert_null(strstr(dis, "\"P\""), "data-typed go.type.* must not emit spurious \"P\" comment");
	free(dis);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *hbt = rz_type_db_get_struct(typedb, "main.Hidden");
	mu_assert_notnull(hbt, "main.Hidden struct registered via BFS");
	mu_assert_eq(rz_vector_len(&hbt->struct_data.members), 1, "main.Hidden member count");

	rz_core_free(core);

	// Negative test: plain non-Go buffer produces no RTTI flags, classes, or errors.
	RzCore *non_go = rz_core_new();
	mu_assert_notnull(non_go, "non_go core");
	mu_assert_notnull(rz_core_file_open(non_go, "malloc://0x1000", RZ_PERM_RWX, 0), "open non_go");
	rz_core_bin_load(non_go, "malloc://0x1000", 0);
	mu_assert_false(rz_core_analysis_recover_golang_functions(non_go), "non-Go returns false");
	mu_assert_null(rz_flag_get(non_go->flags, "go.type.main.Config"), "no stray go.type flag");
	RzPVector *non_go_classes = rz_analysis_class_get_all(non_go->analysis, false);
	mu_assert_eq(rz_pvector_len(non_go_classes), 0, "no stray classes on non-Go");
	rz_pvector_free(non_go_classes);
	rz_core_free(non_go);
	mu_end;
}

static bool test_rust_rtti_macho_text_const_not_exec(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	const ut64 base = 0x10000;
	const ut64 text_va = base;
	const ut64 const_va = base + 0x1000;
	const ut64 cstr_va = base + 0x2000;
	const ut64 sec_sz = 0x1000;
	const ut64 map_sz = 0x3000;

	RzCoreFile *f = rz_core_file_open(core, "malloc://0x3000", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc://0x3000");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	rz_analysis_set_bits(core->analysis, 64);
	rz_analysis_set_big_endian(core->analysis, false);

	RzIOMap *map = rz_io_map_add(core->io, f->fd, RZ_PERM_RW, 0, base, map_sz);
	mu_assert_notnull(map, "map mock macho memory");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "cur bin object");
	mu_assert_notnull(obj->sections, "bin sections");

	// Mach-O __TEXT.__const and __TEXT.__cstring inherit RZ_PERM_X from __TEXT
	RzBinSection *s_text = RZ_NEW0(RzBinSection);
	RzBinSection *s_const = RZ_NEW0(RzBinSection);
	RzBinSection *s_cstr = RZ_NEW0(RzBinSection);
	RzBinSection *s_unnamed = RZ_NEW0(RzBinSection);
	mu_assert_notnull(s_text, "alloc __text");
	mu_assert_notnull(s_const, "alloc __const");
	mu_assert_notnull(s_cstr, "alloc __cstring");
	mu_assert_notnull(s_unnamed, "alloc unnamed exec");
	s_text->name = rz_str_dup("0.__TEXT.__text");
	s_text->vaddr = text_va;
	s_text->size = sec_sz;
	s_text->vsize = sec_sz;
	s_text->perm = RZ_PERM_RX;
	s_const->name = rz_str_dup("1.__TEXT.__const");
	s_const->vaddr = const_va;
	s_const->size = sec_sz;
	s_const->vsize = sec_sz;
	s_const->perm = RZ_PERM_RX;
	s_cstr->name = rz_str_dup("2.__TEXT.__cstring");
	s_cstr->vaddr = cstr_va;
	s_cstr->size = sec_sz;
	s_cstr->vsize = sec_sz;
	s_cstr->perm = RZ_PERM_RX;
	s_unnamed->name = NULL;
	s_unnamed->vaddr = cstr_va + sec_sz;
	s_unnamed->size = 0x100;
	s_unnamed->vsize = 0x100;
	s_unnamed->perm = RZ_PERM_RX;
	rz_pvector_push(obj->sections, s_text);
	rz_pvector_push(obj->sections, s_const);
	rz_pvector_push(obj->sections, s_cstr);
	rz_pvector_push(obj->sections, s_unnamed);

	if (!obj->symbols) {
		obj->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	const struct {
		ut64 vt_addr;
		ut64 drop_addr;
		ut64 method_addr;
		const char *sym_name;
		const char *dname;
	} cases[] = {
		// Candidate with drop_in_place inside __TEXT.__const (must be rejected)
		{ const_va + 0x00, const_va + 0x800, text_va + 0x40, "_ZN13ConstDropType1fE",
			"<ConstDropType as MachTrait>::f::h0123456789abcdef" },
		// Candidate with drop_in_place inside __TEXT.__cstring (must be rejected)
		{ const_va + 0x40, cstr_va + 0x20, text_va + 0x60, "_ZN12CstrDropType1fE",
			"<CstrDropType as MachTrait>::f::h0123456789abcdef" },
		// Candidate with method pointer inside __TEXT.__const (must be rejected)
		{ const_va + 0x80, 0, const_va + 0x840, "_ZN15ConstMethodType1fE",
			"<ConstMethodType as MachTrait>::f::h0123456789abcdef" },
		// Candidate with method pointer inside __TEXT.__cstring (must be rejected)
		{ const_va + 0xc0, 0, cstr_va + 0x40, "_ZN14CstrMethodType1fE",
			"<CstrMethodType as MachTrait>::f::h0123456789abcdef" },
		// Valid vtable in __TEXT.__const pointing into __TEXT.__text (must be recovered)
		{ const_va + 0x100, text_va + 0x20, text_va + 0x80, "_ZN13ValidMachType3runE",
			"<ValidMachType as MachTrait>::run::h0123456789abcdef" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 raw[32];
		rz_write_le64(raw + 0, cases[i].drop_addr);
		rz_write_le64(raw + 8, 16);
		rz_write_le64(raw + 16, 8);
		rz_write_le64(raw + 24, cases[i].method_addr);
		mu_assert_true(rz_io_write_at(core->io, cases[i].vt_addr, raw, sizeof(raw)), "write macho vtable case");
		RzBinSymbol *sym = rz_bin_symbol_new(cases[i].sym_name, cases[i].method_addr, cases[i].method_addr);
		mu_assert_notnull(sym, "alloc macho test symbol");
		sym->dname = rz_str_dup(cases[i].dname);
		rz_pvector_push(obj->symbols, sym);
	}

	rz_analysis_rtti_rust(core->analysis);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_ConstDropType_as_MachTrait"),
		"__TEXT.__const drop_in_place rejected in exec cache");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_CstrDropType_as_MachTrait"),
		"__TEXT.__cstring drop_in_place rejected in exec cache");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_ConstMethodType_as_MachTrait"),
		"__TEXT.__const method slot rejected in exec cache");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_CstrMethodType_as_MachTrait"),
		"__TEXT.__cstring method slot rejected in exec cache");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_ValidMachType_as_MachTrait"),
		"valid vtable in __TEXT.__const recovered");

	// Force overlap fallback to verify addr_in_text_section() applies the same exclusion
	RzBinSection *s_stubs = RZ_NEW0(RzBinSection);
	mu_assert_notnull(s_stubs, "alloc overlapping __stubs");
	s_stubs->name = rz_str_dup("3.__TEXT.__stubs");
	s_stubs->vaddr = text_va + 0x10;
	s_stubs->size = 0x100;
	s_stubs->vsize = 0x100;
	s_stubs->perm = RZ_PERM_RX;
	rz_pvector_push(obj->sections, s_stubs);

	ut8 raw[32];
	rz_write_le64(raw + 0, 0x90000);
	rz_write_le64(raw + 8, 16);
	rz_write_le64(raw + 16, 8);
	rz_write_le64(raw + 24, text_va + 0xa0);
	mu_assert_true(rz_io_write_at(core->io, const_va + 0x140, raw, sizeof(raw)), "write unmapped drop vtable");
	RzBinSymbol *sym_unmapped = rz_bin_symbol_new("_ZN16UnmappedDropType1fE", text_va + 0xa0, text_va + 0xa0);
	mu_assert_notnull(sym_unmapped, "alloc unmapped symbol");
	sym_unmapped->dname = rz_str_dup("<UnmappedDropType as MachTrait>::f::h0123456789abcdef");
	rz_pvector_push(obj->symbols, sym_unmapped);

	rz_write_le64(raw + 0, text_va + 0x20);
	rz_write_le64(raw + 8, 16);
	rz_write_le64(raw + 16, 8);
	rz_write_le64(raw + 24, text_va + 0xc0);
	mu_assert_true(rz_io_write_at(core->io, const_va + 0x180, raw, sizeof(raw)), "write overlap valid vtable");
	RzBinSymbol *sym_valid = rz_bin_symbol_new("_ZN20ValidOverlapMachType3runE", text_va + 0xc0, text_va + 0xc0);
	mu_assert_notnull(sym_valid, "alloc overlap valid symbol");
	sym_valid->dname = rz_str_dup("<ValidOverlapMachType as MachTrait>::run::h0123456789abcdef");
	rz_pvector_push(obj->symbols, sym_valid);

	rz_analysis_rtti_rust(core->analysis);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_ConstDropType_as_MachTrait"),
		"__TEXT.__const drop_in_place rejected in overlap fallback");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_CstrDropType_as_MachTrait"),
		"__TEXT.__cstring drop_in_place rejected in overlap fallback");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_ConstMethodType_as_MachTrait"),
		"__TEXT.__const method slot rejected in overlap fallback");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_CstrMethodType_as_MachTrait"),
		"__TEXT.__cstring method slot rejected in overlap fallback");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_UnmappedDropType_as_MachTrait"),
		"unmapped drop_in_place rejected in overlap fallback");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_ValidOverlapMachType_as_MachTrait"),
		"valid vtable recovered in overlap fallback");

	rz_core_free(core);
	mu_end;
}

static bool test_golang_rtti_rebased_baddr_shift(void) {
	// Verify pclntab and RTTI recovery succeed when the binary is rebased (o->baddr_shift != 0)
	// and mapped only at rebased VAs while section/moduledata/type pointers hold raw file VAs.
	const ut32 total = 0x5000;
	const ut64 shift = 0x100000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va);
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	const ut64 types_va = 0x2000;
	const ut64 names_off = 0x500;
	ut64 ncur = names_off;
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_cfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.RebasedCfg");
	const ut64 n_f_port = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Port");

	ut64 td = types_va + 8;
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	const ut64 td_cfg = td;
	const ut64 cfg_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_cfg);
	rz_write_le64(mem + td + 56, cfg_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + cfg_fields + 0, types_va + n_f_port);
	rz_write_le64(mem + cfg_fields + 8, td_u32);
	rz_write_le64(mem + cfg_fields + 16, 0);
	td += 80 + 24;

	const ut64 typedesclen = td - types_va;
	const ut64 etypes_va = types_va + 0x800;

	const ut64 md_va = 0x3000;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2);
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, 0);
	rz_write_le64(mem + md_va + 41 * 8, 0);
	rz_write_le64(mem + md_va + 42 * 8, types_va);
	rz_write_le64(mem + md_va + 46 * 8, 1);
	rz_write_le64(mem + md_va + 47 * 8, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x5000", RZ_PERM_RWX, shift);
	mu_assert_notnull(cf, "open rebased malloc");
	rz_core_bin_load(core, "malloc://0x5000", shift);
	rz_io_write_at(core->io, shift, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, shift, 0, false);
		opt.filename = "synthetic_go_rebased";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	bf->o->baddr_shift = shift;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1000, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover rebased go functions + rtti");

	RzFlagItem *f_main = rz_flag_get(core->flags, "sym.go.main.main");
	mu_assert_notnull(f_main, "rebased sym.go.main.main flag");
	mu_assert_eq(f_main->offset, text_va + shift, "rebased main.main addr");

	RzFlagItem *f_cfg = rz_flag_get(core->flags, "go.type.main.RebasedCfg");
	mu_assert_notnull(f_cfg, "rebased go.type.main.RebasedCfg flag");
	mu_assert_eq(f_cfg->offset, td_cfg + shift, "rebased go.type addr");

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *bt = rz_type_db_get_struct(typedb, "main.RebasedCfg");
	mu_assert_notnull(bt, "rebased main.RebasedCfg struct registered");
	mu_assert_eq(rz_vector_len(&bt->struct_data.members), 1, "rebased struct member count");

	rz_core_free(core);
	mu_end;
}

static bool test_golang_rtti_sdb_base_collision_and_struct_names(void) {
	// Verify SDB-sanitized self-inheritance collision (iname="foo.Bar", cname="foo_Bar")
	// skips adding a self-base cycle while still recovering the vtable/method,
	// and verify generic struct name sanitization & unbalanced bracket rejection.
	const ut32 total = 0x5000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va);
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	const ut64 types_va = 0x2000;
	ut64 ncur = 0x700;
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_iface = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "foo.Bar");
	const ut64 n_conc = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "foo_Bar");
	const ut64 n_gen = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Box[string, *main.Item]");
	const ut64 n_bad = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Bad[unclosed");
	const ut64 n_f_val = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Val");
	const ut64 n_m_do = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Do");

	ut64 td = types_va + 8;

	// 1) uint32 (48 bytes)
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	// 2) Concrete struct foo_Bar (80 + 24 = 104 bytes)
	const ut64 td_conc = td;
	const ut64 conc_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_conc);
	rz_write_le64(mem + td + 56, conc_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + conc_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + conc_fields + 8, td_u32);
	rz_write_le64(mem + conc_fields + 16, 0);
	td += 80 + 24;

	// 3) Generic struct main.Box[string, *main.Item] (80 + 24 = 104 bytes)
	const ut64 gen_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_gen);
	rz_write_le64(mem + td + 56, gen_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + gen_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + gen_fields + 8, td_u32);
	rz_write_le64(mem + gen_fields + 16, 0);
	td += 80 + 24;

	// 4) Malformed unbalanced-bracket struct main.Bad[unclosed (80 + 24 = 104 bytes)
	const ut64 bad_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_bad);
	rz_write_le64(mem + td + 56, bad_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + bad_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + bad_fields + 8, td_u32);
	rz_write_le64(mem + bad_fields + 16, 0);
	td += 80 + 24;

	// 5) Interface foo.Bar with 1 Imethod: Do (80 + 8 = 88 bytes)
	const ut64 td_iface = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 20; // KindInterface
	rz_write_le32(mem + td + 40, (ut32)n_iface);
	rz_write_le64(mem + td + 56, td + 80);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le32(mem + td + 80 + 0, (ut32)n_m_do);
	td += 80 + 8;

	const ut64 typedesclen = td - types_va;
	const ut64 itaboffset = 0x900;
	const ut64 itabsize = 32;
	const ut64 etypes_va = types_va + itaboffset + itabsize;

	// Sequential ITab: concrete foo_Bar implements interface foo.Bar (SDB key collision -> foo_Bar)
	const ut64 itab_va = types_va + itaboffset;
	rz_write_le64(mem + itab_va + 0, td_iface);
	rz_write_le64(mem + itab_va + 8, td_conc);
	rz_write_le64(mem + itab_va + 24, text_va + 0x20);

	const ut64 md_va = 0x3800;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2);
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 22 * 8, text_va);
	rz_write_le64(mem + md_va + 23 * 8, text_va + 0x100);
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, itaboffset);
	rz_write_le64(mem + md_va + 41 * 8, itabsize);
	rz_write_le64(mem + md_va + 42 * 8, types_va);
	rz_write_le64(mem + md_va + 46 * 8, 1);
	rz_write_le64(mem + md_va + 47 * 8, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x5000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x5000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_collision";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1000, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover collision rtti");

	// foo.Bar and foo_Bar collide to SDB key foo_Bar: no self-inheritance base must be added.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "foo_Bar"), "foo_Bar class exists");
	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "foo_Bar");
	mu_assert_notnull(bases, "foo_Bar bases vec");
	mu_assert_eq(rz_vector_len(bases), 0, "no self-base cycle on SDB key collision");
	rz_vector_free(bases);

	RzAnalysisMethod do_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "foo_Bar", "Do", &do_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "itab Do method still recovered");
	mu_assert_eq(do_m.addr, text_va + 0x20, "Do addr");
	rz_analysis_class_method_fini(&do_m);

	// Balanced generic struct name is sanitized and registered; unbalanced bracket name is rejected.
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(rz_type_db_get_struct(typedb, "main.Box[string__*main.Item]"),
		"generic struct sanitized cleanly");
	mu_assert_null(rz_type_db_get_struct(typedb, "main.Bad[unclosed"),
		"unbalanced bracket struct name rejected");

	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_map);
	mu_run_test(test_cfile_close);
	mu_run_test(test_cfile_close_multiple);
	mu_run_test(test_cfile_close_manual_maps);
	mu_run_test(test_cfile_close_manual_fd);
	mu_run_test(test_cfile_close_manual_vfile_fd);
	mu_run_test(test_cfile_close_manual_vfile_map);
	mu_run_test(test_cfile_close_manual_cfile_map_multiple);
	mu_run_test(test_bin_set_export_info);
	mu_run_test(test_golang_oversized_bb_strings);
	mu_run_test(test_golang_pclntab_source_lines_go120);
	mu_run_test(test_golang_pclntab_preserves_existing_dwarf_lines);
	mu_run_test(test_golang_pclntab_source_lines_malformed);
	mu_run_test(test_golang_x64_disp32_stack_strings);
	mu_run_test(test_golang_x86_disp32_stack_strings);
	mu_run_test(test_golang_x64_separated_regpair_strings);
	mu_run_test(test_golang_arm64_separated_regpair_and_stack_strings);
	mu_run_test(test_golang_arm32_stack_strings);
	mu_run_test(test_golang_riscv64_regpair_and_stack_strings);
	mu_run_test(test_golang_ppc64_le_and_be_strings);
	mu_run_test(test_golang_string_tracker_negatives);
	mu_run_test(test_dwarf_rnglists_startx);
	mu_run_test(test_bin_apply_strings_duplicates_and_fallbacks);
	mu_run_test(test_bin_apply_strings_prefix);
	mu_run_test(test_bin_apply_strings_core_dump_raw_mode);
	mu_run_test(test_analysis_string_xref_flags_and_flagspace);
	mu_run_test(test_bin_apply_strings_cfstring_guards);
	mu_run_test(test_esil_switch_paths);
	mu_run_test(test_esil_switch_target_ref);
	mu_run_test(test_core_bin_info_print_null_object);
	mu_run_test(test_bin_classes_lazy_sort);
	mu_run_test(test_bin_trycatch_index);
	mu_run_test(test_analysis_trycatch_handlers);
	mu_run_test(test_bin_set_obj_closes_vfiles);
	mu_run_test(test_vtable_api_and_edge_cases);
	mu_run_test(test_rust_lang_detect_api_edges);
	mu_run_test(test_rust_rtti_api_edges);
	mu_run_test(test_core_analysis_esil_cleanup);
	mu_run_test(test_bin_function_ranges_print);
	mu_run_test(test_core_arch_bits_section_cache);
	mu_run_test(test_vtable_plt_code_and_rebased_sections);
	mu_run_test(test_rust_rtti_chunked_and_rebased);
	mu_run_test(test_rust_rtti_macho_text_const_not_exec);
	mu_run_test(test_rust_rtti_anon_chunked_and_rebased);
	mu_run_test(test_core_get_string_at_encodings_and_non_strings);
	mu_run_test(test_core_analysis_esil_multi_bb_and_switch);
	mu_run_test(test_golang_symbol_bind_local_and_skip_buildid);
	mu_run_test(test_golang_rtti_seq_127_layout);
	mu_run_test(test_golang_rtti_126_epclntab_bfs_and_bounds);
	mu_run_test(test_golang_rtti_rebased_baddr_shift);
	mu_run_test(test_golang_rtti_sdb_base_collision_and_struct_names);
	return tests_passed != tests_run;
}

mu_main(all_tests)
