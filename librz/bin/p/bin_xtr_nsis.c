// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/nsis/nsis.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_nsis;

static void free_xtr(void *xtr_obj) {
	rz_bin_nsis_free((NsisArchive *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_nsis_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_nsis) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_nsis) {
			return false;
		}
		rz_bin_nsis_free((NsisArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_nsis_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_nsis;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_nsis) {
		rz_bin_nsis_free((NsisArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_nsis) {
		return 0;
	}
	return (int)rz_pvector_len(((NsisArchive *)bin->cur->xtr_obj)->entries);
}

static void probe_entry_arch_bits(RzBuffer *ebuf, RzBinXtrMetadata *meta) {
	ut64 sz = rz_buf_size(ebuf);
	if (sz == UT64_MAX || sz < 8) {
		return;
	}
	ut8 hdr[64] = { 0 };
	st64 rd = rz_buf_read_at(ebuf, 0, hdr, RZ_MIN((ut64)sizeof(hdr), sz));
	if (rd < 8) {
		return;
	}
	if (rd >= 0x40 && hdr[0] == 'M' && hdr[1] == 'Z') {
		ut32 pe_off = rz_read_le32(hdr + 0x3c);
		if (pe_off >= 4 && (ut64)pe_off <= sz - 6) {
			ut8 pe6[6];
			if (rz_buf_read_at(ebuf, pe_off, pe6, sizeof(pe6)) == (st64)sizeof(pe6) &&
				!memcmp(pe6, "PE\0\0", 4)) {
				ut16 mach = rz_read_le16(pe6 + 4);
				switch (mach) {
				case 0x014c:
					meta->arch = rz_str_dup("x86");
					meta->bits = 32;
					break;
				case 0x8664:
					meta->arch = rz_str_dup("x86");
					meta->bits = 64;
					break;
				case 0x01c0:
				case 0x01c4:
					meta->arch = rz_str_dup("arm");
					meta->bits = 32;
					break;
				case 0xaa64:
					meta->arch = rz_str_dup("arm");
					meta->bits = 64;
					break;
				default:
					break;
				}
			}
		}
	}
}

static char *sanitize_nsis_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("unnamed");
	}
	const char *p = raw;
	/* Strip leading drive letters or slashes */
	if (p[0] != '\0' && p[1] == ':') {
		p += 2;
	}
	while (*p == '\\' || *p == '/') {
		p++;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	while (*p) {
		const char *sep = p;
		while (*sep && *sep != '\\' && *sep != '/') {
			sep++;
		}
		size_t seg_len = (size_t)(sep - p);
		if (seg_len > 0 && !(seg_len == 1 && p[0] == '.') &&
			!(seg_len == 2 && p[0] == '.' && p[1] == '.')) {
			if (rz_strbuf_length(&sb) > 0) {
				rz_strbuf_append(&sb, "_");
			}
			for (size_t i = 0; i < seg_len; i++) {
				ut8 c = (ut8)p[i];
				if (c < 0x20 || c == 0x7f || strchr(":?*<>|\"$", (char)c)) {
					rz_strbuf_append(&sb, "_");
				} else {
					rz_strbuf_append_n(&sb, (const char *)&p[i], 1);
				}
			}
		}
		p = *sep ? sep + 1 : sep;
	}
	char *out = rz_strbuf_drain_nofree(&sb);
	if (RZ_STR_ISEMPTY(out)) {
		free(out);
		return rz_str_dup("unnamed");
	}
	return out;
}

static RzBinXtrData *extract_entry_at(NsisArchive *arch, RzBuffer *b, int idx) {
	if (!arch || !b || idx < 0 || (size_t)idx >= rz_pvector_len(arch->entries)) {
		return NULL;
	}
	const NsisEntry *ent = rz_pvector_at(arch->entries, (size_t)idx);
	RzBuffer *ebuf = rz_bin_nsis_extract_entry(b, arch, ent);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->libname = sanitize_nsis_name(ent->name);
	meta->machine = rz_str_dup(rz_bin_nsis_codec_name(arch->codec));
	meta->xtr_type = "nsis";
	probe_entry_arch_bits(ebuf, meta);
	ut64 esz = rz_buf_size(ebuf);
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, ent->data_offset, esz, (ut32)rz_pvector_len(arch->entries), meta);
	rz_buf_free(ebuf);
	if (!data) {
		free(meta->libname);
		free(meta->arch);
		free(meta->machine);
		free(meta);
	}
	return data;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	rz_return_val_if_fail(bin && b, NULL);
	NsisArchive *arch = rz_bin_nsis_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(arch, b, idx);
	rz_bin_nsis_free(arch);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	NsisArchive *arch = rz_bin_nsis_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_nsis_free(arch);
		return NULL;
	}
	size_t n = rz_pvector_len(arch->entries);
	ut64 total_extracted = 0;
	for (size_t i = 0; i < n; i++) {
		RzBinXtrData *d = extract_entry_at(arch, b, (int)i);
		if (!d) {
			continue;
		}
		if (d->size > NSIS_MAX_TOTAL_EXTRACT_BYTES - total_extracted ||
			!rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			break;
		}
		total_extracted += d->size;
	}
	rz_bin_nsis_free(arch);
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_nsis = {
	.name = "xtr.nsis",
	.desc = "NSIS (Nullsoft Scriptable Install System) extractor",
	.license = "LGPL3",
	.check_buffer = &check_buffer,
	.load = &load,
	.destroy = &destroy,
	.size = &size,
	.extract_from_buffer = &oneshot_buffer,
	.extractall_from_buffer = &oneshotall_buffer,
	.free_xtr = &free_xtr,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN_XTR,
	.data = &rz_bin_xtr_plugin_nsis,
	.version = RZ_VERSION
};
#endif
