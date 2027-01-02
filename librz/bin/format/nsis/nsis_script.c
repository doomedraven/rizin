// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nsis_script.c
 * \brief Bytecode-to-NSI script decompiler for NSIS archives ([NSIS].nsi).
 */

#include "nsis.h"

#define NSIS_MAX_SCRIPT_BYTES (16U * 1024U * 1024U)
#define NSIS_PAGE_STRIDE      64U

/* CommonHeader field offsets */
#define NSIS_CH_REG_ROOTKEY  0x44U
#define NSIS_CH_REG_KEY      0x48U
#define NSIS_CH_REG_VALUE    0x4cU
#define NSIS_CH_CALLBACKS    0x6cU
#define NSIS_CH_NUM_CBS      10U
#define NSIS_CH_INSTALL_DIR  0x118U
#define NSIS_CH_INSTALL_APPD 0x11cU

/* Instruction marker bits */
#define NSIS_MARK_LABEL 0x01U
#define NSIS_MARK_FUNC  0x02U
#define NSIS_MARK_INITP 0x04U

static const char *const nsis_cb_names_inst[NSIS_CH_NUM_CBS] = {
	".onInit",
	".onInstSuccess",
	".onInstFailed",
	".onUserAbort",
	".onGUIInit",
	".onGUIEnd",
	".onMouseOverSection",
	".onVerifyInstDir",
	".onSelChange",
	".onRebootFailed",
};

static const char *const nsis_cb_names_uninst[NSIS_CH_NUM_CBS] = {
	"un.onInit",
	"un.onUninstSuccess",
	"un.onUninstFailed",
	"un.onUserAbort",
	"un.onGUIInit",
	"un.onGUIEnd",
	"un.onMouseOverSection",
	"un.onVerifyInstDir",
	"un.onSelChange",
	"un.onRebootFailed",
};

static const ut8 nsis_init_plugins_seq[14] = {
	NSIS_EW_SETFLAG,
	NSIS_EW_STRCMP,
	NSIS_EW_PUSHPOP,
	NSIS_EW_SETFLAG,
	NSIS_EW_GETTEMPFILENAME,
	NSIS_EW_DELETEFILE,
	NSIS_EW_CREATEDIR,
	NSIS_EW_IFFLAG,
	NSIS_EW_ASSIGNVAR,
	NSIS_EW_PUSHPOP,
	NSIS_EW_RET,
	NSIS_EW_MESSAGEBOX,
	NSIS_EW_QUIT,
	NSIS_EW_RET,
};

static const char *nsis_dialect_name(NsisDialect d) {
	switch (d) {
	case NSIS_DIALECT_NSIS2_ANSI:
		return "NSIS-2 ANSI";
	case NSIS_DIALECT_NSIS3_ANSI:
		return "NSIS-3 ANSI";
	case NSIS_DIALECT_NSIS3_UNICODE:
		return "NSIS-3 Unicode";
	case NSIS_DIALECT_PARK_UNICODE:
		return "NSIS-Park Unicode";
	default:
		return "unknown";
	}
}

static const char *nsis_layout_name(NsisOpcodeLayout l) {
	switch (l) {
	case NSIS_LAYOUT_STANDARD:
		return "standard";
	case NSIS_LAYOUT_LOG:
		return "log";
	case NSIS_LAYOUT_PARK1:
		return "park1";
	case NSIS_LAYOUT_PARK2:
		return "park2";
	case NSIS_LAYOUT_PARK3:
		return "park3";
	default:
		return "unknown";
	}
}

static const char *nsis_reg_root_name(ut32 root) {
	switch (root) {
	case 0x00000000U:
		return "SHCTX";
	case 0x80000000U:
		return "HKCR";
	case 0x80000001U:
		return "HKCU";
	case 0x80000002U:
		return "HKLM";
	case 0x80000003U:
		return "HKU";
	case 0x80000004U:
		return "HKPD";
	case 0x80000005U:
		return "HKCC";
	case 0x80000006U:
		return "HKDD";
	default:
		return "HK_UNKNOWN";
	}
}

static const char *nsis_mb_id_name(ut32 id) {
	static const char *const ids[] = {
		"0", "IDOK", "IDCANCEL", "IDABORT", "IDRETRY", "IDIGNORE", "IDYES", "IDNO"
	};
	return id < RZ_ARRAY_SIZE(ids) ? ids[id] : "ID_UNKNOWN";
}

static void nsis_append_quoted_str(const NsisArchive *arch, RzStrBuf *sb, st32 str_off) {
	char *s = rz_bin_nsis_decode_string(arch, str_off, true);
	rz_strbuf_appendf(sb, "\"%s\"", s ? s : "");
	free(s);
}

static void nsis_append_var(RzStrBuf *sb, st32 var_idx) {
	char vbuf[32];
	if (var_idx < 0) {
		rz_strbuf_appendf(sb, "%" PFMT32d, var_idx);
		return;
	}
	rz_bin_nsis_var_name((ut32)var_idx, vbuf, sizeof(vbuf));
	rz_strbuf_append(sb, vbuf);
}

static void nsis_append_jump(RzStrBuf *sb, st32 target, ut32 num_entries) {
	if (target == 0) {
		rz_strbuf_append(sb, "0");
	} else if (target > 0 && (ut32)(target - 1) < num_entries) {
		rz_strbuf_appendf(sb, "label_%" PFMT32u, (ut32)(target - 1));
	} else if (target < 0) {
		char vbuf[32];
		rz_bin_nsis_var_name((ut32)(-(st64)target - 1), vbuf, sizeof(vbuf));
		rz_strbuf_append(sb, vbuf);
	} else {
		rz_strbuf_appendf(sb, "%" PFMT32d, target);
	}
}

static void nsis_append_mb_flags(RzStrBuf *sb, ut32 param) {
	static const char *const buttons[] = {
		"MB_OK", "MB_OKCANCEL", "MB_ABORTRETRYIGNORE", "MB_YESNOCANCEL",
		"MB_YESNO", "MB_RETRYCANCEL", "MB_CANCELTRYCONTINUE"
	};
	static const char *const icons[] = {
		NULL, "MB_ICONSTOP", "MB_ICONQUESTION", "MB_ICONEXCLAMATION", "MB_ICONINFORMATION"
	};
	ut32 btn = param & 0xfU;
	if (btn < RZ_ARRAY_SIZE(buttons)) {
		rz_strbuf_append(sb, buttons[btn]);
	} else {
		rz_strbuf_appendf(sb, "0x%" PFMT32x, btn);
	}
	ut32 icon = (param >> 4) & 0x7U;
	if (icon > 0 && icon < RZ_ARRAY_SIZE(icons) && icons[icon]) {
		rz_strbuf_appendf(sb, "|%s", icons[icon]);
	}
	if ((param & 0x80U) != 0) {
		rz_strbuf_append(sb, "|MB_USERICON");
	}
	ut32 defbtn = (param >> 8) & 0xfU;
	if (defbtn > 0) {
		rz_strbuf_appendf(sb, "|MB_DEFBUTTON%" PFMT32u, defbtn + 1);
	}
	if ((param & 0x40000U) != 0) {
		rz_strbuf_append(sb, "|MB_TOPMOST");
	}
	if ((param & 0x10000U) != 0) {
		rz_strbuf_append(sb, "|MB_SETFOREGROUND");
	}
}

static void nsis_mark_jump(ut8 *marks, ut32 num_entries, st32 target, ut8 bit) {
	if (target > 0 && (ut32)(target - 1) < num_entries) {
		marks[(ut32)(target - 1)] |= bit;
	}
}

static bool nsis_matches_init_plugins_dir(const NsisArchive *arch, ut32 start_idx) {
	ut32 num = arch->blocks[NSIS_BLOCK_ENTRIES].num;
	if (start_idx > num || num - start_idx < RZ_ARRAY_SIZE(nsis_init_plugins_seq)) {
		return false;
	}
	const ut8 *base = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(nsis_init_plugins_seq); i++) {
		ut32 raw = rz_read_le32(base + ((size_t)start_idx + i) * NSIS_ENTRY_SIZE);
		if (rz_bin_nsis_normalize_opcode(arch->layout, raw) != nsis_init_plugins_seq[i]) {
			return false;
		}
	}
	return true;
}

typedef struct nsis_section_span_t {
	ut32 code;
	ut32 code_size;
	ut32 flags;
	char *name;
} NsisSectionSpan;

static void nsis_section_span_free(NsisSectionSpan *s) {
	if (!s) {
		return;
	}
	free(s->name);
	free(s);
}

static RzPVector /*<NsisSectionSpan *>*/ *nsis_parse_sections(const NsisArchive *arch) {
	RzPVector *secs = rz_pvector_new((RzPVectorFree)nsis_section_span_free);
	if (!secs) {
		return NULL;
	}
	ut32 sec_off = arch->blocks[NSIS_BLOCK_SECTIONS].offset;
	ut32 sec_num = arch->blocks[NSIS_BLOCK_SECTIONS].num;
	if (sec_num == 0 || sec_off >= arch->header_len) {
		return secs;
	}
	ut32 sec_end = arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	if (sec_end <= sec_off || sec_end > arch->header_len) {
		sec_end = (ut32)arch->header_len;
	}
	ut32 stride = (sec_end - sec_off) / sec_num;
	if (stride < 24) {
		return secs;
	}
	for (ut32 i = 0; i < sec_num; i++) {
		ut64 off = (ut64)sec_off + (ut64)i * stride;
		if (off > arch->header_len || arch->header_len - off < 24) {
			break;
		}
		const ut8 *p = arch->header_buf + off;
		st32 name_ptr = (st32)rz_read_le32(p);
		ut32 flags = rz_read_le32(p + 8);
		st32 code = (st32)rz_read_le32(p + 12);
		ut32 code_size = rz_read_le32(p + 16);
		if (code < 0) {
			continue;
		}
		NsisSectionSpan *sp = RZ_NEW0(NsisSectionSpan);
		if (!sp) {
			break;
		}
		sp->code = (ut32)code;
		sp->code_size = code_size;
		sp->flags = flags;
		sp->name = (name_ptr != 0) ? rz_bin_nsis_decode_string(arch, name_ptr, true) : rz_str_dup("");
		if (!rz_pvector_push(secs, sp)) {
			nsis_section_span_free(sp);
			break;
		}
	}
	return secs;
}

static void nsis_emit_instruction(const NsisArchive *arch, RzStrBuf *sb, ut32 idx, const ut8 *marks, ut32 num_entries) {
	const ut8 *ep = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset + (size_t)idx * NSIS_ENTRY_SIZE;
	ut32 raw_op = rz_read_le32(ep);
	ut32 op = rz_bin_nsis_normalize_opcode(arch->layout, raw_op);
	st32 p[6];
	for (size_t k = 0; k < 6; k++) {
		p[k] = (st32)rz_read_le32(ep + 4 + k * 4);
	}

	rz_strbuf_appendf(sb, "  ; [%04" PFMT32u "] ", idx);
	switch (op) {
	case NSIS_EW_RET:
		rz_strbuf_append(sb, "Return\n");
		break;
	case NSIS_EW_NOP:
		if (p[0] == 0) {
			rz_strbuf_append(sb, "Nop\n");
		} else {
			rz_strbuf_append(sb, "Goto ");
			nsis_append_jump(sb, p[0], num_entries);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_ABORT:
		rz_strbuf_append(sb, "Abort");
		if (p[0] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_QUIT:
		rz_strbuf_append(sb, "Quit\n");
		break;
	case NSIS_EW_CALL:
		if (p[0] > 0 && (ut32)(p[0] - 1) < num_entries) {
			ut32 tgt = (ut32)(p[0] - 1);
			if ((marks[tgt] & NSIS_MARK_INITP) != 0) {
				rz_strbuf_appendf(sb, "InitPluginsDir ; Call func_%" PFMT32u "\n", tgt);
			} else {
				rz_strbuf_appendf(sb, "Call func_%" PFMT32u "\n", tgt);
			}
		} else {
			rz_strbuf_append(sb, "Call ");
			nsis_append_jump(sb, p[0], num_entries);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_UPDATETEXT:
		rz_strbuf_append(sb, "DetailPrint ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SLEEP:
		rz_strbuf_append(sb, "Sleep ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_BRINGTOFRONT:
		rz_strbuf_append(sb, "BringToFront\n");
		break;
	case NSIS_EW_CHDETAILSVIEW:
		rz_strbuf_appendf(sb, "SetDetailsView %" PFMT32d " %" PFMT32d "\n", p[0], p[1]);
		break;
	case NSIS_EW_SETFILEATTRIBUTES:
		rz_strbuf_append(sb, "SetFileAttributes ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " 0x%" PFMT32x "\n", (ut32)p[1]);
		break;
	case NSIS_EW_CREATEDIR:
		rz_strbuf_append(sb, p[1] != 0 ? "SetOutPath " : "CreateDirectory ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_IFFILEEXISTS:
		rz_strbuf_append(sb, "IfFileExists ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SETFLAG:
		if (p[0] == 2) {
			rz_strbuf_append(sb, p[1] == 0 ? "ClearErrors\n" : "SetErrors\n");
		} else if (p[0] == 4) {
			rz_strbuf_appendf(sb, "SetRebootFlag %s\n", p[1] != 0 ? "true" : "false");
		} else if (p[0] == 1) {
			rz_strbuf_appendf(sb, "SetShellVarContext %s\n", p[1] != 0 ? "all" : "current");
		} else if (p[0] == 0) {
			rz_strbuf_appendf(sb, "SetAutoClose %s\n", p[1] != 0 ? "true" : "false");
		} else if (p[0] == 8) {
			rz_strbuf_appendf(sb, "SetSilent %s\n", p[1] != 0 ? "silent" : "normal");
		} else if (p[0] == 12) {
			rz_strbuf_appendf(sb, "SetRegView %s\n", p[1] != 0 ? "64" : "32");
		} else if (p[0] == 13) {
			rz_strbuf_append(sb, "SetDetailsPrint ");
			if (p[2] != 0) {
				rz_strbuf_append(sb, "lastused\n");
			} else {
				rz_strbuf_appendf(sb, "%" PFMT32d "\n", p[1]);
			}
		} else {
			rz_strbuf_appendf(sb, "SetFlag %" PFMT32d " ", p[0]);
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_IFFLAG: {
		const char *ifname = "IfFlag";
		if (p[2] == 2) {
			ifname = "IfErrors";
		} else if (p[2] == 3) {
			ifname = "IfAbort";
		} else if (p[2] == 4) {
			ifname = "IfRebootFlag";
		} else if (p[2] == 8) {
			ifname = "IfSilent";
		}
		rz_strbuf_appendf(sb, "%s ", ifname);
		nsis_append_jump(sb, p[0], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		rz_strbuf_append(sb, "\n");
		break;
	}
	case NSIS_EW_GETFLAG:
		rz_strbuf_appendf(sb, "%s ", p[1] == 11 ? "GetErrorLevel" : "GetInstDirError");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_RENAME:
		rz_strbuf_appendf(sb, "Rename %s", p[2] != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETFULLPATHNAME:
		rz_strbuf_appendf(sb, "GetFullPathName %s", p[2] == 0 ? "/SHORT " : "");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SEARCHPATH:
		rz_strbuf_append(sb, "SearchPath ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETTEMPFILENAME:
		rz_strbuf_append(sb, "GetTempFileName ");
		nsis_append_var(sb, p[0]);
		if (p[1] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_EXTRACTFILE: {
		static const char *const ow_modes[] = { "on", "off", "try", "ifnewer", "ifdiff" };
		ut32 ow = (ut32)p[0] & 0x7U;
		rz_strbuf_append(sb, "File ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_appendf(sb, " ; offset=0x%" PFMT32x ", overwrite=%s\n",
			(ut32)p[2], ow < RZ_ARRAY_SIZE(ow_modes) ? ow_modes[ow] : "custom");
		break;
	}
	case NSIS_EW_DELETEFILE:
		rz_strbuf_appendf(sb, "Delete %s", (p[1] & 1) != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_MESSAGEBOX:
		rz_strbuf_append(sb, "MessageBox ");
		nsis_append_mb_flags(sb, (ut32)p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0 || p[3] != 0) {
			rz_strbuf_appendf(sb, " %s ", nsis_mb_id_name((ut32)p[2]));
			nsis_append_jump(sb, p[3], num_entries);
		}
		if (p[4] != 0 || p[5] != 0) {
			rz_strbuf_appendf(sb, " %s ", nsis_mb_id_name((ut32)p[4]));
			nsis_append_jump(sb, p[5], num_entries);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_RMDIR:
		rz_strbuf_appendf(sb, "RMDir %s%s", (p[1] & 2) != 0 ? "/r " : "", (p[1] & 1) != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_STRLEN:
		rz_strbuf_append(sb, "StrLen ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_ASSIGNVAR:
		rz_strbuf_append(sb, "StrCpy ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0 || p[3] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
			if (p[3] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[3]);
			}
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_STRCMP:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "StrCmpS" : "StrCmp");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[3], num_entries);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_READENVSTR:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "ReadEnvStr" : "ExpandEnvStrings");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_INTCMP:
		rz_strbuf_appendf(sb, "%s ", (p[5] & 1) != 0 ? "IntCmpU" : "IntCmp");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[3], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[4], num_entries);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_INTOP: {
		static const char *const ops[] = {
			"+", "-", "*", "/", "|", "&", "^", "!", "||", "&&", "%", "<<", ">>", "~"
		};
		ut32 oi = (ut32)p[3];
		rz_strbuf_append(sb, "IntOp ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_appendf(sb, " %s", oi < RZ_ARRAY_SIZE(ops) ? ops[oi] : "?");
		if (oi != 7 && oi != 13) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	}
	case NSIS_EW_INTFMT:
		rz_strbuf_append(sb, "IntFmt ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_PUSHPOP:
		if (p[2] != 0) {
			rz_strbuf_appendf(sb, "Exch %" PFMT32d "\n", p[2]);
		} else if (p[1] != 0) {
			rz_strbuf_append(sb, "Pop ");
			nsis_append_var(sb, p[0]);
			rz_strbuf_append(sb, "\n");
		} else {
			rz_strbuf_append(sb, "Push ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_FINDWINDOW:
		rz_strbuf_append(sb, "FindWindow ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		if (p[3] != 0 || p[4] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[3]);
			if (p[4] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[4]);
			}
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SENDMESSAGE:
		rz_strbuf_append(sb, "SendMessage ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[4]);
		if (p[0] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[0]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_ISWINDOW:
		rz_strbuf_append(sb, "IsWindow ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETDLGITEM:
		rz_strbuf_append(sb, "GetDlgItem ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SETCTLCOLORS:
		rz_strbuf_append(sb, "SetCtlColors ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " ; ctlcolors=0x%" PFMT32x "\n", (ut32)p[1]);
		break;
	case NSIS_EW_SETBRANDINGIMAGE:
		rz_strbuf_append(sb, "SetBrandingImage ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_CREATEFONT:
		rz_strbuf_append(sb, "CreateFont ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_SHOWWINDOW:
		if (p[2] != 0) {
			rz_strbuf_append(sb, "EnableWindow ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, "\n");
		} else if (p[3] != 0) {
			rz_strbuf_append(sb, "HideWindow\n");
		} else {
			rz_strbuf_append(sb, "ShowWindow ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_SHELLEXEC:
		rz_strbuf_append(sb, "ExecShell ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_EXECUTE:
		rz_strbuf_appendf(sb, "%s ", (p[1] >= 0 || p[2] != 0) ? "ExecWait" : "Exec");
		nsis_append_quoted_str(arch, sb, p[0]);
		if (p[1] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[1]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETFILETIME:
		rz_strbuf_append(sb, "GetFileTime ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETDLLVERSION:
		rz_strbuf_append(sb, "GetDLLVersion ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_REGISTERDLL:
		if (p[4] != 0) {
			rz_strbuf_appendf(sb, "CallInstDLL %s", p[2] == 1 ? "/NOUNLOAD " : "");
		} else {
			rz_strbuf_append(sb, "RegDLL ");
		}
		nsis_append_quoted_str(arch, sb, p[0]);
		if (p[1] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_CREATESHORTCUT:
		rz_strbuf_append(sb, "CreateShortCut ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_COPYFILES:
		rz_strbuf_append(sb, "CopyFiles ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_REBOOT:
		rz_strbuf_append(sb, "Reboot\n");
		break;
	case NSIS_EW_WRITEINI:
		if (p[0] == 0 && p[1] == 0 && p[2] == 0) {
			rz_strbuf_append(sb, "FlushINI ");
			nsis_append_quoted_str(arch, sb, p[3]);
		} else if (p[1] == 0) {
			rz_strbuf_append(sb, "DeleteINISec ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
		} else if (p[2] == 0) {
			rz_strbuf_append(sb, "DeleteINIStr ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		} else {
			rz_strbuf_append(sb, "WriteINIStr ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_READINISTR:
		rz_strbuf_append(sb, "ReadINIStr ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_DELREG:
		rz_strbuf_appendf(sb, "%s %s ", p[3] != 0 ? "DeleteRegValue" : "DeleteRegKey", nsis_reg_root_name((ut32)p[1]));
		nsis_append_quoted_str(arch, sb, p[2]);
		if (p[3] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[3]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_WRITEREG: {
		const char *cmd = "WriteRegStr";
		if (p[4] == 2) {
			cmd = "WriteRegExpandStr";
		} else if (p[4] == 3) {
			cmd = "WriteRegBin";
		} else if (p[4] == 4) {
			cmd = "WriteRegDWORD";
		}
		rz_strbuf_appendf(sb, "%s %s ", cmd, nsis_reg_root_name((ut32)p[0]));
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, "\n");
		break;
	}
	case NSIS_EW_READREGSTR:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "ReadRegDWORD" : "ReadRegStr");
		nsis_append_var(sb, p[0]);
		rz_strbuf_appendf(sb, " %s ", nsis_reg_root_name((ut32)p[1]));
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_REGENUM:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "EnumRegKey" : "EnumRegValue");
		nsis_append_var(sb, p[0]);
		rz_strbuf_appendf(sb, " %s ", nsis_reg_root_name((ut32)p[1]));
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FCLOSE:
		rz_strbuf_append(sb, "FileClose ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FOPEN:
		rz_strbuf_append(sb, "FileOpen ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_appendf(sb, " 0x%" PFMT32x "\n", (ut32)p[1]);
		break;
	case NSIS_EW_FPUTS:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "FileWriteByte" : "FileWrite");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FGETS:
		rz_strbuf_appendf(sb, "%s ", p[3] != 0 ? "FileReadByte" : "FileRead");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FPUTWS:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "FileWriteWord" : "FileWriteUTF16LE");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FGETWS:
		rz_strbuf_appendf(sb, "%s ", p[3] != 0 ? "FileReadWord" : "FileReadUTF16LE");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FSEEK:
		rz_strbuf_append(sb, "FileSeek ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_appendf(sb, " %" PFMT32d, p[3]);
		if (p[1] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[1]);
		}
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FINDCLOSE:
		rz_strbuf_append(sb, "FindClose ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FINDNEXT:
		rz_strbuf_append(sb, "FindNext ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_FINDFIRST:
		rz_strbuf_append(sb, "FindFirst ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_WRITEUNINSTALLER:
		rz_strbuf_append(sb, "WriteUninstaller ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " ; offset=0x%" PFMT32x ", icon_size=%" PFMT32u "\n",
			(ut32)p[1], (ut32)p[2]);
		break;
	case NSIS_EW_SECTIONSET:
		rz_strbuf_appendf(sb, "SectionOp(%" PFMT32d ") ", p[2]);
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " %" PFMT32d "\n", p[1]);
		break;
	case NSIS_EW_INSTTYPESET:
		rz_strbuf_appendf(sb, "InstTypeOp(%" PFMT32d ") %" PFMT32d " %" PFMT32d "\n", p[2], p[0], p[1]);
		break;
	case NSIS_EW_LOCKWINDOW:
		rz_strbuf_appendf(sb, "LockWindow %s\n", p[0] != 0 ? "off" : "on");
		break;
	case NSIS_EW_LOG:
		if (p[0] == 0) {
			rz_strbuf_appendf(sb, "LogSet %s\n", p[1] != 0 ? "on" : "off");
		} else {
			rz_strbuf_append(sb, "LogText ");
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, "\n");
		}
		break;
	case NSIS_EW_FINDPROC:
		rz_strbuf_append(sb, "FindProc ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETFONTVERSION:
		rz_strbuf_append(sb, "GetFontVersion ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	case NSIS_EW_GETFONTNAME:
		rz_strbuf_append(sb, "GetFontName ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, "\n");
		break;
	default:
		rz_strbuf_appendf(sb, "; op_%" PFMT32u "(%" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ")\n",
			raw_op, p[0], p[1], p[2], p[3], p[4], p[5]);
		break;
	}
}

/**
 * \brief Decompile an NSIS archive's bytecode entries into a human-readable [NSIS].nsi script.
 */
RZ_IPI RZ_OWN char *rz_bin_nsis_decompile_script(RZ_NONNULL const NsisArchive *arch) {
	rz_return_val_if_fail(arch && arch->header_buf, NULL);
	ut32 num_entries = arch->blocks[NSIS_BLOCK_ENTRIES].num;
	if (num_entries == 0) {
		return NULL;
	}

	ut8 *marks = RZ_NEWS0(ut8, num_entries);
	if (!marks) {
		return NULL;
	}

	/* Pass 1: discover all jump labels and called functions */
	const ut8 *base = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	for (ut32 i = 0; i < num_entries; i++) {
		const ut8 *ep = base + (size_t)i * NSIS_ENTRY_SIZE;
		ut32 op = rz_bin_nsis_normalize_opcode(arch->layout, rz_read_le32(ep));
		st32 p0 = (st32)rz_read_le32(ep + 4);
		st32 p1 = (st32)rz_read_le32(ep + 8);
		st32 p2 = (st32)rz_read_le32(ep + 12);
		st32 p3 = (st32)rz_read_le32(ep + 16);
		st32 p4 = (st32)rz_read_le32(ep + 20);
		st32 p5 = (st32)rz_read_le32(ep + 24);

		switch (op) {
		case NSIS_EW_CALL:
			nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_FUNC);
			if (p0 > 0 && (ut32)(p0 - 1) < num_entries &&
				nsis_matches_init_plugins_dir(arch, (ut32)(p0 - 1))) {
				marks[(ut32)(p0 - 1)] |= NSIS_MARK_INITP;
			}
			break;
		case NSIS_EW_NOP:
			nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_IFFILEEXISTS:
		case NSIS_EW_ISWINDOW:
			nsis_mark_jump(marks, num_entries, p1, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_IFFLAG:
			nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p1, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_MESSAGEBOX:
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p5, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_STRCMP:
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_INTCMP:
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p4, NSIS_MARK_LABEL);
			break;
		default:
			break;
		}
	}

	/* Collect named lifecycle callbacks and page callbacks */
	const char **named_funcs = RZ_NEWS0(const char *, num_entries);
	if (!named_funcs) {
		free(marks);
		return NULL;
	}
	bool is_uninst = (arch->fh_flags & NSIS_FH_FLAG_UNINSTALL) != 0;
	const char *const *cb_names = is_uninst ? nsis_cb_names_uninst : nsis_cb_names_inst;
	if (arch->header_len >= NSIS_CH_CALLBACKS + NSIS_CH_NUM_CBS * 4) {
		for (size_t c = 0; c < NSIS_CH_NUM_CBS; c++) {
			st32 cb_idx = (st32)rz_read_le32(arch->header_buf + NSIS_CH_CALLBACKS + c * 4);
			if (cb_idx >= 0 && (ut32)cb_idx < num_entries) {
				named_funcs[(ut32)cb_idx] = cb_names[c];
			}
		}
	}

	/* Collect page callback entry indices */
	char **page_names = RZ_NEWS0(char *, num_entries);
	if (page_names) {
		ut32 pg_off = arch->blocks[NSIS_BLOCK_PAGES].offset;
		ut32 pg_num = arch->blocks[NSIS_BLOCK_PAGES].num;
		static const char *const pg_roles[3] = { "pre", "show", "leave" };
		for (ut32 k = 0; k < pg_num; k++) {
			ut64 off = (ut64)pg_off + (ut64)k * NSIS_PAGE_STRIDE;
			if (off > arch->header_len || arch->header_len - off < NSIS_PAGE_STRIDE) {
				break;
			}
			for (size_t r = 0; r < 3; r++) {
				st32 fn = (st32)rz_read_le32(arch->header_buf + off + 8 + r * 4);
				if (fn >= 0 && (ut32)fn < num_entries && !named_funcs[(ut32)fn] && !page_names[(ut32)fn]) {
					page_names[(ut32)fn] = rz_str_newf("%spage_%" PFMT32u "_%s",
						is_uninst ? "un." : "", k, pg_roles[r]);
				}
			}
		}
	}

	RzPVector *sections = nsis_parse_sections(arch);

	RzStrBuf sb;
	rz_strbuf_init(&sb);

	/* Metadata header */
	rz_strbuf_appendf(&sb,
		"; NSIS Decompiled Script ([NSIS].nsi)\n"
		"; Dialect: %s | Layout: %s | Compression: %s (%s)\n"
		"; FirstHeader: offset=0x%" PFMT64x ", flags=0x%" PFMT32x ", header_size=%" PFMT32u ", archive_size=%" PFMT32u "\n"
		"; Counts: entries=%" PFMT32u ", sections=%" PFMT32u ", pages=%" PFMT32u ", langtables=%" PFMT32u "\n",
		nsis_dialect_name(arch->dialect),
		nsis_layout_name(arch->layout),
		rz_bin_nsis_codec_name(arch->codec),
		arch->solid ? "solid" : "non-solid",
		arch->first_header_off,
		arch->fh_flags,
		arch->header_size,
		arch->archive_size,
		num_entries,
		arch->blocks[NSIS_BLOCK_SECTIONS].num,
		arch->blocks[NSIS_BLOCK_PAGES].num,
		arch->blocks[NSIS_BLOCK_LANGTABLES].num);

	/* InstallDir & InstallDirRegKey directives */
	if (arch->header_len >= NSIS_CH_INSTALL_APPD + 4) {
		st32 inst_dir = (st32)rz_read_le32(arch->header_buf + NSIS_CH_INSTALL_DIR);
		if (inst_dir != 0) {
			rz_strbuf_append(&sb, "InstallDir ");
			nsis_append_quoted_str(arch, &sb, inst_dir);
			rz_strbuf_append(&sb, "\n");
		}
	}
	if (arch->header_len >= NSIS_CH_REG_VALUE + 4) {
		ut32 reg_root = rz_read_le32(arch->header_buf + NSIS_CH_REG_ROOTKEY);
		if (reg_root != 0 && reg_root != UT32_MAX) {
			st32 reg_key = (st32)rz_read_le32(arch->header_buf + NSIS_CH_REG_KEY);
			st32 reg_val = (st32)rz_read_le32(arch->header_buf + NSIS_CH_REG_VALUE);
			if (reg_key != 0 || reg_val != 0) {
				rz_strbuf_appendf(&sb, "InstallDirRegKey %s ", nsis_reg_root_name(reg_root));
				nsis_append_quoted_str(arch, &sb, reg_key);
				rz_strbuf_append(&sb, " ");
				nsis_append_quoted_str(arch, &sb, reg_val);
				rz_strbuf_append(&sb, "\n");
			}
		}
	}
	rz_strbuf_append(&sb, "\n");

	/* Pass 2: emit instructions with section/function/label boundaries */
	bool in_block = false;
	bool in_section = false;
	for (ut32 i = 0; i < num_entries; i++) {
		if (rz_strbuf_length(&sb) >= NSIS_MAX_SCRIPT_BYTES) {
			rz_strbuf_append(&sb, "; ... truncated at script size limit\n");
			break;
		}

		/* Check if a Section starts at instruction i */
		const NsisSectionSpan *sec_hit = NULL;
		if (sections) {
			void **it;
			rz_pvector_foreach (sections, it) {
				const NsisSectionSpan *sp = *it;
				if (sp->code == i) {
					sec_hit = sp;
					break;
				}
			}
		}

		bool starts_named = named_funcs[i] != NULL || (page_names && page_names[i] != NULL);
		bool starts_func = (marks[i] & NSIS_MARK_FUNC) != 0 || (marks[i] & NSIS_MARK_INITP) != 0;

		if (sec_hit || starts_named || starts_func) {
			if (in_block) {
				rz_strbuf_append(&sb, in_section ? "SectionEnd\n\n" : "FunctionEnd\n\n");
				in_block = false;
				in_section = false;
			}
			if (sec_hit) {
				rz_strbuf_appendf(&sb, "Section \"%s\" ; flags=0x%" PFMT32x ", entries=%" PFMT32u "\n",
					sec_hit->name ? sec_hit->name : "", sec_hit->flags, sec_hit->code_size);
				in_block = true;
				in_section = true;
			} else if (named_funcs[i]) {
				rz_strbuf_appendf(&sb, "Function %s\n", named_funcs[i]);
				in_block = true;
			} else if (page_names && page_names[i]) {
				rz_strbuf_appendf(&sb, "Function %s\n", page_names[i]);
				in_block = true;
			} else if ((marks[i] & NSIS_MARK_INITP) != 0) {
				rz_strbuf_appendf(&sb, "Function InitPluginsDir ; func_%" PFMT32u "\n", i);
				in_block = true;
			} else {
				rz_strbuf_appendf(&sb, "Function func_%" PFMT32u "\n", i);
				in_block = true;
			}
		}

		if ((marks[i] & NSIS_MARK_LABEL) != 0) {
			rz_strbuf_appendf(&sb, "label_%" PFMT32u ":\n", i);
		}
		nsis_emit_instruction(arch, &sb, i, marks, num_entries);
	}

	if (in_block) {
		rz_strbuf_append(&sb, in_section ? "SectionEnd\n" : "FunctionEnd\n");
	}

	rz_pvector_free(sections);
	if (page_names) {
		for (ut32 i = 0; i < num_entries; i++) {
			free(page_names[i]);
		}
		free(page_names);
	}
	free(named_funcs);
	free(marks);

	return rz_strbuf_drain_nofree(&sb);
}
