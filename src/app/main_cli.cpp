// Console front end: one subcommand per operation. M3 moves the commands into the shared command table
// (src/api/, PLAN.md §9) that also drives the MCP server and the GUI command palette.
#include "analysis/analysis.h"
#include "arch/x86.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

struct CliArgs {
    const char* at;         // --at <va | name>, or the positional address of xrefs
    u32 count;              // --count <n>
    bool func;              // --func: whole function
    const char* filter;     // --filter <substring>
    u32 min;                // --min <chars>
};

typedef int (*CliFn)(const Program* p, const Analysis* a, const CliArgs* args);

static u64 va(const Program* p, Rva rva) { return program_va(p, rva); }

static bool matches(const char* text, const char* filter) {
    return !filter || (text && strstr(text, filter));
}

static void print_segments(const Program* p) {
    const Image* img = &p->img;
    printf("\nSegments (%u)\n  %-8s  %-16s  %-10s  %-10s  %-10s  flags\n", img->seg_count, "name", "va", "vsize",
           "file_off", "file_size");
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment* s = &img->segs[i];
        printf("  %-8s  %016llX  0x%08X  0x%08X  0x%08X  %c%c%c%s\n", s->name, (unsigned long long)va(p, s->rva), s->vsize,
               s->file_off, s->file_size, (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-',
               (s->flags & SEG_EXEC) ? 'x' : '-', (s->flags & SEG_CODE) ? " code" : "");
    }
}

static int cmd_info(const Program* p, const Analysis* a, const CliArgs*) {
    const Image* img = &p->img;
    printf("file        %s\n", p->path);
    printf("format      %s%s, %s, subsystem %u\n", img->arch == ARCH_X64 ? "PE32+" : "PE32", img->is_dll ? " DLL" : "",
           arch_name(img->arch), img->subsystem);
    printf("base        %016llX\n", (unsigned long long)img->base);
    if (img->entry != RVA_NONE) printf("entry       %016llX\n", (unsigned long long)va(p, img->entry));
    else printf("entry       none\n");
    printf("size        0x%X in memory, %llu bytes on disk\n", img->mem_size, (unsigned long long)img->file_size);
    printf("timestamp   0x%08X\n", img->timestamp);
    u32 delayed = 0;
    for (u32 i = 0; i < img->import_count; ++i) delayed += img->imports[i].delayed;
    printf("imports     %u (%u delay-loaded)\nexports     %u\n", img->import_count, delayed, img->export_count);
    printf("pdata       %u entries\nrelocs      %u\ntls         %u callbacks\ncfg         %u targets\nsafeseh     %u handlers\n",
           img->rtfunc_count, img->reloc_count, img->tls_count, img->guard_count, img->seh_count);
    if (img->security_cookie != RVA_NONE) printf("cookie      %016llX\n", (unsigned long long)va(p, img->security_cookie));
    if (img->debug.present) {
        const u8* g = img->debug.guid;
        printf("pdb         %s  {%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X} age %u\n",
               img->debug.pdb_path, g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13],
               g[14], g[15], img->debug.age);
    }
    if (img->warnings[0]) printf("warnings    %s\n", img->warnings);
    const AnalysisStats& s = a->stats;
    printf("\nfunctions   %u (%u noreturn)\nblocks      %u\ninstructions %u\nxrefs       %u\nstrings     %u\n",
           a->func_count, s.noreturn_funcs, a->block_count, a->insn_count, a->xref_count, a->string_count);
    printf("switches    %u recovered, %u indirect jumps unresolved, %u bad paths\n", s.switches, s.indirect_jumps, s.bad_paths);
    printf("timing      load %.2f ms, discovery %.2f ms, cfg %.2f ms (%u rounds), xrefs %.2f ms, strings %.2f ms, total %.2f ms\n",
           p->load_ms, s.ms_discover, s.ms_cfg, s.rounds, s.ms_xrefs, s.ms_strings, p->load_ms + s.ms_total);
    print_segments(p);
    return 0;
}

static int cmd_segments(const Program* p, const Analysis*, const CliArgs*) {
    print_segments(p);
    return 0;
}

static int cmd_imports(const Program* p, const Analysis*, const CliArgs* args) {
    const Image* img = &p->img;
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import* im = &img->imports[i];
        if (!matches(im->name, args->filter) && !matches(im->dll, args->filter)) continue;
        const char* delay = im->delayed ? "  (delay)" : "";
        if (im->by_ordinal || !im->name) printf("%016llX  %s  #%u%s\n", (unsigned long long)va(p, im->iat), im->dll, im->ordinal, delay);
        else printf("%016llX  %s  %s%s\n", (unsigned long long)va(p, im->iat), im->dll, im->name, delay);
    }
    return 0;
}

static int cmd_exports(const Program* p, const Analysis*, const CliArgs* args) {
    const Image* img = &p->img;
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        const char* name = e->name ? e->name : "";
        if (!matches(name, args->filter)) continue;
        if (e->forward) printf("%-16s  %5u  %s -> %s\n", "forward", e->ordinal, name, e->forward);
        else printf("%016llX  %5u  %s\n", (unsigned long long)va(p, e->rva), e->ordinal, name);
    }
    return 0;
}

static int cmd_funcs(const Program* p, const Analysis* a, const CliArgs* args) {
    char buf[256], flags[16];
    printf("%-16s  %8s  %6s  %6s  %-6s  %s\n", "address", "size", "blocks", "insns", "flags", "name");
    u32 shown = 0;
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        const char* name = an_func_name(a, f, buf, sizeof(buf));
        if (!matches(name, args->filter)) continue;
        printf("%016llX  %8X  %6u  %6u  %-6s  %s\n", (unsigned long long)va(p, fn.start), fn.end - fn.start, fn.block_count,
               fn.insn_count, func_flag_letters(fn.flags, flags, sizeof(flags)), name);
        ++shown;
    }
    printf("%u of %u functions  (flags: E entry, X export, P pdata, C called, T tls, G cfg, S seh, D data ptr, "
           "B tail-jump target, O orphan, N noreturn, J thunk)\n", shown, a->func_count);
    return 0;
}

static Rva resolve_or_complain(const Analysis* a, const char* text) {
    const Rva rva = an_resolve(a, text);
    if (rva == RVA_NONE) fprintf(stderr, "error: address or name not found in the image: %s\n", text);
    return rva;
}

// One listing line: label, address, bytes, instruction, comment (string contents / xref count).
static void print_insn(const Analysis* a, Rva rva, u32* len_out) {
    const Program* p = a->prog;
    const Image* img = &p->img;
    char name[256], text[256], bytes[3 * 10 + 2] = {};
    const u32 f = an_func_at(a, rva);
    if (f != NONE) {
        char flags[16];
        const Func& fn = a->funcs[f];
        printf("\n; ---- %s  (%u blocks, %u instructions, %s)\n", an_func_name(a, f, name, sizeof(name)), fn.block_count,
               fn.insn_count, func_flag_letters(fn.flags, flags, sizeof(flags)));
    }
    if (const char* label = an_name_at(a, rva, name, sizeof(name))) printf("%s:\n", label);
    u32 len = an_format_insn(a, rva, text, sizeof(text));
    if (!len) len = 1;
    for (u32 b = 0; b < len && b < 10; ++b) snprintf(bytes + b * 3, 4, "%02X ", img->mem[rva + b]);
    char comment[200] = {};
    const u32 i = an_insn_at(a, rva);
    if (i != NONE && a->insns[i].target != RVA_NONE) {
        const u32 s = an_string_at(a, a->insns[i].target);
        if (s != NONE) {
            char str[160];
            an_string_text(a, s, str, sizeof(str));
            snprintf(comment, sizeof(comment), "  ; %s\"%s\"", a->strings[s].enc == STR_UTF16 ? "L" : "", str);
        }
    }
    printf("  %016llX  %-30s %s%s\n", (unsigned long long)va(p, rva), bytes, text, comment);
    *len_out = len;
}

static int cmd_disasm(const Program* p, const Analysis* a, const CliArgs* args) {
    Rva rva = p->img.entry;
    if (args->at && (rva = resolve_or_complain(a, args->at)) == RVA_NONE) return 1;
    if (rva == RVA_NONE) {
        fprintf(stderr, "error: no entry point, use --at <address>\n");
        return 1;
    }
    if (args->func) {
        const u32 f = an_func_containing(a, rva);
        if (f == NONE) {
            fprintf(stderr, "error: no function contains %016llX\n", (unsigned long long)va(p, rva));
            return 1;
        }
        const Func& fn = a->funcs[f];
        for (u32 bi = fn.first_block; bi < fn.first_block + fn.block_count; ++bi) {
            const Block& blk = a->blocks[bi];
            for (u32 k = 0; k < blk.insn_count; ++k) {
                u32 len;
                print_insn(a, a->insns[blk.first_insn + k].rva, &len);
            }
            if (blk.flags & BLK_TAILCALL) printf("  ; tail call\n");
            if (blk.flags & BLK_INDIRECT) printf("  ; unresolved indirect jump\n");
            if (blk.flags & BLK_SWITCH) printf("  ; switch: %u cases\n", blk.edge_count);
        }
        return 0;
    }
    const u32 count = args->count ? args->count : 32;
    for (u32 i = 0; i < count && rva < p->img.mem_size; ++i) {
        u32 len;
        print_insn(a, rva, &len);
        rva += len;
    }
    return 0;
}

static int cmd_xrefs(const Program* p, const Analysis* a, const CliArgs* args) {
    if (!args->at) {
        fprintf(stderr, "usage: peregrine-cli xrefs <file> <address|name>\n");
        return 1;
    }
    const Rva rva = resolve_or_complain(a, args->at);
    if (rva == RVA_NONE) return 1;
    char name[256], fname[256];
    const char* label = an_name_at(a, rva, name, sizeof(name));
    printf("xrefs to %016llX %s\n", (unsigned long long)va(p, rva), label ? label : "");
    u32 first = 0;
    const u32 n_to = an_xrefs_to(a, rva, &first);
    for (u32 i = 0; i < n_to; ++i) {
        const Xref& x = a->xrefs[first + i];
        const u32 f = an_func_containing(a, x.from);
        printf("  %-6s from %016llX  %s\n", xref_kind_name(x.kind), (unsigned long long)va(p, x.from),
               f != NONE ? an_func_name(a, f, fname, sizeof(fname)) : "");
    }
    // From: the instruction (or data item) at rva; for a function start, everything the function references.
    const u32 f = an_func_at(a, rva);
    u32 n_from = 0;
    printf("xrefs from %s\n", f != NONE ? "the function" : "this address");
    auto print_from = [&](Rva from) {
        u32 ff = 0;
        const u32 n = an_xrefs_from(a, from, &ff);
        for (u32 i = 0; i < n; ++i) {
            const Xref& x = a->xrefs[a->xrefs_by_from[ff + i]];
            const char* to = an_name_at(a, x.to, name, sizeof(name));
            printf("  %-6s to   %016llX  %s   (at %016llX)\n", xref_kind_name(x.kind), (unsigned long long)va(p, x.to),
                   to ? to : "", (unsigned long long)va(p, x.from));
        }
        n_from += n;
    };
    if (f != NONE) {
        const Func& fn = a->funcs[f];
        for (u32 bi = fn.first_block; bi < fn.first_block + fn.block_count; ++bi)
            for (u32 k = 0; k < a->blocks[bi].insn_count; ++k) print_from(a->insns[a->blocks[bi].first_insn + k].rva);
    } else {
        print_from(rva);
    }
    printf("%u to, %u from\n", n_to, n_from);
    return 0;
}

static int cmd_strings(const Program* p, const Analysis* a, const CliArgs* args) {
    char text[512];
    u32 shown = 0;
    for (u32 i = 0; i < a->string_count; ++i) {
        const StrLit& s = a->strings[i];
        if (args->min && s.len < args->min) continue;
        an_string_text(a, i, text, sizeof(text));
        if (!matches(text, args->filter)) continue;
        u32 first;
        const u32 refs = an_xrefs_to(a, s.rva, &first);
        printf("%016llX  %-5s %4u refs  \"%s\"\n", (unsigned long long)va(p, s.rva), s.enc == STR_UTF16 ? "utf16" : "ascii",
               refs, text);
        ++shown;
    }
    printf("%u of %u strings\n", shown, a->string_count);
    return 0;
}

struct CliCmd {
    const wchar_t* name;
    const char* usage;
    const char* help;
    CliFn fn;
    bool analyze;           // needs the auto-analysis
};

static const CliCmd s_cmds[] = {
    { L"info", "info <file>", "Headers, directories, analysis summary and timings", cmd_info, true },
    { L"segments", "segments <file>", "Segment (section) table", cmd_segments, false },
    { L"imports", "imports <file> [--filter S]", "Imported functions with their IAT slots", cmd_imports, false },
    { L"exports", "exports <file> [--filter S]", "Exported functions (and forwarders)", cmd_exports, false },
    { L"funcs", "funcs <file> [--filter S]", "Functions found by the analysis", cmd_funcs, true },
    { L"disasm", "disasm <file> [--at <va|name>] [--count N | --func]", "Disassemble from an address or a whole function", cmd_disasm, true },
    { L"xrefs", "xrefs <file> <va|name>", "References to and from an address or function", cmd_xrefs, true },
    { L"strings", "strings <file> [--min N] [--filter S]", "String literals with reference counts", cmd_strings, true },
};

static void print_usage() {
    printf("Usage: peregrine-cli <command> <file> [options]\n\nCommands:\n");
    for (u32 i = 0; i < ARRAY_COUNT(s_cmds); ++i) printf("  %-56s %s\n", s_cmds[i].usage, s_cmds[i].help);
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 2 || !wcscmp(argv[1], L"-h") || !wcscmp(argv[1], L"--help")) {
        print_usage();
        return argc < 2 ? 1 : 0;
    }
    const CliCmd* cmd = nullptr;
    for (u32 i = 0; i < ARRAY_COUNT(s_cmds); ++i)
        if (!wcscmp(argv[1], s_cmds[i].name)) cmd = &s_cmds[i];
    if (!cmd) {
        fprintf(stderr, "error: unknown command '%ls'\n\n", argv[1]);
        print_usage();
        return 1;
    }
    if (argc < 3) {
        fprintf(stderr, "usage: peregrine-cli %s\n", cmd->usage);
        return 1;
    }
    // Arguments as UTF-8 (names may be non-ASCII); they live until exit.
    static char argbuf[64][1024];
    CliArgs args = {};
    for (int i = 3; i < argc && i < 64; ++i) {
        utf8_from_wide(argbuf[i], sizeof(argbuf[i]), argv[i]);
        const char* s = argbuf[i];
        const bool has_value = i + 1 < argc && i + 1 < 64;
        if (has_value) utf8_from_wide(argbuf[i + 1], sizeof(argbuf[i + 1]), argv[i + 1]);
        if (!strcmp(s, "--at") && has_value) args.at = argbuf[++i];
        else if (!strcmp(s, "--count") && has_value) args.count = (u32)strtoul(argbuf[++i], nullptr, 10);
        else if (!strcmp(s, "--filter") && has_value) args.filter = argbuf[++i];
        else if (!strcmp(s, "--min") && has_value) args.min = (u32)strtoul(argbuf[++i], nullptr, 10);
        else if (!strcmp(s, "--func")) args.func = true;
        else if (s[0] != '-' && !args.at) args.at = s;      // positional address (xrefs)
        else {
            fprintf(stderr, "error: unknown option '%s'\n", s);
            return 1;
        }
    }

    x86_init();
    Program p;
    char err[256];
    if (!program_open(&p, argv[2], err, sizeof(err))) {
        fprintf(stderr, "error: %ls: %s\n", argv[2], err);
        return 1;
    }
    Analysis a = {};
    a.prog = &p;
    if (cmd->analyze && !analysis_run(&p, &a, nullptr)) {
        fprintf(stderr, "error: analysis failed (out of memory)\n");
        program_close(&p);
        return 1;
    }
    const int rc = cmd->fn(&p, &a, &args);
    analysis_free(&a);
    program_close(&p);
    return rc;
}
