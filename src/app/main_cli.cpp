// Console front end: one subcommand per operation. M3 moves the commands into the shared command table
// (src/api/, PLAN.md §9) that also drives the MCP server and the GUI command palette.
#include "analysis/program.h"
#include "arch/x86.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

struct CliArgs {
    const wchar_t* at;      // --at <va | symbol>
    u32 count;              // --count <n>
};

typedef int (*CliFn)(Program* p, const CliArgs* a);

static void print_segments(const Program* p) {
    const Image* img = &p->img;
    printf("\nSegments (%u)\n  %-8s  %-16s  %-10s  %-10s  %-10s  flags\n", img->seg_count, "name", "va", "vsize",
           "file_off", "file_size");
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment* s = &img->segs[i];
        printf("  %-8s  %016llX  0x%08X  0x%08X  0x%08X  %c%c%c%s\n", s->name, (unsigned long long)program_va(p, s->rva),
               s->vsize, s->file_off, s->file_size, (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-',
               (s->flags & SEG_EXEC) ? 'x' : '-', (s->flags & SEG_CODE) ? " code" : "");
    }
}

static int cmd_info(Program* p, const CliArgs*) {
    const Image* img = &p->img;
    printf("file       %s\n", p->path);
    printf("format     %s%s, %s, subsystem %u\n", img->arch == ARCH_X64 ? "PE32+" : "PE32", img->is_dll ? " DLL" : "",
           arch_name(img->arch), img->subsystem);
    printf("base       %016llX\n", (unsigned long long)img->base);
    if (img->entry != RVA_NONE) printf("entry      %016llX\n", (unsigned long long)program_va(p, img->entry));
    else printf("entry      none\n");
    printf("size       0x%X in memory, %llu bytes on disk\n", img->mem_size, (unsigned long long)img->file_size);
    printf("timestamp  0x%08X\n", img->timestamp);
    printf("imports    %u\nexports    %u\n", img->import_count, img->export_count);
    printf("analysis   load %.2f ms, linear sweep %.2f ms (%u instructions)\n", p->load_ms, p->sweep_ms, p->insn_count);
    if (img->warnings[0]) printf("warnings   %s\n", img->warnings);
    print_segments(p);
    return 0;
}

static int cmd_segments(Program* p, const CliArgs*) {
    print_segments(p);
    return 0;
}

static int cmd_imports(Program* p, const CliArgs*) {
    const Image* img = &p->img;
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import* im = &img->imports[i];
        if (im->by_ordinal || !im->name) printf("%016llX  %s  #%u\n", (unsigned long long)program_va(p, im->iat), im->dll, im->ordinal);
        else printf("%016llX  %s  %s\n", (unsigned long long)program_va(p, im->iat), im->dll, im->name);
    }
    return 0;
}

static int cmd_exports(Program* p, const CliArgs*) {
    const Image* img = &p->img;
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        const char* name = e->name ? e->name : "";
        if (e->forward) printf("%-16s  %5u  %s -> %s\n", "forward", e->ordinal, name, e->forward);
        else printf("%016llX  %5u  %s\n", (unsigned long long)program_va(p, e->rva), e->ordinal, name);
    }
    return 0;
}

// Address argument: hex VA (with or without 0x) or a symbol name.
static bool parse_address(const Program* p, const wchar_t* s, Rva* out) {
    wchar_t* end = nullptr;
    const u64 va = wcstoull(s, &end, 16);
    if (end && end != s && !*end) {
        *out = program_rva(p, va);
        return *out != RVA_NONE;
    }
    char name[512];
    utf8_from_wide(name, sizeof(name), s);
    for (u32 i = 0; i < p->sym_count; ++i)
        if (!strcmp(p->syms[i].name, name)) { *out = p->syms[i].rva; return true; }
    return false;
}

static int cmd_disasm(Program* p, const CliArgs* a) {
    const Image* img = &p->img;
    Rva rva = img->entry;
    if (a->at && !parse_address(p, a->at, &rva)) {
        fprintf(stderr, "error: address or symbol not found in the image: %ls\n", a->at);
        return 1;
    }
    if (rva == RVA_NONE) {
        fprintf(stderr, "error: no entry point, use --at <address>\n");
        return 1;
    }
    const u32 count = a->count ? a->count : 32;
    char text[256];
    for (u32 i = 0; i < count && rva < img->mem_size; ++i) {
        if (const Symbol* s = program_symbol_at(p, rva)) printf("\n%s:\n", s->name);
        u32 len = program_format_insn(p, rva, text, sizeof(text));
        if (!len) len = 1;
        char bytes[3 * 15 + 1] = {};
        for (u32 b = 0; b < len && b < 10; ++b) snprintf(bytes + b * 3, 4, "%02X ", img->mem[rva + b]);
        printf("  %016llX  %-30s %s\n", (unsigned long long)program_va(p, rva), bytes, text);
        rva += len;
    }
    return 0;
}

struct CliCmd {
    const wchar_t* name;
    const char* usage;
    const char* help;
    CliFn fn;
};

static const CliCmd s_cmds[] = {
    { L"info", "info <file>", "Headers, segments, counts and load timings", cmd_info },
    { L"segments", "segments <file>", "Segment (section) table", cmd_segments },
    { L"imports", "imports <file>", "Imported functions with their IAT slots", cmd_imports },
    { L"exports", "exports <file>", "Exported functions (and forwarders)", cmd_exports },
    { L"disasm", "disasm <file> [--at <va|name>] [--count <n>]", "Disassemble from an address (default: entry, 32)", cmd_disasm },
};

static void print_usage() {
    printf("Usage: peregrine-cli <command> <file> [options]\n\nCommands:\n");
    for (u32 i = 0; i < ARRAY_COUNT(s_cmds); ++i) printf("  %-48s %s\n", s_cmds[i].usage, s_cmds[i].help);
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
    CliArgs args = {};
    for (int i = 3; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--at") && i + 1 < argc) args.at = argv[++i];
        else if (!wcscmp(argv[i], L"--count") && i + 1 < argc) args.count = (u32)wcstoul(argv[++i], nullptr, 10);
        else {
            fprintf(stderr, "error: unknown option '%ls'\n", argv[i]);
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
    const int rc = cmd->fn(&p, &args);
    program_close(&p);
    return rc;
}
