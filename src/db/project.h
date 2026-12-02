#pragma once
// Project files (DESIGN.md §6.15): a small JSON file listing programs; each program keeps its own .pgdb.
//   { "format": "peregrine-project", "version": 1,
//     "programs": [ { "name": "app.exe", "path": "app.exe", "db": "app.exe.pgdb" },
//                   { "name": "libc.a(printf.o)", "path": "libc.a", "member": "printf.o", "db": "libc.a#printf.o.pgdb" } ] }
// Paths are stored relative to the project file's directory when they are inside it. A program is a file or one
// member of a container (archive member, fat slice, UEFI module: LoadOptions.member). The runtime side (several
// programs open at once, imports resolved to exports across them) is db/workspace.h.
#include "core/strpool.h"
#include "core/vec.h"

struct ProjectProgram {
    u32 name;               // StrPool offsets
    u32 path;
    u32 db;
    u32 member;             // container member (0 = the whole file)
};

struct Project {
    StrPool pool;
    Vec<ProjectProgram> programs;
    char path[1024];        // UTF-8 path of the project file
};

bool project_init(Project* pr, const char* path);           // empty project to be saved at `path`
void project_free(Project* pr);
bool project_load(Project* pr, const char* path, char* err, u32 err_cap);
bool project_save(const Project* pr, char* err, u32 err_cap);  // atomic (.tmp + rename)
// Adds a program (path relative to the current directory or absolute). Returns its index, or NONE when it is
// already listed (*existing set) or out of memory.
u32 project_add(Project* pr, const char* program_path, u32* existing, const char* member = nullptr);
// Adds every binary a spec names, whether or not the programs import each other: a file, a folder (the PE / ELF /
// Mach-O images in it, not recursive) or a wildcard pattern ("bin\*.dll"). Folder and pattern matches are filtered by
// their header (objects, archives and raw images only when named directly). Returns how many were added; *listed
// counts the ones already in the project. `err` gets the first problem (nothing matched).
u32 project_add_spec(Project* pr, const char* spec, u32* listed, char* err, u32 err_cap);
// Adds the libraries `index` depends on (PE imports / delay imports, ELF DT_NEEDED, Mach-O LC_LOAD_DYLIB) that exist
// next to it, then theirs (breadth first, at most `max` new programs). Returns how many were added; `err` gets the
// first problem (unreadable binary) without stopping.
u32 project_add_dependencies(Project* pr, u32 index, u32 max, char* err, u32 err_cap);
inline const char* project_member(const Project* pr, u32 index) { return strpool_get(&pr->pool, pr->programs.data[index].member); }
bool project_remove(Project* pr, u32 index);
// Program by name, path or decimal index; 0xFFFFFFFF if none.
u32 project_find(const Project* pr, const char* key);
// Absolute paths of a program's binary / database.
void project_program_path(const Project* pr, u32 index, char* out, u32 cap);
void project_db_path(const Project* pr, u32 index, char* out, u32 cap);
bool is_project_file(const char* path);                      // by extension: .pgproj
