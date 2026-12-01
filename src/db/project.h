#pragma once
// Project files (PLAN.md §6.15): a small JSON file listing programs; each program keeps its own .pgdb.
//   { "format": "peregrine-project", "version": 1,
//     "programs": [ { "name": "app.exe", "path": "app.exe", "db": "app.exe.pgdb" } ] }
// Paths are stored relative to the project file's directory when they are inside it.
#include "core/strpool.h"
#include "core/vec.h"

struct ProjectProgram {
    u32 name;               // StrPool offsets
    u32 path;
    u32 db;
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
u32 project_add(Project* pr, const char* program_path, u32* existing);
bool project_remove(Project* pr, u32 index);
// Program by name, path or decimal index; 0xFFFFFFFF if none.
u32 project_find(const Project* pr, const char* key);
// Absolute paths of a program's binary / database.
void project_program_path(const Project* pr, u32 index, char* out, u32 cap);
void project_db_path(const Project* pr, u32 index, char* out, u32 cap);
bool is_project_file(const char* path);                      // by extension: .pgproj
