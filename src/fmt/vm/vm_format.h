#pragma once
// Loaders for managed / bytecode modules (docs/MANAGED.md §2.1-2.3). A format adds itself from its own files:
//
//   VM_FORMAT_REGISTER(row)      standalone modules (.class, .dex, .wasm, .pyc): detect + load. image_load lays the
//                                file out flat (Rva = file offset, one segment) or, for members of a container
//                                (jar / apk / PYZ) whose rows set VFF_BUNDLE, as a bundle image (members back to back,
//                                16-byte aligned, one segment per member, container order) and calls `load` once per
//                                member. The loader only fills the VmModule (fmt/vm/module.h); the generic code then
//                                maps it onto the image (vm_module_finish).
//   VM_IMAGE_HOOK_REGISTER(row)  real images (a PE with a CLR header): runs after the native loader and fills the
//                                module from metadata inside the image (IL bodies keep their real RVAs).
//
// Bundle images are read-only (patching / export of patched files stay native-only). Their layout is versioned
// (VM_LAYOUT_VERSION, saved in the .pgdb): user records are keyed by Rva, so a layout change must migrate them.
#include "fmt/vm/module.h"

struct ContainerList;

constexpr u16 VM_LAYOUT_VERSION = 1;        // bump when flat / bundle placement changes
constexpr u32 VM_BUNDLE_ALIGN = 16;
constexpr u32 VM_BUNDLE_MAX_MEMBERS = 1u << 16;
constexpr u64 VM_IMAGE_MAX = 2 * GiB - 64 * KiB;   // image size cap for flat / bundle layouts

struct VmLoadCtx {
    Image* img;                 // being built: mem / segs / format / isa set by the generic loader
    Arena* arena;               // program arena (everything that outlives the load)
    VmModule* mod;              // the module to fill
    const LoadOptions* opts;
    const char* member;         // bundle: member path inside the container; flat file / real image: null
    u32 member_index;           // bundle: segment index of the member (VmType.member); else 0
    u32 member_count;           // members in this load (1 for a flat file)
};

enum VmFormatFlags : u32 {
    VFF_BUNDLE = 1,             // members of a container form one bundle image (jar, apk, PYZ)
};

struct VmFormatDesc {
    const char* name;           // "Java class", "dex", "WebAssembly", "Python bytecode"
    u8 format;                  // Format (FMT_JAVA_CLASS ...)
    u8 isa;                     // Isa of the code
    u8 style;                   // VmNameStyle for default display names
    u32 flags;                  // VmFormatFlags
    // Strict magic + header check on a whole buffer (runs on every opened file and container member).
    bool (*detect)(const u8* d, u64 n);
    // VFF_BUNDLE: does a container member path look like one of ours ("*.class", "classes*.dex")? Null = detect only.
    bool (*bundle_member)(const char* path);
    // Fills c->mod from the bytes at c->img->mem + base (size bytes; Rva of byte i is base + i). False = the member
    // is skipped with a warning (bundle) / the load fails (flat file).
    bool (*load)(VmLoadCtx* c, Rva base, u32 size);
};

struct VmFormatReg {
    const VmFormatDesc* desc;
    VmFormatReg* next;
};
void vm_format_register(VmFormatReg* r);
struct VmFormatAutoReg {
    VmFormatAutoReg(VmFormatReg* r) { vm_format_register(r); }
};
#define VM_FORMAT_REGISTER(desc)                                     \
    static VmFormatReg desc##_vmf_reg = { &desc, nullptr };          \
    static VmFormatAutoReg desc##_vmf_auto(&desc##_vmf_reg)

struct VmImageHook {
    const char* name;           // ".NET metadata"
    u8 isa;                     // Isa of the module's methods (ISA_CIL)
    u8 style;
    bool (*applies)(const Image* img);       // e.g. PE with a CLR header
    bool (*load)(VmLoadCtx* c);              // fills c->mod; may add IsaRanges itself (img->isa_ranges, arena)
};
struct VmHookReg {
    const VmImageHook* desc;
    VmHookReg* next;
};
void vm_hook_register(VmHookReg* r);
struct VmHookAutoReg {
    VmHookAutoReg(VmHookReg* r) { vm_hook_register(r); }
};
#define VM_IMAGE_HOOK_REGISTER(desc)                                 \
    static VmHookReg desc##_vmh_reg = { &desc, nullptr };            \
    static VmHookAutoReg desc##_vmh_auto(&desc##_vmh_reg)

u32 vm_format_count();
const VmFormatDesc* vm_format_at(u32 i);                    // sorted by Format, then name
const VmFormatDesc* vm_format_detect(const u8* d, u64 n);   // first row whose detect accepts the bytes
const VmFormatDesc* vm_format_of(u8 format);

// Flat-file layout + row->load + vm_module_finish.
bool vm_load_flat(const VmFormatDesc* row, Image* img, Arena* arena, const u8* d, u64 n, const LoadOptions* opts,
                  char* err, u32 err_cap);
// Members of `list` that a VFF_BUNDLE row accepts (by name, then by content).
u32 vm_bundle_count(const ContainerList* list);
// Bundle-image layout of those members + row->load per member + vm_module_finish. False when there are none.
bool vm_load_bundle(Image* img, Arena* arena, const ContainerList* list, const LoadOptions* opts, char* err, u32 err_cap);
// Runs the image hooks that apply to a freshly loaded native image. Never fails the load: problems become warnings.
void vm_run_image_hooks(Image* img, Arena* arena, const LoadOptions* opts);

// For loaders: appends a zero-filled segment of `size` bytes after the image (16-byte aligned; wasm linear memory)
// and returns its Rva (RVA_NONE when it doesn't fit). `long_name` may be null.
Rva vm_add_segment(VmLoadCtx* c, const char* name, const char* long_name, u32 size, u32 flags);
// For loaders: "; "-separated warning on the image (printf-style).
void vm_warn(VmLoadCtx* c, const char* fmt, ...);
