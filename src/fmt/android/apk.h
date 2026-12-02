#pragma once
// The apk behind an opened program (docs/MANAGED.md §3.3): the apk's zip listing (directly, or the base apk of a
// .xapk / .apks), its AndroidManifest.xml and resources.arsc parsed on demand, and the manifest summary the
// `manifest` row, the Summary panel and the `android` metadata tables use.
#include "fmt/android/arsc.h"
#include "fmt/container.h"

struct MfSource;

struct ApkView {
    const ContainerList* list;      // the apk's members (null: not an apk)
    ContainerList own;              // storage of `list` when the apk is nested
    const ContainerList* outer;     // the .xapk / .apks around it, or null
    u32 outer_member;               // its entry in `outer`
    AxmlDoc manifest;
    bool have_manifest;
    ArscTable arsc;
    bool have_arsc;
};

// Finds the apk of a program (payload containers + member path), parses the manifest and resources (scratch arena).
bool apk_view_open(const MfSource* s, ApkView* v);
// Same from raw bytes (a .apk / .xapk / .apks file).
bool apk_view_from_bytes(const u8* d, u64 n, Arena* arena, ApkView* v);
// Resolver for axml_attr_text / axml_to_xml: "@string/app_name" for references the table knows (user = ArscTable*).
u32 apk_resolve_ref(void* user, u32 res_id, char* buf, u32 cap);

// Components of a manifest, one row each (activities, activity aliases, services, receivers, providers).
struct ApkComponent {
    const char* kind;               // "activity", "activity-alias", "service", "receiver", "provider"
    char name[256];                 // fully qualified
    bool exported, exported_explicit;
    char permission[160];
    char filters[512];              // "MAIN/LAUNCHER; VIEW/DEFAULT,BROWSABLE https://example.com/app*"
    char extra[160];                // provider authorities, process, target activity
    u32 node;                       // manifest node
};
// Calls fn for every component. Returns the count.
u32 apk_components(const ApkView* v, void (*fn)(void* user, const ApkComponent* c), void* user);
// Package name from the manifest (or "").
u32 apk_package(const ApkView* v, char* buf, u32 cap);
