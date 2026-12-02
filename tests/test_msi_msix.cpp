// MSIX / AppX manifest provider (docs/MANAGED.md §3.11): synthetic packages / bundles built in memory (stored zips),
// opened as programs (the first executable is the image, the package stays the payload), manifest checked.
#include "test.h"
#include "test_msi_util.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char MSIX_MANIFEST[] =
    "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
    "<!-- test package -->\n"
    "<Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"\n"
    "         xmlns:uap=\"http://schemas.microsoft.com/appx/manifest/uap/windows10\"\n"
    "         xmlns:rescap=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities\"\n"
    "         xmlns:desktop=\"http://schemas.microsoft.com/appx/manifest/desktop/windows10\">\n"
    "  <Identity Name=\"Peregrine.MsixFixture\" Publisher=\"CN=Peregrine &amp; Co\" Version=\"1.2.3.0\" ProcessorArchitecture=\"x64\"/>\n"
    "  <Properties>\n"
    "    <DisplayName>Peregrine MSIX fixture</DisplayName>\n"
    "    <PublisherDisplayName>Peregrine fixtures</PublisherDisplayName>\n"
    "    <Logo>Assets\\logo.png</Logo>\n"
    "  </Properties>\n"
    "  <Dependencies>\n"
    "    <TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.17763.0\" MaxVersionTested=\"10.0.22621.0\"/>\n"
    "    <PackageDependency Name=\"Microsoft.VCLibs.140.00\" MinVersion=\"14.0.30704.0\" Publisher=\"CN=Microsoft\"/>\n"
    "  </Dependencies>\n"
    "  <Capabilities>\n"
    "    <Capability Name=\"internetClient\"/>\n"
    "    <rescap:Capability Name=\"runFullTrust\"/>\n"
    "    <DeviceCapability Name=\"webcam\"/>\n"
    "  </Capabilities>\n"
    "  <Applications>\n"
    "    <Application Id=\"App\" Executable=\"app.exe\" EntryPoint=\"Windows.FullTrustApplication\">\n"
    "      <uap:VisualElements DisplayName=\"Peregrine\" Description=\"d\" BackgroundColor=\"transparent\"/>\n"
    "      <Extensions>\n"
    "        <desktop:Extension Category=\"windows.startupTask\" Executable=\"app.exe\" EntryPoint=\"Windows.FullTrustApplication\">\n"
    "          <desktop:StartupTask TaskId=\"PgStart\" Enabled=\"true\" DisplayName=\"x\"/>\n"
    "        </desktop:Extension>\n"
    "      </Extensions>\n"
    "    </Application>\n"
    "  </Applications>\n"
    "</Package>\n";

const char BLOCKMAP[] = "<?xml version=\"1.0\"?><BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" "
                        "HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\"></BlockMap>";

const char BUNDLE_MANIFEST[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    "<Bundle xmlns=\"http://schemas.microsoft.com/appx/2013/bundle\" SchemaVersion=\"5.0\">"
    "<Identity Name=\"Peregrine.Bundle\" Publisher=\"CN=P\" Version=\"2.0.0.0\"/>"
    "<Packages>"
    "<Package Type=\"application\" Version=\"2.0.0.0\" Architecture=\"x64\" FileName=\"app_x64.msix\" Offset=\"0\" Size=\"1\"/>"
    "<Package Type=\"application\" Version=\"2.0.0.0\" Architecture=\"x86\" FileName=\"app_x86.msix\" Offset=\"0\" Size=\"1\"/>"
    "</Packages></Bundle>";

void manifest_text(const u8* d, u64 n, char* out, u32 cap, bool* opened) {
    out[0] = 0;
    Program p;
    char err[256];
    *opened = program_open_buffer(&p, d, n, "pkg.msix", err, sizeof(err));
    if (!*opened) return;
    Arena a;
    arena_init(&a, 1 * GiB);
    MfSource src = { &p.img, p.payloads, p.payload_count, "pkg.msix", &a };
    MfDoc doc;
    mf_init(&doc, &a);
    mf_build_manifest(&src, &doc);
    u32 o = 0;
    for (u32 i = 0; i < doc.nodes.count && o + 2 < cap; ++i)
        o += (u32)snprintf(out + o, cap - o, "%s=%s\n", doc.nodes.data[i].key ? doc.nodes.data[i].key : "",
                           doc.nodes.data[i].value ? doc.nodes.data[i].value : "");
    mf_free(&doc);
    arena_free(&a);
    program_close(&p);
}

}  // namespace

TEST(test_msix_manifest, "msix: AppxManifest.xml / AppxBundleManifest.xml") {
    char pe_path[1024];
    u64 pn = 0;
    u8* pe = tm_read_file(fixture_path("basic_x64_o2.exe", pe_path, sizeof(pe_path)), &pn);
    CHECK(pe != nullptr);
    if (!pe) return;
    static const u8 sig[] = { 'P', 'K', 'C', 'X', 1, 2, 3 };
    const TestZipEntry pkg[] = {
        { "[Content_Types].xml", (const u8*)"<Types/>", 8 },
        { "AppxManifest.xml", (const u8*)MSIX_MANIFEST, sizeof(MSIX_MANIFEST) - 1 },
        { "AppxBlockMap.xml", (const u8*)BLOCKMAP, sizeof(BLOCKMAP) - 1 },
        { "AppxSignature.p7x", sig, sizeof(sig) },
        { "app.exe", pe, pn },
    };
    u64 n = 0;
    u8* z = test_zip_build(pkg, ARRAY_COUNT(pkg), &n);
    char* text = (char*)malloc(1 << 16);
    bool opened = false;
    manifest_text(z, n, text, 1 << 16, &opened);
    CHECK(opened);
    const char* want[] = {
        "Name=Peregrine.MsixFixture", "Publisher=CN=Peregrine & Co", "Version=1.2.3.0", "ProcessorArchitecture=x64",
        "DisplayName=Peregrine MSIX fixture", "PublisherDisplayName=Peregrine fixtures", "Logo=Assets\\logo.png",
        "=Windows.Desktop (min 10.0.17763.0, tested 10.0.22621.0)", "=Microsoft.VCLibs.140.00 14.0.30704.0",
        "=internetClient\n", "=runFullTrust (restricted)", "=webcam (device)",
        "=App: app.exe (entry point Windows.FullTrustApplication)", "=windows.startupTask (app.exe)",
        "signature=AppxSignature.p7x present", "block map hash=http://www.w3.org/2001/04/xmlenc#sha256", "files=5",
        "holds=msix",
    };
    for (const char* w : want) CHECKF(strstr(text, w) != nullptr, "msix manifest lacks '%s'", w);
    free(z);
    // A bundle.
    const TestZipEntry bun[] = {
        { "AppxMetadata/AppxBundleManifest.xml", (const u8*)BUNDLE_MANIFEST, sizeof(BUNDLE_MANIFEST) - 1 },
        { "app_x64.msix", pe, 64 },
    };
    z = test_zip_build(bun, ARRAY_COUNT(bun), &n);
    manifest_text(z, n, text, 1 << 16, &opened);
    if (opened) {
        CHECK(strstr(text, "MSIX bundle=") != nullptr);
        CHECK(strstr(text, "Name=Peregrine.Bundle") != nullptr);
        CHECK(strstr(text, "=app_x64.msix: application x64 2.0.0.0") != nullptr);
        CHECK(strstr(text, "signature=unsigned") != nullptr);
    }
    free(z);
    // Malformed XML never crashes: every prefix of the manifest.
    for (u32 cut = 0; cut < sizeof(MSIX_MANIFEST) - 1; cut += 7) {
        const TestZipEntry bad[] = { { "AppxManifest.xml", (const u8*)MSIX_MANIFEST, cut }, { "app.exe", pe, pn } };
        z = test_zip_build(bad, 2, &n);
        manifest_text(z, n, text, 1 << 16, &opened);
        free(z);
    }
    free(text);
    free(pe);
}
