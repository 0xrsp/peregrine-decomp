// Default hive of the virtual registry (reg.h: win_reg_seed_default): the keys ntdll's loader, kernelbase, advapi32 and
// the CRT read on a console program's way to main, with CurrentVersion numbers matching the DLL folder. Absent on
// purpose: Image File Execution Options\<exe> (no debugger / mitigation options), KnownDlls sections (sys_section.cpp).
// {MAJOR} {MINOR} {BUILD} {UBR} {SID} are replaced before loading.
#include "emu/win/reg.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char s_seed[] = R"SEED(
; ---- machine ----
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion]
"ProductName"="Windows 10 Pro"
"EditionID"="Professional"
"InstallationType"="Client"
"CurrentVersion"="6.3"
"CurrentBuild"="{BUILD}"
"CurrentBuildNumber"="{BUILD}"
"CurrentMajorVersionNumber"=dword:{MAJOR}
"CurrentMinorVersionNumber"=dword:{MINOR}
"UBR"=dword:{UBR}
"DisplayVersion"="24H2"
"ReleaseId"="2009"
"BuildLab"="{BUILD}.ge_release.240331-1435"
"BuildLabEx"="{BUILD}.1.amd64fre.ge_release.240331-1435"
"CurrentType"="Multiprocessor Free"
"SystemRoot"="C:\\Windows"
"PathName"="C:\\Windows"
"RegisteredOwner"="User"
"RegisteredOrganization"=""
"ProductId"="00330-80000-00000-AA000"
"InstallDate"=dword:0x67748580
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options]
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\ProfileList]
"ProfilesDirectory"=expand:"%SystemDrive%\\Users"
"Default"=expand:"%SystemDrive%\\Users\\Default"
"Public"=expand:"%SystemDrive%\\Users\\Public"
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\{SID}]
"ProfileImagePath"="C:\\Users\\User"
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Windows]
"LoadAppInit_DLLs"=dword:0
"AppInit_DLLs"=""
[\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Fonts]
[\Registry\Machine\Software\Microsoft\Windows\CurrentVersion]
"ProgramFilesDir"="C:\\Program Files"
"ProgramFilesDir (x86)"="C:\\Program Files (x86)"
"ProgramW6432Dir"="C:\\Program Files"
"CommonFilesDir"="C:\\Program Files\\Common Files"
"CommonFilesDir (x86)"="C:\\Program Files (x86)\\Common Files"
"CommonW6432Dir"="C:\\Program Files\\Common Files"
"ProgramFilesPath"=expand:"%ProgramFiles%"
"DevicePath"=expand:"%SystemRoot%\\inf"
"MediaPathUnexpanded"=expand:"%SystemRoot%\\Media"
[\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\SideBySide]
[\Registry\Machine\Software\Microsoft\Cryptography]
"MachineGuid"="6b1c2a4e-5f3d-4e7a-9c1b-2d3e4f5a6b7c"
[\Registry\Machine\Software\Classes]
[\Registry\Machine\Software\Policies\Microsoft\Windows]
[\Registry\Machine\System\Setup]
"SystemSetupInProgress"=dword:0
"SetupType"=dword:0
[\Registry\Machine\System\CurrentControlSet\Control]
"SystemStartOptions"=" NOEXECUTE=OPTIN"
"WaitToKillServiceTimeout"="5000"
[\Registry\Machine\System\CurrentControlSet\Control\ProductOptions]
"ProductType"="WinNT"
"ProductSuite"=multi:"Terminal Server"
[\Registry\Machine\System\CurrentControlSet\Control\ComputerName\ComputerName]
"ComputerName"="DESKTOP-PG01"
[\Registry\Machine\System\CurrentControlSet\Control\ComputerName\ActiveComputerName]
"ComputerName"="DESKTOP-PG01"
[\Registry\Machine\System\CurrentControlSet\Control\Session Manager]
"SafeDllSearchMode"=dword:1
"CWDIllegalInDllSearch"=dword:0
"ProtectionMode"=dword:1
"CriticalSectionTimeout"=dword:0x278d00
"GlobalFlag"=dword:0
"ObjectDirectories"=multi:"\\Windows","\\RPC Control"
[\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Environment]
"ComSpec"=expand:"%SystemRoot%\\system32\\cmd.exe"
"NUMBER_OF_PROCESSORS"="1"
"OS"="Windows_NT"
"Path"=expand:"%SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem"
"PATHEXT"=".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"
"PROCESSOR_ARCHITECTURE"="AMD64"
"PROCESSOR_IDENTIFIER"="Intel64 Family 6 Model 44 Stepping 2, GenuineIntel"
"PROCESSOR_LEVEL"="6"
"PROCESSOR_REVISION"="2c02"
"TEMP"=expand:"%SystemRoot%\\TEMP"
"TMP"=expand:"%SystemRoot%\\TEMP"
"USERNAME"="SYSTEM"
"windir"=expand:"%SystemRoot%"
[\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Kernel]
[\Registry\Machine\System\CurrentControlSet\Control\Session Manager\Memory Management]
"FeatureSettings"=dword:0
[\Registry\Machine\System\CurrentControlSet\Control\Session Manager\DOS Devices]
"NUL"="\\Device\\Null"
[\Registry\Machine\System\CurrentControlSet\Control\Nls\CodePage]
"ACP"="1252"
"OEMCP"="437"
"MACCP"="10000"
"1252"="c_1252.nls"
"437"="c_437.nls"
"65001"=""
[\Registry\Machine\System\CurrentControlSet\Control\Nls\Language]
"Default"="0409"
"InstallLanguage"="0409"
[\Registry\Machine\System\CurrentControlSet\Control\Nls\Locale]
"(Default)"="00000409"
"00000409"="1"
[\Registry\Machine\System\CurrentControlSet\Control\Nls\Sorting\Versions]
""="00060305"
[\Registry\Machine\System\CurrentControlSet\Control\MUI\UILanguages\en-US]
"LCID"=dword:0x409
"Type"=dword:0x92
[\Registry\Machine\System\CurrentControlSet\Control\TimeZoneInformation]
"TimeZoneKeyName"="UTC"
"Bias"=dword:0
"ActiveTimeBias"=dword:0
"DaylightBias"=dword:0
"StandardBias"=dword:0
"StandardName"="Coordinated Universal Time"
"DaylightName"="Coordinated Universal Time"
"DynamicDaylightTimeDisabled"=dword:0
[\Registry\Machine\System\CurrentControlSet\Control\NetworkProvider\HwOrder]
"ProviderOrder"="RDPNP,LanmanWorkstation,webclient"
[\Registry\Machine\System\CurrentControlSet\Control\NetworkProvider\Order]
"ProviderOrder"="RDPNP,LanmanWorkstation,webclient"
[\Registry\Machine\System\CurrentControlSet\Control\NetworkProvider\ProviderOrder]
"RDPNP"=dword:1
"LanmanWorkstation"=dword:2
"webclient"=dword:3
[\Registry\Machine\System\CurrentControlSet\Services\Tcpip\Parameters]
"Hostname"="DESKTOP-PG01"
"Domain"=""
"NV Hostname"="DESKTOP-PG01"
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters]
"WinSock_Registry_Version"="2.0"
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9]
"Num_Catalog_Entries64"=dword:0
"Num_Catalog_Entries"=dword:0
"Next_Catalog_Entry_ID"=dword:0x3e9
"Serial_Access_Num"=dword:1
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64]
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries]
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5]
"Num_Catalog_Entries64"=dword:0
"Num_Catalog_Entries"=dword:0
"Serial_Access_Num"=dword:1
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64]
[\Registry\Machine\System\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries]
[\Registry\Machine\Hardware\Description\System\CentralProcessor\0]
"ProcessorNameString"="Peregrine Emulated x86-64 CPU"
"Identifier"="Intel64 Family 6 Model 44 Stepping 2"
"VendorIdentifier"="GenuineIntel"
"~MHz"=dword:3000
"FeatureSet"=dword:0x3d1b3fff
[\Registry\Machine\Hardware\Description\System\BIOS]
"SystemManufacturer"="Peregrine"
"SystemProductName"="Sandbox"
[\Registry\Machine\Sam]
[\Registry\Machine\Security]
; ---- users ----
[\Registry\User\{SID}\Environment]
"TEMP"=expand:"%USERPROFILE%\\AppData\\Local\\Temp"
"TMP"=expand:"%USERPROFILE%\\AppData\\Local\\Temp"
"Path"=expand:"%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;"
[\Registry\User\{SID}\Volatile Environment]
"USERNAME"="User"
"USERDOMAIN"="DESKTOP-PG01"
"USERPROFILE"="C:\\Users\\User"
"HOMEDRIVE"="C:"
"HOMEPATH"="\\Users\\User"
"APPDATA"="C:\\Users\\User\\AppData\\Roaming"
"LOCALAPPDATA"="C:\\Users\\User\\AppData\\Local"
[\Registry\User\{SID}\Control Panel\International]
"Locale"="00000409"
"LocaleName"="en-US"
"sDecimal"="."
"sThousand"=","
"sShortDate"="M/d/yyyy"
"sLongDate"="dddd, MMMM d, yyyy"
"sTimeFormat"="h:mm:ss tt"
"iCountry"="1"
"sCountry"="United States"
"sLanguage"="ENU"
[\Registry\User\{SID}\Control Panel\Desktop]
"PreferredUILanguages"=multi:"en-US"
[\Registry\User\{SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders]
"Desktop"="C:\\Users\\User\\Desktop"
"Personal"="C:\\Users\\User\\Documents"
"AppData"="C:\\Users\\User\\AppData\\Roaming"
"Local AppData"="C:\\Users\\User\\AppData\\Local"
[\Registry\User\{SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders]
"Desktop"=expand:"%USERPROFILE%\\Desktop"
"Personal"=expand:"%USERPROFILE%\\Documents"
"AppData"=expand:"%USERPROFILE%\\AppData\\Roaming"
"Local AppData"=expand:"%USERPROFILE%\\AppData\\Local"
[\Registry\User\{SID}\Software\Classes]
[\Registry\User\{SID}\Console]
[\Registry\User\.Default\Environment]
"TEMP"=expand:"%USERPROFILE%\\AppData\\Local\\Temp"
"TMP"=expand:"%USERPROFILE%\\AppData\\Local\\Temp"
[\Registry\User\.Default\Control Panel\International]
"Locale"="00000409"
"LocaleName"="en-US"
)SEED";

// Replaces {KEY} tokens; returns a heap string.
char* expand(const char* src, const char* const* keys, const char* const* vals, u32 n) {
    const size_t cap = strlen(src) * 2 + 4096;
    char* out = (char*)malloc(cap);
    if (!out) return nullptr;
    size_t o = 0;
    for (const char* s = src; *s;) {
        bool hit = false;
        if (*s == '{')
            for (u32 i = 0; i < n; ++i) {
                const size_t kl = strlen(keys[i]);
                if (!strncmp(s, keys[i], kl)) {
                    const size_t vl = strlen(vals[i]);
                    if (o + vl + 1 >= cap) {
                        free(out);
                        return nullptr;
                    }
                    memcpy(out + o, vals[i], vl);
                    o += vl;
                    s += kl;
                    hit = true;
                    break;
                }
            }
        if (!hit) {
            if (o + 2 >= cap) {
                free(out);
                return nullptr;
            }
            out[o++] = *s++;
        }
    }
    out[o] = 0;
    return out;
}

}  // namespace

bool win_reg_seed_default(WinReg* r, u32 major, u32 minor, u32 build, u32 ubr, const char* user_sid) {
    char smaj[16], smin[16], sbuild[16], subr[16];
    snprintf(smaj, sizeof(smaj), "%u", major);
    snprintf(smin, sizeof(smin), "%u", minor);
    snprintf(sbuild, sizeof(sbuild), "%u", build);
    snprintf(subr, sizeof(subr), "%u", ubr);
    const char* keys[] = { "{MAJOR}", "{MINOR}", "{BUILD}", "{UBR}", "{SID}" };
    const char* vals[] = { smaj, smin, sbuild, subr, user_sid ? user_sid : ".Default" };
    char* text = expand(s_seed, keys, vals, 5);
    if (!text) return false;
    const bool ok = win_reg_load_text(r, text);
    free(text);
    return ok;
}
