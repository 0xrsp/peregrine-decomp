// Inno Setup record layouts per setup-data version (fmt/installer/inno.h), written from the published record
// declarations (Struct.pas of each release). Serialized records: every String field (in declaration order), then
// every AnsiString, then the remaining packed fields as raw bytes. Add a version: one InnoVersionLayouts row, reusing
// the record tables that did not change.
#include "fmt/installer/inno.h"
#include <string.h>

namespace {

#define F(name, kind) { name, kind, 0, IFB_ALL, nullptr, 0xFF }
#define FA(name, kind, arg) { name, kind, arg, IFB_ALL, nullptr, 0xFF }
#define FB(name, kind, arg, build) { name, kind, arg, build, nullptr, 0xFF }
#define FS(name, n, names) { name, IF_SET, n, IFB_ALL, names, 0xFF }
#define VERS F("MinVersion", IF_VER), F("OnlyBelowVersion", IF_VER)
#define L(name, arr) { name, arr, (u32)(sizeof(arr) / sizeof(arr[0])) }

// ---- option names (Inno script flag names) ----

const char* const s_hdr_opts_55[] = {
    "disablestartupprompt", "createappdir", "allownoicons", "alwaysrestart", "alwaysusepersonalgroup", "windowvisible",
    "windowshowcaption", "windowresizable", "windowstartmaximized", "enabledirdoesntexistwarning", "password",
    "allowrootdirectory", "disablefinishedpage", "changesassociations", "usepreviousappdir", "backcolorhorizontal",
    "usepreviousgroup", "updateuninstalllogappname", "useprevioussetuptype", "disablereadymemo",
    "alwaysshowcomponentslist", "flatcomponentslist", "showcomponentsizes", "useprevioustasks", "disablereadypage",
    "alwaysshowdironreadypage", "alwaysshowgrouponreadypage", "allowuncpath", "userinfopage", "useprevioususerinfo",
    "uninstallrestartcomputer", "restartifneededbyrun", "showtaskstreelines", "allowcancelduringinstall",
    "wizardimagestretch", "appenddefaultdirname", "appenddefaultgroupname", "encryptionused", "changesenvironment",
    "setuplogging", "signeduninstaller", "usepreviouslanguage", "disablewelcomepage", "closeapplications",
    "restartapplications", "allownetworkdrive", "forcecloseapplications", nullptr,
};
const char* const s_hdr_opts_60[] = {
    "disablestartupprompt", "createappdir", "allownoicons", "alwaysrestart", "alwaysusepersonalgroup", "windowvisible",
    "windowshowcaption", "windowresizable", "windowstartmaximized", "enabledirdoesntexistwarning", "password",
    "allowrootdirectory", "disablefinishedpage", "usepreviousappdir", "backcolorhorizontal", "usepreviousgroup",
    "updateuninstalllogappname", "useprevioussetuptype", "disablereadymemo", "alwaysshowcomponentslist",
    "flatcomponentslist", "showcomponentsizes", "useprevioustasks", "disablereadypage", "alwaysshowdironreadypage",
    "alwaysshowgrouponreadypage", "allowuncpath", "userinfopage", "useprevioususerinfo", "uninstallrestartcomputer",
    "restartifneededbyrun", "showtaskstreelines", "allowcancelduringinstall", "wizardimagestretch",
    "appenddefaultdirname", "appenddefaultgroupname", "encryptionused", "setuplogging", "signeduninstaller",
    "usepreviouslanguage", "disablewelcomepage", "closeapplications", "restartapplications", "allownetworkdrive",
    "forcecloseapplications", "appnamehasconsts", "usepreviousprivileges", "wizardresizable", nullptr,
};
const char* const s_arch[] = { "unknown", "x86", "x64", "ia64", "arm64", nullptr };
const char* const s_priv_over[] = { "commandline", "dialog", nullptr };
const char* const s_type_opts[] = { "iscustom", nullptr };
const char* const s_comp_opts[] = { "fixed", "restart", "disablenouninstallwarning", "exclusive", "dontinheritcheck", nullptr };
const char* const s_task_opts[] = { "exclusive", "unchecked", "restart", "checkedonce", "dontinheritcheck", nullptr };
const char* const s_dir_opts[] = { "uninsneveruninstall", "deleteafterinstall", "uninsalwaysuninstall", "setntfscompression",
                                   "unsetntfscompression", nullptr };
const char* const s_file_opts[] = {
    "confirmoverwrite", "uninsneveruninstall", "restartreplace", "deleteafterinstall", "regserver", "regtypelib",
    "sharedfile", "comparetimestamp", "fontisnttruetype", "skipifsourcedoesntexist", "overwritereadonly",
    "replacesameversion", "customdestname", "onlyifdestfileexists", "noregerror", "uninsrestartdelete",
    "onlyifdoesntexist", "ignoreversion", "promptifolder", "dontcopy", "uninsremovereadonly", "recursesubdirs",
    "replacesameversionifcontentsdiffer", "dontverifychecksum", "uninsnosharedfileprompt", "createallsubdirs", "32bit",
    "64bit", "externalsizepreset", "setntfscompression", "unsetntfscompression", "gacinstall", nullptr,
};
const char* const s_icon_opts[] = { "uninsneveruninstall", "createonlyiffileexists", "useapppaths", "foldershortcut",
                                    "excludefromshowinnewinstall", "preventpinning", nullptr };
const char* const s_ini_opts[] = { "createkeyifdoesntexist", "uninsdeleteentry", "uninsdeletesection",
                                   "uninsdeletesectionifempty", "hasvalue", nullptr };
const char* const s_reg_opts[] = { "createvalueifdoesntexist", "uninsdeletevalue", "uninsclearvalue", "uninsdeletekey",
                                   "uninsdeletekeyifempty", "preservestringtype", "deletekey", "deletevalue", "noerror",
                                   "dontcreatekey", "32bit", "64bit", nullptr };
const char* const s_run_opts[] = { "shellexec", "skipifdoesntexist", "postinstall", "unchecked", "skipifsilent",
                                   "skipifnotsilent", "hidewizard", "32bit", "64bit", "runasoriginaluser", nullptr };
const char* const s_loc_flags[] = { "versioninfovalid", "versioninfonotvalid", "timestampinutc", "isuninstexe",
                                    "callinstructionoptimized", "applytouchdatetime", "chunkencrypted", "chunkcompressed",
                                    "solidbreak", "sign", "signonce", nullptr };

// ---- TSetupHeader ----

#define HDR_STRINGS_55                                                                                                 \
    F("AppName", IF_STR), F("AppVerName", IF_STR), F("AppId", IF_STR), F("AppCopyright", IF_STR),                      \
    F("AppPublisher", IF_STR), F("AppPublisherURL", IF_STR), F("AppSupportPhone", IF_STR), F("AppSupportURL", IF_STR), \
    F("AppUpdatesURL", IF_STR), F("AppVersion", IF_STR), F("DefaultDirName", IF_STR), F("DefaultGroupName", IF_STR),   \
    F("BaseFilename", IF_STR), F("UninstallFilesDir", IF_STR), F("UninstallDisplayName", IF_STR),                      \
    F("UninstallDisplayIcon", IF_STR), F("AppMutex", IF_STR), F("DefaultUserInfoName", IF_STR),                        \
    F("DefaultUserInfoOrg", IF_STR), F("DefaultUserInfoSerial", IF_STR), F("AppReadmeFile", IF_STR),                   \
    F("AppContact", IF_STR), F("AppComments", IF_STR), F("AppModifyPath", IF_STR), F("CreateUninstallRegKey", IF_STR), \
    F("Uninstallable", IF_STR), F("CloseApplicationsFilter", IF_STR), F("SetupMutex", IF_STR)

#define HDR_ANSI                                                                                                       \
    F("LicenseText", IF_ANSI), F("InfoBeforeText", IF_ANSI), F("InfoAfterText", IF_ANSI), F("CompiledCodeText", IF_ANSI), \
    FB("LeadBytes", IF_BYTES, 32, IFB_ANSI)

#define HDR_COUNTS                                                                                                     \
    F("NumLanguageEntries", IF_U32), F("NumCustomMessageEntries", IF_U32), F("NumPermissionEntries", IF_U32),          \
    F("NumTypeEntries", IF_U32), F("NumComponentEntries", IF_U32), F("NumTaskEntries", IF_U32),                        \
    F("NumDirEntries", IF_U32), F("NumFileEntries", IF_U32), F("NumFileLocationEntries", IF_U32),                      \
    F("NumIconEntries", IF_U32), F("NumIniEntries", IF_U32), F("NumRegistryEntries", IF_U32),                          \
    F("NumInstallDeleteEntries", IF_U32), F("NumUninstallDeleteEntries", IF_U32), F("NumRunEntries", IF_U32),          \
    F("NumUninstallRunEntries", IF_U32)

const InnoField s_hdr_55[] = {
    HDR_STRINGS_55, HDR_ANSI, HDR_COUNTS, VERS, F("BackColor", IF_U32), F("BackColor2", IF_U32),
    F("WizardImageAlphaFormat", IF_U8), FA("PasswordHash", IF_BYTES, 20), FA("PasswordSalt", IF_BYTES, 8),
    F("ExtraDiskSpaceRequired", IF_U64), F("SlicesPerDisk", IF_U32), F("UninstallLogMode", IF_U8),
    F("DirExistsWarning", IF_U8), F("PrivilegesRequired", IF_U8), F("ShowLanguageDialog", IF_U8),
    F("LanguageDetectionMethod", IF_U8), F("CompressMethod", IF_U8), FS("ArchitecturesAllowed", 5, s_arch),
    FS("ArchitecturesInstallIn64BitMode", 5, s_arch), F("DisableDirPage", IF_U8), F("DisableProgramGroupPage", IF_U8),
    F("UninstallDisplaySize", IF_U64),
    { "Options", IF_SET, 47, IFB_ALL, s_hdr_opts_55, 39 },      // + shShowUndisplayableLanguages in ANSI builds
};

const InnoField s_hdr_60[] = {
    HDR_STRINGS_55, F("ChangesEnvironment", IF_STR), F("ChangesAssociations", IF_STR), HDR_ANSI, HDR_COUNTS, VERS,
    F("BackColor", IF_U32), F("BackColor2", IF_U32), F("WizardStyle", IF_U8), F("WizardSizePercentX", IF_U32),
    F("WizardSizePercentY", IF_U32), F("WizardImageAlphaFormat", IF_U8), FA("PasswordHash", IF_BYTES, 20),
    FA("PasswordSalt", IF_BYTES, 8), F("ExtraDiskSpaceRequired", IF_U64), F("SlicesPerDisk", IF_U32),
    F("UninstallLogMode", IF_U8), F("DirExistsWarning", IF_U8), F("PrivilegesRequired", IF_U8),
    FS("PrivilegesRequiredOverridesAllowed", 2, s_priv_over), F("ShowLanguageDialog", IF_U8),
    F("LanguageDetectionMethod", IF_U8), F("CompressMethod", IF_U8), FS("ArchitecturesAllowed", 5, s_arch),
    FS("ArchitecturesInstallIn64BitMode", 5, s_arch), F("DisableDirPage", IF_U8), F("DisableProgramGroupPage", IF_U8),
    F("UninstallDisplaySize", IF_U64),
    { "Options", IF_SET, 48, IFB_ALL, s_hdr_opts_60, 37 },
};

// ---- entry records (unchanged from 5.5.7 through 6.0.x) ----

const InnoField s_language[] = {
    F("Name", IF_STR), F("LanguageName", IF_STR), F("DialogFontName", IF_STR), F("TitleFontName", IF_STR),
    F("WelcomeFontName", IF_STR), F("CopyrightFontName", IF_STR), F("Data", IF_ANSI), F("LicenseText", IF_ANSI),
    F("InfoBeforeText", IF_ANSI), F("InfoAfterText", IF_ANSI), F("LanguageID", IF_U32),
    FB("LanguageCodePage", IF_U32, 0, IFB_ANSI), F("DialogFontSize", IF_U32), F("TitleFontSize", IF_U32),
    F("WelcomeFontSize", IF_U32), F("CopyrightFontSize", IF_U32), F("RightToLeft", IF_U8),
};
const InnoField s_custommsg[] = { F("Name", IF_STR), F("Value", IF_STR), F("LangIndex", IF_U32) };
const InnoField s_permission[] = { F("Permissions", IF_ANSI) };
const InnoField s_type[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("Languages", IF_STR), F("Check", IF_STR), VERS,
    FS("Options", 1, s_type_opts), F("Typ", IF_U8), F("Size", IF_U64),
};
const InnoField s_component[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("Types", IF_STR), F("Languages", IF_STR), F("Check", IF_STR),
    F("ExtraDiskSpaceRequired", IF_U64), F("Level", IF_U32), F("Used", IF_U8), VERS, FS("Options", 5, s_comp_opts),
    F("Size", IF_U64),
};
const InnoField s_task[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("GroupDescription", IF_STR), F("Components", IF_STR),
    F("Languages", IF_STR), F("Check", IF_STR), F("Level", IF_U32), F("Used", IF_U8), VERS, FS("Options", 5, s_task_opts),
};
#define COND_STRINGS F("Components", IF_STR), F("Tasks", IF_STR), F("Languages", IF_STR), F("Check", IF_STR), \
                     F("AfterInstall", IF_STR), F("BeforeInstall", IF_STR)
const InnoField s_dir[] = {
    F("DirName", IF_STR), COND_STRINGS, F("Attribs", IF_U32), VERS, F("PermissionsEntry", IF_U16),
    FS("Options", 5, s_dir_opts),
};
const InnoField s_file[] = {
    F("SourceFilename", IF_STR), F("DestName", IF_STR), F("InstallFontName", IF_STR), F("StrongAssemblyName", IF_STR),
    COND_STRINGS, VERS, F("LocationEntry", IF_U32), F("Attribs", IF_U32), F("ExternalSize", IF_U64),
    F("PermissionsEntry", IF_U16), FS("Options", 32, s_file_opts), F("FileType", IF_U8),
};
const InnoField s_icon[] = {
    F("IconName", IF_STR), F("Filename", IF_STR), F("Parameters", IF_STR), F("WorkingDir", IF_STR),
    F("IconFilename", IF_STR), F("Comment", IF_STR), COND_STRINGS, F("AppUserModelID", IF_STR), VERS,
    F("IconIndex", IF_U32), F("ShowCmd", IF_U32), F("CloseOnExit", IF_U8), F("HotKey", IF_U16),
    FS("Options", 6, s_icon_opts),
};
const InnoField s_ini[] = {
    F("Filename", IF_STR), F("Section", IF_STR), F("Entry", IF_STR), F("Value", IF_STR), COND_STRINGS, VERS,
    FS("Options", 5, s_ini_opts),
};
const InnoField s_registry[] = {
    F("Subkey", IF_STR), F("ValueName", IF_STR), F("ValueData", IF_STR), COND_STRINGS, VERS, F("RootKey", IF_U32),
    F("PermissionsEntry", IF_U16), F("Typ", IF_U8), FS("Options", 12, s_reg_opts),
};
const InnoField s_delete[] = { F("Name", IF_STR), COND_STRINGS, VERS, F("DeleteType", IF_U8) };
const InnoField s_run[] = {
    F("Name", IF_STR), F("Parameters", IF_STR), F("WorkingDir", IF_STR), F("RunOnceId", IF_STR), F("StatusMsg", IF_STR),
    F("Verb", IF_STR), F("Description", IF_STR), COND_STRINGS, VERS, F("ShowCmd", IF_U32), F("Wait", IF_U8),
    FS("Options", 10, s_run_opts),
};
const InnoField s_location[] = {
    F("FirstSlice", IF_U32), F("LastSlice", IF_U32), F("StartOffset", IF_U32), F("ChunkSuboffset", IF_U64),
    F("OriginalSize", IF_U64), F("ChunkCompressedSize", IF_U64), FA("SHA1Sum", IF_BYTES, 20),
    F("SourceTimeStamp", IF_U64), F("FileVersionMS", IF_U32), F("FileVersionLS", IF_U32),
    FS("Flags", 11, s_loc_flags),
};

const InnoLayout s_l_hdr55 = L("TSetupHeader", s_hdr_55);
const InnoLayout s_l_hdr60 = L("TSetupHeader", s_hdr_60);
const InnoLayout s_l_language = L("Languages", s_language);
const InnoLayout s_l_custommsg = L("CustomMessages", s_custommsg);
const InnoLayout s_l_permission = L("Permissions", s_permission);
const InnoLayout s_l_type = L("Types", s_type);
const InnoLayout s_l_component = L("Components", s_component);
const InnoLayout s_l_task = L("Tasks", s_task);
const InnoLayout s_l_dir = L("Dirs", s_dir);
const InnoLayout s_l_file = L("Files", s_file);
const InnoLayout s_l_icon = L("Icons", s_icon);
const InnoLayout s_l_ini = L("INI", s_ini);
const InnoLayout s_l_registry = L("Registry", s_registry);
const InnoLayout s_l_delete = L("InstallDelete", s_delete);
const InnoLayout s_l_udelete = L("UninstallDelete", s_delete);
const InnoLayout s_l_run = L("Run", s_run);
const InnoLayout s_l_urun = L("UninstallRun", s_run);
const InnoLayout s_l_location = L("FileLocations", s_location);

#define LISTS_55 { &s_l_language, &s_l_custommsg, &s_l_permission, &s_l_type, &s_l_component, &s_l_task, &s_l_dir,  \
                   nullptr, &s_l_file, &s_l_icon, &s_l_ini, &s_l_registry, &s_l_delete, &s_l_udelete, &s_l_run,      \
                   &s_l_urun, &s_l_location }

// ---- 6.7.x (setup data 6.7.0): string-typed architectures / UsePrevious*, wizard colors, ISSig keys, SHA-256 ----

const char* const s_hdr_opts_67[] = {
    "disablestartupprompt", "createappdir", "allownoicons", "alwaysrestart", "alwaysusepersonalgroup",
    "enabledirdoesntexistwarning", "password", "allowrootdirectory", "disablefinishedpage", "updateuninstalllogappname",
    "disablereadymemo", "alwaysshowcomponentslist", "flatcomponentslist", "showcomponentsizes", "disablereadypage",
    "alwaysshowdironreadypage", "alwaysshowgrouponreadypage", "allowuncpath", "userinfopage", "uninstallrestartcomputer",
    "restartifneededbyrun", "showtaskstreelines", "allowcancelduringinstall", "wizardimagestretch",
    "appenddefaultdirname", "appenddefaultgroupname", "setuplogging", "signeduninstaller", "usepreviouslanguage",
    "disablewelcomepage", "closeapplications", "restartapplications", "allownetworkdrive", "forcecloseapplications",
    "appnamehasconsts", "usepreviousprivileges", "uninstalllogging", "wizardmodern", "wizardborderstyled",
    "wizardkeepaspectratio", "redirectionguard", "wizardbevelshidden", nullptr,
};
const char* const s_file_opts_67[] = {
    "confirmoverwrite", "uninsneveruninstall", "restartreplace", "deleteafterinstall", "regserver", "regtypelib",
    "sharedfile", "comparetimestamp", "fontisnttruetype", "skipifsourcedoesntexist", "overwritereadonly",
    "replacesameversion", "customdestname", "onlyifdestfileexists", "noregerror", "uninsrestartdelete",
    "onlyifdoesntexist", "ignoreversion", "promptifolder", "dontcopy", "uninsremovereadonly", "recursesubdirs",
    "replacesameversionifcontentsdiffer", "dontverifychecksum", "uninsnosharedfileprompt", "createallsubdirs", "32bit",
    "64bit", "externalsizepreset", "setntfscompression", "unsetntfscompression", "gacinstall", "download",
    "extractarchive", nullptr,
};
const char* const s_icon_opts_67[] = { "uninsneveruninstall", "createonlyiffileexists", "useapppaths",
                                       "excludefromshowinnewinstall", "preventpinning", "hastoastactivatorclsid", nullptr };
const char* const s_run_opts_67[] = { "shellexec", "skipifdoesntexist", "postinstall", "unchecked", "skipifsilent",
                                      "skipifnotsilent", "hidewizard", "32bit", "64bit", "runasoriginaluser",
                                      "dontlogparameters", "logoutput", nullptr };
const char* const s_loc_flags_67[] = { "versioninfovalid", "timestampinutc", "callinstructionoptimized", "chunkencrypted",
                                       "chunkcompressed", nullptr };

const InnoField s_hdr_67[] = {
    HDR_STRINGS_55, F("ChangesEnvironment", IF_STR), F("ChangesAssociations", IF_STR), F("ArchitecturesAllowed", IF_STR),
    F("ArchitecturesInstallIn64BitMode", IF_STR), F("CloseApplicationsFilterExcludes", IF_STR),
    F("SevenZipLibraryName", IF_STR), F("UsePreviousAppDir", IF_STR), F("UsePreviousGroup", IF_STR),
    F("UsePreviousSetupType", IF_STR), F("UsePreviousTasks", IF_STR), F("UsePreviousUserInfo", IF_STR),
    F("LicenseText", IF_ANSI), F("InfoBeforeText", IF_ANSI), F("InfoAfterText", IF_ANSI), F("CompiledCodeText", IF_ANSI),
    F("NumLanguageEntries", IF_U32), F("NumCustomMessageEntries", IF_U32), F("NumPermissionEntries", IF_U32),
    F("NumTypeEntries", IF_U32), F("NumComponentEntries", IF_U32), F("NumTaskEntries", IF_U32),
    F("NumDirEntries", IF_U32), F("NumISSigKeyEntries", IF_U32), F("NumFileEntries", IF_U32),
    F("NumFileLocationEntries", IF_U32), F("NumIconEntries", IF_U32), F("NumIniEntries", IF_U32),
    F("NumRegistryEntries", IF_U32), F("NumInstallDeleteEntries", IF_U32), F("NumUninstallDeleteEntries", IF_U32),
    F("NumRunEntries", IF_U32), F("NumUninstallRunEntries", IF_U32), VERS, F("WizardSizePercentX", IF_U32),
    F("WizardSizePercentY", IF_U32), F("WizardDarkStyle", IF_U8), F("WizardImageAlphaFormat", IF_U8),
    F("WizardImageBackColor", IF_U32), F("WizardSmallImageBackColor", IF_U32), F("WizardBackColor", IF_U32),
    F("WizardImageBackColorDynamicDark", IF_U32), F("WizardSmallImageBackColorDynamicDark", IF_U32),
    F("WizardBackColorDynamicDark", IF_U32), F("WizardImageOpacity", IF_U8), F("WizardBackImageOpacity", IF_U8),
    F("WizardLightControlStyling", IF_U8), F("ExtraDiskSpaceRequired", IF_U64), F("SlicesPerDisk", IF_U32),
    F("UninstallLogMode", IF_U8), F("DirExistsWarning", IF_U8), F("PrivilegesRequired", IF_U8),
    FS("PrivilegesRequiredOverridesAllowed", 2, s_priv_over), F("ShowLanguageDialog", IF_U8),
    F("LanguageDetectionMethod", IF_U8), F("CompressMethod", IF_U8), F("DisableDirPage", IF_U8),
    F("DisableProgramGroupPage", IF_U8), F("UninstallDisplaySize", IF_U64),
    FS("Options", 57, s_hdr_opts_67),   // padded to 57 members: 8 bytes
};
const InnoField s_language_67[] = {
    F("Name", IF_STR), F("LanguageName", IF_STR), F("DialogFontName", IF_STR), F("WelcomeFontName", IF_STR),
    F("Data", IF_ANSI), F("LicenseText", IF_ANSI), F("InfoBeforeText", IF_ANSI), F("InfoAfterText", IF_ANSI),
    F("LanguageID", IF_U16), F("DialogFontSize", IF_U32), F("DialogFontBaseScaleHeight", IF_U32),
    F("DialogFontBaseScaleWidth", IF_U32), F("WelcomeFontSize", IF_U32), F("RightToLeft", IF_U8),
};
const InnoField s_type_67[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("Languages", IF_STR), F("CheckOnce", IF_STR), VERS,
    FS("Options", 1, s_type_opts), F("Typ", IF_U8), F("Size", IF_U64),
};
const InnoField s_component_67[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("Types", IF_STR), F("Languages", IF_STR), F("CheckOnce", IF_STR),
    F("ExtraDiskSpaceRequired", IF_U64), F("Level", IF_U8), F("Used", IF_U8), VERS, FS("Options", 5, s_comp_opts),
    F("Size", IF_U64),
};
const InnoField s_task_67[] = {
    F("Name", IF_STR), F("Description", IF_STR), F("GroupDescription", IF_STR), F("Components", IF_STR),
    F("Languages", IF_STR), F("Check", IF_STR), F("Level", IF_U8), F("Used", IF_U8), VERS, FS("Options", 5, s_task_opts),
};
const InnoField s_issigkey_67[] = { F("PublicX", IF_STR), F("PublicY", IF_STR), F("RuntimeID", IF_STR) };
const InnoField s_file_67[] = {
    F("SourceFilename", IF_STR), F("DestName", IF_STR), F("InstallFontName", IF_STR), F("StrongAssemblyName", IF_STR),
    COND_STRINGS, F("Excludes", IF_STR), F("DownloadISSigSource", IF_STR), F("DownloadUserName", IF_STR),
    F("DownloadPassword", IF_STR), F("ExtractArchivePassword", IF_STR),
    F("ISSigAllowedKeys", IF_ANSI),                         // TSetupFileVerification: its AnsiString comes first
    FA("VerificationHash", IF_BYTES, 32), F("VerificationType", IF_U8), VERS, F("LocationEntry", IF_U32),
    F("Attribs", IF_U32), F("ExternalSize", IF_U64), F("PermissionsEntry", IF_U16), FS("Options", 57, s_file_opts_67),
    F("FileType", IF_U8),
};
const InnoField s_icon_67[] = {
    F("IconName", IF_STR), F("Filename", IF_STR), F("Parameters", IF_STR), F("WorkingDir", IF_STR),
    F("IconFilename", IF_STR), F("Comment", IF_STR), COND_STRINGS, F("AppUserModelID", IF_STR),
    FA("AppUserModelToastActivatorCLSID", IF_BYTES, 16), VERS, F("IconIndex", IF_U32), F("ShowCmd", IF_U32),
    F("CloseOnExit", IF_U8), F("HotKey", IF_U16), FS("Options", 6, s_icon_opts_67),
};
const InnoField s_run_67[] = {
    F("Name", IF_STR), F("Parameters", IF_STR), F("WorkingDir", IF_STR), F("RunOnceId", IF_STR), F("StatusMsg", IF_STR),
    F("Verb", IF_STR), F("Description", IF_STR), COND_STRINGS, VERS, F("ShowCmd", IF_U32), F("Wait", IF_U8),
    FS("Options", 12, s_run_opts_67),
};
const InnoField s_location_64[] = {
    F("FirstSlice", IF_U32), F("LastSlice", IF_U32), F("StartOffset", IF_U32), F("ChunkSuboffset", IF_U64),
    F("OriginalSize", IF_U64), F("ChunkCompressedSize", IF_U64), FA("SHA256Sum", IF_BYTES, 32),
    F("SourceTimeStamp", IF_U64), F("FileVersionMS", IF_U32), F("FileVersionLS", IF_U32),
    FS("Flags", 11, s_loc_flags),
};
const InnoField s_location_67[] = {
    F("FirstSlice", IF_U32), F("LastSlice", IF_U32), F("StartOffset", IF_U64), F("ChunkSuboffset", IF_U64),
    F("OriginalSize", IF_U64), F("ChunkCompressedSize", IF_U64), FA("SHA256Sum", IF_BYTES, 32),
    F("SourceTimeStamp", IF_U64), F("FileVersionMS", IF_U32), F("FileVersionLS", IF_U32),
    FS("Flags", 5, s_loc_flags_67),
};

const InnoLayout s_l_hdr67 = L("TSetupHeader", s_hdr_67);
const InnoLayout s_l_language67 = L("Languages", s_language_67);
const InnoLayout s_l_type67 = L("Types", s_type_67);
const InnoLayout s_l_component67 = L("Components", s_component_67);
const InnoLayout s_l_task67 = L("Tasks", s_task_67);
const InnoLayout s_l_issigkey67 = L("ISSigKeys", s_issigkey_67);
const InnoLayout s_l_file67 = L("Files", s_file_67);
const InnoLayout s_l_icon67 = L("Icons", s_icon_67);
const InnoLayout s_l_run67 = L("Run", s_run_67);
const InnoLayout s_l_urun67 = L("UninstallRun", s_run_67);
const InnoLayout s_l_location64 = L("FileLocations", s_location_64);
const InnoLayout s_l_location67 = L("FileLocations", s_location_67);

#define LISTS_64_LOC { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,     \
                       nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &s_l_location64 }
#define LISTS_67 { &s_l_language67, &s_l_custommsg, &s_l_permission, &s_l_type67, &s_l_component67, &s_l_task67,     \
                   &s_l_dir, &s_l_issigkey67, &s_l_file67, &s_l_icon67, &s_l_ini, &s_l_registry, &s_l_delete,         \
                   &s_l_udelete, &s_l_run67, &s_l_urun67, &s_l_location67 }

// Versions are the setup-data version in the setup-0 id (5.5.9 writes 5.5.7, 5.6.1 writes 5.5.7 too, 6.0.5 writes 6.0.0,
// 6.7.4 writes 6.7.0). Columns: options bits of shPassword / shEncryptionUsed, location flag bits (call filter,
// encrypted, compressed), encryption header. Rows with header == nullptr provide exact FileLocations layouts for
// versions whose full TSetupHeader layout is not modeled (6.4.x SHA-256 + 32-bit StartOffset, 6.5-6.6 64-bit StartOffset).
const InnoVersionLayouts s_versions[] = {
    { INNO_VER(5, 5, 7), INNO_VER(6, 0, 0), "5.5.7 - 5.6.x", &s_l_hdr55, LISTS_55, 10, 37, 4, 6, 7, false },
    { INNO_VER(6, 0, 0), INNO_VER(6, 1, 0), "6.0.x", &s_l_hdr60, LISTS_55, 10, 36, 4, 6, 7, false },
    { INNO_VER(6, 4, 0), INNO_VER(6, 5, 0), "6.4.x", nullptr, LISTS_64_LOC, -1, -1, 4, 6, 7, true },
    { INNO_VER(6, 5, 0), INNO_VER(6, 7, 0), "6.5.x - 6.6.x", nullptr, LISTS_67, -1, -1, 2, 3, 4, true },
    { INNO_VER(6, 7, 0), INNO_VER(6, 8, 0), "6.7.x", &s_l_hdr67, LISTS_67, 6, -1, 2, 3, 4, true },
};

const char* const s_list_names[IL_COUNT] = { "languages", "custom_messages", "permissions", "types", "components",
                                             "tasks", "dirs", "issig_keys", "files", "icons", "ini", "registry",
                                             "install_delete", "uninstall_delete", "run", "uninstall_run",
                                             "file_locations" };

}  // namespace

const InnoVersionLayouts* inno_layouts_for(u32 v) {
    for (const InnoVersionLayouts& l : s_versions)
        if (l.header && v >= l.min && v < l.max) return &l;
    return nullptr;
}

u32 inno_layouts_count() { return (u32)ARRAY_COUNT(s_versions); }
const InnoVersionLayouts* inno_layouts_at(u32 i) { return i < ARRAY_COUNT(s_versions) ? &s_versions[i] : nullptr; }

const InnoVersionLayouts* inno_layouts_nearest(u32 v) {
    const InnoVersionLayouts* best = &s_versions[0];
    for (const InnoVersionLayouts& l : s_versions)
        if (l.min <= v) best = &l;
    return best;
}

u32 inno_field_index(const InnoLayout* l, const char* name, bool unicode) {
    if (!l) return 0xFFFFFFFFu;
    for (u32 i = 0; i < l->count; ++i) {
        const InnoField& f = l->fields[i];
        if ((f.build == IFB_ANSI && unicode) || (f.build == IFB_UNICODE && !unicode)) continue;
        if (!strcmp(f.name, name)) return i;
    }
    return 0xFFFFFFFFu;
}

const char* inno_list_name(u8 list) { return list < IL_COUNT ? s_list_names[list] : "?"; }
