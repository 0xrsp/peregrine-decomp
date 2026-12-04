// Windows 7-11 x64 build -> SSN mappings for common ntdll syscalls (j00ru windows-syscalls / SysWhispers 1).
// Included inside an anonymous namespace in dynimports.cpp.
// Builds:
//   0:  7600 (Win7 RTM)       5: 10586 (Win10 1511)    10: 17763 (Win10 1809)    15: 19043 (Win10 21H1)
//   1:  7601 (Win7 SP1)       6: 14393 (Win10 1607)    11: 18362 (Win10 1903)    16: 19044 (Win10 21H2)
//   2:  9200 (Win8.0)         7: 15063 (Win10 1703)    12: 18363 (Win10 1909)    17: 22000 (Win11 21H2)
//   3:  9600 (Win8.1)         8: 16299 (Win10 1709)    13: 19041 (Win10 2004)    18: 22621 (Win11 22H2/23H2)
//   4: 10240 (Win10 1507)     9: 17134 (Win10 1803)    14: 19042 (Win10 20H2)    19: 26100 (Win11 24H2)

constexpr u16 WIN_SYSCALL_BUILDS[] = {
    7600, 7601, 9200, 9600, 10240, 10586, 14393, 15063, 16299, 17134,
    17763, 18362, 18363, 19041, 19042, 19043, 19044, 22000, 22621, 26100,
};
constexpr u32 WIN_SYSCALL_BUILD_COUNT = ARRAY_COUNT(WIN_SYSCALL_BUILDS);
constexpr u16 SSN_UNK = 0xFFFF;

struct WinBuildSyscall {
    const char* name;
    u16 ssn[WIN_SYSCALL_BUILD_COUNT];
};

// Low-numbered syscalls (Win7 -> Win8 +1 -> Win8.1 +1 -> Win10/11 +1, stable across all Win10/11 builds).
#define SW1_LOW(name, w7) \
    { name, { (w7), (w7), (u16)((w7)+1), (u16)((w7)+2), \
              (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), \
              (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), \
              (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3), (u16)((w7)+3) } }

const WinBuildSyscall WIN_BUILD_SYSCALLS[] = {
    // Stable low-SSN block (0x00 .. 0x60)
    { "NtAccessCheck", { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    SW1_LOW("NtWaitForSingleObject",       0x01),
    SW1_LOW("NtCallbackReturn",            0x02),
    SW1_LOW("NtReadFile",                  0x03),
    SW1_LOW("NtDeviceIoControlFile",       0x04),
    SW1_LOW("NtWriteFile",                 0x05),
    SW1_LOW("NtRemoveIoCompletion",        0x06),
    SW1_LOW("NtReleaseSemaphore",          0x07),
    SW1_LOW("NtReplyWaitReceivePort",      0x08),
    SW1_LOW("NtReplyPort",                 0x09),
    SW1_LOW("NtSetInformationThread",      0x0A),
    SW1_LOW("NtSetEvent",                  0x0B),
    SW1_LOW("NtClose",                     0x0C),
    SW1_LOW("NtQueryObject",               0x0D),
    SW1_LOW("NtQueryInformationFile",      0x0E),
    SW1_LOW("NtOpenKey",                   0x0F),
    SW1_LOW("NtEnumerateValueKey",         0x10),
    SW1_LOW("NtFindAtom",                  0x11),
    SW1_LOW("NtQueryDefaultLocale",        0x12),
    SW1_LOW("NtQueryKey",                  0x13),
    SW1_LOW("NtQueryValueKey",             0x14),
    SW1_LOW("NtAllocateVirtualMemory",     0x15),
    SW1_LOW("NtQueryInformationProcess",   0x16),
    SW1_LOW("NtWaitForMultipleObjects32",  0x17),
    SW1_LOW("NtWriteFileGather",           0x18),
    SW1_LOW("NtSetInformationProcess",     0x19),
    SW1_LOW("NtCreateKey",                 0x1A),
    SW1_LOW("NtFreeVirtualMemory",         0x1B),
    SW1_LOW("NtImpersonateClientOfPort",   0x1C),
    SW1_LOW("NtReleaseMutant",             0x1D),
    SW1_LOW("NtQueryInformationToken",     0x1E),
    SW1_LOW("NtRequestWaitReplyPort",      0x1F),
    SW1_LOW("NtQueryVirtualMemory",        0x20),
    SW1_LOW("NtOpenThreadToken",           0x21),
    SW1_LOW("NtQueryInformationThread",    0x22),
    SW1_LOW("NtOpenProcess",               0x23),
    SW1_LOW("NtSetInformationFile",        0x24),
    SW1_LOW("NtMapViewOfSection",          0x25),
    SW1_LOW("NtAccessCheckAndAuditAlarm",  0x26),
    SW1_LOW("NtUnmapViewOfSection",        0x27),
    SW1_LOW("NtReplyWaitReceivePortEx",    0x28),
    SW1_LOW("NtTerminateProcess",          0x29),
    SW1_LOW("NtSetEventBoostPriority",     0x2A),
    SW1_LOW("NtReadFileScatter",           0x2B),
    SW1_LOW("NtOpenThreadTokenEx",         0x2C),
    SW1_LOW("NtOpenProcessTokenEx",        0x2D),
    SW1_LOW("NtQueryPerformanceCounter",   0x2E),
    SW1_LOW("NtEnumerateKey",              0x2F),
    SW1_LOW("NtOpenFile",                  0x30),
    SW1_LOW("NtDelayExecution",            0x31),
    SW1_LOW("NtQueryDirectoryFile",        0x32),
    SW1_LOW("NtQuerySystemInformation",    0x33),
    SW1_LOW("NtOpenSection",               0x34),
    SW1_LOW("NtQueryTimer",                0x35),
    SW1_LOW("NtFsControlFile",             0x36),
    SW1_LOW("NtWriteVirtualMemory",        0x37),
    SW1_LOW("NtCloseObjectAuditAlarm",     0x38),
    SW1_LOW("NtDuplicateObject",           0x39),
    SW1_LOW("NtQueryAttributesFile",       0x3A),
    SW1_LOW("NtClearEvent",                0x3B),
    SW1_LOW("NtReadVirtualMemory",         0x3C),
    SW1_LOW("NtOpenEvent",                 0x3D),
    SW1_LOW("NtAdjustPrivilegesToken",     0x3E),
    SW1_LOW("NtDuplicateToken",            0x3F),
    SW1_LOW("NtContinue",                  0x40),
    SW1_LOW("NtQueryDefaultUILanguage",    0x41),
    SW1_LOW("NtQueueApcThread",            0x42),
    SW1_LOW("NtYieldExecution",            0x43),
    SW1_LOW("NtAddAtom",                   0x44),
    SW1_LOW("NtCreateEvent",               0x45),
    SW1_LOW("NtQueryVolumeInformationFile",0x46),
    SW1_LOW("NtCreateSection",             0x47),
    SW1_LOW("NtFlushBuffersFile",          0x48),
    SW1_LOW("NtApphelpCacheControl",       0x49),
    SW1_LOW("NtCreateProcessEx",           0x4A),
    SW1_LOW("NtCreateThread",              0x4B),
    SW1_LOW("NtIsProcessInJob",            0x4C),
    SW1_LOW("NtProtectVirtualMemory",      0x4D),
    SW1_LOW("NtQuerySection",              0x4E),
    SW1_LOW("NtResumeThread",              0x4F),
    SW1_LOW("NtTerminateThread",           0x50),
    SW1_LOW("NtReadRequestData",           0x51),
    SW1_LOW("NtCreateFile",                0x52),
    SW1_LOW("NtQueryEvent",                0x53),
    SW1_LOW("NtWriteRequestData",          0x54),
    SW1_LOW("NtOpenDirectoryObject",       0x55),
    SW1_LOW("NtAccessCheckByTypeAndAuditAlarm", 0x56),
    SW1_LOW("NtWaitForMultipleObjects",    0x58),
    SW1_LOW("NtSetInformationObject",      0x59),
    SW1_LOW("NtCancelIoFile",              0x5A),
    SW1_LOW("NtTraceEvent",                0x5B),
    SW1_LOW("NtPowerInformation",          0x5C),
    SW1_LOW("NtSetValueKey",               0x5D),
    SW1_LOW("NtCancelTimer",               0x5E),
    SW1_LOW("NtSetTimer",                  0x5F),

    // Variable high-SSN syscalls commonly generated by SysWhispers 1
    { "NtCreateThreadEx", {
        0x00A5, 0x00A5, 0x00AF, 0x00B0, 0x00B3, 0x00B4, 0x00B6, 0x00B9, 0x00BA, 0x00BB,
        0x00BC, 0x00BD, 0x00BD, 0x00C1, 0x00C1, 0x00C1, 0x00C1, 0x00C5, 0x00C7, 0x00CA
    } },
    { "NtCreateUserProcess", {
        0x00AA, 0x00AA, 0x00B4, 0x00B5, 0x00B8, 0x00B9, 0x00BB, 0x00BE, 0x00BF, 0x00C0,
        0x00C1, 0x00C2, 0x00C2, 0x00C8, 0x00C8, 0x00C8, 0x00C8, 0x00CC, 0x00CE, 0x00D1
    } },
    { "NtCreateMutant", {
        0x009B, 0x009B, 0x00A5, 0x00A6, 0x00A9, 0x00AA, 0x00AC, 0x00AF, 0x00B0, 0x00B1,
        0x00B2, 0x00B3, 0x00B3, 0x00B7, 0x00B7, 0x00B7, 0x00B7, 0x00BB, 0x00BD, 0x00C0
    } },
    { "NtCreateNamedPipeFile", {
        0x009C, 0x009C, 0x00A6, 0x00A7, 0x00AA, 0x00AB, 0x00AD, 0x00B0, 0x00B1, 0x00B2,
        0x00B3, 0x00B4, 0x00B4, 0x00B8, 0x00B8, 0x00B8, 0x00B8, 0x00BC, 0x00BE, 0x00C1
    } },
    { "NtFlushInstructionCache", {
        0x00C2, 0x00C2, 0x00D2, 0x00D4, 0x00D8, 0x00D9, 0x00DC, 0x00DF, 0x00E0, 0x00E1,
        0x00E2, 0x00E3, 0x00E3, 0x00EA, 0x00EA, 0x00EA, 0x00EA, 0x00EE, 0x00F0, 0x00F3
    } },
    { "NtGetContextThread", {
        0x00CA, 0x00CA, 0x00DC, 0x00DF, 0x00E3, 0x00E4, 0x00E7, 0x00EA, 0x00EB, 0x00EC,
        0x00ED, 0x00EE, 0x00EE, 0x00F2, 0x00F2, 0x00F2, 0x00F2, 0x00F7, 0x00F9, 0x00FC
    } },
    { "NtOpenProcessToken", {
        0x00F9, 0x00F9, 0x0112, 0x0116, 0x011A, 0x011B, 0x011E, 0x0121, 0x0122, 0x0123,
        0x0124, 0x0125, 0x0125, 0x012B, 0x012B, 0x012B, 0x012B, 0x0131, 0x0133, 0x0137
    } },
    { "NtOpenThread", {
        0x00FE, 0x00FE, 0x0117, 0x011B, 0x011F, 0x0120, 0x0123, 0x0126, 0x0127, 0x0128,
        0x0129, 0x012A, 0x012A, 0x0130, 0x0130, 0x0130, 0x0130, 0x0136, 0x0138, 0x013C
    } },
    { "NtSetContextThread", {
        0x0150, 0x0150, 0x0171, 0x0175, 0x0179, 0x017B, 0x017F, 0x0182, 0x0184, 0x0185,
        0x0186, 0x0188, 0x0188, 0x018B, 0x018B, 0x018B, 0x018B, 0x0192, 0x0195, 0x019A
    } },
    { "NtSuspendThread", {
        0x017B, 0x017B, 0x019E, 0x01A2, 0x01A8, 0x01AA, 0x01AF, 0x01B3, 0x01B5, 0x01B6,
        0x01B7, 0x01B9, 0x01B9, 0x01BC, 0x01BC, 0x01BC, 0x01BC, 0x01C5, 0x01C8, 0x01CD
    } },
    { "NtAlertResumeThread", {
        0x006C, 0x006C, 0x006E, 0x006F, 0x0071, 0x0071, 0x0072, 0x0074, 0x0074, 0x0075,
        0x0076, 0x0076, 0x0076, 0x0078, 0x0078, 0x0078, 0x0078, 0x007A, 0x007B, 0x007C
    } },
    { "NtTestAlert", {
        0x0180, 0x0180, 0x01A3, 0x01A7, 0x01AD, 0x01AF, 0x01B4, 0x01B8, 0x01BA, 0x01BB,
        0x01BC, 0x01BE, 0x01BE, 0x01C1, 0x01C1, 0x01C1, 0x01C1, 0x01CA, 0x01CD, 0x01D2
    } },
    { "NtResumeProcess", {
        0x0143, 0x0143, 0x0162, 0x0166, 0x016A, 0x016C, 0x0170, 0x0173, 0x0175, 0x0176,
        0x0177, 0x0179, 0x0179, 0x017C, 0x017C, 0x017C, 0x017C, 0x0183, 0x0186, 0x018B
    } },
    { "NtSuspendProcess", {
        0x017A, 0x017A, 0x019D, 0x01A1, 0x01A7, 0x01A9, 0x01AE, 0x01B2, 0x01B4, 0x01B5,
        0x01B6, 0x01B8, 0x01B8, 0x01BB, 0x01BB, 0x01BB, 0x01BB, 0x01C4, 0x01C7, 0x01CC
    } },
    { "NtRaiseHardError", {
        0x0130, 0x0130, 0x014E, 0x0152, 0x0156, 0x0157, 0x015B, 0x015E, 0x0160, 0x0161,
        0x0162, 0x0164, 0x0164, 0x0167, 0x0167, 0x0167, 0x0167, 0x016E, 0x0171, 0x0176
    } },
};

#undef SW1_LOW
