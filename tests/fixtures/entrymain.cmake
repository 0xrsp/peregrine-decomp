# Program-main detection fixtures (tests/test_entry_main.cpp): WinMain / wWinMain / wmain / DllMain behind the static
# and the DLL CRT startup code. The other PE fixtures cover main.
foreach(arch x64 x86)
    pg_fixture(entrymain_win_${arch}   entrymain.c ${arch} O2 exe CFLAGS /DEM_WINMAIN  LFLAGS /SUBSYSTEM:WINDOWS)
    pg_fixture(entrymain_wwin_${arch}  entrymain.c ${arch} O2 exe CFLAGS /DEM_WWINMAIN LFLAGS /SUBSYSTEM:WINDOWS)
    pg_fixture(entrymain_wmain_${arch} entrymain.c ${arch} O2 exe CFLAGS /DEM_WMAIN)
    pg_fixture(entrymain_dll_${arch}   entrymain.c ${arch} O2 dll CFLAGS /LD /DEM_DLLMAIN)
    pg_fixture(entrymain_win_md_${arch}  entrymain.c ${arch} O2 exe CFLAGS /MD /DEM_WINMAIN  LFLAGS /SUBSYSTEM:WINDOWS)
    pg_fixture(entrymain_wwin_md_${arch} entrymain.c ${arch} O2 exe CFLAGS /MD /DEM_WWINMAIN LFLAGS /SUBSYSTEM:WINDOWS)
    pg_fixture(entrymain_wmain_md_${arch} entrymain.c ${arch} O2 exe CFLAGS /MD /DEM_WMAIN)
    pg_fixture(entrymain_dll_md_${arch}  entrymain.c ${arch} O2 dll CFLAGS /LD /MD /DEM_DLLMAIN)
endforeach()
pg_fixture(entrymain_win_od_x64 entrymain.c x64 Od exe CFLAGS /DEM_WINMAIN LFLAGS /SUBSYSTEM:WINDOWS)
pg_fixture(entrymain_dll_od_x64 entrymain.c x64 Od dll CFLAGS /LD /DEM_DLLMAIN)
