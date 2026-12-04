// Input of the ucrt-x64 / ucrt-x86 type libraries (Universal CRT + vcruntime): preprocessed with `clang -E -dD`
// (cmake/types_tools.cmake), then parsed by pg-mktypelib.
#define _CRT_SECURE_NO_WARNINGS
#define _CRT_NONSTDC_NO_WARNINGS
#define _CRT_DECLARE_NONSTDC_NAMES 1
#define _USE_MATH_DEFINES
#include <assert.h>
#include <complex.h>
#include <conio.h>
#include <ctype.h>
#include <direct.h>
#include <dos.h>
#include <errno.h>
#include <excpt.h>
#include <fcntl.h>
#include <fenv.h>
#include <float.h>
#include <inttypes.h>
#include <io.h>
#include <limits.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <mbctype.h>
#include <mbstring.h>
#include <memory.h>
#include <process.h>
#include <search.h>
#include <setjmp.h>
#include <share.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/locking.h>
#include <sys/stat.h>
#include <sys/timeb.h>
#include <sys/types.h>
#include <sys/utime.h>
#include <time.h>
#include <uchar.h>
#include <wchar.h>
#include <wctype.h>
#include <vcruntime.h>
#include <intrin.h>

int main(int argc, char** argv, char** envp);
int wmain(int argc, wchar_t** argv, wchar_t** envp);
