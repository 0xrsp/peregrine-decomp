// POSIX / glibc subset for the posix-x64 / posix-x86 type libraries (SysV x86-64 / i386); with __APPLE__ (darwin.h)
// the macOS libc instead: darwin_libc.h replaces the glibc types / constants, Linux-only functions drop out. Hand-written from the
// glibc x86 ABI because no Linux sysroot is available on the build machine; struct sizes are checked by
// tests/test_types.cpp ("types bundled libraries"). Parsed directly by the own preprocessor (pg-mktypelib --source).

#ifdef __clang__
typedef __WCHAR_TYPE__ wchar_t;     // for the layout check with clang (a keyword for pg-mktypelib)
#endif

#ifdef __APPLE__
#include "darwin_libc.h"
#else
// ---- basic types ----
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
#ifdef __x86_64__
typedef long int64_t;
typedef unsigned long uint64_t;
typedef unsigned long size_t;
typedef long ssize_t;
typedef long ptrdiff_t;
typedef long intptr_t;
typedef unsigned long uintptr_t;
typedef unsigned long dev_t;
typedef unsigned long nlink_t;
typedef long off64_t;
#else
typedef long long int64_t;
typedef unsigned long long uint64_t;
typedef unsigned int size_t;
typedef int ssize_t;
typedef int ptrdiff_t;
typedef int intptr_t;
typedef unsigned int uintptr_t;
typedef unsigned long long dev_t;
typedef unsigned int nlink_t;
typedef long long off64_t;
#endif
typedef int64_t intmax_t;
typedef uint64_t uintmax_t;
typedef long off_t;
typedef long time_t;
typedef long clock_t;
typedef long suseconds_t;
typedef unsigned int useconds_t;
typedef int clockid_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned int id_t;
typedef unsigned int mode_t;
typedef unsigned long ino_t;
typedef long blksize_t;
typedef long blkcnt_t;
typedef int key_t;
typedef unsigned long rlim_t;
typedef unsigned int socklen_t;
typedef unsigned short sa_family_t;
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
typedef unsigned int wint_t;
typedef __builtin_va_list va_list;
typedef void* timer_t;
typedef struct __locale_struct* locale_t;
typedef struct _IO_FILE FILE;
typedef struct __dirstream DIR;
typedef int sig_atomic_t;
typedef void (*sighandler_t)(int);
typedef struct { int quot; int rem; } div_t;
typedef struct { long quot; long rem; } ldiv_t;

// ---- time ----
struct timespec { time_t tv_sec; long tv_nsec; };
struct timeval { time_t tv_sec; suseconds_t tv_usec; };
struct timezone { int tz_minuteswest; int tz_dsttime; };
struct tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
    long tm_gmtoff;
    const char* tm_zone;
};
struct itimerspec { struct timespec it_interval; struct timespec it_value; };

// ---- files ----
#ifdef __x86_64__
struct stat {
    dev_t st_dev;
    ino_t st_ino;
    nlink_t st_nlink;
    mode_t st_mode;
    uid_t st_uid;
    gid_t st_gid;
    int __pad0;
    dev_t st_rdev;
    off_t st_size;
    blksize_t st_blksize;
    blkcnt_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
    long __glibc_reserved[3];
};
struct dirent {
    ino_t d_ino;
    off_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
#else
struct stat {
    dev_t st_dev;
    unsigned short __pad1;
    ino_t st_ino;
    mode_t st_mode;
    nlink_t st_nlink;
    uid_t st_uid;
    gid_t st_gid;
    dev_t st_rdev;
    unsigned short __pad2;
    off_t st_size;
    blksize_t st_blksize;
    blkcnt_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
    unsigned long __glibc_reserved4;
    unsigned long __glibc_reserved5;
};
struct dirent {
    ino_t d_ino;
    off_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
#endif
struct iovec { void* iov_base; size_t iov_len; };
struct pollfd { int fd; short events; short revents; };
typedef struct { long __fds_bits[1024 / (8 * sizeof(long))]; } fd_set;
#ifdef __x86_64__
#ifndef __APPLE__
#define __EPOLL_PACKED __attribute__((__packed__))
#endif
#else
#ifndef __APPLE__
#define __EPOLL_PACKED
#endif
#endif
#ifndef __APPLE__
typedef union epoll_data { void* ptr; int fd; uint32_t u32; uint64_t u64; } epoll_data_t;
#endif
#ifndef __APPLE__
struct __EPOLL_PACKED epoll_event { uint32_t events; epoll_data_t data; };
#endif

// ---- signals ----
typedef struct { unsigned long __val[1024 / (8 * sizeof(unsigned long))]; } sigset_t;
union sigval { int sival_int; void* sival_ptr; };
typedef struct {
    int si_signo;
    int si_errno;
    int si_code;
#ifdef __x86_64__
    int __pad0;
#endif
    union {
#ifdef __x86_64__
        int _pad[28];
#else
        int _pad[29];
#endif
        struct { pid_t si_pid; uid_t si_uid; } _kill;
        struct { int si_tid; int si_overrun; union sigval si_sigval; } _timer;
        struct { pid_t si_pid; uid_t si_uid; union sigval si_sigval; } _rt;
        struct { pid_t si_pid; uid_t si_uid; int si_status; clock_t si_utime; clock_t si_stime; } _sigchld;
        struct { void* si_addr; short si_addr_lsb; } _sigfault;
        struct { long si_band; int si_fd; } _sigpoll;
    } _sifields;
} siginfo_t;
struct sigaction {
    union {
        sighandler_t sa_handler;
        void (*sa_sigaction)(int, siginfo_t*, void*);
    } __sigaction_handler;
    sigset_t sa_mask;
    int sa_flags;
    void (*sa_restorer)(void);
};
typedef struct { void* ss_sp; int ss_flags; size_t ss_size; } stack_t;

// ---- sockets ----
struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
struct in_addr { in_addr_t s_addr; };
struct sockaddr_in { sa_family_t sin_family; in_port_t sin_port; struct in_addr sin_addr; unsigned char sin_zero[8]; };
struct in6_addr { union { uint8_t __u6_addr8[16]; uint16_t __u6_addr16[8]; uint32_t __u6_addr32[4]; } __in6_u; };
struct sockaddr_in6 {
    sa_family_t sin6_family;
    in_port_t sin6_port;
    uint32_t sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t sin6_scope_id;
};
struct sockaddr_un { sa_family_t sun_family; char sun_path[108]; };
struct sockaddr_storage { sa_family_t ss_family; char __ss_padding[128 - sizeof(unsigned short) - sizeof(unsigned long)]; unsigned long __ss_align; };
struct msghdr {
    void* msg_name;
    socklen_t msg_namelen;
    struct iovec* msg_iov;
    size_t msg_iovlen;
    void* msg_control;
    size_t msg_controllen;
    int msg_flags;
};
struct linger { int l_onoff; int l_linger; };
struct addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    socklen_t ai_addrlen;
    struct sockaddr* ai_addr;
    char* ai_canonname;
    struct addrinfo* ai_next;
};
struct hostent { char* h_name; char** h_aliases; int h_addrtype; int h_length; char** h_addr_list; };
struct servent { char* s_name; char** s_aliases; int s_port; char* s_proto; };

// ---- processes, users, system ----
struct rlimit { rlim_t rlim_cur; rlim_t rlim_max; };
struct rusage {
    struct timeval ru_utime;
    struct timeval ru_stime;
    long ru_maxrss, ru_ixrss, ru_idrss, ru_isrss, ru_minflt, ru_majflt, ru_nswap, ru_inblock, ru_oublock, ru_msgsnd,
         ru_msgrcv, ru_nsignals, ru_nvcsw, ru_nivcsw;
};
struct utsname { char sysname[65]; char nodename[65]; char release[65]; char version[65]; char machine[65]; char domainname[65]; };
struct passwd { char* pw_name; char* pw_passwd; uid_t pw_uid; gid_t pw_gid; char* pw_gecos; char* pw_dir; char* pw_shell; };
struct group { char* gr_name; char* gr_passwd; gid_t gr_gid; char** gr_mem; };
typedef struct { const char* dli_fname; void* dli_fbase; const char* dli_sname; void* dli_saddr; } Dl_info;
#ifdef __x86_64__
typedef long __jmp_buf[8];
#else
typedef int __jmp_buf[6];
#endif
struct __jmp_buf_tag { __jmp_buf __jmpbuf; int __mask_was_saved; sigset_t __saved_mask; };
typedef struct __jmp_buf_tag jmp_buf[1];
typedef struct __jmp_buf_tag sigjmp_buf[1];

// ---- threads ----
typedef unsigned long pthread_t;
typedef unsigned int pthread_key_t;
typedef int pthread_once_t;
typedef volatile int pthread_spinlock_t;
#ifdef __x86_64__
typedef union { char __size[56]; long __align; } pthread_attr_t;
typedef union { char __size[40]; long __align; } pthread_mutex_t;
typedef union { char __size[56]; long __align; } pthread_rwlock_t;
typedef union { char __size[32]; long __align; } pthread_barrier_t;
#else
typedef union { char __size[36]; long __align; } pthread_attr_t;
typedef union { char __size[24]; long __align; } pthread_mutex_t;
typedef union { char __size[32]; long __align; } pthread_rwlock_t;
typedef union { char __size[20]; long __align; } pthread_barrier_t;
#endif
typedef union { char __size[4]; int __align; } pthread_mutexattr_t;
typedef union { char __size[48]; long long __align; } pthread_cond_t;
typedef union { char __size[4]; int __align; } pthread_condattr_t;
typedef union { char __size[8]; long __align; } pthread_rwlockattr_t;

#endif  // __APPLE__

// ---- stdio ----
#ifndef __APPLE__
extern FILE* stdin;
#endif
#ifndef __APPLE__
extern FILE* stdout;
#endif
#ifndef __APPLE__
extern FILE* stderr;
#endif
int printf(const char* format, ...);
int fprintf(FILE* stream, const char* format, ...);
int dprintf(int fd, const char* format, ...);
int sprintf(char* str, const char* format, ...);
int snprintf(char* str, size_t size, const char* format, ...);
int asprintf(char** strp, const char* format, ...);
int vprintf(const char* format, va_list ap);
int vfprintf(FILE* stream, const char* format, va_list ap);
int vsprintf(char* str, const char* format, va_list ap);
int vsnprintf(char* str, size_t size, const char* format, va_list ap);
int vasprintf(char** strp, const char* format, va_list ap);
int scanf(const char* format, ...);
int fscanf(FILE* stream, const char* format, ...);
int sscanf(const char* str, const char* format, ...);
#ifndef __APPLE__
int __isoc99_scanf(const char* format, ...);
#endif
#ifndef __APPLE__
int __isoc99_fscanf(FILE* stream, const char* format, ...);
#endif
#ifndef __APPLE__
int __isoc99_sscanf(const char* str, const char* format, ...);
#endif
int __printf_chk(int flag, const char* format, ...);
int __fprintf_chk(FILE* stream, int flag, const char* format, ...);
int __sprintf_chk(char* str, int flag, size_t slen, const char* format, ...);
int __snprintf_chk(char* str, size_t maxlen, int flag, size_t slen, const char* format, ...);
int __vprintf_chk(int flag, const char* format, va_list ap);
int __vfprintf_chk(FILE* stream, int flag, const char* format, va_list ap);
int __vsnprintf_chk(char* str, size_t maxlen, int flag, size_t slen, const char* format, va_list ap);
FILE* fopen(const char* pathname, const char* mode);
#ifndef __APPLE__
FILE* fopen64(const char* pathname, const char* mode);
#endif
FILE* fdopen(int fd, const char* mode);
FILE* freopen(const char* pathname, const char* mode, FILE* stream);
FILE* popen(const char* command, const char* type);
int pclose(FILE* stream);
int fclose(FILE* stream);
int fflush(FILE* stream);
size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream);
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream);
int fgetc(FILE* stream);
int getc(FILE* stream);
int getchar(void);
char* fgets(char* s, int size, FILE* stream);
int fputc(int c, FILE* stream);
int putc(int c, FILE* stream);
int putchar(int c);
int fputs(const char* s, FILE* stream);
int puts(const char* s);
int ungetc(int c, FILE* stream);
ssize_t getline(char** lineptr, size_t* n, FILE* stream);
ssize_t getdelim(char** lineptr, size_t* n, int delim, FILE* stream);
int fseek(FILE* stream, long offset, int whence);
int fseeko(FILE* stream, off_t offset, int whence);
long ftell(FILE* stream);
off_t ftello(FILE* stream);
void rewind(FILE* stream);
int feof(FILE* stream);
int ferror(FILE* stream);
void clearerr(FILE* stream);
int fileno(FILE* stream);
void perror(const char* s);
int remove(const char* pathname);
int rename(const char* oldpath, const char* newpath);
FILE* tmpfile(void);
int setvbuf(FILE* stream, char* buf, int mode, size_t size);
void setbuf(FILE* stream, char* buf);

// ---- stdlib ----
void* malloc(size_t size);
void* calloc(size_t nmemb, size_t size);
void* realloc(void* ptr, size_t size);
void* reallocarray(void* ptr, size_t nmemb, size_t size);
void free(void* ptr);
void* aligned_alloc(size_t alignment, size_t size);
int posix_memalign(void** memptr, size_t alignment, size_t size);
void* memalign(size_t alignment, size_t size);
void* valloc(size_t size);
_Noreturn void abort(void);
_Noreturn void exit(int status);
_Noreturn void _exit(int status);
_Noreturn void _Exit(int status);
int atexit(void (*function)(void));
#ifndef __APPLE__
int on_exit(void (*function)(int, void*), void* arg);
#endif
int atoi(const char* nptr);
long atol(const char* nptr);
long long atoll(const char* nptr);
double atof(const char* nptr);
long strtol(const char* nptr, char** endptr, int base);
unsigned long strtoul(const char* nptr, char** endptr, int base);
long long strtoll(const char* nptr, char** endptr, int base);
unsigned long long strtoull(const char* nptr, char** endptr, int base);
double strtod(const char* nptr, char** endptr);
float strtof(const char* nptr, char** endptr);
char* getenv(const char* name);
#ifndef __APPLE__
char* secure_getenv(const char* name);
#endif
int setenv(const char* name, const char* value, int overwrite);
int unsetenv(const char* name);
int putenv(char* string);
#ifndef __APPLE__
int clearenv(void);
#endif
int system(const char* command);
void qsort(void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*));
void* bsearch(const void* key, const void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*));
int abs(int j);
long labs(long j);
long long llabs(long long j);
div_t div(int numerator, int denominator);
ldiv_t ldiv(long numerator, long denominator);
int rand(void);
void srand(unsigned int seed);
int rand_r(unsigned int* seedp);
long random(void);
void srandom(unsigned int seed);
double drand48(void);
int mkstemp(char* template_);
char* mkdtemp(char* template_);
char* mktemp(char* template_);
char* realpath(const char* path, char* resolved_path);
int posix_openpt(int flags);
int grantpt(int fd);
int unlockpt(int fd);
char* ptsname(int fd);

// ---- string ----
void* memcpy(void* dest, const void* src, size_t n);
void* memmove(void* dest, const void* src, size_t n);
void* memset(void* s, int c, size_t n);
int memcmp(const void* s1, const void* s2, size_t n);
void* memchr(const void* s, int c, size_t n);
void* memrchr(const void* s, int c, size_t n);
void* memmem(const void* haystack, size_t haystacklen, const void* needle, size_t needlelen);
void* mempcpy(void* dest, const void* src, size_t n);
size_t strlen(const char* s);
size_t strnlen(const char* s, size_t maxlen);
char* strcpy(char* dest, const char* src);
char* strncpy(char* dest, const char* src, size_t n);
char* stpcpy(char* dest, const char* src);
char* strcat(char* dest, const char* src);
char* strncat(char* dest, const char* src, size_t n);
int strcmp(const char* s1, const char* s2);
int strncmp(const char* s1, const char* s2, size_t n);
int strcoll(const char* s1, const char* s2);
int strcasecmp(const char* s1, const char* s2);
int strncasecmp(const char* s1, const char* s2, size_t n);
char* strchr(const char* s, int c);
char* strrchr(const char* s, int c);
#ifndef __APPLE__
char* strchrnul(const char* s, int c);
#endif
char* strstr(const char* haystack, const char* needle);
char* strcasestr(const char* haystack, const char* needle);
char* strdup(const char* s);
char* strndup(const char* s, size_t n);
char* strtok(char* str, const char* delim);
char* strtok_r(char* str, const char* delim, char** saveptr);
char* strsep(char** stringp, const char* delim);
char* strerror(int errnum);
int strerror_r(int errnum, char* buf, size_t buflen);
char* strsignal(int sig);
size_t strspn(const char* s, const char* accept);
size_t strcspn(const char* s, const char* reject);
char* strpbrk(const char* s, const char* accept);
void bzero(void* s, size_t n);
int bcmp(const void* s1, const void* s2, size_t n);
void explicit_bzero(void* s, size_t n);
void* __memcpy_chk(void* dest, const void* src, size_t len, size_t destlen);
void* __memmove_chk(void* dest, const void* src, size_t len, size_t destlen);
void* __memset_chk(void* dest, int c, size_t len, size_t destlen);
char* __strcpy_chk(char* dest, const char* src, size_t destlen);
char* __strncpy_chk(char* dest, const char* src, size_t len, size_t destlen);
char* __strcat_chk(char* dest, const char* src, size_t destlen);
char* __stpcpy_chk(char* dest, const char* src, size_t destlen);
size_t wcslen(const wchar_t* s);
size_t mbstowcs(wchar_t* dest, const char* src, size_t n);
size_t wcstombs(char* dest, const wchar_t* src, size_t n);

// ---- ctype ----
int isalnum(int c);
int isalpha(int c);
int isdigit(int c);
int isxdigit(int c);
int isspace(int c);
int isupper(int c);
int islower(int c);
int isprint(int c);
int ispunct(int c);
int iscntrl(int c);
int isgraph(int c);
int toupper(int c);
int tolower(int c);
#ifndef __APPLE__
const unsigned short** __ctype_b_loc(void);
#endif
#ifndef __APPLE__
const int32_t** __ctype_tolower_loc(void);
#endif
#ifndef __APPLE__
const int32_t** __ctype_toupper_loc(void);
#endif

// ---- unistd / fcntl / sys/stat ----
ssize_t read(int fd, void* buf, size_t count);
ssize_t write(int fd, const void* buf, size_t count);
ssize_t pread(int fd, void* buf, size_t count, off_t offset);
ssize_t pwrite(int fd, const void* buf, size_t count, off_t offset);
ssize_t readv(int fd, const struct iovec* iov, int iovcnt);
ssize_t writev(int fd, const struct iovec* iov, int iovcnt);
int close(int fd);
off_t lseek(int fd, off_t offset, int whence);
#ifndef __APPLE__
off64_t lseek64(int fd, off64_t offset, int whence);
#endif
int pipe(int pipefd[2]);
#ifndef __APPLE__
int pipe2(int pipefd[2], int flags);
#endif
int dup(int oldfd);
int dup2(int oldfd, int newfd);
#ifndef __APPLE__
int dup3(int oldfd, int newfd, int flags);
#endif
pid_t fork(void);
pid_t vfork(void);
int execve(const char* pathname, char* const argv[], char* const envp[]);
int execv(const char* pathname, char* const argv[]);
int execvp(const char* file, char* const argv[]);
int execvpe(const char* file, char* const argv[], char* const envp[]);
int execl(const char* pathname, const char* arg, ...);
int execlp(const char* file, const char* arg, ...);
int execle(const char* pathname, const char* arg, ...);
pid_t getpid(void);
pid_t getppid(void);
#ifndef __APPLE__
pid_t gettid(void);
#endif
uid_t getuid(void);
uid_t geteuid(void);
gid_t getgid(void);
gid_t getegid(void);
int setuid(uid_t uid);
int setgid(gid_t gid);
int seteuid(uid_t euid);
int setegid(gid_t egid);
int setreuid(uid_t ruid, uid_t euid);
int setregid(gid_t rgid, gid_t egid);
pid_t setsid(void);
pid_t getsid(pid_t pid);
int setpgid(pid_t pid, pid_t pgid);
pid_t getpgid(pid_t pid);
pid_t getpgrp(void);
unsigned int sleep(unsigned int seconds);
int usleep(useconds_t usec);
unsigned int alarm(unsigned int seconds);
int pause(void);
int chdir(const char* path);
int fchdir(int fd);
char* getcwd(char* buf, size_t size);
int unlink(const char* pathname);
int unlinkat(int dirfd, const char* pathname, int flags);
int rmdir(const char* pathname);
int access(const char* pathname, int mode);
int faccessat(int dirfd, const char* pathname, int mode, int flags);
int isatty(int fd);
char* ttyname(int fd);
long sysconf(int name);
long pathconf(const char* path, int name);
int gethostname(char* name, size_t len);
int sethostname(const char* name, size_t len);
ssize_t readlink(const char* pathname, char* buf, size_t bufsiz);
ssize_t readlinkat(int dirfd, const char* pathname, char* buf, size_t bufsiz);
int symlink(const char* target, const char* linkpath);
int link(const char* oldpath, const char* newpath);
int chown(const char* pathname, uid_t owner, gid_t group);
int fchown(int fd, uid_t owner, gid_t group);
int lchown(const char* pathname, uid_t owner, gid_t group);
int truncate(const char* path, off_t length);
int ftruncate(int fd, off_t length);
int fsync(int fd);
int fdatasync(int fd);
void sync(void);
int getopt(int argc, char* const argv[], const char* optstring);
extern char* optarg;
extern int optind, opterr, optopt;
extern char** environ;
int getpagesize(void);
int getdtablesize(void);
int nice(int inc);
int brk(void* addr);
void* sbrk(intptr_t increment);
long syscall(long number, ...);
int daemon(int nochdir, int noclose);
int chroot(const char* path);
char* getlogin(void);
int open(const char* pathname, int flags, ...);
#ifndef __APPLE__
int open64(const char* pathname, int flags, ...);
#endif
int openat(int dirfd, const char* pathname, int flags, ...);
int creat(const char* pathname, mode_t mode);
int fcntl(int fd, int cmd, ...);
int stat(const char* pathname, struct stat* statbuf);
int fstat(int fd, struct stat* statbuf);
int lstat(const char* pathname, struct stat* statbuf);
int fstatat(int dirfd, const char* pathname, struct stat* statbuf, int flags);
#ifndef __APPLE__
int __xstat(int ver, const char* pathname, struct stat* statbuf);
#endif
#ifndef __APPLE__
int __fxstat(int ver, int fd, struct stat* statbuf);
#endif
#ifndef __APPLE__
int __lxstat(int ver, const char* pathname, struct stat* statbuf);
#endif
int chmod(const char* pathname, mode_t mode);
int fchmod(int fd, mode_t mode);
int mkdir(const char* pathname, mode_t mode);
int mkdirat(int dirfd, const char* pathname, mode_t mode);
int mkfifo(const char* pathname, mode_t mode);
int mknod(const char* pathname, mode_t mode, dev_t dev);
mode_t umask(mode_t mask);

// ---- memory, I/O multiplexing ----
void* mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset);
#ifndef __APPLE__
void* mmap64(void* addr, size_t length, int prot, int flags, int fd, off64_t offset);
#endif
int munmap(void* addr, size_t length);
int mprotect(void* addr, size_t len, int prot);
int msync(void* addr, size_t length, int flags);
int madvise(void* addr, size_t length, int advice);
int mlock(const void* addr, size_t len);
int munlock(const void* addr, size_t len);
#ifndef __APPLE__
void* mremap(void* old_address, size_t old_size, size_t new_size, int flags, ...);
#endif
int shm_open(const char* name, int oflag, mode_t mode);
int shm_unlink(const char* name);
#ifndef __APPLE__
int memfd_create(const char* name, unsigned int flags);
#endif
int ioctl(int fd, unsigned long request, ...);
int select(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, struct timeval* timeout);
int pselect(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const struct timespec* timeout, const sigset_t* sigmask);
int poll(struct pollfd* fds, unsigned long nfds, int timeout);
int ppoll(struct pollfd* fds, unsigned long nfds, const struct timespec* tmo_p, const sigset_t* sigmask);
#ifndef __APPLE__
int epoll_create(int size);
#endif
#ifndef __APPLE__
int epoll_create1(int flags);
#endif
#ifndef __APPLE__
int epoll_ctl(int epfd, int op, int fd, struct epoll_event* event);
#endif
#ifndef __APPLE__
int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout);
#endif
#ifndef __APPLE__
int inotify_init(void);
#endif
#ifndef __APPLE__
int inotify_init1(int flags);
#endif
#ifndef __APPLE__
int inotify_add_watch(int fd, const char* pathname, uint32_t mask);
#endif
#ifndef __APPLE__
int eventfd(unsigned int initval, int flags);
#endif

// ---- sockets ----
int socket(int domain, int type, int protocol);
int socketpair(int domain, int type, int protocol, int sv[2]);
int bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen);
int listen(int sockfd, int backlog);
int accept(int sockfd, struct sockaddr* addr, socklen_t* addrlen);
#ifndef __APPLE__
int accept4(int sockfd, struct sockaddr* addr, socklen_t* addrlen, int flags);
#endif
int connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen);
ssize_t send(int sockfd, const void* buf, size_t len, int flags);
ssize_t recv(int sockfd, void* buf, size_t len, int flags);
ssize_t sendto(int sockfd, const void* buf, size_t len, int flags, const struct sockaddr* dest_addr, socklen_t addrlen);
ssize_t recvfrom(int sockfd, void* buf, size_t len, int flags, struct sockaddr* src_addr, socklen_t* addrlen);
ssize_t sendmsg(int sockfd, const struct msghdr* msg, int flags);
ssize_t recvmsg(int sockfd, struct msghdr* msg, int flags);
int setsockopt(int sockfd, int level, int optname, const void* optval, socklen_t optlen);
int getsockopt(int sockfd, int level, int optname, void* optval, socklen_t* optlen);
int shutdown(int sockfd, int how);
int getsockname(int sockfd, struct sockaddr* addr, socklen_t* addrlen);
int getpeername(int sockfd, struct sockaddr* addr, socklen_t* addrlen);
int getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res);
void freeaddrinfo(struct addrinfo* res);
const char* gai_strerror(int errcode);
int getnameinfo(const struct sockaddr* addr, socklen_t addrlen, char* host, socklen_t hostlen, char* serv, socklen_t servlen, int flags);
struct hostent* gethostbyname(const char* name);
struct hostent* gethostbyaddr(const void* addr, socklen_t len, int type);
struct servent* getservbyname(const char* name, const char* proto);
in_addr_t inet_addr(const char* cp);
int inet_aton(const char* cp, struct in_addr* inp);
char* inet_ntoa(struct in_addr in);
int inet_pton(int af, const char* src, void* dst);
const char* inet_ntop(int af, const void* src, char* dst, socklen_t size);
uint16_t htons(uint16_t hostshort);
uint32_t htonl(uint32_t hostlong);
uint16_t ntohs(uint16_t netshort);
uint32_t ntohl(uint32_t netlong);

// ---- signals, processes ----
sighandler_t signal(int signum, sighandler_t handler);
int sigaction(int signum, const struct sigaction* act, struct sigaction* oldact);
int kill(pid_t pid, int sig);
int killpg(int pgrp, int sig);
int raise(int sig);
int sigemptyset(sigset_t* set);
int sigfillset(sigset_t* set);
int sigaddset(sigset_t* set, int signum);
int sigdelset(sigset_t* set, int signum);
int sigismember(const sigset_t* set, int signum);
int sigprocmask(int how, const sigset_t* set, sigset_t* oldset);
int sigsuspend(const sigset_t* mask);
int sigwait(const sigset_t* set, int* sig);
int sigaltstack(const stack_t* ss, stack_t* old_ss);
pid_t wait(int* wstatus);
pid_t waitpid(pid_t pid, int* wstatus, int options);
pid_t wait4(pid_t pid, int* wstatus, int options, struct rusage* rusage);
int getrlimit(int resource, struct rlimit* rlim);
int setrlimit(int resource, const struct rlimit* rlim);
int getrusage(int who, struct rusage* usage);
int uname(struct utsname* buf);
#ifndef __APPLE__
int prctl(int option, ...);
#endif
#ifndef __APPLE__
long ptrace(int request, ...);
#endif
#ifndef __APPLE__
unsigned long getauxval(unsigned long type);
#endif
int sched_yield(void);
ssize_t getrandom(void* buf, size_t buflen, unsigned int flags);
struct passwd* getpwnam(const char* name);
struct passwd* getpwuid(uid_t uid);
struct group* getgrnam(const char* name);
struct group* getgrgid(gid_t gid);
void openlog(const char* ident, int option, int facility);
void syslog(int priority, const char* format, ...);
void closelog(void);
#ifndef __APPLE__
int* __errno_location(void);
#endif
#ifndef __APPLE__
int __libc_start_main(int (*main)(int, char**, char**), int argc, char** argv, void (*init)(void), void (*fini)(void),
                      void (*rtld_fini)(void), void* stack_end);
#endif
int main(int argc, char** argv, char** envp);
int __cxa_atexit(void (*func)(void*), void* arg, void* dso_handle);
#ifndef __APPLE__
void __cxa_finalize(void* d);
#endif
_Noreturn void __stack_chk_fail(void);
_Noreturn void __assert_fail(const char* assertion, const char* file, unsigned int line, const char* function);
int setjmp(jmp_buf env);
int _setjmp(jmp_buf env);
int __sigsetjmp(sigjmp_buf env, int savesigs);
_Noreturn void longjmp(jmp_buf env, int val);
_Noreturn void _longjmp(jmp_buf env, int val);
_Noreturn void siglongjmp(sigjmp_buf env, int val);

// ---- time ----
time_t time(time_t* tloc);
int gettimeofday(struct timeval* tv, struct timezone* tz);
int settimeofday(const struct timeval* tv, const struct timezone* tz);
int clock_gettime(clockid_t clockid, struct timespec* tp);
int clock_settime(clockid_t clockid, const struct timespec* tp);
int clock_getres(clockid_t clockid, struct timespec* res);
int nanosleep(const struct timespec* req, struct timespec* rem);
int clock_nanosleep(clockid_t clockid, int flags, const struct timespec* request, struct timespec* remain);
struct tm* localtime(const time_t* timep);
struct tm* localtime_r(const time_t* timep, struct tm* result);
struct tm* gmtime(const time_t* timep);
struct tm* gmtime_r(const time_t* timep, struct tm* result);
time_t mktime(struct tm* tm);
time_t timegm(struct tm* tm);
size_t strftime(char* s, size_t max, const char* format, const struct tm* tm);
char* strptime(const char* s, const char* format, struct tm* tm);
char* ctime(const time_t* timep);
char* asctime(const struct tm* tm);
double difftime(time_t time1, time_t time0);
clock_t clock(void);
void tzset(void);

// ---- directories, dynamic loading ----
DIR* opendir(const char* name);
DIR* fdopendir(int fd);
struct dirent* readdir(DIR* dirp);
int readdir_r(DIR* dirp, struct dirent* entry, struct dirent** result);
int closedir(DIR* dirp);
void rewinddir(DIR* dirp);
int dirfd(DIR* dirp);
void* dlopen(const char* filename, int flags);
void* dlsym(void* handle, const char* symbol);
void* dlvsym(void* handle, const char* symbol, const char* version);
int dlclose(void* handle);
char* dlerror(void);
int dladdr(const void* addr, Dl_info* info);

// ---- pthreads ----
int pthread_create(pthread_t* thread, const pthread_attr_t* attr, void* (*start_routine)(void*), void* arg);
int pthread_join(pthread_t thread, void** retval);
int pthread_detach(pthread_t thread);
pthread_t pthread_self(void);
int pthread_equal(pthread_t t1, pthread_t t2);
_Noreturn void pthread_exit(void* retval);
int pthread_cancel(pthread_t thread);
int pthread_kill(pthread_t thread, int sig);
int pthread_sigmask(int how, const sigset_t* set, sigset_t* oldset);
#ifndef __APPLE__
int pthread_setname_np(pthread_t thread, const char* name);
#endif
int pthread_attr_init(pthread_attr_t* attr);
int pthread_attr_destroy(pthread_attr_t* attr);
int pthread_attr_setdetachstate(pthread_attr_t* attr, int detachstate);
int pthread_attr_setstacksize(pthread_attr_t* attr, size_t stacksize);
int pthread_mutex_init(pthread_mutex_t* mutex, const pthread_mutexattr_t* attr);
int pthread_mutex_destroy(pthread_mutex_t* mutex);
int pthread_mutex_lock(pthread_mutex_t* mutex);
int pthread_mutex_trylock(pthread_mutex_t* mutex);
int pthread_mutex_unlock(pthread_mutex_t* mutex);
int pthread_mutexattr_init(pthread_mutexattr_t* attr);
int pthread_mutexattr_settype(pthread_mutexattr_t* attr, int type);
int pthread_cond_init(pthread_cond_t* cond, const pthread_condattr_t* attr);
int pthread_cond_destroy(pthread_cond_t* cond);
int pthread_cond_wait(pthread_cond_t* cond, pthread_mutex_t* mutex);
int pthread_cond_timedwait(pthread_cond_t* cond, pthread_mutex_t* mutex, const struct timespec* abstime);
int pthread_cond_signal(pthread_cond_t* cond);
int pthread_cond_broadcast(pthread_cond_t* cond);
int pthread_rwlock_init(pthread_rwlock_t* rwlock, const pthread_rwlockattr_t* attr);
int pthread_rwlock_rdlock(pthread_rwlock_t* rwlock);
int pthread_rwlock_wrlock(pthread_rwlock_t* rwlock);
int pthread_rwlock_unlock(pthread_rwlock_t* rwlock);
int pthread_key_create(pthread_key_t* key, void (*destructor)(void*));
int pthread_key_delete(pthread_key_t key);
void* pthread_getspecific(pthread_key_t key);
int pthread_setspecific(pthread_key_t key, const void* value);
int pthread_once(pthread_once_t* once_control, void (*init_routine)(void));
#ifndef __APPLE__
int pthread_spin_lock(pthread_spinlock_t* lock);
#endif
#ifndef __APPLE__
int pthread_spin_unlock(pthread_spinlock_t* lock);
#endif

// ---- math ----
double sin(double x);
double cos(double x);
double tan(double x);
double atan2(double y, double x);
double sqrt(double x);
double pow(double x, double y);
double exp(double x);
double log(double x);
double log10(double x);
double floor(double x);
double ceil(double x);
double fabs(double x);
double fmod(double x, double y);
double round(double x);

#ifndef __APPLE__
// ---- constants (Linux x86) ----
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define EOF (-1)
#define BUFSIZ 8192
#define PATH_MAX 4096
#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#define O_RDONLY 00
#define O_WRONLY 01
#define O_RDWR 02
#define O_ACCMODE 0003
#define O_CREAT 0100
#define O_EXCL 0200
#define O_NOCTTY 0400
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_NONBLOCK 04000
#define O_DSYNC 010000
#define O_ASYNC 020000
#define O_DIRECT 040000
#define O_DIRECTORY 0200000
#define O_NOFOLLOW 0400000
#define O_NOATIME 01000000
#define O_CLOEXEC 02000000
#define O_SYNC 04010000
#define O_PATH 010000000
#define O_TMPFILE 020200000
#ifdef __x86_64__
#define O_LARGEFILE 0
#else
#define O_LARGEFILE 0100000
#endif
#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define F_DUPFD 0
#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4
#define F_GETLK 5
#define F_SETLK 6
#define F_SETLKW 7
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC 1
#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IFLNK 0120000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define S_IFDIR 0040000
#define S_IFCHR 0020000
#define S_IFIFO 0010000
#define S_ISUID 04000
#define S_ISGID 02000
#define S_ISVTX 01000
#define S_IRWXU 0700
#define S_IRUSR 0400
#define S_IWUSR 0200
#define S_IXUSR 0100
#define S_IRWXG 070
#define S_IRGRP 040
#define S_IWGRP 020
#define S_IXGRP 010
#define S_IRWXO 07
#define S_IROTH 04
#define S_IWOTH 02
#define S_IXOTH 01
#define PROT_NONE 0x0
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4
#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_32BIT 0x40
#define MAP_GROWSDOWN 0x00100
#define MAP_DENYWRITE 0x00800
#define MAP_EXECUTABLE 0x01000
#define MAP_LOCKED 0x02000
#define MAP_NORESERVE 0x04000
#define MAP_POPULATE 0x08000
#define MAP_NONBLOCK 0x10000
#define MAP_STACK 0x20000
#define MAP_HUGETLB 0x40000
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED ((void*)-1)
#define MS_ASYNC 1
#define MS_INVALIDATE 2
#define MS_SYNC 4
#define SIGHUP 1
#define SIGINT 2
#define SIGQUIT 3
#define SIGILL 4
#define SIGTRAP 5
#define SIGABRT 6
#define SIGBUS 7
#define SIGFPE 8
#define SIGKILL 9
#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGTERM 15
#define SIGSTKFLT 16
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define SIGURG 23
#define SIGXCPU 24
#define SIGXFSZ 25
#define SIGVTALRM 26
#define SIGPROF 27
#define SIGWINCH 28
#define SIGIO 29
#define SIGPWR 30
#define SIGSYS 31
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SA_NOCLDSTOP 0x00000001
#define SA_NOCLDWAIT 0x00000002
#define SA_SIGINFO 0x00000004
#define SA_RESTORER 0x04000000
#define SA_ONSTACK 0x08000000
#define SA_RESTART 0x10000000
#define SA_NODEFER 0x40000000
#define SA_RESETHAND 0x80000000
#define WNOHANG 1
#define WUNTRACED 2
#define AF_UNSPEC 0
#define AF_UNIX 1
#define AF_LOCAL 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16
#define AF_PACKET 17
#define PF_INET AF_INET
#define PF_INET6 AF_INET6
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_SEQPACKET 5
#define SOCK_NONBLOCK 04000
#define SOCK_CLOEXEC 02000000
#define IPPROTO_IP 0
#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPPROTO_RAW 255
#define SOL_SOCKET 1
#define SO_DEBUG 1
#define SO_REUSEADDR 2
#define SO_TYPE 3
#define SO_ERROR 4
#define SO_DONTROUTE 5
#define SO_BROADCAST 6
#define SO_SNDBUF 7
#define SO_RCVBUF 8
#define SO_KEEPALIVE 9
#define SO_LINGER 13
#define SO_REUSEPORT 15
#define SO_RCVTIMEO 20
#define SO_SNDTIMEO 21
#define TCP_NODELAY 1
#define MSG_OOB 0x01
#define MSG_PEEK 0x02
#define MSG_DONTROUTE 0x04
#define MSG_DONTWAIT 0x40
#define MSG_WAITALL 0x100
#define MSG_NOSIGNAL 0x4000
#define SHUT_RD 0
#define SHUT_WR 1
#define SHUT_RDWR 2
#define INADDR_ANY ((in_addr_t)0x00000000)
#define INADDR_BROADCAST ((in_addr_t)0xffffffff)
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001)
#define POLLIN 0x001
#define POLLPRI 0x002
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLNVAL 0x020
#define EPOLLIN 0x001
#define EPOLLPRI 0x002
#define EPOLLOUT 0x004
#define EPOLLERR 0x008
#define EPOLLHUP 0x010
#define EPOLLRDHUP 0x2000
#define EPOLLONESHOT (1u << 30)
#define EPOLLET (1u << 31)
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_REALTIME_COARSE 5
#define CLOCK_MONOTONIC_COARSE 6
#define CLOCK_BOOTTIME 7
#define RTLD_LAZY 0x00001
#define RTLD_NOW 0x00002
#define RTLD_NOLOAD 0x00004
#define RTLD_GLOBAL 0x00100
#define RTLD_LOCAL 0
#define RTLD_NODELETE 0x01000
#define RTLD_DEFAULT ((void*)0)
#define RTLD_NEXT ((void*)-1l)
#define PR_SET_PDEATHSIG 1
#define PR_GET_DUMPABLE 3
#define PR_SET_DUMPABLE 4
#define PR_SET_NAME 15
#define PR_GET_NAME 16
#define PR_SET_SECCOMP 22
#define PR_SET_NO_NEW_PRIVS 38
#define PTRACE_TRACEME 0
#define PTRACE_PEEKTEXT 1
#define PTRACE_PEEKDATA 2
#define PTRACE_PEEKUSER 3
#define PTRACE_POKETEXT 4
#define PTRACE_POKEDATA 5
#define PTRACE_POKEUSER 6
#define PTRACE_CONT 7
#define PTRACE_KILL 8
#define PTRACE_SINGLESTEP 9
#define PTRACE_GETREGS 12
#define PTRACE_SETREGS 13
#define PTRACE_ATTACH 16
#define PTRACE_DETACH 17
#define PTRACE_SYSCALL 24
#define PTRACE_SETOPTIONS 0x4200
#define _SC_CLK_TCK 2
#define _SC_OPEN_MAX 4
#define _SC_PAGESIZE 30
#define _SC_NPROCESSORS_CONF 83
#define _SC_NPROCESSORS_ONLN 84
#define RLIMIT_CPU 0
#define RLIMIT_FSIZE 1
#define RLIMIT_DATA 2
#define RLIMIT_STACK 3
#define RLIMIT_CORE 4
#define RLIMIT_NOFILE 7
#define RLIMIT_AS 9
#define EPERM 1
#define ENOENT 2
#define ESRCH 3
#define EINTR 4
#define EIO 5
#define ENXIO 6
#define E2BIG 7
#define ENOEXEC 8
#define EBADF 9
#define ECHILD 10
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EFAULT 14
#define ENOTBLK 15
#define EBUSY 16
#define EEXIST 17
#define EXDEV 18
#define ENODEV 19
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENFILE 23
#define EMFILE 24
#define ENOTTY 25
#define ETXTBSY 26
#define EFBIG 27
#define ENOSPC 28
#define ESPIPE 29
#define EROFS 30
#define EMLINK 31
#define EPIPE 32
#define EDOM 33
#define ERANGE 34
#define EDEADLK 35
#define ENAMETOOLONG 36
#define ENOLCK 37
#define ENOSYS 38
#define ENOTEMPTY 39
#define ELOOP 40
#define ENOTSOCK 88
#define EDESTADDRREQ 89
#define EMSGSIZE 90
#define EPROTOTYPE 91
#define ENOPROTOOPT 92
#define EPROTONOSUPPORT 93
#define EOPNOTSUPP 95
#define EAFNOSUPPORT 97
#define EADDRINUSE 98
#define EADDRNOTAVAIL 99
#define ENETDOWN 100
#define ENETUNREACH 101
#define ECONNABORTED 103
#define ECONNRESET 104
#define ENOBUFS 105
#define EISCONN 106
#define ENOTCONN 107
#define ETIMEDOUT 110
#define ECONNREFUSED 111
#define EHOSTUNREACH 113
#define EALREADY 114
#define EINPROGRESS 115
#endif  // !__APPLE__
