// Record layout fixture: compiled by clang with -fdump-record-layouts for six targets (tests/fixtures/types.cmake);
// tests/test_types.cpp parses it with the own parser per ABI and compares every offset / size / alignment.
#if defined(_MSC_VER)
#define ALIGN(n) __declspec(align(n))
#else
#define ALIGN(n) __attribute__((aligned(n)))
#endif
#ifdef __clang__
typedef __WCHAR_TYPE__ wchar_t;
#endif

typedef unsigned char u8_t;
typedef struct S1 { char c; int i; } S1T;

struct S2 { char c; double d; char e; };
struct S3 { char c; long long ll; };
struct S4 { short s; long double ld; char c; };
struct S5 { char c; long l; void* p; wchar_t w; };
struct S6 { char a; int x : 3; int y : 5; char z : 2; long long q : 40; short w : 4; };
struct S7 { int a : 4; int : 0; int b : 4; char c; };
struct S8 { char c; int : 0; char d; };
struct S9 { char a : 3; short b : 7; int c : 20; long long d : 33; };
struct S10 { unsigned u : 31; unsigned v : 2; };
struct S11 { char c; int x : 4; char : 0; char d; };
struct S12 { int a; struct { char b; short c; } in; union { int d; float e; }; int arr[3][2]; };
struct S13 { char a : 4; char : 2; long long b : 3; char c; };
struct S14 { char c; unsigned long long x : 60; unsigned y : 8; };
struct S15 { short a : 15; short b : 2; char c : 7; char d : 2; };
union U1 { char c; int i; double d; };
union U2 { int a : 3; long long b : 40; char c[3]; };

#pragma pack(push, 1)
struct P1 { char c; int i; short s; double d; };
struct P2 { char c; int x : 3; int y : 30; };
#pragma pack(pop)
#pragma pack(push, 2)
struct P3 { char c; double d; short s : 3; int i : 30; };
#pragma pack(4)
struct P4 { char c; long long ll; double d; long double ld; };
#pragma pack(pop)

struct ALIGN(16) A1 { int x; };
struct A2 { char c; struct A1 a; };
struct A3 { char c; ALIGN(8) int x; char d; };
#pragma pack(push, 1)
struct A4 { char c; struct A1 a; };
struct A5 { char c; struct A3 a; };
#pragma pack(pop)
union UA { char c; ALIGN(16) int x; };

struct F1 { int n; char data[]; };
struct E1 { char c; enum { EA, EB } e; };
struct T1 { S1T s; S1T* p; u8_t b; };
struct B1 { _Bool b; char c; int i : 1; _Bool d : 1; };
struct FP { void (*fn)(int); int (*arr)[4]; char c; };
struct LD2 { char c; long double ld; };
struct M1 { char c; struct { char a; int b : 4; } x; short s; };
struct __attribute__((packed)) PK { char c; int i; short s; };
struct __attribute__((packed)) PKB { char c; int a : 4; int b : 30; };
struct NEST { struct S2 s2[2]; struct S6 s6; union U2 u2; };
#if defined(__x86_64__) || defined(_WIN64)
struct I128 { char c; __int128 x; };
#endif
