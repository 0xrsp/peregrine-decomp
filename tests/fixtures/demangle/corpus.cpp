// Demangler corpus: compiled for the MSVC and Itanium ABIs (x86 / x64) by tests/fixtures/demangle.cmake; every
// symbol of the objects (defined and referenced) is demangled with llvm-undname / llvm-cxxfilt as ground truth.
// Self-contained on purpose (no library headers): the Linux targets have no sysroot.
typedef __SIZE_TYPE__ size_t;
typedef decltype(nullptr) nullptr_t;

namespace std {
template <class T> struct allocator {};
template <class C> struct char_traits {};
template <class C, class Tr = char_traits<C>, class A = allocator<C>> struct basic_string {
    basic_string() {}
    basic_string(const C*) {}
    size_t size() const { return 0; }
    bool operator>(const basic_string&) const { return false; }
};
template <class C, class Tr = char_traits<C>> struct basic_istream {};
template <class C, class Tr = char_traits<C>> struct basic_ostream {};
template <class C, class Tr = char_traits<C>> struct basic_iostream {};
typedef basic_string<char> string;
template <class T, class A = allocator<T>> struct vector {
    T* b;
    void push_back(const T&) {}
    T& operator[](size_t i) { return b[i]; }
};
template <class K, class V> struct pair { K first; V second; };
template <class T> struct initializer_list { const T* b; size_t n; };
struct type_info { virtual ~type_info(); };
inline namespace __1 { template <class T> struct unique_ptr { T* p; ~unique_ptr() {} }; }
}

#define NOINLINE __attribute__((noinline))
#define USED __attribute__((used))

// ---- plain functions over builtin types ---------------------------------------------------------------
NOINLINE void f_void() {}
NOINLINE int f_ints(char, signed char, unsigned char, short, unsigned short, int, unsigned, long, unsigned long) { return 0; }
#ifdef __SIZEOF_INT128__
NOINLINE long long f_ll(long long, unsigned long long, __int128, unsigned __int128) { return 0; }
#else
NOINLINE long long f_ll(long long, unsigned long long) { return 0; }
#endif
NOINLINE double f_fp(float, double, long double) { return 0; }
NOINLINE bool f_bool(bool, wchar_t, char16_t, char32_t, char8_t) { return false; }
NOINLINE void f_nullptr(nullptr_t) {}
NOINLINE void f_ptrs(int*, const int*, volatile int*, const volatile int*, int* const, int**, const char* const*) {}
NOINLINE void f_refs(int&, const int&, int&&, const int&&) {}
NOINLINE void f_arrays(int (*)[4], int (&)[3][5], const char (&)[16]) {}
NOINLINE void f_fnptrs(void (*)(), int (*)(int, char), void (*(*)(int))(double), int (&)(int)) {}
NOINLINE void f_varargs(int, ...) {}
NOINLINE void f_restrict(int* __restrict, char* __restrict*) {}
NOINLINE void f_noexcept_ptr(void (*)() noexcept) {}
NOINLINE int* f_ret_ptr() { return nullptr; }
NOINLINE const char* f_ret_cstr() { return ""; }
NOINLINE int (*f_ret_fnptr())(int) { return nullptr; }
NOINLINE int (*f_ret_arrptr())[8] { return nullptr; }
typedef float v4f __attribute__((vector_size(16)));
typedef int v8i __attribute__((vector_size(32)));
NOINLINE void f_vec(v4f, v8i) {}
#ifndef _MSC_VER
#ifdef __SIZEOF_FLOAT128__
NOINLINE void f_half(_Float16, __float128) {}
#else
NOINLINE void f_half(_Float16) {}
#endif
NOINLINE void f_bitint(_BitInt(37), unsigned _BitInt(9)) {}
#endif

// ---- C linkage and calling conventions ------------------------------------------------------------------
extern "C" NOINLINE int c_plain(int a) { return a; }
#if defined(_MSC_VER) && !defined(_WIN64)
extern "C" NOINLINE int __stdcall c_std(int a, int b) { return a + b; }
extern "C" NOINLINE int __fastcall c_fast(int a, int b, double c) { return a + b + (int)c; }
extern "C" NOINLINE int __vectorcall c_vector(int a, float b) { return a + (int)b; }
extern "C" NOINLINE void __stdcall c_std0() {}
NOINLINE int __stdcall cpp_std(int a) { return a; }
NOINLINE int __fastcall cpp_fast(int a) { return a; }
NOINLINE int __vectorcall cpp_vector(int a) { return a; }
NOINLINE int __thiscall_free_dummy(int a) { return a; }
#endif
#if defined(_MSC_VER) && defined(_WIN64)
NOINLINE int __vectorcall cpp_vector64(int a, double d) { return a + (int)d; }
#endif

// ---- namespaces, classes, members ---------------------------------------------------------------------
namespace outer {
namespace inner {
struct Point {
    int x, y;
    Point() : x(0), y(0) {}
    Point(int a, int b) : x(a), y(b) {}
    Point(const Point&) = default;
    ~Point() {}
    int len() const { return x + y; }
    int len2() volatile { return x; }
    int len3() const volatile { return y; }
    void set(int v) & { x = v; }
    void set(int v) && { y = v; }
    static int count;
    static int make(int);
    Point operator+(const Point& o) const { return Point(x + o.x, y + o.y); }
    Point& operator=(const Point&) = default;
    bool operator==(const Point& o) const { return x == o.x; }
    bool operator!=(const Point& o) const { return x != o.x; }
    bool operator<(const Point& o) const { return x < o.x; }
    int operator[](int i) const { return i ? y : x; }
    int operator()(int a, int b) const { return a + b; }
    Point* operator->() { return this; }
    Point& operator++() { return *this; }
    Point operator++(int) { return *this; }
    Point& operator--() { return *this; }
    Point operator-() const { return *this; }
    Point operator~() const { return *this; }
    bool operator!() const { return false; }
    Point& operator+=(int) { return *this; }
    Point& operator-=(int) { return *this; }
    Point& operator*=(int) { return *this; }
    Point& operator/=(int) { return *this; }
    Point& operator%=(int) { return *this; }
    Point& operator&=(int) { return *this; }
    Point& operator|=(int) { return *this; }
    Point& operator^=(int) { return *this; }
    Point& operator<<=(int) { return *this; }
    Point& operator>>=(int) { return *this; }
    Point operator*(int) const { return *this; }
    Point operator/(int) const { return *this; }
    Point operator%(int) const { return *this; }
    Point operator&(int) const { return *this; }
    Point operator|(int) const { return *this; }
    Point operator^(int) const { return *this; }
    Point operator<<(int) const { return *this; }
    Point operator>>(int) const { return *this; }
    bool operator&&(int) const { return true; }
    bool operator||(int) const { return true; }
    bool operator<=(const Point&) const { return true; }
    bool operator>=(const Point&) const { return true; }
    bool operator>(const Point&) const { return true; }
    int operator->*(int) const { return 0; }
    Point& operator,(int) { return *this; }
    explicit operator bool() const { return x != 0; }
    operator int() const { return x; }
    operator const char*() const { return ""; }
    template <class T> operator T*() const { return nullptr; }
    void* operator new(size_t n);
    void operator delete(void* p);
    void* operator new[](size_t n);
    void operator delete[](void* p);
    Point* operator&() { return this; }
    int& operator*() { return x; }
};
int Point::count = 3;
int Point::make(int a) { return a; }
void* Point::operator new(size_t) { return nullptr; }
void Point::operator delete(void*) {}
void* Point::operator new[](size_t) { return nullptr; }
void Point::operator delete[](void*) {}

struct Nested {
    struct Deep {
        struct Deeper { static int value(); };
        enum class Color : unsigned char { Red, Green };
        union U { int i; float f; };
        static void take(Color, U, Deeper*);
    };
};
int Nested::Deep::Deeper::value() { return 1; }
void Nested::Deep::take(Color, U, Deeper*) {}
}  // namespace inner
NOINLINE void use_point(inner::Point, inner::Point*, const inner::Point&, inner::Point inner::Point::*,
                        int (inner::Point::*)() const, void (inner::Point::*)(int) &) {}
}  // namespace outer

// ---- unnamed namespaces, local classes, statics ---------------------------------------------------------
namespace {
struct Hidden { int a; };
NOINLINE int hidden_fn(Hidden h) { return h.a; }
}
NOINLINE int call_hidden() { return hidden_fn(Hidden{1}); }
NOINLINE int local_static(int x) {
    static int counter = x * 2;
    static outer::inner::Point pt(x, x);
    struct Local { static int twice(int v) { return 2 * v; } };
    return counter + pt.x + Local::twice(x);
}
int g_int = 1;
const char* g_str = "global string";
int g_array[4][2];
int (*g_fnptr)(int) = nullptr;
outer::inner::Point g_point;
int outer::inner::Point::* g_memptr = &outer::inner::Point::y;
int (outer::inner::Point::*g_memfnptr)() const = &outer::inner::Point::len;

// ---- virtual functions, inheritance, RTTI ---------------------------------------------------------------
struct Base {
    virtual ~Base() {}
    virtual int vf(int a) { return a; }
    virtual int pure() = 0;
    int data;
};
struct Mixin {
    virtual ~Mixin() {}
    virtual void mix() {}
};
struct Derived : Base, Mixin {
    ~Derived() override {}
    int vf(int a) override { return a + 1; }
    int pure() override { return 2; }
    void mix() override {}
};
struct VBase { virtual ~VBase() {} virtual int vb() { return 0; } int v; };
struct VLeft : virtual VBase { int vb() override { return 1; } };
struct VRight : virtual VBase { int r; };
struct VDiamond : VLeft, VRight { int vb() override { return 3; } virtual void extra() {} };
NOINLINE Base* make_derived() { return new Derived(); }
NOINLINE VBase* make_diamond() { return new VDiamond(); }
NOINLINE const void* rtti_of(Base* b) { return &typeid(*b); }
NOINLINE Mixin* cross_cast(Base* b) { return dynamic_cast<Mixin*>(b); }
NOINLINE auto vmemfn() { return &Base::vf; }
struct alignas(16) Aligned { virtual void a(); };
void Aligned::a() {}

// ---- templates ----------------------------------------------------------------------------------------
template <class T> struct Box {
    T value;
    Box() : value() {}
    T get() const { return value; }
    template <class U> U as() const { return (U)value; }
    static Box make();
    struct Inner { T t; void poke(); };
};
template <class T> Box<T> Box<T>::make() { return Box(); }
template <class T> void Box<T>::Inner::poke() {}
template <class T, int N> struct Arr { T items[N]; int size() const { return N; } };
template <class... Ts> struct Pack { static int count() { return sizeof...(Ts); } };
template <template <class> class TT, class T> struct Wrap { TT<T> inner; void touch() {} };
template <bool B, char C, long long L, unsigned U> struct Values { static int get() { return B + C + (int)L + U; } };
template <int* P> struct PtrParam { static int get() { return *P; } };
template <int (*F)(int)> struct FnParam { static int get() { return F(1); } };
template <auto V> struct AutoParam { static int get() { return (int)V; } };
template <class T, class U> struct Pair2 {};
template <class T> struct Pair2<T, T> { void same() {} };
template <class T> struct Pair2<T*, int> { void ptr_int() {} };

template <class T> NOINLINE T tmax(T a, T b) { (void)b; return a; }
template <class T> NOINLINE void tref(T&&) {}
template <class T, class... Rest> NOINLINE int tvariadic(T, Rest...) { return sizeof...(Rest); }
template <class R, class... A> NOINLINE R tcall(R (*f)(A...), A... a) { return f(a...); }
template <class T> NOINLINE auto tdecl(T t) -> decltype(t + 1) { return t + 1; }
template <class T> NOINLINE auto tdecl2(T t) -> decltype(t.get()) { return t.get(); }
template <class T> NOINLINE auto tsizeof(T) -> char (*)[sizeof(T) + 1] { return nullptr; }
template <class T, int N> NOINLINE int tarr(T (&)[N]) { return N; }
template <class T> NOINLINE void tmemptr(int T::*, void (T::*)()) {}
template <class... Ts> NOINLINE int tfold(Ts... ts) { return (ts + ... + 0); }
template <class T> NOINLINE void tconst(const T*, volatile T&) {}
template <int N> NOINLINE int tint() { return N; }
template <char... Cs> NOINLINE int tchars() { return sizeof...(Cs); }
template <class T> NOINLINE void tnested(Box<Box<T>>, Arr<Box<T>, 3>) {}
template <class T> NOINLINE typename T::Inner tdep(T) { return {}; }
template <class T> NOINLINE void tnoexcept(void (*)(T) noexcept) {}
template <class T> concept Small = sizeof(T) <= 4;
template <Small T> NOINLINE int tconcept(T t) { return (int)t; }
template <class T> requires(sizeof(T) > 4) NOINLINE int trequires(T) { return 1; }
template <class T> NOINLINE int tnontype_expr(Arr<T, sizeof(T) * 2>) { return 0; }

static int s_target = 5;
static int s_fn(int x) { return x; }
enum class Mode : short { A = 1, B = -2 };
enum Plain { PlainA, PlainB };

struct Functor { int operator()(int a) const { return a; } };

typedef Pack<int, char> PackIC;
typedef Arr<char, 4> ArrC4;
#define T_ALL(X) X(char) X(int) X(unsigned) X(long) X(double) X(float) X(bool) X(short) X(long long) \
    X(outer::inner::Point) X(Base*) X(const char*) X(std::string) X(Box<int>) X(Mode) X(Plain) X(wchar_t) \
    X(std::vector<int>) X(PackIC) X(int*) X(void*) X(ArrC4)
#define INST(T)                                                     \
    template struct Box<T>;                                         \
    template T tmax<T>(T, T);                                       \
    template void tref<T&>(T&);                                     \
    template void tref<T>(T&&);                                     \
    template int tvariadic<T>(T);                                   \
    template int tvariadic<T, T, int>(T, T, int);                   \
    template void tnested<T>(Box<Box<T>>, Arr<Box<T>, 3>);          \
    template int tnontype_expr<T>(Arr<T, sizeof(T) * 2>);
T_ALL(INST)

template struct Arr<int, 7>;
template struct Arr<double, -1 + 4>;
template struct Pack<>;
template struct Pack<int, Base, Box<char>>;
template struct Wrap<Box, int>;
template struct Wrap<Box, Box<double>>;
template struct Values<true, 'x', -12345678901LL, 42u>;
template struct Values<false, 0, 0, 0>;
template struct PtrParam<&s_target>;
template struct PtrParam<nullptr>;
template struct FnParam<&s_fn>;
template struct AutoParam<5>;
template struct AutoParam<'c'>;
template struct AutoParam<Mode::B>;
template struct AutoParam<PlainB>;
template struct Pair2<int, int>;
template struct Pair2<char*, int>;
template double Box<int>::as<double>() const;
template long Box<char>::as<long>() const;
template int tdecl<int>(int);
template long tdecl<long>(long);
template int tdecl2<Box<int>>(Box<int>);
template char (*tsizeof<int>(int))[sizeof(int) + 1];
template int tarr<int, 4>(int (&)[4]);
template int tarr<const char, 6>(const char (&)[6]);
template void tmemptr<outer::inner::Point>(int outer::inner::Point::*, void (outer::inner::Point::*)());
template int tfold<int, int, int>(int, int, int);
template int tint<0>();
template int tint<-7>();
template int tint<1 << 20>();
template int tchars<'a', 'b', 'c'>();
template Box<int>::Inner tdep<Box<int>>(Box<int>);
template void tconst<int>(const int*, volatile int&);
template void tconst<Base>(const Base*, volatile Base&);
template void tnoexcept<int>(void (*)(int) noexcept);
template int tconcept<char>(char);
template int tconcept<short>(short);
template int trequires<double>(double);
template int tcall<int, int, char>(int (*)(int, char), int, char);
template outer::inner::Point::operator int*() const;
template outer::inner::Point::operator Base*() const;

// ---- lambdas ------------------------------------------------------------------------------------------
NOINLINE int use_lambdas(int k) {
    auto add = [k](int a) { return a + k; };
    auto generic = [](auto x, auto y) { return x + y; };
    auto nested = [&]() { auto in = [&](int z) { return z * k; }; return in(2); };
    auto tmpl = []<class T>(T t) { return sizeof(t); };
    struct { int operator()(int a) { return a; } } anon_fn;
    return add(1) + generic(1, 2) + (int)generic(1.0, 2.0) + nested() + (int)tmpl('c') + anon_fn(3);
}
template <class F> NOINLINE int apply_fn(F f) { return f(1); }
NOINLINE int pass_lambda() { return apply_fn([](int a) { return a * 3; }) + apply_fn(Functor{}); }
inline auto g_lambda = [](int a) { return a - 1; };
NOINLINE int use_g_lambda() { return g_lambda(4); }
NOINLINE int default_arg_lambda(int (*f)(int) = [](int a) { return a; }) { return f(2); }
NOINLINE int call_default() { return default_arg_lambda(); }

// ---- std:: substitutions ------------------------------------------------------------------------------
NOINLINE void s_string(const std::string&, std::basic_string<wchar_t>*, std::allocator<char>) {}
NOINLINE void s_streams(std::basic_istream<char>&, std::basic_ostream<char>&, std::basic_iostream<char>&) {}
NOINLINE std::vector<std::string> s_vector(std::vector<std::pair<int, std::string>>) { return {}; }
NOINLINE void s_uptr(std::unique_ptr<int>&, std::initializer_list<double>) {}
NOINLINE size_t s_size(std::string s) { return s.size(); }
namespace std { NOINLINE void std_fn(int) {} struct thing { void m(); }; void thing::m() {} }

// ---- attributes, odd names ----------------------------------------------------------------------------
#ifndef _MSC_VER
struct __attribute__((abi_tag("cxx11"))) Tagged { int a; };
NOINLINE Tagged tagged_ret() { return {}; }
NOINLINE __attribute__((abi_tag("v2"))) int tagged_fn(Tagged) { return 0; }
inline namespace __attribute__((abi_tag("ns1"))) tagns { NOINLINE void in_tagged_ns() {} }
NOINLINE void transact() noexcept {}
#endif
int operator""_km(unsigned long long v) { return (int)v; }
int operator""_str(const char*, size_t) { return 0; }
struct Holder { static inline int sx = 4; static constexpr const char* name = "holder"; };
NOINLINE int use_holder() { return Holder::sx + (int)(__SIZE_TYPE__)Holder::name; }
struct WithBits { int a : 3; };
NOINLINE void bits(WithBits) {}
template <class T> struct Outer2 { template <class U> struct In { template <class V> static void deep(T, U, V) {} }; };
template void Outer2<int>::In<char>::deep<double>(int, char, double);
template void Outer2<Box<int>>::In<Box<int>>::deep<Box<int>*>(Box<int>, Box<int>, Box<int>*);
struct ConvOps { template <class T> operator Box<T>() const { return {}; } };
template ConvOps::operator Box<int>() const;
NOINLINE void structured() { int a[2] = {1, 2}; auto [x, y] = a; (void)x; (void)y; }
struct [[maybe_unused]] Anonymous { struct { int q; } un; };
NOINLINE void anon_member(decltype(Anonymous::un)*) {}
NOINLINE void long_name_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa(
    Box<Box<Box<Box<Box<Box<Box<Box<int>>>>>>>>) {}

// ---- references to undefined functions (show up as undefined symbols) ---------------------------------
int ext_fn(const outer::inner::Point&, Box<std::string>*, ...);
namespace ext { template <class T> T ext_tmpl(T*, const T&); struct Ext { virtual ~Ext(); static Ext* get(); void use() const; }; }

USED void* g_refs[] = {
    (void*)&f_void, (void*)&f_ints, (void*)&f_ll, (void*)&f_fp, (void*)&f_bool, (void*)&f_nullptr,
    (void*)&f_ptrs, (void*)&f_refs, (void*)&f_arrays, (void*)&f_fnptrs, (void*)&f_varargs, (void*)&f_restrict,
    (void*)&f_noexcept_ptr, (void*)&f_ret_ptr, (void*)&f_ret_cstr, (void*)&f_ret_fnptr, (void*)&f_ret_arrptr,
    (void*)&f_vec, (void*)&c_plain, (void*)&outer::use_point, (void*)&call_hidden, (void*)&local_static,
    (void*)&make_derived, (void*)&make_diamond, (void*)&rtti_of, (void*)&cross_cast, (void*)&vmemfn,
    (void*)&use_lambdas, (void*)&pass_lambda, (void*)&use_g_lambda, (void*)&call_default, (void*)&s_string,
    (void*)&s_streams, (void*)&s_vector, (void*)&s_uptr, (void*)&s_size, (void*)&use_holder, (void*)&bits,
    (void*)&structured, (void*)&anon_member, (void*)&ext_fn, (void*)&ext::ext_tmpl<int>,
    (void*)&ext::ext_tmpl<Box<char>>, (void*)&ext::Ext::get, (void*)&g_int, (void*)&g_str, (void*)&g_array,
    (void*)&g_fnptr, (void*)&g_point, (void*)&g_memptr, (void*)&g_memfnptr,
    (void*)&long_name_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,
    (void*)&Box<int>::make, (void*)&Pack<int, char>::count,
    (void*)&std::std_fn,
#ifndef _MSC_VER
    (void*)&f_half, (void*)&f_bitint, (void*)&tagged_ret, (void*)&tagged_fn, (void*)&in_tagged_ns, (void*)&transact,
#endif
#if defined(_MSC_VER) && !defined(_WIN64)
    (void*)&c_std, (void*)&c_fast, (void*)&c_vector, (void*)&c_std0, (void*)&cpp_std, (void*)&cpp_fast,
    (void*)&cpp_vector, (void*)&__thiscall_free_dummy,
#endif
#if defined(_MSC_VER) && defined(_WIN64)
    (void*)&cpp_vector64,
#endif
};
NOINLINE void use_ext(const ext::Ext& e) { e.use(); }
NOINLINE int use_ops() {
    using namespace outer::inner;
    Point a(1, 2), b;
    Point* p = new Point[2];
    delete[] p;
    Point* q = new Point;
    delete q;
    a = a + b;
    a += 1; a -= 1; a *= 2; a /= 2; a %= 3; a &= 1; a |= 1; a ^= 1; a <<= 1; a >>= 1;
    int r = a[0] + a(1, 2) + (a == b) + (a != b) + (a < b) + (int)a + (bool)a + (a <= b) + (a >= b) + (a > b);
    ++a; a++; --a; r += (-a).x + (~a).x + !a + (a * 2).x + (a / 2).x + (a % 2).x + (a & 1).x + (a | 1).x;
    r += (a ^ 1).x + (a << 1).x + (a >> 1).x + (a && 1) + (a || 0) + (a->*1) + (a, 1).x + a->x + *a + (&a)->x;
    r += (int)(__SIZE_TYPE__)(const char*)a + 5_km + "x"_str;
    a.set(1); Point(1, 2).set(2);
    volatile Point vp; r += vp.len2(); const volatile Point cvp; r += cvp.len3();
    return r;
}
