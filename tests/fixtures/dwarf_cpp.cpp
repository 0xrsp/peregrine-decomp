// DWARF / C++ EH fixture (freestanding, ld.lld -e _start): namespaces, classes with virtual methods and
// inheritance, templates, references, member pointers, and try / catch so that .gcc_except_table (LSDA) exists.
// The C++ runtime entry points are asm stubs (invisible to the optimizer, so calls may still throw); never run.
__asm__(".text\n"
        ".globl __cxa_allocate_exception, __cxa_throw, __cxa_begin_catch, __cxa_end_catch, __cxa_rethrow\n"
        ".globl _Unwind_Resume, __gxx_personality_v0, __cxa_pure_virtual, _ZdlPv, _ZdlPvm, _ZdlPvj\n"
        "__cxa_allocate_exception:\n__cxa_throw:\n__cxa_begin_catch:\n__cxa_end_catch:\n__cxa_rethrow:\n"
        "_Unwind_Resume:\n__gxx_personality_v0:\n__cxa_pure_virtual:\n_ZdlPv:\n_ZdlPvm:\n_ZdlPvj:\n"
        "  ud2\n");

extern "C" {
void* _ZTIi[2];                                         // typeinfo for int
void* _ZTVN10__cxxabiv117__class_type_infoE[4];         // vtables of the type_info classes
void* _ZTVN10__cxxabiv120__si_class_type_infoE[4];
}

namespace geo {

struct Point {
    int x, y;
    int dot(const Point& o) const { return x * o.x + y * o.y; }
};

class Shape {
public:
    virtual ~Shape() {}
    virtual int area() const = 0;
    int id = 0;
};

class Rect : public Shape {
public:
    Rect(int w, int h) : w_(w), h_(h) {}
    int area() const override { return w_ * h_; }
    int w_, h_;
};

template <typename T, int N> struct Buffer {
    T items[N];
    int used;
    T sum() const {
        T s = 0;
        for (int i = 0; i < used; ++i) s += items[i];
        return s;
    }
};

}   // namespace geo

struct Error {
    int code;
};

static volatile int g_sink;
geo::Buffer<long, 6> g_buf;
int geo::Point::*g_member_ptr = &geo::Point::y;
int (geo::Point::*g_method_ptr)(const geo::Point&) const = &geo::Point::dot;

__attribute__((noinline)) int may_throw(int v) {
    if (v > 100) throw Error{ v };
    if (v < -100) throw v;
    return v + 1;
}

__attribute__((noinline)) int guarded(int v) {
    try {
        return may_throw(v) * 2;
    } catch (const Error& e) {
        return e.code;
    } catch (int i) {
        return i;
    }
}

__attribute__((noinline)) int use_refs(geo::Point& p, const geo::Point&& q, int geo::Point::*mp) {
    p.*mp += q.x;
    return p.dot(q);
}

__attribute__((noinline)) int shape_area(const geo::Shape* s) {
    return s->area();
}

extern "C" void _start() {
    geo::Rect r(3, g_sink);
    geo::Point a{ 1, 2 };
    int s = use_refs(a, geo::Point{ 3, 4 }, g_member_ptr);
    s += (a.*g_method_ptr)(a);
    s += shape_area(&r);
    g_buf.used = 3;
    s += (int)g_buf.sum();
    s += guarded(s);
    g_sink = s;
    for (;;) {}
}
