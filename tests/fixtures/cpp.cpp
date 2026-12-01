// Fixture: C++ with virtual functions (vtables + RTTI), exceptions and templates.
#include <stdio.h>
#include <stdexcept>
#include <typeinfo>

struct FxShape {
    virtual ~FxShape() {}
    virtual double area() const = 0;
    virtual const char* name() const { return "shape"; }
};

struct FxCircle : FxShape {
    double r;
    explicit FxCircle(double r) : r(r) {}
    double area() const override { return 3.14159265 * r * r; }
    const char* name() const override { return "circle"; }
};

struct FxRect : FxShape {
    double w, h;
    FxRect(double w, double h) : w(w), h(h) {}
    double area() const override { return w * h; }
};

__declspec(noinline) FxShape* fx_make(int k) {
    if (k & 1) return new FxCircle(k);
    return new FxRect(k, k + 1);
}

__declspec(noinline) double fx_total(int n) {
    double t = 0;
    for (int i = 0; i < n; ++i) {
        FxShape* s = fx_make(i);
        t += s->area();
        delete s;
    }
    return t;
}

__declspec(noinline) int fx_throws(int x) {
    if (x > 2) throw std::runtime_error("fx runtime error");
    return x;
}

__declspec(noinline) int fx_catches(int x) {
    try {
        return fx_throws(x);
    } catch (const std::exception& e) {
        puts(e.what());
        return -1;
    }
}

template <class T> __declspec(noinline) T fx_max(T a, T b) { return a > b ? a : b; }

int main(int argc, char**) {
    FxShape* s = fx_make(argc);
    printf("%f %d %s %s %d %f\n", fx_total(argc + 3), fx_catches(argc + 2), typeid(*s).name(), s->name(),
           fx_max(argc, 3), fx_max(1.5, (double)argc));
    delete s;
    return 0;
}
