// Demangler corpus from real library code: instantiates a slice of the MSVC STL and is compiled for both C++ ABIs
// (MSVC mangling, and Itanium mangling via -fc++-abi=itanium on the same target), see tests/fixtures/demangle.cmake.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

struct Item {
    int id;
    std::string name;
    bool operator<(const Item& o) const { return id < o.id; }
    bool operator==(const Item& o) const { return id == o.id; }
};
template <> struct std::hash<Item> {
    size_t operator()(const Item& i) const noexcept { return std::hash<int>()(i.id); }
};

std::vector<std::string> split(std::string_view s, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == sep) {
            out.emplace_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

std::map<std::string, std::vector<int>> group(const std::vector<Item>& items) {
    std::map<std::string, std::vector<int>> m;
    for (const Item& i : items) m[i.name].push_back(i.id);
    return m;
}

std::unordered_map<int, std::shared_ptr<Item>> index(const std::vector<Item>& items) {
    std::unordered_map<int, std::shared_ptr<Item>> m;
    for (const Item& i : items) m.emplace(i.id, std::make_shared<Item>(i));
    return m;
}

std::unordered_set<Item> unique_items(std::vector<Item> v) { return { v.begin(), v.end() }; }

std::set<Item> sorted(std::list<Item> l) {
    l.sort();
    return { l.begin(), l.end() };
}

std::optional<std::tuple<int, double, std::string>> parse(const std::string& s) {
    std::istringstream in(s);
    int a;
    double b;
    std::string c;
    if (in >> a >> b >> c) return std::make_tuple(a, b, c);
    return std::nullopt;
}

std::string describe(const std::variant<int, double, std::string, std::vector<int>>& v) {
    return std::visit(
        [](const auto& x) {
            std::ostringstream o;
            if constexpr (std::is_same_v<std::decay_t<decltype(x)>, std::vector<int>>) o << x.size();
            else o << x;
            return o.str();
        },
        v);
}

std::function<int(int)> compose(std::function<int(int)> f, std::function<int(int)> g) {
    return [f, g](int x) { return f(g(x)); };
}

std::unique_ptr<std::deque<std::wstring>> wide(std::size_t n) {
    auto d = std::make_unique<std::deque<std::wstring>>();
    for (std::size_t i = 0; i < n; ++i) d->push_back(std::to_wstring(i));
    return d;
}

std::array<std::pair<std::u16string, char32_t>, 4> pairs() { return {}; }

long long timed(std::mutex& m, std::atomic<int>& counter) {
    std::lock_guard<std::mutex> lock(m);
    auto t0 = std::chrono::steady_clock::now();
    counter.fetch_add(1);
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count();
}

int sum_sorted(std::vector<double> v) {
    std::sort(v.begin(), v.end(), std::greater<double>());
    std::stable_sort(v.begin(), v.end());
    auto it = std::lower_bound(v.begin(), v.end(), 1.5);
    return (int)(it - v.begin());
}
