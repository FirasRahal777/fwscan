#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <array>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "scan.h"

namespace py = pybind11;

static const uint8_t* bytes_of(std::string_view s) {
    return reinterpret_cast<const uint8_t*>(s.data());
}

PYBIND11_MODULE(_core, m) {
    m.def("entropy", [](std::string_view data) {
        return fw_entropy(bytes_of(data), data.size());
    });
    m.def("find_crypto", [](std::string_view data) {
        std::array<fw_hit, 64> hits{};
        size_t n = fw_find_crypto(bytes_of(data), data.size(), hits.data(), hits.size());
        std::vector<std::pair<std::string, size_t>> out;
        for (size_t i = 0; i < n; i++) out.emplace_back(hits[i].name, hits[i].offset);
        return out;
    });
    m.def("vectors", [](std::string_view data, uint32_t base) {
        fw_vectors v = fw_parse_vectors(bytes_of(data), data.size(), base);
        return py::make_tuple(v.sp, v.reset, v.valid != 0);
    });
}
