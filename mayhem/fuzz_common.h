// Shared helpers for the ppl.cv fuzz harnesses (x86 kernels with fuzz-controlled sizes and data).
#ifndef PPLCV_MAYHEM_FUZZ_COMMON_H_
#define PPLCV_MAYHEM_FUZZ_COMMON_H_

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <vector>
#include <type_traits>

#include "ppl/cv/types.h"

// Sequential reader over the fuzz input; reads past the end yield 0.
struct Input {
    const uint8_t* p;
    size_t n;
    size_t i;
    Input(const uint8_t* data, size_t size) : p(data), n(size), i(0) {}
    uint8_t u8() { return i < n ? p[i++] : 0; }
    // value in [lo, hi]
    int range(int lo, int hi) { return lo + (int)(u8() % (unsigned)(hi - lo + 1)); }
    template <typename T, size_t K>
    T pick(const T (&a)[K]) { return a[u8() % K]; }
    size_t left() const { return n - i; }
};

// Fill `count` elements of an exactly-sized buffer from the remaining input bytes (cycled; zero if none).
template <typename T>
static void fill(Input& in, std::vector<T>& v) {
    size_t start = in.i, avail = in.n - in.i;
    for (size_t k = 0; k < v.size(); k++) {
        uint8_t b = avail ? in.p[start + (k % avail)] : 0;
        v[k] = (T)b;
    }
}

// Run `f(std::integral_constant<int, C>)` for the channel count c in {1, 3, 4}.
template <typename F>
static void dispatch_channels(int c, F f) {
    if (c == 1) f(std::integral_constant<int, 1>());
    else if (c == 3) f(std::integral_constant<int, 3>());
    else f(std::integral_constant<int, 4>());
}

static const int kChannels[] = {1, 3, 4};

#endif
