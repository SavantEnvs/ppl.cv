// Fuzzes the x86 filtering kernels with fuzz-controlled size, stride, kernel and data, split into three
// targets by family (-DFAMILY=): 1 = fuzz_blur (GaussianBlur, BoxFilter, Filter2D, MedianBlur),
// 2 = fuzz_morph (Dilate, Erode on uint8_t), 3 = fuzz_edge (Sobel, Laplacian),
// 4 = fuzz_morph_f32 (Dilate, Erode on float), 5 = fuzz_bilateral (BilateralFilter).
// Parameters are drawn from the ranges the public headers (include/ppl/cv/x86/*.h) document as supported
// (types, channels, border types, odd kernel lengths). The headers give no explicit size bound, but every
// border mode they list (REFLECT*, REPLICATE, CONSTANT) is defined by OpenCV, whose contract is that the
// kernel footprint fits in the image; the image is therefore drawn at least as large as the kernel in each
// dimension (`need` below), instead of rejecting inputs.
#include "fuzz_common.h"

#ifndef FAMILY
#error "compile with -DFAMILY=1..5 (see build.sh)"
#endif

#include "ppl/cv/x86/gaussianblur.h"
#include "ppl/cv/x86/boxfilter.h"
#include "ppl/cv/x86/filter2d.h"
#include "ppl/cv/x86/medianblur.h"
#include "ppl/cv/x86/bilateralfilter.h"
#include "ppl/cv/x86/sobel.h"
#include "ppl/cv/x86/laplacian.h"
#include "ppl/cv/x86/dilate.h"
#include "ppl/cv/x86/erode.h"

using namespace ppl::cv;

template <typename T, int C>
static int run(Input& in, int op) {
    // kernel-size parameters first, so the image can be drawn no smaller than the kernel footprint
    int ks = 2 * in.range(0, 3) + 1;  // 1,3,5,7
    int kx = in.range(1, 9), ky = in.range(1, 9);
    int diam = in.range(1, 7);
    int need = 1;
    switch (op) {
    case 0: case 2: case 3: case 5: case 6: need = ks == 1 && op == 3 ? 3 : ks; break;
    case 1: case 7: case 8: need = kx > ky ? kx : ky; break;
    case 4: need = diam; break;
    }
    int h = need + in.range(0, 32), w = need + in.range(0, 32);
    int is = w * C + in.range(0, 7), os = w * C + in.range(0, 7);
    ppl::common::RetCode rc = ppl::common::RC_SUCCESS;
    static const BorderType b101[] = {BORDER_REFLECT_101};
    static const BorderType bmed[] = {BORDER_REFLECT_101, BORDER_REFLECT, BORDER_CONSTANT, BORDER_REPLICATE};
    static const BorderType bgau[] = {BORDER_REFLECT_101, BORDER_REFLECT, BORDER_REPLICATE, BORDER_CONSTANT, BORDER_WRAP};
    static const BorderType bbox[] = {BORDER_REFLECT, BORDER_REFLECT_101};
    float sigma = in.u8() / 32.0f;
    bool norm = in.u8() & 1;
    BorderType bg = (sizeof(T) == 1) ? in.pick(bgau) : BORDER_REFLECT_101;
    BorderType bm = in.pick(bmed), bb = in.pick(bbox);
    std::vector<float> k2((size_t)ks * ks);
    for (auto& v : k2) v = ((int8_t)in.u8()) / 32.0f;
    std::vector<uint8_t> morph((size_t)kx * ky);
    for (auto& v : morph) v = in.u8() & 1;
    float col = 1.0f + in.u8(), spa = 1.0f + in.u8() / 8.0f;
    int dx = in.range(0, 2), dy = in.range(0, 2);
    std::vector<T> src((size_t)h * is), dst((size_t)h * os);
    std::vector<int16_t> dst16((size_t)h * os);
    fill(in, src);
    switch (op) {
    case 0: rc = x86::GaussianBlur<T, C>(h, w, is, src.data(), ks, sigma, os, dst.data(), bg); break;
    case 1: rc = x86::BoxFilter<T, C>(h, w, is, src.data(), kx, ky, norm, os, dst.data(), bb); break;
    case 2: rc = x86::Filter2D<T, C>(h, w, is, src.data(), ks, k2.data(), os, dst.data(), BORDER_REFLECT_101); break;
    case 3: rc = x86::MedianBlur<T, C>(h, w, is, src.data(), os, dst.data(), ks == 1 ? 3 : ks, bm); break;
    case 4: if (C == 4) return -1;
            rc = x86::BilateralFilter<T, C>(h, w, is, src.data(), diam, col, spa, os, dst.data(), BORDER_REFLECT_101); break;
    case 5: if (dx + dy == 0) return -1;
            if (sizeof(T) == 1) rc = x86::Sobel<T, int16_t, C>(h, w, is, src.data(), os, dst16.data(), dx, dy, ks, 1.0, 0.0, BORDER_REFLECT_101);
            else rc = x86::Sobel<T, T, C>(h, w, is, src.data(), os, dst.data(), dx, dy, ks, 1.0, 0.0, BORDER_REFLECT_101);
            break;
    case 6: rc = x86::Laplacian<T, C>(h, w, is, src.data(), os, dst.data(), (ks == 1 ? 1 : 3), 1.0, 0.0, BORDER_REFLECT_101); break;
    case 7: rc = x86::Dilate<T, C>(h, w, is, src.data(), kx, ky, morph.data(), os, dst.data(), BORDER_CONSTANT, 0); break;
    default: rc = x86::Erode<T, C>(h, w, is, src.data(), kx, ky, morph.data(), os, dst.data(), BORDER_CONSTANT, 0); break;
    }
    (void)b101;
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return -1;
    Input in(data, size);
#if FAMILY == 1
    static const int ops[] = {0, 1, 2, 3};
#elif FAMILY == 2 || FAMILY == 4
    static const int ops[] = {7, 8};
#elif FAMILY == 5
    static const int ops[] = {4};
#else
    static const int ops[] = {5, 6};
#endif
    int op = in.pick(ops);
    int c = in.pick(kChannels);
    bool f32 = in.u8() & 1;
#if FAMILY == 2
    f32 = false;  // fuzz_morph: uint8_t only (morph_u8.cpp)
#elif FAMILY == 4
    f32 = true;   // fuzz_morph_f32: float only (morph_f32.cpp)
#endif
    int ret = 0;
    dispatch_channels(c, [&](auto C) {
        ret = f32 ? run<float, decltype(C)::value>(in, op) : run<uint8_t, decltype(C)::value>(in, op);
    });
    return ret;
}
