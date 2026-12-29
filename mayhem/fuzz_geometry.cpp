// Fuzzes the x86 geometric transforms with fuzz-controlled sizes, strides, channels, element type and
// border mode, on exactly-sized buffers. Split into three targets by family (-DFAMILY=):
// 1 = fuzz_warp (WarpAffine linear, WarpPerspective), 4 = fuzz_warp_nearest (WarpAffine nearest), 2 = fuzz_remap (Remap), 3 = fuzz_resize (Resize).
// Preconditions taken from include/ppl/cv/x86/*.h:
//  - warpaffine.h: channels 1 and 4 only (3 is not documented), border CONSTANT/REPLICATE/TRANSPARENT.
//  - the transform matrix must be a valid transform: affine = near-identity 2x3, perspective = near-identity
//    3x3 whose divisor (e*x + f*y + 1, |e|,|f| <= 0.01, x,y < 48) stays >= 0.04, i.e. never singular.
//  - remap.h: the map coordinates are drawn inside the source image ("All input parameters must be valid").
#include "fuzz_common.h"

#ifndef FAMILY
#error "compile with -DFAMILY=1..4 (see build.sh)"
#endif

#include "ppl/cv/x86/warpaffine.h"
#include "ppl/cv/x86/warpperspective.h"
#include "ppl/cv/x86/remap.h"
#include "ppl/cv/x86/resize.h"

using namespace ppl::cv;

template <typename T, int C>
static int run(Input& in, int op) {
    int ih = in.range(1, 40), iw = in.range(1, 40), oh = in.range(1, 40), ow = in.range(1, 40);
    int is = iw * C + in.range(0, 7), os = ow * C + in.range(0, 7);
    static const BorderType borders[] = {BORDER_CONSTANT, BORDER_REPLICATE, BORDER_TRANSPARENT};
    BorderType bt = in.pick(borders);
    T bv = (T)in.u8();
    double m[9];
    // near-identity matrix: [1+a b tx; c 1+d ty; e f 1]
    m[0] = 1 + ((int8_t)in.u8()) / 256.0; m[1] = ((int8_t)in.u8()) / 256.0; m[2] = ((int8_t)in.u8()) / 16.0;
    m[3] = ((int8_t)in.u8()) / 256.0; m[4] = 1 + ((int8_t)in.u8()) / 256.0; m[5] = ((int8_t)in.u8()) / 16.0;
    m[6] = ((int8_t)in.u8()) / 12800.0; m[7] = ((int8_t)in.u8()) / 12800.0; m[8] = 1.0;
    std::vector<float> mx, my;
    if (op == 4 || op == 5) {
        mx.resize((size_t)oh * ow); my.resize((size_t)oh * ow);
        for (size_t k = 0; k < mx.size(); k++) {
            mx[k] = in.u8() * (float)(iw - 1) / 255.0f;
            my[k] = in.u8() * (float)(ih - 1) / 255.0f;
        }
    }
    std::vector<T> src((size_t)ih * is), dst((size_t)oh * os);
    fill(in, src);
    ppl::common::RetCode rc = ppl::common::RC_SUCCESS;
    switch (op) {
    case 0: if (C == 3) return -1;  // warpaffine.h documents channels 1 and 4
            rc = x86::WarpAffineNearestPoint<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), m, bt, bv); break;
    case 1: if (C == 3) return -1;
            rc = x86::WarpAffineLinear<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), m, bt, bv); break;
    case 2: rc = x86::WarpPerspectiveNearestPoint<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), m, bt, bv); break;
    case 3: rc = x86::WarpPerspectiveLinear<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), m, bt, bv); break;
    case 4: rc = x86::RemapLinear<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), mx.data(), my.data(), bt, bv); break;
    case 5: rc = x86::RemapNearestPoint<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data(), mx.data(), my.data(), bt, bv); break;
    case 6: rc = x86::ResizeLinear<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data()); break;
    default: rc = x86::ResizeNearestPoint<T, C>(ih, iw, is, src.data(), oh, ow, os, dst.data()); break;
    }
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return -1;
    Input in(data, size);
#if FAMILY == 1
    static const int ops[] = {1, 2, 3};
#elif FAMILY == 4
    static const int ops[] = {0};
#elif FAMILY == 2
    static const int ops[] = {4, 5};
#else
    static const int ops[] = {6, 7};
#endif
    int op = in.pick(ops);
    int c = in.pick(kChannels);
    bool f32 = in.u8() & 1;
    int ret = 0;
    dispatch_channels(c, [&](auto C) {
        ret = f32 ? run<float, decltype(C)::value>(in, op) : run<uint8_t, decltype(C)::value>(in, op);
    });
    return ret;
}
