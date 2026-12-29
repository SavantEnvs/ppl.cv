// Fuzzes the x86 statistics / histogram / threshold kernels (CalcHist, EqualizeHist, AdaptiveThreshold,
// DistanceTransform, Integral, Normalize, MeanStdDev, MinMaxLoc, Norm) with fuzz-controlled size,
// stride, mode parameters and pixel data.
#include "fuzz_common.h"

#include "ppl/cv/x86/calchist.h"
#include "ppl/cv/x86/equalizehist.h"
#include "ppl/cv/x86/adaptivethreshold.h"
#include "ppl/cv/x86/distancetransform.h"
#include "ppl/cv/x86/integral.h"
#include "ppl/cv/x86/normalize.h"
#include "ppl/cv/x86/meanstddev.h"
#include "ppl/cv/x86/minMaxLoc.h"
#include "ppl/cv/x86/norm.h"

using namespace ppl::cv;

template <typename T, int C>
static int run(Input& in, int op) {
    int h = in.range(1, 40), w = in.range(1, 40);
    int is = w * C + in.range(0, 7);
    std::vector<T> src((size_t)h * is);
    std::vector<uint8_t> mask((size_t)h * (w + 3));
    for (auto& v : mask) v = in.u8();
    bool use_mask = in.u8() & 1;
    static const NormTypes nts[] = {NORM_INF, NORM_L1, NORM_L2};
    NormTypes nt = in.pick(nts);
    fill(in, src);
    ppl::common::RetCode rc = ppl::common::RC_SUCCESS;
    int ms = w + 3;
    const uint8_t* mp = use_mask ? mask.data() : nullptr;
    switch (op) {
    case 0: {
        double r = x86::Norm<T, C>(h, w, is, src.data(), nt, use_mask ? ms : 0, mp);
        (void)r;
        break;
    }
    case 1: {
        float mean[4], sd[4];
        rc = x86::MeanStdDev<T, C>(h, w, is, src.data(), mean, sd, use_mask ? ms : 0, mp);
        break;
    }
    case 2: {
        std::vector<float> out((size_t)h * (w * C + 2));
        rc = x86::Normalize<T, C>(h, w, is, src.data(), w * C + 2, out.data(), 1.0, 0.0, nt, use_mask ? ms : 0, mp);
        break;
    }
    case 3: {
        if (C != 1) return -1;
        std::vector<int32_t> hist(256);
        if constexpr (std::is_same<T, uint8_t>::value) {  // CalcHist is only instantiated for uint8_t
            rc = x86::CalcHist<T>(h, w, is, src.data(), hist.data(), use_mask ? ms : 0, mp);
        } else {
            return -1;
        }
        break;
    }
    case 4: {
        if (C != 1) return -1;
        T mn, mx; int a, b, c, d;
        rc = x86::MinMaxLoc<T>(h, w, is, src.data(), &mn, &mx, &a, &b, &c, &d, use_mask ? ms : 0, mp);
        break;
    }
    default: return -1;
    }
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

static int run_u8_only(Input& in, int op) {
    int h = in.range(1, 40), w = in.range(1, 40);
    int is = w + in.range(0, 7), os = w + in.range(0, 7);
    std::vector<uint8_t> src((size_t)h * is), dst((size_t)h * os);
    ppl::common::RetCode rc = ppl::common::RC_SUCCESS;
    double maxv = in.u8(), delta = ((int8_t)in.u8()) / 4.0;
    int method = in.range(0, 1), ttype = in.range(0, 1);
    int block = 2 * in.range(1, 7) + 1;
    int dist = in.range(1, 3), mask = in.pick((const int[]){3, 5, 0});
    fill(in, src);
    switch (op) {
    case 5: rc = x86::EqualizeHist(h, w, is, src.data(), os, dst.data()); break;
    case 6: rc = x86::AdaptiveThreshold(h, w, is, src.data(), os, dst.data(), maxv, method, ttype, block, delta, BORDER_REPLICATE); break;
    case 7: {
        std::vector<float> d32((size_t)h * (w + 1));
        rc = x86::DistanceTransform<float>(h, w, is, src.data(), w + 1, d32.data(), (DistTypes)dist, (DistanceTransformMasks)mask);
        break;
    }
    default: {
        int oh = h + 1, ow = w + 1;
        std::vector<int32_t> out((size_t)oh * (ow + 1));
        rc = x86::Integral<uint8_t, int32_t, 1>(h, w, is, src.data(), oh, ow, ow + 1, out.data());
        break;
    }
    }
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return -1;
    Input in(data, size);
    int op = in.range(0, 8);
    if (op >= 5) return run_u8_only(in, op);
    int c = in.pick(kChannels);
    bool f32 = in.u8() & 1;
    int ret = 0;
    dispatch_channels(c, [&](auto C) {
        ret = f32 ? run<float, decltype(C)::value>(in, op) : run<uint8_t, decltype(C)::value>(in, op);
    });
    return ret;
}
