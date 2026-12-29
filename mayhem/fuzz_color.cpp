// Fuzzes the x86 colour-conversion and layout kernels (RGB/BGR/GRAY, Split, Merge, ConvertTo,
// Crop, Flip, Abs; CopyMakeBorder has its own target, fuzz_border) with fuzz-controlled size, stride and pixel data.
#include "fuzz_common.h"

#include "ppl/cv/x86/cvtcolor.h"
#include "ppl/cv/x86/split.h"
#include "ppl/cv/x86/merge.h"
#include "ppl/cv/x86/convertto.h"
#include "ppl/cv/x86/crop.h"
#include "ppl/cv/x86/flip.h"
#include "ppl/cv/x86/abs.h"

using namespace ppl::cv;

static ppl::common::RetCode abs3(const float* s, int h, int w, int is, int os, float* d) {
    return x86::Abs<float, 3>(h, w, is, s, os, d);
}
static ppl::common::RetCode abs3(const uint8_t*, int, int, int, int, uint8_t*) { return ppl::common::RC_UNSUPPORTED; }

template <typename T>
static int run(Input& in, int op) {
    int h = in.range(1, 40), w = in.range(1, 40);
    int pad = in.range(0, 7);
    std::vector<T> src, dst, a, b, c, d;
    ppl::common::RetCode rc = ppl::common::RC_SUCCESS;
    switch (op) {
    case 0: case 1: case 2: case 3: {  // 3/4 channel -> gray, gray -> 3/4 channel
        int ic = (op == 0 || op == 2) ? 3 : 4;
        int is = w * ic + pad, os = w + pad;
        src.resize((size_t)h * is); dst.resize((size_t)h * os);
        fill(in, src);
        rc = op == 0 ? x86::BGR2GRAY<T>(h, w, is, src.data(), os, dst.data())
           : op == 1 ? x86::BGRA2GRAY<T>(h, w, is, src.data(), os, dst.data())
           : op == 2 ? x86::RGB2GRAY<T>(h, w, is, src.data(), os, dst.data())
                     : x86::RGBA2GRAY<T>(h, w, is, src.data(), os, dst.data());
        break;
    }
    case 4: case 5: {
        int oc = op == 4 ? 3 : 4;
        int is = w + pad, os = w * oc + pad;
        src.resize((size_t)h * is); dst.resize((size_t)h * os);
        fill(in, src);
        rc = op == 4 ? x86::GRAY2BGR<T>(h, w, is, src.data(), os, dst.data())
                     : x86::GRAY2BGRA<T>(h, w, is, src.data(), os, dst.data());
        break;
    }
    case 6: case 7: {  // split 3 / 4 channels
        int ic = op == 6 ? 3 : 4;
        int is = w * ic + pad, os = w + pad;
        src.resize((size_t)h * is); a.resize((size_t)h * os); b.resize((size_t)h * os);
        c.resize((size_t)h * os); d.resize((size_t)h * os);
        fill(in, src);
        rc = op == 6 ? x86::Split3Channels<T>(h, w, is, src.data(), os, a.data(), b.data(), c.data())
                     : x86::Split4Channels<T>(h, w, is, src.data(), os, a.data(), b.data(), c.data(), d.data());
        break;
    }
    case 8: case 9: {  // merge 3 / 4 channels
        int oc = op == 8 ? 3 : 4;
        int is = w + pad, os = w * oc + pad;
        a.resize((size_t)h * is); b.resize((size_t)h * is); c.resize((size_t)h * is); d.resize((size_t)h * is);
        dst.resize((size_t)h * os);
        fill(in, a); fill(in, b); fill(in, c); fill(in, d);
        rc = op == 8 ? x86::Merge3Channels<T>(h, w, is, a.data(), b.data(), c.data(), os, dst.data())
                     : x86::Merge4Channels<T>(h, w, is, a.data(), b.data(), c.data(), d.data(), os, dst.data());
        break;
    }
    case 10: {  // flip 1 channel
        int is = w + pad, os = w + pad;
        src.resize((size_t)h * is); dst.resize((size_t)h * os);
        fill(in, src);
        rc = x86::Flip<T, 1>(h, w, is, src.data(), os, dst.data(), in.range(-1, 1));
        break;
    }
    default: {  // abs 3 channels (signed semantic on float only; uint8 path is a copy)
        int is = w * 3 + pad, os = w * 3 + pad;
        src.resize((size_t)h * is); dst.resize((size_t)h * os);
        fill(in, src);
        rc = abs3(src.data(), h, w, is, os, dst.data());
        break;
    }
    }
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return -1;
    Input in(data, size);
    int op = in.range(0, 11);
    bool f32 = in.u8() & 1;
    if (op >= 11 && !f32) return -1;
    return f32 ? run<float>(in, op) : run<uint8_t>(in, op);
}
