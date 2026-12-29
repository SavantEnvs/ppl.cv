// Fuzzes x86::CopyMakeBorder (float/uint8_t, 1/3/4 channels, all four border types) with fuzz-controlled
// sizes, strides and data on exactly-sized buffers. It is its own target so its defects are not repeated in
// the colour target. The header says the source is copied "into the middle" of the destination, so the
// destination is source + a symmetric border (both sides equal); strides are >= width * channels.
#include "fuzz_common.h"

#include "ppl/cv/x86/copymakeborder.h"

using namespace ppl::cv;

template <typename T, int C>
static int run(Input& in) {
    int h = in.range(1, 40), w = in.range(1, 40);
    // Reflecting needs something to reflect: for REFLECT/REFLECT_101 the border per side must be smaller than
    // the image (OpenCV's copyMakeBorder contract, which this API mirrors; the header only says "All input
    // parameters must be valid"). The image is therefore drawn at least as large as the border.
    int bh = in.range(0, 4), bw = in.range(0, 4);  // border width per side
    h = h < bh + 1 ? bh + 1 : h; w = w < bw + 1 ? bw + 1 : w;
    int dh = h + 2 * bh, dw = w + 2 * bw;
    int is = w * C + in.range(0, 7), os = dw * C + in.range(0, 7);
    static const BorderType bts[] = {BORDER_CONSTANT, BORDER_REPLICATE, BORDER_REFLECT, BORDER_REFLECT_101};
    BorderType bt = in.pick(bts);
    T bv = (T)in.u8();
    std::vector<T> src((size_t)h * is), dst((size_t)dh * os);
    fill(in, src);
    ppl::common::RetCode rc = x86::CopyMakeBorder<T, C>(h, w, is, src.data(), dh, dw, os, dst.data(), bt, bv);
    return rc == ppl::common::RC_SUCCESS ? 0 : -1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return -1;
    Input in(data, size);
    int c = in.pick(kChannels);
    bool f32 = in.u8() & 1;
    int ret = 0;
    dispatch_channels(c, [&](auto C) {
        ret = f32 ? run<float, decltype(C)::value>(in) : run<uint8_t, decltype(C)::value>(in);
    });
    return ret;
}
