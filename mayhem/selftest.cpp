// Known-answer tests for ppl.cv's x86 kernels and image decoders (built with NORMAL flags by build.sh).
// Prints "SELFTEST passed=<n> failed=<m>"; mayhem/test.sh turns that into the CTRF report.
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vector>

#include "ppl/cv/x86/imread.h"
#include "ppl/cv/x86/flip.h"
#include "ppl/cv/x86/cvtcolor.h"
#include "ppl/cv/x86/resize.h"
#include "ppl/cv/x86/calchist.h"
#include "ppl/cv/x86/split.h"
#include "ppl/cv/x86/merge.h"
#include "ppl/cv/x86/boxfilter.h"
#include "ppl/cv/x86/minMaxLoc.h"

using namespace ppl;

static int passed = 0, failed = 0;
#define CHECK(name, ...) do { if ((__VA_ARGS__)) { passed++; } else { failed++; fprintf(stderr, "FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__); } } while (0)

static bool same(const uint8_t* a, const uint8_t* b, size_t n) { return memcmp(a, b, n) == 0; }

static void test_imread_bmp24() {
    // 2x2, 24 bit, bottom-up, row stride 8 (6 bytes + 2 padding)
    uint8_t bmp[54 + 16] = {'B', 'M', 70, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0,
                            40, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 24, 0,
                            0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t px[16] = {1, 2, 3, 4, 5, 6, 0, 0, 7, 8, 9, 10, 11, 12, 0, 0};
    memcpy(bmp + 54, px, 16);
    char path[] = "/tmp/pplcv_selftest_XXXXXX";
    int fd = mkstemp(path);
    CHECK("mkstemp", fd >= 0);
    if (fd < 0) return;
    ssize_t wr = write(fd, bmp, sizeof(bmp)); (void)wr;
    close(fd);
    int h = 0, w = 0, c = 0, s = 0; uint8_t* img = nullptr;
    common::RetCode rc = cv::x86::Imread(path, &h, &w, &c, &s, &img);
    unlink(path);
    CHECK("imread bmp rc", rc == common::RC_SUCCESS);
    CHECK("imread bmp dims", h == 2 && w == 2 && c == 3 && s == 8);
    // top row of the picture is the LAST row stored in a bottom-up BMP
    const uint8_t want[16] = {7, 8, 9, 10, 11, 12, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0};
    if (img) {
        CHECK("imread bmp pixels row0", same(img, want, 6));
        CHECK("imread bmp pixels row1", same(img + s, want + 8, 6));
    } else CHECK("imread bmp image", false);
    free(img);
}

static void test_imread_rejects_garbage() {
    char path[] = "/tmp/pplcv_selftest_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { CHECK("mkstemp", false); return; }
    const char junk[17] = "this is no image";
    ssize_t wr = write(fd, junk, sizeof(junk)); (void)wr;
    close(fd);
    int h, w, c, s; uint8_t* img = nullptr;
    common::RetCode rc = cv::x86::Imread(path, &h, &w, &c, &s, &img);
    unlink(path);
    CHECK("imread rejects non-image", rc != common::RC_SUCCESS);
}

static void test_flip() {
    const uint8_t in[6] = {1, 2, 3, 4, 5, 6};  // 2 rows x 3 cols
    uint8_t out[6];
    CHECK("flip h rc", cv::x86::Flip<uint8_t, 1>(2, 3, 3, in, 3, out, 1) == common::RC_SUCCESS);
    const uint8_t wh[6] = {3, 2, 1, 6, 5, 4};
    CHECK("flip horizontal", same(out, wh, 6));
    CHECK("flip v rc", cv::x86::Flip<uint8_t, 1>(2, 3, 3, in, 3, out, 0) == common::RC_SUCCESS);
    const uint8_t wv[6] = {4, 5, 6, 1, 2, 3};
    CHECK("flip vertical", same(out, wv, 6));
}

static void test_gray() {
    const uint8_t bgr[6] = {255, 255, 255, 0, 0, 0};
    uint8_t g[2] = {7, 7};
    CHECK("bgr2gray rc", cv::x86::BGR2GRAY<uint8_t>(1, 2, 6, bgr, 2, g) == common::RC_SUCCESS);
    CHECK("bgr2gray white", g[0] == 255);
    CHECK("bgr2gray black", g[1] == 0);
    const uint8_t red[3] = {0, 0, 255};  // B G R: gray = 0.299 * 255 = 76
    CHECK("bgr2gray red rc", cv::x86::BGR2GRAY<uint8_t>(1, 1, 3, red, 1, g) == common::RC_SUCCESS);
    CHECK("bgr2gray red", g[0] == 76);
}

static void test_resize_nearest() {
    const uint8_t in[4] = {10, 20, 30, 40};
    uint8_t out[16];
    CHECK("resize rc", cv::x86::ResizeNearestPoint<uint8_t, 1>(2, 2, 2, in, 4, 4, 4, out) == common::RC_SUCCESS);
    const uint8_t want[16] = {10, 10, 20, 20, 10, 10, 20, 20, 30, 30, 40, 40, 30, 30, 40, 40};
    CHECK("resize nearest 2x upscale", same(out, want, 16));
}

static void test_hist_minmax() {
    const uint8_t in[6] = {5, 5, 7, 5, 200, 7};
    int32_t hist[256];
    memset(hist, 0, sizeof(hist));
    CHECK("calchist rc", cv::x86::CalcHist<uint8_t>(2, 3, 3, in, hist) == common::RC_SUCCESS);
    CHECK("hist[5]", hist[5] == 3);
    CHECK("hist[7]", hist[7] == 2);
    CHECK("hist[200]", hist[200] == 1);
    uint8_t mn = 0, mx = 0; int a = -1, b = -1, c = -1, d = -1;
    CHECK("minmax rc", cv::x86::MinMaxLoc<uint8_t>(2, 3, 3, in, &mn, &mx, &a, &b, &c, &d) == common::RC_SUCCESS);
    CHECK("minmax values", mn == 5 && mx == 200);
    CHECK("max location", c == 1 && d == 1);
}

static void test_split_merge() {
    const uint8_t in[6] = {1, 2, 3, 4, 5, 6};  // 1 row, 2 px, 3 ch
    uint8_t c0[2], c1[2], c2[2], back[6];
    CHECK("split rc", cv::x86::Split3Channels<uint8_t>(1, 2, 6, in, 2, c0, c1, c2) == common::RC_SUCCESS);
    CHECK("split channels", c0[0] == 1 && c0[1] == 4 && c1[0] == 2 && c1[1] == 5 && c2[0] == 3 && c2[1] == 6);
    CHECK("merge rc", cv::x86::Merge3Channels<uint8_t>(1, 2, 2, c0, c1, c2, 6, back) == common::RC_SUCCESS);
    CHECK("merge roundtrip", same(in, back, 6));
}

static void test_boxfilter_const() {
    std::vector<uint8_t> in(25, 80), out(25, 0);
    CHECK("boxfilter rc", cv::x86::BoxFilter<uint8_t, 1>(5, 5, 5, in.data(), 3, 3, true, 5, out.data(), cv::BORDER_REFLECT_101) == common::RC_SUCCESS);
    bool ok = true;
    for (auto v : out) ok &= (v == 80);
    CHECK("boxfilter of a constant image is constant", ok);
}

int main() {
    test_imread_bmp24();
    test_imread_rejects_garbage();
    test_flip();
    test_gray();
    test_resize_nearest();
    test_hist_minmax();
    test_split_merge();
    test_boxfilter_const();
    printf("SELFTEST passed=%d failed=%d\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
