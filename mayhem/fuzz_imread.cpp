// Fuzzes ppl::cv::x86::Imread (format detection + BMP/JPEG/PNG decoders). Imread only takes a path,
// so each input is written to a scratch file under $TMPDIR and removed afterwards.
// Split per format with -DFAMILY=: 1 = fuzz_imread_bmp, 2 = fuzz_imread_jpeg, 3 = fuzz_imread_png. Imread picks
// the decoder from the file's leading signature (imread.cpp:detectFormat: "BM", FF D8 FF, 89 50 4E 47 0D 0A
// 1A 0A), so each target only takes inputs that start with its format's signature and the others are
// rejected with -1; seeds supply the signatures (nothing is stamped onto the input).
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <string>

#ifndef FAMILY
#error "compile with -DFAMILY=1|2|3 (see build.sh)"
#endif

#include "ppl/cv/x86/imread.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return -1;  // detectFormat reads up to 8 signature bytes (imread.cpp:detectFormat)
#if FAMILY == 1
    if (memcmp(data, "BM", 2) != 0) return -1;
#elif FAMILY == 2
    if (memcmp(data, "\xFF\xD8\xFF", 3) != 0) return -1;
#else
    if (memcmp(data, "\x89PNG\r\n\x1a\n", 8) != 0) return -1;
#endif

    const char* tmp = getenv("TMPDIR");
    std::string path = std::string(tmp ? tmp : "/tmp") + "/fuzz_imread_XXXXXX";
    int fd = mkstemp(&path[0]);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);

    int h = 0, w = 0, c = 0, stride = 0;
    uint8_t* img = nullptr;
    ppl::common::RetCode rc = ppl::cv::x86::Imread(path.c_str(), &h, &w, &c, &stride, &img);
    unlink(path.c_str());
    if (rc != ppl::common::RC_SUCCESS) return -1;
    free(img);
    return 0;
}
