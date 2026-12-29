#!/usr/bin/env bash
#
# mayhem/build.sh — builds ppl.cv's x86 kernels + image decoders twice (sanitized for the fuzz harnesses,
# plain for the known-answer self-test), the 15 fuzz harnesses (+ -standalone reproducers) and the self-test.
# Upstream's CMake FetchContent's hpcc/ppl.common/googletest/opencv at configure time; here ppl.common is
# cached in the image under /opt/toolchains/deps (see mayhem/Dockerfile), so this build runs offline.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

: "${SRC:=/mayhem}"
cd "$SRC"
PPLCOMMON=/opt/toolchains/deps/ppl.common-aaed621dd09b023602691071050658d0e4f673e2
INC="-I$SRC/include -I$SRC/src -I$PPLCOMMON/include"
DEFS="-DPPLCV_USE_X86"
SSE="-msse -msse2 -msse3 -msse4.1"
AVX="-mavx"
FMA="-mfma -mavx2"
OUT="$SRC/build"       # `build` is covered by upstream's .gitignore, so git clean -ffdX removes it

# flags_for <source file> — per-directory ISA flags, as in upstream's cmake/x86.cmake
flags_for() {
  case "$1" in
    */x86/fma/*) echo "$FMA" ;;
    */x86/avx/*) echo "$AVX" ;;
    *)           echo "$SSE" ;;
  esac
}
export -f flags_for
export SSE AVX FMA INC DEFS

# build_lib <dir> <extra flags…> — compile every x86 source into <dir>/libpplcv_x86.a
build_lib() {
  local dir="$1"; shift
  mkdir -p "$dir/obj"
  find src/ppl/cv/x86 -name '*.cpp' -not -name '*_unittest.cpp' -not -name '*_benchmark.cpp' | sort > "$dir/srcs.txt"
  # shellcheck disable=SC2016
  xargs -P "$MAYHEM_JOBS" -I{} bash -c '
      f="{}"; o="'"$dir"'/obj/$(echo "$f" | tr / _).o"
      '"$CXX"' -std=c++11 -fno-exceptions -include limits -include cstdint -include cstring -w $(flags_for "$f") '"$*"' $INC $DEFS -c "$f" -o "$o"
  ' < "$dir/srcs.txt"
  rm -f "$dir/libpplcv_x86.a"
  ar rcs "$dir/libpplcv_x86.a" "$dir"/obj/*.o
}

# 1) the library, instrumented, for the fuzz harnesses (DWARF 3)
# UBSan `alignment` is relaxed for the library only: its SSE/AVX kernels and crc32/png code do unaligned
# scalar loads/stores through typed pointers on every input, which is benign on x86 and would abort each run.
build_lib "$OUT/fuzz" $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1

# 2) the library with NORMAL flags, for the known-answer self-test (test.sh only runs it)
build_lib "$OUT/test" -O2 $COVERAGE_FLAGS
$CXX -std=c++11 -O2 $COVERAGE_FLAGS $INC $DEFS "$SRC/mayhem/selftest.cpp" \
  "$OUT/test/libpplcv_x86.a" "$PPLCOMMON/lib/libpplcommon.a" -o "$SRC/selftest"

# 3) harnesses: fuzzer binary + standalone reproducer, each with leak detection off
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
# <target>:<source>:<family>  — fuzz_filter.cpp/fuzz_geometry.cpp/fuzz_imread.cpp are each built once per family
for spec in fuzz_imread_bmp:fuzz_imread:1 fuzz_imread_jpeg:fuzz_imread:2 fuzz_imread_png:fuzz_imread:3 \
            fuzz_warp:fuzz_geometry:1 fuzz_remap:fuzz_geometry:2 fuzz_resize:fuzz_geometry:3 \
            fuzz_blur:fuzz_filter:1 fuzz_morph:fuzz_filter:2 fuzz_edge:fuzz_filter:3 \
            fuzz_morph_f32:fuzz_filter:4 fuzz_bilateral:fuzz_filter:5 fuzz_warp_nearest:fuzz_geometry:4 \
            fuzz_color:fuzz_color:0 fuzz_border:fuzz_border:0 fuzz_stats:fuzz_stats:0; do
  IFS=: read -r h srcname fam <<< "$spec"
  $CXX -std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $INC $DEFS -DFAMILY=$fam \
    "$SRC/mayhem/$srcname.cpp" "$OUT/lsan_off.o" "$OUT/fuzz/libpplcv_x86.a" "$PPLCOMMON/lib/libpplcommon.a" -o "$SRC/$h"
  $CXX -std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $INC $DEFS -DFAMILY=$fam \
    "$SRC/mayhem/$srcname.cpp" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "$OUT/fuzz/libpplcv_x86.a" "$PPLCOMMON/lib/libpplcommon.a" -o "$SRC/$h-standalone"
done
