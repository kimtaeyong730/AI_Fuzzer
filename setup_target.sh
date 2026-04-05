#!/bin/bash
# setup_target.sh - 타겟 바이너리를 AFL++ + ASan으로 빌드
#
# Usage: ./scripts/setup_target.sh <target_name>
# Example: ./scripts/setup_target.sh libtiff

set -euo pipefail

TARGET="${1:?Usage: $0 <target_name>}"
WORK_DIR="work/${TARGET}"
BUILD_DIR="${WORK_DIR}/build"
SRC_DIR="${WORK_DIR}/src"

echo "========================================="
echo " AI-Fuzzer Target Setup: ${TARGET}"
echo "========================================="

# AFL++ 확인
if ! command -v afl-clang-fast &> /dev/null; then
    echo "[ERROR] afl-clang-fast not found"
    echo "Install AFL++:"
    echo "  sudo apt install afl++ -y"
    exit 1
fi

mkdir -p "${BUILD_DIR}" "${SRC_DIR}"

case "${TARGET}" in
    libtiff)
        echo "[*] Cloning libtiff..."
        if [ ! -d "${SRC_DIR}/.git" ]; then
            git clone --depth 1 https://gitlab.com/libtiff/libtiff.git "${SRC_DIR}"
        fi
        echo "[*] Building with AFL++ + ASan..."
        cd "${SRC_DIR}"
        mkdir -p build && cd build
        cmake .. \
            -DCMAKE_C_COMPILER=afl-clang-fast \
            -DCMAKE_CXX_COMPILER=afl-clang-fast++ \
            -DCMAKE_C_FLAGS="-fsanitize=address,undefined -g -O1" \
            -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -g -O1" \
            -DCMAKE_BUILD_TYPE=Debug \
            -DCMAKE_INSTALL_PREFIX="${BUILD_DIR}"
        make -j$(nproc)
        make install
        echo "[+] Binary: ${BUILD_DIR}/bin/tiffinfo"
        ;;

    libxml2)
        echo "[*] Cloning libxml2..."
        if [ ! -d "${SRC_DIR}/.git" ]; then
            git clone --depth 1 https://github.com/GNOME/libxml2.git "${SRC_DIR}"
        fi
        echo "[*] Building with AFL++ + ASan..."
        cd "${SRC_DIR}"
        ./autogen.sh || true
        CC=afl-clang-fast \
        CXX=afl-clang-fast++ \
        CFLAGS="-fsanitize=address,undefined -g -O1" \
        ./configure --disable-shared --without-python --without-zlib --without-lzma
        make -j$(nproc)
        echo "[+] Binary: ${SRC_DIR}/xmllint"
        ;;

    binutils)
        echo "[*] Cloning binutils..."
        if [ ! -d "${SRC_DIR}/.git" ]; then
            git clone --depth 1 https://sourceware.org/git/binutils-gdb.git "${SRC_DIR}"
        fi
        echo "[*] Building with AFL++ + ASan..."
        cd "${BUILD_DIR}"
        CC=afl-clang-fast \
        CXX=afl-clang-fast++ \
        CFLAGS="-fsanitize=address,undefined -g -O1" \
        CXXFLAGS="-fsanitize=address,undefined -g -O1" \
        "${SRC_DIR}/configure" --disable-gdb --disable-werror
        make -j$(nproc)
        echo "[+] Binary: ${BUILD_DIR}/binutils/readelf"
        ;;

    *)
        echo "[ERROR] Unknown target: ${TARGET}"
        echo "Available targets: libtiff, libxml2, binutils"
        echo ""
        echo "To add a custom target:"
        echo "  1. Edit configs/targets.yaml"
        echo "  2. Add a case to this script"
        exit 1
        ;;
esac

echo ""
echo "========================================="
echo " Build complete!"
echo " Next: python -m core.fuzzer --target ${TARGET}"
echo "========================================="
