#pragma once

#if __has_include(<zstd.h>)
#include <zstd.h>
#else
#include <cstddef>

// Runtime-only installations may have libzstd.so.1 without development
// headers. Mirror just the stable libzstd C ABI used by wxdt and its tests
// (ZSTD_getFrameContentSize requires zstd >= 1.3.0). No codec implementation.
extern "C" {
unsigned long long ZSTD_getFrameContentSize(const void* src, std::size_t srcSize);
std::size_t ZSTD_decompress(void* dst, std::size_t dstCapacity,
                            const void* src, std::size_t compressedSize);
std::size_t ZSTD_compress(void* dst, std::size_t dstCapacity,
                          const void* src, std::size_t srcSize, int compressionLevel);
std::size_t ZSTD_compressBound(std::size_t srcSize);
unsigned ZSTD_isError(std::size_t code);
const char* ZSTD_getErrorName(std::size_t code);
}

inline constexpr unsigned long long ZSTD_CONTENTSIZE_UNKNOWN = 0ULL - 1;
inline constexpr unsigned long long ZSTD_CONTENTSIZE_ERROR = 0ULL - 2;
#endif
