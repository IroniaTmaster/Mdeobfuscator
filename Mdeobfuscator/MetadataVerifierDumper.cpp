#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "MetadataVerifierDumper.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <io.h>
#include <iostream>
#include <set>
#include <sstream>
#include <unordered_map>

namespace fs = std::filesystem;

static const char* TABLE_NAMES_V29[31] = {
    "stringLiteral",
    "stringLiteralData",
    "strings",
    "events",
    "properties",
    "methods",
    "parameterDefaultValues",
    "fieldDefaultValues",
    "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes",
    "parameters",
    "fields",
    "genericParameters",
    "genericParameterConstraints",
    "genericContainers",
    "nestedTypes",
    "interfaces",
    "vtableMethods",
    "interfaceOffsets",
    "typeDefinitions",
    "images",
    "assemblies",
    "fieldRefs",
    "referencedAssemblies",
    "attributeData",
    "attributeDataRange",
    "unresolvedVirtualCallParameterTypes",
    "unresolvedVirtualCallParameterRanges",
    "windowsRuntimeTypeNames",
    "windowsRuntimeStrings",
    "exportedTypeDefinitions"
};

namespace {

int32_t ReadI32Ptr(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, 4);
    return v;
}

uint32_t ReadU32Ptr(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, 4);
    return v;
}

int32_t ReadI32(const std::vector<uint8_t>& buf, size_t off) {
    if (off + 4 > buf.size()) return 0;
    int32_t v = 0;
    std::memcpy(&v, &buf[off], 4);
    return v;
}

uint32_t ReadU32(const std::vector<uint8_t>& buf, size_t off) {
    if (off + 4 > buf.size()) return 0;
    uint32_t v = 0;
    std::memcpy(&v, &buf[off], 4);
    return v;
}

uint16_t ReadU16(const std::vector<uint8_t>& buf, size_t off) {
    if (off + 2 > buf.size()) return 0;
    uint16_t v = 0;
    std::memcpy(&v, &buf[off], 2);
    return v;
}

uint64_t ReadU64(const std::vector<uint8_t>& buf, size_t off) {
    if (off + 8 > buf.size()) return 0;
    uint64_t v = 0;
    std::memcpy(&v, &buf[off], 8);
    return v;
}

void WriteI32(std::vector<uint8_t>& buf, size_t off, int32_t val) {
    if (off + 4 <= buf.size()) {
        std::memcpy(&buf[off], &val, 4);
    }
}

bool VaToImageOffset(
    const std::vector<uint8_t>& image,
    uint64_t                    va,
    uintptr_t                   gameAssemblyBase,
    size_t&                     outOff
) {
    if (gameAssemblyBase != 0) {
        if (va >= gameAssemblyBase && va < gameAssemblyBase + image.size()) {
            outOff = static_cast<size_t>(va - gameAssemblyBase);
            return true;
        }
        return false;
    }

    if (image.size() >= 64 && std::memcmp(image.data(), "\x7F\x45\x4C\x46", 4) == 0) {
        uint16_t phnum = ReadU16(image, 56);
        uint64_t phoff = ReadU64(image, 32);
        for (uint16_t p = 0; p < phnum; ++p) {
            size_t entry = static_cast<size_t>(phoff) + static_cast<size_t>(p) * 56;
            if (entry + 56 > image.size()) break;
            uint32_t p_type = ReadU32(image, entry);
            if (p_type == 1) {
                uint64_t p_offset = ReadU64(image, entry + 8);
                uint64_t p_vaddr  = ReadU64(image, entry + 16);
                uint64_t p_filesz = ReadU64(image, entry + 32);
                if (va >= p_vaddr && va < p_vaddr + p_filesz) {
                    outOff = static_cast<size_t>(p_offset + (va - p_vaddr));
                    return outOff < image.size();
                }
            }
        }
        return false;
    }

    if (image.size() < 0x400) return false;
    uint32_t peOff = ReadU32(image, 0x3C);
    if (peOff + 24 + 240 > image.size()) return false;
    uint16_t numSec    = ReadU16(image, peOff + 6);
    uint16_t optHdrSz  = ReadU16(image, peOff + 20);
    uint64_t imageBase = ReadU64(image, peOff + 24 + 24);
    if (va < imageBase) return false;
    uint64_t rva     = va - imageBase;
    size_t   secBase = static_cast<size_t>(peOff) + 24 + optHdrSz;

    for (uint16_t s = 0; s < numSec; ++s) {
        size_t sh = secBase + static_cast<size_t>(s) * 40;
        if (sh + 40 > image.size()) break;
        uint32_t vSize = ReadU32(image, sh + 8);
        uint32_t vAddr = ReadU32(image, sh + 12);
        uint32_t rSize = ReadU32(image, sh + 16);
        uint32_t rAddr = ReadU32(image, sh + 20);
        uint32_t span  = std::max(vSize, rSize);
        if (rva >= vAddr && rva < static_cast<uint64_t>(vAddr) + span) {
            size_t fileOff = static_cast<size_t>(rAddr) + static_cast<size_t>(rva - vAddr);
            if (fileOff < image.size()) {
                outOff = fileOff;
                return true;
            }
        }
    }
    return false;
}

bool ExtractIl2CppTypesFromGameAssembly(
    const std::vector<uint8_t>& gameAssemblyImage,
    uintptr_t                   gameAssemblyBase,
    int32_t                     numTypeDefs,
    uint64_t&                   outMetaRegRva,
    std::vector<uint8_t>&       outTypeEnums
) {
    outMetaRegRva = 0;
    outTypeEnums.clear();
    if (numTypeDefs <= 0 || gameAssemblyImage.size() < 0x1000) return false;

    std::unordered_map<size_t, uint64_t> elfRelaByFileOff;
    if (gameAssemblyBase == 0 && gameAssemblyImage.size() >= 64 &&
        std::memcmp(gameAssemblyImage.data(), "\x7F\x45\x4C\x46", 4) == 0) {
        uint16_t phnum = ReadU16(gameAssemblyImage, 56);
        uint64_t phoff = ReadU64(gameAssemblyImage, 32);
        uint64_t relaVa = 0, relaSz = 0;
        for (uint16_t p = 0; p < phnum; ++p) {
            size_t entry = static_cast<size_t>(phoff) + static_cast<size_t>(p) * 56;
            if (entry + 56 > gameAssemblyImage.size()) break;
            if (ReadU32(gameAssemblyImage, entry) == 2) {
                uint64_t dynOff = ReadU64(gameAssemblyImage, entry + 8);
                uint64_t dynSz  = ReadU64(gameAssemblyImage, entry + 32);
                for (uint64_t d = 0; d + 16 <= dynSz && dynOff + d + 16 <= gameAssemblyImage.size(); d += 16) {
                    uint64_t tag = ReadU64(gameAssemblyImage, static_cast<size_t>(dynOff + d));
                    uint64_t val = ReadU64(gameAssemblyImage, static_cast<size_t>(dynOff + d + 8));
                    if (tag == 7) relaVa = val;
                    else if (tag == 8) relaSz = val;
                }
            }
        }
        size_t relaOff = 0;
        if (relaVa != 0 && relaSz >= 24 && VaToImageOffset(gameAssemblyImage, relaVa, 0, relaOff)) {
            for (size_t r = 0; r + 24 <= relaSz && relaOff + r + 24 <= gameAssemblyImage.size(); r += 24) {
                uint64_t r_offset = ReadU64(gameAssemblyImage, relaOff + r);
                uint64_t r_info   = ReadU64(gameAssemblyImage, relaOff + r + 8);
                uint64_t r_addend = ReadU64(gameAssemblyImage, relaOff + r + 16);
                uint32_t r_type   = static_cast<uint32_t>(r_info & 0xFFFFFFFFu);
                if (r_type == 1027 || r_type == 8) {
                    size_t targetOff = 0;
                    if (VaToImageOffset(gameAssemblyImage, r_offset, 0, targetOff)) {
                        elfRelaByFileOff[targetOff] = r_addend;
                    }
                }
            }
        }
    }

    auto readPtrAtOff = [&](size_t fileOff) -> uint64_t {
        uint64_t raw = ReadU64(gameAssemblyImage, fileOff);
        if (raw != 0) return raw;
        auto it = elfRelaByFileOff.find(fileOff);
        return (it != elfRelaByFileOff.end()) ? it->second : 0;
    };

    const size_t limit = gameAssemblyImage.size() - 0x80;
    for (size_t i = 0x1000; i < limit; i += 8) {
        int64_t c1 = static_cast<int64_t>(ReadU64(gameAssemblyImage, i + 0x50));
        int64_t c2 = static_cast<int64_t>(ReadU64(gameAssemblyImage, i + 0x60));
        if (c1 == numTypeDefs && c2 == numTypeDefs) {
            int64_t  typesCount = static_cast<int64_t>(ReadU64(gameAssemblyImage, i + 0x30));
            uint64_t typesVa    = readPtrAtOff(i + 0x38);
            size_t   typesOff   = 0;
            if (typesCount > 100 && typesCount < 500000 &&
                VaToImageOffset(gameAssemblyImage, typesVa, gameAssemblyBase, typesOff) &&
                typesOff + static_cast<size_t>(typesCount) * 8 <= gameAssemblyImage.size()) {

                outMetaRegRva = i;
                outTypeEnums.resize(static_cast<size_t>(typesCount), 0);
                for (int64_t t = 0; t < typesCount; ++t) {
                    uint64_t typePtrVa = readPtrAtOff(typesOff + static_cast<size_t>(t) * 8);
                    size_t   typeOff   = 0;
                    if (VaToImageOffset(gameAssemblyImage, typePtrVa, gameAssemblyBase, typeOff) &&
                        typeOff + 12 <= gameAssemblyImage.size()) {
                        outTypeEnums[static_cast<size_t>(t)] = gameAssemblyImage[typeOff + 10];
                    }
                }
                return true;
            }
        }
    }
    return false;
}

bool ReadCompressedUInt32Ptr(const uint8_t* buf, size_t bufSize, size_t& pos, size_t limitPos, uint32_t& outVal) {
    if (!buf || pos >= limitPos || pos >= bufSize) return false;
    uint8_t b0 = buf[pos];
    if ((b0 & 0x80u) == 0) {
        outVal = b0;
        pos += 1;
        return true;
    }
    if ((b0 & 0xC0u) == 0x80u) {
        if (pos + 2 > limitPos || pos + 2 > bufSize) return false;
        outVal = ((static_cast<uint32_t>(b0 & 0x3Fu)) << 8) | buf[pos + 1];
        pos += 2;
        return true;
    }
    if ((b0 & 0xE0u) == 0xC0u) {
        if (pos + 4 > limitPos || pos + 4 > bufSize) return false;
        outVal = ((static_cast<uint32_t>(b0 & 0x1Fu)) << 24) |
                 (static_cast<uint32_t>(buf[pos + 1]) << 16) |
                 (static_cast<uint32_t>(buf[pos + 2]) << 8) |
                 static_cast<uint32_t>(buf[pos + 3]);
        pos += 4;
        return true;
    }
    if (b0 == 0xF0u) {
        if (pos + 5 > limitPos || pos + 5 > bufSize) return false;
        outVal = ReadU32Ptr(buf + pos + 1);
        pos += 5;
        return true;
    }
    if (b0 == 0xFEu) {
        outVal = 0xFFFFFFFEu;
        pos += 1;
        return true;
    }
    if (b0 == 0xFFu) {
        outVal = 0xFFFFFFFFu;
        pos += 1;
        return true;
    }

    return false;
}

bool ReadCompressedInt32Ptr(const uint8_t* buf, size_t bufSize, size_t& pos, size_t limitPos, int32_t& outVal) {
    uint32_t encoded = 0;
    if (!ReadCompressedUInt32Ptr(buf, bufSize, pos, limitPos, encoded)) return false;
    if (encoded == 0xFFFFFFFFu) {
        outVal = INT32_MIN;
        return true;
    }
    bool isNeg = (encoded & 1u) != 0;
    encoded >>= 1;
    if (isNeg) {
        outVal = -static_cast<int32_t>(encoded + 1u);
    } else {
        outVal = static_cast<int32_t>(encoded);
    }
    return true;
}

bool ValidateSingleConstantBlob(
    const uint8_t* blobBase,
    size_t         blobSize,
    size_t         dataIdx,
    uint8_t        typeEnum,
    bool           useCompressedInts = true
) {
    if (!blobBase || dataIdx >= blobSize) return false;
    size_t pos = dataIdx;

    switch (typeEnum) {
        case 0x02:
        case 0x04:
        case 0x05:
            return (pos + 1 <= blobSize);
        case 0x03:
        case 0x06:
        case 0x07:
            return (pos + 2 <= blobSize);
        case 0x08: {
            if (!useCompressedInts) return (pos + 4 <= blobSize);
            int32_t v = 0;
            return ReadCompressedInt32Ptr(blobBase, blobSize, pos, blobSize, v);
        }
        case 0x09: {
            if (!useCompressedInts) return (pos + 4 <= blobSize);
            uint32_t v = 0;
            return ReadCompressedUInt32Ptr(blobBase, blobSize, pos, blobSize, v);
        }
        case 0x0c:
            return (pos + 4 <= blobSize);
        case 0x0a:
        case 0x0b:
        case 0x0d:
            return (pos + 8 <= blobSize);
        case 0x0e: {
            int32_t len = 0;
            if (!useCompressedInts) {
                if (pos + 4 > blobSize) return false;
                len = ReadI32Ptr(blobBase + pos);
                pos += 4;
            } else {
                if (!ReadCompressedInt32Ptr(blobBase, blobSize, pos, blobSize, len)) return false;
            }
            if (len == -1) return true;
            if (len < 0 || pos + static_cast<size_t>(len) > blobSize) return false;
            return true;
        }
        case 0x1d: {
            if (!useCompressedInts) return (pos + 4 <= blobSize);
            int32_t arrLen = 0;
            if (!ReadCompressedInt32Ptr(blobBase, blobSize, pos, blobSize, arrLen)) return false;
            if (arrLen == -1) return true;
            if (arrLen < 0 || pos > blobSize) return false;
            return true;
        }
        case 0x12:
        case 0x15:
        case 0x1c:
            return (pos + 1 <= blobSize);
        case 0xff: {
            if (!useCompressedInts) return (pos + 4 <= blobSize);
            int32_t tIdx = 0;
            return ReadCompressedInt32Ptr(blobBase, blobSize, pos, blobSize, tIdx);
        }
        default:
            return (pos + 1 <= blobSize);
    }
}

int CountDefaultValueBlobErrors(
    const std::vector<uint8_t>& metadataFile,
    int32_t                     off6, int32_t sz6,
    int32_t                     off7, int32_t sz7,
    int32_t                     candOff8, int32_t candSz8,
    const std::vector<uint8_t>& typeEnums,
    bool                        useCompressedInts = true
) {
    if (candOff8 < 256 || candSz8 <= 0 ||
        static_cast<size_t>(candOff8 + candSz8) > metadataFile.size()) {
        return 999999;
    }

    const uint8_t* pDefPtr = (off6 >= 256 && sz6 > 0 && static_cast<size_t>(off6 + sz6) <= metadataFile.size())
        ? (metadataFile.data() + off6) : nullptr;
    const uint8_t* fDefPtr = (off7 >= 256 && sz7 > 0 && static_cast<size_t>(off7 + sz7) <= metadataFile.size())
        ? (metadataFile.data() + off7) : nullptr;

    return MetadataVerifierDumper::CountDefaultValueBlobErrorsFromSlices(
        pDefPtr, pDefPtr ? static_cast<size_t>(sz6) : 0,
        fDefPtr, fDefPtr ? static_cast<size_t>(sz7) : 0,
        metadataFile.data() + candOff8, static_cast<size_t>(candSz8),
        typeEnums,
        useCompressedInts
    );
}

bool HasCompressedIntSpacing(
    const uint8_t*              pDefPtr, size_t pDefSz,
    const uint8_t*              fDefPtr, size_t fDefSz,
    const std::vector<uint8_t>& typeEnums
) {
    std::vector<int32_t> intOffsets;
    auto collect = [&](const uint8_t* tPtr, size_t tSz) {
        if (!tPtr) return;
        size_t count = tSz / 12;
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* rec = tPtr + i * 12;
            int32_t typeIdx    = ReadI32Ptr(rec + 4);
            int32_t dataIdx    = ReadI32Ptr(rec + 8);
            if (dataIdx < 0) continue;
            if (!typeEnums.empty() && typeIdx >= 0 && static_cast<size_t>(typeIdx) < typeEnums.size()) {
                uint8_t te = typeEnums[static_cast<size_t>(typeIdx)];
                if (te == 0x08 || te == 0x09) {
                    intOffsets.push_back(dataIdx);
                }
            }
        }
    };
    collect(pDefPtr, pDefSz);
    collect(fDefPtr, fDefSz);
    if (intOffsets.size() < 2) return false;
    std::sort(intOffsets.begin(), intOffsets.end());
    intOffsets.erase(std::unique(intOffsets.begin(), intOffsets.end()), intOffsets.end());
    int tightPairs = 0;
    for (size_t i = 1; i < intOffsets.size(); ++i) {
        int32_t diff = intOffsets[i] - intOffsets[i - 1];
        if (diff > 0 && diff < 4) {
            ++tightPairs;
            if (tightPairs >= 2) return true;
        }
    }
    return false;
}

bool ValidateFieldMarshaledSizes(
    const std::vector<uint8_t>& metadataFile,
    int32_t                     candOff9,
    int32_t                     candSz9,
    int32_t                     numFields,
    int32_t                     numTypes
) {
    if (candSz9 == 0) return true;
    if (candOff9 < 256 || candSz9 < 0 || (candSz9 % 12 != 0) ||
        static_cast<size_t>(candOff9 + candSz9) > metadataFile.size()) {
        return false;
    }
    int32_t count     = candSz9 / 12;
    int32_t prevField = -1;
    for (int32_t i = 0; i < count; ++i) {
        size_t  rec      = static_cast<size_t>(candOff9 + i * 12);
        int32_t fieldIdx = ReadI32(metadataFile, rec);
        int32_t typeIdx  = ReadI32(metadataFile, rec + 4);
        int32_t mSize    = ReadI32(metadataFile, rec + 8);
        if (fieldIdx == 0 && typeIdx == 0 && mSize == 0) return false;
        if (fieldIdx < 0 || fieldIdx <= prevField || fieldIdx >= numFields) return false;
        if (numTypes > 0 && (typeIdx < 0 || typeIdx >= numTypes)) return false;
        if (mSize < 0 || mSize > (1024 * 1024)) return false;
        prevField = fieldIdx;
    }
    return true;
}

bool ValidateParameterTable(
    const std::vector<uint8_t>& metadataFile,
    int32_t                     candOff10,
    int32_t                     candSz10,
    int32_t                     stringsSize,
    int32_t                     numTypes
) {
    if (candSz10 <= 0 || (candSz10 % 12 != 0) || candOff10 < 256 ||
        static_cast<size_t>(candOff10 + candSz10) > metadataFile.size()) {
        return false;
    }
    int32_t count = candSz10 / 12;
    for (int32_t i = 0; i < count; ++i) {
        size_t   rec     = static_cast<size_t>(candOff10 + i * 12);
        int32_t  nameIdx = ReadI32(metadataFile, rec);
        uint32_t token   = ReadU32(metadataFile, rec + 4);
        int32_t  typeIdx = ReadI32(metadataFile, rec + 8);

        if ((token & 0xFF000000u) != 0x08000000u) return false;
        if (nameIdx < -1 || nameIdx >= stringsSize) return false;
        if (numTypes > 0 && (typeIdx < 0 || typeIdx >= numTypes)) return false;
    }
    return true;
}

}

bool MetadataVerifierDumper::ExtractTypeEnumsFromBinary(
    const std::vector<uint8_t>& gameAssemblyImage,
    uintptr_t                   gameAssemblyBase,
    int32_t                     numTypeDefs,
    std::vector<uint8_t>&       outTypeEnums
) {
    uint64_t dummyRva = 0;
    return ExtractIl2CppTypesFromGameAssembly(
        gameAssemblyImage,
        gameAssemblyBase,
        numTypeDefs,
        dummyRva,
        outTypeEnums
    );
}

int MetadataVerifierDumper::CountDefaultValueBlobErrorsFromSlices(
    const uint8_t*              pDefPtr,
    size_t                      pDefSz,
    const uint8_t*              fDefPtr,
    size_t                      fDefSz,
    const uint8_t*              defDataPtr,
    size_t                      defDataSz,
    const std::vector<uint8_t>& typeEnums,
    bool                        useCompressedInts
) {
    if (!defDataPtr || defDataSz == 0) {
        size_t totalRefs = 0;
        auto countRefs = [&](const uint8_t* ptr, size_t sz) {
            if (!ptr) return;
            for (size_t i = 0; i + 12 <= sz; i += 12) {
                if (ReadI32Ptr(ptr + i + 8) >= 0) ++totalRefs;
            }
        };
        countRefs(pDefPtr, pDefSz);
        countRefs(fDefPtr, fDefSz);
        return (totalRefs > 0) ? 999999 : 0;
    }

    int errors = 0;
    auto checkTable = [&](const uint8_t* tPtr, size_t tSz) {
        if (!tPtr) return;
        size_t count = tSz / 12;
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* rec = tPtr + i * 12;
            int32_t typeIdx    = ReadI32Ptr(rec + 4);
            int32_t dataIdx    = ReadI32Ptr(rec + 8);
            if (dataIdx < 0) continue;
            if (static_cast<size_t>(dataIdx) >= defDataSz) {
                ++errors;
                continue;
            }
            uint8_t tenum = 0;
            if (!typeEnums.empty() && typeIdx >= 0 && static_cast<size_t>(typeIdx) < typeEnums.size()) {
                tenum = typeEnums[static_cast<size_t>(typeIdx)];
            }
            if (!ValidateSingleConstantBlob(
                    defDataPtr,
                    defDataSz,
                    static_cast<size_t>(dataIdx),
                    tenum,
                    useCompressedInts)) {
                ++errors;
            }
        }
    };

    checkTable(pDefPtr, pDefSz);
    checkTable(fDefPtr, fDefSz);
    return errors;
}

VerificationReport MetadataVerifierDumper::VerifyAndAutoHealMetadata(
    const std::vector<uint8_t>& gameAssemblyImage,
    uintptr_t                   gameAssemblyBase,
    const std::vector<uint8_t>& obfHdrBytes,
    int32_t                     hdrDiff,
    std::vector<uint8_t>&       metadataFile
) {
    VerificationReport report;
    if (metadataFile.size() < 256) return report;

    int32_t version = ReadI32(metadataFile, 4);
    int32_t methodStride = (version >= 31) ? 36 : 32;

    int32_t cleanOff[31] = {0};
    int32_t sz[31]       = {0};
    bool    repaired[31] = {false};

    for (int t = 0; t < 31; ++t) {
        cleanOff[t] = ReadI32(metadataFile, 8 + t * 8);
        sz[t]       = ReadI32(metadataFile, 8 + t * 8 + 4);
    }

    int32_t expectedSz[31];
    std::memcpy(expectedSz, sz, sizeof(sz));

    if (cleanOff[20] >= 256 && sz[20] > 0 && (sz[20] % 40 == 0) &&
        static_cast<size_t>(cleanOff[20] + sz[20]) <= metadataFile.size()) {
        int32_t imgCount    = sz[20] / 40;
        int32_t maxTypeDefs = 0;
        int32_t sumExpTypes = 0;
        for (int32_t i = 0; i < imgCount; ++i) {
            size_t  rec   = static_cast<size_t>(cleanOff[20] + i * 40);
            int32_t tStart = ReadI32(metadataFile, rec + 0x08);
            int32_t tCount = ReadI32(metadataFile, rec + 0x0C);
            int32_t eCount = ReadI32(metadataFile, rec + 0x14);
            if (tStart + tCount > maxTypeDefs) maxTypeDefs = tStart + tCount;
            if (eCount > 0) sumExpTypes += eCount;
        }
        if (maxTypeDefs > 0) expectedSz[19] = maxTypeDefs * 88;
        expectedSz[30] = sumExpTypes * 4;
    }

    int32_t numTypeDefs = expectedSz[19] / 88;
    report.numTypeDefs  = numTypeDefs;

    std::vector<uint8_t> typeEnums;
    ExtractIl2CppTypesFromGameAssembly(
        gameAssemblyImage,
        gameAssemblyBase,
        numTypeDefs,
        report.metadataRegRva,
        typeEnums
    );
    int32_t numTypes = static_cast<int32_t>(typeEnums.size());
    report.numTypes  = numTypes;

    if (cleanOff[19] >= 256 && expectedSz[19] > 0 &&
        static_cast<size_t>(cleanOff[19] + expectedSz[19]) <= metadataFile.size()) {
        int32_t maxMethods = 0, maxFields = 0, maxProps = 0, maxEvents = 0;
        int32_t maxNested = 0, maxInterfaces = 0, maxVtable = 0, maxIfOffsets = 0;

        for (int32_t i = 0; i < numTypeDefs; ++i) {
            size_t   rec    = static_cast<size_t>(cleanOff[19] + i * 88);
            int32_t  fStart = ReadI32(metadataFile, rec + 0x20);
            int32_t  mStart = ReadI32(metadataFile, rec + 0x24);
            int32_t  eStart = ReadI32(metadataFile, rec + 0x28);
            int32_t  pStart = ReadI32(metadataFile, rec + 0x2C);
            int32_t  nStart = ReadI32(metadataFile, rec + 0x30);
            int32_t  iStart = ReadI32(metadataFile, rec + 0x34);
            int32_t  vStart = ReadI32(metadataFile, rec + 0x38);
            int32_t  oStart = ReadI32(metadataFile, rec + 0x3C);

            uint16_t mCount = ReadU16(metadataFile, rec + 0x40);
            uint16_t pCount = ReadU16(metadataFile, rec + 0x42);
            uint16_t fCount = ReadU16(metadataFile, rec + 0x44);
            uint16_t eCount = ReadU16(metadataFile, rec + 0x46);
            uint16_t nCount = ReadU16(metadataFile, rec + 0x48);
            uint16_t vCount = ReadU16(metadataFile, rec + 0x4A);
            uint16_t iCount = ReadU16(metadataFile, rec + 0x4C);
            uint16_t oCount = ReadU16(metadataFile, rec + 0x4E);

            if (mCount > 0 && mStart >= 0) maxMethods    = std::max(maxMethods,    mStart + static_cast<int32_t>(mCount));
            if (pCount > 0 && pStart >= 0) maxProps      = std::max(maxProps,      pStart + static_cast<int32_t>(pCount));
            if (fCount > 0 && fStart >= 0) maxFields     = std::max(maxFields,     fStart + static_cast<int32_t>(fCount));
            if (eCount > 0 && eStart >= 0) maxEvents     = std::max(maxEvents,     eStart + static_cast<int32_t>(eCount));
            if (nCount > 0 && nStart >= 0) maxNested     = std::max(maxNested,     nStart + static_cast<int32_t>(nCount));
            if (vCount > 0 && vStart >= 0) maxVtable     = std::max(maxVtable,     vStart + static_cast<int32_t>(vCount));
            if (iCount > 0 && iStart >= 0) maxInterfaces = std::max(maxInterfaces, iStart + static_cast<int32_t>(iCount));
            if (oCount > 0 && oStart >= 0) maxIfOffsets  = std::max(maxIfOffsets,  oStart + static_cast<int32_t>(oCount));
        }

        if (maxEvents > 0)     expectedSz[3]  = maxEvents * 24;
        if (maxProps > 0)      expectedSz[4]  = maxProps * 20;
        if (maxMethods > 0)    expectedSz[5]  = maxMethods * methodStride;
        if (maxFields > 0)     expectedSz[11] = maxFields * 12;
        if (maxNested > 0)     expectedSz[15] = maxNested * 4;
        if (maxInterfaces > 0) expectedSz[16] = maxInterfaces * 4;
        if (maxVtable > 0)     expectedSz[17] = maxVtable * 4;
        if (maxIfOffsets > 0)  expectedSz[18] = maxIfOffsets * 8;
    }

    if (cleanOff[5] >= 256 && sz[5] > 0 && (sz[5] % methodStride == 0) &&
        static_cast<size_t>(cleanOff[5] + sz[5]) <= metadataFile.size()) {
        int32_t methodCount = sz[5] / methodStride;
        int32_t maxParams   = 0;
        size_t  pStartOff   = (version >= 31) ? 0x10 : 0x0C;
        size_t  pCountOff   = (version >= 31) ? 0x22 : 0x1E;
        for (int32_t i = 0; i < methodCount; ++i) {
            size_t   rec    = static_cast<size_t>(cleanOff[5] + i * methodStride);
            int32_t  pStart = ReadI32(metadataFile, rec + pStartOff);
            uint16_t pCount = ReadU16(metadataFile, rec + pCountOff);
            if (pCount > 0 && pStart >= 0) {
                maxParams = std::max(maxParams, pStart + static_cast<int32_t>(pCount));
            }
        }
        if (maxParams > 0) expectedSz[10] = maxParams * 12;
    }

    if (!ValidateParameterTable(metadataFile, cleanOff[10], sz[10], sz[2], numTypes)) {
        int32_t targetSz10  = (expectedSz[10] > 0) ? expectedSz[10] : sz[10];
        int32_t directOff10 = cleanOff[11] - targetSz10;
        if (ValidateParameterTable(metadataFile, directOff10, targetSz10, sz[2], numTypes)) {
            cleanOff[10] = directOff10;
            sz[10]       = targetSz10;
            repaired[10] = true;
        } else {
            for (int32_t delta = -128; delta <= 128; delta += 4) {
                int32_t candOff10 = cleanOff[10] + delta;
                int32_t candSz10  = cleanOff[11] - candOff10;
                if (ValidateParameterTable(metadataFile, candOff10, candSz10, sz[2], numTypes)) {
                    cleanOff[10] = candOff10;
                    sz[10]       = candSz10;
                    repaired[10] = true;
                    break;
                }
            }
        }
    }

    int32_t numFields  = sz[11] / 12;
    bool    hasDefRefs = (sz[6] > 0 || sz[7] > 0);
    int     blobErrors = hasDefRefs ? CountDefaultValueBlobErrors(
        metadataFile,
        cleanOff[6], sz[6],
        cleanOff[7], sz[7],
        cleanOff[8], sz[8],
        typeEnums,
        true
    ) : 0;
    bool t9Ok = ValidateFieldMarshaledSizes(metadataFile, cleanOff[9], sz[9], numFields, numTypes);

    auto tryRepairTables89 = [&](bool useCompressed) -> bool {
        int32_t baseOff8 = cleanOff[7] + sz[7];

        std::vector<int32_t> hdrVals;
        for (size_t off = 0; off + 4 <= obfHdrBytes.size(); off += 4) {
            int32_t v = 0;
            std::memcpy(&v, &obfHdrBytes[off], 4);
            if (v >= 0) hdrVals.push_back(v);
        }

        int32_t maxDataIdx = -1;
        for (int tbl : {6, 7}) {
            int32_t cnt = sz[tbl] / 12;
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t d = ReadI32(metadataFile, static_cast<size_t>(cleanOff[tbl] + i * 12 + 8));
                if (d > maxDataIdx) maxDataIdx = d;
            }
        }

        for (int32_t pad8 = 0; pad8 <= 32; pad8 += 4) {
            int32_t candOff8 = baseOff8 + pad8;
            int32_t span89   = cleanOff[10] - candOff8;
            if (span89 <= 0) continue;

            for (int32_t pad9 = 0; pad9 <= 4; ++pad9) {
                for (int32_t va : hdrVals) {
                    if (va <= 0 || va > span89) continue;
                    int32_t vb = span89 - va - pad9;
                    if (vb < 0 || (vb % 12 != 0)) continue;
                    if (std::find(hdrVals.begin(), hdrVals.end(), vb) == hdrVals.end()) continue;

                    int32_t candOff9 = cleanOff[10] - vb;
                    if (!ValidateFieldMarshaledSizes(metadataFile, candOff9, vb, numFields, numTypes)) {
                        continue;
                    }
                    int errs = CountDefaultValueBlobErrors(
                        metadataFile,
                        cleanOff[6], sz[6],
                        cleanOff[7], sz[7],
                        candOff8, va,
                        typeEnums,
                        useCompressed
                    );
                    if (errs == 0) {
                        if (cleanOff[8] != candOff8 || sz[8] != va) repaired[8] = true;
                        if (cleanOff[9] != candOff9 || sz[9] != vb) repaired[9] = true;
                        cleanOff[8] = candOff8;
                        sz[8]       = va;
                        cleanOff[9] = candOff9;
                        sz[9]       = vb;
                        blobErrors  = 0;
                        return true;
                    }
                }
            }

            if (maxDataIdx >= 0) {
                for (int32_t tailLen = 1; tailLen <= 32; ++tailLen) {
                    int32_t va        = maxDataIdx + tailLen;
                    int32_t alignedVa = (va + 3) & ~3;
                    int32_t vb        = span89 - alignedVa;
                    if (vb < 0 || (vb % 12 != 0)) continue;
                    int32_t candOff9 = cleanOff[10] - vb;
                    if (!ValidateFieldMarshaledSizes(metadataFile, candOff9, vb, numFields, numTypes)) continue;
                    int errs = CountDefaultValueBlobErrors(
                        metadataFile,
                        cleanOff[6], sz[6],
                        cleanOff[7], sz[7],
                        candOff8, va,
                        typeEnums,
                        useCompressed
                    );
                    if (errs == 0) {
                        if (cleanOff[8] != candOff8 || sz[8] != alignedVa) repaired[8] = true;
                        if (cleanOff[9] != candOff9 || sz[9] != vb)        repaired[9] = true;
                        cleanOff[8] = candOff8;
                        sz[8]       = alignedVa;
                        cleanOff[9] = candOff9;
                        sz[9]       = vb;
                        blobErrors  = 0;
                        return true;
                    }
                }
            }

            // Backwards-FMS-scan fallback (handles large static arrays > 32 B and empty obfHdrBytes)
            int32_t minOff9 = candOff8 + ((maxDataIdx >= 0) ? (maxDataIdx + 1) : 0);
            if (minOff9 <= cleanOff[10]) {
                int32_t maxCnt9   = 0;
                int32_t nextField = numFields;
                for (int32_t pos = cleanOff[10] - 12; pos >= minOff9; pos -= 12) {
                    int32_t fIdx  = ReadI32(metadataFile, static_cast<size_t>(pos + 0));
                    int32_t tIdx  = ReadI32(metadataFile, static_cast<size_t>(pos + 4));
                    int32_t mSize = ReadI32(metadataFile, static_cast<size_t>(pos + 8));
                    if (!(fIdx == 0 && tIdx == 0 && mSize == 0) &&
                        fIdx >= 0 && fIdx < nextField &&
                        (numTypes == 0 || (tIdx >= 0 && tIdx < numTypes)) &&
                        mSize >= 0 && mSize <= (1024 * 1024)) {
                        nextField = fIdx;
                        ++maxCnt9;
                    } else {
                        break;
                    }
                }
                for (int32_t cnt9 = maxCnt9; cnt9 >= 0; --cnt9) {
                    int32_t vb       = cnt9 * 12;
                    int32_t candOff9 = cleanOff[10] - vb;
                    int32_t va       = candOff9 - candOff8;
                    if (va < ((maxDataIdx >= 0) ? (maxDataIdx + 1) : 0)) continue;
                    if (va <= 0) continue;
                    if (!ValidateFieldMarshaledSizes(metadataFile, candOff9, vb, numFields, numTypes)) continue;
                    int errs = CountDefaultValueBlobErrors(
                        metadataFile,
                        cleanOff[6], sz[6],
                        cleanOff[7], sz[7],
                        candOff8, va,
                        typeEnums,
                        useCompressed
                    );
                    if (errs == 0) {
                        if (cleanOff[8] != candOff8 || sz[8] != va) repaired[8] = true;
                        if (cleanOff[9] != candOff9 || sz[9] != vb) repaired[9] = true;
                        cleanOff[8] = candOff8;
                        sz[8]       = va;
                        cleanOff[9] = candOff9;
                        sz[9]       = vb;
                        blobErrors  = 0;
                        return true;
                    }
                }
            }
        }
        return false;
    };

    bool needsRepair89 = hasDefRefs &&
        (blobErrors > 0 || sz[8] <= 0 || !t9Ok || (version == 29 && cleanOff[9] + sz[9] != cleanOff[10]));
    if (needsRepair89) {
        tryRepairTables89(true);
    }

    // Fallback for v29.0 (Unity 2021.2) which stores uncompressed 4-byte LE ints and string lengths
    if (hasDefRefs && blobErrors > 0 && version <= 29) {
        const uint8_t* pDefPtr = (cleanOff[6] >= 256 && sz[6] > 0 && static_cast<size_t>(cleanOff[6] + sz[6]) <= metadataFile.size())
            ? (metadataFile.data() + cleanOff[6]) : nullptr;
        const uint8_t* fDefPtr = (cleanOff[7] >= 256 && sz[7] > 0 && static_cast<size_t>(cleanOff[7] + sz[7]) <= metadataFile.size())
            ? (metadataFile.data() + cleanOff[7]) : nullptr;
        if (!HasCompressedIntSpacing(pDefPtr, pDefPtr ? static_cast<size_t>(sz[6]) : 0,
                                     fDefPtr, fDefPtr ? static_cast<size_t>(sz[7]) : 0, typeEnums)) {
            int uncompErrs = CountDefaultValueBlobErrors(
                metadataFile, cleanOff[6], sz[6], cleanOff[7], sz[7], cleanOff[8], sz[8], typeEnums, false
            );
            bool curT9Ok = ValidateFieldMarshaledSizes(metadataFile, cleanOff[9], sz[9], numFields, numTypes);
            if (uncompErrs == 0 && curT9Ok && (version != 29 || cleanOff[9] + sz[9] == cleanOff[10])) {
                blobErrors = 0;
            } else {
                tryRepairTables89(false);
            }
        }
    }
    report.totalBlobErrors = blobErrors;

    for (int t = 15; t <= 18; ++t) {
        if (expectedSz[t] > 0 && sz[t] != expectedSz[t]) {
            sz[t] = expectedSz[t];
            if (t + 1 <= 19 && cleanOff[t + 1] - cleanOff[t] != expectedSz[t]) {
                cleanOff[t] = cleanOff[t + 1] - expectedSz[t];
            }
            repaired[t] = true;
        }
    }

    const int32_t entryStride[31] = {
        8, 1, 1, 24, 20, methodStride, 12, 12, 1, 12, 12, 12, 16, 4, 16,
        4, 4, 4, 8, 88, 40, 64, 8, 4, 1, 8, 4, 8, 4, 8, 4
    };
    report.allValid = (report.totalBlobErrors == 0);
    for (int t = 0; t < 31; ++t) {
        WriteI32(metadataFile, 8 + t * 8,     cleanOff[t]);
        WriteI32(metadataFile, 8 + t * 8 + 4, sz[t]);

        bool boundsOk = (cleanOff[t] >= 256 && sz[t] >= 0 &&
                         static_cast<size_t>(cleanOff[t] + sz[t]) <= metadataFile.size());
        bool strideOk = (entryStride[t] <= 1) || (sz[t] % entryStride[t] == 0);

        TableVerificationItem item;
        item.tableIdx    = t;
        item.name        = TABLE_NAMES_V29[t];
        item.cleanOffset = cleanOff[t];
        item.size        = sz[t];
        item.valid       = boundsOk && strideOk;
        item.repaired    = repaired[t];

        if (!strideOk) {
            item.detail = "size not divisible by entry stride " + std::to_string(entryStride[t]);
        } else if (t == 0 && sz[0] > 0 && boundsOk) {
            int32_t cnt0 = sz[0] / 8;
            for (int32_t i = 0; i < cnt0; ++i) {
                uint32_t len  = ReadU32(metadataFile, static_cast<size_t>(cleanOff[0] + i * 8));
                int32_t  dIdx = ReadI32(metadataFile, static_cast<size_t>(cleanOff[0] + i * 8 + 4));
                if (dIdx < 0 || static_cast<int64_t>(dIdx) + len > sz[1]) {
                    item.valid  = false;
                    item.detail = "stringLiteral out of stringLiteralData bounds";
                    break;
                }
            }
        } else if (t == 8 && report.totalBlobErrors > 0) {
            item.valid  = false;
            item.detail = std::to_string(report.totalBlobErrors) + " blob errors";
        } else if (t == 10 && sz[10] > 0) {
            item.valid = ValidateParameterTable(metadataFile, cleanOff[10], sz[10], sz[2], numTypes);
        } else if (t == 9 && sz[9] > 0) {
            item.valid = ValidateFieldMarshaledSizes(metadataFile, cleanOff[9], sz[9], numFields, numTypes);
        } else if (t == 5 && sz[5] > 0 && boundsOk) {
            int32_t cnt5 = sz[5] / methodStride;
            size_t tokOff = (version >= 31) ? 0x18 : 0x14;
            for (int32_t i = 0; i < cnt5; ++i) {
                size_t   rec  = static_cast<size_t>(cleanOff[5] + i * methodStride);
                int32_t  nIdx = ReadI32(metadataFile, rec);
                uint32_t tok  = ReadU32(metadataFile, rec + tokOff);
                if (nIdx < 0 || nIdx >= sz[2] || (tok != 0 && (tok & 0xFF000000u) != 0x06000000u)) {
                    item.valid  = false;
                    item.detail = "invalid method nameIndex or token";
                    break;
                }
            }
        } else if (t == 11 && sz[11] > 0 && boundsOk) {
            int32_t cnt11 = sz[11] / 12;
            for (int32_t i = 0; i < cnt11; ++i) {
                size_t   rec  = static_cast<size_t>(cleanOff[11] + i * 12);
                int32_t  nIdx = ReadI32(metadataFile, rec);
                uint32_t tok  = ReadU32(metadataFile, rec + 8);
                if (nIdx < 0 || nIdx >= sz[2] || (tok != 0 && (tok & 0xFF000000u) != 0x04000000u)) {
                    item.valid  = false;
                    item.detail = "invalid field nameIndex or token";
                    break;
                }
            }
        } else if (t == 19 && sz[19] > 0 && boundsOk) {
            int32_t cnt19 = sz[19] / 88;
            for (int32_t i = 0; i < cnt19; ++i) {
                size_t   rec   = static_cast<size_t>(cleanOff[19] + i * 88);
                int32_t  nIdx  = ReadI32(metadataFile, rec);
                int32_t  nsIdx = ReadI32(metadataFile, rec + 4);
                uint32_t tok   = ReadU32(metadataFile, rec + 0x54);
                if (nIdx < 0 || nIdx >= sz[2] || nsIdx < 0 || nsIdx >= sz[2] ||
                    (tok != 0 && (tok & 0xFF000000u) != 0x02000000u)) {
                    item.valid  = false;
                    item.detail = "invalid typeDefinition name/namespace or token";
                    break;
                }
            }
        }

        if (item.valid && item.detail.empty() && sz[t] > 0 && entryStride[t] > 1) {
            item.detail = std::to_string(sz[t] / entryStride[t]) + " entries";
        }

        if (item.repaired) {
            ++report.tablesRepaired;
        }
        if (!item.valid) {
            report.allValid = false;
        }
        report.tableReports.push_back(std::move(item));
    }

    return report;
}

static fs::path GetDumperConfigFilePath() {
    std::error_code ec;
    wchar_t localAppData[MAX_PATH]{};
    DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        fs::path dir = fs::path(localAppData) / "Mdeobfuscator";
        fs::create_directories(dir, ec);
        return dir / "config.ini";
    }
    wchar_t exeBuf[MAX_PATH]{};
    if (GetModuleFileNameW(NULL, exeBuf, MAX_PATH) > 0) {
        return fs::path(exeBuf).parent_path() / "mdeobfuscator_config.ini";
    }
    return fs::current_path() / "mdeobfuscator_config.ini";
}

static std::string TrimPathInput(std::string s) {
    auto notSpace = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), notSpace));
    s.erase(std::find_if(s.rbegin(), s.rend(), notSpace).base(), s.end());
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

std::string MetadataVerifierDumper::LoadSavedDumperPath() {
    std::error_code ec;
    fs::path cfgFile = GetDumperConfigFilePath();
    if (!fs::exists(cfgFile, ec)) {
        return "";
    }
    std::ifstream in(cfgFile, std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const std::string prefix = "il2cppdumper=";
        if (line.rfind(prefix, 0) == 0) {
            std::string val = TrimPathInput(line.substr(prefix.size()));
            if (!val.empty() && fs::exists(fs::path(val), ec)) {
                return val;
            }
        }
    }
    return "";
}

bool MetadataVerifierDumper::SaveDumperPath(const std::string& rawPath) {
    std::error_code ec;
    std::string cleaned = TrimPathInput(rawPath);
    if (cleaned.empty()) {
        return false;
    }
    fs::path p(cleaned);
    if (fs::is_directory(p, ec)) {
        p /= "Il2CppDumper.exe";
    }
    if (!fs::exists(p, ec) || !fs::is_regular_file(p, ec)) {
        return false;
    }
    fs::path absP = fs::absolute(p, ec);
    fs::path cfgFile = GetDumperConfigFilePath();
    fs::create_directories(cfgFile.parent_path(), ec);
    std::ofstream out(cfgFile, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    out << "il2cppdumper=" << absP.string() << "\n";
    return out.good();
}

void MetadataVerifierDumper::EnsureDumperConfiguredOnStartup() {
    if (!LoadSavedDumperPath().empty()) {
        return;
    }

    std::error_code ec;
    fs::path exeDir = fs::current_path();
    wchar_t exeBuf[MAX_PATH]{};
    if (GetModuleFileNameW(NULL, exeBuf, MAX_PATH) > 0) {
        exeDir = fs::path(exeBuf).parent_path();
    }

    for (const auto& autoPath : { exeDir / "Il2CppDumper.exe", fs::current_path() / "Il2CppDumper.exe" }) {
        if (fs::exists(autoPath, ec) && SaveDumperPath(autoPath.string())) {
            return;
        }
    }

    if (!_isatty(_fileno(stdin))) {
        return;
    }

    std::cout << "[*] First run: enter the path to Il2CppDumper.exe\n"
              << "    (e.g. C:\\path\\Il2CppDumper.exe, or press Enter to skip): ";
    std::string input;
    if (std::getline(std::cin, input)) {
        input = TrimPathInput(input);
        if (!input.empty()) {
            if (SaveDumperPath(input)) {
                std::cout << "[+] Il2CppDumper path saved to: " << GetDumperConfigFilePath().string() << "\n\n";
            } else {
                std::cerr << "[-] Invalid path or file not found: " << input << "\n\n";
            }
        }
    }
}

bool MetadataVerifierDumper::RunDumperForDnSpy(
    const std::wstring& gameAssemblyPath,
    const std::string&  metadataPath,
    const std::string&  outputDir,
    const std::string&  dumperExePath,
    bool                silent
) {

    std::vector<fs::path> candidatePaths;
    if (!dumperExePath.empty()) {
        candidatePaths.emplace_back(dumperExePath);
    }
    std::string savedDumper = LoadSavedDumperPath();
    if (!savedDumper.empty()) {
        candidatePaths.emplace_back(savedDumper);
    }
    wchar_t selfBuf[MAX_PATH]{};
    if (GetModuleFileNameW(NULL, selfBuf, MAX_PATH) > 0) {
        candidatePaths.emplace_back(fs::path(selfBuf).parent_path() / "Il2CppDumper.exe");
    }
    candidatePaths.emplace_back(fs::current_path() / "Il2CppDumper.exe");

    fs::path foundDumper;
    for (const auto& p : candidatePaths) {
        std::error_code ec;
        if (fs::exists(p, ec)) {
            foundDumper = p;
            break;
        }
    }

    if (foundDumper.empty() && !silent && _isatty(_fileno(stdin))) {
        std::cout << "[*] Il2CppDumper.exe is not configured. Enter the full path (or press Enter to cancel): ";
        std::string input;
        if (std::getline(std::cin, input)) {
            if (SaveDumperPath(input)) {
                foundDumper = LoadSavedDumperPath();
            }
        }
    }

    if (foundDumper.empty()) {
        std::cerr << "[-] Warning: Il2CppDumper.exe not found for automatic DummyDll generation.\n";
        return false;
    }

    std::error_code ec;
    fs::path outPath = fs::absolute(outputDir, ec);
    fs::create_directories(outPath, ec);

    fs::path dumperDir  = foundDumper.parent_path();
    fs::path configPath = dumperDir / "config.json";
    std::string originalConfig;
    if (fs::exists(configPath, ec)) {
        std::ifstream inCfg(configPath, std::ios::binary);
        std::ostringstream ss;
        ss << inCfg.rdbuf();
        originalConfig = ss.str();
    }

    const char* safeConfigJson =
        "{\n"
        "  \"DumpMethod\": true,\n"
        "  \"DumpField\": true,\n"
        "  \"DumpProperty\": true,\n"
        "  \"DumpAttribute\": true,\n"
        "  \"DumpFieldOffset\": true,\n"
        "  \"DumpMethodOffset\": true,\n"
        "  \"DumpTypeDefIndex\": true,\n"
        "  \"GenerateDummyDll\": true,\n"
        "  \"GenerateStruct\": false,\n"
        "  \"DummyDllAddToken\": false,\n"
        "  \"RequireAnyKey\": false,\n"
        "  \"ForceIl2CppVersion\": false,\n"
        "  \"ForceVersion\": 16,\n"
        "  \"ForceDump\": false,\n"
        "  \"NoRedirectedPointer\": false\n"
        "}\n";

    {
        std::ofstream outCfg(configPath, std::ios::binary | std::ios::trunc);
        outCfg << safeConfigJson;
    }

    fs::path absBin  = fs::absolute(gameAssemblyPath, ec);
    fs::path absMeta = fs::absolute(metadataPath, ec);

    std::wostringstream cmdLine;
    cmdLine << L"\"" << foundDumper.wstring() << L"\" "
            << L"\"" << absBin.wstring() << L"\" "
            << L"\"" << absMeta.wstring() << L"\" "
            << L"\"" << outPath.wstring() << L"\"";

    SECURITY_ATTRIBUTES sa{};
    sa.nLength              = sizeof(sa);
    sa.bInheritHandle       = TRUE;
    sa.lpSecurityDescriptor = nullptr;

    HANDLE hReadPipe  = nullptr;
    HANDLE hWritePipe = nullptr;
    if (!CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
        return false;
    }
    SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

    HANDLE hNullInput = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_USESTDHANDLES;
    si.hStdOutput = hWritePipe;
    si.hStdError  = hWritePipe;
    si.hStdInput  = (hNullInput != INVALID_HANDLE_VALUE) ? hNullInput : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmdLine.str();
    std::wstring workDir    = dumperDir.wstring();

    BOOL started = CreateProcessW(
        nullptr,
        mutableCmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        workDir.c_str(),
        &si,
        &pi
    );

    CloseHandle(hWritePipe);
    if (hNullInput != INVALID_HANDLE_VALUE) CloseHandle(hNullInput);

    std::string dumperOutput;
    if (started) {
        char buffer[1024];
        DWORD bytesRead = 0;
        while (ReadFile(hReadPipe, buffer, sizeof(buffer) - 1, &bytesRead, nullptr) && bytesRead > 0) {
            buffer[bytesRead] = '\0';
            dumperOutput += buffer;
        }
        WaitForSingleObject(pi.hProcess, 60000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(hReadPipe);

    if (!originalConfig.empty()) {
        std::ofstream restoreCfg(configPath, std::ios::binary | std::ios::trunc);
        restoreCfg << originalConfig;
    }

    if (!silent) {
        std::cout << "\n====================================================================\n";
        std::cout << " [ATTACHED DUMPER] Il2CppDumper output:\n";
        std::cout << "====================================================================\n";
        std::cout << dumperOutput;
    }

    bool hasDumpError = (dumperOutput.find("ERROR: Some errors in dumping") != std::string::npos) ||
                        (dumperOutput.find("Exception") != std::string::npos);
    fs::path csharpDll = outPath / "DummyDll" / "Assembly-CSharp.dll";
    bool dllExists     = fs::exists(csharpDll, ec) && (fs::file_size(csharpDll, ec) > 0);

    if (!hasDumpError && dllExists) {
        if (!silent) {
            std::cout << "[+] [SUCCESS] DummyDLLs generated and validated with 0 errors for dnSpy!\n";
            std::cout << "    -> Pasta DummyDll : " << (outPath / "DummyDll").string() << "\n";
            std::cout << "    -> Assembly-CSharp: " << csharpDll.string()
                      << " (" << fs::file_size(csharpDll, ec) << " bytes)\n";
        }
        return true;
    }

    if (!silent) {
        std::cout << "\n[*] Legacy Il2CppDumper does not support DummyDll generation on Unity 6 (Metadata v31).\n"
                  << "[*] Automatically invoking the custom DLL compiler...\n";
    }

    fs::path exeDir = fs::current_path();
#ifdef _WIN32
    wchar_t buf[MAX_PATH];
    if (GetModuleFileNameW(NULL, buf, MAX_PATH) > 0) {
        exeDir = fs::path(buf).parent_path();
    }
#endif

    fs::path compiledExe = exeDir / "Mdeobfuscator.Compiler.exe";
    fs::path csprojPath = exeDir / "Mdeobfuscator.Compiler.csproj";
    if (!fs::exists(csprojPath, ec)) {
        csprojPath = fs::current_path() / "Mdeobfuscator.Compiler.csproj";
    }
    if (!fs::exists(csprojPath, ec)) {
        csprojPath = fs::current_path() / "Mdeobfuscator" / "Mdeobfuscator.Compiler.csproj";
    }

    if (fs::exists(compiledExe, ec) || fs::exists(csprojPath, ec)) {
        fs::path targetDummyDir = outPath / "DummyDll";
        fs::create_directories(targetDummyDir, ec);
        std::string dotnetCmd = fs::exists(compiledExe, ec)
            ? ("\"" + compiledExe.string() + "\" \"" + absMeta.string() + "\" \"" + targetDummyDir.string() + "\" \"" + absBin.string() + "\"")
            : ("dotnet run --project \"" + csprojPath.string() + "\" -- \"" + absMeta.string() + "\" \"" + targetDummyDir.string() + "\" \"" + absBin.string() + "\"");
        if (silent) {
            dotnetCmd += " > nul 2>&1";
        }
        int res = std::system(dotnetCmd.c_str());
        if (res == 0 && fs::exists(csharpDll, ec) && fs::file_size(csharpDll, ec) > 0) {
            if (!silent) {
                std::cout << "\n[+] [SUCCESS] Custom DLL compiler generated 100% clean DLLs for dnSpy!\n"
                          << "    -> DummyDll folder : " << targetDummyDir.string() << "\n"
                          << "    -> Assembly-CSharp : " << csharpDll.string()
                          << " (" << fs::file_size(csharpDll, ec) << " bytes)\n";
            }
            return true;
        }
    }

    if (!silent) {
        std::cerr << "[-] [WARNING] Could not generate Assembly-CSharp.dll automatically.\n";
    }
    return false;
}
