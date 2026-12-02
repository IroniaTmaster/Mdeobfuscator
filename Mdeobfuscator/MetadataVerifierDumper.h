#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct TableVerificationItem {
    int         tableIdx     = 0;
    std::string name;
    int32_t     cleanOffset  = 0;
    int32_t     size         = 0;
    bool        valid        = false;
    bool        repaired     = false;
    std::string detail;
};

struct VerificationReport {
    bool                               allValid          = false;
    int                                tablesRepaired    = 0;
    int                                totalBlobErrors   = 0;
    int32_t                            numTypeDefs       = 0;
    int32_t                            numTypes          = 0;
    uint64_t                           metadataRegRva    = 0;
    std::vector<TableVerificationItem> tableReports;
};

class MetadataVerifierDumper {
public:

    static VerificationReport VerifyAndAutoHealMetadata(
        const std::vector<uint8_t>& gameAssemblyImage,
        uintptr_t                   gameAssemblyBase,
        const std::vector<uint8_t>& obfHdrBytes,
        int32_t                     hdrDiff,
        std::vector<uint8_t>&       metadataFile
    );

    static bool ExtractTypeEnumsFromBinary(
        const std::vector<uint8_t>& gameAssemblyImage,
        uintptr_t                   gameAssemblyBase,
        int32_t                     numTypeDefs,
        std::vector<uint8_t>&       outTypeEnums
    );

    static int CountDefaultValueBlobErrorsFromSlices(
        const uint8_t*              pDefPtr,
        size_t                      pDefSz,
        const uint8_t*              fDefPtr,
        size_t                      fDefSz,
        const uint8_t*              defDataPtr,
        size_t                      defDataSz,
        const std::vector<uint8_t>& typeEnums,
        bool                        useCompressedInts = true
    );

    static std::string LoadSavedDumperPath();
    static bool SaveDumperPath(const std::string& rawPath);
    static void EnsureDumperConfiguredOnStartup();

    static bool RunDumperForDnSpy(
        const std::wstring& gameAssemblyPath,
        const std::string&  metadataPath,
        const std::string&  outputDir,
        const std::string&  dumperExePath = "",
        bool                silent = false
    );
};
