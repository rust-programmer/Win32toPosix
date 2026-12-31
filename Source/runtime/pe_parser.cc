#include "pe_parser.hh"

#include <cstring>
#include <algorithm>
#include <limits>

namespace w2x {

namespace {

#pragma pack(push, 1)

struct DosHeader {
    uint16_t e_magic;        // "MZ"
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;       // file offset of the PE header
};

struct FileHeader {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct SectionHeader {
    uint8_t  Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct ImportDescriptor {
    uint32_t Characteristics;  // RVA to import name table (INT) when the high bit is clear
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;             // RVA to DLL name (ASCIIZ)
    uint32_t FirstThunk;       // RVA to import address table (IAT)
};
#pragma pack(pop)

constexpr uint16_t kDosMagic = 0x5A4D;              // "MZ"
constexpr uint32_t kPeMagic  = 0x00004550;          // "PE\0\0"
constexpr uint16_t kOptionalHdr32Magic = 0x010B;    // PE32
constexpr uint16_t kOptionalHdr64Magic = 0x020B;    // PE32+

constexpr uint16_t kImageFileDll = 0x2000;
constexpr uint32_t kImportDirectoryIndex = 1;
constexpr uint32_t kImportDirectoryVaOff32 = 96 + kImportDirectoryIndex * 8;
constexpr uint32_t kImportDirectoryVaOff64 = 112 + kImportDirectoryIndex * 8;
constexpr uint32_t kNumberOfRvaAndSizesOff32 = 92;
constexpr uint32_t kNumberOfRvaAndSizesOff64 = 108;
constexpr uint32_t kAddressOfEntryPointOff = 16;
constexpr uint32_t kImageBaseOff32 = 28;
constexpr uint32_t kImageBaseOff64 = 24;
constexpr uint32_t kDllCharacteristicsOff = 70;
constexpr uint32_t kSubsystemOff = 68;

constexpr uint32_t kImageOrdinalFlag32 = 0x80000000u;
constexpr uint64_t kImageOrdinalFlag64 = 0x8000000000000000ull;

constexpr uint32_t kImageScnMemExecute = 0x20000000;

constexpr size_t kMaxModules = 1024;
constexpr size_t kMaxThunks = 10000;

std::string machineName(uint16_t machine) {
    switch (machine) {
        case 0x014C: return "x86";
        case 0x8664: return "x86-64";
        case 0xAA64: return "arm64";
        case 0x01C0: return "arm";
        case 0x01C4: return "armnt";
        case 0x0266: return "riscv64";
        default:     return "unknown";
    }
}

std::string subsystemName(uint16_t subsystem) {
    switch (subsystem) {
        case 1: return "NATIVE";
        case 2: return "WINDOWS_GUI";
        case 3: return "WINDOWS_CUI";
        case 7: return "POSIX_CUI";
        case 10: return "WINDOWS_GUI"; // WINDOWS_CE_GUI
        default: return "OTHER";
    }
}

template <typename T>
bool readAt(const uint8_t* p, size_t size, size_t off, T& out) {
    if (off + sizeof(T) > size) return false;
    std::memcpy(&out, p + off, sizeof(T));
    return true;
}

} // namespace

PeImportInfo parsePeImports(const std::vector<uint8_t>& data) {
    PeImportInfo info;
    const uint8_t* p = data.data();
    const size_t size = data.size();

    if (size < sizeof(DosHeader)) {
        info.error = "file too small to be a PE image";
        return info;
    }

    DosHeader dos;
    std::memcpy(&dos, p, sizeof(DosHeader));
    if (dos.e_magic != kDosMagic) {
        info.error = "not a PE image (missing MZ signature)";
        return info;
    }

    uint32_t peOff = static_cast<uint32_t>(dos.e_lfanew);
    const size_t fileHeaderOff = static_cast<size_t>(peOff) + 4;
    if (fileHeaderOff + sizeof(FileHeader) > size) {
        info.error = "invalid PE header offset";
        return info;
    }

    uint32_t signature = 0;
    std::memcpy(&signature, p + peOff, 4);
    if (signature != kPeMagic) {
        info.error = "invalid PE signature";
        return info;
    }

    FileHeader coff;
    std::memcpy(&coff, p + fileHeaderOff, sizeof(FileHeader));

    info.machine = machineName(coff.Machine);
    info.isDll = (coff.Characteristics & kImageFileDll) != 0;
    info.isExecutable = !info.isDll;

    const size_t optOff = fileHeaderOff + sizeof(FileHeader);
    if (optOff + sizeof(uint16_t) > size) {
        info.error = "optional header missing";
        return info;
    }

    uint16_t optMagic = 0;
    std::memcpy(&optMagic, p + optOff, 2);

    bool pe32plus = false;
    if (optMagic == kOptionalHdr32Magic) {
        pe32plus = false;
    } else if (optMagic == kOptionalHdr64Magic) {
        pe32plus = true;
    } else {
        info.error = "unsupported optional header magic";
        return info;
    }
    info.isPe32Plus = pe32plus;

    // Entry point and image base.
    uint32_t entryRva32 = 0;
    readAt(p, size, optOff + kAddressOfEntryPointOff, entryRva32);
    info.entryPointRva = entryRva32;
    if (pe32plus) {
        readAt(p, size, optOff + kImageBaseOff64, info.imageBase);
    } else {
        uint32_t imageBase32 = 0;
        readAt(p, size, optOff + kImageBaseOff32, imageBase32);
        info.imageBase = imageBase32;
    }
    uint16_t subsystemRaw = 0;
    readAt(p, size, optOff + kSubsystemOff, subsystemRaw);
    info.subsystem = subsystemName(subsystemRaw);

    const uint32_t importDirVaOff = pe32plus ? kImportDirectoryVaOff64 : kImportDirectoryVaOff32;
    const uint32_t numRvaOff = pe32plus ? kNumberOfRvaAndSizesOff64 : kNumberOfRvaAndSizesOff32;

    uint32_t numRvaSizes = 0;
    readAt(p, size, optOff + numRvaOff, numRvaSizes);
    if (numRvaSizes <= kImportDirectoryIndex) {
        info.isPe = true;
        if (info.isExecutable) {
            info.error = "image has no import directory (no data directories)";
        }
        return info;
    }

    uint32_t importDirRva = 0;
    uint32_t importDirSize = 0;
    readAt(p, size, optOff + importDirVaOff, importDirRva);
    readAt(p, size, optOff + importDirVaOff + 4, importDirSize);

    // Section table.
    const size_t sectionTableOff = optOff + coff.SizeOfOptionalHeader;
    if (sectionTableOff + static_cast<size_t>(coff.NumberOfSections) * sizeof(SectionHeader) > size) {
        info.error = "section table extends beyond file boundaries";
        return info;
    }
    std::vector<SectionHeader> sections(coff.NumberOfSections);
    for (uint16_t i = 0; i < coff.NumberOfSections; ++i) {
        std::memcpy(&sections[i], p + sectionTableOff + i * sizeof(SectionHeader), sizeof(SectionHeader));
    }

    auto rvaToOffset = [&](uint64_t rva) -> int64_t {
        if (rva == 0) return -1;
        for (const auto& s : sections) {
            uint64_t start = s.VirtualAddress;
            uint64_t span = std::max<uint64_t>(s.VirtualSize, s.SizeOfRawData);
            if (rva >= start && rva < start + span) {
                return static_cast<int64_t>(s.PointerToRawData) + static_cast<int64_t>(rva - start);
            }
        }
        return -1;
    };

    auto readCString = [&](uint64_t rva, std::string& out) -> bool {
        int64_t off = rvaToOffset(rva);
        if (off < 0 || static_cast<size_t>(off) >= size) return false;
        size_t i = static_cast<size_t>(off);
        while (i < size && p[i] != '\0') ++i;
        out.assign(reinterpret_cast<const char*>(p + off), i - off);
        return true;
    };

    // Entry point validation: must live inside an executable section for apps.
    info.hasExecutableEntrySection = true;
    if (info.isExecutable) {
        if (info.entryPointRva == 0) {
            info.hasExecutableEntrySection = false;
        } else {
            int64_t epOff = rvaToOffset(info.entryPointRva);
            if (epOff < 0) {
                info.hasExecutableEntrySection = false;
            } else {
                for (const auto& s : sections) {
                    if (info.entryPointRva >= s.VirtualAddress &&
                        info.entryPointRva < s.VirtualAddress + std::max<uint32_t>(s.VirtualSize, s.SizeOfRawData) &&
                        (s.Characteristics & kImageScnMemExecute)) {
                        info.hasExecutableEntrySection = true;
                        break;
                    }
                }
            }
        }
    }

    if (importDirRva == 0) {
        info.isPe = true;
        // No imports: valid for a stub image.
        return info;
    }

    info.isPe = true;

    int64_t importOff = rvaToOffset(importDirRva);
    if (importOff < 0) {
        info.error = "import directory RVA is not mapped to file data";
        return info;
    }

    const size_t thunkSize = pe32plus ? 8 : 4;
    const uint64_t ordinalFlag = pe32plus ? kImageOrdinalFlag64 : kImageOrdinalFlag32;

    for (size_t idx = 0; idx < kMaxModules; ++idx) {
        size_t descOff = static_cast<size_t>(importOff) + idx * sizeof(ImportDescriptor);
        if (descOff + sizeof(ImportDescriptor) > size) {
            info.error = "import descriptor table extends beyond file boundaries";
            return info;
        }

        ImportDescriptor desc;
        std::memcpy(&desc, p + descOff, sizeof(ImportDescriptor));

        // Terminator entry: everything is zero.
        if (desc.Characteristics == 0 && desc.TimeDateStamp == 0 && desc.ForwarderChain == 0 &&
            desc.Name == 0 && desc.FirstThunk == 0) {
            break;
        }

        ImportedModule mod;
        if (!readCString(desc.Name, mod.dllName) || mod.dllName.empty()) {
            info.error = "import descriptor has an invalid module name";
            return info;
        }

        uint32_t thunkRva = desc.Characteristics ? desc.Characteristics : desc.FirstThunk;
        int64_t thunkOff = rvaToOffset(thunkRva);
        if (thunkOff < 0) {
            info.error = "import thunk table for '" + mod.dllName + "' is not mapped to file data";
            return info;
        }

        for (size_t t = 0; t < kMaxThunks; ++t) {
            size_t thunkPos = static_cast<size_t>(thunkOff) + t * thunkSize;
            if (thunkPos + thunkSize > size) {
                info.error = "import thunk table for '" + mod.dllName + "' extends beyond file boundaries";
                return info;
            }

            uint64_t thunk = 0;
            if (pe32plus) {
                std::memcpy(&thunk, p + thunkPos, 8);
            } else {
                uint32_t thunk32 = 0;
                std::memcpy(&thunk32, p + thunkPos, 4);
                thunk = thunk32;
            }

            if (thunk == 0) break; // End of this module's thunk array.

            ImportedFunction func;
            if (thunk & ordinalFlag) {
                func.byOrdinal = true;
                func.ordinal = thunk & ~ordinalFlag;
            } else {
                int64_t nameOff = rvaToOffset(thunk);
                if (nameOff < 0 || static_cast<size_t>(nameOff) + 2 >= size) {
                    info.error = "import by name entry for '" + mod.dllName + "' is not mapped";
                    return info;
                }
                func.name.assign(reinterpret_cast<const char*>(p + static_cast<size_t>(nameOff) + 2),
                                 strnlen(reinterpret_cast<const char*>(p + static_cast<size_t>(nameOff) + 2),
                                         size - static_cast<size_t>(nameOff) - 2));
            }
            mod.functions.push_back(func);
        }

        info.modules.push_back(mod);
    }

    return info;
}

} // namespace w2x