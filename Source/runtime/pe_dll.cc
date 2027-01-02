#define _GNU_SOURCE
#include "pe_dll.hh"

#include <sys/mman.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <asm/prctl.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <vector>
#include <string>
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <algorithm>

// Native Windows PE/COFF DLL support for Win32toPosix.
//
// A Windows DLL is mapped the way the Windows loader would: headers and
// sections are copied into a private allocation, base relocations fix up
// absolute addresses, the import table is bound against the host libraries and
// finally the code pages are re-protected. On x86-64 there are two small
// hand-written thunks so functions can cross between the Linux (SysV) and the
// Windows (Microsoft x64) calling convention: forward-wrap turns a Win64 export
// into a callable SysV pointer, reverse-wrap turns one of our SysV
// implementations into something a running Win64 function can call.

namespace w2x {

namespace {

constexpr uint32_t kPeSig      = 0x00004550;
constexpr uint16_t kOpt32Magic = 0x010B;
constexpr uint16_t kOpt64Magic = 0x020B;

constexpr uint16_t kImageFileDll = 0x2000;
constexpr uint32_t kDirExport    = 0;
constexpr uint32_t kDirImport    = 1;
constexpr uint32_t kDirReloc     = 5;

constexpr uint64_t kOrdinalFlag32 = 0x80000000ull;
constexpr uint64_t kOrdinalFlag64 = 0x8000000000000000ull;

#pragma pack(push, 1)
struct ImageImportDescriptor {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
};
struct ImageBaseRelocBlock {
    uint32_t PageRVA;
    uint32_t BlockSize;
};
#pragma pack(pop)

uint16_t rd16(const uint8_t* p, size_t len, size_t off) {
    if (off + 2 > len) return 0;
    uint16_t v; std::memcpy(&v, p + off, 2); return v;
}
uint32_t rd32(const uint8_t* p, size_t len, size_t off) {
    if (off + 4 > len) return 0;
    uint32_t v; std::memcpy(&v, p + off, 4); return v;
}
uint64_t rd64(const uint8_t* p, size_t len, size_t off) {
    if (off + 8 > len) return 0;
    uint64_t v; std::memcpy(&v, p + off, 8); return v;
}

uintptr_t pageDown(uintptr_t a) { return a & ~uintptr_t(0xFFF); }
uintptr_t pageUp(uintptr_t a)   { return (a + 0xFFF) & ~uintptr_t(0xFFF); }

//
// x86-64 calling-convention thunks (assembler-verified encodings)
//

// SysV -> Microsoft x64 (used to expose a native DLL's Win64 exports to the
// Linux-compiled host). Target address patched at kSysvToWin64ImmOff.
static const uint8_t kSysvToWin64[] = {
    0x55,                                     // push rbp
    0x48, 0x89, 0xE5,                         // mov rbp, rsp
    0x48, 0x83, 0xEC, 0x60,                   // sub rsp, 0x60
    0x4D, 0x89, 0xCA,                         // mov r10, r9   (save SysV arg6)
    0x4D, 0x89, 0xC3,                         // mov r11, r8   (save SysV arg5)
    0x49, 0x89, 0xC9,                         // mov r9, rcx   (MS arg4 = SysV arg4)
    0x49, 0x89, 0xD0,                         // mov r8, rdx   (MS arg3 = SysV arg3)
    0x48, 0x89, 0xF9,                         // mov rcx, rdi  (MS arg1 = SysV arg1)
    0x48, 0x89, 0xF2,                         // mov rdx, rsi  (MS arg2 = SysV arg2)
    0x48, 0xC7, 0x04, 0x24, 0, 0, 0, 0,       // zero the 32 bytes of shadow space
    0x48, 0xC7, 0x44, 0x24, 0x08, 0, 0, 0, 0,
    0x48, 0xC7, 0x44, 0x24, 0x10, 0, 0, 0, 0,
    0x48, 0xC7, 0x44, 0x24, 0x18, 0, 0, 0, 0,
    0x4C, 0x89, 0x5C, 0x24, 0x20,             // MS arg5 = SysV arg5
    0x4C, 0x89, 0x54, 0x24, 0x28,             // MS arg6 = SysV arg6
    0x48, 0x8B, 0x45, 0x10, 0x48, 0x89, 0x44, 0x24, 0x30,
    0x48, 0x8B, 0x45, 0x18, 0x48, 0x89, 0x44, 0x24, 0x38,
    0x48, 0x8B, 0x45, 0x20, 0x48, 0x89, 0x44, 0x24, 0x40,
    0x48, 0x8B, 0x45, 0x28, 0x48, 0x89, 0x44, 0x24, 0x48,
    0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0,       // mov r11, target
    0x41, 0xFF, 0xD3,                         // call r11
    0x48, 0x89, 0xEC,                         // mov rsp, rbp
    0x5D,                                     // pop rbp
    0xC3,                                     // ret
};
static const size_t kSysvToWin64ImmOff = 0x6D;

// Microsoft x64 -> SysV (used to bind a native DLL's imports to our libraries).
// Target (SysV function) patched at kWin64ToSysvImmOff.
//
// RDI/RSI and XMM6-XMM15 are NON-volatile in the Microsoft x64 ABI: the
// caller (the running Windows image) is allowed to keep values in them across
// our call, so the thunk must preserve them around the SysV call that uses
// them as arguments/scratch registers.
static const uint8_t kWin64ToSysv[] = {
    // Forwards 16 arguments (Windows: 4 register + 12 stack). Frame layout:
    // [rsp+0x00..0x4F] SysV stack args 7..16, [rsp+0x60] saved rdi,
    // [rsp+0x68] saved rsi, [rsp+0x70..0x10F] saved XMM6-XMM15.
    0x55, 0x48, 0x89, 0xE5, 0x48, 0x81, 0xEC, 0x10, 0x01, 0x00, 0x00, 0x48,
    0x89, 0x7C, 0x24, 0x60, 0x48, 0x89, 0x74, 0x24, 0x68, 0xF3, 0x0F, 0x7F,
    0xB4, 0x24, 0x70, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x7F, 0xBC, 0x24, 0x80,
    0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x7F, 0x84, 0x24, 0x90, 0x00, 0x00,
    0x00, 0xF3, 0x44, 0x0F, 0x7F, 0x8C, 0x24, 0xA0, 0x00, 0x00, 0x00, 0xF3,
    0x44, 0x0F, 0x7F, 0x94, 0x24, 0xB0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F,
    0x7F, 0x9C, 0x24, 0xC0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x7F, 0xA4,
    0x24, 0xD0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x7F, 0xAC, 0x24, 0xE0,
    0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x7F, 0xB4, 0x24, 0xF0, 0x00, 0x00,
    0x00, 0xF3, 0x44, 0x0F, 0x7F, 0xBC, 0x24, 0x00, 0x01, 0x00, 0x00, 0x48,
    0x89, 0xCF, 0x48, 0x89, 0xD6, 0x4C, 0x89, 0xC2, 0x4C, 0x89, 0xC9, 0x4C,
    0x8B, 0x45, 0x30, 0x4C, 0x8B, 0x4D, 0x38, 0x48, 0x8B, 0x45, 0x40, 0x48,
    0x89, 0x44, 0x24, 0x00, 0x48, 0x8B, 0x45, 0x48, 0x48, 0x89, 0x44, 0x24,
    0x08, 0x48, 0x8B, 0x45, 0x50, 0x48, 0x89, 0x44, 0x24, 0x10, 0x48, 0x8B,
    0x45, 0x58, 0x48, 0x89, 0x44, 0x24, 0x18, 0x48, 0x8B, 0x45, 0x60, 0x48,
    0x89, 0x44, 0x24, 0x20, 0x48, 0x8B, 0x45, 0x68, 0x48, 0x89, 0x44, 0x24,
    0x28, 0x48, 0x8B, 0x45, 0x70, 0x48, 0x89, 0x44, 0x24, 0x30, 0x48, 0x8B,
    0x45, 0x78, 0x48, 0x89, 0x44, 0x24, 0x38, 0x48, 0x8B, 0x85, 0x80, 0x00,
    0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x40, 0x48, 0x8B, 0x85, 0x88, 0x00,
    0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x48, 0x49, 0xBB, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xD3, 0x48, 0x8B, 0x7C, 0x24,
    0x60, 0x48, 0x8B, 0x74, 0x24, 0x68, 0xF3, 0x0F, 0x6F, 0xB4, 0x24, 0x70,
    0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0xBC, 0x24, 0x80, 0x00, 0x00, 0x00,
    0xF3, 0x44, 0x0F, 0x6F, 0x84, 0x24, 0x90, 0x00, 0x00, 0x00, 0xF3, 0x44,
    0x0F, 0x6F, 0x8C, 0x24, 0xA0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x6F,
    0x94, 0x24, 0xB0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x6F, 0x9C, 0x24,
    0xC0, 0x00, 0x00, 0x00, 0xF3, 0x44, 0x0F, 0x6F, 0xA4, 0x24, 0xD0, 0x00,
    0x00, 0x00, 0xF3, 0x44, 0x0F, 0x6F, 0xAC, 0x24, 0xE0, 0x00, 0x00, 0x00,
    0xF3, 0x44, 0x0F, 0x6F, 0xB4, 0x24, 0xF0, 0x00, 0x00, 0x00, 0xF3, 0x44,
    0x0F, 0x6F, 0xBC, 0x24, 0x00, 0x01, 0x00, 0x00, 0x48, 0x89, 0xEC, 0x5D,
    0xC3,
};
static const size_t kWin64ToSysvImmOff = 0xED;

std::mutex g_thunkMutex;
std::unordered_map<void*, void*> g_sysvToWin64;  // raw Win64 addr -> SysV stub
std::unordered_map<void*, void*> g_win64ToSysv;  // SysV fn        -> Win64 stub
std::vector<std::pair<uintptr_t, uintptr_t>> g_win64ToSysvRanges;

void* makeThunk(void* target, const uint8_t* tmpl, size_t len, size_t immOff, bool trackWin64ToSysv) {
    const size_t page = 4096;
    uint8_t* code = static_cast<uint8_t*>(
        mmap(nullptr, page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (code == MAP_FAILED) return nullptr;

    std::memcpy(code, tmpl, len);
    std::memcpy(code + immOff, &target, sizeof(target));

    if (mprotect(code, page, PROT_READ | PROT_EXEC) != 0) {
        munmap(code, page);
        return nullptr;
    }
    if (trackWin64ToSysv) {
        uintptr_t base = reinterpret_cast<uintptr_t>(code);
        g_win64ToSysvRanges.emplace_back(base, base + len);
    }
    return code;
}

void* sysvCallableFromWin64(void* win64Function, std::string& error) {
    std::lock_guard<std::mutex> lock(g_thunkMutex);
    void*& slot = g_sysvToWin64[win64Function];
    if (!slot) {
        slot = makeThunk(win64Function, kSysvToWin64, sizeof(kSysvToWin64),
                         kSysvToWin64ImmOff, false);
        if (!slot) error = "cannot build SysV->Win64 thunk (x86-64 required)";
    }
    return slot;
}

void* win64CallableFromSysv(void* sysvFunction) {
    std::lock_guard<std::mutex> lock(g_thunkMutex);
    void*& slot = g_win64ToSysv[sysvFunction];
    if (!slot) {
        slot = makeThunk(sysvFunction, kWin64ToSysv, sizeof(kWin64ToSysv),
                         kWin64ToSysvImmOff, true);
    }
    return slot;
}

} // namespace (thunk helpers)
//@@MID@@
struct PeDll {
    std::string imageName;
    std::string lastError;

    bool pe32Plus = false;
    bool isDll = false;
    uint64_t preferredBase = 0;
    uint64_t entryRva = 0;

    uint8_t* loadBase = nullptr;
    size_t   loadSize = 0;

    struct Section {
        uint32_t vaddr;
        uint32_t vsize;
        uint32_t rawSize;
        uint32_t rawPtr;
        uint32_t chars;
    };
    std::vector<Section> sections;

    std::vector<uint64_t> functionsRva;          // entry RVAs by ordinal index
    std::vector<std::string> exportNames;
    std::vector<uint16_t> exportOrdinals;
    uint32_t exportBase = 0;
    uint32_t exportDirRva = 0;
    uint32_t exportDirSize = 0;

    PeImportResolver resolver = nullptr;
    void* resolverUserData = nullptr;

    // Thread-local storage directory (index 9) contents, for the TEB setup.
    bool hasTls = false;
    uint8_t* tlsTemplate = nullptr;   // host address of the TLS template bytes
    size_t   tlsTemplateSize = 0;
    size_t   tlsZeroFill = 0;
    uint32_t* tlsIndexSlot = nullptr; // host address of the module's TLS index
    size_t   tlsIndex = 0;            // index assigned by the loader
    std::vector<void*> tlsCallbacks;  // host addresses of TLS callbacks
};

namespace {

constexpr uint32_t kScnMemExecute = 0x20000000;
constexpr uint32_t kScnMemWrite   = 0x80000000;

// Every TLS-bearing PE image loaded into the process, in module order. The
// TEB installer allocates one fresh TLS block per thread for each of these.
struct TlsModule {
    uint8_t* templ = nullptr;
    size_t   templSize = 0;
    size_t   zeroFill = 0;
    uint32_t index = 0;
};
std::mutex g_tlsLock;
std::vector<TlsModule> g_tlsModules;

uint8_t* rvaPtr(PeDll* dll, uint64_t rva) {
    if (!dll->loadBase || rva >= dll->loadSize) return nullptr;
    return dll->loadBase + rva;
}

uint32_t rdM(PeDll* dll, uint64_t rva) {
    uint8_t* p = rvaPtr(dll, rva);
    if (!p) return 0;
    uint32_t v; std::memcpy(&v, p, 4); return v;
}
uint16_t rdM16(PeDll* dll, uint64_t rva) {
    uint8_t* p = rvaPtr(dll, rva);
    if (!p) return 0;
    uint16_t v; std::memcpy(&v, p, 2); return v;
}

bool loadImage(PeDll* dll, const uint8_t* p, size_t size) {
    // --- DOS + PE headers -------------------------------------------------
    if (size < 0x40 || p[0] != 'M' || p[1] != 'Z') {
        dll->lastError = "not a PE image (missing MZ signature)";
        return false;
    }
    uint32_t peOff = rd32(p, size, 0x3C);
    if (peOff + 24 > size || rd32(p, size, peOff) != kPeSig) {
        dll->lastError = "invalid PE signature";
        return false;
    }
    size_t coff = peOff + 4;
    uint16_t numSections = rd16(p, size, coff + 2);
    uint16_t optSize     = rd16(p, size, coff + 16);
    uint16_t characteristics = rd16(p, size, coff + 18);
    dll->isDll = (characteristics & kImageFileDll) != 0;

    size_t opt = coff + 20;
    uint16_t magic = rd16(p, size, opt);
    if (magic == kOpt64Magic) {
        dll->pe32Plus = true;
    } else if (magic == kOpt32Magic) {
        dll->lastError = "32-bit (PE32) native DLLs are not supported on x86-64 Linux";
        return false;
    } else {
        dll->lastError = "unsupported optional header magic";
        return false;
    }

    dll->entryRva = rd32(p, size, opt + 16);
    dll->preferredBase = dll->pe32Plus ? rd64(p, size, opt + 24)
                                       : rd32(p, size, opt + 28);
    uint32_t sizeOfHeaders = rd32(p, size, opt + 60);
    uint32_t sizeOfImage   = rd32(p, size, opt + 56);

    // --- section table -----------------------------------------------------
    size_t sectTable = opt + optSize;
    if (sectTable + (size_t)numSections * 40 > size) {
        dll->lastError = "section table extends beyond file boundaries";
        return false;
    }
    uint64_t imageEnd = 0;
    for (uint16_t i = 0; i < numSections; ++i) {
        size_t off = sectTable + i * 40;
        PeDll::Section s;
        s.vaddr   = rd32(p, size, off + 12);
        s.vsize   = rd32(p, size, off + 8);
        s.rawSize = rd32(p, size, off + 16);
        s.rawPtr  = rd32(p, size, off + 20);
        s.chars   = rd32(p, size, off + 36);

        uint64_t span = std::max<uint32_t>(s.vsize, s.rawSize);
        imageEnd = std::max<uint64_t>(imageEnd, (uint64_t)s.vaddr + span);
        dll->sections.push_back(s);
    }

    size_t imageBytes = sizeOfImage ? sizeOfImage : (size_t)imageEnd;
    if (imageBytes < 0x1000) imageBytes = 0x1000;

    // --- map the image and copy headers + sections -------------------------
    dll->loadSize = pageUp(imageBytes);
    void* addr = mmap(nullptr, dll->loadSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED) {
        dll->lastError = "mmap failed while mapping the image";
        return false;
    }
    dll->loadBase = static_cast<uint8_t*>(addr);
    std::memset(dll->loadBase, 0, dll->loadSize);

    size_t hdr = std::min<size_t>(sizeOfHeaders, size);
    if (hdr > dll->loadSize) hdr = dll->loadSize;
    std::memcpy(dll->loadBase, p, hdr);

    for (const auto& s : dll->sections) {
        if ((uint64_t)s.vaddr >= dll->loadSize) continue;
        size_t copy = std::min<size_t>(s.rawSize, dll->loadSize - s.vaddr);
        size_t src  = std::min<size_t>(s.rawPtr, size);
        std::memcpy(dll->loadBase + s.vaddr, p + src, copy);
    }

    // --- base relocations (directory #5) ----------------------------------
    size_t dirBase = dll->pe32Plus ? opt + 112 : opt + 96;
    uint32_t relocRva  = rd32(p, size, dirBase + kDirReloc * 8);
    uint32_t relocSize = rd32(p, size, dirBase + kDirReloc * 8 + 4);
    uint64_t delta = (uint64_t)(uintptr_t)dll->loadBase - dll->preferredBase;

    if (relocRva && relocSize) {
        const uint8_t* reloc = rvaPtr(dll, relocRva);
        if (reloc) {
            size_t consumed = 0;
            while (consumed + sizeof(ImageBaseRelocBlock) <= relocSize) {
                ImageBaseRelocBlock blk;
                std::memcpy(&blk, reloc + consumed, sizeof(blk));
                if (blk.BlockSize < 8) break;
                const uint16_t* entries =
                    reinterpret_cast<const uint16_t*>(reloc + consumed + 8);
                uint32_t count = (blk.BlockSize - 8) / 2;
                for (uint32_t i = 0; i < count; ++i) {
                    uint16_t ent = entries[i];
                    uint16_t type = (uint16_t)(ent >> 12);
                    uint16_t off  = ent & 0x0FFF;
                    uint8_t* at = rvaPtr(dll, (uint64_t)blk.PageRVA + off);
                    if (!at) continue;
                    if (type == 3) {          // IMAGE_REL_BASED_HIGHLOW
                        uint32_t v; std::memcpy(&v, at, 4);
                        v += (uint32_t)delta;
                        std::memcpy(at, &v, 4);
                    } else if (type == 10) {  // IMAGE_REL_BASED_DIR64
                        uint64_t v; std::memcpy(&v, at, 8);
                        v += delta;
                        std::memcpy(at, &v, 8);
                    }
                }
                consumed += blk.BlockSize;
            }
        }
    }

    // --- imports (directory #1) -------------------------------------------
    uint32_t impRva = rd32(p, size, dirBase + kDirImport * 8);
    if (impRva) {
        size_t thunkBytes = dll->pe32Plus ? 8 : 4;
        uint64_t ordFlag = dll->pe32Plus ? kOrdinalFlag64 : kOrdinalFlag32;
        uint8_t* descBase = rvaPtr(dll, impRva);
        if (descBase) {
            for (int idx = 0; idx < 1024; ++idx) {
                ImageImportDescriptor d;
                std::memcpy(&d, descBase + idx * sizeof(ImageImportDescriptor),
                            sizeof(ImageImportDescriptor));
                if (!d.OriginalFirstThunk && !d.Name && !d.FirstThunk) break;

                char* namePtr = reinterpret_cast<char*>(rvaPtr(dll, d.Name));
                if (!namePtr) continue;
                std::string dllName = namePtr;

                uint32_t intRva = d.OriginalFirstThunk ? d.OriginalFirstThunk
                                                       : d.FirstThunk;
                uint8_t* iatBase = rvaPtr(dll, d.FirstThunk);
                uint8_t* intBase = rvaPtr(dll, intRva);
                if (!iatBase || !intBase) continue;

                for (int t = 0; t < 10000; ++t) {
                    uint64_t thunk = 0;
                    if (dll->pe32Plus) {
                        std::memcpy(&thunk, intBase + t * 8, 8);
                    } else {
                        uint32_t v;
                        std::memcpy(&v, intBase + t * 4, 4);
                        thunk = v;
                    }
                    if (thunk == 0) break;

                    void* resolved = nullptr;
                    const char* fname = "";
                    if (thunk & ordFlag) {
                        if (dll->resolver) {
                            resolved = dll->resolver(dllName, true,
                                thunk & ~ordFlag, "", dll->resolverUserData);
                        }
                    } else {
                        fname = reinterpret_cast<const char*>(rvaPtr(dll, thunk + 2));
                        if (fname && dll->resolver) {
                            resolved = dll->resolver(dllName, false, 0, fname,
                                                     dll->resolverUserData);
                        }
                    }

                    uint8_t* slot = iatBase + t * thunkBytes;
                    uintptr_t oldVal = 0;
                    if (getenv("W2X_DEBUG_BIND")) {
                        if (dll->pe32Plus)
                            std::memcpy(&oldVal, slot, 8);
                        else {
                            uint32_t v; std::memcpy(&v, slot, 4); oldVal = v;
                        }
                    }
                    if (dll->pe32Plus) {
                        uint64_t v = (uint64_t)(uintptr_t)resolved;
                        std::memcpy(slot, &v, 8);
                    } else {
                        uint32_t v = (uint32_t)(uintptr_t)resolved;
                        std::memcpy(slot, &v, 4);
                    }
                    if (getenv("W2X_DEBUG_BIND")) {
                        uintptr_t newVal = 0;
                        if (dll->pe32Plus) {
                            std::memcpy(&newVal, slot, 8);
                        } else {
                            uint32_t v; std::memcpy(&v, slot, 4); newVal = v;
                        }
                        std::fprintf(stderr,
                                     "[bind] %s : %s -> resolved=%p slot=%p %#llx -> %#llx\n",
                                     dllName.c_str(), fname ? fname : "?",
                                     (void*)resolved, (void*)slot,
                                     (unsigned long long)oldVal,
                                     (unsigned long long)newVal);
                    }
                }
            }
        }
    }
// --- exports (directory #0) -------------------------------------------
    {
        uint32_t expRva  = rd32(p, size, dirBase + kDirExport * 8);
        uint32_t expSize = rd32(p, size, dirBase + kDirExport * 8 + 4);
        dll->exportDirRva = expRva;
        dll->exportDirSize = expSize;
        if (expRva && expSize) {
            uint8_t* ex = rvaPtr(dll, expRva);
            if (ex) {
                dll->exportBase = rdM(dll, expRva + 16);   // Base
                uint32_t nFns   = rdM(dll, expRva + 20);   // NumberOfFunctions
                uint32_t nNames = rdM(dll, expRva + 24);   // NumberOfNames
                uint32_t fnRva  = rdM(dll, expRva + 28);   // AddressOfFunctions
                uint32_t nameRva= rdM(dll, expRva + 32);   // AddressOfNames
                uint32_t ordRva = rdM(dll, expRva + 36);   // AddressOfNameOrdinals

                dll->functionsRva.assign(nFns, 0);
                for (uint32_t i = 0; i < nFns; ++i) {
                    dll->functionsRva[i] = rdM(dll, (uint64_t)fnRva + i * 4);
                }
                for (uint32_t i = 0; i < nNames; ++i) {
                    uint32_t nameOff = rdM(dll, (uint64_t)nameRva + i * 4);
                    char* namePtr =
                        reinterpret_cast<char*>(rvaPtr(dll, nameOff));
                    if (!namePtr) continue;
                    dll->exportNames.emplace_back(namePtr);
                    dll->exportOrdinals.push_back(
                        rdM16(dll, (uint64_t)ordRva + i * 2));
                }
            }
        }
    }

    // --- TLS directory (index 9) -------------------------------------------
    {
        uint32_t tlsRva  = rd32(p, size, dirBase + 9 * 8);
        uint32_t tlsSize = rd32(p, size, dirBase + 9 * 8 + 4);
        if (tlsRva && tlsSize) {
            uint8_t* tls = rvaPtr(dll, tlsRva);
            if (tls) {
                auto vaToPtr = [&](uint64_t va) -> uint8_t* {
                    if (!va) return nullptr;
                    // Base relocations already ran, so the directory's absolute
                    // pointers may hold the mapped address instead of the
                    // preferred image base. Accept both forms.
                    uintptr_t base = reinterpret_cast<uintptr_t>(dll->loadBase);
                    if (va >= base && va < base + dll->loadSize)
                        return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(va));
                    if (va < dll->preferredBase) return nullptr;
                    return rvaPtr(dll, va - dll->preferredBase);
                };
                uint64_t startVA;
                uint64_t endVA;
                uint64_t indexVA;
                uint64_t cbkVA;
                std::memcpy(&startVA, tls + 0, 8);
                std::memcpy(&endVA,   tls + 8, 8);
                std::memcpy(&indexVA, tls + 16, 8);
                std::memcpy(&cbkVA,   tls + 24, 8);
                uint32_t zeroFill = 0;
                std::memcpy(&zeroFill, tls + 32, 4);

                uint8_t* startP = vaToPtr(startVA);
                uint8_t* endP   = vaToPtr(endVA);
                dll->hasTls = true;
                dll->tlsTemplate = startP;
                dll->tlsTemplateSize = (endP && startP && endP > startP)
                                             ? (size_t)(endP - startP) : 0;
                dll->tlsZeroFill = zeroFill;
                dll->tlsIndexSlot = reinterpret_cast<uint32_t*>(vaToPtr(indexVA));

                if (cbkVA) {
                    uint64_t* cbk = reinterpret_cast<uint64_t*>(vaToPtr(cbkVA));
                    while (cbk && *cbk) {
                        uint8_t* fn = vaToPtr(*cbk);
                        if (fn) dll->tlsCallbacks.push_back(fn);
                        ++cbk;
                    }
                }

                // Assign this module the next TLS index and publish the raw
                // template to the process-wide registry used by the TEB setup.
                {
                    std::lock_guard<std::mutex> lock(g_tlsLock);
                    size_t index = 0;
                    for (const auto& m : g_tlsModules) {
                        index = std::max(index, (size_t)m.index + 1);
                    }
                    dll->tlsIndex = index;
                    if (dll->tlsIndexSlot) *dll->tlsIndexSlot = (uint32_t)index;
                    TlsModule tm;
                    tm.templ     = dll->tlsTemplate;
                    tm.templSize = dll->tlsTemplateSize;
                    tm.zeroFill  = dll->tlsZeroFill;
                    tm.index     = (uint32_t)index;
                    g_tlsModules.push_back(std::move(tm));
                }
            }
        }
    }

    // --- restore section permissions ---------------------------------------
    for (const auto& s : dll->sections) {
        uintptr_t start = (uintptr_t)(uintptr_t)dll->loadBase + s.vaddr;
        uint64_t span = std::max<uint32_t>(s.vsize, s.rawSize);
        uintptr_t lo = pageDown(start);
        uintptr_t hi = pageUp(start + span);
        uintptr_t top = (uintptr_t)dll->loadBase + dll->loadSize;
        if (hi > top) hi = top;
        if (hi <= lo) continue;

        int prot = PROT_READ;
        if (s.chars & kScnMemExecute) prot |= PROT_EXEC;
        if (s.chars & kScnMemWrite)   prot |= PROT_WRITE;
        mprotect((void*)lo, hi - lo, prot);
    }

    return true;
}

void freeImage(PeDll* dll) {
    if (dll->loadBase) {
        munmap(dll->loadBase, dll->loadSize);
        dll->loadBase = nullptr;
    }
}

// Global registry of loaded native modules (keyed by base address/HMODULE).
std::mutex g_registryMutex;
std::unordered_map<void*, PeDll*> g_registry;
std::atomic<PeForwardResolver> g_forwardResolver{nullptr};

void* resolveExportRva(PeDll* dll, uint64_t rva) {
    if (!dll || !rva) return nullptr;
    if (dll->exportDirRva && dll->exportDirSize &&
        rva >= dll->exportDirRva && rva < dll->exportDirRva + dll->exportDirSize) {
        const char* fwd = reinterpret_cast<const char*>(rvaPtr(dll, rva));
        PeForwardResolver fn = g_forwardResolver.load(std::memory_order_acquire);
        if (!fwd || !fn) return nullptr;
        const char* dot = std::strchr(fwd, '.');
        if (!dot) return nullptr;
        std::string targetDll(fwd, static_cast<size_t>(dot - fwd));
        targetDll += ".dll";
        const char* sym = dot + 1;
        if (sym[0] == '#') {
            uint64_t ord = std::strtoull(sym + 1, nullptr, 10);
            return fn(targetDll.c_str(), true, ord, "");
        }
        return fn(targetDll.c_str(), false, 0, sym);
    }
    return rvaPtr(dll, rva);
}

constexpr size_t kMaxTlsSlots = 256;
thread_local uint8_t** t_tlsArray = nullptr;

} // namespace

extern "C" {

PeDll* peDllLoad(const uint8_t* bytes, size_t size, const char* imageName,
                 PeImportResolver resolver, void* resolverUserData,
                 std::string& error) {
    if (!bytes || size < 2) {
        error = "empty image data";
        return nullptr;
    }

    PeDll* dll = new PeDll();
    dll->imageName = imageName ? imageName : "";
    dll->resolver = resolver;
    dll->resolverUserData = resolverUserData;

    if (!loadImage(dll, bytes, size)) {
        error = dll->lastError.empty() ? "failed to load PE image"
                                       : dll->lastError;
        freeImage(dll);
        delete dll;
        return nullptr;
    }

    if (dll->isDll) peDllRegister(dll);
    return dll;
}

void* peDllBase(PeDll* dll) {
    return dll ? static_cast<void*>(dll->loadBase) : nullptr;
}

void* peDllEntryPoint(PeDll* dll) {
    if (!dll || !dll->loadBase || dll->entryRva == 0) return nullptr;
    return rvaPtr(dll, dll->entryRva);
}

const std::string& peDllName(PeDll* dll) {
    static const std::string kEmpty;
    return dll ? dll->imageName : kEmpty;
}

size_t peDllExportCount(PeDll* dll) {
    return dll ? dll->exportNames.size() : 0;
}

void* peDllGetProcAddress(PeDll* dll, const char* name) {
    if (!dll || !name) return nullptr;
    for (size_t i = 0; i < dll->exportNames.size(); ++i) {
        if (dll->exportNames[i] == name) {
            uint16_t ord = dll->exportOrdinals[i];
            if (ord < dll->functionsRva.size()) {
                return resolveExportRva(dll, dll->functionsRva[ord]);
            }
        }
    }
    return nullptr;
}

void* peDllGetOrdinalProc(PeDll* dll, uint64_t ordinal) {
    if (!dll || ordinal < dll->exportBase) return nullptr;
    size_t idx = ordinal - dll->exportBase;
    if (idx >= dll->functionsRva.size()) return nullptr;
    return resolveExportRva(dll, dll->functionsRva[idx]);
}

void* peDllWrapWin64Function(void* win64Function, std::string& error) {
    return sysvCallableFromWin64(win64Function, error);
}

void* peDllWrapSysvForWindows(void* sysvFunction) {
    if (!sysvFunction) return nullptr;
    return win64CallableFromSysv(sysvFunction);
}

void* peDllCallableAddress(void* nativeAddress) {
    if (!nativeAddress) return nullptr;
    // Only addresses that really lie inside a mapped PE image use the
    // Microsoft x64 ABI.  Ported .so symbols and already-created thunks are
    // SysV-callable as-is and must not be wrapped a second time.
    if (!peDllIsNativeAddress(nativeAddress)) return nativeAddress;
    std::string err;
    void* callable = sysvCallableFromWin64(nativeAddress, err);
    return callable ? callable : nativeAddress;
}

// Base address of the main executable image (0 until the loader sets it).
static std::atomic<uintptr_t> g_exeBase{0};

uintptr_t peDllGetExeBase(void) {
    return g_exeBase.load(std::memory_order_relaxed);
}

void peDllSetExeBase(uintptr_t base) {
    g_exeBase.store(base, std::memory_order_relaxed);
}

void peDllSyncTebTls(void) {
    if (!t_tlsArray) {
        peDllInstallTeb();
        return;
    }
    std::vector<TlsModule> mods;
    {
        std::lock_guard<std::mutex> lock(g_tlsLock);
        mods = g_tlsModules;
    }
    for (const auto& m : mods) {
        if (m.index >= kMaxTlsSlots) continue;
        if (!t_tlsArray[m.index]) {
            size_t bytes = m.templSize + m.zeroFill;
            if (bytes == 0) bytes = 1;
            uint8_t* block = static_cast<uint8_t*>(::calloc(1, bytes));
            if (m.templSize && m.templ) {
                std::memcpy(block, m.templ, m.templSize);
            }
            t_tlsArray[m.index] = block;
        }
    }
}

void* peDllInstallTeb(void) {
    thread_local void* teb = nullptr;
    if (teb) {
        peDllSyncTebTls();
        return teb;
    }

    // Snapshot every TLS-bearing module currently in the process.
    std::vector<TlsModule> mods;
    {
        std::lock_guard<std::mutex> lock(g_tlsLock);
        mods = g_tlsModules;
    }

    // Pre-allocate enough TLS directory slots so DLLs loaded later via
    // LoadLibraryExW can populate their slot without reallocating the array.
    uint8_t** arraySlot = static_cast<uint8_t**>(::calloc(kMaxTlsSlots, sizeof(void*)));
    t_tlsArray = arraySlot;
    for (const auto& m : mods) {
        if (m.index >= kMaxTlsSlots) continue;
        size_t bytes = m.templSize + m.zeroFill;
        if (bytes == 0) bytes = 1;
        uint8_t* block = static_cast<uint8_t*>(::calloc(1, bytes));
        if (m.templSize && m.templ) {
            std::memcpy(block, m.templ, m.templSize);
        }
        arraySlot[m.index] = block;
    }

    // Minimal x64 TEB (2 pages) and PEB (1 page).
    void* tebMem = mmap(nullptr, 0x2000, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void* pebMem = mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tebMem == MAP_FAILED || pebMem == MAP_FAILED) {
        if (tebMem != MAP_FAILED) munmap(tebMem, 0x2000);
        if (pebMem != MAP_FAILED) munmap(pebMem, 0x1000);
        return nullptr;
    }
    std::memset(tebMem, 0, 0x2000);
    std::memset(pebMem, 0, 0x1000);

    // Query this thread's real stack bounds (Linux pthread) so Windows code
    // that reads the TEB's StackBase/StackLimit (e.g. Dart's
    // GetCurrentThreadStackLimits) sees correct values.
    void* stackBase = tebMem;
    void* stackLimit = nullptr;
    {
        pthread_attr_t attr;
        if (pthread_getattr_np(pthread_self(), &attr) == 0) {
            void* base; size_t size;
            if (pthread_attr_getstack(&attr, &base, &size) == 0) {
                stackLimit = base;
                stackBase = static_cast<uint8_t*>(base) + size;
                fflush(stderr);
            }
            pthread_attr_destroy(&attr);
        }
    }
    if (!stackLimit) {
        stackBase = tebMem;
        stackLimit = nullptr;
    }
    fflush(stderr);

    uint8_t* T = static_cast<uint8_t*>(tebMem);
    unsigned long long huge = 0x7fffffffffffULL;
    std::memcpy(T + 0x08, &huge, 8);                 // StackBase = huge
    std::memcpy(T + 0x10, &stackLimit, 8);            // StackLimit
    std::memcpy(T + 0x30, &tebMem, 8);              // Self
    std::memcpy(T + 0x58, &arraySlot, 8);           // ThreadLocalStoragePointer
    std::memcpy(T + 0x60, &pebMem, 8);              // PEB
    // PEB fields
    uint8_t* P = static_cast<uint8_t*>(pebMem);
    uint8_t beingDebugged = 0;                      // BeingDebugged (offset 2)
    std::memcpy(P + 0x02, &beingDebugged, 1);
    uintptr_t imageBase = g_exeBase.load(std::memory_order_relaxed);
    std::memcpy(P + 0x10, &imageBase, 8);           // ImageBaseAddress
    // ProcessParameters (PEB+0x20) points into the zeroed PEB page.
    uintptr_t paramsPtr = reinterpret_cast<uintptr_t>(P + 0x100);
    std::memcpy(P + 0x20, &paramsPtr, 8);

    ::syscall(SYS_arch_prctl, ARCH_SET_GS, tebMem);
    void* gs = nullptr;
    ::syscall(SYS_arch_prctl, ARCH_GET_GS, &gs);
    unsigned long long sb = 0, sl = 0;
    memcpy(&sb, (char*)tebMem+8, 8);
    memcpy(&sl, (char*)tebMem+0x10, 8);
    fflush(stderr);

    teb = tebMem;
    return teb;
}

size_t peDllRunTlsCallbacks(PeDll* dll) {
    if (!dll || dll->tlsCallbacks.empty()) return 0;
    void* base = static_cast<void*>(dll->loadBase);
    size_t ran = 0;
    for (void* raw : dll->tlsCallbacks) {
        std::string err;
        typedef int (*TlsCb)(void*, unsigned int, void*);
        TlsCb fn = (TlsCb)sysvCallableFromWin64(raw, err);
        if (fn) {
            fn(base, 1 /* DLL_PROCESS_ATTACH */, nullptr);
            ++ran;
        }
    }
    return ran;
}

void peDllRegister(PeDll* dll) {
    if (!dll) return;
    std::lock_guard<std::mutex> lock(g_registryMutex);
    g_registry[dll->loadBase] = dll;
}

PeDll* peDllByHandle(void* hModule) {
    if (!hModule) return nullptr;
    std::lock_guard<std::mutex> lock(g_registryMutex);
    auto it = g_registry.find(hModule);
    return it != g_registry.end() ? it->second : nullptr;
}

bool peDllIsNativeModule(void* hModule) {
    return peDllByHandle(hModule) != nullptr;
}

bool peDllIsNativeAddress(const void* addr) {
    if (!addr) return false;
    uintptr_t a = reinterpret_cast<uintptr_t>(addr);
    std::lock_guard<std::mutex> lock(g_registryMutex);
    for (const auto& kv : g_registry) {
        PeDll* dll = kv.second;
        uintptr_t base = reinterpret_cast<uintptr_t>(kv.first);
        if (dll && a >= base && a < base + dll->loadSize) return true;
    }
    return false;
}

void* peDllByAddress(const void* addr) {
    if (!addr) return nullptr;
    uintptr_t a = reinterpret_cast<uintptr_t>(addr);
    std::lock_guard<std::mutex> lock(g_registryMutex);
    for (const auto& kv : g_registry) {
        PeDll* dll = kv.second;
        uintptr_t base = reinterpret_cast<uintptr_t>(kv.first);
        if (dll && a >= base && a < base + dll->loadSize) return kv.first;
    }
    return nullptr;
}

PeDll* peDllFindByName(const char* name) {
    if (!name || !name[0]) return nullptr;
    auto baseLower = [](const char* s) -> std::string {
        const char* p = s;
        for (const char* q = s; *q; ++q) {
            if (*q == '/' || *q == '\\') p = q + 1;
        }
        std::string out;
        for (; *p; ++p) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(*p))));
        return out;
    };
    std::string target = baseLower(name);
    std::string targetWithDll = (target.size() >= 4 && target.compare(target.size() - 4, 4, ".dll") == 0)
                                    ? target : (target + ".dll");
    std::lock_guard<std::mutex> lock(g_registryMutex);
    for (const auto& kv : g_registry) {
        PeDll* dll = kv.second;
        if (!dll || !dll->isDll) continue;
        std::string cand = baseLower(dll->imageName.c_str());
        if (cand == target || cand == targetWithDll) return dll;
    }
    return nullptr;
}

void peDllSetForwardResolver(PeForwardResolver resolver) {
    g_forwardResolver.store(resolver, std::memory_order_release);
}

bool peDllIsWin64ToSysvThunk(const void* addr) {
    if (!addr) return false;
    uintptr_t a = reinterpret_cast<uintptr_t>(addr);
    std::lock_guard<std::mutex> lock(g_thunkMutex);
    for (const auto& r : g_win64ToSysvRanges) {
        if (a >= r.first && a < r.second) return true;
    }
    return false;
}

} // extern "C"

} // namespace w2x