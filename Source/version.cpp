#include "windows.h"

#include <string.h>
#include <vector>
#include <map>
#include <string>
#include <algorithm>
#include <cstdint>

extern "C" {

namespace {

struct VersionBlock {
    std::vector<uint8_t> data;
    size_t fixedOff = 0;
    size_t transOff = 0;
    std::map<std::u16string, std::pair<size_t, unsigned>> strings;
};

void appendU16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}

void appendU32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

void appendWString(std::vector<uint8_t>& v, const std::u16string& s, bool nul) {
    for (char16_t c : s) appendU16(v, static_cast<uint16_t>(c));
    if (nul) appendU16(v, 0);
}

void pad4(std::vector<uint8_t>& v) {
    while (v.size() & 3) v.push_back(0);
}

void patchU16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    v[off] = static_cast<uint8_t>(x & 0xff);
    v[off + 1] = static_cast<uint8_t>((x >> 8) & 0xff);
}

const VersionBlock& versionBlock() {
    static const VersionBlock block = []() {
        VersionBlock b;
        std::vector<uint8_t>& v = b.data;

        // VS_VERSIONINFO root header
        const size_t rootStart = v.size();
        appendU16(v, 0);   // wLength (patched later)
        appendU16(v, 52);  // wValueLength = sizeof(VS_FIXEDFILEINFO)
        appendU16(v, 0);   // wType
        appendWString(v, u"VS_VERSION_INFO", true);
        pad4(v);

        // VS_FIXEDFILEINFO
        b.fixedOff = v.size();
        appendU32(v, 0xFEEF04BD);  // dwSignature
        appendU32(v, 0x00010000);  // dwStrucVersion
        appendU32(v, 0x00010004);  // dwFileVersionMS = 1.4
        appendU32(v, 0x00000000);  // dwFileVersionLS
        appendU32(v, 0x00010004);  // dwProductVersionMS = 1.4
        appendU32(v, 0x00000000);  // dwProductVersionLS
        appendU32(v, 0x0000003F);  // dwFileFlagsMask
        appendU32(v, 0x00000000);  // dwFileFlags
        appendU32(v, 0x00040004);  // dwFileOS = VOS_NT_WINDOWS32
        appendU32(v, 0x00000001);  // dwFileType = VFT_APP
        appendU32(v, 0x00000000);  // dwFileSubtype
        appendU32(v, 0x00000000);  // dwFileDateMS
        appendU32(v, 0x00000000);  // dwFileDateLS
        pad4(v);

        // StringFileInfo / 040904B0
        const size_t sfiStart = v.size();
        appendU16(v, 0);
        appendU16(v, 0);
        appendU16(v, 1);
        appendWString(v, u"StringFileInfo", true);
        pad4(v);

        const size_t stStart = v.size();
        appendU16(v, 0);
        appendU16(v, 0);
        appendU16(v, 1);
        appendWString(v, u"040904B0", true);
        pad4(v);

        const std::vector<std::pair<const char16_t*, const char16_t*>> entries = {
            {u"CompanyName", u"RustDesk"},
            {u"FileDescription", u"RustDesk"},
            {u"FileVersion", u"1.4.0"},
            {u"InternalName", u"rustdesk"},
            {u"LegalCopyright", u"Copyright (c) RustDesk"},
            {u"OriginalFilename", u"RustDesk.exe"},
            {u"ProductName", u"RustDesk"},
            {u"ProductVersion", u"1.4.0+0"},
        };
        for (const auto& e : entries) {
            std::u16string key(e.first);
            std::u16string value(e.second);
            const size_t eStart = v.size();
            appendU16(v, 0);
            appendU16(v, static_cast<uint16_t>(value.size() + 1));
            appendU16(v, 1);
            appendWString(v, key, true);
            pad4(v);
            b.strings[key] = {v.size(), static_cast<unsigned>(value.size() + 1)};
            appendWString(v, value, true);
            pad4(v);
            patchU16(v, eStart, static_cast<uint16_t>(v.size() - eStart));
        }
        patchU16(v, stStart, static_cast<uint16_t>(v.size() - stStart));
        patchU16(v, sfiStart, static_cast<uint16_t>(v.size() - sfiStart));

        // VarFileInfo / Translation
        const size_t vfiStart = v.size();
        appendU16(v, 0);
        appendU16(v, 0);
        appendU16(v, 1);
        appendWString(v, u"VarFileInfo", true);
        pad4(v);

        const size_t varStart = v.size();
        appendU16(v, 0);
        appendU16(v, 4);
        appendU16(v, 0);
        appendWString(v, u"Translation", true);
        pad4(v);
        b.transOff = v.size();
        appendU16(v, 0x0409);  // language en-US
        appendU16(v, 0x04B0);  // code page Unicode
        pad4(v);
        patchU16(v, varStart, static_cast<uint16_t>(v.size() - varStart));
        patchU16(v, vfiStart, static_cast<uint16_t>(v.size() - vfiStart));

        patchU16(v, rootStart, static_cast<uint16_t>(v.size() - rootStart));
        return b;
    }();
    return block;
}

}  // namespace

int GetFileVersionInfoW(
    const char16_t* lptstrFilename,
    unsigned int    dwHandle,
    unsigned int    dwLen,
    void*           lpData
) {
    (void)lptstrFilename;
    (void)dwHandle;
    if (!lpData || dwLen == 0) return 0;
    const VersionBlock& b = versionBlock();
    size_t n = std::min<size_t>(dwLen, b.data.size());
    memcpy(lpData, b.data.data(), n);
    return 1;
}

unsigned int GetFileVersionInfoSizeW(const char16_t* lptstrFilename, unsigned int* lpdwHandle) {
    (void)lptstrFilename;
    if (lpdwHandle) *lpdwHandle = 0;
    return static_cast<unsigned int>(versionBlock().data.size());
}

int VerQueryValueW(const void* pBlock, const char16_t* lpSubBlock, void** lplpBuffer, unsigned int* puLen) {
    if (lplpBuffer) *lplpBuffer = nullptr;
    if (puLen) *puLen = 0;
    const VersionBlock& b = versionBlock();
    if (!pBlock || !lpSubBlock || !lplpBuffer || !puLen) return 0;

    std::u16string sub(reinterpret_cast<const char16_t*>(lpSubBlock));
    if (sub == u"\\") {
        *lplpBuffer = const_cast<uint8_t*>(b.data.data() + b.fixedOff);
        *puLen = 52;
        return 1;
    }
    if (sub == u"\\VarFileInfo\\Translation") {
        *lplpBuffer = const_cast<uint8_t*>(b.data.data() + b.transOff);
        *puLen = 4;
        return 1;
    }
    const std::u16string prefix = u"\\StringFileInfo\\";
    if (sub.compare(0, prefix.size(), prefix) == 0) {
        std::u16string rest = sub.substr(prefix.size());
        // rest = <8 hex chars>\[Name]
        if (rest.size() > 9 && rest[8] == u'\\') {
            std::u16string table = rest.substr(0, 8);
            std::u16string name = rest.substr(9);
            for (char16_t& c : table) {
                if (c >= u'A' && c <= u'F') c = static_cast<char16_t>(c - u'A' + u'a');
            }
            if (table == u"040904b0") {
                auto it = b.strings.find(name);
                if (it != b.strings.end()) {
                    *lplpBuffer = const_cast<uint8_t*>(b.data.data() + it->second.first);
                    *puLen = it->second.second;
                    return 1;
                }
            }
        }
    }
    return 0;
}

} // extern "C"

extern "C" {

BOOL VerQueryValueA(const void* pBlock, LPCSTR lpSubBlock, void** lplpBuffer, unsigned int* puLen) {
    std::u16string w = QString::fromLocal8Bit(lpSubBlock ? lpSubBlock : "").toStdU16String();
    return VerQueryValueW(pBlock, reinterpret_cast<const char16_t*>(w.c_str()), lplpBuffer, puLen) ? TRUE : FALSE;
}

} // extern "C"
