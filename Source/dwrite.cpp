// DWRITE.dll port: DirectWrite font system backed by real Linux fonts.
//
// Flutter's Windows embedder uses Skia's DirectWrite font manager, which
// enumerates system font families and pulls glyph outlines, metrics and raw
// font tables through IDWriteFontCollection / IDWriteFont / IDWriteFontFace.
// This implementation discovers the system TrueType/OpenType fonts with
// FreeType and serves real font data (glyph outlines, cmap, tables, metrics).

#include "windows.h"
#include "runtime/pe_dll.hh"

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_OUTLINE_H
#include FT_TRUETYPE_TABLES_H

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <cmath>
#include <climits>
#include <string>
#include <vector>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <algorithm>
#include <filesystem>
#include <system_error>

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

#define W2X_MS __attribute__((ms_abi))

// ---------------------------------------------------------------------------
// Windows ABI structs / GUIDs
// ---------------------------------------------------------------------------

static const GUID IID_IUnknown            = {0x00000000, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID IID_IDWriteFactory      = {0xb859ee5a, 0xd838, 0x4b5b, {0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID IID_IDWriteFactory2     = {0x0439fc60, 0xca44, 0x4994, {0x8d,0xee,0x3a,0x9a,0xf7,0xb7,0x32,0xec}};
static const GUID IID_IDWriteFontCollection = {0xa84cee02, 0x3eea, 0x4eee, {0xa8,0x27,0x87,0xc1,0xa0,0x2a,0x0f,0xcc}};
static const GUID IID_IDWriteFontFamily   = {0xda20d8ef, 0x812a, 0x4c43, {0x98,0x02,0x62,0xec,0x4a,0xbd,0x7a,0xdd}};
static const GUID IID_IDWriteFontList     = {0x1a0d8438, 0x1d97, 0x4ec1, {0xae,0xf9,0xa2,0xfb,0x86,0xed,0x6a,0xcb}};
static const GUID IID_IDWriteFont         = {0xacd16696, 0x8c14, 0x4f5d, {0x87,0x7e,0xfe,0x3f,0xc1,0xd3,0x27,0x37}};
static const GUID IID_IDWriteFontFace     = {0x5f49804d, 0x7024, 0x4d43, {0xbf,0xa9,0xd2,0x59,0x84,0xf5,0x38,0x49}};
static const GUID IID_IDWriteFontFile     = {0x739d886a, 0xcef5, 0x47dc, {0x87,0x69,0x1a,0x8b,0x41,0xbe,0xbb,0xb0}};
static const GUID IID_IDWriteFontFileLoader = {0x727cad4e, 0xd6af, 0x4c9e, {0x8a,0x08,0xd6,0x95,0xb1,0x1c,0xaa,0x49}};
static const GUID IID_IDWriteFontFileStream = {0x6d4865fe, 0x0ab8, 0x4d91, {0x8f,0x62,0x5d,0xd6,0xbe,0x34,0xa3,0xe0}};
static const GUID IID_IDWriteLocalizedStrings = {0x08256209, 0x099a, 0x4b34, {0xb8,0x6d,0xc2,0x2b,0x11,0x0e,0x77,0x71}};
static const GUID IID_IDWriteFontFallback = {0xefa008f9, 0xf7a1, 0x48bf, {0xb0,0x5c,0xf2,0x24,0x71,0x3c,0xc0,0xff}};

static bool IsEqualGUID(const GUID* a, const GUID* b) {
    return a && b && std::memcmp(a, b, sizeof(GUID)) == 0;
}

// Registered custom font loaders (per DirectWrite contract). The font file
// loaders loaded by Skia are tracked so Register/Unregister are real state.
static std::vector<void*> g_regCollectionLoaders;
static std::vector<void*> g_regFileLoaders;

struct DWriteFontMetrics {
    uint16_t designUnitsPerEm;
    uint16_t ascent;
    uint16_t descent;
    int16_t  lineGap;
    uint16_t capHeight;
    uint16_t xHeight;
    int16_t  underlinePosition;
    uint16_t underlineThickness;
    int16_t  strikethroughPosition;
    uint16_t strikethroughThickness;
};

struct DWriteGlyphMetrics {
    int32_t  leftSideBearing;
    uint32_t advanceWidth;
    int32_t  rightSideBearing;
    int32_t  topSideBearing;
    uint32_t advanceHeight;
    int32_t  bottomSideBearing;
    int32_t  verticalOriginY;
};

struct Point2F { float x, y; };
struct BezierSegment { Point2F point1, point2, point3; };

// ---------------------------------------------------------------------------
// COM base
// ---------------------------------------------------------------------------
struct ComHead {
    void** vtbl;
    volatile long ref;
};

static inline long comAddRef(ComHead* o) { return __atomic_add_fetch(&o->ref, 1, __ATOMIC_SEQ_CST); }
static inline long comRelease(ComHead* o) { return __atomic_sub_fetch(&o->ref, 1, __ATOMIC_SEQ_CST); }

static HRESULT W2X_MS Stub(void*, ...) { return (HRESULT)0x80004001; } // E_NOTIMPL

static HRESULT W2X_MS qiResult(void* self, const GUID* riid, void** ppv, bool match) {
    if (!ppv) return E_INVALIDARG;
    (void)riid;
    if (match) {
        comAddRef(static_cast<ComHead*>(self));
        *ppv = self;
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

// ---------------------------------------------------------------------------
// Font discovery (FreeType)
// ---------------------------------------------------------------------------
struct FontEntry {
    std::string path;
    std::shared_ptr<std::vector<uint8_t>> memData; // non-null for in-memory (asset) fonts
    std::u16string customFamily;
    int faceIndex = 0;
    std::u16string family;
    std::u16string style;
    int weight = 400;
    int stretch = 5;
    int slant = 0;      // DWRITE_FONT_STYLE
    int faceType = 1;   // DWRITE_FONT_FACE_TYPE: 0 CFF, 1 TRUETYPE
    bool symbol = false;
    FT_Face charFace = nullptr; // cached face for coverage checks (owned)
};

struct FamilyData {
    std::u16string name;
    std::vector<int> fonts;
};

static std::recursive_mutex g_lock;
static FT_Library g_ft = nullptr;
static bool g_discovered = false;
static std::vector<FontEntry> g_fonts;
static std::vector<FamilyData> g_families;
static std::vector<int> g_fontToFamily;
static std::unordered_map<std::string, std::shared_ptr<std::vector<uint8_t>>> g_dataCache;
static std::unordered_map<std::string, std::shared_ptr<std::vector<uint8_t>>> g_memFontBlobs;
static uint64_t g_memFontCounter = 0;

static uint16_t be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static std::u16string utf8ToU16(const std::string& s) {
    std::u16string out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = (unsigned char)s[i];
        uint32_t cp = '?';
        size_t n = 1;
        if (c < 0x80) { cp = c; n = 1; }
        else if ((c >> 5) == 0x6) { cp = c & 0x1f; n = 2; }
        else if ((c >> 4) == 0xe) { cp = c & 0x0f; n = 3; }
        else if ((c >> 3) == 0x1e) { cp = c & 0x07; n = 4; }
        if (i + n > s.size()) break;
        for (size_t k = 1; k < n; ++k) cp = (cp << 6) | ((unsigned char)s[i + k] & 0x3f);
        i += n;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back((char16_t)(0xD800 + (cp >> 10)));
            out.push_back((char16_t)(0xDC00 + (cp & 0x3ff)));
        } else {
            out.push_back((char16_t)cp);
        }
    }
    return out;
}

static std::u16string lowerU16(const std::u16string& s) {
    std::u16string out = s;
    for (auto& c : out) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
    }
    return out;
}

static bool u16eqCI(const std::u16string& a, const std::u16string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca - u'A' + u'a');
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb - u'A' + u'a');
        if (ca != cb) return false;
    }
    return true;
}

static FT_ULong ftTag(const char* t) {
    return ((FT_ULong)(uint8_t)t[0] << 24) | ((FT_ULong)(uint8_t)t[1] << 16) |
           ((FT_ULong)(uint8_t)t[2] << 8) | (FT_ULong)(uint8_t)t[3];
}

// Find a table in raw sfnt (or TTC) data for a given face index.
static bool findTable(const uint8_t* d, size_t n, int faceIndex, uint32_t tag,
                      const uint8_t** outData, uint32_t* outLen) {
    if (!d || n < 12) return false;
    size_t off = 0;
    if (be32(d) == 0x74746366u) { // 'ttcf'
        uint32_t num = be32(d + 8);
        if ((uint32_t)faceIndex >= num) return false;
        if (n < 12 + (size_t)num * 4) return false;
        off = be32(d + 12 + (size_t)faceIndex * 4);
    }
    if (off + 12 > n) return false;
    uint16_t numTables = be16(d + off + 4);
    size_t rec = off + 12;
    if (rec + (size_t)numTables * 16 > n) return false;
    for (int i = 0; i < numTables; ++i, rec += 16) {
        if (be32(d + rec) == tag) {
            uint32_t toff = be32(d + rec + 8);
            uint32_t tlen = be32(d + rec + 12);
            if ((size_t)toff > n) return false;
            if ((size_t)toff + tlen > n) tlen = (uint32_t)(n - toff);
            if (outData) *outData = d + toff;
            if (outLen) *outLen = tlen;
            return true;
        }
    }
    return false;
}

// Reads a localized string from the sfnt 'name' table of a face. Prefers the
// Windows English (platform 3, language 0x0409) record, then Unicode/Mac.
static std::u16string nameTableLookup(const uint8_t* d, size_t n, int faceIndex, int nameID) {
    const uint8_t* t = nullptr;
    uint32_t tl = 0;
    if (!findTable(d, n, faceIndex, 0x6E616D65u /* 'name' */, &t, &tl) || tl < 6) return {};
    uint16_t count = be16(t + 2);
    uint16_t stringOffset = be16(t + 4);
    std::u16string best;
    int bestPri = 100;
    for (uint16_t i = 0; i < count; ++i) {
        size_t rec = 6 + (size_t)i * 12;
        if (rec + 12 > tl) break;
        uint16_t plat = be16(t + rec);
        uint16_t enc = be16(t + rec + 2);
        uint16_t lang = be16(t + rec + 4);
        uint16_t nid = be16(t + rec + 6);
        uint16_t len = be16(t + rec + 8);
        uint16_t off = be16(t + rec + 10);
        if (nid != nameID) continue;
        size_t start = (size_t)stringOffset + off;
        if (start + len > tl) continue;
        const uint8_t* p = t + start;
        int pri = 4;
        std::u16string s;
        if (plat == 3 || plat == 0) {
            if (len & 1) continue;
            s.resize(len / 2);
            for (size_t k = 0; k < s.size(); ++k) s[k] = (char16_t)((p[2 * k] << 8) | p[2 * k + 1]);
            pri = (plat == 3 && lang == 0x0409) ? 0 : (plat == 3 ? 1 : 2);
        } else if (plat == 1 && enc == 0) {
            s.resize(len);
            for (size_t k = 0; k < s.size(); ++k) s[k] = (char16_t)p[k];
            pri = (lang == 0) ? 3 : 4;
        } else {
            continue;
        }
        if (pri < bestPri) { bestPri = pri; best = std::move(s); }
    }
    return best;
}

static std::shared_ptr<std::vector<uint8_t>> loadFontDataLocked(const std::string& path) {
    auto it = g_dataCache.find(path);
    if (it != g_dataCache.end()) return it->second;
    auto v = std::make_shared<std::vector<uint8_t>>();
    FILE* f = std::fopen(path.c_str(), "rb");
    if (f) {
        std::fseek(f, 0, SEEK_END);
        long sz = std::ftell(f);
        std::fseek(f, 0, SEEK_SET);
        if (sz > 0) {
            v->resize((size_t)sz);
            size_t got = std::fread(v->data(), 1, (size_t)sz, f);
            v->resize(got);
        }
        std::fclose(f);
    }
    g_dataCache[path] = v;
    return v;
}

static std::shared_ptr<std::vector<uint8_t>> fontDataForEntryLocked(int idx) {
    if (idx < 0 || idx >= (int)g_fonts.size()) return nullptr;
    if (g_fonts[idx].memData) return g_fonts[idx].memData;
    return loadFontDataLocked(g_fonts[idx].path);
}

static FT_Face entryCharFaceLocked(int idx) {
    if (idx < 0 || idx >= (int)g_fonts.size()) return nullptr;
    FontEntry& e = g_fonts[idx];
    if (e.charFace) return e.charFace;
    auto data = fontDataForEntryLocked(idx);
    if (!data || data->empty()) return nullptr;
    FT_Face f = nullptr;
    if (FT_New_Memory_Face(g_ft, data->data(), (FT_Long)data->size(), e.faceIndex, &f) != 0) return nullptr;
    e.charFace = f;
    return f;
}

static bool entryHasCharLocked(int idx, uint32_t cp) {
    FT_Face f = entryCharFaceLocked(idx);
    if (!f) return false;
    return FT_Get_Char_Index(f, cp) != 0;
}

static void scanFontDir(const std::string& dir, std::vector<std::string>& files) {
    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        dir, std::filesystem::directory_options::skip_permission_denied, ec);
    if (ec) return;
    std::filesystem::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) break;
        std::error_code fec;
        if (!it->is_regular_file(fec) || fec) continue;
        std::string ext = it->path().extension().string();
        for (auto& c : ext) c = (char)std::tolower((unsigned char)c);
        if (ext == ".ttf" || ext == ".otf" || ext == ".ttc" || ext == ".otc") {
            files.push_back(it->path().string());
        }
    }
}

static void discoverFontsLocked() {
    if (g_discovered) return;
    g_discovered = true;
    if (!g_ft && FT_Init_FreeType(&g_ft) != 0) {
        std::fprintf(stderr, "[dwrite] FT_Init_FreeType failed\n");
        return;
    }

    std::vector<std::string> files;
    scanFontDir("/usr/share/fonts", files);
    scanFontDir("/usr/local/share/fonts", files);
    const char* home = std::getenv("HOME");
    if (home) {
        scanFontDir(std::string(home) + "/.fonts", files);
        scanFontDir(std::string(home) + "/.local/share/fonts", files);
    }
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());

    std::unordered_map<std::u16string, int> famIdx;
    for (const auto& path : files) {
        for (int idx = 0; idx < 64; ++idx) {
            FT_Face face = nullptr;
            if (FT_New_Face(g_ft, path.c_str(), idx, &face) != 0) break;
            if (face->family_name && face->family_name[0]) {
                FontEntry e;
                e.path = path;
                e.faceIndex = idx;
                e.family = utf8ToU16(face->family_name);
                e.style = utf8ToU16(face->style_name ? face->style_name : "Regular");

                FT_Byte os2[128];
                FT_ULong os2len = sizeof(os2);
                if (FT_Load_Sfnt_Table(face, ftTag("OS/2"), 0, os2, &os2len) == 0 && os2len >= 64) {
                    int w = be16(os2 + 4);
                    if (w >= 100 && w <= 1000) e.weight = w;
                    int wc = be16(os2 + 6);
                    if (wc >= 1 && wc <= 9) e.stretch = wc;
                    uint16_t fsSel = be16(os2 + 62);
                    if (fsSel & 0x0001) e.slant = 2;      // italic
                    else if (fsSel & 0x0200) e.slant = 1; // oblique
                }
                if (face->style_flags & FT_STYLE_FLAG_ITALIC) e.slant = 2;

                FT_Byte cbuf[4];
                FT_ULong clen = sizeof(cbuf);
                if (FT_Load_Sfnt_Table(face, ftTag("CFF "), 0, cbuf, &clen) == 0) {
                    e.faceType = 0; // CFF
                } else {
                    e.faceType = 1; // TrueType
                }

                int fi;
                auto fit = famIdx.find(e.family);
                if (fit == famIdx.end()) {
                    fi = (int)g_families.size();
                    famIdx[e.family] = fi;
                    FamilyData fd;
                    fd.name = e.family;
                    g_families.push_back(fd);
                } else {
                    fi = fit->second;
                }
                int fontIndex = (int)g_fonts.size();
                g_fonts.push_back(e);
                g_families[fi].fonts.push_back(fontIndex);
            }
            FT_Done_Face(face);
        }
    }

    // Deterministic family order, with Segoe UI first as the default UI font.
    std::sort(g_families.begin(), g_families.end(),
              [](const FamilyData& a, const FamilyData& b) { return a.name < b.name; });
    for (size_t i = 0; i < g_families.size(); ++i) {
        if (u16eqCI(g_families[i].name, u"Segoe UI")) {
            if (i != 0) std::rotate(g_families.begin(), g_families.begin() + i, g_families.begin() + i + 1);
            break;
        }
    }
    g_fontToFamily.assign(g_fonts.size(), 0);
    for (size_t fi = 0; fi < g_families.size(); ++fi) {
        for (int idx : g_families[fi].fonts) {
            if (idx >= 0 && idx < (int)g_fontToFamily.size()) g_fontToFamily[idx] = (int)fi;
        }
    }
    std::fprintf(stderr, "[dwrite] discovered %zu fonts in %zu families\n",
                 g_fonts.size(), g_families.size());
}

// Adds one face from in-memory font data (used for Flutter asset fonts such as
// MaterialIcons). Returns the new font index or -1 on failure.
static int addMemoryFontLocked(const std::shared_ptr<std::vector<uint8_t>>& data, int faceIndex) {
    if (!data || data->empty()) return -1;
    if (!g_ft && FT_Init_FreeType(&g_ft) != 0) return -1;
    FT_Face face = nullptr;
    if (FT_New_Memory_Face(g_ft, data->data(), (FT_Long)data->size(), faceIndex, &face) != 0) {
        return -1;
    }
    FontEntry e;
    e.memData = data;
    e.faceIndex = faceIndex;
    if (face->family_name && face->family_name[0]) e.family = utf8ToU16(face->family_name);
    else e.family = u"Unknown";
    e.style = utf8ToU16(face->style_name ? face->style_name : "Regular");

    FT_Byte os2[128];
    FT_ULong os2len = sizeof(os2);
    if (FT_Load_Sfnt_Table(face, ftTag("OS/2"), 0, os2, &os2len) == 0 && os2len >= 64) {
        int w = be16(os2 + 4);
        if (w >= 100 && w <= 1000) e.weight = w;
        int wc = be16(os2 + 6);
        if (wc >= 1 && wc <= 9) e.stretch = wc;
        uint16_t fsSel = be16(os2 + 62);
        if (fsSel & 0x0001) e.slant = 2;
        else if (fsSel & 0x0200) e.slant = 1;
    }
    if (face->style_flags & FT_STYLE_FLAG_ITALIC) e.slant = 2;

    FT_Byte cbuf[4];
    FT_ULong clen = sizeof(cbuf);
    if (FT_Load_Sfnt_Table(face, ftTag("CFF "), 0, cbuf, &clen) == 0) e.faceType = 0;
    else e.faceType = 1;

    e.customFamily = e.family;
    int idx = (int)g_fonts.size();
    g_fonts.push_back(e);
    g_fontToFamily.push_back(-1);
    FT_Done_Face(face);
    return idx;
}

// ---------------------------------------------------------------------------
// Object structs
// ---------------------------------------------------------------------------
struct CollectionObj {
    void** vtbl; volatile long ref;
    bool custom = false;
    std::vector<std::u16string> famNames;
    std::vector<std::vector<int>> famFonts;
};
struct FamilyObj {
    void** vtbl; volatile long ref; int familyIndex = -1;
    std::shared_ptr<std::vector<int>> customFonts;
    std::u16string customName;
};
struct FontObj { void** vtbl; volatile long ref; int fontIndex; };
struct FontFaceObj {
    void** vtbl; volatile long ref; int fontIndex;
    std::shared_ptr<std::vector<uint8_t>> data;
    FT_Face ft = nullptr;
};
struct FontFileObj {
    void** vtbl; volatile long ref; std::string path; bool isMem = false;
    void* extLoader = nullptr; // loader owned by caller (Skia stream loader)
    std::string rawKey;
};
struct LoaderObj { void** vtbl; volatile long ref; };
struct StreamObj { void** vtbl; volatile long ref; std::shared_ptr<std::vector<uint8_t>> data; };
struct LocStringsObj { void** vtbl; volatile long ref; std::u16string str; std::u16string locale; };
struct MsgSourceObjPlaceholder { int unused; };
struct FactoryObj { void** vtbl; volatile long ref; };
struct FallbackObj { void** vtbl; volatile long ref; };
struct NumberSubObj { void** vtbl; volatile long ref; };

static void* g_collectionVtbl[7];
static void* g_familyVtbl[9];
static void* g_fontVtbl[14];
static void* g_fontFaceVtbl[18];
static void* g_fontFileVtbl[6];
static void* g_loaderVtbl[4];
static void* g_streamVtbl[7];
static void* g_locVtbl[9];
static void* g_factoryVtbl[31];
static void* g_fallbackVtbl[4];
static void* g_numberSubVtbl[3];

// Forward declarations of helpers implemented below.
static FamilyObj* makeFamily(int familyIndex);
static FamilyObj* makeFamilyCustom(const std::u16string& name,
                                    const std::vector<int>& fonts);
static FontObj* makeFont(int fontIndex);
static FontFaceObj* makeFontFaceObj(int fontIndex);
static FontFileObj* makeFontFile(const std::string& path);
static StreamObj* makeStream(const std::shared_ptr<std::vector<uint8_t>>& data);
static CollectionObj* makeCollection();
static LoaderObj* makeLoader();
static LocStringsObj* makeLocStrings(const std::u16string& s);
static FallbackObj* makeFallback();
static NumberSubObj* makeNumberSub();
static int bestFontInFamilyLocked(int familyIndex, int reqW, int reqSt, int reqSl);
static int findFamilyIndexCILocked(const std::u16string& name);

// ---------------------------------------------------------------------------
// Metrics helpers
// ---------------------------------------------------------------------------
static void fillFontMetrics(FT_Face ft, const uint8_t* data, size_t len, int faceIndex,
                            DWriteFontMetrics* out) {
    std::memset(out, 0, sizeof(*out));
    if (!ft) return;
    uint16_t upem = ft->units_per_EM ? (uint16_t)ft->units_per_EM : (uint16_t)1000;
    out->designUnitsPerEm = upem;
    out->ascent = ft->ascender > 0 ? (uint16_t)ft->ascender : 0;
    int descent = -(ft->descender);
    out->descent = descent > 0 ? (uint16_t)descent : 0;
    int lineGap = ft->height - (ft->ascender - ft->descender);
    out->lineGap = (int16_t)(lineGap > 0 ? lineGap : 0);
    out->capHeight = (uint16_t)(upem * 7 / 10);
    out->xHeight = (uint16_t)(upem / 2);
    out->underlineThickness = (uint16_t)(upem / 20);
    out->underlinePosition = (int16_t)(upem / 10);
    out->strikethroughThickness = out->underlineThickness;
    out->strikethroughPosition = (int16_t)(-(int)(upem / 3));

    const uint8_t* t = nullptr;
    uint32_t tl = 0;
    if (findTable(data, len, faceIndex, 0x4F532F32u, &t, &tl)) { // 'OS/2'
        if (tl >= 30) {
            int16_t ssize = (int16_t)be16(t + 26);
            int16_t spos = (int16_t)be16(t + 28);
            if (ssize > 0) out->strikethroughThickness = (uint16_t)ssize;
            out->strikethroughPosition = (int16_t)(-spos);
        }
        if (tl >= 90) {
            uint16_t ver = be16(t);
            if (ver >= 2) {
                int16_t xh = (int16_t)be16(t + 86);
                int16_t ch = (int16_t)be16(t + 88);
                if (xh > 0) out->xHeight = (uint16_t)xh;
                if (ch > 0) out->capHeight = (uint16_t)ch;
            }
        }
    }
    if (findTable(data, len, faceIndex, 0x706F7374u, &t, &tl) && tl >= 12) { // 'post'
        int16_t upos = (int16_t)be16(t + 8);
        int16_t uth = (int16_t)be16(t + 10);
        out->underlinePosition = (int16_t)(-upos);
        if (uth > 0) out->underlineThickness = (uint16_t)uth;
    }
}

static void glyphMetricsFor(FT_Face ft, uint16_t gid, DWriteGlyphMetrics* gm) {
    std::memset(gm, 0, sizeof(*gm));
    if (!ft) return;
    if (FT_Load_Glyph(ft, gid, FT_LOAD_NO_SCALE | FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING) != 0) return;
    const FT_Glyph_Metrics& m = ft->glyph->metrics;
    gm->leftSideBearing = (int32_t)m.horiBearingX;
    gm->advanceWidth = (uint32_t)m.horiAdvance;
    gm->rightSideBearing = (int32_t)(m.horiAdvance - m.horiBearingX - m.width);
    int advH = ft->height ? ft->height : (ft->ascender - ft->descender);
    gm->advanceHeight = (uint32_t)advH;
    gm->topSideBearing = (int32_t)(ft->ascender - m.horiBearingY);
    gm->bottomSideBearing = (int32_t)(advH - gm->topSideBearing - (int32_t)m.height);
    gm->verticalOriginY = (int32_t)ft->ascender;
}

// ---------------------------------------------------------------------------
// Glyph outline sink bridge
// ---------------------------------------------------------------------------
typedef void (W2X_MS *FnSinkU32)(void*, int);
typedef void (W2X_MS *FnSinkBeginFigure)(void*, Point2F, int);
typedef void (W2X_MS *FnSinkAddLines)(void*, const Point2F*, uint32_t);
typedef void (W2X_MS *FnSinkAddBeziers)(void*, const BezierSegment*, uint32_t);
typedef void (W2X_MS *FnSinkEndFigure)(void*, int);

struct OutlineCtx {
    void* sink;
    void** vt;
    float scale;
    float penX;
    float offY;
    float curX, curY;
    bool open;
};

static inline void outlineXf(const OutlineCtx* c, const FT_Vector* v, Point2F* out) {
    out->x = c->penX + (float)v->x * c->scale;
    out->y = -((float)v->y * c->scale) - c->offY;
}

static int olMoveTo(const FT_Vector* to, void* user) {
    OutlineCtx* c = static_cast<OutlineCtx*>(user);
    if (c->open) {
        ((FnSinkEndFigure)c->vt[8])(c->sink, 1);
        c->open = false;
    }
    Point2F p;
    outlineXf(c, to, &p);
    ((FnSinkBeginFigure)c->vt[5])(c->sink, p, 0);
    c->curX = p.x; c->curY = p.y; c->open = true;
    return 0;
}

static int olLineTo(const FT_Vector* to, void* user) {
    OutlineCtx* c = static_cast<OutlineCtx*>(user);
    Point2F p;
    outlineXf(c, to, &p);
    ((FnSinkAddLines)c->vt[6])(c->sink, &p, 1);
    c->curX = p.x; c->curY = p.y;
    return 0;
}

static int olConicTo(const FT_Vector* control, const FT_Vector* to, void* user) {
    OutlineCtx* c = static_cast<OutlineCtx*>(user);
    Point2F q, p;
    outlineXf(c, control, &q);
    outlineXf(c, to, &p);
    BezierSegment seg;
    seg.point1.x = c->curX + (2.0f / 3.0f) * (q.x - c->curX);
    seg.point1.y = c->curY + (2.0f / 3.0f) * (q.y - c->curY);
    seg.point2.x = p.x + (2.0f / 3.0f) * (q.x - p.x);
    seg.point2.y = p.y + (2.0f / 3.0f) * (q.y - p.y);
    seg.point3 = p;
    ((FnSinkAddBeziers)c->vt[7])(c->sink, &seg, 1);
    c->curX = p.x; c->curY = p.y;
    return 0;
}

static int olCubicTo(const FT_Vector* c1, const FT_Vector* c2, const FT_Vector* to, void* user) {
    OutlineCtx* c = static_cast<OutlineCtx*>(user);
    BezierSegment seg;
    outlineXf(c, c1, &seg.point1);
    outlineXf(c, c2, &seg.point2);
    outlineXf(c, to, &seg.point3);
    ((FnSinkAddBeziers)c->vt[7])(c->sink, &seg, 1);
    c->curX = seg.point3.x; c->curY = seg.point3.y;
    return 0;
}

// ---------------------------------------------------------------------------
// Object factories
// ---------------------------------------------------------------------------
static CollectionObj* makeCollection() {
    auto* o = new CollectionObj();
    o->vtbl = g_collectionVtbl;
    o->ref = 1;
    return o;
}
static FamilyObj* makeFamily(int familyIndex) {
    auto* o = new FamilyObj();
    o->vtbl = g_familyVtbl;
    o->ref = 1;
    o->familyIndex = familyIndex;
    return o;
}
static FamilyObj* makeFamilyCustom(const std::u16string& name,
                                    const std::vector<int>& fonts) {
    auto* o = new FamilyObj();
    o->vtbl = g_familyVtbl;
    o->ref = 1;
    o->customName = name;
    o->customFonts = std::make_shared<std::vector<int>>(fonts);
    return o;
}
static FontObj* makeFont(int fontIndex) {
    auto* o = new FontObj();
    o->vtbl = g_fontVtbl;
    o->ref = 1;
    o->fontIndex = fontIndex;
    return o;
}
static FontFaceObj* makeFontFaceObj(int fontIndex) {
    auto* o = new FontFaceObj();
    o->vtbl = g_fontFaceVtbl;
    o->ref = 1;
    o->fontIndex = fontIndex;
    if (fontIndex >= 0 && fontIndex < (int)g_fonts.size()) {
        o->data = fontDataForEntryLocked(fontIndex);
        if (o->data && !o->data->empty()) {
            FT_New_Memory_Face(g_ft, o->data->data(), (FT_Long)o->data->size(),
                               g_fonts[fontIndex].faceIndex, &o->ft);
        }
    }
    return o;
}
static FontFileObj* makeFontFile(const std::string& path) {
    auto* o = new FontFileObj();
    o->vtbl = g_fontFileVtbl;
    o->ref = 1;
    o->path = path;
    return o;
}
static StreamObj* makeStream(const std::shared_ptr<std::vector<uint8_t>>& data) {
    auto* o = new StreamObj();
    o->vtbl = g_streamVtbl;
    o->ref = 1;
    o->data = data;
    return o;
}
static LoaderObj* makeLoader() {
    auto* o = new LoaderObj();
    o->vtbl = g_loaderVtbl;
    o->ref = 1;
    return o;
}
static LocStringsObj* makeLocStrings(const std::u16string& s) {
    auto* o = new LocStringsObj();
    o->vtbl = g_locVtbl;
    o->ref = 1;
    o->str = s;
    o->locale = u"en-US";
    return o;
}
static FallbackObj* makeFallback() {
    auto* o = new FallbackObj();
    o->vtbl = g_fallbackVtbl;
    o->ref = 1;
    return o;
}
static NumberSubObj* makeNumberSub() {
    auto* o = new NumberSubObj();
    o->vtbl = g_numberSubVtbl;
    o->ref = 1;
    return o;
}

static int findFamilyIndexCILocked(const std::u16string& name) {
    for (size_t i = 0; i < g_families.size(); ++i) {
        if (u16eqCI(g_families[i].name, name)) return (int)i;
    }
    return -1;
}

static int fontScoreLocked(int idx, int reqW, int reqSt, int reqSl) {
    const FontEntry& e = g_fonts[idx];
    return std::abs(e.slant - reqSl) * 1000 + std::abs(e.weight - reqW) * 2 +
           std::abs(e.stretch - reqSt) * 100;
}

static int bestFontInFamilyLocked(int familyIndex, int reqW, int reqSt, int reqSl) {
    if (familyIndex < 0 || familyIndex >= (int)g_families.size()) return -1;
    int best = -1, bestScore = INT_MAX;
    for (int idx : g_families[familyIndex].fonts) {
        int score = fontScoreLocked(idx, reqW, reqSt, reqSl);
        if (score < bestScore) { bestScore = score; best = idx; }
    }
    return best;
}

// ---------------------------------------------------------------------------
// IDWriteFontCollection
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Collection_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontCollection);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Collection_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Collection_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<CollectionObj*>(self); return 0; }
    return (uint32_t)v;
}
static uint32_t W2X_MS Collection_GetFontFamilyCount(void* self) {
    CollectionObj* o = static_cast<CollectionObj*>(self);
    if (o->custom) return (uint32_t)o->famNames.size();
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    discoverFontsLocked();
    return (uint32_t)g_families.size();
}
static HRESULT W2X_MS Collection_GetFontFamily(void* self, uint32_t index, void** family) {
    CollectionObj* o = static_cast<CollectionObj*>(self);
    if (!family) return E_INVALIDARG;
    if (o->custom) {
        if (index >= o->famNames.size()) { *family = nullptr; return E_INVALIDARG; }
        *family = makeFamilyCustom(o->famNames[index], o->famFonts[index]);
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    discoverFontsLocked();
    if (index >= g_families.size()) { *family = nullptr; return E_INVALIDARG; }
    *family = makeFamily((int)index);
    return S_OK;
}
static HRESULT W2X_MS Collection_FindFamilyName(void* self, const char16_t* name,
                                                uint32_t* index, int* exists) {
    CollectionObj* o = static_cast<CollectionObj*>(self);
    if (index) *index = 0xFFFFFFFFu;
    if (exists) *exists = 0;
    if (!name) return E_INVALIDARG;
    std::u16string n(name);
    if (o->custom) {
        for (size_t i = 0; i < o->famNames.size(); ++i) {
            if (u16eqCI(o->famNames[i], n)) {
                if (index) *index = (uint32_t)i;
                if (exists) *exists = 1;
                break;
            }
        }
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    discoverFontsLocked();
    int fi = findFamilyIndexCILocked(n);
    if (fi >= 0) {
        if (index) *index = (uint32_t)fi;
        if (exists) *exists = 1;
    }
    return S_OK;
}
static HRESULT W2X_MS Collection_GetFontFromFontFace(void* self, void* fontFace, void** font) {
    (void)self;
    if (!fontFace || !font) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* ff = static_cast<FontFaceObj*>(fontFace);
    if (ff->fontIndex < 0 || ff->fontIndex >= (int)g_fonts.size()) { *font = nullptr; return E_FAIL; }
    *font = makeFont(ff->fontIndex);
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteFontFamily / IDWriteFontList
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Family_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFamily) ||
                 IsEqualGUID(riid, &IID_IDWriteFontList);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Family_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Family_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<FamilyObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Family_GetFontCollection(void* self, void** collection) {
    (void)self;
    if (!collection) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    *collection = makeCollection();
    return S_OK;
}
static uint32_t W2X_MS Family_GetFontCount(void* self) {
    FamilyObj* o = static_cast<FamilyObj*>(self);
    if (o->customFonts) return (uint32_t)o->customFonts->size();
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    if (o->familyIndex < 0 || o->familyIndex >= (int)g_families.size()) return 0;
    return (uint32_t)g_families[o->familyIndex].fonts.size();
}
static HRESULT W2X_MS Family_GetFont(void* self, uint32_t index, void** font) {
    if (!font) return E_INVALIDARG;
    FamilyObj* o = static_cast<FamilyObj*>(self);
    if (o->customFonts) {
        if (index >= o->customFonts->size()) { *font = nullptr; return E_INVALIDARG; }
        *font = makeFont((*o->customFonts)[index]);
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    if (o->familyIndex < 0 || o->familyIndex >= (int)g_families.size()) { *font = nullptr; return E_INVALIDARG; }
    const auto& fonts = g_families[o->familyIndex].fonts;
    if (index >= fonts.size()) { *font = nullptr; return E_INVALIDARG; }
    *font = makeFont(fonts[index]);
    return S_OK;
}
static HRESULT W2X_MS Family_GetFamilyNames(void* self, void** names) {
    if (!names) return E_INVALIDARG;
    FamilyObj* o = static_cast<FamilyObj*>(self);
    if (o->customFonts) {
        *names = makeLocStrings(o->customName);
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    if (o->familyIndex < 0 || o->familyIndex >= (int)g_families.size()) { *names = nullptr; return E_FAIL; }
    *names = makeLocStrings(g_families[o->familyIndex].name);
    return S_OK;
}
static HRESULT W2X_MS Family_GetFirstMatchingFont(void* self, int weight, int stretch, int style,
                                                  void** font) {
    if (!font) return E_INVALIDARG;
    FamilyObj* o = static_cast<FamilyObj*>(self);
    if (o->customFonts) {
        int best = -1, bestScore = INT_MAX;
        {
            std::lock_guard<std::recursive_mutex> lk(g_lock);
            for (int idx : *o->customFonts) {
                int score = fontScoreLocked(idx, weight, stretch, style);
                if (score < bestScore) { bestScore = score; best = idx; }
            }
        }
        if (best < 0) { *font = nullptr; return E_FAIL; }
        *font = makeFont(best);
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    int best = bestFontInFamilyLocked(o->familyIndex, weight, stretch, style);
    if (best < 0) { *font = nullptr; return E_FAIL; }
    *font = makeFont(best);
    return S_OK;
}
static HRESULT W2X_MS Family_GetMatchingFonts(void* self, int weight, int stretch, int style,
                                              void** matching) {
    (void)weight; (void)stretch; (void)style;
    if (!matching) return E_INVALIDARG;
    FamilyObj* o = static_cast<FamilyObj*>(self);
    if (o->customFonts) {
        *matching = makeFamilyCustom(o->customName, *o->customFonts);
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    // Serve a list backed by the same family (all faces).
    FamilyObj* l = makeFamily(o->familyIndex);
    *matching = l;
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteFont
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Font_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFont);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Font_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Font_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<FontObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Font_GetFontFamily(void* self, void** family) {
    if (!family) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    if (o->fontIndex >= 0 && o->fontIndex < (int)g_fonts.size() &&
        !g_fonts[o->fontIndex].customFamily.empty()) {
        std::vector<int> list;
        for (int i = 0; i < (int)g_fonts.size(); ++i) {
            if (g_fonts[i].customFamily == g_fonts[o->fontIndex].customFamily) list.push_back(i);
        }
        *family = makeFamilyCustom(g_fonts[o->fontIndex].customFamily, list);
        return S_OK;
    }
    int fi = (o->fontIndex >= 0 && o->fontIndex < (int)g_fontToFamily.size()) ? g_fontToFamily[o->fontIndex] : -1;
    if (fi < 0) { *family = nullptr; return E_FAIL; }
    *family = makeFamily(fi);
    return S_OK;
}
static uint32_t W2X_MS Font_GetWeight(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    return (uint32_t)g_fonts[o->fontIndex].weight;
}
static uint32_t W2X_MS Font_GetStretch(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    return (uint32_t)g_fonts[o->fontIndex].stretch;
}
static uint32_t W2X_MS Font_GetStyle(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    return (uint32_t)g_fonts[o->fontIndex].slant;
}
static int W2X_MS Font_IsSymbolFont(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    return g_fonts[o->fontIndex].symbol ? 1 : 0;
}
static HRESULT W2X_MS Font_GetFaceNames(void* self, void** names) {
    if (!names) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    *names = makeLocStrings(g_fonts[o->fontIndex].style);
    return S_OK;
}
static HRESULT W2X_MS Font_GetInformationalStrings(void* self, int id, void** strings, int* exists) {
    if (strings) *strings = nullptr;
    if (exists) *exists = 0;
    if (!strings || !exists) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    int idx = o->fontIndex;
    if (idx < 0 || idx >= (int)g_fonts.size()) return S_OK;
    std::u16string value;
    int nameId = -1;
    switch (id) {
        case 1:  nameId = 0;  break; // COPYRIGHT_WARNING
        case 2:  nameId = 7;  break; // TRADEMARK
        case 3:  nameId = 13; break; // LICENSE_DESCRIPTION
        case 4:  nameId = 14; break; // LICENSE_URL
        case 5:  nameId = 9;  break; // DESIGNER
        case 6:  nameId = 12; break; // DESIGNER_URL
        case 7:  nameId = 10; break; // DESCRIPTION
        case 8:  nameId = 11; break; // FONT_VENDOR_URL
        case 9:  nameId = 5;  break; // VERSION_STRING
        case 10: nameId = 6;  break; // POSTSCRIPT_CID_NAME
        case 11: nameId = 16; break; // PREFERRED_FAMILY_NAMES
        case 12: nameId = 4;  break; // FULL_NAME
        case 13: nameId = 2;  break; // FACE_NAME
        case 14: nameId = 1;  break; // WIN32_FAMILY_NAMES
        case 15: nameId = 2;  break; // WIN32_SUBFAMILY_NAMES
        case 16: nameId = 16; break; // TYPOGRAPHIC_FAMILY_NAMES
        case 17: nameId = 17; break; // TYPOGRAPHIC_SUBFAMILY_NAMES
        default: break;
    }
    if (nameId >= 0) {
        auto data = fontDataForEntryLocked(idx);
        if (data && !data->empty()) {
            value = nameTableLookup(data->data(), data->size(), g_fonts[idx].faceIndex, nameId);
        }
    }
    // Fall back to the discovered family/style names for name-based queries.
    if (value.empty()) {
        if (id == 11 || id == 14 || id == 16) value = g_fonts[idx].family;
        else if (id == 13 || id == 15 || id == 17) value = g_fonts[idx].style;
        else if (id == 12) value = g_fonts[idx].family + u" " + g_fonts[idx].style;
    }
    if (!value.empty()) {
        *strings = makeLocStrings(value);
        *exists = 1;
    }
    return S_OK;
}
// The font object represents a real installed/embedded face; no synthetic
// bold/oblique simulation is applied.
static uint32_t W2X_MS Font_GetSimulations(void* self) { (void)self; return 0; }
static void W2X_MS Font_GetMetrics(void* self, DWriteFontMetrics* metrics) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    if (!metrics) return;
    FT_Face ft = entryCharFaceLocked(o->fontIndex);
    auto data = fontDataForEntryLocked(o->fontIndex);
    fillFontMetrics(ft, data ? data->data() : nullptr, data ? data->size() : 0,
                    g_fonts[o->fontIndex].faceIndex, metrics);
}
static HRESULT W2X_MS Font_HasCharacter(void* self, uint32_t ch, int* exists) {
    if (!exists) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    *exists = entryHasCharLocked(o->fontIndex, ch) ? 1 : 0;
    return S_OK;
}
static HRESULT W2X_MS Font_CreateFontFace(void* self, void** face) {
    if (!face) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontObj* o = static_cast<FontObj*>(self);
    *face = makeFontFaceObj(o->fontIndex);
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteFontFace
// ---------------------------------------------------------------------------
static HRESULT W2X_MS FontFace_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFace);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS FontFace_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS FontFace_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) {
        FontFaceObj* o = static_cast<FontFaceObj*>(self);
        if (o->ft) {
            std::lock_guard<std::recursive_mutex> lk(g_lock);
            FT_Done_Face(o->ft);
        }
        delete o;
        return 0;
    }
    return (uint32_t)v;
}
static uint32_t W2X_MS FontFace_GetType(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    return (uint32_t)g_fonts[o->fontIndex].faceType;
}
static HRESULT W2X_MS FontFace_GetFiles(void* self, uint32_t* numberOfFiles, void** fontFiles) {
    if (!numberOfFiles) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!fontFiles) {
        *numberOfFiles = 1;
        return S_OK;
    }
    if (*numberOfFiles < 1) return E_INVALIDARG;
    *numberOfFiles = 1;
    if (g_fonts[o->fontIndex].memData) {
        auto data = g_fonts[o->fontIndex].memData;
        std::string key;
        for (const auto& kv : g_memFontBlobs) {
            if (kv.second.get() == data.get()) { key = kv.first; break; }
        }
        if (key.empty()) {
            key = "memfont:" + std::to_string(++g_memFontCounter);
            g_memFontBlobs[key] = data;
        }
        FontFileObj* ff = makeFontFile(key);
        ff->isMem = true;
        fontFiles[0] = ff;
    } else {
        fontFiles[0] = makeFontFile(g_fonts[o->fontIndex].path);
    }
    return S_OK;
}
static uint32_t W2X_MS FontFace_GetIndex(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    return (uint32_t)g_fonts[o->fontIndex].faceIndex;
}
// Real font faces are served without synthetic bold/oblique simulation.
static uint32_t W2X_MS FontFace_GetSimulations(void* self) { (void)self; return 0; }
static int W2X_MS FontFace_IsSymbolFont(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    return g_fonts[o->fontIndex].symbol ? 1 : 0;
}
static void W2X_MS FontFace_GetMetrics(void* self, DWriteFontMetrics* metrics) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!metrics) return;
    fillFontMetrics(o->ft, o->data ? o->data->data() : nullptr,
                    o->data ? o->data->size() : 0,
                    g_fonts[o->fontIndex].faceIndex, metrics);
}
static uint16_t W2X_MS FontFace_GetGlyphCount(void* self) {
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!o->ft) return 0;
    return (uint16_t)o->ft->num_glyphs;
}
static HRESULT W2X_MS FontFace_GetDesignGlyphMetrics(void* self, const uint16_t* glyphIndices,
                                                     uint32_t glyphCount, DWriteGlyphMetrics* glyphMetrics,
                                                     int isSideways) {
    (void)isSideways;
    if (!glyphIndices || !glyphMetrics) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!o->ft) return E_FAIL;
    for (uint32_t i = 0; i < glyphCount; ++i) {
        glyphMetricsFor(o->ft, glyphIndices[i], &glyphMetrics[i]);
    }
    return S_OK;
}
static HRESULT W2X_MS FontFace_GetGlyphIndices(void* self, const uint32_t* codePoints,
                                               uint32_t codePointCount, uint16_t* glyphIndices) {
    if (!codePoints || !glyphIndices) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!o->ft) return E_FAIL;
    for (uint32_t i = 0; i < codePointCount; ++i) {
        glyphIndices[i] = (uint16_t)FT_Get_Char_Index(o->ft, codePoints[i]);
    }
    return S_OK;
}
static HRESULT W2X_MS FontFace_TryGetFontTable(void* self, uint32_t tag, const void** tableData,
                                               uint32_t* tableSize, void** tableContext, int* exists) {
    if (exists) *exists = 0;
    if (tableData) *tableData = nullptr;
    if (tableSize) *tableSize = 0;
    if (tableContext) *tableContext = nullptr;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!o->data || o->data->empty()) return S_OK;
    const uint8_t* d = nullptr;
    uint32_t len = 0;
    if (findTable(o->data->data(), o->data->size(), g_fonts[o->fontIndex].faceIndex,
                  tag, &d, &len)) {
        if (tableData) *tableData = d;
        if (tableSize) *tableSize = len;
        if (tableContext) *tableContext = (void*)self;
        if (exists) *exists = 1;
    }
    return S_OK;
}
// Font tables returned by TryGetFontTable point into the face's shared font
// data, which stays alive until the face is released. Nothing is owned by
// the caller's table context, so releasing it is a valid no-op.
static void W2X_MS FontFace_ReleaseFontTable(void* self, void* tableContext) {
    (void)self; (void)tableContext;
}
static HRESULT W2X_MS FontFace_GetGlyphRunOutline(void* self, float emSize,
                                                  const uint16_t* glyphIndices,
                                                  const float* glyphAdvances,
                                                  const void* glyphOffsets,
                                                  uint32_t glyphCount,
                                                  int isSideways, int isRightToLeft,
                                                  void* geometrySink) {
    (void)isSideways; (void)isRightToLeft;
    if (!geometrySink) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    FontFaceObj* o = static_cast<FontFaceObj*>(self);
    if (!o->ft) return E_FAIL;
    float upem = o->ft->units_per_EM ? (float)o->ft->units_per_EM : 1000.0f;
    float scale = emSize / upem;

    void** vt = *reinterpret_cast<void***>(geometrySink);
    ((FnSinkU32)vt[3])(geometrySink, 1); // SetFillMode(WINDING)
    ((FnSinkU32)vt[4])(geometrySink, 0); // SetSegmentFlags(NONE)

    FT_Outline_Funcs funcs;
    std::memset(&funcs, 0, sizeof(funcs));
    funcs.move_to = olMoveTo;
    funcs.line_to = olLineTo;
    funcs.conic_to = olConicTo;
    funcs.cubic_to = olCubicTo;

    float penX = 0.0f;
    for (uint32_t i = 0; i < glyphCount; ++i) {
        uint16_t gid = glyphIndices ? glyphIndices[i] : 0;
        float advOff = 0.0f, ascOff = 0.0f;
        if (glyphOffsets) {
            const float* fo = reinterpret_cast<const float*>(
                reinterpret_cast<const uint8_t*>(glyphOffsets) + (size_t)i * 8);
            advOff = fo[0];
            ascOff = fo[1];
        }
        if (FT_Load_Glyph(o->ft, gid,
                          FT_LOAD_NO_SCALE | FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING) == 0) {
            if (o->ft->glyph->format == FT_GLYPH_FORMAT_OUTLINE) {
                OutlineCtx c;
                c.sink = geometrySink;
                c.vt = vt;
                c.scale = scale;
                c.penX = penX + advOff;
                c.offY = ascOff;
                c.curX = 0.0f; c.curY = 0.0f;
                c.open = false;
                FT_Outline_Decompose(&o->ft->glyph->outline, &funcs, &c);
                if (c.open) {
                    ((FnSinkEndFigure)vt[8])(geometrySink, 1);
                }
            }
        }
        if (glyphAdvances) {
            penX += glyphAdvances[i];
        } else if (o->ft->glyph) {
            penX += o->ft->glyph->metrics.horiAdvance * scale;
        }
    }
    return S_OK;
}
// Selects a rendering mode from the requested em size. Small sizes use
// GDI-classic grid-fitted rendering; larger sizes use natural rendering.
static HRESULT W2X_MS FontFace_GetRecommendedRenderingMode(
    void* self, float emSize, float pixelsPerDip, int measuringMode,
    void* renderingParams, int* renderingMode, int* gridFitMode) {
    (void)self; (void)pixelsPerDip; (void)measuringMode; (void)renderingParams;
    if (!(emSize > 0.0f) || !renderingMode || !gridFitMode) return E_INVALIDARG;
    if (emSize < 9.0f) {
        *renderingMode = 2; // DWRITE_RENDERING_MODE_GDI_CLASSIC
        *gridFitMode = 2;   // DWRITE_GRID_FIT_MODE_ENABLED
    } else {
        *renderingMode = 4; // DWRITE_RENDERING_MODE_NATURAL
        *gridFitMode = 1;   // DWRITE_GRID_FIT_MODE_NO_GRID_FIT
    }
    return S_OK;
}
static HRESULT W2X_MS FontFace_GetGdiCompatibleMetrics(void* self, float emSize, float pixelsPerDip,
                                                       const void* transform, DWriteFontMetrics* metrics) {
    (void)emSize; (void)pixelsPerDip; (void)transform;
    FontFace_GetMetrics(self, metrics);
    return S_OK;
}
static HRESULT W2X_MS FontFace_GetGdiCompatibleGlyphMetrics(void* self, float emSize, float pixelsPerDip,
                                                            const void* transform, int useGdiNatural,
                                                            const uint16_t* glyphIndices, uint32_t glyphCount,
                                                            DWriteGlyphMetrics* glyphMetrics, int isSideways) {
    (void)emSize; (void)pixelsPerDip; (void)transform; (void)useGdiNatural;
    return FontFace_GetDesignGlyphMetrics(self, glyphIndices, glyphCount, glyphMetrics, isSideways);
}

// ---------------------------------------------------------------------------
// IDWriteFontFile / IDWriteFontFileLoader / IDWriteFontFileStream
// ---------------------------------------------------------------------------
static HRESULT W2X_MS FontFile_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFile);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS FontFile_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS FontFile_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) {
        FontFileObj* o = static_cast<FontFileObj*>(self);
        if (o->extLoader) {
            typedef uint32_t (W2X_MS *FnExtRelease)(void*);
            void** lv = *reinterpret_cast<void***>(o->extLoader);
            if (lv && lv[2]) ((FnExtRelease)lv[2])(o->extLoader);
        }
        delete o;
        return 0;
    }
    return (uint32_t)v;
}
static HRESULT W2X_MS FontFile_GetReferenceKey(void* self, const void** key, uint32_t* keySize) {
    FontFileObj* o = static_cast<FontFileObj*>(self);
    const std::string& k = o->extLoader ? o->rawKey : o->path;
    if (key) *key = k.data();
    if (keySize) *keySize = (uint32_t)k.size();
    return S_OK;
}
static HRESULT W2X_MS FontFile_GetLoader(void* self, void** loader) {
    FontFileObj* o = static_cast<FontFileObj*>(self);
    if (!loader) return E_INVALIDARG;
    if (o->extLoader) {
        typedef uint32_t (W2X_MS *FnExtAddRef)(void*);
        void** lv = *reinterpret_cast<void***>(o->extLoader);
        if (lv && lv[1]) ((FnExtAddRef)lv[1])(o->extLoader);
        *loader = o->extLoader;
        return S_OK;
    }
    *loader = makeLoader();
    return S_OK;
}
static HRESULT W2X_MS FontFile_Analyze(void* self, int* isSupported, int* fileType,
                                       int* faceType, uint32_t* numberOfFaces) {
    FontFileObj* o = static_cast<FontFileObj*>(self);
    if (o->extLoader) {
        if (isSupported) *isSupported = 1;
        if (fileType) *fileType = 2;
        if (faceType) *faceType = 1;
        if (numberOfFaces) *numberOfFaces = 1;
        return S_OK;
    }
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    std::shared_ptr<std::vector<uint8_t>> data;
    if (o->isMem) {
        auto it = g_memFontBlobs.find(o->path);
        if (it != g_memFontBlobs.end()) data = it->second;
    } else {
        data = loadFontDataLocked(o->path);
    }
    uint32_t num = 1;
    int ft = 2; // DWRITE_FONT_FILE_TYPE_TRUETYPE
    int fct = 1; // DWRITE_FONT_FACE_TYPE_TRUETYPE
    if (data && data->size() >= 12) {
        const uint8_t* d = data->data();
        if (be32(d) == 0x74746366u) { // 'ttcf'
            num = be32(d + 8);
        }
        const uint8_t* t = nullptr;
        uint32_t tl = 0;
        if (findTable(d, data->size(), 0, 0x43464620u, &t, &tl)) { // 'CFF '
            ft = 1;  // DWRITE_FONT_FILE_TYPE_CFF
            fct = 0; // DWRITE_FONT_FACE_TYPE_CFF
        }
    }
    if (isSupported) *isSupported = 1;
    if (fileType) *fileType = ft;
    if (faceType) *faceType = fct;
    if (numberOfFaces) *numberOfFaces = num;
    return S_OK;
}

static HRESULT W2X_MS Loader_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFileLoader);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Loader_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Loader_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<LoaderObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Loader_CreateStreamFromKey(void* self, const void* key, uint32_t keySize,
                                                 void** fontFileStream) {
    (void)self;
    if (!key || !fontFileStream) return E_INVALIDARG;
    std::string path(static_cast<const char*>(key), keySize);
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    auto mit = g_memFontBlobs.find(path);
    auto data = (mit != g_memFontBlobs.end()) ? mit->second : loadFontDataLocked(path);
    *fontFileStream = makeStream(data);
    return S_OK;
}

static HRESULT W2X_MS Stream_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFileStream);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Stream_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Stream_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<StreamObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Stream_ReadFileFragment(void* self, const void** fragmentStart,
                                              uint64_t fileOffset, uint64_t fragmentSize,
                                              void** fragmentContext) {
    StreamObj* o = static_cast<StreamObj*>(self);
    if (fragmentContext) *fragmentContext = nullptr;
    if (!o->data) return E_FAIL;
    size_t size = o->data->size();
    if (fileOffset > size || fragmentSize > size - fileOffset) return E_FAIL;
    if (fragmentStart) *fragmentStart = o->data->data() + fileOffset;
    return S_OK;
}
// ReadFileFragment returns a pointer into the stream's shared data buffer;
// the buffer is owned by the stream, not the fragment context.
static void W2X_MS Stream_ReleaseFileFragment(void* self, void* fragmentContext) {
    (void)self; (void)fragmentContext;
}
static HRESULT W2X_MS Stream_GetFileSize(void* self, uint64_t* fileSize) {
    if (!fileSize) return E_INVALIDARG;
    StreamObj* o = static_cast<StreamObj*>(self);
    *fileSize = o->data ? (uint64_t)o->data->size() : 0;
    return S_OK;
}
static HRESULT W2X_MS Stream_GetLastWriteTime(void* self, uint64_t* lastWriteTime) {
    (void)self;
    if (!lastWriteTime) return E_INVALIDARG;
    *lastWriteTime = 0;
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteLocalizedStrings
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Loc_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteLocalizedStrings);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Loc_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Loc_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<LocStringsObj*>(self); return 0; }
    return (uint32_t)v;
}
// Every localized-string object holds one string/locale pair.
static uint32_t W2X_MS Loc_GetCount(void* self) { (void)self; return 1; }
static HRESULT W2X_MS Loc_FindLocaleName(void* self, const char16_t* localeName, uint32_t* index, int* exists) {
    LocStringsObj* o = static_cast<LocStringsObj*>(self);
    if (index) *index = 0xFFFFFFFFu;
    if (exists) *exists = 0;
    if (localeName && index && exists) {
        std::u16string ln(localeName);
        if (u16eqCI(ln, o->locale)) {
            *index = 0;
            *exists = 1;
        }
    }
    return S_OK;
}
static HRESULT W2X_MS Loc_GetLocaleNameLength(void* self, uint32_t index, uint32_t* length) {
    LocStringsObj* o = static_cast<LocStringsObj*>(self);
    if (index != 0 || !length) return E_INVALIDARG;
    *length = (uint32_t)o->locale.size();
    return S_OK;
}
static HRESULT W2X_MS Loc_GetLocaleName(void* self, uint32_t index, char16_t* name, uint32_t size) {
    LocStringsObj* o = static_cast<LocStringsObj*>(self);
    if (index != 0 || !name) return E_INVALIDARG;
    if (size < o->locale.size() + 1) return E_INVALIDARG;
    std::memcpy(name, o->locale.c_str(), (o->locale.size() + 1) * sizeof(char16_t));
    return S_OK;
}
static HRESULT W2X_MS Loc_GetStringLength(void* self, uint32_t index, uint32_t* length) {
    LocStringsObj* o = static_cast<LocStringsObj*>(self);
    if (index != 0 || !length) return E_INVALIDARG;
    *length = (uint32_t)o->str.size();
    return S_OK;
}
static HRESULT W2X_MS Loc_GetString(void* self, uint32_t index, char16_t* buffer, uint32_t size) {
    LocStringsObj* o = static_cast<LocStringsObj*>(self);
    if (index != 0 || !buffer) return E_INVALIDARG;
    if (size < o->str.size() + 1) return E_INVALIDARG;
    std::memcpy(buffer, o->str.c_str(), (o->str.size() + 1) * sizeof(char16_t));
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteFontFallback
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Fallback_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFallback);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Fallback_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Fallback_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<FallbackObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Fallback_MapCharacters(void* self, void* source, uint32_t position,
                                             uint32_t length, void* baseCollection,
                                             const char16_t* baseFamilyName, int baseWeight,
                                             int baseStyle, int baseStretch,
                                             uint32_t* mappedLength, void** mappedFont,
                                             float* scale) {
    (void)self; (void)baseCollection;
    if (mappedLength) *mappedLength = 0;
    if (mappedFont) *mappedFont = nullptr;
    if (scale) *scale = 1.0f;
    if (!source || !mappedLength || !mappedFont || length == 0) return S_OK;

    // IDWriteTextAnalysisSource::GetTextAtPosition is vtable slot 3.
    void** vt = *reinterpret_cast<void***>(source);
    typedef HRESULT (W2X_MS *GetTextAtFn)(void*, uint32_t, const char16_t**, uint32_t*);
    const char16_t* text = nullptr;
    uint32_t textLen = 0;
    ((GetTextAtFn)vt[3])(source, position, &text, &textLen);
    if (!text || textLen == 0) return S_OK;
    if (textLen > length) textLen = length;

    uint32_t cp = (uint32_t)(uint16_t)text[0];
    uint32_t units = 1;
    if (cp >= 0xD800 && cp <= 0xDBFF && textLen >= 2) {
        uint32_t lo = (uint32_t)(uint16_t)text[1];
        if (lo >= 0xDC00 && lo <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            units = 2;
        }
    }

    std::lock_guard<std::recursive_mutex> lk(g_lock);
    discoverFontsLocked();

    int reqW = baseWeight;
    if (reqW < 100 || reqW > 1000) reqW = 400;
    int reqSt = baseStretch;
    if (reqSt < 1 || reqSt > 9) reqSt = 5;
    int reqSl = baseStyle;
    if (reqSl < 0 || reqSl > 2) reqSl = 0;

    int chosen = -1;
    if (baseFamilyName && baseFamilyName[0]) {
        std::u16string fam(baseFamilyName);
        int fi = findFamilyIndexCILocked(fam);
        if (fi >= 0) {
            std::vector<int> cand = g_families[fi].fonts;
            std::sort(cand.begin(), cand.end(), [&](int a, int b) {
                return fontScoreLocked(a, reqW, reqSt, reqSl) <
                       fontScoreLocked(b, reqW, reqSt, reqSl);
            });
            for (int idx : cand) {
                if (entryHasCharLocked(idx, cp)) { chosen = idx; break; }
            }
        }
    }
    if (chosen < 0) {
        for (size_t fi = 0; fi < g_families.size() && chosen < 0; ++fi) {
            for (int idx : g_families[fi].fonts) {
                if (entryHasCharLocked(idx, cp)) { chosen = idx; break; }
            }
        }
    }
    if (chosen >= 0) {
        *mappedFont = makeFont(chosen);
        *mappedLength = units;
        if (scale) *scale = 1.0f;
    }
    return S_OK;
}

// ---------------------------------------------------------------------------
// IDWriteNumberSubstitution (IUnknown only)
// ---------------------------------------------------------------------------
static HRESULT W2X_MS NumberSub_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS NumberSub_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS NumberSub_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<NumberSubObj*>(self); return 0; }
    return (uint32_t)v;
}

// ---------------------------------------------------------------------------
// IDWriteFactory (and IDWriteFactory2)
// ---------------------------------------------------------------------------
static HRESULT W2X_MS Factory_QueryInterface(void* self, const GUID* riid, void** ppv) {
    bool match = IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFactory) ||
                 IsEqualGUID(riid, &IID_IDWriteFactory2);
    return qiResult(self, riid, ppv, match);
}
static uint32_t W2X_MS Factory_AddRef(void* self) { return (uint32_t)comAddRef(static_cast<ComHead*>(self)); }
static uint32_t W2X_MS Factory_Release(void* self) {
    long v = comRelease(static_cast<ComHead*>(self));
    if (v == 0) { delete static_cast<FactoryObj*>(self); return 0; }
    return (uint32_t)v;
}
static HRESULT W2X_MS Factory_GetSystemFontCollection(void* self, void** collection, int check) {
    (void)self; (void)check;
    if (!collection) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    discoverFontsLocked();
    *collection = makeCollection();
    return S_OK;
}
static HRESULT W2X_MS Factory_CreateNumberSubstitution(void* self, int method,
                                                       const char16_t* locale, int ignorePunct,
                                                       void** out) {
    (void)self; (void)method; (void)locale; (void)ignorePunct;
    if (!out) return E_INVALIDARG;
    *out = makeNumberSub();
    return S_OK;
}
static HRESULT W2X_MS Factory2_GetSystemFontFallback(void* self, void** out) {
    (void)self;
    if (!out) return E_INVALIDARG;
    *out = makeFallback();
    return S_OK;
}

// Skia's DirectWrite font manager loads dynamic (asset) fonts by registering a
// font-file/collection loader and calling CreateCustomFontCollection. The
// loader and enumerator are implemented by Skia itself; we enumerate its font
// files, read their bytes and expose them through a custom collection.
typedef HRESULT (W2X_MS *FnColLoaderCreateEnum)(void*, void*, const void*, uint32_t, void**);
typedef HRESULT (W2X_MS *FnEnumMoveNext)(void*, int*);
typedef HRESULT (W2X_MS *FnEnumGetCurrentFile)(void*, void**);
typedef HRESULT (W2X_MS *FnFileGetReferenceKey)(void*, const void**, uint32_t*);
typedef HRESULT (W2X_MS *FnFileGetLoader)(void*, void**);
typedef HRESULT (W2X_MS *FnLoaderCreateStreamFromKey)(void*, const void*, uint32_t, void**);
typedef HRESULT (W2X_MS *FnStreamGetFileSize)(void*, uint64_t*);
typedef HRESULT (W2X_MS *FnStreamReadFileFragment)(void*, const void**, uint64_t, uint64_t, void**);
typedef void W2X_MS (*FnStreamReleaseFileFragment)(void*, void*);
typedef uint32_t (W2X_MS *FnComRelease)(void*);

static HRESULT W2X_MS Factory_RegisterFontCollectionLoader(void* self, void* loader) {
    (void)self;
    if (!loader) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    if (std::find(g_regCollectionLoaders.begin(), g_regCollectionLoaders.end(), loader) !=
        g_regCollectionLoaders.end()) {
        return (HRESULT)0x88985006; // DWRITE_E_ALREADYREGISTERED
    }
    g_regCollectionLoaders.push_back(loader);
    return S_OK;
}
static HRESULT W2X_MS Factory_UnregisterFontCollectionLoader(void* self, void* loader) {
    (void)self;
    if (!loader) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    auto it = std::find(g_regCollectionLoaders.begin(), g_regCollectionLoaders.end(), loader);
    if (it == g_regCollectionLoaders.end()) return E_INVALIDARG;
    g_regCollectionLoaders.erase(it);
    return S_OK;
}
static HRESULT W2X_MS Factory_RegisterFontFileLoader(void* self, void* loader) {
    (void)self;
    if (!loader) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    if (std::find(g_regFileLoaders.begin(), g_regFileLoaders.end(), loader) !=
        g_regFileLoaders.end()) {
        return (HRESULT)0x88985006; // DWRITE_E_ALREADYREGISTERED
    }
    g_regFileLoaders.push_back(loader);
    return S_OK;
}
static HRESULT W2X_MS Factory_UnregisterFontFileLoader(void* self, void* loader) {
    (void)self;
    if (!loader) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lk(g_lock);
    auto it = std::find(g_regFileLoaders.begin(), g_regFileLoaders.end(), loader);
    if (it == g_regFileLoaders.end()) return E_INVALIDARG;
    g_regFileLoaders.erase(it);
    return S_OK;
}
static HRESULT W2X_MS Factory_CreateCustomFontFileReference(void* self, const void* key,
                                                            uint32_t keySize, void* loader,
                                                            void** fontFile) {
    (void)self;
    if (!fontFile) return E_INVALIDARG;
    auto* o = new FontFileObj();
    o->vtbl = g_fontFileVtbl;
    o->ref = 1;
    if (key && keySize) o->rawKey.assign(static_cast<const char*>(key), keySize);
    o->extLoader = loader;
    if (loader) {
        typedef uint32_t (W2X_MS *FnExtAddRef)(void*);
        void** lv = *reinterpret_cast<void***>(loader);
        if (lv && lv[1]) ((FnExtAddRef)lv[1])(loader);
    }
    *fontFile = o;
    return S_OK;
}

static HRESULT W2X_MS Factory_CreateCustomFontCollection(void* self, void* collectionLoader,
                                                         const void* collectionKey, uint32_t collectionKeySize,
                                                         void** outCollection) {
    if (!collectionLoader || !outCollection) return E_INVALIDARG;
    *outCollection = nullptr;
    void** clVt = *reinterpret_cast<void***>(collectionLoader);
    if (!clVt || !clVt[3]) return E_FAIL;

    void* enumerator = nullptr;
    HRESULT hr = ((FnColLoaderCreateEnum)clVt[3])(collectionLoader, self, collectionKey,
                                                 collectionKeySize, &enumerator);
    if (FAILED(hr) || !enumerator) return FAILED(hr) ? hr : E_FAIL;

    std::lock_guard<std::recursive_mutex> lk(g_lock);
    CollectionObj* coll = makeCollection();
    coll->custom = true;

    void** ev = *reinterpret_cast<void***>(enumerator);
    for (int iter = 0; iter < 256; ++iter) {
        int hasCurrent = 0;
        if (FAILED(((FnEnumMoveNext)ev[3])(enumerator, &hasCurrent)) || !hasCurrent) break;
        void* fontFile = nullptr;
        if (FAILED(((FnEnumGetCurrentFile)ev[4])(enumerator, &fontFile)) || !fontFile) continue;

        void** fv = *reinterpret_cast<void***>(fontFile);
        const void* refKey = nullptr;
        uint32_t refKeySize = 0;
        ((FnFileGetReferenceKey)fv[3])(fontFile, &refKey, &refKeySize);
        void* fileLoader = nullptr;
        ((FnFileGetLoader)fv[4])(fontFile, &fileLoader);
        if (fileLoader) {
            void** lv = *reinterpret_cast<void***>(fileLoader);
            void* stream = nullptr;
            if (lv && lv[3] &&
                SUCCEEDED(((FnLoaderCreateStreamFromKey)lv[3])(fileLoader, refKey, refKeySize, &stream)) &&
                stream) {
                void** sv = *reinterpret_cast<void***>(stream);
                uint64_t size = 0;
                if (sv && sv[5]) ((FnStreamGetFileSize)sv[5])(stream, &size);
                if (size > 0 && size < (64ull << 20) && sv && sv[3] && sv[4]) {
                    auto data = std::make_shared<std::vector<uint8_t>>((size_t)size);
                    const void* frag = nullptr;
                    void* fragCtx = nullptr;
                    if (SUCCEEDED(((FnStreamReadFileFragment)sv[3])(stream, &frag, 0, size, &fragCtx)) && frag) {
                        std::memcpy(data->data(), frag, (size_t)size);
                        ((FnStreamReleaseFileFragment)sv[4])(stream, fragCtx);
                        for (int faceIdx = 0; faceIdx < 64; ++faceIdx) {
                            int idx = addMemoryFontLocked(data, faceIdx);
                            if (idx < 0) break;
                            const std::u16string& fam = g_fonts[idx].customFamily;
                            size_t fi = 0;
                            for (; fi < coll->famNames.size(); ++fi) {
                                if (u16eqCI(coll->famNames[fi], fam)) break;
                            }
                            if (fi == coll->famNames.size()) {
                                coll->famNames.push_back(fam);
                                coll->famFonts.emplace_back();
                            }
                            coll->famFonts[fi].push_back(idx);
                        }
                    }
                }
                if (sv && sv[2]) ((FnComRelease)sv[2])(stream);
            }
            if (lv && lv[2]) ((FnComRelease)lv[2])(fileLoader);
        }
        if (fv && fv[2]) ((FnComRelease)fv[2])(fontFile);
    }
    if (ev && ev[2]) ((FnComRelease)ev[2])(enumerator);

    std::fprintf(stderr, "[dwrite] custom font collection: %zu families\n", coll->famNames.size());
    *outCollection = coll;
    return S_OK;
}

extern "C" HRESULT DWriteCreateFactory(uint32_t factoryType, const GUID* iid, void** factory) {
    (void)factoryType;
    if (!factory) return E_INVALIDARG;
    if (!IsEqualGUID(iid, &IID_IDWriteFactory) && !IsEqualGUID(iid, &IID_IUnknown)) {
        return E_NOINTERFACE;
    }
    *factory = new FactoryObj();
    static_cast<FactoryObj*>(*factory)->vtbl = g_factoryVtbl;
    static_cast<FactoryObj*>(*factory)->ref = 1;
    return S_OK;
}

// ---------------------------------------------------------------------------
// Vtable initialization
// ---------------------------------------------------------------------------
static struct VtblInit {
    VtblInit() {
        g_collectionVtbl[0] = (void*)&Collection_QueryInterface;
        g_collectionVtbl[1] = (void*)&Collection_AddRef;
        g_collectionVtbl[2] = (void*)&Collection_Release;
        g_collectionVtbl[3] = (void*)&Collection_GetFontFamilyCount;
        g_collectionVtbl[4] = (void*)&Collection_GetFontFamily;
        g_collectionVtbl[5] = (void*)&Collection_FindFamilyName;
        g_collectionVtbl[6] = (void*)&Collection_GetFontFromFontFace;

        g_familyVtbl[0] = (void*)&Family_QueryInterface;
        g_familyVtbl[1] = (void*)&Family_AddRef;
        g_familyVtbl[2] = (void*)&Family_Release;
        g_familyVtbl[3] = (void*)&Family_GetFontCollection;
        g_familyVtbl[4] = (void*)&Family_GetFontCount;
        g_familyVtbl[5] = (void*)&Family_GetFont;
        g_familyVtbl[6] = (void*)&Family_GetFamilyNames;
        g_familyVtbl[7] = (void*)&Family_GetFirstMatchingFont;
        g_familyVtbl[8] = (void*)&Family_GetMatchingFonts;

        g_fontVtbl[0] = (void*)&Font_QueryInterface;
        g_fontVtbl[1] = (void*)&Font_AddRef;
        g_fontVtbl[2] = (void*)&Font_Release;
        g_fontVtbl[3] = (void*)&Font_GetFontFamily;
        g_fontVtbl[4] = (void*)&Font_GetWeight;
        g_fontVtbl[5] = (void*)&Font_GetStretch;
        g_fontVtbl[6] = (void*)&Font_GetStyle;
        g_fontVtbl[7] = (void*)&Font_IsSymbolFont;
        g_fontVtbl[8] = (void*)&Font_GetFaceNames;
        g_fontVtbl[9] = (void*)&Font_GetInformationalStrings;
        g_fontVtbl[10] = (void*)&Font_GetSimulations;
        g_fontVtbl[11] = (void*)&Font_GetMetrics;
        g_fontVtbl[12] = (void*)&Font_HasCharacter;
        g_fontVtbl[13] = (void*)&Font_CreateFontFace;

        g_fontFaceVtbl[0] = (void*)&FontFace_QueryInterface;
        g_fontFaceVtbl[1] = (void*)&FontFace_AddRef;
        g_fontFaceVtbl[2] = (void*)&FontFace_Release;
        g_fontFaceVtbl[3] = (void*)&FontFace_GetType;
        g_fontFaceVtbl[4] = (void*)&FontFace_GetFiles;
        g_fontFaceVtbl[5] = (void*)&FontFace_GetIndex;
        g_fontFaceVtbl[6] = (void*)&FontFace_GetSimulations;
        g_fontFaceVtbl[7] = (void*)&FontFace_IsSymbolFont;
        g_fontFaceVtbl[8] = (void*)&FontFace_GetMetrics;
        g_fontFaceVtbl[9] = (void*)&FontFace_GetGlyphCount;
        g_fontFaceVtbl[10] = (void*)&FontFace_GetDesignGlyphMetrics;
        g_fontFaceVtbl[11] = (void*)&FontFace_GetGlyphIndices;
        g_fontFaceVtbl[12] = (void*)&FontFace_TryGetFontTable;
        g_fontFaceVtbl[13] = (void*)&FontFace_ReleaseFontTable;
        g_fontFaceVtbl[14] = (void*)&FontFace_GetGlyphRunOutline;
        g_fontFaceVtbl[15] = (void*)&FontFace_GetRecommendedRenderingMode;
        g_fontFaceVtbl[16] = (void*)&FontFace_GetGdiCompatibleMetrics;
        g_fontFaceVtbl[17] = (void*)&FontFace_GetGdiCompatibleGlyphMetrics;

        g_fontFileVtbl[0] = (void*)&FontFile_QueryInterface;
        g_fontFileVtbl[1] = (void*)&FontFile_AddRef;
        g_fontFileVtbl[2] = (void*)&FontFile_Release;
        g_fontFileVtbl[3] = (void*)&FontFile_GetReferenceKey;
        g_fontFileVtbl[4] = (void*)&FontFile_GetLoader;
        g_fontFileVtbl[5] = (void*)&FontFile_Analyze;

        g_loaderVtbl[0] = (void*)&Loader_QueryInterface;
        g_loaderVtbl[1] = (void*)&Loader_AddRef;
        g_loaderVtbl[2] = (void*)&Loader_Release;
        g_loaderVtbl[3] = (void*)&Loader_CreateStreamFromKey;

        g_streamVtbl[0] = (void*)&Stream_QueryInterface;
        g_streamVtbl[1] = (void*)&Stream_AddRef;
        g_streamVtbl[2] = (void*)&Stream_Release;
        g_streamVtbl[3] = (void*)&Stream_ReadFileFragment;
        g_streamVtbl[4] = (void*)&Stream_ReleaseFileFragment;
        g_streamVtbl[5] = (void*)&Stream_GetFileSize;
        g_streamVtbl[6] = (void*)&Stream_GetLastWriteTime;

        g_locVtbl[0] = (void*)&Loc_QueryInterface;
        g_locVtbl[1] = (void*)&Loc_AddRef;
        g_locVtbl[2] = (void*)&Loc_Release;
        g_locVtbl[3] = (void*)&Loc_GetCount;
        g_locVtbl[4] = (void*)&Loc_FindLocaleName;
        g_locVtbl[5] = (void*)&Loc_GetLocaleNameLength;
        g_locVtbl[6] = (void*)&Loc_GetLocaleName;
        g_locVtbl[7] = (void*)&Loc_GetStringLength;
        g_locVtbl[8] = (void*)&Loc_GetString;

        for (int i = 0; i < 31; ++i) g_factoryVtbl[i] = (void*)&Stub;
        g_factoryVtbl[0] = (void*)&Factory_QueryInterface;
        g_factoryVtbl[1] = (void*)&Factory_AddRef;
        g_factoryVtbl[2] = (void*)&Factory_Release;
        g_factoryVtbl[3] = (void*)&Factory_GetSystemFontCollection;
        g_factoryVtbl[4] = (void*)&Factory_CreateCustomFontCollection;
        g_factoryVtbl[5] = (void*)&Factory_RegisterFontCollectionLoader;
        g_factoryVtbl[6] = (void*)&Factory_UnregisterFontCollectionLoader;
        g_factoryVtbl[8] = (void*)&Factory_CreateCustomFontFileReference;
        g_factoryVtbl[13] = (void*)&Factory_RegisterFontFileLoader;
        g_factoryVtbl[14] = (void*)&Factory_UnregisterFontFileLoader;
        g_factoryVtbl[22] = (void*)&Factory_CreateNumberSubstitution;
        g_factoryVtbl[26] = (void*)&Factory2_GetSystemFontFallback;

        g_fallbackVtbl[0] = (void*)&Fallback_QueryInterface;
        g_fallbackVtbl[1] = (void*)&Fallback_AddRef;
        g_fallbackVtbl[2] = (void*)&Fallback_Release;
        g_fallbackVtbl[3] = (void*)&Fallback_MapCharacters;

        g_numberSubVtbl[0] = (void*)&NumberSub_QueryInterface;
        g_numberSubVtbl[1] = (void*)&NumberSub_AddRef;
        g_numberSubVtbl[2] = (void*)&NumberSub_Release;
    }
} g_vtblInit;
