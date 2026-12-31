#include "windows.h"

#include <QImage>
#include <QString>

#include <cstring>
#include <cstdlib>
#include <vector>

// GDI+ (gdiplus.dll) subset backed by Qt's QImage.
// GpImage/GpBitmap handles are pointers to a small wrapper holding the image;
// the app only passes them back to GDI+ functions, so the layout is opaque.
// HBITMAPs produced by this layer are QImage* instances.

namespace {

struct GpImageData {
    QImage img;
};

constexpr int kEncoderCount = 5;

GUID makeGuid(uint32_t d1, uint16_t d2, uint16_t d3,
              uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3,
              uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7) {
    GUID g;
    g.Data1 = d1;
    g.Data2 = d2;
    g.Data3 = d3;
    g.Data4[0] = b0; g.Data4[1] = b1; g.Data4[2] = b2; g.Data4[3] = b3;
    g.Data4[4] = b4; g.Data4[5] = b5; g.Data4[6] = b6; g.Data4[7] = b7;
    return g;
}

// Encoder CLSIDs (little-endian values of <guid>557cf4xx-1a04-11d3-9a73-0000f81ef32e</guid>).
GUID clsidEncoder(int index) {
    uint32_t d1 = 0x557CF400u + (uint32_t)index; // BMP..TIFF order
    return makeGuid(d1, 0x1A04, 0x11D3, 0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E);
}

const WCHAR kNameBmp[]  = { 'B','M','P',0 };
const WCHAR kNameJpg[]  = { 'J','P','E','G',0 };
const WCHAR kNamePng[]  = { 'P','N','G',0 };
const WCHAR kNameGif[]  = { 'G','I','F',0 };
const WCHAR kNameTiff[] = { 'T','I','F','F',0 };

const WCHAR kExtBmp[]  = { '*','.','B','M','P',0 };
const WCHAR kExtJpg[]  = { '*','.','J','P','G',';','*','.','J','P','E','G',0 };
const WCHAR kExtPng[]  = { '*','.','P','N','G',0 };
const WCHAR kExtGif[]  = { '*','.','G','I','F',0 };
const WCHAR kExtTiff[] = { '*','.','T','I','F','F',';','*','.','T','I','F',0 };

const WCHAR kMimeBmp[]  = { 'i','m','a','g','e','/','b','m','p',0 };
const WCHAR kMimeJpg[]  = { 'i','m','a','g','e','/','j','p','e','g',0 };
const WCHAR kMimePng[]  = { 'i','m','a','g','e','/','p','n','g',0 };
const WCHAR kMimeGif[]  = { 'i','m','a','g','e','/','g','i','f',0 };
const WCHAR kMimeTiff[] = { 'i','m','a','g','e','/','t','i','f','f',0 };

ImageCodecInfo s_encoders[kEncoderCount];
bool s_encodersInitialized = false;
unsigned long long s_nextToken = 1;
std::vector<unsigned long long> s_activeTokens;

void resetEncoders() {
    std::memset(s_encoders, 0, sizeof s_encoders);
    s_encodersInitialized = false;
}

void initEncoders() {
    if (s_encodersInitialized) return;
    struct EncSel {
        int idx;
        const WCHAR* name; const WCHAR* ext; const WCHAR* mime;
        GUID formatId;
    };
    EncSel sel[5] = {
        { 0, kNameBmp,  kExtBmp,  kMimeBmp,  makeGuid(0xB96B3CAB, 0x0728, 0x11D3, 0x9D,0x7B,0x00,0x00,0xF8,0x1E,0xF3,0x2E) },
        { 1, kNameJpg,  kExtJpg,  kMimeJpg,  makeGuid(0xB96B3CAE, 0x0728, 0x11D3, 0x9D,0x7B,0x00,0x00,0xF8,0x1E,0xF3,0x2E) },
        { 2, kNamePng,  kExtPng,  kMimePng,  makeGuid(0xB96B3CAF, 0x0728, 0x11D3, 0x9D,0x7B,0x00,0x00,0xF8,0x1E,0xF3,0x2E) },
        { 3, kNameGif,  kExtGif,  kMimeGif,  makeGuid(0xB96B3CB0, 0x0728, 0x11D3, 0x9D,0x7B,0x00,0x00,0xF8,0x1E,0xF3,0x2E) },
        { 4, kNameTiff, kExtTiff, kMimeTiff, makeGuid(0xB96B3CB1, 0x0728, 0x11D3, 0x9D,0x7B,0x00,0x00,0xF8,0x1E,0xF3,0x2E) },
    };
    for (int i = 0; i < 5; ++i) {
        ImageCodecInfo& e = s_encoders[i];
        std::memset(&e, 0, sizeof e);
        e.Clsid = clsidEncoder(sel[i].idx);
        e.FormatID = sel[i].formatId;
        e.CodecName = sel[i].name;
        e.DllName = kNameBmp;   // attribute-less; keep a valid pointer
        e.FormatDescription = sel[i].name;
        e.FilenameExtension = sel[i].ext;
        e.MimeType = sel[i].mime;
        e.Flags = 0x1;           // ImageCodecFlagsEncoder
        e.Version = 1;
        e.SigCount = 0;
        e.SigSize = 0;
        e.SigPattern = nullptr;
        e.SigMask = nullptr;
    }
    s_encodersInitialized = true;
}

const char* formatFromClsid(const CLSID& c) {
    // Compare Data1 against the five encoder CLSIDs we depend on.
    for (int i = 0; i < kEncoderCount; ++i) {
        GUID g = clsidEncoder(i);
        if (g.Data1 == c.Data1 && g.Data2 == c.Data2 && g.Data3 == c.Data3 &&
            std::memcmp(g.Data4, c.Data4, 8) == 0) {
            switch (i) {
                case 0: return "BMP";
                case 1: return "JPG";
                case 2: return "PNG";
                case 3: return "GIF";
                case 4: return "TIF";
            }
        }
    }
    return nullptr;
}

} // namespace

extern "C" {

GpStatus GdiplusStartup(unsigned long long* token, const GdiplusStartupInput* input,
                        GdiplusStartupOutput* output) {
    if (!token || !input || input->GdiplusVersion < 1) return InvalidParameter;
    *token = s_nextToken++;
    s_activeTokens.push_back(*token);
    initEncoders();
    if (output) {
        output->NotificationHook = nullptr;
        output->NotificationUnhook = nullptr;
    }
    return Ok;
}

void GdiplusShutdown(unsigned long long token) {
    // GDI+ reference-counts startups. A shutdown with an unknown or already
    // released token does nothing. The last release clears cached state.
    for (auto it = s_activeTokens.begin(); it != s_activeTokens.end(); ++it) {
        if (*it != token) continue;
        s_activeTokens.erase(it);
        if (s_activeTokens.empty()) resetEncoders();
        return;
    }
}

void* GdipAlloc(size_t size) {
    return std::malloc(size);
}

void GdipFree(void* ptr) {
    if (ptr) std::free(ptr);
}

GpStatus GdipCreateBitmapFromHBITMAP(void* hbm, void* hpal, GpBitmap** bitmap) {
    (void)hpal;
    if (!bitmap) return InvalidParameter;
    *bitmap = nullptr;
    if (!hbm) return InvalidParameter;

    // HBITMAPs produced by this layer are QImage*.
    QImage* src = static_cast<QImage*>(hbm);
    auto* data = new GpImageData;
    data->img = src->copy();
    *bitmap = reinterpret_cast<GpBitmap*>(data);
    return Ok;
}

GpStatus GdipDisposeImage(GpImage* image) {
    auto* data = reinterpret_cast<GpImageData*>(image);
    if (!data) return InvalidParameter;
    delete data;
    return Ok;
}

GpStatus GdipCloneImage(GpImage* image, GpImage** cloneImage) {
    if (!cloneImage) return InvalidParameter;
    *cloneImage = nullptr;
    auto* data = reinterpret_cast<GpImageData*>(image);
    if (!data) return InvalidParameter;
    auto* copy = new GpImageData;
    copy->img = data->img.copy();
    *cloneImage = reinterpret_cast<GpImage*>(copy);
    return Ok;
}

GpStatus GdipSaveImageToFile(GpImage* image, const WCHAR* filename,
                             const CLSID* clsidEncoder, const void* encoderParams) {
    (void)encoderParams;
    auto* data = reinterpret_cast<GpImageData*>(image);
    if (!data || !filename) return InvalidParameter;

    const char* format = clsidEncoder ? formatFromClsid(*clsidEncoder) : nullptr;
    QString path = QString::fromUtf16(filename);
    if (!format) {
        QString low = path.toLower();
        if (low.endsWith(".png")) format = "PNG";
        else if (low.endsWith(".jpg") || low.endsWith(".jpeg")) format = "JPG";
        else if (low.endsWith(".bmp")) format = "BMP";
        else if (low.endsWith(".gif")) format = "GIF";
        else if (low.endsWith(".tif") || low.endsWith(".tiff")) format = "TIF";
        else if (low.endsWith(".ico")) format = "ICO";
        else return UnknownImageFormat;
    }

    return data->img.save(path, format) ? Ok : GenericError;
}

GpStatus GdipGetImageEncodersSize(unsigned int* numEncoders, unsigned int* size) {
    if (!numEncoders || !size) return InvalidParameter;
    *numEncoders = kEncoderCount;
    *size = (unsigned int)(kEncoderCount * sizeof(ImageCodecInfo));
    return Ok;
}

GpStatus GdipGetImageEncoders(unsigned int numEncoders, unsigned int size,
                              ImageCodecInfo* encoders) {
    if (!encoders) return InvalidParameter;
    if (size < kEncoderCount * sizeof(ImageCodecInfo) || numEncoders < (unsigned)kEncoderCount) {
        return InsufficientBuffer;
    }
    initEncoders();
    std::memcpy(encoders, s_encoders, kEncoderCount * sizeof(ImageCodecInfo));
    return Ok;
}

} // extern "C"