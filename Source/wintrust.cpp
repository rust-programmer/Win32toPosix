#include "windows.h"

#include <QByteArray>
#include <QFile>
#include <QString>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

// wintrust.dll subset. WinVerifyTrustEx checks Authenticode signatures on PE
// files: it verifies the PE image digest and the PKCS#7 signature, then checks
// the signer certificate chain with the OpenSSL trust store.

namespace {

constexpr LONG S_OK_VALUE = 0;
constexpr LONG E_INVALIDARG_VALUE = static_cast<LONG>(0x80070057u);
constexpr LONG ERROR_FILE_NOT_FOUND_VALUE = static_cast<LONG>(0x80070002u);
constexpr LONG TRUST_E_ACTION_UNKNOWN = static_cast<LONG>(0x800B0002u);
constexpr LONG TRUST_E_SUBJECT_FORM_UNKNOWN = static_cast<LONG>(0x800B0003u);
constexpr LONG TRUST_E_NOSIGNATURE = static_cast<LONG>(0x800B0100u);
constexpr LONG TRUST_E_SYSTEM_ERROR = static_cast<LONG>(0x80096001u);
constexpr LONG TRUST_E_NO_SIGNER_CERT = static_cast<LONG>(0x80096002u);
constexpr LONG TRUST_E_CERT_SIGNATURE = static_cast<LONG>(0x80096004u);
constexpr LONG TRUST_E_BAD_DIGEST = static_cast<LONG>(0x80096010u);
constexpr LONG CERT_E_EXPIRED = static_cast<LONG>(0x800B0101u);
constexpr LONG CERT_E_UNTRUSTEDROOT = static_cast<LONG>(0x800B0109u);
constexpr LONG CERT_E_CHAINING = static_cast<LONG>(0x800B010Au);

struct W2xWintrustFileInfo {
    DWORD cbStruct;
    const WCHAR* pcwszFilePath;
    HANDLE hFile;
    GUID* pgKnownSubject;
};

struct W2xWintrustData {
    DWORD cbStruct;
    void* pPolicyCallbackData;
    void* pSIPClientData;
    DWORD dwUIChoice;
    DWORD fdwRevocationChecks;
    DWORD dwUnionChoice;
    union {
        W2xWintrustFileInfo* pFile;
        void* pCatalog;
        void* pBlob;
        void* pSgnr;
        void* pCert;
    };
    DWORD dwStateAction;
    HANDLE hWVTStateData;
    WCHAR* pwszURLReference;
    DWORD dwProvFlags;
    DWORD dwUIContext;
};

constexpr DWORD WTD_CHOICE_FILE = 1;
constexpr DWORD WTD_STATEACTION_CLOSE = 2;

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool isGenericVerifyV2(const GUID& g) {
    static const GUID expected = {0x0000AAC56Bu, 0xCD44, 0x11D0,
                                  {0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};
    return g.Data1 == expected.Data1 && g.Data2 == expected.Data2 &&
           g.Data3 == expected.Data3 &&
           std::memcmp(g.Data4, expected.Data4, sizeof(g.Data4)) == 0;
}

struct DerNode {
    bool ok = false;
    uint8_t tag = 0;
    size_t start = 0; // offset of the tag
    size_t value = 0; // offset of the value
    size_t len = 0;   // value length
};

DerNode readDer(const uint8_t* d, size_t n, size_t off) {
    DerNode out;
    if (off + 2 > n) return out;
    uint8_t tag = d[off];
    size_t p = off + 1;
    size_t len = d[p++];
    if (len & 0x80u) {
        size_t count = len & 0x7Fu;
        if (count == 0 || count > 4 || p + count > n) return out;
        len = 0;
        for (size_t i = 0; i < count; ++i) len = (len << 8) | d[p++];
    }
    if (p + len > n) return out;
    out.ok = true;
    out.tag = tag;
    out.start = off;
    out.value = p;
    out.len = len;
    return out;
}

std::vector<DerNode> derChildren(const uint8_t* d, size_t n, size_t start, size_t end) {
    std::vector<DerNode> out;
    size_t p = start;
    while (p < end) {
        DerNode node = readDer(d, n, p);
        if (!node.ok || node.value + node.len > end) break;
        out.push_back(node);
        p = node.value + node.len;
    }
    return out;
}

const EVP_MD* digestFromOid(const uint8_t* oid, size_t len) {
    static const uint8_t sha1[] = {0x2b, 0x0e, 0x03, 0x02, 0x1a};
    static const uint8_t sha256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
    static const uint8_t sha384[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02};
    static const uint8_t sha512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
    if (len == sizeof(sha1) && std::memcmp(oid, sha1, len) == 0) return EVP_sha1();
    if (len == sizeof(sha256) && std::memcmp(oid, sha256, len) == 0) return EVP_sha256();
    if (len == sizeof(sha384) && std::memcmp(oid, sha384, len) == 0) return EVP_sha384();
    if (len == sizeof(sha512) && std::memcmp(oid, sha512, len) == 0) return EVP_sha512();
    return nullptr;
}

struct ParsedSignature {
    std::vector<uint8_t> pkcs7;
    std::vector<uint8_t> content;
    std::vector<uint8_t> expectedDigest;
    const EVP_MD* md = nullptr;
};

bool parseAuthenticode(const std::vector<uint8_t>& pkcs7, ParsedSignature& out) {
    if (pkcs7.empty()) return false;
    const uint8_t* d = pkcs7.data();
    size_t n = pkcs7.size();

    DerNode contentInfo = readDer(d, n, 0);
    if (!contentInfo.ok || contentInfo.tag != 0x30) return false;
    auto ci = derChildren(d, n, contentInfo.value, contentInfo.value + contentInfo.len);
    if (ci.size() < 2 || ci[0].tag != 0x06 || ci[1].tag != 0xA0) return false;

    DerNode signedData = readDer(d, n, ci[1].value);
    if (!signedData.ok || signedData.tag != 0x30) return false;
    auto sd = derChildren(d, n, signedData.value, signedData.value + signedData.len);
    if (sd.size() < 3 || sd[2].tag != 0x30) return false;

    auto innerCi = derChildren(d, n, sd[2].value, sd[2].value + sd[2].len);
    if (innerCi.size() < 2 || innerCi[0].tag != 0x06 || innerCi[1].tag != 0xA0) return false;
    static const uint8_t spcIndirectOid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};
    if (innerCi[0].len != sizeof(spcIndirectOid) ||
        std::memcmp(d + innerCi[0].value, spcIndirectOid, sizeof(spcIndirectOid)) != 0) {
        return false;
    }

    // The content [0] EXPLICIT holds the SpcIndirectDataContent SEQUENCE.
    // Authenticode signs the SEQUENCE value bytes, without the outer tag and
    // length, so use those bytes for PKCS#7 signature verification.
    DerNode spc = readDer(d, n, innerCi[1].value);
    if (!spc.ok || spc.tag != 0x30) return false;
    out.content.assign(d + spc.value, d + spc.value + spc.len);

    auto sc = derChildren(d, n, spc.value, spc.value + spc.len);
    if (sc.size() < 2 || sc[1].tag != 0x30) return false;
    auto digestInfo = derChildren(d, n, sc[1].value, sc[1].value + sc[1].len);
    if (digestInfo.size() < 2 || digestInfo[0].tag != 0x30 || digestInfo[1].tag != 0x04) return false;
    auto alg = derChildren(d, n, digestInfo[0].value, digestInfo[0].value + digestInfo[0].len);
    if (alg.empty() || alg[0].tag != 0x06) return false;
    out.md = digestFromOid(d + alg[0].value, alg[0].len);
    if (!out.md) return false;
    out.expectedDigest.assign(d + digestInfo[1].value, d + digestInfo[1].value + digestInfo[1].len);
    out.pkcs7 = pkcs7;
    return true;
}

struct PeLayout {
    size_t optOff = 0;
    size_t dirsOff = 0;
    size_t certOff = 0;
    size_t certSize = 0;
};

bool parsePeLayout(const QByteArray& file, PeLayout& out) {
    const uint8_t* d = reinterpret_cast<const uint8_t*>(file.constData());
    size_t n = static_cast<size_t>(file.size());
    if (n < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
    size_t peOff = readLe32(d + 0x3c);
    if (peOff + 24 > n || std::memcmp(d + peOff, "PE\0\0", 4) != 0) return false;
    size_t opt = peOff + 24;
    if (opt + 2 > n) return false;
    uint16_t magic = readLe16(d + opt);
    size_t dirs = 0;
    size_t numDirsOff = 0;
    if (magic == 0x10b) {
        dirs = opt + 96;
        numDirsOff = opt + 92;
    } else if (magic == 0x20b) {
        dirs = opt + 112;
        numDirsOff = opt + 108;
    } else {
        return false;
    }
    if (dirs + 40 > n || numDirsOff + 4 > n) return false;
    if (readLe32(d + numDirsOff) < 5) return false;
    // The checksum field is the 4 bytes at optional header offset 64.
    if (opt + 68 > n) return false;
    uint32_t certOff = readLe32(d + dirs + 32);
    uint32_t certSize = readLe32(d + dirs + 36);
    if (certOff == 0 || certSize == 0) {
        out = {opt, dirs, 0, 0};
        return true;
    }
    if (static_cast<size_t>(certOff) + certSize > n) return false;
    if (certOff < dirs + 40) return false;
    out = {opt, dirs, certOff, certSize};
    return true;
}

bool computePeDigest(const QByteArray& file, const PeLayout& layout, const EVP_MD* md,
                     std::vector<uint8_t>& out) {
    const uint8_t* d = reinterpret_cast<const uint8_t*>(file.constData());
    size_t n = static_cast<size_t>(file.size());
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1;
    auto update = [&](size_t off, size_t len) {
        if (!ok || len == 0) return;
        ok = EVP_DigestUpdate(ctx, d + off, len) == 1;
    };
    // Authenticode excludes the checksum, the security directory entry, and
    // the certificate table itself.
    update(0, layout.optOff + 64);
    update(layout.optOff + 68, layout.dirsOff + 32 - (layout.optOff + 68));
    update(layout.dirsOff + 40, layout.certOff - (layout.dirsOff + 40));
    if (layout.certOff + layout.certSize < n) {
        update(layout.certOff + layout.certSize, n - (layout.certOff + layout.certSize));
    }
    out.resize(EVP_MD_size(md));
    unsigned int outLen = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, out.data(), &outLen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return false;
    out.resize(outLen);
    return true;
}

void appendDerLength(std::vector<uint8_t>& out, size_t len) {
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
        return;
    }
    uint8_t bytes[8];
    size_t count = 0;
    while (len > 0) {
        bytes[count++] = static_cast<uint8_t>(len & 0xff);
        len >>= 8;
    }
    out.push_back(static_cast<uint8_t>(0x80 | count));
    for (size_t i = count; i > 0; --i) out.push_back(bytes[i - 1]);
}

bool encodeAuthAttrs(STACK_OF(X509_ATTRIBUTE)* attrs, std::vector<uint8_t>& out) {
    std::vector<std::vector<uint8_t>> encoded;
    int count = sk_X509_ATTRIBUTE_num(attrs);
    for (int i = 0; i < count; ++i) {
        X509_ATTRIBUTE* attr = sk_X509_ATTRIBUTE_value(attrs, i);
        unsigned char* buf = nullptr;
        int len = i2d_X509_ATTRIBUTE(attr, &buf);
        if (len < 0 || !buf) return false;
        encoded.emplace_back(buf, buf + len);
        OPENSSL_free(buf);
    }
    // DER requires SET OF members in sorted order.
    std::sort(encoded.begin(), encoded.end());
    size_t bodyLen = 0;
    for (const auto& item : encoded) bodyLen += item.size();
    out.clear();
    out.push_back(0x31); // SET
    appendDerLength(out, bodyLen);
    for (const auto& item : encoded) out.insert(out.end(), item.begin(), item.end());
    return true;
}

bool verifySigner(PKCS7_SIGNER_INFO* si, X509* cert, const std::vector<uint8_t>& content) {
    if (!si || !cert || !si->digest_alg || !si->enc_digest) return false;
    const EVP_MD* md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!md) return false;

    unsigned char contentDigest[EVP_MAX_MD_SIZE];
    unsigned int contentDigestLen = 0;
    if (EVP_Digest(content.data(), content.size(), contentDigest, &contentDigestLen, md, nullptr) != 1) {
        return false;
    }

    std::vector<uint8_t> signedBytes;
    if (si->auth_attr) {
        // The messageDigest signed attribute must match the hash of content.
        bool foundDigest = false;
        int attrCount = sk_X509_ATTRIBUTE_num(si->auth_attr);
        for (int i = 0; i < attrCount; ++i) {
            X509_ATTRIBUTE* attr = sk_X509_ATTRIBUTE_value(si->auth_attr, i);
            if (!attr) continue;
            const ASN1_OBJECT* obj = X509_ATTRIBUTE_get0_object(attr);
            if (!obj || OBJ_obj2nid(obj) != NID_pkcs9_messageDigest) continue;
            if (X509_ATTRIBUTE_count(attr) <= 0) return false;
            const ASN1_TYPE* value = X509_ATTRIBUTE_get0_type(attr, 0);
            if (!value || value->type != V_ASN1_OCTET_STRING || !value->value.octet_string) return false;
            const ASN1_STRING* os = value->value.octet_string;
            if (static_cast<unsigned int>(ASN1_STRING_length(os)) != contentDigestLen ||
                std::memcmp(ASN1_STRING_get0_data(os), contentDigest, contentDigestLen) != 0) {
                return false;
            }
            foundDigest = true;
            break;
        }
        if (!foundDigest) return false;
        if (!encodeAuthAttrs(si->auth_attr, signedBytes)) return false;
    } else {
        signedBytes.assign(content.begin(), content.end());
    }

    EVP_PKEY* pkey = X509_get0_pubkey(cert);
    if (!pkey) return false;
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    if (!mctx) return false;
    bool ok = EVP_DigestVerifyInit(mctx, nullptr, md, nullptr, pkey) == 1;
    if (ok) {
        ok = EVP_DigestVerify(mctx, ASN1_STRING_get0_data(si->enc_digest),
                              static_cast<size_t>(ASN1_STRING_length(si->enc_digest)),
                              signedBytes.data(), signedBytes.size()) == 1;
    }
    EVP_MD_CTX_free(mctx);
    return ok;
}

X509* findSignerCert(STACK_OF(X509)* certs, PKCS7_SIGNER_INFO* si) {
    if (!certs || !si || !si->issuer_and_serial) return nullptr;
    int count = sk_X509_num(certs);
    for (int i = 0; i < count; ++i) {
        X509* cert = sk_X509_value(certs, i);
        if (!cert) continue;
        if (X509_NAME_cmp(X509_get_issuer_name(cert), si->issuer_and_serial->issuer) != 0) continue;
        if (ASN1_INTEGER_cmp(X509_get0_serialNumber(cert), si->issuer_and_serial->serial) != 0) continue;
        return cert;
    }
    return nullptr;
}

LONG verifyPkcs7(const ParsedSignature& sig) {
    const uint8_t* p = sig.pkcs7.data();
    const unsigned char* pp = p;
    PKCS7* p7 = d2i_PKCS7(nullptr, &pp, static_cast<long>(sig.pkcs7.size()));
    if (!p7) return TRUST_E_BAD_DIGEST;
    if (!PKCS7_type_is_signed(p7) || !p7->d.sign || !p7->d.sign->signer_info) {
        PKCS7_free(p7);
        return TRUST_E_NOSIGNATURE;
    }

    STACK_OF(PKCS7_SIGNER_INFO)* signers = p7->d.sign->signer_info;
    int signerCount = sk_PKCS7_SIGNER_INFO_num(signers);
    if (signerCount <= 0) {
        PKCS7_free(p7);
        return TRUST_E_NOSIGNATURE;
    }

    X509* signerCert = nullptr;
    bool anyVerified = false;
    for (int i = 0; i < signerCount; ++i) {
        PKCS7_SIGNER_INFO* si = sk_PKCS7_SIGNER_INFO_value(signers, i);
        X509* cert = findSignerCert(p7->d.sign->cert, si);
        if (!cert) {
            PKCS7_free(p7);
            return TRUST_E_NO_SIGNER_CERT;
        }
        if (!verifySigner(si, cert, sig.content)) {
            PKCS7_free(p7);
            return TRUST_E_CERT_SIGNATURE;
        }
        if (!signerCert) signerCert = cert;
        anyVerified = true;
    }
    if (!anyVerified) {
        PKCS7_free(p7);
        return TRUST_E_NO_SIGNER_CERT;
    }

    X509_STORE* store = X509_STORE_new();
    STACK_OF(X509)* untrusted = sk_X509_new_null();
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    LONG result = S_OK_VALUE;
    if (!store || !untrusted || !ctx) {
        result = TRUST_E_SYSTEM_ERROR;
    } else {
        X509_STORE_set_default_paths(store);
        if (p7->d.sign->cert) {
            int certCount = sk_X509_num(p7->d.sign->cert);
            for (int i = 0; i < certCount; ++i) {
                X509* c = sk_X509_value(p7->d.sign->cert, i);
                if (c && c != signerCert) sk_X509_push(untrusted, c);
            }
        }
        if (X509_STORE_CTX_init(ctx, store, signerCert, untrusted) != 1) {
            result = TRUST_E_SYSTEM_ERROR;
        } else if (X509_verify_cert(ctx) != 1) {
            int err = X509_STORE_CTX_get_error(ctx);
            switch (err) {
                case X509_V_ERR_CERT_HAS_EXPIRED:
                case X509_V_ERR_CERT_NOT_YET_VALID:
                    result = CERT_E_EXPIRED;
                    break;
                case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
                case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
                case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
                    result = CERT_E_UNTRUSTEDROOT;
                    break;
                case X509_V_ERR_CERT_SIGNATURE_FAILURE:
                case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
                    result = TRUST_E_CERT_SIGNATURE;
                    break;
                default:
                    result = CERT_E_CHAINING;
                    break;
            }
        }
    }
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    PKCS7_free(p7);
    return result;
}

LONG verifyPeFile(const QByteArray& file) {
    PeLayout layout;
    if (!parsePeLayout(file, layout)) return TRUST_E_SUBJECT_FORM_UNKNOWN;
    if (layout.certSize == 0) return TRUST_E_NOSIGNATURE;

    const uint8_t* d = reinterpret_cast<const uint8_t*>(file.constData());
    size_t pos = layout.certOff;
    size_t end = layout.certOff + layout.certSize;
    std::vector<uint8_t> pkcs7;
    while (pos + 8 <= end) {
        uint32_t length = readLe32(d + pos);
        uint16_t certificateType = readLe16(d + pos + 6);
        if (length < 8 || pos + length > end) return TRUST_E_BAD_DIGEST;
        if (certificateType == 0x0002) { // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            pkcs7.assign(d + pos + 8, d + pos + length);
            break;
        }
        size_t next = pos + ((static_cast<size_t>(length) + 7u) & ~size_t(7u));
        if (next <= pos) break;
        pos = next;
    }
    if (pkcs7.empty()) return TRUST_E_NOSIGNATURE;

    ParsedSignature sig;
    if (!parseAuthenticode(pkcs7, sig)) return TRUST_E_BAD_DIGEST;

    std::vector<uint8_t> computed;
    if (!computePeDigest(file, layout, sig.md, computed)) return TRUST_E_SYSTEM_ERROR;
    if (computed.size() != sig.expectedDigest.size() ||
        std::memcmp(computed.data(), sig.expectedDigest.data(), computed.size()) != 0) {
        return TRUST_E_BAD_DIGEST;
    }
    return verifyPkcs7(sig);
}

} // namespace

extern "C" {

LONG WinVerifyTrustEx(void* hwnd, void* pgActionID, void* pWinTrustData) {
    (void)hwnd;
    if (!pgActionID || !pWinTrustData) return E_INVALIDARG_VALUE;
    if (!isGenericVerifyV2(*static_cast<const GUID*>(pgActionID))) return TRUST_E_ACTION_UNKNOWN;

    auto* data = static_cast<W2xWintrustData*>(pWinTrustData);
    if (data->cbStruct < sizeof(W2xWintrustData)) return E_INVALIDARG_VALUE;

    if (data->dwStateAction == WTD_STATEACTION_CLOSE) {
        data->hWVTStateData = nullptr;
        return S_OK_VALUE;
    }
    if (data->dwUnionChoice != WTD_CHOICE_FILE) return TRUST_E_SUBJECT_FORM_UNKNOWN;
    if (!data->pFile) return E_INVALIDARG_VALUE;
    auto* fi = data->pFile;
    if (fi->cbStruct < sizeof(W2xWintrustFileInfo)) return E_INVALIDARG_VALUE;

    QString path;
    if (fi->pcwszFilePath) {
        path = QString::fromUtf16(reinterpret_cast<const char16_t*>(fi->pcwszFilePath));
    } else if (fi->hFile) {
        // A Win32toPosix file handle is usually a raw file descriptor.
        char procPath[64];
        std::snprintf(procPath, sizeof(procPath), "/proc/self/fd/%d",
                      static_cast<int>(reinterpret_cast<intptr_t>(fi->hFile)));
        char resolved[4096];
        ssize_t n = ::readlink(procPath, resolved, sizeof(resolved) - 1);
        if (n <= 0) return ERROR_FILE_NOT_FOUND_VALUE;
        resolved[n] = '\0';
        path = QString::fromLocal8Bit(resolved);
    } else {
        return E_INVALIDARG_VALUE;
    }

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return ERROR_FILE_NOT_FOUND_VALUE;
    QByteArray bytes = file.readAll();
    file.close();
    return verifyPeFile(bytes);
}

} // extern "C"
