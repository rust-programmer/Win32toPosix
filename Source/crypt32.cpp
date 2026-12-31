#include "windows.h"

#include <cstring>
#include <openssl/x509.h>
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <ctime>
#include <vector>
#include <string>
#include <mutex>
#include <set>

// Crypt32.dll subset: enough exports for delay-loaded imports in Rufus.
// Signature verification is not supported, so calls fail cleanly.

extern "C" {

struct W2xCertStore { int dummy; };

static std::mutex g_storeMutex;
static std::set<void*> g_stores;

void* CertOpenStore(LPCSTR lpszStoreProvider, DWORD dwEncodingType, void* hCryptProv,
                    DWORD dwFlags, const void* pvPara) {
    (void)lpszStoreProvider; (void)dwEncodingType; (void)hCryptProv;
    (void)dwFlags; (void)pvPara;
    W2xCertStore* s = new W2xCertStore();
    std::lock_guard<std::mutex> lk(g_storeMutex);
    g_stores.insert(s);
    return s;
}

BOOL CertCloseStore(void* hCertStore, DWORD dwFlags) {
    (void)dwFlags;
    if (!hCertStore) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return FALSE;
    }
    std::lock_guard<std::mutex> lk(g_storeMutex);
    auto it = g_stores.find(hCertStore);
    if (it == g_stores.end()) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return FALSE;
    }
    g_stores.erase(it);
    delete static_cast<W2xCertStore*>(hCertStore);
    return TRUE;
}

DWORD CertGetNameStringA(void* pCertContext, DWORD dwType, DWORD dwFlags,
                         void* pvTypePara, LPSTR pszNameString, DWORD cchNameString) {
    // CERT_CONTEXT layout (x64): dwCertEncodingType, pbCertEncoded, cbCertEncoded,
    // pCertInfo, hCertStore.
    struct CertContext { DWORD enc; const unsigned char* pb; DWORD cb; void* info; void* store; };
    if (!pCertContext) return 0;
    CertContext* ctx = static_cast<CertContext*>(pCertContext);
    if (!ctx->pb || ctx->cb == 0) {
        if (pszNameString && cchNameString > 0) pszNameString[0] = 0;
        return 1;
    }
    const unsigned char* p = ctx->pb;
    X509* x = d2i_X509(nullptr, &p, (long)ctx->cb);
    if (!x) {
        if (pszNameString && cchNameString > 0) pszNameString[0] = 0;
        return 1;
    }
    int useIssuer = (dwFlags & 0x1) ? 1 : 0; // CERT_NAME_ISSUER_FLAG
    X509_NAME* name = const_cast<X509_NAME*>(useIssuer ? X509_get_issuer_name(x) : X509_get_subject_name(x));

    char buf[1024];
    buf[0] = 0;
    if (dwType == 3 && pvTypePara) {
        // ATTR_TYPE: pvTypePara is an OID string.
        int nid = OBJ_txt2nid(static_cast<char*>(pvTypePara));
        if (nid != NID_undef && name) {
            X509_NAME_get_text_by_NID(name, nid, buf, sizeof(buf));
        }
    } else if (dwType == 2) {
        // RDN_TYPE: full name.
        if (name) X509_NAME_oneline(name, buf, sizeof(buf));
    } else {
        // Default to CN for simple display / dns / upn / url / email.
        int nid = NID_commonName;
        if (dwType == 1) nid = NID_pkcs9_emailAddress;
        if (name) {
            int got = X509_NAME_get_text_by_NID(name, nid, buf, sizeof(buf));
            if (got < 0 || buf[0] == 0) {
                // Fall back to organization, then OU.
                if (X509_NAME_get_text_by_NID(name, NID_organizationName, buf, sizeof(buf)) < 0)
                    X509_NAME_get_text_by_NID(name, NID_organizationalUnitName, buf, sizeof(buf));
            }
        }
    }
    X509_free(x);
    size_t len = strlen(buf);
    DWORD required = (DWORD)(len + 1);
    if (pszNameString && cchNameString > 0) {
        DWORD copy = required;
        if (copy > cchNameString) copy = cchNameString;
        memcpy(pszNameString, buf, copy);
        if (copy > 0 && copy < required) pszNameString[copy - 1] = 0;
        if (cchNameString > 0) pszNameString[cchNameString - 1] = 0;
    }
    return required;
}

// Local Win32-compatible structures (not defined in windows.h).
struct W2xCryptBlob { DWORD cbData; BYTE* pbData; };
typedef W2xCryptBlob W2xCertNameBlob;
typedef W2xCryptBlob W2xCryptIntBlob;
typedef W2xCryptBlob W2xCryptObjIdBlob;
struct W2xCryptBitBlob { DWORD cbData; BYTE* pbData; DWORD cUnusedBits; };
struct W2xCryptAlgId { LPSTR pszObjId; W2xCryptObjIdBlob Parameters; };
struct W2xCertPubKeyInfo { W2xCryptAlgId Algorithm; W2xCryptBitBlob PublicKey; };
struct W2xCertExtension { LPSTR pszObjId; BOOL fCritical; W2xCryptObjIdBlob Value; };
struct W2xCertExtensions { DWORD cExtension; W2xCertExtension* rgExtension; };
struct W2xCertInfo {
    DWORD dwVersion;
    W2xCryptIntBlob SerialNumber;
    W2xCryptAlgId SignatureAlgorithm;
    W2xCertNameBlob Issuer;
    FILETIME NotBefore;
    FILETIME NotAfter;
    W2xCertNameBlob Subject;
    W2xCertPubKeyInfo SubjectPublicKeyInfo;
    W2xCryptBitBlob IssuerUniqueId;
    W2xCryptBitBlob SubjectUniqueId;
    DWORD cExtension;
    W2xCertExtension* rgExtension;
};

static FILETIME W2xAsn1TimeToFileTime(const ASN1_TIME* t) {
    FILETIME ft{};
    if (!t) return ft;
    struct tm tmv{};
    if (ASN1_TIME_to_tm(t, &tmv) == 1) {
        time_t sec = timegm(&tmv);
        unsigned long long v = (unsigned long long)(sec + 11644473600ULL) * 10000000ULL;
        ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFULL);
        ft.dwHighDateTime = (DWORD)(v >> 32);
    }
    return ft;
}

static size_t W2xStrLen(const char* s) { return s ? strlen(s) + 1 : 1; }

BOOL CryptDecodeObjectEx(DWORD dwCertEncodingType, LPCSTR lpszStructType,
                         const void* pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                         void* pCryptDecodePara, void* pvStructInfo, DWORD* pcbStructInfo) {
    (void)dwCertEncodingType; (void)dwFlags; (void)pCryptDecodePara;
    if (!pbEncoded || cbEncoded == 0) {
        if (pcbStructInfo) *pcbStructInfo = 0;
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }
    uintptr_t type = (uintptr_t)lpszStructType;
    // Supported structure types (MAKEINTRESOURCE constants).
    const int T_CERT = 1;
    const int T_NAME = 7;
    const int T_EXTENSIONS = 5;
    const int T_PUBKEYINFO = 10;

    // Compute required size and fill.
    // We'll parse once into an X509 if needed.
    X509* x = nullptr;
    if (type == T_CERT || type == T_NAME || type == T_EXTENSIONS || type == T_PUBKEYINFO) {
        const unsigned char* p = static_cast<const unsigned char*>(pbEncoded);
        // For X509_CERT the whole input is a DER cert; for others, input is already the sub-object.
        if (type == T_CERT) {
            const unsigned char* pp = p;
            x = d2i_X509(nullptr, &pp, (long)cbEncoded);
            if (!x) {
                if (pcbStructInfo) *pcbStructInfo = 0;
                SetLastError(0x80092004); // CRYPT_E_NOT_FOUND-ish
                return FALSE;
            }
        }
    } else {
        if (pcbStructInfo) *pcbStructInfo = 0;
        SetLastError(50); // ERROR_NOT_SUPPORTED
        return FALSE;
    }

    // Helper to report size and optionally fill.
    // We'll build into a single allocated block when pvStructInfo provided.

    if (type == T_NAME) {
        // Output: W2xCertNameBlob = { cbData, pbData }, data follows struct.
        size_t structSize = sizeof(W2xCertNameBlob);
        // align data to 8
        size_t dataOffset = (structSize + 7) & ~7ULL;
        size_t total = dataOffset + cbEncoded;
        if (!pvStructInfo) {
            if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
            if (x) X509_free(x);
            return TRUE;
        }
        if (pcbStructInfo && *pcbStructInfo < total) {
            *pcbStructInfo = (DWORD)total;
            if (x) X509_free(x);
            SetLastError(234); // ERROR_MORE_DATA
            return FALSE;
        }
        memset(pvStructInfo, 0, total);
        W2xCertNameBlob* blob = static_cast<W2xCertNameBlob*>(pvStructInfo);
        blob->cbData = cbEncoded;
        blob->pbData = static_cast<BYTE*>(pvStructInfo) + dataOffset;
        memcpy(blob->pbData, pbEncoded, cbEncoded);
        if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
        if (x) X509_free(x);
        return TRUE;
    }

    if (type == T_EXTENSIONS) {
        // Input is DER-encoded SEQUENCE of Extension.
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
        struct ExtInfo { char oid[128]; int critical; const unsigned char* val; int vallen; };
        std::vector<ExtInfo> exts;
        const unsigned char* p = static_cast<const unsigned char*>(pbEncoded);
        long rem = (long)cbEncoded;
        long seqlen = 0;
        int tag = 0, xclass = 0;
        if ((ASN1_get_object(&p, &seqlen, &tag, &xclass, rem) & 0x80) || tag != V_ASN1_SEQUENCE) {
            if (pcbStructInfo) *pcbStructInfo = 0;
            if (x) X509_free(x);
            SetLastError(87);
            return FALSE;
        }
        const unsigned char* q = p;
        long qrem = seqlen;
        while (qrem > 0) {
            const unsigned char* e = q;
            const unsigned char* content = q;
            long elen = 0;
            int etag = 0, eclass = 0;
            if (ASN1_get_object(&content, &elen, &etag, &eclass, qrem) & 0x80) break;
            long totalLen = (long)(content - e) + elen;
            if (totalLen <= 0 || totalLen > qrem) break;
            if (etag == V_ASN1_SEQUENCE) {
                ExtInfo ei;
                memset(&ei, 0, sizeof(ei));
                const unsigned char* r = content;
                long rrem = elen;
                bool ok = false;
                // OID
                const unsigned char* oidStart = r;
                long oidlen = 0;
                int otag = 0, oclass = 0;
                if (!(ASN1_get_object(&r, &oidlen, &otag, &oclass, rrem) & 0x80) && otag == V_ASN1_OBJECT) {
                    long oidTotal = (long)(r - oidStart) + oidlen;
                    const unsigned char* oidPtr = oidStart;
                    ASN1_OBJECT* obj = d2i_ASN1_OBJECT(nullptr, &oidPtr, oidTotal);
                    if (obj) {
                        OBJ_obj2txt(ei.oid, sizeof(ei.oid), obj, 1);
                        ASN1_OBJECT_free(obj);
                        r = oidStart + oidTotal;
                        rrem = elen - (long)(r - content);
                        ok = true;
                    }
                }
                if (ok) {
                    // optional BOOLEAN critical
                    if (rrem > 0) {
                        const unsigned char* bp = r;
                        long blen = 0;
                        int btag = 0, bclass = 0;
                        const unsigned char* bsave = r;
                        if (!(ASN1_get_object(&bp, &blen, &btag, &bclass, rrem) & 0x80) && btag == V_ASN1_BOOLEAN) {
                            if (blen > 0 && bp) ei.critical = (*bp != 0);
                            r = bp + blen;
                            rrem = elen - (long)(r - content);
                        } else {
                            r = bsave;
                        }
                    }
                    // extnValue OCTET STRING
                    if (rrem > 0) {
                        const unsigned char* vp = r;
                        long vlen = 0;
                        int vtag = 0, vclass = 0;
                        if (!(ASN1_get_object(&vp, &vlen, &vtag, &vclass, rrem) & 0x80) && vtag == V_ASN1_OCTET_STRING) {
                            ei.val = vp;
                            ei.vallen = (int)vlen;
                        }
                    }
                    exts.push_back(ei);
                }
            }
            q += totalLen;
            qrem -= totalLen;
        }

        int nExt = (int)exts.size();
        // Compute required size: struct + array + each OID string + each value bytes.
        size_t off = sizeof(W2xCertExtensions);
        size_t arrayOff = (off + 7) & ~7ULL;
        off = arrayOff + (size_t)nExt * sizeof(W2xCertExtension);
        std::vector<size_t> strOffs(nExt), valOffs(nExt);
        for (int i = 0; i < nExt; i++) {
            size_t so = (off + 7) & ~7ULL;
            strOffs[i] = so;
            off = so + W2xStrLen(exts[i].oid);
        }
        for (int i = 0; i < nExt; i++) {
            size_t vo = (off + 7) & ~7ULL;
            valOffs[i] = vo;
            off = vo + (exts[i].vallen > 0 ? (size_t)exts[i].vallen : 0);
        }
        size_t total = off;
        if (!pvStructInfo) {
            if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
            if (x) X509_free(x);
            return TRUE;
        }
        if (pcbStructInfo && *pcbStructInfo < total) {
            *pcbStructInfo = (DWORD)total;
            if (x) X509_free(x);
            SetLastError(234);
            return FALSE;
        }
        memset(pvStructInfo, 0, total);
        BYTE* base = static_cast<BYTE*>(pvStructInfo);
        W2xCertExtensions* outExts = reinterpret_cast<W2xCertExtensions*>(base);
        outExts->cExtension = (DWORD)nExt;
        outExts->rgExtension = nExt > 0 ? reinterpret_cast<W2xCertExtension*>(base + arrayOff) : nullptr;
        for (int i = 0; i < nExt; i++) {
            W2xCertExtension& dst = outExts->rgExtension[i];
            dst.pszObjId = reinterpret_cast<LPSTR>(base + strOffs[i]);
            if (exts[i].oid[0]) memcpy(dst.pszObjId, exts[i].oid, strlen(exts[i].oid) + 1);
            dst.fCritical = exts[i].critical ? TRUE : FALSE;
            dst.Value.cbData = exts[i].vallen > 0 ? (DWORD)exts[i].vallen : 0;
            if (exts[i].vallen > 0) {
                dst.Value.pbData = base + valOffs[i];
                memcpy(dst.Value.pbData, exts[i].val, exts[i].vallen);
            }
        }
        if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
        if (x) X509_free(x);
        return TRUE;
    }

    if (type == T_PUBKEYINFO) {
        // Input is DER SubjectPublicKeyInfo. Parse with d2i_X509_PUBKEY? We'll wrap raw bytes into a minimal struct.
        // Real: fill Algorithm OID + PublicKey bits. Use OpenSSL.
        const unsigned char* pp = static_cast<const unsigned char*>(pbEncoded);
        X509_PUBKEY* pk = d2i_X509_PUBKEY(nullptr, &pp, (long)cbEncoded);
        if (!pk) {
            if (pcbStructInfo) *pcbStructInfo = 0;
            if (x) X509_free(x);
            return FALSE;
        }
        // Get algorithm OID
        const unsigned char* key = nullptr;
        int keylen = 0;
        X509_ALGOR* algor = nullptr;
        X509_PUBKEY_get0_param(nullptr, &key, &keylen, &algor, pk);
        char oidBuf[128] = {0};
        if (algor && algor->algorithm) {
            OBJ_obj2txt(oidBuf, sizeof(oidBuf), algor->algorithm, 1);
        }
        // Compute sizes
        size_t oidLen = strlen(oidBuf) + 1;
        size_t structSize = sizeof(W2xCertPubKeyInfo);
        // align oid string and key bytes
        size_t off = structSize;
        // oid string
        size_t oidOff = (off + 7) & ~7ULL; off = oidOff + oidLen;
        // key bytes
        size_t keyOff = (off + 7) & ~7ULL; off = keyOff + (keylen > 0 ? keylen : 0);
        size_t total = off;
        if (!pvStructInfo) {
            X509_PUBKEY_free(pk);
            if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
            if (x) X509_free(x);
            return TRUE;
        }
        if (pcbStructInfo && *pcbStructInfo < total) {
            *pcbStructInfo = (DWORD)total;
            X509_PUBKEY_free(pk);
            if (x) X509_free(x);
            SetLastError(234);
            return FALSE;
        }
        memset(pvStructInfo, 0, total);
        W2xCertPubKeyInfo* info = static_cast<W2xCertPubKeyInfo*>(pvStructInfo);
        info->Algorithm.pszObjId = reinterpret_cast<LPSTR>(static_cast<BYTE*>(pvStructInfo) + oidOff);
        if (oidLen > 1) memcpy(info->Algorithm.pszObjId, oidBuf, oidLen);
        if (keylen > 0) {
            info->PublicKey.cbData = keylen;
            info->PublicKey.pbData = static_cast<BYTE*>(pvStructInfo) + keyOff;
            memcpy(info->PublicKey.pbData, key, keylen);
        }
        info->PublicKey.cUnusedBits = 0;
        X509_PUBKEY_free(pk);
        if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
        if (x) X509_free(x);
        return TRUE;
    }

    // T_CERT: full CERT_INFO
    if (type == T_CERT) {
        // Gather fields
        long ver = (long)X509_get_version(x) + 1;
        ASN1_INTEGER* serial = X509_get_serialNumber(x);
        int serialLen = serial ? ASN1_STRING_length(serial) : 0;
        const unsigned char* serialData = serial ? ASN1_STRING_get0_data(serial) : nullptr;

        // Signature algorithm OID
        int sigNid = X509_get_signature_nid(x);
        char sigOid[128] = {0};
        const char* sigSn = OBJ_nid2sn(sigNid);
        if (sigSn) { strncpy(sigOid, sigSn, sizeof(sigOid)-1); }
        // Better: get OID from X509_ALGOR
        const X509_ALGOR* sigAlg = nullptr;
        // X509_get0_signature
        const ASN1_BIT_STRING* sig = nullptr;
        X509_get0_signature(&sig, &sigAlg, x);
        char sigOid2[128] = {0};
        if (sigAlg && sigAlg->algorithm) OBJ_obj2txt(sigOid2, sizeof(sigOid2), sigAlg->algorithm, 1);
        if (sigOid2[0]) strcpy(sigOid, sigOid2);

        // Issuer DER
        unsigned char* issuerDer = nullptr;
        int issuerLen = i2d_X509_NAME(X509_get_issuer_name(x), &issuerDer);
        // Subject DER
        unsigned char* subjectDer = nullptr;
        int subjectLen = i2d_X509_NAME(X509_get_subject_name(x), &subjectDer);

        FILETIME nb = W2xAsn1TimeToFileTime(X509_get0_notBefore(x));
        FILETIME na = W2xAsn1TimeToFileTime(X509_get0_notAfter(x));

        // Public key info
        X509_PUBKEY* pk = const_cast<X509_PUBKEY*>(X509_get_X509_PUBKEY(x));
        const unsigned char* key = nullptr;
        int keylen = 0;
        X509_ALGOR* pkAlg = nullptr;
        X509_PUBKEY_get0_param(nullptr, &key, &keylen, &pkAlg, pk);
        char pkOid[128] = {0};
        if (pkAlg && pkAlg->algorithm) OBJ_obj2txt(pkOid, sizeof(pkOid), pkAlg->algorithm, 1);

        // Extensions
        int nExt = X509_get_ext_count(x);
        // Precompute extension sizes
        struct ExtInfo { char oid[128]; int critical; const unsigned char* val; int vallen; };
        std::vector<ExtInfo> exts(nExt);
        for (int i = 0; i < nExt; i++) {
            X509_EXTENSION* e = const_cast<X509_EXTENSION*>(X509_get_ext(x, i));
            memset(&exts[i], 0, sizeof(ExtInfo));
            if (e) {
                const ASN1_OBJECT* obj = X509_EXTENSION_get_object(e);
                if (obj) OBJ_obj2txt(exts[i].oid, sizeof(exts[i].oid), const_cast<ASN1_OBJECT*>(obj), 1);
                exts[i].critical = X509_EXTENSION_get_critical(e);
                const ASN1_OCTET_STRING* v = X509_EXTENSION_get_data(e);
                if (v) { exts[i].val = ASN1_STRING_get0_data(v); exts[i].vallen = ASN1_STRING_length(v); }
            }
        }

        // Compute required size
        size_t off = 0;
        // CERT_INFO struct
        size_t infoOff = off; off += sizeof(W2xCertInfo);
        // SerialNumber bytes
        size_t serialOff = (off + 7) & ~7ULL; off = serialOff + (serialLen > 0 ? serialLen : 0);
        // SignatureAlgorithm pszObjId
        size_t sigOidOff = (off + 7) & ~7ULL; off = sigOidOff + W2xStrLen(sigOid);
        // SignatureAlgorithm Parameters (empty, no bytes) -> 0
        // Issuer bytes
        size_t issuerOff = (off + 7) & ~7ULL; off = issuerOff + (issuerLen > 0 ? issuerLen : 0);
        // Subject bytes
        size_t subjectOff = (off + 7) & ~7ULL; off = subjectOff + (subjectLen > 0 ? subjectLen : 0);
        // PK OID
        size_t pkOidOff = (off + 7) & ~7ULL; off = pkOidOff + W2xStrLen(pkOid);
        // Public key bytes
        size_t keyOff = (off + 7) & ~7ULL; off = keyOff + (keylen > 0 ? keylen : 0);
        // Extensions array
        size_t extArrayOff = 0, extStringsOff = 0, extValsOff = 0;
        if (nExt > 0) {
            extArrayOff = (off + 7) & ~7ULL; off = extArrayOff + nExt * sizeof(W2xCertExtension);
            // per-ext strings and values
            for (int i = 0; i < nExt; i++) {
                size_t sOff = (off + 7) & ~7ULL; off = sOff + W2xStrLen(exts[i].oid);
                // store? We'll recompute in fill; for size just accumulate
                exts[i].critical = exts[i].critical; // noop
            }
            // values
            for (int i = 0; i < nExt; i++) {
                size_t vOff = (off + 7) & ~7ULL; off = vOff + (exts[i].vallen > 0 ? exts[i].vallen : 0);
            }
        }
        size_t total = off;
        if (total == 0) total = sizeof(W2xCertInfo);

        if (!pvStructInfo) {
            if (issuerDer) OPENSSL_free(issuerDer);
            if (subjectDer) OPENSSL_free(subjectDer);
            X509_free(x);
            if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
            return TRUE;
        }
        if (pcbStructInfo && *pcbStructInfo < total) {
            *pcbStructInfo = (DWORD)total;
            if (issuerDer) OPENSSL_free(issuerDer);
            if (subjectDer) OPENSSL_free(subjectDer);
            X509_free(x);
            SetLastError(234);
            return FALSE;
        }
        memset(pvStructInfo, 0, total);
        BYTE* base = static_cast<BYTE*>(pvStructInfo);
        W2xCertInfo* ci = reinterpret_cast<W2xCertInfo*>(base + infoOff);
        ci->dwVersion = (DWORD)ver;
        // SerialNumber
        if (serialLen > 0 && serialData) {
            ci->SerialNumber.cbData = serialLen;
            ci->SerialNumber.pbData = base + serialOff;
            memcpy(ci->SerialNumber.pbData, serialData, serialLen);
        }
        // SignatureAlgorithm
        ci->SignatureAlgorithm.pszObjId = reinterpret_cast<LPSTR>(base + sigOidOff);
        if (sigOid[0]) memcpy(ci->SignatureAlgorithm.pszObjId, sigOid, strlen(sigOid)+1);
        // Issuer
        if (issuerLen > 0 && issuerDer) {
            ci->Issuer.cbData = issuerLen;
            ci->Issuer.pbData = base + issuerOff;
            memcpy(ci->Issuer.pbData, issuerDer, issuerLen);
        }
        ci->NotBefore = nb;
        ci->NotAfter = na;
        // Subject
        if (subjectLen > 0 && subjectDer) {
            ci->Subject.cbData = subjectLen;
            ci->Subject.pbData = base + subjectOff;
            memcpy(ci->Subject.pbData, subjectDer, subjectLen);
        }
        // SubjectPublicKeyInfo
        ci->SubjectPublicKeyInfo.Algorithm.pszObjId = reinterpret_cast<LPSTR>(base + pkOidOff);
        if (pkOid[0]) memcpy(ci->SubjectPublicKeyInfo.Algorithm.pszObjId, pkOid, strlen(pkOid)+1);
        if (keylen > 0 && key) {
            ci->SubjectPublicKeyInfo.PublicKey.cbData = keylen;
            ci->SubjectPublicKeyInfo.PublicKey.pbData = base + keyOff;
            memcpy(ci->SubjectPublicKeyInfo.PublicKey.pbData, key, keylen);
        }
        ci->SubjectPublicKeyInfo.PublicKey.cUnusedBits = 0;
        // Extensions
        if (nExt > 0) {
            ci->cExtension = nExt;
            // recompute offsets for ext array and strings/values (must match size pass)
            size_t o = infoOff + sizeof(W2xCertInfo);
            size_t sOff2 = (o + 7) & ~7ULL; // serialOff already? We need exact; recompute sequentially
            // Recompute all offsets identically
            size_t o2 = 0;
            o2 += sizeof(W2xCertInfo);
            size_t serialOff2 = (o2 + 7) & ~7ULL; o2 = serialOff2 + (serialLen > 0 ? serialLen : 0);
            size_t sigOidOff2 = (o2 + 7) & ~7ULL; o2 = sigOidOff2 + W2xStrLen(sigOid);
            size_t issuerOff2 = (o2 + 7) & ~7ULL; o2 = issuerOff2 + (issuerLen > 0 ? issuerLen : 0);
            size_t subjectOff2 = (o2 + 7) & ~7ULL; o2 = subjectOff2 + (subjectLen > 0 ? subjectLen : 0);
            size_t pkOidOff2 = (o2 + 7) & ~7ULL; o2 = pkOidOff2 + W2xStrLen(pkOid);
            size_t keyOff2 = (o2 + 7) & ~7ULL; o2 = keyOff2 + (keylen > 0 ? keylen : 0);
            size_t extArrayOff2 = (o2 + 7) & ~7ULL; o2 = extArrayOff2 + nExt * sizeof(W2xCertExtension);
            ci->rgExtension = reinterpret_cast<W2xCertExtension*>(base + extArrayOff2);
            // strings and values
            size_t cur = o2;
            for (int i = 0; i < nExt; i++) {
                size_t so = (cur + 7) & ~7ULL; cur = so + W2xStrLen(exts[i].oid);
                ci->rgExtension[i].pszObjId = reinterpret_cast<LPSTR>(base + so);
                if (exts[i].oid[0]) memcpy(ci->rgExtension[i].pszObjId, exts[i].oid, strlen(exts[i].oid)+1);
                ci->rgExtension[i].fCritical = exts[i].critical;
                // value offset computed next pass; store temporarily in Value.pbData? We'll set below
            }
            // values pass
            for (int i = 0; i < nExt; i++) {
                size_t vo = (cur + 7) & ~7ULL; cur = vo + (exts[i].vallen > 0 ? exts[i].vallen : 0);
                ci->rgExtension[i].Value.cbData = exts[i].vallen > 0 ? exts[i].vallen : 0;
                if (exts[i].vallen > 0) {
                    ci->rgExtension[i].Value.pbData = base + vo;
                    memcpy(ci->rgExtension[i].Value.pbData, exts[i].val, exts[i].vallen);
                }
            }
        } else {
            ci->cExtension = 0;
            ci->rgExtension = nullptr;
        }
        ci->IssuerUniqueId.cbData = 0; ci->IssuerUniqueId.pbData = nullptr; ci->IssuerUniqueId.cUnusedBits = 0;
        ci->SubjectUniqueId.cbData = 0; ci->SubjectUniqueId.pbData = nullptr; ci->SubjectUniqueId.cUnusedBits = 0;

        if (issuerDer) OPENSSL_free(issuerDer);
        if (subjectDer) OPENSSL_free(subjectDer);
        X509_free(x);
        if (pcbStructInfo) *pcbStructInfo = (DWORD)total;
        return TRUE;
    }

    if (x) X509_free(x);
    return FALSE;
}

struct W2xCryptMsg {
    DWORD flags;
    DWORD encoding;
    DWORD contentType;
    std::vector<unsigned char> data;
    bool final;
    std::mutex m;
};

static std::mutex g_msgMutex;
static std::set<void*> g_msgs;

void* CryptMsgOpenToDecode(DWORD dwMsgFlags, DWORD dwEncodingType, DWORD dwContentType,
                           void* hCryptProv, void* pRecipientInfo, void* pStreamInfo) {
    (void)hCryptProv; (void)pRecipientInfo; (void)pStreamInfo;
    W2xCryptMsg* m = new W2xCryptMsg();
    m->flags = dwMsgFlags;
    m->encoding = dwEncodingType;
    m->contentType = dwContentType;
    m->final = false;
    std::lock_guard<std::mutex> lk(g_msgMutex);
    g_msgs.insert(m);
    return m;
}

struct W2xCertContext {
    DWORD encoding;
    const unsigned char* pb;
    DWORD cb;
    void* info;
    void* store;
    std::vector<unsigned char> owned;
};

static std::mutex g_certCtxMutex;
static std::set<void*> g_certContexts;

BOOL CertFreeCertificateContext(void* pCertContext) {
    if (!pCertContext) return FALSE;
    std::lock_guard<std::mutex> lk(g_certCtxMutex);
    auto it = g_certContexts.find(pCertContext);
    if (it != g_certContexts.end()) {
        g_certContexts.erase(it);
        delete static_cast<W2xCertContext*>(pCertContext);
    }
    return TRUE;
}

void* CertFindCertificateInStore(void* hCertStore, DWORD dwCertEncodingType, DWORD dwFindFlags,
                                 DWORD dwFindType, const void* pvFindPara, void* pPrevCertContext) {
    (void)dwCertEncodingType; (void)dwFindFlags; (void)dwFindType; (void)pvFindPara; (void)pPrevCertContext;
    std::lock_guard<std::mutex> lk(g_storeMutex);
    if (g_stores.find(hCertStore) == g_stores.end()) return nullptr;
    // Stores are empty: no certificates have been added.
    return nullptr;
}

BOOL CryptMsgGetParam(void* hCryptMsg, DWORD dwParamType, DWORD dwIndex,
                      void* pvData, DWORD* pcbData) {
    (void)dwIndex;
    if (!hCryptMsg) {
        if (pcbData) *pcbData = 0;
        return FALSE;
    }
    std::lock_guard<std::mutex> lk(g_msgMutex);
    if (g_msgs.find(hCryptMsg) == g_msgs.end()) {
        if (pcbData) *pcbData = 0;
        return FALSE;
    }
    W2xCryptMsg* m = static_cast<W2xCryptMsg*>(hCryptMsg);
    std::lock_guard<std::mutex> mlk(m->m);
    // CMSG_CONTENT_PARAM = 2, CMSG_ENCODED_MESSAGE = 29 (return stored data)
    if (dwParamType != 2 && dwParamType != 29) {
        if (pcbData) *pcbData = 0;
        return FALSE;
    }
    const std::vector<unsigned char>& d = m->data;
    DWORD need = (DWORD)d.size();
    if (!pvData) {
        if (pcbData) *pcbData = need;
        return TRUE;
    }
    if (pcbData && *pcbData < need) {
        *pcbData = need;
        SetLastError(234);
        return FALSE;
    }
    if (need > 0) memcpy(pvData, d.data(), need);
    if (pcbData) *pcbData = need;
    return TRUE;
}

struct W2xCertChainContext {
    void* pCertContext;
    void* hAdditionalStore;
    DWORD dwFlags;
};

static std::mutex g_chainMutex;
static std::set<void*> g_chains;

BOOL CertGetCertificateChain(void* hChainEngine, void* pCertContext, void* pTime,
                             void* hAdditionalStore, void* pChainPara, DWORD dwFlags,
                             void* pvReserved, void** ppChainContext) {
    (void)hChainEngine; (void)pTime; (void)pChainPara; (void)pvReserved;
    if (!pCertContext || !ppChainContext) return FALSE;
    W2xCertChainContext* c = new W2xCertChainContext();
    c->pCertContext = pCertContext;
    c->hAdditionalStore = hAdditionalStore;
    c->dwFlags = dwFlags;
    {
        std::lock_guard<std::mutex> lk(g_chainMutex);
        g_chains.insert(c);
    }
    *ppChainContext = c;
    return TRUE;
}

BOOL CertFreeCertificateChain(void* pChainContext) {
    if (!pChainContext) return FALSE;
    std::lock_guard<std::mutex> lk(g_chainMutex);
    auto it = g_chains.find(pChainContext);
    if (it == g_chains.end()) return FALSE;
    g_chains.erase(it);
    delete static_cast<W2xCertChainContext*>(pChainContext);
    return TRUE;
}

BOOL CryptMsgUpdate(void* hCryptMsg, const unsigned char* pbData, DWORD cbData, BOOL fFinal) {
    if (!hCryptMsg) return FALSE;
    std::lock_guard<std::mutex> lk(g_msgMutex);
    if (g_msgs.find(hCryptMsg) == g_msgs.end()) return FALSE;
    W2xCryptMsg* m = static_cast<W2xCryptMsg*>(hCryptMsg);
    std::lock_guard<std::mutex> mlk(m->m);
    if (pbData && cbData > 0) {
        m->data.insert(m->data.end(), pbData, pbData + cbData);
    }
    if (fFinal) m->final = true;
    return TRUE;
}

BOOL CryptMsgClose(void* hCryptMsg) {
    if (!hCryptMsg) return FALSE;
    std::lock_guard<std::mutex> lk(g_msgMutex);
    auto it = g_msgs.find(hCryptMsg);
    if (it == g_msgs.end()) return FALSE;
    g_msgs.erase(it);
    delete static_cast<W2xCryptMsg*>(hCryptMsg);
    return TRUE;
}

BOOL CryptHashCertificate(void* hCryptProv, DWORD AlgidHash, DWORD dwFlags,
                          const unsigned char* pbEncoded, DWORD cbEncoded,
                          unsigned char* pbComputedHash, DWORD* pcbComputedHash) {
    (void)hCryptProv; (void)dwFlags;
    const EVP_MD* md = nullptr;
    switch (AlgidHash) {
        case 0x8003: md = EVP_md5(); break;       // CALG_MD5
        case 0x8004: md = EVP_sha1(); break;     // CALG_SHA1
        case 0x800c: md = EVP_sha256(); break;   // CALG_SHA_256
        case 0x800d: md = EVP_sha384(); break;   // CALG_SHA_384
        case 0x800e: md = EVP_sha512(); break;   // CALG_SHA_512
        default: md = EVP_sha1(); break;
    }
    if (!md) {
        if (pcbComputedHash) *pcbComputedHash = 0;
        return FALSE;
    }
    unsigned int dlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) { if (pcbComputedHash) *pcbComputedHash = 0; return FALSE; }
    if (EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        if (pcbComputedHash) *pcbComputedHash = 0;
        return FALSE;
    }
    EVP_DigestUpdate(ctx, pbEncoded, cbEncoded);
    unsigned char digest[EVP_MAX_MD_SIZE];
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);
    if (!pbComputedHash) {
        if (pcbComputedHash) *pcbComputedHash = dlen;
        return TRUE;
    }
    if (pcbComputedHash && *pcbComputedHash < dlen) {
        *pcbComputedHash = dlen;
        SetLastError(234);
        return FALSE;
    }
    if (dlen > 0) memcpy(pbComputedHash, digest, dlen);
    if (pcbComputedHash) *pcbComputedHash = dlen;
    return TRUE;
}

BOOL CryptQueryObject(DWORD dwObjectType, const void* pvObject, DWORD dwExpectedContentTypeFlags,
                      DWORD dwExpectedFormatTypeFlags, DWORD dwFlags,
                      DWORD* pdwMsgAndCertEncodingType, DWORD* pdwContentType,
                      DWORD* pdwFormatType, void** phCertStore, void** phMsg,
                      const void** ppvContext) {
    (void)dwExpectedContentTypeFlags; (void)dwExpectedFormatTypeFlags; (void)dwFlags;
    if (dwObjectType != 2) { // CERT_QUERY_OBJECT_BLOB
        if (pdwMsgAndCertEncodingType) *pdwMsgAndCertEncodingType = 0;
        if (pdwContentType) *pdwContentType = 0;
        if (pdwFormatType) *pdwFormatType = 0;
        if (phCertStore) *phCertStore = nullptr;
        if (phMsg) *phMsg = nullptr;
        if (ppvContext) *ppvContext = nullptr;
        return FALSE;
    }
    // pvObject points to CRYPT_DATA_BLOB { cbData, pbData }
    struct Blob { DWORD cbData; const unsigned char* pbData; };
    const Blob* b = static_cast<const Blob*>(pvObject);
    if (!b || !b->pbData || b->cbData == 0) {
        if (pdwMsgAndCertEncodingType) *pdwMsgAndCertEncodingType = 0;
        if (pdwContentType) *pdwContentType = 0;
        if (pdwFormatType) *pdwFormatType = 0;
        if (phCertStore) *phCertStore = nullptr;
        if (phMsg) *phMsg = nullptr;
        if (ppvContext) *ppvContext = nullptr;
        return FALSE;
    }
    // Create a store
    void* store = CertOpenStore(nullptr, 0, nullptr, 0, nullptr);
    // Allocate a tracked cert context copying the bytes
    W2xCertContext* ctx = new W2xCertContext();
    ctx->encoding = 1; // X509_ASN_ENCODING
    ctx->owned.assign(b->pbData, b->pbData + b->cbData);
    ctx->pb = ctx->owned.data();
    ctx->cb = (DWORD)ctx->owned.size();
    ctx->info = nullptr;
    ctx->store = store;
    {
        std::lock_guard<std::mutex> lk(g_certCtxMutex);
        g_certContexts.insert(ctx);
    }
    if (pdwMsgAndCertEncodingType) *pdwMsgAndCertEncodingType = 1; // X509_ASN_ENCODING
    if (pdwContentType) *pdwContentType = 1; // CERT_QUERY_CONTENT_CERT
    if (pdwFormatType) *pdwFormatType = 1;   // CERT_QUERY_FORMAT_BINARY
    if (phCertStore) *phCertStore = store;
    if (phMsg) *phMsg = nullptr;
    if (ppvContext) *ppvContext = ctx;
    return TRUE;
}

} // extern "C"
