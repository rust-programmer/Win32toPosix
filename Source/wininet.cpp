#include "windows.h"

#include <QUrl>
#include <QString>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

namespace {

typedef unsigned short INTERNET_PORT;

typedef enum {
    INTERNET_SCHEME_PARTIAL = -2,
    INTERNET_SCHEME_UNKNOWN = -1,
    INTERNET_SCHEME_DEFAULT = 0,
    INTERNET_SCHEME_FTP,
    INTERNET_SCHEME_GOPHER,
    INTERNET_SCHEME_HTTP,
    INTERNET_SCHEME_HTTPS,
    INTERNET_SCHEME_FILE,
    INTERNET_SCHEME_NEWS,
    INTERNET_SCHEME_MAILTO,
    INTERNET_SCHEME_SOCKS,
    INTERNET_SCHEME_JAVASCRIPT,
    INTERNET_SCHEME_VBSCRIPT,
    INTERNET_SCHEME_RES,
    INTERNET_SCHEME_FIRST = INTERNET_SCHEME_FTP,
    INTERNET_SCHEME_LAST = INTERNET_SCHEME_RES
} INTERNET_SCHEME;

struct URL_COMPONENTSA {
    DWORD dwStructSize;
    LPSTR lpszScheme;
    DWORD dwSchemeLength;
    INTERNET_SCHEME nScheme;
    LPSTR lpszHostName;
    DWORD dwHostNameLength;
    INTERNET_PORT nPort;
    LPSTR lpszUserName;
    DWORD dwUserNameLength;
    LPSTR lpszPassword;
    DWORD dwPasswordLength;
    LPSTR lpszUrlPath;
    DWORD dwUrlPathLength;
    LPSTR lpszExtraInfo;
    DWORD dwExtraInfoLength;
};

constexpr uint32_t kInternetHandleMagic = 0x494E4554u; // 'INET'

enum HandleType { HT_SESSION, HT_CONNECT, HT_REQUEST };

struct W2xInternetHandle {
    uint32_t magic;
    HandleType type;
    // session
    std::string agent;
    // connect
    W2xInternetHandle* session = nullptr;
    std::string host;
    int port = 80;
    bool https = false;
    // request
    W2xInternetHandle* connect = nullptr;
    std::string verb;
    std::string path;
    std::string headers;       // request headers accumulated
    std::string requestBody;
    // response
    int statusCode = 0;
    std::string responseHeaders;
    std::string body;
    size_t offset = 0;
    bool sent = false;
};

std::mutex g_internetMutex;
std::vector<W2xInternetHandle*> g_internetHandles;

W2xInternetHandle* findInternetHandleLocked(void* h) {
    if (!h) return nullptr;
    for (W2xInternetHandle* handle : g_internetHandles) {
        if (handle == h && handle->magic == kInternetHandleMagic) return handle;
    }
    return nullptr;
}

void closeSocket(int fd) { if (fd >= 0) ::close(fd); }

bool sendAll(int fd, SSL* ssl, const char* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n;
        if (ssl) {
            n = SSL_write(ssl, buf + sent, (int)(len - sent));
            if (n <= 0) return false;
        } else {
            n = ::send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
            if (n <= 0) return false;
        }
        sent += (size_t)n;
    }
    return true;
}

int recvSome(int fd, SSL* ssl, char* buf, size_t cap) {
    if (ssl) {
        int n = SSL_read(ssl, buf, (int)cap);
        if (n > 0) return n;
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
        return -1;
    } else {
        ssize_t n = ::recv(fd, buf, cap, 0);
        if (n > 0) return (int)n;
        if (n == 0) return -2; // EOF
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
}

std::string toLower(std::string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

} // namespace

extern "C" {

void* InternetOpenA(LPCSTR lpszAgent, DWORD dwAccessType, LPCSTR lpszProxy,
                    LPCSTR lpszProxyBypass, DWORD dwFlags) {
    (void)dwAccessType; (void)lpszProxy; (void)lpszProxyBypass; (void)dwFlags;
    auto* handle = new W2xInternetHandle();
    if (!handle) return nullptr;
    handle->magic = kInternetHandleMagic;
    handle->type = HT_SESSION;
    handle->agent = lpszAgent ? lpszAgent : "";
    std::lock_guard<std::mutex> lock(g_internetMutex);
    g_internetHandles.push_back(handle);
    return handle;
}

void* InternetConnectA(void* hInternet, LPCSTR lpszServerName, int nServerPort,
                        LPCSTR lpszUsername, LPCSTR lpszPassword, DWORD dwService,
                        DWORD dwFlags, DWORD_PTR dwContext) {
    (void)lpszUsername; (void)lpszPassword; (void)dwFlags; (void)dwContext;
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* session = findInternetHandleLocked(hInternet);
    if (!session || session->type != HT_SESSION) {
        SetLastError(6);
        return nullptr;
    }
    if (!lpszServerName) {
        SetLastError(87);
        return nullptr;
    }
    auto* handle = new W2xInternetHandle();
    if (!handle) return nullptr;
    handle->magic = kInternetHandleMagic;
    handle->type = HT_CONNECT;
    handle->session = session;
    handle->host = lpszServerName;
    bool https = false;
    int defaultPort = 80;
    if (dwService == 3) { https = true; defaultPort = 443; } // INTERNET_SERVICE_HTTPS
    else if (dwService == 1) { https = false; defaultPort = 80; } // HTTP
    if (nServerPort == 0) nServerPort = defaultPort;
    if (nServerPort == 443) https = true;
    handle->port = nServerPort;
    handle->https = https;
    g_internetHandles.push_back(handle);
    return handle;
}

void* HttpOpenRequestA(void* hConnect, LPCSTR lpszVerb, LPCSTR lpszObjectName,
                        LPCSTR lpszVersion, LPCSTR lpszReferrer, LPCSTR* lplpszAcceptTypes,
                        DWORD dwFlags, DWORD_PTR dwContext) {
    (void)lpszVersion; (void)lpszReferrer; (void)lplpszAcceptTypes; (void)dwFlags; (void)dwContext;
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* conn = findInternetHandleLocked(hConnect);
    if (!conn || conn->type != HT_CONNECT) {
        SetLastError(6);
        return nullptr;
    }
    auto* handle = new W2xInternetHandle();
    if (!handle) return nullptr;
    handle->magic = kInternetHandleMagic;
    handle->type = HT_REQUEST;
    handle->connect = conn;
    handle->verb = lpszVerb ? lpszVerb : "GET";
    handle->path = lpszObjectName ? lpszObjectName : "/";
    if (handle->path.empty()) handle->path = "/";
    g_internetHandles.push_back(handle);
    return handle;
}

BOOL HttpAddRequestHeadersA(void* hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength,
                            DWORD dwModifiers) {
    (void)dwModifiers;
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* handle = findInternetHandleLocked(hRequest);
    if (!handle || handle->type != HT_REQUEST) {
        SetLastError(6);
        return FALSE;
    }
    if (lpszHeaders) {
        std::string headers(lpszHeaders, dwHeadersLength ? dwHeadersLength : std::strlen(lpszHeaders));
        if (!headers.empty()) {
            if (!headers.empty() && headers.back() != '\n') headers += "\r\n";
            handle->headers += headers;
        }
    }
    return TRUE;
}

BOOL HttpSendRequestA(void* hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength,
                      LPVOID lpOptional, DWORD dwOptionalLength) {
    // Gather request data under lock, then do network I/O without holding it.
    std::string host, verb, path, headers, requestBody, agent;
    int port = 80;
    bool https = false;
    W2xInternetHandle* conn = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_internetMutex);
        W2xInternetHandle* req = findInternetHandleLocked(hRequest);
        if (!req || req->type != HT_REQUEST) {
            SetLastError(6);
            return FALSE;
        }
        if (lpszHeaders) {
            std::string h(lpszHeaders, dwHeadersLength ? dwHeadersLength : std::strlen(lpszHeaders));
            if (!h.empty()) {
                if (h.back() != '\n') h += "\r\n";
                req->headers += h;
            }
        }
        if (lpOptional && dwOptionalLength > 0) {
            req->requestBody.assign((const char*)lpOptional, dwOptionalLength);
        }
        conn = req->connect;
        if (!conn) {
            SetLastError(6);
            return FALSE;
        }
        host = conn->host;
        port = conn->port;
        https = conn->https;
        agent = (conn->session ? conn->session->agent : std::string("Win32toPosix"));
        verb = req->verb;
        path = req->path;
        headers = req->headers;
        requestBody = req->requestBody;
    }

    // resolve + connect
    struct addrinfo hints, *res = nullptr;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%d", port);
    if (getaddrinfo(host.c_str(), portStr, &hints, &res) != 0) {
        SetLastError(12029);
        return FALSE;
    }
    int fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        SetLastError(12029);
        return FALSE;
    }

    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    if (https) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); SetLastError(12029); return FALSE; }
        ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); SetLastError(12029); return FALSE; }
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host.c_str());
        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            SetLastError(12029);
            return FALSE;
        }
    }

    std::string request;
    request += verb + " " + path + " HTTP/1.1\r\n";
    request += "Host: " + host + "\r\n";
    request += "Connection: close\r\n";
    request += "User-Agent: " + agent + "\r\n";
    if (!headers.empty()) request += headers;
    if (!requestBody.empty()) {
        char cl[64];
        snprintf(cl, sizeof(cl), "%zu", requestBody.size());
        request += std::string("Content-Length: ") + cl + "\r\n";
    }
    request += "\r\n";
    if (!requestBody.empty()) request += requestBody;

    if (!sendAll(fd, ssl, request.c_str(), request.size())) {
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); }
        close(fd);
        SetLastError(12029);
        return FALSE;
    }

    std::string response;
    char buf[8192];
    for (;;) {
        int n = recvSome(fd, ssl, buf, sizeof(buf));
        if (n == -2) break;
        if (n < 0) {
            if (n == -1) break;
        }
        if (n > 0) {
            response.append(buf, n);
        } else {
            struct pollfd pfd; pfd.fd=fd; pfd.events=POLLIN;
            int r = poll(&pfd, 1, 100);
            if (r <= 0) break;
        }
    }
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); }
    close(fd);

    // Parse status line
    size_t lineEnd = response.find("\r\n");
    int statusCode = 0;
    if (lineEnd != std::string::npos) {
        std::string statusLine = response.substr(0, lineEnd);
        size_t sp1 = statusLine.find(' ');
        size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : statusLine.find(' ', sp1+1);
        if (sp1 != std::string::npos) {
            std::string codeStr = (sp2 == std::string::npos) ? statusLine.substr(sp1+1) : statusLine.substr(sp1+1, sp2-sp1-1);
            statusCode = atoi(codeStr.c_str());
        }
    }

    size_t headerEnd = response.find("\r\n\r\n");
    std::string respHeaders;
    std::string body;
    if (headerEnd != std::string::npos) {
        respHeaders = response.substr(0, headerEnd);
        body = response.substr(headerEnd + 4);
    } else {
        respHeaders = response;
        body.clear();
    }

    std::string lowerHeaders = toLower(respHeaders);
    if (lowerHeaders.find("transfer-encoding: chunked") != std::string::npos) {
        std::string decoded;
        size_t pos = 0;
        while (pos < body.size()) {
            size_t crlf = body.find("\r\n", pos);
            if (crlf == std::string::npos) break;
            std::string sizeHex = body.substr(pos, crlf - pos);
            size_t semi = sizeHex.find(';');
            if (semi != std::string::npos) sizeHex = sizeHex.substr(0, semi);
            while (!sizeHex.empty() && isspace((unsigned char)sizeHex.front())) sizeHex.erase(sizeHex.begin());
            while (!sizeHex.empty() && isspace((unsigned char)sizeHex.back())) sizeHex.pop_back();
            char* endp = nullptr;
            unsigned long chunkSize = strtoul(sizeHex.c_str(), &endp, 16);
            if (chunkSize == 0) break;
            pos = crlf + 2;
            if (pos + chunkSize > body.size()) {
                decoded.append(body, pos, body.size() - pos);
                break;
            }
            decoded.append(body, pos, chunkSize);
            pos += chunkSize + 2;
        }
        body = decoded;
    }

    size_t clPos = lowerHeaders.find("content-length:");
    if (clPos != std::string::npos) {
        size_t valStart = lowerHeaders.find(':', clPos) + 1;
        size_t valEnd = lowerHeaders.find("\r\n", valStart);
        std::string clStr = lowerHeaders.substr(valStart, valEnd - valStart);
        while (!clStr.empty() && isspace((unsigned char)clStr.front())) clStr.erase(clStr.begin());
        while (!clStr.empty() && isspace((unsigned char)clStr.back())) clStr.pop_back();
        size_t cl = (size_t)atol(clStr.c_str());
        if (cl < body.size()) body.resize(cl);
    }

    // Store response under lock.
    {
        std::lock_guard<std::mutex> lock(g_internetMutex);
        W2xInternetHandle* req = findInternetHandleLocked(hRequest);
        if (!req || req->type != HT_REQUEST) {
            SetLastError(6);
            return FALSE;
        }
        req->statusCode = statusCode;
        req->responseHeaders = respHeaders;
        req->body = body;
        req->offset = 0;
        req->sent = true;
    }
    return TRUE;
}

BOOL HttpQueryInfoA(void* hRequest, DWORD dwInfoLevel, LPVOID lpBuffer,
                    LPDWORD lpdwBufferLength, LPDWORD lpdwIndex) {
    (void)lpdwIndex;
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* handle = findInternetHandleLocked(hRequest);
    if (!handle || handle->type != HT_REQUEST) {
        SetLastError(6);
        return FALSE;
    }
    if (!handle->sent) {
        SetLastError(12150);
        return FALSE;
    }
    // dwInfoLevel low 16 bits = info level; 19 = HTTP_QUERY_STATUS_CODE? Actually 19
    // We support status code (level 19) and raw headers (level 21/22).
    DWORD level = dwInfoLevel & 0xFFFF;
    std::string value;
    if (level == 19) { // HTTP_QUERY_STATUS_CODE
        char buf[32]; snprintf(buf, sizeof(buf), "%d", handle->statusCode);
        value = buf;
    } else if (level == 20) { // HTTP_QUERY_STATUS_TEXT
        // extract from status line not stored; return empty
        value = "";
    } else if (level == 21 || level == 22) { // HTTP_QUERY_RAW_HEADERS / RAW_HEADERS_CRLF
        value = handle->responseHeaders;
        if (level == 22) value += "\r\n";
    } else {
        // try header lookup: level >= 0 custom; not supported
        SetLastError(12150); // ERROR_HTTP_HEADER_NOT_FOUND
        return FALSE;
    }
    // write to buffer
    DWORD needed = (DWORD)(value.size() + 1);
    if (lpdwBufferLength) {
        if (*lpdwBufferLength < needed) {
            *lpdwBufferLength = needed;
            SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
            return FALSE;
        }
    }
    if (lpBuffer) {
        memcpy(lpBuffer, value.c_str(), value.size());
        ((char*)lpBuffer)[value.size()] = '\0';
    }
    if (lpdwBufferLength) *lpdwBufferLength = (DWORD)value.size();
    return TRUE;
}

BOOL InternetCrackUrlA(LPCSTR lpszUrl, DWORD dwUrlLength, DWORD dwFlags, void* lpUrlComponents) {
    (void)dwFlags;
    if (!lpszUrl || !lpUrlComponents) return FALSE;
    auto* uc = static_cast<URL_COMPONENTSA*>(lpUrlComponents);
    if (uc->dwStructSize < sizeof(URL_COMPONENTSA)) {
        SetLastError(122);
        return FALSE;
    }

    std::string url;
    if (dwUrlLength == 0) url = lpszUrl ? lpszUrl : "";
    else url.assign(lpszUrl, dwUrlLength);
    if (url.empty()) {
        SetLastError(87);
        return FALSE;
    }

    QUrl q = QUrl(QString::fromUtf8(url.c_str(), static_cast<int>(url.size())), QUrl::TolerantMode);
    if (!q.isValid()) {
        SetLastError(87);
        return FALSE;
    }

    auto scheme = q.scheme().toLower().toStdString();
    auto host = q.host().toStdString();
    auto user = q.userName().toStdString();
    auto password = q.password().toStdString();
    auto path = q.path().toStdString();
    if (path.empty()) path = "/";
    std::string extra;
    if (!q.query().isEmpty()) extra += "?" + q.query().toStdString();
    if (!q.fragment().isEmpty()) extra += "#" + q.fragment().toStdString();

    INTERNET_SCHEME nScheme = INTERNET_SCHEME_UNKNOWN;
    if (scheme == "http") nScheme = INTERNET_SCHEME_HTTP;
    else if (scheme == "https") nScheme = INTERNET_SCHEME_HTTPS;
    else if (scheme == "ftp") nScheme = INTERNET_SCHEME_FTP;
    else if (scheme == "file") nScheme = INTERNET_SCHEME_FILE;
    else if (scheme == "mailto") nScheme = INTERNET_SCHEME_MAILTO;
    else if (scheme == "news") nScheme = INTERNET_SCHEME_NEWS;
    else if (scheme == "gopher") nScheme = INTERNET_SCHEME_GOPHER;
    else if (scheme == "javascript") nScheme = INTERNET_SCHEME_JAVASCRIPT;
    else if (scheme == "vbscript") nScheme = INTERNET_SCHEME_VBSCRIPT;
    else if (scheme == "res") nScheme = INTERNET_SCHEME_RES;
    else if (!scheme.empty()) nScheme = INTERNET_SCHEME_UNKNOWN;

    uc->nScheme = nScheme;
    int defaultPort = (nScheme == INTERNET_SCHEME_HTTPS) ? 443 : (nScheme == INTERNET_SCHEME_HTTP ? 80 : (nScheme == INTERNET_SCHEME_FTP ? 21 : 0));
    int p = q.port(defaultPort);
    uc->nPort = static_cast<INTERNET_PORT>(p > 0 ? p : 0);

    auto fillField = [&](LPSTR& field, DWORD& length, const std::string& value) {
        if (field && length > 0) {
            if (value.size() + 1 > length) {
                length = static_cast<DWORD>(value.size());
                SetLastError(122);
                return false;
            }
            std::memcpy(field, value.c_str(), value.size());
            field[value.size()] = '\0';
            length = static_cast<DWORD>(value.size());
        } else {
            length = static_cast<DWORD>(value.size());
        }
        return true;
    };

    bool ok = true;
    ok = fillField(uc->lpszScheme, uc->dwSchemeLength, scheme) && ok;
    ok = fillField(uc->lpszHostName, uc->dwHostNameLength, host) && ok;
    ok = fillField(uc->lpszUserName, uc->dwUserNameLength, user) && ok;
    ok = fillField(uc->lpszPassword, uc->dwPasswordLength, password) && ok;
    ok = fillField(uc->lpszUrlPath, uc->dwUrlPathLength, path) && ok;
    ok = fillField(uc->lpszExtraInfo, uc->dwExtraInfoLength, extra) && ok;
    return ok ? TRUE : FALSE;
}

BOOL InternetSetOptionA(void* hInternet, DWORD dwOption, LPVOID lpBuffer, DWORD dwBufferLength) {
    (void)dwOption; (void)lpBuffer; (void)dwBufferLength;
    if (hInternet) {
        std::lock_guard<std::mutex> lock(g_internetMutex);
        if (!findInternetHandleLocked(hInternet)) {
            SetLastError(6);
            return FALSE;
        }
    }
    return TRUE;
}

BOOL InternetGetConnectedState(LPDWORD lpdwFlags, DWORD dwReserved) {
    (void)dwReserved;
    if (lpdwFlags) *lpdwFlags = 0x02;
    return TRUE;
}

BOOL InternetReadFile(void* hFile, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead,
                      LPDWORD lpdwNumberOfBytesRead) {
    if (lpdwNumberOfBytesRead) *lpdwNumberOfBytesRead = 0;
    if (dwNumberOfBytesToRead != 0 && !lpBuffer) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* handle = findInternetHandleLocked(hFile);
    if (!handle) {
        SetLastError(6);
        return FALSE;
    }
    // Allow reading from request handles (body) only.
    DWORD toCopy = 0;
    if (handle->offset < handle->body.size()) {
        size_t available = handle->body.size() - handle->offset;
        toCopy = static_cast<DWORD>(std::min<size_t>(available, dwNumberOfBytesToRead));
    }
    if (toCopy > 0) {
        std::memcpy(lpBuffer, handle->body.data() + handle->offset, toCopy);
        handle->offset += toCopy;
    }
    if (lpdwNumberOfBytesRead) *lpdwNumberOfBytesRead = toCopy;
    return TRUE;
}

BOOL InternetCloseHandle(void* hInternet) {
    std::lock_guard<std::mutex> lock(g_internetMutex);
    W2xInternetHandle* handle = findInternetHandleLocked(hInternet);
    if (!handle) {
        SetLastError(6);
        return FALSE;
    }
    for (auto it = g_internetHandles.begin(); it != g_internetHandles.end(); ++it) {
        if (*it == handle) {
            g_internetHandles.erase(it);
            break;
        }
    }
    handle->magic = 0;
    delete handle;
    return TRUE;
}

} // extern "C"
