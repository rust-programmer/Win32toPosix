#include "windows.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <poll.h>
#include <unistd.h>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <thread>
#include <vector>
#include <QString>

namespace {

thread_local int g_wsaLastError = 0;
std::atomic<int> g_wsaStartupCount{0};

int mapErrnoToWsa(int e) {
    switch (e) {
        case 0: return 0;
        case EWOULDBLOCK: return 10035; // WSAEWOULDBLOCK
        case EINPROGRESS: return 10036; // WSAEINPROGRESS
        case EALREADY:    return 10037; // WSAEALREADY
        case ENOTSOCK:    return 10038; // WSAENOTSOCK
        case EMSGSIZE:    return 10040; // WSAEMSGSIZE
        case EPROTOTYPE:  return 10041; // WSAEPROTOTYPE
        case ENOPROTOOPT: return 10042; // WSAENOPROTOOPT
        case EAFNOSUPPORT:return 10047; // WSAEAFNOSUPPORT
        case EADDRINUSE:  return 10048; // WSAEADDRINUSE
        case EADDRNOTAVAIL:return 10049;// WSAEADDRNOTAVAIL
        case ENETDOWN:    return 10050; // WSAENETDOWN
        case ENETUNREACH: return 10051; // WSAENETUNREACH
        case ECONNRESET:  return 10054; // WSAECONNRESET
        case ENOBUFS:     return 10055; // WSAENOBUFS
        case EISCONN:     return 10056; // WSAEISCONN
        case ENOTCONN:    return 10057; // WSAENOTCONN
        case ETIMEDOUT:   return 10060; // WSAETIMEDOUT
        case ECONNREFUSED:return 10061; // WSAECONNREFUSED
        case EACCES:      return 10013; // WSAEACCES
        case EINVAL:      return 10022; // WSAEINVAL
        case EMFILE:      return 10024; // WSAEMFILE
        default:          return 10022;
    }
}

struct WinFdSet {
    uint32_t fd_count;
    uint64_t fd_array[64];
};

static int toPosixSock(uintptr_t s) {
    if (s == (uintptr_t)-1) return -1;
    return static_cast<int>(s);
}

// Windows WSAPROTOCOL_INFOW layout. The first bytes of ProviderId carry a
// marker plus the source process id, source fd and a transfer token so that
// WSASocketW can find the socket when the target process is on this machine.
struct W2xProtocolChain {
    int ChainLen;
    DWORD ChainEntries[7];
};

struct W2xProtocolInfoW {
    DWORD dwServiceFlags1;
    DWORD dwServiceFlags2;
    DWORD dwServiceFlags3;
    DWORD dwServiceFlags4;
    DWORD dwProviderFlags;
    GUID ProviderId;
    DWORD dwCatalogEntryId;
    W2xProtocolChain ProtocolChain;
    int iVersion;
    int iAddressFamily;
    int iMaxSockAddr;
    int iMinSockAddr;
    int iSocketType;
    int iProtocol;
    int iProtocolMaxOffset;
    int iNetworkByteOrder;
    int iSecurityScheme;
    DWORD dwMessageSize;
    DWORD dwProviderReserved;
    WCHAR szProtocol[256 + 1];
};

constexpr uint32_t kW2xProtoMagic = 0x32584457u; // 'W','D','X','2'
std::atomic<uint32_t> g_dupTokenCounter{1};

void encodeDupInfo(GUID& g, int fd, uint32_t pid, uint32_t token) {
    g.Data1 = kW2xProtoMagic;
    g.Data2 = static_cast<uint16_t>(fd & 0xffff);
    g.Data3 = static_cast<uint16_t>((static_cast<uint32_t>(fd) >> 16) & 0xffff);
    g.Data4[0] = static_cast<uint8_t>((pid >> 24) & 0xff);
    g.Data4[1] = static_cast<uint8_t>((pid >> 16) & 0xff);
    g.Data4[2] = static_cast<uint8_t>((pid >> 8) & 0xff);
    g.Data4[3] = static_cast<uint8_t>(pid & 0xff);
    g.Data4[4] = static_cast<uint8_t>((token >> 24) & 0xff);
    g.Data4[5] = static_cast<uint8_t>((token >> 16) & 0xff);
    g.Data4[6] = static_cast<uint8_t>((token >> 8) & 0xff);
    g.Data4[7] = static_cast<uint8_t>(token & 0xff);
}

bool decodeDupInfo(const GUID& g, int& fd, uint32_t& pid, uint32_t& token) {
    if (g.Data1 != kW2xProtoMagic) return false;
    fd = static_cast<int>(g.Data2) | (static_cast<int>(g.Data3) << 16);
    pid = (static_cast<uint32_t>(g.Data4[0]) << 24) |
          (static_cast<uint32_t>(g.Data4[1]) << 16) |
          (static_cast<uint32_t>(g.Data4[2]) << 8) |
          static_cast<uint32_t>(g.Data4[3]);
    token = (static_cast<uint32_t>(g.Data4[4]) << 24) |
            (static_cast<uint32_t>(g.Data4[5]) << 16) |
            (static_cast<uint32_t>(g.Data4[6]) << 8) |
            static_cast<uint32_t>(g.Data4[7]);
    return true;
}

void fillDupAddress(sockaddr_un& addr, uint32_t pid, uint32_t token, socklen_t& len) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1,
                     "w2xws2dup-%u-%u", pid, token);
    len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + (n > 0 ? n : 0));
}

// Create the listener synchronously so that the target process can connect
// as soon as it receives the protocol info. The helper thread only accepts
// the connection and sends the fd over SCM_RIGHTS.
int createDuplicateListener(uint32_t pid, uint32_t token) {
    int ls = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ls < 0) return -1;
    sockaddr_un addr{};
    socklen_t len = 0;
    fillDupAddress(addr, pid, token, len);
    if (::bind(ls, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
        ::listen(ls, 1) != 0) {
        ::close(ls);
        return -1;
    }
    return ls;
}

// Listener thread used when the target socket is opened by a different
// process. It sends the duplicated fd and then exits. If the target never
// connects, the thread times out and closes the listener and fd.
void serveDuplicateFd(int ls, int fd) {
    pollfd pfd{ls, POLLIN, 0};
    if (::poll(&pfd, 1, 10000) > 0) {
        int cs = ::accept(ls, nullptr, nullptr);
        if (cs >= 0) {
            char byte = 'F';
            iovec iov{&byte, 1};
            char cbuf[CMSG_SPACE(sizeof(int))];
            msghdr msg{};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            cmsghdr* cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(cm), &fd, sizeof(int));
            ::sendmsg(cs, &msg, MSG_NOSIGNAL);
            ::close(cs);
        }
    }
    ::close(ls);
    ::close(fd);
}

int receiveDuplicateFd(int srcPid, int srcFd, uint32_t token) {
    if (srcPid == static_cast<int>(::getpid())) {
        int dupfd = ::dup(srcFd);
        if (dupfd < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
        return dupfd;
    }
    int cs = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cs < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    sockaddr_un addr{};
    socklen_t len = 0;
    fillDupAddress(addr, static_cast<uint32_t>(srcPid), token, len);
    if (::connect(cs, reinterpret_cast<sockaddr*>(&addr), len) != 0) {
        g_wsaLastError = mapErrnoToWsa(errno);
        ::close(cs);
        return -1;
    }
    pollfd pfd{cs, POLLIN, 0};
    if (::poll(&pfd, 1, 5000) <= 0) {
        g_wsaLastError = 10060; // WSAETIMEDOUT
        ::close(cs);
        return -1;
    }
    char byte = 0;
    iovec iov{&byte, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t r = ::recvmsg(cs, &msg, 0);
    ::close(cs);
    if (r <= 0) {
        g_wsaLastError = mapErrnoToWsa(errno ? errno : ECONNRESET);
        return -1;
    }
    int received = -1;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            std::memcpy(&received, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    if (received < 0) {
        g_wsaLastError = 10022; // WSAEINVAL
        return -1;
    }
    return received;
}

} // namespace

extern "C" {

int w2xIocpLookupSocket(int fd, void** outPort, unsigned long long* outKey);
void w2xIocpUnassociateSocket(int fd);
BOOL PostQueuedCompletionStatus(void* CompletionPort, unsigned int dwNumberOfBytesTransferred, unsigned long long dwCompletionKey, void* lpOverlapped);

int WSAStartup(unsigned short wVersionRequired, void* lpWSAData) {
    (void)wVersionRequired;
    if (lpWSAData) {
        std::memset(lpWSAData, 0, 408);
        uint16_t ver = 0x0202;
        std::memcpy(lpWSAData, &ver, 2);
        std::memcpy(static_cast<char*>(lpWSAData) + 2, &ver, 2);
    }
    g_wsaStartupCount.fetch_add(1, std::memory_order_relaxed);
    g_wsaLastError = 0;
    return 0;
}

int WSACleanup(void) {
    int count = g_wsaStartupCount.load(std::memory_order_relaxed);
    for (;;) {
        if (count <= 0) {
            g_wsaLastError = 10093; // WSANOTINITIALISED
            return -1;
        }
        if (g_wsaStartupCount.compare_exchange_weak(count, count - 1,
                                                   std::memory_order_relaxed)) {
            break;
        }
    }
    g_wsaLastError = 0;
    return 0;
}

int WSAGetLastError(void) {
    return g_wsaLastError;
}

void WSASetLastError(int iError) {
    g_wsaLastError = iError;
}

uintptr_t w2x_socket(int af, int type, int protocol) {
    int fd = ::socket(af, type, protocol);
    if (fd < 0) {
        g_wsaLastError = mapErrnoToWsa(errno);
        return static_cast<uintptr_t>(-1);
    }
    return static_cast<uintptr_t>(fd);
}

int closesocket(uintptr_t s) {
    w2xIocpUnassociateSocket(toPosixSock(s));
    int r = ::close(toPosixSock(s));
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_connect(uintptr_t s, const struct sockaddr* name, int namelen) {
    int r = ::connect(toPosixSock(s), name, static_cast<socklen_t>(namelen));
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_bind(uintptr_t s, const struct sockaddr* name, int namelen) {
    int r = ::bind(toPosixSock(s), name, static_cast<socklen_t>(namelen));
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_listen(uintptr_t s, int backlog) {
    int r = ::listen(toPosixSock(s), backlog);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

uintptr_t w2x_accept(uintptr_t s, struct sockaddr* addr, int* addrlen) {
    socklen_t sl = addrlen ? static_cast<socklen_t>(*addrlen) : 0;
    int r = ::accept(toPosixSock(s), addr, addrlen ? &sl : nullptr);
    if (addrlen) *addrlen = static_cast<int>(sl);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return static_cast<uintptr_t>(-1); }
    return static_cast<uintptr_t>(r);
}

int w2x_send(uintptr_t s, const char* buf, int len, int flags) {
    ssize_t r = ::send(toPosixSock(s), buf, static_cast<size_t>(len), flags);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return static_cast<int>(r);
}

int w2x_recv(uintptr_t s, char* buf, int len, int flags) {
    ssize_t r = ::recv(toPosixSock(s), buf, static_cast<size_t>(len), flags);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return static_cast<int>(r);
}

int w2x_sendto(uintptr_t s, const char* buf, int len, int flags,
               const struct sockaddr* to, int tolen) {
    ssize_t r = ::sendto(toPosixSock(s), buf, static_cast<size_t>(len), flags, to, static_cast<socklen_t>(tolen));
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return static_cast<int>(r);
}

int w2x_recvfrom(uintptr_t s, char* buf, int len, int flags,
                 struct sockaddr* from, int* fromlen) {
    socklen_t sl = fromlen ? static_cast<socklen_t>(*fromlen) : 0;
    ssize_t r = ::recvfrom(toPosixSock(s), buf, static_cast<size_t>(len), flags, from, fromlen ? &sl : nullptr);
    if (fromlen) *fromlen = static_cast<int>(sl);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return static_cast<int>(r);
}

int w2x_shutdown(uintptr_t s, int how) {
    int r = ::shutdown(toPosixSock(s), how);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_getsockopt(uintptr_t s, int level, int optname, char* optval, int* optlen) {
    int plevel = (level == 0xffff) ? SOL_SOCKET : level;
    int popt = optname;
    if (level == 0xffff) {
        switch (optname) {
            case 0x0004: popt = SO_REUSEADDR; break;
            case 0x0008: popt = SO_KEEPALIVE; break;
            case 0x0020: popt = SO_BROADCAST; break;
            case 0x1001: popt = SO_SNDBUF; break;
            case 0x1002: popt = SO_RCVBUF; break;
            case 0x1007: popt = SO_ERROR; break;
            case 0x1008: popt = SO_TYPE; break;
            default: break;
        }
    }
    socklen_t sl = optlen ? static_cast<socklen_t>(*optlen) : 0;
    int r = ::getsockopt(toPosixSock(s), plevel, popt, optval, optlen ? &sl : nullptr);
    if (optlen) *optlen = static_cast<int>(sl);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_setsockopt(uintptr_t s, int level, int optname, const char* optval, int optlen) {
    int plevel = (level == 0xffff) ? SOL_SOCKET : level;
    int popt = optname;
    if (level == 0xffff) {
        switch (optname) {
            case 0x0004: popt = SO_REUSEADDR; break;
            case 0x0008: popt = SO_KEEPALIVE; break;
            case 0x0020: popt = SO_BROADCAST; break;
            case 0x1001: popt = SO_SNDBUF; break;
            case 0x1002: popt = SO_RCVBUF; break;
            default: break;
        }
    }
    int r = ::setsockopt(toPosixSock(s), plevel, popt, optval, static_cast<socklen_t>(optlen));
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_getsockname(uintptr_t s, struct sockaddr* name, int* namelen) {
    socklen_t sl = namelen ? static_cast<socklen_t>(*namelen) : 0;
    int r = ::getsockname(toPosixSock(s), name, namelen ? &sl : nullptr);
    if (namelen) *namelen = static_cast<int>(sl);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int w2x_getpeername(uintptr_t s, struct sockaddr* name, int* namelen) {
    socklen_t sl = namelen ? static_cast<socklen_t>(*namelen) : 0;
    int r = ::getpeername(toPosixSock(s), name, namelen ? &sl : nullptr);
    if (namelen) *namelen = static_cast<int>(sl);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    return 0;
}

int ioctlsocket(uintptr_t s, long cmd, unsigned long* argp) {
    if (!argp) { g_wsaLastError = 10022; return -1; }
    int val = static_cast<int>(*argp);
    unsigned long pcmd = static_cast<unsigned long>(cmd);
    if (static_cast<uint32_t>(cmd) == 0x8004667eu) pcmd = FIONBIO;
    else if (static_cast<uint32_t>(cmd) == 0x4004667fu) pcmd = FIONREAD;
    int r = ::ioctl(toPosixSock(s), pcmd, &val);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    *argp = static_cast<unsigned long>(val);
    return 0;
}

int w2x_select(int nfds, WinFdSet* readfds, WinFdSet* writefds, WinFdSet* exceptfds,
               const struct timeval* timeout) {
    (void)nfds;
    fd_set rf, wf, ef;
    FD_ZERO(&rf); FD_ZERO(&wf); FD_ZERO(&ef);
    int maxfd = -1;
    auto fill = [&](WinFdSet* ws, fd_set* fs) {
        if (!ws) return;
        uint32_t c = std::min<uint32_t>(ws->fd_count, 64);
        for (uint32_t i = 0; i < c; ++i) {
            int fd = toPosixSock(ws->fd_array[i]);
            if (fd >= 0 && fd < FD_SETSIZE) {
                FD_SET(fd, fs);
                if (fd > maxfd) maxfd = fd;
            }
        }
    };
    fill(readfds, &rf); fill(writefds, &wf); fill(exceptfds, &ef);
    struct timeval tvCopy;
    struct timeval* tvPtr = nullptr;
    if (timeout) {
        // Windows timeval has two 32-bit longs; handle 8-byte layout safely.
        const int32_t* tv32 = reinterpret_cast<const int32_t*>(timeout);
        tvCopy.tv_sec = tv32[0];
        tvCopy.tv_usec = tv32[1];
        tvPtr = &tvCopy;
    }
    int r = ::select(maxfd + 1, readfds ? &rf : nullptr, writefds ? &wf : nullptr,
                     exceptfds ? &ef : nullptr, tvPtr);
    if (r < 0) { g_wsaLastError = mapErrnoToWsa(errno); return -1; }
    auto store = [&](WinFdSet* ws, fd_set* fs) {
        if (!ws) return;
        uint32_t out = 0;
        uint32_t c = std::min<uint32_t>(ws->fd_count, 64);
        for (uint32_t i = 0; i < c; ++i) {
            int fd = toPosixSock(ws->fd_array[i]);
            if (fd >= 0 && fd < FD_SETSIZE && FD_ISSET(fd, fs)) {
                ws->fd_array[out++] = ws->fd_array[i];
            }
        }
        ws->fd_count = out;
    };
    store(readfds, &rf); store(writefds, &wf); store(exceptfds, &ef);
    return r;
}

int __WSAFDIsSet(uintptr_t fd, WinFdSet* set) {
    if (!set) return 0;
    uint32_t c = std::min<uint32_t>(set->fd_count, 64);
    for (uint32_t i = 0; i < c; ++i) {
        if (set->fd_array[i] == fd) return 1;
    }
    return 0;
}

uint32_t w2x_htonl(uint32_t v) { return htonl(v); }
uint16_t w2x_htons(uint16_t v) { return htons(v); }
uint32_t w2x_ntohl(uint32_t v) { return ntohl(v); }
uint16_t w2x_ntohs(uint16_t v) { return ntohs(v); }
unsigned long w2x_inet_addr(const char* cp) { return cp ? inet_addr(cp) : INADDR_NONE; }
char* w2x_inet_ntoa(struct in_addr in) { return inet_ntoa(in); }
int w2x_inet_pton(int af, const char* src, void* dst) { return inet_pton(af, src, dst); }
const char* w2x_inet_ntop(int af, const void* src, char* dst, socklen_t size) { return inet_ntop(af, src, dst, size); }
int w2x_gethostname(char* name, int namelen) { return ::gethostname(name, static_cast<size_t>(namelen)); }
// Windows-layout addrinfo. Rust's Windows std expects the Windows field order
// (ai_canonname before ai_addr), while glibc's struct addrinfo has ai_addr
// before ai_canonname. Allocate results in the Windows layout so Rust code
// reads the correct pointers.
struct W2xAddrInfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    size_t ai_addrlen;
    char* ai_canonname;
    struct sockaddr* ai_addr;
    W2xAddrInfo* ai_next;
};

int w2x_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res) {
    const W2xAddrInfo* whints = reinterpret_cast<const W2xAddrInfo*>(hints);
    struct addrinfo lhints;
    struct addrinfo* lhintsPtr = nullptr;
    if (whints) {
        std::memset(&lhints, 0, sizeof(lhints));
        lhints.ai_flags = whints->ai_flags;
        lhints.ai_family = whints->ai_family;
        lhints.ai_socktype = whints->ai_socktype;
        lhints.ai_protocol = whints->ai_protocol;
        lhintsPtr = &lhints;
    }
    struct addrinfo* lres = nullptr;
    int r = ::getaddrinfo(node, service, lhintsPtr, &lres);
    if (r != 0 || !lres) {
        if (res) *res = nullptr;
        return r;
    }
    W2xAddrInfo* whead = nullptr;
    W2xAddrInfo* wtail = nullptr;
    for (struct addrinfo* p = lres; p; p = p->ai_next) {
        W2xAddrInfo* w = (W2xAddrInfo*)std::malloc(sizeof(W2xAddrInfo));
        if (!w) { r = EAI_MEMORY; break; }
        std::memset(w, 0, sizeof(*w));
        w->ai_flags = p->ai_flags;
        w->ai_family = p->ai_family;
        w->ai_socktype = p->ai_socktype;
        w->ai_protocol = p->ai_protocol;
        w->ai_addrlen = p->ai_addrlen;
        if (p->ai_canonname) {
            size_t clen = std::strlen(p->ai_canonname) + 1;
            w->ai_canonname = (char*)std::malloc(clen);
            if (w->ai_canonname) std::memcpy(w->ai_canonname, p->ai_canonname, clen);
        }
        if (p->ai_addr && p->ai_addrlen > 0) {
            w->ai_addr = (struct sockaddr*)std::malloc(p->ai_addrlen);
            if (w->ai_addr) std::memcpy(w->ai_addr, p->ai_addr, p->ai_addrlen);
        }
        w->ai_next = nullptr;
        if (!whead) whead = w;
        else wtail->ai_next = w;
        wtail = w;
    }
    ::freeaddrinfo(lres);
    if (r != 0) {
        // free partial
        W2xAddrInfo* w = whead;
        while (w) { W2xAddrInfo* n = w->ai_next; std::free(w->ai_addr); std::free(w->ai_canonname); std::free(w); w = n; }
        if (res) *res = nullptr;
        return r;
    }
    if (res) *res = reinterpret_cast<struct addrinfo*>(whead);
    return 0;
}

void w2x_freeaddrinfo(struct addrinfo* res) {
    W2xAddrInfo* w = reinterpret_cast<W2xAddrInfo*>(res);
    while (w) {
        W2xAddrInfo* next = w->ai_next;
        std::free(w->ai_addr);
        std::free(w->ai_canonname);
        std::free(w);
        w = next;
    }
}
int w2x_getnameinfo(const struct sockaddr* addr, socklen_t addrlen, char* host, DWORD hostlen,
                    char* serv, DWORD servlen, int flags) {
    return ::getnameinfo(addr, addrlen, host, hostlen, serv, servlen, flags);
}

uintptr_t WSASocketW(int af, int type, int protocol, void* lpProtocolInfo, unsigned int g, DWORD dwFlags) {
    (void)g; (void)dwFlags;
    if (lpProtocolInfo) {
        const auto* info = static_cast<const W2xProtocolInfoW*>(lpProtocolInfo);
        int srcFd = -1;
        uint32_t srcPid = 0, token = 0;
        if (decodeDupInfo(info->ProviderId, srcFd, srcPid, token)) {
            int dupfd = receiveDuplicateFd(static_cast<int>(srcPid), srcFd, token);
            if (dupfd < 0) return static_cast<uintptr_t>(-1);
            return static_cast<uintptr_t>(dupfd);
        }
        // A real WSAPROTOCOL_INFO from an unknown provider: use its fields.
        af = info->iAddressFamily;
        type = info->iSocketType;
        protocol = info->iProtocol;
    }
    return w2x_socket(af, type, protocol);
}

int WSAIoctl(uintptr_t s, DWORD dwIoControlCode, void* lpvInBuffer, DWORD cbInBuffer,
             void* lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
             void* lpOverlapped, void* lpCompletionRoutine) {
    (void)lpCompletionRoutine;
    int fd = toPosixSock(s);
    if (fd < 0) { g_wsaLastError = 10038; return -1; } // WSAENOTSOCK
    int sockType = 0;
    socklen_t stLen = sizeof(sockType);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &stLen) != 0) {
        g_wsaLastError = mapErrnoToWsa(errno);
        return -1;
    }

    auto fail = [](int wsaError) -> int {
        g_wsaLastError = wsaError;
        return -1;
    };
    auto complete = [&](DWORD bytes) -> int {
        if (lpcbBytesReturned) *lpcbBytesReturned = bytes;
        if (lpOverlapped) {
            void* port = nullptr;
            unsigned long long key = 0;
            if (w2xIocpLookupSocket(fd, &port, &key) && port) {
                PostQueuedCompletionStatus(port, bytes, key, lpOverlapped);
            }
        }
        return 0;
    };

    switch (static_cast<uint32_t>(dwIoControlCode)) {
        case 0x8004667Eu: { // FIONBIO
            if (!lpvInBuffer || cbInBuffer < sizeof(uint32_t)) return fail(10014);
            int enable = (*static_cast<const uint32_t*>(lpvInBuffer) != 0) ? 1 : 0;
            if (::ioctl(fd, FIONBIO, &enable) != 0) return fail(mapErrnoToWsa(errno));
            return complete(0);
        }
        case 0x4004667Fu: { // FIONREAD
            if (!lpvOutBuffer || cbOutBuffer < sizeof(uint32_t)) return fail(10014);
            int available = 0;
            if (::ioctl(fd, FIONREAD, &available) != 0) return fail(mapErrnoToWsa(errno));
            *static_cast<uint32_t*>(lpvOutBuffer) = static_cast<uint32_t>(available);
            return complete(sizeof(uint32_t));
        }
        case 0x98000004u: { // SIO_KEEPALIVE_VALS
            struct W2xTcpKeepalive { uint32_t onoff; uint32_t keepalivetime; uint32_t keepaliveinterval; };
            if (!lpvInBuffer || cbInBuffer < sizeof(W2xTcpKeepalive)) return fail(10014);
            const auto* ka = static_cast<const W2xTcpKeepalive*>(lpvInBuffer);
            int on = ka->onoff ? 1 : 0;
            if (::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) != 0)
                return fail(mapErrnoToWsa(errno));
            if (on) {
                int idle = static_cast<int>((ka->keepalivetime + 999u) / 1000u);
                int interval = static_cast<int>((ka->keepaliveinterval + 999u) / 1000u);
                if (idle < 1) idle = 1;
                if (interval < 1) interval = 1;
                if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle)) != 0)
                    return fail(mapErrnoToWsa(errno));
                if (::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval)) != 0)
                    return fail(mapErrnoToWsa(errno));
            }
            return complete(0);
        }
        case 0x48000022u: // SIO_BASE_HANDLE
        case 0x4800001Bu: // SIO_BSP_HANDLE
        case 0x4800001Cu: // SIO_BSP_HANDLE_SELECT
        case 0x4800001Du: { // SIO_BSP_HANDLE_POLL
            if (!lpvOutBuffer || cbOutBuffer < sizeof(uintptr_t)) return fail(10014);
            *static_cast<uintptr_t*>(lpvOutBuffer) = static_cast<uintptr_t>(fd);
            return complete(sizeof(uintptr_t));
        }
        case 0x9800000Cu: { // SIO_UDP_CONNRESET
            // Linux has no equivalent switch for connected UDP sockets.
            // Accept the request so callers can disable Windows ICMP resets.
            return complete(0);
        }
        case 0xC8000006u: { // SIO_GET_EXTENSION_FUNCTION_POINTER
            return fail(10045); // WSAEOPNOTSUPP (no extension provider yet)
        }
        default:
            return fail(10045); // WSAEOPNOTSUPP
    }
}

int WSAConnect(uintptr_t s, const struct sockaddr* name, int namelen,
               void* lpCallerData, void* lpCalleeData, void* lpSQOS, void* lpGQOS) {
    (void)lpCallerData; (void)lpCalleeData; (void)lpSQOS; (void)lpGQOS;
    return w2x_connect(s, name, namelen);
}

int WSADuplicateSocketW(uintptr_t s, DWORD dwProcessId, void* lpProtocolInfo) {
    if (!lpProtocolInfo) { g_wsaLastError = 10014; return -1; } // WSAEFAULT
    int fd = toPosixSock(s);
    if (fd < 0) { g_wsaLastError = 10038; return -1; } // WSAENOTSOCK

    int sockType = 0;
    socklen_t stLen = sizeof(sockType);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &stLen) != 0) {
        g_wsaLastError = mapErrnoToWsa(errno);
        return -1;
    }
    int family = AF_INET;
#ifdef SO_DOMAIN
    socklen_t domLen = sizeof(family);
    if (::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &family, &domLen) != 0)
#endif
    {
        sockaddr_storage ss{};
        socklen_t ssLen = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &ssLen) == 0)
            family = ss.ss_family;
    }
    int proto = (sockType == SOCK_STREAM) ? IPPROTO_TCP
              : (sockType == SOCK_DGRAM) ? IPPROTO_UDP : 0;
#ifdef SO_PROTOCOL
    socklen_t prLen = sizeof(proto);
    ::getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &prLen);
#endif

    uint32_t pid = static_cast<uint32_t>(::getpid());
    uint32_t token = g_dupTokenCounter.fetch_add(1, std::memory_order_relaxed) ^
                     static_cast<uint32_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    if (token == 0) token = 1;

    auto* info = static_cast<W2xProtocolInfoW*>(lpProtocolInfo);
    std::memset(info, 0, sizeof(*info));
    info->dwProviderFlags = 0x80; // PFL_MATCHES_PROTOCOL_ZERO
    encodeDupInfo(info->ProviderId, fd, pid, token);
    info->dwCatalogEntryId = 1;
    info->ProtocolChain.ChainLen = 1;
    info->ProtocolChain.ChainEntries[0] = info->dwCatalogEntryId;
    info->iVersion = 2;
    info->iAddressFamily = family;
    info->iMaxSockAddr = (family == AF_INET6) ? 28 : 16;
    info->iMinSockAddr = (family == AF_INET6) ? 28 : 16;
    info->iSocketType = sockType;
    info->iProtocol = proto;
    info->iNetworkByteOrder = 1; // little-endian
    info->dwMessageSize = (sockType == SOCK_DGRAM) ? 65507 : 0;
    const WCHAR kName[] = {'W','2','X',' ','D','u','p','S','o','c','k','e','t',0};
    for (size_t i = 0; i < sizeof(kName) / sizeof(kName[0]); ++i) info->szProtocol[i] = kName[i];

    if (dwProcessId != pid) {
        int ls = createDuplicateListener(pid, token);
        if (ls < 0) { g_wsaLastError = mapErrnoToWsa(errno ? errno : EADDRINUSE); return -1; }
        int dupfd = ::dup(fd);
        if (dupfd < 0) {
            int err = errno;
            ::close(ls);
            g_wsaLastError = mapErrnoToWsa(err);
            return -1;
        }
        try {
            std::thread server(serveDuplicateFd, ls, dupfd);
            server.detach();
        } catch (...) {
            ::close(ls);
            ::close(dupfd);
            g_wsaLastError = 10055; // WSAENOBUFS
            return -1;
        }
    }
    return 0;
}

int WSAStringToAddressW(LPWSTR AddressString, int AddressFamily, void* lpProtocolInfo,
                        struct sockaddr* lpAddress, int* lpAddressLength) {
    (void)lpProtocolInfo;
    if (!AddressString || !lpAddress || !lpAddressLength) { g_wsaLastError = 10022; return -1; }
    std::string s = QString::fromUtf16(AddressString).toUtf8().constData();
    if (AddressFamily == AF_INET && *lpAddressLength >= (int)sizeof(struct sockaddr_in)) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(lpAddress);
        std::memset(sin, 0, sizeof(*sin));
        sin->sin_family = AF_INET;
        if (inet_pton(AF_INET, s.c_str(), &sin->sin_addr) == 1) {
            *lpAddressLength = sizeof(*sin);
            return 0;
        }
    } else if (AddressFamily == AF_INET6 && *lpAddressLength >= (int)sizeof(struct sockaddr_in6)) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(lpAddress);
        std::memset(sin6, 0, sizeof(*sin6));
        sin6->sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, s.c_str(), &sin6->sin6_addr) == 1) {
            *lpAddressLength = sizeof(*sin6);
            return 0;
        }
    }
    g_wsaLastError = 10022;
    return -1;
}

int WSASend(uintptr_t s, void* lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
            DWORD dwFlags, void* lpOverlapped, void* lpCompletionRoutine) {
    (void)lpCompletionRoutine;
    struct WsaBuf { uint32_t len; char* buf; };
    auto* bufs = static_cast<WsaBuf*>(lpBuffers);
    DWORD total = 0;
    for (DWORD i = 0; i < dwBufferCount; ++i) {
        int n = w2x_send(s, bufs[i].buf, static_cast<int>(bufs[i].len), static_cast<int>(dwFlags));
        if (n < 0) return -1;
        total += static_cast<DWORD>(n);
    }
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = total;
    if (lpOverlapped) {
        void* port = nullptr;
        unsigned long long key = 0;
        if (w2xIocpLookupSocket(toPosixSock(s), &port, &key) && port) {
            PostQueuedCompletionStatus(port, total, key, lpOverlapped);
        }
    }
    return 0;
}

int WSARecv(uintptr_t s, void* lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd,
            LPDWORD lpFlags, void* lpOverlapped, void* lpCompletionRoutine) {
    (void)lpCompletionRoutine;
    struct WsaBuf { uint32_t len; char* buf; };
    auto* bufs = static_cast<WsaBuf*>(lpBuffers);
    int flags = lpFlags ? static_cast<int>(*lpFlags) : 0;
    int n = (dwBufferCount > 0) ? w2x_recv(s, bufs[0].buf, static_cast<int>(bufs[0].len), flags) : 0;
    if (n < 0) return -1;
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = static_cast<DWORD>(n);
    if (lpOverlapped) {
        void* port = nullptr;
        unsigned long long key = 0;
        if (w2xIocpLookupSocket(toPosixSock(s), &port, &key) && port) {
            PostQueuedCompletionStatus(port, static_cast<unsigned int>(n), key, lpOverlapped);
        }
    }
    return 0;
}

int WSASendTo(uintptr_t s, void* lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
              DWORD dwFlags, const struct sockaddr* lpTo, int iTolen,
              void* lpOverlapped, void* lpCompletionRoutine) {
    (void)lpOverlapped; (void)lpCompletionRoutine;
    struct WsaBuf { uint32_t len; char* buf; };
    auto* bufs = static_cast<WsaBuf*>(lpBuffers);
    int n = (dwBufferCount > 0) ? w2x_sendto(s, bufs[0].buf, static_cast<int>(bufs[0].len), static_cast<int>(dwFlags), lpTo, iTolen) : 0;
    if (n < 0) return -1;
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = static_cast<DWORD>(n);
    return 0;
}

int WSARecvFrom(uintptr_t s, void* lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd,
                LPDWORD lpFlags, struct sockaddr* lpFrom, int* lpFromlen,
                void* lpOverlapped, void* lpCompletionRoutine) {
    (void)lpOverlapped; (void)lpCompletionRoutine;
    struct WsaBuf { uint32_t len; char* buf; };
    auto* bufs = static_cast<WsaBuf*>(lpBuffers);
    int flags = lpFlags ? static_cast<int>(*lpFlags) : 0;
    int n = (dwBufferCount > 0) ? w2x_recvfrom(s, bufs[0].buf, static_cast<int>(bufs[0].len), flags, lpFrom, lpFromlen) : 0;
    if (n < 0) return -1;
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = static_cast<DWORD>(n);
    return 0;
}

void* w2xWs2Resolve(const char* name, bool byOrdinal, uint64_t ordinal) {
    if (byOrdinal) {
        switch (ordinal) {
            case 1:   return reinterpret_cast<void*>(&w2x_accept);
            case 2:   return reinterpret_cast<void*>(&w2x_bind);
            case 3:   return reinterpret_cast<void*>(&closesocket);
            case 4:   return reinterpret_cast<void*>(&w2x_connect);
            case 5:   return reinterpret_cast<void*>(&w2x_getpeername);
            case 6:   return reinterpret_cast<void*>(&w2x_getsockname);
            case 7:   return reinterpret_cast<void*>(&w2x_getsockopt);
            case 8:   return reinterpret_cast<void*>(&w2x_htonl);
            case 9:   return reinterpret_cast<void*>(&w2x_htons);
            case 10:  return reinterpret_cast<void*>(&ioctlsocket);
            case 11:  return reinterpret_cast<void*>(&w2x_inet_addr);
            case 12:  return reinterpret_cast<void*>(&w2x_inet_ntoa);
            case 13:  return reinterpret_cast<void*>(&w2x_listen);
            case 14:  return reinterpret_cast<void*>(&w2x_ntohl);
            case 15:  return reinterpret_cast<void*>(&w2x_ntohs);
            case 16:  return reinterpret_cast<void*>(&w2x_recv);
            case 17:  return reinterpret_cast<void*>(&w2x_recvfrom);
            case 18:  return reinterpret_cast<void*>(&w2x_select);
            case 19:  return reinterpret_cast<void*>(&w2x_setsockopt);
            case 20:  return reinterpret_cast<void*>(&w2x_send);
            case 21:  return reinterpret_cast<void*>(&w2x_sendto);
            case 22:  return reinterpret_cast<void*>(&w2x_shutdown);
            case 23:  return reinterpret_cast<void*>(&w2x_socket);
            case 51:  return reinterpret_cast<void*>(&::gethostbyaddr);
            case 52:  return reinterpret_cast<void*>(&::gethostbyname);
            case 55:  return reinterpret_cast<void*>(&::getservbyname);
            case 56:  return reinterpret_cast<void*>(&::getservbyport);
            case 57:  return reinterpret_cast<void*>(&w2x_gethostname);
            case 111: return reinterpret_cast<void*>(&WSAGetLastError);
            case 112: return reinterpret_cast<void*>(&WSASetLastError);
            case 115: return reinterpret_cast<void*>(&WSAStartup);
            case 116: return reinterpret_cast<void*>(&WSACleanup);
            case 151: return reinterpret_cast<void*>(&__WSAFDIsSet);
            default:  return nullptr;
        }
    }
    if (!name) return nullptr;
    if (std::strcmp(name, "socket") == 0)      return reinterpret_cast<void*>(&w2x_socket);
    if (std::strcmp(name, "connect") == 0)     return reinterpret_cast<void*>(&w2x_connect);
    if (std::strcmp(name, "bind") == 0)        return reinterpret_cast<void*>(&w2x_bind);
    if (std::strcmp(name, "listen") == 0)      return reinterpret_cast<void*>(&w2x_listen);
    if (std::strcmp(name, "accept") == 0)      return reinterpret_cast<void*>(&w2x_accept);
    if (std::strcmp(name, "send") == 0)        return reinterpret_cast<void*>(&w2x_send);
    if (std::strcmp(name, "recv") == 0)        return reinterpret_cast<void*>(&w2x_recv);
    if (std::strcmp(name, "sendto") == 0)      return reinterpret_cast<void*>(&w2x_sendto);
    if (std::strcmp(name, "recvfrom") == 0)    return reinterpret_cast<void*>(&w2x_recvfrom);
    if (std::strcmp(name, "shutdown") == 0)    return reinterpret_cast<void*>(&w2x_shutdown);
    if (std::strcmp(name, "getsockopt") == 0)  return reinterpret_cast<void*>(&w2x_getsockopt);
    if (std::strcmp(name, "setsockopt") == 0)  return reinterpret_cast<void*>(&w2x_setsockopt);
    if (std::strcmp(name, "getsockname") == 0) return reinterpret_cast<void*>(&w2x_getsockname);
    if (std::strcmp(name, "getpeername") == 0) return reinterpret_cast<void*>(&w2x_getpeername);
    if (std::strcmp(name, "select") == 0)      return reinterpret_cast<void*>(&w2x_select);
    if (std::strcmp(name, "htonl") == 0)       return reinterpret_cast<void*>(&w2x_htonl);
    if (std::strcmp(name, "htons") == 0)       return reinterpret_cast<void*>(&w2x_htons);
    if (std::strcmp(name, "ntohl") == 0)       return reinterpret_cast<void*>(&w2x_ntohl);
    if (std::strcmp(name, "ntohs") == 0)       return reinterpret_cast<void*>(&w2x_ntohs);
    if (std::strcmp(name, "inet_addr") == 0)   return reinterpret_cast<void*>(&w2x_inet_addr);
    if (std::strcmp(name, "inet_ntoa") == 0)   return reinterpret_cast<void*>(&w2x_inet_ntoa);
    if (std::strcmp(name, "inet_pton") == 0)   return reinterpret_cast<void*>(&w2x_inet_pton);
    if (std::strcmp(name, "inet_ntop") == 0)   return reinterpret_cast<void*>(&w2x_inet_ntop);
    if (std::strcmp(name, "gethostname") == 0) return reinterpret_cast<void*>(&w2x_gethostname);
    if (std::strcmp(name, "getaddrinfo") == 0) return reinterpret_cast<void*>(&w2x_getaddrinfo);
    if (std::strcmp(name, "freeaddrinfo") == 0)return reinterpret_cast<void*>(&w2x_freeaddrinfo);
    if (std::strcmp(name, "getnameinfo") == 0) return reinterpret_cast<void*>(&w2x_getnameinfo);
    return nullptr;
}

} // extern "C"
