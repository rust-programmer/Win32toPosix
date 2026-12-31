#include "windows.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <algorithm>

// ---------------------------------------------------------------------------
// GetAdaptersAddresses
//
// Enumerates the host's network interfaces via getifaddrs() and materialises
// the results into the Windows IP_ADAPTER_ADDRESSES layout the caller expects,
// packed (together with the embedded SOCKADDR storage and name strings) into
// the buffer the caller provides.
// ---------------------------------------------------------------------------

namespace {

struct AddrEntry {
    int family = 0;                       // AF_INET / AF_INET6 (our header values)
    std::vector<uint8_t> sockaddr_bytes;  // raw struct sockaddr_in / sockaddr_in6
    size_t sockaddr_len = 0;
    int prefix_len = 0;
};

struct IfEntry {
    std::string name;
    unsigned int index = 0;
    bool up = false;
    uint8_t mac[MAX_ADAPTER_ADDRESS_LENGTH] = {0};
    size_t mac_len = 0;
    std::vector<AddrEntry> addrs;
};

std::vector<IfEntry> enumerateInterfaces() {
    std::vector<IfEntry> out;
    std::map<std::string, size_t> indexOf;

    struct ifaddrs* ifap = nullptr;
    if (getifaddrs(&ifap) != 0) return out;

    for (const struct ifaddrs* p = ifap; p != nullptr; p = p->ifa_next) {
        if (!p->ifa_name || !p->ifa_addr) continue;

        std::string name = p->ifa_name;
        size_t idx;
        auto it = indexOf.find(name);
        if (it == indexOf.end()) {
            idx = out.size();
            indexOf[name] = idx;
            out.push_back(IfEntry());
            out[idx].name = name;
            out[idx].index = if_nametoindex(name.c_str());
            out[idx].up = (p->ifa_flags & IFF_UP) != 0;
        } else {
            idx = it->second;
        }

        IfEntry& entry = out[idx];
        const struct sockaddr* sa = p->ifa_addr;

        if (sa->sa_family == AF_PACKET) {
            // Link-layer address (MAC).
            const struct sockaddr_ll* ll = reinterpret_cast<const struct sockaddr_ll*>(sa);
            entry.mac_len = (ll->sll_halen < MAX_ADAPTER_ADDRESS_LENGTH)
                                ? ll->sll_halen : MAX_ADAPTER_ADDRESS_LENGTH;
            std::memcpy(entry.mac, ll->sll_addr, entry.mac_len);
        } else if (sa->sa_family == AF_INET || sa->sa_family == AF_INET6) {
            AddrEntry ae;
            ae.family = sa->sa_family == AF_INET ? AF_INET : AF_INET6;

            if (sa->sa_family == AF_INET) {
                struct sockaddr_in sin;
                std::memcpy(&sin, sa, sizeof(sin));
                sin.sin_zero[0] = 0; // keep the storage canonical
                ae.sockaddr_bytes.assign(reinterpret_cast<uint8_t*>(&sin),
                                         reinterpret_cast<uint8_t*>(&sin) + sizeof(sin));
                ae.sockaddr_len = sizeof(struct sockaddr_in);
                if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET) {
                    const struct sockaddr_in* nm =
                        reinterpret_cast<const struct sockaddr_in*>(p->ifa_netmask);
                    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&nm->sin_addr);
                    for (int i = 0; i < 4; ++i)
                        ae.prefix_len += __builtin_popcount(bytes[i]);
                }
            } else {
                struct sockaddr_in6 sin6;
                std::memcpy(&sin6, sa, sizeof(sin6));
                sin6.sin6_flowinfo = 0;
                ae.sockaddr_bytes.assign(reinterpret_cast<uint8_t*>(&sin6),
                                         reinterpret_cast<uint8_t*>(&sin6) + sizeof(sin6));
                ae.sockaddr_len = sizeof(struct sockaddr_in6);
                if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET6) {
                    const struct sockaddr_in6* nm =
                        reinterpret_cast<const struct sockaddr_in6*>(p->ifa_netmask);
                    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(nm->sin6_addr.s6_addr);
                    for (int i = 0; i < 16; ++i)
                        ae.prefix_len += __builtin_popcount(bytes[i]);
                }
            }

            entry.addrs.push_back(ae);
        }
    }

    freeifaddrs(ifap);
    return out;
}

size_t alignUp(size_t off, size_t align) {
    return (off + align - 1) & ~(align - 1);
}

struct PlanInterface {
    size_t baseOff = 0;
    std::vector<size_t> unicastOff;   // offset of each IP_ADAPTER_UNICAST_ADDRESS_LH
    std::vector<size_t> sockaddrOff;  // offset of the matched sockaddr storage
    size_t adapterNameOff = 0;
    size_t friendlyNameOff = 0;
    size_t dnsSuffixOff = 0;
};

// Computes every offset inside the caller's buffer. The layout mirrors what
// Windows produces: the adapter struct, then its unicast address structs with
// their trailing SOCKADDR storage, then the C/wide strings.
size_t computeLayout(const std::vector<IfEntry>& ifs, std::vector<PlanInterface>& plan) {
    const size_t align = 8;
    size_t off = 0;

    for (const auto& ife : ifs) {
        PlanInterface pi;
        off = alignUp(off, align);
        pi.baseOff = off;
        off += sizeof(IP_ADAPTER_ADDRESSES_LH);

        for (const auto& a : ife.addrs) {
            off = alignUp(off, align);
            pi.unicastOff.push_back(off);
            off += sizeof(IP_ADAPTER_UNICAST_ADDRESS_LH);

            off = alignUp(off, align);
            pi.sockaddrOff.push_back(off);
            off += ((a.sockaddr_len + 1) & ~size_t(1)); // keep 2-byte aligned
        }

        pi.adapterNameOff = off;
        off += ife.name.size() + 1;

        off = alignUp(off, 2);
        pi.friendlyNameOff = off;
        off += (ife.name.size() + 1) * sizeof(WCHAR);

        pi.dnsSuffixOff = off;
        off += sizeof(WCHAR); // empty DnsSuffix string

        plan.push_back(pi);
    }

    off = alignUp(off, align);
    return off ? off : align;
}

} // namespace

extern "C" {

ULONG GetAdaptersAddresses(
    ULONG Family,
    ULONG Flags,
    PVOID pReserved,
    PIP_ADAPTER_ADDRESSES AdapterAddresses,
    PULONG SizePointer
) {
    if (!SizePointer) return 87; // ERROR_INVALID_PARAMETER

    std::vector<IfEntry> ifs = enumerateInterfaces();
    if (ifs.empty()) return ERROR_NO_DATA;

    // Keep every adapter but only the addresses of the requested family.
    for (auto& ife : ifs) {
        std::vector<AddrEntry> keep;
        for (const auto& a : ife.addrs) {
            if (Family == AF_UNSPEC || Family == (ULONG)a.family) {
                keep.push_back(a);
            }
        }
        ife.addrs = std::move(keep);
    }

    std::vector<PlanInterface> plan;
    size_t totalNeeded = computeLayout(ifs, plan);

    if (AdapterAddresses == nullptr || *SizePointer < totalNeeded) {
        *SizePointer = (ULONG)totalNeeded;
        return ERROR_BUFFER_OVERFLOW;
    }

    uint8_t* buf = reinterpret_cast<uint8_t*>(AdapterAddresses);
    std::memset(buf, 0, totalNeeded);

    const size_t adapterCount = ifs.size();
    for (size_t i = 0; i < adapterCount; ++i) {
        const IfEntry& ife = ifs[i];
        const PlanInterface& pi = plan[i];

        auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES_LH*>(buf + pi.baseOff);
        adapter->Length = (ULONG)sizeof(IP_ADAPTER_ADDRESSES_LH);
        adapter->IfIndex = ife.index;
        adapter->Next = (i + 1 < adapterCount)
                            ? reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf + plan[i + 1].baseOff)
                            : nullptr;

        adapter->AdapterName = reinterpret_cast<PCHAR>(buf + pi.adapterNameOff);
        adapter->FirstUnicastAddress = pi.unicastOff.empty()
                            ? nullptr
                            : reinterpret_cast<PIP_ADAPTER_UNICAST_ADDRESS_LH>(buf + pi.unicastOff[0]);
        adapter->FirstAnycastAddress = nullptr;
        adapter->FirstMulticastAddress = nullptr;
        adapter->FirstDnsServerAddress = nullptr;
        adapter->DnsSuffix = reinterpret_cast<PWCHAR>(buf + pi.dnsSuffixOff);
        adapter->Description = reinterpret_cast<PWCHAR>(buf + pi.friendlyNameOff);
        adapter->FriendlyName = reinterpret_cast<PWCHAR>(buf + pi.friendlyNameOff);

        adapter->PhysicalAddressLength = (DWORD)ife.mac_len;
        std::memcpy(adapter->PhysicalAddress, ife.mac, ife.mac_len);

        adapter->Flags = 0;
        adapter->Mtu = 0;
        adapter->IfType = 6; // IF_TYPE_ETHERNET_CSMACD
        adapter->OperStatus = ife.up ? IfOperStatusUp : IfOperStatusDown;
        adapter->Ipv6IfIndex = ife.index;
        // ZoneIndices stays zeroed.
        adapter->FirstPrefix = nullptr;
        adapter->FirstGatewayAddress = nullptr;
        adapter->Ipv4Metric = 0;
        adapter->Ipv6Metric = 0;
        adapter->Luid.Value = ife.index;
        adapter->FirstDnsSuffix = nullptr;

        for (size_t j = 0; j < ife.addrs.size(); ++j) {
            const AddrEntry& a = ife.addrs[j];
            auto* ua = reinterpret_cast<IP_ADAPTER_UNICAST_ADDRESS_LH*>(buf + pi.unicastOff[j]);
            ua->Length = (ULONG)sizeof(IP_ADAPTER_UNICAST_ADDRESS_LH);
            ua->Flags = 0;
            ua->Next = (j + 1 < ife.addrs.size())
                            ? reinterpret_cast<PIP_ADAPTER_UNICAST_ADDRESS_LH>(buf + pi.unicastOff[j + 1])
                            : nullptr;
            ua->Address.lpSockaddr = buf + pi.sockaddrOff[j];
            ua->Address.iSockaddrLength = (int)a.sockaddr_len;
            ua->PrefixOrigin = 0;      // IpPrefixOriginOther
            ua->SuffixOrigin = 0;      // IpSuffixOriginOther
            ua->DadState = 4;          // IpDadStatePreferred
            ua->ValidLifetime = 0xFFFFFFFF;
            ua->PreferredLifetime = 0xFFFFFFFF;
            ua->LeaseLifetime = 0;
            ua->OnLinkPrefixLength = (UCHAR)a.prefix_len;

            std::memcpy(ua->Address.lpSockaddr, a.sockaddr_bytes.data(), a.sockaddr_len);
        }

        // Adapter name as an ASCII C string.
        std::memcpy(buf + pi.adapterNameOff, ife.name.c_str(), ife.name.size() + 1);

        // FriendlyName / Description as wide strings.
        WCHAR* wname = reinterpret_cast<WCHAR*>(buf + pi.friendlyNameOff);
        for (size_t k = 0; k < ife.name.size(); ++k) {
            wname[k] = (WCHAR)(unsigned char)ife.name[k];
        }
        wname[ife.name.size()] = 0;

        // Empty DNS suffix.
        *reinterpret_cast<WCHAR*>(buf + pi.dnsSuffixOff) = 0;
    }

    *SizePointer = (ULONG)totalNeeded;
    return ERROR_SUCCESS;
}

DWORD GetBestInterface(ULONG /*dwDestAddr*/, PULONG pdwBestIfIndex) {
    if (pdwBestIfIndex) *pdwBestIfIndex = 0;
    auto ifs = enumerateInterfaces();
    for (const auto& ife : ifs) {
        if (ife.up && ife.index != 0) {
            if (pdwBestIfIndex) *pdwBestIfIndex = ife.index;
            return 0; // NO_ERROR
        }
    }
    if (!ifs.empty() && pdwBestIfIndex) *pdwBestIfIndex = ifs[0].index;
    return 0;
}

} // extern "C"