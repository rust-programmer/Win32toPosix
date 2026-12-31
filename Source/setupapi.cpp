#include "windows.h"

#include <string.h>
#include <algorithm>
#include <vector>
#include <string>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <QString>

extern "C" {

int SetupCopyOEMInfW(
    const char16_t* SourceInfFileName,
    const char16_t* OEMSourceMediaLocation,
    unsigned int    OEMSourceMediaType,
    unsigned int    CopyStyle,
    char16_t*       DestinationInfFileName,
    unsigned int    DestinationInfFileNameSize,
    unsigned int*   RequiredSize,
    char16_t**      DestinationInfFileNameComponent
) {
    (void)OEMSourceMediaLocation; (void)OEMSourceMediaType; (void)CopyStyle;
    if (DestinationInfFileName && DestinationInfFileNameSize > 0 && SourceInfFileName) {
        QString fullPath = QString::fromUtf16(SourceInfFileName);

        int lastSlash = fullPath.lastIndexOf('/');
        if (lastSlash == -1) lastSlash = fullPath.lastIndexOf('\\');

        QString filename = (lastSlash != -1) ? fullPath.mid(lastSlash + 1) : fullPath;

        if (RequiredSize) {
            *RequiredSize = filename.length() + 1;
        }

        if ((unsigned int)filename.length() < DestinationInfFileNameSize) {
            memcpy(DestinationInfFileName, filename.utf16(), (filename.length() + 1) * sizeof(char16_t));

            if (DestinationInfFileNameComponent) {
                *DestinationInfFileNameComponent = DestinationInfFileName;
            }
        } else {
            return 0; // FALSE - buffer too small
        }
    }

    return 1;
}

int SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO          DeviceInfoSet,
    PSP_DEVINFO_DATA  DeviceInfoData,
    unsigned long     Property,
    unsigned long*    PropertyRegDataType,
    unsigned char*    PropertyBuffer,
    unsigned long     PropertyBufferSize,
    unsigned long*    RequiredSize
) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)Property;
    QString mockValue = QStringLiteral("Linux Compatibility Device");

    unsigned long bytesNeeded = (mockValue.length() + 1) * sizeof(char16_t);

    if (RequiredSize) {
        *RequiredSize = bytesNeeded;
    }

    if (PropertyRegDataType) {
        *PropertyRegDataType = 1; // REG_SZ
    }

    if (!PropertyBuffer || PropertyBufferSize < bytesNeeded) {
        return 0;
    }

    int copyLen = mockValue.length();
    memcpy(PropertyBuffer, mockValue.utf16(), copyLen * sizeof(char16_t));

    char16_t* wideBuffer = (char16_t*)PropertyBuffer;
    wideBuffer[copyLen] = 0;

    return 1;
}

} // extern "C"

// ---------------------------------------------------------------------------
// Linux-backed device enumeration for the SetupAPI surface.
// ---------------------------------------------------------------------------

namespace {
struct W2xSetupDevSet {
    uint32_t magic = 0x53455450u; // "SETUP"
    std::vector<std::string> devices;
};

static const GUID kW2xDiskInterfaceGuid = {
    0x53f56307u, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b }
};

static bool guidEqual(const GUID* a, const GUID* b) {
    if (!a || !b) return false;
    return a->Data1 == b->Data1 && a->Data2 == b->Data2 && a->Data3 == b->Data3 &&
           memcmp(a->Data4, b->Data4, 8) == 0;
}

static W2xSetupDevSet* asSet(void* h) {
    if (!h) return nullptr;
    auto* s = (W2xSetupDevSet*)h;
    if (s->magic != 0x53455450u) return nullptr;
    return s;
}

static std::vector<std::string> enumerateBlockDevices() {
    std::vector<std::string> out;
    DIR* d = opendir("/sys/block");
    if (!d) return out;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        std::string name = e->d_name;
        std::string devpath = "/dev/" + name;
        if (access(devpath.c_str(), F_OK) == 0) out.push_back(name);
    }
    closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

static std::string instanceIdFor(const std::string& name) {
    return "USB\\DISK&VEN_LINUX&PROD_" + name + "\\0";
}

static std::string devicePathFor(const std::string& name) {
    return "/dev/" + name;
}
} // namespace

extern "C" {

BOOL SetupDiGetDeviceInstanceIdA(void* DeviceInfoSet, void* DeviceInfoData,
                                 LPSTR DeviceInstanceId, DWORD DeviceInstanceIdSize,
                                 DWORD* RequiredSize) {
    auto* set = asSet(DeviceInfoSet);
    if (!set || !DeviceInfoData) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    auto* info = (SP_DEVINFO_DATA*)DeviceInfoData;
    size_t idx = (info->DevInst > 0) ? (size_t)(info->DevInst - 1) : 0;
    if (idx >= set->devices.size()) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    std::string id = instanceIdFor(set->devices[idx]);
    if (RequiredSize) *RequiredSize = (DWORD)(id.size() + 1);
    if (DeviceInstanceId && DeviceInstanceIdSize > 0) {
        if (DeviceInstanceIdSize < (DWORD)(id.size() + 1)) return FALSE;
        memcpy(DeviceInstanceId, id.c_str(), id.size() + 1);
    }
    return TRUE;
}

BOOL SetupDiDestroyDeviceInfoList(void* DeviceInfoSet) {
    auto* set = asSet(DeviceInfoSet);
    if (!set) return FALSE;
    delete set;
    return TRUE;
}

DWORD CM_Get_Parent(void** pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Get_Device_IDA(DWORD dnDevInst, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags) {
    (void)ulFlags;
    // dnDevInst is 1-based index into the global device list; without a set we
    // cannot resolve, so report no such devnode.
    (void)dnDevInst; (void)Buffer; (void)BufferLen;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Get_DevNode_Status(DWORD* pulStatus, DWORD* pulProblemNumber, DWORD dnDevInst, DWORD ulFlags) {
    (void)dnDevInst; (void)ulFlags;
    if (pulStatus) *pulStatus = 0x00000008u; // DN_STARTED
    if (pulProblemNumber) *pulProblemNumber = 0;
    return 0; // CR_SUCCESS
}

DWORD CM_Get_DevNode_Registry_PropertyA(DWORD dnDevInst, DWORD ulProperty, DWORD* pulRegDataType,
                                         void* Buffer, DWORD* pulLength, DWORD ulFlags) {
    (void)dnDevInst; (void)ulProperty; (void)pulRegDataType; (void)Buffer;
    (void)pulLength; (void)ulFlags;
    if (pulLength) *pulLength = 0;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Get_Sibling(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Get_Child(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Locate_DevNodeA(DWORD* pdnDevInst, LPCSTR pDeviceID, DWORD ulFlags) {
    (void)pDeviceID; (void)ulFlags;
    if (pdnDevInst) *pdnDevInst = 1;
    return 0; // CR_SUCCESS
}

DWORD CM_Get_Device_ID_ListA(LPCSTR pszFilter, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags) {
    (void)pszFilter; (void)ulFlags;
    auto devices = enumerateBlockDevices();
    // Build double-NUL terminated list.
    std::string blob;
    for (auto& d : devices) {
        std::string id = instanceIdFor(d);
        // strip trailing NUL for list (we add our own)
        if (!id.empty() && id.back() == '\0') id.pop_back();
        blob += id;
        blob += '\0';
    }
    blob += '\0';
    if (Buffer && BufferLen > 0) {
        if (BufferLen < (DWORD)blob.size()) return 2; // CR_BUFFER_SMALL
        memcpy(Buffer, blob.c_str(), blob.size());
    }
    return 0; // CR_SUCCESS
}

DWORD CM_Get_Device_ID_List_SizeA(DWORD* pulLen, LPCSTR pszFilter, DWORD ulFlags) {
    (void)pszFilter; (void)ulFlags;
    auto devices = enumerateBlockDevices();
    size_t total = 0;
    for (auto& d : devices) {
        std::string id = instanceIdFor(d);
        if (!id.empty() && id.back() == '\0') id.pop_back();
        total += id.size() + 1;
    }
    total += 1; // final terminator
    if (pulLen) *pulLen = (DWORD)total;
    return 0; // CR_SUCCESS
}

BOOL SetupDiEnumDeviceInterfaces(void* DeviceInfoSet, void* DeviceInfoData, void* InterfaceClassGuid,
                                 DWORD MemberIndex, void* DeviceInterfaceData) {
    (void)DeviceInfoData;
    auto* set = asSet(DeviceInfoSet);
    if (!set || !DeviceInterfaceData) return FALSE;
    if (InterfaceClassGuid) {
        GUID* g = (GUID*)InterfaceClassGuid;
        if (!guidEqual(g, &kW2xDiskInterfaceGuid)) {
            // Accept any GUID to be permissive.
        }
    }
    auto* data = (SP_DEVICE_INTERFACE_DATA*)DeviceInterfaceData;
    if (data->cbSize < (unsigned long)sizeof(SP_DEVICE_INTERFACE_DATA)) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }
    if (MemberIndex >= set->devices.size()) return FALSE;
    data->InterfaceClassGuid = kW2xDiskInterfaceGuid;
    data->Flags = 0x00000001u; // SPINT_ACTIVE
    data->Reserved = MemberIndex + 1;
    return TRUE;
}

BOOL SetupDiChangeState(void* DeviceInfoSet, void* DeviceInfoData) {
    (void)DeviceInfoSet; (void)DeviceInfoData;
    return FALSE;
}

void* SetupDiGetClassDevsA(void* ClassGuid, LPCSTR Enumerator, void* hwndParent, DWORD Flags) {
    (void)Enumerator; (void)hwndParent; (void)Flags;
    bool isDisk = true;
    if (ClassGuid) {
        GUID* g = (GUID*)ClassGuid;
        if (!guidEqual(g, &kW2xDiskInterfaceGuid)) {
            // Be permissive: still enumerate block devices.
            isDisk = true;
        }
    }
    auto* set = new W2xSetupDevSet();
    if (isDisk) set->devices = enumerateBlockDevices();
    return set;
}

BOOL SetupDiGetDeviceInterfaceDetailA(void* DeviceInfoSet, void* DeviceInterfaceData,
                                      void* DeviceInterfaceDetailData,
                                      DWORD DeviceInterfaceDetailDataSize, DWORD* RequiredSize,
                                      void* DeviceInfoData) {
    (void)DeviceInfoData;
    auto* set = asSet(DeviceInfoSet);
    if (!set || !DeviceInterfaceData) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    auto* iface = (SP_DEVICE_INTERFACE_DATA*)DeviceInterfaceData;
    size_t idx = (iface->Reserved > 0) ? (size_t)(iface->Reserved - 1) : 0;
    if (idx >= set->devices.size()) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    std::string path = devicePathFor(set->devices[idx]);
    // needed size: cbSize field (4 bytes) + path + null
    DWORD needed = (DWORD)(path.size() + 1 + 4);
    if (RequiredSize) *RequiredSize = needed;
    if (!DeviceInterfaceDetailData || DeviceInterfaceDetailDataSize < needed) {
        SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
        return FALSE;
    }
    auto* detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_A*)DeviceInterfaceDetailData;
    // preserve caller cbSize
    memcpy(detail->DevicePath, path.c_str(), path.size() + 1);
    return TRUE;
}

BOOL SetupDiSetClassInstallParamsW(void* DeviceInfoSet, void* DeviceInfoData,
                                   void* ClassInstallParams, DWORD ClassInstallParamsSize) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)ClassInstallParams; (void)ClassInstallParamsSize;
    return FALSE;
}

BOOL SetupDiEnumDeviceInfo(void* DeviceInfoSet, DWORD MemberIndex, void* DeviceInfoData) {
    auto* set = asSet(DeviceInfoSet);
    if (!set || !DeviceInfoData) return FALSE;
    if (MemberIndex >= set->devices.size()) return FALSE;
    auto* info = (SP_DEVINFO_DATA*)DeviceInfoData;
    if (info->cbSize < (unsigned long)sizeof(SP_DEVINFO_DATA)) return FALSE;
    info->ClassGuid = kW2xDiskInterfaceGuid;
    info->DevInst = MemberIndex + 1;
    info->Reserved = 0;
    return TRUE;
}

BOOL SetupDiGetDeviceRegistryPropertyA(void* DeviceInfoSet, void* DeviceInfoData, DWORD Property,
                                       DWORD* PropertyRegDataType, BYTE* PropertyBuffer,
                                       DWORD PropertyBufferSize, DWORD* RequiredSize) {
    (void)Property;
    auto* set = asSet(DeviceInfoSet);
    if (!set || !DeviceInfoData) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    auto* info = (SP_DEVINFO_DATA*)DeviceInfoData;
    size_t idx = (info->DevInst > 0) ? (size_t)(info->DevInst - 1) : 0;
    if (idx >= set->devices.size()) {
        if (RequiredSize) *RequiredSize = 0;
        return FALSE;
    }
    std::string val = "Linux Compatibility Device";
    DWORD bytesNeeded = (DWORD)((val.size() + 1));
    if (RequiredSize) *RequiredSize = bytesNeeded;
    if (PropertyRegDataType) *PropertyRegDataType = 1; // REG_SZ
    if (!PropertyBuffer || PropertyBufferSize < bytesNeeded) return FALSE;
    memcpy(PropertyBuffer, val.c_str(), val.size() + 1);
    return TRUE;
}

} // extern "C"
