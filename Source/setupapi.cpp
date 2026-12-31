#include "windows.h"

#include <string.h>
#include <algorithm>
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
    // If the caller wants to know the path where the file "copied",
    // hand back the base filename.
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
    // Mocking a standard "Generic Device" string fallback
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

extern "C" {

BOOL SetupDiGetDeviceInstanceIdA(void* DeviceInfoSet, void* DeviceInfoData,
                                 LPSTR DeviceInstanceId, DWORD DeviceInstanceIdSize,
                                 DWORD* RequiredSize) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)DeviceInstanceId;
    (void)DeviceInstanceIdSize;
    if (RequiredSize) *RequiredSize = 0;
    return FALSE;
}

BOOL SetupDiDestroyDeviceInfoList(void* DeviceInfoSet) {
    (void)DeviceInfoSet;
    return TRUE;
}

DWORD CM_Get_Parent(void** pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13; // CR_NO_SUCH_DEVNODE
}

DWORD CM_Get_Device_IDA(DWORD dnDevInst, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags) {
    (void)dnDevInst; (void)Buffer; (void)BufferLen; (void)ulFlags;
    return 13;
}

DWORD CM_Get_DevNode_Status(DWORD* pulStatus, DWORD* pulProblemNumber, DWORD dnDevInst, DWORD ulFlags) {
    (void)pulStatus; (void)pulProblemNumber; (void)dnDevInst; (void)ulFlags;
    return 13;
}

DWORD CM_Get_DevNode_Registry_PropertyA(DWORD dnDevInst, DWORD ulProperty, DWORD* pulRegDataType,
                                         void* Buffer, DWORD* pulLength, DWORD ulFlags) {
    (void)dnDevInst; (void)ulProperty; (void)pulRegDataType; (void)Buffer;
    (void)pulLength; (void)ulFlags;
    return 13;
}

DWORD CM_Get_Sibling(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13;
}

DWORD CM_Get_Child(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags) {
    (void)pdnDevInst; (void)dnDevInst; (void)ulFlags;
    return 13;
}

DWORD CM_Locate_DevNodeA(DWORD* pdnDevInst, LPCSTR pDeviceID, DWORD ulFlags) {
    (void)pdnDevInst; (void)pDeviceID; (void)ulFlags;
    return 13;
}

DWORD CM_Get_Device_ID_ListA(LPCSTR pszFilter, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags) {
    (void)pszFilter; (void)Buffer; (void)BufferLen; (void)ulFlags;
    return 13;
}

DWORD CM_Get_Device_ID_List_SizeA(DWORD* pulLen, LPCSTR pszFilter, DWORD ulFlags) {
    (void)pulLen; (void)pszFilter; (void)ulFlags;
    return 13;
}

BOOL SetupDiEnumDeviceInterfaces(void* DeviceInfoSet, void* DeviceInfoData, void* InterfaceClassGuid,
                                 DWORD MemberIndex, void* DeviceInterfaceData) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)InterfaceClassGuid;
    (void)MemberIndex; (void)DeviceInterfaceData;
    return FALSE;
}

BOOL SetupDiChangeState(void* DeviceInfoSet, void* DeviceInfoData) {
    (void)DeviceInfoSet; (void)DeviceInfoData;
    return FALSE;
}

void* SetupDiGetClassDevsA(void* ClassGuid, LPCSTR Enumerator, void* hwndParent, DWORD Flags) {
    (void)ClassGuid; (void)Enumerator; (void)hwndParent; (void)Flags;
    return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

BOOL SetupDiGetDeviceInterfaceDetailA(void* DeviceInfoSet, void* DeviceInterfaceData,
                                      void* DeviceInterfaceDetailData,
                                      DWORD DeviceInterfaceDetailDataSize, DWORD* RequiredSize,
                                      void* DeviceInfoData) {
    (void)DeviceInfoSet; (void)DeviceInterfaceData; (void)DeviceInterfaceDetailData;
    (void)DeviceInterfaceDetailDataSize; (void)DeviceInfoData;
    if (RequiredSize) *RequiredSize = 0;
    return FALSE;
}

BOOL SetupDiSetClassInstallParamsW(void* DeviceInfoSet, void* DeviceInfoData,
                                   void* ClassInstallParams, DWORD ClassInstallParamsSize) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)ClassInstallParams; (void)ClassInstallParamsSize;
    return FALSE;
}

BOOL SetupDiEnumDeviceInfo(void* DeviceInfoSet, DWORD MemberIndex, void* DeviceInfoData) {
    (void)DeviceInfoSet; (void)MemberIndex; (void)DeviceInfoData;
    return FALSE;
}

BOOL SetupDiGetDeviceRegistryPropertyA(void* DeviceInfoSet, void* DeviceInfoData, DWORD Property,
                                       DWORD* PropertyRegDataType, BYTE* PropertyBuffer,
                                       DWORD PropertyBufferSize, DWORD* RequiredSize) {
    (void)DeviceInfoSet; (void)DeviceInfoData; (void)Property; (void)PropertyRegDataType;
    (void)PropertyBuffer; (void)PropertyBufferSize;
    if (RequiredSize) *RequiredSize = 0;
    return FALSE;
}

} // extern "C"