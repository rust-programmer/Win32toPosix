#include "windows.h"

// VirtDisk.dll subset for delay-loaded imports. Virtual disk operations are
// not supported; every call returns ERROR_INVALID_FUNCTION.

extern "C" {

DWORD CreateVirtualDisk(void* pVirtualStorageType, LPCWSTR path, void* pVirtualDiskAccessMask,
                        DWORD dwFileAccessMask, DWORD dwFlags, void* pCreateVirtualDiskParameters,
                        void** pVirtualDiskHandle) {
    (void)pVirtualStorageType; (void)path; (void)pVirtualDiskAccessMask; (void)dwFileAccessMask;
    (void)dwFlags; (void)pCreateVirtualDiskParameters;
    if (!pVirtualDiskHandle) return 87; // ERROR_INVALID_PARAMETER
    *pVirtualDiskHandle = nullptr;
    return 1; // ERROR_INVALID_FUNCTION
}

DWORD OpenVirtualDisk(void* pVirtualStorageType, LPCWSTR path, DWORD dwFileAccessMask,
                      DWORD dwFlags, void* pOpenVirtualDiskParameters, void** pVirtualDiskHandle) {
    (void)pVirtualStorageType; (void)path; (void)dwFileAccessMask; (void)dwFlags;
    (void)pOpenVirtualDiskParameters;
    if (!pVirtualDiskHandle) return 87; // ERROR_INVALID_PARAMETER
    *pVirtualDiskHandle = nullptr;
    return 2; // ERROR_FILE_NOT_FOUND
}

DWORD AttachVirtualDisk(void* pVirtualDiskHandle, void* pSecurityDescriptor, DWORD dwFlags,
                        DWORD dwProvider, void* pAttachVirtualDiskParameters, void* pOverlapped) {
    (void)pSecurityDescriptor; (void)dwFlags; (void)dwProvider;
    (void)pAttachVirtualDiskParameters; (void)pOverlapped;
    if (!pVirtualDiskHandle) return 6; // ERROR_INVALID_HANDLE
    return 0; // ERROR_SUCCESS
}

DWORD DetachVirtualDisk(void* pVirtualDiskHandle, DWORD dwFlags, DWORD dwProvider) {
    (void)dwFlags; (void)dwProvider;
    if (!pVirtualDiskHandle) return 6; // ERROR_INVALID_HANDLE
    return 0; // ERROR_SUCCESS
}

DWORD GetVirtualDiskPhysicalPath(void* pVirtualDiskHandle, DWORD* pDiskPathSizeInBytes,
                                 LPWSTR pDiskPath) {
    if (!pDiskPathSizeInBytes) return 87; // ERROR_INVALID_PARAMETER
    if (!pVirtualDiskHandle) return 6; // ERROR_INVALID_HANDLE
    const DWORD required = sizeof(wchar_t); // empty wide string + NUL
    if (!pDiskPath || *pDiskPathSizeInBytes < required) {
        *pDiskPathSizeInBytes = required;
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    pDiskPath[0] = L'\0';
    *pDiskPathSizeInBytes = required;
    return 0; // ERROR_SUCCESS
}

DWORD GetVirtualDiskInformation(void* pVirtualDiskHandle, DWORD* pVirtualDiskInformationSize,
                                void* pVirtualDiskInformation, DWORD* pVirtualDiskInformationUsedSize) {
    if (pVirtualDiskInformationUsedSize) *pVirtualDiskInformationUsedSize = 0;
    if (!pVirtualDiskInformation) return 87; // ERROR_INVALID_PARAMETER
    if (pVirtualDiskInformationSize && *pVirtualDiskInformationSize < sizeof(DWORD)) {
        if (pVirtualDiskInformationSize) *pVirtualDiskInformationSize = sizeof(DWORD);
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    if (!pVirtualDiskHandle) return 6; // ERROR_INVALID_HANDLE
    if (pVirtualDiskInformationSize) *static_cast<DWORD*>(pVirtualDiskInformation) = 0; // Version field
    if (pVirtualDiskInformationUsedSize) *pVirtualDiskInformationUsedSize = sizeof(DWORD);
    return 0; // ERROR_SUCCESS
}

DWORD GetVirtualDiskOperationProgress(void* pVirtualDiskHandle, void* pOverlapped,
                                      void* pProgress) {
    (void)pVirtualDiskHandle; (void)pOverlapped;
    if (!pProgress) return 87; // ERROR_INVALID_PARAMETER
    struct Progress {
        DWORD OperationStatus;
        unsigned long long CurrentValue;
        unsigned long long CompletionValue;
    };
    Progress* progress = static_cast<Progress*>(pProgress);
    progress->OperationStatus = 0;
    progress->CurrentValue = 1;
    progress->CompletionValue = 1;
    return 0; // ERROR_SUCCESS
}

} // extern "C"
