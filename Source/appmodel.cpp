#include "windows.h"
#include "win32toposix_base_functions.hh"

extern "C" {

long WINAPI GetCurrentPackageId(unsigned int* bufferLength, void* buffer) {
    (void)buffer;
    if (bufferLength) *bufferLength = 0;
    return 15703; // APPMODEL_ERROR_NO_PACKAGE
}

long WINAPI GetCurrentPackageFamilyName(unsigned int* packageFamilyNameLength, wchar_t* packageFamilyName) {
    if (packageFamilyNameLength) *packageFamilyNameLength = 0;
    return 15703;
}

long WINAPI GetCurrentPackagePath(unsigned int* pathLength, wchar_t* path) {
    if (pathLength) *pathLength = 0;
    return 15703;
}

}

extern "C" long WINAPI AppPolicyGetThreadInitializationType(void* processToken, int* policy) {
    (void)processToken;
    if (policy) *policy = 0;
    return 0;
}

extern "C" long WINAPI AppPolicyGetProcessTerminationMethod(void* processToken, int* policy) {
    (void)processToken;
    if (policy) *policy = 0;
    return 0;
}
