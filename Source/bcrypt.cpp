#include "windows.h"

#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <cstdint>

extern "C" {

// NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags)
long BCryptGenRandom(void* hAlgorithm, unsigned char* pbBuffer,
                     unsigned long cbBuffer, unsigned long dwFlags) {
    (void)hAlgorithm;
    (void)dwFlags;
    if (!pbBuffer && cbBuffer > 0) return -1073741811L; // STATUS_INVALID_PARAMETER
    unsigned long offset = 0;
    while (offset < cbBuffer) {
        ssize_t n = ::getrandom(pbBuffer + offset, cbBuffer - offset, 0);
        if (n > 0) {
            offset += static_cast<unsigned long>(n);
        } else {
            int fd = ::open("/dev/urandom", O_RDONLY);
            if (fd < 0) return -1073741823L; // STATUS_UNSUCCESSFUL
            while (offset < cbBuffer) {
                ssize_t r = ::read(fd, pbBuffer + offset, cbBuffer - offset);
                if (r <= 0) { ::close(fd); return -1073741823L; }
                offset += static_cast<unsigned long>(r);
            }
            ::close(fd);
            break;
        }
    }
    return 0; // STATUS_SUCCESS
}

} // extern "C"
