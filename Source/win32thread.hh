#pragma once

#include "windows.h"
#include <pthread.h>

// Backing object for _beginthreadex() handles.  Shared between ucrtbase
// (creates/wraps) and kernel32 (WaitForSingleObject/CloseHandle identify it
// through the magic prefix).
constexpr uint32_t kW32ThreadMagic = 0x7E07E31D;

struct W32Thread {
    uint32_t magic = kW32ThreadMagic;
    pthread_t tid;
    pthread_mutex_t m;
    pthread_cond_t c;
    bool done = false;
    bool joined = false;
    unsigned int ret = 0;
    int suspendCount = 0;
};