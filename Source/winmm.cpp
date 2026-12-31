#include "windows.h"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <vector>

// WINMM.DLL subset: multimedia timer resolution requests and a silent
// waveOut implementation. The wave device tracks submitted bytes and handles
// so waveOutReset can stop playback and reset the position.

namespace {

constexpr uint32_t kWaveDeviceMagic = 0x57415645u; // 'WAVE'

struct W2xWaveOut {
    uint32_t magic;
    DWORD_PTR callback;
    DWORD_PTR callbackInstance;
    uint64_t bytesPlayed;
};

std::mutex g_waveMutex;
std::vector<W2xWaveOut*> g_waveDevices;

W2xWaveOut* findWaveDeviceLocked(HWAVEOUT hwo) {
    if (!hwo) return nullptr;
    for (W2xWaveOut* dev : g_waveDevices) {
        if (dev == hwo && dev->magic == kWaveDeviceMagic) return dev;
    }
    return nullptr;
}

} // namespace

extern "C" {

static std::atomic<int> g_timePeriodDepth{0};

UINT WINAPI timeBeginPeriod(UINT uPeriod) {
    if (uPeriod == 0) return 97; // TIMERR_NOCANDO
    g_timePeriodDepth.fetch_add(1, std::memory_order_relaxed);
    return 0; // TIMERR_NOERROR
}

UINT WINAPI timeEndPeriod(UINT uPeriod) {
    if (uPeriod == 0 || g_timePeriodDepth.load(std::memory_order_relaxed) <= 0) {
        return 97; // TIMERR_NOCANDO
    }
    g_timePeriodDepth.fetch_sub(1, std::memory_order_relaxed);
    return 0; // TIMERR_NOERROR
}

MMRESULT waveOutOpen(HWAVEOUT* phwo, UINT uDeviceID, LPCWAVEFORMATEX pwfx,
                    DWORD_PTR dwCallback, DWORD_PTR dwCallbackInstance,
                    DWORD /*fdwOpen*/) {
    if (!phwo || !pwfx) return MMSYSERR_INVALPARAM;
    if (uDeviceID != WAVE_MAPPER && uDeviceID != 0) return MMSYSERR_BADDEVICEID;
    auto* dev = new W2xWaveOut{};
    if (!dev) return MMSYSERR_NOMEM;
    dev->magic = kWaveDeviceMagic;
    dev->callback = dwCallback;
    dev->callbackInstance = dwCallbackInstance;
    dev->bytesPlayed = 0;
    {
        std::lock_guard<std::mutex> lock(g_waveMutex);
        g_waveDevices.push_back(dev);
    }
    *phwo = static_cast<HWAVEOUT>(dev);
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutClose(HWAVEOUT hwo) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    W2xWaveOut* dev = findWaveDeviceLocked(hwo);
    if (!dev) return MMSYSERR_INVALHANDLE;
    for (auto it = g_waveDevices.begin(); it != g_waveDevices.end(); ++it) {
        if (*it == dev) {
            g_waveDevices.erase(it);
            break;
        }
    }
    dev->magic = 0;
    delete dev;
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutPrepareHeader(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    if (!findWaveDeviceLocked(hwo)) return MMSYSERR_INVALHANDLE;
    if (!pwh || cbwh != sizeof(WAVEHDR)) return MMSYSERR_INVALPARAM;
    pwh->dwFlags |= WHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutUnprepareHeader(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    if (!findWaveDeviceLocked(hwo)) return MMSYSERR_INVALHANDLE;
    if (!pwh || cbwh != sizeof(WAVEHDR)) return MMSYSERR_INVALPARAM;
    if (pwh->dwFlags & WHDR_INQUEUE) return WAVERR_STILLPLAYING;
    pwh->dwFlags &= ~WHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutWrite(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    W2xWaveOut* dev = findWaveDeviceLocked(hwo);
    if (!dev) return MMSYSERR_INVALHANDLE;
    if (!pwh || cbwh != sizeof(WAVEHDR)) return MMSYSERR_INVALPARAM;
    if (!(pwh->dwFlags & WHDR_PREPARED)) return WAVERR_UNPREPARED;
    dev->bytesPlayed += pwh->dwBufferLength;
    pwh->dwFlags |= WHDR_DONE;
    pwh->dwFlags &= ~WHDR_INQUEUE;
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutReset(HWAVEOUT hwo) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    W2xWaveOut* dev = findWaveDeviceLocked(hwo);
    if (!dev) return MMSYSERR_INVALHANDLE;
    // The silent backend completes buffers on write, so there is no audio
    // thread to stop. Reset the playback position and device state.
    dev->bytesPlayed = 0;
    return MMSYSERR_NOERROR;
}

MMRESULT waveOutGetPosition(HWAVEOUT hwo, LPMMTIME pmmt, UINT cbmmt) {
    std::lock_guard<std::mutex> lock(g_waveMutex);
    W2xWaveOut* dev = findWaveDeviceLocked(hwo);
    if (!dev) return MMSYSERR_INVALHANDLE;
    if (!pmmt || cbmmt < sizeof(MMTIME)) return MMSYSERR_INVALPARAM;
    pmmt->wType = TIME_BYTES;
    pmmt->u.cb = static_cast<DWORD>(dev->bytesPlayed);
    return MMSYSERR_NOERROR;
}

} // extern "C"
