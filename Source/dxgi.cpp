#include "windows.h"
#include "runtime/pe_dll.hh"
#include <cstdio>
#include <cstring>

struct FakeObj { void** lpVtbl; };
FakeObj fakeResource;
static FakeObj fakeOutput;
static FakeObj fakeAdapter;
FakeObj fakeSwapChain;
static FakeObj fakeDevice;
static FakeObj fakeContext;
static FakeObj fakeFactory;
static void* genericVtbl[256];

HRESULT thunk_Factory_0( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = p0;
    return 0;
}

HRESULT thunk_Factory_1( void* p0 ) {

    return 0;
}

HRESULT thunk_Factory_2( void* p0 ) {

    return 0;
}

HRESULT thunk_Factory_3( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_Factory_4( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_Factory_5( void* p0, void* p1, void* p2, void* p3 ) {

    if (p3) std::memset(p3, 0, 128);
    return 0;
}

HRESULT thunk_Factory_6( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_Factory_7( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = &fakeAdapter;
    return 0;
}

HRESULT thunk_Factory_8( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_Factory_9( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_Factory_10( void* p0, void* p1, void* p2, void* p3 ) {

    if (p3 && (uintptr_t)p3 > 0x10000) *(void**)p3 = &fakeSwapChain;
    return 0;
}

HRESULT thunk_Factory_11( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_Factory_12( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_Factory_13( void* p0 ) {

    return 0;
}

HRESULT thunk_Factory_14( void* p0 ) {

    return 0;
}

HRESULT thunk_Factory_15( void* p0, void* p1, void* p2, void* p3, void* p4, void* p5, void* p6 ) {

    if (p6) std::memset(p6, 0, 128);
    return 0;
}

HRESULT thunk_Factory_16( void* p0, void* p1, void* p2, void* p3, void* p4, void* p5 ) {

    if (p5) std::memset(p5, 0, 128);
    return 0;
}

HRESULT thunk_Factory_17( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_Factory_18( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_Factory_19( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_Factory_20( void* p0, void* p1 ) {

    return 0;
}

HRESULT thunk_Factory_21( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_Factory_22( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_Factory_23( void* p0, void* p1 ) {

    return 0;
}

HRESULT thunk_Factory_24( void* p0, void* p1, void* p2, void* p3, void* p4 ) {

    if (p4) std::memset(p4, 0, 128);
    return 0;
}

static void* FactoryVtbl[25] = {
    (void*)thunk_Factory_0,
    (void*)thunk_Factory_1,
    (void*)thunk_Factory_2,
    (void*)thunk_Factory_3,
    (void*)thunk_Factory_4,
    (void*)thunk_Factory_5,
    (void*)thunk_Factory_6,
    (void*)thunk_Factory_7,
    (void*)thunk_Factory_8,
    (void*)thunk_Factory_9,
    (void*)thunk_Factory_10,
    (void*)thunk_Factory_11,
    (void*)thunk_Factory_12,
    (void*)thunk_Factory_13,
    (void*)thunk_Factory_14,
    (void*)thunk_Factory_15,
    (void*)thunk_Factory_16,
    (void*)thunk_Factory_17,
    (void*)thunk_Factory_18,
    (void*)thunk_Factory_19,
    (void*)thunk_Factory_20,
    (void*)thunk_Factory_21,
    (void*)thunk_Factory_22,
    (void*)thunk_Factory_23,
    (void*)thunk_Factory_24,
};

HRESULT thunk_Adapter_0( void* p0, void* p1, void* p2 ) {

    if (p1) {
        (void)p1;
    }
    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = p0;
    return 0;
}

HRESULT thunk_Adapter_1( void* p0 ) {

    return 0;
}

HRESULT thunk_Adapter_2( void* p0 ) {

    return 0;
}

HRESULT thunk_Adapter_3( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_Adapter_4( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_Adapter_5( void* p0, void* p1, void* p2, void* p3 ) {

    if (p3) std::memset(p3, 0, 128);
    return 0;
}

HRESULT thunk_Adapter_6( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = &fakeFactory;
    return 0;
}

HRESULT thunk_Adapter_7( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = &fakeOutput;
    return 0;
}

HRESULT thunk_Adapter_8( void* p0, void* p1 ) {

    if (p1) {
        std::memset(p1, 0, 336);
        // Description (wchar_t[128]) at offset 0
        const char* desc = "Fake Adapter";
        wchar_t* w = (wchar_t*)p1;
        for (int i = 0; desc[i] && i < 127; i++) w[i] = (wchar_t)desc[i];
        unsigned int* u = (unsigned int*)((char*)p1 + 256);
        u[0] = 0x10DE; // VendorId (NVIDIA)
        u[1] = 0x1234; // DeviceId
        u[2] = 0;      // SubSysId
        u[3] = 0;      // Revision
        size_t* sz = (size_t*)((char*)p1 + 272);
        sz[0] = 256ULL * 1024 * 1024; // DedicatedVideoMemory
        sz[1] = 0;                      // DedicatedSystemMemory
        sz[2] = 4ULL * 1024 * 1024 * 1024; // SharedSystemMemory
    }
    return 0;
}

HRESULT thunk_Adapter_9( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_Adapter_10( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_Adapter_11( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

static void* AdapterVtbl[12] = {
    (void*)thunk_Adapter_0,
    (void*)thunk_Adapter_1,
    (void*)thunk_Adapter_2,
    (void*)thunk_Adapter_3,
    (void*)thunk_Adapter_4,
    (void*)thunk_Adapter_5,
    (void*)thunk_Adapter_6,
    (void*)thunk_Adapter_7,
    (void*)thunk_Adapter_8,
    (void*)thunk_Adapter_9,
    (void*)thunk_Adapter_10,
    (void*)thunk_Adapter_11,
};

HRESULT thunk_SwapChain_0( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = p0;
    return 0;
}

HRESULT thunk_SwapChain_1( void* p0 ) {

    return 0;
}

HRESULT thunk_SwapChain_2( void* p0 ) {

    return 0;
}

HRESULT thunk_SwapChain_3( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_SwapChain_4( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_SwapChain_5( void* p0, void* p1, void* p2, void* p3 ) {

    if (p3) std::memset(p3, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_6( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_7( void* p0, void* p1, void* p2 ) {

    if (p2 && (uintptr_t)p2 > 0x10000) *(void**)p2 = &fakeDevice;
    return 0;
}

HRESULT thunk_SwapChain_8( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_SwapChain_9( void* p0, void* p1, void* p2, void* p3 ) {

    if (p3 && (uintptr_t)p3 > 0x10000) *(void**)p3 = &fakeResource;
    return 0;
}

HRESULT thunk_SwapChain_10( void* p0, void* p1, void* p2 ) {

    return 0;
}

HRESULT thunk_SwapChain_11( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_12( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_13( void* p0, void* p1, void* p2, void* p3, void* p4, void* p5 ) {

    return 0;
}

HRESULT thunk_SwapChain_14( void* p0, void* p1 ) {

    return 0;
}

HRESULT thunk_SwapChain_15( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_16( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_17( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_18( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_19( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_20( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_21( void* p0, void* p1, void* p2 ) {

    if (p2) std::memset(p2, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_22( void* p0, void* p1, void* p2, void* p3 ) {

    return 0;
}

HRESULT thunk_SwapChain_23( void* p0 ) {

    return 0;
}

HRESULT thunk_SwapChain_24( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_25( void* p0, void* p1 ) {

    return 0;
}

HRESULT thunk_SwapChain_26( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

HRESULT thunk_SwapChain_27( void* p0, void* p1 ) {

    return 0;
}

HRESULT thunk_SwapChain_28( void* p0, void* p1 ) {

    if (p1) std::memset(p1, 0, 128);
    return 0;
}

static void* SwapChainVtbl[29] = {
    (void*)thunk_SwapChain_0,
    (void*)thunk_SwapChain_1,
    (void*)thunk_SwapChain_2,
    (void*)thunk_SwapChain_3,
    (void*)thunk_SwapChain_4,
    (void*)thunk_SwapChain_5,
    (void*)thunk_SwapChain_6,
    (void*)thunk_SwapChain_7,
    (void*)thunk_SwapChain_8,
    (void*)thunk_SwapChain_9,
    (void*)thunk_SwapChain_10,
    (void*)thunk_SwapChain_11,
    (void*)thunk_SwapChain_12,
    (void*)thunk_SwapChain_13,
    (void*)thunk_SwapChain_14,
    (void*)thunk_SwapChain_15,
    (void*)thunk_SwapChain_16,
    (void*)thunk_SwapChain_17,
    (void*)thunk_SwapChain_18,
    (void*)thunk_SwapChain_19,
    (void*)thunk_SwapChain_20,
    (void*)thunk_SwapChain_21,
    (void*)thunk_SwapChain_22,
    (void*)thunk_SwapChain_23,
    (void*)thunk_SwapChain_24,
    (void*)thunk_SwapChain_25,
    (void*)thunk_SwapChain_26,
    (void*)thunk_SwapChain_27,
    (void*)thunk_SwapChain_28,
};

static long dxgi_ok(void* a, ...) { (void)a; return 0; }
static void w2x_init_dxgi_vtbls() {
    for (size_t i=0;i<sizeof(FactoryVtbl)/sizeof(FactoryVtbl[0]);i++) FactoryVtbl[i]=w2x::peDllWrapSysvForWindows(FactoryVtbl[i]);
    for (size_t i=0;i<sizeof(AdapterVtbl)/sizeof(AdapterVtbl[0]);i++) AdapterVtbl[i]=w2x::peDllWrapSysvForWindows(AdapterVtbl[i]);
    for (size_t i=0;i<sizeof(SwapChainVtbl)/sizeof(SwapChainVtbl[0]);i++) SwapChainVtbl[i]=w2x::peDllWrapSysvForWindows(SwapChainVtbl[i]);
    for (size_t i=0;i<256;i++) genericVtbl[i]=w2x::peDllWrapSysvForWindows((void*)dxgi_ok);
    fakeResource.lpVtbl = genericVtbl;
    fakeOutput.lpVtbl = genericVtbl;
    fakeAdapter.lpVtbl = AdapterVtbl;
    fakeSwapChain.lpVtbl = SwapChainVtbl;
    fakeDevice.lpVtbl = nullptr;
    fakeContext.lpVtbl = nullptr;
    fakeFactory.lpVtbl = FactoryVtbl;
}

extern "C" {
HRESULT WINAPI CreateDXGIFactory(const void* riid, void** ppFactory) {
    if (ppFactory) *ppFactory = nullptr;
    return 0x80004005;
}
HRESULT WINAPI CreateDXGIFactory1(const void* riid, void** ppFactory) {
    if (ppFactory) *ppFactory = nullptr;
    return 0x80004005;
}


HRESULT WINAPI CreateDXGIFactory2(UINT Flags, const void* riid, void** ppFactory) {
    (void)Flags;
    if (ppFactory) *ppFactory = nullptr;
    return 0x80004005;
}

}