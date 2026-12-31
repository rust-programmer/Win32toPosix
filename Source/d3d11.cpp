#include "windows.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "runtime/pe_dll.hh"

static FILE* d3dlogf = nullptr;
static void initlog() { if (!d3dlogf) d3dlogf = fopen("/tmp/scratchpad/d3d_trace.txt", "a"); }

// Fake objects
struct FakeObj { void** vtbl; unsigned long ref; };
static void* deviceVtbl[42];
static void* contextVtbl[116];
static void* factoryVtbl[25];
static void* adapterVtbl[12];
static void* swapChainVtbl[29];
static FakeObj fakeDeviceObj = { nullptr, 1 };
static FakeObj fakeContextObj = { nullptr, 1 };
static FakeObj fakeAdapterObj = { nullptr, 1 };
static FakeObj fakeFactoryObj = { nullptr, 1 };
static FakeObj fakeSwapChainObj = { nullptr, 1 };
static FakeObj fakeResourceObj = { nullptr, 1 };

static int vtbls_wrapped = 0;

// Generic S_OK return
static long ret_ok(void* a, ...) { (void)a; return 0; }
static unsigned long ret_one(void* a) { (void)a; return 1; }

// IUnknown
static long dev_QI(void* self, void* riid, void** ppv) { if (ppv) *ppv = self; return 0; }
static unsigned long dev_AddRef(void* self) { return 1; }
static unsigned long dev_Release(void* self) { return 1; }

// CreateBuffer: last arg is ppBuffer
static long dev_CreateBuffer(void* self, void* a, void* b, void** pp) { if (pp) *pp = &fakeResourceObj; return 0; }
// CreateTexture2D
static long dev_CreateTexture2D(void* self, void* a, void* b, void** pp) { if (pp) *pp = &fakeResourceObj; return 0; }
// CreateShaderResourceView
static long dev_CreateSRV(void* self, void* a, void* b, void** pp) { if (pp) *pp = &fakeResourceObj; return 0; }
// CreateRenderTargetView
static long dev_CreateRTV(void* self, void* a, void* b, void** pp) { if (pp) *pp = &fakeResourceObj; return 0; }
// CreateSamplerState
static long dev_CreateSampler(void* self, void* a, void** pp) { if (pp) *pp = &fakeResourceObj; return 0; }
// CheckFormatSupport: second arg is UINT* pFormatSupport
static long dev_CheckFormatSupport(void* self, unsigned fmt, unsigned* pSupport) { if (pSupport) *pSupport = 0xFFFFFFFF; return 0; }
// CheckMultisampleQualityLevels: third arg is UINT* pNumQualityLevels
static long dev_CheckMSAA(void* self, unsigned fmt, unsigned samples, unsigned* pLevels) { if (pLevels) *pLevels = 1; return 0; }
// CheckFeatureSupport: third arg is void* pFeatureSupportData, fourth is UINT FeatureSupportDataSize
static long dev_CheckFeatureSupport(void* self, unsigned feature, void* pData, unsigned size) { if (pData && size > 0) memset(pData, 0, size); return 0; }
// GetDeviceRemovedReason
static long dev_GetRemovedReason(void* self) { return 0; }
// GetImmediateContext
static long dev_GetImmediateContext(void* self, void** pp) { if (pp) *pp = &fakeContextObj; return 0; }
// GetFeatureLevel
static long dev_GetFeatureLevel(void* self) { return 0xb000; } // D3D_FEATURE_LEVEL_11_0

// ---- DXGI/D3D helpers that fill output pointers ----
static FakeObj fakeOutputObj = { nullptr, 1 };

static long factory_EnumAdapters(void* self, unsigned index, void** ppAdapter) { if (index != 0) return 0x887a0002; // DXGI_ERROR_NOT_FOUND
    if (ppAdapter) *ppAdapter = &fakeAdapterObj;
    return 0;
}
static long factory_CreateSwapChain(void* self, void* pDevice, void* pDesc, void** ppSwapChain) { if (ppSwapChain) *ppSwapChain = &fakeSwapChainObj;
    return 0;
}
static long factory_MakeWindowAssociation(void* self, void* hwnd, unsigned flags) { (void)hwnd; (void)flags; return 0; }

static long adapter_GetDesc(void* self, void* pDesc) { if (pDesc) {
        memset(pDesc, 0, 336);
        const char* desc = "Mesa Software Adapter";
        wchar_t* w = (wchar_t*)pDesc;
        for (int i = 0; desc[i] && i < 127; i++) w[i] = (wchar_t)desc[i];
        unsigned int* u = (unsigned int*)((char*)pDesc + 256);
        u[0] = 0x10DE; u[1] = 0x1234; u[2] = 0; u[3] = 0;
        size_t* sz = (size_t*)((char*)pDesc + 272);
        sz[0] = 256ULL*1024*1024; sz[1] = 0; sz[2] = 4ULL*1024*1024*1024;
    }
    return 0;
}
static long adapter_EnumOutputs(void* self, unsigned index, void** ppOutput) {
    if (index != 0) return 0x887a0002;
    if (ppOutput) *ppOutput = &fakeOutputObj;
    return 0;
}

static long swapchain_Present(void* self, unsigned syncInterval, unsigned flags) { return 0;
}
static long swapchain_GetBuffer(void* self, unsigned index, void* riid, void** ppSurface) {
    if (ppSurface) *ppSurface = &fakeResourceObj;
    return 0;
}
static long swapchain_GetDesc(void* self, void* pDesc) { if (pDesc) memset(pDesc, 0, 128); return 0; }
static long swapchain_ResizeBuffers(void* self, unsigned n, unsigned w, unsigned h, unsigned fmt, unsigned flags) { (void)n;(void)w;(void)h;(void)fmt;(void)flags; return 0; }
static long swapchain_GetDevice(void* self, void* riid, void** ppDevice) { if (ppDevice) *ppDevice = &fakeDeviceObj; return 0; }

static long context_GetDevice(void* self, void** ppDevice) { if (ppDevice) *ppDevice = &fakeDeviceObj; return 0; }
static long generic_GetDevice(void* self, void** ppDevice) { if (ppDevice) *ppDevice = &fakeDeviceObj; return 0; }
static long generic_GetResource(void* self, void** ppResource) { if (ppResource) *ppResource = &fakeResourceObj; return 0; }
static long generic_GetDesc(void* self, void* pDesc) { if (pDesc) memset(pDesc, 0, 128); return 0; }
static long device_GetImmediateContext2(void* self, void** pp) { if (pp) *pp = &fakeContextObj; return 0; }

static long ctx_noop(void* a, void* b, void* c, void* d, void* e, void* f) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return 0; }
static long ctx_GetPrivateData(void* self, void* guid, unsigned* pSize, void* pData) {
    (void)guid; (void)pData; if (pSize) *pSize = 0; return 0x80004005; // E_FAIL: not found
}
static long ctx_SetPrivateData(void* self, void* guid, unsigned size, const void* data) { (void)self;(void)guid;(void)size;(void)data; return 0; }
static long ctx_SetPrivateDataInterface(void* self, void* guid, const void* data) { (void)self;(void)guid;(void)data; return 0; }
static void w2x_init_d3d11_vtbls() {
    if (vtbls_wrapped) return;
    vtbls_wrapped = 1;
    // IUnknown
    deviceVtbl[0] = (void*)dev_QI; deviceVtbl[1] = (void*)dev_AddRef; deviceVtbl[2] = (void*)dev_Release;
    // CreateBuffer=3, CreateTexture1D=4, CreateTexture2D=5, CreateTexture3D=6
    deviceVtbl[3] = (void*)dev_CreateBuffer;
    deviceVtbl[4] = (void*)dev_CreateTexture2D; // Texture1D -> same
    deviceVtbl[5] = (void*)dev_CreateTexture2D;
    deviceVtbl[6] = (void*)dev_CreateTexture2D; // Texture3D -> same
    // CreateShaderResourceView=7
    deviceVtbl[7] = (void*)dev_CreateSRV;
    // CreateUnorderedAccessView=8
    deviceVtbl[8] = (void*)dev_CreateRTV; // reuse
    // CreateRenderTargetView=9
    deviceVtbl[9] = (void*)dev_CreateRTV;
    // CreateDepthStencilView=10
    deviceVtbl[10] = (void*)dev_CreateRTV; // reuse
    // CreateInputLayout=11.. CreateSamplerState=23
    for (int i = 11; i <= 23; i++) {
        if (i == 23) deviceVtbl[i] = (void*)dev_CreateSampler;
        else deviceVtbl[i] = (void*)dev_CreateBuffer; // write last ptr
    }
    // CreateQuery=24, CreatePredicate=25, CreateCounter=26
    deviceVtbl[24] = (void*)dev_CreateBuffer;
    deviceVtbl[25] = (void*)dev_CreateBuffer;
    deviceVtbl[26] = (void*)dev_CreateBuffer;
    // CreateDeferredContext=27, OpenSharedResource=28
    deviceVtbl[27] = (void*)dev_CreateBuffer;
    deviceVtbl[28] = (void*)dev_CreateBuffer;
    // CheckFormatSupport=29
    deviceVtbl[29] = (void*)dev_CheckFormatSupport;
    // CheckMultisampleQualityLevels=30
    deviceVtbl[30] = (void*)dev_CheckMSAA;
    // CheckCounterInfo=31, CheckCounter=32
    deviceVtbl[31] = (void*)dev_CheckFeatureSupport;
    deviceVtbl[32] = (void*)dev_CheckFeatureSupport;
    // CheckFeatureSupport=33
    deviceVtbl[33] = (void*)dev_CheckFeatureSupport;
    // GetPrivateData=34, SetPrivateData=35, SetPrivateDataInterface=36
    deviceVtbl[34] = (void*)ctx_GetPrivateData;
    deviceVtbl[35] = (void*)ret_ok;
    deviceVtbl[36] = (void*)ret_ok;
    // GetFeatureLevel=37
    deviceVtbl[37] = (void*)dev_GetFeatureLevel;
    // GetCreationFlags=38
    deviceVtbl[38] = (void*)ret_ok;
    // GetDeviceRemovedReason=39
    deviceVtbl[39] = (void*)dev_GetRemovedReason;
    // GetImmediateContext=40
    deviceVtbl[40] = (void*)dev_GetImmediateContext;
    // SetExceptionMode=41
    deviceVtbl[41] = (void*)ret_ok;

    // Wrap
    for (int i = 0; i < 42; i++) deviceVtbl[i] = w2x::peDllWrapSysvForWindows(deviceVtbl[i]);

    // Context: IUnknown + safe no-op methods
    for (int i = 0; i < 116; i++) contextVtbl[i] = (void*)ctx_noop;
    contextVtbl[0] = (void*)dev_QI; contextVtbl[1] = (void*)dev_AddRef; contextVtbl[2] = (void*)dev_Release;
    contextVtbl[3] = (void*)context_GetDevice;
    contextVtbl[4] = (void*)ctx_GetPrivateData;
    contextVtbl[5] = (void*)ctx_SetPrivateData;
    contextVtbl[6] = (void*)ctx_SetPrivateDataInterface;
    for (int i = 0; i < 116; i++) contextVtbl[i] = w2x::peDllWrapSysvForWindows(contextVtbl[i]);

    // Factory: IDXGIFactory
    for (int i = 0; i < 25; i++) factoryVtbl[i] = (void*)ret_ok;
    factoryVtbl[0] = (void*)dev_QI; factoryVtbl[1] = (void*)dev_AddRef; factoryVtbl[2] = (void*)dev_Release;
    factoryVtbl[7] = (void*)factory_EnumAdapters;   // EnumAdapters
    factoryVtbl[10] = (void*)factory_CreateSwapChain; // CreateSwapChain
    factoryVtbl[8] = (void*)factory_MakeWindowAssociation; // MakeWindowAssociation
    for (int i = 0; i < 25; i++) factoryVtbl[i] = w2x::peDllWrapSysvForWindows(factoryVtbl[i]);

    // Adapter: IDXGIAdapter
    for (int i = 0; i < 12; i++) adapterVtbl[i] = (void*)ret_ok;
    adapterVtbl[0] = (void*)dev_QI; adapterVtbl[1] = (void*)dev_AddRef; adapterVtbl[2] = (void*)dev_Release;
    adapterVtbl[8] = (void*)adapter_GetDesc; // GetDesc
    adapterVtbl[7] = (void*)adapter_EnumOutputs; // EnumOutputs
    for (int i = 0; i < 12; i++) adapterVtbl[i] = w2x::peDllWrapSysvForWindows(adapterVtbl[i]);

    // SwapChain: IDXGISwapChain
    for (int i = 0; i < 29; i++) swapChainVtbl[i] = (void*)ret_ok;
    swapChainVtbl[0] = (void*)dev_QI; swapChainVtbl[1] = (void*)dev_AddRef; swapChainVtbl[2] = (void*)dev_Release;
    swapChainVtbl[7] = (void*)swapchain_GetDevice; // GetDevice
    swapChainVtbl[8] = (void*)swapchain_Present;   // Present
    swapChainVtbl[9] = (void*)swapchain_GetBuffer; // GetBuffer
    swapChainVtbl[12] = (void*)swapchain_GetDesc;   // GetDesc
    swapChainVtbl[13] = (void*)swapchain_ResizeBuffers; // ResizeBuffers
    for (int i = 0; i < 29; i++) swapChainVtbl[i] = w2x::peDllWrapSysvForWindows(swapChainVtbl[i]);

    // Generic vtable for resource/texture/buffer objects: every method returns
    // S_OK.  Wrapped so Win64 callers can invoke it through the thunk layer.
    static void* genericVtbl[256];
    for (int i = 0; i < 256; i++) genericVtbl[i] = w2x::peDllWrapSysvForWindows((void*)ret_ok);
    genericVtbl[0] = w2x::peDllWrapSysvForWindows((void*)dev_QI);
    genericVtbl[1] = w2x::peDllWrapSysvForWindows((void*)dev_AddRef);
    genericVtbl[2] = w2x::peDllWrapSysvForWindows((void*)dev_Release);
    genericVtbl[3] = w2x::peDllWrapSysvForWindows((void*)generic_GetDevice);
    genericVtbl[7] = w2x::peDllWrapSysvForWindows((void*)generic_GetResource);
    genericVtbl[8] = w2x::peDllWrapSysvForWindows((void*)generic_GetDesc);
    genericVtbl[10] = w2x::peDllWrapSysvForWindows((void*)generic_GetDesc);

    fakeDeviceObj.vtbl = deviceVtbl;
    fakeContextObj.vtbl = contextVtbl;
    fakeAdapterObj.vtbl = adapterVtbl;
    fakeFactoryObj.vtbl = factoryVtbl;
    fakeSwapChainObj.vtbl = swapChainVtbl;
    fakeResourceObj.vtbl = genericVtbl;
    fakeOutputObj.vtbl = genericVtbl;
}

extern "C" HRESULT CreateDXGIFactory(void* riid, void** ppFactory) {
    if (ppFactory) *ppFactory = nullptr;
    return 0x80004005;
}
extern "C" HRESULT CreateDXGIFactory1(void* riid, void** ppFactory) {
    if (ppFactory) *ppFactory = nullptr;
    return 0x80004005;
}
extern "C" HRESULT D3D11CreateDevice(
    void* pAdapter, unsigned DriverType, void* Software,
    unsigned Flags, const void* pFeatureLevels, unsigned FeatureLevels,
    unsigned SDKVersion, void** ppDevice, unsigned* pFeatureLevel,
    void** ppImmediateContext) {
    if (ppDevice) *ppDevice = nullptr;
    if (ppImmediateContext) *ppImmediateContext = nullptr;
    if (pFeatureLevel) *pFeatureLevel = 0;
    return 0x80004005;
}

