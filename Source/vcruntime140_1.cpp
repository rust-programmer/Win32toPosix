#include "windows.h"

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <cstdlib>
#include <string>

typedef void (*RtlUnwindExFn)(void*,void*,void*,void*,void*,void*);
static RtlUnwindExFn getRtlUnwindEx(){
  void* h = dlsym(RTLD_DEFAULT, "RtlUnwindEx");
  return (RtlUnwindExFn)h;
}

struct this_ptr_offsets { int this_offset; int vbase_descr; int vbase_offset; };

struct type_info_rt { unsigned vtable; char* name; char mangled[128]; };

struct cxx_type_info { unsigned flags; unsigned type_info; this_ptr_offsets offsets; unsigned size; unsigned copy_ctor; };
struct cxx_type_info_table { unsigned count; unsigned info[5]; };
struct cxx_exception_type { unsigned flags; unsigned destructor; unsigned custom_handler; unsigned type_info_table; };

static void* get_this_pointer(const this_ptr_offsets* off, void* object) {
    if (!object) return nullptr;
    if (off->vbase_descr >= 0) {
        int* offset_ptr;
        object = (char*)object + off->vbase_descr;
        offset_ptr = (int*)(*(char**)object + off->vbase_offset);
        object = (char*)object + *offset_ptr;
    }
    object = (char*)object + off->this_offset;
    return object;
}

static bool w2xIsNative(const void* addr) {
    typedef bool (*Fn)(const void*);
    static Fn f = reinterpret_cast<Fn>(dlsym(RTLD_DEFAULT, "peDllIsNativeAddress"));
    return f ? f(addr) : false;
}
static void* w2xWrapWin64(void* fn, std::string& err) {
    typedef void* (*Fn)(void*, std::string&);
    static Fn f = reinterpret_cast<Fn>(dlsym(RTLD_DEFAULT, "peDllWrapWin64Function"));
    return f ? f(fn, err) : nullptr;
}

static unsigned decode_uint(unsigned char** b) {
    unsigned ret; unsigned char* p = *b;
    if ((*p & 1) == 0) { ret = p[0] >> 1; p += 1; }
    else if ((*p & 3) == 1) { ret = (p[0] >> 2) + (p[1] << 6); p += 2; }
    else if ((*p & 7) == 3) { ret = (p[0] >> 3) + (p[1] << 5) + (p[2] << 13); p += 3; }
    else if ((*p & 15) == 7) { ret = (p[0] >> 4) + (p[1] << 4) + (p[2] << 12) + (p[3] << 20); p += 4; }
    else { ret = 0; p += 5; }
    *b = p; return ret;
}
static unsigned read_rva(unsigned char** b) { unsigned ret = *(unsigned*)(*b); *b += sizeof(unsigned); return ret; }

#define rtti_rva(rva, base) ((void*)((base)+(rva)))

static const cxx_type_info* find_caught_type(cxx_exception_type* exc_type, uintptr_t base, type_info_rt* catch_ti, unsigned catch_flags) {
    cxx_type_info_table* tit = (cxx_type_info_table*)rtti_rva(exc_type->type_info_table, base);
    for (unsigned i = 0; i < tit->count; i++) {
        cxx_type_info* type = (cxx_type_info*)rtti_rva(tit->info[i], base);
        type_info_rt* ti = (type_info_rt*)rtti_rva(type->type_info, base);
        if (!catch_ti) return type;
        type_info_rt* cti = catch_ti;
        if (cti != ti) {
            if (strcmp((char*)cti + 16, (char*)ti + 16)) continue;
        }
        if ((exc_type->flags & 1) && !(catch_flags & 1)) continue;
        if ((exc_type->flags & 2) && !(catch_flags & 2)) continue;
        return type;
    }
    return nullptr;
}

extern "C" {

int __CxxFrameHandler4(void* exceptionRecord, unsigned long long frame, void* context, void* dispatcherContext) {
    EXCEPTION_RECORD* rec = static_cast<EXCEPTION_RECORD*>(exceptionRecord);
    DISPATCHER_CONTEXT* dc = static_cast<DISPATCHER_CONTEXT*>(dispatcherContext);
    if (!rec || !dc) return 0;
    // C++ exception?
    if (rec->ExceptionCode != 0xe06d7363) return 1;
    if (rec->NumberParameters < 3) return 1;
    cxx_exception_type* exc_type = (cxx_exception_type*)rec->ExceptionInformation[2];
    void* object = (void*)rec->ExceptionInformation[1];

    unsigned char* p = (unsigned char*)(dc->ImageBase + *(unsigned*)dc->HandlerData);
    unsigned char header = *p++;
    // unwind map skip
    if (header & 0x08) {
        unsigned rva = read_rva(&p);
        unsigned char* cnt = (unsigned char*)(dc->ImageBase + rva);
        unsigned char* end = cnt;
        unsigned n = decode_uint(&end);
        rva += end - cnt; (void)n; (void)rva;
    }
    unsigned tryblock_map_rva = 0, tryblock_count = 0;
    if (header & 0x10) {
        tryblock_map_rva = read_rva(&p);
        unsigned char* cnt = (unsigned char*)(dc->ImageBase + tryblock_map_rva);
        unsigned char* end = cnt;
        tryblock_count = decode_uint(&end);
        tryblock_map_rva += end - cnt;
    }
    unsigned ip_map_rva = read_rva(&p);
    if (header & 0x02) {
        unsigned char* map = (unsigned char*)(dc->ImageBase + ip_map_rva);
        unsigned num = decode_uint(&map);
        for (unsigned i = 0; i < num; i++) {
            unsigned func = read_rva(&map);
            unsigned iprva = read_rva(&map);
            if (func == dc->FunctionEntry->BeginAddress) { ip_map_rva = iprva; break; }
        }
    }
    unsigned char* cnt = (unsigned char*)(dc->ImageBase + ip_map_rva);
    unsigned char* end = cnt;
    unsigned ip_count = decode_uint(&end);
    ip_map_rva += end - cnt;
    if (header & 0x01) { unsigned fo = decode_uint(&p); (void)fo; }

    if (!tryblock_map_rva || !tryblock_count) return 1;

    unsigned char* tb = (unsigned char*)(dc->ImageBase + tryblock_map_rva);
    for (unsigned i = 0; i < tryblock_count; i++) {
        unsigned start_level = decode_uint(&tb);
        unsigned end_level = decode_uint(&tb);
        unsigned catch_level = decode_uint(&tb);
        unsigned catchblock_rva = read_rva(&tb);
        (void)start_level; (void)end_level; (void)catch_level;
        if (!catchblock_rva) continue;
        unsigned char* cb = (unsigned char*)(dc->ImageBase + catchblock_rva);
        unsigned cb_count = decode_uint(&cb);
        for (unsigned j = 0; j < cb_count; j++) {
            unsigned char h = *cb++;
            unsigned flags = 0;
            if (h & 0x01) flags = decode_uint(&cb);
            unsigned type_info_rva = 0;
            if (h & 0x02) type_info_rva = read_rva(&cb);
            int offset = 0;
            if (h & 0x04) offset = (int)decode_uint(&cb);
            unsigned handler_rva = read_rva(&cb);
            unsigned ret_addr = 0;
            if (h & 0x08) {
                if (h & 0x10 || h & 0x20) read_rva(&cb);
                if (h & 0x20) read_rva(&cb);
            } else {
                unsigned ra_type = h & 0x30;
                if (ra_type == 0x10 || ra_type == 0x20) ret_addr = decode_uint(&cb) + dc->FunctionEntry->BeginAddress;
                if (ra_type == 0x20) decode_uint(&cb);
            }
            type_info_rt* catch_ti = type_info_rva ? (type_info_rt*)rtti_rva(type_info_rva, dc->ImageBase) : nullptr;
            const cxx_type_info* type = nullptr;
            if (exc_type) {
                type = find_caught_type(exc_type, dc->ImageBase, catch_ti, flags);
            } else {
                if (catch_ti) continue; // need catch(...) for non-c++
                type = nullptr;
            }
            if (!type && catch_ti) continue;
            // catch(...) matches if catch_ti==null
            if (catch_ti && !type) continue;
            if (handler_rva) {
                // copy the exception object where the catch block wants it
                if (type_info_rva && offset) {
                    void** dest = (void**)((unsigned char*)frame + offset);
                    if (flags & 8) { // TYPE_FLAG_REFERENCE
                        *dest = get_this_pointer(&type->offsets, object);
                    } else if (type->flags & 1) { // CLASS_IS_SIMPLE_TYPE
                        memmove(dest, object, type->size);
                        if (type->size == sizeof(void*))
                            *dest = get_this_pointer(&type->offsets, *dest);
                    } else if (type->copy_ctor) {
                        typedef void (*WrapFn)(void*, void*, int);
                        void* fn = (void*)(dc->ImageBase + type->copy_ctor);
                        if (w2xIsNative(fn)) {
                            std::string err;
                            WrapFn cc = (WrapFn)w2xWrapWin64(fn, err);
                            if (cc) cc(dest, get_this_pointer(&type->offsets, object),
                                       (type->flags & 4) ? 1 : 0);
                        } else {
                            ((WrapFn)fn)(dest, get_this_pointer(&type->offsets, object),
                                         (type->flags & 4) ? 1 : 0);
                        }
                    } else {
                        memmove(dest, get_this_pointer(&type->offsets, object), type->size);
                    }
                }
                dc->TargetIp = dc->ImageBase + handler_rva;
                return 0; // handled (ExceptionContinueExecution)
            }
        }
    }
    return 1;
}

void __NLG_Dispatch2(void* dispatchInfo) { (void)dispatchInfo; }
void __NLG_Return2(void) { }

} // extern "C"
