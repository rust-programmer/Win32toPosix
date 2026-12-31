// Runtime sanity checks for advapi32 security helpers.
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <sys/stat.h>

static void* L(const char* n){ return dlsym(RTLD_DEFAULT, n); }

int main(){
    void* k = dlopen("libkernel32.so", RTLD_NOW | RTLD_GLOBAL);
    (void)k;
    void* so = dlopen("libadvapi32.so", RTLD_NOW | RTLD_GLOBAL);
    if(!so){ fprintf(stderr,"dlopen advapi32: %s\n", dlerror()); return 1; }

    auto sym=[&](const char* n){ return dlsym(so,n); };

    typedef unsigned long (*GNSI)(const unsigned short*, int, unsigned, void**, void**, void*, void*, void**);
    typedef unsigned long (*SNSI)(const unsigned short*, int, unsigned, void*, void*, void*, void*);
    typedef int (*CSSDA)(const char*, unsigned, void**, unsigned*);
    typedef int (*CSSDW)(const unsigned short*, unsigned, void**, unsigned*);
    typedef int (*CSS2S)(const char*, void**);
    typedef int (*S2SS)(void*, char**);
    typedef int (*ISD)(void*, unsigned);
    typedef int (*SSDO)(void*, void*, int);

    GNSI GetNamedSecurityInfoW=(GNSI)sym("GetNamedSecurityInfoW");
    SNSI SetNamedSecurityInfoW=(SNSI)sym("SetNamedSecurityInfoW");
    CSSDA ConvertStringSecurityDescriptorToSecurityDescriptorA=(CSSDA)sym("ConvertStringSecurityDescriptorToSecurityDescriptorA");
    CSSDW ConvertStringSecurityDescriptorToSecurityDescriptorW=(CSSDW)sym("ConvertStringSecurityDescriptorToSecurityDescriptorW");
    CSS2S ConvertStringSidToSidA=(CSS2S)sym("ConvertStringSidToSidA");
    S2SS ConvertSidToStringSidA=(S2SS)sym("ConvertSidToStringSidA");
    ISD InitializeSecurityDescriptor=(ISD)sym("InitializeSecurityDescriptor");
    SSDO SetSecurityDescriptorOwner=(SSDO)sym("SetSecurityDescriptorOwner");
    void (*LocalFree)(void*)=(void(*)(void*))dlsym(k?k:RTLD_DEFAULT,"LocalFree");
    if(!LocalFree) LocalFree=(void(*)(void*))dlsym(RTLD_DEFAULT,"LocalFree");

    int pass=0, fail=0;
    auto check=[&](const char* name, int cond){ if(cond){pass++;} else {fail++; fprintf(stderr,"FAIL: %s\n",name);} };

    // GetNamedSecurityInfoW
    {
        const char* p="/etc/hostname";
        unsigned short wpath[64]; int i=0; for(const char*c=p;*c;++c) wpath[i++]=*c; wpath[i]=0;
        void* owner=nullptr; void* group=nullptr; void* sd=nullptr;
        unsigned long r=GetNamedSecurityInfoW(wpath,1,1,&owner,&group,nullptr,nullptr,&sd);
        check("GetNamedSecurityInfoW file", r==0 && owner && sd);
        if(sd){ if(((void**)sd)[0]) LocalFree(((void**)sd)[0]); if(((void**)sd)[1]) LocalFree(((void**)sd)[1]); LocalFree(sd); }
        void* sd2=nullptr;
        r=GetNamedSecurityInfoW(wpath,99,1,nullptr,nullptr,nullptr,nullptr,&sd2);
        check("GetNamedSecurityInfoW unsupported", r==50);
        r=GetNamedSecurityInfoW(nullptr,1,1,nullptr,nullptr,nullptr,nullptr,nullptr);
        check("GetNamedSecurityInfoW null", r==87);
    }

    // SetNamedSecurityInfoW
    {
        const char* p="/tmp/advsec_test.txt";
        FILE* fp=fopen(p,"w"); if(fp){fputs("x",fp);fclose(fp);}
        unsigned short wpath[64]; int i=0; for(const char*c=p;*c;++c) wpath[i++]=*c; wpath[i]=0;
        unsigned uid=getuid();
        unsigned char sid[12]={1,1,0,0,0,0,0,5,0,0,0,0}; *(unsigned*)(sid+8)=uid;
        unsigned long r=SetNamedSecurityInfoW(wpath,1,1,sid,nullptr,nullptr,nullptr);
        check("SetNamedSecurityInfoW owner", r==0);
        r=SetNamedSecurityInfoW(wpath,99,1,nullptr,nullptr,nullptr,nullptr);
        check("SetNamedSecurityInfoW unsupported", r==50);
        r=SetNamedSecurityInfoW(nullptr,1,1,nullptr,nullptr,nullptr,nullptr);
        check("SetNamedSecurityInfoW null", r==87);
        unlink(p);
    }

    // ConvertStringSecurityDescriptorToSecurityDescriptorA/W
    {
        void* sd=nullptr; unsigned sz=0;
        int r=ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)",1,&sd,&sz);
        check("CSSD A valid", r==1 && sd && sz>0);
        if(sd) LocalFree(sd);
        const char* ws="D:(A;;GA;;;WD)";
        unsigned short s[64]; int wi=0; for(const char*c=ws;*c;++c) s[wi++]=*c; s[wi]=0;
        sd=nullptr; sz=0;
        r=ConvertStringSecurityDescriptorToSecurityDescriptorW(s,1,&sd,&sz);
        check("CSSD W valid", r==1 && sd);
        if(sd) LocalFree(sd);
        r=ConvertStringSecurityDescriptorToSecurityDescriptorA("garbage",1,&sd,&sz);
        check("CSSD A invalid", r==0);
        r=ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)",2,&sd,&sz);
        check("CSSD A badrev", r==0);
        r=ConvertStringSecurityDescriptorToSecurityDescriptorA(nullptr,1,&sd,&sz);
        check("CSSD A null", r==0);
    }

    // ConvertStringSidToSidA / ConvertSidToStringSidA
    {
        void* sid=nullptr;
        int r=ConvertStringSidToSidA("S-1-5-32-544",&sid);
        check("str2sid", r==1 && sid);
        char* str=nullptr;
        r=ConvertSidToStringSidA(sid,&str);
        check("sid2str", r==1 && str && strcmp(str,"S-1-5-32-544")==0);
        if(str) LocalFree(str);
        if(sid) LocalFree(sid);
        void* sid2=nullptr;
        r=ConvertStringSidToSidA("not-a-sid",&sid2);
        check("str2sid invalid", r==0);
        r=ConvertStringSidToSidA(nullptr,&sid2);
        check("str2sid null", r==0);
    }

    // InitializeSecurityDescriptor / SetSecurityDescriptorOwner
    {
        unsigned char buf[40];
        memset(buf,0xAA,sizeof(buf));
        int r=InitializeSecurityDescriptor(buf,1);
        check("ISD valid", r==1 && buf[0]==1);
        r=InitializeSecurityDescriptor(nullptr,1);
        check("ISD null", r==0);
        r=InitializeSecurityDescriptor(buf,2);
        check("ISD badrev", r==0);
        InitializeSecurityDescriptor(buf,1);
        void* owner=(void*)0x1234;
        r=SetSecurityDescriptorOwner(buf,owner,1);
        check("SSDO set", r==1 && *(void**)(buf+8)==owner && (buf[2]&1)==1);
        r=SetSecurityDescriptorOwner(nullptr,owner,0);
        check("SSDO null", r==0);
    }

    fprintf(stderr, "advapi32_security: %d passed, %d failed\n", pass, fail);
    if (fail == 0) fprintf(stderr, "ALL PASS\n");
    return fail?1:0;
}
