#include "include/retSpoof.hpp"

#include <cstdio>
#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static void* getExport(const wchar_t* module, const char* symbol)
{
    HMODULE hMod = GetModuleHandleW(module);
    if (!hMod) return nullptr;
    return reinterpret_cast<void*>(GetProcAddress(hMod, symbol));
}

static void demoVirtualAlloc(const retSpoof::SpoofContext& ctx)
{
    std::puts("[*] demo: VirtualAlloc with spoofed return address");

    void* spoofedCaller = getExport(L"ntdll.dll", "RtlUserThreadStart");
    void* targetFunc    = getExport(L"kernelbase.dll", "VirtualAlloc");

    if (!spoofedCaller || !targetFunc) {
        std::puts("[-] failed to resolve exports");
        return;
    }

    void* mem = retSpoof::invoke<void*>(
        ctx,
        spoofedCaller,
        targetFunc,
        static_cast<void*>(nullptr),
        static_cast<void*>(reinterpret_cast<void*>(static_cast<SIZE_T>(0x1000))),
        static_cast<void*>(reinterpret_cast<void*>(static_cast<DWORD>(MEM_COMMIT | MEM_RESERVE))),
        static_cast<void*>(reinterpret_cast<void*>(static_cast<DWORD>(PAGE_READWRITE)))
    );

    if (mem) {
        std::printf("[+] VirtualAlloc returned %p\n", mem);
        VirtualFree(mem, 0, MEM_RELEASE);
        std::puts("[+] VirtualFree ok");
    } else {
        std::printf("[-] VirtualAlloc failed (error %lu)\n", GetLastError());
    }
}

static void demoMessageBox(const retSpoof::SpoofContext& ctx)
{
    std::puts("[*] demo: MessageBoxA with spoofed return address");

    void* spoofedCaller = getExport(L"ntdll.dll", "RtlUserThreadStart");
    void* targetFunc    = getExport(L"user32.dll", "MessageBoxA");

    if (!spoofedCaller || !targetFunc) {
        std::puts("[-] failed to resolve exports");
        return;
    }

    int result = retSpoof::invoke<int>(
        ctx,
        spoofedCaller,
        targetFunc,
        static_cast<void*>(nullptr),
        const_cast<void*>(static_cast<const void*>("Hello from retSpoof")),
        const_cast<void*>(static_cast<const void*>("retSpoof demo")),
        reinterpret_cast<void*>(static_cast<UINT>(MB_OK | MB_ICONINFORMATION))
    );

    std::printf("[+] MessageBoxA returned %d\n", result);
}

int main()
{
    std::puts("=== x64 Return Address Spoofer ===");

    try {
        LoadLibraryW(L"user32.dll");

        retSpoof::SpoofContext ctx(L"ntdll.dll");
        std::printf("[+] gadget: %p\n", ctx.gadgetAddr());

        demoVirtualAlloc(ctx);
        demoMessageBox(ctx);
    }
    catch (const std::exception& ex) {
        std::fprintf(stderr, "[-] exception: %s\n", ex.what());
        return 1;
    }

    std::puts("[+] done");
    return 0;
}
