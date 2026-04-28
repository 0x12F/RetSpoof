#pragma once

/*
 * Implements x64 return address spoofing on Windows by routing a call through a small trampoline and a trusted-module gadget.
 * The trampoline replaces its visible return address with a `jmp rbx` gadget, then transfers control to the real target function.
 * When the target returns, execution lands on the gadget, which jumps into a fixup stub that restores state and returns to the original caller.
 */

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <type_traits>
#include <utility>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace retSpoof {

namespace detail {

inline const std::uint8_t* findPattern(const std::uint8_t* base,
                                       std::size_t         size,
                                       const std::uint8_t* pattern,
                                       std::size_t         patternLen) noexcept
{
    if (size < patternLen)
        return nullptr;

    const std::uint8_t* end = base + size - patternLen;
    for (const std::uint8_t* p = base; p <= end; ++p) {
        if (std::memcmp(p, pattern, patternLen) == 0)
            return p;
    }
    return nullptr;
}

inline void* findJmpRbxGadget(const wchar_t* moduleName)
{
    HMODULE hMod = GetModuleHandleW(moduleName);
    if (!hMod)
        throw std::runtime_error("retSpoof: module not found");

    auto* dosHdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(hMod);
    auto* ntHdr  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const std::uint8_t*>(hMod) + dosHdr->e_lfanew);

    const auto* base = reinterpret_cast<const std::uint8_t*>(hMod);
    std::size_t size = ntHdr->OptionalHeader.SizeOfImage;

    constexpr std::uint8_t kJmpRbx[] = { 0xFF, 0xE3 };
    const std::uint8_t* gadget = findPattern(base, size, kJmpRbx, sizeof(kJmpRbx));

    if (!gadget)
        throw std::runtime_error("retSpoof: jmp rbx gadget not found");

    return const_cast<std::uint8_t*>(gadget);
}

#pragma pack(push, 1)
struct FixupFrame {
    void* gadgetAddr;
    void* fixupPtr;
};
#pragma pack(pop)

extern "C" void* __fastcall trampolineStub(
    void* gadgetAddr,
    void* fixupFramePtr,
    void* targetFunc,
    ...);

} 

class SpoofContext {
public:
    explicit SpoofContext(const wchar_t* moduleName = L"ntdll.dll")
        : gadgetAddr_(detail::findJmpRbxGadget(moduleName))
    {}

    void* gadgetAddr() const noexcept { return gadgetAddr_; }

private:
    void* gadgetAddr_;
};

namespace detail {

alignas(16) inline constexpr std::uint8_t kTrampolineBytes[] = {
    0x53,                         // push rbx
    0x48, 0x8B, 0xDA,             // mov rbx, rdx
    0x4C, 0x8B, 0xC0,             // mov rax, r8
    0x48, 0x89, 0x4C, 0x24, 0x08, // mov [rsp+8], rcx
    0xFF, 0xE0,                   // jmp rax
    0x48, 0x8B, 0x5B, 0x08,       // mov rbx, [rbx+8]
    0xC3                          // ret
};

inline void* executableTrampoline() {
    static void* ptr = []() -> void* {
        void* mem = VirtualAlloc(nullptr, sizeof(kTrampolineBytes),
                                 MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem)
            throw std::runtime_error("retSpoof: VirtualAlloc failed");
        std::memcpy(mem, kTrampolineBytes, sizeof(kTrampolineBytes));
        DWORD old{};
        VirtualProtect(mem, sizeof(kTrampolineBytes), PAGE_EXECUTE_READ, &old);
        return mem;
    }();
    return ptr;
}

inline constexpr std::ptrdiff_t kFixupStubOffset = 14;

struct alignas(16) SpooferFrame {
    void* fixupStubAddr;
    void* savedRbx;
};

using TrampolineFn = void* (__fastcall*)(
    void*  gadgetAddr,
    void*  framePtr,
    void*  targetFunc,
    void*  arg0,
    void*  arg1,
    void*  arg2,
    void*  arg3,
    void*  arg4,
    void*  arg5,
    void*  arg6,
    void*  arg7
);

template<typename T>
void* toVoidPtr(T val) noexcept {
    static_assert(sizeof(T) <= sizeof(void*));
    void* out{};
    std::memcpy(&out, &val, sizeof(T));
    return out;
}

template<typename... Args>
struct ArgPack {
    void* v[8]{};

    explicit ArgPack(Args&&... args) {
        std::size_t i = 0;
        ([&]{ v[i++] = toVoidPtr(std::forward<Args>(args)); }(), ...);
    }
};

}

template<typename Ret, typename... Args>
Ret invoke(const SpoofContext& ctx,
           void*               spoofTarget,
           void*               realFunc,
           Args&&...           args)
{
    static_assert(sizeof...(Args) <= 8,
        "retSpoof::invoke supports at most 8 arguments");

    detail::SpooferFrame frame{};
    frame.fixupStubAddr = static_cast<std::uint8_t*>(detail::executableTrampoline())
                          + detail::kFixupStubOffset;
    frame.savedRbx      = nullptr;

    detail::ArgPack<Args...> pack(std::forward<Args>(args)...);

    auto* trampFn = reinterpret_cast<detail::TrampolineFn>(
        detail::executableTrampoline());

    void* rawResult = trampFn(
        ctx.gadgetAddr(),
        &frame,
        realFunc,
        pack.v[0],
        pack.v[1],
        pack.v[2],
        pack.v[3],
        pack.v[4],
        pack.v[5],
        pack.v[6],
        pack.v[7]
    );

    if constexpr (std::is_void_v<Ret>) {
        (void)rawResult;
    } else {
        Ret result{};
        std::memcpy(&result, &rawResult, sizeof(Ret));
        return result;
    }
}

}
