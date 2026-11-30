#pragma once

// Small, shared wrapper for the tested IntelPRO METHOD_BUFFERED query/set IOCTLs.
// The PoCs intentionally do not install a driver or change system configuration.
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace intelpro {

constexpr DWORD kQuery = 0x00172800;
constexpr DWORD kSet = 0x00172804;
constexpr DWORD kRssOid = 0x00010204;

template <typename T>
T read(const std::vector<BYTE>& v, size_t at) {
    if (at > v.size() || sizeof(T) > v.size() - at)
        throw std::out_of_range("field outside buffer");
    T result{};
    std::memcpy(&result, v.data() + at, sizeof(T));
    return result;
}

template <typename T>
void write(std::vector<BYTE>& v, size_t at, T value) {
    if (at > v.size() || sizeof(T) > v.size() - at)
        throw std::out_of_range("field outside buffer");
    std::memcpy(v.data() + at, &value, sizeof(T));
}

struct Result {
    bool ok = false;
    DWORD error = 0;
    DWORD bytes = 0;
    DWORD status = 0xffffffff;
    DWORD length = 0;
    std::vector<BYTE> output;
};

inline Result invoke(HANDLE device, DWORD ioctl, const std::vector<BYTE>& input,
                     DWORD output_capacity = 4096) {
    Result r;
    r.output.resize(output_capacity);
    SetLastError(ERROR_SUCCESS);
    r.ok = DeviceIoControl(device, ioctl, const_cast<BYTE*>(input.data()),
                           static_cast<DWORD>(input.size()), r.output.data(),
                           output_capacity, &r.bytes, nullptr) != FALSE;
    r.error = GetLastError();
    if (r.bytes >= 8) r.status = read<DWORD>(r.output, 4);
    if (r.bytes >= 12) r.length = read<DWORD>(r.output, 8);
    return r;
}

inline Result query(HANDLE device, DWORD oid, DWORD output_capacity = 4096) {
    std::vector<BYTE> input(4);
    write<DWORD>(input, 0, oid);
    return invoke(device, kQuery, input, output_capacity);
}

inline Result set(HANDLE device, DWORD oid, const std::vector<BYTE>& payload,
                  DWORD declared_length = 0xffffffff,
                  DWORD output_capacity = 4096) {
    if (declared_length == 0xffffffff)
        declared_length = static_cast<DWORD>(payload.size());
    std::vector<BYTE> input(12 + payload.size());
    write<DWORD>(input, 0, oid);
    write<DWORD>(input, 8, declared_length);
    if (!payload.empty())
        std::memcpy(input.data() + 12, payload.data(), payload.size());
    return invoke(device, kSet, input, output_capacity);
}

inline void print_result(const char* label, const Result& r) {
    std::printf("%s|ok=%u|win32=%lu|bytes=%lu|ndis=0x%08lx|length=%lu\n",
                label, r.ok, r.error, r.bytes, r.status, r.length);
    std::fflush(stdout);
}

inline void print_hex(const char* label, const BYTE* p, size_t n) {
    std::printf("%s|", label);
    for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]);
    std::printf("\n");
}

// Reproductions were established from non-admin Medium integrity. Enforce that
// context rather than silently running a different experiment as Administrator.
inline bool require_medium() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD needed = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
    std::vector<BYTE> storage(needed);
    bool valid = needed != 0 &&
        GetTokenInformation(token, TokenIntegrityLevel, storage.data(), needed,
                            &needed) != FALSE;
    DWORD rid = 0;
    if (valid) {
        const auto* label =
            reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(storage.data());
        const BYTE count = *GetSidSubAuthorityCount(label->Label.Sid);
        valid = count != 0;
        if (valid) rid = *GetSidSubAuthority(label->Label.Sid, count - 1);
    }
    TOKEN_ELEVATION elevation{};
    valid = valid && GetTokenInformation(token, TokenElevation, &elevation,
                                         sizeof(elevation), &needed) != FALSE;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID administrators = nullptr;
    BOOL admin = FALSE;
    valid = valid && AllocateAndInitializeSid(
                         &nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                         DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                         &administrators) != FALSE;
    if (administrators) {
        valid = valid && CheckTokenMembership(nullptr, administrators,
                                              &admin) != FALSE;
        FreeSid(administrators);
    }
    CloseHandle(token);
    std::printf("IDENTITY|pid=%lu|integrity=0x%lx|elevated=%u|admin=%u\n",
                GetCurrentProcessId(), rid, elevation.TokenIsElevated, admin);
    return valid && rid == SECURITY_MANDATORY_MEDIUM_RID &&
           elevation.TokenIsElevated == 0 && admin == FALSE;
}

inline HANDLE open_device(const wchar_t* device_path) {
    HANDLE h = CreateFileW(device_path, 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    std::printf("OPEN|ok=%u|win32=%lu\n", h != INVALID_HANDLE_VALUE,
                GetLastError());
    return h;
}

inline std::vector<BYTE> rss_baseline(HANDLE device) {
    const Result q = query(device, kRssOid);
    print_result("RSS_QUERY", q);
    if (!q.ok || q.status != 0 || q.bytes < 12 || q.length < 0x28 ||
        q.length > q.bytes - 12)
        throw std::runtime_error("unexpected RSS query response");
    std::vector<BYTE> payload(q.output.begin() + 12,
                              q.output.begin() + 12 + q.length);
    const WORD table_size = read<WORD>(payload, 0x0c);
    const DWORD table_offset = read<DWORD>(payload, 0x10);
    const WORD key_size = read<WORD>(payload, 0x14);
    const DWORD key_offset = read<DWORD>(payload, 0x18);
    if (table_size == 0 || table_offset > payload.size() ||
        table_size > payload.size() - table_offset || key_size != 40 ||
        key_offset > payload.size() || key_size > payload.size() - key_offset)
        throw std::runtime_error("unexpected RSS field layout");
    return payload;
}

inline bool restore_rss(HANDLE device, const std::vector<BYTE>& baseline) {
    const Result r = set(device, kRssOid, baseline);
    print_result("RSS_RESTORE", r);
    return r.ok && r.status == 0;
}

}  // namespace intelpro
