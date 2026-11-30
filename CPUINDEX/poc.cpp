// CPUINDEX: an invalid PROCESSOR_NUMBER returns index 0xFFFFFFFF, which the
// Intel driver uses without checking before a fixed 0x80 byte store.
#include "../common/intelpro.hpp"

#include <cwchar>

int wmain(int argc, wchar_t** argv) {
    const bool control = argc == 3 && std::wcscmp(argv[1], L"--control") == 0;
    const bool trigger = argc == 3 && std::wcscmp(argv[1], L"--trigger") == 0;
    if (!control && !trigger) {
        std::puts("usage: cpuindex.exe --control|--trigger <device-path>");
        return 2;
    }
    if (!intelpro::require_medium()) return 3;
    HANDLE device = intelpro::open_device(argv[2]);
    if (device == INVALID_HANDLE_VALUE) return 4;

    int result = 5;
    try {
        const auto baseline = intelpro::rss_baseline(device);
        constexpr WORD table_size = 0x0200;
        constexpr DWORD table_offset = 0x28;
        constexpr DWORD key_offset = table_offset + table_size;
        std::vector<BYTE> p(key_offset + 40);
        std::memcpy(p.data(), baseline.data(), 0x28);
        intelpro::write<WORD>(p, 4, 0x000b);
        intelpro::write<WORD>(p, 0x0c, table_size);
        intelpro::write<DWORD>(p, 0x10, table_offset);
        intelpro::write<WORD>(p, 0x14, 40);
        intelpro::write<DWORD>(p, 0x18, key_offset);
        const DWORD old_key = intelpro::read<DWORD>(baseline, 0x18);
        std::memcpy(p.data() + key_offset, baseline.data() + old_key, 40);
        // Valid control is four zero bytes. Trigger is {Group=0xFFFF,
        // Number=0xFF, Reserved=0} in the first PROCESSOR_NUMBER entry.
        intelpro::write<DWORD>(p, table_offset,
                               trigger ? 0x00ffffffu : 0u);
        std::printf("CASE|%s|table_size=0x0200|first_entry=0x%08lx\n",
                    control ? "control" : "trigger",
                    intelpro::read<DWORD>(p, table_offset));
        std::fflush(stdout);
        const auto r = intelpro::set(device, intelpro::kRssOid, p);
        intelpro::print_result("SET_RETURN", r);
        const bool restored = intelpro::restore_rss(device, baseline);
        result = control ? ((r.ok && r.status == 0 && restored) ? 0 : 6) : 7;
    } catch (const std::exception& e) {
        std::printf("ERROR|%s\n", e.what());
    }
    CloseHandle(device);
    return result;
}
