#pragma once

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>

// NtRaiseHardError is Windows' road to a blue screen. Here it triggers a
// Linux kernel panic. Warn when an app imports or looks up the function; the
// three confirmations are asked when the function is actually called.
inline void w2xWarnNtRaiseHardErrorImport() {
    static bool warned = false;
    if (warned) return;
    warned = true;
    std::fprintf(stderr,
        "\n[win32toposix] DANGER: this application uses NtRaiseHardError.\n"
        "[win32toposix] On Windows this function stops the whole system (blue screen).\n"
        "[win32toposix] On Linux it triggers a kernel panic (the Linux blue screen).\n"
        "[win32toposix] You must confirm three warnings when the function is called.\n");
    std::fflush(stderr);
}

inline bool w2xAllowNtRaiseHardError() {
    static int decision = 0; // 0 = not asked, 1 = allowed, -1 = blocked
    if (decision != 0) return decision > 0;

    std::fprintf(stderr,
        "\n[win32toposix] DANGER: NtRaiseHardError is being called.\n"
        "[win32toposix] On Windows this function stops the whole system (blue screen).\n"
        "[win32toposix] On Linux it triggers a kernel panic (the Linux blue screen).\n"
        "[win32toposix] If you refuse, the function is blocked and the app continues.\n");

    FILE* tty = std::fopen("/dev/tty", "r");
    FILE* in = tty ? tty : stdin;
    for (int warning = 1; warning <= 3; ++warning) {
        auto ask = [&](const char* expectedPhrase, const char* promptText) -> bool {
            std::fprintf(stderr,
                "[win32toposix] Warning %d of 3: %s\n"
                "[win32toposix] Type '%s' to confirm: ",
                warning, promptText, expectedPhrase);
            std::fflush(stderr);

            char line[256] = {0};
            if (!std::fgets(line, sizeof(line), in)) {
                std::fprintf(stderr, "\n[win32toposix] No confirmation received. Blocking NtRaiseHardError.\n");
                return false;
            }
            char* start = line;
            while (*start && std::isspace(static_cast<unsigned char>(*start))) ++start;
            size_t len = std::strlen(start);
            while (len > 0 && std::isspace(static_cast<unsigned char>(start[len - 1]))) start[--len] = 0;
            for (size_t i = 0; i < len; ++i)
                start[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(start[i])));
            return std::strcmp(start, expectedPhrase) == 0;
        };

        bool ok = false;
        if (warning < 3) {
            ok = ask("yes", "allow NtRaiseHardError to panic this computer?");
        } else {
            ok = ask("i understand this will panic my computer",
                     "FINAL WARNING: type the full sentence to allow the kernel panic.");
        }
        if (!ok) {
            std::fprintf(stderr,
                "[win32toposix] Confirmation %d of 3 declined or wrong. Blocking NtRaiseHardError.\n", warning);
            if (tty) std::fclose(tty);
            decision = -1;
            return false;
        }
    }
    if (tty) std::fclose(tty);
    std::fprintf(stderr, "[win32toposix] All 3 confirmations accepted. NtRaiseHardError is enabled.\n");
    decision = 1;
    return true;
}

// Safe replacement when the user declines: returns STATUS_NOT_IMPLEMENTED.
inline int32_t w2xNtRaiseHardErrorBlocked(int32_t, uint32_t, uint32_t, uintptr_t*,
                                          uint32_t, uint32_t*) {
    std::fprintf(stderr,
        "[win32toposix] NtRaiseHardError was blocked by the user; returning STATUS_NOT_IMPLEMENTED.\n");
    std::fflush(stderr);
    return static_cast<int32_t>(0xC0000002u);
}
