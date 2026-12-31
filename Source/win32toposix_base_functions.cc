#include <iostream>
#include <string>
#include <cstdlib>
#include <unistd.h>
#include "win32toposix_base_functions.hh"

namespace {
// Returns true when the given stream is attached to a terminal, so we can
// safely emit ANSI colour codes.
bool isTty(FILE* stream) {
    return isatty(fileno(stream)) != 0;
}

const char* colorFor(FILE* stream, const char* code) {
    return isTty(stream) ? code : "";
}

const char* resetFor(FILE* stream) {
    return isTty(stream) ? "\033[0m" : "";
}
} // namespace

extern "C" {

int win32toposix_debug(const char* message) {
    const char* msg = message ? message : "(null)";
    std::cout << colorFor(stdout, "\033[36m") << "[win32toposix] "
              << colorFor(stdout, "\033[1m") << "debug" << resetFor(stdout)
              << colorFor(stdout, "\033[36m") << ": " << msg << resetFor(stdout)
              << std::endl;
    return 0;
}

int win32toposix_info(const char* message) {
    const char* msg = message ? message : "(null)";
    std::cout << colorFor(stdout, "\033[32m") << "[win32toposix] "
              << colorFor(stdout, "\033[1m") << "info" << resetFor(stdout)
              << colorFor(stdout, "\033[32m") << ": " << msg << resetFor(stdout)
              << std::endl;
    return 0;
}

int win32toposix_warning(const char* message) {
    const char* msg = message ? message : "(null)";
    std::cerr << colorFor(stderr, "\033[33m") << "[win32toposix] "
              << colorFor(stderr, "\033[1m") << "warning" << resetFor(stderr)
              << colorFor(stderr, "\033[33m") << ": " << msg << resetFor(stderr)
              << std::endl;
    return 0;
}

int win32toposix_error(const char* message, bool is_fatal) {
    const char* msg = message ? message : "(null)";
    std::cerr << colorFor(stderr, "\033[31m") << "[win32toposix] "
              << colorFor(stderr, "\033[1m") << "error" << resetFor(stderr)
              << colorFor(stderr, "\033[31m") << ": " << msg << resetFor(stderr)
              << std::endl;
    if (is_fatal) {
        std::cerr << colorFor(stderr, "\033[31m")
                  << "[win32toposix] fatal error, aborting..." << resetFor(stderr)
                  << std::endl;
        std::abort();
    }
    std::exit(1);
    return 1;
}

} // extern "C"
