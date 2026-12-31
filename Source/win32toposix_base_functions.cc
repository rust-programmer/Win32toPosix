#include <iostream>
#include <string>
#include <cstdlib>
#include "win32toposix_base_functions.hh"

// We use the block here to FORCIBLY tell the compiler 
// these are C-compatible exports.
extern "C" {

int win32toposix_debug(const char* message) {
    std::cout << "[WIN32TOPOSIX] [DEBUG] " << message << std::endl;
    return 0;
}

int win32toposix_info(const char* message) {
    std::cout << "[WIN32TOPOSIX] [INFO] " << message << std::endl;
    return 0;
}

int win32toposix_warning(const char* message) {
    std::cerr << "[WIN32TOPOSIX] [WARNING] " << message << std::endl;
    return 0;
}

int win32toposix_error(const char* message, bool is_fatal) {
    std::cerr << "[WIN32TOPOSIX] [ERROR] " << message << std::endl;
    if (is_fatal) {
        std::cerr << "[WIN32TOPOSIX] [ERROR] Fatal, aborting..." << std::endl;
        abort();
    }
    exit(1);
}

} // extern "C"
