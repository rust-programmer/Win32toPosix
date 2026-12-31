#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Using 'int' for the flag is the "Old Faithful" way to prevent 
// C/C++ bool size conflicts.
int win32toposix_debug(const char* message);
int win32toposix_info(const char* message);
int win32toposix_warning(const char* message);
int win32toposix_error(const char* message, bool is_fatal);

#ifdef __cplusplus
}
#endif
