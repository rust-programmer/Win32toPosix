#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Minimal PE/COFF import-table reader used by the Win32toPosix loader.
// It understands just enough of the Windows image format to walk the
// import directory (PE32 and PE32+) and report the DLLs and entry points
// a program needs at runtime.
namespace w2x {

struct ImportedFunction {
    std::string name;      // empty for ordinal imports
    uint64_t ordinal = 0;  // valid when byOrdinal is true
    bool byOrdinal = false;
    bool optional = false; // manifest-only marker: warn instead of fail when missing
};

struct ImportedModule {
    std::string dllName;
    std::vector<ImportedFunction> functions;
};

struct PeImportInfo {
    bool isPe = false;
    bool isPe32Plus = false;
    bool isDll = false;          // Image has the DLL characteristic.
    bool isExecutable = false;   // Application image (not a DLL).
    uint64_t imageBase = 0;
    uint64_t entryPointRva = 0;
    bool hasExecutableEntrySection = false;
    std::string machine;              // informational, e.g. "x86-64"
    std::string subsystem;            // informational, e.g. "WINDOWS_GUI"
    std::vector<ImportedModule> modules;
    std::string error;                // non-empty when parsing failed
};

PeImportInfo parsePeImports(const std::vector<uint8_t>& data);

} // namespace w2x