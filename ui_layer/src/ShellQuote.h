#pragma once

// Quoting helpers for the "Copy hxb-cli Command" action. Standard library only,
// so they can be unit-tested without Qt (see tests/shellquote_test.cpp).

#include <cstddef>
#include <string>

namespace hexbridge {

// POSIX shells (sh, bash, zsh, fish): wrap in single quotes; a literal single
// quote becomes '\'' (close, escaped quote, reopen).
inline std::string quotePosix(const std::string &s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += '\'';
    return out;
}

// Windows (cmd.exe / CommandLineToArgvW rules): wrap in double quotes,
// double the backslashes that precede a quote or the closing quote, and
// escape embedded quotes with a backslash.
inline std::string quoteWindows(const std::string &s) {
    std::string out = "\"";
    std::size_t backslashes = 0;
    for (const char c : s) {
        if (c == '\\') {
            ++backslashes;
            continue;
        }
        if (c == '"') {
            out.append(backslashes * 2 + 1, '\\');
            out += '"';
        } else {
            out.append(backslashes, '\\');
            out += c;
        }
        backslashes = 0;
    }
    out.append(backslashes * 2, '\\'); // before the closing quote
    out += '"';
    return out;
}

inline std::string quoteForPlatform(const std::string &s) {
#ifdef _WIN32
    return quoteWindows(s);
#else
    return quotePosix(s);
#endif
}

} // namespace hexbridge
