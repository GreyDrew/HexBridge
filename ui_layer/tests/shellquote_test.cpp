#include "../src/ShellQuote.h"

#include <cstdio>
#include <string>

static int failures = 0;
static void check(const std::string &got, const std::string &want, const char *what) {
    if (got != want) {
        std::printf("FAIL %s: got [%s] want [%s]\n", what, got.c_str(), want.c_str());
        ++failures;
    }
}

int main() {
    using namespace hexbridge;
    check(quotePosix("a b"), "'a b'", "posix space");
    check(quotePosix("it's"), "'it'\\''s'", "posix quote");
    check(quotePosix(""), "''", "posix empty");
    check(quotePosix("$HOME `x`"), "'$HOME `x`'", "posix metachars stay literal");
    check(quoteWindows("C:\\a b\\c.bin"), "\"C:\\a b\\c.bin\"", "win plain");
    check(quoteWindows("C:\\dir\\"), "\"C:\\dir\\\\\"", "win trailing backslash");
    check(quoteWindows("a\"b"), "\"a\\\"b\"", "win quote");
    check(quoteWindows("a\\\"b"), "\"a\\\\\\\"b\"", "win backslash+quote");
    if (failures == 0) std::printf("shellquote: all ok\n");
    return failures == 0 ? 0 : 1;
}
