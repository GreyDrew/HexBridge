//! Help text.

pub const OVERVIEW: &str = "\
hxb-cli - the HexBridge command line: a hex dump tool that also searches,
patches, compares and inspects binary files.

USAGE
    hxb-cli <command> [options] [args]
    hxb-cli FILE             same as 'hxb-cli dump FILE'

COMMANDS
    dump     hex dump with offsets and ASCII
             hxb-cli dump [FILE] [-c COLS] [-g GROUP] [-s START] [-l LEN]
    plain    continuous plain hex
             hxb-cli plain [FILE] [-c N] [-s N] [-l N] [-u]
    unhex    turn a dump or plain hex back into bytes
             hxb-cli unhex [INPUT] [-o OUT] [-p]
    find     search for hex, text or UTF-16 text
             hxb-cli find FILE PATTERN [-x|-t|-u] [-a] [-n] [-C N] [-s N]
    patch    overwrite bytes at an offset
             hxb-cli patch FILE OFFSET BYTES [-x|-t|-u] [-o OUT] [-b] [-n]
    info     size, format, entropy and byte statistics
             hxb-cli info FILE [--no-stats]
    strings  extract ASCII and UTF-16 strings
             hxb-cli strings FILE [-n MIN] [-e ascii|utf16|all] [--plain]
    diff     compare two files
             hxb-cli diff A B [-n MAX] [-q]
    hash     CRC-32, MD5, SHA-1, SHA-256, SHA-512
             hxb-cli hash FILE [-s START] [-l LEN]
    carve    find and extract embedded files
             hxb-cli carve FILE [-o DIR]
    help     details for one command
             hxb-cli help <command>

GLOBAL
    -h, --help       show help
    -V, --version    show version

Numbers: decimal, 0x hex, or with k/m/g/t suffix (powers of 1024).
Exit codes: 0 ok / found / identical, 1 not found / differs, 2 error.
";

pub fn for_command(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "dump" => {
            "\
hxb-cli dump [FILE|-] [options]

    -c, --cols N       bytes per row, 1..64 (default 16)
    -g, --group N      bytes per group (default 1)
    -s, --start N      first byte to show
    -l, --length N     number of bytes to show
        --color WHEN   auto | always | never
        --no-ascii     hide the ASCII column
    -u, --upper        uppercase hex
    -v, --verbose      do not squeeze repeated rows into '*'

Example: hxb-cli dump firmware.bin -s 0x100 -l 64 -c 8
"
        }
        "plain" => {
            "\
hxb-cli plain [FILE|-] [-c N] [-s N] [-l N] [-u]

Continuous hex, wrapped every N bytes (default 30).
Example: hxb-cli plain key.bin -l 16
"
        }
        "unhex" => {
            "\
hxb-cli unhex [INPUT|-] [-o OUT] [-p]

Reverses 'dump' (offsets must be contiguous; '*' rows are expanded) or,
with -p/--plain, plain hex. Binary output to a terminal needs -o.
Example: hxb-cli dump a.bin | hxb-cli unhex -o b.bin
"
        }
        "find" => {
            "\
hxb-cli find FILE PATTERN [options]

    -x, --hex       PATTERN is hex bytes, e.g. \"7f 45 4c 46\"
    -t, --text      PATTERN is text (default)
    -u, --utf16     PATTERN is text, searched as UTF-16LE
    -a, --all       list every match (overlaps included)
    -n, --count     print only the number of matches
    -C, --context N show N bytes around each match
    -s, --start N   begin at offset N

Exit: 0 found, 1 not found, 2 error.
Example: hxb-cli find app.exe -u Password -a
"
        }
        "patch" => {
            "\
hxb-cli patch FILE OFFSET BYTES [options]

    -x, --hex       BYTES are hex (default)
    -t, --text      BYTES are text
    -u, --utf16     BYTES are text as UTF-16LE
    -o, --output F  write a patched copy, leave FILE untouched
    -b, --backup    save FILE.bak first (refuses to overwrite one)
    -n, --dry-run   show the change, write nothing

Patching overwrites; it never changes the file size. The result is
read back and verified.
Example: hxb-cli patch game.bin 0x1f40 \"90 90\" --backup
"
        }
        "info" => {
            "\
hxb-cli info FILE [--no-stats]

Size, detected format with header fields, then entropy, zero and
printable-ASCII share and the most common bytes. High/low entropy hints
are heuristics, not proof.
"
        }
        "strings" => {
            "\
hxb-cli strings FILE [-n MIN] [-e ascii|utf16|all] [--plain]

    -n, --min N        minimum length (default 4)
    -e, --encoding E   ascii, utf16 or all (default)
        --plain        print only the strings

Exit: 0 found something, 1 nothing.
"
        }
        "hash" => {
            "\
hxb-cli hash FILE [-s START] [-l LENGTH]

Prints CRC-32, MD5, SHA-1, SHA-256 and SHA-512 in one pass.
Example: hxb-cli hash disk.img -s 0x1000 -l 4k
"
        }
        "carve" => {
            "\
hxb-cli carve FILE [-o DIR]

Lists files found by signature (PNG, JPEG, GIF, BMP, ZIP, PDF, SQLite, WAV,
AVI, WebP) with offset and size; with -o each one is written to DIR.
Exit: 0 found something, 1 nothing.
"
        }
        "diff" => {
            "\
hxb-cli diff A B [-n MAX] [-q]

    -n, --max N   differing ranges to list (default 32)
    -q, --quiet   no output, exit status only

Exit: 0 identical, 1 different, 2 error.
"
        }
        _ => return None,
    })
}
