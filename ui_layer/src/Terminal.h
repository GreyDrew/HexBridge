#pragma once

#include <QString>

namespace Terminal {

// Folder that contains the bundled `hxb-cli` command next to the GUI executable,
// or an empty string if it is not there (e.g. a dev build before `hxb-cli` was built).
QString hxbDirectory();

// Full path of `hxb-cli`, or just "hxb-cli" when it was not found next to the app.
QString hxbCommand();

// Opens the platform's terminal in `workingDir`, with the hxb-cli folder added to
// PATH for that terminal (when it is started directly) and HEXBRIDGE_FILE set
// to `file`. On failure returns false and fills `error`.
///
/// On Windows a small launcher script is used, so PATH, the working folder and
/// the optional `initialCommand` (for example `hxb-cli info "%HEXBRIDGE_FILE%"`)
/// apply even when a Windows Terminal instance is already running.
bool open(const QString &workingDir, const QString &file, QString *error,
          const QString &initialCommand = QString());

// A ready-to-paste `hxb-cli dump <file>` line, quoted for this platform's shell.
QString dumpCommandFor(const QString &file);

} // namespace Terminal
