#include "Terminal.h"

#include "ShellQuote.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QStringConverter>
#include <QStringList>
#include <QTextStream>

namespace Terminal {

namespace {

struct Launch {
    QString program;
    QStringList args;
};

QString find(const QString &name) {
    return QStandardPaths::findExecutable(name);
}

#if defined(Q_OS_WIN)
// Windows Terminal when installed, otherwise a classic console window.
Launch pickTerminal(const QString &dir) {
    const QString native = QDir::toNativeSeparators(dir);
    const QString wt = find(QStringLiteral("wt.exe"));
    if (!wt.isEmpty()) {
        // A trailing backslash can swallow the closing quote on a command line,
        // so end the path with "." (same folder).
        const QString safe = native.endsWith(QLatin1Char('\\')) ? native + QLatin1Char('.') : native;
        return {wt, {QStringLiteral("-d"), safe}};
    }
    // `start "" cmd /k` opens a new console window; the working directory is
    // set on the process itself.
    return {QStringLiteral("cmd.exe"),
            {QStringLiteral("/c"), QStringLiteral("start"), QString(), QStringLiteral("cmd.exe"),
             QStringLiteral("/k")}};
}
#elif defined(Q_OS_MACOS)
Launch pickTerminal(const QString &dir) {
    return {QStringLiteral("open"), {QStringLiteral("-a"), QStringLiteral("Terminal"), dir}};
}
#else
// Linux and other Unix desktops. Only terminals whose directory flag was
// checked against their documentation get one; for the rest the process
// working directory is set, which terminals use for the new shell.
Launch pickTerminal(const QString &dir) {
    const QString envTerminal = qEnvironmentVariable("TERMINAL").trimmed();
    if (!envTerminal.isEmpty() && !envTerminal.contains(QLatin1Char(' '))) {
        const QString path = find(envTerminal);
        if (!path.isEmpty()) return {path, {}};
    }

    struct Candidate {
        const char *exe;
        QStringList (*args)(const QString &);
    };
    static const Candidate candidates[] = {
        {"x-terminal-emulator", [](const QString &) { return QStringList(); }},
        {"gnome-terminal", [](const QString &) { return QStringList(); }},
        {"konsole", [](const QString &d) { return QStringList{QStringLiteral("--workdir"), d}; }},
        {"xfce4-terminal",
         [](const QString &d) { return QStringList{QStringLiteral("--working-directory=") + d}; }},
        {"kitty", [](const QString &) { return QStringList(); }},
        {"alacritty", [](const QString &) { return QStringList(); }},
        {"wezterm",
         [](const QString &d) {
             return QStringList{QStringLiteral("start"), QStringLiteral("--cwd"), d};
         }},
        {"foot", [](const QString &) { return QStringList(); }},
        {"tilix", [](const QString &) { return QStringList(); }},
        {"mate-terminal", [](const QString &) { return QStringList(); }},
        {"lxterminal", [](const QString &) { return QStringList(); }},
        {"xterm", [](const QString &) { return QStringList(); }},
    };
    for (const Candidate &c : candidates) {
        const QString path = find(QString::fromLatin1(c.exe));
        if (!path.isEmpty()) return {path, c.args(dir)};
    }
    return {};
}
#endif

} // namespace

QString hxbDirectory() {
#if defined(Q_OS_WIN)
    const QString name = QStringLiteral("hxb-cli.exe");
#else
    const QString name = QStringLiteral("hxb-cli");
#endif
    const QString dir = QCoreApplication::applicationDirPath();
    return QFileInfo::exists(QDir(dir).filePath(name)) ? dir : QString();
}

QString hxbCommand() {
    const QString dir = hxbDirectory();
    if (dir.isEmpty()) return QStringLiteral("hxb-cli");
#if defined(Q_OS_WIN)
    return QDir::toNativeSeparators(QDir(dir).filePath(QStringLiteral("hxb-cli.exe")));
#else
    return QDir(dir).filePath(QStringLiteral("hxb-cli"));
#endif
}

#if defined(Q_OS_WIN)
namespace {
bool openWindowsConsole(const QString &dir, const QString &file, const QString &command,
                        QString *error) {
    auto cmdEscape = [](QString text) {
        text.replace(QLatin1Char('%'), QStringLiteral("%%"));
        return text;
    };
    const QString hxbDir = QDir::toNativeSeparators(hxbDirectory().isEmpty() ? dir : hxbDirectory());
    const QString scriptPath =
        QDir::toNativeSeparators(QDir::temp().filePath(QStringLiteral("hexbridge-terminal.cmd")));

    QFile script(scriptPath);
    if (!script.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        if (error) *error = QStringLiteral("Could not write %1").arg(scriptPath);
        return false;
    }
    QTextStream out(&script);
    out.setEncoding(QStringConverter::Utf8);
    out << "@echo off\r\nchcp 65001 >nul\r\ntitle HexBridge command line\r\n";
    out << "set \"PATH=" << cmdEscape(hxbDir) << ";%PATH%\"\r\n";
    if (!file.isEmpty()) {
        out << "set \"HEXBRIDGE_FILE=" << cmdEscape(QDir::toNativeSeparators(file)) << "\"\r\n";
    }
    out << "cd /d \"" << cmdEscape(QDir::toNativeSeparators(dir)) << "\"\r\n";
    out << "echo HexBridge command line. hxb-cli is on PATH; try: hxb-cli help\r\n";
    if (!file.isEmpty()) out << "echo The open file is in %%HEXBRIDGE_FILE%%\r\n";
    out << "echo.\r\n";
    if (!command.isEmpty()) out << command << "\r\necho.\r\n";
    out << "cmd /k\r\n";
    out.flush();
    script.close();

    QProcess process;
    process.setProgram(QStringLiteral("cmd.exe"));
    process.setNativeArguments(
        QStringLiteral("/c start \"HexBridge\" /D \"%1\" \"%2\"").arg(QDir::toNativeSeparators(dir), scriptPath));
    process.setWorkingDirectory(dir);
    if (!process.startDetached()) {
        if (error) *error = QStringLiteral("Could not start cmd.exe: %1").arg(process.errorString());
        return false;
    }
    return true;
}
} // namespace
#endif

bool open(const QString &workingDir, const QString &file, QString *error,
          const QString &initialCommand) {
    const QString dir = QDir(workingDir).exists() ? workingDir : QDir::homePath();
#if defined(Q_OS_WIN)
    return openWindowsConsole(dir, file, initialCommand, error);
#else
    Q_UNUSED(initialCommand)
    const Launch launch = pickTerminal(dir);
    if (launch.program.isEmpty()) {
        if (error)
            *error = QStringLiteral("No terminal program was found. Use \"Copy hxb-cli Command\" and "
                                    "paste it into your own terminal.");
        return false;
    }

    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    const QString hxbDir = hxbDirectory();
    if (!hxbDir.isEmpty()) {
        const QString sep = QString(QDir::listSeparator());
        const QString current = env.value(QStringLiteral("PATH"));
        env.insert(QStringLiteral("PATH"),
                   QDir::toNativeSeparators(hxbDir) + (current.isEmpty() ? QString() : sep + current));
    }
    if (!file.isEmpty()) env.insert(QStringLiteral("HEXBRIDGE_FILE"), QDir::toNativeSeparators(file));

    QProcess process;
    process.setProgram(launch.program);
    process.setArguments(launch.args);
    process.setWorkingDirectory(dir);
    process.setProcessEnvironment(env);
    if (!process.startDetached()) {
        if (error)
            *error = QStringLiteral("Could not start %1: %2")
                         .arg(QDir::toNativeSeparators(launch.program), process.errorString());
        return false;
    }
    return true;
#endif
}

QString dumpCommandFor(const QString &file) {
    const std::string cmd = hexbridge::quoteForPlatform(hxbCommand().toStdString());
    const std::string arg = hexbridge::quoteForPlatform(QDir::toNativeSeparators(file).toStdString());
    return QString::fromStdString(cmd + " dump " + arg);
}

} // namespace Terminal
