#include "Common.h"
#include "MainWindow.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QFileOpenEvent>
#include <QIcon>

// The version comes from CMake (project VERSION); stringify it here.
#define HEXBRIDGE_STR_(x) #x
#define HEXBRIDGE_STR(x) HEXBRIDGE_STR_(x)
#ifndef HEXBRIDGE_VERSION
#define HEXBRIDGE_VERSION 0.0.0
#endif

namespace {

/// Receives "open this file" requests from the system (Finder, the Dock,
/// file associations on macOS) and forwards them to the window.
class HexApplication : public QApplication {
public:
    using QApplication::QApplication;

    void setWindow(MainWindow *window) {
        m_window = window;
        for (const QString &path : std::as_const(m_pending)) m_window->openPath(path);
        m_pending.clear();
    }

protected:
    bool event(QEvent *e) override {
        if (e->type() == QEvent::FileOpen) {
            const QString path = static_cast<QFileOpenEvent *>(e)->file();
            if (m_window) {
                m_window->openPath(path);
            } else {
                m_pending << path;
            }
            return true;
        }
        return QApplication::event(e);
    }

private:
    MainWindow *m_window = nullptr;
    QStringList m_pending;
};

} // namespace

int main(int argc, char *argv[]) {
    HexApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("HexBridge"));
    QApplication::setOrganizationName(QStringLiteral("HexBridge"));
    QApplication::setApplicationVersion(QString::fromLatin1(HEXBRIDGE_STR(HEXBRIDGE_VERSION)));
    QGuiApplication::setDesktopFileName(QStringLiteral("hexbridge"));
    applyTheme(savedTheme());

    QIcon appIcon;
    for (const int size : {16, 24, 32, 48, 64, 128, 256, 512}) {
        appIcon.addFile(QStringLiteral(":/icons/app-%1.png").arg(size));
    }
    QApplication::setWindowIcon(appIcon);

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Hex editor, binary analysis toolkit (Rust core, Qt6 UI)"));
    parser.addHelpOption();
    parser.addVersionOption();
    QCommandLineOption readOnly(QStringList{QStringLiteral("r"), QStringLiteral("read-only")},
                                QStringLiteral("Open the files read-only."));
    parser.addOption(readOnly);
    parser.addPositionalArgument(QStringLiteral("files"), QStringLiteral("Files to open."),
                                 QStringLiteral("[files...]"));
    parser.process(app);

    MainWindow window;
    window.show();
    for (const QString &file : parser.positionalArguments()) {
        window.openPath(file, parser.isSet(readOnly));
    }
    app.setWindow(&window);

    return app.exec();
}
