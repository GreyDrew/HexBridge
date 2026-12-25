#pragma once

#include <QByteArray>
#include <QColor>
#include <QObject>
#include <QPalette>
#include <QString>
#include <QWidget>

/// "0x1A2B" - note the lower-case "x" (never upper-case the whole string).
inline QString formatOffset(quint64 value) {
    return QStringLiteral("0x") + QString::number(value, 16).toUpper();
}

/// "1.5 MiB" style size for the status bar.
inline QString formatSize(quint64 bytes) {
    if (bytes < 1024) {
        return QStringLiteral("%1 bytes").arg(bytes);
    }
    static const char *const units[] = {"KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    int unit = -1;
    while (value >= 1024.0 && unit < 3) {
        value /= 1024.0;
        ++unit;
    }
    return QStringLiteral("%1 %2").arg(value, 0, 'f', 1).arg(QLatin1String(units[unit]));
}

/// Colour of bytes that were edited but not saved yet, picked from the active
/// palette so it stays readable on light and dark themes.
inline QColor editedColor(const QPalette &palette) {
    const bool dark = palette.base().color().lightness() < 128;
    return dark ? QColor(255, 130, 130) : QColor(192, 28, 28);
}

/// Parse "7F 45 ??, A?" style hex. With `allowWildcards`, `?` stands for a
/// nibble and `mask` receives one byte per pattern byte (0xFF exact, 0x00 any,
/// 0xF0 / 0x0F for half wildcards); otherwise `mask` is left empty.
bool parseHexPattern(const QString &text, bool allowWildcards, QByteArray *bytes,
                     QByteArray *mask, QString *error);

/// Parse "1F40", "0x1F40" or "#8000" (decimal). Relative forms "+N" / "-N"
/// move from `cursor`.
bool parseOffsetText(QString text, quint64 cursor, quint64 *target);

/// The host platform, for the small behaviours that differ between systems.
enum class Platform { Windows, MacOS, Linux };
Platform currentPlatform();

/// "Show in Explorer", "Reveal in Finder" or "Show in File Manager".
QString revealLabel();
/// Open the system file manager with `path` selected (or its folder).
bool revealInFileManager(const QString &path);

/// User preferences, stored with QSettings and shared by every window.
class Prefs : public QObject {
    Q_OBJECT
public:
    struct Values {
        QString fontFamily;
        int fontSize = 0;       // 0 = the platform's default size
        int bytesPerRow = 16;   // 8, 16, 24 or 32
        int byteGroup = 8;      // extra space after every N bytes; 0 = none
        bool upperHex = true;
        bool decimalOffsets = false;
        bool arch64 = true;     // default architecture of the disassembler
        bool openReadOnly = false;
        bool menuIcons = true;
    };

    static Prefs &instance();
    /// Defaults that suit the current platform.
    static Values defaults();

    const Values &values() const { return m_values; }
    void setValues(const Values &values);

signals:
    void changed();

private:
    Prefs();
    Values m_values;
};

enum class ThemeId { System, Graphite };

ThemeId savedTheme();
void applyTheme(ThemeId id);

/// Compact legend for the hex view's colours.
class ColorKey : public QWidget {
    Q_OBJECT
public:
    explicit ColorKey(QWidget *parent = nullptr);
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;
};
