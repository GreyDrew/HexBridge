#include "Common.h"

#include <QApplication>
#include <QDesktopServices>
#include <QFileInfo>
#include <QFontDatabase>
#include <QProcess>
#include <QUrl>
#include <QFontMetrics>
#include <QPainter>
#include <QPen>
#include <QSettings>
#include <QStyle>
#include <QStyleFactory>
#include <QDir>

#include <limits>

namespace {

int hexValue(QChar c) {
    const ushort u = c.unicode();
    if (u >= '0' && u <= '9') return u - '0';
    if (u >= 'a' && u <= 'f') return 10 + (u - 'a');
    if (u >= 'A' && u <= 'F') return 10 + (u - 'A');
    return -1;
}

QPalette graphitePalette() {
    const QColor window(0x23, 0x26, 0x28);
    const QColor base(0x1b, 0x1d, 0x1f);
    const QColor text(0xd8, 0xda, 0xdc);
    const QColor button(0x2d, 0x30, 0x33);
    const QColor amber(0xf5, 0xa6, 0x23);
    const QColor muted(0x7d, 0x83, 0x89);

    QPalette p;
    p.setColor(QPalette::Window, window);
    p.setColor(QPalette::WindowText, text);
    p.setColor(QPalette::Base, base);
    p.setColor(QPalette::AlternateBase, QColor(0x26, 0x29, 0x2c));
    p.setColor(QPalette::Text, text);
    p.setColor(QPalette::Button, button);
    p.setColor(QPalette::ButtonText, text);
    p.setColor(QPalette::BrightText, QColor(0xff, 0xff, 0xff));
    p.setColor(QPalette::Highlight, amber);
    p.setColor(QPalette::HighlightedText, base);
    p.setColor(QPalette::Link, amber);
    p.setColor(QPalette::LinkVisited, QColor(0xc9, 0x8a, 0x1b));
    p.setColor(QPalette::ToolTipBase, button);
    p.setColor(QPalette::ToolTipText, text);
    p.setColor(QPalette::PlaceholderText, QColor(0x9a, 0xa0, 0xa6)); // readable on the card and graph backgrounds
    p.setColor(QPalette::Mid, QColor(0x3a, 0x3e, 0x42));
    p.setColor(QPalette::Midlight, QColor(0x34, 0x38, 0x3b));
    p.setColor(QPalette::Dark, QColor(0x15, 0x17, 0x18));
    p.setColor(QPalette::Light, QColor(0x4a, 0x4f, 0x54));
    p.setColor(QPalette::Disabled, QPalette::Text, muted);
    p.setColor(QPalette::Disabled, QPalette::WindowText, muted);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, muted);
    return p;
}

const char kGraphiteStyleSheet[] = R"(
QMainWindow, QDialog { background: #232628; }
QToolTip { color: #e6e8ea; background: #2d3033; border: 1px solid #f5a623; padding: 3px 6px; }

QMenuBar { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #30353a, stop:1 #25282b);
           border-bottom: 1px solid #3a3e42; }
QMenuBar::item { padding: 5px 10px; background: transparent; border-radius: 4px; }
QMenuBar::item:selected { background: #3a3f44; }
QMenu { background: #2a2d30; border: 1px solid #3f444a; padding: 4px; }
QMenu::item { padding: 5px 26px 5px 22px; border-radius: 4px; }
QMenu::item:selected { color: #1b1d1f;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffc552, stop:1 #e8961a); }
QMenu::separator { height: 1px; background: #3a3e42; margin: 4px 8px; }

QPushButton { padding: 5px 14px; color: #dfe1e3; border: 1px solid #4a5056;
    border-bottom-color: #181a1c; border-radius: 6px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #41464c, stop:0.5 #33373b,
                                stop:0.51 #2b2e32, stop:1 #26292c); }
QPushButton:hover { border-color: #f5a623;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #4b5158, stop:0.5 #3b4045,
                                stop:0.51 #32363a, stop:1 #2c2f33); }
QPushButton:pressed { background: #1f2224; padding-top: 6px; padding-bottom: 4px; }
QPushButton:checked { border-color: #f5a623; background: #3a352a; color: #ffd27a; }
QPushButton:disabled { color: #7d8389; border-color: #34383c; }
QPushButton:default { color: #1b1d1f; font-weight: 600; border-color: #ffcf70;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffc552, stop:0.5 #f5a623,
                                stop:0.51 #e8961a, stop:1 #d8880f); }
QPushButton:default:hover { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffd070,
                                stop:0.5 #ffb02e, stop:0.51 #f0a020, stop:1 #e08f14); }

QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {
    background: #1b1d1f; border: 1px solid #3a3e42; border-radius: 5px; padding: 3px 6px;
    selection-background-color: #f5a623; selection-color: #1b1d1f; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: #f5a623; }
QComboBox QAbstractItemView { background: #2a2d30; selection-background-color: #f5a623;
    selection-color: #1b1d1f; border: 1px solid #3f444a; }

QAbstractItemView { alternate-background-color: #212427; gridline-color: #2c3033;
    border: 1px solid #3a3e42; border-radius: 5px;
    selection-background-color: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffbe45, stop:1 #e8961a);
    selection-color: #1b1d1f; }
QHeaderView::section { padding: 4px 8px; color: #e0e2e4; font-weight: 600; border: 0;
    border-right: 1px solid #1f2224; border-bottom: 1px solid #1f2224;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #3d4246, stop:0.5 #31353a, stop:1 #2a2d30); }

QTabWidget::pane { border: 1px solid #3a3e42; border-radius: 5px; top: -1px; }
QTabBar::tab { padding: 6px 14px; margin-right: 2px; color: #9aa0a6; border: 1px solid transparent;
    border-top-left-radius: 6px; border-top-right-radius: 6px; background: transparent; }
QTabBar::tab:hover { color: #e0e2e4; background: #2c3033; }
QTabBar::tab:selected { color: #ffc552; border-color: #3a3e42; border-bottom: 2px solid #f5a623;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #34383c, stop:1 #2a2d30); }

QScrollBar:vertical { background: #1b1d1f; width: 13px; margin: 0; }
QScrollBar:horizontal { background: #1b1d1f; height: 13px; margin: 0; }
QScrollBar::handle:vertical { min-height: 28px; margin: 2px; border-radius: 4px;
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #5a6066, stop:1 #43484d); }
QScrollBar::handle:horizontal { min-width: 28px; margin: 2px; border-radius: 4px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #5a6066, stop:1 #43484d); }
QScrollBar::handle:hover { background: #f5a623; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QStatusBar { background: #1f2224; border-top: 1px solid #3a3e42; }
QStatusBar::item { border: 0; }
QDockWidget { titlebar-close-icon: none; }
QDockWidget::title { padding: 5px 8px; font-weight: 600;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #343a3f, stop:1 #2a2d30);
    border-bottom: 1px solid #f5a623; }
QProgressBar { border: 1px solid #3a3e42; border-radius: 5px; background: #1b1d1f; text-align: center; }
QProgressBar::chunk { border-radius: 4px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffc552, stop:1 #e8961a); }
QFrame#FactsCard { border: 1px solid #3f444a; border-radius: 8px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #2a2d30, stop:1 #1d1f21); }
QMdiArea { background: #1b1d1f; }
)";

const char kSystemStyleSheet[] = R"(
QPushButton { padding: 4px 14px; border: 1px solid palette(mid); border-radius: 6px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 palette(light), stop:0.5 palette(button),
                                stop:0.51 palette(midlight), stop:1 palette(button)); }
QPushButton:hover { border-color: palette(highlight); }
QPushButton:pressed { background: palette(midlight); }
QPushButton:default { border-color: palette(highlight); }
QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {
    border: 1px solid palette(mid); border-radius: 5px; padding: 2px 6px; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: palette(highlight); }
QHeaderView::section { padding: 3px 8px; font-weight: 600; border: 0;
    border-right: 1px solid palette(mid); border-bottom: 1px solid palette(mid);
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 palette(light), stop:1 palette(button)); }
QTabBar::tab { padding: 6px 14px; border: 1px solid transparent; border-top-left-radius: 6px;
    border-top-right-radius: 6px; }
QTabBar::tab:selected { border-bottom: 2px solid palette(highlight); }
QDockWidget::title { padding: 4px 8px; font-weight: 600;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 palette(light), stop:1 palette(button));
    border-bottom: 1px solid palette(highlight); }
QFrame#FactsCard { border: 1px solid palette(mid); border-radius: 8px;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 palette(base), stop:1 palette(alternate-base)); }
)";


} // namespace

bool parseHexPattern(const QString &text, bool allowWildcards, QByteArray *bytes,
                     QByteArray *mask, QString *error) {
    QString cleaned;
    for (const QChar c : text) {
        if (c.isSpace() || c == QLatin1Char(',')) continue;
        cleaned += c;
    }
    cleaned.replace(QLatin1String("0x"), QString(), Qt::CaseInsensitive);
    if (cleaned.isEmpty()) {
        *error = QStringLiteral("Enter a hex pattern");
        return false;
    }
    if (cleaned.size() % 2 != 0) {
        *error = QStringLiteral("Hex needs an even number of digits");
        return false;
    }
    bytes->clear();
    mask->clear();
    bool anyWildcard = false;
    for (int i = 0; i < cleaned.size(); i += 2) {
        const QChar hi = cleaned.at(i);
        const QChar lo = cleaned.at(i + 1);
        const bool hiWild = hi == QLatin1Char('?');
        const bool loWild = lo == QLatin1Char('?');
        if ((hiWild || loWild) && !allowWildcards) {
            *error = QStringLiteral("Wildcards are not allowed here");
            return false;
        }
        const int h = hiWild ? 0 : hexValue(hi);
        const int l = loWild ? 0 : hexValue(lo);
        if (h < 0 || l < 0) {
            *error = QStringLiteral("Hex may only contain 0-9, A-F and ? wildcards");
            return false;
        }
        bytes->append(static_cast<char>((h << 4) | l));
        const int m = (hiWild ? 0x00 : 0xF0) | (loWild ? 0x00 : 0x0F);
        mask->append(static_cast<char>(m));
        anyWildcard = anyWildcard || hiWild || loWild;
    }
    if (!anyWildcard) mask->clear();
    return true;
}

bool parseOffsetText(QString text, quint64 cursor, quint64 *target) {
    text = text.trimmed();
    int sign = 0;
    if (text.startsWith(QLatin1Char('+'))) {
        sign = 1;
        text = text.mid(1).trimmed();
    } else if (text.startsWith(QLatin1Char('-'))) {
        sign = -1;
        text = text.mid(1).trimmed();
    }
    int base = 16;
    if (text.startsWith(QLatin1Char('#'))) {
        base = 10;
        text = text.mid(1);
    } else if (text.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
        text = text.mid(2);
    }
    if (text.isEmpty()) return false;

    bool ok = false;
    const quint64 value = text.toULongLong(&ok, base);
    if (!ok) return false;

    if (sign > 0) {
        if (value > std::numeric_limits<quint64>::max() - cursor) return false;
        *target = cursor + value;
    } else if (sign < 0) {
        *target = value > cursor ? 0 : cursor - value;
    } else {
        *target = value;
    }
    return true;
}

ThemeId savedTheme() {
    const QString name = QSettings().value(QStringLiteral("theme"), QStringLiteral("system")).toString();
    return name == QLatin1String("graphite") ? ThemeId::Graphite : ThemeId::System;
}

void applyTheme(ThemeId id) {
    static const QPalette systemPalette = QApplication::palette();
    static const QString systemStyle = QApplication::style()->objectName();

    if (id == ThemeId::Graphite) {
        if (QStyle *fusion = QStyleFactory::create(QStringLiteral("Fusion"))) {
            QApplication::setStyle(fusion);
        }
        QApplication::setPalette(graphitePalette());
        qApp->setStyleSheet(QString::fromLatin1(kGraphiteStyleSheet));
    } else {
        qApp->setStyleSheet(QString::fromLatin1(kSystemStyleSheet));
        if (QStyle *style = QStyleFactory::create(systemStyle)) {
            QApplication::setStyle(style);
        }
        QApplication::setPalette(systemPalette);
    }
    QSettings().setValue(QStringLiteral("theme"),
                         id == ThemeId::Graphite ? QStringLiteral("graphite")
                                                 : QStringLiteral("system"));
}


namespace {
constexpr int kPadding = 6;
constexpr int kSwatch = 14;
constexpr int kGap = 4;
constexpr int kSpacing = 14;
const char *const kLabels[] = {"Cursor", "Selected", "Edited", "Bookmark"};
constexpr int kLabelCount = 4;
} // namespace

ColorKey::ColorKey(QWidget *parent) : QWidget(parent) {
    setToolTip(QStringLiteral("Colour key: cursor, selected bytes, bytes edited since the last "
                              "save, and bookmarks"));
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
}

QSize ColorKey::sizeHint() const {
    const QFontMetrics fm(font());
    int width = 2 * kPadding;
    for (const char *label : kLabels) {
        width += kSwatch + kGap + fm.horizontalAdvance(QLatin1String(label));
    }
    width += kSpacing * (kLabelCount - 1);
    return {width, qMax(kSwatch + 4, fm.height() + 4)};
}

QSize ColorKey::minimumSizeHint() const {
    return sizeHint();
}

void ColorKey::paintEvent(QPaintEvent * /*event*/) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, false);
    const QPalette &pal = palette();
    const QFontMetrics fm(font());
    const int top = (height() - kSwatch) / 2;
    int x = kPadding;

    for (int i = 0; i < kLabelCount; ++i) {
        const QRect swatch(x, top, kSwatch, kSwatch);
        switch (i) {
        case 0:
            p.fillRect(swatch, pal.base());
            p.setPen(QPen(pal.windowText().color(), 1));
            p.drawRect(swatch.adjusted(0, 0, -1, -1));
            break;
        case 1:
            p.fillRect(swatch, pal.highlight());
            break;
        case 2:
            p.fillRect(swatch, pal.base());
            p.setPen(QPen(pal.mid().color(), 1));
            p.drawRect(swatch.adjusted(0, 0, -1, -1));
            p.setPen(editedColor(pal));
            p.drawText(swatch, Qt::AlignCenter, QStringLiteral("A"));
            break;
        default:
            p.fillRect(swatch, pal.base());
            p.fillRect(swatch, QColor(245, 166, 35, 110));
            break;
        }

        x += kSwatch + kGap;
        p.setPen(pal.windowText().color());
        const QString label = QLatin1String(kLabels[i]);
        p.drawText(QRect(x, 0, fm.horizontalAdvance(label), height()),
                   Qt::AlignVCenter | Qt::AlignLeft, label);
        x += fm.horizontalAdvance(label) + kSpacing;
    }
}

// ----------------------------------------------------------- platform and prefs

Platform currentPlatform() {
#if defined(Q_OS_WIN)
    return Platform::Windows;
#elif defined(Q_OS_MACOS)
    return Platform::MacOS;
#else
    return Platform::Linux;
#endif
}

QString revealLabel() {
    switch (currentPlatform()) {
    case Platform::Windows: return QStringLiteral("Show in Explorer");
    case Platform::MacOS: return QStringLiteral("Reveal in Finder");
    default: return QStringLiteral("Show in File Manager");
    }
}

bool revealInFileManager(const QString &path) {
    const QFileInfo info(path);
    if (!info.exists()) return false;
#if defined(Q_OS_WIN)
    return QProcess::startDetached(QStringLiteral("explorer.exe"),
                                   {QStringLiteral("/select,"), QDir::toNativeSeparators(info.absoluteFilePath())});
#elif defined(Q_OS_MACOS)
    return QProcess::startDetached(QStringLiteral("open"), {QStringLiteral("-R"), info.absoluteFilePath()});
#else
    return QDesktopServices::openUrl(QUrl::fromLocalFile(info.absolutePath()));
#endif
}

Prefs::Values Prefs::defaults() {
    Values v;
    QStringList preferred;
    switch (currentPlatform()) {
    case Platform::Windows:
        preferred = {QStringLiteral("Cascadia Mono"), QStringLiteral("Consolas"), QStringLiteral("Courier New")};
        break;
    case Platform::MacOS:
        preferred = {QStringLiteral("SF Mono"), QStringLiteral("Menlo"), QStringLiteral("Monaco")};
        break;
    default:
        preferred = {QStringLiteral("DejaVu Sans Mono"), QStringLiteral("Liberation Mono"),
                     QStringLiteral("Noto Sans Mono"), QStringLiteral("Monospace")};
        break;
    }
    const QStringList available = QFontDatabase::families();
    for (const QString &family : preferred) {
        if (available.contains(family, Qt::CaseInsensitive)) {
            v.fontFamily = family;
            break;
        }
    }
    if (v.fontFamily.isEmpty()) v.fontFamily = QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
    v.fontSize = currentPlatform() == Platform::MacOS ? 12 : 10;
    v.menuIcons = currentPlatform() != Platform::MacOS;
    return v;
}

Prefs &Prefs::instance() {
    static Prefs prefs;
    return prefs;
}

Prefs::Prefs() {
    const Values d = defaults();
    QSettings s;
    m_values.fontFamily = s.value(QStringLiteral("prefs/fontFamily"), d.fontFamily).toString();
    m_values.fontSize = s.value(QStringLiteral("prefs/fontSize"), d.fontSize).toInt();
    m_values.bytesPerRow = s.value(QStringLiteral("bytesPerRow"), d.bytesPerRow).toInt();
    m_values.byteGroup = s.value(QStringLiteral("prefs/byteGroup"), d.byteGroup).toInt();
    m_values.upperHex = s.value(QStringLiteral("prefs/upperHex"), d.upperHex).toBool();
    m_values.decimalOffsets = s.value(QStringLiteral("prefs/decimalOffsets"), d.decimalOffsets).toBool();
    m_values.arch64 = s.value(QStringLiteral("prefs/arch64"), d.arch64).toBool();
    m_values.openReadOnly = s.value(QStringLiteral("prefs/openReadOnly"), d.openReadOnly).toBool();
    m_values.menuIcons = s.value(QStringLiteral("prefs/menuIcons"), d.menuIcons).toBool();
    if (m_values.bytesPerRow < 8 || m_values.bytesPerRow > 32) m_values.bytesPerRow = 16;
    if (!QList<int>{0, 2, 4, 8}.contains(m_values.byteGroup)) m_values.byteGroup = 8;
}

void Prefs::setValues(const Values &values) {
    m_values = values;
    QSettings s;
    s.setValue(QStringLiteral("prefs/fontFamily"), values.fontFamily);
    s.setValue(QStringLiteral("prefs/fontSize"), values.fontSize);
    s.setValue(QStringLiteral("bytesPerRow"), values.bytesPerRow);
    s.setValue(QStringLiteral("prefs/byteGroup"), values.byteGroup);
    s.setValue(QStringLiteral("prefs/upperHex"), values.upperHex);
    s.setValue(QStringLiteral("prefs/decimalOffsets"), values.decimalOffsets);
    s.setValue(QStringLiteral("prefs/arch64"), values.arch64);
    s.setValue(QStringLiteral("prefs/openReadOnly"), values.openReadOnly);
    s.setValue(QStringLiteral("prefs/menuIcons"), values.menuIcons);
    emit changed();
}
