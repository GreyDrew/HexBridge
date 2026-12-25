#include "AboutDialog.h"

#include "Branding.h"

#include <QCoreApplication>
#include <QDesktopServices>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>

namespace {

QString link(const QString &url) {
    return QStringLiteral("<a href=\"%1\">%1</a>").arg(url);
}

QLabel *mutedLabel(const QString &text, QWidget *parent) {
    auto *label = new QLabel(text, parent);
    label->setForegroundRole(QPalette::PlaceholderText);
    label->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    return label;
}

QLabel *valueLabel(const QString &text, QWidget *parent) {
    auto *label = new QLabel(text, parent);
    label->setTextFormat(Qt::RichText);
    label->setOpenExternalLinks(true);
    label->setTextInteractionFlags(Qt::TextBrowserInteraction);
    return label;
}

QDialog *makeDialog(QWidget *parent, const QString &title, const QSize &size) {
    auto *dialog = new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(title);
    dialog->resize(size);
    return dialog;
}

void addCloseButton(QDialog *dialog, QVBoxLayout *layout) {
    auto *row = new QHBoxLayout;
    row->addStretch(1);
    auto *close = new QPushButton(QStringLiteral("Close"), dialog);
    close->setDefault(true);
    QObject::connect(close, &QPushButton::clicked, dialog, &QDialog::accept);
    row->addWidget(close);
    layout->addLayout(row);
}

void showHtml(QWidget *parent, const QString &title, const QString &html) {
    QDialog *dialog = makeDialog(parent, title, QSize(460, 360));
    auto *layout = new QVBoxLayout(dialog);
    auto *view = new QTextBrowser(dialog);
    view->setOpenExternalLinks(true);
    view->setHtml(html);
    layout->addWidget(view);
    addCloseButton(dialog, layout);
    dialog->open();
}

const char kMitText[] =
    "MIT License\n\n"
    "Copyright (c) 2026 Midg.Inc Forensics\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n";

} // namespace

AboutDialog::AboutDialog(QWidget *parent) : QDialog(parent) {
    setWindowTitle(QStringLiteral("About %1").arg(branding::kName));
    setModal(true);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(24, 24, 24, 16);
    root->setSpacing(8);

    auto *icon = new QLabel(this);
    const qreal ratio = devicePixelRatioF();
    QPixmap logo(QStringLiteral(":/icons/app-256.png"));
    logo = logo.scaled(QSize(88, 88) * ratio, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    logo.setDevicePixelRatio(ratio);
    icon->setPixmap(logo);
    icon->setMinimumHeight(88);
    icon->setAlignment(Qt::AlignHCenter | Qt::AlignVCenter);
    root->addWidget(icon);

    auto *name = new QLabel(branding::kName, this);
    QFont nameFont = name->font();
    nameFont.setBold(true);
    nameFont.setPointSizeF(nameFont.pointSizeF() * 1.7);
    name->setFont(nameFont);
    name->setAlignment(Qt::AlignHCenter);
    root->addWidget(name);

    auto *version = new QLabel(QStringLiteral("Version %1").arg(QCoreApplication::applicationVersion()), this);
    version->setAlignment(Qt::AlignHCenter);
    root->addWidget(version);

    auto *tagline = new QLabel(branding::kTagline, this);
    tagline->setAlignment(Qt::AlignHCenter);
    tagline->setWordWrap(true);
    tagline->setForegroundRole(QPalette::PlaceholderText);
    root->addWidget(tagline);
    root->addSpacing(8);

    auto *card = new QFrame(this);
    card->setObjectName(QStringLiteral("FactsCard"));
    card->setFrameShape(QFrame::StyledPanel);
    auto *grid = new QGridLayout(card);
    grid->setContentsMargins(16, 12, 16, 12);
    grid->setHorizontalSpacing(16);
    grid->setVerticalSpacing(6);
    grid->setColumnStretch(0, 2);
    grid->setColumnStretch(1, 3);

    int row = 0;
    auto addRow = [&](const QString &label, QLabel *value) {
        grid->addWidget(mutedLabel(label, card), row, 0);
        grid->addWidget(value, row, 1);
        ++row;
    };
    addRow(QStringLiteral("Website"), valueLabel(link(branding::kWebsite), card));
    addRow(QStringLiteral("Source"), valueLabel(link(branding::kSource), card));
    QLabel *licenseValue = valueLabel(branding::kLicense, card);
    licenseValue->setAlignment(Qt::AlignHCenter | Qt::AlignVCenter);
    addRow(QStringLiteral("License"), licenseValue);
    addRow(QStringLiteral("Author"), valueLabel(branding::kAuthor, card));
    addRow(QStringLiteral("Qt"), valueLabel(QString::fromLatin1(qVersion()), card));
    root->addWidget(card);

    auto *copyright = new QLabel(branding::kCopyright, this);
    copyright->setAlignment(Qt::AlignHCenter);
    copyright->setForegroundRole(QPalette::PlaceholderText);
    root->addWidget(copyright);
    root->addSpacing(8);

    auto *buttons = new QHBoxLayout;
    auto addButton = [&](const QString &text, void (*handler)(QWidget *)) {
        auto *button = new QPushButton(text, this);
        button->setAutoDefault(false);
        connect(button, &QPushButton::clicked, this, [this, handler]() { handler(this); });
        buttons->addWidget(button);
    };
    addButton(QStringLiteral("Credits"), &AboutDialog::showCredits);
    addButton(QStringLiteral("License"), &AboutDialog::showLicense);
    addButton(QStringLiteral("Support"), &AboutDialog::showSupport);
    buttons->addStretch(1);
    auto *close = new QPushButton(QStringLiteral("Close"), this);
    close->setDefault(true);
    connect(close, &QPushButton::clicked, this, &QDialog::accept);
    buttons->addWidget(close);
    root->addLayout(buttons);

    setMinimumWidth(460);
    adjustSize();
}

void AboutDialog::showCredits(QWidget *parent) {
    showHtml(parent, QStringLiteral("Credits"),
             QStringLiteral(
                 "<h3>Built by</h3><p>%1</p>"
                 "<h3>Built with</h3>"
                 "<ul>"
                 "<li><b>Qt 6</b> (LGPLv3) - the user interface</li>"
                 "<li><b>Rust</b> - the editing and analysis engine, standard library only</li>"
                 "<li><b>Capstone</b> (BSD) - x86 disassembly</li>"
                 "<li><b>cxx</b> - the safe bridge between Rust and C++</li>"
                 "<li><b>Corrosion</b> - Rust integration for CMake</li>"
                 "</ul>"
                 "<h3>Implemented in the engine</h3>"
                 "<p>Piece-table editing with undo/redo, CRC-32, MD5 (RFC 1321), SHA-1, SHA-256 "
                 "and SHA-512 (FIPS 180-4), Shannon entropy, string and indicator extraction, "
                 "signature carving and the binary format decoders for ELF, PE, Mach-O, PNG, JPEG, "
                 "ZIP, SQLite and more.</p>")
                 .arg(branding::kAuthor));
}

void AboutDialog::showLicense(QWidget *parent) {
    QDialog *dialog = makeDialog(parent, QStringLiteral("License"), QSize(560, 460));
    auto *layout = new QVBoxLayout(dialog);
    auto *text = new QPlainTextEdit(dialog);
    text->setReadOnly(true);
    text->setPlainText(QString::fromLatin1(kMitText));
    layout->addWidget(text);
    addCloseButton(dialog, layout);
    dialog->open();
}

void AboutDialog::showUpdates(QWidget *parent) {
    QDialog *dialog = makeDialog(parent, QStringLiteral("Updates"), QSize(320, 130));
    auto *layout = new QVBoxLayout(dialog);
    layout->setSpacing(12);
    auto *version = new QLabel(QStringLiteral("Installed version: <b>%1</b>")
                                   .arg(QCoreApplication::applicationVersion()), dialog);
    version->setAlignment(Qt::AlignCenter);
    auto *check = new QPushButton(QStringLiteral("Check for Updates"), dialog);
    QObject::connect(check, &QPushButton::clicked, dialog,
                     []() { QDesktopServices::openUrl(QUrl(branding::kReleases)); });
    layout->addStretch(1);
    layout->addWidget(version);
    layout->addWidget(check, 0, Qt::AlignHCenter);
    layout->addStretch(1);
    dialog->open();
}

void AboutDialog::showSupport(QWidget *parent) {
    QDialog *dialog = makeDialog(parent, QStringLiteral("Support"), QSize(420, 300));
    auto *layout = new QVBoxLayout(dialog);
    layout->setSpacing(10);
    auto addLine = [&](const QString &html) {
        auto *label = new QLabel(html, dialog);
        label->setTextFormat(Qt::RichText);
        label->setWordWrap(true);
        label->setAlignment(Qt::AlignHCenter | Qt::AlignVCenter);
        label->setOpenExternalLinks(true);
        label->setTextInteractionFlags(Qt::TextBrowserInteraction);
        layout->addWidget(label);
    };
    layout->addStretch(1);
    addLine(QStringLiteral("<b>Support %1</b>").arg(branding::kName));
    addLine(QStringLiteral("%1 is free and open source. If it helps your work, you can support "
                           "its development:").arg(branding::kName));
    addLine(QStringLiteral("Ko-fi: %1").arg(link(branding::kKofi)));
    addLine(QStringLiteral("GitHub Sponsors: %1").arg(link(branding::kSupport)));
    addLine(QStringLiteral("Bugs and feature requests: %1").arg(link(branding::kIssues)));
    layout->addStretch(1);
    auto *row = new QHBoxLayout;
    row->addStretch(1);
    auto *close = new QPushButton(QStringLiteral("Close"), dialog);
    close->setDefault(true);
    QObject::connect(close, &QPushButton::clicked, dialog, &QDialog::accept);
    row->addWidget(close);
    row->addStretch(1);
    layout->addLayout(row);
    dialog->open();
}
