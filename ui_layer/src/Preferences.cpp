#include "Preferences.h"

#include "Common.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFontComboBox>
#include <QFormLayout>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

PreferencesDialog::PreferencesDialog(QWidget *parent) : QDialog(parent) {
    setWindowTitle(QStringLiteral("Preferences"));
    auto *layout = new QVBoxLayout(this);
    auto *form = new QFormLayout;
    layout->addLayout(form);

    m_font = new QFontComboBox(this);
    m_font->setFontFilters(QFontComboBox::MonospacedFonts);
    m_size = new QSpinBox(this);
    m_size->setRange(6, 32);
    m_size->setSuffix(QStringLiteral(" pt"));
    m_rowBytes = new QComboBox(this);
    for (const int n : {8, 16, 24, 32}) m_rowBytes->addItem(QStringLiteral("%1 bytes").arg(n), n);
    m_group = new QComboBox(this);
    m_group->addItem(QStringLiteral("No gaps"), 0);
    m_group->addItem(QStringLiteral("Every 2 bytes"), 2);
    m_group->addItem(QStringLiteral("Every 4 bytes"), 4);
    m_group->addItem(QStringLiteral("Every 8 bytes"), 8);
    m_case = new QComboBox(this);
    m_case->addItems({QStringLiteral("Upper case (4F 5A)"), QStringLiteral("Lower case (4f 5a)")});
    m_offsets = new QComboBox(this);
    m_offsets->addItems({QStringLiteral("Hexadecimal"), QStringLiteral("Decimal")});
    m_arch = new QComboBox(this);
    m_arch->addItems({QStringLiteral("x86-64"), QStringLiteral("x86 (32-bit)")});
    m_theme = new QComboBox(this);
    m_theme->addItem(QStringLiteral("System default"), static_cast<int>(ThemeId::System));
    m_theme->addItem(QStringLiteral("Graphite and amber"), static_cast<int>(ThemeId::Graphite));
    m_readOnly = new QCheckBox(QStringLiteral("Open files read-only"), this);
    m_readOnly->setToolTip(QStringLiteral("Refuses every edit and save until you switch read-only off for a tab"));
    m_menuIcons = new QCheckBox(QStringLiteral("Show icons in menus"), this);

    form->addRow(QStringLiteral("Font:"), m_font);
    form->addRow(QStringLiteral("Font size:"), m_size);
    form->addRow(QStringLiteral("Bytes per row:"), m_rowBytes);
    form->addRow(QStringLiteral("Byte grouping:"), m_group);
    form->addRow(QStringLiteral("Hex digits:"), m_case);
    form->addRow(QStringLiteral("Offsets:"), m_offsets);
    form->addRow(QStringLiteral("Disassembler default:"), m_arch);
    form->addRow(QStringLiteral("Theme:"), m_theme);
    form->addRow(QString(), m_readOnly);
    form->addRow(QString(), m_menuIcons);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel |
                                         QDialogButtonBox::RestoreDefaults, this);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, [this]() {
        apply();
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons->button(QDialogButtonBox::RestoreDefaults), &QPushButton::clicked, this,
            [this]() { restoreDefaults(); });

    load();
}

namespace {
void select(QComboBox *box, int data) {
    const int index = box->findData(data);
    box->setCurrentIndex(index >= 0 ? index : 0);
}
} // namespace

void PreferencesDialog::load() {
    const Prefs::Values &v = Prefs::instance().values();
    m_font->setCurrentFont(QFont(v.fontFamily));
    m_size->setValue(v.fontSize > 0 ? v.fontSize : 10);
    select(m_rowBytes, v.bytesPerRow);
    select(m_group, v.byteGroup);
    m_case->setCurrentIndex(v.upperHex ? 0 : 1);
    m_offsets->setCurrentIndex(v.decimalOffsets ? 1 : 0);
    m_arch->setCurrentIndex(v.arch64 ? 0 : 1);
    select(m_theme, static_cast<int>(savedTheme()));
    m_readOnly->setChecked(v.openReadOnly);
    m_menuIcons->setChecked(v.menuIcons);
}

void PreferencesDialog::restoreDefaults() {
    const Prefs::Values d = Prefs::defaults();
    m_font->setCurrentFont(QFont(d.fontFamily));
    m_size->setValue(d.fontSize);
    select(m_rowBytes, d.bytesPerRow);
    select(m_group, d.byteGroup);
    m_case->setCurrentIndex(0);
    m_offsets->setCurrentIndex(0);
    m_arch->setCurrentIndex(0);
    select(m_theme, static_cast<int>(ThemeId::System));
    m_readOnly->setChecked(false);
    m_menuIcons->setChecked(d.menuIcons);
}

void PreferencesDialog::apply() {
    Prefs::Values v;
    v.fontFamily = m_font->currentFont().family();
    v.fontSize = m_size->value();
    v.bytesPerRow = m_rowBytes->currentData().toInt();
    v.byteGroup = m_group->currentData().toInt();
    v.upperHex = m_case->currentIndex() == 0;
    v.decimalOffsets = m_offsets->currentIndex() == 1;
    v.arch64 = m_arch->currentIndex() == 0;
    v.openReadOnly = m_readOnly->isChecked();
    v.menuIcons = m_menuIcons->isChecked();
    const ThemeId theme = static_cast<ThemeId>(m_theme->currentData().toInt());
    if (theme != savedTheme()) applyTheme(theme);
    Prefs::instance().setValues(v);
}
