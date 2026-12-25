#pragma once

#include <QDialog>

class QCheckBox;
class QComboBox;
class QFontComboBox;
class QSpinBox;

/// Preferences: font, row layout, hex case, offset format, default
/// architecture, read-only default, menu icons and theme.
class PreferencesDialog : public QDialog {
    Q_OBJECT
public:
    explicit PreferencesDialog(QWidget *parent = nullptr);

private:
    void load();
    void apply();
    void restoreDefaults();

    QFontComboBox *m_font = nullptr;
    QSpinBox *m_size = nullptr;
    QComboBox *m_rowBytes = nullptr;
    QComboBox *m_group = nullptr;
    QComboBox *m_case = nullptr;
    QComboBox *m_offsets = nullptr;
    QComboBox *m_arch = nullptr;
    QComboBox *m_theme = nullptr;
    QCheckBox *m_readOnly = nullptr;
    QCheckBox *m_menuIcons = nullptr;
};
