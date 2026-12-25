#pragma once

#include <QByteArray>
#include <QString>
#include <QVector>
#include <QWidget>

#include "Bridge.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTreeWidget;




/// Shows the bytes at the cursor decoded as common integer / float types in
/// both byte orders.
class InspectorPanel : public QWidget {
    Q_OBJECT
public:
    explicit InspectorPanel(QWidget *parent = nullptr);

    /// `rawData` holds up to ~16 bytes starting at `offset`.
    void updateSelection(const QByteArray &rawData, quint64 offset);
    void clear();

private:
    void addRow(const QString &label, const QString &little, const QString &big);

    QLabel *m_info = nullptr;
    QTableWidget *m_table = nullptr;
};




/// Tree of the fields decoded by the Rust structure parsers. Activating a
/// field asks the main window to select its bytes in the hex view.
class StructurePanel : public QWidget {
    Q_OBJECT
public:
    explicit StructurePanel(QWidget *parent = nullptr);

    void setFields(const QString &parserName, const QVector<ParsedFieldInfo> &fields);
    void clear();

signals:
    void fieldActivated(quint64 offset, quint64 size);
    void disassembleRequested(quint64 offset, quint64 size);

private:
    QTreeWidget *m_tree = nullptr;
};

/// What the find bar asks for: raw bytes with an optional mask, or a regular
/// expression, in this file or in every open file.
struct FindQuery {
    QByteArray needle;
    QByteArray mask; // empty = exact match; set bits must match
    QString regex;
    bool isRegex = false;
    bool allFiles = false;
};

/// Find and replace bar. Validates the pattern and hands the main window a
/// [`FindQuery`]. Hex mode accepts ?? and A? wildcards; Regex mode searches
/// bytes with a small regular-expression engine.
class FindBar : public QWidget {
    Q_OBJECT
public:
    explicit FindBar(QWidget *parent = nullptr);

    /// Move keyboard focus to the pattern field and select its text.
    void focusInput();
    /// Show or hide the replace row.
    void setReplaceVisible(bool visible);
    bool replaceVisible() const;

signals:
    void findNextRequested(const FindQuery &query);
    void findPreviousRequested(const FindQuery &query);
    void findAllRequested(const FindQuery &query);
    void replaceRequested(const FindQuery &query, const QByteArray &with);
    void replaceAllRequested(const FindQuery &query, const QByteArray &with);
    void invalidPattern(const QString &reason);

private:
    bool encode(const QString &text, bool allowWildcards, QByteArray *bytes, QByteArray *mask,
                QString *error) const;
    bool buildQuery(FindQuery *query);
    bool buildReplacement(QByteArray *with);
    void updatePlaceholder();

    QComboBox *m_mode = nullptr;
    QLineEdit *m_input = nullptr;
    QLineEdit *m_replace = nullptr;
    QWidget *m_replaceRow = nullptr;
    QCheckBox *m_allFiles = nullptr;
};
