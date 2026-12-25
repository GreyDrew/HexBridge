#pragma once

#include <QAbstractScrollArea>
#include <QColor>
#include <QString>
#include <QVector>

class Bridge;

/// Virtualised hex + ASCII viewer/editor. Only the visible rows are painted,
/// and their bytes are fetched from the Rust engine in a single call.
///
/// Editing: click the hex or the text column, then type. In the hex column two
/// hex digits make one byte; in the text column a printable key writes its
/// ASCII value. Insert toggles between overwrite and insert mode; Delete
/// removes the selection. Edited bytes are highlighted until saved.
class HexView : public QAbstractScrollArea {
    Q_OBJECT
public:
    enum class CopyFormat { Hex, Ascii, CArray };

    /// A coloured byte range drawn behind the bytes (diff results, search hits).
    struct Mark {
        quint64 start = 0;
        quint64 length = 0;
        QColor color;
    };

    explicit HexView(Bridge *bridge, QWidget *parent = nullptr);

    Bridge *bridge() const { return m_bridge; }

    quint64 cursorOffset() const { return m_cursor; }
    quint64 selectionStart() const;
    /// Number of selected bytes (1 when only the cursor is placed, 0 if empty file).
    quint64 selectionLength() const;

    int bytesPerRow() const { return m_bytesPerRow; }
    void setBytesPerRow(int count);

    /// Place the cursor (clears the selection) and scroll it into view.
    void setCursorOffset(quint64 offset);
    /// Select [start, start + length); the cursor goes to `start`.
    void setSelection(quint64 start, quint64 length);
    void selectAll();

    void undo();
    void redo();
    void copySelection(CopyFormat format);

    bool insertMode() const { return m_insertMode; }
    void setInsertMode(bool on);
    enum class Layer { Search = 0, Compare = 1, Template = 2 };
    /// Replace the highlights of one layer (search hits, compare results or
    /// the fields of an applied template).
    void setMarks(const QVector<Mark> &marks, Layer layer = Layer::Search);
    /// Re-read the font, grouping, hex case and offset format from the preferences.
    void applyPrefs();

    /// Paste clipboard text as hex bytes ("7F 45 4C") or as UTF-8 text, at the
    /// cursor, overwriting or inserting.
    void pasteHex(bool insert);
    void pasteText(bool insert);
    void deleteSelection();

signals:
    /// Emitted whenever the cursor or the selection changes.
    void selectionChanged(quint64 start, quint64 length);
    void statusMessage(const QString &message, int timeoutMs);
    void insertModeChanged(bool insertMode);
    void bookmarkRequested(quint64 start, quint64 length);

protected:
    void paintEvent(QPaintEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    void changeEvent(QEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void contextMenuEvent(QContextMenuEvent *event) override;

private:
    enum class Pane { Hex, Ascii };

    int lineHeight() const;
    int charWidth() const;
    int offsetDigits() const;
    bool editAllowed();
    int hexStartX() const;
    int hexX(int column) const;
    int asciiStartX() const;
    Pane paneAt(int x) const;
    /// Byte under `pos`, or -1. With `clampToRows` the point is clamped to the
    /// file instead (used while dragging a selection).
    qint64 offsetAt(const QPoint &pos, Pane pane, bool clampToRows) const;

    quint64 totalRows() const;
    quint64 firstVisibleRow() const;
    int visibleRowCount() const;   // rows to paint (includes a partial row)
    int fullRowsVisible() const;   // rows that fit completely
    void updateScrollBars();
    void ensureCursorVisible();

    void moveCursor(quint64 offset, bool extendSelection);
    quint64 clampOffset(quint64 offset) const;
    void emitSelection();

    void handleTextInput(QKeyEvent *event);
    void commitByte(quint8 value);

    Bridge *m_bridge = nullptr;
    quint64 m_cursor = 0;
    quint64 m_anchor = 0;
    int m_bytesPerRow = 16;
    int m_pendingNibble = -1; // high nibble typed, waiting for the low one
    Pane m_pane = Pane::Hex;
    Pane m_dragPane = Pane::Hex;
    bool m_dragging = false;
    bool m_insertMode = false;
    QVector<Mark> m_marks[3];
};
