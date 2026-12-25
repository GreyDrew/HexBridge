#include "HexView.h"

#include "Bridge.h"
#include "Common.h"

#include <QAction>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QEvent>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPalette>
#include <QScrollBar>
#include <QSet>

#include <algorithm>
#include <climits>

namespace {

constexpr quint64 kMaxCopyBytes = 16u * 1024u * 1024u;
constexpr int kLeftMargin = 12;
constexpr char kHexDigits[] = "0123456789ABCDEF";

int hexDigitValue(QChar c) {
    const ushort u = c.unicode();
    if (u >= '0' && u <= '9') return u - '0';
    if (u >= 'a' && u <= 'f') return 10 + (u - 'a');
    if (u >= 'A' && u <= 'F') return 10 + (u - 'A');
    return -1;
}

bool isPrintableAscii(uchar b) {
    return b >= 32 && b <= 126;
}

bool g_upperHex = true;
int g_byteGroup = 8;
bool g_decimalOffsets = false;

QString hexByte(uchar b) {
    QString s(2, QLatin1Char('0'));
    s[0] = QLatin1Char(kHexDigits[b >> 4]);
    s[1] = QLatin1Char(kHexDigits[b & 0x0F]);
    return g_upperHex ? s : s.toLower();
}

} // namespace

HexView::HexView(Bridge *bridge, QWidget *parent)
    : QAbstractScrollArea(parent), m_bridge(bridge) {
    applyPrefs();
    connect(&Prefs::instance(), &Prefs::changed, this, &HexView::applyPrefs);
    setFocusPolicy(Qt::StrongFocus);
    setAccessibleName(QStringLiteral("Hex view"));
    viewport()->setCursor(Qt::IBeamCursor);

    connect(m_bridge, &Bridge::dataChanged, this, [this]() {
        const quint64 size = m_bridge->fileSize();
        if (size == 0) {
            m_cursor = 0;
            m_anchor = 0;
        } else {
            m_cursor = std::min(m_cursor, size - 1);
            m_anchor = std::min(m_anchor, size - 1);
        }
        updateScrollBars();
        viewport()->update();
    });
    connect(m_bridge, &Bridge::bookmarksChanged, this, [this]() { viewport()->update(); });

    updateScrollBars();
}


int HexView::lineHeight() const {
    return QFontMetrics(font()).height() + 2;
}

namespace {
// Width of one character cell in the Text column: it grows into free space on
// the right, from one character up to two and a half.
int textCellWidth(int viewWidth, int textStart, int charWidth, int bytesPerRow) {
    const int free = viewWidth - textStart - charWidth;
    return std::clamp(free / std::max(1, bytesPerRow), charWidth,
                      std::max(charWidth, charWidth * 5 / 2));
}
} // namespace

int HexView::charWidth() const {
    return QFontMetrics(font()).horizontalAdvance(QLatin1Char('0'));
}

int HexView::offsetDigits() const {
    const bool big = m_bridge->fileSize() > 0xFFFFFFFFull;
    if (g_decimalOffsets) return big ? 20 : 10;
    return big ? 16 : 8;
}

void HexView::applyPrefs() {
    const Prefs::Values &v = Prefs::instance().values();
    g_upperHex = v.upperHex;
    g_byteGroup = v.byteGroup;
    g_decimalOffsets = v.decimalOffsets;
    QFont f(v.fontFamily);
    f.setStyleHint(QFont::Monospace);
    f.setFixedPitch(true);
    if (v.fontSize > 0) f.setPointSize(v.fontSize);
    setFont(f);
    updateScrollBars();
    viewport()->update();
}

bool HexView::editAllowed() {
    if (!m_bridge->readOnly()) return true;
    m_pendingNibble = -1;
    emit statusMessage(QStringLiteral("Read-only: editing is disabled for this file (File > Read-Only)"), 4000);
    return false;
}

int HexView::hexStartX() const {
    return kLeftMargin + (offsetDigits() + 2) * charWidth();
}

// Each byte takes three characters ("FF "); an extra space separates every
// group of eight bytes.
int HexView::hexX(int column) const {
    const int cw = charWidth();
    const int groups = g_byteGroup > 0 ? column / g_byteGroup : 0;
    return hexStartX() + column * 3 * cw + groups * cw;
}

int HexView::asciiStartX() const {
    return hexX(m_bytesPerRow) + charWidth();
}

HexView::Pane HexView::paneAt(int x) const {
    return x + horizontalScrollBar()->value() >= asciiStartX() - charWidth() ? Pane::Ascii
                                                                             : Pane::Hex;
}

qint64 HexView::offsetAt(const QPoint &pos, Pane pane, bool clampToRows) const {
    const quint64 size = m_bridge->fileSize();
    if (size == 0) return -1;

    const int lh = lineHeight();
    const int cw = charWidth();
    const int dy = pos.y() - lh; // the header row occupies the first line
    if (!clampToRows && dy < 0) return -1;

    qint64 row = static_cast<qint64>(firstVisibleRow()) + (dy >= 0 ? dy / lh : -1);
    const qint64 lastRow = static_cast<qint64>(totalRows()) - 1;
    if (row < 0) {
        if (!clampToRows) return -1;
        row = 0;
    }
    if (row > lastRow) {
        if (!clampToRows) return -1;
        row = lastRow;
    }

    const int x = pos.x() + horizontalScrollBar()->value();
    int column = 0;
    if (pane == Pane::Hex) {
        if (!clampToRows && x < hexStartX()) return -1;
        column = m_bytesPerRow - 1;
        for (int c = 0; c < m_bytesPerRow; ++c) {
            if (x < hexX(c) + 3 * cw) {
                column = c;
                break;
            }
        }
    } else {
        const int rel = x - asciiStartX();
        if (rel < 0) {
            column = 0;
        } else {
            column = rel / textCellWidth(viewport()->width(), asciiStartX(), std::max(1, cw), m_bytesPerRow);
            if (column >= m_bytesPerRow) {
                if (!clampToRows) return -1;
                column = m_bytesPerRow - 1;
            }
        }
    }

    quint64 offset = static_cast<quint64>(row) * static_cast<quint64>(m_bytesPerRow) +
                     static_cast<quint64>(column);
    if (offset >= size) {
        if (!clampToRows) return -1;
        offset = size - 1;
    }
    return static_cast<qint64>(offset);
}


quint64 HexView::totalRows() const {
    const quint64 size = m_bridge->fileSize();
    if (size == 0) return 1;
    return (size + static_cast<quint64>(m_bytesPerRow) - 1) / static_cast<quint64>(m_bytesPerRow);
}

quint64 HexView::firstVisibleRow() const {
    return static_cast<quint64>(verticalScrollBar()->value());
}

int HexView::visibleRowCount() const {
    const int lh = lineHeight();
    const int h = std::max(0, viewport()->height() - lh);
    return h / lh + 1;
}

int HexView::fullRowsVisible() const {
    const int lh = lineHeight();
    return std::max(1, (viewport()->height() - lh) / lh);
}

void HexView::updateScrollBars() {
    const quint64 rows = totalRows();
    const quint64 visible = static_cast<quint64>(fullRowsVisible());
    const quint64 maxRow = rows > visible ? rows - visible : 0;
    // QScrollBar is int based: this caps the scrollable range at 2^31 rows
    // (32 GiB at 16 bytes per row).
    verticalScrollBar()->setRange(0, static_cast<int>(std::min<quint64>(maxRow, INT_MAX)));
    verticalScrollBar()->setPageStep(static_cast<int>(visible));
    verticalScrollBar()->setSingleStep(1);
    // Large fonts can make a row wider than the window.
    const int rowWidth = asciiStartX() + (m_bytesPerRow + 1) * charWidth();
    horizontalScrollBar()->setRange(0, std::max(0, rowWidth - viewport()->width()));
    horizontalScrollBar()->setPageStep(viewport()->width());
    horizontalScrollBar()->setSingleStep(charWidth());
}

void HexView::resizeEvent(QResizeEvent *event) {
    QAbstractScrollArea::resizeEvent(event);
    updateScrollBars();
}

void HexView::changeEvent(QEvent *event) {
    QAbstractScrollArea::changeEvent(event);
    if (event->type() == QEvent::FontChange || event->type() == QEvent::PaletteChange) {
        updateScrollBars();
        viewport()->update();
    }
}

void HexView::ensureCursorVisible() {
    const quint64 row = m_cursor / static_cast<quint64>(m_bytesPerRow);
    const quint64 first = firstVisibleRow();
    const quint64 visible = static_cast<quint64>(fullRowsVisible());
    if (row < first) {
        verticalScrollBar()->setValue(static_cast<int>(std::min<quint64>(row, INT_MAX)));
    } else if (row >= first + visible) {
        verticalScrollBar()->setValue(
            static_cast<int>(std::min<quint64>(row - visible + 1, INT_MAX)));
    }
}

void HexView::setBytesPerRow(int count) {
    count = std::clamp(count, 8, 64);
    if (count == m_bytesPerRow) return;
    const quint64 topOffset = firstVisibleRow() * static_cast<quint64>(m_bytesPerRow);
    m_bytesPerRow = count;
    updateScrollBars();
    verticalScrollBar()->setValue(
        static_cast<int>(std::min<quint64>(topOffset / static_cast<quint64>(count), INT_MAX)));
    ensureCursorVisible();
    viewport()->update();
}


quint64 HexView::clampOffset(quint64 offset) const {
    const quint64 size = m_bridge->fileSize();
    if (size == 0) return 0;
    return std::min(offset, size - 1);
}

quint64 HexView::selectionStart() const {
    return std::min(m_anchor, m_cursor);
}

quint64 HexView::selectionLength() const {
    if (m_bridge->fileSize() == 0) return 0;
    return std::max(m_anchor, m_cursor) - std::min(m_anchor, m_cursor) + 1;
}

void HexView::emitSelection() {
    emit selectionChanged(selectionStart(), selectionLength());
}

void HexView::moveCursor(quint64 offset, bool extendSelection) {
    m_pendingNibble = -1;
    m_cursor = clampOffset(offset);
    if (!extendSelection) m_anchor = m_cursor;
    ensureCursorVisible();
    viewport()->update();
    emitSelection();
}

void HexView::setCursorOffset(quint64 offset) {
    moveCursor(offset, false);
}

void HexView::setSelection(quint64 start, quint64 length) {
    if (length == 0) {
        moveCursor(start, false);
        return;
    }
    m_pendingNibble = -1;
    m_anchor = clampOffset(start + length - 1);
    m_cursor = clampOffset(start);
    ensureCursorVisible();
    viewport()->update();
    emitSelection();
}

void HexView::selectAll() {
    const quint64 size = m_bridge->fileSize();
    if (size == 0) return;
    m_pendingNibble = -1;
    m_anchor = 0;
    m_cursor = size - 1;
    ensureCursorVisible();
    viewport()->update();
    emitSelection();
}

void HexView::undo() {
    const qint64 offset = m_bridge->undo();
    if (offset >= 0) moveCursor(static_cast<quint64>(offset), false);
}

void HexView::redo() {
    const qint64 offset = m_bridge->redo();
    if (offset >= 0) moveCursor(static_cast<quint64>(offset), false);
}


void HexView::copySelection(CopyFormat format) {
    const quint64 length = selectionLength();
    if (length == 0) return;
    if (length > kMaxCopyBytes) {
        emit statusMessage(QStringLiteral("Selection too large to copy (limit 16 MiB)"), 4000);
        return;
    }

    const QByteArray bytes = m_bridge->readSlice(selectionStart(), static_cast<int>(length));
    QString text;
    switch (format) {
    case CopyFormat::Hex:
        text = QString::fromLatin1(bytes.toHex(' ').toUpper());
        break;
    case CopyFormat::Ascii:
        text.reserve(static_cast<int>(bytes.size()));
        for (const char ch : bytes) {
            text += isPrintableAscii(static_cast<uchar>(ch)) ? QChar::fromLatin1(ch)
                                                             : QChar::fromLatin1('.');
        }
        break;
    case CopyFormat::CArray: {
        const int n = static_cast<int>(bytes.size());
        text = QStringLiteral("unsigned char data[%1] = {\n").arg(n);
        for (int i = 0; i < n; ++i) {
            if (i % 12 == 0) text += QStringLiteral("    ");
            text += QStringLiteral("0x") + hexByte(static_cast<uchar>(bytes.at(i)));
            if (i + 1 < n) text += QLatin1Char(',');
            text += ((i % 12 == 11) || (i + 1 == n)) ? QStringLiteral("\n") : QStringLiteral(" ");
        }
        text += QStringLiteral("};\n");
        break;
    }
    }

    QGuiApplication::clipboard()->setText(text);
    emit statusMessage(QStringLiteral("Copied %1 byte(s)").arg(bytes.size()), 2500);
}


void HexView::paintEvent(QPaintEvent * /*event*/) {
    QPainter p(viewport());
    const QPalette &pal = palette();
    p.fillRect(viewport()->rect(), pal.base());
    p.setFont(font());

    const QFontMetrics fm(font());
    const int cw = charWidth();
    const int lh = lineHeight();
    const int ascent = fm.ascent() + 1;
    const int bpr = m_bytesPerRow;
    const quint64 size = m_bridge->fileSize();
    const int scrollX = horizontalScrollBar()->value();
    const int viewWidth = viewport()->width() + scrollX;
    const int cell = textCellWidth(viewport()->width(), asciiStartX(), cw, bpr);
    p.translate(-scrollX, 0);

    const QColor modifiedColor = editedColor(pal);
    const QColor dimColor = pal.placeholderText().color();

    p.fillRect(0, 0, viewWidth, lh, pal.alternateBase());
    p.setPen(pal.mid().color());
    p.drawLine(0, lh - 1, viewWidth, lh - 1);
    p.setPen(dimColor);
    p.drawText(kLeftMargin, ascent, QStringLiteral("Offset"));
    for (int c = 0; c < bpr; ++c) {
        p.drawText(hexX(c), ascent, hexByte(static_cast<uchar>(c)));
    }
    p.drawText(asciiStartX(), ascent, QStringLiteral("Text"));

    if (size == 0) {
        p.drawText(viewport()->rect().adjusted(0, lh * 3, 0, 0), Qt::AlignHCenter | Qt::AlignTop,
                   QStringLiteral("This file is empty"));
        return;
    }

    p.setPen(pal.mid().color());
    p.drawLine(asciiStartX() - cw, lh, asciiStartX() - cw, viewport()->height());

    const quint64 firstOffset = firstVisibleRow() * static_cast<quint64>(bpr);
    if (firstOffset >= size) return;

    const int rows = visibleRowCount();
    const int window = rows * bpr;
    const QByteArray data = m_bridge->readSlice(firstOffset, window);
    const QSet<quint64> modified = m_bridge->modifiedOffsets(firstOffset, window);

    QVector<QColor> tint(window);
    auto tintRange = [&](quint64 start, quint64 length, const QColor &color) {
        const quint64 lo = std::max(start, firstOffset);
        const quint64 hi = std::min(start + length, firstOffset + static_cast<quint64>(window));
        for (quint64 o = lo; o < hi; ++o) tint[static_cast<int>(o - firstOffset)] = color;
    };
    for (const Bookmark &bookmark : m_bridge->bookmarks()) {
        tintRange(bookmark.offset, bookmark.length, QColor(245, 166, 35, 95));
    }
    for (const QVector<Mark> &layer : m_marks) {
        for (const Mark &mark : layer) tintRange(mark.start, mark.length, mark.color);
    }

    const bool hasSelection = selectionLength() > 1;
    const quint64 selLo = selectionStart();
    const quint64 selHi = selLo + selectionLength() - 1;
    auto inSelection = [&](quint64 o) { return hasSelection && o >= selLo && o <= selHi; };

    const int digits = offsetDigits();
    const int asciiX0 = asciiStartX();

    for (int r = 0; r < rows; ++r) {
        const quint64 rowOffset = firstOffset + static_cast<quint64>(r) * static_cast<quint64>(bpr);
        if (rowOffset >= size) break;
        const int y = lh + r * lh;

        p.setPen(dimColor);
        p.drawText(kLeftMargin, y + ascent,
                   g_decimalOffsets
                       ? QString::number(rowOffset).rightJustified(digits, QLatin1Char('0'))
                       : (g_upperHex ? QString::number(rowOffset, 16).toUpper()
                                     : QString::number(rowOffset, 16))
                             .rightJustified(digits, QLatin1Char('0')));

        for (int c = 0; c < bpr; ++c) {
            const int index = r * bpr + c;
            if (index >= data.size()) break;

            const quint64 offset = rowOffset + static_cast<quint64>(c);
            const uchar b = static_cast<uchar>(data.at(index));
            const bool selected = inSelection(offset);
            const bool isCursor = (offset == m_cursor);
            const bool isModified = modified.contains(offset);
            const int xHex = hexX(c);
            const int xAscii = asciiX0 + c * cell;

            const QColor &tintColor = tint[index];
            if (tintColor.isValid() && !selected) {
                p.fillRect(QRect(xHex - 2, y, 2 * cw + 3, lh), tintColor);
                p.fillRect(QRect(xAscii, y, cell, lh), tintColor);
            }

            if (selected) {
                int width = 2 * cw;
                if (c + 1 < bpr && inSelection(offset + 1)) width = hexX(c + 1) - xHex;
                p.fillRect(QRect(xHex - 2, y, width + 3, lh), pal.highlight());
                p.fillRect(QRect(xAscii, y, cell, lh), pal.highlight());
            }

            if (isCursor && m_insertMode) {
                p.setPen(QPen(pal.windowText().color(), 2));
                p.drawLine(xHex - 2, y, xHex - 2, y + lh - 1);
                p.drawLine(xAscii, y, xAscii, y + lh - 1);
            } else if (isCursor) {
                p.setBrush(Qt::NoBrush);
                p.setPen(QPen(pal.windowText().color(), 1,
                              m_pane == Pane::Hex ? Qt::SolidLine : Qt::DotLine));
                p.drawRect(QRect(xHex - 2, y, 2 * cw + 3, lh - 1));
                p.setPen(QPen(pal.windowText().color(), 1,
                              m_pane == Pane::Ascii ? Qt::SolidLine : Qt::DotLine));
                p.drawRect(QRect(xAscii, y, cell - 1, lh - 1));
            }

            QColor fg = selected ? pal.highlightedText().color()
                                 : (isModified ? modifiedColor : pal.text().color());
            QString hexText = hexByte(b);
            if (isCursor && m_pendingNibble >= 0) {
                hexText = QString(QLatin1Char(kHexDigits[m_pendingNibble])) + QLatin1Char('_');
                p.setPen(modifiedColor);
            } else {
                p.setPen(fg);
            }
            p.drawText(xHex, y + ascent, hexText);

            const bool printable = isPrintableAscii(b);
            if (!selected && !printable && !isModified) fg = dimColor;
            p.setPen(fg);
            p.drawText(xAscii + (cell - cw) / 2, y + ascent,
                       QString(printable ? QChar::fromLatin1(static_cast<char>(b))
                                         : QChar::fromLatin1('.')));
        }
    }
}


void HexView::mousePressEvent(QMouseEvent *event) {
    if (event->button() != Qt::LeftButton) {
        QAbstractScrollArea::mousePressEvent(event);
        return;
    }
    const QPoint pos = event->position().toPoint();
    const Pane pane = paneAt(pos.x());
    const qint64 offset = offsetAt(pos, pane, false);
    if (offset >= 0) {
        m_pane = pane;
        m_dragPane = pane;
        m_dragging = true;
        moveCursor(static_cast<quint64>(offset), event->modifiers().testFlag(Qt::ShiftModifier));
    }
    setFocus();
    event->accept();
}

void HexView::mouseMoveEvent(QMouseEvent *event) {
    if (m_dragging && (event->buttons() & Qt::LeftButton)) {
        const qint64 offset = offsetAt(event->position().toPoint(), m_dragPane, true);
        if (offset >= 0 && static_cast<quint64>(offset) != m_cursor) {
            moveCursor(static_cast<quint64>(offset), true);
        }
        event->accept();
        return;
    }
    QAbstractScrollArea::mouseMoveEvent(event);
}

void HexView::mouseReleaseEvent(QMouseEvent *event) {
    if (event->button() == Qt::LeftButton) m_dragging = false;
    QAbstractScrollArea::mouseReleaseEvent(event);
}

void HexView::contextMenuEvent(QContextMenuEvent *event) {
    if (m_bridge->fileSize() == 0) return;

    // Right-clicking outside the selection moves the cursor there first.
    const QPoint pos = viewport()->mapFromGlobal(event->globalPos());
    const Pane pane = paneAt(pos.x());
    const qint64 offset = offsetAt(pos, pane, false);
    if (offset >= 0) {
        const quint64 o = static_cast<quint64>(offset);
        if (o < selectionStart() || o >= selectionStart() + selectionLength()) {
            m_pane = pane;
            moveCursor(o, false);
        }
    }

    QMenu menu(this);
    QAction *copyHex = menu.addAction(QStringLiteral("Copy as Hex"));
    QAction *copyAscii = menu.addAction(QStringLiteral("Copy as Text"));
    QAction *copyC = menu.addAction(QStringLiteral("Copy as C Array"));
    menu.addSeparator();
    QAction *pasteHexAct = menu.addAction(QStringLiteral("Paste Hex"));
    QAction *pasteInsertAct = menu.addAction(QStringLiteral("Paste Hex (Insert)"));
    QAction *pasteTextAct = menu.addAction(QStringLiteral("Paste Text"));
    QAction *deleteAct = menu.addAction(QStringLiteral("Delete Selection"));
    QAction *bookmarkAct = menu.addAction(QStringLiteral("Add Bookmark"));
    connect(pasteHexAct, &QAction::triggered, this, [this]() { pasteHex(false); });
    connect(pasteInsertAct, &QAction::triggered, this, [this]() { pasteHex(true); });
    connect(pasteTextAct, &QAction::triggered, this, [this]() { pasteText(m_insertMode); });
    connect(deleteAct, &QAction::triggered, this, [this]() { deleteSelection(); });
    connect(bookmarkAct, &QAction::triggered, this,
            [this]() { emit bookmarkRequested(selectionStart(), selectionLength()); });
    menu.addSeparator();
    QAction *all = menu.addAction(QStringLiteral("Select All"));
    connect(copyHex, &QAction::triggered, this, [this]() { copySelection(CopyFormat::Hex); });
    connect(copyAscii, &QAction::triggered, this, [this]() { copySelection(CopyFormat::Ascii); });
    connect(copyC, &QAction::triggered, this, [this]() { copySelection(CopyFormat::CArray); });
    connect(all, &QAction::triggered, this, [this]() { selectAll(); });
    menu.exec(event->globalPos());
}


void HexView::keyPressEvent(QKeyEvent *event) {
    const quint64 size = m_bridge->fileSize();
    if (size == 0) {
        QAbstractScrollArea::keyPressEvent(event);
        return;
    }

    const bool shift = event->modifiers().testFlag(Qt::ShiftModifier);
    const bool ctrl = event->modifiers().testFlag(Qt::ControlModifier);
    const quint64 bpr = static_cast<quint64>(m_bytesPerRow);
    const quint64 page = bpr * static_cast<quint64>(std::max(1, fullRowsVisible() - 1));
    const quint64 lastRow = (size - 1) / bpr;
    quint64 target = m_cursor;

    switch (event->key()) {
    case Qt::Key_Left:
        target = m_cursor > 0 ? m_cursor - 1 : 0;
        break;
    case Qt::Key_Right:
        target = m_cursor + 1;
        break;
    case Qt::Key_Up:
        target = m_cursor >= bpr ? m_cursor - bpr : m_cursor;
        break;
    case Qt::Key_Down:
        if (m_cursor / bpr < lastRow) target = std::min(m_cursor + bpr, size - 1);
        break;
    case Qt::Key_PageUp:
        target = m_cursor >= page ? m_cursor - page : m_cursor % bpr;
        break;
    case Qt::Key_PageDown:
        target = std::min(m_cursor + page, size - 1);
        break;
    case Qt::Key_Home:
        target = ctrl ? 0 : (m_cursor / bpr) * bpr;
        break;
    case Qt::Key_End:
        target = ctrl ? size - 1 : std::min((m_cursor / bpr) * bpr + bpr - 1, size - 1);
        break;
    case Qt::Key_Escape:
        moveCursor(m_cursor, false); // drops a half-typed byte and the selection
        return;
    case Qt::Key_Insert:
        setInsertMode(!m_insertMode);
        return;
    case Qt::Key_Delete:
        deleteSelection();
        return;
    case Qt::Key_Backspace:
        if (m_pendingNibble >= 0) {
            m_pendingNibble = -1;
            viewport()->update();
            return;
        }
        if (m_insertMode && m_cursor > 0) {
            if (!editAllowed()) return;
            if (m_bridge->deleteRange(m_cursor - 1, 1)) moveCursor(m_cursor - 1, false);
            return;
        }
        QAbstractScrollArea::keyPressEvent(event);
        return;
    default:
        handleTextInput(event);
        return;
    }
    moveCursor(target, shift);
}

void HexView::handleTextInput(QKeyEvent *event) {
    const Qt::KeyboardModifiers mods = event->modifiers();
    const bool hasShortcutModifier = mods.testFlag(Qt::ControlModifier) ||
                                     mods.testFlag(Qt::AltModifier) ||
                                     mods.testFlag(Qt::MetaModifier);
    const QString text = event->text();
    if (hasShortcutModifier || text.size() != 1) {
        QAbstractScrollArea::keyPressEvent(event);
        return;
    }

    const QChar ch = text.at(0);
    if (m_pane == Pane::Hex) {
        const int nibble = hexDigitValue(ch);
        if (nibble < 0) {
            QAbstractScrollArea::keyPressEvent(event);
            return;
        }
        if (!editAllowed()) return;
        if (m_pendingNibble < 0) {
            m_pendingNibble = nibble; // wait for the low nibble
            viewport()->update();
            return;
        }
        const quint8 value = static_cast<quint8>((m_pendingNibble << 4) | nibble);
        m_pendingNibble = -1;
        commitByte(value);
    } else {
        const ushort u = ch.unicode();
        if (u < 32 || u > 126) {
            QAbstractScrollArea::keyPressEvent(event);
            return;
        }
        commitByte(static_cast<quint8>(u));
    }
}

void HexView::commitByte(quint8 value) {
    if (!editAllowed()) return;
    const bool ok = m_insertMode
                        ? m_bridge->insertBytes(m_cursor, QByteArray(1, static_cast<char>(value)))
                        : m_bridge->writeByte(m_cursor, value);
    if (!ok) return;
    moveCursor(m_cursor + 1, false); // advance (clamped at the last byte)
}


void HexView::setInsertMode(bool on) {
    if (on == m_insertMode) return;
    m_insertMode = on;
    m_pendingNibble = -1;
    viewport()->update();
    emit insertModeChanged(on);
}

void HexView::setMarks(const QVector<Mark> &marks, Layer layer) {
    m_marks[static_cast<int>(layer)] = marks;
    viewport()->update();
}

void HexView::pasteHex(bool insert) {
    if (!editAllowed()) return;
    QByteArray bytes;
    QByteArray mask;
    QString error;
    const QString text = QGuiApplication::clipboard()->text();
    if (!parseHexPattern(text, false, &bytes, &mask, &error)) {
        emit statusMessage(QStringLiteral("Clipboard is not hex: %1").arg(error), 4000);
        return;
    }
    const quint64 size = m_bridge->fileSize();
    if (!insert && m_cursor + static_cast<quint64>(bytes.size()) > size) {
        emit statusMessage(QStringLiteral("Paste runs past the end of the file; use Paste Hex (Insert)"),
                           5000);
        return;
    }
    const bool ok = insert ? m_bridge->insertBytes(m_cursor, bytes)
                           : m_bridge->overwriteBytes(m_cursor, bytes);
    if (ok) moveCursor(m_cursor + static_cast<quint64>(bytes.size()), false);
}

void HexView::pasteText(bool insert) {
    if (!editAllowed()) return;
    const QByteArray bytes = QGuiApplication::clipboard()->text().toUtf8();
    if (bytes.isEmpty()) return;
    const quint64 size = m_bridge->fileSize();
    if (!insert && m_cursor + static_cast<quint64>(bytes.size()) > size) {
        emit statusMessage(QStringLiteral("Paste runs past the end of the file; switch to insert mode"),
                           5000);
        return;
    }
    const bool ok = insert ? m_bridge->insertBytes(m_cursor, bytes)
                           : m_bridge->overwriteBytes(m_cursor, bytes);
    if (ok) moveCursor(m_cursor + static_cast<quint64>(bytes.size()), false);
}

void HexView::deleteSelection() {
    if (!editAllowed()) return;
    if (m_bridge->fileSize() == 0) return;
    const quint64 start = selectionStart();
    if (m_bridge->deleteRange(start, selectionLength())) moveCursor(start, false);
}
