#include "Analysis.h"

#include "Common.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QToolTip>
#include <QVBoxLayout>
#include <QVariantAnimation>

#include <algorithm>
#include <cmath>

namespace {

constexpr int kOffsetRole = Qt::UserRole;
constexpr int kLengthRole = Qt::UserRole + 1;
constexpr double kSuspiciousEntropy = 7.2;

QTableWidget *makeTable(QWidget *parent, const QStringList &headers) {
    auto *table = new QTableWidget(0, static_cast<int>(headers.size()), parent);
    table->setHorizontalHeaderLabels(headers);
    table->verticalHeader()->setVisible(false);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table->horizontalHeader()->setStretchLastSection(true);
    return table;
}

QTableWidgetItem *cell(const QString &text, quint64 offset = 0, quint64 length = 0) {
    auto *item = new QTableWidgetItem(text);
    item->setData(kOffsetRole, QVariant::fromValue<qulonglong>(offset));
    item->setData(kLengthRole, QVariant::fromValue<qulonglong>(length));
    return item;
}

void rowRange(const QTableWidget *table, int row, quint64 *offset, quint64 *length) {
    const QTableWidgetItem *item = table->item(row, 0);
    *offset = item ? item->data(kOffsetRole).toULongLong() : 0;
    *length = item ? std::max<quint64>(1, item->data(kLengthRole).toULongLong()) : 1;
}

QHBoxLayout *buttonRow(QWidget *parent, const QList<QWidget *> &widgets) {
    auto *row = new QHBoxLayout;
    Q_UNUSED(parent)
    for (QWidget *w : widgets) row->addWidget(w);
    row->addStretch(1);
    return row;
}

QString hexPreview(const QByteArray &bytes) {
    return QString::fromLatin1(bytes.toHex(' ').toUpper());
}

struct WaitCursor {
    WaitCursor() { QGuiApplication::setOverrideCursor(Qt::WaitCursor); }
    ~WaitCursor() { QGuiApplication::restoreOverrideCursor(); }
};

} // namespace


namespace {

// Plot area inside a graph widget: room on the left for the axis numbers, on top
// for the title / legend and at the bottom for the x labels.
QRectF graphArea(const QRect &r) {
    return QRectF(r).adjusted(30, 18, -8, -20);
}

// Continuous heat scale: teal (low) through green and amber to red (7.2 up).
QColor heatColor(double v) {
    struct Stop { double at; int r, g, b; };
    static constexpr Stop stops[] = {{0.0, 38, 120, 142}, {3.5, 76, 175, 120},
                                     {5.5, 245, 166, 35}, {kSuspiciousEntropy, 220, 80, 70},
                                     {8.0, 190, 45, 85}};
    for (int i = 1; i < 5; ++i) {
        if (v > stops[i].at) continue;
        const Stop &a = stops[i - 1], &b = stops[i];
        const double t = std::max(0.0, (v - a.at) / (b.at - a.at));
        return QColor(int(a.r + (b.r - a.r) * t), int(a.g + (b.g - a.g) * t),
                      int(a.b + (b.b - a.b) * t));
    }
    return QColor(190, 45, 85);
}

// Vertical fade used by the bars of both graphs.
QLinearGradient barFill(const QRectF &bar, const QColor &color) {
    QLinearGradient fill(bar.topLeft(), bar.bottomLeft());
    QColor base = color;
    base.setAlpha(90);
    fill.setColorAt(0.0, color);
    fill.setColorAt(1.0, base);
    return fill;
}

QVariantAnimation *makeReveal(QWidget *owner, double *value) {
    auto *anim = new QVariantAnimation(owner);
    anim->setStartValue(0.0);
    anim->setEndValue(1.0);
    anim->setDuration(550);
    anim->setEasingCurve(QEasingCurve::OutCubic);
    QObject::connect(anim, &QVariantAnimation::valueChanged, owner, [owner, value](const QVariant &v) {
        *value = v.toDouble();
        owner->update();
    });
    return anim;
}

QFont smallFont(const QFont &base) {
    QFont f = base;
    if (f.pointSizeF() > 0) f.setPointSizeF(std::max(7.0, f.pointSizeF() * 0.85));
    return f;
}

} // namespace

EntropyGraph::EntropyGraph(QWidget *parent) : QWidget(parent) {
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMouseTracking(true);
    m_anim = makeReveal(this, &m_reveal);
    setToolTip(QStringLiteral("Entropy per block (0-8 bits per byte). Click to jump there. "
                              "Green: low, amber: dense, red: 7.2 or more, common in compressed "
                              "or encrypted data."));
}

void EntropyGraph::setData(const QVector<float> &blocks, quint64 fileSize) {
    m_blocks = blocks;
    m_size = fileSize;
    m_hover = -1;
    m_anim->stop();
    m_anim->start();
    update();
}

int EntropyGraph::blockAt(qreal x) const {
    const QRectF area = graphArea(rect());
    if (m_blocks.isEmpty() || area.width() <= 0 || x < area.left() || x > area.right()) return -1;
    const double fraction = (x - area.left()) / area.width();
    return std::min<int>(static_cast<int>(fraction * m_blocks.size()), m_blocks.size() - 1);
}

quint64 EntropyGraph::blockOffset(int block) const {
    return static_cast<quint64>(block) * (m_size / static_cast<quint64>(m_blocks.size()));
}

void EntropyGraph::paintEvent(QPaintEvent *) {
    QPainter p(this);
    const QPalette &pal = palette();
    p.fillRect(rect(), pal.base());
    p.setPen(pal.mid().color());
    p.drawRect(rect().adjusted(0, 0, -1, -1));
    if (m_blocks.isEmpty()) {
        p.setPen(pal.placeholderText().color());
        p.drawText(rect(), Qt::AlignCenter, QStringLiteral("Press \"Analyze File\" to draw the entropy graph"));
        return;
    }
    p.setFont(smallFont(font()));
    const QRectF area = graphArea(rect());

    // Grid and y axis (bits per byte).
    for (int level = 0; level <= 8; level += 2) {
        const double y = area.bottom() - area.height() * level / 8.0;
        p.setPen(QPen(pal.mid().color(), 1, level == 0 ? Qt::SolidLine : Qt::DotLine));
        p.drawLine(QPointF(area.left(), y), QPointF(area.right(), y));
        p.setPen(pal.placeholderText().color());
        p.drawText(QRectF(0, y - 8, area.left() - 5, 16), Qt::AlignRight | Qt::AlignVCenter,
                   QString::number(level));
    }

    // Gradient bars with a bright cap, revealed left to right, over a heat strip.
    p.setRenderHint(QPainter::Antialiasing);
    const double step = area.width() / m_blocks.size();
    const int shown = static_cast<int>(std::ceil(m_reveal * m_blocks.size()));
    for (int i = 0; i < std::min<int>(shown, m_blocks.size()); ++i) {
        const double v = std::clamp<double>(m_blocks[i], 0.0, 8.0);
        const double h = area.height() * v / 8.0;
        const QColor color = heatColor(v);
        const QRectF bar(area.left() + i * step, area.bottom() - h, std::max(1.0, step), h);
        p.fillRect(bar, barFill(bar, color));
        p.fillRect(QRectF(bar.left(), bar.top(), bar.width(), std::min(2.0, h)), color.lighter(135));
        p.fillRect(QRectF(bar.left(), area.bottom() + 2, bar.width(), 6), color);
    }

    // 7.2 threshold line.
    const double y = area.bottom() - area.height() * kSuspiciousEntropy / 8.0;
    p.setPen(QPen(QColor(220, 80, 70), 1, Qt::DashLine));
    p.drawLine(QPointF(area.left(), y), QPointF(area.right(), y));

    // Hovered block outline.
    if (m_hover >= 0 && m_hover < m_blocks.size()) {
        p.setPen(QPen(pal.windowText().color(), 1));
        p.setBrush(Qt::NoBrush);
        p.drawRect(QRectF(area.left() + m_hover * step, area.top(), std::max(1.0, step), area.height()));
    }

    // Title and x axis.
    p.setPen(pal.placeholderText().color());
    p.drawText(QRectF(area.left(), 0, area.width(), 16), Qt::AlignLeft | Qt::AlignVCenter,
               QStringLiteral("Entropy (bits per byte), dashed line = %1").arg(kSuspiciousEntropy, 0, 'f', 1));
    p.drawText(QRectF(area.left(), area.bottom() + 9, area.width(), 11), Qt::AlignLeft | Qt::AlignVCenter,
               QStringLiteral("0"));
    p.drawText(QRectF(area.left(), area.bottom() + 9, area.width(), 11), Qt::AlignRight | Qt::AlignVCenter,
               formatSize(m_size));
}

void EntropyGraph::mouseMoveEvent(QMouseEvent *event) {
    const int block = blockAt(event->position().x());
    if (block != m_hover) {
        m_hover = block;
        update();
    }
    if (block < 0) {
        QToolTip::hideText();
        return;
    }
    QToolTip::showText(event->globalPosition().toPoint(),
                       QStringLiteral("%1: %2 bits/byte")
                           .arg(formatOffset(blockOffset(block)))
                           .arg(static_cast<double>(m_blocks[block]), 0, 'f', 2),
                       this);
}

void EntropyGraph::leaveEvent(QEvent *) {
    if (m_hover != -1) {
        m_hover = -1;
        update();
    }
}

void EntropyGraph::mousePressEvent(QMouseEvent *event) {
    if (m_size == 0) return;
    const int block = blockAt(event->position().x());
    if (block >= 0) emit blockClicked(blockOffset(block));
}

HistogramGraph::HistogramGraph(QWidget *parent) : QWidget(parent) {
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMouseTracking(true);
    m_anim = makeReveal(this, &m_reveal);
}

void HistogramGraph::setData(const QVector<quint64> &counts) {
    m_counts = counts;
    m_hover = -1;
    m_anim->stop();
    m_anim->start();
    update();
}

void HistogramGraph::paintEvent(QPaintEvent *) {
    QPainter p(this);
    const QPalette &pal = palette();
    p.fillRect(rect(), pal.base());
    p.setPen(pal.mid().color());
    p.drawRect(rect().adjusted(0, 0, -1, -1));
    if (m_counts.size() != 256) {
        p.setPen(pal.placeholderText().color());
        p.drawText(rect(), Qt::AlignCenter, QStringLiteral("Byte histogram appears after \"Analyze File\""));
        return;
    }
    const quint64 peak = *std::max_element(m_counts.begin(), m_counts.end());
    if (peak == 0) return;
    p.setFont(smallFont(font()));
    const QRectF area = graphArea(rect());
    const double step = area.width() / 256.0;

    QColor other = pal.windowText().color();
    other.setAlpha(150);
    for (int i = 0; i < 256; ++i) {
        // Square-root scale so rare byte values stay visible next to 0x00.
        const double h = m_reveal * area.height() * std::sqrt(static_cast<double>(m_counts[i]) / peak);
        const bool text = i >= 0x20 && i < 0x7F;
        const QRectF bar(area.left() + i * step, area.bottom() - h, std::max(1.0, step), h);
        p.fillRect(bar, barFill(bar, text ? pal.highlight().color() : other));
    }
    if (m_hover >= 0) {
        QColor glow = pal.highlight().color();
        glow.setAlpha(70);
        p.fillRect(QRectF(area.left() + m_hover * step - 2, area.top(), step + 4, area.height()), glow);
    }
    p.setPen(QPen(pal.mid().color(), 1));
    p.drawLine(QPointF(area.left(), area.bottom()), QPointF(area.right(), area.bottom()));

    // x axis: byte values.
    p.setPen(pal.placeholderText().color());
    for (const int value : {0x00, 0x40, 0x80, 0xC0, 0xFF}) {
        const double x = area.left() + value * step;
        const QString label = QStringLiteral("%1").arg(value, 2, 16, QLatin1Char('0')).toUpper();
        if (value == 0x00) {
            p.drawText(QRectF(x, area.bottom() + 3, 40, 14), Qt::AlignLeft | Qt::AlignVCenter, label);
        } else if (value == 0xFF) {
            p.drawText(QRectF(x - 40, area.bottom() + 3, 40, 14), Qt::AlignRight | Qt::AlignVCenter, label);
        } else {
            p.drawText(QRectF(x - 20, area.bottom() + 3, 40, 14), Qt::AlignHCenter | Qt::AlignVCenter, label);
        }
    }

    // Title and legend (drawn right to left from the top-right corner).
    p.drawText(QRectF(area.left(), 0, area.width(), 16), Qt::AlignLeft | Qt::AlignVCenter,
               QStringLiteral("Byte values (square-root scale)"));
    const QFontMetrics fm(p.font());
    double x = area.right();
    auto legend = [&](const QString &text, const QColor &color) {
        x -= fm.horizontalAdvance(text);
        p.setPen(pal.placeholderText().color());
        p.drawText(QPointF(x, 12), text);
        x -= 14;
        p.fillRect(QRectF(x, 4, 9, 9), color);
        x -= 10;
    };
    legend(QStringLiteral("other"), other);
    legend(QStringLiteral("printable ASCII"), pal.highlight().color());
}

void HistogramGraph::mouseMoveEvent(QMouseEvent *event) {
    if (m_counts.size() != 256) return;
    const QRectF area = graphArea(rect());
    if (area.width() <= 0 || event->position().x() < area.left() || event->position().x() > area.right()) {
        leaveEvent(event);
        QToolTip::hideText();
        return;
    }
    const int value = std::clamp(static_cast<int>((event->position().x() - area.left()) / area.width() * 256), 0, 255);
    if (value != m_hover) {
        m_hover = value;
        update();
    }
    const QString glyph = (value >= 0x20 && value < 0x7F) ? QStringLiteral(" '%1'").arg(QChar(value)) : QString();
    QToolTip::showText(event->globalPosition().toPoint(),
                       QStringLiteral("0x%1%2: %3 byte(s)")
                           .arg(value, 2, 16, QLatin1Char('0'))
                           .arg(glyph)
                           .arg(m_counts[value]),
                       this);
}


void HistogramGraph::leaveEvent(QEvent *) {
    if (m_hover != -1) {
        m_hover = -1;
        update();
    }
}

AnalysisPanel::AnalysisPanel(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    m_tabs = new QTabWidget(this);
    m_tabs->addTab(buildEntropyTab(), QStringLiteral("Entropy"));
    m_tabs->addTab(buildHashesTab(), QStringLiteral("Hashes"));
    m_tabs->addTab(buildStringsTab(), QStringLiteral("Strings && Indicators"));
    m_tabs->addTab(buildCarveTab(), QStringLiteral("Carving"));
    m_tabs->addTab(buildBookmarksTab(), QStringLiteral("Bookmarks"));
    m_tabs->addTab(buildResultsTab(), QStringLiteral("Search Results"));
    m_tabs->addTab(buildCompareTab(), QStringLiteral("Compare"));
    m_tabs->addTab(buildDisassemblyTab(), QStringLiteral("Disassembly"));
    m_tabs->addTab(buildRulesTab(), QStringLiteral("Rules (basic)"));
    layout->addWidget(m_tabs);
}

void AnalysisPanel::setBridge(Bridge *bridge) {
    if (m_bridge == bridge) return;
    if (m_bridge) disconnect(m_bridge, nullptr, this, nullptr);
    m_bridge = bridge;
    m_carved.clear();
    m_entropy->setData({}, 0);
    m_histogram->setData({});
    m_entropyLabel->setText(QString());
    m_hashTable->setRowCount(0);
    m_hashLabel->setText(QString());
    m_stringTable->setRowCount(0);
    m_stringLabel->setText(QString());
    m_carveTable->setRowCount(0);
    m_carveLabel->setText(QString());
    m_compareTable->setRowCount(0);
    m_compareLabel->setText(QString());
    m_disTable->setRowCount(0);
    m_asmLabel->clear();
    m_ruleTable->setRowCount(0);
    m_ruleLabel->clear();
    emit diffChanged({});
    if (m_bridge) connect(m_bridge, &Bridge::bookmarksChanged, this, [this]() { refreshBookmarks(); });
    refreshBookmarks();
}

void AnalysisPanel::setSelection(quint64 start, quint64 length) {
    m_selStart = start;
    m_selLength = length;
}

void AnalysisPanel::showTab(Tab tab) {
    m_tabs->setCurrentIndex(static_cast<int>(tab));
}

bool AnalysisPanel::ready() {
    if (m_bridge && m_bridge->fileSize() > 0) return true;
    emit statusMessage(QStringLiteral("Open a non-empty file first"), 3000);
    return false;
}


QWidget *AnalysisPanel::buildEntropyTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    m_entropy = new EntropyGraph(page);
    m_histogram = new HistogramGraph(page);
    m_entropyLabel = new QLabel(page);
    auto *file = new QPushButton(QStringLiteral("Analyze File"), page);
    auto *selection = new QPushButton(QStringLiteral("Histogram of Selection"), page);
    layout->addLayout(buttonRow(page, {file, selection, m_entropyLabel}));
    layout->addWidget(m_entropy, 3);
    layout->addWidget(m_histogram, 2);

    connect(file, &QPushButton::clicked, this, [this]() { runEntropy(); });
    connect(selection, &QPushButton::clicked, this, [this]() {
        if (!ready()) return;
        JobRequest request;
        request.kind = QStringLiteral("histogram");
        request.label = QStringLiteral("Byte histogram of selection");
        request.a = m_selStart;
        request.b = m_selLength;
        const quint64 length = m_selLength;
        startJob(request, [this, length](const QVector<JobRowEntry> &counts) {
            QVector<quint64> values(256, 0);
            for (const JobRowEntry &r : counts) {
                if (r.a < 256) values[static_cast<int>(r.a)] = r.b;
            }
            m_histogram->setData(values);
            m_entropyLabel->setText(QStringLiteral("Histogram of %1 selected byte(s)").arg(length));
        });
    });
    connect(m_entropy, &EntropyGraph::blockClicked, this,
            [this](quint64 offset) { emit gotoRequested(offset, 1); });
    return page;
}

bool AnalysisPanel::startJob(const JobRequest &request, JobRunner::Done done) {
    if (!m_jobs || !m_bridge) return false;
    QPointer<Bridge> target = m_bridge;
    return m_jobs->start(m_bridge, request, [this, target, done](const QVector<JobRowEntry> &rows) {
        if (!target || target != m_bridge) return;
        done(rows);
    });
}

void AnalysisPanel::runEntropy() {
    if (!ready()) return;
    const quint64 size = m_bridge->fileSize();
    JobRequest entropy;
    entropy.kind = QStringLiteral("entropy");
    entropy.label = QStringLiteral("Entropy");
    entropy.a = 256;
    showTab(EntropyTab);
    startJob(entropy, [this, size](const QVector<JobRowEntry> &rows) {
        QVector<float> blocks;
        double sum = 0;
        int high = 0;
        for (const JobRowEntry &r : rows) {
            const float v = r.s1.toFloat();
            blocks.push_back(v);
            sum += v;
            if (v >= kSuspiciousEntropy) ++high;
        }
        m_entropy->setData(blocks, size);
        const double mean = blocks.isEmpty() ? 0.0 : sum / blocks.size();
        m_entropyLabel->setText(QStringLiteral("Average %1 bits/byte; %2 of %3 blocks look compressed or encrypted")
                                    .arg(mean, 0, 'f', 2).arg(high).arg(blocks.size()));
        JobRequest histogram;
        histogram.kind = QStringLiteral("histogram");
        histogram.label = QStringLiteral("Byte histogram");
        histogram.b = size;
        startJob(histogram, [this](const QVector<JobRowEntry> &counts) {
            QVector<quint64> values(256, 0);
            for (const JobRowEntry &r : counts) {
                if (r.a < 256) values[static_cast<int>(r.a)] = r.b;
            }
            m_histogram->setData(values);
        });
    });
}


QWidget *AnalysisPanel::buildHashesTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *file = new QPushButton(QStringLiteral("Hash File"), page);
    auto *selection = new QPushButton(QStringLiteral("Hash Selection"), page);
    m_hashLabel = new QLabel(page);
    layout->addLayout(buttonRow(page, {file, selection, m_hashLabel}));
    m_hashTable = makeTable(page, {QStringLiteral("Algorithm"), QStringLiteral("Digest")});
    m_hashTable->setToolTip(QStringLiteral("Double-click a row to copy the digest"));
    layout->addWidget(m_hashTable);

    connect(file, &QPushButton::clicked, this, [this]() { runHashes(false); });
    connect(selection, &QPushButton::clicked, this, [this]() { runHashes(true); });
    connect(m_hashTable, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (!m_hashTable->item(row, 1)) return;
        QApplication::clipboard()->setText(m_hashTable->item(row, 1)->text());
        emit statusMessage(QStringLiteral("Copied the %1 digest").arg(m_hashTable->item(row, 0)->text()), 3000);
    });
    return page;
}

void AnalysisPanel::runHashes(bool selectionOnly) {
    if (!ready()) return;
    const quint64 start = selectionOnly ? m_selStart : 0;
    const quint64 length = selectionOnly ? m_selLength : m_bridge->fileSize();
    JobRequest request;
    request.kind = QStringLiteral("hash");
    request.label = selectionOnly ? QStringLiteral("Hashing selection") : QStringLiteral("Hashing file");
    request.a = start;
    request.b = length;
    showTab(HashesTab);
    startJob(request, [this, selectionOnly, start, length](const QVector<JobRowEntry> &rows) {
        m_hashTable->setRowCount(0);
        for (const JobRowEntry &e : rows) {
            const int row = m_hashTable->rowCount();
            m_hashTable->insertRow(row);
            m_hashTable->setItem(row, 0, cell(e.s1));
            m_hashTable->setItem(row, 1, cell(e.s2));
        }
        m_hashLabel->setText(selectionOnly
                                 ? QStringLiteral("%1 byte(s) at %2").arg(length).arg(formatOffset(start))
                                 : QStringLiteral("Whole file, %1").arg(formatSize(length)));
        m_hashTable->resizeColumnToContents(0);
    });
}


QWidget *AnalysisPanel::buildStringsTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);

    m_minLength = new QSpinBox(page);
    m_minLength->setRange(3, 64);
    m_minLength->setValue(5);
    m_minLength->setPrefix(QStringLiteral("min "));
    m_wide = new QCheckBox(QStringLiteral("UTF-16"), page);
    m_wide->setChecked(true);
    auto *scan = new QPushButton(QStringLiteral("Scan"), page);
    m_kind = new QComboBox(page);
    m_kind->addItems({QStringLiteral("All strings"), QStringLiteral("Indicators only"),
                      QStringLiteral("URL"), QStringLiteral("Email"), QStringLiteral("IPv4"),
                      QStringLiteral("Domain"), QStringLiteral("Path"), QStringLiteral("Registry")});
    m_filter = new QLineEdit(page);
    m_filter->setPlaceholderText(QStringLiteral("filter text"));
    m_filter->setClearButtonEnabled(true);
    auto *exportBtn = new QPushButton(QStringLiteral("Export Indicators..."), page);
    m_stringLabel = new QLabel(page);

    auto *row = new QHBoxLayout;
    for (QWidget *w : QList<QWidget *>{m_minLength, m_wide, scan, m_kind}) row->addWidget(w);
    row->addWidget(m_filter, 1);
    row->addWidget(exportBtn);
    layout->addLayout(row);
    layout->addWidget(m_stringLabel);

    m_stringTable = makeTable(page, {QStringLiteral("Offset"), QStringLiteral("Kind"),
                                     QStringLiteral("Enc"), QStringLiteral("Text")});
    layout->addWidget(m_stringTable);

    connect(scan, &QPushButton::clicked, this, [this]() { runStrings(); });
    connect(m_kind, &QComboBox::currentIndexChanged, this, [this]() { applyStringFilter(); });
    connect(m_filter, &QLineEdit::textChanged, this, [this]() { applyStringFilter(); });
    connect(exportBtn, &QPushButton::clicked, this, [this]() { exportIndicators(); });
    connect(m_stringTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_stringTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::runStrings() {
    if (!ready()) return;
    constexpr int kLimit = 50000;
    JobRequest request;
    request.kind = QStringLiteral("strings");
    request.label = QStringLiteral("Scanning for strings");
    request.a = static_cast<quint64>(m_minLength->value());
    request.b = kLimit;
    request.flag = m_wide->isChecked();
    showTab(StringsTab);
    startJob(request, [this](const QVector<JobRowEntry> &hits) {
        m_stringTable->setUpdatesEnabled(false);
        m_stringTable->setRowCount(static_cast<int>(hits.size()));
        int indicators = 0;
        for (int i = 0; i < hits.size(); ++i) {
            const JobRowEntry &s = hits[i];
            m_stringTable->setItem(i, 0, cell(formatOffset(s.a), s.a, s.b));
            m_stringTable->setItem(i, 1, cell(s.s2));
            m_stringTable->setItem(i, 2, cell(s.flag ? QStringLiteral("UTF-16") : QStringLiteral("ASCII")));
            m_stringTable->setItem(i, 3, cell(s.s1.left(400)));
            if (!s.s2.isEmpty()) ++indicators;
        }
        m_stringTable->resizeColumnsToContents();
        m_stringTable->setUpdatesEnabled(true);
        m_stringLabel->setText(QStringLiteral("%1 string(s), %2 indicator(s)%3")
                                   .arg(hits.size())
                                   .arg(indicators)
                                   .arg(hits.size() >= kLimit ? QStringLiteral(" - limit reached, raise the minimum length") : QString()));
        applyStringFilter();
    });
}

void AnalysisPanel::applyStringFilter() {
    const int mode = m_kind->currentIndex();
    const QString wanted = m_kind->currentText();
    const QString needle = m_filter->text();
    for (int row = 0; row < m_stringTable->rowCount(); ++row) {
        const QString kind = m_stringTable->item(row, 1)->text();
        bool show = true;
        if (mode == 1) show = !kind.isEmpty();
        else if (mode >= 2) show = (kind == wanted);
        if (show && !needle.isEmpty()) {
            show = m_stringTable->item(row, 3)->text().contains(needle, Qt::CaseInsensitive);
        }
        m_stringTable->setRowHidden(row, !show);
    }
}

void AnalysisPanel::exportIndicators() {
    if (m_stringTable->rowCount() == 0) {
        emit statusMessage(QStringLiteral("Scan first"), 3000);
        return;
    }
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Export Indicators"),
                                                      QStringLiteral("indicators.tsv"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (Bridge::isOpenPath(path) || !file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        emit statusMessage(QStringLiteral("Cannot write %1").arg(path), 4000);
        return;
    }
    QTextStream out(&file);
    out << "offset\tkind\ttext\n";
    int count = 0;
    for (int row = 0; row < m_stringTable->rowCount(); ++row) {
        const QString kind = m_stringTable->item(row, 1)->text();
        if (kind.isEmpty() || m_stringTable->isRowHidden(row)) continue;
        out << m_stringTable->item(row, 0)->text() << '\t' << kind << '\t'
            << m_stringTable->item(row, 3)->text() << '\n';
        ++count;
    }
    emit statusMessage(QStringLiteral("Exported %1 indicator(s)").arg(count), 4000);
}


QWidget *AnalysisPanel::buildCarveTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *scan = new QPushButton(QStringLiteral("Scan for Files"), page);
    auto *extract = new QPushButton(QStringLiteral("Extract Selected..."), page);
    auto *extractAll = new QPushButton(QStringLiteral("Extract All..."), page);
    m_carveLabel = new QLabel(page);
    layout->addLayout(buttonRow(page, {scan, extract, extractAll, m_carveLabel}));
    m_carveTable = makeTable(page, {QStringLiteral("Offset"), QStringLiteral("Size"), QStringLiteral("Type")});
    layout->addWidget(m_carveTable);

    connect(scan, &QPushButton::clicked, this, [this]() { runCarve(); });
    connect(extract, &QPushButton::clicked, this, [this]() { extractCarved(false); });
    connect(extractAll, &QPushButton::clicked, this, [this]() { extractCarved(true); });
    connect(m_carveTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_carveTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::runCarve() {
    if (!ready()) return;
    JobRequest request;
    request.kind = QStringLiteral("carve");
    request.label = QStringLiteral("Carving files");
    request.a = 20000;
    showTab(CarveTab);
    startJob(request, [this](const QVector<JobRowEntry> &rows) {
        m_carved.clear();
        for (const JobRowEntry &r : rows) m_carved.push_back({r.a, r.b, r.s1, r.s2});
        m_carveTable->setRowCount(static_cast<int>(m_carved.size()));
        for (int i = 0; i < m_carved.size(); ++i) {
            const CarveEntry &c = m_carved[i];
            m_carveTable->setItem(i, 0, cell(formatOffset(c.offset), c.offset, c.size));
            m_carveTable->setItem(i, 1, cell(formatSize(c.size)));
            m_carveTable->setItem(i, 2, cell(c.kind));
        }
        m_carveTable->resizeColumnsToContents();
        m_carveLabel->setText(QStringLiteral("%1 file(s) found by signature%2")
                                  .arg(m_carved.size())
                                  .arg(m_carved.size() >= 20000 ? QStringLiteral(" (limit reached; there may be more)") : QString()));
    });
}

void AnalysisPanel::extractCarved(bool all) {
    if (!m_bridge || m_carved.isEmpty()) {
        emit statusMessage(QStringLiteral("Scan for files first"), 3000);
        return;
    }
    QList<int> rows;
    if (all) {
        for (int i = 0; i < m_carved.size(); ++i) rows.push_back(i);
    } else {
        const auto selected = m_carveTable->selectionModel()->selectedRows();
        for (const QModelIndex &index : selected) rows.push_back(index.row());
    }
    if (rows.isEmpty()) {
        emit statusMessage(QStringLiteral("Select one or more rows"), 3000);
        return;
    }
    const QString dir = QFileDialog::getExistingDirectory(this, QStringLiteral("Extract To"));
    if (dir.isEmpty()) return;
    WaitCursor wait;
    int written = 0;
    for (const int row : rows) {
        const CarveEntry &c = m_carved[row];
        const QString name = QStringLiteral("carved_%1_%2.%3")
                                 .arg(c.offset, 8, 16, QLatin1Char('0'))
                                 .arg(row, 4, 10, QLatin1Char('0'))
                                 .arg(c.ext);
        if (m_bridge->exportRange(QDir(dir).filePath(name), c.offset, c.size) >= 0) ++written;
    }
    emit statusMessage(QStringLiteral("Extracted %1 of %2 file(s) to %3").arg(written).arg(rows.size()).arg(dir), 6000);
}


QWidget *AnalysisPanel::buildBookmarksTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *add = new QPushButton(QStringLiteral("Add at Selection"), page);
    auto *rename = new QPushButton(QStringLiteral("Rename"), page);
    auto *remove = new QPushButton(QStringLiteral("Delete"), page);
    auto *exportBtn = new QPushButton(QStringLiteral("Export JSON..."), page);
    layout->addLayout(buttonRow(page, {add, rename, remove, exportBtn}));
    m_bookmarkTable = makeTable(page, {QStringLiteral("Offset"), QStringLiteral("Length"), QStringLiteral("Name")});
    layout->addWidget(m_bookmarkTable);

    connect(add, &QPushButton::clicked, this, [this]() { addBookmarkAtSelection(); });
    connect(rename, &QPushButton::clicked, this, [this]() {
        const int row = m_bookmarkTable->currentRow();
        if (!m_bridge || row < 0) return;
        bool ok = false;
        const QString name = QInputDialog::getText(this, QStringLiteral("Rename Bookmark"), QStringLiteral("Name:"),
                                                   QLineEdit::Normal, m_bridge->bookmarks().value(row).name, &ok);
        if (ok) m_bridge->renameBookmark(row, name);
    });
    connect(remove, &QPushButton::clicked, this, [this]() {
        const int row = m_bookmarkTable->currentRow();
        if (m_bridge && row >= 0) m_bridge->removeBookmark(row);
    });
    connect(exportBtn, &QPushButton::clicked, this, [this]() {
        if (!m_bridge) return;
        const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Export Bookmarks"),
                                                          QStringLiteral("bookmarks.json"));
        if (path.isEmpty()) return;
        emit statusMessage(m_bridge->exportBookmarks(path) ? QStringLiteral("Bookmarks exported")
                                                           : QStringLiteral("Could not write the file"), 4000);
    });
    connect(m_bookmarkTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_bookmarkTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::addBookmarkAtSelection() {
    if (!m_bridge || m_bridge->fileSize() == 0) {
        emit statusMessage(QStringLiteral("Open a non-empty file first"), 3000);
        return;
    }
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("Add Bookmark"),
        QStringLiteral("Name for %1 (%2 byte(s)):").arg(formatOffset(m_selStart)).arg(m_selLength),
        QLineEdit::Normal, QString(), &ok);
    if (!ok) return;
    Bookmark b;
    b.offset = m_selStart;
    b.length = std::max<quint64>(1, m_selLength);
    b.name = name;
    m_bridge->addBookmark(b);
    showTab(BookmarksTab);
}

void AnalysisPanel::refreshBookmarks() {
    m_bookmarkTable->setRowCount(0);
    if (!m_bridge) return;
    const QVector<Bookmark> &list = m_bridge->bookmarks();
    m_bookmarkTable->setRowCount(static_cast<int>(list.size()));
    for (int i = 0; i < list.size(); ++i) {
        m_bookmarkTable->setItem(i, 0, cell(formatOffset(list[i].offset), list[i].offset, list[i].length));
        m_bookmarkTable->setItem(i, 1, cell(QString::number(list[i].length)));
        m_bookmarkTable->setItem(i, 2, cell(list[i].name));
    }
    m_bookmarkTable->resizeColumnsToContents();
}


QWidget *AnalysisPanel::buildResultsTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    m_resultLabel = new QLabel(page);
    layout->addWidget(m_resultLabel);
    m_resultTable = makeTable(page, {QStringLiteral("File"), QStringLiteral("Offset"), QStringLiteral("Bytes")});
    layout->addWidget(m_resultTable);
    connect(m_resultTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        if (row < 0 || row >= m_results.size()) return;
        const ResultRow &r = m_results[row];
        if (r.bridge && r.bridge != m_bridge) {
            emit gotoFileRequested(r.bridge, r.offset, r.length);
        } else {
            emit gotoRequested(r.offset, r.length);
        }
    });
    return page;
}

void AnalysisPanel::showResults(const QVector<ResultRow> &rows) {
    m_results = rows;
    m_resultTable->setUpdatesEnabled(false);
    m_resultTable->setRowCount(static_cast<int>(rows.size()));
    QSet<QString> files;
    for (int i = 0; i < rows.size(); ++i) {
        const ResultRow &r = rows[i];
        const QString name = r.bridge ? QFileInfo(r.bridge->filePath()).fileName() : QString();
        files.insert(name);
        const QByteArray bytes = r.bridge ? r.bridge->readSlice(r.offset, static_cast<int>(std::min<quint64>(r.length, 24))) : QByteArray();
        m_resultTable->setItem(i, 0, cell(name, r.offset, r.length));
        m_resultTable->setItem(i, 1, cell(formatOffset(r.offset)));
        m_resultTable->setItem(i, 2, cell(hexPreview(bytes)));
    }
    m_resultTable->resizeColumnsToContents();
    m_resultTable->setUpdatesEnabled(true);
    m_resultLabel->setText(files.size() > 1 ? QStringLiteral("%1 match(es) in %2 files").arg(rows.size()).arg(files.size())
                                            : QStringLiteral("%1 match(es)").arg(rows.size()));
    showTab(ResultsTab);
}


QWidget *AnalysisPanel::buildCompareTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *choose = new QPushButton(QStringLiteral("Compare with File..."), page);
    auto *clear = new QPushButton(QStringLiteral("Clear"), page);
    m_compareLabel = new QLabel(page);
    layout->addLayout(buttonRow(page, {choose, clear, m_compareLabel}));
    m_compareTable = makeTable(page, {QStringLiteral("Offset"), QStringLiteral("Length")});
    layout->addWidget(m_compareTable);

    connect(choose, &QPushButton::clicked, this, [this]() { runCompare(); });
    connect(clear, &QPushButton::clicked, this, [this]() {
        m_compareTable->setRowCount(0);
        m_compareLabel->clear();
        emit diffChanged({});
    });
    connect(m_compareTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_compareTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::runCompare() {
    if (!ready()) return;
    const QString path = QFileDialog::getOpenFileName(this, QStringLiteral("Compare With"));
    if (path.isEmpty()) return;
    JobRequest request;
    request.kind = QStringLiteral("compare");
    request.label = QStringLiteral("Comparing with %1").arg(QFileInfo(path).fileName());
    request.text = path;
    request.a = 20000;
    showTab(CompareTab);
    startJob(request, [this, path](const QVector<JobRowEntry> &rows) {
        QVector<RangeEntry> ranges;
        quint64 total = 0;
        m_compareTable->setRowCount(static_cast<int>(rows.size()));
        for (int i = 0; i < rows.size(); ++i) {
            ranges.push_back({rows[i].a, rows[i].b});
            total += rows[i].b;
            m_compareTable->setItem(i, 0, cell(formatOffset(rows[i].a), rows[i].a, rows[i].b));
            m_compareTable->setItem(i, 1, cell(QString::number(rows[i].b)));
        }
        m_compareLabel->setText(rows.isEmpty()
                                    ? QStringLiteral("Identical to %1").arg(QFileInfo(path).fileName())
                                    : QStringLiteral("%1 difference(s), %2 byte(s) vs %3")
                                          .arg(rows.size()).arg(total).arg(QFileInfo(path).fileName()));
        emit diffChanged(ranges);
    });
}

// ----------------------------------------------------------- disassembly

QWidget *AnalysisPanel::buildDisassemblyTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);

    m_arch = new QComboBox(page);
    m_arch->addItems({QStringLiteral("x86-64"), QStringLiteral("x86 (32-bit)")});
    m_arch->setCurrentIndex(Prefs::instance().values().arch64 ? 0 : 1);
    m_baseAddress = new QLineEdit(page);
    m_baseAddress->setPlaceholderText(QStringLiteral("address of the first byte (hex); default = file offset"));
    auto *run = new QPushButton(QStringLiteral("Disassemble"), page);
    run->setToolTip(QStringLiteral("Disassembles the selection, or 512 bytes from the cursor when "
                                   "nothing is selected"));
    auto *top = new QHBoxLayout;
    top->addWidget(m_arch);
    top->addWidget(m_baseAddress, 1);
    top->addWidget(run);
    layout->addLayout(top);

    m_disTable = makeTable(page, {QStringLiteral("Offset"), QStringLiteral("Bytes"), QStringLiteral("Instruction")});
    layout->addWidget(m_disTable, 3);

    m_asmEdit = new QPlainTextEdit(page);
    m_asmEdit->setPlaceholderText(QStringLiteral("Assemble: one instruction per line, e.g.\nmov eax, 1\nxor eax, eax\nret\njmp 0x401000"));
    m_asmEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_asmEdit->setMaximumHeight(90);
    layout->addWidget(m_asmEdit);
    auto *assemble = new QPushButton(QStringLiteral("Assemble (basic)"), page);
    auto *overwrite = new QPushButton(QStringLiteral("Overwrite at Selection"), page);
    auto *insert = new QPushButton(QStringLiteral("Insert at Selection"), page);
    m_asmLabel = new QLabel(page);
    m_asmLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addLayout(buttonRow(page, {assemble, overwrite, insert}));
    layout->addWidget(m_asmLabel);

    connect(run, &QPushButton::clicked, this, [this]() { runDisassemble(); });
    connect(assemble, &QPushButton::clicked, this, [this]() { assembleInto(0); });
    connect(overwrite, &QPushButton::clicked, this, [this]() { assembleInto(1); });
    connect(insert, &QPushButton::clicked, this, [this]() { assembleInto(2); });
    connect(m_disTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_disTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::runDisassemble() {
    if (!ready()) return;
    WaitCursor wait;
    const quint64 start = m_selStart;
    const int length = m_selLength > 1 ? static_cast<int>(std::min<quint64>(m_selLength, 65536)) : 512;
    quint64 address = start;
    if (!m_baseAddress->text().trimmed().isEmpty() &&
        !parseOffsetText(m_baseAddress->text(), start, &address)) {
        emit statusMessage(QStringLiteral("The base address is not a valid hex number"), 4000);
        return;
    }
    const QVector<InsnEntry> list = m_bridge->disassemble(start, length, m_arch->currentIndex() == 0, address);
    m_disTable->setRowCount(static_cast<int>(list.size()));
    for (int i = 0; i < list.size(); ++i) {
        m_disTable->setItem(i, 0, cell(formatOffset(list[i].offset), list[i].offset, list[i].length));
        m_disTable->setItem(i, 1, cell(list[i].bytes));
        m_disTable->setItem(i, 2, cell(list[i].text));
    }
    m_disTable->resizeColumnsToContents();
    emit statusMessage(QStringLiteral("%1 instruction(s) from %2").arg(list.size()).arg(formatOffset(start)), 4000);
    showTab(DisassemblyTab);
}

void AnalysisPanel::assembleInto(int mode) {
    if (!m_bridge) return;
    quint64 address = m_selStart;
    if (!m_baseAddress->text().trimmed().isEmpty() &&
        !parseOffsetText(m_baseAddress->text(), m_selStart, &address)) {
        m_asmLabel->setText(QStringLiteral("The base address is not a valid hex number"));
        return;
    }
    QString error;
    const QByteArray bytes = Bridge::assemble(m_asmEdit->toPlainText(), address, m_arch->currentIndex() == 0, &error);
    if (bytes.isEmpty()) {
        m_asmLabel->setText(error);
        return;
    }
    m_asmLabel->setText(QStringLiteral("%1 byte(s): %2").arg(bytes.size()).arg(hexPreview(bytes)));
    if (mode == 1) {
        if (m_bridge->overwriteBytes(m_selStart, bytes)) {
            emit statusMessage(QStringLiteral("Overwrote %1 byte(s) at %2").arg(bytes.size()).arg(formatOffset(m_selStart)), 4000);
        }
    } else if (mode == 2) {
        if (m_bridge->insertBytes(m_selStart, bytes)) {
            emit statusMessage(QStringLiteral("Inserted %1 byte(s) at %2").arg(bytes.size()).arg(formatOffset(m_selStart)), 4000);
        }
    }
}

// ----------------------------------------------------------------- rules

QWidget *AnalysisPanel::buildRulesTab() {
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    m_ruleEdit = new QPlainTextEdit(page);
    m_ruleEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_ruleEdit->setPlainText(QStringLiteral(
        "rule windows_executable {\n"
        "    strings:\n"
        "        $mz  = { 4D 5A ?? ?? }\n"
        "        $pe  = \"PE\"\n"
        "        $api = \"VirtualAlloc\" nocase\n"
        "    condition:\n"
        "        $mz at_start and $pe and filesize < 50mb\n"
        "}\n\n"
        "rule contains_url {\n"
        "    strings:\n"
        "        $http  = \"http://\" nocase\n"
        "        $https = \"https://\" nocase\n"
        "    condition:\n"
        "        any of them\n"
        "}\n"));
    layout->addWidget(m_ruleEdit, 2);

    auto *scan = new QPushButton(QStringLiteral("Scan File"), page);
    auto *load = new QPushButton(QStringLiteral("Load Rules..."), page);
    auto *save = new QPushButton(QStringLiteral("Save Rules..."), page);
    m_ruleLabel = new QLabel(page);
    layout->addLayout(buttonRow(page, {scan, load, save, m_ruleLabel}));
    m_ruleTable = makeTable(page, {QStringLiteral("Rule"), QStringLiteral("String"), QStringLiteral("Offset"), QStringLiteral("Length")});
    layout->addWidget(m_ruleTable, 3);

    connect(scan, &QPushButton::clicked, this, [this]() { runRules(); });
    connect(load, &QPushButton::clicked, this, [this]() {
        const QString path = QFileDialog::getOpenFileName(this, QStringLiteral("Load Rules"), QString(),
                                                          QStringLiteral("Rules (*.yar *.yara *.txt);;All files (*)"));
        if (path.isEmpty()) return;
        QFile file(path);
        if (file.open(QIODevice::ReadOnly | QIODevice::Text)) m_ruleEdit->setPlainText(QString::fromUtf8(file.readAll()));
    });
    connect(save, &QPushButton::clicked, this, [this]() {
        const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Save Rules"), QStringLiteral("rules.yar"));
        if (path.isEmpty()) return;
        QFile file(path);
        if (!Bridge::isOpenPath(path) && file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) file.write(m_ruleEdit->toPlainText().toUtf8());
    });
    connect(m_ruleTable, &QTableWidget::cellClicked, this, [this](int row, int) {
        quint64 offset = 0, length = 0;
        rowRange(m_ruleTable, row, &offset, &length);
        emit gotoRequested(offset, length);
    });
    return page;
}

void AnalysisPanel::runRules() {
    if (!ready()) return;
    JobRequest request;
    request.kind = QStringLiteral("rules");
    request.label = QStringLiteral("Scanning with rules");
    request.text = m_ruleEdit->toPlainText();
    showTab(RulesTab);
    m_ruleLabel->clear();
    startJob(request, [this](const QVector<JobRowEntry> &hits) {
        m_ruleTable->setRowCount(static_cast<int>(hits.size()));
        QSet<QString> matched;
        for (int i = 0; i < hits.size(); ++i) {
            const JobRowEntry &h = hits[i];
            matched.insert(h.s1);
            m_ruleTable->setItem(i, 0, cell(h.s1, h.a, h.b));
            m_ruleTable->setItem(i, 1, cell(h.s2));
            m_ruleTable->setItem(i, 2, cell(h.s2.isEmpty() ? QString() : formatOffset(h.a)));
            m_ruleTable->setItem(i, 3, cell(h.s2.isEmpty() ? QString() : QString::number(h.b)));
        }
        m_ruleTable->resizeColumnsToContents();
        m_ruleLabel->setText(matched.isEmpty() ? QStringLiteral("No rule matched")
                                               : QStringLiteral("%1 rule(s) matched, %2 string hit(s)").arg(matched.size()).arg(hits.size()));
    });
}
