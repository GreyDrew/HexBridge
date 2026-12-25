#include "Panels.h"

#include "Common.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QtEndian>

#include <cstring>
#include <type_traits>





InspectorPanel::InspectorPanel(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(4, 4, 4, 4);

    m_info = new QLabel(QStringLiteral("No data"), this);
    layout->addWidget(m_info);

    m_table = new QTableWidget(0, 3, this);
    m_table->setHorizontalHeaderLabels(
        {QStringLiteral("Type"), QStringLiteral("Little endian"), QStringLiteral("Big endian")});
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_table->verticalHeader()->setVisible(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionMode(QAbstractItemView::NoSelection);
    m_table->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    layout->addWidget(m_table);
}

void InspectorPanel::clear() {
    m_table->setRowCount(0);
    m_info->setText(QStringLiteral("No data"));
}

void InspectorPanel::addRow(const QString &label, const QString &little, const QString &big) {
    const int row = m_table->rowCount();
    m_table->insertRow(row);
    m_table->setItem(row, 0, new QTableWidgetItem(label));
    m_table->setItem(row, 1, new QTableWidgetItem(little));
    m_table->setItem(row, 2, new QTableWidgetItem(big));
}

void InspectorPanel::updateSelection(const QByteArray &rawData, quint64 offset) {
    m_table->setRowCount(0);
    if (rawData.isEmpty()) {
        m_info->setText(QStringLiteral("No data"));
        return;
    }
    m_info->setText(QStringLiteral("At %1 (%2 byte(s) available)")
                        .arg(formatOffset(offset))
                        .arg(rawData.size()));

    const auto *p = reinterpret_cast<const uchar *>(rawData.constData());
    const int n = static_cast<int>(rawData.size());

    // Integers: the tag argument only selects the type.
    auto addInt = [&](const char *label, auto tag) {
        Q_UNUSED(tag)
        using T = decltype(tag);
        if (n < static_cast<int>(sizeof(T))) return;
        const T little = qFromLittleEndian<T>(p);
        if constexpr (sizeof(T) == 1) {
            addRow(QLatin1String(label), QString::number(little), QStringLiteral("-"));
        } else {
            const T big = qFromBigEndian<T>(p);
            addRow(QLatin1String(label), QString::number(little), QString::number(big));
        }
    };

    // Floating point: reinterpret the byte-swapped integer bit pattern.
    auto addFloat = [&](const char *label, auto tag) {
        Q_UNUSED(tag)
        using F = decltype(tag);
        using U = std::conditional_t<sizeof(F) == 4, quint32, quint64>;
        if (n < static_cast<int>(sizeof(F))) return;
        const U littleBits = qFromLittleEndian<U>(p);
        const U bigBits = qFromBigEndian<U>(p);
        F little;
        F big;
        std::memcpy(&little, &littleBits, sizeof(F));
        std::memcpy(&big, &bigBits, sizeof(F));
        const int precision = sizeof(F) == 4 ? 9 : 17;
        addRow(QLatin1String(label), QString::number(static_cast<double>(little), 'g', precision),
               QString::number(static_cast<double>(big), 'g', precision));
    };

    addInt("uint8", quint8{});
    addInt("int8", qint8{});
    addInt("uint16", quint16{});
    addInt("int16", qint16{});
    addInt("uint32", quint32{});
    addInt("int32", qint32{});
    addInt("uint64", quint64{});
    addInt("int64", qint64{});
    addFloat("float32", float{});
    addFloat("float64", double{});

    addRow(QStringLiteral("binary (u8)"),
           QString::number(p[0], 2).rightJustified(8, QLatin1Char('0')), QStringLiteral("-"));

    QString text;
    const int shown = qMin(n, 16);
    text.reserve(shown);
    for (int i = 0; i < shown; ++i) {
        text += (p[i] >= 32 && p[i] <= 126) ? QChar::fromLatin1(static_cast<char>(p[i]))
                                            : QChar::fromLatin1('.');
    }
    addRow(QStringLiteral("text"), text, QStringLiteral("-"));
}



namespace {
constexpr int kOffsetRole = Qt::UserRole;
constexpr int kSizeRole = Qt::UserRole + 1;
} // namespace

StructurePanel::StructurePanel(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->addWidget(new QLabel(QStringLiteral("Click to select bytes; double-click code to disassemble"), this));

    m_tree = new QTreeWidget(this);
    m_tree->setColumnCount(5);
    m_tree->setHeaderLabels({QStringLiteral("Field"), QStringLiteral("Value"),
                             QStringLiteral("Offset"), QStringLiteral("Size"),
                             QStringLiteral("Type")});
    m_tree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_tree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_tree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_tree->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_tree->header()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_tree->setRootIsDecorated(true);
    layout->addWidget(m_tree);

    auto activate = [this](QTreeWidgetItem *item, int) {
        const QVariant offset = item->data(0, kOffsetRole);
        if (!offset.isValid()) return; // the title row
        emit fieldActivated(offset.toULongLong(), item->data(0, kSizeRole).toULongLong());
    };
    connect(m_tree, &QTreeWidget::itemClicked, this, activate);
    connect(m_tree, &QTreeWidget::itemActivated, this, activate);
    connect(m_tree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *item, int) {
        if (item->text(4) != QStringLiteral("code")) return;
        emit disassembleRequested(item->data(0, kOffsetRole).toULongLong(),
                                  item->data(0, kSizeRole).toULongLong());
    });
}

void StructurePanel::clear() {
    m_tree->clear();
}

void StructurePanel::setFields(const QString &parserName, const QVector<ParsedFieldInfo> &fields) {
    m_tree->clear();
    auto *root = new QTreeWidgetItem(m_tree);
    root->setText(0, parserName);
    root->setFirstColumnSpanned(true);

    for (const auto &f : fields) {
        auto *item = new QTreeWidgetItem(root);
        item->setText(0, f.name);
        item->setText(1, f.value);
        item->setText(2, formatOffset(f.offset));
        item->setText(3, QString::number(f.size));
        item->setText(4, f.typeName);
        item->setData(0, kOffsetRole, QVariant::fromValue<qulonglong>(f.offset));
        item->setData(0, kSizeRole, QVariant::fromValue<qulonglong>(f.size));
    }
    m_tree->expandAll();
}


namespace {
enum Mode { HexMode = 0, Utf8Mode = 1, Utf16Mode = 2, RegexMode = 3 };
}

FindBar::FindBar(QWidget *parent) : QWidget(parent) {
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(6, 4, 6, 4);
    outer->setSpacing(4);

    auto *row = new QHBoxLayout;
    row->addWidget(new QLabel(QStringLiteral("Find:"), this));

    m_mode = new QComboBox(this);
    m_mode->addItem(QStringLiteral("Hex"));
    m_mode->addItem(QStringLiteral("Text (UTF-8)"));
    m_mode->addItem(QStringLiteral("Text (UTF-16LE)"));
    m_mode->addItem(QStringLiteral("Regex (bytes)"));
    row->addWidget(m_mode);

    m_input = new QLineEdit(this);
    m_input->setClearButtonEnabled(true);
    row->addWidget(m_input, 1);

    auto *previous = new QPushButton(QStringLiteral("Previous"), this);
    auto *next = new QPushButton(QStringLiteral("Next"), this);
    auto *all = new QPushButton(QStringLiteral("Find All"), this);
    m_allFiles = new QCheckBox(QStringLiteral("All open files"), this);
    m_allFiles->setToolTip(QStringLiteral("Find All searches every open file"));
    auto *toggle = new QPushButton(QStringLiteral("Replace..."), this);
    toggle->setCheckable(true);
    row->addWidget(previous);
    row->addWidget(next);
    row->addWidget(all);
    row->addWidget(m_allFiles);
    row->addWidget(toggle);
    outer->addLayout(row);

    m_replaceRow = new QWidget(this);
    auto *rrow = new QHBoxLayout(m_replaceRow);
    rrow->setContentsMargins(0, 0, 0, 0);
    rrow->addWidget(new QLabel(QStringLiteral("Replace with:"), m_replaceRow));
    m_replace = new QLineEdit(m_replaceRow);
    m_replace->setClearButtonEnabled(true);
    rrow->addWidget(m_replace, 1);
    auto *replaceOne = new QPushButton(QStringLiteral("Replace"), m_replaceRow);
    auto *replaceEvery = new QPushButton(QStringLiteral("Replace All"), m_replaceRow);
    rrow->addWidget(replaceOne);
    rrow->addWidget(replaceEvery);
    outer->addWidget(m_replaceRow);
    m_replaceRow->setVisible(false);

    updatePlaceholder();

    connect(m_mode, &QComboBox::currentIndexChanged, this, [this]() { updatePlaceholder(); });
    connect(toggle, &QPushButton::toggled, this, [this](bool on) { setReplaceVisible(on); });

    auto emitQuery = [this](auto signal) {
        FindQuery query;
        if (buildQuery(&query)) (this->*signal)(query);
    };
    connect(next, &QPushButton::clicked, this, [=]() { emitQuery(&FindBar::findNextRequested); });
    connect(m_input, &QLineEdit::returnPressed, this, [=]() { emitQuery(&FindBar::findNextRequested); });
    connect(previous, &QPushButton::clicked, this, [=]() { emitQuery(&FindBar::findPreviousRequested); });
    connect(all, &QPushButton::clicked, this, [=]() { emitQuery(&FindBar::findAllRequested); });
    connect(replaceOne, &QPushButton::clicked, this, [this]() {
        FindQuery query;
        QByteArray with;
        if (buildQuery(&query) && buildReplacement(&with)) emit replaceRequested(query, with);
    });
    connect(replaceEvery, &QPushButton::clicked, this, [this]() {
        FindQuery query;
        QByteArray with;
        if (buildQuery(&query) && buildReplacement(&with)) emit replaceAllRequested(query, with);
    });
}

void FindBar::focusInput() {
    m_input->setFocus();
    m_input->selectAll();
}

void FindBar::setReplaceVisible(bool visible) {
    m_replaceRow->setVisible(visible);
    if (visible) m_replace->setFocus();
}

bool FindBar::replaceVisible() const {
    return m_replaceRow->isVisibleTo(this);
}

void FindBar::updatePlaceholder() {
    switch (m_mode->currentIndex()) {
    case HexMode:
        m_input->setPlaceholderText(QStringLiteral("e.g. 7F 45 4C 46   or with wildcards: 4D 5A ?? ?? A?"));
        m_replace->setPlaceholderText(QStringLiteral("hex bytes, e.g. 90 90"));
        break;
    case Utf8Mode:
        m_input->setPlaceholderText(QStringLiteral("e.g. password"));
        m_replace->setPlaceholderText(QStringLiteral("replacement text"));
        break;
    case Utf16Mode:
        m_input->setPlaceholderText(QStringLiteral("e.g. Hello (searches 48 00 65 00 ...)"));
        m_replace->setPlaceholderText(QStringLiteral("replacement text (stored as UTF-16LE)"));
        break;
    default:
        m_input->setPlaceholderText(QStringLiteral("e.g. https?://[a-z0-9./-]+   or   (?i)passw(or)?d   or   \\x4D\\x5A.{2}"));
        m_replace->setPlaceholderText(QStringLiteral("Replace works in Hex and Text modes"));
        break;
    }
}

bool FindBar::encode(const QString &text, bool allowWildcards, QByteArray *bytes,
                     QByteArray *mask, QString *error) const {
    mask->clear();
    switch (m_mode->currentIndex()) {
    case HexMode:
        return parseHexPattern(text, allowWildcards, bytes, mask, error);
    case Utf8Mode:
        *bytes = text.toUtf8();
        break;
    default:
        bytes->clear();
        for (const QChar c : text) {
            const ushort u = c.unicode();
            bytes->append(static_cast<char>(u & 0xFF));
            bytes->append(static_cast<char>((u >> 8) & 0xFF));
        }
        break;
    }
    if (bytes->isEmpty()) {
        *error = QStringLiteral("Enter a pattern to search for");
        return false;
    }
    return true;
}

bool FindBar::buildQuery(FindQuery *query) {
    query->allFiles = m_allFiles->isChecked();
    QString error;
    if (m_mode->currentIndex() == RegexMode) {
        query->isRegex = true;
        query->regex = m_input->text();
        error = query->regex.isEmpty() ? QStringLiteral("Enter a regular expression")
                                       : Bridge::regexError(query->regex);
        if (!error.isEmpty()) {
            emit invalidPattern(error);
            return false;
        }
        return true;
    }
    query->isRegex = false;
    if (!encode(m_input->text(), true, &query->needle, &query->mask, &error)) {
        emit invalidPattern(error);
        return false;
    }
    return true;
}

bool FindBar::buildReplacement(QByteArray *with) {
    if (m_mode->currentIndex() == RegexMode) {
        emit invalidPattern(QStringLiteral("Replace works in Hex and Text modes, not Regex"));
        return false;
    }
    QByteArray mask;
    QString error;
    if (m_replace->text().isEmpty()) {
        with->clear();
        return true;
    }
    if (!encode(m_replace->text(), false, with, &mask, &error)) {
        emit invalidPattern(error);
        return false;
    }
    return true;
}
