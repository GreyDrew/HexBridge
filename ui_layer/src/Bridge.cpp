#include "Bridge.h"

#include "hexbridge_bridge/lib.h"

#include <QCryptographicHash>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QSettings>

#include <algorithm>
#include <exception>
#include <vector>

namespace {

QString toQString(const rust::String &s) {
    return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size()));
}

rust::Slice<const uint8_t> toSlice(const QByteArray &bytes) {
    return rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t *>(bytes.constData()),
                                      static_cast<size_t>(bytes.size()));
}

rust::Str toStr(const QByteArray &utf8) {
    return rust::Str(utf8.constData(), static_cast<size_t>(utf8.size()));
}

} // namespace

namespace {
// Every Bridge alive, one per tab. Used only on the UI thread.
QSet<const Bridge *> &liveBridges() {
    static QSet<const Bridge *> bridges;
    return bridges;
}
} // namespace

Bridge::Bridge(QObject *parent)
    : QObject(parent), m_engine(hexbridge::new_engine()) {
    liveBridges().insert(this);
}

Bridge::~Bridge() { liveBridges().remove(this); }

bool Bridge::isOpenPath(const QString &path) {
    const QFileInfo target(path);
    if (!target.exists()) return false;
    for (const Bridge *bridge : liveBridges()) {
        const QString open = bridge->filePath();
        if (!open.isEmpty() && QFileInfo(open) == target) return true;
    }
    return false;
}

struct JobHandle::Impl {
    explicit Impl(rust::Box<hexbridge::Job> j) : job(std::move(j)) {}
    rust::Box<hexbridge::Job> job;
};

JobHandle::JobHandle(std::unique_ptr<Impl> impl) : m_impl(std::move(impl)) {}
JobHandle::~JobHandle() = default;

int JobHandle::progress() const {
    return static_cast<int>(hexbridge::job_progress(*m_impl->job));
}

bool JobHandle::isFinished() const {
    return hexbridge::job_is_finished(*m_impl->job);
}

bool JobHandle::wasCancelled() const {
    return hexbridge::job_was_cancelled(*m_impl->job);
}

void JobHandle::cancel() {
    hexbridge::job_cancel(*m_impl->job);
}

QString JobHandle::error() const {
    return toQString(hexbridge::job_error(*m_impl->job));
}

QVector<JobRowEntry> JobHandle::takeRows() {
    QVector<JobRowEntry> out;
    const auto rows = hexbridge::job_take_rows(*m_impl->job);
    out.reserve(static_cast<int>(rows.size()));
    for (const auto &r : rows) {
        JobRowEntry e;
        e.a = static_cast<quint64>(r.a);
        e.b = static_cast<quint64>(r.b);
        e.s1 = toQString(r.s1);
        e.s2 = toQString(r.s2);
        e.s3 = toQString(r.s3);
        e.flag = r.flag;
        out.push_back(e);
    }
    return out;
}

template <typename Op>
bool Bridge::edit(quint64 offset, Op &&op) {
    if (m_readOnly) {
        emit readOnlyBlocked();
        return false;
    }
    try {
        op();
        syncBookmarks();
        emit dataChanged(offset, fileSize());
        emit dirtyChanged(m_engine->is_dirty());
        emit historyChanged();
        return true;
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return false;
    }
}

void Bridge::setReadOnly(bool on) {
    if (on == m_readOnly) return;
    m_readOnly = on;
    emit readOnlyChanged(on);
}

std::unique_ptr<JobHandle> Bridge::startJob(const JobRequest &request) {
    try {
        const QByteArray kind = request.kind.toUtf8();
        const QByteArray text = request.text.toUtf8();
        auto box = m_engine->start_job(toStr(kind), toStr(text), toSlice(request.data),
                                       toSlice(request.mask), request.a, request.b, request.flag);
        return std::unique_ptr<JobHandle>(
            new JobHandle(std::make_unique<JobHandle::Impl>(std::move(box))));
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return nullptr;
    }
}

QString Bridge::regexError(const QString &pattern) {
    const QByteArray utf8 = pattern.toUtf8();
    return toQString(hexbridge::regex_error(toStr(utf8)));
}

QVector<RangeEntry> Bridge::regexNext(const QString &pattern, quint64 start, QString *error) const {
    QVector<RangeEntry> out;
    try {
        const QByteArray utf8 = pattern.toUtf8();
        for (const auto &r : m_engine->regex_next(toStr(utf8), start)) {
            out.push_back({static_cast<quint64>(r.offset), static_cast<quint64>(r.length)});
        }
    } catch (const std::exception &e) {
        if (error) *error = QString::fromUtf8(e.what());
    }
    return out;
}

QVector<RangeEntry> Bridge::regexPrevious(const QString &pattern, quint64 start, QString *error) const {
    QVector<RangeEntry> out;
    try {
        const QByteArray utf8 = pattern.toUtf8();
        for (const auto &r : m_engine->regex_prev(toStr(utf8), start)) {
            out.push_back({static_cast<quint64>(r.offset), static_cast<quint64>(r.length)});
        }
    } catch (const std::exception &e) {
        if (error) *error = QString::fromUtf8(e.what());
    }
    return out;
}

QString Bridge::reportOptions(bool json, const QString &caseName, const QString &examiner,
                              const QString &notes, const QString &version) const {
    const QChar us(0x1F);
    const QChar rs(0x1E);
    QStringList marks;
    for (const Bookmark &b : m_bookmarks) {
        QString name = b.name;
        name.replace(rs, QLatin1Char(' '));
        marks << QStringLiteral("%1|%2|%3").arg(b.offset).arg(b.length).arg(name);
    }
    const QStringList fields = {json ? QStringLiteral("json") : QStringLiteral("html"),
                                caseName, examiner, notes, version,
                                isDirty() ? QStringLiteral("1") : QStringLiteral("0"),
                                marks.join(rs)};
    return fields.join(us);
}

bool Bridge::loadFile(const QString &path) {
    try {
        const QByteArray utf8 = path.toUtf8();
        const auto meta = m_engine->load_file(toStr(utf8));
        loadBookmarks();
        pushBookmarks();
        emit fileLoaded(toQString(meta.path), meta.size);
        emit dirtyChanged(meta.is_dirty);
        emit historyChanged();
        emit bookmarksChanged();
        return true;
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return false;
    }
}

bool Bridge::saveFile() {
    if (m_readOnly) {
        emit readOnlyBlocked();
        return false;
    }
    try {
        m_engine->save_file();
        saveBookmarks();
        emit dataChanged(0, fileSize());
        emit dirtyChanged(false);
        emit historyChanged();
        return true;
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return false;
    }
}

quint64 Bridge::fileSize() const {
    return static_cast<quint64>(m_engine->file_size());
}

bool Bridge::isDirty() const {
    return m_engine->is_dirty();
}

QString Bridge::filePath() const {
    return toQString(m_engine->file_path());
}

QByteArray Bridge::readSlice(quint64 offset, int length) const {
    if (length <= 0) return {};
    try {
        const auto vec = m_engine->read_slice(static_cast<uint64_t>(offset),
                                              static_cast<size_t>(length));
        return QByteArray(reinterpret_cast<const char *>(vec.data()),
                          static_cast<qsizetype>(vec.size()));
    } catch (const std::exception &e) {
        qWarning() << "readSlice error:" << e.what();
        return {};
    }
}

QSet<quint64> Bridge::modifiedOffsets(quint64 offset, int length) const {
    QSet<quint64> out;
    if (length <= 0) return out;
    try {
        const auto vec = m_engine->modified_offsets(static_cast<uint64_t>(offset),
                                                    static_cast<size_t>(length));
        for (const uint64_t o : vec) out.insert(static_cast<quint64>(o));
    } catch (const std::exception &e) {
        qWarning() << "modifiedOffsets error:" << e.what();
    }
    return out;
}

bool Bridge::writeByte(quint64 offset, quint8 value) {
    return edit(offset, [&] { m_engine->write_byte(offset, value); });
}

bool Bridge::overwriteBytes(quint64 offset, const QByteArray &data) {
    return edit(offset, [&] { m_engine->overwrite_bytes(offset, toSlice(data)); });
}

bool Bridge::insertBytes(quint64 offset, const QByteArray &data) {
    return edit(offset, [&] { m_engine->insert_bytes(offset, toSlice(data)); });
}

bool Bridge::insertFill(quint64 offset, quint64 count, quint8 value) {
    return edit(offset, [&] { m_engine->insert_fill(offset, count, value); });
}

bool Bridge::deleteRange(quint64 offset, quint64 length) {
    return edit(offset, [&] { m_engine->delete_range(offset, length); });
}

bool Bridge::fillRange(quint64 offset, quint64 length, quint8 value) {
    return edit(offset, [&] { m_engine->fill_range(offset, length, value); });
}

bool Bridge::replaceBytes(quint64 offset, quint64 remove, const QByteArray &data) {
    return edit(offset, [&] { m_engine->replace_bytes(offset, remove, toSlice(data)); });
}

qint64 Bridge::replaceAll(const QByteArray &pattern, const QByteArray &mask,
                          const QByteArray &with, int limit) {
    qint64 count = -1;
    const bool ok = edit(0, [&] {
        count = static_cast<qint64>(m_engine->replace_all(
            toSlice(pattern), toSlice(mask), toSlice(with), static_cast<size_t>(limit)));
    });
    return ok ? count : -1;
}

bool Bridge::canUndo() const {
    return m_engine->can_undo();
}

bool Bridge::canRedo() const {
    return m_engine->can_redo();
}

qint64 Bridge::applyHistory(bool undo) {
    if (m_readOnly) {
        emit readOnlyBlocked();
        return -1;
    }
    try {
        const int64_t offset = undo ? m_engine->undo() : m_engine->redo();
        if (offset >= 0) {
            syncBookmarks();
            emit dataChanged(static_cast<quint64>(offset), fileSize());
            emit dirtyChanged(m_engine->is_dirty());
            emit historyChanged();
        }
        return static_cast<qint64>(offset);
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return -1;
    }
}

qint64 Bridge::undo() {
    return applyHistory(true);
}

qint64 Bridge::redo() {
    return applyHistory(false);
}

qint64 Bridge::findNext(const QByteArray &pattern, const QByteArray &mask,
                        quint64 startOffset) const {
    if (pattern.isEmpty()) return -1;
    try {
        return static_cast<qint64>(m_engine->find_next(toSlice(pattern), toSlice(mask),
                                                       static_cast<uint64_t>(startOffset)));
    } catch (const std::exception &e) {
        qWarning() << "findNext error:" << e.what();
        return -1;
    }
}

qint64 Bridge::findPrevious(const QByteArray &pattern, const QByteArray &mask,
                            quint64 startOffset) const {
    if (pattern.isEmpty()) return -1;
    try {
        return static_cast<qint64>(m_engine->find_prev(toSlice(pattern), toSlice(mask),
                                                       static_cast<uint64_t>(startOffset)));
    } catch (const std::exception &e) {
        qWarning() << "findPrevious error:" << e.what();
        return -1;
    }
}

QVector<quint64> Bridge::findAll(const QByteArray &pattern, const QByteArray &mask,
                                 int limit) const {
    QVector<quint64> out;
    if (pattern.isEmpty()) return out;
    try {
        const auto vec = m_engine->find_all(toSlice(pattern), toSlice(mask),
                                            static_cast<size_t>(limit));
        out.reserve(static_cast<int>(vec.size()));
        for (const uint64_t o : vec) out.push_back(static_cast<quint64>(o));
    } catch (const std::exception &e) {
        qWarning() << "findAll error:" << e.what();
    }
    return out;
}

QString Bridge::structureName() const {
    try {
        return toQString(m_engine->structure_name());
    } catch (const std::exception &e) {
        qWarning() << "structureName error:" << e.what();
        return {};
    }
}

QVector<ParsedFieldInfo> Bridge::parseStructure() const {
    QVector<ParsedFieldInfo> out;
    try {
        const auto fields = m_engine->parse_structure();
        out.reserve(static_cast<int>(fields.size()));
        for (const auto &f : fields) {
            ParsedFieldInfo info;
            info.name = toQString(f.name);
            info.offset = static_cast<quint64>(f.offset);
            info.size = static_cast<quint64>(f.size);
            info.value = toQString(f.value);
            info.typeName = toQString(f.type_name);
            out.push_back(info);
        }
    } catch (const std::exception &e) {
        qWarning() << "parseStructure error:" << e.what();
    }
    return out;
}

QVector<float> Bridge::entropyBlocks(int blocks) const {
    QVector<float> out;
    try {
        const auto vec = m_engine->entropy_blocks(static_cast<size_t>(std::max(1, blocks)));
        out.reserve(static_cast<int>(vec.size()));
        for (const float v : vec) out.push_back(v);
    } catch (const std::exception &e) {
        qWarning() << "entropyBlocks error:" << e.what();
    }
    return out;
}

QVector<quint64> Bridge::histogram(quint64 offset, quint64 length) const {
    QVector<quint64> out;
    try {
        const auto vec = m_engine->histogram(offset, length);
        for (const uint64_t v : vec) out.push_back(static_cast<quint64>(v));
    } catch (const std::exception &e) {
        qWarning() << "histogram error:" << e.what();
    }
    return out;
}

QVector<HashEntry> Bridge::hashes(quint64 offset, quint64 length) const {
    QVector<HashEntry> out;
    try {
        const auto vec = m_engine->hashes(offset, length);
        for (const auto &h : vec) out.push_back({toQString(h.name), toQString(h.value)});
    } catch (const std::exception &e) {
        qWarning() << "hashes error:" << e.what();
    }
    return out;
}

QVector<StringEntry> Bridge::strings(int minLength, bool wide, int limit) const {
    QVector<StringEntry> out;
    try {
        const auto vec = m_engine->strings(static_cast<size_t>(minLength), wide,
                                           static_cast<size_t>(limit));
        out.reserve(static_cast<int>(vec.size()));
        for (const auto &s : vec) {
            StringEntry e;
            e.offset = static_cast<quint64>(s.offset);
            e.byteLength = static_cast<quint64>(s.byte_len);
            e.text = toQString(s.text);
            e.kind = toQString(s.kind);
            e.wide = s.wide;
            out.push_back(e);
        }
    } catch (const std::exception &e) {
        qWarning() << "strings error:" << e.what();
    }
    return out;
}

QVector<CarveEntry> Bridge::carve(int limit) const {
    QVector<CarveEntry> out;
    try {
        const auto vec = m_engine->carve(static_cast<size_t>(limit));
        for (const auto &c : vec) {
            out.push_back({static_cast<quint64>(c.offset), static_cast<quint64>(c.size),
                           toQString(c.kind), toQString(c.ext)});
        }
    } catch (const std::exception &e) {
        qWarning() << "carve error:" << e.what();
    }
    return out;
}

qint64 Bridge::exportRange(const QString &path, quint64 offset, quint64 length) {
    if (isOpenPath(path)) {
        emit errorOccurred(QStringLiteral("That file is open. Choose another name."));
        return -1;
    }
    try {
        const QByteArray utf8 = path.toUtf8();
        return static_cast<qint64>(m_engine->export_range(toStr(utf8), offset, length));
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return -1;
    }
}

QVector<RangeEntry> Bridge::diffWith(const QString &path, int maxRanges, QString *error) const {
    QVector<RangeEntry> out;
    try {
        const QByteArray utf8 = path.toUtf8();
        const auto vec = m_engine->diff_with(toStr(utf8), static_cast<size_t>(maxRanges));
        out.reserve(static_cast<int>(vec.size()));
        for (const auto &r : vec) {
            out.push_back({static_cast<quint64>(r.offset), static_cast<quint64>(r.length)});
        }
    } catch (const std::exception &e) {
        if (error) *error = QString::fromUtf8(e.what());
    }
    return out;
}


qint64 Bridge::writePatch(const QString &baselinePath, const QString &outPath,
                          const QString &format) {
    if (isOpenPath(outPath)) {
        emit errorOccurred(QStringLiteral("That file is open. Choose another name."));
        return -1;
    }
    try {
        const QByteArray base = baselinePath.toUtf8();
        const QByteArray out = outPath.toUtf8();
        const QByteArray fmt = format.toUtf8();
        return static_cast<qint64>(m_engine->write_patch(toStr(base), toStr(out), toStr(fmt)));
    } catch (const std::exception &e) {
        emit errorOccurred(QString::fromUtf8(e.what()));
        return -1;
    }
}

QVector<ParsedFieldInfo> Bridge::applyTemplate(const QString &source, quint64 start) const {
    QVector<ParsedFieldInfo> out;
    try {
        const QByteArray text = source.toUtf8();
        const auto fields = m_engine->apply_template(toStr(text), start);
        out.reserve(static_cast<int>(fields.size()));
        for (const auto &f : fields) {
            ParsedFieldInfo info;
            info.name = toQString(f.name);
            info.offset = static_cast<quint64>(f.offset);
            info.size = static_cast<quint64>(f.size);
            info.value = toQString(f.value);
            info.typeName = toQString(f.type_name);
            out.push_back(info);
        }
    } catch (const std::exception &e) {
        qWarning() << "applyTemplate error:" << e.what();
    }
    return out;
}

QVector<TemplateEntry> Bridge::builtinTemplates() {
    QVector<TemplateEntry> out;
    const auto list = hexbridge::builtin_templates();
    for (const auto &t : list) out.push_back({toQString(t.name), toQString(t.text)});
    return out;
}

QVector<RuleHitEntry> Bridge::scanRules(const QString &source, QString *error) const {
    QVector<RuleHitEntry> out;
    try {
        const QByteArray text = source.toUtf8();
        const auto hits = m_engine->scan_rules(toStr(text));
        for (const auto &h : hits) {
            out.push_back({toQString(h.rule), toQString(h.string_id), static_cast<quint64>(h.offset),
                           static_cast<quint64>(h.length)});
        }
    } catch (const std::exception &e) {
        if (error) *error = QString::fromUtf8(e.what());
    }
    return out;
}

QVector<InsnEntry> Bridge::disassemble(quint64 offset, int length, bool is64, quint64 address) const {
    QVector<InsnEntry> out;
    try {
        const auto list =
            m_engine->disassemble(offset, static_cast<size_t>(std::max(0, length)), is64, address);
        out.reserve(static_cast<int>(list.size()));
        for (const auto &i : list) {
            out.push_back({static_cast<quint64>(i.offset), static_cast<quint64>(i.length),
                           toQString(i.bytes), toQString(i.text)});
        }
    } catch (const std::exception &e) {
        qWarning() << "disassemble error:" << e.what();
    }
    return out;
}

QByteArray Bridge::assemble(const QString &text, quint64 address, bool is64, QString *error) {
    try {
        const QByteArray utf8 = text.toUtf8();
        const auto bytes = hexbridge::assemble_code(toStr(utf8), address, is64);
        return QByteArray(reinterpret_cast<const char *>(bytes.data()),
                          static_cast<qsizetype>(bytes.size()));
    } catch (const std::exception &e) {
        if (error) *error = QString::fromUtf8(e.what());
        return {};
    }
}

QString Bridge::bookmarkKey() const {
    const QByteArray digest =
        QCryptographicHash::hash(filePath().toUtf8(), QCryptographicHash::Sha1).toHex();
    return QStringLiteral("bookmarks/") + QString::fromLatin1(digest);
}

void Bridge::loadBookmarks() {
    m_bookmarks.clear();
    m_bookmarkNames.clear();
    const QByteArray json = QSettings().value(bookmarkKey()).toString().toUtf8();
    const QJsonArray array = QJsonDocument::fromJson(json).array();
    for (const QJsonValue &value : array) {
        const QJsonObject o = value.toObject();
        Bookmark b;
        b.id = m_nextBookmarkId++;
        b.offset = o.value(QStringLiteral("offset")).toString().toULongLong();
        b.length = std::max<quint64>(1, o.value(QStringLiteral("length")).toString().toULongLong());
        b.name = o.value(QStringLiteral("name")).toString();
        m_bookmarkNames.insert(b.id, b.name);
        m_bookmarks.push_back(b);
    }
}

void Bridge::saveBookmarks() const {
    QJsonArray array;
    for (const Bookmark &b : m_bookmarks) {
        QJsonObject o;
        o.insert(QStringLiteral("offset"), QString::number(b.offset));
        o.insert(QStringLiteral("length"), QString::number(b.length));
        o.insert(QStringLiteral("name"), b.name);
        array.append(o);
    }
    const QString json = QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
    QSettings().setValue(bookmarkKey(), json);
}

void Bridge::pushBookmarks() {
    std::vector<uint64_t> ids, offsets, lengths;
    for (const Bookmark &b : m_bookmarks) {
        ids.push_back(b.id);
        offsets.push_back(b.offset);
        lengths.push_back(b.length);
    }
    m_engine->set_bookmarks(rust::Slice<const uint64_t>(ids.data(), ids.size()),
                            rust::Slice<const uint64_t>(offsets.data(), offsets.size()),
                            rust::Slice<const uint64_t>(lengths.data(), lengths.size()));
}

void Bridge::syncBookmarks() {
    QVector<Bookmark> list;
    for (const auto &p : m_engine->bookmark_positions()) {
        Bookmark b;
        b.id = static_cast<quint64>(p.id);
        b.offset = static_cast<quint64>(p.offset);
        b.length = static_cast<quint64>(p.length);
        b.name = m_bookmarkNames.value(b.id);
        list.push_back(b);
    }
    std::sort(list.begin(), list.end(), [](const Bookmark &x, const Bookmark &y) { return x.offset < y.offset; });
    m_bookmarks = list;
    emit bookmarksChanged();
}

void Bridge::addBookmark(const Bookmark &bookmark) {
    Bookmark b = bookmark;
    b.id = m_nextBookmarkId++;
    m_bookmarkNames.insert(b.id, b.name);
    m_bookmarks.push_back(b);
    pushBookmarks();
    syncBookmarks();
    saveBookmarks();
}

void Bridge::renameBookmark(int index, const QString &name) {
    if (index < 0 || index >= m_bookmarks.size()) return;
    m_bookmarkNames.insert(m_bookmarks[index].id, name);
    syncBookmarks();
    saveBookmarks();
}

void Bridge::removeBookmark(int index) {
    if (index < 0 || index >= m_bookmarks.size()) return;
    m_bookmarks.remove(index);
    pushBookmarks();
    syncBookmarks();
    saveBookmarks();
}

bool Bridge::exportBookmarks(const QString &path) const {
    if (isOpenPath(path)) return false;
    QJsonArray array;
    for (const Bookmark &b : m_bookmarks) {
        QJsonObject o;
        o.insert(QStringLiteral("offset"), static_cast<qint64>(b.offset));
        o.insert(QStringLiteral("length"), static_cast<qint64>(b.length));
        o.insert(QStringLiteral("name"), b.name);
        array.append(o);
    }
    QJsonObject root;
    root.insert(QStringLiteral("file"), filePath());
    root.insert(QStringLiteral("bookmarks"), array);
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    return file.write(QJsonDocument(root).toJson()) >= 0;
}
