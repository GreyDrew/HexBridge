#pragma once

#include <QByteArray>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QString>
#include <QVector>

#include <memory>

#include "rust/cxx.h"

namespace hexbridge {
struct HexEngine;
}

struct ParsedFieldInfo {
    QString name;
    quint64 offset = 0;
    quint64 size = 0;
    QString value;
    QString typeName;
};

struct Bookmark {
    quint64 id = 0;
    quint64 offset = 0;
    quint64 length = 1;
    QString name;
};

struct HashEntry {
    QString name;
    QString value;
};

struct StringEntry {
    quint64 offset = 0;
    quint64 byteLength = 0;
    QString text;
    QString kind;
    bool wide = false;
};

struct CarveEntry {
    quint64 offset = 0;
    quint64 size = 0;
    QString kind;
    QString ext;
};

struct TemplateEntry {
    QString name;
    QString text;
};

struct RuleHitEntry {
    QString rule;
    QString stringId;
    quint64 offset = 0;
    quint64 length = 0;
};

struct InsnEntry {
    quint64 offset = 0;
    quint64 length = 0;
    QString bytes;
    QString text;
};

struct RangeEntry {
    quint64 offset = 0;
    quint64 length = 0;
};

/// One result row of a background job; the meaning of the fields depends on
/// the job kind (see hexbridge_engine::jobs).
struct JobRowEntry {
    quint64 a = 0;
    quint64 b = 0;
    QString s1;
    QString s2;
    QString s3;
    bool flag = false;
};

struct JobRequest {
    QString kind;
    QString label;
    QString text;
    QByteArray data;
    QByteArray mask;
    quint64 a = 0;
    quint64 b = 0;
    bool flag = false;
};

/// A running background job (a worker thread over a snapshot of the file).
class JobHandle {
public:
    ~JobHandle();
    int progress() const; // 0 to 1000
    bool isFinished() const;
    bool wasCancelled() const;
    void cancel();
    QString error() const;
    QVector<JobRowEntry> takeRows();

private:
    friend class Bridge;
    struct Impl;
    explicit JobHandle(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> m_impl;
};

/// QObject wrapper around the Rust HexEngine exposed via cxx. Owns the
/// engine, turns Rust errors into signals and keeps the views informed.
class Bridge : public QObject {
    Q_OBJECT
public:
    explicit Bridge(QObject *parent = nullptr);
    ~Bridge() override;

    bool loadFile(const QString &path);
    bool saveFile();

    quint64 fileSize() const;
    bool isDirty() const;
    QString filePath() const;
    /// True if `path` is a file open in any tab; exports must not overwrite it.
    static bool isOpenPath(const QString &path);

    /// Bytes [offset, offset + length) including unsaved edits (shorter at EOF).
    QByteArray readSlice(quint64 offset, int length) const;
    /// Offsets inside [offset, offset + length) whose bytes come from edits.
    QSet<quint64> modifiedOffsets(quint64 offset, int length) const;

    bool writeByte(quint64 offset, quint8 value);
    bool overwriteBytes(quint64 offset, const QByteArray &data);
    bool insertBytes(quint64 offset, const QByteArray &data);
    bool insertFill(quint64 offset, quint64 count, quint8 value);
    bool deleteRange(quint64 offset, quint64 length);
    bool fillRange(quint64 offset, quint64 length, quint8 value);
    bool replaceBytes(quint64 offset, quint64 remove, const QByteArray &data);
    /// Number of replacements, or -1 on error.
    qint64 replaceAll(const QByteArray &pattern, const QByteArray &mask,
                      const QByteArray &with, int limit = 1000000);

    /// Read-only mode: while set, every operation that would change the data or
    /// the file is refused.
    bool readOnly() const { return m_readOnly; }
    void setReadOnly(bool on);

    /// Start a background scan; null when it could not be started.
    std::unique_ptr<JobHandle> startJob(const JobRequest &request);
    /// "" when the pattern is a valid regular expression, else the problem.
    static QString regexError(const QString &pattern);
    QVector<RangeEntry> regexNext(const QString &pattern, quint64 start, QString *error) const;
    QVector<RangeEntry> regexPrevious(const QString &pattern, quint64 start, QString *error) const;
    /// The text form the report job expects.
    QString reportOptions(bool json, const QString &caseName, const QString &examiner,
                          const QString &notes, const QString &version) const;

    bool canUndo() const;
    bool canRedo() const;
    /// Return the affected offset, or -1 if nothing changed.
    qint64 undo();
    qint64 redo();

    /// Return the match offset, or -1 when not found. An empty `mask` means an
    /// exact match; otherwise set bits of each mask byte must match.
    qint64 findNext(const QByteArray &pattern, const QByteArray &mask, quint64 startOffset) const;
    qint64 findPrevious(const QByteArray &pattern, const QByteArray &mask,
                        quint64 startOffset) const;
    QVector<quint64> findAll(const QByteArray &pattern, const QByteArray &mask,
                             int limit) const;

    QString structureName() const;
    QVector<ParsedFieldInfo> parseStructure() const;

    QVector<float> entropyBlocks(int blocks) const;
    QVector<quint64> histogram(quint64 offset, quint64 length) const;
    QVector<HashEntry> hashes(quint64 offset, quint64 length) const;
    QVector<StringEntry> strings(int minLength, bool wide, int limit) const;
    QVector<CarveEntry> carve(int limit) const;
    /// Bytes written, or -1 on error.
    qint64 exportRange(const QString &path, quint64 offset, quint64 length);
    QVector<RangeEntry> diffWith(const QString &path, int maxRanges, QString *error) const;

    /// "ips", "bps" or "json": a patch from `baselinePath` to the current
    /// contents (unsaved edits included). Bytes written, or -1 on error.
    qint64 writePatch(const QString &baselinePath, const QString &outPath, const QString &format);
    /// Lay a template over the file; a problem is the last field, named "Error".
    QVector<ParsedFieldInfo> applyTemplate(const QString &source, quint64 start) const;
    static QVector<TemplateEntry> builtinTemplates();
    QVector<RuleHitEntry> scanRules(const QString &source, QString *error) const;
    QVector<InsnEntry> disassemble(quint64 offset, int length, bool is64, quint64 address) const;
    /// Assemble x86 / x86-64 text; empty result and `error` set on failure.
    static QByteArray assemble(const QString &text, quint64 address, bool is64, QString *error);

    const QVector<Bookmark> &bookmarks() const { return m_bookmarks; }
    void addBookmark(const Bookmark &bookmark);
    void renameBookmark(int index, const QString &name);
    void removeBookmark(int index);
    bool exportBookmarks(const QString &path) const;

signals:
    void fileLoaded(const QString &path, quint64 size);
    void dataChanged(quint64 offset, quint64 length);
    void dirtyChanged(bool dirty);
    void historyChanged();
    void bookmarksChanged();
    void errorOccurred(const QString &message);
    void readOnlyBlocked();
    void readOnlyChanged(bool readOnly);

private:
    template <typename Op>
    bool edit(quint64 offset, Op &&op);
    qint64 applyHistory(bool undo);
    QString bookmarkKey() const;
    void syncBookmarks();
    void pushBookmarks();
    void loadBookmarks();
    void saveBookmarks() const;

    rust::Box<hexbridge::HexEngine> m_engine;
    QVector<Bookmark> m_bookmarks;
    QHash<quint64, QString> m_bookmarkNames;
    quint64 m_nextBookmarkId = 1;
    bool m_readOnly = false;
};
