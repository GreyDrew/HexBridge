#pragma once

#include <QPointer>
#include <QVector>
#include <QWidget>

#include "Bridge.h"
#include "Jobs.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;
class QTableWidget;
class QTabWidget;
class QVariantAnimation;

/// Entropy of the file in equal blocks; click to jump to a block.
class EntropyGraph : public QWidget {
    Q_OBJECT
public:
    explicit EntropyGraph(QWidget *parent = nullptr);
    void setData(const QVector<float> &blocks, quint64 fileSize);
    QSize minimumSizeHint() const override { return {200, 110}; }

signals:
    void blockClicked(quint64 offset);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    int blockAt(qreal x) const;
    quint64 blockOffset(int block) const;

    QVector<float> m_blocks;
    quint64 m_size = 0;
    int m_hover = -1;
    double m_reveal = 1.0;
    QVariantAnimation *m_anim = nullptr;
};

/// Count of each byte value 0x00-0xFF.
class HistogramGraph : public QWidget {
    Q_OBJECT
public:
    explicit HistogramGraph(QWidget *parent = nullptr);
    void setData(const QVector<quint64> &counts);
    QSize minimumSizeHint() const override { return {200, 90}; }

protected:
    void paintEvent(QPaintEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    QVector<quint64> m_counts;
    int m_hover = -1;
    double m_reveal = 1.0;
    QVariantAnimation *m_anim = nullptr;
};

/// Tabbed analysis tools for the active file: entropy and histogram, hashes,
/// strings and indicators, file carving, bookmarks, search results, compare.
class AnalysisPanel : public QWidget {
    Q_OBJECT
public:
    enum Tab {
        EntropyTab,
        HashesTab,
        StringsTab,
        CarveTab,
        BookmarksTab,
        ResultsTab,
        CompareTab,
        DisassemblyTab,
        RulesTab
    };

    explicit AnalysisPanel(QWidget *parent = nullptr);

    /// The file the tabs work on (nullptr when none is open).
    void setBridge(Bridge *bridge);
    void setSelection(quint64 start, quint64 length);
    void showTab(Tab tab);

    struct ResultRow {
        QPointer<Bridge> bridge;
        quint64 offset = 0;
        quint64 length = 0;
    };
    /// The jobs manager used for every scan (owned by the main window).
    void setJobRunner(JobRunner *jobs) { m_jobs = jobs; }
    /// Show search hits, possibly from several files.
    void showResults(const QVector<ResultRow> &rows);
    /// Run the scan of a tab right away.
    void runEntropy();
    void runHashes(bool selectionOnly);
    void runStrings();
    void runCarve();
    void runCompare();
    void runDisassemble();
    void runRules();
    void addBookmarkAtSelection();

signals:
    void gotoRequested(quint64 offset, quint64 length);
    void gotoFileRequested(Bridge *bridge, quint64 offset, quint64 length);
    void diffChanged(const QVector<RangeEntry> &ranges);
    void statusMessage(const QString &message, int timeoutMs);

private:
    QWidget *buildEntropyTab();
    QWidget *buildHashesTab();
    QWidget *buildStringsTab();
    QWidget *buildCarveTab();
    QWidget *buildBookmarksTab();
    QWidget *buildResultsTab();
    QWidget *buildCompareTab();
    QWidget *buildDisassemblyTab();
    QWidget *buildRulesTab();
    void assembleInto(int mode);

    void refreshBookmarks();
    void applyStringFilter();
    void extractCarved(bool all);
    void exportIndicators();
    bool ready();
    bool startJob(const JobRequest &request, JobRunner::Done done);

    QPointer<Bridge> m_bridge;
    JobRunner *m_jobs = nullptr;
    QVector<ResultRow> m_results;
    quint64 m_selStart = 0;
    quint64 m_selLength = 0;
    quint64 m_resultLength = 1;
    QVector<CarveEntry> m_carved;

    QTabWidget *m_tabs = nullptr;
    EntropyGraph *m_entropy = nullptr;
    HistogramGraph *m_histogram = nullptr;
    QLabel *m_entropyLabel = nullptr;
    QLabel *m_hashLabel = nullptr;
    QTableWidget *m_hashTable = nullptr;
    QSpinBox *m_minLength = nullptr;
    QCheckBox *m_wide = nullptr;
    QComboBox *m_kind = nullptr;
    QLineEdit *m_filter = nullptr;
    QLabel *m_stringLabel = nullptr;
    QTableWidget *m_stringTable = nullptr;
    QLabel *m_carveLabel = nullptr;
    QTableWidget *m_carveTable = nullptr;
    QTableWidget *m_bookmarkTable = nullptr;
    QLabel *m_resultLabel = nullptr;
    QTableWidget *m_resultTable = nullptr;
    QLabel *m_compareLabel = nullptr;
    QTableWidget *m_compareTable = nullptr;
    QComboBox *m_arch = nullptr;
    QLineEdit *m_baseAddress = nullptr;
    QTableWidget *m_disTable = nullptr;
    QPlainTextEdit *m_asmEdit = nullptr;
    QLabel *m_asmLabel = nullptr;
    QPlainTextEdit *m_ruleEdit = nullptr;
    QLabel *m_ruleLabel = nullptr;
    QTableWidget *m_ruleTable = nullptr;
};
