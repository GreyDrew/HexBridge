#include "MainWindow.h"

#include "AboutDialog.h"
#include "Analysis.h"
#include "Branding.h"
#include "Bridge.h"
#include "Common.h"
#include "HexView.h"
#include "Icons.h"
#include "Jobs.h"
#include "Preferences.h"
#include "Panels.h"
#include "Terminal.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QCursor>
#include <QDesktopServices>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QMdiSubWindow>
#include <QFontDatabase>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QCoreApplication>
#include <QDir>
#include <QProgressBar>
#include <QToolBar>
#include <QToolButton>
#include <QFile>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QSpinBox>
#include <QDockWidget>
#include <QDialog>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMdiArea>
#include <QMdiSubWindow>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPushButton>
#include <QSettings>
#include <QSignalBlocker>
#include <QStatusBar>
#include <QStringList>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>

namespace {

constexpr int kMaxRecentFiles = 8;

/// Saved (green check) / unsaved (amber ring) indicator, 16 px with a 32 px
/// variant for high-DPI screens.
QIcon stateIcon(bool dirty) {
    const QString kind = dirty ? QStringLiteral("modified") : QStringLiteral("clean");
    QIcon icon;
    icon.addFile(QStringLiteral(":/icons/status-%1-16.png").arg(kind));
    icon.addFile(QStringLiteral(":/icons/status-%1-32.png").arg(kind));
    return icon;
}

// Cmd+G is "Find Next" on macOS, so "Go to" uses Cmd+L there.
QKeySequence goToShortcut() {
#ifdef Q_OS_MACOS
    return QKeySequence(Qt::CTRL | Qt::Key_L);
#else
    return QKeySequence(Qt::CTRL | Qt::Key_G);
#endif
}

} // namespace

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setAcceptDrops(true);

    QSettings settings;
    m_bytesPerRow = settings.value(QStringLiteral("bytesPerRow"), 16).toInt();
    m_bytesPerRow = Prefs::instance().values().bytesPerRow;

    setupUi();
    m_colorKey->setVisible(settings.value(QStringLiteral("showColorKey"), true).toBool());
    setupMenus();
    connect(&Prefs::instance(), &Prefs::changed, this, &MainWindow::applyPrefsToViews);

    resize(1200, 720);
    restoreGeometry(settings.value(QStringLiteral("geometry")).toByteArray());
    restoreState(settings.value(QStringLiteral("windowState")).toByteArray());

    updateRecentMenu();
    refreshAll();
    statusBar()->showMessage(QStringLiteral("Ready - open a file or drop one on the window"));
}


void MainWindow::setupUi() {
    m_jobs = new JobRunner(this);
    auto *central = new QWidget(this);
    auto *layout = new QVBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    m_findBar = new FindBar(central);
    layout->addWidget(m_findBar);

    m_mdi = new QMdiArea(central);
    m_mdi->setViewMode(QMdiArea::TabbedView);
    m_mdi->setTabsClosable(true);
    m_mdi->setTabsMovable(true);
    m_mdi->setDocumentMode(true);
    layout->addWidget(m_mdi, 1);
    setCentralWidget(central);

    m_inspector = new InspectorPanel(this);
    m_inspectorDock = new QDockWidget(QStringLiteral("Inspector"), this);
    m_inspectorDock->setObjectName(QStringLiteral("InspectorDock"));
    m_inspectorDock->setWidget(m_inspector);
    m_inspectorDock->setAllowedAreas(Qt::LeftDockWidgetArea | Qt::RightDockWidgetArea);
    addDockWidget(Qt::RightDockWidgetArea, m_inspectorDock);

    m_structure = new StructurePanel(this);
    m_structureDock = new QDockWidget(QStringLiteral("Structure"), this);
    m_structureDock->setObjectName(QStringLiteral("StructureDock"));
    m_structureDock->setWidget(m_structure);
    m_structureDock->setAllowedAreas(Qt::LeftDockWidgetArea | Qt::RightDockWidgetArea);
    addDockWidget(Qt::RightDockWidgetArea, m_structureDock);

    // Status bar: the left side only shows short-lived messages ("Saved", search
    // results). Permanent info sits on the right: colour key, state, position.
    m_colorKey = new ColorKey(this);
    m_modeLabel = new QLabel(QStringLiteral("OVR"), this);
    m_modeLabel->setToolTip(QStringLiteral("Overwrite or insert mode (Insert key)"));
    m_stateIcon = new QLabel(this);
    m_stateIcon->setFixedSize(18, 18);
    m_stateIcon->setScaledContents(false);
    m_statusLabel = new QLabel(QStringLiteral("No file"), this);
    m_statusLabel->setToolTip(
        QStringLiteral("Cursor offset  |  bytes selected  |  file size"));
    statusBar()->addPermanentWidget(m_colorKey);
    m_lockLabel = new QLabel(QStringLiteral("READ-ONLY"), this);
    m_lockLabel->setToolTip(QStringLiteral("This file is open read-only; edits and saving are disabled"));
    m_lockLabel->setVisible(false);
    m_progressLabel = new QLabel(this);
    m_progress = new QProgressBar(this);
    m_progress->setRange(0, 1000);
    m_progress->setFixedWidth(170);
    m_progress->setTextVisible(false);
    m_cancelJob = new QToolButton(this);
    m_cancelJob->setToolTip(QStringLiteral("Cancel the running task"));
    m_cancelJob->setAutoRaise(true);
    for (QWidget *w : QList<QWidget *>{m_progressLabel, m_progress, m_cancelJob}) w->setVisible(false);
    statusBar()->addPermanentWidget(m_progressLabel);
    statusBar()->addPermanentWidget(m_progress);
    statusBar()->addPermanentWidget(m_cancelJob);
    statusBar()->addPermanentWidget(m_lockLabel);
    statusBar()->addPermanentWidget(m_modeLabel);
    connect(m_jobs, &JobRunner::started, this, [this](const QString &label) {
        m_progressLabel->setText(label + QStringLiteral("..."));
        m_progress->setValue(0);
        for (QWidget *w : QList<QWidget *>{m_progressLabel, m_progress, m_cancelJob}) w->setVisible(true);
    });
    connect(m_jobs, &JobRunner::progress, m_progress, &QProgressBar::setValue);
    connect(m_jobs, &JobRunner::finished, this, [this]() {
        for (QWidget *w : QList<QWidget *>{m_progressLabel, m_progress, m_cancelJob}) w->setVisible(false);
    });
    connect(m_jobs, &JobRunner::cancelled, this, [this]() { statusBar()->showMessage(QStringLiteral("Task cancelled"), 4000); });
    connect(m_jobs, &JobRunner::failed, this, [this](const QString &message) {
        QMessageBox::warning(this, branding::kName, message);
    });
    connect(m_jobs, &JobRunner::rejected, this, [this](const QString &message) { statusBar()->showMessage(message, 5000); });
    connect(m_cancelJob, &QToolButton::clicked, m_jobs, &JobRunner::cancel);
    statusBar()->addPermanentWidget(m_stateIcon);
    statusBar()->addPermanentWidget(m_statusLabel);
    statusBar()->setSizeGripEnabled(true);

    auto remember = [this](const FindQuery &q) {
        m_lastNeedle = q.needle;
        m_lastMask = q.mask;
        m_lastRegex = q.regex;
        m_lastIsRegex = q.isRegex;
    };
    connect(m_findBar, &FindBar::findNextRequested, this, [this, remember](const FindQuery &q) {
        remember(q);
        find(true);
    });
    connect(m_findBar, &FindBar::findPreviousRequested, this, [this, remember](const FindQuery &q) {
        remember(q);
        find(false);
    });
    connect(m_findBar, &FindBar::findAllRequested, this, [this, remember](const FindQuery &q) {
        remember(q);
        findAll(q);
    });
    connect(m_findBar, &FindBar::replaceRequested, this,
            [this, remember](const FindQuery &q, const QByteArray &w) {
                remember(q);
                replaceCurrent(q.needle, q.mask, w);
            });
    connect(m_findBar, &FindBar::replaceAllRequested, this,
            [this, remember](const FindQuery &q, const QByteArray &w) {
                remember(q);
                replaceEverywhere(q.needle, q.mask, w);
            });
    connect(m_findBar, &FindBar::invalidPattern, this,
            [this](const QString &reason) { statusBar()->showMessage(reason, 4000); });


    m_analysis = new AnalysisPanel(this);
    m_analysis->setJobRunner(m_jobs);
    m_analysisDock = new QDockWidget(QStringLiteral("Analysis"), this);
    m_analysisDock->setObjectName(QStringLiteral("AnalysisDock"));
    m_analysisDock->setWidget(m_analysis);
    m_analysisDock->setAllowedAreas(Qt::BottomDockWidgetArea | Qt::TopDockWidgetArea);
    addDockWidget(Qt::BottomDockWidgetArea, m_analysisDock);
    m_analysisDock->hide();
    connect(m_analysis, &AnalysisPanel::gotoRequested, this, [this](quint64 offset, quint64 length) {
        if (HexView *view = activeHexView()) view->setSelection(offset, length);
    });
    connect(m_analysis, &AnalysisPanel::statusMessage, this,
            [this](const QString &message, int timeoutMs) { statusBar()->showMessage(message, timeoutMs); });
    connect(m_analysis, &AnalysisPanel::diffChanged, this, [this](const QVector<RangeEntry> &ranges) {
        HexView *view = activeHexView();
        if (!view) return;
        QVector<HexView::Mark> marks;
        const int shown = std::min<int>(static_cast<int>(ranges.size()), 20000);
        for (int i = 0; i < shown; ++i) {
            marks.push_back({ranges[i].offset, ranges[i].length, QColor(220, 70, 70, 100)});
        }
        view->setMarks(marks, HexView::Layer::Compare);
    });
    connect(m_analysis, &AnalysisPanel::gotoFileRequested, this,
            [this](Bridge *bridge, quint64 offset, quint64 length) {
                const auto subs = m_mdi->subWindowList();
                for (QMdiSubWindow *sub : subs) {
                    HexView *v = viewForSubWindow(sub);
                    if (v && v->bridge() == bridge) {
                        m_mdi->setActiveSubWindow(sub);
                        v->setSelection(offset, length);
                        v->setFocus();
                        return;
                    }
                }
            });

    connect(m_structure, &StructurePanel::fieldActivated, this, [this](quint64 offset, quint64 size) {
        if (HexView *view = activeHexView()) view->setSelection(offset, size);
    });
    connect(m_structure, &StructurePanel::disassembleRequested, this, [this](quint64 offset, quint64 size) {
        HexView *view = activeHexView();
        if (!view) return;
        view->setSelection(offset, std::clamp<quint64>(size, 1, 4096));
        showAnalysis(AnalysisPanel::DisassemblyTab);
        m_analysis->runDisassemble();
    });

    connect(m_mdi, &QMdiArea::subWindowActivated, this, [this](QMdiSubWindow *) { refreshAll(); });
}

void MainWindow::setupMenus() {
    QMenu *fileMenu = menuBar()->addMenu(QStringLiteral("&File"));

    m_openAct = fileMenu->addAction(QStringLiteral("&Open..."));
    m_openAct->setShortcut(QKeySequence::Open);
    connect(m_openAct, &QAction::triggered, this, &MainWindow::openFile);
    QAction *openRoAct = fileMenu->addAction(QStringLiteral("Open Read-&Only..."));
    openRoAct->setToolTip(QStringLiteral("Open a file with all editing and saving disabled (read-only mode)"));
    connect(openRoAct, &QAction::triggered, this, &MainWindow::openReadOnlyDialog);

    m_recentMenu = fileMenu->addMenu(QStringLiteral("Open &Recent"));

    m_saveAct = fileMenu->addAction(QStringLiteral("&Save"));
    m_saveAct->setShortcut(QKeySequence::Save);
    connect(m_saveAct, &QAction::triggered, this, &MainWindow::saveFile);
    m_saveCopyAct = fileMenu->addAction(QStringLiteral("Save Copy &As..."));
    m_saveCopyAct->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_S));
    m_saveCopyAct->setToolTip(QStringLiteral("Write the current contents, including unsaved edits, to a new file"));
    connect(m_saveCopyAct, &QAction::triggered, this, &MainWindow::saveCopyAs);

    m_readOnlyAct = fileMenu->addAction(QStringLiteral("Read-Only &Mode (this tab)"));
    m_readOnlyAct->setCheckable(true);
    m_readOnlyAct->setToolTip(QStringLiteral("Refuse every edit and save for the active file"));
    connect(m_readOnlyAct, &QAction::toggled, this, &MainWindow::setReadOnlyForActive);
    m_revealAct = fileMenu->addAction(revealLabel());
    connect(m_revealAct, &QAction::triggered, this, [this]() {
        if (const HexView *v = activeHexView()) revealInFileManager(v->bridge()->filePath());
    });
    fileMenu->addSeparator();
    m_closeTabAct = fileMenu->addAction(QStringLiteral("&Close Tab"));
    m_closeTabAct->setShortcut(QKeySequence::Close);
    connect(m_closeTabAct, &QAction::triggered, this, [this]() { m_mdi->closeActiveSubWindow(); });

    fileMenu->addSeparator();
    QAction *quitAct = fileMenu->addAction(QStringLiteral("E&xit"));
    quitAct->setShortcut(QKeySequence::Quit);
    connect(quitAct, &QAction::triggered, this, &QWidget::close);

    QMenu *editMenu = menuBar()->addMenu(QStringLiteral("&Edit"));

    m_undoAct = editMenu->addAction(QStringLiteral("&Undo"));
    m_undoAct->setShortcut(QKeySequence::Undo);
    connect(m_undoAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->undo();
    });

    m_redoAct = editMenu->addAction(QStringLiteral("&Redo"));
    m_redoAct->setShortcut(QKeySequence::Redo);
    connect(m_redoAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->redo();
    });

    editMenu->addSeparator();
    m_copyHexAct = editMenu->addAction(QStringLiteral("&Copy as Hex"));
    m_copyHexAct->setShortcut(QKeySequence::Copy);
    connect(m_copyHexAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->copySelection(HexView::CopyFormat::Hex);
    });
    m_copyTextAct = editMenu->addAction(QStringLiteral("Copy as &Text"));
    m_copyTextAct->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_C));
    connect(m_copyTextAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->copySelection(HexView::CopyFormat::Ascii);
    });
    m_copyCArrayAct = editMenu->addAction(QStringLiteral("Copy as C &Array"));
    connect(m_copyCArrayAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->copySelection(HexView::CopyFormat::CArray);
    });
    m_selectAllAct = editMenu->addAction(QStringLiteral("Select &All"));
    m_selectAllAct->setShortcut(QKeySequence::SelectAll);
    connect(m_selectAllAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->selectAll();
    });

    editMenu->addSeparator();
    m_findAct = editMenu->addAction(QStringLiteral("&Find..."));
    m_findAct->setShortcut(QKeySequence::Find);
    connect(m_findAct, &QAction::triggered, this, [this]() { m_findBar->focusInput(); });

    m_findNextAct = editMenu->addAction(QStringLiteral("Find &Next"));
    m_findNextAct->setShortcut(QKeySequence::FindNext);
    connect(m_findNextAct, &QAction::triggered, this, [this]() {
        if (m_lastNeedle.isEmpty()) {
            m_findBar->focusInput();
        } else {
            find(true);
        }
    });

    m_findPrevAct = editMenu->addAction(QStringLiteral("Find &Previous"));
    m_findPrevAct->setShortcut(QKeySequence::FindPrevious);
    connect(m_findPrevAct, &QAction::triggered, this, [this]() {
        if (m_lastNeedle.isEmpty()) {
            m_findBar->focusInput();
        } else {
            find(false);
        }
    });

    m_prefsAct = editMenu->addAction(QStringLiteral("Prefere&nces..."));
    m_prefsAct->setMenuRole(QAction::PreferencesRole);
    m_prefsAct->setShortcut(QKeySequence::Preferences);
    connect(m_prefsAct, &QAction::triggered, this, &MainWindow::openPreferences);
    editMenu->addSeparator();

    m_replaceAct = editMenu->addAction(QStringLiteral("&Replace..."));
    m_replaceAct->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_H));
    connect(m_replaceAct, &QAction::triggered, this, [this]() {
        m_findBar->setReplaceVisible(true);
        m_findBar->focusInput();
    });

    m_goToAct = editMenu->addAction(QStringLiteral("&Go to Offset..."));
    m_goToAct->setShortcut(goToShortcut());
    connect(m_goToAct, &QAction::triggered, this, &MainWindow::goToOffset);

    editMenu->addSeparator();
    m_insertModeAct = editMenu->addAction(QStringLiteral("&Insert Mode (Ins)"));
    m_insertModeAct->setCheckable(true);
    connect(m_insertModeAct, &QAction::toggled, this, [this](bool on) {
        if (HexView *v = activeHexView()) v->setInsertMode(on);
    });
    m_pasteHexAct = editMenu->addAction(QStringLiteral("&Paste Hex"));
    m_pasteHexAct->setShortcut(QKeySequence::Paste);
    connect(m_pasteHexAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->pasteHex(false);
    });
    m_pasteHexInsertAct = editMenu->addAction(QStringLiteral("Paste Hex (I&nsert)"));
    m_pasteHexInsertAct->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_V));
    connect(m_pasteHexInsertAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->pasteHex(true);
    });
    m_pasteTextAct = editMenu->addAction(QStringLiteral("Paste Te&xt"));
    connect(m_pasteTextAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->pasteText(v->insertMode());
    });
    m_insertBytesAct = editMenu->addAction(QStringLiteral("Insert &Bytes..."));
    m_insertBytesAct->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_I));
    connect(m_insertBytesAct, &QAction::triggered, this, &MainWindow::insertBytesDialog);
    m_fillAct = editMenu->addAction(QStringLiteral("&Fill Selection..."));
    connect(m_fillAct, &QAction::triggered, this, &MainWindow::fillSelectionDialog);
    m_deleteAct = editMenu->addAction(QStringLiteral("&Delete Selection (Del)"));
    connect(m_deleteAct, &QAction::triggered, this, [this]() {
        if (HexView *v = activeHexView()) v->deleteSelection();
    });

    editMenu->addSeparator();
    m_bookmarkAct = editMenu->addAction(QStringLiteral("Add Book&mark..."));
    m_bookmarkAct->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_B));
    connect(m_bookmarkAct, &QAction::triggered, this, [this]() { m_analysis->addBookmarkAtSelection(); });

    QMenu *viewMenu = menuBar()->addMenu(QStringLiteral("&View"));
    QMenu *bprMenu = viewMenu->addMenu(QStringLiteral("&Bytes per Row"));
    m_bytesPerRowGroup = new QActionGroup(this);
    m_bytesPerRowGroup->setExclusive(true);
    for (const int count : {8, 16, 24, 32}) {
        QAction *act = bprMenu->addAction(QString::number(count));
        act->setCheckable(true);
        act->setChecked(count == m_bytesPerRow);
        m_bytesPerRowGroup->addAction(act);
        connect(act, &QAction::triggered, this, [this, count]() { applyBytesPerRow(count); });
    }
    viewMenu->addSeparator();
    viewMenu->addAction(m_inspectorDock->toggleViewAction());
    viewMenu->addAction(m_structureDock->toggleViewAction());
    viewMenu->addAction(m_analysisDock->toggleViewAction());
    QAction *colorKeyAct = viewMenu->addAction(QStringLiteral("Show &Color Key"));
    colorKeyAct->setCheckable(true);
    colorKeyAct->setChecked(m_colorKey->isVisibleTo(this));
    connect(colorKeyAct, &QAction::toggled, this, [this](bool on) {
        m_colorKey->setVisible(on);
        QSettings().setValue(QStringLiteral("showColorKey"), on);
    });

    QMenu *themeMenu = viewMenu->addMenu(QStringLiteral("&Theme"));
    auto *themeGroup = new QActionGroup(this);
    themeGroup->setExclusive(true);
    const struct {
        const char *label;
        ThemeId id;
    } themes[] = {{"System default", ThemeId::System}, {"Graphite and amber", ThemeId::Graphite}};
    for (const auto &theme : themes) {
        QAction *act = themeMenu->addAction(QLatin1String(theme.label));
        act->setCheckable(true);
        act->setChecked(savedTheme() == theme.id);
        themeGroup->addAction(act);
        const ThemeId id = theme.id;
        connect(act, &QAction::triggered, this, [id]() { applyTheme(id); });
    }

    QMenu *toolsMenu = menuBar()->addMenu(QStringLiteral("&Tools"));
    auto addTool = [this, toolsMenu](const QString &text, auto handler, const char *icon = nullptr) {
        QAction *act = toolsMenu->addAction(text);
        connect(act, &QAction::triggered, this, handler);
        m_toolActs.push_back(act);
        if (icon) {
            setIcon(act, icon);
            m_namedActions.insert(QLatin1String(icon), act);
        }
        return act;
    };
    addTool(QStringLiteral("&Entropy Graph"), [this]() {
        showAnalysis(AnalysisPanel::EntropyTab);
        m_analysis->runEntropy();
    }, "entropy");
    addTool(QStringLiteral("Hash &File"), [this]() {
        showAnalysis(AnalysisPanel::HashesTab);
        m_analysis->runHashes(false);
    }, "hash");
    addTool(QStringLiteral("Hash &Selection"), [this]() {
        showAnalysis(AnalysisPanel::HashesTab);
        m_analysis->runHashes(true);
    });
    addTool(QStringLiteral("&Strings and Indicators"), [this]() {
        showAnalysis(AnalysisPanel::StringsTab);
        m_analysis->runStrings();
    }, "strings");
    addTool(QStringLiteral("&Carve Files"), [this]() {
        showAnalysis(AnalysisPanel::CarveTab);
        m_analysis->runCarve();
    }, "carve");
    addTool(QStringLiteral("Co&mpare with File..."), [this]() {
        showAnalysis(AnalysisPanel::CompareTab);
        m_analysis->runCompare();
    }, "compare");
    m_exportSelAct = addTool(QStringLiteral("E&xport Selection..."), [this]() { exportSelection(); });
    addTool(QStringLiteral("Apply &Template..."), [this]() { applyTemplateDialog(); }, "template");
    addTool(QStringLiteral("&Disassemble / Assemble"), [this]() { showAnalysis(AnalysisPanel::DisassemblyTab); }, "disassemble");
    addTool(QStringLiteral("&Rule Scan (YARA-style)"), [this]() {
        showAnalysis(AnalysisPanel::RulesTab);
    }, "rules");
    addTool(QStringLiteral("Create Patch (vs. &Saved File)..."), [this]() { createPatch(false); }, "patch");
    addTool(QStringLiteral("Create Patch vs. &Other File..."), [this]() { createPatch(true); });
    addTool(QStringLiteral("Export Analysis &Report..."), [this]() { exportReport(); }, "report");
    addTool(QStringLiteral("Clear &Highlights"), [this]() {
        if (HexView *v = activeHexView()) {
            for (const auto layer : {HexView::Layer::Search, HexView::Layer::Compare, HexView::Layer::Template}) {
                v->setMarks({}, layer);
            }
        }
    });
    toolsMenu->addSeparator();
    QAction *terminalAct = toolsMenu->addAction(QStringLiteral("Open in &Terminal"));
    setIcon(terminalAct, "terminal");
    m_namedActions.insert(QStringLiteral("terminal"), terminalAct);
    terminalAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+T")));
    terminalAct->setStatusTip(QStringLiteral(
        "Open a terminal in HexBridge's folder with hxb-cli on PATH and the open file in %HEXBRIDGE_FILE%"));
    connect(terminalAct, &QAction::triggered, this, &MainWindow::openTerminal);
    QMenu *runMenu = toolsMenu->addMenu(QStringLiteral("Run &hxb-cli on This File"));
    const struct {
        const char *label;
        const char *args;
    } runCommands[] = {{"info (format, entropy)", "info"},
                       {"strings", "strings -n 6"},
                       {"hash", "hash"},
                       {"carve", "carve"},
                       {"dump (first 256 bytes)", "dump -l 256"}};
    for (const auto &cmd : runCommands) {
        QAction *act = runMenu->addAction(QLatin1String(cmd.label));
        m_toolActs.push_back(act);
        const QString line = QStringLiteral("hxb-cli %1 \"%HEXBRIDGE_FILE%\"").arg(QLatin1String(cmd.args));
        connect(act, &QAction::triggered, this, [this, line]() { launchTerminal(line); });
    }
    QAction *copyCmdAct = toolsMenu->addAction(QStringLiteral("Copy &hxb-cli Command"));
    copyCmdAct->setStatusTip(QStringLiteral("Copy an 'hxb-cli dump' command for the current file"));
    connect(copyCmdAct, &QAction::triggered, this, &MainWindow::copyHxbCommand);

    QMenu *helpMenu = menuBar()->addMenu(QStringLiteral("&Help"));
    connect(helpMenu->addAction(QStringLiteral("&Website")), &QAction::triggered, this,
            []() { QDesktopServices::openUrl(QUrl(branding::kWebsite)); });
    connect(helpMenu->addAction(QStringLiteral("&Report an Issue")), &QAction::triggered, this,
            []() { QDesktopServices::openUrl(QUrl(branding::kIssues)); });
    connect(helpMenu->addAction(QStringLiteral("Check for &Updates")), &QAction::triggered, this,
            [this]() { AboutDialog::showUpdates(this); });
    connect(helpMenu->addAction(QStringLiteral("&Support Development")), &QAction::triggered, this,
            [this]() { AboutDialog::showSupport(this); });
    helpMenu->addSeparator();
    connect(helpMenu->addAction(QStringLiteral("&About %1").arg(branding::kName)), &QAction::triggered,
            this, [this]() { AboutDialog(this).exec(); });
    buildToolBar();
}


HexView *MainWindow::activeHexView() const {
    return viewForSubWindow(m_mdi->activeSubWindow());
}

HexView *MainWindow::viewForSubWindow(QMdiSubWindow *sub) const {
    if (!sub) return nullptr;
    return qobject_cast<HexView *>(sub->widget());
}

void MainWindow::connectView(HexView *view) {
    Bridge *bridge = view->bridge();

    connect(view, &HexView::selectionChanged, this, [this, view](quint64 start, quint64 length) {
        if (view != activeHexView()) return;
        m_analysis->setSelection(start, length);
        refreshStatus();
    });
    connect(view->bridge(), &Bridge::readOnlyBlocked, this, [this]() {
        statusBar()->showMessage(QStringLiteral("Read-only: editing and saving are disabled for this file"), 5000);
    });
    connect(view->bridge(), &Bridge::readOnlyChanged, this, [this, view](bool on) {
        if (auto *sub = qobject_cast<QMdiSubWindow *>(view->parentWidget())) {
            sub->setWindowTitle(QFileInfo(view->bridge()->filePath()).fileName() +
                                (on ? QStringLiteral(" [read-only]") : QString()));
        }
        if (view == activeHexView()) {
            refreshAll();
        }
    });
    connect(view, &HexView::insertModeChanged, this, [this, view](bool on) {
        if (view == activeHexView()) updateModeUi(on);
    });
    connect(view, &HexView::bookmarkRequested, this, [this](quint64 start, quint64 length) {
        m_analysis->setSelection(start, length);
        m_analysis->addBookmarkAtSelection();
        m_analysisDock->show();
    });
    connect(view, &HexView::statusMessage, this,
            [this](const QString &message, int timeoutMs) { statusBar()->showMessage(message, timeoutMs); });
    connect(bridge, &Bridge::dirtyChanged, this, [this](bool) {
        updateTitles();
        updateActions();
        refreshStatus();
    });
    connect(bridge, &Bridge::historyChanged, this, [this]() { updateActions(); });
    connect(bridge, &Bridge::dataChanged, this, [this, view](quint64, quint64) {
        if (view == activeHexView()) {
            refreshStatus();
            refreshStructure();
        }
    });
}

bool MainWindow::openPath(const QString &path, bool readOnly) {
    const QFileInfo info(path);
    const QString canonical = info.canonicalFilePath();

    // Already open? Just switch to its tab.
    if (!canonical.isEmpty()) {
        const auto subs = m_mdi->subWindowList();
        for (QMdiSubWindow *sub : subs) {
            HexView *existing = viewForSubWindow(sub);
            if (existing &&
                QFileInfo(existing->bridge()->filePath()).canonicalFilePath() == canonical) {
                m_mdi->setActiveSubWindow(sub);
                return true;
            }
        }
    }

    auto *bridge = new Bridge(this);
    connect(bridge, &Bridge::errorOccurred, this, &MainWindow::onError);
    if (!bridge->loadFile(path)) {
        delete bridge;
        return false;
    }

    auto *view = new HexView(bridge, m_mdi);
    bridge->setParent(view); // the bridge lives and dies with its view
    view->setBytesPerRow(m_bytesPerRow);
    bridge->setReadOnly(readOnly || Prefs::instance().values().openReadOnly);
    connectView(view);

    QMdiSubWindow *sub = m_mdi->addSubWindow(view);
    sub->setAttribute(Qt::WA_DeleteOnClose);
    sub->installEventFilter(this); // to ask before closing a modified file
    sub->setWindowTitle(info.fileName());
    sub->showMaximized();
    m_mdi->setActiveSubWindow(sub);
    view->setFocus();

    addRecentFile(info.absoluteFilePath());
    refreshAll();
    return true;
}

void MainWindow::openFile() {
    const QStringList files =
        QFileDialog::getOpenFileNames(this, QStringLiteral("Open Binary File"));
    for (const QString &file : files) openPath(file);
}

void MainWindow::saveFile() {
    HexView *view = activeHexView();
    if (!view) return;
    if (view->bridge()->saveFile()) {
        statusBar()->showMessage(QStringLiteral("Saved"), 3000);
        updateTitles();
        updateActions();
    }
}

bool MainWindow::confirmSaveOrDiscard(HexView *view) {
    Bridge *bridge = view->bridge();
    if (!bridge->isDirty()) return true;

    if (QMdiSubWindow *sub = qobject_cast<QMdiSubWindow *>(view->parentWidget())) {
        m_mdi->setActiveSubWindow(sub); // show the user which file we are asking about
    }
    const QString name = QFileInfo(bridge->filePath()).fileName();
    const auto answer = QMessageBox::warning(
        this, QStringLiteral("HexBridge"),
        QStringLiteral("Save changes to \"%1\" before closing?").arg(name),
        QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
    if (answer == QMessageBox::Save) return bridge->saveFile();
    return answer == QMessageBox::Discard;
}

bool MainWindow::eventFilter(QObject *watched, QEvent *event) {
    if (event->type() == QEvent::Close) {
        if (auto *sub = qobject_cast<QMdiSubWindow *>(watched)) {
            if (HexView *view = viewForSubWindow(sub)) {
                if (!confirmSaveOrDiscard(view)) {
                    event->ignore();
                    return true;
                }
            }
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::closeEvent(QCloseEvent *event) {
    const auto subs = m_mdi->subWindowList();
    for (QMdiSubWindow *sub : subs) {
        HexView *view = viewForSubWindow(sub);
        if (view && !confirmSaveOrDiscard(view)) {
            event->ignore();
            return;
        }
    }

    QSettings settings;
    settings.setValue(QStringLiteral("geometry"), saveGeometry());
    settings.setValue(QStringLiteral("windowState"), saveState());
    settings.setValue(QStringLiteral("bytesPerRow"), m_bytesPerRow);
    event->accept();
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasUrls()) event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event) {
    const auto urls = event->mimeData()->urls();
    for (const QUrl &url : urls) {
        if (url.isLocalFile()) openPath(url.toLocalFile());
    }
}


void MainWindow::find(bool forward) {
    HexView *view = activeHexView();
    if (!view) {
        statusBar()->showMessage(QStringLiteral("No file open"), 2500);
        return;
    }
    Bridge *bridge = view->bridge();
    const quint64 size = bridge->fileSize();
    if ((m_lastIsRegex ? m_lastRegex.isEmpty() : m_lastNeedle.isEmpty()) || size == 0) return;

    quint64 matchLength = static_cast<quint64>(m_lastNeedle.size());
    auto searchNext = [&](quint64 from) -> qint64 {
        if (!m_lastIsRegex) return bridge->findNext(m_lastNeedle, m_lastMask, from);
        QString error;
        const QVector<RangeEntry> r = bridge->regexNext(m_lastRegex, from, &error);
        if (r.isEmpty()) return -1;
        matchLength = r[0].length;
        return static_cast<qint64>(r[0].offset);
    };
    auto searchPrev = [&](quint64 from) -> qint64 {
        if (!m_lastIsRegex) return bridge->findPrevious(m_lastNeedle, m_lastMask, from);
        QString error;
        const QVector<RangeEntry> r = bridge->regexPrevious(m_lastRegex, from, &error);
        if (r.isEmpty()) return -1;
        matchLength = r[0].length;
        return static_cast<qint64>(r[0].offset);
    };

    QGuiApplication::setOverrideCursor(QCursor(Qt::WaitCursor));
    const quint64 cursor = view->cursorOffset();
    qint64 found = -1;
    bool wrapped = false;
    if (forward) {
        if (cursor + 1 < size) found = searchNext(cursor + 1);
        if (found < 0) {
            found = searchNext(0);
            wrapped = found >= 0;
        }
    } else {
        if (cursor > 0) found = searchPrev(cursor - 1);
        if (found < 0) {
            found = searchPrev(size - 1);
            wrapped = found >= 0;
        }
    }
    QGuiApplication::restoreOverrideCursor();

    if (found < 0) {
        statusBar()->showMessage(QStringLiteral("Pattern not found"), 3000);
        return;
    }
    view->setSelection(static_cast<quint64>(found), matchLength);
    statusBar()->showMessage(QStringLiteral("Match at %1%2")
                                 .arg(formatOffset(static_cast<quint64>(found)),
                                      wrapped ? QStringLiteral(" (wrapped around)") : QString()),
                             4000);
}

void MainWindow::goToOffset() {
    HexView *view = activeHexView();
    if (!view) return;

    bool accepted = false;
    const QString text = QInputDialog::getText(
        this, QStringLiteral("Go to Offset"),
        QStringLiteral("Offset - hex by default (1F40 or 0x1F40), decimal with a # prefix "
                       "(#8000); start with + or - to move relative to the cursor:"),
        QLineEdit::Normal, QString(), &accepted);
    if (!accepted) return;

    const quint64 size = view->bridge()->fileSize();
    quint64 target = 0;
    if (!parseOffsetText(text, view->cursorOffset(), &target)) {
        statusBar()->showMessage(QStringLiteral("Not a valid offset"), 4000);
        return;
    }
    if (target >= size) {
        statusBar()->showMessage(
            QStringLiteral("Offset %1 is beyond the end of the file (size %2)")
                .arg(formatOffset(target), formatOffset(size)),
            5000);
        return;
    }
    view->setCursorOffset(target);
    view->setFocus();
}

struct FindAllState {
    QVector<QPointer<Bridge>> targets;
    FindQuery query;
    QVector<AnalysisPanel::ResultRow> rows;
};

void MainWindow::findAll(const FindQuery &query) {
    auto state = std::make_shared<FindAllState>();
    state->query = query;
    if (query.allFiles) {
        const auto subs = m_mdi->subWindowList();
        for (QMdiSubWindow *sub : subs) {
            if (HexView *v = viewForSubWindow(sub)) state->targets.push_back(v->bridge());
        }
    } else if (HexView *view = activeHexView()) {
        state->targets.push_back(view->bridge());
    }
    if (state->targets.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("No file open"), 2500);
        return;
    }
    findAllStep(state, 0);
}

void MainWindow::findAllStep(const std::shared_ptr<FindAllState> &state, int index) {
    if (index >= state->targets.size()) {
        m_analysis->showResults(state->rows);
        m_analysisDock->show();
        m_analysisDock->raise();
        if (HexView *view = activeHexView()) {
            QVector<HexView::Mark> marks;
            for (const auto &r : state->rows) {
                if (r.bridge == view->bridge() && marks.size() < 20000) {
                    marks.push_back({r.offset, r.length, QColor(70, 140, 255, 100)});
                }
            }
            view->setMarks(marks, HexView::Layer::Search);
        }
        statusBar()->showMessage(QStringLiteral("%1 match(es)").arg(state->rows.size()), 5000);
        return;
    }
    Bridge *bridge = state->targets[index];
    if (!bridge) {
        findAllStep(state, index + 1);
        return;
    }
    JobRequest request;
    request.label = QStringLiteral("Searching %1").arg(QFileInfo(bridge->filePath()).fileName());
    request.a = 100000;
    if (state->query.isRegex) {
        request.kind = QStringLiteral("regex");
        request.text = state->query.regex;
    } else {
        request.kind = QStringLiteral("findall");
        request.data = state->query.needle;
        request.mask = state->query.mask;
    }
    QPointer<Bridge> target = bridge;
    m_jobs->start(bridge, request, [this, state, index, target](const QVector<JobRowEntry> &rows) {
        for (const JobRowEntry &r : rows) {
            if (state->rows.size() >= 200000) break;
            state->rows.push_back({target, r.a, r.b});
        }
        findAllStep(state, index + 1);
    });
}

void MainWindow::replaceCurrent(const QByteArray &needle, const QByteArray &mask,
                                const QByteArray &with) {
    HexView *view = activeHexView();
    if (!view || needle.isEmpty()) return;
    Bridge *bridge = view->bridge();
    const quint64 start = view->selectionStart();
    qint64 found = bridge->findNext(needle, mask, start);
    if (found < 0) found = bridge->findNext(needle, mask, 0);
    if (found < 0) {
        statusBar()->showMessage(QStringLiteral("Pattern not found"), 3000);
        return;
    }
    const quint64 at = static_cast<quint64>(found);
    if (at != start || view->selectionLength() != static_cast<quint64>(needle.size())) {
        view->setSelection(at, static_cast<quint64>(needle.size()));
        statusBar()->showMessage(QStringLiteral("Match at %1 - press Replace again to replace it")
                                     .arg(formatOffset(at)), 4000);
        return;
    }
    if (!bridge->replaceBytes(at, static_cast<quint64>(needle.size()), with)) return;
    const quint64 next = at + static_cast<quint64>(with.size());
    const qint64 following = bridge->findNext(needle, mask, next);
    if (following >= 0) {
        view->setSelection(static_cast<quint64>(following), static_cast<quint64>(needle.size()));
    } else {
        view->setCursorOffset(next);
    }
}

void MainWindow::replaceEverywhere(const QByteArray &needle, const QByteArray &mask,
                                   const QByteArray &with) {
    HexView *view = activeHexView();
    if (!view || needle.isEmpty()) return;
    const auto answer = QMessageBox::question(
        this, branding::kName, QStringLiteral("Replace every match in this file? You can undo each step."));
    if (answer != QMessageBox::Yes) return;
    QGuiApplication::setOverrideCursor(QCursor(Qt::WaitCursor));
    const qint64 count = view->bridge()->replaceAll(needle, mask, with);
    QGuiApplication::restoreOverrideCursor();
    if (count >= 0) statusBar()->showMessage(QStringLiteral("Replaced %1 occurrence(s)").arg(count), 5000);
}

void MainWindow::insertBytesDialog() {
    HexView *view = activeHexView();
    if (!view) return;
    Bridge *bridge = view->bridge();

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Insert Bytes"));
    auto *form = new QFormLayout(&dialog);
    auto *offset = new QLineEdit(formatOffset(view->cursorOffset()), &dialog);
    offset->setToolTip(QStringLiteral("Hex by default, #decimal; the file size appends at the end"));
    auto *count = new QSpinBox(&dialog);
    count->setRange(1, 1 << 30);
    count->setValue(1);
    auto *fill = new QLineEdit(QStringLiteral("00"), &dialog);
    fill->setMaxLength(2);
    auto *data = new QLineEdit(&dialog);
    data->setPlaceholderText(QStringLiteral("optional: hex bytes to insert instead, e.g. 90 90 CC"));
    form->addRow(QStringLiteral("Offset:"), offset);
    form->addRow(QStringLiteral("Count:"), count);
    form->addRow(QStringLiteral("Fill byte (hex):"), fill);
    form->addRow(QStringLiteral("Bytes:"), data);
    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(box);
    connect(box, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;

    quint64 at = 0;
    if (!parseOffsetText(offset->text(), view->cursorOffset(), &at) || at > bridge->fileSize()) {
        statusBar()->showMessage(QStringLiteral("Not a valid offset"), 4000);
        return;
    }
    if (!data->text().trimmed().isEmpty()) {
        QByteArray bytes;
        QByteArray mask;
        QString error;
        if (!parseHexPattern(data->text(), false, &bytes, &mask, &error)) {
            statusBar()->showMessage(error, 4000);
            return;
        }
        bridge->insertBytes(at, bytes);
        return;
    }
    bool ok = false;
    const uint value = fill->text().toUInt(&ok, 16);
    if (!ok || value > 255) {
        statusBar()->showMessage(QStringLiteral("Fill byte must be 00 to FF"), 4000);
        return;
    }
    bridge->insertFill(at, static_cast<quint64>(count->value()), static_cast<quint8>(value));
}

void MainWindow::fillSelectionDialog() {
    HexView *view = activeHexView();
    if (!view || view->bridge()->fileSize() == 0) return;
    bool accepted = false;
    const QString text = QInputDialog::getText(
        this, QStringLiteral("Fill Selection"),
        QStringLiteral("Fill %1 byte(s) at %2 with (hex byte):")
            .arg(view->selectionLength()).arg(formatOffset(view->selectionStart())),
        QLineEdit::Normal, QStringLiteral("00"), &accepted);
    if (!accepted) return;
    bool ok = false;
    const uint value = text.trimmed().toUInt(&ok, 16);
    if (!ok || value > 255) {
        statusBar()->showMessage(QStringLiteral("Fill byte must be 00 to FF"), 4000);
        return;
    }
    view->bridge()->fillRange(view->selectionStart(), view->selectionLength(), static_cast<quint8>(value));
}

void MainWindow::exportSelection() {
    HexView *view = activeHexView();
    if (!view || view->bridge()->fileSize() == 0) return;
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Export Selection"),
                                                      QStringLiteral("selection.bin"));
    if (path.isEmpty()) return;
    const qint64 written = view->bridge()->exportRange(path, view->selectionStart(), view->selectionLength());
    if (written >= 0) {
        statusBar()->showMessage(QStringLiteral("Wrote %1 byte(s) to %2").arg(written).arg(path), 5000);
    }
}

void MainWindow::saveCopyAs() {
    HexView *view = activeHexView();
    if (!view) return;
    const QString suggested = QFileInfo(view->bridge()->filePath()).fileName() + QStringLiteral(".copy");
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Save Copy As"), suggested);
    if (path.isEmpty()) return;
    if (QFileInfo(path).canonicalFilePath() == QFileInfo(view->bridge()->filePath()).canonicalFilePath()) {
        statusBar()->showMessage(QStringLiteral("Use Save to overwrite the open file"), 5000);
        return;
    }
    const qint64 written = view->bridge()->exportRange(path, 0, view->bridge()->fileSize());
    if (written >= 0) {
        statusBar()->showMessage(QStringLiteral("Saved a copy (%1) to %2").arg(formatSize(static_cast<quint64>(written)), path), 6000);
    }
}

void MainWindow::createPatch(bool askBaseline) {
    HexView *view = activeHexView();
    if (!view) return;
    Bridge *bridge = view->bridge();
    QString baseline = bridge->filePath();
    if (askBaseline) {
        baseline = QFileDialog::getOpenFileName(this, QStringLiteral("Original file to patch from"));
        if (baseline.isEmpty()) return;
    } else if (!bridge->isDirty()) {
        statusBar()->showMessage(QStringLiteral("No unsaved edits: nothing to patch. Use 'vs. Other File' to compare against another file."), 7000);
        return;
    }
    QString selectedFilter;
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Create Patch"), QStringLiteral("changes.ips"),
        QStringLiteral("IPS patch (*.ips);;BPS patch (*.bps);;JSON patch (*.json)"), &selectedFilter);
    if (path.isEmpty()) return;
    QString format = QStringLiteral("ips");
    if (path.endsWith(QStringLiteral(".bps"), Qt::CaseInsensitive) || selectedFilter.startsWith(QStringLiteral("BPS"))) format = QStringLiteral("bps");
    if (path.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive) || selectedFilter.startsWith(QStringLiteral("JSON"))) format = QStringLiteral("json");
    if (path.endsWith(QStringLiteral(".ips"), Qt::CaseInsensitive)) format = QStringLiteral("ips");
    QGuiApplication::setOverrideCursor(QCursor(Qt::WaitCursor));
    const qint64 written = bridge->writePatch(baseline, path, format);
    QGuiApplication::restoreOverrideCursor();
    if (written >= 0) {
        statusBar()->showMessage(QStringLiteral("Wrote %1 patch (%2) to %3").arg(format.toUpper(), formatSize(static_cast<quint64>(written)), path), 7000);
    }
}

void MainWindow::applyTemplateDialog() {
    HexView *view = activeHexView();
    if (!view) return;

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Apply Template"));
    dialog.resize(560, 480);
    auto *layout = new QVBoxLayout(&dialog);
    auto *top = new QHBoxLayout;
    auto *combo = new QComboBox(&dialog);
    const QVector<TemplateEntry> builtins = Bridge::builtinTemplates();
    combo->addItem(QStringLiteral("(custom)"));
    for (const TemplateEntry &t : builtins) combo->addItem(t.name);
    auto *load = new QPushButton(QStringLiteral("Load File..."), &dialog);
    auto *offset = new QLineEdit(formatOffset(view->cursorOffset()), &dialog);
    offset->setToolTip(QStringLiteral("Where the template starts (hex, or #decimal)"));
    offset->setMaximumWidth(140);
    top->addWidget(new QLabel(QStringLiteral("Template:"), &dialog));
    top->addWidget(combo, 1);
    top->addWidget(load);
    top->addWidget(new QLabel(QStringLiteral("at"), &dialog));
    top->addWidget(offset);
    layout->addLayout(top);

    auto *editor = new QPlainTextEdit(&dialog);
    editor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    editor->setPlaceholderText(QStringLiteral(
        "endian little\nmagic \"BM\"\nu32 file_size\nu16 width\nascii[4] tag\nrepeat 3 items {\n    u8 value\n}\n"
        "# types: u8 u16 u32 u64 i8 i16 i32 i64 f32 f64, bytes[N] ascii[N] utf16[N], seek, skip, magic"));
    layout->addWidget(editor, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, &dialog);
    QPushButton *apply = buttons->addButton(QStringLiteral("Apply to Structure Panel"), QDialogButtonBox::AcceptRole);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    apply->setDefault(true);

    connect(combo, &QComboBox::currentIndexChanged, &dialog, [=](int index) {
        if (index > 0) editor->setPlainText(builtins[index - 1].text);
    });
    connect(load, &QPushButton::clicked, &dialog, [&]() {
        const QString path = QFileDialog::getOpenFileName(&dialog, QStringLiteral("Load Template"));
        if (path.isEmpty()) return;
        QFile file(path);
        if (file.open(QIODevice::ReadOnly | QIODevice::Text)) editor->setPlainText(QString::fromUtf8(file.readAll()));
    });
    if (builtins.size() > 0) combo->setCurrentIndex(1);

    if (dialog.exec() != QDialog::Accepted) return;
    quint64 start = 0;
    if (!parseOffsetText(offset->text(), view->cursorOffset(), &start)) {
        statusBar()->showMessage(QStringLiteral("Not a valid start offset"), 4000);
        return;
    }
    const QVector<ParsedFieldInfo> fields = view->bridge()->applyTemplate(editor->toPlainText(), start);
    m_structure->setFields(QStringLiteral("Template: %1 (at %2)").arg(combo->currentText(), formatOffset(start)), fields);
    static const QColor kFieldColors[] = {QColor(86, 156, 214, 85), QColor(78, 201, 176, 85),
                                          QColor(220, 200, 110, 85), QColor(206, 145, 120, 85),
                                          QColor(197, 134, 192, 85), QColor(150, 200, 130, 85)};
    QVector<HexView::Mark> fieldMarks;
    for (int i = 0; i < fields.size() && fieldMarks.size() < 5000; ++i) {
        if (fields[i].size == 0 || fields[i].name == QStringLiteral("Error")) continue;
        fieldMarks.push_back({fields[i].offset, fields[i].size, kFieldColors[i % 6]});
    }
    view->setMarks(fieldMarks, HexView::Layer::Template);
    m_structureDock->show();
    m_structureDock->raise();
    const bool failed = !fields.isEmpty() && fields.last().name == QStringLiteral("Error");
    statusBar()->showMessage(failed ? QStringLiteral("Template stopped: %1").arg(fields.last().value)
                                    : QStringLiteral("Template applied: %1 field(s)").arg(fields.size()),
                             8000);
}

void MainWindow::openReadOnlyDialog() {
    const QStringList paths = QFileDialog::getOpenFileNames(this, QStringLiteral("Open Read-Only"));
    for (const QString &path : paths) openPath(path, true);
}

void MainWindow::setReadOnlyForActive(bool on) {
    if (HexView *view = activeHexView()) {
        if (on && view->bridge()->isDirty()) {
            statusBar()->showMessage(QStringLiteral("Unsaved edits stay in memory; saving is disabled while read-only"), 6000);
        }
        view->bridge()->setReadOnly(on);
    }
}

void MainWindow::openPreferences() {
    PreferencesDialog dialog(this);
    dialog.exec();
}

void MainWindow::exportReport() {
    HexView *view = activeHexView();
    if (!view) return;
    Bridge *bridge = view->bridge();

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Export Analysis Report"));
    dialog.resize(480, 360);
    auto *form = new QFormLayout(&dialog);
    auto *caseName = new QLineEdit(&dialog);
    auto *examiner = new QLineEdit(&dialog);
    auto *notes = new QPlainTextEdit(&dialog);
    notes->setPlaceholderText(QStringLiteral("Optional notes to include in the report"));
    auto *format = new QComboBox(&dialog);
    format->addItem(QStringLiteral("HTML (readable, self-contained)"), QStringLiteral("html"));
    format->addItem(QStringLiteral("JSON (for other tools)"), QStringLiteral("json"));
    form->addRow(QStringLiteral("Case:"), caseName);
    form->addRow(QStringLiteral("Examiner:"), examiner);
    form->addRow(QStringLiteral("Notes:"), notes);
    form->addRow(QStringLiteral("Format:"), format);
    auto *info = new QLabel(QStringLiteral("The report lists the file's hashes, format, entropy, indicators, embedded files and bookmarks. It scans the whole file, so large files take a while; you can cancel."), &dialog);
    info->setWordWrap(true);
    form->addRow(info);
    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(box);
    connect(box, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;

    const bool json = format->currentData().toString() == QStringLiteral("json");
    const QString base = QFileInfo(bridge->filePath()).completeBaseName();
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Save Report"), base + QStringLiteral("-report") + (json ? QStringLiteral(".json") : QStringLiteral(".html")),
        json ? QStringLiteral("JSON (*.json)") : QStringLiteral("HTML (*.html)"));
    if (path.isEmpty()) return;

    JobRequest request;
    request.kind = QStringLiteral("report");
    request.label = QStringLiteral("Building report");
    request.text = bridge->reportOptions(json, caseName->text(), examiner->text(), notes->toPlainText(),
                                         QCoreApplication::applicationVersion());
    m_jobs->start(bridge, request, [this, path, json](const QVector<JobRowEntry> &rows) {
        QFile file(path);
        if (rows.isEmpty() || Bridge::isOpenPath(path) || !file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            QMessageBox::warning(this, branding::kName, QStringLiteral("Could not write %1").arg(path));
            return;
        }
        file.write(rows[0].s1.toUtf8());
        file.close();
        statusBar()->showMessage(QStringLiteral("Report saved to %1").arg(path), 8000);
        if (!json) QDesktopServices::openUrl(QUrl::fromLocalFile(path));
    });
}

void MainWindow::setIcon(QAction *action, const char *name) {
    m_iconMap.push_back({action, QString::fromLatin1(name)});
    action->setIcon(Icons::get(QString::fromLatin1(name)));
    action->setIconVisibleInMenu(Prefs::instance().values().menuIcons);
}

void MainWindow::applyIcons() {
    Icons::refresh();
    const bool inMenus = Prefs::instance().values().menuIcons;
    for (const auto &entry : std::as_const(m_iconMap)) {
        entry.first->setIcon(Icons::get(entry.second));
        entry.first->setIconVisibleInMenu(inMenus);
    }
    if (m_cancelJob) m_cancelJob->setIcon(Icons::get(QStringLiteral("cancel")));
}

void MainWindow::buildToolBar() {
    const struct {
        QAction *action;
        const char *icon;
    } fixed[] = {{m_openAct, "open"},        {m_saveAct, "save"},         {m_saveCopyAct, "save-copy"},
                 {m_undoAct, "undo"},        {m_redoAct, "redo"},         {m_findAct, "find"},
                 {m_replaceAct, "replace"},  {m_goToAct, "goto"},         {m_insertModeAct, "insert-mode"},
                 {m_insertBytesAct, "insert"}, {m_bookmarkAct, "bookmark"}, {m_exportSelAct, "export"},
                 {m_prefsAct, "settings"},   {m_readOnlyAct, "lock"},     {m_revealAct, "folder"}};
    for (const auto &entry : fixed) {
        if (entry.action) setIcon(entry.action, entry.icon);
    }
    m_pasteHexAct->setIcon(Icons::get(QStringLiteral("paste")));
    setIcon(m_pasteHexAct, "paste");
    setIcon(m_deleteAct, "delete");
    setIcon(m_fillAct, "fill");

    m_toolbar = addToolBar(QStringLiteral("Main"));
    m_toolbar->setObjectName(QStringLiteral("MainToolBar"));
    m_toolbar->setMovable(false);
    m_toolbar->setIconSize(QSize(20, 20));
    m_toolbar->setToolButtonStyle(Qt::ToolButtonIconOnly);
    const auto add = [this](QAction *a) {
        if (a) m_toolbar->addAction(a);
    };
    for (QAction *a : {m_openAct, m_saveAct}) add(a);
    m_toolbar->addSeparator();
    for (QAction *a : {m_undoAct, m_redoAct}) add(a);
    m_toolbar->addSeparator();
    for (QAction *a : {m_findAct, m_replaceAct, m_goToAct}) add(a);
    m_toolbar->addSeparator();
    for (QAction *a : {m_insertModeAct, m_bookmarkAct}) add(a);
    m_toolbar->addSeparator();
    for (const char *name : {"entropy", "hash", "strings", "carve", "compare", "disassemble", "rules", "template", "report"}) {
        add(m_namedActions.value(QLatin1String(name)));
    }
    m_toolbar->addSeparator();
    add(m_namedActions.value(QStringLiteral("terminal")));
    add(m_readOnlyAct);
    setUnifiedTitleAndToolBarOnMac(true);
    applyIcons();
}

void MainWindow::changeEvent(QEvent *event) {
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange) {
        applyIcons();
    }
}

void MainWindow::showAnalysis(int tab) {
    m_analysisDock->show();
    m_analysisDock->raise();
    m_analysis->showTab(static_cast<AnalysisPanel::Tab>(tab));
}

void MainWindow::updateModeUi(bool insertMode) {
    m_modeLabel->setText(insertMode ? QStringLiteral("INS") : QStringLiteral("OVR"));
    QSignalBlocker blocker(m_insertModeAct);
    m_insertModeAct->setChecked(insertMode);
}


void MainWindow::applyBytesPerRow(int count) {
    Prefs::Values v = Prefs::instance().values();
    v.bytesPerRow = count;
    Prefs::instance().setValues(v);
}

void MainWindow::applyPrefsToViews() {
    const Prefs::Values &v = Prefs::instance().values();
    m_bytesPerRow = v.bytesPerRow;
    const auto subs = m_mdi->subWindowList();
    for (QMdiSubWindow *sub : subs) {
        if (HexView *view = viewForSubWindow(sub)) view->setBytesPerRow(m_bytesPerRow);
    }
    if (m_bytesPerRowGroup) {
        for (QAction *act : m_bytesPerRowGroup->actions()) act->setChecked(act->text().toInt() == m_bytesPerRow);
    }
    applyIcons();
}

void MainWindow::refreshAll() {
    HexView *active = activeHexView();
    m_analysis->setBridge(active ? active->bridge() : nullptr);
    if (active) {
        m_analysis->setSelection(active->selectionStart(), active->selectionLength());
        updateModeUi(active->insertMode());
    }
    refreshStatus();
    refreshStructure();
    updateTitles();
    updateActions();
}

void MainWindow::refreshStatus() {
    HexView *view = activeHexView();
    setWindowFilePath(view ? view->bridge()->filePath() : QString());
    if (!view) {
        m_inspector->clear();
        m_statusLabel->setText(QStringLiteral("No file"));
        m_stateIcon->clear();
        m_stateIcon->setToolTip(QString());
        return;
    }
    Bridge *bridge = view->bridge();
    const bool dirty = bridge->isDirty();
    m_stateIcon->setPixmap(
        stateIcon(dirty).pixmap(QSize(16, 16), m_stateIcon->devicePixelRatioF()));
    m_stateIcon->setToolTip(dirty ? QStringLiteral("Unsaved changes")
                                  : QStringLiteral("No unsaved changes"));
    const quint64 cursor = view->cursorOffset();
    m_inspector->updateSelection(bridge->readSlice(cursor, 16), cursor);

    QString text = QStringLiteral("Offset %1").arg(formatOffset(cursor));
    if (view->selectionLength() > 1) {
        text += QStringLiteral("  |  Selection: %1 bytes").arg(view->selectionLength());
    }
    text += QStringLiteral("  |  Size: %1").arg(formatSize(bridge->fileSize()));
    m_statusLabel->setText(text);
}

void MainWindow::refreshStructure() {
    HexView *view = activeHexView();
    if (!view) {
        m_structure->clear();
        return;
    }
    const auto fields = view->bridge()->parseStructure();
    if (fields.isEmpty()) {
        m_structure->clear();
    } else {
        m_structure->setFields(view->bridge()->structureName(), fields);
    }
}

void MainWindow::updateTitles() {
    const auto subs = m_mdi->subWindowList();
    for (QMdiSubWindow *sub : subs) {
        HexView *view = viewForSubWindow(sub);
        if (!view) continue;
        const QString name = QFileInfo(view->bridge()->filePath()).fileName();
        const bool dirty = view->bridge()->isDirty();
        sub->setWindowTitle(dirty ? name + QStringLiteral(" *") : name);
        sub->setWindowIcon(stateIcon(dirty)); // shown on the tab
    }

    HexView *active = activeHexView();
    if (!active) {
        setWindowTitle(QStringLiteral("HexBridge"));
        return;
    }
    const QString name = QFileInfo(active->bridge()->filePath()).fileName();
    setWindowTitle(QStringLiteral("%1%2 - HexBridge")
                       .arg(name, active->bridge()->isDirty() ? QStringLiteral(" *") : QString()));
}

void MainWindow::updateActions() {
    HexView *view = activeHexView();
    const bool has = view != nullptr;
    const Bridge *bridge = has ? view->bridge() : nullptr;

    const bool editable = has && !bridge->readOnly();
    m_saveAct->setEnabled(editable && bridge->isDirty());
    m_saveCopyAct->setEnabled(has);
    m_closeTabAct->setEnabled(has);
    m_undoAct->setEnabled(editable && bridge->canUndo());
    m_redoAct->setEnabled(editable && bridge->canRedo());
    m_revealAct->setEnabled(has);
    m_readOnlyAct->setEnabled(has);
    {
        const QSignalBlocker blocker(m_readOnlyAct);
        m_readOnlyAct->setChecked(has && bridge->readOnly());
    }
    m_lockLabel->setVisible(has && bridge->readOnly());
    m_copyHexAct->setEnabled(has);
    m_copyTextAct->setEnabled(has);
    m_copyCArrayAct->setEnabled(has);
    m_selectAllAct->setEnabled(has);
    m_findNextAct->setEnabled(has);
    m_findPrevAct->setEnabled(has);
    m_goToAct->setEnabled(has);
    for (QAction *act : {m_insertModeAct, m_pasteHexAct, m_pasteHexInsertAct, m_pasteTextAct,
                         m_deleteAct, m_fillAct, m_insertBytesAct}) {
        act->setEnabled(editable);
    }
    m_bookmarkAct->setEnabled(has);
    m_replaceAct->setEnabled(editable);
    for (QAction *act : m_toolActs) act->setEnabled(has);
}

void MainWindow::onError(const QString &message) {
    statusBar()->showMessage(message, 5000);
    QMessageBox::warning(this, QStringLiteral("HexBridge"), message);
}


void MainWindow::addRecentFile(const QString &path) {
    QSettings settings;
    QStringList files = settings.value(QStringLiteral("recentFiles")).toStringList();
    files.removeAll(path);
    files.prepend(path);
    while (files.size() > kMaxRecentFiles) files.removeLast();
    settings.setValue(QStringLiteral("recentFiles"), files);
    updateRecentMenu();
}

void MainWindow::updateRecentMenu() {
    m_recentMenu->clear();
    const QSettings settings;
    const QStringList files = settings.value(QStringLiteral("recentFiles")).toStringList();

    for (const QString &path : files) {
        QString label = QFileInfo(path).fileName();
        label.replace(QLatin1Char('&'), QStringLiteral("&&")); // '&' would become a mnemonic
        QAction *act = m_recentMenu->addAction(label);
        act->setToolTip(path);
        connect(act, &QAction::triggered, this, [this, path]() { openPath(path); });
    }
    if (!files.isEmpty()) {
        m_recentMenu->addSeparator();
        QAction *clear = m_recentMenu->addAction(QStringLiteral("Clear List"));
        connect(clear, &QAction::triggered, this, [this]() {
            QSettings s;
            s.remove(QStringLiteral("recentFiles"));
            updateRecentMenu();
        });
    }
    m_recentMenu->setEnabled(!files.isEmpty());
}


void MainWindow::openTerminal() {
    launchTerminal(QString());
}

void MainWindow::launchTerminal(const QString &command) {
    const HexView *view = activeHexView();
    const QString file = view ? view->bridge()->filePath() : QString();
    const QString hxbDir = Terminal::hxbDirectory();
    const QString dir = hxbDir.isEmpty() ? QCoreApplication::applicationDirPath() : hxbDir;

    QString error;
    if (!Terminal::open(dir, file, &error, command)) {
        QMessageBox box(QMessageBox::Warning, QStringLiteral("Open in Terminal"), error,
                        QMessageBox::Close, this);
        QPushButton *copy = box.addButton(QStringLiteral("Copy hxb-cli Command"), QMessageBox::ActionRole);
        box.exec();
        if (box.clickedButton() == copy) copyHxbCommand();
        return;
    }
    if (hxbDir.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Terminal opened. hxb-cli was not found next to HexBridge; add it to PATH."),
            8000);
    }
}

void MainWindow::copyHxbCommand() {
    const HexView *view = activeHexView();
    const QString file = view ? view->bridge()->filePath() : QString();
    const QString text = file.isEmpty() ? Terminal::hxbCommand() + QStringLiteral(" --help")
                                        : Terminal::dumpCommandFor(file);
    QApplication::clipboard()->setText(text);
    statusBar()->showMessage(QStringLiteral("Copied: ") + text, 6000);
}
