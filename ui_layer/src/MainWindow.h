#pragma once

#include <QByteArray>
#include <QHash>

#include <memory>
#include <QList>
#include <QPair>
#include <QPointer>
#include <QMainWindow>
#include <QString>

class QAction;
class QActionGroup;
class QCloseEvent;
class QDockWidget;
class QDragEnterEvent;
class QDropEvent;
class QLabel;
class QMdiArea;
class QMdiSubWindow;
class QMenu;
class Bridge;
class AnalysisPanel;
class JobRunner;
class QProgressBar;
class QToolBar;
class QToolButton;
struct FindAllState;
struct FindQuery;
class ColorKey;
class FindBar;
class HexView;
class InspectorPanel;
class StructurePanel;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

    /// Open a file in a new tab (or activate its tab if it is already open).
    bool openPath(const QString &path, bool readOnly = false);

protected:
    void closeEvent(QCloseEvent *event) override;
    void changeEvent(QEvent *event) override;
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private slots:
    void openFile();
    void saveFile();
    void goToOffset();
    void insertBytesDialog();
    void fillSelectionDialog();
    void exportSelection();
    void saveCopyAs();
    void createPatch(bool askBaseline);
    void applyTemplateDialog();
    void openTerminal();
    void copyHxbCommand();
    void onError(const QString &message);

private:
    void setupUi();
    void setupMenus();
    void connectView(HexView *view);

    HexView *activeHexView() const;
    HexView *viewForSubWindow(QMdiSubWindow *sub) const;

    void find(bool forward);
    void findAll(const FindQuery &query);
    void findAllStep(const std::shared_ptr<FindAllState> &state, int index);
    void openReadOnlyDialog();
    void setReadOnlyForActive(bool on);
    void openPreferences();
    void exportReport();
    void applyIcons();
    void applyPrefsToViews();
    void buildToolBar();
    void setIcon(QAction *action, const char *name);
    void replaceCurrent(const QByteArray &needle, const QByteArray &mask, const QByteArray &with);
    void replaceEverywhere(const QByteArray &needle, const QByteArray &mask, const QByteArray &with);
    void showAnalysis(int tab);
    void launchTerminal(const QString &command);
    void updateModeUi(bool insertMode);
    bool confirmSaveOrDiscard(HexView *view);

    void applyBytesPerRow(int count);
    void refreshAll();
    void refreshStatus();
    void refreshStructure();
    void updateTitles();
    void updateActions();

    void addRecentFile(const QString &path);
    void updateRecentMenu();

    QMdiArea *m_mdi = nullptr;
    FindBar *m_findBar = nullptr;
    AnalysisPanel *m_analysis = nullptr;
    QDockWidget *m_analysisDock = nullptr;
    QLabel *m_modeLabel = nullptr;
    QLabel *m_lockLabel = nullptr;
    QLabel *m_progressLabel = nullptr;
    QProgressBar *m_progress = nullptr;
    QToolButton *m_cancelJob = nullptr;
    JobRunner *m_jobs = nullptr;
    QToolBar *m_toolbar = nullptr;
    QVector<QPair<QAction *, QString>> m_iconMap;
    QHash<QString, QAction *> m_namedActions;
    QAction *m_openAct = nullptr;
    QAction *m_readOnlyAct = nullptr;
    QAction *m_prefsAct = nullptr;
    QAction *m_revealAct = nullptr;
    QString m_lastRegex;
    bool m_lastIsRegex = false;
    InspectorPanel *m_inspector = nullptr;
    StructurePanel *m_structure = nullptr;
    QDockWidget *m_inspectorDock = nullptr;
    QDockWidget *m_structureDock = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_stateIcon = nullptr;
    ColorKey *m_colorKey = nullptr;
    QMenu *m_recentMenu = nullptr;

    QAction *m_saveAct = nullptr;
    QAction *m_saveCopyAct = nullptr;
    QAction *m_closeTabAct = nullptr;
    QAction *m_undoAct = nullptr;
    QAction *m_redoAct = nullptr;
    QAction *m_copyHexAct = nullptr;
    QAction *m_copyTextAct = nullptr;
    QAction *m_copyCArrayAct = nullptr;
    QAction *m_selectAllAct = nullptr;
    QAction *m_findAct = nullptr;
    QAction *m_findNextAct = nullptr;
    QAction *m_findPrevAct = nullptr;
    QAction *m_goToAct = nullptr;
    QAction *m_insertModeAct = nullptr;
    QAction *m_pasteHexAct = nullptr;
    QAction *m_pasteHexInsertAct = nullptr;
    QAction *m_pasteTextAct = nullptr;
    QAction *m_deleteAct = nullptr;
    QAction *m_fillAct = nullptr;
    QAction *m_insertBytesAct = nullptr;
    QAction *m_bookmarkAct = nullptr;
    QAction *m_replaceAct = nullptr;
    QAction *m_exportSelAct = nullptr;
    QList<QAction *> m_toolActs;
    QActionGroup *m_bytesPerRowGroup = nullptr;

    QByteArray m_lastNeedle;
    QByteArray m_lastMask;
    int m_bytesPerRow = 16;
};
