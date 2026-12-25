#pragma once

#include <QObject>
#include <QPointer>
#include <QTimer>

#include <functional>
#include <memory>

#include "Bridge.h"

/// Runs one background scan at a time and reports progress to the UI. The
/// scan works on a snapshot of the file, so editing can continue meanwhile.
class JobRunner : public QObject {
    Q_OBJECT
public:
    using Done = std::function<void(const QVector<JobRowEntry> &rows)>;

    explicit JobRunner(QObject *parent = nullptr);
    ~JobRunner() override;

    bool busy() const { return m_job != nullptr; }
    /// The file the running (or just finished) job works on.
    Bridge *bridge() const { return m_bridge; }
    QString label() const { return m_label; }

    /// Start `request` over `bridge`'s current contents; `done` runs on the UI
    /// thread with the result rows (not called after a cancel or an error).
    /// Returns false, and tells the user why, if a job is already running.
    bool start(Bridge *bridge, const JobRequest &request, Done done);
    void cancel();

signals:
    void started(const QString &label);
    void progress(int permille);
    /// The job ended, however it ended; hide the progress UI.
    void finished();
    void cancelled();
    void failed(const QString &message);
    void rejected(const QString &message);

private:
    void poll();

    QTimer m_timer;
    std::unique_ptr<JobHandle> m_job;
    QPointer<Bridge> m_bridge;
    QString m_label;
    Done m_done;
};
