#include "Jobs.h"

JobRunner::JobRunner(QObject *parent) : QObject(parent) {
    m_timer.setInterval(60);
    connect(&m_timer, &QTimer::timeout, this, &JobRunner::poll);
}

JobRunner::~JobRunner() {
    if (m_job) m_job->cancel();
}

bool JobRunner::start(Bridge *bridge, const JobRequest &request, Done done) {
    if (!bridge) return false;
    if (m_job) {
        emit rejected(QStringLiteral("Another background task is still running: %1").arg(m_label));
        return false;
    }
    std::unique_ptr<JobHandle> job = bridge->startJob(request);
    if (!job) return false;
    m_job = std::move(job);
    m_bridge = bridge;
    m_label = request.label.isEmpty() ? request.kind : request.label;
    m_done = std::move(done);
    emit started(m_label);
    emit progress(0);
    m_timer.start();
    return true;
}

void JobRunner::cancel() {
    if (m_job) m_job->cancel();
}

void JobRunner::poll() {
    if (!m_job) {
        m_timer.stop();
        return;
    }
    emit progress(m_job->progress());
    if (!m_job->isFinished()) return;

    m_timer.stop();
    const bool wasCancelled = m_job->wasCancelled();
    const QString error = m_job->error();
    QVector<JobRowEntry> rows;
    if (!wasCancelled && error.isEmpty()) rows = m_job->takeRows();
    Done done = std::move(m_done);
    m_done = nullptr;
    m_job.reset();

    emit finished();
    if (wasCancelled) {
        emit cancelled();
    } else if (!error.isEmpty()) {
        emit failed(error);
    } else if (done) {
        done(rows);
    }
}
