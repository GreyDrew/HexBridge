#pragma once

#include <QDialog>

/// About box modelled on the GTK / Mousepad one: a single centred page with the
/// icon, name, version and tagline, a framed facts card, and a button row
/// (Credits, License, Updates, Support on the left, Close on the right).
class AboutDialog : public QDialog {
    Q_OBJECT
public:
    explicit AboutDialog(QWidget *parent = nullptr);

    static void showCredits(QWidget *parent);
    static void showLicense(QWidget *parent);
    static void showUpdates(QWidget *parent);
    static void showSupport(QWidget *parent);
};
