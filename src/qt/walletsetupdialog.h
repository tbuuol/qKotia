// Copyright (c) 2026 The Kotia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WALLETSETUPDIALOG_H
#define BITCOIN_QT_WALLETSETUPDIALOG_H

#include "wallet/crypter.h"

#include <QDialog>
#include <QList>

class QButtonGroup;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QStackedWidget;
class QVBoxLayout;

/** Asks before the first start how the new wallet is to be backed up:
 *  with words, only with the wallet file, or restored from words.
 */
class WalletSetupDialog : public QDialog
{
    Q_OBJECT

public:
    enum Choice {
        CreateWithWords,
        CreateWithFile,
        RestoreFromWords
    };

    explicit WalletSetupDialog(QWidget* parent = 0);
    ~WalletSetupDialog();

    /** Shows the dialog if there is no wallet file yet and nothing about it was given
     *  on the command line. Must be called before the wallet is loaded.
     *  @returns false if the user wants to quit
     */
    static bool setupWallet();

    /** True once after a wallet with words was set up: a password should be offered. */
    static bool takeOfferEncryption();

    Choice getChoice() const;
    const CKeyingMaterial& getEntropy() const { return entropy; }

public Q_SLOTS:
    void accept();
    void reject();

protected:
    bool eventFilter(QObject* object, QEvent* event);
    void closeEvent(QCloseEvent* event);

private Q_SLOTS:
    void updateButtons();

private:
    enum Page {
        PageChoice,
        PageWords,
        PageCheck,
        PageRestore
    };

    QStackedWidget* pages;
    QButtonGroup* choices;
    QList<QLabel*> wordLabels;
    QList<int> checkPositions;
    QList<QLabel*> checkLabels;
    QList<QLineEdit*> checkEdits;
    QLabel* checkError;
    QPlainTextEdit* restoreEdit;
    QLabel* restoreError;
    QPushButton* backButton;
    QPushButton* nextButton;
    CKeyingMaterial entropy;

    QVBoxLayout* addPage(const QString& heading, const QString& text);
    void addChoice(QVBoxLayout* layout, Choice choice, const QString& title, const QString& text);
    void showPage(Page page);
    void newWords();
    bool checkWords();
    bool restoreWords();
};

#endif // BITCOIN_QT_WALLETSETUPDIALOG_H
