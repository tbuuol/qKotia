// Copyright (c) 2026 The Kotia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include "walletsetupdialog.h"

#include "random.h"
#include "util.h"
#include "wallet/mnemonic.h"
#include "wallet/wallet.h"

#include <boost/filesystem.hpp>

#include <QButtonGroup>
#include <QCloseEvent>
#include <QEvent>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QStackedWidget>
#include <QStyle>
#include <QVBoxLayout>

#include <algorithm>

static const int NUM_WORDS = mnemonic::NEW_ENTROPY_SIZE * 3 / 4;
static const int NUM_CHECKED_WORDS = 3;

static bool fOfferEncryption = false;

static QLabel* newErrorLabel()
{
    QLabel* label = new QLabel();
    label->setWordWrap(true);
    label->setStyleSheet("QLabel { color: #ff8f8f; }");
    return label;
}

WalletSetupDialog::WalletSetupDialog(QWidget* parent) :
    QDialog(parent)
{
    setWindowTitle(tr("Set up your wallet"));
    setWindowIcon(QIcon(":icons/bitcoin"));

    pages = new QStackedWidget();
    choices = new QButtonGroup(this);

    // The order of the pages is the one of enum Page.
    QVBoxLayout* layout = addPage(tr("Set up your wallet"), tr("Choose how you can get your coins back if this computer is lost or broken. This cannot be changed later for this wallet."));
    addChoice(layout, CreateWithWords, tr("Create with 12 words"),
              tr("Write down 12 words. They restore this wallet on any computer, even if this one is lost. "
                 "Anyone who has the words can take your coins. Labels are not restored."));
    addChoice(layout, CreateWithFile, tr("Create with wallet file (classic)"),
              tr("Your keys exist only in wallet.dat. Without a backup of this file, your coins are lost. "
                 "Make a new backup after encrypting the wallet and after creating a Q address."));
    addChoice(layout, RestoreFromWords, tr("Restore from 12 words"),
              tr("Enter your words. qKotia scans the block chain for your coins. This can take a while."));
    layout->addStretch();

    layout = addPage(tr("Your 12 words"), tr("Write these words down on paper, in this order. Do not take a photo of them and do not store them on a computer."));
    QFrame* panel = new QFrame();
    panel->setProperty("walletPanel", true);
    QGridLayout* grid = new QGridLayout(panel);
    grid->setContentsMargins(24, 20, 24, 20);
    grid->setVerticalSpacing(14);
    const int nRows = NUM_WORDS / 3;
    for (int i = 0; i < NUM_WORDS; i++) {
        QLabel* number = new QLabel(QString("%1.").arg(i + 1));
        number->setProperty("walletSupporting", true);
        number->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        QLabel* word = new QLabel();
        QFont font = word->font();
        font.setPointSize(font.pointSize() + 3);
        font.setBold(true);
        word->setFont(font);
        grid->addWidget(number, i % nRows, i / nRows * 2);
        grid->addWidget(word, i % nRows, i / nRows * 2 + 1);
        grid->setColumnStretch(i / nRows * 2 + 1, 1);
        wordLabels.append(word);
    }
    layout->addWidget(panel);
    QLabel* warning = new QLabel(tr("Anyone who has these words can take your coins. Nobody can replace them if you lose them."));
    warning->setWordWrap(true);
    layout->addWidget(warning);
    layout->addStretch();

    layout = addPage(tr("Check your words"), tr("Enter these words from your paper."));
    panel = new QFrame();
    panel->setProperty("walletPanel", true);
    grid = new QGridLayout(panel);
    grid->setContentsMargins(24, 20, 24, 20);
    grid->setVerticalSpacing(14);
    for (int i = 0; i < NUM_CHECKED_WORDS; i++) {
        QLabel* label = new QLabel();
        QLineEdit* edit = new QLineEdit();
        edit->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText | Qt::ImhSensitiveData);
        connect(edit, SIGNAL(textChanged(QString)), this, SLOT(updateButtons()));
        grid->addWidget(label, i, 0);
        grid->addWidget(edit, i, 1);
        checkLabels.append(label);
        checkEdits.append(edit);
    }
    layout->addWidget(panel);
    layout->addWidget(checkError = newErrorLabel());
    layout->addStretch();

    layout = addPage(tr("Restore from 12 words"), tr("Enter your words in the right order, separated by spaces. Wallets with 15, 18, 21 or 24 words can be restored as well."));
    restoreEdit = new QPlainTextEdit();
    restoreEdit->setTabChangesFocus(true);
    restoreEdit->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText | Qt::ImhSensitiveData);
    restoreEdit->setMaximumHeight(130);
    connect(restoreEdit, SIGNAL(textChanged()), this, SLOT(updateButtons()));
    layout->addWidget(restoreEdit);
    layout->addWidget(restoreError = newErrorLabel());
    QLabel* note = new QLabel(tr("qKotia looks for coins of classic addresses and of Q addresses. Labels, imported keys and multisig addresses are not part of the words."));
    note->setWordWrap(true);
    note->setProperty("walletSupporting", true);
    layout->addWidget(note);
    layout->addStretch();

    QPushButton* quitButton = new QPushButton(tr("Quit"));
    backButton = new QPushButton(tr("Back"));
    nextButton = new QPushButton();
    quitButton->setAutoDefault(false);
    backButton->setAutoDefault(false);
    nextButton->setDefault(true);
    connect(quitButton, SIGNAL(clicked()), this, SLOT(close()));
    connect(backButton, SIGNAL(clicked()), this, SLOT(reject()));
    connect(nextButton, SIGNAL(clicked()), this, SLOT(accept()));
    QHBoxLayout* buttons = new QHBoxLayout();
    buttons->addWidget(quitButton);
    buttons->addStretch();
    buttons->addWidget(backButton);
    buttons->addWidget(nextButton);

    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(28, 24, 28, 22);
    mainLayout->setSpacing(18);
    mainLayout->addWidget(pages);
    mainLayout->addLayout(buttons);

    // Make the choice easy to see on the dark panels.
    setStyleSheet("QRadioButton::indicator { width: 14px; height: 14px; border: 1px solid #6fa3bd; border-radius: 8px; background-color: #0b1c2d; }"
                  "QRadioButton::indicator:checked { width: 6px; height: 6px; border: 5px solid #4ce3c8; }"
                  "QFrame[walletPanel=\"true\"][chosen=\"true\"] { border-color: #4ce3c8; }");

    showPage(PageChoice);
    resize(720, 600);
}

WalletSetupDialog::~WalletSetupDialog()
{
    // Attempt to overwrite text so that it does not linger around in memory
    restoreEdit->setPlainText(QString(restoreEdit->toPlainText().size(), ' '));
    Q_FOREACH (QLineEdit* edit, checkEdits)
        edit->setText(QString(edit->text().size(), ' '));
    Q_FOREACH (QLabel* label, wordLabels)
        label->setText(QString(label->text().size(), ' '));
}

QVBoxLayout* WalletSetupDialog::addPage(const QString& heading, const QString& text)
{
    QWidget* page = new QWidget();
    QVBoxLayout* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);
    QLabel* headingLabel = new QLabel(heading);
    headingLabel->setProperty("walletHeading", true);
    layout->addWidget(headingLabel);
    QLabel* textLabel = new QLabel(text);
    textLabel->setProperty("walletSupporting", true);
    textLabel->setWordWrap(true);
    layout->addWidget(textLabel);
    pages->addWidget(page);
    return layout;
}

void WalletSetupDialog::addChoice(QVBoxLayout* layout, Choice choice, const QString& title, const QString& text)
{
    QFrame* panel = new QFrame();
    panel->setProperty("walletPanel", true);
    panel->setCursor(Qt::PointingHandCursor);
    QVBoxLayout* panelLayout = new QVBoxLayout(panel);
    panelLayout->setContentsMargins(18, 14, 18, 14);
    QRadioButton* button = new QRadioButton(title);
    QFont font = button->font();
    font.setBold(true);
    button->setFont(font);
    QLabel* label = new QLabel(text);
    label->setWordWrap(true);
    label->setIndent(24);
    panelLayout->addWidget(button);
    panelLayout->addWidget(label);
    layout->addWidget(panel);

    choices->addButton(button, choice);
    connect(button, SIGNAL(toggled(bool)), this, SLOT(updateButtons()));
    // A click anywhere on the panel selects it.
    panel->installEventFilter(this);
}

bool WalletSetupDialog::eventFilter(QObject* object, QEvent* event)
{
    if (event->type() == QEvent::MouseButtonRelease) {
        if (QRadioButton* button = object->findChild<QRadioButton*>())
            button->click();
    }
    return QDialog::eventFilter(object, event);
}

WalletSetupDialog::Choice WalletSetupDialog::getChoice() const
{
    return static_cast<Choice>(choices->checkedId());
}

void WalletSetupDialog::showPage(Page page)
{
    pages->setCurrentIndex(page);
    backButton->setVisible(page != PageChoice);
    if (page == PageCheck) {
        checkError->clear();
        checkEdits[0]->setFocus();
    } else if (page == PageRestore) {
        restoreEdit->setFocus();
    }
    updateButtons();
}

void WalletSetupDialog::updateButtons()
{
    bool fComplete = true;
    QString text = tr("Next");
    switch (pages->currentIndex()) {
    case PageChoice:
        Q_FOREACH (QAbstractButton* button, choices->buttons()) {
            QWidget* panel = button->parentWidget();
            panel->setProperty("chosen", button->isChecked());
            panel->style()->unpolish(panel);
            panel->style()->polish(panel);
        }
        fComplete = choices->checkedId() >= 0;
        if (choices->checkedId() == CreateWithFile)
            text = tr("Create wallet");
        break;
    case PageCheck:
        Q_FOREACH (QLineEdit* edit, checkEdits)
            fComplete = fComplete && !edit->text().trimmed().isEmpty();
        text = tr("Create wallet");
        break;
    case PageRestore:
        fComplete = !restoreEdit->toPlainText().trimmed().isEmpty();
        restoreError->clear();
        text = tr("Restore wallet");
        break;
    }
    nextButton->setText(text);
    nextButton->setEnabled(fComplete);
}

void WalletSetupDialog::newWords()
{
    entropy.resize(mnemonic::NEW_ENTROPY_SIZE);
    GetStrongRandBytes(entropy.data(), entropy.size());

    SecureString words;
    mnemonic::EntropyToWords(entropy, words);
    size_t nStart = 0;
    for (int i = 0; i < NUM_WORDS; i++) {
        const size_t nEnd = std::min(words.find(' ', nStart), words.size());
        wordLabels[i]->setText(QString::fromLatin1(words.data() + nStart, nEnd - nStart));
        nStart = nEnd + 1;
    }

    checkPositions.clear();
    while (checkPositions.size() < NUM_CHECKED_WORDS) {
        const int nPosition = GetRand(NUM_WORDS);
        if (!checkPositions.contains(nPosition))
            checkPositions.append(nPosition);
    }
    std::sort(checkPositions.begin(), checkPositions.end());
    for (int i = 0; i < NUM_CHECKED_WORDS; i++) {
        checkLabels[i]->setText(tr("Word %1").arg(checkPositions[i] + 1));
        checkEdits[i]->clear();
    }
}

bool WalletSetupDialog::checkWords()
{
    for (int i = 0; i < NUM_CHECKED_WORDS; i++) {
        if (checkEdits[i]->text().trimmed().toLower() != wordLabels[checkPositions[i]]->text()) {
            checkError->setText(tr("Word %1 is not right. Compare it with your paper, or go back and look at the words again.").arg(checkPositions[i] + 1));
            checkEdits[i]->setFocus();
            checkEdits[i]->selectAll();
            return false;
        }
    }
    return true;
}

bool WalletSetupDialog::restoreWords()
{
    const QByteArray text = restoreEdit->toPlainText().toUtf8();
    const SecureString words(text.constData(), text.size());
    std::string strError;
    if (!mnemonic::WordsToEntropy(words, entropy, strError)) {
        restoreError->setText(QString::fromStdString(strError));
        restoreEdit->setFocus();
        return false;
    }
    return true;
}

/** Next page, or finished */
void WalletSetupDialog::accept()
{
    switch (pages->currentIndex()) {
    case PageChoice:
        if (choices->checkedId() < 0)
            return;
        entropy.clear();
        if (getChoice() == CreateWithWords) {
            newWords();
            showPage(PageWords);
        } else if (getChoice() == RestoreFromWords) {
            showPage(PageRestore);
        } else {
            QDialog::accept();
        }
        return;
    case PageWords:
        showPage(PageCheck);
        return;
    case PageCheck:
        if (checkWords())
            QDialog::accept();
        return;
    case PageRestore:
        if (restoreWords())
            QDialog::accept();
        return;
    }
}

/** Previous page, also with the escape key */
void WalletSetupDialog::reject()
{
    switch (pages->currentIndex()) {
    case PageCheck:
        showPage(PageWords);
        return;
    case PageWords:
    case PageRestore:
        showPage(PageChoice);
        return;
    }
    QDialog::reject();
}

/** Closing the window quits on every page. */
void WalletSetupDialog::closeEvent(QCloseEvent* event)
{
    QDialog::reject();
    event->accept();
}

bool WalletSetupDialog::setupWallet()
{
    if (GetBoolArg("-disablewallet", false) || mapArgs.count("-mnemonicwallet") ||
        mapArgs.count("-restoremnemonic") || mapArgs.count("-usehd") || mapArgs.count("-salvagewallet") ||
        boost::filesystem::exists(GetDataDir() / GetArg("-wallet", DEFAULT_WALLET_DAT)))
        return true;

    WalletSetupDialog dialog;
    if (dialog.exec() != QDialog::Accepted)
        return false;
    if (dialog.getChoice() != CreateWithFile) {
        CWallet::SetNewWalletMnemonic(dialog.getEntropy(), dialog.getChoice() == RestoreFromWords);
        fOfferEncryption = true;
    }
    return true;
}

bool WalletSetupDialog::takeOfferEncryption()
{
    const bool fOffer = fOfferEncryption;
    fOfferEncryption = false;
    return fOffer;
}
