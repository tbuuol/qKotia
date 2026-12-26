// Copyright (c) 2026 The Kotia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/mnemonic.h"

#include "base58.h"
#include "chainparams.h"
#include "dstencode.h"
#include "main.h"
#include "script/standard.h"
#include "utilstrencodings.h"
#include "wallet/test/wallet_test_fixture.h"
#include "wallet/wallet.h"

#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

const char* const TEST_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

mnemonic::SecureBytes FromHex(const std::string& hex)
{
    const std::vector<unsigned char> data = ParseHex(hex);
    return mnemonic::SecureBytes(data.begin(), data.end());
}

std::string ToHex(const mnemonic::SecureBytes& data)
{
    return HexStr(data.begin(), data.end());
}

mnemonic::SecureBytes TestEntropy()
{
    return mnemonic::SecureBytes(mnemonic::NEW_ENTROPY_SIZE, 0);
}

std::string Address(const CTxDestination& destination)
{
    return EncodeLegacyAddr(destination, Params());
}

std::string NextAddress(CWallet& wallet, bool fInternal)
{
    CPubKey pubkey;
    BOOST_REQUIRE(wallet.GetKeyFromPool(pubkey, fInternal));
    return Address(pubkey.GetID());
}

std::string NextQAddress(CWallet& wallet)
{
    CPQKeyID keyID;
    BOOST_REQUIRE(wallet.GenerateNewPQKey(keyID));
    return Address(keyID);
}

/** A payment from somebody else */
CTransaction PaymentTo(const CTxDestination& destination)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(GetRandHash(), 0);
    tx.vout.push_back(CTxOut(COIN, GetScriptForDestination(destination)));
    return CTransaction(tx);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mnemonic_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(word_list)
{
    for (unsigned int i = 0; i < mnemonic::WORD_COUNT; i++) {
        BOOST_CHECK_EQUAL(mnemonic::FindWord(mnemonic::GetWord(i)), (int)i);
        if (i)
            BOOST_CHECK(std::string(mnemonic::GetWord(i - 1)) < mnemonic::GetWord(i));
    }
    BOOST_CHECK(mnemonic::GetWord(mnemonic::WORD_COUNT) == NULL);
    BOOST_CHECK_EQUAL(mnemonic::FindWord(""), -1);
    BOOST_CHECK_EQUAL(mnemonic::FindWord("aaa"), -1);
    BOOST_CHECK_EQUAL(mnemonic::FindWord("aban"), -1);
    BOOST_CHECK_EQUAL(mnemonic::FindWord("zzz"), -1);
}

// Test vectors of BIP39 (https://github.com/trezor/python-mnemonic/blob/master/vectors.json)
BOOST_AUTO_TEST_CASE(bip39_vectors)
{
    static const char* const vectors[][2] = {
        {"00000000000000000000000000000000",
         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
        {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
         "legal winner thank year wave sausage worth useful legal winner thank yellow"},
        {"80808080808080808080808080808080",
         "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
        {"ffffffffffffffffffffffffffffffff",
         "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
        {"000000000000000000000000000000000000000000000000",
         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent"},
        {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
         "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will"},
        {"808080808080808080808080808080808080808080808080",
         "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffff",
         "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when"},
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"},
        {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
         "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"},
        {"8080808080808080808080808080808080808080808080808080808080808080",
         "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"},
        {"9e885d952ad362caeb4efe34a8e91bd2",
         "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"},
        {"6610b25967cdcca9d59875f5cb50b0ea75433311869e930b",
         "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog"},
        {"68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
         "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"},
        {"c0ba5a8e914111210f2bd131f3d5e08d",
         "scheme spot photo card baby mountain device kick cradle pact join borrow"},
        {"6d9be1ee6ebd27a258115aad99b7317b9c8d28b6d76431c3",
         "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave"},
        {"9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
         "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside"},
        {"23db8160a31d3e0dca3688ed941adbf3",
         "cat swing flag economy stadium alone churn speed unique patch report train"},
        {"8197a4a47f0425faeaa69deebc05ca29c0a5b5cc76ceacc0",
         "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access"},
        {"066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
         "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform"},
        {"f30f8c1da665478f49b001d94c5fc452",
         "vessel ladder alter error federal sibling chat ability sun glass valve picture"},
        {"c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05",
         "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump"},
        {"f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
         "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"},
    };
    for (const auto& vector : vectors) {
        SecureString words;
        BOOST_CHECK(mnemonic::EntropyToWords(FromHex(vector[0]), words));
        BOOST_CHECK_EQUAL(std::string(words.begin(), words.end()), vector[1]);
        mnemonic::SecureBytes entropy;
        std::string strError;
        BOOST_CHECK(mnemonic::WordsToEntropy(vector[1], entropy, strError));
        BOOST_CHECK_EQUAL(ToHex(entropy), vector[0]);
    }

    SecureString words;
    BOOST_CHECK(!mnemonic::EntropyToWords(mnemonic::SecureBytes(15, 0), words));
    BOOST_CHECK(!mnemonic::EntropyToWords(mnemonic::SecureBytes(), words));

    // Seeds without a passphrase, computed with Python's hashlib. The words of
    // the second one are longer than a block of SHA512.
    mnemonic::SecureBytes seed;
    mnemonic::WordsToSeed(TEST_WORDS, seed);
    BOOST_CHECK_EQUAL(ToHex(seed), "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                                   "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
    BOOST_CHECK(mnemonic::EntropyToWords(mnemonic::SecureBytes(32, 0), words));
    mnemonic::WordsToSeed(words, seed);
    BOOST_CHECK_EQUAL(ToHex(seed), "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
                                   "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840");
}

BOOST_AUTO_TEST_CASE(words_input)
{
    mnemonic::SecureBytes entropy;
    std::string strError;

    // As it may come out of the clipboard
    BOOST_CHECK(mnemonic::WordsToEntropy("  Legal winner\nTHANK year\twave sausage worth\r\nuseful legal  winner thank yellow \n", entropy, strError));
    BOOST_CHECK_EQUAL(ToHex(entropy), "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
    BOOST_CHECK(strError.empty());

    // Misspelled word
    BOOST_CHECK(!mnemonic::WordsToEntropy("legal winner thank yaer wave sausage worth useful legal winner thank yellow", entropy, strError));
    BOOST_CHECK(entropy.empty());
    BOOST_CHECK(strError.find("4") != std::string::npos);
    // One word missing
    BOOST_CHECK(!mnemonic::WordsToEntropy("legal winner thank year wave sausage worth useful legal winner thank", entropy, strError));
    BOOST_CHECK(strError.find("11") != std::string::npos);
    // Two words swapped
    BOOST_CHECK(!mnemonic::WordsToEntropy("winner legal thank year wave sausage worth useful legal winner thank yellow", entropy, strError));
    BOOST_CHECK(!strError.empty());
    BOOST_CHECK(!mnemonic::WordsToEntropy("", entropy, strError));
    BOOST_CHECK(!strError.empty());
}

BOOST_AUTO_TEST_CASE(bip85_vector)
{
    // Test vector of BIP85, application HEX
    std::vector<unsigned char> data;
    BOOST_REQUIRE(DecodeBase58("xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb", data));
    BOOST_REQUIRE_EQUAL(data.size(), 4 + BIP32_EXTKEY_SIZE + 4); // version, key, checksum
    CExtKey masterKey;
    masterKey.Decode(&data[4]);
    mnemonic::SecureBytes result;
    BOOST_CHECK(mnemonic::DeriveBIP85Hex(masterKey, 64, 0, result));
    BOOST_CHECK_EQUAL(ToHex(result), "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f8785"
                                     "55d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c");
    BOOST_CHECK(!mnemonic::DeriveBIP85Hex(masterKey, 15, 0, result));
    BOOST_CHECK(!mnemonic::DeriveBIP85Hex(masterKey, 65, 0, result));
    BOOST_CHECK(!mnemonic::DeriveBIP85Hex(masterKey, 32, 0x80000000, result));
}

// Addresses computed independently with Python and the openssl command.
// The first ones are also what Electrum-Kotia shows for these words.
BOOST_AUTO_TEST_CASE(wallet_addresses)
{
    BOOST_REQUIRE(pwalletMain->SetMnemonic(TestEntropy(), false));
    BOOST_CHECK(pwalletMain->IsHDEnabled());
    BOOST_CHECK_EQUAL(pwalletMain->GetVersion(), (int)FEATURE_MNEMONIC);
    BOOST_CHECK(!pwalletMain->HavePQAddress());
    BOOST_CHECK(!pwalletMain->SetMnemonic(TestEntropy(), false)); // only once

    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), "KfL5ovW2RTWdrEbquFdzVPCEDyrHgZ8ivB");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), "KcTG7Lu5n4G1sjMJ2Vh8T9G33pFgzcibCJ");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), "Kq8cSod1XGQQcbzT3WUnS7KotFkUc7NFar");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), "KexB3xvoSG59BCPc65G8wSVbyG7xgf36yH");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), "KrS6H1YYDuaWR41kdHEMva5G63LeRYxjzL");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), "KtZi5XyxS8hdHwy3zFQosaAGsTgLYuF291");

    // A key that is returned is the next one again.
    {
        CReserveKey reservekey(pwalletMain);
        CPubKey pubkey;
        BOOST_REQUIRE(reservekey.GetReservedKey(pubkey, true));
        const std::string address = Address(pubkey.GetID());
        reservekey.ReturnKey();
        BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), address);
    }

    if (MLDSA44Available()) {
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QhfYF2TN3oT9SN5BwdMjrxXU8hgKA9HFMM");
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QZ5jK1WAbopBMrruGcNz2FkWXRZMfX9kqh");
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QhLcQtVvHUVc5JxNPLcQJ58aNhFzGXZF3K");
        BOOST_CHECK(pwalletMain->HavePQAddress());
    }
}

BOOST_AUTO_TEST_CASE(wallet_encrypt_and_reload)
{
    const SecureString passphrase("correct horse");
    BOOST_REQUIRE(pwalletMain->SetMnemonic(TestEntropy(), false));
    const int64_t nCreateTime = pwalletMain->GetMnemonicChain().nCreateTime;
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), "KfL5ovW2RTWdrEbquFdzVPCEDyrHgZ8ivB");
    if (MLDSA44Available())
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QhfYF2TN3oT9SN5BwdMjrxXU8hgKA9HFMM");

    // The words and the prepared keys stay the same.
    BOOST_REQUIRE(pwalletMain->EncryptWallet(passphrase));
    BOOST_CHECK(pwalletMain->IsLocked());
    BOOST_CHECK(pwalletMain->HaveMnemonic());
    mnemonic::SecureBytes entropy;
    BOOST_CHECK(!pwalletMain->GetMnemonicEntropy(entropy));
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), "Kq8cSod1XGQQcbzT3WUnS7KotFkUc7NFar");
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), "KcTG7Lu5n4G1sjMJ2Vh8T9G33pFgzcibCJ");
    if (MLDSA44Available()) // also possible while the wallet is locked
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QZ5jK1WAbopBMrruGcNz2FkWXRZMfX9kqh");

    // The same file, opened again
    CWallet loaded("wallet_test.dat");
    bool fFirstRun;
    BOOST_REQUIRE_EQUAL(loaded.LoadWallet(fFirstRun), DB_LOAD_OK);
    BOOST_CHECK_EQUAL(loaded.GetVersion(), (int)FEATURE_MNEMONIC);
    BOOST_CHECK(loaded.IsCrypted() && loaded.IsLocked() && loaded.HaveMnemonic());
    BOOST_CHECK_EQUAL(loaded.nTimeFirstKey, nCreateTime);
    BOOST_CHECK_EQUAL(NextAddress(loaded, false), "KexB3xvoSG59BCPc65G8wSVbyG7xgf36yH");
    BOOST_CHECK_EQUAL(NextAddress(loaded, true), "KrS6H1YYDuaWR41kdHEMva5G63LeRYxjzL");
    if (MLDSA44Available())
        BOOST_CHECK_EQUAL(NextQAddress(loaded), "QhLcQtVvHUVc5JxNPLcQJ58aNhFzGXZF3K");

    BOOST_CHECK(!loaded.Unlock("wrong"));
    BOOST_CHECK(!loaded.GetMnemonicEntropy(entropy));
    BOOST_REQUIRE(loaded.Unlock(passphrase));
    BOOST_REQUIRE(loaded.GetMnemonicEntropy(entropy));
    BOOST_CHECK(entropy == TestEntropy());
    CKey key;
    BOOST_CHECK(loaded.GetKey(boost::get<CKeyID>(DecodeDestination("KfL5ovW2RTWdrEbquFdzVPCEDyrHgZ8ivB")), key));
}

BOOST_AUTO_TEST_CASE(wallet_restore_finds_used_addresses)
{
    // The wallet that existed before, with addresses far apart
    CExtKey masterKey, accountKey, chainKey, childKey;
    BOOST_REQUIRE(mnemonic::GetMasterKey(TestEntropy(), masterKey));
    BOOST_REQUIRE(mnemonic::DeriveAccountKey(masterKey, Params().BIP44CoinType(), accountKey));
    const auto Destination = [&](unsigned int nChain, unsigned int nIndex) -> CTxDestination {
        BOOST_REQUIRE(accountKey.Derive(chainKey, nChain) && chainKey.Derive(childKey, nIndex));
        return childKey.key.GetPubKey().GetID();
    };

    BOOST_REQUIRE(pwalletMain->SetMnemonic(TestEntropy(), true));
    BOOST_CHECK_EQUAL(pwalletMain->nTimeFirstKey, (int64_t)CMnemonicChain::TIME_RESTORED);
    BOOST_REQUIRE(pwalletMain->TopUpKeyPool());
    LOCK2(cs_main, pwalletMain->cs_wallet);
    BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), MNEMONIC_RESTORE_LOOKAHEAD + 1);
    BOOST_CHECK_EQUAL(pwalletMain->setKeyPoolInternal.size(), MNEMONIC_RESTORE_LOOKAHEAD + 1);

    // Each payment is found because of the one before it.
    for (const unsigned int nIndex : {0u, 7u, 900u, 1800u}) {
        for (unsigned int nChain = 0; nChain < 2; nChain++) {
            const CTxDestination destination = Destination(nChain, nIndex);
            BOOST_CHECK(pwalletMain->AddToWalletIfInvolvingMe(PaymentTo(destination), NULL, true));
            // Receiving addresses are listed, addresses for change are not.
            BOOST_CHECK_EQUAL(pwalletMain->mapAddressBook.count(destination), nChain ? 0u : 1u);
        }
        BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), MNEMONIC_RESTORE_LOOKAHEAD + 1);
        BOOST_CHECK_EQUAL(pwalletMain->setKeyPoolInternal.size(), MNEMONIC_RESTORE_LOOKAHEAD + 1);
    }
    BOOST_CHECK(!pwalletMain->AddToWalletIfInvolvingMe(PaymentTo(Destination(0, 5000)), NULL, true));

    // Used addresses are not handed out again.
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, false), Address(Destination(0, 1801)));
    BOOST_CHECK_EQUAL(NextAddress(*pwalletMain, true), Address(Destination(1, 1801)));

    if (MLDSA44Available()) {
        const CTxDestination destination = DecodeDestination("QZ5jK1WAbopBMrruGcNz2FkWXRZMfX9kqh");
        BOOST_CHECK(!pwalletMain->HavePQAddress());
        BOOST_CHECK(pwalletMain->AddToWalletIfInvolvingMe(PaymentTo(destination), NULL, true));
        BOOST_CHECK(pwalletMain->HavePQAddress());
        BOOST_CHECK_EQUAL(pwalletMain->mapAddressBook.count(destination), 1u);
        BOOST_CHECK_EQUAL(NextQAddress(*pwalletMain), "QhLcQtVvHUVc5JxNPLcQJ58aNhFzGXZF3K");
    }
}

BOOST_AUTO_TEST_CASE(wallet_restore_while_locked)
{
    CExtKey masterKey, accountKey, chainKey, childKey;
    BOOST_REQUIRE(mnemonic::GetMasterKey(TestEntropy(), masterKey));
    BOOST_REQUIRE(mnemonic::DeriveAccountKey(masterKey, Params().BIP44CoinType(), accountKey));
    BOOST_REQUIRE(accountKey.Derive(chainKey, 0));

    BOOST_REQUIRE(pwalletMain->SetMnemonic(TestEntropy(), true));
    BOOST_REQUIRE(pwalletMain->EncryptWallet("correct horse"));
    LOCK2(cs_main, pwalletMain->cs_wallet);

    // The keys cannot be renewed now. The wallet remembers that it has to look again.
    BOOST_REQUIRE(chainKey.Derive(childKey, 500));
    BOOST_CHECK(pwalletMain->AddToWalletIfInvolvingMe(PaymentTo(childKey.key.GetPubKey().GetID()), NULL, true));
    BOOST_CHECK(!pwalletMain->GetMnemonicChain().fRescan);
    BOOST_REQUIRE(chainKey.Derive(childKey, 990));
    BOOST_CHECK(pwalletMain->AddToWalletIfInvolvingMe(PaymentTo(childKey.key.GetPubKey().GetID()), NULL, true));
    BOOST_CHECK(pwalletMain->GetMnemonicChain().fRescan);
    BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), 10u);

    BOOST_REQUIRE(pwalletMain->Unlock("correct horse"));
    BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), MNEMONIC_RESTORE_LOOKAHEAD + 1);
    BOOST_REQUIRE(chainKey.Derive(childKey, 1991));
    BOOST_CHECK(pwalletMain->HaveKey(childKey.key.GetPubKey().GetID()));
}

BOOST_AUTO_TEST_CASE(wallet_without_words_is_unchanged)
{
    const CPubKey masterPubKey = pwalletMain->GenerateNewHDMasterKey();
    BOOST_REQUIRE(pwalletMain->SetHDMasterKey(masterPubKey));
    BOOST_CHECK(!pwalletMain->HaveMnemonic());
    BOOST_CHECK(!pwalletMain->SetMnemonic(TestEntropy(), false)); // not for wallets with keys
    BOOST_CHECK_EQUAL(pwalletMain->GetVersion(), (int)FEATURE_HD);

    // Change comes from the same keys as before.
    CPubKey pubkey;
    BOOST_REQUIRE(pwalletMain->GetKeyFromPool(pubkey, true));
    LOCK(pwalletMain->cs_wallet);
    BOOST_CHECK_EQUAL(pwalletMain->mapKeyMetadata[pubkey.GetID()].hdKeypath, "m/0'/0'/0'");
    BOOST_CHECK(pwalletMain->setKeyPoolInternal.empty());

    // The records of the key pool did not change either.
    CDataStream ssOld(SER_DISK, CLIENT_VERSION), ssNew(SER_DISK, CLIENT_VERSION);
    CKeyPool keypool(pubkey);
    ssNew << keypool;
    ssOld << CLIENT_VERSION << keypool.nTime << keypool.vchPubKey;
    BOOST_CHECK_EQUAL(HexStr(ssNew.begin(), ssNew.end()), HexStr(ssOld.begin(), ssOld.end()));
    CKeyPool loaded;
    ssOld >> loaded;
    BOOST_CHECK(!loaded.fInternal && loaded.vchPubKey == pubkey);

    // Encrypting replaces the master key of these wallets.
    BOOST_REQUIRE(pwalletMain->EncryptWallet("correct horse"));
    BOOST_CHECK(pwalletMain->GetHDChain().masterKeyID != masterPubKey.GetID());
}

BOOST_AUTO_TEST_SUITE_END()
