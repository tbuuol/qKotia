#!/usr/bin/env python3
# Copyright (c) 2026 The Kotia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Create a wallet with words, encrypt it, lose the file and restore it from the words."""

import os
import shutil
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    JSONRPCException,
    assert_equal,
    assert_raises_message,
    bitcoind_processes,
    connect_nodes_bi,
    start_node,
    start_nodes,
    sync_blocks,
    sync_mempools,
)

TEST_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


class WalletMnemonicTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.flags = ["-staking=0", "-maxtipage=2147483647"]

    def setup_network(self):
        os.environ.setdefault("BITCOIND", os.path.join(self.options.srcdir, "kotiad"))
        self.nodes = start_nodes(2, self.options.tmpdir, [self.flags, self.flags + ["-mnemonicwallet"]], timewait=3600)
        connect_nodes_bi(self.nodes, 0, 1)

    def restart(self, flags):
        self.nodes[1] = start_node(1, self.options.tmpdir, self.flags + flags, timewait=3600)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        return self.nodes[1]

    def assert_start_fails(self, flags, message):
        """The daemon has to refuse to start and say why."""
        datadir = os.path.join(self.options.tmpdir, "node1")
        result = subprocess.run([os.environ["BITCOIND"], "-conf=bitcoin.conf", "-datadir=" + datadir] + self.flags + flags,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        assert result.returncode != 0
        assert message in result.stdout.decode("utf8"), result.stdout

    def write_words(self, words):
        path = os.path.join(self.options.tmpdir, "words.txt")
        with open(path, "w", encoding="utf8") as f:
            f.write(words + "\n")
        return path

    def mine(self):
        """Regtest blocks take a while (scrypt), so the test uses as few as possible."""
        assert_equal(len(self.nodes[0].generate(1, 3000000)), 1)
        sync_blocks(self.nodes)

    def confirm(self):
        sync_mempools(self.nodes)
        self.mine()

    def run_test(self):
        miner, node = self.nodes
        wallet_path = os.path.join(self.options.tmpdir, "node1", "regtest", "wallet.dat")
        while miner.getbalance() < 100:
            self.mine()

        # A wallet without words stays as it was.
        assert_equal(miner.getwalletinfo()["mnemonic"], False)
        assert_equal(miner.validateaddress(miner.getnewaddress())["hdkeypath"][:7], "m/0'/0'")
        assert_raises_message(JSONRPCException, "created without words", miner.dumpmnemonic)

        assert_equal(node.getwalletinfo()["mnemonic"], True)
        words = node.dumpmnemonic()
        assert_equal(len(words.split(" ")), 12)
        master_key_id = node.getwalletinfo()["hdmasterkeyid"]

        # The default address of the wallet has index 0.
        addresses = [node.getnewaddress() for _ in range(5)]
        for i, address in enumerate(addresses):
            info = node.validateaddress(address)
            assert_equal(info["hdkeypath"], "m/44'/1'/0'/0/%d" % (i + 1))
            assert_equal(info["hdmasterkeyid"], master_key_id)
        assert_equal(node.validateaddress(node.getrawchangeaddress())["hdkeypath"], "m/44'/1'/0'/1/0")

        # Prepared Q keys do not count as Q addresses.
        dump_path = os.path.join(self.options.tmpdir, "dump.txt")
        node.dumpwallet(dump_path)
        q_addresses = [node.getnewpqaddress() for _ in range(3)]
        assert_raises_message(JSONRPCException, "does not include Q keys", node.dumpwallet, dump_path)
        assert_raises_message(JSONRPCException, "Stealth addresses are not available", node.getnewstealthaddress, "test")

        # Receive on addresses that are not next to each other, and send with change.
        miner.sendtoaddress(addresses[1], 10)
        miner.sendtoaddress(addresses[4], 20)
        miner.sendtoaddress(q_addresses[2], 5)
        self.confirm()
        txid = node.sendtoaddress(miner.getnewaddress(), 12)
        self.confirm()
        change = [out["scriptPubKey"]["addresses"][0] for out in node.getrawtransaction(txid, 1)["vout"]
                  if node.validateaddress(out["scriptPubKey"]["addresses"][0])["ismine"]]
        assert_equal(len(change), 1)
        assert_equal(node.validateaddress(change[0])["hdkeypath"], "m/44'/1'/0'/1/1")
        balance = node.getbalance()
        assert balance > 22

        # Encrypting keeps the words and the keys.
        node.encryptwallet("test")
        bitcoind_processes[1].wait()
        node = self.restart([])
        assert_raises_message(JSONRPCException, "walletpassphrase", node.dumpmnemonic)
        assert_equal(node.getwalletinfo()["hdmasterkeyid"], master_key_id)
        assert_equal(node.validateaddress(node.getnewaddress())["hdkeypath"], "m/44'/1'/0'/0/6")
        node.walletpassphrase("test", 600)
        assert_equal(node.dumpmnemonic(), words)
        assert_equal(node.getbalance(), balance)
        # Payments to the encrypted wallet are found, too.
        locked_address = node.getnewaddress()
        node.walletlock()
        miner.sendtoaddress(locked_address, 7)
        miner.sendtoaddress(node.getnewpqaddress(), 3)
        self.confirm()
        balance = node.getbalance()

        # The file is lost. Only the words are left.
        self.stop_node(1)
        os.remove(wallet_path)
        words_path = self.write_words(words)
        node = self.restart(["-restoremnemonic=" + words_path])
        assert_equal(node.getwalletinfo()["mnemonic"], True)
        assert_equal(node.getwalletinfo()["hdmasterkeyid"], master_key_id)
        assert_equal(node.getbalance(), balance)
        assert_equal(node.dumpmnemonic(), words)
        # Used addresses are listed and are not handed out again.
        known = [entry["address"] for entry in node.listreceivedbyaddress(0, True)]
        for address in (addresses[1], addresses[4], q_addresses[2], locked_address):
            assert address in known, address
        assert_equal(node.validateaddress(node.getnewaddress())["hdkeypath"], "m/44'/1'/0'/0/8")
        assert node.getnewpqaddress() not in q_addresses
        # The coins of the Q addresses can be spent.
        node.sendtoaddress(miner.getnewaddress(), balance, "", "", True)
        self.confirm()
        assert_equal(node.getbalance(), 0)
        self.stop_node(1)

        # An existing wallet is never replaced or changed.
        self.assert_start_fails(["-restoremnemonic=" + words_path], "already exists")
        # Wrong words are refused before a wallet is made.
        os.remove(wallet_path)
        self.assert_start_fails(["-restoremnemonic=" + self.write_words(TEST_WORDS + " about")], "words entered")
        self.assert_start_fails(["-restoremnemonic=" + self.write_words(TEST_WORDS.replace("about", "abandon"))], "do not belong together")
        assert not os.path.exists(wallet_path)

        # Restore before the blocks are there: the coins appear while they are loaded.
        first_address = "TecRPfULwuzhJob9iLjAUaWzZwRvVRpVvA"
        miner.sendtoaddress(first_address, 11)
        assert_equal(len(miner.generate(1, 3000000)), 1)
        shutil.rmtree(os.path.join(self.options.tmpdir, "node1", "regtest"))
        node = self.restart(["-restoremnemonic=" + self.write_words(TEST_WORDS.upper())])
        assert_equal(node.dumpmnemonic(), TEST_WORDS)
        assert_equal(node.getbalance(), 11)
        assert_equal(node.validateaddress(first_address)["hdkeypath"], "m/44'/1'/0'/0/0")
        self.stop_node(1)

        # Words cannot be added to a wallet without them.
        os.remove(wallet_path)
        node = self.restart([])
        assert_equal(node.getwalletinfo()["mnemonic"], False)
        self.stop_node(1)
        self.assert_start_fails(["-mnemonicwallet"], "can't add words")
        self.nodes[1] = self.restart([])


if __name__ == "__main__":
    WalletMnemonicTest().main()
