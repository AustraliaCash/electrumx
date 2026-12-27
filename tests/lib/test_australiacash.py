# AustraliaCash coin parameter and AuxPoW regression tests.

import pytest

from electrumx.lib.coins import (
    AustraliaCash,
    AustraliaCashRegtest,
    AustraliaCashTestnet,
    Coin,
)
from electrumx.lib.hash import double_sha256, hash_to_hex_str
import struct


NETWORKS = (
    ("mainnet", AustraliaCash,
     "aa43989047f144331fc6400859c691b11c0e111ead1977511d340860c1c5ad1f",
     1987),
    ("testnet", AustraliaCashTestnet,
     "32fbb5ecde32b9506eec7e75efd9d390f7e9d3dc06aa7a9a430f0a131307be7e",
     11987),
    ("regtest", AustraliaCashRegtest,
     "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
     19443),
)


@pytest.mark.parametrize("network,coin,genesis_hash,rpc_port", NETWORKS)
def test_australiacash_network_parameters(network, coin, genesis_hash, rpc_port):
    assert Coin.lookup_coin_class("AustraliaCash", network) is coin
    assert coin.GENESIS_HASH == genesis_hash
    assert coin.RPC_PORT == rpc_port
    assert coin.P2PKH_VERBYTE == bytes.fromhex("17")
    assert coin.P2SH_VERBYTES == (bytes.fromhex("05"), bytes.fromhex("3f"))
    assert coin.DESERIALIZER.__name__ == "DeserializerAuxPowSegWit"


@pytest.mark.parametrize("coin", (AustraliaCash, AustraliaCashTestnet, AustraliaCashRegtest))
@pytest.mark.parametrize("prefix,expected_script_prefix", (
    (bytes.fromhex("17"), bytes.fromhex("76a914")),
    (bytes.fromhex("05"), bytes.fromhex("a914")),
    (bytes.fromhex("3f"), bytes.fromhex("a914")),
))
def test_australiacash_base58_address_prefixes(coin, prefix, expected_script_prefix):
    hash160 = bytes(range(20))
    address = coin.ENCODE_CHECK(prefix + hash160)

    script = coin.pay_to_address_script(address)

    assert script.startswith(expected_script_prefix)
    assert script.endswith(bytes.fromhex("88ac") if prefix == bytes.fromhex("17")
                           else bytes.fromhex("87"))


def test_australiacash_auxpow_header_parsing():
    # A minimal structurally valid AuxPoW payload: coinbase tx, parent hash,
    # empty merkle branches, indexes, and an 80-byte parent header.
    coinbase_tx = (
        bytes.fromhex("01000000") +       # version
        bytes.fromhex("01") +             # input count
        bytes(32) +                        # previous tx hash
        bytes.fromhex("ffffffff") +       # previous output index
        bytes.fromhex("00") +             # empty scriptSig
        bytes.fromhex("ffffffff") +       # sequence
        bytes.fromhex("00") +             # zero outputs
        bytes.fromhex("00000000")         # locktime
    )
    header = (
        bytes.fromhex("01010000") +       # version with AuxPoW bit (1 << 8)
        bytes(76)
    )
    auxpow = (
        coinbase_tx +
        bytes(32) +                        # parent block hash
        bytes.fromhex("00") +             # empty coinbase merkle branch
        bytes(4) +                         # coinbase index
        bytes.fromhex("00") +             # empty chain merkle branch
        bytes(4) +                         # chain index
        bytes(80)                          # parent block header
    )
    raw_block = header + auxpow

    parsed_header = AustraliaCash.DESERIALIZER(raw_block).read_header(80)

    assert parsed_header == raw_block
    assert len(parsed_header) > 80
    assert AustraliaCash.header_hash_rev(parsed_header) == double_sha256(header)


def test_australiacash_non_auxpow_header_is_80_bytes():
    header = bytes.fromhex("01000000") + bytes(range(76))

    parsed_header = AustraliaCash.DESERIALIZER(header).read_header(80)

    assert parsed_header == header
    assert AustraliaCash.header_hash_rev(parsed_header) == double_sha256(header)


GENESIS_HEADERS = (
    (AustraliaCash, 1542015250, 0x1e0ffff0, 2084598007,
     "273a20070d7cb57e4c77354d8bd5e01c1cf7d96ad32d91a7b7d183e30da12ef5"),
    (AustraliaCashTestnet, 1541015250, 0x1e0ffff0, 319977,
     "273a20070d7cb57e4c77354d8bd5e01c1cf7d96ad32d91a7b7d183e30da12ef5"),
    (AustraliaCashRegtest, 1296688602, 0x207fffff, 0,
     "97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9"),
)


@pytest.mark.parametrize("coin,timestamp,bits,nonce,merkle_root", GENESIS_HEADERS)
def test_australiacash_genesis_header_hash(coin, timestamp, bits, nonce, merkle_root):
    header = (
        struct.pack("<I", 1) +
        bytes(32) +
        bytes.fromhex(merkle_root)[::-1] +
        struct.pack("<III", timestamp, bits, nonce)
    )

    assert hash_to_hex_str(coin.header_hash_rev(header)) == coin.GENESIS_HASH
