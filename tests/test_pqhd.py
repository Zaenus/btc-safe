"""safe_btc.pqhd against BIP-85's and pqhd's published vectors."""

from __future__ import annotations

import glob
import hashlib
import json
import sys
from functools import lru_cache
from pathlib import Path

import pytest

from safe_btc import pqhd

DATA = Path(__file__).parent / "data" / "pqhd"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import slh_dsa_ref  # noqa: E402

VECTOR_FILES = sorted(glob.glob(str(DATA / "[0-9]*.json")))
CASES = [
    (json.loads(Path(f).read_text()), i)
    for f in VECTOR_FILES
    for i in range(len(json.loads(Path(f).read_text())["cases"]))
]


@lru_cache(maxsize=None)
def _seed(mnemonic: str, passphrase: str) -> bytes:
    return pqhd.mnemonic_to_seed(mnemonic, passphrase)


def _derive(v: dict, c: dict) -> pqhd.Derived:
    return pqhd.derive_from_seed(_seed(c["mnemonic"], c["passphrase"]), c["coin_type"], v["scheme"], c["account"], c["index"])


# --- BIP-85 specification vectors (layer check, independent of pqhd) --------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BIP85_XPRV = (
    "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb"
)


def _xprv(s: str) -> tuple[int, bytes]:
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(82, "big")
    payload, checksum = raw[:-4], raw[-4:]
    assert hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum
    return int.from_bytes(payload[46:78], "big"), payload[13:45]


@pytest.mark.parametrize(
    "path, key, entropy",
    [
        (
            [83696968, 0, 0],
            "cca20ccb0e9a90feb0912870c3323b24874b0ca3d8018c4b96d0b97c0e82ded0",
            "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f0"
            "0b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7",
        ),
        (
            [83696968, 0, 1],
            "503776919131758bb7de7beb6c0ae24894f4ec042c26032890c29359216e21ba",
            "70c6e3e8ebee8dc4c0dbba66076819bb8c09672527c4277ca8729532ad711872"
            "218f826919f6b67218adde99018a6df9095ab2b58d803b5b93ec9802085a690e",
        ),
    ],
)
def test_bip85_spec_vectors(path, key, entropy):
    k = pqhd.bip32_derive(*_xprv(BIP85_XPRV), [p | pqhd.HARDENED for p in path])
    assert k.hex() == key
    assert pqhd.bip85_entropy(k).hex() == entropy


def test_bip85_drng_spec_vector():
    entropy = bytes.fromhex(
        "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f0"
        "0b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7"
    )
    assert pqhd.bip85_drng(entropy, 80).hex() == (
        "b78b1ee6b345eae6836c2d53d33c64cdaf9a696487be81b03e822dc84b3f1cd8"
        "83d7559e53d175f243e4c349e822a957bbff9224bc5dde9492ef54e8a439f6bc"
        "8c7355b87a925a37ee405a7502991111"
    )


# --- pqhd vectors --------------------------------------------------------------------


def test_vectors_present():
    assert len(VECTOR_FILES) == len(pqhd.SCHEMES) == 18
    assert len(CASES) == 162


def test_registry_table_matches_pqhd():
    reg = json.loads((DATA / "registry.json").read_text())
    assert reg["version"] == pqhd.REGISTRY_VERSION
    assert reg["app"] == pqhd.PQHD_APP
    active = {e["index"]: e for e in reg["entries"] if e["status"] == "active"}
    assert set(active) == set(pqhd.SCHEMES)
    for idx, e in active.items():
        s = pqhd.SCHEMES[idx]
        assert (s.name, s.family, s.output_bytes) == (e["name"], e["family"], e["output_bytes"])
        assert list(s.inputs) == [(i["name"], i["bytes"]) for i in e["inputs"]]


@pytest.mark.parametrize("v, i", CASES, ids=[f"{v['name']}-{i}" for v, i in CASES])
def test_derivation_matches_pqhd(v, i):
    c = v["cases"][i]
    d = _derive(v, c)
    assert _seed(c["mnemonic"], c["passphrase"]).hex() == c["seed"]
    assert d.path == c["path"]
    assert d.bip85_entropy.hex() == c["bip85_entropy"]
    assert d.output.hex() == c["output"]
    assert {k: x.hex() for k, x in d.inputs.items()} == c["inputs"]


IN_PROCESS = [(v, i) for v, i in CASES if v["name"].startswith("ML-DSA") or v["name"] in ("ML-KEM-768", "ML-KEM-1024")]


@pytest.mark.parametrize("v, i", IN_PROCESS, ids=[f"{v['name']}-{i}" for v, i in IN_PROCESS])
def test_public_key_matches_pqhd(v, i):
    c = v["cases"][i]
    assert hashlib.sha256(pqhd.public_key(_derive(v, c))).hexdigest() == c["public_key_sha256"]


# 'f' sets are fast in pure Python; for 's' sets, check the first case only.
SLH = [(v, i) for v, i in CASES if v["name"].startswith("SLH-DSA") and (v["name"].endswith("f") or i == 0)]


@pytest.mark.parametrize("v, i", SLH, ids=[f"{v['name']}-{i}" for v, i in SLH])
def test_slh_dsa_public_key_matches_pqhd(v, i):
    c = v["cases"][i]
    pk = slh_dsa_ref.public_key_from_seed(v["name"], _derive(v, c).output)
    assert hashlib.sha256(pk).hexdigest() == c["public_key_sha256"]


def test_derive_from_mnemonic_matches_seed_path():
    v = json.loads((DATA / "200.json").read_text())
    c = v["cases"][3]
    d = pqhd.derive(c["mnemonic"], c["passphrase"], c["coin_type"], "ML-DSA-44", c["account"], c["index"])
    assert d.output.hex() == c["output"]


# --- input validation ------------------------------------------------------------------

MNEMONIC_24 = " ".join(["zoo"] * 23 + ["vote"])


def test_rejects_non_24_word_mnemonics(mnemonic):
    with pytest.raises(ValueError, match="24-word"):
        pqhd.mnemonic_to_seed(mnemonic)  # the 12-word fixture


def test_rejects_bad_checksum():
    with pytest.raises(ValueError, match="checksum"):
        pqhd.mnemonic_to_seed(" ".join(["zoo"] * 24))


def test_whitespace_is_canonicalised():
    assert pqhd.mnemonic_to_seed("  " + MNEMONIC_24.replace(" ", "\t ") + "\n") == pqhd.mnemonic_to_seed(MNEMONIC_24)


@pytest.mark.parametrize("scheme", [400, 401, 0, 199, "FN-DSA-512", "ML-DSA-128"])
def test_rejects_reserved_or_unknown_schemes(scheme):
    with pytest.raises(ValueError, match="registry"):
        pqhd.derive_from_seed(bytes(64), 0, scheme)


@pytest.mark.parametrize("field", ["coin_type", "account", "index"])
@pytest.mark.parametrize("value", [-1, 2**31, True])
def test_rejects_out_of_range_levels(field, value):
    kwargs = {"coin_type": 0, "account": 0, "index": 0, field: value}
    with pytest.raises(ValueError, match=field):
        pqhd.derive_from_seed(bytes(64), kwargs["coin_type"], 200, kwargs["account"], kwargs["index"])


def test_rejects_short_seed():
    with pytest.raises(ValueError, match="64-byte"):
        pqhd.derive_from_seed(bytes(32), 0, 200)


def test_invalid_bip32_child_fails_instead_of_skipping(monkeypatch):
    real = pqhd.hmac.new

    def fake(key, msg, digestmod):
        if key != b"Bitcoin seed" and key != b"bip-entropy-from-k":
            return type("H", (), {"digest": lambda self: b"\xff" * 64})()  # IL >= n
        return real(key, msg, digestmod)

    monkeypatch.setattr(pqhd.hmac, "new", fake)
    with pytest.raises(pqhd.DerivationError):
        pqhd.derive_from_seed(bytes(64), 0, 200)
