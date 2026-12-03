"""Public smoke tests for token binding."""

from __future__ import annotations

import pytest

from tokbind import (
    STAGES,
    bind,
    decode_binding,
    derive,
    encode_binding,
    verify,
    versions,
)

EXPORTER = bytes(range(32))
KEY_ONE = b"\x02" * 32
KEY_TWO = b"\x03" * 64


def make(version="v1"):
    binding = {
        "version": version,
        "exporter": EXPORTER,
        "key": KEY_ONE if version == "v1" else KEY_TWO,
    }
    binding["id"] = derive(binding)
    return binding


def test_versions_report_their_own_widths() -> None:
    first = versions()
    assert (first["id_len"], first["key_len"], first["blob_len"]) == (16, 32, 49)
    second = versions("v2")
    assert (second["id_len"], second["key_len"], second["blob_len"]) == (32, 64, 97)
    assert second["exporter_len"] == 32
    with pytest.raises(ValueError):
        versions("v3")


def test_binding_blobs_are_fixed_width() -> None:
    first = make("v1")
    second = make("v2")
    blob_one = encode_binding(first)
    blob_two = encode_binding(second)
    assert len(blob_one) == 49 and len(blob_two) == 97
    assert decode_binding(blob_one) == {
        "version": "v1",
        "id": first["id"],
        "key": first["key"],
    }
    assert encode_binding(decode_binding(blob_two)) == blob_two
    with pytest.raises(ValueError):
        encode_binding(dict(first, id=b"\xaa" * 32))
    with pytest.raises(ValueError):
        decode_binding(blob_one + b"\x00")
    with pytest.raises(ValueError):
        decode_binding(blob_one[:-1])


def test_derived_identifiers_depend_on_every_input() -> None:
    first = make("v1")
    assert first["id"] == derive(first)
    assert len(first["id"]) == 16
    assert derive(dict(first, key=b"\x09" * 32)) != first["id"]
    assert derive(dict(first, exporter=b"\x07" * 32)) != first["id"]
    wide = make("v2")
    assert len(wide["id"]) == 32
    bound = bind({"subject": "alice", "expires": 1600}, first)
    assert bound["version"] == "v1"
    assert bound["binding_id"] == first["id"]


def test_verification_pins_all_three_parts() -> None:
    binding = make("v1")
    token = bind({"subject": "alice", "expires": 1600}, binding)
    good = verify(token, binding, 1000)
    assert good["state"] == "bound"
    assert good["stages"] == list(STAGES)
    assert good["id"] == binding["id"]
    tampered = bytearray(token["binding_id"])
    tampered[-1] ^= 0xFF
    broken = verify(dict(token, binding_id=bytes(tampered)), binding, 1000)
    assert broken["state"] == "rejected"
    assert broken["stage"] == "match"
    assert broken["reason"] == "binding_mismatch"
    assert broken["stages"] == ["parse", "key", "derive", "match"]
    wide = make("v2")
    mixed = verify(bind({"expires": 1600}, wide), binding, 1000)
    assert mixed["stage"] == "key"
    assert mixed["reason"] == "version_mismatch"


def test_expiry_and_refusal_hygiene() -> None:
    binding = make("v1")
    token = bind({"expires": 1600}, binding)
    assert verify(token, binding, 1599)["state"] == "bound"
    late = verify(token, binding, 1600)
    assert late["state"] == "rejected"
    assert late["stage"] == "window"
    assert late["reason"] == "expired"
    assert late["stages"] == ["parse", "key", "derive", "match", "window"]
    assert late["id"] is None and late["version"] is None
    malformed = verify({"expires": 1600}, binding, 1000)
    assert malformed["stage"] == "parse"
    assert malformed["stages"] == ["parse"]
    assert malformed["id"] is None