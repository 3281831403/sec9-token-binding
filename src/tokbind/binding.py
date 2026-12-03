"""Token binding: identifier derivation, blob framing and verification.

A binding blob is laid out as

    version code (1) | binding identifier (fixed width) | key material (fixed
    width)

The version decides both widths: v1 keeps a sixteen byte identifier with a
thirty two byte key (blob length 49), v2 keeps thirty two and sixty four
(blob length 97); the exporter material is always thirty two bytes.

The identifier is a digest over the version, the exporter material and the
key together, so changing any of the three changes the identifier and the
two versions never share an identifier width or value.  Blob widths are
strict: a wrong-width identifier or an extra/truncated trailing byte is a
hard error, never a silent truncation.

Verification walks parse, key, derive, match, window and settle; a refusal
stops at its stage, trims the stage list to the stages actually reached
(including the refusing stage) and hands back no identifier and no version.
The token is valid only while ``now < expires``; at the expiry instant it is
already rejected.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid binding object"

VERSIONS = {
    "v1": {"id_len": 16, "key_len": 32, "exporter_len": 32},
    "v2": {"id_len": 32, "key_len": 64, "exporter_len": 32},
}
DEFAULT_VERSION = "v1"
CODES = {"v1": 1, "v2": 2}
NAMES = {1: "v1", 2: "v2"}
STAGES = ("parse", "key", "derive", "match", "window", "settle")
MAX_TIME = 0xFFFFFFFF


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _version(name):
    if name not in VERSIONS:
        raise ValueError(ERROR)
    return VERSIONS[name]


def _blob_len(entry):
    return 1 + entry["id_len"] + entry["key_len"]


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # The refusing stage has been entered, so the table lists every stage
    # walked through up to and including the one that stopped verification.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    # A refusal never leaks the derived identifier or the version.
    result["id"] = None
    result["version"] = None
    return result


def versions(version=DEFAULT_VERSION):
    """Report the identifier and key widths of the requested version."""
    entry = _version(version)
    return {
        "version": version,
        "id_len": entry["id_len"],
        "key_len": entry["key_len"],
        "exporter_len": entry["exporter_len"],
        "blob_len": _blob_len(entry),
    }


def encode_binding(binding):
    """Write a binding blob, refusing identifiers or keys of the wrong width.

    Widths are exact: an identifier longer (or shorter) than the version's
    width raises instead of being truncated, and the emitted frame is exactly
    one version byte plus the fixed-width identifier and key.
    """
    version = str(binding["version"])
    entry = _version(version)
    ident = bytes(binding["id"])
    key = bytes(binding["key"])
    if len(ident) != entry["id_len"] or len(key) != entry["key_len"]:
        raise ValueError(ERROR)
    return bytes([CODES[version]]) + ident + key


def decode_binding(blob):
    """Read a binding blob, deriving the frame layout from its version code.

    The version byte selects the identifier/key widths; the total length must
    equal the framed length exactly, so a truncated frame, an extra trailing
    byte or an unknown version code is rejected.
    """
    data = bytes(blob)
    if len(data) < 1 or data[0] not in NAMES:
        raise ValueError(ERROR)
    version = NAMES[data[0]]
    entry = VERSIONS[version]
    if len(data) != _blob_len(entry):
        raise ValueError(ERROR)
    ident = data[1 : 1 + entry["id_len"]]
    key = data[1 + entry["id_len"] :]
    return {"version": version, "id": ident, "key": key}


def derive(binding):
    """Derive the identifier from the version, exporter and key together.

    Every input is mixed into the digest with explicit separators; the
    digest is cut to the version's own identifier width (16 bytes for v1,
    32 bytes for v2).  Input lengths are checked against the version table.
    """
    version = str(binding["version"])
    entry = _version(version)
    exporter = bytes(binding["exporter"])
    key = bytes(binding["key"])
    if len(exporter) != entry["exporter_len"] or len(key) != entry["key_len"]:
        raise ValueError(ERROR)
    material = version.encode("ascii") + b"|" + exporter + b"|" + key
    return _digest(b"tokbind-id", material)[: entry["id_len"]]


def bind(token, binding):
    """Attach the binding version and the derived identifier to a token."""
    version = str(binding["version"])
    _version(version)
    bound = dict(token)
    bound["version"] = version
    bound["binding_id"] = derive(binding)
    return bound


def verify(token, binding, now):
    """Verify a token against the version/exporter/key triple held here.

    Stages in order: parse (shape, widths, time ranges), key (version pin and
    material widths), derive (recompute the expected identifier), match
    (compare the whole identifier), window (``now < expires`` strictly), settle
    (accept).  The first failure stops the walk and is reported with only the
    stages reached and no identifier/version payload.
    """
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "id": None,
        "version": None,
    }
    try:
        version = str(token["version"])
        ident = bytes(token["binding_id"])
        expires = int(token["expires"])
        stamp = int(now)
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_token")
    if version not in VERSIONS:
        return _fail(result, "parse", "malformed_token")
    entry = VERSIONS[version]
    if len(ident) != entry["id_len"] or not 0 <= expires <= MAX_TIME:
        return _fail(result, "parse", "malformed_token")
    if not 0 <= stamp <= MAX_TIME:
        return _fail(result, "parse", "malformed_token")

    # Key stage: token version and verifier binding version must be the same
    # and the binding material must have that version's fixed widths.
    if str(binding["version"]) != version:
        return _fail(result, "key", "version_mismatch")
    exporter = bytes(binding["exporter"])
    key = bytes(binding["key"])
    if len(exporter) != entry["exporter_len"] or len(key) != entry["key_len"]:
        return _fail(result, "key", "key_mismatch")

    # Derive stage: recompute the identifier from all three pinned inputs.
    derived = derive({"version": version, "exporter": exporter, "key": key})

    # Match stage: compare the entire identifier (constant time), so a change
    # to either half is detected.
    if not hmac.compare_digest(ident, derived):
        return _fail(result, "match", "binding_mismatch")

    # Window stage: the expiry instant itself is already expired.
    if stamp >= expires:
        return _fail(result, "window", "expired")

    result["state"] = "bound"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["id"] = derived
    result["version"] = version
    return result
