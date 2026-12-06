"""The already validated revision is immutable, including formatting."""

import hashlib

from conftest import ROOT


def test_revision_0001_unchanged():
    assert (
        hashlib.sha256((ROOT / "migrations/versions/0001_foundation.py").read_bytes()).hexdigest()
        == "ed03eb390b5eb850f638bd2848ba0ef8228efe4df640a8374ecea00ee9acca33"
    )


def test_revision_0002_unchanged():
    assert (
        hashlib.sha256(
            (ROOT / "migrations/versions/0002_legacy_integrity.py").read_bytes()
        ).hexdigest()
        == "d7400bd35cf8c1bf3ee7aa5bc51f1f1c80233f40d6daf56a12e35b0eb33ce23c"
    )


def test_revision_0003_unchanged():
    path = ROOT / "migrations/versions/0003_identity_foundation.py"
    assert (
        hashlib.sha256(path.read_bytes()).hexdigest()
        == "eedf9ce2278aa2f5354e5f65e27ef2d3ed5f0d560a6379489d3c2a54bff86786"
    )


def test_revision_0004_unchanged():
    path = ROOT / "migrations/versions/0004_auth_sessions.py"
    assert (
        hashlib.sha256(path.read_bytes()).hexdigest()
        == "13e365dccd965b855020cdc4350c9fd54df282d375e6725d92fcb9cfb675a362"
    )
