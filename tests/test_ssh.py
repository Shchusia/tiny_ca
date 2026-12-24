"""Tests for OpenSSH user certificates (``tiny_ca.ssh`` and the managers)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import shutil
import subprocess

from cryptography.hazmat.primitives.asymmetric import dsa, ed25519, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    SSHCertificateType,
)
import pytest
from sqlalchemy import select

from tiny_ca import AuditLog, CertLifecycleManager, KeyAlgorithm, SyncDBHandler
from tiny_ca.db.async_db_manager import AsyncDBHandler
from tiny_ca.db.base_db import BaseDB
from tiny_ca.db.models import SSHCertificateRecord
from tiny_ca.exc import DBNotInitedError, DBOperationError, InvalidSSHKeyError
from tiny_ca.managers.async_lifecycle_manager import AsyncCertLifecycleManager
from tiny_ca.ssh import sign_ssh_user_certificate, ssh_public_key
from tiny_ca.utils.keys import generate_private_key

HOUR = timedelta(hours=1)


def openssh(key) -> str:
    return key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


@pytest.fixture(scope="module")
def ca_key():
    return generate_private_key(KeyAlgorithm.ED25519)


@pytest.fixture(scope="module")
def user_key():
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture(scope="module")
def user_pub(user_key):
    return openssh(user_key.public_key())


def sign(ca_key, public_key, **changes):
    args = {"principals": ["alice"], "key_id": "alice@corp", "ttl": HOUR} | changes
    return sign_ssh_user_certificate(ca_key, public_key, **args)


class TestSign:
    @pytest.mark.parametrize("algorithm", list(KeyAlgorithm))
    def test_certificate_is_signed_by_the_ca(self, algorithm, user_pub):
        ca = generate_private_key(algorithm)
        cert = sign(ca, user_pub)
        cert.verify_cert_signature()
        assert openssh(cert.signature_key()) == openssh(ca.public_key())

    def test_certificate_fields(self, ca_key, user_pub):
        before = int(datetime.now(UTC).timestamp())
        cert = sign(ca_key, user_pub + " alice@laptop", principals=["alice", "deploy"])
        assert openssh(cert.public_key()) == user_pub
        assert cert.type is SSHCertificateType.USER
        assert cert.valid_principals == [b"alice", b"deploy"]
        assert cert.key_id == b"alice@corp"
        assert cert.extensions == {b"permit-pty": b""}
        assert cert.critical_options == {}
        assert cert.valid_after <= before
        assert before + 3600 <= cert.valid_before <= before + 3605

    def test_extensions_can_be_chosen(self, ca_key, user_pub):
        cert = sign(ca_key, user_pub, extensions=["permit-port-forwarding"])
        assert cert.extensions == {b"permit-port-forwarding": b""}

    def test_serials_are_random_and_fit_a_signed_64_bit_column(self, ca_key, user_pub):
        serials = {sign(ca_key, user_pub).serial for _ in range(20)}
        assert len(serials) == 20
        assert all(0 < s < 2**63 for s in serials)

    @pytest.mark.parametrize(
        "principals", [[], [""], ["alice", ""], ["a,b"], ["a b"], ["a\n"], ["*"]]
    )
    def test_unsafe_principals_are_rejected(self, ca_key, user_pub, principals):
        # A certificate without principals would be valid for *every* account.
        with pytest.raises(ValueError, match="principal"):
            sign(ca_key, user_pub, principals=principals)

    def test_a_single_string_is_not_a_list_of_principals(self, ca_key, user_pub):
        with pytest.raises(ValueError, match="principal"):
            sign(ca_key, user_pub, principals="root")

    @pytest.mark.parametrize("key_id", ["", "a\nb"])
    def test_bad_key_id_is_rejected(self, ca_key, user_pub, key_id):
        with pytest.raises(ValueError, match="key_id"):
            sign(ca_key, user_pub, key_id=key_id)

    @pytest.mark.parametrize("ttl", [timedelta(0), -HOUR, timedelta(milliseconds=5)])
    def test_ttl_must_be_at_least_a_second(self, ca_key, user_pub, ttl):
        with pytest.raises(ValueError, match="ttl"):
            sign(ca_key, user_pub, ttl=ttl)

    @pytest.mark.parametrize("line", ["", "not a key", "ssh-ed25519 AAAA"])
    def test_garbage_public_key_is_rejected(self, ca_key, line):
        with pytest.raises(InvalidSSHKeyError, match="public key"):
            sign(ca_key, line)

    def test_non_ascii_public_key_is_rejected(self, ca_key):
        with pytest.raises(InvalidSSHKeyError, match="public key"):
            sign(ca_key, "ключ")

    def test_weak_rsa_key_is_rejected(self, ca_key):
        weak = rsa.generate_private_key(65537, 1024).public_key()
        with pytest.raises(InvalidSSHKeyError, match="2048"):
            sign(ca_key, openssh(weak))

    @pytest.mark.filterwarnings("ignore")
    def test_dsa_key_is_rejected(self, ca_key):
        key = dsa.generate_private_key(1024).public_key()
        with pytest.raises(InvalidSSHKeyError, match="public key"):
            sign(ca_key, openssh(key))

    def test_existing_certificate_is_not_accepted_as_a_key(self, ca_key, user_pub):
        cert = sign(ca_key, user_pub).public_bytes().decode()
        with pytest.raises(InvalidSSHKeyError, match="public key"):
            sign(ca_key, cert)

    def test_hardware_backed_key_is_rejected(self, ca_key):
        # Certifying it as plain ed25519 would yield an unusable certificate.
        line = (
            "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t"
            "AAAAIIX/dPSnHS4oA7mmYYMpRfgXrnVwBKrRDjxQcpxM5CgkAAAABHNzaDo="
        )
        with pytest.raises(InvalidSSHKeyError, match="public key"):
            sign(ca_key, line)

    def test_ssh_public_key_is_the_openssh_line(self, ca_key):
        assert ssh_public_key(ca_key) == openssh(ca_key.public_key())


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen not installed")
@pytest.mark.parametrize(("identity", "accepted"), [("alice", True), ("bob", False)])
def test_openssh_accepts_only_the_listed_principal(
    tmp_path, ca_key, user_key, user_pub, identity, accepted
):
    key = tmp_path / "id"
    key.touch(mode=0o600)
    key.write_bytes(
        user_key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    )
    cert = tmp_path / "id-cert.pub"
    cert.write_bytes(sign(ca_key, user_pub).public_bytes() + b"\n")
    allowed = tmp_path / "allowed"
    allowed.write_text(f"* cert-authority {ssh_public_key(ca_key)}\n")
    message = tmp_path / "message"
    message.write_text("hello")
    subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-n", "test", "-f", cert, message],
        check=True,
        capture_output=True,
    )
    result = subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", identity, "-n", "test"]
        + ["-s", f"{message}.sig"],
        input=b"hello",
        capture_output=True,
    )
    assert (result.returncode == 0) is accepted


ISSUE = {"principals": ["alice", "deploy"], "key_id": "alice@corp", "ttl": HOUR}


def check_record(record, cert):
    assert record.serial_number == str(cert.serial)
    assert record.key_id == "alice@corp"
    assert record.principals == "alice,deploy"
    assert record.certificate == cert.public_bytes().decode()
    assert record.not_valid_after == datetime.fromtimestamp(
        cert.valid_before, UTC
    ).replace(tzinfo=None)
    assert record.not_valid_before < record.not_valid_after


def check_audit(path, cert, ca_key):
    (entry,) = [json.loads(line) for line in path.read_text().splitlines()]
    assert entry["event"] == "ssh_certificate.issued"
    assert entry["data"]["serial"] == str(cert.serial)
    assert entry["data"]["key_id"] == "alice@corp"
    assert entry["data"]["principals"] == ["alice", "deploy"]
    assert entry["data"]["ca_public_key"] == ssh_public_key(ca_key)
    assert AuditLog.verify(path) == 1


class TestSyncManager:
    def test_issue_registers_and_audits(self, tmp_path, ca_key, user_pub):
        db = SyncDBHandler(f"sqlite:///{tmp_path}/ca.db")
        log = tmp_path / "audit.jsonl"
        mgr = CertLifecycleManager(db_handler=db, audit_log=AuditLog(log))
        cert = mgr.issue_ssh_certificate(ca_key, user_pub, **ISSUE)
        with db._db.session() as session:
            check_record(session.scalars(select(SSHCertificateRecord)).one(), cert)
        check_audit(log, cert, ca_key)
        assert db.list_all() == []  # X.509 registry (and so the CRL) is untouched

    def test_requires_a_database(self, ca_key, user_pub):
        with pytest.raises(DBNotInitedError):
            CertLifecycleManager().issue_ssh_certificate(ca_key, user_pub, **ISSUE)

    def test_unregistered_certificate_is_not_returned(self, tmp_path, ca_key, user_pub):
        db = SyncDBHandler(f"sqlite:///{tmp_path}/ca.db")
        SSHCertificateRecord.__table__.drop(db._db._engine)
        with pytest.raises(DBOperationError):
            CertLifecycleManager(db_handler=db).issue_ssh_certificate(
                ca_key, user_pub, **ISSUE
            )

    def test_custom_adapter_without_ssh_support(self, ca_key, user_pub):
        with pytest.raises(NotImplementedError):
            BaseDB.register_ssh_cert(object(), sign(ca_key, user_pub))


class TestAsyncManager:
    async def test_issue_registers_and_audits(self, tmp_path, ca_key, user_pub):
        db = AsyncDBHandler(f"sqlite+aiosqlite:///{tmp_path}/ca.db")
        await db._db.init_db()
        log = tmp_path / "audit.jsonl"
        mgr = AsyncCertLifecycleManager(db_handler=db, audit_log=AuditLog(log))
        cert = await mgr.issue_ssh_certificate(ca_key, user_pub, **ISSUE)
        async with db._db.get_session() as session:
            rows = await session.scalars(select(SSHCertificateRecord))
            check_record(rows.one(), cert)
        check_audit(log, cert, ca_key)
        await db._db.engine.dispose()

    async def test_requires_a_database(self, ca_key, user_pub):
        with pytest.raises(DBNotInitedError):
            await AsyncCertLifecycleManager().issue_ssh_certificate(
                ca_key, user_pub, **ISSUE
            )

    async def test_unregistered_certificate_is_not_returned(
        self, tmp_path, ca_key, user_pub
    ):
        db = AsyncDBHandler(f"sqlite+aiosqlite:///{tmp_path}/empty.db")  # no schema
        with pytest.raises(DBOperationError):
            await AsyncCertLifecycleManager(db_handler=db).issue_ssh_certificate(
                ca_key, user_pub, **ISSUE
            )
        await db._db.engine.dispose()
