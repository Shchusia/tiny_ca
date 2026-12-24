#!/usr/bin/env python3
"""
OpenSSH user certificates with tiny-ca.

1. A dedicated SSH CA key and the line servers put into ``TrustedUserCAKeys``.
2. A short-lived certificate for a user's public key.
3. The registry row and the audit entry it leaves.
4. Requests that are refused.

Run with: python examples/ssh_example.py
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import tempfile

from sqlalchemy import create_engine, text

from tiny_ca import (
    AuditLog,
    CertLifecycleManager,
    KeyAlgorithm,
    SyncDBHandler,
    ssh_public_key,
)
from tiny_ca.utils.keys import generate_private_key


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db_url = f"sqlite:///{tmp}/ca.db"
        audit_path = Path(tmp) / "audit.jsonl"
        mgr = CertLifecycleManager(
            db_handler=SyncDBHandler(db_url), audit_log=AuditLog(audit_path)
        )

        # 1. In production, load this key from a protected file.
        ca_key = generate_private_key(KeyAlgorithm.ED25519)
        print("TrustedUserCAKeys file:\n ", ssh_public_key(ca_key))

        # 2. The user sends only the public half of their key.
        user_line = ssh_public_key(generate_private_key(KeyAlgorithm.ED25519))
        cert = mgr.issue_ssh_certificate(
            ca_key,
            user_line,
            principals=["alice"],
            key_id="alice@example.com",
            ttl=timedelta(hours=8),
        )
        print("\nid_ed25519-cert.pub:\n ", cert.public_bytes().decode()[:76], "...")

        # 3.
        with create_engine(db_url).connect() as conn:
            row = conn.execute(
                text("SELECT serial_number, key_id, principals FROM ssh_certificates")
            ).one()
        print("\nRegistry:", tuple(row))
        print("Audit entries verified:", AuditLog.verify(audit_path))

        # 4. No principals would mean "any account"; weak keys are refused too.
        print("\nRefused:")
        for line, principals in ((user_line, []), ("ssh-dss AAAA", ["alice"])):
            try:
                mgr.issue_ssh_certificate(
                    ca_key,
                    line,
                    principals=principals,
                    key_id="alice@example.com",
                    ttl=timedelta(hours=8),
                )
            except ValueError as exc:
                print("  -", exc)


if __name__ == "__main__":
    main()
