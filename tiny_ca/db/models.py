"""

SQLAlchemy ORM models and status enumerations for the certificate registry.

Module-level contents
---------------------
``CertificateStatus``  — ``StrEnum`` representing the lifecycle state of a
                         certificate row.
``CertificateRecord``  — ORM-mapped table that stores all metadata for issued,
                         revoked, and expired certificates.
``SSHCertificateRecord`` — ORM-mapped table of issued OpenSSH certificates.

Design notes
------------
- ``CertificateStatus`` uses ``StrEnum`` so that values are stored as plain
  strings in the database, making the Column human-readable and compatible
  with non-Python tooling that queries the database directly.
- ``CertificateRecord`` stores the full PEM-encoded public certificate so the
  certificate can be reconstructed independently of the filesystem artefacts.
- ``serial_number`` is stored as ``String`` (not ``Integer``) because X.509
  serial numbers can be up to 20 bytes / 160 bits, exceeding the range of a
  64-bit SQL integer on most backends.
- ``uuid`` links the database record to the filesystem folder managed by
  ``BaseStorage``, enabling clean deletion of both the DB row and the
  corresponding files together.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, declarative_base, mapped_column

from tiny_ca.const import CertType

from .const import CertificateStatus

Base = declarative_base()


class CertificateRecord(Base):  # type: ignore
    """
    ORM model for a single certificate entry in the registry.

    Maps to the ``certificates`` table.  Each row represents one certificate
    that has been issued by the CA, regardless of its current lifecycle state.

    Columns
    -------
    id : int
        Auto-incremented surrogate primary key.  Not exposed to application
        code; use ``serial_number`` as the business key.
    serial_number : str
        X.509 serial number stored as a decimal string.  Unique and indexed.
        String storage avoids integer overflow for 160-bit serials (RFC 5280).
    common_name : str
        Common Name (CN) extracted from the certificate Subject at issuance
        time.  Not unique; the same CN may appear across different certificate
        generations (e.g. after rotation).
    status : str
        Current lifecycle state.  One of the ``CertificateStatus`` values:
        ``"valid"``, ``"revoked"``, ``"expired"``, or ``"unknown"``.
        Defaults to ``CertificateStatus.VALID`` on insertion.
    not_valid_before : datetime
        Start of the certificate's validity period (UTC, naive datetime as
        stored by SQLAlchemy's ``DateTime`` Column type).
    not_valid_after : datetime
        End of the certificate's validity period (UTC, naive datetime).
        Indexed to allow efficient queries for expired certificates.
    key_type : str
        Certificate category stored as the ``CertType`` enum's string value
        (e.g. ``"ca"``, ``"device"``, ``"service"``).
        Defaults to ``CertType.DEVICE.value``.
    certificate_pem : str
        Full PEM-encoded public certificate.  Allows reconstruction of the
        ``x509.Certificate`` object without accessing the filesystem.
    revocation_date : datetime | None
        UTC timestamp at which the certificate was revoked.  ``None`` for
        non-revoked certificates.
    revocation_reason : int | None
        RFC 5280 §5.3.1 revocation reason code stored as an integer.
        ``None`` for non-revoked certificates.  Maps to the integer value
        of the corresponding ``x509.ReasonFlags`` member.
    uuid : str | None
        UUID string that identifies the filesystem folder (managed by
        ``BaseStorage``) holding the ``.pem``, ``.key``, and ``.csr`` files
        for this certificate.  ``None`` if no filesystem artefacts exist.
    """

    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    serial_number: Mapped[str] = mapped_column(
        String,
        unique=True,
        nullable=False,
        index=True,
        comment="X.509 serial number as a decimal string (up to 160-bit value).",
    )
    common_name: Mapped[str] = mapped_column(
        String,
        nullable=False,
        comment="CN extracted from the certificate Subject at issuance time.",
    )
    status: Mapped[str] = mapped_column(  # type: ignore
        String,
        default=CertificateStatus.VALID,
        comment="Lifecycle state: valid | revoked | expired | unknown.",
    )
    not_valid_before: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        comment="Start of the certificate validity window (UTC).",
    )
    not_valid_after: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        index=True,
        comment="End of the certificate validity window (UTC). Indexed for expiry queries.",
    )
    key_type: Mapped[str] = mapped_column(
        String,
        default=CertType.DEVICE.value,
        comment="Certificate category: ca | device | service | user | internal.",
    )
    certificate_pem: Mapped[str] = mapped_column(
        String,
        nullable=False,
        comment="Full PEM-encoded public certificate for offline reconstruction.",
    )
    revocation_date: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=True,
        comment="UTC timestamp of revocation. NULL for non-revoked certificates.",
    )
    revocation_reason: Mapped[str] = mapped_column(  # type: ignore
        String,
        nullable=True,
        comment="RFC 5280 §5.3.1 reason code integer. NULL for non-revoked certificates.",
    )
    uuid: Mapped[str] = mapped_column(
        String,
        unique=True,
        comment="Filesystem folder UUID linking this record to its storage artefacts.",
    )


class SSHCertificateRecord(Base):  # type: ignore
    """
    ORM model for an issued OpenSSH certificate (``ssh_certificates`` table).

    Kept apart from ``CertificateRecord`` because every row there may become
    an X.509 CRL entry.
    """

    __tablename__ = "ssh_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    serial_number: Mapped[str] = mapped_column(
        String,
        unique=True,
        nullable=False,
        index=True,
        comment="OpenSSH certificate serial as a decimal string.",
    )
    key_id: Mapped[str] = mapped_column(
        String, nullable=False, comment="Identity the certificate was issued to."
    )
    principals: Mapped[str] = mapped_column(
        String, nullable=False, comment="Comma-separated login names."
    )
    not_valid_before: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, comment="Start of the validity window (UTC)."
    )
    not_valid_after: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        index=True,
        comment="End of the validity window (UTC).",
    )
    certificate: Mapped[str] = mapped_column(
        String, nullable=False, comment="Certificate as an OpenSSH line."
    )
