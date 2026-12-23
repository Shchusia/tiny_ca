"""
ssh.py

OpenSSH user certificates signed by a CA key.

OpenSSH certificates are not X.509: they have no chain, no Subject and a
64-bit serial.  Servers trust the CA public key directly
(``TrustedUserCAKeys``), and a certificate is valid only for the login names
listed in its *principals*.

Use a dedicated CA key, not the X.509 one, so that a compromise of either
does not affect the other.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
import re
import secrets
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tiny_ca.const import MIN_RSA_KEY_SIZE
from tiny_ca.exc import InvalidSSHKeyError
from tiny_ca.utils.keys import PrivateKey, PublicKey

__all__ = [
    "DEFAULT_SSH_EXTENSIONS",
    "sign_ssh_user_certificate",
    "ssh_certificate_fields",
    "ssh_public_key",
]

#: Interactive shell only; forwarding must be requested explicitly.
DEFAULT_SSH_EXTENSIONS: tuple[str, ...] = ("permit-pty",)

# An allow-list, because ``load_ssh_public_key`` silently reads hardware-backed
# (``sk-*``) keys and certificates as plain keys.
_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)
_PRINCIPAL = re.compile(r"[^\s,*?]+")
_CLOCK_SKEW = timedelta(minutes=1)


def ssh_public_key(key: PrivateKey) -> str:
    """Public half of *key* as an OpenSSH line, e.g. for ``TrustedUserCAKeys``."""
    return _openssh(key.public_key())


def _openssh(key: Any) -> str:
    line: bytes = key.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return line.decode()


def _load_public_key(line: str) -> PublicKey:
    if line.strip().partition(" ")[0] not in _KEY_TYPES:
        raise InvalidSSHKeyError(
            f"unsupported SSH public key type; expected one of {', '.join(_KEY_TYPES)}"
        )
    try:
        key = serialization.load_ssh_public_key(line.strip().encode())
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise InvalidSSHKeyError(f"invalid SSH public key: {exc}") from exc
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < MIN_RSA_KEY_SIZE:
        raise InvalidSSHKeyError(f"RSA keys must have at least {MIN_RSA_KEY_SIZE} bits")
    return key  # type: ignore[return-value]


def sign_ssh_user_certificate(
    ca_key: PrivateKey,
    public_key: str,
    *,
    principals: Sequence[str],
    key_id: str,
    ttl: timedelta,
    extensions: Sequence[str] = DEFAULT_SSH_EXTENSIONS,
) -> serialization.SSHCertificate:
    """
    Sign *public_key* as an OpenSSH user certificate.

    The caller must have checked that the requester may log in as every name
    in *principals*.

    Parameters
    ----------
    ca_key : PrivateKey
        SSH CA key.
    public_key : str
        User's public key as an OpenSSH line (contents of ``id_*.pub``).
    principals : Sequence[str]
        Login names the certificate is valid for; at least one.
    key_id : str
        Identity of the requester; ``sshd`` writes it to its log.
    ttl : timedelta
        Lifetime from now.  Keep it short: a certificate cannot be withdrawn
        before it expires unless servers use ``RevokedKeys``.
    extensions : Sequence[str]
        Permitted features.  Default: ``permit-pty`` only.

    Raises
    ------
    InvalidSSHKeyError
        If *public_key* is malformed, too weak or of an unsupported type.
    ValueError
        If any other argument is invalid.
    """
    # OpenSSH treats an empty list as "valid for any user".
    if (
        isinstance(principals, str)
        or not principals
        or not all(p.isprintable() and _PRINCIPAL.fullmatch(p) for p in principals)
    ):
        raise ValueError(f"invalid principals: {principals!r}")
    if not key_id or not key_id.isprintable():
        raise ValueError(f"invalid key_id: {key_id!r}")
    if ttl < timedelta(seconds=1):
        raise ValueError("ttl must be at least one second")

    now = datetime.now(UTC)
    builder = (
        serialization.SSHCertificateBuilder()
        .public_key(_load_public_key(public_key))  # type: ignore[arg-type]
        # 63 bits, so that the serial also fits a signed 64-bit integer.
        .serial(secrets.randbelow(2**63 - 1) + 1)
        .type(serialization.SSHCertificateType.USER)
        .key_id(key_id.encode())
        .valid_principals([p.encode() for p in principals])
        .valid_after(int((now - _CLOCK_SKEW).timestamp()))
        .valid_before(int((now + ttl).timestamp()))
    )
    for name in extensions:
        builder = builder.add_extension(name.encode(), b"")
    return builder.sign(ca_key)


def ssh_certificate_fields(cert: serialization.SSHCertificate) -> dict[str, Any]:
    """Standard audit fields describing *cert*."""
    return {
        "serial": str(cert.serial),
        "key_id": cert.key_id.decode(),
        "principals": [p.decode() for p in cert.valid_principals],
        "public_key": _openssh(cert.public_key()),
        "ca_public_key": _openssh(cert.signature_key()),
        "not_after": datetime.fromtimestamp(cert.valid_before, UTC).isoformat(),
    }
