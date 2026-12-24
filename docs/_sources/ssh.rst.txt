OpenSSH Certificates
====================

An SSH CA replaces ``authorized_keys``: every server trusts one CA key, and users
log in with a certificate that expires by itself.  SSH certificates are not
X.509, so no ``CertificateFactory``, chain or CRL is involved — only a CA key and
a database.

1. Create a dedicated CA key
----------------------------

.. code-block:: bash

    ssh-keygen -t ed25519 -f ssh_ca -C "ssh user CA"

Do not reuse the X.509 CA key: a leak of one should not compromise the other.
PEM keys work too (``load_pem_private_key``); RSA, P-256, P-384 and Ed25519 are
supported.  Pass ``password=`` if the key is encrypted.

2. Sign a user's public key
---------------------------

.. code-block:: python

    from datetime import timedelta
    from pathlib import Path

    from cryptography.hazmat.primitives.serialization import load_ssh_private_key
    from tiny_ca import CertLifecycleManager, SyncDBHandler, ssh_public_key

    ssh_ca_key = load_ssh_private_key(Path("ssh_ca").read_bytes(), password=None)
    mgr = CertLifecycleManager(db_handler=SyncDBHandler("sqlite:///ca.db"))

    cert = mgr.issue_ssh_certificate(
        ssh_ca_key,
        Path("id_ed25519.pub").read_text(),
        principals=["alice"],          # server accounts it may log in to
        key_id="alice@example.com",    # who asked; shown in the sshd log
        ttl=timedelta(hours=8),
    )
    Path("id_ed25519-cert.pub").write_bytes(cert.public_bytes() + b"\n")
    Path("user_ca.pub").write_text(ssh_public_key(ssh_ca_key) + "\n")

``AsyncCertLifecycleManager.issue_ssh_certificate`` takes the same arguments.

.. warning::

   Authorization is yours.  tiny_ca signs whatever principals it is given.
   Check who is asking, and which accounts they may use, before the call.

``public_key``
    One OpenSSH line (``ssh-ed25519``, ``ssh-rsa`` ≥ 2048 bits,
    ``ecdsa-sha2-nistp256/384/521``).
``principals``
    Login names; at least one, without spaces, commas or wildcards.
``key_id``
    Identity of the requester, written to the ``sshd`` log and the audit log.
``ttl``
    Lifetime from now; the start is back-dated by one minute for clock skew.
``extensions``
    Default ``("permit-pty",)``.  Add ``"permit-port-forwarding"``,
    ``"permit-agent-forwarding"``, ``"permit-X11-forwarding"`` or
    ``"permit-user-rc"`` when needed.

An empty ``principals`` list is rejected because OpenSSH would accept such a
certificate for *any* account.  Hardware-backed ``sk-*`` keys, DSA keys and
existing certificates are rejected with ``InvalidSSHKeyError``.

3. Configure the servers
------------------------

Copy ``user_ca.pub`` to every server and reload ``sshd``:

.. code-block:: text

    # /etc/ssh/sshd_config
    TrustedUserCAKeys /etc/ssh/user_ca.pub

4. Log in
---------

.. code-block:: bash

    ssh-keygen -L -f id_ed25519-cert.pub     # principals, validity, serial
    ssh -i id_ed25519 alice@server           # picks up id_ed25519-cert.pub itself

Registry and audit
------------------

Each certificate is stored in the ``ssh_certificates`` table (serial, key id,
principals, validity, the certificate itself).  If it cannot be stored,
``DBOperationError`` is raised and the certificate is not returned.  With an
``AuditLog`` configured, an ``ssh_certificate.issued`` entry is appended.

``sign_ssh_user_certificate(...)`` only signs: no database and no audit log.

Revocation
----------

tiny_ca does not build key revocation lists (KRL) yet, so prefer a short ``ttl``.
In an emergency, take the serial from the registry and use ``ssh-keygen``:

.. code-block:: bash

    sqlite3 ca.db "SELECT serial_number, key_id, not_valid_after FROM ssh_certificates"
    echo "serial: 1234567890" > revoke.txt
    ssh-keygen -k -f revoked.krl -s user_ca.pub revoke.txt    # add -u to extend an existing KRL
    ssh-keygen -Q -f revoked.krl id_ed25519-cert.pub          # → REVOKED

Distribute the file to the servers and set ``RevokedKeys /etc/ssh/revoked.krl``.
If that file is missing or unreadable, ``sshd`` refuses **all** public-key logins.

Not supported yet
-----------------

Host certificates, KRL generation, ``force-command`` / ``source-address``
restrictions, and SSH CA keys in an HSM (``CASigner``).

A runnable walk-through is in ``examples/ssh_example.py``; the API is described
in :doc:`modules/ssh`.
