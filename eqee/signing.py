"""Optional Ed25519 provenance for canonical evidence capsules."""

from dataclasses import asdict, replace
import json
from pathlib import Path
import sqlite3

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:  # pragma: no cover - exercised in minimal deployments
    InvalidSignature = Exception
    Ed25519PrivateKey = None
    Ed25519PublicKey = None

from .evidence import Capsule


def _require_backend() -> None:
    if Ed25519PrivateKey is None:
        raise RuntimeError("install the 'security' extra to use Ed25519")


def generate_private_key():
    _require_backend()
    return Ed25519PrivateKey.generate()


def capsule_signing_bytes(capsule: Capsule) -> bytes:
    if type(capsule) is not Capsule:
        raise ValueError("capsule must be a Capsule")
    value = asdict(capsule)
    value.pop("signature")
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def sign_capsule(capsule: Capsule, private_key, key_id: str) -> Capsule:
    _require_backend()
    if not key_id or not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("valid Ed25519 private key and key_id are required")
    unsigned = replace(capsule, key_id=key_id, signature="")
    signature = private_key.sign(capsule_signing_bytes(unsigned)).hex()
    return replace(unsigned, signature=signature)


class KeyRegistry:
    def __init__(self):
        _require_backend()
        self._keys = {}
        self._retired = set()
        self._owners = {}
        self._node_groups = {}

    def add(self, key_id: str, public_key, *, node: str, group: str) -> None:
        """Register an administrator-authorized node and coverage group.

        Multiple keys can belong to one node for rotation. One public key
        cannot acquire additional voting identities by using another key ID.
        Group membership is provisioned here, never learned from a report.
        """
        if any(type(value) is not str or not value for value in (key_id, node, group)):
            raise ValueError("key_id, node and group must be nonempty strings")
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("valid Ed25519 public key is required")
        if key_id in self._keys:
            raise ValueError("key_id already exists")
        raw = public_key.public_bytes_raw()
        if raw in self._owners and self._owners[raw] != node:
            raise ValueError("public key already belongs to a different node")
        if node in self._node_groups and self._node_groups[node] != group:
            raise ValueError("node already belongs to a different coverage group")
        self._keys[key_id] = (public_key, node, group)
        self._owners[raw] = node
        self._node_groups[node] = group

    def retire(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise ValueError("unknown key_id")
        self._retired.add(key_id)

    def verify(self, capsule: Capsule) -> bool:
        if type(capsule) is not Capsule:
            return False
        if any(type(value) is not str or not value for value in (
            capsule.key_id, capsule.node, capsule.group, capsule.signature
        )):
            return False
        if capsule.key_id in self._retired or len(capsule.signature) != 128:
            return False
        registered = self._keys.get(capsule.key_id)
        if registered is None:
            return False
        key, node, group = registered
        if capsule.node != node or capsule.group != group:
            return False
        try:
            signature = bytes.fromhex(capsule.signature)
            key.verify(signature, capsule_signing_bytes(capsule))
        except (ValueError, TypeError, RecursionError, InvalidSignature):
            return False
        return True

    def verify_bytes(
        self, key_id: str, node: str, group: str, message: bytes, signature_hex: str
    ) -> bool:
        """Verify an Ed25519 signature over arbitrary domain-separated bytes."""
        if any(type(value) is not str or not value for value in (key_id, node, group, signature_hex)):
            return False
        if type(message) is not bytes or key_id in self._retired or len(signature_hex) != 128:
            return False
        registered = self._keys.get(key_id)
        if registered is None:
            return False
        key, reg_node, reg_group = registered
        if node != reg_node or group != reg_group:
            return False
        try:
            key.verify(bytes.fromhex(signature_hex), message)
        except (ValueError, TypeError, InvalidSignature):
            return False
        return True


class SQLiteKeyRegistry(KeyRegistry):
    """Persist administrator-provisioned keys and retirement state locally.

    The in-memory verification path remains authoritative for a process. The
    SQLite table makes provisioning and retirement survive a restart; it does
    not provide distributed enrollment, an HSM or automatic cross-process
    refresh. A corrupt row fails construction rather than being ignored.
    """

    def __init__(self, path: str | Path):
        super().__init__()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.connection = sqlite3.connect(self.path)
            self.connection.execute(
                """CREATE TABLE IF NOT EXISTS signing_keys (
                       key_id TEXT PRIMARY KEY,
                       public_key BLOB NOT NULL,
                       node TEXT NOT NULL,
                       group_name TEXT NOT NULL,
                       retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1))
                   )"""
            )
            self.connection.commit()
            rows = self.connection.execute(
                """SELECT key_id,public_key,node,group_name,retired
                   FROM signing_keys ORDER BY key_id"""
            ).fetchall()
            for key_id, public_key, node, group, retired in rows:
                if (type(key_id) is not str or not key_id
                        or type(node) is not str or not node
                        or type(group) is not str or not group
                        or type(retired) is not int or retired not in (0, 1)
                        or type(public_key) is not bytes or len(public_key) != 32):
                    raise ValueError("persisted public key has invalid bytes")
                try:
                    key = Ed25519PublicKey.from_public_bytes(public_key)
                except (TypeError, ValueError) as exc:
                    raise ValueError("persisted public key is malformed") from exc
                super().add(key_id, key, node=node, group=group)
                if retired:
                    super().retire(key_id)
        except (sqlite3.Error, TypeError, ValueError):
            if hasattr(self, "connection"):
                self.connection.close()
            raise ValueError("invalid signing-key registry")

    def close(self) -> None:
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def add(self, key_id: str, public_key, *, node: str, group: str) -> None:
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("valid Ed25519 public key is required")
        try:
            raw = public_key.public_bytes_raw()
        except (AttributeError, TypeError, ValueError) as exc:
            raise ValueError("public key serialization failed") from exc
        super().add(key_id, public_key, node=node, group=group)
        try:
            with self.connection:
                self.connection.execute(
                    """INSERT INTO signing_keys(
                           key_id,public_key,node,group_name,retired
                       ) VALUES(?,?,?,?,0)""",
                    (key_id, raw, node, group),
                )
        except (sqlite3.Error, TypeError, ValueError) as exc:
            # Keep the in-memory view fail-closed if persistence fails.
            self._keys.pop(key_id, None)
            self._retired.discard(key_id)
            if not any(value[0].public_bytes_raw() == raw for value in self._keys.values()):
                self._owners.pop(raw, None)
            if not any(value[1] == node for value in self._keys.values()):
                self._node_groups.pop(node, None)
            raise ValueError("could not persist signing key") from exc

    def retire(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise ValueError("unknown key_id")
        try:
            with self.connection:
                updated = self.connection.execute(
                    "UPDATE signing_keys SET retired=1 WHERE key_id=?", (key_id,)
                ).rowcount
                if updated != 1:
                    raise ValueError("unknown key_id")
        except sqlite3.Error as exc:
            raise ValueError("could not persist key retirement") from exc
        self._retired.add(key_id)
