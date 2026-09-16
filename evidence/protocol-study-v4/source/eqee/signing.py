"""Optional Ed25519 provenance for canonical evidence capsules."""

from dataclasses import asdict, replace
import json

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
        except (ValueError, TypeError, InvalidSignature):
            return False
        return True
