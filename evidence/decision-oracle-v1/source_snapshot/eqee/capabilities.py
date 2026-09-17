"""Protocol capability negotiation with explicit incompatibility failures."""

from dataclasses import dataclass

from .codec import MODES


@dataclass(frozen=True)
class Capabilities:
    schema_versions: tuple[int, ...]
    codecs: tuple[str, ...]
    max_payload_bytes: int

    def __post_init__(self) -> None:
        schemas = tuple(self.schema_versions)
        codecs = tuple(self.codecs)
        if not schemas or any(type(version) is not int or version <= 0 for version in schemas):
            raise ValueError("schema versions must be positive integers")
        if len(set(schemas)) != len(schemas):
            raise ValueError("schema versions must be unique")
        if not codecs or any(codec not in MODES for codec in codecs):
            raise ValueError("capabilities contain an unsupported codec")
        if len(set(codecs)) != len(codecs):
            raise ValueError("codecs must be unique")
        if type(self.max_payload_bytes) is not int or self.max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be positive")
        object.__setattr__(self, "schema_versions", schemas)
        object.__setattr__(self, "codecs", codecs)


@dataclass(frozen=True)
class NegotiatedCapabilities:
    schema_version: int
    codecs: tuple[str, ...]
    max_payload_bytes: int


def negotiate(server: Capabilities, client: Capabilities) -> NegotiatedCapabilities:
    if type(server) is not Capabilities or type(client) is not Capabilities:
        raise ValueError("both peers must provide capabilities")
    common_schemas = set(server.schema_versions) & set(client.schema_versions)
    if not common_schemas:
        raise ValueError("no common schema version")
    common_codecs = tuple(codec for codec in server.codecs if codec in client.codecs)
    if not common_codecs:
        raise ValueError("no common codec")
    return NegotiatedCapabilities(
        schema_version=max(common_schemas),
        codecs=common_codecs,
        max_payload_bytes=min(server.max_payload_bytes, client.max_payload_bytes),
    )
