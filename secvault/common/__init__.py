"""Modelli comuni ed eccezioni di dominio di SecVault (strato foglia privo di cicli di import)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from secvault.common.exceptions import (
    AccessDeniedError,
    AuthenticationError,
    IntrusionDetectedError,
    InvalidTag,
    QueryValidationError,
    SectionExistsError,
    SectionNotFoundError,
    SectionStateError,
    SecVaultError,
    VaultInitializedError,
    VaultLockedError,
)
from secvault.common.models import (
    AuditEvent,
    AuditOutcome,
    EncryptedRecord,
    SectionMetadata,
    SectionStatus,
    SessionStatus,
)

if TYPE_CHECKING:
    from secvault.common.admin import VaultAdminService

__all__ = [
    "AccessDeniedError",
    "AuditEvent",
    "AuditOutcome",
    "AuthenticationError",
    "EncryptedRecord",
    "IntrusionDetectedError",
    "InvalidTag",
    "QueryValidationError",
    "SecVaultError",
    "SectionExistsError",
    "SectionMetadata",
    "SectionNotFoundError",
    "SectionStateError",
    "SectionStatus",
    "SessionStatus",
    "VaultAdminService",
    "VaultInitializedError",
    "VaultLockedError",
]


def __getattr__(name: str) -> object:
    if name == "VaultAdminService":
        from secvault.common.admin import VaultAdminService

        return VaultAdminService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
