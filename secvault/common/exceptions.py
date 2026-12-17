"""Eccezioni tipizzate del dominio di sicurezza SecVault."""

from cryptography.exceptions import InvalidTag

__all__ = [
    "AccessDeniedError",
    "AuthenticationError",
    "IntrusionDetectedError",
    "InvalidTag",
    "QueryValidationError",
    "SecVaultError",
    "SectionExistsError",
    "SectionNotFoundError",
    "SectionStateError",
    "VaultInitializedError",
    "VaultLockedError",
]


class SecVaultError(Exception):
    """Eccezione base per tutti gli errori operativi e di sicurezza di SecVault."""


class VaultLockedError(SecVaultError):
    """Sollevata quando si richiede un'operazione crittografica con KEK non sbloccata."""


class VaultInitializedError(SecVaultError):
    """Sollevata quando si tenta di re-inizializzare un vault già configurato."""


class AuthenticationError(SecVaultError):
    """Sollevata quando la Master Password fornita non supera la verifica AEAD."""


class AccessDeniedError(SecVaultError):
    """Sollevata per sessioni terminate, sezioni non autorizzate o revocate/distrutte."""


class SectionNotFoundError(AccessDeniedError):
    """Sollevata quando la sezione richiesta non esiste nel catalogo dei metadati."""


class SectionExistsError(SecVaultError):
    """Sollevata quando si tenta di creare una sezione con un nome già registrato."""


class SectionStateError(SecVaultError):
    """Sollevata per transizioni non consentite nel ciclo di vita Two-Phase Crypto-Shredding."""


class QueryValidationError(AccessDeniedError):
    """Sollevata dal ProtectionProxy se il filtro contiene costrutti SQL o formato illecito."""


class IntrusionDetectedError(SecVaultError):
    """Sollevata all'innesco di una Honey-Section dopo la terminazione della sessione."""
