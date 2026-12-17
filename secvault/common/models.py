"""Entità di dominio ed enumerazioni di SecVault (allineate al Diagramma delle Classi UML)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class SectionStatus(StrEnum):
    """Ciclo di vita crittografico di una sezione nel Two-Phase Crypto-Shredding."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    SHREDDED = "SHREDDED"


class SessionStatus(StrEnum):
    """Stato di validità di un SessionContext."""

    VALID = "VALID"
    TERMINATED = "TERMINATED"


class AuditOutcome(StrEnum):
    """Esiti standardizzati registrati nell'Audit Log (RF-14, RNF-10)."""

    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    HONEY_TRIGGERED = "HONEY_TRIGGERED"
    TAMPER_DETECTED = "TAMPER_DETECTED"


@dataclass
class SectionMetadata:
    """Metadati persistenti di una sezione logica o Honey-Section."""

    section_id: int
    name: str
    wrapped_dek: bytes | None
    dek_iv: bytes
    dek_tag: bytes
    status: SectionStatus = SectionStatus.ACTIVE
    is_honey: bool = False

    def is_active(self) -> bool:
        """Restituisce True se e solo se la sezione è in stato ACTIVE."""
        return self.status == SectionStatus.ACTIVE


@dataclass
class EncryptedRecord:
    """Record cifrato con AES-256-GCM e vincolo contestuale AAD anti-splicing."""

    record_id: int
    section_id: int
    ciphertext: bytes
    iv: bytes
    tag: bytes

    @staticmethod
    def format_aad(section_id: int, record_id: int) -> bytes:
        """Costruisce l'Associated Authenticated Data canonico (RF-05, RF-07)."""
        return f"sec:{section_id}|rec:{record_id}".encode("ascii")

    def build_aad(self) -> bytes:
        """Restituisce il buffer AAD vincolato a (section_id, record_id)."""
        return self.format_aad(self.section_id, self.record_id)


@dataclass
class AuditEvent:
    """Voce strutturata del registro di sicurezza (RF-14)."""

    timestamp_utc: str
    session_id: str
    caller_role: str
    operation: str
    target_section: str
    outcome: AuditOutcome

    def to_dict(self) -> dict[str, str]:
        """Serializza l'evento in un dizionario pronto per UI o esportazione CSV/JSON."""
        return {
            "timestamp_utc": self.timestamp_utc,
            "session_id": self.session_id,
            "caller_role": self.caller_role,
            "operation": self.operation,
            "target_section": self.target_section,
            "outcome": self.outcome.value,
        }
