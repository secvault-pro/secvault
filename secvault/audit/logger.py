"""Audit Logging prioritario e pattern GoF Observer per notifiche real-time (RF-14, RF-15, RF-18)."""

from __future__ import annotations

import csv
import json
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from secvault.common.models import AuditEvent, AuditOutcome

if TYPE_CHECKING:
    from secvault.proxy.context import SessionContext
    from secvault.repository.storage import StorageRepository


class AuditObserver(ABC):
    """Interfaccia Observer per componenti che ricevono notifiche sugli eventi di sicurezza."""

    @abstractmethod
    def on_security_event(self, ev: AuditEvent) -> None:
        """Callback invocata sincronicamente ad ogni nuovo AuditEvent persistito."""


class AuditSubject(ABC):
    """Classe base astratta Subject per la gestione degli osservatori dell'Audit Log."""

    def __init__(self) -> None:
        self._observers: list[AuditObserver] = []

    def attach(self, obs: AuditObserver) -> None:
        """Registra un osservatore se non già presente."""
        if obs not in self._observers:
            self._observers.append(obs)

    def detach(self, obs: AuditObserver) -> None:
        """Rimuove un osservatore precedentemente registrato."""
        if obs in self._observers:
            self._observers.remove(obs)

    def notify(self, ev: AuditEvent) -> None:
        """Notifica tutti gli osservatori registrati passando l'evento `ev`."""
        for obs in list(self._observers):
            obs.on_security_event(ev)

    @abstractmethod
    def log_event(
        self,
        ctx: SessionContext,
        op: str,
        sez: str,
        esito: AuditOutcome,
    ) -> AuditEvent:
        """Registra un evento di sicurezza e propaga la notifica agli osservatori."""


class AuditLogger(AuditSubject):
    """Registra in modo persistente gli eventi di sicurezza su SQLite e notifica gli observer."""

    def __init__(self, repo: StorageRepository) -> None:
        super().__init__()
        self._repo: StorageRepository = repo

    def log_event(
        self,
        ctx: SessionContext,
        op: str,
        sez: str,
        esito: AuditOutcome,
    ) -> AuditEvent:
        """Crea, persiste sincronicamente su SQLite e notifica un AuditEvent (RF-14, RF-15)."""
        ev = AuditEvent(
            timestamp_utc=datetime.now(UTC).isoformat(),
            session_id=ctx.session_id,
            caller_role=ctx.role,
            operation=op,
            target_section=sez,
            outcome=esito,
        )
        self._repo.insert_audit(ev)
        self.notify(ev)
        return ev

    def get_events(
        self,
        outcome: AuditOutcome | None = None,
        start_utc: str | None = None,
        end_utc: str | None = None,
    ) -> list[AuditEvent]:
        """Recupera gli eventi dall'Audit Log applicando filtri opzionali."""
        return self._repo.query_audit_logs(
            outcome=outcome,
            start_utc=start_utc,
            end_utc=end_utc,
        )

    def export_logs(
        self,
        fmt: str,
        path: str | Path,
        outcome: AuditOutcome | None = None,
        start_utc: str | None = None,
        end_utc: str | None = None,
    ) -> Path:
        """Esporta gli eventi filtrati dell'Audit Log in formato CSV o JSON (RF-18)."""
        normalized = fmt.strip().lower()
        if normalized not in {"csv", "json"}:
            raise ValueError("Formato di esportazione non supportato: usare 'csv' o 'json'.")

        events = self.get_events(outcome=outcome, start_utc=start_utc, end_utc=end_utc)
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        rows = [ev.to_dict() for ev in events]
        if normalized == "json":
            out_path.write_text(
                json.dumps(rows, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        else:
            fieldnames = [
                "timestamp_utc",
                "session_id",
                "caller_role",
                "operation",
                "target_section",
                "outcome",
            ]
            with out_path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)

        return out_path
