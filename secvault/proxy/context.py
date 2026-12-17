"""Contesto di sessione immutabile lato client con terminazione irreversibile (RF-04, RF-10)."""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from secvault.common.models import SessionStatus

ALLOWED_ROLES: frozenset[str] = frozenset({"ACT-ADM", "ACT-USR", "ACT-CLI"})


class SessionContext:
    """Rappresenta il contesto di sicurezza associato a una sessione applicativa.

    Gli attributi identificativi e l'insieme `authorized_sections` (`frozenset[str]`) sono
    protetti da qualsiasi modifica dopo l'istanziazione (`__setattr__` bloccato), mentre lo
    stato `_status` ammette unicamente la transizione irreversibile `VALID -> TERMINATED`
    tramite `terminate()`.
    """

    __slots__ = ("_authorized_sections", "_initialized", "_role", "_session_id", "_status")

    def __init__(
        self,
        role: str,
        authorized_sections: Iterable[str] = (),
        session_id: str | None = None,
        status: SessionStatus = SessionStatus.VALID,
    ) -> None:
        if role not in ALLOWED_ROLES:
            raise ValueError(f"Ruolo '{role}' non riconosciuto. Attesi: {sorted(ALLOWED_ROLES)}.")
        sid = session_id if session_id else f"sess-{uuid.uuid4().hex[:12]}"
        object.__setattr__(self, "_initialized", False)
        object.__setattr__(self, "_session_id", str(sid))
        object.__setattr__(self, "_role", str(role))
        object.__setattr__(
            self,
            "_authorized_sections",
            frozenset(str(s).strip() for s in authorized_sections if str(s).strip()),
        )
        object.__setattr__(self, "_status", SessionStatus(status))
        object.__setattr__(self, "_initialized", True)

    def __setattr__(self, name: str, value: object) -> None:
        if getattr(self, "_initialized", False):
            raise AttributeError(
                f"SessionContext è immutabile lato client: impossibile modificare '{name}'."
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"SessionContext è immutabile lato client: impossibile eliminare '{name}'.")

    @property
    def session_id(self) -> str:
        """Identificativo univoco della sessione."""
        return self._session_id

    @property
    def role(self) -> str:
        """Ruolo dell'attore chiamante (`ACT-ADM`, `ACT-USR`, `ACT-CLI`)."""
        return self._role

    @property
    def authorized_sections(self) -> frozenset[str]:
        """Insieme immutabile dei nomi delle sezioni autorizzate per la sessione."""
        return self._authorized_sections

    @property
    def status(self) -> SessionStatus:
        """Stato corrente della sessione (`VALID` o `TERMINATED`)."""
        return self._status

    def is_valid(self) -> bool:
        """Restituisce True se la sessione non è stata terminata."""
        return self._status == SessionStatus.VALID

    def is_authorized(self, sezione: str) -> bool:
        """Verifica se la sessione è valida e include `sezione` tra quelle autorizzate."""
        return self.is_valid() and (sezione in self._authorized_sections)

    def terminate(self) -> None:
        """Invalida in modo irreversibile la sessione (es. su attivazione Honey-Section)."""
        object.__setattr__(self, "_status", SessionStatus.TERMINATED)
