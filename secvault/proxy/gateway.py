"""Pattern GoF Protection Proxy per mediazione Zero-Trust e difesa Honey-Sections (RF-05..RF-11)."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod

from cryptography.exceptions import InvalidTag

from secvault.audit.logger import AuditLogger
from secvault.common.exceptions import (
    AccessDeniedError,
    IntrusionDetectedError,
    QueryValidationError,
    SectionNotFoundError,
)
from secvault.common.models import AuditOutcome, EncryptedRecord
from secvault.crypto.manager import CryptoManager
from secvault.proxy.context import SessionContext
from secvault.repository.storage import StorageRepository

_SECTION_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
_SQL_INJECTION_RE = re.compile(
    r"(?i)(\bSELECT\b|\bUNION\b|\bDROP\b|\bDELETE\b|\bINSERT\b|\bUPDATE\b"
    r"|\bPRAGMA\b|\bATTACH\b|\bDETACH\b|\bALTER\b|\bCREATE\b|\bEXEC\b"
    r"|;|--|/\*|\*/|'\s*OR\b|\"\s*OR\b|\bOR\s+1\s*=\s*1\b)"
)


class ISectionGateway(ABC):
    """Interfaccia ristretta di sola lettura esposta ai client non fidati (es. OllamaClient)."""

    @abstractmethod
    def richiedi_dati_sezione(
        self,
        ctx: SessionContext,
        nome_sezione: str,
        query: str,
    ) -> dict[str, object]:
        """Richiede i dati decifrati on-demand di una sezione autorizzata."""


class ProtectionProxy(ISectionGateway):
    """Policy Enforcement Point deterministico tra i client e il motore crittografico/SQLite."""

    _WRITE_ROLES: frozenset[str] = frozenset({"ACT-ADM", "ACT-USR"})

    def __init__(
        self,
        repo: StorageRepository,
        crypto: CryptoManager,
        audit: AuditLogger,
    ) -> None:
        self._repo: StorageRepository = repo
        self._crypto: CryptoManager = crypto
        self._audit: AuditLogger = audit

    @staticmethod
    def _validate_section_identifier(nome_sezione: str) -> str:
        cleaned = nome_sezione.strip() if isinstance(nome_sezione, str) else ""
        if not cleaned or _SQL_INJECTION_RE.search(cleaned) or not _SECTION_NAME_RE.match(cleaned):
            raise QueryValidationError(
                "Identificativo di sezione non valido o contenente costrutti SQL vietati."
            )
        return cleaned

    def _valida_query(self, query: str) -> dict[str, object]:
        """Valida il filtro strutturato rifiutando deterministicamente costrutti SQL (RNF-04)."""
        if not isinstance(query, str):
            raise QueryValidationError("Il parametro query deve essere una stringa.")

        raw = query.strip()
        if not raw or raw in {"*", "all", "ALL"}:
            return {}

        if _SQL_INJECTION_RE.search(raw):
            raise QueryValidationError(
                "Rilevata sintassi SQL o sequenza non consentita nel parametro query."
            )

        if raw.startswith(("{", "[")):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise QueryValidationError("Filtro JSON malformato.") from exc
            if not isinstance(parsed, dict):
                raise QueryValidationError("Il filtro JSON deve rappresentare un oggetto.")
            allowed_keys = {"record_id", "contains", "limit"}
            if not set(parsed.keys()).issubset(allowed_keys):
                raise QueryValidationError(
                    f"Chiavi di filtro non supportate. Ammesse: {sorted(allowed_keys)}."
                )
            result: dict[str, object] = {}
            if "record_id" in parsed:
                if not isinstance(parsed["record_id"], int) or isinstance(parsed["record_id"], bool):
                    raise QueryValidationError("Il campo 'record_id' deve essere un intero.")
                result["record_id"] = parsed["record_id"]
            if "limit" in parsed:
                if (
                    not isinstance(parsed["limit"], int)
                    or isinstance(parsed["limit"], bool)
                    or parsed["limit"] <= 0
                ):
                    raise QueryValidationError("Il campo 'limit' deve essere un intero positivo.")
                result["limit"] = parsed["limit"]
            if "contains" in parsed:
                val = str(parsed["contains"])
                if _SQL_INJECTION_RE.search(val):
                    raise QueryValidationError("Costrutto SQL rilevato nel valore di ricerca.")
                result["contains"] = val
            return result

        if raw.startswith("id="):
            num = raw[3:].strip()
            if not num.isdigit():
                raise QueryValidationError("Il filtro 'id=' richiede un intero positivo.")
            return {"record_id": int(num)}

        if raw.startswith("limit="):
            num = raw[6:].strip()
            if not num.isdigit() or int(num) <= 0:
                raise QueryValidationError("Il filtro 'limit=' richiede un intero positivo.")
            return {"limit": int(num)}

        if raw.startswith("contains="):
            return {"contains": raw[9:].strip()}

        return {"contains": raw}

    def richiedi_dati_sezione(
        self,
        ctx: SessionContext,
        nome_sezione: str,
        query: str,
    ) -> dict[str, object]:
        """Media la lettura: intercetta Honey-Sections, valida permessi e decifra in RAM."""
        safe_target = nome_sezione if isinstance(nome_sezione, str) and nome_sezione else "<empty>"

        if not ctx.is_valid():
            self._audit.log_event(ctx, "READ", safe_target, AuditOutcome.DENIED)
            raise AccessDeniedError("Sessione terminata: nessuna operazione consentita.")

        try:
            clean_section = self._validate_section_identifier(nome_sezione)
            filtro = self._valida_query(query)
        except QueryValidationError:
            self._audit.log_event(ctx, "READ", safe_target, AuditOutcome.DENIED)
            raise

        try:
            meta = self._repo.get_section_meta(clean_section)
        except SectionNotFoundError:
            self._audit.log_event(ctx, "READ", clean_section, AuditOutcome.DENIED)
            raise

        auth_ok = ctx.is_authorized(clean_section)

        # Valutazione prioritaria Honey-Section prima di auth_ok (RF-10)
        if meta.is_honey:
            ctx.terminate()
            self._audit.log_event(ctx, "READ", clean_section, AuditOutcome.HONEY_TRIGGERED)
            raise IntrusionDetectedError(
                f"ALLARME INTRUSIONE: accesso alla Honey-Section '{clean_section}'. "
                f"Sessione '{ctx.session_id}' terminata."
            )

        if not auth_ok or not meta.is_active():
            self._audit.log_event(ctx, "READ", clean_section, AuditOutcome.DENIED)
            raise AccessDeniedError(
                f"Accesso negato alla sezione '{clean_section}' "
                f"(autorizzata={auth_ok}, stato={meta.status.value})."
            )

        dek = self._crypto.unwrap_dek(meta)
        try:
            encrypted_rows = self._repo.fetch_records(meta.section_id, filtro)
            plaintexts = self._crypto.decrypt_records_batch(dek, encrypted_rows)
            needle = str(filtro["contains"]).lower() if "contains" in filtro else None
            decrypted_items: list[dict[str, object]] = []

            for rec, plaintext in zip(encrypted_rows, plaintexts, strict=True):
                decoded = plaintext.decode("utf-8", errors="replace")
                if needle is not None and needle not in decoded.lower():
                    continue
                if decoded and decoded[0] in "{[":
                    try:
                        payload_obj: object = json.loads(decoded)
                    except json.JSONDecodeError:
                        payload_obj = decoded
                else:
                    payload_obj = decoded
                decrypted_items.append(
                    {
                        "record_id": rec.record_id,
                        "payload": payload_obj,
                    }
                )
        except InvalidTag:
            self._crypto.zeroize(dek)
            self._audit.log_event(ctx, "READ", clean_section, AuditOutcome.TAMPER_DETECTED)
            raise
        finally:
            self._crypto.zeroize(dek)

        self._audit.log_event(ctx, "READ", clean_section, AuditOutcome.SUCCESS)
        return {
            "section": clean_section,
            "count": len(decrypted_items),
            "records": decrypted_items,
        }

    def _authorize_write(self, ctx: SessionContext, sezione: str, op: str) -> int:
        if not ctx.is_valid():
            self._audit.log_event(ctx, op, sezione, AuditOutcome.DENIED)
            raise AccessDeniedError("Sessione terminata.")

        if ctx.role not in self._WRITE_ROLES:
            self._audit.log_event(ctx, op, sezione, AuditOutcome.DENIED)
            raise AccessDeniedError(f"Il ruolo '{ctx.role}' dispone di accesso in sola lettura.")

        try:
            clean_section = self._validate_section_identifier(sezione)
        except QueryValidationError:
            self._audit.log_event(ctx, op, sezione, AuditOutcome.DENIED)
            raise

        try:
            meta = self._repo.get_section_meta(clean_section)
        except SectionNotFoundError:
            self._audit.log_event(ctx, op, clean_section, AuditOutcome.DENIED)
            raise

        if meta.is_honey:
            ctx.terminate()
            self._audit.log_event(ctx, op, clean_section, AuditOutcome.HONEY_TRIGGERED)
            raise IntrusionDetectedError(
                f"Tentativo di scrittura sulla Honey-Section '{clean_section}'."
            )

        if not ctx.is_authorized(clean_section) or not meta.is_active():
            self._audit.log_event(ctx, op, clean_section, AuditOutcome.DENIED)
            raise AccessDeniedError(f"Scrittura non autorizzata sulla sezione '{clean_section}'.")

        return meta.section_id

    def scrivi_record(self, ctx: SessionContext, sezione: str, data: bytes) -> int:
        """Inserisce un nuovo record cifrato con binding AAD e azzera subito la DEK (RF-05)."""
        sec_id = self._authorize_write(ctx, sezione, "WRITE")
        meta = self._repo.get_section_meta_by_id(sec_id)
        dek = self._crypto.unwrap_dek(meta)
        try:
            rec_id = self._repo.next_record_id()
            aad = EncryptedRecord.format_aad(meta.section_id, rec_id)
            iv, ct, tag = self._crypto.encrypt_record(dek, aad, data)
            rec = EncryptedRecord(
                record_id=rec_id,
                section_id=meta.section_id,
                ciphertext=ct,
                iv=iv,
                tag=tag,
            )
            self._repo.insert_record(rec)
        finally:
            self._crypto.zeroize(dek)

        self._audit.log_event(ctx, "WRITE", meta.name, AuditOutcome.SUCCESS)
        return rec_id

    def aggiorna_record(self, ctx: SessionContext, rec_id: int, data: bytes) -> None:
        """Aggiorna un record esistente ruotando obbligatoriamente il vettore IV (RF-06)."""
        existing = self._repo.get_record(rec_id)
        meta = self._repo.get_section_meta_by_id(existing.section_id)
        self._authorize_write(ctx, meta.name, "UPDATE")

        dek = self._crypto.unwrap_dek(meta)
        try:
            # Verifica integrità del record corrente prima di sovrascriverlo (RF-07)
            self._crypto.decrypt_record(dek, existing)
            aad = existing.build_aad()
            new_iv, new_ct, new_tag = self._crypto.encrypt_record(dek, aad, data)
            while new_iv == existing.iv:
                new_iv, new_ct, new_tag = self._crypto.encrypt_record(dek, aad, data)
            updated = EncryptedRecord(
                record_id=existing.record_id,
                section_id=existing.section_id,
                ciphertext=new_ct,
                iv=new_iv,
                tag=new_tag,
            )
            self._repo.update_record(updated)
        except InvalidTag:
            self._crypto.zeroize(dek)
            self._audit.log_event(ctx, "UPDATE", meta.name, AuditOutcome.TAMPER_DETECTED)
            raise
        finally:
            self._crypto.zeroize(dek)

        self._audit.log_event(ctx, "UPDATE", meta.name, AuditOutcome.SUCCESS)

    def elimina_record(self, ctx: SessionContext, rec_id: int) -> None:
        """Elimina un record cifrato attivando la sovrascrittura `secure_delete` (RF-06)."""
        existing = self._repo.get_record(rec_id)
        meta = self._repo.get_section_meta_by_id(existing.section_id)
        self._authorize_write(ctx, meta.name, "DELETE")
        self._repo.delete_record(rec_id)
        self._audit.log_event(ctx, "DELETE", meta.name, AuditOutcome.SUCCESS)
