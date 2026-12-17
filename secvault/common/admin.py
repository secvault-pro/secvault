"""Servizio amministrativo per il ciclo di vita del Vault e il Two-Phase Crypto-Shredding."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from secvault.audit.logger import AuditLogger
from secvault.common.exceptions import AuthenticationError, QueryValidationError
from secvault.common.models import AuditOutcome, SectionMetadata, SectionStatus
from secvault.crypto.manager import CryptoManager
from secvault.proxy.context import SessionContext
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository


class VaultAdminService:
    """Coordina le operazioni riservate all'attore Amministratore (`ACT-ADM`, UC1..UC3, UC7..UC13)."""

    def __init__(
        self,
        repo: StorageRepository,
        crypto: CryptoManager,
        audit: AuditLogger,
    ) -> None:
        self._repo: StorageRepository = repo
        self._crypto: CryptoManager = crypto
        self._audit: AuditLogger = audit
        self._admin_ctx = SessionContext(
            role="ACT-ADM",
            authorized_sections=(),
            session_id="sess-admin-console",
        )

    def initialize_vault(self, master_password: str) -> None:
        """Inizializza un nuovo vault generando sale, KEK volatile e token di verifica (RF-01)."""
        salt = self._crypto.generate_salt()
        self._crypto.derive_kek(master_password, salt)
        token = self._crypto.create_verification_token()
        packed = self._repo.pack_token(token)
        self._repo.init_schema(salt, packed)
        self._audit.log_event(self._admin_ctx, "INIT", "__vault__", AuditOutcome.SUCCESS)

    def unlock_vault(self, master_password: str) -> None:
        """Verifica la Master Password e sblocca la KEK in memoria RAM (RF-02)."""
        salt, token = self._repo.get_vault_auth_material()
        try:
            self._crypto.unlock_with_token(master_password, salt, token)
        except AuthenticationError:
            self._audit.log_event(self._admin_ctx, "UNLOCK", "__vault__", AuditOutcome.DENIED)
            raise
        self._audit.log_event(self._admin_ctx, "UNLOCK", "__vault__", AuditOutcome.SUCCESS)

    def lock_vault(self) -> None:
        """Azzera la KEK in RAM e blocca immediatamente il vault (RF-02)."""
        self._crypto.lock_vault()
        self._audit.log_event(self._admin_ctx, "LOCK", "__vault__", AuditOutcome.SUCCESS)

    def create_section(self, name: str, is_honey: bool = False) -> SectionMetadata:
        """Crea una sezione ordinaria o una Honey-Section con DEK dedicata (RF-03, RF-10)."""
        clean_name = ProtectionProxy._validate_section_identifier(name)
        wrapped_dek, dek_iv, dek_tag = self._crypto.generate_wrapped_dek(clean_name)
        meta = SectionMetadata(
            section_id=0,
            name=clean_name,
            wrapped_dek=wrapped_dek,
            dek_iv=dek_iv,
            dek_tag=dek_tag,
            status=SectionStatus.ACTIVE,
            is_honey=is_honey,
        )
        sec_id = self._repo.create_section(meta)
        created = self._repo.get_section_meta_by_id(sec_id)
        op = "CREATE_HONEY" if is_honey else "CREATE_SECTION"
        self._audit.log_event(self._admin_ctx, op, clean_name, AuditOutcome.SUCCESS)
        return created

    def create_session_context(
        self,
        role: str,
        authorized_sections: Iterable[str],
        session_id: str | None = None,
    ) -> SessionContext:
        """Genera un SessionContext immutabile per Operatore o Client LLM (RF-04)."""
        validated: list[str] = []
        for sec_name in authorized_sections:
            clean = ProtectionProxy._validate_section_identifier(sec_name)
            meta = self._repo.get_section_meta(clean)
            if meta.is_honey:
                raise QueryValidationError(
                    f"Una Honey-Section ('{clean}') non può essere inserita tra le sezioni autorizzate."
                )
            validated.append(clean)
        return SessionContext(
            role=role,
            authorized_sections=validated,
            session_id=session_id,
        )

    def revoke_section(self, name: str) -> None:
        """Fase 1 Crypto-Shredding: imposta la sezione su REVOKED in O(1) atomico (RF-11)."""
        with self._repo.atomic():
            self._repo.set_section_status(name, SectionStatus.REVOKED)
            self._audit.log_event(self._admin_ctx, "REVOKE", name, AuditOutcome.SUCCESS)

    def restore_section(self, name: str) -> None:
        """Ripristina una sezione da REVOKED ad ACTIVE prima della Fase 2 (RF-11)."""
        with self._repo.atomic():
            self._repo.set_section_status(name, SectionStatus.ACTIVE)
            self._audit.log_event(self._admin_ctx, "RESTORE", name, AuditOutcome.SUCCESS)

    def shred_section(
        self,
        name: str,
        master_password: str,
        run_vacuum: bool = False,
    ) -> None:
        """Fase 2a (+ 2b opzionale) del Crypto-Shredding con verifica Master Password (RF-12, RF-13)."""
        salt, token = self._repo.get_vault_auth_material()
        verified_buf: bytearray | None = None
        try:
            verified_buf = self._crypto.verify_password_against_token(
                master_password,
                salt,
                token,
            )
        except AuthenticationError:
            self._audit.log_event(self._admin_ctx, "SHRED", name, AuditOutcome.DENIED)
            raise
        finally:
            if verified_buf is not None:
                self._crypto.zeroize(verified_buf)

        meta = self._repo.get_section_meta(name)
        self._repo.shred_section_dek(name)
        self._audit.log_event(self._admin_ctx, "SHRED", name, AuditOutcome.SUCCESS)

        if run_vacuum:
            self._repo.vacuum_shredded(meta.section_id)
            self._audit.log_event(self._admin_ctx, "VACUUM", name, AuditOutcome.SUCCESS)

    def rotate_master_password(self, old_password: str, new_password: str) -> None:
        """Ruota la Master Password ricifrando in O(M) le sole DEK non distrutte (RF-19)."""
        old_salt, old_token = self._repo.get_vault_auth_material()
        sections = self._repo.list_sections()
        try:
            rotated = self._crypto.rotate_kek(
                old_pw=old_password,
                new_pw=new_password,
                sections=sections,
                old_salt=old_salt,
                old_token=old_token,
            )
        except AuthenticationError:
            self._audit.log_event(self._admin_ctx, "ROTATE_KEK", "__vault__", AuditOutcome.DENIED)
            raise

        new_salt, new_token = self._crypto.last_rotation_bundle
        self._repo.persist_rotated_keys(
            new_salt=new_salt,
            new_packed_token=self._repo.pack_token(new_token),
            sections=rotated,
        )
        self._audit.log_event(self._admin_ctx, "ROTATE_KEK", "__vault__", AuditOutcome.SUCCESS)

    def export_audit_logs(
        self,
        fmt: str,
        path: str | Path,
        outcome: AuditOutcome | None = None,
    ) -> Path:
        """Esporta i log di audit su file CSV o JSON (RF-18)."""
        return self._audit.export_logs(fmt=fmt, path=path, outcome=outcome)
