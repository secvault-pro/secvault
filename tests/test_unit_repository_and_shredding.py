"""Test di persistenza SQLite, transazioni ACID, pragma di sanitizzazione e Crypto-Shredding."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from secvault.common.exceptions import (
    AccessDeniedError,
    SectionExistsError,
    SectionStateError,
    VaultInitializedError,
)
from secvault.common.models import EncryptedRecord, SectionMetadata, SectionStatus
from secvault.crypto.manager import CryptoManager
from secvault.repository.storage import StorageRepository


def test_sqlite_pragmas_no_wal_and_double_init_rnf11(tmp_path: Path) -> None:
    """Verifica PRAGMA secure_delete=ON, journal_mode=DELETE (assenza .db-wal) e vincolo init."""
    db_file = tmp_path / "vault_pragma.db"
    repo = StorageRepository(db_file)
    cm = CryptoManager(iterations=100_000)

    salt = cm.generate_salt()
    cm.derive_kek("AdminPass!1", salt)
    packed = repo.pack_token(cm.create_verification_token())
    repo.init_schema(salt, packed)

    assert repo.is_initialized() is True
    pragmas = repo.get_pragmas_state()
    assert pragmas["secure_delete"] == 1
    assert pragmas["journal_mode"] in {"DELETE", "TRUNCATE", "MEMORY"}
    assert pragmas["foreign_keys"] == 1
    assert not (tmp_path / "vault_pragma.db-wal").exists()
    assert not (tmp_path / "vault_pragma.db-journal").exists()
    repo.close()

    with pytest.raises(VaultInitializedError):
        repo.init_schema(salt, packed)


def test_acid_transaction_rollback_on_error_rnf11(tmp_path: Path) -> None:
    """Verifica che un errore durante una transazione non lasci modifiche parziali su SQLite."""
    db_file = tmp_path / "vault_acid.db"
    repo = StorageRepository(db_file)
    cm = CryptoManager(iterations=100_000)
    salt = cm.generate_salt()
    cm.derive_kek("AdminPass!1", salt)
    repo.init_schema(salt, repo.pack_token(cm.create_verification_token()))

    w, iv, tag = cm.generate_wrapped_dek("Finanza")
    sec_id = repo.create_section(SectionMetadata(0, "Finanza", w, iv, tag))
    assert sec_id == 1

    # Duplicato -> IntegrityError -> rollback pulito
    with pytest.raises(SectionExistsError):
        repo.create_section(SectionMetadata(0, "Finanza", w, iv, tag))

    # Violazione foreign key su encrypted_records -> rollback pulito
    bad_rec = EncryptedRecord(999, 9999, b"ct", b"\x01" * 12, b"\x02" * 16)
    with pytest.raises(sqlite3.IntegrityError):
        repo.insert_record(bad_rec)
    assert repo.count_records() == 0


def test_two_phase_crypto_shredding_and_vacuum_rf11_rf12_rf13(tmp_path: Path) -> None:
    """Verifica l'intero ciclo Two-Phase Crypto-Shredding: Fase 1, Fase 2a e Fase 2b (VACUUM)."""
    db_file = tmp_path / "vault_shred.db"
    repo = StorageRepository(db_file)
    cm = CryptoManager(iterations=100_000)
    salt = cm.generate_salt()
    cm.derive_kek("MasterShred!99", salt)
    repo.init_schema(salt, repo.pack_token(cm.create_verification_token()))

    w, iv, tag = cm.generate_wrapped_dek("Archivio_GDPR")
    sec_id = repo.create_section(SectionMetadata(0, "Archivio_GDPR", w, iv, tag))
    meta = repo.get_section_meta("Archivio_GDPR")
    dek = cm.unwrap_dek(meta)

    for _ in range(80):
        rid = repo.next_record_id()
        r_iv, r_ct, r_tag = cm.encrypt_record(
            dek,
            EncryptedRecord.format_aad(sec_id, rid),
            b"Dato personale soggetto ad Art. 17 GDPR " * 20,
        )
        repo.insert_record(EncryptedRecord(rid, sec_id, r_ct, r_iv, r_tag))
    cm.zeroize(dek)

    # Tentativo di distruzione diretta su sezione ACTIVE deve fallire (UC8 scenario 3a)
    with pytest.raises(SectionStateError):
        repo.shred_section_dek("Archivio_GDPR")

    # Fase 1: Revoca logica reversibile ACTIVE -> REVOKED -> ACTIVE -> REVOKED (RF-11)
    repo.set_section_status("Archivio_GDPR", SectionStatus.REVOKED)
    assert repo.get_section_meta("Archivio_GDPR").status == SectionStatus.REVOKED
    repo.set_section_status("Archivio_GDPR", SectionStatus.ACTIVE)
    assert repo.get_section_meta("Archivio_GDPR").status == SectionStatus.ACTIVE
    repo.set_section_status("Archivio_GDPR", SectionStatus.REVOKED)

    size_before_vacuum = db_file.stat().st_size

    # Fase 2a: Distruzione crittografica irreversibile DEK (RF-12)
    repo.shred_section_dek("Archivio_GDPR")
    shredded_meta = repo.get_section_meta("Archivio_GDPR")
    assert shredded_meta.status == SectionStatus.SHREDDED
    assert shredded_meta.wrapped_dek is None

    # Impossibile decifrare o ripristinare anche disponendo della Master Password valida
    with pytest.raises(AccessDeniedError):
        cm.unwrap_dek(shredded_meta)
    with pytest.raises(SectionStateError):
        repo.set_section_status("Archivio_GDPR", SectionStatus.ACTIVE)

    # I record orfani esistono ancora finché non si avvia la Fase 2b
    assert repo.count_records(sec_id) == 80

    # Fase 2b: Rimozione record orfani e bonifica fisica con VACUUM (RF-13)
    repo.vacuum_shredded(sec_id)
    assert repo.count_records(sec_id) == 0
    size_after_vacuum = db_file.stat().st_size
    assert size_after_vacuum < size_before_vacuum
