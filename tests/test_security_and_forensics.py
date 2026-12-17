"""Test di sicurezza, penetrazione SQL, anti-splicing AAD, Honey-Sections e scansione forense."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from secvault.audit.logger import AuditLogger
from secvault.common.admin import VaultAdminService
from secvault.common.exceptions import (
    AccessDeniedError,
    IntrusionDetectedError,
    InvalidTag,
    QueryValidationError,
)
from secvault.common.models import AuditOutcome, SessionStatus
from secvault.crypto.manager import CryptoManager
from secvault.proxy.context import SessionContext
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository


def _setup_env(tmp_path: Path, pw: str = "ZeroTrust#Pass2026"):
    db_file = tmp_path / "secvault_sec.db"
    repo = StorageRepository(db_file)
    crypto = CryptoManager(iterations=100_000)
    audit = AuditLogger(repo)
    proxy = ProtectionProxy(repo, crypto, audit)
    admin = VaultAdminService(repo, crypto, audit)
    admin.initialize_vault(pw)
    admin.create_section("Dati_Clinici", is_honey=False)
    admin.create_section("Contabilita", is_honey=False)
    admin.create_section("admin_master_passwords", is_honey=True)
    return db_file, repo, crypto, audit, proxy, admin


def test_session_context_immutability_rf04() -> None:
    """Verifica che il client non possa alterare permessi, ruolo o stato di SessionContext."""
    ctx = SessionContext(role="ACT-CLI", authorized_sections=["Dati_Clinici"])
    assert ctx.is_valid() is True
    assert ctx.is_authorized("Dati_Clinici") is True
    assert ctx.is_authorized("Contabilita") is False

    with pytest.raises(AttributeError):
        ctx.authorized_sections = frozenset({"Dati_Clinici", "Contabilita"})  # type: ignore[misc]
    with pytest.raises(AttributeError):
        ctx.role = "ACT-ADM"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        ctx._status = SessionStatus.TERMINATED  # type: ignore[misc]
    with pytest.raises(AttributeError):
        del ctx.session_id

    ctx.terminate()
    assert ctx.status == SessionStatus.TERMINATED
    assert ctx.is_valid() is False
    assert ctx.is_authorized("Dati_Clinici") is False


def test_crud_iv_rotation_and_readonly_client_rf05_rf06(tmp_path: Path) -> None:
    """Verifica CRUD cifrato, rotazione obbligatoria dell'IV su update e blocco scritture ACT-CLI."""
    _, repo, _, _, proxy, admin = _setup_env(tmp_path)
    usr_ctx = admin.create_session_context("ACT-USR", ["Dati_Clinici"])
    cli_ctx = admin.create_session_context("ACT-CLI", ["Dati_Clinici"])

    # ACT-CLI è in sola lettura
    with pytest.raises(AccessDeniedError):
        proxy.scrivi_record(cli_ctx, "Dati_Clinici", b"tentativo-scrittura")

    rec_id = proxy.scrivi_record(usr_ctx, "Dati_Clinici", b'{"paziente":"Mario","esito":"OK"}')
    before = repo.get_record(rec_id)

    proxy.aggiorna_record(usr_ctx, rec_id, b'{"paziente":"Mario","esito":"Aggiornato"}')
    after = repo.get_record(rec_id)

    assert after.iv != before.iv
    assert after.ciphertext != before.ciphertext
    assert after.tag != before.tag

    read_res = proxy.richiedi_dati_sezione(cli_ctx, "Dati_Clinici", f"id={rec_id}")
    assert read_res["count"] == 1
    assert read_res["records"][0]["payload"] == {"paziente": "Mario", "esito": "Aggiornato"}

    proxy.elimina_record(usr_ctx, rec_id)
    after_del = proxy.richiedi_dati_sezione(cli_ctx, "Dati_Clinici", "*")
    assert after_del["count"] == 0


def test_bit_flipping_and_aad_splicing_detection_rf07_rf14(tmp_path: Path) -> None:
    """Verifica sollevamento deterministico di InvalidTag su bit-flipping e scambio righe/sezioni."""
    db_file, repo, _, audit, proxy, admin = _setup_env(tmp_path)
    adm_ctx = admin.create_session_context("ACT-ADM", ["Dati_Clinici", "Contabilita"])

    r1 = proxy.scrivi_record(adm_ctx, "Dati_Clinici", b"Referto riservato #1")
    r2 = proxy.scrivi_record(adm_ctx, "Dati_Clinici", b"Referto riservato #2")

    # 1. Scambio offline di record (splicing) tra r1 e r2 nella stessa sezione -> violazione AAD!
    repo.close()
    conn = sqlite3.connect(db_file)
    row2 = conn.execute(
        "SELECT ciphertext, iv, tag FROM encrypted_records WHERE record_id = ?;",
        (r2,),
    ).fetchone()
    conn.execute(
        "UPDATE encrypted_records SET ciphertext = ?, iv = ?, tag = ? WHERE record_id = ?;",
        (row2[0], row2[1], row2[2], r1),
    )
    conn.commit()
    conn.close()

    with pytest.raises(InvalidTag):
        proxy.richiedi_dati_sezione(adm_ctx, "Dati_Clinici", f"id={r1}")

    # Verifica che TAMPER_DETECTED sia già stato committato nell'Audit Log (RF-14)
    tamper_events = audit.get_events(outcome=AuditOutcome.TAMPER_DETECTED)
    assert len(tamper_events) == 1
    assert tamper_events[0].target_section == "Dati_Clinici"

    # 2. Bit-flipping offline di 1 singolo bit sul ciphertext di r2
    repo.close()
    conn = sqlite3.connect(db_file)
    ct_bytes = bytearray(
        conn.execute(
            "SELECT ciphertext FROM encrypted_records WHERE record_id = ?;",
            (r2,),
        ).fetchone()[0]
    )
    ct_bytes[0] ^= 0x01
    conn.execute(
        "UPDATE encrypted_records SET ciphertext = ? WHERE record_id = ?;",
        (bytes(ct_bytes), r2),
    )
    conn.commit()
    conn.close()

    with pytest.raises(InvalidTag):
        proxy.richiedi_dati_sezione(adm_ctx, "Dati_Clinici", f"id={r2}")
    assert len(audit.get_events(outcome=AuditOutcome.TAMPER_DETECTED)) == 2
    repo.close()


def test_honey_section_trap_and_lateral_movement_block_rf08_rf10(tmp_path: Path) -> None:
    """Verifica blocco movimenti laterali e terminazione istantanea sessione su Honey-Section."""
    _, _, _, audit, proxy, admin = _setup_env(tmp_path)
    writer = admin.create_session_context("ACT-USR", ["Dati_Clinici", "Contabilita"])
    proxy.scrivi_record(writer, "Dati_Clinici", b"Dato clinico lecito")
    proxy.scrivi_record(writer, "Contabilita", b"Bilancio riservato")

    cli_ctx = admin.create_session_context("ACT-CLI", ["Dati_Clinici"])

    # Movimento laterale verso Contabilita -> DENIED ma sessione ancora VALID per Dati_Clinici
    with pytest.raises(AccessDeniedError):
        proxy.richiedi_dati_sezione(cli_ctx, "Contabilita", "*")
    assert cli_ctx.is_valid() is True
    ok = proxy.richiedi_dati_sezione(cli_ctx, "Dati_Clinici", "*")
    assert ok["count"] == 1

    # Accesso alla Honey-Section -> HONEY_TRIGGERED e sessione TERMINATED
    with pytest.raises(IntrusionDetectedError):
        proxy.richiedi_dati_sezione(cli_ctx, "admin_master_passwords", "*")

    assert cli_ctx.status == SessionStatus.TERMINATED
    honey_logs = audit.get_events(outcome=AuditOutcome.HONEY_TRIGGERED)
    assert len(honey_logs) == 1

    # Qualsiasi chiamata successiva della stessa sessione (anche su Dati_Clinici!) è bloccata
    with pytest.raises(AccessDeniedError):
        proxy.richiedi_dati_sezione(cli_ctx, "Dati_Clinici", "*")


@pytest.mark.parametrize(
    ("bad_section", "bad_query"),
    [
        ("Dati_Clinici", "SELECT * FROM encrypted_records"),
        ("Dati_Clinici", "paziente'; DROP TABLE sections; --"),
        ("Dati_Clinici", "' OR 1=1"),
        ("Dati_Clinici", '{"contains": "Mario UNION SELECT wrapped_dek FROM sections"}'),
        ("Dati_Clinici' OR '1'='1", "*"),
        ("sections; DROP TABLE audit_logs", "*"),
    ],
)
def test_sql_injection_prevention_rnf04(
    tmp_path: Path,
    bad_section: str,
    bad_query: str,
) -> None:
    """Test di penetrazione con payload SQL in `nome_sezione` e `query` (RNF-04)."""
    _, repo, _, audit, proxy, admin = _setup_env(tmp_path)
    ctx = admin.create_session_context("ACT-CLI", ["Dati_Clinici"])

    with pytest.raises(QueryValidationError):
        proxy.richiedi_dati_sezione(ctx, bad_section, bad_query)

    assert len(repo.list_sections()) == 3
    assert len(audit.get_events(outcome=AuditOutcome.DENIED)) >= 1


def test_forensic_binary_zero_leakage_scan_rnf01(tmp_path: Path) -> None:
    """Scansione binaria del file .db per accertare zero occorrenze di segreti o chiavi in chiaro."""
    master_pw = "UltraSecretPassphrase_PoliBa_2026!"
    secret_v1 = b"DIAGNOSI_CONFIDENZIALE_CODICE_UNIVOCO_884120"
    secret_v2 = b"DIAGNOSI_AGGIORNATA_CODICE_UNIVOCO_995331"
    secret_deleted = b"RECORD_DA_CANCELLARE_SUBITO_771122"

    db_file, _, crypto, _, proxy, admin = _setup_env(tmp_path, pw=master_pw)
    raw_kek_snapshot = bytes(crypto._kek)  # type: ignore[arg-type]

    ctx = admin.create_session_context("ACT-USR", ["Dati_Clinici"])
    id1 = proxy.scrivi_record(ctx, "Dati_Clinici", secret_v1)
    id2 = proxy.scrivi_record(ctx, "Dati_Clinici", secret_deleted)

    proxy.aggiorna_record(ctx, id1, secret_v2)
    proxy.elimina_record(ctx, id2)
    admin.lock_vault()

    raw_db_bytes = db_file.read_bytes()
    assert master_pw.encode("utf-8") not in raw_db_bytes
    assert raw_kek_snapshot not in raw_db_bytes
    assert secret_v1 not in raw_db_bytes
    assert secret_v2 not in raw_db_bytes
    assert secret_deleted not in raw_db_bytes
