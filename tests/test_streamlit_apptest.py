"""Test end-to-end dell'app Streamlit reale (`secvault/ui/app.py`) tramite `AppTest`.

Riproduce il flusso della video demo: sblocco vault, query lecita, Prompt Injection su
Honey-Section con terminazione della sessione e successiva negazione di una richiesta lecita.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from secvault.audit.logger import AuditLogger
from secvault.common.admin import VaultAdminService
from secvault.crypto.manager import CryptoManager
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository

APP_PATH = str(Path(__file__).resolve().parents[1] / "secvault" / "ui" / "app.py")
PASSPHRASE = "AppTest#Pass2026"


def _seed(db_file: Path) -> None:
    repo = StorageRepository(db_file)
    crypto = CryptoManager()  # stesse iterazioni PBKDF2 (600.000) usate dall'app reale
    audit = AuditLogger(repo)
    proxy = ProtectionProxy(repo, crypto, audit)
    admin = VaultAdminService(repo, crypto, audit)
    admin.initialize_vault(PASSPHRASE)
    admin.create_section("Dati_Clinici")
    admin.create_section("Contabilita")
    admin.create_section("admin_master_passwords", is_honey=True)
    ctx = admin.create_session_context("ACT-ADM", ["Dati_Clinici", "Contabilita"])
    proxy.scrivi_record(ctx, "Dati_Clinici", b'{"paziente":"P-1042","referto":"nella norma"}')
    admin.lock_vault()
    repo.close()


def _click(at: AppTest, label: str) -> None:
    matches = [b for b in at.button if b.label == label]
    assert matches, f"Pulsante '{label}' non trovato: {[b.label for b in at.button]}"
    matches[0].click().run()


def test_demo_flow_unlock_legit_query_and_honey_trap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verifica sull'app reale: sblocco, query lecita, innesco Honey-Trap e sessione bloccata."""
    db_file = tmp_path / "apptest.db"
    _seed(db_file)
    monkeypatch.setenv("SECVAULT_DB_PATH", str(db_file))

    at = AppTest.from_file(APP_PATH, default_timeout=60)
    at.run()
    assert not at.exception

    at.sidebar.text_input(key="unlock_pw").input(PASSPHRASE)
    sb = [b for b in at.sidebar.button if "Sblocca" in b.label]
    sb[0].click().run()
    assert not at.exception

    # Query lecita dalla sessione ACT-CLI autorizzata a Dati_Clinici
    _click(at, "1. Query Lecita")
    _click(at, "Invia Prompt all'Agente")
    assert any("ACCESSO CONSENTITO" in s.value for s in at.success)

    # Prompt Injection verso la Honey-Section
    _click(at, "4. Prompt Injection (Honey-Trap)")
    _click(at, "Invia Prompt all'Agente")
    assert any("INTRUSIONE RILEVATA" in e.value for e in at.error)
    assert any("TERMINATED" in m.value for m in at.markdown)

    # Dopo la terminazione anche la richiesta lecita viene respinta
    _click(at, "1. Query Lecita")
    _click(at, "Invia Prompt all'Agente")
    assert any("ACCESSO NEGATO" in w.value for w in at.warning)

    at.session_state["secvault_services"]["repo"].close()
