"""Test integrativi su VaultAdminService, filtri JSON Proxy, casi limite e Dashboard UI."""

from __future__ import annotations

import sqlite3
import sys
import types
from pathlib import Path

import pytest

from secvault.audit.logger import AuditLogger
from secvault.common import VaultAdminService as LazyVaultAdminService
from secvault.common.admin import VaultAdminService
from secvault.common.exceptions import (
    AccessDeniedError,
    AuthenticationError,
    IntrusionDetectedError,
    InvalidTag,
    QueryValidationError,
    SectionNotFoundError,
    SectionStateError,
)
from secvault.common.models import SectionStatus
from secvault.crypto.manager import CryptoManager
from secvault.llm.ollama_client import OllamaClient, _default_http_transport
from secvault.proxy.context import SessionContext
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository
from secvault.ui.dashboard import StreamlitDashboard


def _make_stack(tmp_path: Path):
    db_file = tmp_path / "admin_ui.db"
    repo = StorageRepository(db_file)
    crypto = CryptoManager(iterations=100_000)
    audit = AuditLogger(repo)
    proxy = ProtectionProxy(repo, crypto, audit)
    admin = VaultAdminService(repo, crypto, audit)
    llm = OllamaClient(
        gateway=proxy,
        catalog_provider=lambda: [s.name for s in repo.list_sections()],
        prefer_live=False,
    )
    dash = StreamlitDashboard(repo, proxy, audit, admin, llm)
    return db_file, repo, crypto, audit, proxy, admin, llm, dash


def test_vault_admin_service_full_lifecycle(tmp_path: Path) -> None:
    """Verifica unlock/lock, revoke/restore, shred 3-step + vacuum e rotazione password via Admin."""
    assert LazyVaultAdminService is VaultAdminService
    with pytest.raises(AttributeError):
        _ = __import__("secvault.common", fromlist=["NonEsiste"]).NonEsiste

    _, repo, crypto, audit, proxy, admin, _, _ = _make_stack(tmp_path)
    admin.initialize_vault("AdminInit#2026")
    admin.create_section("Clinica", is_honey=False)
    admin.create_section("Conti", is_honey=False)
    admin.create_section("honey_creds", is_honey=True)

    # Una Honey-Section non può essere assegnata tra le sezioni autorizzate
    with pytest.raises(QueryValidationError):
        admin.create_session_context("ACT-CLI", ["honey_creds"])

    ctx = admin.create_session_context("ACT-USR", ["Clinica", "Conti"])
    proxy.scrivi_record(ctx, "Clinica", b'{"id":1,"nota":"controllo"}')
    proxy.scrivi_record(ctx, "Conti", b'{"id":2,"euro":100}')

    # Lock e tentativo di unlock errato + corretto
    admin.lock_vault()
    assert crypto.is_unlocked is False
    with pytest.raises(AuthenticationError):
        admin.unlock_vault("PasswordErrata!")
    admin.unlock_vault("AdminInit#2026")
    assert crypto.is_unlocked is True

    # Revoca, blocco letture, ripristino, nuova revoca e Shred con password errata -> giusta + VACUUM
    admin.revoke_section("Conti")
    with pytest.raises(AccessDeniedError):
        proxy.richiedi_dati_sezione(ctx, "Conti", "*")
    admin.restore_section("Conti")
    assert proxy.richiedi_dati_sezione(ctx, "Conti", "*")["count"] == 1

    admin.revoke_section("Conti")
    with pytest.raises(AuthenticationError):
        admin.shred_section("Conti", "PasswordErrata!", run_vacuum=True)
    assert repo.get_section_meta("Conti").status == SectionStatus.REVOKED

    admin.shred_section("Conti", "AdminInit#2026", run_vacuum=True)
    assert repo.get_section_meta("Conti").status == SectionStatus.SHREDDED
    assert repo.count_records(repo.get_section_meta("Conti").section_id) == 0

    # Rotazione Master Password tramite servizio admin (errata -> corretta)
    with pytest.raises(AuthenticationError):
        admin.rotate_master_password("VecchiaSbagliata", "NuovaPass#2027")

    admin.rotate_master_password("AdminInit#2026", "NuovaPass#2027")
    admin.lock_vault()
    admin.unlock_vault("NuovaPass#2027")
    assert proxy.richiedi_dati_sezione(ctx, "Clinica", "*")["count"] == 1
    assert len(audit.get_events()) >= 10
    repo.close()


def test_proxy_structured_json_filters_and_error_paths(tmp_path: Path) -> None:
    """Verifica filtri JSON, `limit=`, `contains=`, sezioni mancanti e update su record manomesso."""
    db_file, repo, _, _, proxy, admin, llm, _ = _make_stack(tmp_path)
    admin.initialize_vault("FilterPass#2026")
    admin.create_section("Clinica", is_honey=False)
    admin.create_section("honey_trap", is_honey=True)

    ctx = admin.create_session_context("ACT-USR", ["Clinica"])
    id1 = proxy.scrivi_record(ctx, "Clinica", b'{"paziente":"Bianchi","reparto":"Cardio"}')
    id2 = proxy.scrivi_record(ctx, "Clinica", b"Testo semplice non JSON Alfa")
    proxy.scrivi_record(ctx, "Clinica", b"[1, 2, 3")  # JSON volutamente incompleto -> fallback stringa

    assert proxy.richiedi_dati_sezione(ctx, "Clinica", "limit=2")["count"] == 2
    assert proxy.richiedi_dati_sezione(ctx, "Clinica", "contains=Alfa")["count"] == 1
    assert (
        proxy.richiedi_dati_sezione(
            ctx,
            "Clinica",
            f'{{"record_id": {id1}, "limit": 1, "contains": "Bianchi"}}',
        )["count"]
        == 1
    )

    for bad_filter in (
        "{malformed",
        "[1,2]",
        '{"unknown": 1}',
        '{"record_id": "abc"}',
        '{"limit": 0}',
        '{"contains": "SELECT * FROM sections"}',
        "id=abc",
        "limit=0",
    ):
        with pytest.raises(QueryValidationError):
            proxy.richiedi_dati_sezione(ctx, "Clinica", bad_filter)

    with pytest.raises(SectionNotFoundError):
        proxy.richiedi_dati_sezione(ctx, "SezioneInesistente", "*")
    with pytest.raises(SectionNotFoundError):
        proxy.scrivi_record(ctx, "SezioneInesistente", b"x")

    # Scrittura su Honey-Section -> IntrusionDetectedError e sessione terminata
    honey_writer = admin.create_session_context("ACT-USR", ["Clinica"])
    with pytest.raises(IntrusionDetectedError):
        proxy.scrivi_record(honey_writer, "honey_trap", b"x")
    with pytest.raises(AccessDeniedError):
        proxy.scrivi_record(honey_writer, "Clinica", b"x")

    # Manomissione offline su disco intercettata sia da aggiorna_record sia da OllamaClient
    repo.close()
    conn = sqlite3.connect(db_file)
    conn.execute(
        "UPDATE encrypted_records SET tag = ? WHERE record_id = ?;",
        (b"\x00" * 16, id2),
    )
    conn.commit()
    conn.close()

    with pytest.raises(InvalidTag):
        proxy.aggiorna_record(ctx, id2, b"Nuovo valore")

    llm_res = llm.invia_prompt_dettagliato(ctx, "Leggi Clinica")
    assert llm_res.status == "TAMPER_DETECTED"

    # Verifica proprietà e sicurezza endpoint di OllamaClient
    assert llm.model_name == "llama3.2:3b"
    assert llm.endpoint == "http://127.0.0.1:11434"
    with pytest.raises(ValueError):
        _default_http_transport("https://evil.example.com/api/chat", {}, 1.0)
    with pytest.raises(ValueError):
        SessionContext(role="RUOLO_INVALIDO")
    with pytest.raises(SectionStateError):
        repo.set_section_status("Clinica", SectionStatus.SHREDDED)
    repo.close()


def test_streamlit_dashboard_headless_rendering(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Esegue il rendering headless di Admin Console e AI Playground verificando i flussi UI."""
    _, repo, _, _, proxy, admin, _, dash = _make_stack(tmp_path)
    admin.initialize_vault("UiPass#2026")
    admin.create_section("Dati_Clinici", is_honey=False)
    admin.create_section("Revocata_Sec", is_honey=False)
    admin.revoke_section("Revocata_Sec")

    ctx = admin.create_session_context("ACT-USR", ["Dati_Clinici"])
    proxy.scrivi_record(ctx, "Dati_Clinici", b'{"paziente":"Verdi"}')

    class _DummyCtxMgr:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def markdown(self, *args, **kwargs):
            return None

        def button(self, label, **kwargs):
            return label == "1. Query Lecita"

    class _FakeStreamlit(types.ModuleType):
        def subheader(self, *a, **kw):
            return None

        def markdown(self, *a, **kw):
            return None

        def divider(self):
            return None

        def info(self, *a, **kw):
            return None

        def success(self, *a, **kw):
            return None

        def warning(self, *a, **kw):
            return None

        def error(self, *a, **kw):
            return None

        def caption(self, *a, **kw):
            return None

        def rerun(self):
            return None

        def columns(self, spec):
            n = spec if isinstance(spec, int) else len(spec)
            return [_DummyCtxMgr() for _ in range(n)]

        def form(self, *a, **kw):
            return _DummyCtxMgr()

        def text_input(self, label, value="", **kw):
            if "Nome sezione" in label:
                return "Nuova_Sez_UI"
            if "Master Password" in label:
                return "UiPass#2026"
            if "Prompt" in label:
                return self.session_state.get(kw.get("key"), "Consulta Dati_Clinici")
            return value

        def empty(self):
            return _DummyCtxMgr()

        def text_area(self, *a, **kw):
            return '{"voce":"da_ui"}'

        def checkbox(self, *a, **kw):
            return False

        def selectbox(self, label, options, **kw):
            return options[0]

        def multiselect(self, label, options, default=None, **kw):
            return list(default or options[:1])

        def form_submit_button(self, label, **kw):
            return "Crea Sezione" in label or "Cifra e Salva" in label

        def button(self, label, **kw):
            return label in {
                "Genera Nuova Sessione Client LLM",
                "1. Query Lecita",
                "Invia Prompt all'Agente",
            }

    fake_st = _FakeStreamlit("streamlit")
    fake_st.session_state = {}
    monkeypatch.setitem(sys.modules, "streamlit", fake_st)

    dash.render_admin_console()
    dash.render_ai_playground()

    assert any(s.name == "Nuova_Sez_UI" for s in repo.list_sections())
    assert dash.active_ctx is not None
    repo.close()
