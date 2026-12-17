"""Entry-point dell'applicazione web locale Streamlit di SecVault (RF-17)."""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from secvault.audit.logger import AuditLogger
from secvault.common.admin import VaultAdminService
from secvault.crypto.manager import CryptoManager
from secvault.llm.ollama_client import OllamaClient
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository
from secvault.ui.dashboard import StreamlitDashboard


def _bootstrap_services(db_path: Path) -> dict[str, object]:
    repo = StorageRepository(db_path)
    crypto = CryptoManager()
    audit = AuditLogger(repo)
    proxy = ProtectionProxy(repo, crypto, audit)
    admin = VaultAdminService(repo, crypto, audit)
    llm = OllamaClient(
        gateway=proxy,
        catalog_provider=lambda: [s.name for s in repo.list_sections()],
    )
    dashboard = StreamlitDashboard(repo, proxy, audit, admin, llm)
    return {
        "repo": repo,
        "crypto": crypto,
        "audit": audit,
        "proxy": proxy,
        "admin": admin,
        "llm": llm,
        "dashboard": dashboard,
    }


def main() -> None:
    """Avvia l'interfaccia Streamlit locale con Security Console e AI Playground."""
    st.set_page_config(
        page_title="SecVault — Zero-Trust Encrypted Gateway",
        page_icon="🛡️",
        layout="wide",
    )

    default_db = Path(os.environ.get("SECVAULT_DB_PATH", "demo_data/secvault_demo.db"))
    default_db.parent.mkdir(parents=True, exist_ok=True)

    if "secvault_services" not in st.session_state:
        st.session_state["secvault_services"] = _bootstrap_services(default_db)

    svc = st.session_state["secvault_services"]
    repo: StorageRepository = svc["repo"]
    crypto: CryptoManager = svc["crypto"]
    admin: VaultAdminService = svc["admin"]
    dashboard: StreamlitDashboard = svc["dashboard"]

    st.title("🛡️ SecVault — Zero-Trust Multi-DEK Storage & Security Gateway")
    st.caption(
        f"Database SQLite: `{repo.db_path}` | Envelope Encryption AES-256-GCM | "
        f"Stato Vault: `{'UNLOCKED' if crypto.is_unlocked else 'LOCKED'}`"
    )

    with st.sidebar:
        st.header("Gestione Master Key (KEK)")
        if not repo.is_initialized():
            st.warning("Vault non ancora inizializzato.")
            init_pw = st.text_input("Imposta Master Password", type="password", key="init_pw")
            if st.button("Inizializza Vault") and init_pw:
                admin.initialize_vault(init_pw)
                st.success("Vault inizializzato e KEK derivata in RAM.")
                st.rerun()
        elif not crypto.is_unlocked:
            unlock_pw = st.text_input("Master Password", type="password", key="unlock_pw")
            if st.button("Sblocca Vault in RAM") and unlock_pw:
                try:
                    admin.unlock_vault(unlock_pw)
                    st.success("KEK sbloccata in RAM.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.success("KEK attiva in memoria volatile (bytearray).")
            if st.button("🔒 Blocca Vault (Zeroize KEK)"):
                admin.lock_vault()
                st.rerun()

            with st.expander("Rotazione Master Password (RF-19)"):
                old_p = st.text_input("Password corrente", type="password", key="rot_old")
                new_p = st.text_input("Nuova password", type="password", key="rot_new")
                if st.button("Ruota KEK in O(M)") and old_p and new_p:
                    try:
                        admin.rotate_master_password(old_p, new_p)
                        st.success("KEK ruotata e DEK ricifrate atomicamente.")
                    except Exception as exc:
                        st.error(str(exc))

    if not repo.is_initialized() or not crypto.is_unlocked:
        st.info("Inizializza o sblocca il vault dalla barra laterale per accedere alle viste.")
        return

    tab_admin, tab_ai = st.tabs(["1. Security & Admin Console", "2. AI Playground (Ollama / Test)"])
    with tab_admin:
        dashboard.render_admin_console()
    with tab_ai:
        dashboard.render_ai_playground()


if __name__ == "__main__":
    main()
