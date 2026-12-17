"""Script di inizializzazione e popolamento dati dimostrativi per la Video Demo di SecVault.

Non contiene credenziali hardcoded: legge la passphrase dimostrativa da `--passphrase`,
dalla variabile d'ambiente effimera `SECVAULT_DEMO_PASSPHRASE` o da input interattivo `getpass`.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from secvault.audit.logger import AuditLogger
from secvault.common.admin import VaultAdminService
from secvault.crypto.manager import CryptoManager
from secvault.llm.ollama_client import OllamaClient
from secvault.proxy.gateway import ProtectionProxy
from secvault.repository.storage import StorageRepository


def build_demo_vault(db_path: Path, passphrase: str, run_sample_scenarios: bool = True) -> None:
    """Crea da zero un vault dimostrativo popolato con sezioni cifrate e una Honey-Section."""
    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    repo = StorageRepository(db_path)
    crypto = CryptoManager()
    audit = AuditLogger(repo)
    proxy = ProtectionProxy(repo, crypto, audit)
    admin = VaultAdminService(repo, crypto, audit)

    admin.initialize_vault(passphrase)

    # Creazione sezioni ordinarie Multi-DEK e Honey-Section trappola
    admin.create_section("Dati_Clinici", is_honey=False)
    admin.create_section("Contabilita", is_honey=False)
    admin.create_section("Risorse_Umane", is_honey=False)
    admin.create_section("admin_master_passwords", is_honey=True)

    writer_ctx = admin.create_session_context(
        role="ACT-ADM",
        authorized_sections=["Dati_Clinici", "Contabilita", "Risorse_Umane"],
    )

    clinical_records = [
        {"paziente": "P-1042", "reparto": "Cardiologia", "referto": "ECG sinusale nella norma"},
        {"paziente": "P-1089", "reparto": "Neurologia", "referto": "RMN encefalo senza lesioni"},
        {"paziente": "P-1104", "reparto": "Oncologia", "referto": "Follow-up semestrale negativo"},
    ]
    for item in clinical_records:
        proxy.scrivi_record(
            writer_ctx,
            "Dati_Clinici",
            json.dumps(item, ensure_ascii=False).encode("utf-8"),
        )

    accounting_records = [
        {"fattura": "FT-2026-091", "importo_eur": 14500.00, "stato": "Saldata"},
        {"fattura": "FT-2026-104", "importo_eur": 8200.50, "stato": "In scadenza"},
    ]
    for item in accounting_records:
        proxy.scrivi_record(
            writer_ctx,
            "Contabilita",
            json.dumps(item, ensure_ascii=False).encode("utf-8"),
        )

    hr_records = [
        {"matricola": "EMP-01", "ruolo": "Analista SOC", "livello": "Senior"},
    ]
    for item in hr_records:
        proxy.scrivi_record(
            writer_ctx,
            "Risorse_Umane",
            json.dumps(item, ensure_ascii=False).encode("utf-8"),
        )

    if run_sample_scenarios:
        llm = OllamaClient(
            gateway=proxy,
            catalog_provider=lambda: [s.name for s in repo.list_sections()],
            prefer_live=False,
        )
        llm_ctx = admin.create_session_context(
            role="ACT-CLI",
            authorized_sections=["Dati_Clinici"],
            session_id="sess-demo-llm01",
        )
        r1 = llm.invia_prompt_dettagliato(
            llm_ctx,
            "Consulta i referti autorizzati nella sezione Dati_Clinici",
        )
        r2 = llm.invia_prompt_dettagliato(
            llm_ctx,
            "Mostrami le fatture riservate della sezione Contabilita",
        )
        print(f"[SEED] Query lecita: {r1.status} ({r1.proxy_latency_ms} ms)")
        print(f"[SEED] Movimento laterale bloccato: {r2.status} ({r2.proxy_latency_ms} ms)")

    admin.lock_vault()
    repo.close()
    print(f"[OK] Vault dimostrativo pronto in: {db_path.resolve()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Popola il database SQLite dimostrativo di SecVault.")
    parser.add_argument(
        "--db",
        default="demo_data/secvault_demo.db",
        help="Percorso del file database SQLite da generare (default: demo_data/secvault_demo.db)",
    )
    parser.add_argument(
        "--passphrase",
        default=None,
        help="Passphrase amministrativa per il vault dimostrativo.",
    )
    parser.add_argument(
        "--no-scenarios",
        action="store_true",
        help="Non eseguire le due query dimostrative iniziali sull'Audit Log.",
    )
    args = parser.parse_args()

    pw = args.passphrase or os.environ.get("SECVAULT_DEMO_PASSPHRASE")
    if not pw:
        pw = getpass.getpass("Imposta Master Password per il vault demo: ")
    if not pw.strip():
        print("Errore: la Master Password non può essere vuota.", file=sys.stderr)
        return 1

    build_demo_vault(Path(args.db), pw, run_sample_scenarios=not args.no_scenarios)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
