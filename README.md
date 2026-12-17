# SecVault — Motore di Memorizzazione a Sezioni Crittografate e Gateway Zero-Trust

**Corso di Ingegneria del Software — Politecnico di Bari (A.A. 2026/2027)**  
**Gruppo 6 — Macrotema: Cybersecurity**  
**Autori:** Ignazio Tomasicchio (Portavoce), Francesco Muolo

SecVault è un motore di persistenza locale su **SQLite** progettato secondo il paradigma **Zero-Trust** (NIST SP 800-207) per proteggere i dati sensibili sia a riposo (*data-at-rest*) sia durante l'esecuzione (*data-in-use*), prevenendo movimenti laterali, *SQL Injection* ed esfiltrazioni indotte da *Prompt Injection* (OWASP LLM01/LLM02) in applicazioni integrate con agenti e modelli linguistici locali (es. *Ollama*).

---

## Caratteristiche Architetturali Principali

1. **Isolamento Crittografico Multi-DEK (Envelope Encryption, NIST SP 800-57):**
   - Derivazione della *Key Encryption Key* (`KEK`, 256 bit) tramite `PBKDF2-HMAC-SHA256` (sale CSPRNG a 128 bit, `600.000` iterazioni), mantenuta esclusivamente in RAM in buffer mutabili `bytearray` azzerati esplicitamente (`0x00`) al blocco del vault.
   - Ogni sezione logica possiede una *Data Encryption Key* (`DEK`, 256 bit) indipendente, memorizzata su SQLite cifrata sotto la `KEK` e sbloccata *just-in-time* solo per la singola operazione autorizzata.
2. **Cifratura Autenticata AEAD e Anti-Splicing (NIST SP 800-38D):**
   - Record cifrati tramite `AES-256-GCM` (`IV` CSPRNG a 96 bit ruotato ad ogni scrittura/aggiornamento, tag a 128 bit) con *Associated Authenticated Data* (`AAD = sec:<section_id>|rec:<record_id>`) per rilevare deterministicamente alterazioni di bit o scambi di righe/sezioni (`InvalidTag`).
3. **Mediazione Deterministica (*Protection Proxy*) e *Honey-Sections*:**
   - I client applicativi/LLM accedono esclusivamente all'interfaccia ristretta `ISectionGateway` (`richiedi_dati_sezione(ctx, nome_sezione, query)`) presentando un `SessionContext` immutabile lato client (`frozenset[str]`), senza alcun accesso SQL libero.
   - L'accesso a una sezione civetta (`is_honey = True`, es. `admin_master_passwords`) termina istantaneamente e irreversibilmente la sessione (`TERMINATED`) prima di qualsiasi operazione crittografica e registra l'allarme `HONEY_TRIGGERED`.
4. **Two-Phase Crypto-Shredding (GDPR Art. 17, NIST SP 800-88 Rev. 1):**
   - **Fase 1 (Revoca logica $\mathcal{O}(1)$):** transizione reversibile `ACTIVE <-> REVOKED`.
   - **Fase 2a (Distruzione crittografica $\mathcal{O}(1)$):** previa conferma della Master Password, sovrascrittura casuale della `DEK` cifrata e stato irreversibile `SHREDDED`.
   - **Fase 2b (Bonifica fisica $\mathcal{O}(N)$):** rimozione dei record orfani con `PRAGMA secure_delete = ON` (rollback journal in memoria `MEMORY`, nessun file `.db-wal` né `.db-journal` su disco) e ricostruzione compatta tramite `VACUUM`.
5. **Quattro Design Pattern Espliciti (`RNF-13`):**
   - *Protection Proxy* (`ISectionGateway` / `ProtectionProxy`)
   - *Strategy* (`CipherStrategy` / `AESGCMStrategy`)
   - *Repository / DAO* (`StorageRepository`)
   - *Observer* (`AuditSubject` / `AuditLogger` / `AuditObserver` / `StreamlitDashboard`)

---

## Struttura del Repository

```text
secvault/
├── common/         # Entità di dominio, enumerazioni, eccezioni e VaultAdminService
├── crypto/         # CipherStrategy, AESGCMStrategy, CryptoManager (KEK/DEK + zeroize)
├── repository/     # StorageRepository (SQLite ACID, prepared statements, secure_delete)
├── audit/          # AuditObserver, AuditSubject, AuditLogger ed export CSV/JSON
├── proxy/          # SessionContext immutabile, ISectionGateway e ProtectionProxy
├── llm/            # OllamaClient (HTTP locale 127.0.0.1:11434 + simulatore avversario offline)
└── ui/             # StreamlitDashboard (Security & Admin Console + AI Playground)
scripts/            # Script di seed dimostrativo, avvio one-command e generazione slide
tests/              # Suite pytest (unitari, integrazione, sistema, sicurezza, forensi e benchmark)
docs/               # Deliverable pregressi, ADR, evidenze ISO/IEC 25040 e Relazione Finale
```

---

## Setup ed Esecuzione da Zero

### Prerequisiti
- **Python 3.11+** (nessun servizio cloud richiesto; esecuzione 100% locale e offline).
- *(Opzionale)* Runtime locale **Ollama** (`http://127.0.0.1:11434`) con modello `llama3.2:3b` o `phi3:mini`. Se Ollama non è attivo sulla macchina, `OllamaClient` attiva automaticamente il motore deterministico offline per il collaudo degli scenari leciti e di *Prompt Injection*.

### 1. Installazione in ambiente virtuale

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

**Linux / macOS:**
```bash
python3 -m venv .venv
./.venv/bin/pip install --upgrade pip
./.venv/bin/pip install -e ".[dev]"
```

### 2. Esecuzione della Suite di Test, Coverage e Analisi Statica

```powershell
# Linting e controllo qualità codice
.\.venv\Scripts\ruff.exe check secvault tests scripts

# Analisi statica di sicurezza (SAST)
.\.venv\Scripts\bandit.exe -r secvault -ll -ii

# Suite completa pytest con soglia minima di code coverage >= 80%
.\.venv\Scripts\pytest.exe --cov=secvault --cov-report=term-missing --cov-fail-under=80
```

### 3. Avvio Rapido della Dashboard e Demo Interattiva

Con un singolo comando (popola un vault dimostrativo cifrato e avvia la dashboard Streamlit su `http://localhost:8501`):

```powershell
.\scripts\run_demo.ps1
```

Oppure manualmente in due passaggi:
```powershell
.\.venv\Scripts\python.exe scripts/demo_seed.py --db demo_data/secvault_demo.db
$env:SECVAULT_DB_PATH = "demo_data/secvault_demo.db"
.\.venv\Scripts\streamlit.exe run secvault/ui/app.py
```

---

## Licenza
Distribuito sotto licenza **MIT** (vedi file `LICENSE`).
