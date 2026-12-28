# Contesto di Progetto — SecVault (Fase 1: Audit e Piano Operativo)

**Data Audit:** 17 Dicembre 2026  
**Corso:** Ingegneria del Software — Politecnico di Bari (Prof.ssa Marina Mongiello, A.A. 2026/2027)  
**Gruppo / Portavoce / Piattaforma:** `6` | `Tomasicchio` | `SecVault`  
**Componenti:** Ignazio Tomasicchio (Portavoce), Francesco Muolo  
**Macrotema:** `Cybersecurity`

---

## 1. Inventario degli Artefatti Esistenti

L'ispezione completa della directory di progetto `C:\Users\Msi\.gemini\antigravity\scratch\secvault-ai` (e della cartella ausiliaria di bozze `..\secvault_docs`) ha rilevato esclusivamente documentazione LaTeX/PDF all'interno di `docs/`:

### 1.1 Deliverable Ufficiali Consolidati (Baseline Vincolante)
1. **Stato dell'Arte e Analisi della Concorrenza** (`08/11/2026`):
   - `docs/6_Stato-darte_Tomasicchio_SecVault.tex` (`26.872 B`) e `.pdf` (`331.018 B`).
   - *Contenuto chiave:* fondamenti NIST (SP 800-57 Envelope Encryption, SP 800-38D AES-256-GCM con AAD, SP 800-207 Zero-Trust, SP 800-88 Crypto-Shredding), GDPR Art. 17, Deception Technology (*Honey-Sections*), confronto competitivo con SQLCipher, ChromaDB/Milvus, NeMo Guardrails/Llama Guard, Skyflow Vault e LangChain SQL Agent, definizione dei 4 design pattern (*Protection Proxy*, *Repository/DAO*, *Strategy*, *Observer*).
2. **Specifica dei Requisiti Software — SRS** (`12/11/2026`, consegna `18/11/2026`):
   - `docs/6_Requisiti-Sistema_Tomasicchio_SecVault.tex` (`42.650 B`) e `.pdf` (`440.048 B`).
   - *Contenuto chiave:* 3 attori (`ACT-ADM`, `ACT-USR`, `ACT-CLI`), Threat Model (*Trusted Computing Base* vs *Untrusted Boundary*), **21 Requisiti Funzionali** (`RF-01`–`RF-19` implementabili: 13 *Must*, 4 *Should*, 2 *Could*; `RF-20`–`RF-21` esclusi *Won't*) e **14 Requisiti Non Funzionali** (`RNF-01`–`RNF-14`: 11 *Must*, 3 *Should*) classificati su ISO/IEC 25010, più Matrice di Tracciabilità Architetturale (RTM) sui 6 componenti software.
3. **Pianificazione e Analisi dei Costi** (`25/11/2026`, consegna `29/11/2026`):
   - `docs/6_Analisi-Costi-Gantt_Tomasicchio_SecVault.tex` (`42.942 B`) e `.pdf` (`373.217 B`).
   - *Contenuto chiave:* WBS su 13 settimane (`282 h` base, `324 h` con contingenza 15%), matrice RACI/responsabilità tra IT e FM, diagramma di Gantt con 6 milestone (`M1`–`M6`), stima dimensionale **108 UFP** (`~2.700 SLOC` vs verifica bottom-up `2.550 SLOC` su 7 package Python: `crypto/`, `repository/`, `proxy/`, `audit/`, `llm/`, `ui/`, `common/`), stima COCOMO II Early Design (`9,9 PM`), SWOT e registro rischi (`R1`–`R6`).
4. **Modellazione UML del Sistema** (`10/12/2026`, consegna `13/12/2026`):
   - `docs/6_Diagrammi-UML_Tomasicchio_SecVault.tex` (`60.464 B`) e `.pdf` (`151.473 B`).
   - *Contenuto chiave:* Diagramma dei Casi d'Uso (`UC1`–`UC13` con schede Cockburn per `UC6` e `UC8`), Diagramma delle Classi (11 classi/interfacce + 3 enumerazioni con firme tipizzate Python 3.11), Diagramma di Sequenza end-to-end di `UC6` (`richiedi_dati_sezione` con frammenti `alt` e `loop`) e tabella di coerenza incrociata.

### 1.2 Bozze Preliminari Non Ufficiali (Storico Interno)
- `docs/stato_dell_arte_v1_esteso.tex` / `SecVault_AI_Stato_dell_Arte_V1_Esteso.pdf` (`07–08/11/2026`)
- `docs/stato_dell_arte_v2_triennale.tex` / `stato_dell_arte_analisi_concorrenza.tex` / `SecVault_AI_Stato_dell_Arte_V2_Triennale.pdf` (`07/11/2026`)
- `..\secvault_docs\SecVault_SRS_v2.tex` (`12/11/2026`)
- *Nota di audit:* Queste bozze usavano la denominazione preliminare `SecVault-AI` e non vanno incluse nel pacchetto finale di consegna per evitare duplicazioni; la baseline ufficiale di tutti i deliverable consegnati è **`SecVault`** (A.A. 2026/2027).

---

## 2. Stato Reale del Repository Git, Codice e Ambiente Host

### 2.1 Stato Git
- **Repository locale:** inizializzato su branch base `main` collegato al remote `origin` (`https://github.com/secvault-pro/secvault.git`, visibilità `Private` su richiesta del gruppo; da rendere accessibile ai docenti o pubblica alla consegna).
- **Configurazione Git globale rilevata sull'host:** `user.name = Francesco Muolo`, `user.email = fr.muolo@gmail.com`.
- **GitHub CLI (`gh`):** non installato sull'host (come da protocollo, si utilizzano branch tematici `feat/...`, `test/...`, `docs/...` con commit atomici e merge `--no-ff` su `main` esclusivamente a test verdi).

### 2.2 Stato del Codice Sorgente
- **Implementazione attuale:** **0%** (nessun file `.py`, `pyproject.toml`, `requirements.txt` o test `pytest` presente nel workspace).
- Tutto il codice applicativo e la suite di validazione devono essere realizzati da zero in piena conformità alla SRS e ai diagrammi UML della milestone `M4`.

### 2.3 Ambiente di Esecuzione e Build Verificato sull'Host
- **OS:** Windows (PowerShell 5.1)
- **Python:** `Python 3.14.8` (`C:\Users\Msi\AppData\Local\Python\bin\python.exe`), compatibile con il vincolo `Python 3.11+` (`RNF-12`).
- **Pacchetti Python già presenti:** `cryptography 50.0.2`, `pillow 13.0.0`, `pypdf 6.21.2`, `openpyxl 3.1.5`, `pip 26.2.1`.
- **Pacchetti Python da installare in ambiente virtuale dedicato (`.venv`):** `pytest`, `pytest-cov`, `ruff` (o `flake8`/`bandit`/`mypy` per analisi statica ISO/IEC 25040), `streamlit`, `python-pptx`.
- **Compilatore LaTeX:** `Tectonic 0.17.0` disponibile e funzionante per compilazione PDF riproducibile.
- **Runtime esterno Ollama:** binario `ollama` **non installato** sull'host corrente. Come previsto dal rischio `R3` del documento di Gantt e formalizzato in `ADR-0002`, `OllamaClient` implementerà sia il client HTTP nativo verso l'API locale di Ollama (`http://127.0.0.1:11434/api/chat` con *tool calling* su `richiedi_dati_sezione`), sia un motore simulatore avversario deterministico offline per l'esecuzione autonoma dei test `pytest`, della pipeline CI e della demo su host privi di daemon Ollama attivo.

---

## 3. Analisi di Coerenza (SRS ↔ Gantt ↔ UML) e Riconciliazioni Architetturali

Non emergono incoerenze gravi tra i quattro documenti ufficiali; si registrano quattro punti di attenzione da rispettare rigorosamente durante l'implementazione:

1. **Allineamento Package e Classi (Gantt Tab. 6 ↔ UML Fig. 2):**
   - Struttura package Python: `secvault/` suddiviso in `crypto/`, `repository/`, `proxy/`, `audit/`, `llm/`, `ui/`, `common/`.
   - Tutte le 11 classi/interfacce (`ISectionGateway`, `ProtectionProxy`, `SessionContext`, `CryptoManager`, `CipherStrategy`, `AESGCMStrategy`, `StorageRepository`, `AuditSubject`, `AuditLogger`, `AuditObserver`, `StreamlitDashboard`, `OllamaClient`) e le 3 enumerazioni (`SectionStatus`, `SessionStatus`, `AuditOutcome`) devono esporre esattamente i nomi e le firme della Figura 2 del documento UML.
2. **Operazioni Amministrative vs Piano Dati:**
   - Nel diagramma UML delle classi, `OllamaClient` dipende esclusivamente da `ISectionGateway` (sola lettura: `richiedi_dati_sezione`), mentre `ProtectionProxy` espone anche `scrivi_record`, `aggiorna_record`, `elimina_record` (`RF-05`, `RF-06`) per le sessioni autenticate di `Operatore`/`Amministratore`.
   - Le operazioni amministrative sul ciclo di vita del vault e delle sezioni (`RF-01`–`RF-03`, `RF-11`–`RF-13`, `RF-18`–`RF-19`) saranno coordinate da un servizio applicativo/facade nel package `common/` (o metodi amministrativi dedicati invocati dalla `Security & Admin Console` di `StreamlitDashboard`) che opera su `CryptoManager`, `StorageRepository` e `AuditLogger` usando un `SessionContext` amministrativo (`role="ACT-ADM"`), garantendo che ogni mutazione sia tracciata nell'Audit Log (`RF-14`) senza violare alcuna firma UML.
3. **Filtro Strutturato `query: str` senza SQL (`RF-08`, `RNF-04`):**
   - La firma vincolante `richiedi_dati_sezione(ctx: SessionContext, nome_sezione: str, query: str) -> dict` riceve `query` come stringa. `_valida_query(query)` accetterà unicamente espressioni di filtro strutturate sicure (es. JSON/chiave-valore o ricerca testuale su metadati/chiavi logiche decifrate in memoria, rifiutando deterministicamente pattern o token SQL sospetti quando usati come parametri di filtro) mentre `StorageRepository` userà *esclusivamente* query SQLite parametrizzate statiche (`?`) senza alcuna interpolazione di stringhe.
4. **Estensione Normativa per la Relazione Finale (Fase 3):**
   - La SRS attuale mappa i RNF su **ISO/IEC 25010:2023** e MoSCoW. Nella Relazione Finale (Capitolo 4) e nella documentazione di Fase 3 integreremo, senza alterare gli ID `RF-01`–`RF-21` e `RNF-01`–`RNF-14`, la doppia classificazione **FURPS+**, la distinzione esplicita *Security* vs *Safety*, la mappatura su **ISO/IEC 25019:2023** (*Quality-in-Use*) e **ISO/IEC 25059:2023** (qualità dei sistemi con componente AI/LLM nel banco di collaudo avversario), gli **scenari SEI in 6 parti**, l'**Utility Tree ATAM** e l'allineamento delle viste **4+1 / C4** con gli UML e gli ADR (`docs/adr/`).

---

## 4. Gap da Colmare e Piano Operativo (Fasi 2 → 4)

### Fase 1 (Completata / Gate Verifica Dati)
- [x] Audit completo del workspace, configurazione Git e verifica dei 4 deliverable pregressi.
- [x] Creazione di `docs/contesto_progetto.md` e ADR iniziali (`docs/adr/0001-...`, `docs/adr/0002-...`).
- [x] Ricezione e configurazione del repository remoto `https://github.com/secvault-pro/secvault` su branch base `main`, `.gitignore`, `LICENSE`, `README.md` e commit atomico iniziale.

### Fase 2 — Implementazione Incrementale, CI e Validazione ISO/IEC 25040:2024
1. **Branch `feat/crypto-and-storage` (Incremento 1):**
   - `secvault/common/`: eccezioni tipizzate (`VaultLockedError`, `AuthenticationError`, `AccessDeniedError`, `IntrusionDetectedError`, `QueryValidationError`), modelli di dominio (`SectionMetadata`, `EncryptedRecord`, `AuditEvent`) ed enumerazioni (`SectionStatus`, `SessionStatus`, `AuditOutcome`).
   - `secvault/crypto/`: `CipherStrategy`, `AESGCMStrategy` (AES-256-GCM, IV 96 bit CSPRNG, tag 128 bit, AAD `sec:<id>|rec:<id>`), `CryptoManager` (`PBKDF2-HMAC-SHA256` 600.000 iterazioni, salt 16 B, KEK/DEK in `bytearray` mutabili con `zeroize()`, `rotate_kek()` in $\mathcal{O}(M)$).
   - `secvault/repository/`: `StorageRepository` su `sqlite3` con transazioni ACID, `PRAGMA secure_delete = ON`, journaling standard (`DELETE`, no `.db-wal`), prepared statements, CRUD sezioni/record, Crypto-Shredding Fase 1/2a/2b (`VACUUM`) e tabella `audit_logs`.
2. **Branch `feat/proxy-and-audit` (Incremento 2):**
   - `secvault/audit/`: `AuditObserver`, `AuditSubject`, `AuditLogger` (persistenza prioritaria pre-eccezione, notifica sincrona observer, export CSV/JSON).
   - `secvault/proxy/`: `SessionContext` (proprietà `readOnly`, `frozenset[str]`, `terminate()` irreversibile), `ISectionGateway`, `ProtectionProxy` (`richiedi_dati_sezione`, CRUD cifrato con rotazione IV obbligatoria, precedenza controllo `is_honey` sui permessi, `try...finally` con `zeroize(dek)`).
3. **Branch `feat/llm-and-dashboard` (Incremento 3):**
   - `secvault/llm/`: `OllamaClient` con tool-calling `richiedi_dati_sezione` su API locale Ollama (`127.0.0.1:11434`) + adattatore simulato deterministico offline per scenari leciti e attacchi *Prompt Injection* (OWASP LLM01/LLM02).
   - `secvault/ui/` + script seed/demo: `StreamlitDashboard` (`AuditObserver`) con *Security & Admin Console* (1-click Revoke, 3-step Shred, indicatori cromatici verde/arancione/rosso) e *AI Playground*.
   - `.github/workflows/ci.yml`: pipeline GitHub Actions con linting, test e soglia `--cov-fail-under=80`.
4. **Branch `test/iso25040-validation`:**
   - Suite `pytest` completa (unitari, integrazione, sistema, sicurezza/bit-flipping/splicing/honey-trap/forense zero-leakage su binario `.db`, benchmark `< 50 ms` su 1.000 record e $\mathcal{O}(1) \le 10\,\text{ms}$ su revoca/shred, footprint RAM `tracemalloc`/`psutil`).
   - Analisi statica (`ruff` + `bandit` security linter) ed esportazione di tutti i log ed evidenze reali in `docs/validazione/`.

### Fase 3 — Documentazione Tecnica e 5 Deliverable Obbligatori
- Branch `docs/final-deliverables`:
  1. **Relazione Finale PDF** (LaTeX compilato senza errori/tagli, esattamente gli 8 capitoli richiesti, FURPS+, ISO/IEC 25010/25019/25059/25040, scenari SEI 6 parti, Utility Tree ATAM, viste 4+1 e C4 allineate a UML e ADR, metriche reali da `docs/validazione/`, URL repository Git).
  2. **Presentazione PowerPoint (`.pptx`)** (11 slide generate con `python-pptx`, design coerente `navy`/`accent`, minutaggio totale 10:00 esatti e speaker notes dettagliate per slide).
  3. **Kit Video Demo** (script di seed automatico `scripts/demo_seed.py`, comando singolo di avvio `scripts/run_demo.ps1`, verifica automatica pre-registrazione e scaletta cronometrata di 2:30 min).
  4. **Codice sorgente pulito** in `src_consegna/` (senza `.git/`, `.venv/`, `__pycache__/`, cache o DB temporanei, testato da zero seguendo `README.md`).
  5. **`link_repository.txt`** con l'URL remoto verificato.

### Fase 4 — Impacchettamento, Tag `v1.0.0` e Verifica Finale
- Tag annotato `v1.0.0` sul branch principale dopo merge pulito e verifica `git diff --staged` anti-segreti.
- Creazione e ispezione di `6_Consegna-Finale_Tomasicchio_SecVault.zip` con controllo integrità di tutti i 5 deliverable.

---

## 5. Stato Consuntivo Post-Implementazione e Validazione (`v1.0.0`)
- **Implementazione completata al 100%** sui 7 package (`2.201 LOC` applicative + `817 LOC` di test in `tests/`), allineata 1:1 ai diagrammi UML della milestone `M4` e agli ADR `0001`–`0003`.
- **Validazione ISO/IEC 25040:2024 superata**: `25/25` test `pytest` verdi, copertura **`92,63%`**, `0` errori `ruff`, `0` vulnerabilità SAST `bandit`, latenza media su `1.000` record pari a **`46,942 ms`** (`< 50 ms`) e operazioni $\mathcal{O}(1)$ entro `4,21–6,01 ms` (`<= 10 ms`).
