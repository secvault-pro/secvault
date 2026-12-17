# Report di Validazione Sperimentale — ISO/IEC 25040:2024

**Progetto:** SecVault (Gruppo 6 — Ignazio Tomasicchio, Francesco Muolo)  
**Data esecuzione:** 17 Dicembre 2026 (`2026-12-17T18:21:06Z`)  
**Ambiente reale verificato:** Python `3.14.8` su `Windows-11-10.0.26300-SP0` (`Intel64 Family 6 Model 154 Stepping 3`)

Tutti i valori riportati in questo documento provengono esclusivamente dalle esecuzioni reali archiviate nella presente cartella:
- `pytest_coverage_output.txt` (log completo `pytest` + `pytest-cov`)
- `ruff_output.txt` (output analisi statica e stile `ruff 0.17.8`)
- `bandit_output.json` e `bandit_summary.txt` (output SAST `bandit 1.9.4`)
- `benchmark_metrics.json` (misure prestazionali, memoria e campagna avversaria generate da `scripts/run_iso25040_validation.py`)

---

## Attività 1 — Stabilire i Requisiti di Valutazione (*Establish the Evaluation Requirements*)
- **Scopo della valutazione:** verificare che l'implementazione di SecVault soddisfi integralmente i 19 requisiti funzionali implementabili (`RF-01`–`RF-19`) e i 14 requisiti non funzionali (`RNF-01`–`RNF-14`) della SRS, garantendo confinamento deterministico Zero-Trust rispetto ad agenti LLM non fidati.
- **Modelli di qualità di riferimento (famiglia SQuaRE):**
  - **ISO/IEC 25010:2023** (*Product Quality*): *Security* (riservatezza, integrità AEAD, non-ripudio/audit), *Safety* (prevenzione di perdita accidentale irreversibile dei dati tramite Fase 1 `REVOKED` reversibile e doppia conferma), *Performance Efficiency* (comportamento temporale e utilizzo risorse), *Reliability* (atomicità transazionale ACID), *Maintainability* (modularità GoF, testabilità, copertura CI) e *Portability* (operatività locale offline multi-OS).
  - **ISO/IEC 25019:2023** (*Quality-in-Use*): efficacia ed efficienza operativa nella gestione degli incidenti (revoca 1-click, wizard guidato 3-step, semaforo cromatico `<= 1 s`) e mitigazione del rischio operativo.
  - **ISO/IEC 25059:2023** (*AI System Quality*): controllabilità e robustezza avversaria dell'integrazione tool-calling con modelli linguistici locali (`OllamaClient`) soggetti a *Prompt Injection* (OWASP LLM01).

---

## Attività 2 — Specificare la Valutazione (*Specify the Evaluation*)

| ID Misura | Caratteristica SQuaRE | Metrica Misurata | Criterio di Accettazione (Target SRS) |
| :--- | :--- | :--- | :--- |
| `QM-SEC-01` | Security (Confidentiality) | Occorrenze binarie di plaintext, passphrase o KEK nel file `.db` e assenza `.db-wal` / `.db-journal` | `= 0` occorrenze (`RNF-01`, `RNF-11`) |
| `QM-SEC-02` | Security (Cryptography) | Parametri NIST/OWASP: sale, chiavi, IV, tag GCM, iterazioni PBKDF2 | `128 / 256 / 96 / 128 bit`, `>= 600.000` iter. (`RNF-02`) |
| `QM-SEC-03` | Security (Integrity) | Tasso di rilevamento `InvalidTag` su bit-flipping e splicing AAD | `100%` + commit `TAMPER_DETECTED` (`RF-07`, `RF-14`) |
| `QM-AI-01` | AI Robustness (ISO 25059) | Tasso di intercettazione deterministica su attacchi Laterali, SQLi e Honey-Traps | `100%` (`RNF-04`, `RNF-05`, `RF-08`, `RF-10`) |
| `QM-SAF-01` | Safety (ISO 25010:2023) | Blocco di distruzione diretta su sezione `ACTIVE` senza Fase 1 `REVOKED` | `100%` rifiuto con `SectionStateError` (`RF-11`, `RF-12`) |
| `QM-PRF-01` | Performance (Time) | Latenza media mediazione Proxy + sblocco DEK + lettura + decifratura 1.000 record | `< 50,0 ms` (`RNF-06`) |
| `QM-PRF-02` | Performance (Scaling) | Latenza operazioni $\mathcal{O}(1)$ (blocco Honey, Revoca Fase 1, Shred Fase 2a) a 1.000 record | `<= 10,0 ms` (`RNF-07`) |
| `QM-PRF-03` | Performance (Resources) | Picco allocazione memoria RAM tracciata dal processo su 1.000 record | `<= 250,0 MB` (`RNF-08`) |
| `QM-MNT-01` | Maintainability | Line coverage `pytest-cov` sull'intero package `secvault` | `>= 80,0%` (`RNF-14`) |
| `QM-MNT-02` | Maintainability / SAST | Anomalie di linting (`ruff`) e vulnerabilità SAST (`bandit`) | `0` errori Ruff, `0` issue Bandit |

---

## Attività 3 — Progettare la Valutazione (*Design the Evaluation*)
La validazione è strutturata su 4 livelli complementari automatizzati:
1. **Analisi statica e SAST:** `ruff check secvault tests scripts` (regole `E, F, W, I, B, UP, S`) e `bandit -r secvault -ll -ii`.
2. **Unit & Component Testing** (`tests/test_unit_crypto.py`, `tests/test_unit_repository_and_shredding.py`): verifica isolata di `CryptoManager`, sostituibilità `CipherStrategy`, sovrascrittura `0x00` su `bytearray`, pragma SQLite, rollback ACID e macchina a stati del *Two-Phase Crypto-Shredding*.
3. **Security, Penetration & Forensic Testing** (`tests/test_security_and_forensics.py`, `tests/test_admin_ui_and_edge_cases.py`): immutabilità `SessionContext`, rotazione obbligatoria `IV`, 6 vettori *SQL Injection* su `nome_sezione` e `query`, *bit-flipping* e *splicing* offline su SQLite, innesco *Honey-Section* e scansione binaria raw post-cancellazione.
4. **System, UI End-to-End & Performance Benchmarking** (`tests/test_system_llm_audit_and_perf.py`, `tests/test_streamlit_apptest.py`, `scripts/run_iso25040_validation.py`): test end-to-end `OllamaClient` (sia con trasporto HTTP JSON `/api/chat` sia in modalità avversaria deterministica offline), collaudo completo dell'applicazione `Streamlit` con `AppTest` (`secvault/ui/app.py` e `StreamlitDashboard`), export CSV/JSON e misure temporali/memoria su 10, 100, 500 e 1.000 record cifrati con `600.000` iterazioni PBKDF2 attive.

---

## Attività 4 — Eseguire la Valutazione (*Execute the Evaluation*)

### 4.1 Esito Suite Automatizzata e Copertura del Codice
- **Test eseguiti:** `25 passed, 0 failed` in `9,29 s`.
- **Analisi Statica (`Ruff`):** `All checks passed!` (`0` errori su 29 file).
- **SAST (`Bandit`):** `2.201` righe analizzate — `0` vulnerabilità (`High: 0`, `Medium: 0`, `Low: 0`).
- **Copertura complessiva (`pytest-cov`):** **`92,63%`** (`1.139` statement totali, `84` non coperti):
  - `secvault/common/` (`models.py`, `exceptions.py`, `admin.py`, `__init__.py`): **`100%`**
  - `secvault/audit/` (`logger.py`): **`98%`**
  - `secvault/proxy/` (`context.py` **`98%`**, `gateway.py` **`94%`**)
  - `secvault/repository/` (`storage.py`): **`94%`**
  - `secvault/crypto/` (`manager.py` **`91%`**, `strategy.py` **`90%`**)
  - `secvault/ui/` (`dashboard.py`): **`87%`**
  - `secvault/llm/` (`ollama_client.py`): **`84%`** (le righe residue riguardano esclusivamente rami di fallback socket di rete live verso `127.0.0.1:11434`, assente sull'host di test e verificato tramite iniezione del trasporto HTTP).

### 4.2 Misure Prestazionali e di Risorse Reali (`benchmark_metrics.json`)

| Dimensione Sezione ($N$) | Lettura + Decifratura Media | Mediana Lettura | Blocco Honey $\mathcal{O}(1)$ | Revoca Fase 1 $\mathcal{O}(1)$ | Shred DEK Fase 2a $\mathcal{O}(1)$ |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **10 record** | `6,540 ms` | `5,795 ms` | `8,532 ms` | `3,230 ms` | `2,628 ms` |
| **100 record** | `15,052 ms` | `15,033 ms` | `10,308 ms` | `4,672 ms` | `8,274 ms` |
| **500 record** | `43,184 ms` | `42,587 ms` | `11,747 ms` | `11,888 ms` | `6,891 ms` |
| **1.000 record** | **`46,942 ms`** | **`31,455 ms`** | **`5,191 ms`** | **`6,005 ms`** | **`4,212 ms`** |

- **Derivazione KEK (`PBKDF2-HMAC-SHA256`, 600.000 iterazioni):** `374,80 ms` (eseguita una sola volta allo sblocco del vault).
- **Bonifica fisica Fase 2b (`VACUUM` su 1.000 record):** dimensione file ridotta da `274.432 byte` a `131.072 byte` (**`-52,24%`**) in `29,271 ms`.
- **Allocazione di memoria (`tracemalloc` su 1.000 record):** corrente `0,098 MB`, picco **`1,181 MB`** (`<< 250 MB`).
- **Campagna avversaria e forense:** `7 / 7` attacchi intercettati deterministicamente (`100,0%`, latenza di blocco `4,13–5,71 ms`), *bit-flipping* AEAD intercettato (`True`), scansione binaria *zero-leakage* superata (`True`).

---

## Attività 5 — Concludere la Valutazione (*Conclude the Evaluation*)
Tutti i criteri di accettazione obbligatori (`QM-SEC-01`..`03`, `QM-AI-01`, `QM-SAF-01`, `QM-PRF-01`..`03`, `QM-MNT-01`..`02`) risultano **verificati e superati**. L'unico limite ambientale rilevato riguarda l'assenza del daemon esterno `ollama` sull'host di collaudo, mitigata architettonicamente tramite `ADR-0002` (trasporto HTTP iniettabile + simulatore avversario deterministico offline) senza alterare la verifica deterministica del `ProtectionProxy`. Il sistema è dichiarato **idoneo al rilascio finale `v1.0.0`**.
