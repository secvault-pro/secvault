# ADR-0001: Architettura Zero-Trust Locale con Isolamento Multi-DEK su SQLite

## Stato
Accettato (17 Dicembre 2026)

## Contesto
I database locali cifrati tradizionali (es. SQLCipher) adottano un modello monolitico a chiave singola: una volta sbloccato il file all'avvio, qualsiasi componente applicativo nel processo — incluso un client o agente LLM locale manipolato tramite *Prompt Injection* (OWASP LLM01) — può interrogare l'intero archivio (*blast radius* totale). Inoltre, l'uso di agenti *Text-to-SQL* espone a SQL Injection ed estrazioni arbitrarie, mentre la cancellazione logica standard su SQLite/SSD non soddisfa i requisiti di sanitizzazione crittografica (NIST SP 800-88 Rev. 1, GDPR Art. 17).

SecVault deve operare al 100% in locale e offline a costo zero (`RNF-12`), mantenendo un overhead di mediazione e decifratura inferiore a 50 ms su sezioni fino a 1.000 record (`RNF-06`) e rispettando i quattro design pattern prescritti da `RNF-13`.

## Decisione
Adottiamo un'architettura modulare in Python 3.11+ strutturata sui seguenti meccanismi deterministici:
1. **Envelope Encryption a due livelli (NIST SP 800-57):** una *Key Encryption Key* (`KEK`) a 256 bit derivata da Master Password tramite `PBKDF2-HMAC-SHA256` (sale casuale a 128 bit, 600.000 iterazioni) e mantenuta esclusivamente in RAM dentro un buffer mutabile `bytearray`, che cifra chiavi simmetriche indipendenti a 256 bit (`DEK`) associate a ciascuna sezione logica.
2. **Cifratura autenticata AEAD anti-splicing (NIST SP 800-38D):** ogni record è cifrato con `AES-256-GCM` (`AESGCMStrategy` dietro interfaccia `CipherStrategy`, pattern *Strategy*), generando un nuovo `IV` casuale a 96 bit ad ogni inserimento o aggiornamento e vincolando nei metadati autenticati (`AAD`) la coppia canonica `sec:<section_id>|rec:<record_id>`.
3. **Mediazione deterministica (pattern *Protection Proxy*):** i client non fidati accedono unicamente all'interfaccia ristretta `ISectionGateway` implementata da `ProtectionProxy`, presentando un `SessionContext` protetto da modifiche lato client (`frozenset[str]` per le sezioni abilitate) e privo di accesso SQL libero.
4. **Difesa attiva con *Honey-Sections* e *Two-Phase Crypto-Shredding*:** il Proxy valuta il flag `is_honey` *prima* dei permessi di sessione per intercettare tentativi di movimento laterale e terminare istantaneamente la sessione (`TERMINATED`). La cancellazione sicura separa una Fase 1 reversibile (`REVOKED`, $\mathcal{O}(1)$) da una Fase 2a irreversibile di sovrascrittura casuale della DEK (`SHREDDED`, $\mathcal{O}(1)$) e da una Fase 2b opzionale di bonifica fisica (`PRAGMA secure_delete = ON` + `VACUUM`, $\mathcal{O}(N)$), incapsulate in `StorageRepository` (pattern *Repository/DAO*).
5. **Audit prioritario disaccoppiato (pattern *Observer*):** `AuditLogger` (`AuditSubject`) persiste ogni evento su SQLite *prima* della propagazione di eccezioni verso il chiamante e notifica in tempo reale gli osservatori registrati (`StreamlitDashboard` tramite `AuditObserver`).

## Conseguenze
- **Positive:** riduzione del *blast radius* alla singola sezione autorizzata; intercettazione deterministica (100%) di *Prompt Injection* dirette a sezioni non autorizzate o civetta; rotazione della Master Password in $\mathcal{O}(M)$ sezioni senza ricifrare gli $N$ record; azzeramento esplicito (`0x00`) dei buffer `bytearray` di KEK e DEK in blocchi `try...finally`.
- **Negative / Limiti accettati:** impossibilità di eseguire ricerche SQL `WHERE` indicizzate direttamente sul contenuto cifrato dei payload (il filtraggio sui campi sensibili avviene in RAM dopo la decifratura on-demand della sola sezione autorizzata, accettabile entro la scala progettuale di $10^3$ record per sezione con latenza `< 50 ms`); limiti intrinseci del runtime CPython nella copia interna di oggetti `bytes` temporanei prodotti dalla libreria `cryptography`, mitigati confinando i segreti primari (KEK e DEK) in `bytearray` azzerabili.
