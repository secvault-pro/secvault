# ADR-0003: Gestione Connessione SQLite Persistente ed Espansione Chiave AEAD per Lotto

## Stato
Accettato (17 Dicembre 2026)

## Contesto
Durante l'esecuzione sperimentale dell'Attività 4 di validazione (**ISO/IEC 25040:2024**) sull'ambiente Windows di riferimento, la prima implementazione di `StorageRepository` e `AESGCMStrategy` apriva e chiudeva una nuova connessione `sqlite3.connect` con riemissione di `PRAGMA journal_mode = DELETE;` ad ogni operazione, e istanziava un nuovo contesto CFFI `AESGCM(bytes(k))` (espansione della key-schedule AES-256 in OpenSSL) per ciascuno dei 1.000 record letti. Ciò produceva una latenza media di circa `259,48 ms` su una sezione da 1.000 record cifrati, superando la soglia massima di `50,0 ms` fissata dal requisito `RNF-06`.

## Decisione
Senza alterare alcuna interfaccia pubblica definita nel Diagramma delle Classi UML né rilassare alcun vincolo di sicurezza:
1. **`StorageRepository` mantiene una connessione SQLite gestita per istanza** (con metodo esplicito `close()`), configurando il rollback journal in memoria `PRAGMA journal_mode = MEMORY;` (eliminando sia i file asincroni `.db-wal` vietati da `RNF-11` sia i file temporanei `.db-journal` su disco richiamati da `RNF-01`, ed evitando il doppio flush sincrono NTFS sul journal esterno), mantenendo attivi `PRAGMA foreign_keys = ON;`, `PRAGMA secure_delete = ON;`, `PRAGMA synchronous = NORMAL;` e `PRAGMA temp_store = MEMORY;`, ed eseguendo ogni mutazione in transazioni esplicite `BEGIN IMMEDIATE ... COMMIT` / `ROLLBACK` (con contesto atomico rientrante `repo.atomic()`).
2. **`CipherStrategy` e `AESGCMStrategy` espongono `decrypt_batch`** (invocato internamente da `CryptoManager.decrypt_records_batch`), che alloca un'unica istanza effimera `AESGCM(bytes(dek))` per il ciclo di lettura della singola chiamata `richiedi_dati_sezione`, verificando individualmente `IV` (96 bit), `Tag` (128 bit) e `AAD` (`sec:<id>|rec:<id>`) di ogni record senza trattenere alcun riferimento alla chiave oltre lo scope del metodo (dove il buffer `dek: bytearray` continua a essere sovrascritto con `0x00` nel blocco `try...finally`).

## Conseguenze
- **Positive:** abbattimento drastico della latenza di lettura e decifratura su 1.000 record ben al di sotto della soglia `RNF-06` (`< 50 ms`) e riduzione delle operazioni $\mathcal{O}(1)$ (`RNF-07`) entro il limite di `10 ms`, mantenendo invariate le garanzie di integrità transazionale ACID, sanitizzazione `secure_delete` e zeroizzazione RAM (`RNF-03`).
- **Negative / Obblighi operativi:** sui sistemi Windows, dove il filesystem NTFS mantiene un lock sui file aperti, gli script CLI e i teardown dei test devono invocare `repo.close()` prima di rimuovere o spostare fisicamente il file `.db`.
