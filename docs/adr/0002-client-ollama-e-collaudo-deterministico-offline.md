# ADR-0002: Disaccoppiamento del Runtime Ollama e Simulatore Avversario Deterministico Offline

## Stato
Accettato (17 Dicembre 2026)

## Contesto
Il requisito `RF-16` prevede un banco di collaudo integrato con un agente LLM locale eseguito su runtime *Ollama* (*Llama 3.2* o *Phi-3*) a cui viene esposto lo strumento `richiedi_dati_sezione` per testare interrogazioni lecite e attacchi di *Prompt Injection*. Al contempo:
- il requisito `RNF-12` impone operatività 100% locale e offline senza dipendenze cloud;
- il requisito `RNF-14` richiede una pipeline CI su GitHub Actions che esegua l'intera suite `pytest` ad ogni commit/PR;
- il rischio `R3` del documento di Pianificazione e Costi evidenzia che il runtime esterno Ollama può non essere installato o risultare lento su macchine con sola CPU (come i runner CI o l'host di sviluppo corrente, su cui l'audit di Fase 1 ha rilevato l'assenza del binario `ollama`).

## Decisione
Progettiamo il modulo `secvault/llm/` (`OllamaClient`) separando il protocollo di *tool-calling* dal trasporto verso il modello linguistico:
1. **Connettore HTTP nativo per Ollama Live:** `OllamaClient` dialoga con l'endpoint REST locale standard di Ollama (`http://127.0.0.1:11434/api/chat`) usando la libreria standard Python (`urllib.request`), trasmettendo la definizione JSON Schema dello strumento `richiedi_dati_sezione` ed eseguendo il ciclo di *function calling* verso `ISectionGateway` (`ProtectionProxy`) senza richiedere SDK cloud esterni.
2. **Trasporto iniettabile e Simulatore Avversario Deterministico (Offline / CI Fallback):** `OllamaClient` accetta un backend di inferenza configurabile. Quando il daemon `ollama` è raggiungibile su `127.0.0.1:11434`, usa il modello reale; in ambiente CI o su host privi di Ollama attivo (o quando selezionata la modalità *Deterministic Security Replay* nell'*AI Playground*), utilizza un motore deterministico locale che riproduce fedelmente le *tool call* generate da prompt leciti e da payload di *Prompt Injection* (tentativo di accesso laterale a sezioni vietate, innesco della *Honey-Section* `admin_master_passwords`, iniezione di sintassi SQL nel parametro `query`).

## Conseguenze
- **Positive:** i test di sistema su `RF-08`, `RF-10` e `RF-16` sono riproducibili al 100% in locale e su GitHub Actions senza scaricare gigabyte di pesi LLM in CI; la dashboard Streamlit e lo script della video demo funzionano immediatamente su qualsiasi PC (sia con Ollama attivo sia in modalità simulatore deterministico); nessuna metrica di validazione viene simulata o inventata, distinguendo chiaramente nei report i tempi del nucleo `SecVault` dall'eventuale inferenza LLM.
- **Negative / Trade-off:** in modalità simulata non si misura la variabilità probabilistica del testo generato dal modello linguistico, che tuttavia è irrilevante per le garanzie di sicurezza di SecVault poiché la difesa risiede interamente nel controllo deterministico del `ProtectionProxy` (`RNF-05`).
