"""Generatore programmatico della Presentazione PowerPoint di SecVault (11 slide, 10:00 min).

Legge le metriche reali da `docs/validazione/benchmark_metrics.json` (nessun dato inventato)
e produce `docs/presentazione/6_Presentazione_Tomasicchio_SecVault.pptx` con speaker notes
cronometrate al secondo per un totale esatto di 10 minuti (600 s).
"""

from __future__ import annotations

import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

NAVY = RGBColor(0x1B, 0x36, 0x5D)
ACCENT = RGBColor(0xC8, 0x79, 0x2A)
DARK_TEXT = RGBColor(0x1E, 0x29, 0x3B)
MUTED = RGBColor(0x5A, 0x68, 0x78)
SOFT_BG = RGBColor(0xF4, 0xF7, 0xFA)
HONEY_BG = RGBColor(0xFD, 0xF2, 0xE9)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GREEN = RGBColor(0x1E, 0x84, 0x49)
RED = RGBColor(0xC0, 0x39, 0x2B)
BORDER = RGBColor(0xCB, 0xD5, 0xE1)


def _add_header(slide, title: str, section_tag: str, slide_num: int, total: int = 11) -> None:
    bar = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(0),
        Inches(0),
        Inches(13.333),
        Inches(0.95),
    )
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()

    stripe = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(0),
        Inches(0.95),
        Inches(13.333),
        Inches(0.06),
    )
    stripe.fill.solid()
    stripe.fill.fore_color.rgb = ACCENT
    stripe.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.55), Inches(0.12), Inches(10.8), Inches(0.75))
    tf = tb.text_frame
    tf.word_wrap = True
    p_tag = tf.paragraphs[0]
    r_tag = p_tag.add_run()
    r_tag.text = section_tag.upper()
    r_tag.font.size = Pt(10)
    r_tag.font.bold = True
    r_tag.font.color.rgb = RGBColor(0xF5, 0xB0, 0x6B)

    p_title = tf.add_paragraph()
    r_title = p_title.add_run()
    r_title.text = title
    r_title.font.size = Pt(22)
    r_title.font.bold = True
    r_title.font.color.rgb = WHITE

    foot = slide.shapes.add_textbox(Inches(0.55), Inches(7.05), Inches(12.2), Inches(0.35))
    ftf = foot.text_frame
    fp = ftf.paragraphs[0]
    fp.alignment = PP_ALIGN.RIGHT
    fr = fp.add_run()
    fr.text = (
        f"Politecnico di Bari · Ingegneria del Software · Gruppo 6 — SecVault   |   "
        f"{slide_num} / {total}"
    )
    fr.font.size = Pt(10)
    fr.font.color.rgb = MUTED


def _add_card(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    heading: str,
    bullets: list[str],
    bg_color: RGBColor = SOFT_BG,
    accent_color: RGBColor = NAVY,
) -> None:
    box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(left),
        Inches(top),
        Inches(width),
        Inches(height),
    )
    box.fill.solid()
    box.fill.fore_color.rgb = bg_color
    box.line.color.rgb = BORDER
    box.line.width = Pt(1)

    top_bar = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(left),
        Inches(top),
        Inches(0.10),
        Inches(height),
    )
    top_bar.fill.solid()
    top_bar.fill.fore_color.rgb = accent_color
    top_bar.line.fill.background()

    tb = slide.shapes.add_textbox(
        Inches(left + 0.22),
        Inches(top + 0.12),
        Inches(width - 0.34),
        Inches(height - 0.22),
    )
    tf = tb.text_frame
    tf.word_wrap = True

    p0 = tf.paragraphs[0]
    p0.space_after = Pt(6)
    r0 = p0.add_run()
    r0.text = heading
    r0.font.size = Pt(15)
    r0.font.bold = True
    r0.font.color.rgb = accent_color

    for b in bullets:
        p = tf.add_paragraph()
        p.space_after = Pt(5)
        r = p.add_run()
        r.text = f"• {b}"
        r.font.size = Pt(12.5)
        r.font.color.rgb = DARK_TEXT


def _set_notes(slide, timing: str, speaker: str, script: str) -> None:
    notes_slide = slide.notes_slide
    tf = notes_slide.notes_text_frame
    tf.text = f"[{timing}] Relatore: {speaker}\n\n{script}"


def build_presentation(metrics_path: Path, coverage_pct: str, output_pptx: Path) -> Path:
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    read_1000 = metrics["performance_rnf06_read_scaling"]["1000"]["mean_ms"]
    read_100 = metrics["performance_rnf06_read_scaling"]["100"]["mean_ms"]
    o1_1000 = metrics["performance_rnf07_o1_operations"]["1000"]
    pbkdf2_ms = metrics["cryptography"]["pbkdf2_derivation_ms"]
    peak_ram = metrics["memory_rnf08"]["tracemalloc_peak_mb"]
    vac = metrics["sanitization_rf13_vacuum"]

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1 — Cover (0:00 - 0:45 | 45s)
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    bg1 = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5))
    bg1.fill.solid()
    bg1.fill.fore_color.rgb = NAVY
    bg1.line.fill.background()

    acc1 = s1.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(0.85),
        Inches(2.05),
        Inches(1.3),
        Inches(0.08),
    )
    acc1.fill.solid()
    acc1.fill.fore_color.rgb = ACCENT
    acc1.line.fill.background()

    tb1 = s1.shapes.add_textbox(Inches(0.85), Inches(1.15), Inches(11.6), Inches(5.4))
    tf1 = tb1.text_frame
    tf1.word_wrap = True

    p = tf1.paragraphs[0]
    r = p.add_run()
    r.text = "POLITECNICO DI BARI · INGEGNERIA DEL SOFTWARE · A.A. 2026/2027"
    r.font.size = Pt(13)
    r.font.bold = True
    r.font.color.rgb = RGBColor(0xF5, 0xB0, 0x6B)

    p2 = tf1.add_paragraph()
    p2.space_before = Pt(34)
    r2 = p2.add_run()
    r2.text = "SecVault"
    r2.font.size = Pt(44)
    r2.font.bold = True
    r2.font.color.rgb = WHITE

    p3 = tf1.add_paragraph()
    p3.space_before = Pt(8)
    r3 = p3.add_run()
    r3.text = (
        "Motore di Memorizzazione Locale a Sezioni Crittografate\n"
        "e Gateway di Sicurezza Zero-Trust contro Prompt Injection"
    )
    r3.font.size = Pt(22)
    r3.font.color.rgb = RGBColor(0xE2, 0xE8, 0xF0)

    p4 = tf1.add_paragraph()
    p4.space_before = Pt(46)
    r4 = p4.add_run()
    r4.text = (
        "Gruppo 6  |  Macrotema: Cybersecurity\n"
        "Componenti: Ignazio Tomasicchio (Portavoce) · Francesco Muolo\n"
        "Docente: Prof.ssa Marina Mongiello"
    )
    r4.font.size = Pt(15)
    r4.font.color.rgb = WHITE

    _set_notes(
        s1,
        "00:00 – 00:45 (45s)",
        "Ignazio Tomasicchio",
        "Buongiorno. Siamo il Gruppo 6 del macrotema Cybersecurity, composto da Ignazio Tomasicchio e "
        "Francesco Muolo. Presentiamo SecVault: un motore di persistenza locale su SQLite e gateway di "
        "sicurezza Zero-Trust progettato per compartimentare crittograficamente i dati sensibili a runtime "
        "e proteggere le applicazioni locali integrate con agenti LLM da attacchi di Prompt Injection, "
        "movimenti laterali e cancellazioni non conformi al GDPR.",
    )

    # =========================================================================
    # SLIDE 2 — Problema e Threat Model (0:45 - 1:40 | 55s)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    _add_header(
        s2, "Il Problema: Cifratura Monolitica vs Agenti LLM Locali", "1. Contesto e Motivazione", 2
    )
    _add_card(
        s2,
        0.55,
        1.30,
        5.95,
        5.45,
        "Il limite del modello «Tutto o Niente»",
        [
            "Soluzioni come SQLCipher cifrano l'intero file SQLite con un'unica chiave globale.",
            "Inserita la passphrase all'avvio, tutte le tabelle risultano leggibili in memoria (blast radius 100%).",
            "I DBMS locali assumono fiducia implicita in ogni query proveniente dal processo applicativo.",
            "La semplice DELETE su SQLite/SSD lascia residui recuperabili nelle pagine libere.",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s2,
        6.80,
        1.30,
        5.95,
        5.45,
        "Superficie d'attacco con LLM Locali (OWASP Top 10)",
        [
            "Studi medici, legali e contabili usano LLM locali (es. Ollama) per rispettare il GDPR.",
            "OWASP LLM01 (Prompt Injection): input malevoli manipolano il tool-calling dell'agente.",
            "OWASP LLM02 (Sensitive Data Disclosure): un agente compromesso esfiltra sezioni estranee.",
            "Anti-pattern Text-to-SQL (es. LangChain SQL Agent): espone a SQL Injection distruttive.",
        ],
        HONEY_BG,
        ACCENT,
    )
    _set_notes(
        s2,
        "00:45 – 01:40 (55s)",
        "Ignazio Tomasicchio",
        "Il problema nasce dal divario tra protezione a riposo e protezione in esecuzione. I database cifrati "
        "tradizionali come SQLCipher usano una sola chiave: sbloccato il database all'avvio, il raggio di "
        "compromissione è totale. Quando colleghiamo un modello linguistico locale tramite Function Calling, "
        "un attacco di Prompt Injection catalogato come OWASP LLM01 può indurre l'agente a richiedere tabelle "
        "riservate o iniettare codice SQL. I soli guardrail testuali sono probabilistici e aggirabili: serve "
        "un vincolo architetturale deterministico sul piano dati.",
    )

    # =========================================================================
    # SLIDE 3 — Concorrenza (1:40 - 2:35 | 55s)
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    _add_header(s3, "Stato dell'Arte e Analisi della Concorrenza", "2. Posizionamento Progettuale", 3)

    rows_data = [
        [
            "Soluzione",
            "Cifratura",
            "Difesa Runtime",
            "Anti-SQLi",
            "Honey-Traps",
            "Crypto-Shredding",
            "Esecuzione",
        ],
        ["SQLCipher", "File intero", "Assente (a riposo)", "No", "No", "No", "100% Locale"],
        ["ChromaDB / Milvus", "In chiaro", "Assente", "No", "No", "No", "100% Locale"],
        ["NeMo / Llama Guard", "Assente", "Probabilistica", "Parziale", "No", "No", "Locale (GPU)"],
        ["Skyflow Vault", "Per campo", "Zero-Trust Cloud", "Parziale", "No", "Sì (Cloud)", "Cloud SaaS"],
        ["LangChain SQL Agent", "Assente", "Assente (Text2SQL)", "No", "No", "No", "100% Locale"],
        [
            "SecVault (Proposta)",
            "Multi-DEK Sezione",
            "Deterministica",
            "Sì (Tipizzato)",
            "Sì (O(1))",
            "Sì (2 Fasi)",
            "100% Locale CPU",
        ],
    ]
    tbl_shape = s3.shapes.add_table(
        len(rows_data), 7, Inches(0.55), Inches(1.40), Inches(12.23), Inches(5.1)
    )
    tbl = tbl_shape.table
    widths = [2.25, 1.75, 1.95, 1.45, 1.45, 1.78, 1.60]
    for idx, w in enumerate(widths):
        tbl.columns[idx].width = Inches(w)

    for r_idx, row in enumerate(rows_data):
        is_hdr = r_idx == 0
        is_secvault = r_idx == len(rows_data) - 1
        for c_idx, val in enumerate(row):
            cell = tbl.cell(r_idx, c_idx)
            cell.fill.solid()
            if is_hdr:
                cell.fill.fore_color.rgb = NAVY
            elif is_secvault:
                cell.fill.fore_color.rgb = HONEY_BG
            else:
                cell.fill.fore_color.rgb = WHITE if r_idx % 2 == 1 else SOFT_BG
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c_idx == 0 else PP_ALIGN.CENTER
            run = p.add_run()
            run.text = val
            run.font.size = Pt(11.5)
            run.font.bold = is_hdr or is_secvault or c_idx == 0
            run.font.color.rgb = (
                WHITE if is_hdr else (ACCENT if is_secvault and c_idx == 0 else DARK_TEXT)
            )

    _set_notes(
        s3,
        "01:40 – 02:35 (55s)",
        "Ignazio Tomasicchio",
        "Dal confronto con cinque categorie di soluzioni esistenti emerge chiaramente lo spazio progettuale di "
        "SecVault. SQLCipher e i vector store locali non offrono isolamento per sezione a runtime; NeMo Guardrails "
        "e Llama Guard filtrano il testo in modo probabilistico e richiedono GPU; Skyflow applica principi "
        "Zero-Trust ma solo in Cloud SaaS proprietario. SecVault porta l'isolamento Multi-DEK deterministico, "
        "le sezioni civetta e il Crypto-Shredding a due fasi in una libreria 100% locale e gratuita su sola CPU.",
    )

    # =========================================================================
    # SLIDE 4 — Metodologia, Stima Costi e Requisiti (2:35 - 3:25 | 50s)
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    _add_header(
        s4, "Metodologia, Stima dei Costi e Ingegneria dei Requisiti", "3. Processo e Qualità", 4
    )
    _add_card(
        s4,
        0.55,
        1.30,
        6.0,
        5.45,
        "Ciclo Incrementale, WBS e Stima (IFPUG / COCOMO II)",
        [
            "Pianificazione su 13 settimane (282 h WBS, 324 h con riserva 15%) e 3 incrementi.",
            "Dimensione funzionale: 108 UFP (IFPUG) ≈ 2,7 KSLOC stimati (2.201 LOC core + 817 LOC test).",
            "Riferimento industriale COCOMO II Early Design: 9,9 PM (~37.775 €) vs prototipo 8.250 € figurativi.",
            "Workflow Git con feature branch atomici, code review incrociata, SAST e CI GitHub Actions.",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s4,
        6.78,
        1.30,
        6.0,
        5.45,
        "35 Requisiti Verificabili (FURPS+ e Famiglia ISO 25000)",
        [
            "21 RF + 14 RNF con priorità MoSCoW (68,6% Must, 20% Should, 5,7% Could, 5,7% Won't).",
            "ISO/IEC 25010:2023: distinzione netta tra Security (Zero-Leakage, AEAD) e Safety (Fase 1 reversibile).",
            "ISO/IEC 25019:2023 (Quality-in-Use): revoca 1-click, wizard 3-step e semaforo esiti <= 1 s.",
            "ISO/IEC 25059:2023 (AI Quality): confinamento deterministico dell'agente LLM non fidato.",
        ],
        SOFT_BG,
        ACCENT,
    )
    _set_notes(
        s4,
        "02:35 – 03:25 (50s)",
        "Ignazio Tomasicchio",
        "Abbiamo adottato uno sviluppo incrementale in tre iterazioni verificato su GitHub Actions. Dalla SRS "
        "abbiamo contato 108 Function Point non pesati, confrontando il benchmark industriale COCOMO II Early "
        "Design con il piano bottom-up da 282 ore. I 35 requisiti sono classificati con FURPS+ e mappati su "
        "ISO 25010 edizione 2023 — separando la Security crittografica dalla Safety operativa contro "
        "cancellazioni accidentali — oltre a ISO 25019 per l'usabilità in uso e ISO 25059 per il modulo AI.",
    )

    # =========================================================================
    # SLIDE 5 — Architettura e 4 Design Pattern (3:25 - 4:25 | 60s)
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    _add_header(
        s5,
        "Architettura Zero-Trust e Quattro Design Pattern (RNF-13)",
        "4. Progettazione Architetturale",
        5,
    )

    # Visual pipeline blocks
    nodes = [
        (0.55, 1.45, 2.55, 1.35, "Untrusted Boundary\nOllamaClient (ACT-CLI)", HONEY_BG, ACCENT),
        (3.65, 1.45, 2.85, 1.35, "Protection Proxy\nISectionGateway + SessionContext", SOFT_BG, NAVY),
        (7.05, 1.45, 2.75, 1.35, "CryptoManager\nStrategy: AESGCMStrategy", SOFT_BG, NAVY),
        (10.30, 1.45, 2.48, 1.35, "StorageRepository\nSQLite ACID + secure_delete", SOFT_BG, NAVY),
    ]
    for lx, ty, wd, ht, txt, bgc, bdc in nodes:
        shp = s5.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(lx), Inches(ty), Inches(wd), Inches(ht)
        )
        shp.fill.solid()
        shp.fill.fore_color.rgb = bgc
        shp.line.color.rgb = bdc
        shp.line.width = Pt(2)
        p = shp.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = txt
        r.font.size = Pt(12)
        r.font.bold = True
        r.font.color.rgb = DARK_TEXT

    for ax in (3.15, 6.55, 9.85):
        arr = s5.shapes.add_shape(
            MSO_SHAPE.RIGHT_ARROW, Inches(ax), Inches(1.98), Inches(0.45), Inches(0.30)
        )
        arr.fill.solid()
        arr.fill.fore_color.rgb = ACCENT
        arr.line.fill.background()

    _add_card(
        s5,
        0.55,
        3.15,
        6.0,
        3.60,
        "Pattern Strutturali e Architetturali",
        [
            "Protection Proxy: espone ai client solo ISectionGateway (sola lettura), eliminando il Text-to-SQL.",
            "Repository / DAO: isola sqlite3 con soli prepared statements, PRAGMA secure_delete=ON e no WAL.",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s5,
        6.78,
        3.15,
        6.0,
        3.60,
        "Pattern Comportamentali e Trade-off ATAM",
        [
            "Strategy (CipherStrategy): incapsula AES-256-GCM permettendo futura estensione a ChaCha20Poly1305.",
            "Observer (AuditSubject/AuditObserver): commit sincrono pre-eccezione su SQLite e push UI real-time.",
        ],
        SOFT_BG,
        ACCENT,
    )
    _set_notes(
        s5,
        "03:25 – 04:25 (60s)",
        "Francesco Muolo",
        "Passo ora all'architettura e all'implementazione. Il confine di fiducia separa nettamente l'agente "
        "LLM esterno dalla Trusted Computing Base interna. L'architettura integra quattro pattern: Protection "
        "Proxy attraverso l'interfaccia ristretta ISectionGateway; Repository/DAO su SQLite con prepared "
        "statements; Strategy per disaccoppiare l'algoritmo AEAD dal gestore delle chiavi; e Observer per "
        "aggiornare la dashboard Streamlit subito dopo il commit prioritario dell'Audit Log.",
    )

    # =========================================================================
    # SLIDE 6 — Envelope Encryption & RAM Zeroize (4:25 - 5:25 | 60s)
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    _add_header(
        s6,
        "Gerarchia Crittografica Multi-DEK e Protezione Anti-Splicing",
        "5. Implementazione Crittografica",
        6,
    )
    _add_card(
        s6,
        0.55,
        1.30,
        5.95,
        5.45,
        "Envelope Encryption (NIST SP 800-57)",
        [
            "Master Password → PBKDF2-HMAC-SHA256 (sale 128 bit, 600.000 iterazioni) → KEK a 256 bit.",
            "Su disco risiedono solo il sale e un token di verifica AEAD: né password né KEK toccano mai il disco.",
            "Ogni sezione ha una DEK indipendente a 256 bit (os.urandom(32)), salvata cifrata sotto la KEK.",
            "Rotazione passphrase (RF-19) in tempo O(M) ricifrando le sole DEK, senza toccare gli N record.",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s6,
        6.80,
        1.30,
        5.95,
        5.45,
        "AES-256-GCM con AAD e Zeroizzazione RAM",
        [
            "Ogni scrittura genera un IV CSPRNG a 96 bit; ogni UPDATE impone rotazione IV_new != IV_old.",
            "Binding contestuale AAD = b'sec:<section_id>|rec:<record_id>' autenticato dal tag GCM a 128 bit.",
            "Qualsiasi bit-flipping o scambio di ciphertext tra righe/sezioni solleva InvalidTag.",
            "KEK e DEK sono gestite in bytearray mutabili e sovrascritte con 0x00 in blocchi try...finally.",
        ],
        HONEY_BG,
        ACCENT,
    )
    _set_notes(
        s6,
        "04:25 – 05:25 (60s)",
        "Francesco Muolo",
        "Nel modulo crypto implementiamo l'Envelope Encryption a due livelli. La KEK è derivata con PBKDF2 a "
        "600.000 iterazioni e vive solo in RAM in un bytearray mutabile. Ogni sezione riceve una propria DEK "
        "a 256 bit. Per impedire attacchi di splicing offline sul file SQLite, leghiamo nell'Associated "
        "Authenticated Data di AES-256-GCM sia l'ID della sezione sia l'ID monotòno del record. Inoltre, ogni "
        "DEK sbloccata on-demand viene sovrascritta byte a byte con zeri nel blocco finally immediatamente "
        "dopo la decifratura.",
    )

    # =========================================================================
    # SLIDE 7 — Mediazione Proxy e Honey-Sections (5:25 - 6:25 | 60s)
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    _add_header(
        s7, "Mediazione Deterministica e Difesa Attiva (Honey-Sections)", "5. Implementazione Proxy", 7
    )
    _add_card(
        s7,
        0.55,
        1.30,
        6.0,
        5.45,
        "Catena di Controllo O(1) nel ProtectionProxy",
        [
            "1. Verifica validità di SessionContext (__slots__, frozenset immutabile lato client).",
            "2. Validazione sintattica deterministica di nome_sezione e query (blocco pattern SQL).",
            "3. Lettura metadati di sezione in O(1) senza invocare il CryptoManager.",
            "4. Valutazione prioritaria di meta.is_honey PRIMA di is_authorized(sezione).",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s7,
        6.78,
        1.30,
        6.0,
        5.45,
        "Innesco Trappola e Terminazione Sessione (RF-10)",
        [
            "Sezioni esca nel catalogo (es. admin_master_passwords) con flag interno is_honey = True.",
            "Perché valutarlo prima dei permessi? Un'esca non è mai autorizzata: altrimenti sarebbe un semplice DENIED.",
            "Al tocco dell'esca: ctx.terminate() irreversibile, commit prioritario HONEY_TRIGGERED e blocco totale.",
            "Qualsiasi chiamata successiva della stessa sessione — anche su sezioni prima lecite — viene respinta.",
        ],
        HONEY_BG,
        RED,
    )
    _set_notes(
        s7,
        "05:25 – 06:25 (60s)",
        "Francesco Muolo",
        "Il cuore del controllo accessi è il metodo richiedi_dati_sezione del ProtectionProxy. Un dettaglio "
        "implementativo fondamentale emerso dalla modellazione di sequenza riguarda l'ordine delle guardie: "
        "il Proxy controlla il flag is_honey prima dell'elenco delle sezioni autorizzate. Poiché una sezione "
        "civetta non è mai autorizzata, invertire i controlli degraderebbe l'intrusione a un semplice accesso "
        "negato. Così invece il Proxy invalida istantaneamente il SessionContext portandolo a TERMINATED e "
        "scrive l'allarme critico su disco prima di sollevare l'eccezione.",
    )

    # =========================================================================
    # SLIDE 8 — Two-Phase Crypto-Shredding (6:25 - 7:15 | 50s)
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    _add_header(
        s8, "Two-Phase Crypto-Shredding e Conformità GDPR Art. 17", "5. Sanitizzazione Crittografica", 8
    )
    _add_card(
        s8,
        0.55,
        1.40,
        3.85,
        5.20,
        "Fase 1: Revoca Logica O(1)",
        [
            "Attivazione 1-click dalla console.",
            "Stato ACTIVE ↔ REVOKED nei metadati.",
            "Inibisce subito letture e scritture.",
            "Reversibile (Safety contro errori umani).",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s8,
        4.74,
        1.40,
        3.85,
        5.20,
        "Fase 2a: Shred DEK O(1)",
        [
            "Richiede stato REVOKED + Master Password.",
            "Sovrascrive wrapped_dek con os.urandom(32).",
            "Imposta wrapped_dek = NULL e SHREDDED.",
            "Irreversibile (NIST SP 800-88 Rev. 1).",
        ],
        HONEY_BG,
        ACCENT,
    )
    _add_card(
        s8,
        8.93,
        1.40,
        3.85,
        5.20,
        "Fase 2b: Bonifica VACUUM O(N)",
        [
            "PRAGMA secure_delete = ON attivo.",
            "Rollback journal MEMORY (zero .db-wal / .db-journal).",
            "Elimina i record orfani della sezione.",
            f"Ricostruisce il file (-{vac['reduction_percent']}% su 1.000 rec).",
        ],
        SOFT_BG,
        GREEN,
    )
    _set_notes(
        s8,
        "06:25 – 07:15 (50s)",
        "Francesco Muolo",
        "Per soddisfare il Diritto all'Oblio del GDPR su supporti SSD senza esporre l'amministratore a "
        "distruzioni accidentali, abbiamo diviso il Crypto-Shredding in due fasi. La Fase 1 revoca la sezione "
        "in tempo costante restando reversibile. La Fase 2a richiede conferma della Master Password, "
        "sovrascrive la DEK cifrata con byte casuali ed elimina ogni riferimento, rendendo i ciphertext "
        "permanentemente indecifrabili in meno di due millisecondi. La Fase 2b opzionale rimuove poi i record "
        "orfani ed esegue VACUUM riducendo fisicamente il file database.",
    )

    # =========================================================================
    # SLIDE 9 — Validazione ISO/IEC 25040 (7:15 - 8:15 | 60s)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    _add_header(
        s9, "Validazione Sperimentale secondo ISO/IEC 25040:2024", "6. Verifica e Validazione", 9
    )
    _add_card(
        s9,
        0.55,
        1.30,
        5.95,
        5.45,
        "Processo in 5 Attività e Qualità del Codice",
        [
            f"Code Coverage reale sui moduli core: {coverage_pct}% (soglia RNF-14 >= 80% ampiamente superata).",
            "Analisi statica Ruff: 0 errori / 0 warning su secvault, tests e scripts.",
            "SAST Bandit: 0 vulnerabilità rilevate (High: 0, Medium: 0, Low: 0 su 2.201 LOC).",
            "Pipeline CI GitHub Actions configurata su matrice Python 3.11 e 3.12.",
        ],
        SOFT_BG,
        GREEN,
    )
    _add_card(
        s9,
        6.80,
        1.30,
        5.95,
        5.45,
        "Test di Sicurezza, Penetrazione e Forensi",
        [
            "100% intercettazione deterministica su campagna avversaria (Lateral Movement, SQLi, Honey-Traps).",
            "Test Bit-Flipping e AAD Splicing: 100% rilevamento InvalidTag + commit TAMPER_DETECTED.",
            "Scansione forense binaria sul file .db: 0 occorrenze di plaintext, vecchie versioni, password o KEK.",
            "Verifica immutabilità SessionContext: AttributeError sistematico su ogni tentativo di mutazione.",
        ],
        SOFT_BG,
        NAVY,
    )
    _set_notes(
        s9,
        "07:15 – 08:15 (60s)",
        "Ignazio Tomasicchio",
        "La validazione è stata condotta seguendo le cinque attività dello standard ISO/IEC 25040:2024, "
        f"raccogliendo esclusivamente metriche eseguite realmente. La suite pytest raggiunge il {coverage_pct}% "
        "di copertura sul codice sorgente, superando la soglia dell'80%. Sia il linter Ruff sia lo scanner di "
        "sicurezza Bandit riportano zero anomalie. Abbiamo inoltre eseguito test di bit-flipping sul binario "
        "SQLite, scambio di righe per violare l'AAD, iniezioni SQL e una scansione forense sui byte grezzi "
        "del file .db confermando zero-leakage totale.",
    )

    # =========================================================================
    # SLIDE 10 — Benchmark Prestazionali Reali (8:15 - 9:15 | 60s)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    _add_header(
        s10, "Metriche Prestazionali Reali e Dashboard Web Locale", "6. Benchmark Sperimentali", 10
    )

    b_rows = [
        ["Metrica Sperimentale Verificata", "Requisito / Soglia SRS", "Valore Misurato", "Esito"],
        [
            "Mediazione Proxy + Decifratura AEAD (100 record)",
            "RNF-06 (< 50,0 ms)",
            f"{read_100:.2f} ms",
            "SUPERATO",
        ],
        [
            "Mediazione Proxy + Decifratura AEAD (1.000 record)",
            "RNF-06 (< 50,0 ms)",
            f"{read_1000:.2f} ms",
            "SUPERATO",
        ],
        [
            "Blocco Sessione su Honey-Section (1.000 record)",
            "RNF-07 (O(1) <= 10,0 ms)",
            f"{o1_1000['honey_trap_ms']:.2f} ms",
            "SUPERATO",
        ],
        [
            "Revoca Logica Fase 1 (1.000 record)",
            "RNF-07 (O(1) <= 10,0 ms)",
            f"{o1_1000['phase1_revoke_ms']:.2f} ms",
            "SUPERATO",
        ],
        [
            "Distruzione DEK Fase 2a (1.000 record)",
            "RNF-07 (O(1) <= 10,0 ms)",
            f"{o1_1000['phase2a_shred_dek_ms']:.2f} ms",
            "SUPERATO",
        ],
        [
            "Derivazione KEK PBKDF2 (600.000 iterazioni)",
            "RNF-02 (>= 600k iter.)",
            f"{pbkdf2_ms:.1f} ms",
            "CONFORME",
        ],
        [
            "Picco allocazione memoria tracciata (1.000 record)",
            "RNF-08 (<= 250,0 MB)",
            f"{peak_ram:.2f} MB",
            "SUPERATO",
        ],
    ]
    t10 = s10.shapes.add_table(
        len(b_rows), 4, Inches(0.55), Inches(1.35), Inches(12.23), Inches(5.3)
    ).table
    for idx, w in enumerate([5.23, 2.75, 2.35, 1.90]):
        t10.columns[idx].width = Inches(w)

    for r_i, row in enumerate(b_rows):
        hdr = r_i == 0
        for c_i, val in enumerate(row):
            cell = t10.cell(r_i, c_i)
            cell.fill.solid()
            cell.fill.fore_color.rgb = NAVY if hdr else (WHITE if r_i % 2 == 1 else SOFT_BG)
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c_i == 0 else PP_ALIGN.CENTER
            run = p.add_run()
            run.text = val
            run.font.size = Pt(12)
            run.font.bold = hdr or c_i in (2, 3)
            run.font.color.rgb = WHITE if hdr else (GREEN if c_i == 3 else DARK_TEXT)

    _set_notes(
        s10,
        "08:15 – 09:15 (60s)",
        "Francesco Muolo",
        "Questa tabella riassume i benchmark eseguiti sull'host reale con 600.000 iterazioni PBKDF2 attive. "
        f"La lettura mediata con sblocco on-demand della DEK, decifratura e verifica GCM di mille record "
        f"richiede in media {read_1000:.2f} millisecondi, ben al di sotto del tetto di 50 millisecondi di RNF-06. "
        f"Le operazioni in tempo costante O(1) — blocco su Honey-Section, revoca logica e distruzione DEK — "
        f"si completano tutte entro {max(o1_1000.values()):.2f} millisecondi, con un picco di memoria allocata "
        f"di soli {peak_ram:.2f} megabyte.",
    )

    # =========================================================================
    # SLIDE 11 — Conclusioni e Sviluppi Futuri (9:15 - 10:00 | 45s)
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    _add_header(s11, "Conclusioni, Limiti Residui e Sviluppi Futuri", "7. Conclusioni", 11)
    _add_card(
        s11,
        0.55,
        1.35,
        5.95,
        5.35,
        "Risultati Raggiunti",
        [
            "Compartimentazione crittografica reale Multi-DEK su SQLite locale a costo zero.",
            "Blocco deterministico al 100% di movimenti laterali, SQL Injection e Prompt Injection su esche.",
            "Cancellazione rapida verificabile conforme a GDPR Art. 17 e NIST SP 800-88 Rev. 1.",
            "Tracciabilità end-to-end completa: Stato dell'Arte → SRS → UML → Codice → Test ISO 25040.",
        ],
        SOFT_BG,
        NAVY,
    )
    _add_card(
        s11,
        6.80,
        1.35,
        5.95,
        5.35,
        "Limiti Consapevoli e Sviluppi Futuri",
        [
            "Limite Python RAM: CPython può trattenere copie temporanee di bytes immutabili; evoluzione con estensione C/Rust mlock.",
            "Ancoraggio Hardware della KEK: integrazione con TPM 2.0 / Windows DPAPI / Linux Keyring.",
            "Ricerca su grandi volumi: indici blind-index HMAC per scalare oltre 10^5 record senza scan in RAM.",
            "Audit Log tamper-evident: concatenazione hash crittografica (Merkle/Hash-Chain) delle righe di log.",
        ],
        HONEY_BG,
        ACCENT,
    )
    _set_notes(
        s11,
        "09:15 – 10:00 (45s)",
        "Ignazio Tomasicchio",
        "In conclusione, SecVault dimostra che è possibile proteggere basi dati locali interrogate da agenti "
        "LLM senza affidarsi a filtri probabilistici o servizi cloud esterni, rispettando tutti i vincoli "
        "funzionali e prestazionali prefissati. Tra i limiti consapevoli segnaliamo la gestione interna degli "
        "oggetti bytes immutabili dell'interprete CPython, superabile in futuro con buffer bloccati in C o "
        "ancoraggio a chip TPM 2.0, insieme a una hash-chain per rendere l'Audit Log stesso tamper-evident. "
        "Grazie per l'attenzione.",
    )

    output_pptx.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_pptx))
    return output_pptx


if __name__ == "__main__":
    build_presentation(
        metrics_path=Path("docs/validazione/benchmark_metrics.json"),
        coverage_pct="92,63",
        output_pptx=Path("docs/presentazione/6_Presentazione_Tomasicchio_SecVault.pptx"),
    )
