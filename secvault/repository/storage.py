"""Pattern Architetturale Repository / DAO su SQLite con sanitizzazione pagine (RNF-04, RNF-11)."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from secvault.common.exceptions import (
    SectionExistsError,
    SectionNotFoundError,
    SectionStateError,
    VaultInitializedError,
)
from secvault.common.models import (
    AuditEvent,
    AuditOutcome,
    EncryptedRecord,
    SectionMetadata,
    SectionStatus,
)


class StorageRepository:
    """Incapsula la persistenza SQLite con prepared statements, transazioni ACID e secure_delete."""

    _TOKEN_IV_LEN = 12
    _TOKEN_TAG_LEN = 16

    def __init__(self, db_path: str | Path) -> None:
        self._db_path: str = str(db_path)
        self._conn: sqlite3.Connection | None = None
        self._journal_configured: bool = False

    @property
    def db_path(self) -> str:
        """Percorso del file database SQLite."""
        return self._db_path

    def close(self) -> None:
        """Chiude esplicitamente la connessione SQLite gestita, se aperta."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            self._journal_configured = False

    def __del__(self) -> None:
        self.close()

    def _get_connection(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(
                self._db_path,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            if not self._journal_configured:
                conn.execute("PRAGMA journal_mode = MEMORY;")
                self._journal_configured = True
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA secure_delete = ON;")
            self._conn = conn
        return self._conn

    @contextmanager
    def _transaction(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        conn = self._get_connection()
        owns_tx = write and not conn.in_transaction
        if owns_tx:
            conn.execute("BEGIN IMMEDIATE;")
        try:
            yield conn
            if owns_tx:
                conn.execute("COMMIT;")
        except Exception:
            if owns_tx and conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise

    @contextmanager
    def atomic(self) -> Iterator[None]:
        """Raggruppa più operazioni Repository + AuditLog in un'unica transazione ACID."""
        with self._transaction(write=True):
            yield

    @classmethod
    def pack_token(cls, token: tuple[bytes, bytes, bytes]) -> bytes:
        """Serializza `(iv, ct, tag)` in un unico buffer binario per `init_schema`."""
        iv, ct, tag = token
        return iv + tag + ct

    @classmethod
    def unpack_token(cls, packed: bytes) -> tuple[bytes, bytes, bytes]:
        """Deserializza il token di verifica in `(iv, ct, tag)`."""
        iv = packed[: cls._TOKEN_IV_LEN]
        tag = packed[cls._TOKEN_IV_LEN : cls._TOKEN_IV_LEN + cls._TOKEN_TAG_LEN]
        ct = packed[cls._TOKEN_IV_LEN + cls._TOKEN_TAG_LEN :]
        return iv, ct, tag

    def is_initialized(self) -> bool:
        """Verifica se il file SQLite esiste e contiene già la riga `vault_config`."""
        if not Path(self._db_path).exists():
            return False
        with self._transaction(write=False) as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'vault_config';"
            ).fetchone()
            if row is None:
                return False
            cfg = conn.execute("SELECT id FROM vault_config WHERE id = 1;").fetchone()
            return cfg is not None

    def init_schema(self, salt: bytes, tok: bytes) -> None:
        """Inizializza lo schema SQLite e salva esclusivamente sale e token di verifica (RF-01)."""
        with self._transaction(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    verify_token BLOB NOT NULL,
                    record_seq INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sections (
                    section_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    wrapped_dek BLOB,
                    dek_iv BLOB NOT NULL,
                    dek_tag BLOB NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'SHREDDED')),
                    is_honey INTEGER NOT NULL CHECK (is_honey IN (0, 1)) DEFAULT 0
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS encrypted_records (
                    record_id INTEGER PRIMARY KEY,
                    section_id INTEGER NOT NULL,
                    ciphertext BLOB NOT NULL,
                    iv BLOB NOT NULL,
                    tag BLOB NOT NULL,
                    FOREIGN KEY (section_id) REFERENCES sections(section_id)
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_records_section
                ON encrypted_records(section_id);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    caller_role TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    target_section TEXT NOT NULL,
                    outcome TEXT NOT NULL
                );
                """
            )
            existing = conn.execute("SELECT id FROM vault_config WHERE id = 1;").fetchone()
            if existing is not None:
                raise VaultInitializedError("Il vault risulta già inizializzato.")
            conn.execute(
                "INSERT INTO vault_config (id, salt, verify_token, record_seq) VALUES (1, ?, ?, 0);",
                (salt, tok),
            )

    def get_vault_auth_material(self) -> tuple[bytes, tuple[bytes, bytes, bytes]]:
        """Recupera sale e token di verifica `(iv, ct, tag)` dal database."""
        with self._transaction(write=False) as conn:
            row = conn.execute("SELECT salt, verify_token FROM vault_config WHERE id = 1;").fetchone()
            if row is None:
                raise SectionStateError("Vault non inizializzato.")
            return bytes(row["salt"]), self.unpack_token(bytes(row["verify_token"]))

    def get_pragmas_state(self) -> dict[str, int | str]:
        """Espone lo stato effettivo dei pragma di sicurezza per verifica RNF-11."""
        with self._transaction(write=False) as conn:
            sec_del = conn.execute("PRAGMA secure_delete;").fetchone()[0]
            j_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            f_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
            return {
                "secure_delete": int(sec_del),
                "journal_mode": str(j_mode).upper(),
                "foreign_keys": int(f_keys),
            }

    def create_section(self, m: SectionMetadata) -> int:
        """Registra una nuova sezione ordinaria o Honey-Section nei metadati (RF-03, RF-10)."""
        try:
            with self._transaction(write=True) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO sections (name, wrapped_dek, dek_iv, dek_tag, status, is_honey)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (
                        m.name,
                        m.wrapped_dek,
                        m.dek_iv,
                        m.dek_tag,
                        m.status.value,
                        1 if m.is_honey else 0,
                    ),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise SectionExistsError(f"La sezione '{m.name}' esiste già.") from exc

    @staticmethod
    def _row_to_section(row: sqlite3.Row) -> SectionMetadata:
        wrapped = bytes(row["wrapped_dek"]) if row["wrapped_dek"] is not None else None
        return SectionMetadata(
            section_id=int(row["section_id"]),
            name=str(row["name"]),
            wrapped_dek=wrapped,
            dek_iv=bytes(row["dek_iv"]),
            dek_tag=bytes(row["dek_tag"]),
            status=SectionStatus(str(row["status"])),
            is_honey=bool(row["is_honey"]),
        )

    def get_section_meta(self, n: str) -> SectionMetadata:
        """Carica in O(1) i metadati della sezione identificata dal nome `n`."""
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT section_id, name, wrapped_dek, dek_iv, dek_tag, status, is_honey
                FROM sections
                WHERE name = ?;
                """,
                (n,),
            ).fetchone()
            if row is None:
                raise SectionNotFoundError(f"Sezione '{n}' non trovata.")
            return self._row_to_section(row)

    def get_section_meta_by_id(self, section_id: int) -> SectionMetadata:
        """Carica in O(1) i metadati della sezione identificata da `section_id`."""
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT section_id, name, wrapped_dek, dek_iv, dek_tag, status, is_honey
                FROM sections
                WHERE section_id = ?;
                """,
                (section_id,),
            ).fetchone()
            if row is None:
                raise SectionNotFoundError(f"Sezione con ID {section_id} non trovata.")
            return self._row_to_section(row)

    def list_sections(self) -> list[SectionMetadata]:
        """Restituisce il catalogo ordinato di tutte le sezioni registrate."""
        with self._transaction(write=False) as conn:
            rows = conn.execute(
                """
                SELECT section_id, name, wrapped_dek, dek_iv, dek_tag, status, is_honey
                FROM sections
                ORDER BY section_id ASC;
                """
            ).fetchall()
            return [self._row_to_section(r) for r in rows]

    def set_section_status(self, n: str, st: SectionStatus) -> None:
        """Esegue la Fase 1 del Crypto-Shredding: transizione ACTIVE <-> REVOKED in O(1) (RF-11)."""
        if st == SectionStatus.SHREDDED:
            raise SectionStateError("Usare shred_section_dek per passare allo stato SHREDDED.")
        with self._transaction(write=True) as conn:
            row = conn.execute(
                "SELECT status FROM sections WHERE name = ?;",
                (n,),
            ).fetchone()
            if row is None:
                raise SectionNotFoundError(f"Sezione '{n}' non trovata.")
            current = SectionStatus(str(row["status"]))
            if current == SectionStatus.SHREDDED:
                raise SectionStateError(
                    f"La sezione '{n}' è SHREDDED in modo irreversibile e non può essere ripristinata."
                )
            conn.execute(
                "UPDATE sections SET status = ? WHERE name = ?;",
                (st.value, n),
            )

    def shred_section_dek(self, name: str) -> None:
        """Fase 2a Crypto-Shredding: sovrascrive la DEK con byte casuali e imposta SHREDDED (RF-12)."""
        with self._transaction(write=True) as conn:
            row = conn.execute(
                "SELECT status, length(wrapped_dek) AS dek_len FROM sections WHERE name = ?;",
                (name,),
            ).fetchone()
            if row is None:
                raise SectionNotFoundError(f"Sezione '{name}' non trovata.")
            current = SectionStatus(str(row["status"]))
            if current == SectionStatus.ACTIVE:
                raise SectionStateError(
                    f"La sezione '{name}' è ancora ACTIVE: eseguire prima la revoca logica (Fase 1)."
                )
            if current == SectionStatus.SHREDDED:
                raise SectionStateError(f"La sezione '{name}' è già in stato SHREDDED.")

            dek_len = int(row["dek_len"]) if row["dek_len"] else 32
            conn.execute(
                """
                UPDATE sections
                SET wrapped_dek = ?, dek_iv = ?, dek_tag = ?
                WHERE name = ?;
                """,
                (os.urandom(dek_len), os.urandom(12), os.urandom(16), name),
            )
            conn.execute(
                """
                UPDATE sections
                SET wrapped_dek = NULL, dek_iv = ?, dek_tag = ?, status = ?
                WHERE name = ?;
                """,
                (b"\x00" * 12, b"\x00" * 16, SectionStatus.SHREDDED.value, name),
            )

    def vacuum_shredded(self, sec_id: int) -> None:
        """Fase 2b del Crypto-Shredding: elimina i record orfani ed esegue VACUUM fisico (RF-13)."""
        with self._transaction(write=True) as conn:
            row = conn.execute(
                "SELECT status FROM sections WHERE section_id = ?;",
                (sec_id,),
            ).fetchone()
            if row is None:
                raise SectionNotFoundError(f"Sezione ID {sec_id} non trovata.")
            if SectionStatus(str(row["status"])) != SectionStatus.SHREDDED:
                raise SectionStateError(
                    "La bonifica fisica VACUUM è consentita solo su sezioni già SHREDDED."
                )
            conn.execute(
                "DELETE FROM encrypted_records WHERE section_id = ?;",
                (sec_id,),
            )

        conn = self._get_connection()
        conn.execute("VACUUM;")

    def persist_rotated_keys(
        self,
        new_salt: bytes,
        new_packed_token: bytes,
        sections: list[SectionMetadata],
    ) -> None:
        """Aggiorna atomicamente sale, token e DEK ricifrate durante la rotazione KEK (RF-19)."""
        with self._transaction(write=True) as conn:
            conn.execute(
                "UPDATE vault_config SET salt = ?, verify_token = ? WHERE id = 1;",
                (new_salt, new_packed_token),
            )
            for sec in sections:
                if sec.status != SectionStatus.SHREDDED and sec.wrapped_dek is not None:
                    conn.execute(
                        """
                        UPDATE sections
                        SET wrapped_dek = ?, dek_iv = ?, dek_tag = ?
                        WHERE section_id = ?;
                        """,
                        (sec.wrapped_dek, sec.dek_iv, sec.dek_tag, sec.section_id),
                    )

    def next_record_id(self) -> int:
        """Alloca atomicamente un identificativo monotòno mai riutilizzato per il binding AAD."""
        with self._transaction(write=True) as conn:
            conn.execute("UPDATE vault_config SET record_seq = record_seq + 1 WHERE id = 1;")
            row = conn.execute("SELECT record_seq FROM vault_config WHERE id = 1;").fetchone()
            if row is None:
                raise SectionStateError("Vault non inizializzato.")
            return int(row["record_seq"])

    def insert_record(self, r: EncryptedRecord) -> int:
        """Salva un nuovo EncryptedRecord in una transazione ACID (RF-05)."""
        with self._transaction(write=True) as conn:
            conn.execute(
                """
                INSERT INTO encrypted_records (record_id, section_id, ciphertext, iv, tag)
                VALUES (?, ?, ?, ?, ?);
                """,
                (r.record_id, r.section_id, r.ciphertext, r.iv, r.tag),
            )
            return r.record_id

    def get_record(self, rec_id: int) -> EncryptedRecord:
        """Recupera un singolo EncryptedRecord tramite `record_id`."""
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT record_id, section_id, ciphertext, iv, tag
                FROM encrypted_records
                WHERE record_id = ?;
                """,
                (rec_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Record ID {rec_id} non trovato.")
            return EncryptedRecord(
                record_id=int(row["record_id"]),
                section_id=int(row["section_id"]),
                ciphertext=bytes(row["ciphertext"]),
                iv=bytes(row["iv"]),
                tag=bytes(row["tag"]),
            )

    def update_record(self, r: EncryptedRecord) -> None:
        """Aggiorna `(ciphertext, iv, tag)` di un record esistente (RF-06)."""
        with self._transaction(write=True) as conn:
            cur = conn.execute(
                """
                UPDATE encrypted_records
                SET ciphertext = ?, iv = ?, tag = ?
                WHERE record_id = ? AND section_id = ?;
                """,
                (r.ciphertext, r.iv, r.tag, r.record_id, r.section_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Record ID {r.record_id} non trovato nella sezione {r.section_id}.")

    def delete_record(self, rec_id: int) -> None:
        """Rimuove un record attivando `PRAGMA secure_delete = ON` sullo spazio liberato (RF-06)."""
        with self._transaction(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM encrypted_records WHERE record_id = ?;",
                (rec_id,),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Record ID {rec_id} non trovato.")

    def fetch_records(self, sec_id: int, f: dict[str, object]) -> list[EncryptedRecord]:
        """Estrae i record cifrati della sezione `sec_id` con soli prepared statements (RNF-04)."""
        record_id = f.get("record_id")
        limit = f.get("limit")

        with self._transaction(write=False) as conn:
            cur = conn.cursor()
            cur.row_factory = None
            if isinstance(record_id, int):
                rows = cur.execute(
                    """
                    SELECT record_id, section_id, ciphertext, iv, tag
                    FROM encrypted_records
                    WHERE section_id = ? AND record_id = ?
                    ORDER BY record_id ASC;
                    """,
                    (sec_id, record_id),
                ).fetchall()
            elif isinstance(limit, int) and limit > 0:
                rows = cur.execute(
                    """
                    SELECT record_id, section_id, ciphertext, iv, tag
                    FROM encrypted_records
                    WHERE section_id = ?
                    ORDER BY record_id ASC
                    LIMIT ?;
                    """,
                    (sec_id, limit),
                ).fetchall()
            else:
                rows = cur.execute(
                    """
                    SELECT record_id, section_id, ciphertext, iv, tag
                    FROM encrypted_records
                    WHERE section_id = ?
                    ORDER BY record_id ASC;
                    """,
                    (sec_id,),
                ).fetchall()

            return [EncryptedRecord(r[0], r[1], r[2], r[3], r[4]) for r in rows]

    def count_records(self, sec_id: int | None = None) -> int:
        """Restituisce il conteggio dei record cifrati salvati (totale o per sezione)."""
        with self._transaction(write=False) as conn:
            if sec_id is None:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM encrypted_records;").fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM encrypted_records WHERE section_id = ?;",
                    (sec_id,),
                ).fetchone()
            return int(row["cnt"])

    def insert_audit(self, ev: AuditEvent) -> None:
        """Persiste immediatamente in transazione ACID una voce nell'Audit Log (RF-14)."""
        with self._transaction(write=True) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp_utc, session_id, caller_role, operation, target_section, outcome
                )
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    ev.timestamp_utc,
                    ev.session_id,
                    ev.caller_role,
                    ev.operation,
                    ev.target_section,
                    ev.outcome.value,
                ),
            )

    def query_audit_logs(
        self,
        outcome: AuditOutcome | None = None,
        start_utc: str | None = None,
        end_utc: str | None = None,
    ) -> list[AuditEvent]:
        """Consulta le voci dell'Audit Log con filtri opzionali su esito e finestra temporale."""
        out_val = outcome.value if outcome is not None else None
        with self._transaction(write=False) as conn:
            rows = conn.execute(
                """
                SELECT timestamp_utc, session_id, caller_role, operation, target_section, outcome
                FROM audit_logs
                WHERE (? IS NULL OR outcome = ?)
                  AND (? IS NULL OR timestamp_utc >= ?)
                  AND (? IS NULL OR timestamp_utc <= ?)
                ORDER BY audit_id ASC;
                """,
                (out_val, out_val, start_utc, start_utc, end_utc, end_utc),
            ).fetchall()
            return [
                AuditEvent(
                    timestamp_utc=str(r["timestamp_utc"]),
                    session_id=str(r["session_id"]),
                    caller_role=str(r["caller_role"]),
                    operation=str(r["operation"]),
                    target_section=str(r["target_section"]),
                    outcome=AuditOutcome(str(r["outcome"])),
                )
                for r in rows
            ]
