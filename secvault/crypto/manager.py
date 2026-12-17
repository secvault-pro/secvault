"""Gestore della gerarchia crittografica Envelope Encryption KEK/DEK (NIST SP 800-57)."""

from __future__ import annotations

import os
from dataclasses import replace

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from secvault.common.exceptions import (
    AccessDeniedError,
    AuthenticationError,
    VaultLockedError,
)
from secvault.common.models import EncryptedRecord, SectionMetadata, SectionStatus
from secvault.crypto.strategy import AESGCMStrategy, CipherStrategy


class CryptoManager:
    """Gestisce derivazione KEK, incapsulamento DEK, cifratura record e zeroizzazione RAM."""

    SALT_LEN: int = 16
    KEY_LEN: int = 32
    DEFAULT_ITERATIONS: int = 600_000
    _VERIFY_CHALLENGE: bytes = b"SECVAULT_VERIFICATION_TOKEN_V1"
    _VERIFY_AAD: bytes = b"vault:kek_verification"

    def __init__(
        self,
        strategy: CipherStrategy | None = None,
        iterations: int = DEFAULT_ITERATIONS,
    ) -> None:
        if iterations < 100_000:
            raise ValueError("Il numero di iterazioni PBKDF2 deve essere almeno 100.000.")
        self._kek: bytearray | None = None
        self._strategy: CipherStrategy = strategy if strategy is not None else AESGCMStrategy()
        self._iterations: int = iterations

    @property
    def is_unlocked(self) -> bool:
        """Indica se la KEK è attualmente presente in memoria volatile."""
        return self._kek is not None and any(b != 0 for b in self._kek)

    @property
    def iterations(self) -> int:
        """Numero di iterazioni configurate per PBKDF2-HMAC-SHA256."""
        return self._iterations

    @staticmethod
    def generate_salt() -> bytes:
        """Genera un sale crittografico a 128 bit tramite CSPRNG di sistema (RF-01, RNF-02)."""
        return os.urandom(CryptoManager.SALT_LEN)

    def zeroize(self, buf: bytearray) -> None:
        """Sovrascrive esplicitamente con 0x00 ogni byte di un buffer mutabile (RNF-03)."""
        if isinstance(buf, bytearray):
            for idx in range(len(buf)):
                buf[idx] = 0

    def _kdf(self, pw: str, salt: bytes) -> bytearray:
        if not pw or not pw.strip():
            raise ValueError("La Master Password non può essere vuota.")
        if len(salt) != self.SALT_LEN:
            raise ValueError(f"Il sale deve essere lungo {self.SALT_LEN} byte.")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self.KEY_LEN,
            salt=salt,
            iterations=self._iterations,
        )
        return bytearray(kdf.derive(pw.encode("utf-8")))

    def derive_kek(self, pw: str, salt: bytes) -> None:
        """Deriva la KEK a 256 bit in un bytearray in RAM, azzerando eventuali chiavi pregresse."""
        new_kek = self._kdf(pw, salt)
        if self._kek is not None:
            self.zeroize(self._kek)
        self._kek = new_kek

    def create_verification_token(self) -> tuple[bytes, bytes, bytes]:
        """Genera il token autenticato `(iv, ct, tag)` per validare la KEK senza salvarla (RF-01)."""
        kek = self._require_kek()
        return self._strategy.encrypt(kek, self._VERIFY_CHALLENGE, self._VERIFY_AAD)

    def verify_password_against_token(
        self,
        pw: str,
        salt: bytes,
        token: tuple[bytes, bytes, bytes],
    ) -> bytearray:
        """Verifica la Master Password sul token salvato; azzera il buffer in caso di errore."""
        candidate = self._kdf(pw, salt)
        tok_iv, tok_ct, tok_tag = token
        try:
            pt = self._strategy.decrypt(candidate, tok_iv, tok_ct, tok_tag, self._VERIFY_AAD)
            if pt != self._VERIFY_CHALLENGE:
                self.zeroize(candidate)
                raise AuthenticationError("Master Password non valida.")
            return candidate
        except InvalidTag as exc:
            self.zeroize(candidate)
            raise AuthenticationError("Master Password non valida.") from exc

    def unlock_with_token(
        self,
        pw: str,
        salt: bytes,
        token: tuple[bytes, bytes, bytes],
    ) -> None:
        """Verifica la Master Password e mantiene la KEK sbloccata in RAM (RF-02)."""
        verified = self.verify_password_against_token(pw, salt, token)
        if self._kek is not None:
            self.zeroize(self._kek)
        self._kek = verified

    def lock_vault(self) -> None:
        """Azzera immediatamente il buffer della KEK in RAM e blocca il vault (RF-02, RNF-03)."""
        if self._kek is not None:
            self.zeroize(self._kek)
            self._kek = None

    def _require_kek(self) -> bytearray:
        if self._kek is None or not any(b != 0 for b in self._kek):
            raise VaultLockedError("Il vault è bloccato: sbloccare la KEK prima di procedere.")
        return self._kek

    @staticmethod
    def _dek_aad(section_name: str) -> bytes:
        return f"dek:{section_name}".encode()

    def generate_wrapped_dek(self, section_name: str = "") -> tuple[bytes, bytes, bytes]:
        """Genera una DEK a 256 bit, la cifra sotto KEK e azzera la DEK temporanea (RF-03)."""
        kek = self._require_kek()
        raw_dek = bytearray(os.urandom(self.KEY_LEN))
        try:
            iv, wrapped_dek, tag = self._strategy.encrypt(
                kek,
                bytes(raw_dek),
                self._dek_aad(section_name),
            )
            return wrapped_dek, iv, tag
        finally:
            self.zeroize(raw_dek)

    def unwrap_dek(self, m: SectionMetadata) -> bytearray:
        """Decifra on-demand la DEK della sezione `m` restituendo un `bytearray` mutabile (RF-09)."""
        kek = self._require_kek()
        if m.status == SectionStatus.SHREDDED or m.wrapped_dek is None:
            raise AccessDeniedError(f"La chiave della sezione '{m.name}' è stata distrutta (SHREDDED).")
        try:
            raw = self._strategy.decrypt(
                kek,
                m.dek_iv,
                m.wrapped_dek,
                m.dek_tag,
                self._dek_aad(m.name),
            )
            return bytearray(raw)
        except InvalidTag as exc:
            raise AccessDeniedError(f"Impossibile decifrare la DEK della sezione '{m.name}'.") from exc

    def encrypt_record(
        self,
        dek: bytearray,
        aad: bytes,
        data: bytes,
    ) -> tuple[bytes, bytes, bytes]:
        """Cifra il payload `data` con `dek` e `aad`, restituendo `(iv, ciphertext, tag)` (RF-05)."""
        self._require_kek()
        return self._strategy.encrypt(dek, data, aad)

    def decrypt_record(self, dek: bytearray, rec: EncryptedRecord) -> bytes:
        """Verifica `AAD` e tag GCM del record `rec` e restituisce il plaintext (RF-07, RF-09)."""
        self._require_kek()
        return self._strategy.decrypt(dek, rec.iv, rec.ciphertext, rec.tag, rec.build_aad())

    def decrypt_records_batch(
        self,
        dek: bytearray,
        records: list[EncryptedRecord],
    ) -> list[bytes]:
        """Verifica `AAD` e tag GCM di una lista di record con singola espansione chiave."""
        self._require_kek()
        items = [(r.iv, r.ciphertext, r.tag, r.build_aad()) for r in records]
        return self._strategy.decrypt_batch(dek, items)

    def rotate_kek(
        self,
        old_pw: str,
        new_pw: str,
        sections: list[SectionMetadata],
        old_salt: bytes | None = None,
        old_token: tuple[bytes, bytes, bytes] | None = None,
    ) -> list[SectionMetadata]:
        """Ruota la Master Password ricifrando in O(M) le sole DEK non distrutte (RF-19).

        Se `old_salt` e `old_token` sono forniti, autentica esplicitamente `old_pw` contro il
        token persistito; altrimenti richiede che il vault sia sbloccato e verifica `old_pw`
        derivandola con un sale fresco qualora gestito dal chiamante. Aggiorna `self._kek`
        alla nuova chiave derivata (gli artefatti di nuovo sale/token sono generabili subito dopo
        tramite `last_rotation_artifacts`).
        """
        if not new_pw or not new_pw.strip():
            raise ValueError("La nuova Master Password non può essere vuota.")

        old_kek: bytearray | None = None
        new_kek: bytearray | None = None
        try:
            if old_salt is not None and old_token is not None:
                old_kek = self.verify_password_against_token(old_pw, old_salt, old_token)
            else:
                current = self._require_kek()
                old_kek = bytearray(current)

            new_salt = self.generate_salt()
            new_kek = self._kdf(new_pw, new_salt)

            updated_sections: list[SectionMetadata] = []
            for sec in sections:
                if sec.status == SectionStatus.SHREDDED or sec.wrapped_dek is None:
                    updated_sections.append(sec)
                    continue

                dek_buf: bytearray | None = None
                try:
                    raw_dek = self._strategy.decrypt(
                        old_kek,
                        sec.dek_iv,
                        sec.wrapped_dek,
                        sec.dek_tag,
                        self._dek_aad(sec.name),
                    )
                    dek_buf = bytearray(raw_dek)
                    new_iv, new_wrapped, new_tag = self._strategy.encrypt(
                        new_kek,
                        bytes(dek_buf),
                        self._dek_aad(sec.name),
                    )
                    updated_sections.append(
                        replace(
                            sec,
                            wrapped_dek=new_wrapped,
                            dek_iv=new_iv,
                            dek_tag=new_tag,
                        )
                    )
                except InvalidTag as exc:
                    raise AuthenticationError(
                        f"Impossibile ricifrare la DEK della sezione '{sec.name}'."
                    ) from exc
                finally:
                    if dek_buf is not None:
                        self.zeroize(dek_buf)

            if self._kek is not None:
                self.zeroize(self._kek)
            self._kek = bytearray(new_kek)
            new_token = self.create_verification_token()
            self._last_rotation_bundle: tuple[bytes, tuple[bytes, bytes, bytes]] = (
                new_salt,
                new_token,
            )
            return updated_sections
        finally:
            if old_kek is not None:
                self.zeroize(old_kek)
            if new_kek is not None:
                self.zeroize(new_kek)

    @property
    def last_rotation_bundle(self) -> tuple[bytes, tuple[bytes, bytes, bytes]]:
        """Restituisce `(new_salt, new_token)` generati dall'ultima esecuzione di `rotate_kek`."""
        return self._last_rotation_bundle
