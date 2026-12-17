"""Pattern GoF Strategy per la cifratura autenticata AEAD (RNF-02, RNF-13)."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CipherStrategy(ABC):
    """Interfaccia astratta per algoritmi di cifratura autenticata con dati associati (AEAD)."""

    @abstractmethod
    def encrypt(self, k: bytearray, p: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
        """Cifra il plaintext `p` con chiave `k` e `aad`, restituendo `(iv, ciphertext, tag)`."""

    @abstractmethod
    def decrypt(self, k: bytearray, iv: bytes, c: bytes, t: bytes, aad: bytes) -> bytes:
        """Verifica il tag e l'`aad` e decifra `c`, oppure solleva `InvalidTag`."""

    def decrypt_batch(
        self,
        k: bytearray,
        items: list[tuple[bytes, bytes, bytes, bytes]],
    ) -> list[bytes]:
        """Decifra una sequenza di tuple `(iv, c, t, aad)` con la medesima chiave di sezione."""
        return [self.decrypt(k, iv, c, t, aad) for iv, c, t, aad in items]


class AESGCMStrategy(CipherStrategy):
    """Implementazione NIST SP 800-38D basata su AES-256-GCM (IV 96 bit, Tag 128 bit)."""

    KEY_LEN: int = 32
    IV_LEN: int = 12
    TAG_LEN: int = 16

    def _validate_key(self, k: bytearray) -> None:
        if not isinstance(k, (bytearray, bytes)) or len(k) != self.KEY_LEN:
            raise ValueError(f"AES-256-GCM richiede una chiave da {self.KEY_LEN} byte.")

    def encrypt(self, k: bytearray, p: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
        """Genera un IV CSPRNG a 96 bit e produce `(iv, ciphertext, tag)`."""
        self._validate_key(k)
        iv = os.urandom(self.IV_LEN)
        aead = AESGCM(bytes(k))
        ct_and_tag = aead.encrypt(iv, p, aad)
        ciphertext = ct_and_tag[: -self.TAG_LEN]
        tag = ct_and_tag[-self.TAG_LEN :]
        return iv, ciphertext, tag

    def decrypt(self, k: bytearray, iv: bytes, c: bytes, t: bytes, aad: bytes) -> bytes:
        """Verifica l'integrità a 128 bit su `(iv, c, t, aad)` e restituisce il plaintext."""
        self._validate_key(k)
        if len(iv) != self.IV_LEN or len(t) != self.TAG_LEN:
            raise InvalidTag()
        aead = AESGCM(bytes(k))
        return aead.decrypt(iv, c + t, aad)

    def decrypt_batch(
        self,
        k: bytearray,
        items: list[tuple[bytes, bytes, bytes, bytes]],
    ) -> list[bytes]:
        """Inizializza un'unica istanza AESGCM effimera per l'intero lotto di record."""
        self._validate_key(k)
        aead = AESGCM(bytes(k))
        plaintexts: list[bytes] = []
        for iv, c, t, aad in items:
            if len(iv) != self.IV_LEN or len(t) != self.TAG_LEN:
                raise InvalidTag()
            plaintexts.append(aead.decrypt(iv, c + t, aad))
        return plaintexts
