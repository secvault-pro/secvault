"""Unit test del modulo crittografico: Strategy AEAD, KEK/DEK, rotazione KEK e zeroize RAM."""

from __future__ import annotations

import pytest

from secvault.common.exceptions import (
    AccessDeniedError,
    AuthenticationError,
    InvalidTag,
    VaultLockedError,
)
from secvault.common.models import EncryptedRecord, SectionMetadata, SectionStatus
from secvault.crypto.manager import CryptoManager
from secvault.crypto.strategy import AESGCMStrategy, CipherStrategy


class DummyXorStrategy(CipherStrategy):
    """Strategia fittizia per verificare l'intercambiabilità del pattern GoF Strategy (RNF-13)."""

    def encrypt(self, k: bytearray, p: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
        iv = b"\x01" * 12
        ct = bytes(b ^ k[i % len(k)] for i, b in enumerate(p))
        tag = aad[:16].ljust(16, b"\x00")
        return iv, ct, tag

    def decrypt(self, k: bytearray, iv: bytes, c: bytes, t: bytes, aad: bytes) -> bytes:
        expected_tag = aad[:16].ljust(16, b"\x00")
        if t != expected_tag or len(iv) != 12:
            raise InvalidTag()
        return bytes(b ^ k[i % len(k)] for i, b in enumerate(c))


def test_nist_cryptographic_parameters_rnf02() -> None:
    """Verifica dimensioni NIST/OWASP di sale, chiavi, IV, tag e iterazioni PBKDF2 (RNF-02)."""
    cm = CryptoManager()
    assert cm.SALT_LEN == 16
    assert cm.KEY_LEN == 32
    assert cm.iterations >= 600_000

    salt = cm.generate_salt()
    assert len(salt) == 16

    strat = AESGCMStrategy()
    key = bytearray(b"\x42" * 32)
    iv, ct, tag = strat.encrypt(key, b"payload-segreto", b"sec:1|rec:1")
    assert len(iv) == 12
    assert len(tag) == 16
    assert ct != b"payload-segreto"
    assert strat.decrypt(key, iv, ct, tag, b"sec:1|rec:1") == b"payload-segreto"


def test_strategy_pattern_substitution_rnf13() -> None:
    """Verifica che CryptoManager possa operare con qualunque implementazione di CipherStrategy."""
    cm = CryptoManager(strategy=DummyXorStrategy(), iterations=100_000)
    salt = cm.generate_salt()
    cm.derive_kek("PassphraseTest!1", salt)
    wrapped, iv, tag = cm.generate_wrapped_dek("SezioneTest")
    meta = SectionMetadata(1, "SezioneTest", wrapped, iv, tag)
    dek = cm.unwrap_dek(meta)
    rec_iv, rec_ct, rec_tag = cm.encrypt_record(
        dek,
        EncryptedRecord.format_aad(1, 7),
        b"dato-test",
    )
    rec = EncryptedRecord(7, 1, rec_ct, rec_iv, rec_tag)
    assert cm.decrypt_record(dek, rec) == b"dato-test"


def test_kek_unlock_lock_and_ram_zeroization_rf02_rnf03() -> None:
    """Verifica verifica token, blocco manuale e sovrascrittura 0x00 dei bytearray in RAM."""
    cm = CryptoManager(iterations=120_000)
    salt = cm.generate_salt()
    cm.derive_kek("MasterPass#2026", salt)
    token = cm.create_verification_token()
    assert cm.is_unlocked is True

    # Riferimento diretto al buffer mutabile interno prima del blocco
    internal_kek_ref = cm._kek
    assert isinstance(internal_kek_ref, bytearray)
    assert any(b != 0 for b in internal_kek_ref)

    cm.lock_vault()
    assert cm.is_unlocked is False
    # Verifica che il bytearray originale sia stato sovrascritto con tutti zeri in-place
    assert all(b == 0 for b in internal_kek_ref)

    with pytest.raises(VaultLockedError):
        cm.generate_wrapped_dek("Dati_Clinici")

    # Sblocco con password errata -> AuthenticationError
    with pytest.raises(AuthenticationError):
        cm.unlock_with_token("PasswordSbagliata", salt, token)
    assert cm.is_unlocked is False

    # Sblocco con password corretta -> successo
    cm.unlock_with_token("MasterPass#2026", salt, token)
    assert cm.is_unlocked is True


def test_multi_dek_isolation_and_kek_rotation_rf03_rf19() -> None:
    """Verifica isolamento tra DEK di sezioni distinte e rotazione KEK in O(M)."""
    cm = CryptoManager(iterations=120_000)
    salt = cm.generate_salt()
    cm.derive_kek("OldMaster!2026", salt)
    old_token = cm.create_verification_token()

    w1, iv1, t1 = cm.generate_wrapped_dek("Sez_A")
    w2, iv2, t2 = cm.generate_wrapped_dek("Sez_B")
    assert w1 != w2 and iv1 != iv2

    sec_a = SectionMetadata(1, "Sez_A", w1, iv1, t1, SectionStatus.ACTIVE)
    sec_b = SectionMetadata(2, "Sez_B", w2, iv2, t2, SectionStatus.REVOKED)
    sec_shred = SectionMetadata(3, "Sez_C", None, b"\x00" * 12, b"\x00" * 16, SectionStatus.SHREDDED)

    dek_a = cm.unwrap_dek(sec_a)
    dek_b = cm.unwrap_dek(sec_b)
    assert dek_a != dek_b

    aad = EncryptedRecord.format_aad(1, 1)
    r_iv, r_ct, r_tag = cm.encrypt_record(dek_a, aad, b"segreto-A")
    rec_a = EncryptedRecord(1, 1, r_ct, r_iv, r_tag)

    # La DEK della sezione B non può decifrare un record della sezione A
    with pytest.raises(InvalidTag):
        cm.decrypt_record(dek_b, rec_a)

    cm.zeroize(dek_a)
    cm.zeroize(dek_b)
    assert all(b == 0 for b in dek_a)

    # Rotazione Master Password (RF-19)
    rotated = cm.rotate_kek(
        old_pw="OldMaster!2026",
        new_pw="NewMaster!2027",
        sections=[sec_a, sec_b, sec_shred],
        old_salt=salt,
        old_token=old_token,
    )
    new_salt, new_token = cm.last_rotation_bundle

    # La vecchia passphrase deve essere respinta
    with pytest.raises(AuthenticationError):
        cm.unlock_with_token("OldMaster!2026", new_salt, new_token)

    # La nuova passphrase sblocca il vault e i record preesistenti restano leggibili
    cm.unlock_with_token("NewMaster!2027", new_salt, new_token)
    dek_a_after = cm.unwrap_dek(rotated[0])
    assert cm.decrypt_record(dek_a_after, rec_a) == b"segreto-A"
    cm.zeroize(dek_a_after)

    # La sezione SHREDDED resta indecifrabile
    with pytest.raises(AccessDeniedError):
        cm.unwrap_dek(rotated[2])
