import os
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

import encrypt_media as em

# ---------------------------------------------------------------------------
# derive_key
# ---------------------------------------------------------------------------

def test_derive_key_returns_32_bytes_and_is_deterministic():
    salt = b"0123456789abcdef"
    key1 = em.derive_key("my-secret", salt)
    key2 = em.derive_key("my-secret", salt)

    assert isinstance(key1, bytes)
    assert len(key1) == 32
    assert key1 == key2


def test_derive_key_differs_for_different_password_or_salt():
    salt1 = b"0123456789abcdef"
    salt2 = b"fedcba9876543210"

    assert em.derive_key("password-a", salt1) != em.derive_key("password-b", salt1)
    assert em.derive_key("password-a", salt1) != em.derive_key("password-a", salt2)


# ---------------------------------------------------------------------------
# build_nonce
# ---------------------------------------------------------------------------

def test_build_nonce_length_and_counter_uniqueness():
    base_nonce = b"\x00" * em.NONCE_SIZE
    n0 = em.build_nonce(base_nonce, 0)
    n1 = em.build_nonce(base_nonce, 1)
    n256 = em.build_nonce(base_nonce, 256)

    assert len(n0) == em.NONCE_SIZE
    assert n0 == base_nonce
    assert n1 != n0
    assert n1[-1] == 1
    assert n256[-2:] == b"\x01\x00"


def test_build_nonce_xors_only_last_8_bytes():
    base_nonce = bytes(range(em.NONCE_SIZE))
    nonce = em.build_nonce(base_nonce, 0x1122334455667788)

    # First 4 bytes (12 - 8 = 4) stay untouched
    assert nonce[:4] == base_nonce[:4]
    # Last 8 bytes are XORed with big-endian counter
    expected_tail = bytes(
        a ^ b for a, b in zip(base_nonce[4:], struct.pack(">Q", 0x1122334455667788))
    )
    assert nonce[4:] == expected_tail


# ---------------------------------------------------------------------------
# encrypt_media & decrypt_media
# ---------------------------------------------------------------------------

def test_encrypt_and_decrypt_roundtrip_single_chunk(tmp_path: Path, capsys):
    src = tmp_path / "photo.JPG"
    enc = tmp_path / "photo.enc"
    dec = tmp_path / "restored.jpg"
    payload = b"\xff\xd8\xff\xe0" + b"sample-jpeg-bytes" * 100
    src.write_bytes(payload)

    em.encrypt_media(src, enc, "s3cr3t")
    enc_out = capsys.readouterr().out
    assert enc.exists()
    assert enc.read_bytes().startswith(em.MAGIC)
    assert "Encrypting:" in enc_out
    assert f"Done -> {enc}" in enc_out

    em.decrypt_media(enc, dec, "s3cr3t")
    dec_out = capsys.readouterr().out
    assert dec.read_bytes() == payload
    assert f"Done -> {dec}" in dec_out


def test_encrypt_and_decrypt_multi_chunk(tmp_path: Path, monkeypatch):
    # Shrink CHUNK_SIZE so we test multi-chunk encryption/decryption quickly
    monkeypatch.setattr(em, "CHUNK_SIZE", 1024)

    src = tmp_path / "video.mp4"
    enc = tmp_path / "video.enc"
    dec = tmp_path / "video_out.mp4"
    payload = os.urandom(2500)  # 3 chunks: 1024 + 1024 + 452
    src.write_bytes(payload)

    em.encrypt_media(src, enc, "video-pass")
    em.decrypt_media(enc, dec, "video-pass")

    assert dec.read_bytes() == payload


def test_encrypt_empty_file(tmp_path: Path):
    src = tmp_path / "empty.png"
    enc = tmp_path / "empty.enc"
    dec = tmp_path / "empty_out.png"
    src.write_bytes(b"")

    em.encrypt_media(src, enc, "pw")
    em.decrypt_media(enc, dec, "pw")

    assert dec.exists()
    assert dec.read_bytes() == b""


def test_decrypt_restores_extension_when_omitted(tmp_path: Path):
    src = tmp_path / "clip.mov"
    enc = tmp_path / "clip.enc"
    dec_no_ext = tmp_path / "recovered_clip"
    src.write_bytes(b"fake-mov-data")

    em.encrypt_media(src, enc, "pw")
    em.decrypt_media(enc, dec_no_ext, "pw")

    restored = tmp_path / "recovered_clip.mov"
    assert restored.exists()
    assert restored.read_bytes() == b"fake-mov-data"


def test_encrypt_raises_when_extension_too_long(tmp_path: Path):
    long_ext = "." + "a" * em.EXT_BYTES
    src = tmp_path / f"file{long_ext}"
    enc = tmp_path / "out.enc"
    src.write_bytes(b"data")

    with pytest.raises(ValueError, match="extension is too long"):
        em.encrypt_media(src, enc, "pw")


def test_decrypt_wrong_password_raises_value_error(tmp_path: Path):
    src = tmp_path / "pic.png"
    enc = tmp_path / "pic.enc"
    dec = tmp_path / "out.png"
    src.write_bytes(b"secret-image-bytes")

    em.encrypt_media(src, enc, "right-password")

    with pytest.raises(ValueError, match="wrong password or tampered data"):
        em.decrypt_media(enc, dec, "wrong-password")


def test_decrypt_tampered_ciphertext_raises_value_error(tmp_path: Path):
    src = tmp_path / "pic.png"
    enc = tmp_path / "pic.enc"
    dec = tmp_path / "out.png"
    src.write_bytes(b"secret-image-bytes" * 10)

    em.encrypt_media(src, enc, "pw")

    tampered = bytearray(enc.read_bytes())
    tampered[-1] ^= 0xFF
    enc.write_bytes(bytes(tampered))

    with pytest.raises(ValueError, match="wrong password or tampered data"):
        em.decrypt_media(enc, dec, "pw")


@pytest.mark.parametrize(
    "raw_bytes,expected_match",
    [
        (b"NOT_MENC_HEADER_DATA", "Invalid file format"),
        (em.MAGIC + b"short", "Corrupted or truncated header"),
        (
            em.MAGIC + b"0" * 16 + b"1" * 12 + struct.pack(">B", 5) + b".jpg",
            "Corrupted extension in header",
        ),
    ],
)
def test_decrypt_invalid_headers(tmp_path: Path, raw_bytes: bytes, expected_match: str):
    enc = tmp_path / "bad.enc"
    dec = tmp_path / "out.bin"
    enc.write_bytes(raw_bytes)

    with pytest.raises(ValueError, match=expected_match):
        em.decrypt_media(enc, dec, "pw")


def test_decrypt_truncated_chunk_length_and_body(tmp_path: Path):
    src = tmp_path / "pic.jpg"
    enc = tmp_path / "pic.enc"
    dec = tmp_path / "out.jpg"
    src.write_bytes(b"hello world")
    em.encrypt_media(src, enc, "pw")

    full_bytes = enc.read_bytes()

    # Truncate inside the 4-byte chunk length prefix
    trunc_len_path = tmp_path / "trunc_len.enc"
    trunc_len_path.write_bytes(full_bytes[:-2])
    with pytest.raises(ValueError, match="Truncated chunk length prefix"):
        em.decrypt_media(trunc_len_path, dec, "pw")

    # Truncate inside the encrypted chunk body
    trunc_body_path = tmp_path / "trunc_body.enc"
    trunc_body_path.write_bytes(full_bytes[:-1])
    with pytest.raises(ValueError, match="Truncated or corrupted encrypted chunk"):
        em.decrypt_media(trunc_body_path, dec, "pw")


# ---------------------------------------------------------------------------
# path_walker
# ---------------------------------------------------------------------------

def test_path_walker_dry_run_does_not_encrypt(tmp_path: Path, capsys):
    sub = tmp_path / "nested"
    sub.mkdir()
    match_file = sub / "clip.mp4"
    ignored_file = sub / "notes.txt"
    match_file.write_bytes(b"video")
    ignored_file.write_bytes(b"text")

    em.path_walker(tmp_path, [".mp4"], "pw", apply=False)
    out = capsys.readouterr().out

    assert f"Inside walker: {tmp_path} -- False" in out
    assert "Ignoring file" in out
    assert not (sub / "clip.enc").exists()


def test_path_walker_apply_encrypts_matching_files_recursively(tmp_path: Path, capsys):
    sub = tmp_path / "nested"
    sub.mkdir()
    f1 = tmp_path / "a.jpg"
    f2 = sub / "b.png"
    f3 = sub / "c.txt"
    f1.write_bytes(b"jpg-data")
    f2.write_bytes(b"png-data")
    f3.write_bytes(b"txt-data")

    em.path_walker(tmp_path, [".jpg", ".png"], "folder-pw", apply=True)
    out = capsys.readouterr().out

    assert "Encrypting" in out
    assert "Ignoring file" in out
    assert (tmp_path / "a.enc").exists()
    assert (sub / "b.enc").exists()
    assert not (sub / "c.enc").exists()

    restored = tmp_path / "a_restored.jpg"
    em.decrypt_media(tmp_path / "a.enc", restored, "folder-pw")
    assert restored.read_bytes() == b"jpg-data"


# ---------------------------------------------------------------------------
# main (CLI)
# ---------------------------------------------------------------------------

def test_main_encrypt_subcommand(tmp_path: Path, monkeypatch):
    src = tmp_path / "img.png"
    enc = tmp_path / "img.enc"
    src.write_bytes(b"png-bytes")

    monkeypatch.setattr(
        "sys.argv",
        ["encrypt_media.py", "encrypt", str(src), str(enc), "--password", "pw"],
    )
    em.main()
    assert enc.exists()


def test_main_decrypt_subcommand(tmp_path: Path, monkeypatch):
    src = tmp_path / "img.png"
    enc = tmp_path / "img.enc"
    dec = tmp_path / "img_out.png"
    src.write_bytes(b"png-bytes")
    em.encrypt_media(src, enc, "pw")

    monkeypatch.setattr(
        "sys.argv",
        ["encrypt_media.py", "decrypt", str(enc), str(dec), "--password", "pw"],
    )
    em.main()
    assert dec.read_bytes() == b"png-bytes"


def test_main_encryptd_subcommand(tmp_path: Path, monkeypatch):
    photo = tmp_path / "pic.jpg"
    photo.write_bytes(b"jpg-bytes")

    monkeypatch.setattr(
        "sys.argv",
        [
            "encrypt_media.py",
            "encryptd",
            str(tmp_path),
            "--extensions",
            ".jpg",
            "--password",
            "pw",
            "--apply",
        ],
    )
    em.main()
    assert (tmp_path / "pic.enc").exists()


@pytest.mark.parametrize(
    "subcmd_args",
    [
        ["encryptd", "nonexistent_dir", "--password", "pw"],
        ["encrypt", "nonexistent_file.mp4", "out.enc", "--password", "pw"],
        ["decrypt", "nonexistent_file.enc", "out.mp4", "--password", "pw"],
    ],
)
def test_main_missing_input_exits_with_error(tmp_path: Path, monkeypatch, subcmd_args):
    args = [
        "encrypt_media.py",
        subcmd_args[0],
        str(tmp_path / subcmd_args[1]),
        *subcmd_args[2:],
    ]
    monkeypatch.setattr("sys.argv", args)

    with pytest.raises(SystemExit) as exc_info:
        em.main()

    assert "does not exist" in str(exc_info.value)


def test_main_value_error_converts_to_system_exit(tmp_path: Path, monkeypatch):
    bad_enc = tmp_path / "corrupt.enc"
    bad_enc.write_bytes(b"INVALID")

    monkeypatch.setattr(
        "sys.argv",
        [
            "encrypt_media.py",
            "decrypt",
            str(bad_enc),
            str(tmp_path / "out.bin"),
            "--password",
            "pw",
        ],
    )

    with pytest.raises(SystemExit) as exc_info:
        em.main()

    assert "Error:" in str(exc_info.value)