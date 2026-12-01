import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encrypt_media import (
    MAGIC,
    NONCE_SIZE,
    SALT_SIZE,
    build_nonce,
    decrypt_media,
    derive_key,
    path_walker,
)


class PathWalkerTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

        # Create a small directory tree:
        # root/
        #   a.mp4
        #   b.png
        #   c.txt
        #   sub/
        #     d.mp4
        #     e.jpg
        (self.root / "a.mp4").write_bytes(b"video")
        (self.root / "b.png").write_bytes(b"image")
        (self.root / "c.txt").write_bytes(b"text")

        sub = self.root / "sub"
        sub.mkdir()
        (sub / "d.mp4").write_bytes(b"video2")
        (sub / "e.jpg").write_bytes(b"image2")

    def tearDown(self):
        self.tmpdir.cleanup()

    @patch("src.encrypt_media.encrypt_media")
    def test_apply_true_encrypts_matching_files(self, mock_encrypt):
        extensions = [".mp4", ".png", ".jpg"]
        password = "secret"

        path_walker(self.root, extensions, password, apply=True)

        # Expect 4 matching files: a.mp4, b.png, sub/d.mp4, sub/e.jpg
        self.assertEqual(mock_encrypt.call_count, 4)

        # Spot-check one call to ensure output path is <stem>.enc
        called_outputs = {call.args[1] for call in mock_encrypt.call_args_list}
        self.assertIn(self.root / "a.enc", called_outputs)
        self.assertIn(self.root / "sub" / "d.enc", called_outputs)

    @patch("src.encrypt_media.encrypt_media")
    def test_apply_false_does_not_encrypt(self, mock_encrypt):
        extensions = [".mp4", ".png", ".jpg"]
        password = "secret"

        path_walker(self.root, extensions, password, apply=False)

        mock_encrypt.assert_not_called()

    @patch("src.encrypt_media.encrypt_media")
    def test_non_matching_extensions_are_ignored(self, mock_encrypt):
        extensions = [".mp4"]
        password = "secret"

        path_walker(self.root, extensions, password, apply=True)

        # Only a.mp4 and sub/d.mp4 should match
        self.assertEqual(mock_encrypt.call_count, 2)

        called_inputs = {call.args[0] for call in mock_encrypt.call_args_list}
        self.assertIn(self.root / "a.mp4", called_inputs)
        self.assertIn(self.root / "sub" / "d.mp4", called_inputs)

    @patch("src.encrypt_media.encrypt_media")
    def test_non_file_entries_are_ignored(self, mock_encrypt):
        # Add an empty directory that should not be treated as a file
        (self.root / "empty_dir").mkdir()

        extensions = [".mp4", ".png", ".jpg"]
        password = "secret"

        path_walker(self.root, extensions, password, apply=True)

        # Still only the 4 real files should be encrypted
        self.assertEqual(mock_encrypt.call_count, 4)

    @patch("src.encrypt_media.encrypt_media")
    def test_password_is_forwarded_to_encrypt_media(self, mock_encrypt):
        extensions = [".mp4"]
        password = "hunter2"

        path_walker(self.root, extensions, password, apply=True)

        for call in mock_encrypt.call_args_list:
            self.assertEqual(call.args[2], password)

    @staticmethod
    def _make_encrypted_file(plaintext: bytes, password: str, path: Path) -> None:
        """Create a valid encrypted file using the same format as encrypt_media."""
        salt = b"0" * SALT_SIZE
        base_nonce = b"1" * NONCE_SIZE
        key = derive_key(password, salt)
        aesgcm = AESGCM(key)

        ext = b".mp4"
        header = MAGIC + salt + base_nonce + struct.pack(">B", len(ext)) + ext

        # Split plaintext into two chunks to exercise multi-chunk logic
        chunk1 = plaintext[:4]
        chunk2 = plaintext[4:]

        nonce1 = build_nonce(base_nonce, 0)
        nonce2 = build_nonce(base_nonce, 1)

        ct1 = aesgcm.encrypt(nonce1, chunk1, None)
        ct2 = aesgcm.encrypt(nonce2, chunk2, None)

        body = struct.pack(">I", len(ct1)) + ct1 + struct.pack(">I", len(ct2)) + ct2

        path.write_bytes(header + body)

    def test_decrypt_media_success(self):
        plaintext = b"hello world"
        password = "correct horse battery staple"
        enc_path = self.root / "sample.enc"
        out_path = self.root / "out.bin"

        self._make_encrypted_file(plaintext, password, enc_path)

        decrypt_media(enc_path, out_path, password)

        self.assertTrue(out_path.exists())
        self.assertEqual(out_path.read_bytes(), plaintext)

    def test_decrypt_media_restores_extension_when_missing(self):
        plaintext = b"abc"
        password = "pw"
        enc_path = self.root / "sample.enc"
        out_path = self.root / "out"  # no extension

        self._make_encrypted_file(plaintext, password, enc_path)

        decrypt_media(enc_path, out_path, password)

        # decrypt_media should rewrite output_path to include .mp4 from header
        restored = self.root / "out.mp4"
        self.assertTrue(restored.exists())
        self.assertEqual(restored.read_bytes(), plaintext)

    def test_decrypt_media_wrong_password_raises(self):
        plaintext = b"data"
        enc_path = self.root / "sample.enc"
        out_path = self.root / "out.bin"

        self._make_encrypted_file(plaintext, "right", enc_path)

        with self.assertRaises(ValueError):
            decrypt_media(enc_path, out_path, "wrong")

    def test_decrypt_media_invalid_magic_raises(self):
        enc_path = self.root / "bad.enc"
        out_path = self.root / "out.bin"

        # Write a file with an invalid magic header
        enc_path.write_bytes(b"XXXXX" + b"0" * (SALT_SIZE + NONCE_SIZE + 1))

        with self.assertRaises(ValueError):
            decrypt_media(enc_path, out_path, "pw")

    def test_decrypt_media_truncated_header_raises(self):
        enc_path = self.root / "trunc.enc"
        out_path = self.root / "out.bin"

        # Magic + partial salt (less than SALT_SIZE)
        enc_path.write_bytes(MAGIC + b"0" * (SALT_SIZE - 1))

        with self.assertRaises(ValueError):
            decrypt_media(enc_path, out_path, "pw")

    def test_decrypt_media_truncated_chunk_length_raises(self):
        enc_path = self.root / "trunc_chunk.enc"
        out_path = self.root / "out.bin"

        salt = b"0" * SALT_SIZE
        base_nonce = b"1" * NONCE_SIZE
        ext = b".mp4"
        header = MAGIC + salt + base_nonce + struct.pack(">B", len(ext)) + ext

        # Add a 3-byte chunk length prefix (should be 4 bytes)
        enc_path.write_bytes(header + b"\x00\x00\x01")

        with self.assertRaises(ValueError):
            decrypt_media(enc_path, out_path, "pw")

    def test_decrypt_media_truncated_ciphertext_raises(self):
        enc_path = self.root / "trunc_ct.enc"
        out_path = self.root / "out.bin"

        salt = b"0" * SALT_SIZE
        base_nonce = b"1" * NONCE_SIZE
        ext = b".mp4"
        header = MAGIC + salt + base_nonce + struct.pack(">B", len(ext)) + ext

        # Declare a chunk length of 10, but provide only 4 bytes of ciphertext
        enc_path.write_bytes(header + struct.pack(">I", 10) + b"abcd")

        with self.assertRaises(ValueError):
            decrypt_media(enc_path, out_path, "pw")


if __name__ == "__main__":
    unittest.main()