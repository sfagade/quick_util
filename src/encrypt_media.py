#!/usr/bin/env python3
import argparse
import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"MENC1"
SALT_SIZE = 16
NONCE_SIZE = 12  # Recommended size for GCM
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB chunks
EXT_BYTES = 255
ENCRYPTED_CHUNK = 4


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit encryption key from a password and salt using scrypt.

    Args:
        password: The user-supplied password to derive the key from.
        salt: A random salt value used to make the KDF output unique.

    Returns:
        A 32-byte (256-bit) key suitable for AES-256-GCM.
    """
    kdf = Scrypt(
        salt=salt,
        length=32,  # 256-bit key
        n=2**14,
        r=8,
        p=1,
    )
    return kdf.derive(password.encode("utf-8"))


def build_nonce(base_nonce: bytes, counter: int) -> bytes:
    """Build a unique per-chunk nonce by combining a base nonce with a counter.

    The last 8 bytes of the base nonce are XORed with the big-endian
    representation of the counter, ensuring a distinct nonce for each chunk
    while keeping the nonce length suitable for AES-GCM.

    Args:
        base_nonce: A 12-byte base nonce stored in the file header.
        counter: Zero-based chunk index used to differentiate this nonce.

    Returns:
        A 12-byte nonce unique to the given chunk counter.
    """
    counter_bytes = struct.pack(">Q", counter)
    nonce = bytearray(base_nonce)
    for i in range(8):
        nonce[NONCE_SIZE - 8 + i] ^= counter_bytes[i]
    return bytes(nonce)


def encrypt_media(input_path: Path, output_path: Path, password: str) -> None:
    """Encrypt a media file into a chunked, authenticated, password-protected file.

    The output file begins with a header containing the magic bytes, a random
    salt, a base nonce, and the original file extension. The file contents are
    then split into 4 MB chunks, each encrypted with AES-256-GCM using a
    per-chunk nonce. A progress indicator is printed while encrypting.

    Args:
        input_path: Path to the plaintext media file to encrypt.
        output_path: Path where the encrypted file will be written.
        password: The password used to derive the encryption key.

    Raises:
        ValueError: If the original file extension is too long to store.
    """
    salt = os.urandom(SALT_SIZE)
    base_nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    ext_bytes = input_path.suffix.lower().encode("utf-8")
    if len(ext_bytes) > EXT_BYTES:
        raise ValueError("File extension is too long to store in header.")

    total_size = input_path.stat().st_size
    processed = 0

    with input_path.open("rb") as fin, output_path.open("wb") as fout:
        # Header: MAGIC (5B) + SALT (16B) + BASE_NONCE (12B) + EXT_LEN (1B) + EXT (ext_len B)
        fout.write(MAGIC + salt + base_nonce + struct.pack(">B", len(ext_bytes)) + ext_bytes)

        counter = 0
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break

            nonce = build_nonce(base_nonce, counter)
            ciphertext = aesgcm.encrypt(nonce, chunk, None)
            fout.write(struct.pack(">I", len(ciphertext)) + ciphertext)

            counter += 1
            processed += len(chunk)
            pct = (processed / total_size * 100) if total_size else 100.0
            print(f"\rEncrypting: {pct:.1f}%", end="", flush=True)

    print(f"\nDone -> {output_path}")


def decrypt_media(input_path: Path, output_path: Path, password: str) -> None:
    """Decrypt an encrypted media file back into its original plaintext form.

    Reads the file header to recover the salt, base nonce, and original
    extension. Each 4 MB encrypted chunk is decrypted with AES-256-GCM using
    the derived key and per-chunk nonces. If the output path has no extension,
    the original extension stored in the header is restored automatically.

    Args:
        input_path: Path to the encrypted file to decrypt.
        output_path: Path where the decrypted file will be written.
        password: The password used to derive the decryption key.

    Raises:
        ValueError: If the header is invalid, data is truncated, or decryption
            fails due to a wrong password or tampered data.
    """
    with input_path.open("rb") as fin:
        magic = fin.read(len(MAGIC))
        if magic != MAGIC:
            raise ValueError("Invalid file format or missing MENC1 header.")

        salt = fin.read(SALT_SIZE)
        base_nonce = fin.read(NONCE_SIZE)
        ext_len_byte = fin.read(1)
        if len(salt) != SALT_SIZE or len(base_nonce) != NONCE_SIZE or len(ext_len_byte) != 1:
            raise ValueError("Corrupted or truncated header.")

        (ext_len,) = struct.unpack(">B", ext_len_byte)
        orig_ext = fin.read(ext_len).decode("utf-8", errors="replace")
        if len(orig_ext.encode("utf-8")) != ext_len:
            raise ValueError("Corrupted extension in header.")

        # If user didn't include an extension on output_path, restore the original one
        if not output_path.suffix and orig_ext:
            output_path = output_path.with_suffix(orig_ext)

        key = derive_key(password, salt)
        aesgcm = AESGCM(key)

        with output_path.open("wb") as fout:
            counter = 0
            while True:
                len_bytes = fin.read(ENCRYPTED_CHUNK)
                if not len_bytes:
                    break
                if len(len_bytes) != ENCRYPTED_CHUNK:
                    raise ValueError("Truncated chunk length prefix.")

                (chunk_len,) = struct.unpack(">I", len_bytes)
                ciphertext = fin.read(chunk_len)
                if len(ciphertext) != chunk_len:
                    raise ValueError("Truncated or corrupted encrypted chunk.")

                nonce = build_nonce(base_nonce, counter)
                try:
                    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
                except Exception as exc:
                    raise ValueError("Decryption failed: wrong password or tampered data.") from exc

                fout.write(plaintext)
                counter += 1

    print(f"Done -> {output_path}")


def path_walker(
    file_path: Path,
    extensions,
    password: str,
    apply: bool = False,
) -> None:
    """Walk a directory tree and optionally encrypt media files with matching extensions.

    Recursively searches ``file_path`` for files whose extensions are listed in
    ``extensions``. When ``apply`` is True, each matching file is encrypted into
    a sibling ``.enc`` file using the provided password; otherwise, a dry-run
    message is printed instead.

    Args:
        file_path: Root directory to search recursively.
        extensions: Iterable of file extensions to match (e.g., [".mp4", ".png"]).
        password: The password to use for encryption when applying.
        apply: If True, perform the encryption; if False, only print actions.
    """
    print(f"Inside walker: {file_path} -- {apply}")

    for path in file_path.rglob("*"):
        if not path.is_file():
            continue

        file_name = f"{path.stem}"
        file_type = path.suffix

        if file_type in extensions:
            if apply:
                print(f"Encrypting {path} in dir")
                encrypt_media(path, path.with_name(f"{file_name}.enc"), password)
        else:
            print("Ignoring file")


def main() -> None:
    """Parse command-line arguments and dispatch to the requested operation.

    Supports three subcommands:
        - ``encryptd``: Encrypt media files matching given extensions within a folder.
        - ``encrypt``: Encrypt a single media file.
        - ``decrypt``: Decrypt a single encrypted file.

    Validates input paths and invokes the appropriate encryption/decryption
    routine, converting errors into user-friendly exit messages.
    """
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt video and picture files using AES-256-GCM."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encd = subparsers.add_parser("encryptd", help="Encrypt a video or picture in folder")
    encd.add_argument("input", type=Path, help="Target folder")
    encd.add_argument(
        "--extensions",
        nargs="+",  # Use "*" to allow 0 or more; "+" requires at least 1
        default=[],
        help="Media type by extension",
    )
    encd.add_argument("--password", required=True, help="Encryption password")
    encd.add_argument(
        "--apply",
        action="store_true",
        help="Actually rename files (without this flag, only prints a dry run)",
    )

    enc = subparsers.add_parser("encrypt", help="Encrypt a video or picture file")
    enc.add_argument("input", type=Path, help="Target folder")
    enc.add_argument(
        "output",
        type=Path,
        help="Output decrypted file path (extension auto-restored if omitted)",
    )
    enc.add_argument("--password", required=True, help="Encryption password")

    dec = subparsers.add_parser("decrypt", help="Decrypt a video or picture file")
    dec.add_argument("input", type=Path, help="Input encrypted file path")
    dec.add_argument(
        "output",
        type=Path,
        help="Output decrypted file path (extension auto-restored if omitted)",
    )
    dec.add_argument("--password", required=True, help="Decryption password")

    args = parser.parse_args()

    try:
        if args.command == "encryptd":
            if not args.input.is_dir():  # when encrypting input can either be a file or a folder
                raise SystemExit(f"Error: '{args.input}' does not exist.")

            path_walker(args.input, args.extensions, args.password, args.apply)

        elif args.command == "encrypt":
            if not args.input.is_file():  # when encrypting input can either be a file or a folder
                raise SystemExit(f"Error: '{args.input}' does not exist.")

            encrypt_media(args.input, args.output, args.password)
        elif args.command == "decrypt":
            if not args.input.is_file():  # when decrypting we need input to be a file
                raise SystemExit(f"Error: '{args.input}' does not exist.")
            decrypt_media(args.input, args.output, args.password)
    except ValueError as err:
        raise SystemExit(f"Error: {err}") from err


if __name__ == "__main__":
    main()
