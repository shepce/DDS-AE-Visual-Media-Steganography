"""
DDS-AE: Dynamic DNA Steganography with Adaptive Embedding
Clean GitHub-Safe Practical Implementation

Manuscript:
Dynamic DNA Steganography with Adaptive Embedding (DDS-AE):
A Lightweight Password-Driven Framework for Secure Visual Media
with Blind Authenticated Extraction

This script implements two practical operations:

OPERATION 1 - Sender / Embedding:
    1. Load cover image.
    2. Load secret message text file.
    3. Enter password.
    4. Embed encrypted and DNA-encoded payload.
    5. Save stego image.

OPERATION 2 - Receiver / Extraction:
    1. Load stego image.
    2. Enter password.
    3. Extract and authenticate hidden payload.
    4. Save recovered message.

Security note:
    This public version intentionally does not print the password,
    derived secret key, or other sensitive key material.
"""

import os
import sys
import time
import struct
import random
import hashlib
import hmac as hmac_lib
import subprocess
from typing import Dict, List, Tuple, Optional

import numpy as np
from PIL import Image
from scipy.fftpack import dct, idct
from skimage.metrics import structural_similarity as ssim

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


# ---------------------------------------------------------------------------
# Optional Google Colab support
# ---------------------------------------------------------------------------

try:
    from google.colab import files  # type: ignore
    IN_COLAB = True
except Exception:
    IN_COLAB = False


# ---------------------------------------------------------------------------
# DDS-AE Core Implementation
# ---------------------------------------------------------------------------

class DDSAE:
    """
    DDS-AE implementation following the manuscript methodology.

    Main components:
        - PBKDF2-HMAC-SHA256 key derivation
        - AES-256-GCM authenticated encryption
        - Session-specific DNA codon shuffling
        - 55-byte HMAC-authenticated self-contained header
        - Variance-guided spatial / DCT-domain adaptive embedding
        - Blind authenticated extraction from stego image + password
    """

    def __init__(self) -> None:
        # PBKDF2 parameters
        self.iterations = 100000

        # Header parameters
        self.MAGIC = b"DDS1"
        self.HEADER_SIZE = 55       # bytes
        self.HEADER_BASE_SIZE = 39  # bytes before truncated HMAC
        self.HEADER_BLOCKS = 4      # 4 blocks × 8 × 8 × 2 bits = 512 bits

        # DCT-QIM parameters
        self.OMEGA = list(range(5, 16))  # fixed mid-band zigzag-like indices
        self.DELTA = 8

    # -----------------------------------------------------------------------
    # Phase 1: Authenticated Encryption
    # -----------------------------------------------------------------------

    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive 256-bit key using PBKDF2-HMAC-SHA256."""
        if not isinstance(password, str) or len(password) == 0:
            raise ValueError("Password must be a non-empty string.")

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.iterations,
            backend=default_backend()
        )
        return kdf.derive(password.encode("utf-8"))

    def encrypt(self, plaintext: bytes, password: str) -> Dict[str, bytes]:
        """Encrypt plaintext using AES-256-GCM with PBKDF2-derived key."""
        salt = os.urandom(16)   # 128-bit salt
        nonce = os.urandom(12)  # 96-bit GCM nonce
        key = self.derive_key(password, salt)

        aesgcm = AESGCM(key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

        return {
            "salt": salt,
            "nonce": nonce,
            "key": key,
            "ciphertext": ciphertext_with_tag[:-16],
            "tag": ciphertext_with_tag[-16:]
        }

    def decrypt(
        self,
        ciphertext: bytes,
        tag: bytes,
        password: str,
        salt: bytes,
        nonce: bytes
    ) -> bytes:
        """Decrypt ciphertext and verify AES-GCM authentication tag."""
        key = self.derive_key(password, salt)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext + tag, None)

    # -----------------------------------------------------------------------
    # Phase 2: Session-Specific DNA Encoding
    # -----------------------------------------------------------------------

    def generate_codon_table(self, key: bytes) -> List[str]:
        """
        Generate session-specific codon table using Fisher-Yates shuffle.

        A deterministic seed is derived from SHA-256(K || "DNA").
        """
        seed_bytes = hashlib.sha256(key + b"DNA").digest()
        seed = int.from_bytes(seed_bytes[:8], "big")

        codons = [
            b1 + b2 + b3
            for b1 in "ACGT"
            for b2 in "ACGT"
            for b3 in "ACGT"
        ]

        rng = random.Random(seed)
        shuffled = codons.copy()

        for i in range(len(shuffled) - 1, 0, -1):
            j = rng.randint(0, i)
            shuffled[i], shuffled[j] = shuffled[j], shuffled[i]

        return shuffled

    def bytes_to_dna(self, data: bytes, codon_table: List[str]) -> str:
        """Map byte stream to DNA codons using 6-bit symbols."""
        bits = "".join(format(byte, "08b") for byte in data)
        bits += "0" * ((6 - len(bits) % 6) % 6)

        dna = "".join(
            codon_table[int(bits[i:i + 6], 2)]
            for i in range(0, len(bits), 6)
        )
        return dna

    def dna_to_bytes(
        self,
        dna: str,
        codon_table: List[str],
        expected_bytes: int
    ) -> bytes:
        """Map DNA codons back to original byte stream."""
        codon_to_index = {codon: idx for idx, codon in enumerate(codon_table)}
        bit_chunks: List[str] = []

        for i in range(0, len(dna), 3):
            codon = dna[i:i + 3]
            if codon in codon_to_index:
                bit_chunks.append(format(codon_to_index[codon], "06b"))

        bits = "".join(bit_chunks)
        useful_bits = bits[:expected_bytes * 8]

        output = bytearray()
        for i in range(0, len(useful_bits), 8):
            chunk = useful_bits[i:i + 8]
            if len(chunk) == 8:
                output.append(int(chunk, 2))

        return bytes(output)

    # -----------------------------------------------------------------------
    # Phase 3: Header Construction
    # -----------------------------------------------------------------------

    def quantize_threshold(self, tau: float) -> int:
        """Quantize variance threshold to uint16."""
        tau_norm = min(max(tau / 65025.0, 0.0), 1.0)
        tau_q = int(65535 * tau_norm + 0.5)
        return min(max(tau_q, 0), 65535)

    def dequantize_threshold(self, tau_q: int) -> float:
        """Recover variance threshold from uint16 representation."""
        return (tau_q / 65535.0) * 65025.0

    def build_header(
        self,
        salt: bytes,
        nonce: bytes,
        ciphertext_len: int,
        tau_q: int,
        key: bytes
    ) -> bytes:
        """
        Build 55-byte authenticated header.

        H = MAGIC || FLAGS || SALT || NONCE || LEN || THRESH || MAC
        """
        if len(salt) != 16:
            raise ValueError("Salt must be 16 bytes.")
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes.")
        if ciphertext_len < 0:
            raise ValueError("Ciphertext length cannot be negative.")

        header_base = (
            self.MAGIC +
            struct.pack("B", 0) +
            salt +
            nonce +
            struct.pack(">I", ciphertext_len) +
            struct.pack(">H", tau_q)
        )

        mac = hmac_lib.new(key, header_base, hashlib.sha256).digest()[:16]
        header = header_base + mac

        if len(header) != self.HEADER_SIZE:
            raise RuntimeError("Header size mismatch.")

        return header

    def parse_header(self, header: bytes, key: bytes) -> Dict[str, bytes]:
        """Parse and authenticate 55-byte DDS-AE header."""
        if len(header) != self.HEADER_SIZE:
            raise ValueError("Invalid header size.")
        if header[:4] != self.MAGIC:
            raise ValueError("Invalid DDS-AE magic identifier.")

        expected_mac = hmac_lib.new(
            key,
            header[:self.HEADER_BASE_SIZE],
            hashlib.sha256
        ).digest()[:16]

        extracted_mac = header[self.HEADER_BASE_SIZE:self.HEADER_SIZE]

        if not hmac_lib.compare_digest(expected_mac, extracted_mac):
            raise ValueError("Header MAC verification failed.")

        return {
            "salt": header[5:21],
            "nonce": header[21:33],
            "ciphertext_len": struct.unpack(">I", header[33:37])[0],
            "tau_quantized": struct.unpack(">H", header[37:39])[0]
        }

    # -----------------------------------------------------------------------
    # Phase 4: Adaptive Dual-Domain Embedding
    # -----------------------------------------------------------------------

    @staticmethod
    def rnd(x: np.ndarray) -> np.ndarray:
        """Deterministic rounding operator."""
        return np.sign(x) * np.floor(np.abs(x) + 0.5)

    def compute_median_threshold(self, image: np.ndarray) -> float:
        """Compute median variance over non-header 8×8 blocks."""
        h, w = image.shape
        variances: List[float] = []

        for i in range(0, h - 7, 8):
            for j in range(0, w - 7, 8):
                block_number = (i // 8) * (w // 8) + (j // 8)
                if block_number < self.HEADER_BLOCKS:
                    continue

                block = image[i:i + 8, j:j + 8].astype(float)
                if block.shape == (8, 8):
                    variances.append(float(np.var(block)))

        return float(np.median(variances)) if variances else 0.0

    def embed_header_2lsb(self, image: np.ndarray, header: bytes) -> np.ndarray:
        """Embed 55-byte header in first 4 blocks using 2-LSB replacement."""
        stego = image.copy()
        h, w = stego.shape

        header_bits = [
            (byte >> bit_position) & 1
            for byte in header
            for bit_position in range(7, -1, -1)
        ]

        bit_index = 0

        for block_number in range(self.HEADER_BLOCKS):
            block_row = (block_number // (w // 8)) * 8
            block_col = (block_number % (w // 8)) * 8

            for i in range(8):
                for j in range(8):
                    if bit_index >= len(header_bits):
                        return stego

                    bit_1 = header_bits[bit_index] if bit_index < len(header_bits) else 0
                    bit_index += 1
                    bit_2 = header_bits[bit_index] if bit_index < len(header_bits) else 0
                    bit_index += 1

                    stego[block_row + i, block_col + j] = (
                        int(stego[block_row + i, block_col + j]) & 0xFC
                    ) | (bit_1 << 1) | bit_2

        return stego

    def extract_header_2lsb(self, image: np.ndarray) -> bytes:
        """Extract 55-byte DDS-AE header from first 4 blocks."""
        h, w = image.shape
        bits: List[int] = []

        for block_number in range(self.HEADER_BLOCKS):
            block_row = (block_number // (w // 8)) * 8
            block_col = (block_number % (w // 8)) * 8

            for i in range(8):
                for j in range(8):
                    pixel = int(image[block_row + i, block_col + j])
                    bits.extend([(pixel >> 1) & 1, pixel & 1])

        output = bytearray()
        for i in range(0, self.HEADER_SIZE * 8, 8):
            byte_value = 0
            for j in range(8):
                byte_value |= bits[i + j] << (7 - j)
            output.append(byte_value)

        return bytes(output)

    def embed_dct_qim(self, block: np.ndarray, bits: List[int]) -> np.ndarray:
        """Embed bits in fixed DCT mid-band coefficients using parity-QIM."""
        dct_block = dct(dct(block.T, norm="ortho").T, norm="ortho")

        for idx, omega_idx in enumerate(self.OMEGA):
            if idx >= len(bits):
                break

            row, col = omega_idx // 8, omega_idx % 8
            coeff = dct_block[row, col]

            q = self.rnd(np.array(coeff / self.DELTA))
            q_int = int(q)

            if (q_int % 2) != int(bits[idx]):
                q_int += 1

            dct_block[row, col] = q_int * self.DELTA

        restored = idct(idct(dct_block.T, norm="ortho").T, norm="ortho")
        return np.clip(self.rnd(restored), 0, 255).astype(np.uint8)

    def extract_dct_qim(self, block: np.ndarray) -> List[int]:
        """Extract embedded bits from DCT parity-QIM coefficients."""
        dct_block = dct(dct(block.T, norm="ortho").T, norm="ortho")
        bits: List[int] = []

        for omega_idx in self.OMEGA:
            row, col = omega_idx // 8, omega_idx % 8
            coeff = dct_block[row, col]
            q = self.rnd(np.array(coeff / self.DELTA))
            bits.append(int(q) % 2)

        return bits

    def embed_payload(
        self,
        cover: np.ndarray,
        stego: np.ndarray,
        bits: List[int],
        tau: float
    ) -> Tuple[np.ndarray, Dict[str, int]]:
        """Embed DNA payload bits adaptively into non-header blocks."""
        h, w = stego.shape
        block_decisions: List[Tuple[int, int, bool]] = []

        for i in range(0, h - 7, 8):
            for j in range(0, w - 7, 8):
                block_number = (i // 8) * (w // 8) + (j // 8)
                if block_number < self.HEADER_BLOCKS:
                    continue

                variance = float(np.var(cover[i:i + 8, j:j + 8].astype(float)))
                is_spatial = variance >= tau
                block_decisions.append((i, j, is_spatial))

        bit_index = 0
        stats = {"spatial": 0, "dct": 0, "embedded_bits": 0}

        for i, j, is_spatial in block_decisions:
            if bit_index >= len(bits):
                break

            if is_spatial:
                stats["spatial"] += 1

                for bi in range(8):
                    for bj in range(8):
                        if bit_index >= len(bits):
                            stats["embedded_bits"] = bit_index
                            return stego, stats

                        pixel = int(stego[i + bi, j + bj])
                        payload_bit = int(bits[bit_index])
                        stego[i + bi, j + bj] = pixel - (pixel % 2) + payload_bit
                        bit_index += 1

            else:
                stats["dct"] += 1
                chunk = bits[bit_index:bit_index + len(self.OMEGA)]

                if chunk:
                    stego[i:i + 8, j:j + 8] = self.embed_dct_qim(
                        stego[i:i + 8, j:j + 8].astype(float),
                        chunk
                    )
                    bit_index += len(chunk)

        stats["embedded_bits"] = bit_index

        if bit_index < len(bits):
            raise RuntimeError(
                "Insufficient image capacity for the selected message."
            )

        return stego, stats

    def extract_payload(
        self,
        image: np.ndarray,
        num_bits: int,
        tau: float
    ) -> Tuple[List[int], Dict[str, int]]:
        """Extract DNA payload bits adaptively from non-header blocks."""
        h, w = image.shape
        bits: List[int] = []
        stats = {"spatial": 0, "dct": 0}

        for i in range(0, h - 7, 8):
            for j in range(0, w - 7, 8):
                if len(bits) >= num_bits:
                    return bits[:num_bits], stats

                block_number = (i // 8) * (w // 8) + (j // 8)
                if block_number < self.HEADER_BLOCKS:
                    continue

                variance = float(np.var(image[i:i + 8, j:j + 8].astype(float)))

                if variance >= tau:
                    stats["spatial"] += 1

                    for bi in range(8):
                        for bj in range(8):
                            if len(bits) >= num_bits:
                                return bits[:num_bits], stats
                            bits.append(int(image[i + bi, j + bj]) & 1)

                else:
                    stats["dct"] += 1
                    extracted = self.extract_dct_qim(
                        image[i:i + 8, j:j + 8].astype(float)
                    )
                    remaining = num_bits - len(bits)
                    bits.extend(extracted[:remaining])

        return bits[:num_bits], stats

    # -----------------------------------------------------------------------
    # Complete Sender Workflow
    # -----------------------------------------------------------------------

    def embed(self, cover: np.ndarray, message: str, password: str) -> Tuple[np.ndarray, Dict[str, float]]:
        """Complete sender-side embedding workflow."""
        if cover.ndim != 2:
            raise ValueError("Cover image must be an 8-bit grayscale image.")
        if cover.shape[0] < 16 or cover.shape[1] < 16:
            raise ValueError("Image is too small for DDS-AE embedding.")

        start_total = time.time()

        # Phase 1
        enc_start = time.time()
        encrypted = self.encrypt(message.encode("utf-8"), password)
        encryption_time_ms = (time.time() - enc_start) * 1000

        # Phase 2
        codon_table = self.generate_codon_table(encrypted["key"])
        dna = self.bytes_to_dna(
            encrypted["ciphertext"] + encrypted["tag"],
            codon_table
        )

        # Phase 3
        tau = self.compute_median_threshold(cover)
        tau_q = self.quantize_threshold(tau)
        tau_final = self.dequantize_threshold(tau_q)

        header = self.build_header(
            encrypted["salt"],
            encrypted["nonce"],
            len(encrypted["ciphertext"]),
            tau_q,
            encrypted["key"]
        )

        # Convert DNA nucleotides to 2-bit representation
        nucleotide_to_bits = {
            "A": [0, 0],
            "C": [0, 1],
            "G": [1, 0],
            "T": [1, 1]
        }
        dna_bits = [
            bit
            for nucleotide in dna
            for bit in nucleotide_to_bits[nucleotide]
        ]

        # Phase 4
        embed_start = time.time()
        stego = self.embed_header_2lsb(cover, header)
        stego, stats = self.embed_payload(cover, stego, dna_bits, tau_final)
        embedding_time_ms = (time.time() - embed_start) * 1000

        mse_value = float(np.mean((cover.astype(float) - stego.astype(float)) ** 2))
        psnr_value = float(10 * np.log10((255 ** 2) / mse_value)) if mse_value > 0 else float("inf")
        ssim_value = float(ssim(cover, stego, data_range=255))

        total_time_ms = (time.time() - start_total) * 1000

        metrics = {
            "ciphertext_bytes": float(len(encrypted["ciphertext"])),
            "dna_codons": float(len(dna) // 3),
            "payload_bits": float(len(dna_bits)),
            "tau_raw": float(tau),
            "tau_quantized": float(tau_q),
            "tau_recovered": float(tau_final),
            "spatial_blocks": float(stats["spatial"]),
            "dct_blocks": float(stats["dct"]),
            "embedded_bits": float(stats["embedded_bits"]),
            "mse": mse_value,
            "psnr": psnr_value,
            "ssim": ssim_value,
            "encryption_time_ms": encryption_time_ms,
            "embedding_time_ms": embedding_time_ms,
            "total_time_ms": total_time_ms,
        }

        return stego, metrics

    # -----------------------------------------------------------------------
    # Complete Receiver Workflow
    # -----------------------------------------------------------------------

    def extract(self, stego: np.ndarray, password: str) -> Tuple[Optional[str], Dict[str, float]]:
        """Complete receiver-side blind authenticated extraction workflow."""
        if stego.ndim != 2:
            raise ValueError("Stego image must be an 8-bit grayscale image.")

        start_total = time.time()
        metrics: Dict[str, float] = {}

        # Header extraction
        header = self.extract_header_2lsb(stego)

        # Salt must be read before key regeneration
        salt = header[5:21]
        key = self.derive_key(password, salt)

        # Header authentication
        try:
            parsed = self.parse_header(header, key)
        except ValueError:
            return None, {"status": 0.0}

        tau = self.dequantize_threshold(int(parsed["tau_quantized"]))
        ciphertext_len = int(parsed["ciphertext_len"])

        n_need = ciphertext_len * 8 + 128  # ciphertext + 16-byte GCM tag
        n_pad = (6 - (n_need % 6)) % 6
        n_total = n_need + n_pad

        extracted_bits, stats = self.extract_payload(stego, n_total, tau)

        # Convert 2-bit nucleotide representation back to DNA sequence
        bits_to_nucleotide = {
            (0, 0): "A",
            (0, 1): "C",
            (1, 0): "G",
            (1, 1): "T"
        }

        dna_symbols: List[str] = []
        for i in range(0, len(extracted_bits) - 1, 2):
            pair = (int(extracted_bits[i]), int(extracted_bits[i + 1]))
            dna_symbols.append(bits_to_nucleotide.get(pair, "A"))

        recovered_dna = "".join(dna_symbols)

        codon_table = self.generate_codon_table(key)
        payload = self.dna_to_bytes(
            recovered_dna,
            codon_table,
            ciphertext_len + 16
        )

        try:
            plaintext = self.decrypt(
                payload[:ciphertext_len],
                payload[ciphertext_len:ciphertext_len + 16],
                password,
                parsed["salt"],
                parsed["nonce"]
            )
            message = plaintext.decode("utf-8")
        except Exception:
            return None, {"status": 0.0}

        total_time_ms = (time.time() - start_total) * 1000

        metrics.update({
            "status": 1.0,
            "ciphertext_bytes": float(ciphertext_len),
            "required_bits": float(n_total),
            "spatial_blocks": float(stats["spatial"]),
            "dct_blocks": float(stats["dct"]),
            "extraction_time_ms": total_time_ms
        })

        return message, metrics


# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------

def load_grayscale_image(path: str) -> np.ndarray:
    """Load image as 8-bit grayscale NumPy array."""
    image = Image.open(path).convert("L")
    return np.array(image, dtype=np.uint8)


def save_grayscale_image(image: np.ndarray, path: str) -> None:
    """Save 8-bit grayscale NumPy array as image."""
    Image.fromarray(image.astype(np.uint8)).save(path)


def print_metrics(metrics: Dict[str, float]) -> None:
    """Print non-sensitive metrics."""
    print("\nMetrics")
    print("-" * 60)
    for key, value in metrics.items():
        if isinstance(value, float):
            if value.is_integer():
                print(f"{key}: {int(value)}")
            else:
                print(f"{key}: {value:.6f}")
        else:
            print(f"{key}: {value}")


def get_uploaded_file(prompt: str) -> str:
    """Get file from Colab upload or local input."""
    if IN_COLAB:
        print(prompt)
        uploaded = files.upload()
        if not uploaded:
            raise RuntimeError("No file uploaded.")
        return list(uploaded.keys())[0]

    return input(prompt + "\nEnter file path: ").strip()


# ---------------------------------------------------------------------------
# Interactive Main Program
# ---------------------------------------------------------------------------

def run_sender(dds: DDSAE) -> None:
    """Run sender-side embedding operation."""
    print("\n" + "=" * 80)
    print("OPERATION 1: SENDER / EMBEDDING")
    print("=" * 80)

    cover_file = get_uploaded_file("Upload cover image:")
    cover = load_grayscale_image(cover_file)

    print(f"Cover image loaded: {cover_file}")
    print(f"Image size: {cover.shape}")

    message_file = get_uploaded_file("Upload secret message text file:")

    with open(message_file, "r", encoding="utf-8") as file:
        message = file.read()

    print(f"Secret message loaded: {len(message)} characters")

    password = input("Enter password for encryption: ").strip()
    print("Password received. It will not be printed or stored.")

    stego, metrics = dds.embed(cover, message, password)

    base_name = os.path.basename(cover_file)
    name, ext = os.path.splitext(base_name)
    if ext.lower() not in [".png", ".tif", ".tiff", ".bmp"]:
        ext = ".png"

    stego_filename = f"stego_{name}{ext}"
    save_grayscale_image(stego, stego_filename)

    print("\nEmbedding completed successfully.")
    print(f"Stego image saved as: {stego_filename}")
    print_metrics(metrics)

    if IN_COLAB:
        files.download(stego_filename)

    print("\nNext step:")
    print("Send the stego image to the receiver.")
    print("Share the password separately through a secure channel.")


def run_receiver(dds: DDSAE) -> None:
    """Run receiver-side extraction operation."""
    print("\n" + "=" * 80)
    print("OPERATION 2: RECEIVER / EXTRACTION")
    print("=" * 80)

    stego_file = get_uploaded_file("Upload stego image:")
    stego = load_grayscale_image(stego_file)

    print(f"Stego image loaded: {stego_file}")
    print(f"Image size: {stego.shape}")

    password = input("Enter password for decryption: ").strip()
    print("Password received. It will not be printed or stored.")

    message, metrics = dds.extract(stego, password)

    if message is None:
        print("\nExtraction failed.")
        print("Possible reasons:")
        print("- Wrong password")
        print("- Corrupted stego image")
        print("- Image is not a valid DDS-AE stego image")
        return

    recovered_filename = "recovered_secret_message.txt"
    with open(recovered_filename, "w", encoding="utf-8") as file:
        file.write(message)

    print("\nExtraction completed successfully.")
    print(f"Recovered message saved as: {recovered_filename}")
    print(f"Recovered message length: {len(message)} characters")
    print(f"Preview: {message[:100]}...")
    print_metrics(metrics)

    if IN_COLAB:
        files.download(recovered_filename)


def main() -> None:
    """Main interactive menu."""
    print("=" * 80)
    print("DDS-AE: Dynamic DNA Steganography with Adaptive Embedding")
    print("GitHub-safe practical implementation")
    print("=" * 80)

    dds = DDSAE()

    print("\nChoose operation:")
    print("1. Sender - Embed secret message in cover image")
    print("2. Receiver - Extract secret message from stego image")

    choice = input("\nEnter choice (1 or 2): ").strip()

    if choice == "1":
        run_sender(dds)
    elif choice == "2":
        run_receiver(dds)
    else:
        print("Invalid choice. Please run again and select 1 or 2.")


if __name__ == "__main__":
    main()
