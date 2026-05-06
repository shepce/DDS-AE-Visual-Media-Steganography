# DDS-AE Usage Guide

## Installation

```bash
pip install -r requirements.txt
```

## Running the Python Script

```bash
python DDS_AE_clean_implementation.py
```

## Sender / Embedding

Choose option `1`.

Steps:
1. Upload or provide the cover image path.
2. Upload or provide the secret message text file path.
3. Enter the password.
4. The script creates a stego image.

## Receiver / Extraction

Choose option `2`.

Steps:
1. Upload or provide the stego image path.
2. Enter the same password.
3. The script verifies authentication and extracts the message.
4. The recovered text is saved as `recovered_secret_message.txt`.

## Security Note

The clean public version does not print:
- password
- derived key
- AES-GCM secret values in a way that exposes key material

The password should be shared separately through a secure channel.
