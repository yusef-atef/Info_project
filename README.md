# SecureCorrect

**SecureCorrect** is an educational CLI Python project that demonstrates the full lifecycle of a password-correcting encryption process using **Reed-Solomon (RS) error correction** and **Galois Field (GF) mapping**.

This tool allows users to register a password, securely encrypt a file using that password, and then later decrypt the file even if they make a few typos when entering the password! The Reed-Solomon mathematical core gracefully corrects small errors (up to 4 typos) and recovers the original password.

## Features

- **Step-by-Step Transparency**: Designed for educational presentations, the CLI prints detailed, colored logs for every mathematical operation.
- **Galois Field Mapping**: Demonstrates finite field arithmetic ($GF(256)$) by creating a random mapping table during setup.
- **Reed-Solomon Error Correction**: Implements the Berlekamp-Massey algorithm, Chien search, and Forney algorithm to detect error locations and calculate error magnitudes in the input password.
- **Secure File Encryption**: Uses the `cryptography` library (Fernet symmetric encryption) to encrypt and decrypt a local `.txt` file using the corrected password's hash.

## Project Structure

- `main.py`: The entry point for the CLI. Handles the Setup, Access, and Demo workflows.
- `password_corrector.py`: Manages the registration and authentication logic, integrating the GF mapping and RS codec.
- `reed_solomon.py`: The mathematical core containing the RS encoder and the Berlekamp-Massey/Forney decoder.
- `galois_field.py`: Implements $GF(256)$ arithmetic (addition, multiplication, inverses using exp/log tables).
- `encryption.py`: Handles secure file encryption and decryption using the `cryptography` library.
- `test_securecorrect.py`: A comprehensive test suite validating all mathematical components and workflows.

## Prerequisites

- Python 3.8+
- Requirements: `cryptography`, `colorama`, `pytest` (for tests)

Install dependencies using:
```bash
pip install -r SecureCorrect/requirements.txt
```

## Usage

Run the main CLI script to interact with the system.

### 1. Setup Mode (Registration)
Register a new password and encrypt a secret file. The system will generate RS parity bytes and a GF mapping table.
```bash
python SecureCorrect/main.py setup
```

### 2. Access Mode (Authentication & Decryption)
Input your password to decrypt the file. You can deliberately make a few typos (e.g., substitute characters or use `*` for missing characters), and the system will attempt to correct them and unlock your file.
```bash
python SecureCorrect/main.py access
```

### 3. Demo Mode
Run a quick, transparent demonstration of the Reed-Solomon error correction process on a sample sequence of bytes.
```bash
python SecureCorrect/main.py demo
```

## How It Works Under the Hood

### Registration Phase
1. **GF Mapping**: A random Galois Field mapping table is generated.
2. **Encoding**: The original password is padded, mapped to GF values, and processed by the Reed-Solomon encoder to generate Parity Bytes.
3. **Encryption**: A hash of the password is used to derive an encryption key via PBKDF2, which encrypts the target file. The metadata (parity bytes, GF mapping) is saved.

### Authentication Phase
1. **Input Mapping**: The user's input password (potentially containing errors) is mapped using the stored GF table.
2. **Syndrome Calculation**: The RS decoder calculates syndromes by evaluating the polynomial. If all syndromes are zero, no errors are present.
3. **Error Correction**: 
   - *Berlekamp-Massey algorithm* finds the error locator polynomial.
   - *Chien search* evaluates roots to locate the exact positions of the typos.
   - *Forney algorithm* computes the exact error magnitudes to fix the byte values.
4. **Decryption**: If the corrected password hash matches the original hash, the key is derived and the file is decrypted.

## Testing

To run the complete test suite:
```bash
pytest SecureCorrect/test_securecorrect.py
```
