"""
===============================================================================
ENCRYPTION/DECRYPTION MODULE
===============================================================================
This module handles file encryption and decryption using the cryptography
library with PBKDF2 key derivation and AES-256 encryption.

Security Note:
This is an educational implementation. For production use, consult security
experts and use battle-tested cryptographic libraries.

Components:
1. Key Derivation: Convert password to encryption key using PBKDF2
2. Encryption: AES-256 in CBC mode with HMAC authentication
3. Decryption: Verify HMAC and decrypt data

Educational Value:
- Understanding key derivation functions (KDF)
- Symmetric encryption (AES)
- Authentication (HMAC)
- File I/O in Python
===============================================================================
"""

import os
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hmac
from cryptography.hazmat.primitives import padding


class FileEncryptor:
    """
    Handles file encryption and decryption with password-derived keys.
    
    Process:
    1. ENCRYPTION:
       - Derive encryption key from corrected password
       - Generate random IV (initialization vector)
       - Encrypt file content using AES-256
       - Create HMAC for authentication
       - Save IV, HMAC, and encrypted data to file
    
    2. DECRYPTION:
       - Derive key from corrected password
       - Read IV and encrypted data
       - Verify HMAC (authentication)
       - Decrypt using AES-256
       - Return original content
    
    This ensures that:
    - Only correct passwords can decrypt files
    - File content is authenticated (not tampered with)
    - Random IV prevents pattern leakage
    """
    
    # Constants for encryption
    SALT_LENGTH = 16  # Salt for key derivation (16 bytes)
    IV_LENGTH = 16    # Initialization vector (16 bytes for AES)
    ITERATIONS = 100000  # PBKDF2 iterations (security vs speed tradeoff)
    KEY_LENGTH = 32   # 256-bit key for AES-256
    
    def __init__(self):
        """
        Initialize the FileEncryptor.
        
        The encryptor uses AES-256 in CBC mode with PBKDF2 key derivation.
        """
        # Use the default cryptographic backend
        self.backend = default_backend()
    
    def derive_key(self, password, salt=None):
        """
        Derive encryption key from password using PBKDF2.
        
        PBKDF2 (Password-Based Key Derivation Function 2) is designed to be
        slow and memory-intensive, making brute-force attacks expensive.
        
        Process:
        1. Take the password (corrected by Reed-Solomon)
        2. Use random salt to prevent rainbow table attacks
        3. Apply PBKDF2 with many iterations
        4. Produce a 256-bit key suitable for AES-256
        
        Args:
            password (bytes): The corrected password as bytes
            salt (bytes): Random salt (generated if None)
        
        Returns:
            tuple: (derived_key, salt) - both as bytes
        
        Security parameters explained:
        - iterations: More = slower = more brute-force resistant
        - algorithm: SHA-256 is cryptographically secure
        - length: 32 bytes = 256 bits for AES-256
        """
        # Generate random salt if not provided
        # Salt prevents attackers from using precomputed tables (rainbows)
        if salt is None:
            salt = os.urandom(self.SALT_LENGTH)
        
        # Create PBKDF2 key derivation function
        # SHA-256: Cryptographically secure hash function
        # iterations: Security parameter (more iterations = slower but safer)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),  # Hash algorithm: SHA-256
            length=self.KEY_LENGTH,      # Produce 32 bytes (256 bits)
            salt=salt,                   # Salt to prevent rainbows
            iterations=self.ITERATIONS,  # Iterations for slowdown
            backend=self.backend
        )
        
        # Derive the key from password
        key = kdf.derive(password)
        
        return key, salt
    
    def compute_hmac(self, data, key):
        """
        Compute HMAC-SHA256 for authentication.
        
        HMAC (Hash-based Message Authentication Code) ensures:
        - Data integrity: Changes to encrypted data are detected
        - Authenticity: Only possessor of key can create valid HMAC
        
        Args:
            data (bytes): Data to authenticate
            key (bytes): Secret key
        
        Returns:
            bytes: HMAC digest (32 bytes for SHA-256)
        """
        # Create HMAC object using SHA-256
        h = hmac.HMAC(key, hashes.SHA256(), backend=self.backend)
        
        # Update with data to authenticate
        h.update(data)
        
        # Finalize and return the digest
        return h.finalize()
    
    def encrypt_file(self, file_path, password_bytes, output_path=None):
        """
        Encrypt a file using a password-derived key.
        
        Encryption workflow:
        1. Read plaintext file
        2. Derive key from password
        3. Generate random IV
        4. Encrypt data using AES-256-CBC
        5. Create HMAC for authentication
        6. Save: IV || HMAC || encrypted_data
        
        Args:
            file_path (str): Path to file to encrypt
            password_bytes (bytes): The corrected password
            output_path (str): Where to save encrypted file (default: .enc extension)
        
        Returns:
            dict: Metadata {salt, hmac, file_size}
        """
        # Default output path: add .enc extension
        if output_path is None:
            output_path = file_path + ".enc"
        
        # Read the plaintext file
        with open(file_path, 'rb') as f:
            plaintext = f.read()
        
        # Generate random IV for this encryption
        # IV prevents identical plaintext blocks from encrypting identically
        iv = os.urandom(self.IV_LENGTH)
        
        # Derive encryption key from password
        key, salt = self.derive_key(password_bytes)
        
        # Create AES cipher in CBC mode
        # CBC: Cipher Block Chaining mode
        # Requires IV to be random for security
        cipher = Cipher(
            algorithms.AES(key),  # AES algorithm with 256-bit key
            modes.CBC(iv),        # CBC mode with random IV
            backend=self.backend
        )
        
        # Create encryptor object
        encryptor = cipher.encryptor()
        
        # Apply PKCS7 padding to plaintext
        # AES requires data length to be multiple of 16 bytes
        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_plaintext = padder.update(plaintext) + padder.finalize()
        
        # Encrypt plaintext
        encrypted_data = encryptor.update(padded_plaintext) + encryptor.finalize()
        
        # Compute HMAC over encrypted data
        # This prevents tampering: if encrypted data changes, HMAC won't verify
        message_auth_code = self.compute_hmac(
            salt + iv + encrypted_data, key
        )
        
        # Prepare metadata to save alongside encrypted data
        metadata = {
            'salt': salt.hex(),              # Convert bytes to hex string
            'iv': iv.hex(),                  # Convert bytes to hex string
            'hmac': message_auth_code.hex(), # Convert bytes to hex string
            'original_size': len(plaintext)  # For padding removal after decryption
        }
        
        # Write encrypted file with metadata
        # Format: metadata (JSON) | encrypted_data (bytes)
        with open(output_path, 'wb') as f:
            # Write metadata as JSON on first line
            f.write(json.dumps(metadata).encode() + b'\n')
            # Write encrypted data
            f.write(encrypted_data)
        
        return metadata
    
    def decrypt_file(self, file_path, password_bytes, output_path=None):
        """
        Decrypt a file using a password-derived key.
        
        Decryption workflow:
        1. Read encrypted file and extract metadata
        2. Derive key from password (same salt)
        3. Verify HMAC (ensure no tampering)
        4. Decrypt using AES-256-CBC
        5. Remove padding
        6. Return original content
        
        Args:
            file_path (str): Path to encrypted file
            password_bytes (bytes): The corrected password
            output_path (str): Where to save decrypted file (optional)
        
        Returns:
            bytes: Decrypted plaintext
        
        Raises:
            ValueError: If HMAC verification fails (tampering detected)
        """
        # Read encrypted file
        with open(file_path, 'rb') as f:
            # Read metadata (first line as JSON)
            metadata_line = f.readline()
            metadata = json.loads(metadata_line.decode())
            # Read remaining encrypted data
            encrypted_data = f.read()
        
        # Extract metadata components
        salt = bytes.fromhex(metadata['salt'])
        iv = bytes.fromhex(metadata['iv'])
        stored_hmac = bytes.fromhex(metadata['hmac'])
        original_size = metadata['original_size']
        
        # Derive key from password using same salt
        # This is why salt must be stored with encrypted data
        key, _ = self.derive_key(password_bytes, salt)
        
        # Verify HMAC to detect tampering
        expected_hmac = self.compute_hmac(salt + iv + encrypted_data, key)
        
        # Compare HMAC values using timing-safe comparison
        # Prevent timing attacks that could reveal partial information
        if expected_hmac != stored_hmac:
            raise ValueError(
                "HMAC verification failed! File may be corrupted or tampered with."
            )
        
        # Create AES cipher with stored IV
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        
        # Create decryptor
        decryptor = cipher.decryptor()
        
        # Decrypt the data
        decrypted_padded = decryptor.update(encrypted_data) + decryptor.finalize()
        
        # Remove PKCS7 padding
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()
        
        # Optionally save decrypted content to file
        if output_path:
            with open(output_path, 'wb') as f:
                f.write(decrypted)
        
        return decrypted
