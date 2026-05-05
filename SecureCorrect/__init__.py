# SecureCorrect Package

"""
SecureCorrect: Educational demonstration of Reed-Solomon error correction
codes applied to password-protected file encryption.

This package contains:
- galois_field: GF(256) arithmetic operations
- reed_solomon: Error correction codec
- encryption: File encryption/decryption
- password_corrector: Password registration and correction
"""

__version__ = "1.0.0"
__author__ = "Educational Project"

from .galois_field import GaloisField, create_gf_mapping_table, apply_gf_mapping
from .reed_solomon import ReedSolomon, simulate_transmission_errors
from .encryption import FileEncryptor
from .password_corrector import PasswordCorrector

__all__ = [
    'GaloisField',
    'create_gf_mapping_table',
    'apply_gf_mapping',
    'ReedSolomon',
    'simulate_transmission_errors',
    'FileEncryptor',
    'PasswordCorrector'
]
