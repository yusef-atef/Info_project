"""
===============================================================================
PASSWORD CORRECTION MODULE
===============================================================================
This module demonstrates the core SecureCorrect concept: using Reed-Solomon
error correction codes to correct password entry errors.

The workflow:
1. User enters a password during setup
2. Password is encoded with Reed-Solomon parity bytes
3. User enters the password again (possibly with typos)
4. Syndromes detect errors
5. Error correction recovers the original password

This is an educational demonstration. In real applications, consider:
- User experience (how many errors can we allow?)
- Security implications (error correction info leak?)
- Multi-factor authentication
===============================================================================
"""

import hashlib
from galois_field import GaloisField, create_gf_mapping_table, apply_gf_mapping
from reed_solomon import ReedSolomon, simulate_transmission_errors


class PasswordCorrector:
    """
    Corrects password entry errors using Reed-Solomon codes.
    
    The password correction process:
    1. REGISTRATION:
       - User enters a password
       - Password is encoded with RS parity bytes
       - Parity bytes are stored
       - GF mapping table is created randomly
    
    2. AUTHENTICATION:
       - User enters a password (possibly with errors)
       - System applies GF mapping to convert to bytes
       - Syndromes are calculated from encoded password + parity
       - Errors are detected and corrected
       - Original password is recovered
    
    This allows users to make small mistakes in password entry while
    still gaining access (within the error correction capability).
    """
    
    def __init__(self, max_password_length=32, num_parity_bytes=8):
        """
        Initialize the PasswordCorrector.
        
        Args:
            max_password_length (int): Maximum password length to support
            num_parity_bytes (int): Number of RS parity bytes
                                   Can correct up to num_parity_bytes//2 errors
        """
        # Initialize Galois Field GF(256)
        self.gf = GaloisField()
        
        # Configuration parameters
        self.max_password_length = max_password_length
        self.num_parity_bytes = num_parity_bytes
        
        # Will be set during registration
        self.gf_mapping = None
        self.stored_parity_bytes = None
        self.password_hash = None
        self.rs_codec = None
    
    def register_password(self, password):
        """
        Register a password with Reed-Solomon encoding.
        
        Registration Process:
        1. Create random GF mapping table
        2. Convert password to bytes
        3. Pad password to fixed length
        4. Apply GF mapping
        5. Encode with Reed-Solomon parity bytes
        6. Store parity bytes and hash
        
        Args:
            password (str): The password to register
        
        Returns:
            dict: Registration metadata {
                'gf_mapping': dict,
                'parity_bytes': list,
                'password_hash': str,
                'max_correctable_errors': int
            }
        """
        # Step 1: Create random Galois Field mapping table
        # This table maps each ASCII value to a random GF(256) value
        # It adds obfuscation and demonstrates GF mapping concept
        self.gf_mapping = create_gf_mapping_table(self.gf)
        
        # Step 2: Convert password string to bytes
        password_bytes = password.encode()
        
        # Step 3: Pad password to fixed length with zeros
        # Padding ensures consistent codeword length
        if len(password_bytes) > self.max_password_length:
            raise ValueError(
                f"Password too long (max {self.max_password_length} bytes)"
            )
        
        # Pad with zeros to reach max length
        padded_password = list(password_bytes) + [0] * (
            self.max_password_length - len(password_bytes)
        )
        
        # Step 4: Apply GF mapping to convert to GF(256) values
        mapped_password = apply_gf_mapping(padded_password, self.gf_mapping)
        
        # Step 5: Create Reed-Solomon encoder
        # Initialize with number of data bytes = padded password length
        # num_parity_bytes = error correction capability
        self.rs_codec = ReedSolomon(
            self.gf,
            num_data_bytes=self.max_password_length,
            num_parity_bytes=self.num_parity_bytes
        )
        
        # Encode with RS parity bytes
        # Result: original data + parity bytes
        codeword = self.rs_codec.encode(mapped_password)
        
        # Step 6: Store parity bytes (last num_parity_bytes of codeword)
        # These are needed for error correction during authentication
        self.stored_parity_bytes = codeword[self.max_password_length:]
        
        # Create hash of original password for verification
        # This allows checking if correction was successful
        self.password_hash = hashlib.sha256(password.encode()).hexdigest()
        
        # Calculate maximum correctable errors
        max_correctable = self.num_parity_bytes // 2
        
        # Return metadata
        return {
            'gf_mapping': self.gf_mapping,
            'parity_bytes': self.stored_parity_bytes,
            'password_hash': self.password_hash,
            'max_correctable_errors': max_correctable,
            'message': (
                f"Password registered! Can correct up to {max_correctable} errors."
            )
        }
    
    def authenticate_password(self, entered_password, verbose=False):
        """
        Authenticate a password using Reed-Solomon error correction.
        
        Authentication Process:
        1. Convert entered password to bytes and apply GF mapping
        2. Append stored parity bytes to create extended codeword
        3. Calculate syndromes to detect errors
        4. Find error locations
        5. Correct errors
        6. Verify against stored password hash
        
        Args:
            entered_password (str): Password entered by user
            verbose (bool): If True, return detailed correction info
        
        Returns:
            dict or bool: 
                If verbose=False: True if correct, False otherwise
                If verbose=True: {
                    'success': bool,
                    'original_password': str or None,
                    'entered_password': str,
                    'syndromes': list,
                    'error_locations': list,
                    'errors_corrected': int,
                    'message': str
                }
        """
        # Validate that password was registered
        if self.rs_codec is None:
            raise RuntimeError("No password registered. Call register_password first.")
        
        # Step 1: Convert entered password to bytes
        # Replace '*' with null byte (0) to represent missing/unknown characters
        entered_password = entered_password.replace('*', '\x00')
        entered_bytes = entered_password.encode()
        
        # Pad entered password to fixed length
        if len(entered_bytes) > self.max_password_length:
            entered_bytes = entered_bytes[:self.max_password_length]
        
        padded_entered = list(entered_bytes) + [0] * (
            self.max_password_length - len(entered_bytes)
        )
        
        # Apply GF mapping to entered password
        mapped_entered = apply_gf_mapping(padded_entered, self.gf_mapping)
        
        # Step 2: Append stored parity bytes to create full codeword
        # The codeword is: mapped_password || parity_bytes
        received_codeword = mapped_entered + self.stored_parity_bytes
        
        # Step 3: Calculate syndromes
        # Syndromes are zero if no errors, non-zero if errors detected
        syndromes = self.rs_codec.calculate_syndromes(received_codeword)
        
        # Step 4: Find error locations
        error_locations = self.rs_codec.find_error_locations(syndromes)
        
        # Step 5: Correct errors
        corrected_codeword = self.rs_codec.correct_errors(
            received_codeword, syndromes, error_locations
        )
        
        # Step 6: Extract corrected password (remove parity bytes)
        corrected_mapped_password = corrected_codeword[:self.max_password_length]
        
        # Reverse GF mapping to get back to original bytes
        reverse_mapping = {v: k for k, v in self.gf_mapping.items()}
        corrected_bytes = [reverse_mapping[byte] for byte in corrected_mapped_password]
        
        # Remove padding (find first zero)
        try:
            padding_start = corrected_bytes.index(0)
            corrected_bytes = corrected_bytes[:padding_start]
        except ValueError:
            # No padding found (password uses all max_password_length bytes)
            pass
        
        # Convert to string
        try:
            corrected_password = bytes(corrected_bytes).decode()
        except (ValueError, UnicodeDecodeError):
            corrected_password = None
        
        # Step 7: Verify against stored password hash
        success = False
        message = ""
        
        if corrected_password:
            corrected_hash = hashlib.sha256(corrected_password.encode()).hexdigest()
            success = (corrected_hash == self.password_hash)
            
            if success:
                if len(error_locations) == 0:
                    message = "✓ Perfect match! No errors detected."
                else:
                    message = f"✓ Password corrected! Fixed {len(error_locations)} error(s)."
            else:
                message = "✗ Password mismatch after correction. Too many errors?"
        else:
            message = "✗ Could not decode corrected password."
        
        if verbose:
            return {
                'success': success,
                'original_password': corrected_password if success else None,
                'entered_password': entered_password,
                'syndromes': syndromes,
                'error_locations': error_locations,
                'errors_corrected': len(error_locations),
                'message': message
            }
        else:
            return success
    
    def calculate_password_hash(self, password):
        """
        Calculate SHA-256 hash of a password.
        
        This hash is used for verification and can be transmitted securely
        without revealing the actual password.
        
        Args:
            password (str): The password to hash
        
        Returns:
            str: Hexadecimal SHA-256 hash
        """
        return hashlib.sha256(password.encode()).hexdigest()
    
    def get_registration_data(self):
        """
        Get data needed to restore from registered password.
        
        Returns:
            dict: {gf_mapping, parity_bytes, password_hash}
        """
        if self.rs_codec is None:
            raise RuntimeError("No password registered yet.")
        
        return {
            'gf_mapping': self.gf_mapping,
            'parity_bytes': self.stored_parity_bytes,
            'password_hash': self.password_hash
        }
    
    def restore_from_registration_data(self, registration_data):
        """
        Restore password corrector state from stored registration data.
        
        Args:
            registration_data (dict): Data from get_registration_data()
        """
        self.gf_mapping = registration_data['gf_mapping']
        self.stored_parity_bytes = registration_data['parity_bytes']
        self.password_hash = registration_data['password_hash']
        
        # Recreate RS codec
        self.rs_codec = ReedSolomon(
            self.gf,
            num_data_bytes=self.max_password_length,
            num_parity_bytes=self.num_parity_bytes
        )
