"""
===============================================================================
SECURECORRECT - CLI MAIN APPLICATION
===============================================================================
Educational demonstration of Reed-Solomon error correction codes applied to
password-protected file encryption.

This script showcases:
1. Galois Field (GF(256)) arithmetic
2. Reed-Solomon encoding/decoding
3. Error detection and correction
4. Password-based file encryption
5. Step-by-step educational output with visual separators

Usage:
    python main.py setup    - Register password and encrypt a file
    python main.py access   - Authenticate and decrypt a file

The script prints detailed logs at every step, making it suitable for
educational presentations and learning the mathematics behind ECC.
===============================================================================
"""

import os
import sys
import json
from pathlib import Path
from colorama import Fore, Back, Style, init

# Initialize colorama for colored terminal output
init(autoreset=True)

# Import our custom modules
from galois_field import GaloisField, create_gf_mapping_table
from reed_solomon import ReedSolomon
from encryption import FileEncryptor
from password_corrector import PasswordCorrector


class Colors:
    """
    ANSI color codes for terminal output.
    
    Makes the terminal output readable and visually organized.
    Useful for presentations and educational demonstrations.
    """
    # Foreground colors
    HEADER = Fore.CYAN
    SUCCESS = Fore.GREEN
    WARNING = Fore.YELLOW
    ERROR = Fore.RED
    INFO = Fore.BLUE
    SECTION = Fore.MAGENTA
    
    # Text styling
    BOLD = Style.BRIGHT
    DIM = Style.DIM
    RESET = Style.RESET_ALL


def print_header(title, width=80):
    """
    Print a formatted section header.
    
    Args:
        title (str): Header text
        width (int): Width of the header line
    """
    print(f"\n{Colors.SECTION}{Colors.BOLD}{'=' * width}{Colors.RESET}")
    print(f"{Colors.SECTION}{Colors.BOLD}{title.center(width)}{Colors.RESET}")
    print(f"{Colors.SECTION}{Colors.BOLD}{'=' * width}{Colors.RESET}\n")


def print_subheader(title):
    """
    Print a formatted subsection header.
    
    Args:
        title (str): Subsection text
    """
    print(f"\n{Colors.INFO}{Colors.BOLD}▶ {title}{Colors.RESET}")
    print(f"{Colors.INFO}{'-' * (len(title) + 2)}{Colors.RESET}")


def print_info(label, value, indent=2):
    """
    Print an information line with label and value.
    
    Args:
        label (str): Label for the information
        value: Value to display (will be converted to string)
        indent (int): Indentation spaces
    """
    indent_str = " " * indent
    print(f"{indent_str}{Colors.INFO}{label}:{Colors.RESET} {value}")


def print_success(message, indent=2):
    """
    Print a success message.
    
    Args:
        message (str): Message text
        indent (int): Indentation spaces
    """
    indent_str = " " * indent
    print(f"{indent_str}{Colors.SUCCESS}✓ {message}{Colors.RESET}")


def print_error(message, indent=2):
    """
    Print an error message.
    
    Args:
        message (str): Message text
        indent (int): Indentation spaces
    """
    indent_str = " " * indent
    print(f"{indent_str}{Colors.ERROR}✗ {message}{Colors.RESET}")


def print_data_hex(label, data, max_display=32, indent=2):
    """
    Print binary data as hexadecimal.
    
    Args:
        label (str): Label for the data
        data: Bytes or list to display
        max_display (int): Maximum bytes to display before truncating
        indent (int): Indentation spaces
    """
    indent_str = " " * indent
    
    # Convert to bytes if necessary
    if isinstance(data, list):
        data = bytes(data)
    
    # Convert to hex string
    hex_str = data.hex()
    
    # Truncate if too long
    if len(hex_str) > max_display * 2:
        hex_str = hex_str[:max_display * 2] + "..."
    
    print(f"{indent_str}{Colors.INFO}{label}:{Colors.RESET}")
    print(f"{indent_str}  {hex_str}")


def print_array(label, array, max_display=16, indent=2):
    """
    Print an array or list of values.
    
    Args:
        label (str): Label for the array
        array: Array to display
        max_display (int): Maximum items to display before truncating
        indent (int): Indentation spaces
    """
    indent_str = " " * indent
    
    # Format as comma-separated values
    if len(array) > max_display:
        display = array[:max_display]
        array_str = ", ".join(str(x) for x in display) + f", ... ({len(array)} total)"
    else:
        array_str = ", ".join(str(x) for x in array)
    
    print(f"{indent_str}{Colors.INFO}{label}:{Colors.RESET}")
    print(f"{indent_str}  [{array_str}]")


def setup_mode():
    """
    Setup Mode: Register password and encrypt a file.
    
    Workflow:
    1. Get file to encrypt from user
    2. Get password from user
    3. Register password with Reed-Solomon encoding
    4. Display GF mapping and parity bytes
    5. Encrypt file with password hash
    6. Save metadata for authentication phase
    """
    print_header("SECURECORRECT - SETUP MODE")
    print(f"{Colors.INFO}{Colors.BOLD}Registering password and encrypting file...{Colors.RESET}\n")
    
    # Step 1: Get file path from user
    print_subheader("Step 1: Select File to Encrypt")
    print(f"{Colors.DIM}(Files should be in ./data/ directory){Colors.RESET}")
    
    file_path = input(f"{Colors.INFO}Enter file path to encrypt: {Colors.RESET}").strip()
    
    # Verify file exists
    if not os.path.exists(file_path):
        print_error(f"File not found: {file_path}")
        return
    
    # Check file size
    file_size = os.path.getsize(file_path)
    print_info("File path", file_path)
    print_info("File size", f"{file_size} bytes")
    
    # Step 2: Get password from user
    print_subheader("Step 2: Enter Password for Registration")
    password = input(f"{Colors.INFO}Enter a password: {Colors.RESET}")
    
    if not password:
        print_error("Password cannot be empty")
        return
    
    print_success(f"Password registered: {len(password)} characters")
    
    # Step 3: Initialize password corrector
    print_subheader("Step 3: Initialize Reed-Solomon Encoder")
    print(f"{Colors.DIM}Creating Galois Field and Reed-Solomon codec...{Colors.RESET}\n")
    
    # Configuration parameters
    MAX_PASSWORD_LENGTH = 32
    NUM_PARITY_BYTES = 8
    
    # Create password corrector
    corrector = PasswordCorrector(
        max_password_length=MAX_PASSWORD_LENGTH,
        num_parity_bytes=NUM_PARITY_BYTES
    )
    
    print_info("Galois Field", "GF(256) initialized")
    print_info("Max password length", f"{MAX_PASSWORD_LENGTH} bytes")
    print_info("Parity bytes", NUM_PARITY_BYTES)
    print_info("Error correction capability", f"Up to {NUM_PARITY_BYTES // 2} errors")
    
    # Step 4: Register password
    print_subheader("Step 4: Password Registration with Reed-Solomon Encoding")
    print(f"{Colors.DIM}Processing password through RS encoder...{Colors.RESET}\n")
    
    registration_data = corrector.register_password(password)
    
    # Display GF mapping table
    print_info("Galois Field Mapping Table Generated", "✓")
    gf_mapping = registration_data['gf_mapping']
    print_array("GF Mapping (first 16 entries)", list(gf_mapping.items())[:16])
    
    # Display password information
    print_subheader("Password Details")
    password_bytes = password.encode()
    print_info("Original password", password)
    print_data_hex("Password (UTF-8 bytes)", password_bytes)
    
    # Display GF representation
    from password_corrector import apply_gf_mapping
    padded_pwd = list(password_bytes) + [0] * (MAX_PASSWORD_LENGTH - len(password_bytes))
    mapped_pwd = apply_gf_mapping(padded_pwd, gf_mapping)
    print_array("GF Representation", mapped_pwd[:len(password_bytes)])
    
    # Display parity bytes
    parity_bytes = registration_data['parity_bytes']
    print_subheader("Reed-Solomon Parity Bytes")
    print_array("Parity bytes (for error correction)", parity_bytes)
    print_info("Parity size", f"{len(parity_bytes)} bytes")
    
    # Display password hash
    password_hash = registration_data['password_hash']
    password_hash_bytes = bytes.fromhex(password_hash)
    print_data_hex("Password SHA-256 hash", password_hash_bytes[:])
    
    # Step 5: Encrypt file
    print_subheader("Step 5: Encrypt File")
    print(f"{Colors.DIM}Deriving encryption key and encrypting file...{Colors.RESET}\n")
    
    encryptor = FileEncryptor()
    
    # Convert password to bytes for encryption
    password_hash_bytes = bytes.fromhex(password_hash)[:32]  # Use hash as key material
    
    try:
        metadata = encryptor.encrypt_file(file_path, password_hash_bytes)
        output_path = file_path + ".enc"
        
        print_success("File encrypted successfully")
        print_info("Output file", output_path)
        print_data_hex("Salt (random)", bytes.fromhex(metadata['salt'])[:8])
        print_data_hex("IV (random)", bytes.fromhex(metadata['iv'])[:8])
        print_data_hex("HMAC (authentication)", bytes.fromhex(metadata['hmac'])[:8])
        
    except Exception as e:
        print_error(f"Encryption failed: {e}")
        return
    
    # Step 6: Save registration metadata
    print_subheader("Step 6: Save Registration Metadata")
    
    metadata_file = file_path + ".metadata"
    metadata_dict = {
        'gf_mapping': registration_data['gf_mapping'],
        'parity_bytes': registration_data['parity_bytes'],
        'password_hash': registration_data['password_hash'],
        'original_file': file_path,
        'encrypted_file': output_path
    }
    
    # Convert to JSON-serializable format
    metadata_to_save = {
        'gf_mapping': {str(k): v for k, v in metadata_dict['gf_mapping'].items()},
        'parity_bytes': metadata_dict['parity_bytes'],
        'password_hash': metadata_dict['password_hash'],
        'original_file': metadata_dict['original_file'],
        'encrypted_file': metadata_dict['encrypted_file']
    }
    
    with open(metadata_file, 'w') as f:
        json.dump(metadata_to_save, f, indent=2)
    
    print_success("Metadata saved for authentication phase")
    print_info("Metadata file", metadata_file)
    
    # Summary
    print_header("SETUP COMPLETE")
    print(f"{Colors.SUCCESS}{Colors.BOLD}Password registered and file encrypted!{Colors.RESET}\n")
    print(f"{Colors.INFO}Next: Run 'python main.py access' to test authentication.{Colors.RESET}")
    print(f"{Colors.INFO}Try entering the password with some intentional typos!{Colors.RESET}\n")


def access_mode():
    """
    Access Mode: Authenticate with password correction and decrypt file.
    
    Workflow:
    1. Load registration metadata
    2. Get password attempt from user
    3. Calculate syndromes
    4. Detect and correct errors
    5. Verify corrected password
    6. Decrypt file if authentication succeeds
    """
    print_header("SECURECORRECT - ACCESS MODE")
    print(f"{Colors.INFO}{Colors.BOLD}Authenticating with password correction...{Colors.RESET}\n")
    
    # Step 1: Load metadata
    print_subheader("Step 1: Load Registration Metadata")
    
    metadata_file = input(f"{Colors.INFO}Enter metadata file path: {Colors.RESET}").strip()
    
    if not os.path.exists(metadata_file):
        print_error(f"Metadata file not found: {metadata_file}")
        return
    
    try:
        with open(metadata_file, 'r') as f:
            metadata = json.load(f)
    except Exception as e:
        print_error(f"Failed to load metadata: {e}")
        return
    
    print_success("Metadata loaded successfully")
    
    # Convert string keys back to integers in GF mapping
    gf_mapping = {int(k): v for k, v in metadata['gf_mapping'].items()}
    parity_bytes = metadata['parity_bytes']
    password_hash = metadata['password_hash']
    encrypted_file = metadata['encrypted_file']
    
    print_info("Original file", metadata['original_file'])
    print_info("Encrypted file", encrypted_file)
    
    # Step 2: Get password attempt
    print_subheader("Step 2: Enter Password for Authentication")
    print(f"{Colors.INFO}{Colors.DIM}(Try making a few typos or use * for missing characters!){Colors.RESET}\n")
    
    entered_password = input(f"{Colors.INFO}Enter password (use * for missing characters): {Colors.RESET}")
    
    # Step 3: Set up password corrector
    print_subheader("Step 3: Initialize Password Correction System")
    
    MAX_PASSWORD_LENGTH = 32
    NUM_PARITY_BYTES = 8
    
    corrector = PasswordCorrector(
        max_password_length=MAX_PASSWORD_LENGTH,
        num_parity_bytes=NUM_PARITY_BYTES
    )
    
    # Restore from registration data
    registration_data = {
        'gf_mapping': gf_mapping,
        'parity_bytes': parity_bytes,
        'password_hash': password_hash
    }
    corrector.restore_from_registration_data(registration_data)
    
    print_success("Password corrector initialized")
    print_info("GF mapping restored", "✓")
    print_info("Parity bytes loaded", f"{len(parity_bytes)} bytes")
    
    # Step 4: Authenticate with error correction
    print_subheader("Step 4: Password Authentication with Error Correction")
    print(f"{Colors.DIM}Processing entered password through RS decoder...{Colors.RESET}\n")
    
    auth_result = corrector.authenticate_password(entered_password, verbose=True)
    
    # Display detailed correction information
    print_subheader("Syndrome Analysis")
    syndromes = auth_result['syndromes']
    print_array("Syndrome values", syndromes)
    
    if all(s == 0 for s in syndromes):
        print_success("All syndromes are zero - no errors detected!")
    else:
        print_error(f"{sum(1 for s in syndromes if s != 0)} non-zero syndromes")
    
    print_subheader("Error Correction Results")
    error_locations = auth_result['error_locations']
    errors_corrected = auth_result['errors_corrected']
    
    if len(error_locations) > 0:
        print_array("Error locations detected", error_locations)
        print_info("Errors corrected", errors_corrected)
        if auth_result.get('original_password') is not None:
            print_info("Recovered password", auth_result['original_password'])
    else:
        print_success("No errors detected or corrected")
    
    print_subheader("Authentication Result")
    success = auth_result['success']
    message = auth_result['message']
    
    if success:
        print_success(message)
        print_info("Original password recovered", "✓")
    else:
        print_error(message)
        print_error("Too many errors to correct")
        return
    
    # Step 5: Decrypt file
    print_subheader("Step 5: Decrypt File")
    print(f"{Colors.DIM}Using corrected password to decrypt file...{Colors.RESET}\n")
    
    if not os.path.exists(encrypted_file):
        print_error(f"Encrypted file not found: {encrypted_file}")
        return
    
    try:
        encryptor = FileEncryptor()
        password_hash_bytes = bytes.fromhex(password_hash)[:32]
        
        decrypted_content = encryptor.decrypt_file(encrypted_file, password_hash_bytes)
        
        print_success("File decrypted successfully!")
        print_info("Decrypted size", f"{len(decrypted_content)} bytes")
        
        # Display decrypted content preview
        try:
            preview = decrypted_content.decode()[:100]
            print_info("Content preview", repr(preview))
        except UnicodeDecodeError:
            print_info("Content type", "Binary data")
        
        # Save decrypted file
        output_path = encrypted_file.replace('.enc', '.decrypted')
        with open(output_path, 'wb') as f:
            f.write(decrypted_content)
        
        print_success(f"Decrypted file saved to: {output_path}")
        
    except ValueError as e:
        print_error(f"Decryption failed (possibly due to tampering): {e}")
        return
    except Exception as e:
        print_error(f"Decryption error: {e}")
        return
    
    # Summary
    print_header("AUTHENTICATION COMPLETE")
    print(f"{Colors.SUCCESS}{Colors.BOLD}Password corrected and file decrypted!{Colors.RESET}\n")
    print(f"{Colors.INFO}The error correction capability of Reed-Solomon codes{Colors.RESET}")
    print(f"{Colors.INFO}allows authentication even with password entry errors.{Colors.RESET}\n")


def demonstrate_mode():
    """
    Demonstrate the technology with a simple example.
    
    Shows the mathematical concepts without file operations.
    """
    print_header("SECURECORRECT - DEMONSTRATION MODE")
    print(f"{Colors.INFO}Demonstrating Reed-Solomon error correction...{Colors.RESET}\n")
    
    # Initialize components
    gf = GaloisField()
    
    # Example data
    example_data = [100, 101, 102, 103, 104]
    
    print_subheader("Example Data")
    print_array("Original bytes", example_data)
    
    # Encode with Reed-Solomon
    rs = ReedSolomon(gf, len(example_data), 4)
    codeword = rs.encode(example_data)
    
    print_subheader("Reed-Solomon Encoding")
    print_array("Encoded codeword (data + parity)", codeword)
    
    # Simulate errors
    from reed_solomon import simulate_transmission_errors
    corrupted, error_positions = simulate_transmission_errors(codeword, 2)
    
    print_subheader("Simulated Transmission Errors")
    print_array("Corrupted codeword", corrupted)
    print_array("Error positions", error_positions)
    
    # Decode and correct
    print_subheader("Error Detection and Correction")
    syndromes = rs.calculate_syndromes(corrupted)
    print_array("Syndromes calculated", syndromes)
    
    error_locations = rs.find_error_locations(syndromes)
    print_array("Error locations found", error_locations)
    
    corrected = rs.correct_errors(corrupted, syndromes, error_locations)
    
    print_subheader("Correction Result")
    print_array("Corrected codeword", corrected)
    
    recovered_data = corrected[:len(example_data)]
    
    if recovered_data == example_data:
        print_success("Successfully recovered original data!")
    else:
        print_error("Data recovery failed")
    
    print_array("Recovered data", recovered_data)


def main():
    """
    Main entry point for the SecureCorrect CLI application.
    
    Provides three modes:
    - setup: Register password and encrypt file
    - access: Authenticate and decrypt file
    - demo: Demonstrate error correction without files
    """
    print(f"\n{Colors.HEADER}{Colors.BOLD}")
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║         SECURECORRECT - Educational Demonstration        ║")
    print("║     Reed-Solomon Error Correction + File Encryption      ║")
    print("╚═══════════════════════════════════════════════════════════╝")
    print(Colors.RESET)
    
    if len(sys.argv) < 2:
        print(f"\n{Colors.INFO}Usage:{Colors.RESET}")
        print(f"  python main.py {Colors.SUCCESS}setup{Colors.RESET}      - Register password and encrypt file")
        print(f"  python main.py {Colors.SUCCESS}access{Colors.RESET}     - Authenticate and decrypt file")
        print(f"  python main.py {Colors.SUCCESS}demo{Colors.RESET}       - Demonstrate error correction")
        return
    
    mode = sys.argv[1].lower()
    
    try:
        if mode == 'setup':
            setup_mode()
        elif mode == 'access':
            access_mode()
        elif mode == 'demo':
            demonstrate_mode()
        else:
            print_error(f"Unknown mode: {mode}")
            print(f"{Colors.INFO}Valid modes: setup, access, demo{Colors.RESET}")
    
    except KeyboardInterrupt:
        print(f"\n\n{Colors.WARNING}Operation cancelled by user{Colors.RESET}\n")
    except Exception as e:
        print_error(f"Unexpected error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
