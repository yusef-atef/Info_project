"""
===============================================================================
GALOIS FIELD (GF) OPERATIONS MODULE - GF(256)
===============================================================================
This module implements basic Galois Field arithmetic operations over GF(256).

In Galois Field mathematics:
- Elements are integers from 0 to 255
- Addition is performed using XOR (exclusive OR) operation
- Multiplication uses a primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1

This is essential for Reed-Solomon error correction codes, which operate in
finite fields to detect and correct errors in data transmission.

Educational Purpose:
This implementation demonstrates the mathematical foundation of error correction
codes used in QR codes, barcodes, and deep space communications.
===============================================================================
"""

class GaloisField:
    """
    Galois Field GF(256) implementation for Reed-Solomon error correction.
    
    This class provides:
    - Finite field arithmetic (addition, multiplication, division)
    - Logarithm and exponential tables for efficient computation
    - Polynomial operations in GF(256)
    
    The primitive polynomial used: x^8 + x^4 + x^3 + x^2 + 1 (0x11D in binary)
    """
    
    def __init__(self, primitive_polynomial=0x11D):
        """
        Initialize the Galois Field with precomputed logarithm and exponential tables.
        
        Args:
            primitive_polynomial (int): The irreducible polynomial defining the field.
                                       Default is 0x11D for GF(256).
        
        The constructor builds:
        1. exp_table: 2^n for each n in GF(256)
        2. log_table: logarithm base 2 for each non-zero element
        """
        # Store the primitive polynomial for reference
        self.primitive_polynomial = primitive_polynomial
        
        # Initialize tables with zeros
        # exp_table: exponential lookup (2^n mod primitive_polynomial)
        self.exp_table = [0] * 512  # Extended to 512 for wraparound
        # log_table: logarithm lookup (log base 2 for each value)
        self.log_table = [0] * 256
        
        # Build the exponential table using repeated multiplication
        # This is the core of Galois Field: 2 is a primitive generator
        value = 1  # Start with 2^0 = 1
        for i in range(256):
            # Store 2^i in the exponential table
            self.exp_table[i] = value
            
            # Log table: record that log_2(value) = i
            # This inverse relationship enables fast multiplication/division
            self.log_table[value] = i
            
            # Calculate next power: value *= 2, with reduction by primitive polynomial
            # If the result exceeds 255 (8 bits), XOR with the polynomial
            value *= 2
            if value > 255:
                value ^= primitive_polynomial
        
        # Extend exp_table beyond 256 for modular arithmetic optimization
        # exp_table[256:512] = exp_table[0:256] for wraparound
        for i in range(256, 512):
            self.exp_table[i] = self.exp_table[i - 256]
        
        # Log table entry for 0 is undefined in finite fields
        # We set it to 0 by convention (multiply by 0 always gives 0)
        self.log_table[0] = 0
    
    def add(self, a, b):
        """
        Galois Field addition: a ⊕ b (XOR operation).
        
        In Galois Field, addition is implemented as bitwise XOR.
        This has special properties:
        - a + a = 0 (every element is its own additive inverse)
        - Commutative and associative
        
        Args:
            a (int): First operand (0-255)
            b (int): Second operand (0-255)
        
        Returns:
            int: Result of a ⊕ b (0-255)
        """
        return a ^ b
    
    def subtract(self, a, b):
        """
        Galois Field subtraction: a ⊖ b.
        
        Due to the properties of XOR in Galois Field:
        a - b = a + b = a ⊕ b
        
        This is because every element is its own inverse under addition.
        
        Args:
            a (int): First operand (0-255)
            b (int): Second operand (0-255)
        
        Returns:
            int: Result of a ⊖ b (0-255)
        """
        return a ^ b  # In GF, addition and subtraction are the same
    
    def multiply(self, a, b):
        """
        Galois Field multiplication: a ⊗ b using log/exp tables.
        
        Multiplication in Galois Field can be optimized using:
        log_a(a * b) = log(a) + log(b) mod 255
        
        This reduces multiplication to fast table lookups and addition.
        
        Special cases:
        - 0 * anything = 0
        - 1 * a = a
        
        Args:
            a (int): First operand (0-255)
            b (int): Second operand (0-255)
        
        Returns:
            int: Result of a ⊗ b in GF(256) (0-255)
        """
        # Handle zero multiplicatively: 0 * anything = 0
        if a == 0 or b == 0:
            return 0
        
        # Use logarithm property: log(a*b) = log(a) + log(b)
        # Look up logarithms, add them (mod 255), then look up exponential
        log_sum = self.log_table[a] + self.log_table[b]
        
        # Modulo 255 ensures the result wraps within the field
        # Use modulo 255, not 256, because the multiplicative group has order 255
        return self.exp_table[log_sum % 255]
    
    def divide(self, a, b):
        """
        Galois Field division: a ÷ b = a ⊗ b^(-1).
        
        Division is implemented as multiplication by the multiplicative inverse.
        The inverse of b is found using the log tables.
        
        Mathematical property:
        b^(-1) = 2^(255 - log(b)) in GF(256)
        
        Args:
            a (int): Dividend (0-255)
            b (int): Divisor (1-255, cannot be 0)
        
        Returns:
            int: Result of a ÷ b in GF(256) (0-255)
        
        Raises:
            ValueError: If divisor b is 0
        """
        # Prevent division by zero
        if b == 0:
            raise ValueError("Cannot divide by zero in Galois Field")
        
        # Calculate multiplicative inverse of b
        # In GF(256): b^(-1) = 2^(255 - log(b))
        b_inverse = self.exp_table[255 - self.log_table[b]]
        
        # Multiply a by the inverse of b
        return self.multiply(a, b_inverse)
    
    def power(self, a, n):
        """
        Galois Field exponentiation: a^n in GF(256).
        
        Using logarithm properties:
        log(a^n) = n * log(a)
        
        Args:
            a (int): Base (0-255)
            n (int): Exponent (non-negative integer)
        
        Returns:
            int: Result of a^n in GF(256) (0-255)
        """
        # Special case: 0^n = 0 for any positive n
        if a == 0:
            return 0 if n > 0 else 1
        
        # Use log tables for efficient computation
        # a^n = 2^(n * log(a))
        log_result = (n * self.log_table[a]) % 255
        return self.exp_table[log_result]
    
    def inverse(self, a):
        """
        Galois Field multiplicative inverse: a^(-1).
        
        The multiplicative inverse of a is the value b such that a * b = 1.
        
        Args:
            a (int): Element (1-255, cannot be 0)
        
        Returns:
            int: The multiplicative inverse of a (1-255)
        
        Raises:
            ValueError: If a is 0 (has no multiplicative inverse)
        """
        # 0 has no multiplicative inverse
        if a == 0:
            raise ValueError("Zero has no multiplicative inverse")
        
        # Use the formula: a^(-1) = 2^(255 - log(a))
        return self.exp_table[255 - self.log_table[a]]


def create_gf_mapping_table(gf, seed=None):
    """
    Create a random Galois Field mapping table for password encoding.
    
    This maps standard ASCII values to random GF(256) values, adding
    a layer of obfuscation and demonstrating the mapping concept.
    
    Args:
        gf (GaloisField): Galois Field instance
        seed (int): Random seed for reproducibility (optional)
    
    Returns:
        dict: Mapping from ASCII values (0-255) to random GF(256) values
    """
    import random
    
    # Set random seed if provided (for reproducible results)
    if seed is not None:
        random.seed(seed)
    
    # Create a list of all possible GF(256) values
    gf_values = list(range(256))
    
    # Shuffle the values randomly
    random.shuffle(gf_values)
    
    # Create mapping: position i → shuffled value at position i
    gf_mapping = {i: gf_values[i] for i in range(256)}
    
    return gf_mapping


def apply_gf_mapping(data, gf_mapping, reverse=False):
    """
    Apply or reverse a Galois Field mapping to data.
    
    Args:
        data (str or bytes): Data to map
        gf_mapping (dict): Mapping table
        reverse (bool): If True, reverse the mapping
    
    Returns:
        list: Mapped values
    """
    # Convert string to bytes if necessary
    if isinstance(data, str):
        data = data.encode()
    
    result = []
    
    if reverse:
        # Reverse mapping: find the key for each value
        reverse_mapping = {v: k for k, v in gf_mapping.items()}
        for byte in data:
            result.append(reverse_mapping[byte])
    else:
        # Forward mapping: apply the mapping table
        for byte in data:
            result.append(gf_mapping[byte])
    
    return result
