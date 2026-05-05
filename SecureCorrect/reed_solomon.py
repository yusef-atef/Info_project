"""
===============================================================================
REED-SOLOMON ERROR CORRECTION MODULE
===============================================================================
Reed-Solomon (RS) codes are a powerful form of error-correcting codes that
can detect and correct multiple byte errors in data.

How it works:
1. ENCODING: Given k data bytes, generate (n-k) parity bytes
   where n is the total length (data + parity).
   
2. SYNDROME CALCULATION: Compare received data with expected values
   to identify errors.
   
3. ERROR LOCATING: Use syndromes to find WHERE errors occurred.
   
4. ERROR CORRECTION: Calculate error magnitudes and fix corrupted bytes.

Mathematical Foundation:
- Polynomials over Galois Field GF(256)
- Syndromes derived from polynomial evaluation
- Berlekamp-Massey algorithm for finding error locations
- Forney algorithm for calculating error magnitudes

Educational Applications:
- QR codes use RS codes (can correct up to 30% data loss)
- Barcodes
- Deep space communication (Mars rovers)
- Data storage systems

This implementation is simplified for educational clarity.
===============================================================================
"""

from galois_field import GaloisField


class ReedSolomon:
    """
    Reed-Solomon error correction codec for GF(256).
    
    Supports encoding data with parity bytes and correcting errors
    up to (n_parity_bytes // 2) errors in the received data.
    
    Attributes:
        gf (GaloisField): Galois Field instance
        n (int): Total length (data + parity)
        k (int): Number of data bytes
        num_parity (int): Number of parity bytes (n - k)
    """
    
    def __init__(self, gf, num_data_bytes, num_parity_bytes):
        """
        Initialize Reed-Solomon encoder/decoder.
        
        Args:
            gf (GaloisField): Galois Field instance
            num_data_bytes (int): Number of data bytes (k)
            num_parity_bytes (int): Number of error correction bytes
        
        Example:
            For a 10-byte password with 4 parity bytes:
            rs = ReedSolomon(gf, 10, 4)
            This can correct up to 2 errors (4 // 2)
        """
        # Store configuration
        self.gf = gf
        self.k = num_data_bytes
        self.num_parity = num_parity_bytes
        self.n = num_data_bytes + num_parity_bytes
        
        # Primitive element for syndrome calculation
        self.alpha = 2
        
        # Precompute generator polynomial coefficients
        self.generator_polynomial = self._compute_generator_polynomial()
    
    def _compute_generator_polynomial(self):
        """
        Compute Reed-Solomon generator polynomial.
        
        The generator polynomial is:
        g(x) = (x - α^1)(x - α^2)...(x - α^num_parity)
        
        where α is a primitive root in GF(256) (typically α = 2).
        
        Returns:
            list: Coefficients of the generator polynomial
        
        The generator is used to encode data into codewords.
        """
        # Start with polynomial 1
        # Polynomial represented as list of coefficients [c0, c1, c2, ...]
        generator = [1]
        
        # Multiply by (x - α^i) for each parity byte position
        for i in range(1, self.num_parity + 1):
            # α^i: We use 2^i as the root (2 is primitive in GF(256))
            alpha_i = self.gf.power(2, i)
            
            # Multiply current generator by (x - α^i)
            # This is polynomial multiplication in GF(256)
            new_generator = [0] * (len(generator) + 1)
            
            for j in range(len(generator)):
                # Existing coefficients shifted (multiply by x)
                new_generator[j] ^= generator[j]
                # Subtract α^i times the coefficient (add in GF)
                new_generator[j + 1] ^= self.gf.multiply(generator[j], alpha_i)
            
            generator = new_generator
        
        return generator
    
    def encode(self, data):
        """
        Encode data with Reed-Solomon parity bytes.
        
        The process:
        1. Append zero parity bytes to the data
        2. Polynomial divide data by generator polynomial
        3. Replace zeros with division remainder (parity bytes)
        
        Args:
            data (list): Data bytes to encode (length must equal k)
        
        Returns:
            list: Encoded codeword (length n = k + num_parity)
        
        Example:
            data = [1, 2, 3, 4, 5]  # 5 bytes
            codeword = rs.encode(data)
            # Returns original data + 4 parity bytes
        """
        # Validate input
        if len(data) != self.k:
            raise ValueError(f"Data must be {self.k} bytes, got {len(data)}")
        
        # Create polynomial: data || zeros (append parity bytes as zeros)
        # This will be divided by generator polynomial
        message_poly = list(data) + [0] * self.num_parity
        
        # Perform polynomial division (modulo generator polynomial)
        # The remainder becomes the parity bytes
        remainder = self._polynomial_remainder(message_poly, self.generator_polynomial)
        
        # Replace the zero parity bytes with the calculated remainder
        # Result: original data + parity bytes
        codeword = data + remainder
        
        return codeword
    
    def _polynomial_remainder(self, dividend, divisor):
        """
        Compute polynomial remainder: dividend mod divisor over GF(256).
        
        This is polynomial long division, similar to grade-school arithmetic,
        but using Galois Field operations.
        
        Args:
            dividend (list): Dividend polynomial coefficients
            divisor (list): Divisor polynomial coefficients
        
        Returns:
            list: Remainder (length = len(divisor) - 1)
        """
        # Make working copy to avoid modifying original
        remainder = list(dividend)
        
        # Polynomial long division
        for i in range(len(remainder) - len(divisor) + 1):
            # Skip if the current coefficient is 0
            if remainder[i] == 0:
                continue
            
            # Scale factor: remainder[i] / divisor[0]
            # In GF, division uses multiplicative inverse
            scale = self.gf.divide(remainder[i], divisor[0])
            
            # Subtract scaled divisor from remainder
            for j in range(len(divisor)):
                # In GF, subtraction is XOR (same as addition)
                remainder[i + j] ^= self.gf.multiply(divisor[j], scale)
        
        # Return only the remainder (last num_parity bytes)
        return remainder[len(remainder) - len(divisor) + 1:]
    
    def calculate_syndromes(self, received_codeword):
        """
        Calculate syndrome values from received codeword.
        
        Syndromes are error indicators computed by evaluating the
        received polynomial at specific points (powers of α = 2).
        
        If all syndromes are 0: no errors detected (perfect reception)
        If syndromes are non-zero: errors detected at unknown positions
        
        Mathematical formula:
        S_i = received_polynomial(α^i) for i = 1, 2, ..., num_parity
        
        Args:
            received_codeword (list): Received data (may contain errors)
        
        Returns:
            list: Syndrome values (length = num_parity)
        """
        # Validate input length
        if len(received_codeword) != self.n:
            raise ValueError(f"Codeword must be {self.n} bytes, got {len(received_codeword)}")
        
        syndromes = []
        
        # Calculate S_i = polynomial(α^i)
        for i in range(1, self.num_parity + 1):
            # Evaluate received polynomial at α^i (where α = 3)
            alpha_i = self.gf.power(2, i)
            
            # Horner's method: evaluate polynomial efficiently
            # P(x) = a0 + a1*x + a2*x^2 + ... evaluated as:
            # (...((a_n * x + a_(n-1)) * x + ...) + a_1) * x + a_0
            
            syndrome = 0
            for byte in received_codeword:
                syndrome = self.gf.multiply(syndrome, alpha_i)
                syndrome ^= byte  # XOR is addition in GF
            
            syndromes.append(syndrome)
        
        return syndromes
    
    def find_error_locator_poly(self, syndromes):
        """
        Berlekamp-Massey algorithm to find the error locator polynomial.
        Polynomials are represented as lists where poly[i] is the coefficient of x^i.
        """
        C = [1] 
        B = [1]
        
        L = 0
        m = 1
        b = 1
        
        for n in range(self.num_parity):
            d = syndromes[n]
            for i in range(1, L + 1):
                if i < len(C):
                    term = self.gf.multiply(C[i], syndromes[n-i])
                    d ^= term
            
            if d == 0:
                m += 1
            else:
                b_inv = self.gf.inverse(b)
                factor = self.gf.multiply(d, b_inv)
                
                shifted_B = [0] * m + B
                scaled_B = [self.gf.multiply(factor, c) for c in shifted_B]
                
                T = list(C)
                for i in range(len(scaled_B)):
                    if i < len(T):
                        T[i] ^= scaled_B[i]
                    else:
                        T.append(scaled_B[i])
                
                if 2 * L <= n:
                    L = n + 1 - L
                    B = C
                    b = d
                    m = 1
                else:
                    m += 1
                
                C = T
                
        return C

    def find_error_locations(self, syndromes):
        """
        Find error locations using Berlekamp-Massey and Chien search.
        
        Args:
            syndromes (list): Syndrome values from calculate_syndromes()
        
        Returns:
            list: Indices where errors are detected (0 = first byte)
        """
        # If all syndromes are zero, no errors
        if all(s == 0 for s in syndromes):
            return []
            
        # 1. Find error locator polynomial using Berlekamp-Massey
        locator = self.find_error_locator_poly(syndromes)
        
        # Degree of locator polynomial is the number of errors
        num_errors = len(locator) - 1
        
        # If degree is greater than parity/2, too many errors to correct
        if num_errors > self.num_parity // 2:
            return []
            
        # 2. Find roots using Chien search
        error_locations = []
        for i in range(self.n):
            # Evaluate locator(x) at x = alpha^(-i)
            # alpha^(-i) = alpha^(255 - i)
            x = self.gf.power(2, (255 - i) % 255)
            
            result = 0
            for j in range(len(locator)):
                term = self.gf.multiply(locator[j], self.gf.power(x, j))
                result ^= term
                
            if result == 0:
                # Root found at alpha^(-i) => error at position i from the right
                actual_pos = self.n - 1 - i
                error_locations.append(actual_pos)
                
        # Check if we found the expected number of errors
        if len(error_locations) != num_errors:
            return []
            
        return error_locations

    def get_error_evaluator(self, syndromes, locator):
        """
        Calculate the error evaluator polynomial Omega(x).
        Omega(x) = (S(x) * Lambda(x)) mod x^(2t)
        """
        S = syndromes
        Omega = [0] * (len(S) + len(locator) - 1)
        for i in range(len(S)):
            for j in range(len(locator)):
                Omega[i + j] ^= self.gf.multiply(S[i], locator[j])
                
        return Omega[:self.num_parity]

    def poly_derivative(self, poly):
        """
        Formal derivative of a polynomial in GF(256).
        """
        deriv = [0] * max(1, len(poly) - 1)
        for i in range(1, len(poly)):
            if i % 2 == 1:
                deriv[i - 1] = poly[i]
        return deriv

    def correct_errors(self, received_codeword, syndromes, error_locations):
        """
        Correct detected errors using the Forney algorithm.
        
        Args:
            received_codeword (list): Received data (with errors)
            syndromes (list): Syndrome values
            error_locations (list): Positions of detected errors
        
        Returns:
            list: Corrected codeword
        """
        corrected = list(received_codeword)
        
        if not error_locations:
            return corrected
            
        locator = self.find_error_locator_poly(syndromes)
        omega = self.get_error_evaluator(syndromes, locator)
        locator_deriv = self.poly_derivative(locator)
        
        for actual_pos in error_locations:
            # The power p is n - 1 - actual_pos
            p = self.n - 1 - actual_pos
            
            X_k = self.gf.power(self.alpha, p)
            X_k_inv = self.gf.power(self.alpha, (255 - p) % 255)
            
            # Evaluate Omega(X_k_inv)
            omega_val = 0
            for j in range(len(omega)):
                omega_val ^= self.gf.multiply(omega[j], self.gf.power(X_k_inv, j))
                
            # Evaluate Lambda'(X_k_inv)
            deriv_val = 0
            for j in range(len(locator_deriv)):
                deriv_val ^= self.gf.multiply(locator_deriv[j], self.gf.power(X_k_inv, j))
                
            if deriv_val == 0:
                continue
                
            # Error magnitude e_k = Omega(X_k_inv) / Lambda'(X_k_inv)
            # (In GF(256), minus is just plus, and no extra X_k factor needed)
            e_k = self.gf.divide(omega_val, deriv_val)
            
            corrected[actual_pos] ^= e_k
            
        return corrected
    
    def decode(self, received_codeword):
        """
        Complete Reed-Solomon decode operation: detect and correct errors.
        
        Returns the corrected data without the parity bytes.
        
        Args:
            received_codeword (list): Received codeword (possibly with errors)
        
        Returns:
            tuple: (corrected_data, num_errors_corrected, syndromes)
        """
        # Step 1: Calculate syndromes to detect errors
        syndromes = self.calculate_syndromes(received_codeword)
        
        # Check if no errors (all syndromes zero)
        if all(s == 0 for s in syndromes):
            # Perfect reception: return only the data portion
            return received_codeword[:self.k], 0, syndromes
        
        # Step 2: Find error locations
        error_locations = self.find_error_locations(syndromes)
        
        # Step 3: Correct errors
        corrected_codeword = self.correct_errors(
            received_codeword, syndromes, error_locations
        )
        
        # Step 4: Return corrected data (without parity bytes)
        corrected_data = corrected_codeword[:self.k]
        num_errors = len(error_locations)
        
        return corrected_data, num_errors, syndromes


def simulate_transmission_errors(data, num_errors):
    """
    Simulate transmission errors by corrupting random bytes.
    
    This is used to demonstrate error correction capabilities.
    
    Args:
        data (list): Original data
        num_errors (int): Number of bytes to corrupt
    
    Returns:
        list: Corrupted data with random bit flips
    """
    import random
    
    corrupted = list(data)
    
    # Randomly select positions to corrupt
    error_positions = random.sample(range(len(corrupted)), min(num_errors, len(corrupted)))
    
    # Corrupt each selected byte with a random error
    for pos in error_positions:
        # Generate a random error value (non-zero)
        error_value = random.randint(1, 255)
        # XOR the byte with the error (add in GF)
        corrupted[pos] ^= error_value
    
    return corrupted, error_positions
