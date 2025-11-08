"""
Verification module for validating puzzle solutions.
Ensures that found solutions are correct before saving them.
"""

import logging
from typing import Dict, Any, Optional

import utils

logger = logging.getLogger(__name__)


def verify_solution(puzzle: Dict[str, Any], solution: Dict[str, Any]) -> bool:
    """
    Verify that a solution is correct for a given puzzle.

    Args:
        puzzle: Puzzle dictionary with target address and other parameters
        solution: Solution dictionary with private key and derived values

    Returns:
        True if solution is valid, False otherwise
    """
    try:
        # Extract solution components
        private_key_dec = solution.get('private_key_dec')
        private_key_hex = solution.get('private_key_hex')
        public_key_hex = solution.get('public_key')
        address = solution.get('address')

        # Extract puzzle parameters
        target_address = puzzle.get('target_address')
        bit_level = puzzle.get('bit_level')

        # Validation step 1: Check that all required fields are present
        if not all([private_key_dec, private_key_hex, public_key_hex, address, target_address]):
            logger.error("Missing required fields in solution or puzzle")
            return False

        # Validation step 2: Verify private key format consistency
        try:
            # Convert hex to int and verify it matches decimal
            private_key_from_hex = int(private_key_hex, 16)

            if isinstance(private_key_dec, str):
                private_key_dec = int(private_key_dec)

            if private_key_from_hex != private_key_dec:
                logger.error(f"Private key mismatch: hex={private_key_from_hex}, dec={private_key_dec}")
                return False

        except (ValueError, TypeError) as e:
            logger.error(f"Invalid private key format: {e}")
            return False

        # Validation step 3: Verify private key is in valid range
        if not utils.validate_private_key(private_key_dec):
            logger.error(f"Private key {private_key_dec} is not in valid range")
            return False

        # Validation step 4: Derive public key from private key
        try:
            derived_public_key = utils.private_key_to_public_key(private_key_dec, compressed=True)
            derived_public_key_hex = derived_public_key.hex()
        except Exception as e:
            logger.error(f"Error deriving public key: {e}")
            return False

        # Validation step 5: Verify public key matches
        if derived_public_key_hex.lower() != public_key_hex.lower():
            logger.error(f"Public key mismatch: derived={derived_public_key_hex}, claimed={public_key_hex}")
            return False

        # Validation step 6: Calculate hash160
        try:
            hash160 = utils.hash160(derived_public_key)
        except Exception as e:
            logger.error(f"Error calculating hash160: {e}")
            return False

        # Validation step 7: Apply puzzle-specific transformations
        if bit_level == 46:
            # Apply XOR mask for puzzle 46
            try:
                mask_hex = '051bf9406af69d2b6c925795b51cf57456cf8291'
                hash160 = utils.apply_xor_mask(hash160, mask_hex)
            except Exception as e:
                logger.error(f"Error applying XOR mask: {e}")
                return False

        # Validation step 8: Generate address from hash160
        try:
            derived_address = utils.base58_check_encode(hash160, version=b'\x00')
        except Exception as e:
            logger.error(f"Error generating address: {e}")
            return False

        # Validation step 9: Verify address matches claimed address
        if derived_address != address:
            logger.error(f"Address mismatch: derived={derived_address}, claimed={address}")
            return False

        # Validation step 10: Verify address matches target address
        if derived_address != target_address:
            logger.error(f"Address doesn't match target: derived={derived_address}, target={target_address}")
            return False

        # All validations passed
        logger.info(f"Solution verified successfully for puzzle {puzzle.get('id', 'unknown')}")
        return True

    except Exception as e:
        logger.error(f"Unexpected error during verification: {e}", exc_info=True)
        return False


def verify_solution_detailed(puzzle: Dict[str, Any], solution: Dict[str, Any]) -> Dict[str, Any]:
    """
    Verify solution with detailed step-by-step results.

    Args:
        puzzle: Puzzle dictionary
        solution: Solution dictionary

    Returns:
        Dictionary with verification results and details
    """
    result = {
        'valid': False,
        'steps': [],
        'errors': [],
    }

    try:
        # Step 1: Field presence check
        step1 = {
            'name': 'Field Presence',
            'passed': False,
            'details': {}
        }

        required_solution_fields = ['private_key_dec', 'private_key_hex', 'public_key', 'address']
        required_puzzle_fields = ['target_address']

        missing_solution = [f for f in required_solution_fields if f not in solution]
        missing_puzzle = [f for f in required_puzzle_fields if f not in puzzle]

        if not missing_solution and not missing_puzzle:
            step1['passed'] = True
        else:
            step1['details']['missing_solution_fields'] = missing_solution
            step1['details']['missing_puzzle_fields'] = missing_puzzle
            result['errors'].append(f"Missing fields: solution={missing_solution}, puzzle={missing_puzzle}")

        result['steps'].append(step1)

        if not step1['passed']:
            return result

        # Step 2: Private key format consistency
        step2 = {
            'name': 'Private Key Format',
            'passed': False,
            'details': {}
        }

        try:
            private_key_hex = solution['private_key_hex']
            private_key_dec = solution['private_key_dec']

            if isinstance(private_key_dec, str):
                private_key_dec = int(private_key_dec)

            private_key_from_hex = int(private_key_hex, 16)

            step2['details']['hex'] = private_key_hex
            step2['details']['decimal'] = str(private_key_dec)
            step2['details']['match'] = (private_key_from_hex == private_key_dec)

            if private_key_from_hex == private_key_dec:
                step2['passed'] = True
            else:
                result['errors'].append(f"Private key format mismatch")

        except Exception as e:
            result['errors'].append(f"Private key format error: {e}")

        result['steps'].append(step2)

        if not step2['passed']:
            return result

        # Step 3: Public key derivation
        step3 = {
            'name': 'Public Key Derivation',
            'passed': False,
            'details': {}
        }

        try:
            derived_public_key = utils.private_key_to_public_key(private_key_dec, compressed=True)
            derived_public_key_hex = derived_public_key.hex()

            step3['details']['derived'] = derived_public_key_hex
            step3['details']['claimed'] = solution['public_key']
            step3['details']['match'] = (derived_public_key_hex.lower() == solution['public_key'].lower())

            if derived_public_key_hex.lower() == solution['public_key'].lower():
                step3['passed'] = True
            else:
                result['errors'].append("Public key doesn't match derived value")

        except Exception as e:
            result['errors'].append(f"Public key derivation error: {e}")

        result['steps'].append(step3)

        if not step3['passed']:
            return result

        # Step 4: Address generation
        step4 = {
            'name': 'Address Generation',
            'passed': False,
            'details': {}
        }

        try:
            # Calculate hash160
            hash160 = utils.hash160(derived_public_key)

            # Apply puzzle-specific transformations
            bit_level = puzzle.get('bit_level')
            if bit_level == 46:
                mask_hex = '051bf9406af69d2b6c925795b51cf57456cf8291'
                hash160 = utils.apply_xor_mask(hash160, mask_hex)
                step4['details']['xor_mask_applied'] = True

            # Generate address
            derived_address = utils.base58_check_encode(hash160, version=b'\x00')

            step4['details']['derived_address'] = derived_address
            step4['details']['claimed_address'] = solution['address']
            step4['details']['target_address'] = puzzle['target_address']

            step4['details']['claimed_match'] = (derived_address == solution['address'])
            step4['details']['target_match'] = (derived_address == puzzle['target_address'])

            if derived_address == solution['address'] and derived_address == puzzle['target_address']:
                step4['passed'] = True
                result['valid'] = True
            else:
                if derived_address != solution['address']:
                    result['errors'].append("Address doesn't match claimed value")
                if derived_address != puzzle['target_address']:
                    result['errors'].append("Address doesn't match target")

        except Exception as e:
            result['errors'].append(f"Address generation error: {e}")

        result['steps'].append(step4)

    except Exception as e:
        result['errors'].append(f"Unexpected error: {e}")

    return result


def verify_private_key_range(private_key: int, puzzle: Dict[str, Any]) -> bool:
    """
    Verify that a private key is within the expected range for a puzzle.

    Args:
        private_key: Private key as integer
        puzzle: Puzzle dictionary with range information

    Returns:
        True if within range, False otherwise
    """
    try:
        min_range = puzzle.get('min_range')
        max_range = puzzle.get('max_range')

        if min_range is None or max_range is None:
            logger.warning("Puzzle missing range information")
            return True  # Can't verify without range

        # Convert string ranges to int if needed
        if isinstance(min_range, str):
            min_range = int(min_range)
        if isinstance(max_range, str):
            max_range = int(max_range)

        in_range = min_range <= private_key <= max_range

        if not in_range:
            logger.error(f"Private key {private_key} not in expected range [{min_range}, {max_range}]")

        return in_range

    except Exception as e:
        logger.error(f"Error verifying private key range: {e}")
        return False


def verify_bit_level(private_key: int, expected_bit_level: int, tolerance: int = 1) -> bool:
    """
    Verify that a private key's bit length matches the expected bit level.

    Args:
        private_key: Private key as integer
        expected_bit_level: Expected bit level
        tolerance: Allowed tolerance in bits

    Returns:
        True if bit level matches (within tolerance), False otherwise
    """
    try:
        actual_bit_length = private_key.bit_length()

        difference = abs(actual_bit_length - expected_bit_level)

        in_tolerance = difference <= tolerance

        if not in_tolerance:
            logger.warning(f"Bit level mismatch: expected {expected_bit_level}, "
                          f"got {actual_bit_length} (diff: {difference})")

        return in_tolerance

    except Exception as e:
        logger.error(f"Error verifying bit level: {e}")
        return False


def quick_verify(private_key_dec: int, target_address: str, bit_level: Optional[int] = None) -> bool:
    """
    Quick verification of a private key against a target address.

    Args:
        private_key_dec: Private key as integer
        target_address: Target Bitcoin address
        bit_level: Optional bit level (for special handling like puzzle 46)

    Returns:
        True if valid, False otherwise
    """
    try:
        # Derive public key
        public_key = utils.private_key_to_public_key(private_key_dec, compressed=True)

        # Calculate hash160
        hash160 = utils.hash160(public_key)

        # Apply puzzle-specific transformations
        if bit_level == 46:
            mask_hex = '051bf9406af69d2b6c925795b51cf57456cf8291'
            hash160 = utils.apply_xor_mask(hash160, mask_hex)

        # Generate address
        address = utils.base58_check_encode(hash160, version=b'\x00')

        # Check match
        return address == target_address

    except Exception as e:
        logger.error(f"Quick verification error: {e}")
        return False


def batch_verify_solutions(puzzles: list, solutions: list) -> Dict[str, Any]:
    """
    Verify multiple solutions in batch.

    Args:
        puzzles: List of puzzle dictionaries
        solutions: List of solution dictionaries

    Returns:
        Dictionary with batch verification results
    """
    results = {
        'total': len(solutions),
        'valid': 0,
        'invalid': 0,
        'errors': 0,
        'details': []
    }

    # Create puzzle lookup
    puzzle_lookup = {p['id']: p for p in puzzles}

    for solution in solutions:
        puzzle_id = solution.get('puzzle_id')

        if puzzle_id not in puzzle_lookup:
            results['errors'] += 1
            results['details'].append({
                'puzzle_id': puzzle_id,
                'valid': False,
                'error': 'Puzzle not found'
            })
            continue

        puzzle = puzzle_lookup[puzzle_id]

        is_valid = verify_solution(puzzle, solution)

        if is_valid:
            results['valid'] += 1
        else:
            results['invalid'] += 1

        results['details'].append({
            'puzzle_id': puzzle_id,
            'valid': is_valid,
        })

    return results
