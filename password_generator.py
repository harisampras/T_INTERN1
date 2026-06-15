"""
password_generator.py - Generates cryptographically secure random passwords.

Uses Python's 'secrets' module (preferred over 'random' for security-sensitive work).
"""

import secrets
import string

# ---------------------------------------------------------------------------
# Character pools
# ---------------------------------------------------------------------------
UPPERCASE  = string.ascii_uppercase          # A-Z
LOWERCASE  = string.ascii_lowercase          # a-z
DIGITS     = string.digits                   # 0-9
SPECIAL    = "!@#$%^&*()-_=+[]{}|;:,.<>?"   # Curated special chars (no backslash/quotes)

# Default full pool
FULL_POOL  = UPPERCASE + LOWERCASE + DIGITS + SPECIAL


# ---------------------------------------------------------------------------
# generate_password
# Generates a random password guaranteeing at least one char from each set.
# ---------------------------------------------------------------------------
def generate_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_special: bool = True,
) -> str:
    """
    Generate a cryptographically secure random password.

    Parameters
    ----------
    length       : Total number of characters (default 16, minimum 8).
    use_uppercase: Include uppercase letters.
    use_lowercase: Include lowercase letters.
    use_digits   : Include digits.
    use_special  : Include special characters.

    Returns
    -------
    A random password string that satisfies the selected criteria.

    Raises
    ------
    ValueError   : If no character categories are selected or length < 8.
    """

    # --- Validate length ---
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    # --- Build the pool and mandatory characters ---
    pool      = ""
    mandatory = []   # At least one from each selected category

    if use_uppercase:
        pool += UPPERCASE
        mandatory.append(secrets.choice(UPPERCASE))

    if use_lowercase:
        pool += LOWERCASE
        mandatory.append(secrets.choice(LOWERCASE))

    if use_digits:
        pool += DIGITS
        mandatory.append(secrets.choice(DIGITS))

    if use_special:
        pool += SPECIAL
        mandatory.append(secrets.choice(SPECIAL))

    if not pool:
        raise ValueError("At least one character category must be selected.")

    # --- Fill remaining characters from the full pool ---
    remaining_length = length - len(mandatory)
    random_chars     = [secrets.choice(pool) for _ in range(remaining_length)]

    # --- Combine mandatory + random, then shuffle ---
    all_chars = mandatory + random_chars
    secrets.SystemRandom().shuffle(all_chars)   # In-place shuffle using SystemRandom

    return "".join(all_chars)


# ---------------------------------------------------------------------------
# generate_passphrase
# Alternative: generates a human-memorable passphrase of random words.
# ---------------------------------------------------------------------------
WORDLIST = [
    "apple", "brave", "cloud", "dance", "eagle", "flame", "grace",
    "honey", "ivory", "jewel", "karma", "lemon", "maple", "noble",
    "ocean", "pearl", "quartz", "river", "storm", "tiger", "ultra",
    "valor", "whirl", "xenon", "yield", "zebra", "amber", "blaze",
    "crisp", "delta", "ember", "frost", "glare", "havoc", "index",
    "joker", "knack", "lunar", "magic", "nexus", "orbit", "pivot",
    "quest", "radar", "sigma", "titan", "unity", "vivid", "wrath",
]


def generate_passphrase(num_words: int = 4, separator: str = "-") -> str:
    """
    Generate a random passphrase made of `num_words` words joined by `separator`.
    Example: "eagle-frost-titan-jewel"

    Parameters
    ----------
    num_words : Number of random words (default 4).
    separator : Character to join words (default '-').

    Returns
    -------
    A random passphrase string.
    """
    if num_words < 3:
        raise ValueError("Passphrase should have at least 3 words.")

    words = [secrets.choice(WORDLIST) for _ in range(num_words)]
    return separator.join(words)


# ---------------------------------------------------------------------------
# estimate_crack_time
# Very rough estimate of time to brute-force based on entropy.
# ---------------------------------------------------------------------------
def estimate_crack_time(entropy_bits: float) -> str:
    """
    Estimate how long brute-forcing would take at 10 billion guesses/sec.
    Returns a human-readable string.
    """
    if entropy_bits <= 0:
        return "Instant"

    # Number of possible combinations
    combinations = 2 ** entropy_bits

    # Assume 10 billion (10^10) guesses per second (modern GPU cluster)
    guesses_per_second = 10_000_000_000

    seconds = combinations / guesses_per_second

    # Convert to human-readable time
    if seconds < 1:
        return "Less than a second"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3_600:
        return f"{seconds / 60:.1f} minutes"
    elif seconds < 86_400:
        return f"{seconds / 3_600:.1f} hours"
    elif seconds < 31_536_000:
        return f"{seconds / 86_400:.1f} days"
    elif seconds < 3_153_600_000:
        return f"{seconds / 31_536_000:.1f} years"
    else:
        return f"{seconds / 31_536_000:.2e} years"
