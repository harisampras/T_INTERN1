"""
password_analyzer.py - Core logic for analyzing password strength.

Analyzes passwords based on:
  - Length
  - Uppercase letters
  - Lowercase letters
  - Digits
  - Special characters
  - Common password blacklist
  - Shannon-inspired entropy calculation
"""

import math
import re
import string

# ---------------------------------------------------------------------------
# BLACKLIST — Common / easily guessed passwords
# ---------------------------------------------------------------------------
COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "admin", "admin123", "letmein",
    "welcome", "monkey", "dragon", "master", "sunshine",
    "princess", "iloveyou", "abc123", "111111", "123123",
    "football", "shadow", "superman", "michael", "batman",
    "passw0rd", "1234567890", "login", "hello", "test",
}

# ---------------------------------------------------------------------------
# SCORING THRESHOLDS
# ---------------------------------------------------------------------------
SCORE_STRONG = 5   # All 5 criteria met
SCORE_MEDIUM = 3   # 3-4 criteria met
# Anything below 3 → Weak


# ---------------------------------------------------------------------------
# analyze_password
# Main analysis function — returns a detailed result dict.
# ---------------------------------------------------------------------------
def analyze_password(password: str) -> dict:
    """
    Analyze the given password and return a result dictionary containing:
      - length           : int
      - has_uppercase    : bool
      - has_lowercase    : bool
      - has_digit        : bool
      - has_special      : bool
      - is_blacklisted   : bool
      - score            : int  (0-5)
      - strength         : str  ('Weak' | 'Medium' | 'Strong')
      - entropy          : float
      - charset_size     : int
      - suggestions      : list[str]
    """

    if not isinstance(password, str):
        raise ValueError("Password must be a string.")

    # --- Individual criterion checks ---
    length        = len(password)
    has_uppercase = bool(re.search(r"[A-Z]", password))
    has_lowercase = bool(re.search(r"[a-z]", password))
    has_digit     = bool(re.search(r"\d", password))
    has_special   = bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?`~]", password))
    is_blacklisted = password.lower() in COMMON_PASSWORDS

    # --- Calculate score (max 5) ---
    score = 0
    if length >= 8:
        score += 1
    if has_uppercase:
        score += 1
    if has_lowercase:
        score += 1
    if has_digit:
        score += 1
    if has_special:
        score += 1

    # If the password is blacklisted, force it to weak regardless of score
    if is_blacklisted:
        score = min(score, 1)

    # --- Determine strength label ---
    if score >= SCORE_STRONG:
        strength = "Strong"
    elif score >= SCORE_MEDIUM:
        strength = "Medium"
    else:
        strength = "Weak"

    # --- Entropy calculation ---
    charset_size = _calculate_charset_size(has_uppercase, has_lowercase, has_digit, has_special)
    entropy = _calculate_entropy(length, charset_size)

    # --- Build suggestions list ---
    suggestions = _generate_suggestions(
        length, has_uppercase, has_lowercase, has_digit, has_special, is_blacklisted
    )

    return {
        "length":        length,
        "has_uppercase": has_uppercase,
        "has_lowercase": has_lowercase,
        "has_digit":     has_digit,
        "has_special":   has_special,
        "is_blacklisted": is_blacklisted,
        "score":         score,
        "strength":      strength,
        "entropy":       entropy,
        "charset_size":  charset_size,
        "suggestions":   suggestions,
    }


# ---------------------------------------------------------------------------
# _calculate_charset_size (private helper)
# Determines the total number of unique characters in the effective pool.
# ---------------------------------------------------------------------------
def _calculate_charset_size(has_upper: bool, has_lower: bool, has_digit: bool, has_special: bool) -> int:
    """
    Return the estimated character pool size based on which character
    categories are present in the password.
    """
    size = 0
    if has_upper:
        size += 26   # A-Z
    if has_lower:
        size += 26   # a-z
    if has_digit:
        size += 10   # 0-9
    if has_special:
        size += 32   # common special characters
    if size == 0:
        size = 26    # fallback (assume lowercase-only)
    return size


# ---------------------------------------------------------------------------
# _calculate_entropy (private helper)
# Entropy = Length × log2(CharsetSize)
# ---------------------------------------------------------------------------
def _calculate_entropy(length: int, charset_size: int) -> float:
    """
    Calculate password entropy in bits using:
        Entropy = length × log₂(charset_size)
    Higher entropy → harder to brute-force.
    """
    if length == 0 or charset_size == 0:
        return 0.0
    return round(length * math.log2(charset_size), 2)


# ---------------------------------------------------------------------------
# _generate_suggestions (private helper)
# Returns a list of human-readable improvement tips.
# ---------------------------------------------------------------------------
def _generate_suggestions(length, has_uppercase, has_lowercase, has_digit, has_special, is_blacklisted) -> list:
    """Build a list of actionable suggestions based on missing criteria."""
    tips = []

    if is_blacklisted:
        tips.append("⚠️  This is a commonly known password — choose something unique.")

    if length < 8:
        tips.append(f"📏  Increase length to at least 8 characters (currently {length}).")
    elif length < 12:
        tips.append("📏  Consider using 12+ characters for stronger protection.")

    if not has_uppercase:
        tips.append("🔡  Add at least one uppercase letter (A-Z).")

    if not has_lowercase:
        tips.append("🔡  Add at least one lowercase letter (a-z).")

    if not has_digit:
        tips.append("🔢  Include at least one number (0-9).")

    if not has_special:
        tips.append("✨  Add special characters like !@#$%^&*() for extra security.")

    if not tips:
        tips.append("✅  Great password! Make sure you store it safely.")

    return tips


# ---------------------------------------------------------------------------
# format_report
# Returns a nicely formatted, human-readable analysis report string.
# ---------------------------------------------------------------------------
def format_report(result: dict, password: str = "") -> str:
    """
    Convert the analysis result dict into a readable CLI report string.
    Optionally shows masked password for context.
    """
    check = lambda b: "✅ Yes" if b else "❌ No"
    sep   = "─" * 50

    lines = [
        sep,
        "       🔐 PASSWORD ANALYSIS REPORT",
        sep,
    ]

    if password:
        masked = password[0] + "*" * (len(password) - 2) + password[-1] if len(password) > 2 else "***"
        lines.append(f"  Password       : {masked}")

    lines += [
        f"  Length         : {result['length']} characters",
        f"  Uppercase      : {check(result['has_uppercase'])}",
        f"  Lowercase      : {check(result['has_lowercase'])}",
        f"  Numbers        : {check(result['has_digit'])}",
        f"  Special Chars  : {check(result['has_special'])}",
        f"  Common Password: {'⚠️  Yes (Blacklisted!)' if result['is_blacklisted'] else '✅ No'}",
        sep,
        f"  Charset Size   : {result['charset_size']} characters",
        f"  Entropy        : {result['entropy']} bits",
        f"  Strength Score : {result['score']} / 5",
        f"  Strength       : {_strength_badge(result['strength'])}",
        sep,
    ]

    if result["suggestions"] and result["strength"] != "Strong":
        lines.append("  💡 Suggestions to improve:")
        for tip in result["suggestions"]:
            lines.append(f"     {tip}")
        lines.append(sep)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# _strength_badge (private helper)
# Returns a coloured/emoji-decorated strength label.
# ---------------------------------------------------------------------------
def _strength_badge(strength: str) -> str:
    badges = {
        "Weak":   "🔴 WEAK",
        "Medium": "🟡 MEDIUM",
        "Strong": "🟢 STRONG",
    }
    return badges.get(strength, strength)
