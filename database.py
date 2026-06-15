"""
database.py - Handles SQLite database operations for storing and checking hashed passwords.
Uses bcrypt for secure password hashing before storage.
"""

import sqlite3
import bcrypt
import os

# ---------------------------------------------------------------------------
# Database file path (stored in the same project directory)
# ---------------------------------------------------------------------------
DB_PATH = os.path.join(os.path.dirname(__file__), "passwords.db")


# ---------------------------------------------------------------------------
# initialize_db
# Creates the database and the 'stored_passwords' table if they don't exist.
# ---------------------------------------------------------------------------
def initialize_db():
    """Create the SQLite database and required table on first run."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        # Create table to store hashed passwords
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS stored_passwords (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                hash      TEXT    NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"[DB Error] Could not initialize database: {e}")


# ---------------------------------------------------------------------------
# hash_password
# Generates a bcrypt hash for the given plain-text password.
# ---------------------------------------------------------------------------
def hash_password(plain_password: str) -> str:
    """Return bcrypt hash string for the given password."""
    # bcrypt needs bytes; encode the plain text first
    password_bytes = plain_password.encode("utf-8")

    # Generate a salt and hash the password
    salt = bcrypt.gensalt(rounds=12)          # cost factor 12 is secure & reasonable
    hashed = bcrypt.hashpw(password_bytes, salt)

    # Decode back to string for SQLite storage
    return hashed.decode("utf-8")


# ---------------------------------------------------------------------------
# is_password_reused
# Checks whether the user has stored this password before (prevents reuse).
# ---------------------------------------------------------------------------
def is_password_reused(plain_password: str) -> bool:
    """
    Return True if the plain_password matches any previously stored hash.
    Iterates over all stored hashes and uses bcrypt.checkpw for comparison.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT hash FROM stored_passwords")
        rows = cursor.fetchall()
        conn.close()

        password_bytes = plain_password.encode("utf-8")

        for (stored_hash,) in rows:
            # bcrypt.checkpw handles timing-safe comparison
            if bcrypt.checkpw(password_bytes, stored_hash.encode("utf-8")):
                return True   # Password was used before

        return False   # No match found

    except sqlite3.Error as e:
        print(f"[DB Error] Could not query database: {e}")
        return False


# ---------------------------------------------------------------------------
# save_password
# Hashes the password and saves it in the database.
# ---------------------------------------------------------------------------
def save_password(plain_password: str) -> bool:
    """Hash and store the password. Returns True on success."""
    try:
        hashed = hash_password(plain_password)

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO stored_passwords (hash) VALUES (?)", (hashed,))
        conn.commit()
        conn.close()

        return True

    except sqlite3.Error as e:
        print(f"[DB Error] Could not save password: {e}")
        return False


# ---------------------------------------------------------------------------
# get_password_count
# Returns the total number of passwords stored in the database.
# ---------------------------------------------------------------------------
def get_password_count() -> int:
    """Return the count of all stored password hashes."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM stored_passwords")
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except sqlite3.Error:
        return 0
