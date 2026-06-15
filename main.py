"""
main.py - Entry point for the Password Strength Analyzer.

Launches the modern Tkinter GUI by default.
Can also be run with --cli flag to use the menu-driven CLI.

Usage:
    python main.py          # Launches the GUI
    python main.py --cli    # Launches the CLI menu
"""

import sys

# ---------------------------------------------------------------------------
# Guard: check required dependencies before importing anything else
# ---------------------------------------------------------------------------
def check_dependencies():
    """Verify that bcrypt is available; warn gracefully if not."""
    try:
        import bcrypt
    except ImportError:
        print("=" * 55)
        print("  ⚠️  Missing dependency: bcrypt")
        print("  Run: pip install bcrypt")
        print("=" * 55)
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI Mode - Full menu-driven command-line interface
# ---------------------------------------------------------------------------
def run_cli():
    """Run the full menu-driven CLI application."""
    import getpass

    from password_analyzer  import analyze_password, format_report
    from password_generator import generate_password, generate_passphrase, estimate_crack_time
    from database           import initialize_db, is_password_reused, save_password

    # Initialize the database on startup
    initialize_db()

    # -----------------------------------------------------------------------
    # Security Tips content
    # -----------------------------------------------------------------------
    SECURITY_TIPS = """
╔══════════════════════════════════════════════════════╗
║           🔒  PASSWORD SECURITY TIPS                ║
╠══════════════════════════════════════════════════════╣
║                                                      ║
║  1.  Use at least 12 characters.                     ║
║  2.  Mix uppercase, lowercase, digits & symbols.     ║
║  3.  Never reuse passwords across sites.             ║
║  4.  Avoid personal info (name, birthday, etc.).     ║
║  5.  Use a password manager (e.g., Bitwarden).       ║
║  6.  Enable two-factor authentication (2FA).         ║
║  7.  Change passwords regularly.                     ║
║  8.  Never share passwords via email/chat.           ║
║  9.  Avoid common words or keyboard patterns.        ║
║  10. Consider passphrases for memorability.          ║
║                                                      ║
╚══════════════════════════════════════════════════════╝
"""

    # -----------------------------------------------------------------------
    # Menu display helper
    # -----------------------------------------------------------------------
    def show_menu():
        print("\n" + "═" * 50)
        print("     🔐  PASSWORD STRENGTH ANALYZER  🔐")
        print("═" * 50)
        print("  [1]  Analyze Password")
        print("  [2]  Generate Strong Password")
        print("  [3]  View Password Security Tips")
        print("  [4]  Exit")
        print("═" * 50)

    # -----------------------------------------------------------------------
    # Option 1 — Analyze a password
    # -----------------------------------------------------------------------
    def handle_analyze():
        print("\n── Analyze Password ──────────────────────────")
        try:
            # Use getpass to hide input (no echo); fallback to input() if in IDE
            try:
                pw = getpass.getpass("  Enter password (hidden): ")
            except Exception:
                pw = input("  Enter password: ")

            if not pw:
                print("  ⚠️  No password entered.")
                return

            # Check for reuse against stored hashes in the database
            if is_password_reused(pw):
                print("\n  🚫 This password has been used before! Please choose a different one.")
                return

            # Perform analysis
            result = analyze_password(pw)

            # Print the formatted report
            print(format_report(result, pw))

            # Print crack time using entropy
            from password_generator import estimate_crack_time
            crack = estimate_crack_time(result["entropy"])
            print(f"  ⏱️  Estimated crack time (10B guesses/sec): {crack}")
            print()

            # Ask user if they want to save the password hash
            save_choice = input("  💾 Save this password hash to database? (y/n): ").strip().lower()
            if save_choice == "y":
                if save_password(pw):
                    print("  ✅ Password hash saved successfully.")
                else:
                    print("  ❌ Failed to save password.")

        except KeyboardInterrupt:
            print("\n  Cancelled.")
        except Exception as e:
            print(f"\n  ❌ Error during analysis: {e}")

    # -----------------------------------------------------------------------
    # Option 2 — Generate a strong password
    # -----------------------------------------------------------------------
    def handle_generate():
        print("\n── Generate Strong Password ──────────────────")
        try:
            length_input = input("  Password length [default 16]: ").strip()
            length = int(length_input) if length_input.isdigit() else 16

            mode = input("  Generate [1] Random Password  [2] Passphrase? [1/2, default 1]: ").strip()

            if mode == "2":
                pw = generate_passphrase(num_words=4)
                print(f"\n  🔑 Generated Passphrase : {pw}")
            else:
                pw = generate_password(length=max(length, 8))
                print(f"\n  🔑 Generated Password   : {pw}")

            # Show quick analysis of generated password
            result = analyze_password(pw)
            print(f"  📊 Strength             : {result['strength']}")
            print(f"  🔢 Entropy              : {result['entropy']} bits")
            from password_generator import estimate_crack_time
            print(f"  ⏱️  Est. crack time      : {estimate_crack_time(result['entropy'])}")

        except KeyboardInterrupt:
            print("\n  Cancelled.")
        except Exception as e:
            print(f"\n  ❌ Error generating password: {e}")

    # -----------------------------------------------------------------------
    # Main loop
    # -----------------------------------------------------------------------
    print("\n  Welcome to Password Strength Analyzer!")
    print("  Type a menu number and press Enter.\n")

    while True:
        show_menu()
        try:
            choice = input("  Your choice: ").strip()

            if choice == "1":
                handle_analyze()
            elif choice == "2":
                handle_generate()
            elif choice == "3":
                print(SECURITY_TIPS)
            elif choice == "4":
                print("\n  👋 Goodbye! Stay secure.\n")
                break
            else:
                print("  ⚠️  Invalid choice. Please enter 1, 2, 3, or 4.")

        except KeyboardInterrupt:
            print("\n\n  👋 Interrupted. Goodbye!")
            break
        except Exception as e:
            print(f"\n  ❌ Unexpected error: {e}")


# ---------------------------------------------------------------------------
# GUI Mode - Modern Tkinter interface (default)
# ---------------------------------------------------------------------------
def run_gui():
    """Launch the Tkinter GUI application."""
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("Tkinter is not available. Falling back to CLI mode.")
        run_cli()
        return

    # Import and launch the GUI module
    from gui import PasswordAnalyzerApp
    import tkinter as tk

    root = tk.Tk()
    app  = PasswordAnalyzerApp(root)
    root.mainloop()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    check_dependencies()

    if "--cli" in sys.argv:
        run_cli()
    else:
        run_gui()
