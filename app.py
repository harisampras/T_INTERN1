"""
app.py - Flask web server for the Password Strength Analyzer.

Routes:
  GET  /              → Serve the main web UI
  POST /api/analyze   → Analyze a password, return JSON result
  POST /api/generate  → Generate a strong password, return JSON
  POST /api/save      → Save a password hash to the DB, return JSON
"""

from flask import Flask, render_template, request, jsonify
from password_analyzer  import analyze_password
from password_generator import generate_password, generate_passphrase, estimate_crack_time
from database           import initialize_db, is_password_reused, save_password, get_password_count

app = Flask(__name__)

# Initialize the DB when the app starts
initialize_db()


# ---------------------------------------------------------------------------
# Main page
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# API: Analyze
# ---------------------------------------------------------------------------
@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data     = request.get_json(force=True)
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    try:
        result  = analyze_password(password)
        reused  = is_password_reused(password)
        crack   = estimate_crack_time(result["entropy"])

        return jsonify({
            **result,
            "reused":     reused,
            "crack_time": crack,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# API: Generate password
# ---------------------------------------------------------------------------
@app.route("/api/generate", methods=["POST"])
def api_generate():
    data       = request.get_json(force=True)
    length     = int(data.get("length", 16))
    passphrase = data.get("passphrase", False)

    try:
        if passphrase:
            pw = generate_passphrase(num_words=4)
        else:
            pw = generate_password(length=max(length, 8))

        result = analyze_password(pw)
        crack  = estimate_crack_time(result["entropy"])

        return jsonify({
            "password":   pw,
            "strength":   result["strength"],
            "entropy":    result["entropy"],
            "crack_time": crack,
            "score":      result["score"],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# API: Save password hash
# ---------------------------------------------------------------------------
@app.route("/api/save", methods=["POST"])
def api_save():
    data     = request.get_json(force=True)
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    if is_password_reused(password):
        return jsonify({"error": "Password has already been saved."}), 409

    success = save_password(password)
    count   = get_password_count()

    if success:
        return jsonify({"message": "Password hash saved successfully.", "count": count})
    else:
        return jsonify({"error": "Failed to save password."}), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    print("\n  🔐  Password Strength Analyzer — Web App")
    print("  ─────────────────────────────────────────")
    print("  Open in Chrome: http://127.0.0.1:5000")
    print("  Press Ctrl+C to stop.\n")
    app.run(debug=True, port=5000)
