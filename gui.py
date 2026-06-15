"""
gui.py - Modern Tkinter GUI for the Password Strength Analyzer.

Features:
  - Dark-themed, glassmorphism-inspired design
  - Animated strength progress bar with color transitions
  - Real-time analysis as the user types
  - Password visibility toggle
  - Generate password button
  - Detailed results panel
  - Security tips panel
"""

import tkinter as tk
from tkinter import ttk, messagebox, font
import threading

from password_analyzer  import analyze_password
from password_generator import generate_password, estimate_crack_time
from database           import initialize_db, is_password_reused, save_password

# ---------------------------------------------------------------------------
# Color Palette (Dark Premium Theme)
# ---------------------------------------------------------------------------
COLOR = {
    "bg":          "#0D1117",   # Near-black background
    "sidebar":     "#161B22",   # Card / sidebar background
    "card":        "#1F2937",   # Input cards
    "card_hover":  "#263041",   # Card hover
    "accent":      "#6366F1",   # Indigo accent
    "accent2":     "#8B5CF6",   # Purple accent
    "text":        "#F9FAFB",   # Primary text (near-white)
    "text_sub":    "#9CA3AF",   # Subtitle / muted text
    "border":      "#30363D",   # Subtle border
    "weak":        "#EF4444",   # Red
    "medium":      "#F59E0B",   # Amber
    "strong":      "#10B981",   # Emerald green
    "tick":        "#34D399",   # Check mark green
    "cross":       "#F87171",   # Cross red
    "bar_bg":      "#374151",   # Progress bar background
    "entry_bg":    "#1C2433",   # Input background
    "button":      "#6366F1",   # Button fill
    "button_hover":"#4F46E5",   # Button hover
    "copy_btn":    "#374151",
}

# ---------------------------------------------------------------------------
# Strength map — (color, label, fill 0-100)
# ---------------------------------------------------------------------------
STRENGTH_MAP = {
    "Weak":   (COLOR["weak"],   "🔴 WEAK",   0.28),
    "Medium": (COLOR["medium"], "🟡 MEDIUM", 0.62),
    "Strong": (COLOR["strong"], "🟢 STRONG", 1.0),
}


# ============================================================================
# PasswordAnalyzerApp - Main application class
# ============================================================================
class PasswordAnalyzerApp:
    """Full Tkinter GUI application for analyzing and generating passwords."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self._configure_root()

        # Initialize database
        initialize_db()

        # State
        self._show_password = False
        self._current_result = None
        self._bar_target   = 0.0
        self._bar_current  = 0.0
        self._bar_animating = False

        # Build layout
        self._build_ui()

        # Bind real-time analysis to password field changes
        self._pw_var.trace_add("write", self._on_password_change)

    # -----------------------------------------------------------------------
    # Window configuration
    # -----------------------------------------------------------------------
    def _configure_root(self):
        self.root.title("🔐 Password Strength Analyzer")
        self.root.geometry("920x700")
        self.root.minsize(820, 620)
        self.root.configure(bg=COLOR["bg"])
        self.root.resizable(True, True)

        # Center window
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth()  - 920) // 2
        y = (self.root.winfo_screenheight() - 700) // 2
        self.root.geometry(f"920x700+{x}+{y}")

    # -----------------------------------------------------------------------
    # Build full UI
    # -----------------------------------------------------------------------
    def _build_ui(self):
        # ---------- Header ----------
        self._build_header()

        # ---------- Main content (left + right panes) ----------
        content = tk.Frame(self.root, bg=COLOR["bg"])
        content.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        content.columnconfigure(0, weight=3)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(0, weight=1)

        left_frame  = tk.Frame(content, bg=COLOR["bg"])
        left_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        right_frame = tk.Frame(content, bg=COLOR["bg"])
        right_frame.grid(row=0, column=1, sticky="nsew")

        # Left pane
        self._build_input_section(left_frame)
        self._build_strength_bar(left_frame)
        self._build_criteria_panel(left_frame)
        self._build_action_buttons(left_frame)

        # Right pane
        self._build_results_panel(right_frame)
        self._build_tips_panel(right_frame)

    # -----------------------------------------------------------------------
    # Header
    # -----------------------------------------------------------------------
    def _build_header(self):
        header = tk.Frame(self.root, bg=COLOR["sidebar"], height=80)
        header.pack(fill="x")
        header.pack_propagate(False)

        # Icon + title
        title_frame = tk.Frame(header, bg=COLOR["sidebar"])
        title_frame.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(
            title_frame,
            text="🔐",
            font=("Segoe UI Emoji", 26),
            bg=COLOR["sidebar"],
            fg=COLOR["text"],
        ).pack(side="left", padx=(0, 10))

        text_block = tk.Frame(title_frame, bg=COLOR["sidebar"])
        text_block.pack(side="left")

        tk.Label(
            text_block,
            text="Password Strength Analyzer",
            font=("Helvetica", 18, "bold"),
            bg=COLOR["sidebar"],
            fg=COLOR["text"],
        ).pack(anchor="w")

        tk.Label(
            text_block,
            text="Analyze, Rate & Generate Secure Passwords",
            font=("Helvetica", 9),
            bg=COLOR["sidebar"],
            fg=COLOR["text_sub"],
        ).pack(anchor="w")

        # Thin gradient line at bottom of header (simulated)
        accent_bar = tk.Frame(self.root, bg=COLOR["accent"], height=2)
        accent_bar.pack(fill="x")

    # -----------------------------------------------------------------------
    # Password input section
    # -----------------------------------------------------------------------
    def _build_input_section(self, parent):
        card = self._make_card(parent, "Enter Your Password")

        # Password field row
        row = tk.Frame(card, bg=COLOR["card"])
        row.pack(fill="x", pady=(0, 8))

        self._pw_var = tk.StringVar()

        self._pw_entry = tk.Entry(
            row,
            textvariable=self._pw_var,
            show="●",
            font=("Consolas", 14),
            bg=COLOR["entry_bg"],
            fg=COLOR["text"],
            insertbackground=COLOR["accent"],
            relief="flat",
            bd=0,
        )
        self._pw_entry.pack(side="left", fill="both", expand=True, ipady=10, ipadx=12)
        self._pw_entry.focus()

        # Focus ring (simulated with a coloured frame)
        self._pw_entry.bind("<FocusIn>",  lambda e: entry_border.config(bg=COLOR["accent"]))
        self._pw_entry.bind("<FocusOut>", lambda e: entry_border.config(bg=COLOR["border"]))

        entry_border = tk.Frame(row, bg=COLOR["border"], bd=1, relief="solid")
        # Wrap entry inside border
        self._pw_entry.pack_forget()
        entry_border.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(entry_border, bg=COLOR["entry_bg"])
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        self._pw_entry = tk.Entry(
            inner,
            textvariable=self._pw_var,
            show="●",
            font=("Consolas", 14),
            bg=COLOR["entry_bg"],
            fg=COLOR["text"],
            insertbackground=COLOR["accent"],
            relief="flat",
            bd=0,
        )
        self._pw_entry.pack(fill="both", expand=True, ipady=10, ipadx=12)
        inner.bind("<FocusIn>",  lambda e: entry_border.config(bg=COLOR["accent"]))
        self._pw_entry.bind("<FocusIn>",  lambda e: entry_border.config(bg=COLOR["accent"]))
        self._pw_entry.bind("<FocusOut>", lambda e: entry_border.config(bg=COLOR["border"]))

        # Eye / visibility toggle button
        self._eye_btn = tk.Button(
            row,
            text="👁",
            font=("Segoe UI Emoji", 12),
            bg=COLOR["card"],
            fg=COLOR["text_sub"],
            relief="flat",
            bd=0,
            cursor="hand2",
            command=self._toggle_visibility,
            activebackground=COLOR["card"],
            activeforeground=COLOR["text"],
        )
        self._eye_btn.pack(side="right", padx=(8, 0))

        # Entropy label
        self._entropy_var = tk.StringVar(value="Entropy: — bits")
        tk.Label(
            card,
            textvariable=self._entropy_var,
            font=("Helvetica", 9),
            bg=COLOR["card"],
            fg=COLOR["text_sub"],
        ).pack(anchor="e", pady=(0, 4))

    # -----------------------------------------------------------------------
    # Strength progress bar
    # -----------------------------------------------------------------------
    def _build_strength_bar(self, parent):
        card = self._make_card(parent, "Strength Meter")

        # Label row
        label_row = tk.Frame(card, bg=COLOR["card"])
        label_row.pack(fill="x", pady=(0, 8))

        tk.Label(label_row, text="Password Strength:", font=("Helvetica", 10),
                 bg=COLOR["card"], fg=COLOR["text_sub"]).pack(side="left")

        self._strength_var = tk.StringVar(value="——")
        self._strength_lbl = tk.Label(
            label_row,
            textvariable=self._strength_var,
            font=("Helvetica", 11, "bold"),
            bg=COLOR["card"],
            fg=COLOR["text_sub"],
        )
        self._strength_lbl.pack(side="right")

        # Canvas-based progress bar (custom, no ttk styling needed)
        bar_bg = tk.Frame(card, bg=COLOR["bar_bg"], height=18)
        bar_bg.pack(fill="x")
        bar_bg.pack_propagate(False)

        bar_bg.update_idletasks()

        self._bar_canvas = tk.Canvas(bar_bg, bg=COLOR["bar_bg"], height=18,
                                     highlightthickness=0, bd=0)
        self._bar_canvas.pack(fill="both", expand=True)
        self._bar_rect = self._bar_canvas.create_rectangle(
            0, 0, 0, 18, fill=COLOR["weak"], outline=""
        )

        # Score dots row
        dots_row = tk.Frame(card, bg=COLOR["card"])
        dots_row.pack(fill="x", pady=(6, 0))

        self._dot_labels = []
        for i in range(5):
            dot = tk.Label(dots_row, text="●", font=("Helvetica", 12),
                           bg=COLOR["card"], fg=COLOR["bar_bg"])
            dot.pack(side="left", padx=6)
            self._dot_labels.append(dot)

    # -----------------------------------------------------------------------
    # Criteria checklist panel
    # -----------------------------------------------------------------------
    def _build_criteria_panel(self, parent):
        card = self._make_card(parent, "Criteria Checklist")

        criteria = [
            ("length",        "📏  Length ≥ 8 characters"),
            ("has_uppercase", "🔠  Uppercase letters (A-Z)"),
            ("has_lowercase", "🔡  Lowercase letters (a-z)"),
            ("has_digit",     "🔢  Numbers (0-9)"),
            ("has_special",   "✨  Special characters (!@#…)"),
        ]

        self._criteria_labels = {}
        for key, label_text in criteria:
            row = tk.Frame(card, bg=COLOR["card"])
            row.pack(fill="x", pady=2)

            icon_lbl = tk.Label(row, text="○", font=("Helvetica", 11),
                                bg=COLOR["card"], fg=COLOR["text_sub"], width=2)
            icon_lbl.pack(side="left")

            tk.Label(row, text=label_text, font=("Helvetica", 10),
                     bg=COLOR["card"], fg=COLOR["text"]).pack(side="left", padx=6)

            self._criteria_labels[key] = icon_lbl   # We'll update these on analysis

    # -----------------------------------------------------------------------
    # Action buttons row
    # -----------------------------------------------------------------------
    def _build_action_buttons(self, parent):
        btn_frame = tk.Frame(parent, bg=COLOR["bg"])
        btn_frame.pack(fill="x", pady=(8, 0))

        # Analyze button
        self._make_button(
            btn_frame, "🔍  Analyze", self._on_analyze, COLOR["accent"]
        ).pack(side="left", expand=True, fill="x", padx=(0, 6))

        # Generate button
        self._make_button(
            btn_frame, "⚡  Generate Password", self._on_generate, "#059669"
        ).pack(side="left", expand=True, fill="x")

    # -----------------------------------------------------------------------
    # Results panel (right side)
    # -----------------------------------------------------------------------
    def _build_results_panel(self, parent):
        card = self._make_card(parent, "Analysis Report", expand=True)

        self._result_text = tk.Text(
            card,
            font=("Consolas", 9),
            bg=COLOR["entry_bg"],
            fg=COLOR["text"],
            relief="flat",
            bd=0,
            wrap="word",
            state="disabled",
            padx=10,
            pady=8,
            cursor="arrow",
        )
        self._result_text.pack(fill="both", expand=True)

        # Configure text tags for coloring
        self._result_text.tag_configure("heading",  foreground=COLOR["accent"],  font=("Helvetica", 10, "bold"))
        self._result_text.tag_configure("strong",   foreground=COLOR["strong"])
        self._result_text.tag_configure("medium",   foreground=COLOR["medium"])
        self._result_text.tag_configure("weak",     foreground=COLOR["weak"])
        self._result_text.tag_configure("muted",    foreground=COLOR["text_sub"])
        self._result_text.tag_configure("tip",      foreground="#60A5FA")         # blue
        self._result_text.tag_configure("normal",   foreground=COLOR["text"])
        self._result_text.tag_configure("sep",      foreground=COLOR["border"])

        # Save hash button
        self._save_btn = self._make_button(
            card, "💾  Save Password Hash", self._on_save, COLOR["copy_btn"]
        )
        self._save_btn.pack(fill="x", pady=(8, 0))
        self._save_btn.config(state="disabled")

        # Initial placeholder text
        self._write_result_placeholder()

    # -----------------------------------------------------------------------
    # Security tips (right side, bottom)
    # -----------------------------------------------------------------------
    def _build_tips_panel(self, parent):
        card = self._make_card(parent, "💡 Quick Security Tips")

        tips = [
            "Use 12+ characters for best security.",
            "Never reuse passwords across accounts.",
            "Enable 2FA wherever possible.",
            "Use a password manager.",
            "Avoid personal info in passwords.",
        ]

        for tip in tips:
            row = tk.Frame(card, bg=COLOR["sidebar"])
            row.pack(fill="x", pady=1)
            tk.Label(row, text="›", font=("Helvetica", 10, "bold"),
                     bg=COLOR["sidebar"], fg=COLOR["accent"]).pack(side="left", padx=(0, 6))
            tk.Label(row, text=tip, font=("Helvetica", 9),
                     bg=COLOR["sidebar"], fg=COLOR["text_sub"],
                     wraplength=240, justify="left").pack(side="left")

    # -----------------------------------------------------------------------
    # Helpers — card factory, button factory
    # -----------------------------------------------------------------------
    def _make_card(self, parent, title: str, expand: bool = False) -> tk.Frame:
        """Create a styled card frame with a bold title label."""
        outer = tk.Frame(parent, bg=COLOR["sidebar"], bd=0)
        outer.pack(fill="both", expand=expand, pady=(0, 12))

        # Top accent strip
        accent_strip = tk.Frame(outer, bg=COLOR["accent"], height=2)
        accent_strip.pack(fill="x")

        inner = tk.Frame(outer, bg=COLOR["sidebar"], padx=14, pady=12)
        inner.pack(fill="both", expand=True)

        # Card title
        tk.Label(
            inner,
            text=title.upper(),
            font=("Helvetica", 8, "bold"),
            bg=COLOR["sidebar"],
            fg=COLOR["text_sub"],
        ).pack(anchor="w", pady=(0, 10))

        # Separator
        sep = tk.Frame(inner, bg=COLOR["border"], height=1)
        sep.pack(fill="x", pady=(0, 10))

        # Content area — child widgets set their own bg; use sidebar as default
        content = tk.Frame(inner, bg=COLOR["sidebar"])
        content.pack(fill="both", expand=True)

        return content

    def _make_button(self, parent, text: str, command, bg_color: str) -> tk.Button:
        """Create a styled flat button with hover effect."""
        btn = tk.Button(
            parent,
            text=text,
            font=("Helvetica", 10, "bold"),
            bg=bg_color,
            fg=COLOR["text"],
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            cursor="hand2",
            command=command,
            activebackground=bg_color,
            activeforeground=COLOR["text"],
        )

        # Hover effect
        def on_enter(e):
            btn.config(bg=self._darken(bg_color))
        def on_leave(e):
            btn.config(bg=bg_color)
        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)

        return btn

    @staticmethod
    def _darken(hex_color: str) -> str:
        """Darken a hex colour by ~15%."""
        h = hex_color.lstrip("#")
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        r = max(0, int(r * 0.82))
        g = max(0, int(g * 0.82))
        b = max(0, int(b * 0.82))
        return f"#{r:02X}{g:02X}{b:02X}"

    # -----------------------------------------------------------------------
    # Real-time analysis — triggered on every keystroke
    # -----------------------------------------------------------------------
    def _on_password_change(self, *_):
        pw = self._pw_var.get()

        if not pw:
            self._reset_ui()
            return

        try:
            result = analyze_password(pw)
            self._current_result = result
            self._update_criteria(result, pw)
            self._update_strength_bar(result)
            self._entropy_var.set(f"Entropy: {result['entropy']} bits  |  Charset: {result['charset_size']} chars")
        except Exception:
            pass   # Silently ignore mid-typing errors

    # -----------------------------------------------------------------------
    # Analyze button handler
    # -----------------------------------------------------------------------
    def _on_analyze(self):
        pw = self._pw_var.get().strip()

        if not pw:
            messagebox.showwarning("Empty Password", "Please enter a password to analyze.")
            return

        try:
            # Check database reuse
            reused = is_password_reused(pw)

            result = analyze_password(pw)
            self._current_result = result
            self._update_criteria(result, pw)
            self._update_strength_bar(result)
            self._write_result(result, pw, reused)
            self._save_btn.config(state="normal" if not reused else "disabled")

            if reused:
                messagebox.showwarning(
                    "Password Reuse Detected",
                    "⚠️  This password has been used before!\nPlease choose a different one."
                )

        except Exception as e:
            messagebox.showerror("Error", f"Analysis failed:\n{e}")

    # -----------------------------------------------------------------------
    # Generate button handler
    # -----------------------------------------------------------------------
    def _on_generate(self):
        try:
            pw = generate_password(length=16)
            self._pw_var.set(pw)
            self._pw_entry.icursor("end")
            # Also run analysis on generated password
            self._on_analyze()
        except Exception as e:
            messagebox.showerror("Error", f"Could not generate password:\n{e}")

    # -----------------------------------------------------------------------
    # Save hash button handler
    # -----------------------------------------------------------------------
    def _on_save(self):
        pw = self._pw_var.get().strip()
        if not pw:
            return

        if is_password_reused(pw):
            messagebox.showwarning("Duplicate", "This password is already stored.")
            return

        if save_password(pw):
            messagebox.showinfo("Saved", "✅ Password hash saved to database.")
            self._save_btn.config(state="disabled")
        else:
            messagebox.showerror("Error", "Failed to save password hash.")

    # -----------------------------------------------------------------------
    # Toggle password visibility
    # -----------------------------------------------------------------------
    def _toggle_visibility(self):
        self._show_password = not self._show_password
        self._pw_entry.config(show="" if self._show_password else "●")
        self._eye_btn.config(fg=COLOR["accent"] if self._show_password else COLOR["text_sub"])

    # -----------------------------------------------------------------------
    # UI Update — criteria checklist
    # -----------------------------------------------------------------------
    def _update_criteria(self, result: dict, password: str):
        checks = {
            "length":        result["length"] >= 8,
            "has_uppercase": result["has_uppercase"],
            "has_lowercase": result["has_lowercase"],
            "has_digit":     result["has_digit"],
            "has_special":   result["has_special"],
        }

        for key, passed in checks.items():
            lbl = self._criteria_labels[key]
            if passed:
                lbl.config(text="✔", fg=COLOR["tick"])
            else:
                lbl.config(text="✘", fg=COLOR["cross"])

    # -----------------------------------------------------------------------
    # UI Update — strength bar + dots animation
    # -----------------------------------------------------------------------
    def _update_strength_bar(self, result: dict):
        strength = result["strength"]
        color, label, fill = STRENGTH_MAP.get(strength, (COLOR["weak"], "——", 0.0))

        self._strength_var.set(label)
        self._strength_lbl.config(fg=color)

        # Animate the custom canvas bar
        self._bar_target = fill

        # Update score dots
        score = result["score"]
        colors = []
        for i in range(5):
            if i < score:
                colors.append(color)
            else:
                colors.append(COLOR["bar_bg"])
        for i, dot in enumerate(self._dot_labels):
            dot.config(fg=colors[i])

        # Start smooth animation if not already running
        if not self._bar_animating:
            self._animate_bar(color)

    def _animate_bar(self, color: str):
        """Smoothly animate the progress bar to the target fill."""
        self._bar_animating = True

        def step():
            delta = self._bar_target - self._bar_current
            if abs(delta) < 0.005:
                self._bar_current = self._bar_target
                self._bar_animating = False
                self._draw_bar(color)
                return

            self._bar_current += delta * 0.18   # Ease factor
            self._draw_bar(color)
            self.root.after(16, step)   # ~60fps

        step()

    def _draw_bar(self, color: str):
        """Redraw the canvas rectangle to reflect current fill."""
        self._bar_canvas.update_idletasks()
        w = self._bar_canvas.winfo_width()
        if w <= 1:
            w = 400
        fill_px = int(w * self._bar_current)
        self._bar_canvas.coords(self._bar_rect, 0, 0, fill_px, 18)
        self._bar_canvas.itemconfig(self._bar_rect, fill=color)

    # -----------------------------------------------------------------------
    # Write rich-text analysis report
    # -----------------------------------------------------------------------
    def _write_result(self, result: dict, pw: str, reused: bool):
        t = self._result_text
        t.config(state="normal")
        t.delete("1.0", "end")

        sep = "─" * 34

        check = lambda b: ("✔  Yes", "strong") if b else ("✘  No", "weak")

        def write(text, tag="normal"):
            t.insert("end", text, tag)

        write(sep + "\n", "sep")
        write("  PASSWORD ANALYSIS REPORT\n", "heading")
        write(sep + "\n", "sep")

        # Masked password
        if len(pw) > 2:
            masked = pw[0] + "●" * (len(pw) - 2) + pw[-1]
        else:
            masked = "●●●"
        write(f"  Password    : {masked}\n", "muted")
        write(f"  Length      : {result['length']} characters\n", "normal")

        write(sep + "\n", "sep")
        write("  CRITERIA\n", "heading")
        write(sep + "\n", "sep")

        criteria = [
            ("  Uppercase   : ", result["has_uppercase"]),
            ("  Lowercase   : ", result["has_lowercase"]),
            ("  Numbers     : ", result["has_digit"]),
            ("  Specials    : ", result["has_special"]),
        ]
        for label, val in criteria:
            text, tag = check(val)
            write(label, "muted")
            write(text + "\n", tag)

        blacklisted = result.get("is_blacklisted", False)
        write("  Blacklisted : ", "muted")
        write(("⚠  YES (common!)\n" if blacklisted else "✔  No\n"),
              "weak" if blacklisted else "strong")

        write(sep + "\n", "sep")
        write("  SECURITY METRICS\n", "heading")
        write(sep + "\n", "sep")

        write(f"  Charset     : {result['charset_size']} chars\n", "normal")
        write(f"  Entropy     : {result['entropy']} bits\n", "normal")

        from password_generator import estimate_crack_time
        crack = estimate_crack_time(result["entropy"])
        write(f"  Crack time  : {crack}\n", "normal")
        write(f"  Score       : {result['score']} / 5\n", "normal")

        write(sep + "\n", "sep")
        write("  STRENGTH: ", "heading")
        strength = result["strength"]
        tag_map  = {"Weak": "weak", "Medium": "medium", "Strong": "strong"}
        write(f"{strength.upper()}\n", tag_map.get(strength, "normal"))

        if reused:
            write(sep + "\n", "sep")
            write("  ⚠  PASSWORD REUSE DETECTED\n", "weak")
            write("     This password is already stored.\n", "muted")

        if result["suggestions"] and not reused:
            write(sep + "\n", "sep")
            write("  SUGGESTIONS\n", "heading")
            write(sep + "\n", "sep")
            for tip in result["suggestions"]:
                write(f"  {tip}\n", "tip")

        write(sep + "\n", "sep")

        t.config(state="disabled")

    def _write_result_placeholder(self):
        t = self._result_text
        t.config(state="normal")
        t.delete("1.0", "end")
        t.insert("end", "\n\n\n  Enter a password and click\n  🔍 Analyze to see the report.", "muted")
        t.config(state="disabled")

    # -----------------------------------------------------------------------
    # Reset UI to empty state
    # -----------------------------------------------------------------------
    def _reset_ui(self):
        self._current_result = None
        self._strength_var.set("——")
        self._strength_lbl.config(fg=COLOR["text_sub"])
        self._entropy_var.set("Entropy: — bits")
        self._bar_target   = 0.0
        self._bar_current  = 0.0
        self._draw_bar(COLOR["weak"])

        for dot in self._dot_labels:
            dot.config(fg=COLOR["bar_bg"])
        for lbl in self._criteria_labels.values():
            lbl.config(text="○", fg=COLOR["text_sub"])

        self._save_btn.config(state="disabled")
        self._write_result_placeholder()


# ---------------------------------------------------------------------------
# Standalone run (for testing gui.py directly)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    root = tk.Tk()
    app  = PasswordAnalyzerApp(root)
    root.mainloop()
