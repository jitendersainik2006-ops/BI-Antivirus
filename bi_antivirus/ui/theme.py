"""
BI Antivirus - UI Theme and Style Definitions
Implements Bitdefender-inspired modern cyber dark palette and ttk widget styling.
"""

import tkinter as tk
from tkinter import ttk
from bi_antivirus.config import THEME

def apply_theme(root: tk.Tk) -> ttk.Style:
    """Configure modern dark ttk style for the application."""
    root.configure(bg=THEME["bg_darkest"])
    style = ttk.Style(root)
    style.theme_use("clam")

    # Frame backgrounds
    style.configure("TFrame", background=THEME["bg_darkest"])
    style.configure("Dark.TFrame", background=THEME["bg_dark"])
    style.configure("Card.TFrame", background=THEME["bg_panel"], relief="flat")

    # Label styling
    style.configure(
        "TLabel",
        background=THEME["bg_darkest"],
        foreground=THEME["text_primary"],
        font=(THEME["font_family"], 10),
    )
    style.configure(
        "Card.TLabel",
        background=THEME["bg_panel"],
        foreground=THEME["text_primary"],
        font=(THEME["font_family"], 10),
    )
    style.configure(
        "Title.TLabel",
        background=THEME["bg_darkest"],
        foreground=THEME["text_primary"],
        font=(THEME["font_family"], 16, "bold"),
    )
    style.configure(
        "Subtitle.TLabel",
        background=THEME["bg_darkest"],
        foreground=THEME["text_secondary"],
        font=(THEME["font_family"], 10),
    )
    style.configure(
        "CardTitle.TLabel",
        background=THEME["bg_panel"],
        foreground=THEME["text_secondary"],
        font=(THEME["font_family"], 9, "bold"),
    )
    style.configure(
        "CardValue.TLabel",
        background=THEME["bg_panel"],
        foreground=THEME["text_primary"],
        font=(THEME["font_family"], 18, "bold"),
    )

    # Modern Dark Buttons with crisp hover/disabled states
    style.configure(
        "Primary.TButton",
        background=THEME["accent_primary"],
        foreground="#0a0a0c",
        font=(THEME["font_family"], 10, "bold"),
        padding=(18, 9),
        borderwidth=1,
        bordercolor=THEME["accent_primary"],
        focuscolor=THEME["accent_hover"],
    )
    style.map(
        "Primary.TButton",
        background=[
            ("disabled", THEME["border"]),
            ("pressed", THEME["accent_secondary"]),
            ("active", THEME["accent_hover"]),
        ],
        foreground=[("disabled", THEME["text_muted"]), ("active", "#0a0a0c")],
    )

    style.configure(
        "Secondary.TButton",
        background=THEME["bg_panel_hover"],
        foreground=THEME["text_primary"],
        font=(THEME["font_family"], 9, "bold"),
        padding=(14, 7),
        borderwidth=1,
        bordercolor=THEME["border"],
    )
    style.map(
        "Secondary.TButton",
        background=[("disabled", THEME["bg_dark"]), ("pressed", THEME["bg_panel"]), ("active", "#2b2f3d")],
        bordercolor=[("active", THEME["border_highlight"])],
        foreground=[("disabled", THEME["text_muted"]), ("active", THEME["accent_hover"])],
    )

    style.configure(
        "Danger.TButton",
        background=THEME["status_threat"],
        foreground="#ffffff",
        font=(THEME["font_family"], 9, "bold"),
        padding=(14, 7),
        borderwidth=0,
    )
    style.map(
        "Danger.TButton",
        background=[("disabled", THEME["border"]), ("active", "#f87171")],
    )

    # Sidebar Nav Buttons
    style.configure(
        "Nav.TButton",
        background=THEME["bg_dark"],
        foreground=THEME["text_secondary"],
        font=(THEME["font_family"], 10),
        anchor="w",
        padding=(16, 11),
        borderwidth=0,
    )
    style.map(
        "Nav.TButton",
        background=[("active", THEME["bg_panel_hover"]), ("selected", THEME["bg_panel"])],
        foreground=[("active", THEME["text_primary"]), ("selected", THEME["accent_primary"])],
    )

    style.configure(
        "NavActive.TButton",
        background=THEME["bg_panel"],
        foreground=THEME["accent_primary"],
        font=(THEME["font_family"], 10, "bold"),
        anchor="w",
        padding=(16, 11),
        borderwidth=1,
        bordercolor=THEME["border_highlight"],
    )

    # Scrollbar & Combobox (Dark Black & Gold)
    style.configure(
        "Vertical.TScrollbar",
        background=THEME["bg_panel"],
        troughcolor=THEME["bg_darkest"],
        bordercolor=THEME["border"],
        arrowcolor=THEME["accent_primary"],
    )
    style.configure(
        "TCombobox",
        fieldbackground=THEME["bg_input"],
        background=THEME["bg_panel"],
        foreground=THEME["text_primary"],
        arrowcolor=THEME["accent_primary"],
        bordercolor=THEME["border"],
    )

    # Progressbar
    style.configure(
        "Cyber.Horizontal.TProgressbar",
        background=THEME["accent_primary"],
        troughcolor=THEME["bg_input"],
        bordercolor=THEME["border"],
        lightcolor=THEME["accent_primary"],
        darkcolor=THEME["accent_primary"],
        thickness=12,
    )

    # Notebook & Tabs
    style.configure(
        "TNotebook",
        background=THEME["bg_darkest"],
        borderwidth=0,
    )
    style.configure(
        "TNotebook.Tab",
        background=THEME["bg_dark"],
        foreground=THEME["text_secondary"],
        font=(THEME["font_family"], 9, "bold"),
        padding=(16, 8),
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", THEME["bg_panel"]), ("active", THEME["bg_panel_hover"])],
        foreground=[("selected", THEME["accent_primary"]), ("active", THEME["text_primary"])],
    )

    # Success Button (Green for Safe Actions)
    style.configure(
        "Success.TButton",
        background=THEME["status_safe"],
        foreground="#000000",
        font=(THEME["font_family"], 10, "bold"),
        padding=(16, 8),
        borderwidth=0,
    )
    style.map(
        "Success.TButton",
        background=[("active", "#1fe39b"), ("pressed", THEME["status_safe"])],
    )

    # Treeview (Data Tables)
    style.configure(
        "Treeview",
        background=THEME["bg_input"],
        foreground=THEME["text_primary"],
        fieldbackground=THEME["bg_input"],
        font=(THEME["font_family"], 9),
        rowheight=28,
        borderwidth=0,
    )
    style.map(
        "Treeview",
        background=[("selected", THEME["border_highlight"])],
        foreground=[("selected", "#0a0a0c")],
    )
    style.configure(
        "Treeview.Heading",
        background=THEME["bg_panel"],
        foreground=THEME["accent_primary"],
        font=(THEME["font_family"], 9, "bold"),
        padding=(8, 6),
        borderwidth=0,
    )

    return style
