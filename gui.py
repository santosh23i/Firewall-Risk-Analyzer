"""
gui.py
Option 1: Midnight Shield (Dark Cyber SOC Dashboard)
Built purely with standard-library tkinter, tkinter.ttk, and tk.Canvas.
Code is written cleanly and simply so Python beginners can easily understand it.
"""

import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from dns_lookup import clear_dns_cache
from firewall_analyzer import check_firewall, get_sample_firewall_info
from network_monitor import get_live_connections, get_sample_connections
from port_scanner import collect_open_ports
from risk_engine import analyze_all, build_text_report


# Color palette for Midnight Shield
BG_MAIN = "#0B1120"
BG_HEADER = "#0F172A"
BG_CARD = "#111827"
BG_CARD_ALT = "#162033"
BORDER_COLOR = "#1F2937"
TEXT_PRIMARY = "#F3F4F6"
TEXT_SUBTLE = "#CBD5E1"
TEXT_MUTED = "#9CA3AF"
ACCENT_CYAN = "#06B6D4"
COLOR_GREEN = "#10B981"
COLOR_AMBER = "#F59E0B"
COLOR_RED = "#EF4444"
COLOR_BLUE = "#3B82F6"


def draw_rounded_rect(canvas, x1, y1, x2, y2, radius, **kwargs):
    """Draw a smooth rounded rectangle on a Tkinter Canvas."""
    points = [
        x1 + radius, y1,
        x2 - radius, y1,
        x2, y1,
        x2, y1 + radius,
        x2, y2 - radius,
        x2, y2,
        x2 - radius, y2,
        x1 + radius, y2,
        x1, y2,
        x1, y2 - radius,
        x1, y1 + radius,
        x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


def make_pill_button(parent, text, bg_parent, fill_color, text_color, command=None,
                     width=120, height=30, hover_color=None, font=("DejaVu Sans", 9, "bold")):
    """Create a modern pill-shaped button using a pure Tkinter Canvas."""
    canvas = tk.Canvas(
        parent,
        width=width,
        height=height,
        bg=bg_parent,
        highlightthickness=0,
        bd=0,
        cursor="hand2" if command is not None else "",
    )
    rect_id = draw_rounded_rect(canvas, 1, 1, width - 1, height - 1, 11, fill=fill_color, outline="")
    text_id = canvas.create_text(width // 2, height // 2, text=text, fill=text_color, font=font)

    # Save references so we can easily update the text or colors later
    canvas._pill_rect = rect_id
    canvas._pill_text = text_id
    canvas._fill_color = fill_color
    canvas._hover_color = hover_color if hover_color is not None else fill_color

    if command is not None:
        def on_click(_event):
            command()

        def on_enter(_event):
            canvas.itemconfig(rect_id, fill=canvas._hover_color)

        def on_leave(_event):
            canvas.itemconfig(rect_id, fill=canvas._fill_color)

        canvas.bind("<Button-1>", on_click)
        canvas.bind("<Enter>", on_enter)
        canvas.bind("<Leave>", on_leave)

    return canvas


def update_pill(canvas, new_text=None, new_fill=None, new_text_color=None, new_hover=None):
    """Update the label or colors of an existing pill button."""
    if new_text is not None:
        canvas.itemconfig(canvas._pill_text, text=new_text)
    if new_fill is not None:
        canvas._fill_color = new_fill
        canvas.itemconfig(canvas._pill_rect, fill=new_fill)
    if new_hover is not None:
        canvas._hover_color = new_hover
    if new_text_color is not None:
        canvas.itemconfig(canvas._pill_text, fill=new_text_color)


def get_score_color(score):
    """Return green, amber, or red depending on the numeric risk score."""
    if score >= 60:
        return COLOR_RED
    if score >= 30:
        return COLOR_AMBER
    return COLOR_GREEN


def configure_dark_styles(root):
    """Configure ttk Treeview and Scrollbar styles for the dark Midnight Shield look."""
    style = ttk.Style(root)
    style.theme_use("clam")

    # Remove the default bright border around Treeview
    style.layout("Midnight.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    style.configure(
        "Midnight.Treeview",
        background=BG_CARD,
        foreground=TEXT_PRIMARY,
        fieldbackground=BG_CARD,
        borderwidth=0,
        rowheight=33,
        font=("DejaVu Sans", 9),
    )
    style.configure(
        "Midnight.Treeview.Heading",
        background="#1E293B",
        foreground=TEXT_SUBTLE,
        borderwidth=0,
        relief="flat",
        font=("DejaVu Sans", 9, "bold"),
        padding=(8, 7),
    )
    style.map(
        "Midnight.Treeview",
        background=[("selected", "#1E3A5F")],
        foreground=[("selected", "#FFFFFF")],
    )
    style.map(
        "Midnight.Treeview.Heading",
        background=[("active", "#283548")],
    )

    style.configure(
        "Midnight.Vertical.TScrollbar",
        background="#1E293B",
        troughcolor=BG_CARD,
        bordercolor=BG_CARD,
        arrowcolor=TEXT_MUTED,
        relief="flat",
    )


class FirewallRiskApp:
    """Main Midnight Shield GUI application class."""

    def __init__(self, root):
        self.root = root
        self.root.title("Firewall Risk Analyzer - Midnight Shield")
        self.root.geometry("1380x760")
        self.root.minsize(1140, 660)
        self.root.configure(bg=BG_MAIN)

        configure_dark_styles(self.root)

        # Simple state variables
        self.current_analysis = None
        self.data_source_label = "Initializing..."
        self.active_tab = "activity"      # activity | ports | rules | report
        self.filter_mode = "all"          # all | websites | risky | listening | active
        self.dns_presets = ["System", "8.8.8.8", "1.1.1.1", "9.9.9.9"]
        self.dns_setting = "System"
        self.auto_scan_enabled = False
        self.auto_scan_job = None
        self.sample_mode = False
        self.is_scanning = False
        self.row_details_map = {}

        # Build the layout sections
        self.build_header()
        self.build_body()
        self.build_footer()

        # Run the first live scan shortly after window opens
        self.root.after(150, self.start_scan)

    def build_header(self):
        """Build the top bar with app title, firewall badge, and action pills."""
        header = tk.Frame(self.root, bg=BG_HEADER, height=64)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)
        tk.Frame(self.root, bg=BORDER_COLOR, height=1).pack(fill="x", side="top")

        left_box = tk.Frame(header, bg=BG_HEADER)
        left_box.pack(side="left", padx=20, pady=10)
        tk.Label(
            left_box,
            text="🛡  FIREWALL RISK ANALYZER",
            bg=BG_HEADER,
            fg=TEXT_PRIMARY,
            font=("DejaVu Sans", 15, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left_box,
            text="Midnight Shield  •  Live Firewall & Network Activity Monitor",
            bg=BG_HEADER,
            fg=ACCENT_CYAN,
            font=("DejaVu Sans", 9),
        ).pack(anchor="w")

        right_box = tk.Frame(header, bg=BG_HEADER)
        right_box.pack(side="right", padx=18)

        self.fw_badge = make_pill_button(
            right_box,
            "FW: CHECKING...",
            BG_HEADER,
            "#1E293B",
            TEXT_SUBTLE,
            width=136,
            height=30,
        )
        self.fw_badge.pack(side="left", padx=4)

        self.dns_btn = make_pill_button(
            right_box,
            "DNS: System",
            BG_HEADER,
            "#172554",
            "#93C5FD",
            command=self.cycle_dns_server,
            width=126,
            height=30,
            hover_color="#1E3A8A",
        )
        self.dns_btn.bind("<Button-3>", self.ask_custom_dns_server)
        self.dns_btn.pack(side="left", padx=4)

        self.sample_btn = make_pill_button(
            right_box,
            "Mode: Live PC",
            BG_HEADER,
            "#1E293B",
            TEXT_SUBTLE,
            command=self.toggle_sample_mode,
            width=118,
            height=30,
            hover_color="#293548",
        )
        self.sample_btn.pack(side="left", padx=4)

        self.auto_btn = make_pill_button(
            right_box,
            "Auto Scan: OFF",
            BG_HEADER,
            "#1E293B",
            TEXT_SUBTLE,
            command=self.toggle_auto_scan,
            width=118,
            height=30,
            hover_color="#293548",
        )
        self.auto_btn.pack(side="left", padx=4)

        self.export_btn = make_pill_button(
            right_box,
            "Export Report",
            BG_HEADER,
            "#1E293B",
            TEXT_PRIMARY,
            command=self.export_report,
            width=112,
            height=30,
            hover_color="#293548",
        )
        self.export_btn.pack(side="left", padx=4)

        self.scan_btn = make_pill_button(
            right_box,
            "▶ Run Full Scan",
            BG_HEADER,
            ACCENT_CYAN,
            "#042F2E",
            command=self.start_scan,
            width=132,
            height=32,
            hover_color="#22D3EE",
        )
        self.scan_btn.pack(side="left", padx=(4, 0))

    def build_body(self):
        """Build the 4 KPI cards and the left/right main panels."""
        body = tk.Frame(self.root, bg=BG_MAIN)
        body.pack(fill="both", expand=True, padx=18, pady=14)

        # 1. Top 4 KPI Summary Cards
        kpi_row = tk.Frame(body, bg=BG_MAIN)
        kpi_row.pack(fill="x", pady=(0, 14))

        self.kpi_widgets = {}
        kpi_specs = [
            ("risk", "OVERALL RISK SCORE", "-- / 100", "Waiting for scan...", COLOR_AMBER),
            ("firewall", "FIREWALL ENGINE", "CHECKING", "Inspecting UFW / iptables...", COLOR_BLUE),
            ("network", "NETWORK ACTIVITY", "0 Active", "Listening & active links", ACCENT_CYAN),
            ("alerts", "ALERTS & BLOCKS", "0 Alerts", "Risky ports & firewall logs", COLOR_AMBER),
        ]

        for idx, (key, title, big_text, sub_text, accent) in enumerate(kpi_specs):
            card = tk.Frame(kpi_row, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
            card.pack(side="left", fill="both", expand=True, padx=(0 if idx == 0 else 8, 0))

            stripe = tk.Frame(card, bg=accent, height=3)
            stripe.pack(fill="x")

            inner = tk.Frame(card, bg=BG_CARD, padx=14, pady=10)
            inner.pack(fill="both", expand=True)

            tk.Label(inner, text=title, bg=BG_CARD, fg=TEXT_MUTED, font=("DejaVu Sans", 8, "bold")).pack(anchor="w")
            big_lbl = tk.Label(inner, text=big_text, bg=BG_CARD, fg=accent, font=("DejaVu Sans", 18, "bold"))
            big_lbl.pack(anchor="w", pady=(3, 2))
            sub_lbl = tk.Label(inner, text=sub_text, bg=BG_CARD, fg=TEXT_SUBTLE, font=("DejaVu Sans", 8))
            sub_lbl.pack(anchor="w")

            self.kpi_widgets[key] = {"stripe": stripe, "big": big_lbl, "sub": sub_lbl}

        # 2. Main Split Area (Left Column + Right Column)
        split = tk.Frame(body, bg=BG_MAIN)
        split.pack(fill="both", expand=True)

        self.build_left_panel(split)
        self.build_right_panel(split)

    def build_left_panel(self, parent):
        """Build the Risk Gauge card and the plain-English Activity Advisor panel."""
        left_col = tk.Frame(parent, bg=BG_MAIN, width=360)
        left_col.pack(side="left", fill="y", padx=(0, 12))
        left_col.pack_propagate(False)

        # Risk Gauge Card
        gauge_card = tk.Frame(left_col, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
        gauge_card.pack(fill="x", pady=(0, 10))
        tk.Label(
            gauge_card,
            text="FIREWALL RISK GAUGE",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("DejaVu Sans", 9, "bold"),
        ).pack(anchor="w", padx=14, pady=(8, 0))

        self.gauge_canvas = tk.Canvas(gauge_card, width=330, height=130, bg=BG_CARD, highlightthickness=0)
        self.gauge_canvas.pack(pady=0)
        self.draw_risk_gauge(0, "SCANNING")

        # Plain-English Advisor Card
        advisor_card = tk.Frame(left_col, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
        advisor_card.pack(fill="both", expand=True)

        tk.Label(
            advisor_card,
            text="WHAT YOUR FIREWALL IS DOING",
            bg=BG_CARD,
            fg=ACCENT_CYAN,
            font=("DejaVu Sans", 9, "bold"),
        ).pack(anchor="w", padx=14, pady=(10, 6))

        self.advisor_container = tk.Frame(advisor_card, bg=BG_CARD)
        self.advisor_container.pack(fill="both", expand=True, padx=12, pady=(0, 10))

    def build_right_panel(self, parent):
        """Build the tabbed view for Network Activity, Open Ports, Firewall Rules, and Advisor Report."""
        right_col = tk.Frame(parent, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
        right_col.pack(side="left", fill="both", expand=True)

        # Tab Bar
        tab_bar = tk.Frame(right_col, bg=BG_HEADER, height=42)
        tab_bar.pack(fill="x")
        tab_bar.pack_propagate(False)

        self.tab_labels = {}
        tab_defs = [
            ("activity", "Live Network Activity (0)"),
            ("ports", "Open Ports (0)"),
            ("rules", "Firewall Rules (0)"),
            ("report", "Advisor Report & Logs"),
        ]
        for tab_key, title in tab_defs:
            frame = tk.Frame(tab_bar, bg=BG_HEADER, padx=14, pady=10, cursor="hand2")
            frame.pack(side="left")
            lbl = tk.Label(frame, text=title, bg=BG_HEADER, fg=TEXT_MUTED, font=("DejaVu Sans", 9))
            lbl.pack()

            def make_tab_click(selected_key):
                return lambda _event: self.switch_tab(selected_key)

            frame.bind("<Button-1>", make_tab_click(tab_key))
            lbl.bind("<Button-1>", make_tab_click(tab_key))
            self.tab_labels[tab_key] = {"frame": frame, "label": lbl}

        # Filter & Search Toolbar
        self.filter_bar = tk.Frame(right_col, bg=BG_CARD, pady=10, padx=12)
        self.filter_bar.pack(fill="x")

        tk.Label(self.filter_bar, text="Search:", bg=BG_CARD, fg=TEXT_MUTED, font=("DejaVu Sans", 9)).pack(side="left")

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_args: self.refresh_active_table())

        search_entry = tk.Entry(
            self.filter_bar,
            textvariable=self.search_var,
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT_CYAN,
            relief="flat",
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
            font=("DejaVu Sans", 9),
            width=24,
        )
        search_entry.pack(side="left", padx=(8, 10), ipady=4)

        self.filter_pills = {}
        filter_specs = [
            ("all", "All", 68),
            ("websites", "Websites (0)", 102),
            ("risky", "Risky", 74),
            ("listening", "Listening", 84),
            ("active", "Active", 68),
        ]
        # Pack from right to left so order is All, Websites, Risky, Listening, Active
        for f_key, f_text, f_w in reversed(filter_specs):
            pill = make_pill_button(
                self.filter_bar,
                f_text,
                BG_CARD,
                "#1E293B",
                TEXT_SUBTLE,
                command=lambda mode=f_key: self.set_filter(mode),
                width=f_w,
                height=26,
                hover_color="#293548",
                font=("DejaVu Sans", 8, "bold"),
            )
            pill.pack(side="right", padx=3)
            self.filter_pills[f_key] = pill

        # Content Container (holds Treeview table OR Full Text Report)
        self.content_area = tk.Frame(right_col, bg=BG_CARD, padx=12, pady=4)
        self.content_area.pack(fill="both", expand=True)

        # Table Frame
        self.table_frame = tk.Frame(self.content_area, bg=BG_CARD)
        self.table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(self.table_frame, show="headings", style="Midnight.Treeview")
        self.tree_scroll = ttk.Scrollbar(
            self.table_frame,
            orient="vertical",
            command=self.tree.yview,
            style="Midnight.Vertical.TScrollbar",
        )
        self.tree.configure(yscrollcommand=self.tree_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree_scroll.pack(side="right", fill="y")

        self.tree.tag_configure("high", foreground="#FCA5A5", background="#2A1219")
        self.tree.tag_configure("warn", foreground="#FDE68A", background="#261F10")
        self.tree.tag_configure("safe", foreground="#A7F3D0", background=BG_CARD)
        self.tree.tag_configure("alert", foreground="#93C5FD", background="#142238")
        self.tree.tag_configure("info", foreground=TEXT_SUBTLE, background=BG_CARD_ALT)

        self.tree.bind("<Double-1>", self.on_row_double_click)

        # Full Text Report Frame (shown only when 'Advisor Report & Logs' tab is selected)
        self.report_frame = tk.Frame(self.content_area, bg=BG_CARD)
        self.report_text = tk.Text(
            self.report_frame,
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT_CYAN,
            relief="flat",
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
            font=("DejaVu Sans Mono", 9),
            padx=12,
            pady=10,
            wrap="word",
        )
        self.report_scroll = ttk.Scrollbar(
            self.report_frame,
            orient="vertical",
            command=self.report_text.yview,
            style="Midnight.Vertical.TScrollbar",
        )
        self.report_text.configure(yscrollcommand=self.report_scroll.set)
        self.report_text.pack(side="left", fill="both", expand=True)
        self.report_scroll.pack(side="right", fill="y")

        self.update_tab_visuals()
        self.update_filter_visuals()

    def build_footer(self):
        """Build the bottom status bar."""
        footer = tk.Frame(self.root, bg=BG_HEADER, height=28)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)

        self.footer_label = tk.Label(
            footer,
            text="Ready  •  Double-click any table row to inspect plain-English details",
            bg=BG_HEADER,
            fg=TEXT_MUTED,
            font=("DejaVu Sans", 8),
        )
        self.footer_label.pack(side="left", padx=18, pady=4)

    def draw_risk_gauge(self, score, risk_level):
        """Draw the semi-circular Risk Score arc gauge on a Tkinter Canvas."""
        c = self.gauge_canvas
        c.delete("all")

        score_color = get_score_color(score)
        extent_degrees = -int((score / 100.0) * 180)

        # Background track arc
        c.create_arc(68, 10, 262, 204, start=0, extent=180, style="arc", width=16, outline="#1F2937")
        if score > 0:
            c.create_arc(68, 10, 262, 204, start=180, extent=extent_degrees, style="arc", width=16, outline=score_color)

        c.create_text(165, 76, text=str(score), fill=TEXT_PRIMARY, font=("DejaVu Sans", 26, "bold"))
        c.create_text(165, 104, text=risk_level, fill=score_color, font=("DejaVu Sans", 9, "bold"))
        c.create_text(72, 120, text="0 Safe", fill=COLOR_GREEN, font=("DejaVu Sans", 8))
        c.create_text(258, 120, text="100 Critical", fill=COLOR_RED, font=("DejaVu Sans", 8))

    def render_advisor_cards(self, cards):
        """Display the plain-English summary cards in the left panel."""
        for child in self.advisor_container.winfo_children():
            child.destroy()

        dot_colors = {
            "GOOD": COLOR_GREEN,
            "WARN": COLOR_AMBER,
            "DANGER": COLOR_RED,
            "INFO": ACCENT_CYAN,
        }

        for level_tag, title, description in cards:
            dot_color = dot_colors.get(level_tag, ACCENT_CYAN)

            card = tk.Frame(self.advisor_container, bg=BG_CARD_ALT, padx=10, pady=5)
            card.pack(fill="x", pady=2)

            top_row = tk.Frame(card, bg=BG_CARD_ALT)
            top_row.pack(fill="x")
            tk.Label(top_row, text="●", bg=BG_CARD_ALT, fg=dot_color, font=("DejaVu Sans", 9)).pack(side="left")
            tk.Label(top_row, text=title, bg=BG_CARD_ALT, fg=TEXT_PRIMARY, font=("DejaVu Sans", 9, "bold")).pack(side="left", padx=5)

            tk.Label(
                card,
                text=description,
                bg=BG_CARD_ALT,
                fg=TEXT_SUBTLE,
                font=("DejaVu Sans", 8),
                wraplength=292,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=(14, 2), pady=(1, 0))

    def switch_tab(self, tab_key):
        """Switch between Live Network Activity, Open Ports, Firewall Rules, and Advisor Report."""
        self.active_tab = tab_key
        self.update_tab_visuals()
        self.refresh_active_table()

    def update_tab_visuals(self):
        """Highlight the currently selected tab."""
        for key, widgets in self.tab_labels.items():
            is_active = (key == self.active_tab)
            bg_col = BG_CARD if is_active else BG_HEADER
            fg_col = ACCENT_CYAN if is_active else TEXT_MUTED
            font_style = ("DejaVu Sans", 9, "bold") if is_active else ("DejaVu Sans", 9)
            widgets["frame"].configure(bg=bg_col)
            widgets["label"].configure(bg=bg_col, fg=fg_col, font=font_style)

        # Show filter bar on table tabs, hide on full text report tab
        if self.active_tab == "report":
            self.filter_bar.pack_forget()
            self.table_frame.pack_forget()
            self.report_frame.pack(fill="both", expand=True, pady=(10, 4))
        else:
            self.report_frame.pack_forget()
            self.content_area.pack_forget()
            self.filter_bar.pack(fill="x")
            self.content_area.pack(fill="both", expand=True)
            self.table_frame.pack(fill="both", expand=True)

    def set_filter(self, filter_mode):
        """Change the quick filter pill (All, Risky, Listening, Active)."""
        self.filter_mode = filter_mode
        self.update_filter_visuals()
        self.refresh_active_table()

    def update_filter_visuals(self):
        """Update pill colors to show which quick filter is active."""
        for key, pill in self.filter_pills.items():
            if key == self.filter_mode:
                if key == "risky":
                    update_pill(pill, new_fill="#3B181E", new_text_color="#FCA5A5", new_hover="#4C1D24")
                elif key == "websites":
                    update_pill(pill, new_fill="#064E3B", new_text_color="#6EE7B7", new_hover="#065F46")
                else:
                    update_pill(pill, new_fill="#1E3A5F", new_text_color="#93C5FD", new_hover="#254875")
            else:
                update_pill(pill, new_fill="#1E293B", new_text_color=TEXT_SUBTLE, new_hover="#293548")

    def cycle_dns_server(self):
        """Cycle between System DNS, 8.8.8.8, 1.1.1.1, and 9.9.9.9."""
        if self.dns_setting in self.dns_presets:
            next_index = (self.dns_presets.index(self.dns_setting) + 1) % len(self.dns_presets)
            self.dns_setting = self.dns_presets[next_index]
        else:
            self.dns_setting = "System"

        update_pill(self.dns_btn, new_text="DNS: " + self.dns_setting)
        clear_dns_cache()
        self.start_scan()

    def ask_custom_dns_server(self, _event=None):
        """Allow right-clicking the DNS pill to type a custom DNS server IP."""
        answer = simpledialog.askstring(
            "Custom DNS Server",
            "Enter DNS server IP address (e.g. 8.8.8.8, 1.1.1.1, or router IP):",
            initialvalue=self.dns_setting if self.dns_setting != "System" else "8.8.8.8",
            parent=self.root,
        )
        if answer is not None:
            clean = answer.strip()
            if clean != "":
                self.dns_setting = clean
                update_pill(self.dns_btn, new_text="DNS: " + clean[:10])
                clear_dns_cache()
                self.start_scan()

    def toggle_auto_scan(self):
        """Turn automatic 5-second scanning ON or OFF."""
        self.auto_scan_enabled = not self.auto_scan_enabled
        if self.auto_scan_enabled:
            update_pill(self.auto_btn, new_text="Auto Scan: 5s", new_fill="#064E3B", new_text_color="#6EE7B7", new_hover="#065F46")
            self.schedule_next_auto_scan()
        else:
            update_pill(self.auto_btn, new_text="Auto Scan: OFF", new_fill="#1E293B", new_text_color=TEXT_SUBTLE, new_hover="#293548")
            if self.auto_scan_job is not None:
                self.root.after_cancel(self.auto_scan_job)
                self.auto_scan_job = None

    def schedule_next_auto_scan(self):
        """Schedule the next automatic scan if Auto Scan is still turned on."""
        if self.auto_scan_enabled:
            self.auto_scan_job = self.root.after(5000, self.run_auto_scan_tick)

    def run_auto_scan_tick(self):
        """Triggered every 5 seconds when Auto Scan is enabled."""
        if self.auto_scan_enabled:
            self.start_scan()
            self.schedule_next_auto_scan()

    def toggle_sample_mode(self):
        """Switch between real Live PC data and Sample Demo Activity."""
        self.sample_mode = not self.sample_mode
        if self.sample_mode:
            update_pill(self.sample_btn, new_text="Mode: Sample", new_fill="#312E81", new_text_color="#C7D2FE", new_hover="#3730A3")
        else:
            update_pill(self.sample_btn, new_text="Mode: Live PC", new_fill="#1E293B", new_text_color=TEXT_SUBTLE, new_hover="#293548")
        self.start_scan()

    def start_scan(self):
        """Run network + port + firewall scanning in a background thread so UI never freezes."""
        if self.is_scanning:
            return

        self.is_scanning = True
        update_pill(self.scan_btn, new_text="Scanning...", new_fill="#0E7490", new_text_color="#FFFFFF")

        use_sample = self.sample_mode
        selected_dns = self.dns_setting

        def worker():
            if use_sample:
                connections = get_sample_connections()
                source_name = "Sample Demo Data"
                fw_info = get_sample_firewall_info()
            else:
                connections, source_name = get_live_connections()
                fw_info = check_firewall()

            open_ports = collect_open_ports(connections)
            analysis = analyze_all(
                fw_info,
                connections,
                open_ports,
                dns_setting=selected_dns,
                sample_mode=use_sample,
            )
            self.root.after(0, lambda: self.finish_scan(analysis, source_name))

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()

    def finish_scan(self, analysis, source_name):
        """Called on the Tkinter main thread once the scan completes."""
        self.is_scanning = False
        update_pill(self.scan_btn, new_text="▶ Run Full Scan", new_fill=ACCENT_CYAN, new_text_color="#042F2E", new_hover="#22D3EE")
        self.update_ui_with_results(analysis, source_name)

    def update_ui_with_results(self, analysis, source_name):
        """Refresh every card, gauge, tab, table, and status bar from scan results."""
        self.current_analysis = analysis
        self.data_source_label = source_name

        score = analysis["score"]
        risk_level = analysis["risk_level"]
        fw = analysis["firewall"]
        counts = analysis["counts"]
        score_color = get_score_color(score)

        # Update top firewall status pill
        if fw["status"] == "Enabled":
            update_pill(self.fw_badge, new_text=fw["engine"] + ": ACTIVE", new_fill="#064E3B", new_text_color="#6EE7B7")
            fw_color = COLOR_GREEN
        elif fw["status"] == "Permission Needed":
            update_pill(self.fw_badge, new_text="FW: NEED SUDO", new_fill="#45270A", new_text_color="#FCD34D")
            fw_color = COLOR_AMBER
        else:
            update_pill(self.fw_badge, new_text="FW: DISABLED", new_fill="#451A1A", new_text_color="#FCA5A5")
            fw_color = COLOR_RED

        # Update 4 KPI cards
        self.kpi_widgets["risk"]["stripe"].configure(bg=score_color)
        self.kpi_widgets["risk"]["big"].configure(text=str(score) + " / 100", fg=score_color)
        self.kpi_widgets["risk"]["sub"].configure(text=risk_level)

        self.kpi_widgets["firewall"]["stripe"].configure(bg=fw_color)
        self.kpi_widgets["firewall"]["big"].configure(text=fw["status"].upper(), fg=fw_color)
        self.kpi_widgets["firewall"]["sub"].configure(text=fw["engine"] + " • " + str(counts["rules"]) + " rule(s)")

        self.kpi_widgets["network"]["big"].configure(text=str(counts["total_activity"]) + " Items")
        self.kpi_widgets["network"]["sub"].configure(
            text=str(counts["listening_ports"]) + " Listening • " + str(counts["websites_count"]) + " Website(s) accessed"
        )

        total_issues = counts["high_risk"] + counts["blocked_logs"]
        alert_col = COLOR_RED if counts["high_risk"] > 0 else (COLOR_AMBER if total_issues > 0 else COLOR_GREEN)
        self.kpi_widgets["alerts"]["stripe"].configure(bg=alert_col)
        self.kpi_widgets["alerts"]["big"].configure(text=str(total_issues) + " Alerts", fg=alert_col)
        self.kpi_widgets["alerts"]["sub"].configure(
            text=str(counts["high_risk"]) + " High-Risk • " + str(counts["blocked_logs"]) + " Blocked logs"
        )

        # Update Left Gauge & Advisor Cards
        self.draw_risk_gauge(score, risk_level)
        self.render_advisor_cards(analysis["advisor_cards"])

        # Update Tab Titles with counts
        self.tab_labels["activity"]["label"].configure(text="Live Network Activity (" + str(counts["total_activity"]) + ")")
        self.tab_labels["ports"]["label"].configure(text="Open Ports (" + str(counts["listening_ports"]) + ")")
        self.tab_labels["rules"]["label"].configure(text="Firewall Rules (" + str(counts["rules"]) + ")")

        # Update Filter Pills counts
        risky_count = 0
        for row in analysis["all_activity"]:
            if row["risk"] in ("HIGH RISK", "WARNING", "ALERT"):
                risky_count += 1
        update_pill(self.filter_pills["all"], new_text="All (" + str(counts["total_activity"]) + ")")
        update_pill(self.filter_pills["websites"], new_text="Websites (" + str(counts["websites_count"]) + ")")
        update_pill(self.filter_pills["risky"], new_text="Risky (" + str(risky_count) + ")")

        # Populate Full Report Text tab
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", tk.END)
        self.report_text.insert("1.0", build_text_report(analysis))
        self.report_text.configure(state="disabled")

        # Refresh active table
        self.refresh_active_table()

        dns_ip = analysis.get("dns_server_used", "System")
        self.footer_label.configure(
            text="Last Scan: " + analysis["scan_time"] +
            "  •  Source: " + source_name + " + " + fw["engine"] +
            "  •  DNS: " + dns_ip + " (Click DNS pill to switch, right-click for custom)" +
            "  •  Double-click any row for details"
        )

    def get_row_tag(self, risk_value):
        """Map a risk text value to a Treeview color tag."""
        upper = str(risk_value).upper()
        if upper in ("HIGH RISK", "DENY", "DROP", "REJECT"):
            return "high"
        if upper == "WARNING":
            return "warn"
        if upper == "ALERT":
            return "alert"
        if upper in ("SAFE", "ALLOW", "ACCEPT"):
            return "safe"
        return "info"

    def configure_tree_columns(self, column_specs):
        """Set Treeview columns and widths cleanly."""
        col_ids = [spec[0] for spec in column_specs]
        self.tree.configure(columns=col_ids)
        for col_id, heading_text, width_px, should_stretch in column_specs:
            self.tree.heading(col_id, text=heading_text, anchor="w")
            self.tree.column(col_id, width=width_px, minwidth=50, anchor="w", stretch=should_stretch)

    def matches_search(self, values_tuple, search_text):
        """Check if any cell in a table row contains the search query."""
        if search_text == "":
            return True
        query = search_text.lower()
        for val in values_tuple:
            if query in str(val).lower():
                return True
        return False

    def refresh_active_table(self):
        """Fill the Treeview according to the selected tab, filter pill, and search text."""
        if self.current_analysis is None or self.active_tab == "report":
            return

        for existing_id in self.tree.get_children():
            self.tree.delete(existing_id)
        self.row_details_map = {}

        query = self.search_var.get().strip()
        analysis = self.current_analysis

        if self.active_tab == "activity":
            self.configure_tree_columns([
                ("proto", "Proto", 62, False),
                ("local", "Local Address", 148, False),
                ("remote", "Remote Address", 154, False),
                ("website", "Website / Domain", 172, False),
                ("state", "State", 92, False),
                ("program", "App", 86, False),
                ("risk", "Risk", 78, False),
                ("meaning", "What It Means", 190, True),
            ])
            rows = analysis["all_activity"]
            for item in rows:
                if self.filter_mode == "risky" and item["risk"] == "SAFE":
                    continue
                if self.filter_mode == "websites" and not item.get("is_website"):
                    continue
                if self.filter_mode == "listening" and item["category"] != "Listening":
                    continue
                if self.filter_mode == "active" and item["category"] != "Active":
                    continue

                values = (
                    item["proto"],
                    item["local_addr"],
                    item["remote_addr"],
                    item.get("website", "-"),
                    item["state"],
                    item["program"],
                    item["risk"],
                    item["meaning"],
                )
                if not self.matches_search(values, query):
                    continue

                iid = self.tree.insert("", "end", values=values, tags=(self.get_row_tag(item["risk"]),))
                full_host = item.get("dns_hostname", "")
                dns_srv = item.get("dns_server", "-")
                dns_note = item.get("dns_status", "-")
                self.row_details_map[iid] = {
                    "title": item["proto"] + "  •  " + item.get("website", item["remote_addr"]) + "  (" + item["risk"] + ")",
                    "What is happening": item["meaning"],
                    "Website / Domain": item.get("website", "-"),
                    "Full DNS Hostname": full_host if full_host != "" else "None (" + dns_note + ")",
                    "DNS Server Used": dns_srv,
                    "Local Address": item["local_addr"],
                    "Remote Address": item["remote_addr"],
                    "Connection State": item["state"],
                    "Program / App": item["program"],
                    "Recommended Action": item["advice"],
                }

            if len(self.tree.get_children()) == 0:
                self.tree.insert(
                    "",
                    "end",
                    values=("INFO", "-", "-", "-", "-", "-", "EMPTY", "No matching network activity found for this filter."),
                    tags=("info",),
                )

        elif self.active_tab == "ports":
            self.configure_tree_columns([
                ("port", "Port", 64, False),
                ("service", "Service", 110, False),
                ("host", "Bind IP", 115, False),
                ("exposure", "Exposure", 130, False),
                ("program", "Program", 105, False),
                ("risk", "Risk", 84, False),
                ("meaning", "Why It Matters", 240, True),
            ])
            for p in analysis["open_ports"]:
                if self.filter_mode == "risky" and p["risk"] == "SAFE":
                    continue
                values = (
                    str(p["port"]),
                    p["service"],
                    p["host"],
                    p["exposure"],
                    p["program"],
                    p["risk"],
                    p["meaning"],
                )
                if not self.matches_search(values, query):
                    continue

                iid = self.tree.insert("", "end", values=values, tags=(self.get_row_tag(p["risk"]),))
                self.row_details_map[iid] = {
                    "title": "Port " + str(p["port"]) + " (" + p["service"] + ")  •  " + p["risk"],
                    "Exposure": p["exposure"] + " (" + p["host"] + ")",
                    "Program": p["program"],
                    "Why it matters": p["meaning"],
                    "Recommended Fix": p["advice"],
                }

            if len(self.tree.get_children()) == 0:
                self.tree.insert(
                    "",
                    "end",
                    values=("-", "-", "-", "-", "-", "SAFE", "No matching open or listening ports detected."),
                    tags=("safe",),
                )

        elif self.active_tab == "rules":
            self.configure_tree_columns([
                ("chain", "Direction", 95, False),
                ("action", "Action", 85, False),
                ("proto", "Proto", 80, False),
                ("target", "Port / Target", 145, False),
                ("source", "Source", 145, False),
                ("summary", "Plain Explanation", 280, True),
            ])
            fw = analysis["firewall"]
            for rule in fw["rules"]:
                values = (
                    rule["chain"],
                    rule["action"],
                    rule["protocol"],
                    rule["target"],
                    rule["source"],
                    rule["summary"],
                )
                if not self.matches_search(values, query):
                    continue

                iid = self.tree.insert("", "end", values=values, tags=(self.get_row_tag(rule["action"]),))
                self.row_details_map[iid] = {
                    "title": rule["chain"] + " Rule: " + rule["action"] + " " + rule["target"],
                    "Protocol": rule["protocol"],
                    "Source": rule["source"],
                    "Plain Meaning": rule["summary"],
                }

            if len(self.tree.get_children()) == 0:
                hint = fw["details"]
                if fw["needs_sudo"]:
                    hint = fw["details"] + "  Try launching with: sudo -E python3 main.py"
                self.tree.insert(
                    "",
                    "end",
                    values=(fw["engine"], fw["status"].upper(), "-", "-", "-", hint),
                    tags=("warn" if fw["status"] != "Enabled" else "info",),
                )

    def on_row_double_click(self, _event):
        """Open a clean Midnight-themed detail window explaining the clicked row."""
        selected = self.tree.selection()
        if not selected:
            return

        iid = selected[0]
        details = self.row_details_map.get(iid)
        if details is None:
            return

        popup = tk.Toplevel(self.root)
        popup.title("Activity Details")
        popup.geometry("550x440")
        popup.configure(bg=BG_MAIN)
        popup.resizable(False, False)

        box = tk.Frame(popup, bg=BG_CARD, highlightbackground=ACCENT_CYAN, highlightthickness=1, padx=18, pady=16)
        box.pack(fill="both", expand=True, padx=14, pady=14)

        tk.Label(box, text=details["title"], bg=BG_CARD, fg=ACCENT_CYAN, font=("DejaVu Sans", 11, "bold")).pack(anchor="w", pady=(0, 10))

        for key, value in details.items():
            if key == "title":
                continue
            tk.Label(box, text=key + ":", bg=BG_CARD, fg=TEXT_MUTED, font=("DejaVu Sans", 8, "bold")).pack(anchor="w", pady=(4, 0))
            tk.Label(box, text=str(value), bg=BG_CARD, fg=TEXT_PRIMARY, font=("DejaVu Sans", 9), wraplength=455, justify="left").pack(anchor="w")

        close_pill = make_pill_button(
            box,
            "Close",
            BG_CARD,
            ACCENT_CYAN,
            "#042F2E",
            command=popup.destroy,
            width=96,
            height=30,
            hover_color="#22D3EE",
        )
        close_pill.pack(side="bottom", anchor="e", pady=(10, 0))

    def export_report(self):
        """Save the plain-English firewall and network activity report to a text file."""
        if self.current_analysis is None:
            messagebox.showinfo("No Scan Yet", "Please wait for a scan to complete first.")
            return

        file_path = filedialog.asksaveasfilename(
            title="Save Firewall Activity Report",
            defaultextension=".txt",
            initialfile="firewall_activity_report.txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        )
        if not file_path:
            return

        try:
            report = build_text_report(self.current_analysis)
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(report)
            messagebox.showinfo("Report Saved", "Saved firewall activity report to:\n" + file_path)
        except Exception as error:
            messagebox.showerror("Save Error", "Could not save report:\n" + str(error))


def launch_gui():
    """Start the Midnight Shield Tkinter window."""
    root = tk.Tk()
    FirewallRiskApp(root)
    root.mainloop()
