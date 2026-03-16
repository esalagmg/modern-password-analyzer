"""
gui.py

Contains the graphical user interface setup using the CustomTkinter library.
Provides a modern, sleek visualization of password metrics.
"""

import customtkinter as ctk
from analyzer import PasswordAnalyzer


class PasswordAnalyzerApp(ctk.CTk):
    """
    The main GUI application for the Password Strength Analyzer.
    Built with CustomTkinter for a modern, dark-mode design.
    """
    
    def __init__(self) -> None:
        """Initializes the window, appearance, and UI components."""
        super().__init__()
        
        self.analyzer = PasswordAnalyzer()
        
        # Core Window Setup
        self.title("Modern Password Strength Analyzer")
        self.geometry("650x600")
        self.resizable(False, False)
        
        # System styling overlay
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # Container configuration
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Main Frame Wrapper
        self.main_frame = ctk.CTkFrame(self, corner_radius=20, fg_color="#1E1E1E")
        self.main_frame.grid(row=0, column=0, padx=25, pady=25, sticky="nsew")
        
        # UI Assembly
        self._build_header()
        self._build_input_section()
        self._build_metrics_section()
        self._build_suggestions_section()
        
        # Initial boot state flush
        self.update_ui(self.analyzer.analyze(""))

    def _build_header(self) -> None:
        """Constructs the application header portion."""
        self.header_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.header_frame.pack(fill="x", pady=(20, 10))
        
        self.title_label = ctk.CTkLabel(
            self.header_frame, 
            text="🛡️ SecurePass Analyzer", 
            font=ctk.CTkFont(family="Helvetica", size=26, weight="bold"),
            text_color="#FFFFFF"
        )
        self.title_label.pack(pady=5)
        
        self.subtitle_label = ctk.CTkLabel(
            self.header_frame, 
            text="Evaluate the strength & entropy of your password in real-time.", 
            font=ctk.CTkFont(size=13),
            text_color="#A0A0A0"
        )
        self.subtitle_label.pack()

    def _build_input_section(self) -> None:
        """Constructs the password input field and its toggle button."""
        self.input_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.input_frame.pack(fill="x", padx=40, pady=(20, 10))
        
        self.password_entry = ctk.CTkEntry(
            self.input_frame, 
            placeholder_text="Start typing a password...", 
            show="*", 
            width=400,
            height=45,
            font=ctk.CTkFont(size=15),
            corner_radius=8
        )
        self.password_entry.pack(side="left", padx=(0, 15))
        self.password_entry.bind("<KeyRelease>", self.on_password_change)
        
        self.show_password_btn = ctk.CTkButton(
            self.input_frame, 
            text="👁️ Show", 
            width=80, 
            height=45,
            corner_radius=8,
            font=ctk.CTkFont(weight="bold"),
            command=self.toggle_password_visibility
        )
        self.show_password_btn.pack(side="left")

    def _build_metrics_section(self) -> None:
        """Constructs the progress bar and categorical metric displays."""
        self.metrics_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.metrics_frame.pack(fill="x", padx=40, pady=15)
        
        # Progress Bar visualizer
        self.progress_bar = ctk.CTkProgressBar(
            self.metrics_frame, 
            width=500, 
            height=14,
            corner_radius=7
        )
        self.progress_bar.set(0)
        self.progress_bar.pack(pady=(10, 20))
        
        # Details cluster
        self.details_frame = ctk.CTkFrame(self.metrics_frame, fg_color="transparent")
        self.details_frame.pack(fill="x")
        
        self.status_label = ctk.CTkLabel(
            self.details_frame, 
            text="Strength: None", 
            font=ctk.CTkFont(size=18, weight="bold")
        )
        self.status_label.pack(side="left", padx=10)
        
        self.entropy_label = ctk.CTkLabel(
            self.details_frame, 
            text="Entropy: 0.0 bits", 
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#8E8E93"
        )
        self.entropy_label.pack(side="right", padx=10)

    def _build_suggestions_section(self) -> None:
        """Constructs the dynamic suggestions terminal."""
        self.suggestions_frame = ctk.CTkScrollableFrame(
            self.main_frame, 
            width=500, 
            height=160, 
            corner_radius=12,
            fg_color="#2A2A2D",
            label_text="💡 Actionable Feedback",
            label_font=ctk.CTkFont(size=14, weight="bold"),
            label_text_color="#E0E0E0"
        )
        self.suggestions_frame.pack(pady=(10, 20), padx=40, fill="both", expand=True)
        
        self.suggestion_labels = []

    def toggle_password_visibility(self) -> None:
        """Toggles the password entry visibility between masked and clear text."""
        if self.password_entry.cget("show") == "*":
            self.password_entry.configure(show="")
            self.show_password_btn.configure(text="🙈 Hide")
        else:
            self.password_entry.configure(show="*")
            self.show_password_btn.configure(text="👁️ Show")

    def on_password_change(self, event) -> None:
        """Event handler for password text changes triggered on KeyRelease."""
        password = self.password_entry.get()
        result = self.analyzer.analyze(password)
        self.update_ui(result)

    def update_ui(self, result: dict) -> None:
        """
        Updates the visual elements based on the analysis result.
        
        Args:
            result (dict): Dictionary comprising score, category, entropy, suggestions.
        """
        score = result["score"]
        category = result["category"]
        entropy = result["entropy"]
        suggestions = result["suggestions"]
        
        # 1. Update Progress Bar state
        self.progress_bar.set(score / 100.0)
        
        # 2. Update Colorization based on Security Metrics
        color = self.get_color_for_category(category)
        self.progress_bar.configure(progress_color=color)
        self.status_label.configure(
            text=f"Strength: {category} ({score}/100)", 
            text_color=color
        )
        
        # 3. Update Entropy Readout
        self.entropy_label.configure(text=f"Entropy: {entropy} bits")
        
        # 4. Flush and Refill Suggestions
        for label in self.suggestion_labels:
            label.destroy()
        self.suggestion_labels.clear()
        
        if not suggestions and score == 0:
            suggestions = ["Please enter a password."]
            
        for suggestion in suggestions:
            label = ctk.CTkLabel(
                self.suggestions_frame, 
                text=f"• {suggestion}", 
                font=ctk.CTkFont(size=13),
                anchor="w",
                justify="left",
                text_color="#CCCCCC"
            )
            label.pack(fill="x", pady=4, padx=10)
            self.suggestion_labels.append(label)

    def get_color_for_category(self, category: str) -> str:
        """
        Maps a strength category to a sleek GUI hex color.
        
        Args:
            category (str): The strength category.
            
        Returns:
            str: Associated hex color code.
        """
        colors = {
            "None": "#8E8E93",       # Gray
            "Very Weak": "#FF3B30",  # Red
            "Weak": "#FF9500",       # Orange
            "Moderate": "#FFCC00",   # Yellow
            "Strong": "#34C759",     # Green
            "Unbreakable": "#00C7BE" # Teal
        }
        return colors.get(category, "#8E8E93")
