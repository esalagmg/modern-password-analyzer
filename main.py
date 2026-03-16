"""
main.py

Entry point for the Modern Password Strength Analyzer.
Run this script to launch the application.
"""

import sys

try:
    from gui import PasswordAnalyzerApp
except ImportError as e:
    print(f"Failed to import dependencies: {e}")
    print("Please ensure you have installed the requirements using:")
    print("pip install -r requirements.txt")
    sys.exit(1)


def main() -> None:
    """
    Initializes the PasswordAnalyzer Application and executes the event loop.
    """
    app = PasswordAnalyzerApp()
    app.mainloop()

if __name__ == "__main__":
    main()
