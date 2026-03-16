"""
analyzer.py

Contains the business logic for the Modern Password Strength Analyzer.
Evaluates password based on length, entropy, pattern detection, and dictionary matching.
"""

import math
import re
from typing import Dict, List, Any


class PasswordAnalyzer:
    """
    A class used to evaluate the strength and security of a password.
    
    It calculates entropy, detects patterns, checks against common
    weak passwords, and provides actionable feedback.
    """
    
    # Complete sample of common weak passwords
    COMMON_PASSWORDS = {
        "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111", 
        "1234567", "dragon", "123123", "baseball", "password1", "password123", "monkey", 
        "superman", "letmein", "football", "welcome", "abc123", "admin", "sunshine", 
        "shadow", "peanut", "qazwsx", "1234567890", "iloveyou", "master", "charlie", 
        "thomas", "iloveu", "michael", "secret", "internet", "qwertyuiop", "hunter2", 
        "joshua", "princess", "starwars", "myspace", "mustang", "harley", "hannah", 
        "jordan", "angel", "trustno1", "daniel", "ashley", "cheese", "justin", "marina",
        "cookie", "jessica", "andrew", "bitch", "killer", "matthew", "destiny", "pokemon", 
        "snoopy", "1111", "123321", "666666", "iloveme", "a1234567", "babygirl", "friends", 
        "believe", "beautiful", "nothing", "gorgeous", "default", "access", "manager", 
        "testing", "system", "student", "computer", "hello", "12345678901", "apple",
        "654321", "11111111", "1q2w3e4r", "000000", "zxczxc", "asdasd", "123456aB",
        "aaaaaa", "12345678a", "qweqwe", "qazwsxedc", "123abc", "12345678A", "00000000",
        "1234567aA", "123456ab", "1q2w3e", "1234567A", "asdfgh", "1z2x3c", "password@"
    }
    
    # Common sequential patterns on keyboards or alphabets
    SEQUENCES = [
        "01234567890", "abcdefghijklmnopqrstuvwxyz", 
        "qwertyuiop", "asdfghjkl", "zxcvbnm", "!@#$%^&*()"
    ]
    
    def __init__(self) -> None:
        """Initializes the PasswordAnalyzer instance."""
        pass
        
    def calculate_entropy(self, password: str) -> float:
        """
        Calculates the entropy of the password in bits based on character pool size.
        E = L * log2(R) where L is length, R is pool size.
        
        Args:
            password (str): The password string to evaluate.
            
        Returns:
            float: The estimated entropy in bits.
        """
        if not password:
            return 0.0
            
        pool_size = 0
        if re.search(r'[a-z]', password):
            pool_size += 26
        if re.search(r'[A-Z]', password):
            pool_size += 26
        if re.search(r'\d', password):
            pool_size += 10
        if re.search(r'[^a-zA-Z\d]', password):
            pool_size += 32
            
        if pool_size == 0:
            return 0.0
            
        return len(password) * math.log2(pool_size)

    def analyze(self, password: str) -> Dict[str, Any]:
        """
        Analyzes the password and returns a comprehensive evaluation metric.
        
        Args:
            password (str): The password string to analyze.
            
        Returns:
            Dict[str, Any]: Contains score (int), category (str), 
                            entropy (float), and suggestions (List[str]).
        """
        # Base failure mode
        if not password:
            return {
                "score": 0,
                "category": "None",
                "entropy": 0.0,
                "suggestions": ["Please enter a password."]
            }
            
        suggestions: List[str] = []
        score = 0
        
        # 1. Dictionary Check
        if password.lower() in self.COMMON_PASSWORDS:
            return {
                "score": 10,
                "category": "Very Weak",
                "entropy": self.calculate_entropy(password),
                "suggestions": ["Password is extremely common and easily guessable. Choose a unique password."]
            }
            
        length = len(password)
        
        # 2. Length Evaluation
        if length < 8:
            suggestions.append("Increase length to at least 8 characters (12+ recommended).")
            score += length * 2   # Max 14 points here
        elif length < 12:
            score += 25           # Good baseline
            suggestions.append("A length of 12+ characters is highly recommended.")
        else:
            score += 40           # Strong baseline
            
        # 3. Character Variation
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z\d]', password))
        
        if has_lower: 
            score += 10
        else: 
            suggestions.append("Include lowercase letters.")
        
        if has_upper: 
            score += 15
        else: 
            suggestions.append("Include uppercase letters.")
        
        if has_digit: 
            score += 15
        else: 
            suggestions.append("Include numbers.")
        
        if has_special: 
            score += 20
        else: 
            suggestions.append("Include special characters (e.g., !, @, #, $).")
            
        # 4. Pattern Recognition & Penalties
        # Consecutive variations penalization (e.g. 'aaaa')
        if re.search(r'(.)\1{2,}', password):
            score -= 15
            suggestions.append("Avoid repeating characters sequentially (e.g., 'aaa').")
            
        # Sequential patterns penalization
        lower_pass = password.lower()
        has_seq = False
        
        # Check forward sequences
        for seq in self.SEQUENCES:
            for i in range(len(seq) - 3):
                if seq[i:i+4] in lower_pass:
                    has_seq = True
                    break
            if has_seq:
                break
                
        # Check reverse sequences
        if not has_seq:
            for seq in [s[::-1] for s in self.SEQUENCES]:
                for i in range(len(seq) - 3):
                    if seq[i:i+4] in lower_pass:
                        has_seq = True
                        break
                if has_seq:
                    break
                    
        if has_seq:
            score -= 15
            suggestions.append("Avoid sequential keyboard/alphabet patterns (e.g., '1234', 'qwer').")
            
        # Normalize score
        score = max(0, min(100, score))
        entropy = self.calculate_entropy(password)
        
        # 5. Categorization
        if score < 30:
            category = "Very Weak"
        elif score < 50:
            category = "Weak"
        elif score < 70:
            category = "Moderate"
        elif score < 90:
            category = "Strong"
        else:
            category = "Unbreakable"
            
        if score == 100 and not suggestions:
            suggestions.append("Outstanding password! No obvious weaknesses found.")
            
        return {
            "score": score,
            "category": category,
            "entropy": round(entropy, 2),
            "suggestions": suggestions
        }
