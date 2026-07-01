import re
import string

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "monkey", "1234567890", "letmein", "dragon",
    "111111", "baseball", "iloveyou", "master", "sunshine", "ashley",
    "bailey", "passw0rd", "shadow", "123123", "654321", "superman",
    "qazwsx", "michael", "football", "admin", "admin123", "welcome",
    "login", "hello", "password1", "password123", "pass", "test",
    "guest", "user", "root", "toor", "default", "changeme",
    "qwerty123", "trustno1", "starwars", "zaq1zaq1", "1q2w3e4r",
    "password!", "pa$$word", "p@ssword", "passw0rd!", "p@$$w0rd"
}

def analyze_password(password: str) -> dict:
    length = len(password)
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[^A-Za-z0-9]', password))
    is_common = password.lower() in COMMON_PASSWORDS
    special_chars = set(re.findall(r'[^A-Za-z0-9]', password))
    unique_chars = len(set(password))
    has_sequential = _has_sequential(password)
    has_repeated = _has_repeated(password)

    # --- Length score (0-30) ---
    if length >= 20:
        length_score = 30
    elif length >= 16:
        length_score = 25
    elif length >= 12:
        length_score = 20
    elif length >= 8:
        length_score = 12
    elif length >= 6:
        length_score = 6
    else:
        length_score = 2

    # --- Complexity score (0-40) ---
    complexity_score = 0
    if has_upper:
        complexity_score += 10
    if has_lower:
        complexity_score += 10
    if has_digit:
        complexity_score += 10
    if has_special:
        complexity_score += 10

    # Variety bonus
    variety_count = sum([has_upper, has_lower, has_digit, has_special])
    if variety_count == 4:
        complexity_score = min(complexity_score + 5, 40)

    # --- Uniqueness score (0-20) ---
    uniqueness_score = 0
    if length > 0:
        ratio = unique_chars / length
        uniqueness_score = int(ratio * 20)
    if has_sequential:
        uniqueness_score = max(0, uniqueness_score - 5)
    if has_repeated:
        uniqueness_score = max(0, uniqueness_score - 5)

    # --- Common penalty (0-10) ---
    common_score = 0 if is_common else 10

    # Total score
    raw = length_score + complexity_score + uniqueness_score + common_score
    strength_score = min(100, max(0, raw))

    # Penalize very short
    if length < 6:
        strength_score = min(strength_score, 15)
    elif length < 8:
        strength_score = min(strength_score, 35)

    # Security level
    if strength_score >= 80:
        security_level = "Very Strong"
        risk_level = "Low"
    elif strength_score >= 60:
        security_level = "Strong"
        risk_level = "Low-Medium"
    elif strength_score >= 40:
        security_level = "Moderate"
        risk_level = "Medium"
    elif strength_score >= 20:
        security_level = "Weak"
        risk_level = "High"
    else:
        security_level = "Very Weak"
        risk_level = "Critical"

    # Length category
    if length >= 16:
        length_category = "Excellent"
    elif length >= 12:
        length_category = "Good"
    elif length >= 8:
        length_category = "Acceptable"
    else:
        length_category = "Too Short"

    return {
        "length": length,
        "length_category": length_category,
        "strength_score": strength_score,
        "security_level": security_level,
        "risk_level": risk_level,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "is_common": is_common,
        "special_chars": list(special_chars),
        "unique_chars": unique_chars,
        "has_sequential": has_sequential,
        "has_repeated": has_repeated,
        "length_score": length_score,
        "complexity_score": complexity_score,
        "uniqueness_score": uniqueness_score,
        "common_score": common_score,
        "variety_count": variety_count,
    }

def _has_sequential(password: str) -> bool:
    p = password.lower()
    sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i:i+3] in p or seq[i:i+3][::-1] in p:
                return True
    return False

def _has_repeated(password: str) -> bool:
    if not password:
        return False
    for i in range(len(password) - 2):
        if password[i] == password[i+1] == password[i+2]:
            return True
    return False

def get_entropy_bits(password: str) -> float:
    import math
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password): charset += 10
    if re.search(r'[^A-Za-z0-9]', password): charset += 32
    if charset == 0 or len(password) == 0:
        return 0.0
    return round(len(password) * math.log2(charset), 2)

def estimate_crack_time(password: str) -> str:
    import math
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password): charset += 10
    if re.search(r'[^A-Za-z0-9]', password): charset += 32
    if charset == 0 or len(password) == 0:
        return "Instant"
    guesses_per_sec = 1e10  # 10 billion/sec (GPU)
    combinations = charset ** len(password)
    seconds = combinations / guesses_per_sec / 2  # avg half keyspace
    if seconds < 1:
        return "Instant"
    elif seconds < 60:
        return f"{int(seconds)} seconds"
    elif seconds < 3600:
        return f"{int(seconds/60)} minutes"
    elif seconds < 86400:
        return f"{int(seconds/3600)} hours"
    elif seconds < 31536000:
        return f"{int(seconds/86400)} days"
    elif seconds < 3153600000:
        return f"{int(seconds/31536000)} years"
    else:
        return "Centuries"
