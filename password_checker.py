"""
Password Strength Checker (Security)
---------------------------------------
A beginner/intermediate security project that scores how strong a
password is and gives feedback on how to improve it.

It checks for:
- Length
- Mix of uppercase / lowercase letters
- Digits
- Special characters
- Common/weak passwords (from a small built-in blocklist)
- Repeated or sequential characters (e.g. "aaaa", "1234")

It also gives a rough estimate of how long a basic brute-force attack
would take to guess the password, based on password entropy. This is a
simplified educational estimate, not a precise security guarantee.

Requirements:
    No extra installs needed (uses only Python's standard library).

Run:
    python password_checker.py
"""

import getpass
import string

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "111111", "iloveyou", "admin", "welcome", "monkey", "password1",
    "12345678", "football", "dragon", "sunshine",
}


def has_sequential_chars(password: str, run_length: int = 3) -> bool:
    """Detect simple sequences like 'abc' or '123'."""
    lowered = password.lower()
    for i in range(len(lowered) - run_length + 1):
        chunk = lowered[i:i + run_length]
        if chunk.isalpha() or chunk.isdigit():
            codes = [ord(c) for c in chunk]
            if all(codes[j + 1] - codes[j] == 1 for j in range(len(codes) - 1)):
                return True
    return False


def has_repeated_chars(password: str, run_length: int = 3) -> bool:
    """Detect repeated characters like 'aaa' or '111'."""
    for i in range(len(password) - run_length + 1):
        if len(set(password[i:i + run_length])) == 1:
            return True
    return False


def estimate_crack_time_seconds(password: str) -> float:
    """
    Simplified entropy-based estimate of brute-force crack time.
    Assumes an attacker can try 1 billion guesses per second, a rough
    number for an offline attack using modern hardware.
    """
    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(c in string.punctuation for c in password):
        pool_size += len(string.punctuation)

    if pool_size == 0 or len(password) == 0:
        return 0.0

    combinations = pool_size ** len(password)
    guesses_per_second = 1_000_000_000
    return combinations / guesses_per_second


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for name, unit_seconds in units:
        value = seconds / unit_seconds
        if value >= 1:
            return f"~{value:,.1f} {name}"
    return "instantly"


def check_password_strength(password: str) -> dict:
    feedback = []
    score = 0

    length = len(password)
    if length >= 12:
        score += 2
    elif length >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters (12+ is better).")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter.")

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter.")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add at least one number.")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("Add at least one special character (e.g. !, @, #, %).")

    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("This is a very common password. Avoid it completely.")

    if has_sequential_chars(password):
        score -= 1
        feedback.append("Avoid sequential characters like 'abc' or '123'.")

    if has_repeated_chars(password):
        score -= 1
        feedback.append("Avoid repeating the same character multiple times in a row.")

    score = max(score, 0)

    if score <= 1:
        rating = "Very Weak"
    elif score <= 3:
        rating = "Weak"
    elif score <= 5:
        rating = "Medium"
    elif score <= 6:
        rating = "Strong"
    else:
        rating = "Very Strong"

    crack_seconds = estimate_crack_time_seconds(password)

    return {
        "rating": rating,
        "score": score,
        "feedback": feedback,
        "estimated_crack_time": format_duration(crack_seconds),
    }


def get_password_input(prompt: str) -> str:
    """Try to hide password input; fall back to plain input if needed."""
    try:
        return getpass.getpass(prompt)
    except Exception:
        return input(prompt)


def main():
    print("=" * 50)
    print("Password Strength Checker")
    print("Type 'quit' to exit.")
    print("=" * 50)

    while True:
        password = get_password_input("\nEnter a password to check (hidden): ")
        if password.lower() == "quit":
            break
        if not password:
            continue

        result = check_password_strength(password)
        print(f"\nStrength rating: {result['rating']} (score: {result['score']}/7)")
        print(f"Estimated time to brute-force: {result['estimated_crack_time']}")

        if result["feedback"]:
            print("Suggestions to improve:")
            for tip in result["feedback"]:
                print(f"  - {tip}")
        else:
            print("Great job! No major weaknesses detected.")


if __name__ == "__main__":
    main()
