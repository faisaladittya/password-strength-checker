"""Password Strength Checker — educational, defender-focused.

Analyses a password locally: length, character variety, entropy estimate,
common-password / pattern detection, and concrete suggestions.
Nothing is stored or sent anywhere.

Usage:
    python3 password_checker.py            # interactive (hidden input)
    python3 password_checker.py "MyPass"   # check one password
"""
from __future__ import annotations

import getpass
import math
import re
import sys
from dataclasses import dataclass, field

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "qwerty", "abc123",
    "football", "monkey", "letmein", "dragon", "111111", "baseball",
    "iloveyou", "trustno1", "sunshine", "master", "welcome", "shadow",
    "ashley", "michael", "ninja", "mustang", "password1", "1234567890",
    "admin", "login", "princess", "solo", "starwars", "freedom",
    "whatever", "qazwsx", "charlie", "superman", "batman", "passw0rd",
    "bangladesh", "dhaka", "cricket", "allah", "islam", "love123",
}

SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789",
             "qwertyuiop", "asdfghjkl", "zxcvbnm"]

# Common look-alike substitutions attackers' word lists already try,
# e.g. P@ssw0rd -> password. Normalising them stops a disguised common
# password from looking strong just because it has symbols and digits.
LEET_SUBSTITUTIONS = str.maketrans({
    "@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "9": "g",
    "1": "i", "!": "i", "|": "l", "0": "o", "$": "s", "5": "s",
    "7": "t", "+": "t", "2": "z",
})


@dataclass
class Report:
    score: int                      # 0..100
    label: str                      # Very weak .. Excellent
    entropy_bits: float
    crack_time: str
    problems: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def _pool_size(pw: str) -> int:
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33
    return pool


def _common_password_match(pw: str) -> str | None:
    """Return the common password this is, or a disguised form of, if any."""
    low = pw.lower()
    if low in COMMON_PASSWORDS:
        return low
    letters_only = re.sub(r"[^a-z]", "", low)
    if letters_only in COMMON_PASSWORDS:
        return letters_only
    # Undo look-alike substitutions, then drop trailing digits/symbols
    # people add to make a common password pass a website's rules,
    # e.g. P@ssw0rd123! -> password.
    trimmed = re.sub(r"[\d\W_]+$", "", low)
    normalised = re.sub(r"[^a-z]", "", trimmed.translate(LEET_SUBSTITUTIONS))
    if normalised in COMMON_PASSWORDS:
        return normalised
    return None


def _has_sequence(pw: str) -> bool:
    low = pw.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - 2):
            chunk = seq[i:i + 3]
            if chunk in low or chunk[::-1] in low:
                return True
    return False


def _repeated_pattern(pw: str) -> str | None:
    """Return a chunk repeated back-to-back, e.g. 'abcabc' or '121212'.

    Repeating a chunk makes a password look long while adding almost no
    guessing work: once an attacker finds the chunk, the rest is free.
    A 2-character chunk must repeat 3+ times and longer chunks 2+ times,
    so ordinary words like 'banana' are not flagged.
    """
    low = pw.lower()
    for unit_len in range(2, len(low) // 2 + 1):
        for start in range(len(low) - unit_len * 2 + 1):
            unit = low[start:start + unit_len]
            if len(set(unit)) == 1:
                continue  # 'aaa' is already covered by the repeat check
            repeats = 1
            pos = start + unit_len
            while low[pos:pos + unit_len] == unit:
                repeats += 1
                pos += unit_len
            if (unit_len >= 3 and repeats >= 2) or repeats >= 3:
                return unit
    return None


def _looks_like_date(pw: str) -> bool:
    """True if the password contains a full calendar date.

    Birth dates are among the first things guessed about a person, in
    forms like 15032001, 20010315 or 15-03-2001. A bare year is handled
    separately; this catches the whole date.
    """
    def valid(day: int, month: int, year: int) -> bool:
        return 1 <= day <= 31 and 1 <= month <= 12 and 1900 <= year <= 2099

    for digits in re.findall(r"\d{8}", pw):
        a, b, c = int(digits[:2]), int(digits[2:4]), int(digits[4:])
        if valid(a, b, c) or valid(b, a, c):        # DDMMYYYY / MMDDYYYY
            return True
        if valid(int(digits[6:]), int(digits[4:6]), int(digits[:4])):
            return True                              # YYYYMMDD
    for d, m, y in re.findall(r"(\d{1,2})[-/.](\d{1,2})[-/.]((?:19|20)\d{2})", pw):
        if valid(int(d), int(m), int(y)) or valid(int(m), int(d), int(y)):
            return True
    for y, m, d in re.findall(r"((?:19|20)\d{2})[-/.](\d{1,2})[-/.](\d{1,2})", pw):
        if valid(int(d), int(m), int(y)):
            return True
    return False


def _crack_time(entropy: float) -> str:
    """Rough offline-attack estimate at 10^10 guesses/second."""
    seconds = (2 ** entropy) / 1e10
    if seconds < 1:
        return "instantly"
    units = [("years", 365.25 * 24 * 3600), ("days", 24 * 3600),
             ("hours", 3600), ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "years" and value > 1e6:
                return "millions of years"
            return f"about {value:,.0f} {name}"
    return "instantly"


def check_password(pw: str) -> Report:
    problems: list[str] = []
    suggestions: list[str] = []
    score = 0

    if not pw:
        return Report(0, "Very weak", 0.0, "instantly",
                      ["Password is empty."], ["Type a password to check."])

    # Length (max 40 points)
    score += min(len(pw), 20) * 2
    if len(pw) < 8:
        problems.append("Too short (under 8 characters).")
        suggestions.append("Use at least 12 characters — a short phrase works well.")
    elif len(pw) < 12:
        suggestions.append("12+ characters would be much stronger.")

    # Variety (max 30 points)
    classes = [bool(re.search(p, pw)) for p in
               (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")]
    score += sum(classes) * 7
    if not classes[1]:
        suggestions.append("Add an uppercase letter.")
    if not classes[2]:
        suggestions.append("Add a number.")
    if not classes[3]:
        suggestions.append("Add a symbol like !, # or ?.")

    # Entropy (max 30 points)
    pool = _pool_size(pw)
    entropy = len(pw) * math.log2(pool) if pool else 0.0
    score += min(entropy / 90, 1.0) * 30

    # Penalties
    common_match = _common_password_match(pw)
    if common_match:
        score = min(score, 10)
        if pw.lower() == common_match:
            problems.append("This is a very common password attackers try first.")
        else:
            problems.append(
                f"This is a disguised form of the common password "
                f"'{common_match}' — look-alike symbols and extra digits "
                f"do not fool attackers' word lists.")
        suggestions.append("Choose something unique that is not in any word list.")
    if _has_sequence(pw):
        score -= 10
        problems.append("Contains a keyboard/alphabet sequence (abc, 123, qwerty…).")
    if re.search(r"(.)\1{2,}", pw):
        score -= 8
        problems.append("Contains repeated characters (aaa, 111…).")
    if re.fullmatch(r"[a-z]+", pw) or re.fullmatch(r"\d+", pw):
        score -= 10
        problems.append("Only one type of character is used.")
    repeated = _repeated_pattern(pw)
    if repeated:
        score -= 12
        problems.append(
            f"Repeats the chunk '{repeated}' — a repeated chunk looks long "
            f"but adds almost no guessing work.")
        suggestions.append("Use different words instead of repeating one chunk.")
    if _looks_like_date(pw):
        score -= 12
        problems.append(
            "Contains a full date (like a birth date) — dates about a "
            "person are easy to guess or find.")
        suggestions.append("Remove the date and use unrelated words instead.")
    elif re.search(r"(19|20)\d{2}", pw):
        score -= 5
        problems.append("Contains a year — birth years are easy to guess.")

    score = max(0, min(100, round(score)))
    label = ("Very weak" if score < 25 else "Weak" if score < 45 else
             "Fair" if score < 65 else "Strong" if score < 85 else "Excellent")
    if not suggestions and score >= 85:
        suggestions.append("Great password. Use a different one for every account.")
    return Report(score, label, round(entropy, 1), _crack_time(entropy),
                  problems, suggestions)


def main(argv: list[str]) -> int:
    pw = argv[1] if len(argv) > 1 else getpass.getpass("Password to check: ")
    r = check_password(pw)
    print(f"\nStrength : {r.label}  ({r.score}/100)")
    print(f"Entropy  : {r.entropy_bits} bits")
    print(f"Crack time (offline, rough): {r.crack_time}")
    for p in r.problems:
        print(f"  ! {p}")
    for s in r.suggestions:
        print(f"  -> {s}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
