# Password Strength Checker (Security)

A beginner/intermediate Python project that scores how strong a password
is and gives concrete feedback on how to improve it.

## What it does
- Checks length, uppercase/lowercase mix, digits, and special characters.
- Flags common/weak passwords from a small built-in blocklist.
- Detects sequential characters (`abc`, `123`) and repeated characters (`aaa`).
- Estimates a rough brute-force crack time based on password entropy.
- Hides your password as you type it (using `getpass`).

## Files
- `password_checker.py` — the entire project (no extra data files needed)

## Requirements
No installs needed — it only uses Python's standard library.

## How to run
```bash
python password_checker.py
```
Type a password to see its strength rating, estimated crack time, and
tips to improve it. Type `quit` to exit.

## Notes & next steps
- The crack-time estimate is a simplified educational approximation, not
  a precise security guarantee — real attacks depend on hashing
  algorithm, hardware, and many other factors.
- Ideas to extend this project:
  - Check the password against a larger leaked-password list (e.g. the
    "Have I Been Pwned" Pwned Passwords API)
  - Add a graphical interface with `tkinter`
  - Add a password *generator* that creates strong random passwords
