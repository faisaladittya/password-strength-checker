# 🔐 Password Strength Checker

A small educational tool that shows **how strong a password really is** — and
how to make it stronger. Built to help people defend their own accounts.

Everything runs **locally**. No password is stored or sent anywhere.

## What it checks

- **Length** and **character variety** (lowercase, uppercase, digits, symbols)
- **Entropy estimate** in bits, with a rough offline crack-time
- **Common passwords** attackers try first (`password`, `123456`, `qwerty`…),
  including disguised forms like `P@ssw0rd123!` — look-alike symbols and
  extra digits do not fool attackers' word lists
- **Patterns**: sequences (`abc`, `123`, `qwerty`), repeats (`aaa`),
  repeated chunks (`TigerTiger`, `121212`), years, and full dates
  (`15032001`, `15-03-2001`) — a repeated chunk or a birth date looks
  long but adds almost no guessing work
- **Concrete suggestions** to fix each weakness

## Two ways to use it

### 1. Browser demo (no install)

Open `index.html` in any browser and start typing. Works on phone and computer.

### 2. Python CLI

```bash
python3 password_checker.py            # hidden input prompt
python3 password_checker.py "MyPass"   # check one password
```

Example output:

```
Strength : Excellent  (98/100)
Entropy  : 210.2 bits
Crack time (offline, rough): millions of years
  -> Great password. Use a different one for every account.
```

## Tests

```bash
python3 -m unittest test_password_checker -v
```

## What I learned

- Why **length beats complexity**: a long passphrase has more entropy than a
  short symbol-filled password.
- How entropy is estimated from the character pool size.
- Why common-password lists matter more than any single rule.

## Safety note

This is a **defensive learning tool**. It never stores, logs, or transmits the
passwords you type. Always use a unique password per account and turn on
two-step verification.
