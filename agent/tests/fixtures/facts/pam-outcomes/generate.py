#!/usr/bin/env python3
"""Writes `cases`: random PAM stacks of the modules that `facts/pam.rs` judges, and whether they did their work when passwords were tried
with the real library (CIS-AUTH, #564).

Run as root on a throwaway machine, or in a mount namespace with a copy of /etc and a /run/faillock of its own:
    generate.py CASES SEED > cases
Half are auth stacks: `in` when a wrong password, or the right one after eight wrong ones, was accepted. Half are password stacks: `in` when a
password was stored again after another one. pam_faillock's numbers are its own, 3 failures, or 5 where a line says so.
"""
import importlib.util
import os
import random
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("words", os.path.join(here, "../../../../scripts/auth-host-words.py"))
words = importlib.util.module_from_spec(spec)
spec.loader.exec_module(words)

AUTH = ["pam_unix.so", "pam_unix.so", "pam_faillock.so preauth", "pam_faillock.so authfail", "pam_faillock.so authsucc",
        "pam_faillock.so preauth deny=5", "pam_faillock.so authfail deny=5", "pam_permit.so", "pam_deny.so"]
PASSWORD = ["pam_unix.so yescrypt", "pam_unix.so yescrypt use_authtok", "pam_pwhistory.so", "pam_pwhistory.so", "pam_permit.so", "pam_deny.so"]


def control(rng):
    if rng.random() < 0.5:
        return rng.choice(["required", "requisite", "sufficient", "optional"])
    entries = [f"success={rng.choice(['ok', '1', '2', 'done', 'ignore', 'bad'])}", f"default={rng.choice(['ignore', 'die', 'bad', '1'])}"]
    if rng.random() < 0.3:
        entries.append(f"auth_err={rng.choice(['ignore', 'die', '1'])}")
    return f"[{' '.join(entries)}]"


def stack(rng, kind, modules, needed):
    lines = [f"{control(rng)} {rng.choice(modules)}" for _ in range(rng.randint(2, 5))]
    for module, line, first in needed:
        if not any(module in other for other in lines):
            lines.insert(0 if first else len(lines), line)
    lines += rng.choice([["requisite pam_deny.so", "required pam_permit.so"], ["required pam_deny.so"], ["required pam_permit.so"], []])
    return "".join(f"{kind} {line}\n" for line in lines)


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def got_in(text):
    write("/etc/pam.d/vm-test-auth", text)
    words.run("faillock", "--user", words.USER, "--reset")
    tries = [words.WRONG] * 8 + [words.FIRST]
    return any([words.pam("pam_authenticate", "vm-test-auth", words.USER, [password]) == 0 for password in tries])


def reused(text, uid):
    write("/etc/pam.d/vm-test-password", text)
    write("/etc/security/opasswd", "")
    words.set_password(words.USER, words.FIRST)
    words.change(words.USER, uid, [words.FIRST] + [words.SECOND] * 6)
    return words.change(words.USER, uid, [words.SECOND] + [words.FIRST] * 6)


def main():
    rng = random.Random(int(sys.argv[2]))
    words.run("useradd", "--no-create-home", words.USER)
    uid = int(words.run("id", "-u", words.USER))
    for _ in range(int(sys.argv[1]) // 2):
        words.set_password(words.USER, words.FIRST)
        auth = stack(rng, "auth", AUTH, [("faillock", "requisite pam_faillock.so preauth", True), ("authfail", "[default=die] pam_faillock.so authfail", False)])
        print(f"{auth}-> {'in' if got_in(auth) else 'out'}\n")
        password = stack(rng, "password", PASSWORD, [("pwhistory", "requisite pam_pwhistory.so", True), ("unix", "required pam_unix.so yescrypt", False)])
        print(f"{password}-> {'in' if reused(password, uid) else 'out'}\n")


if __name__ == "__main__":
    main()
