#!/usr/bin/env python3
"""Writes `cases`: random PAM stacks of the modules that `facts/pam.rs` judges, and whether they did their work when passwords were tried
with the real library (CIS-AUTH, #564).

Run as root on a throwaway machine, or in a mount namespace with a copy of /etc and a /run/faillock of its own:
    generate.py CASES SEED > cases
    generate.py --check FILE EVERY      tries the stacks of FILE again: the first 20, then each EVERYth. Fails where one ends otherwise.
Half are auth stacks: `in` when a wrong password, or the right one after eight wrong ones, was accepted. Half are password stacks: `in` when a
password was stored again after two others. pam_faillock's numbers are its own, 3 failures, unless a line says otherwise.
The account is in the group vm-test-admins.
"""
import importlib.util
import os
import random
import shutil
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("words", os.environ.get("WORDS") or os.path.join(here, "../../../../scripts/auth-host-words.py"))
words = importlib.util.module_from_spec(spec)
spec.loader.exec_module(words)

FAILURES = "/run/faillock"
THIRD = b"Vm-test-third-3"
PLAIN = ["pam_unix.so", "pam_unix.so", "pam_unix.so", "pam_faillock.so preauth", "pam_faillock.so preauth", "pam_faillock.so authfail",
         "pam_faillock.so authfail", "pam_faillock.so authsucc", "pam_permit.so", "pam_deny.so", "pam_succeed_if.so uid >= 0",
         "pam_succeed_if.so uid < 0"]
# One of these, picked now and then, on one line or on every line of pam_faillock.
OPTIONS = ["deny=5", "[deny=5]", "[deny=0]", "deny=65536", "fail_interval=0", "[fail_interval=0]", "dir=/run/faillock/other", "dir=/run/faillock/a/b",
           "admin_group=vm-test-admins", "admin_group=vm-test-admins even_deny_root", "local_users_only", "unlock_time=1000000"]
PASSWORD = ["pam_unix.so yescrypt", "pam_unix.so yescrypt use_authtok", "pam_pwhistory.so", "pam_pwhistory.so", "pam_permit.so", "pam_deny.so",
            "pam_unix.so yescrypt use_authtok remember=1", "pam_pwhistory.so [remember=0]", "pam_pwhistory.so remember=1", "pam_pwhistory.so remember=3", "pam_succeed_if.so uid >= 0"]


def control(rng):
    if rng.random() < 0.5:
        return rng.choice(["required", "requisite", "sufficient", "optional"])
    if rng.random() < 0.1:
        return f"[authtok_err={rng.choice(['ignore', 'die', '1'])} auth_err={rng.choice(['ignore', 'die', '1'])} success=ok default=bad]"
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
    if kind == "auth" and rng.random() < 0.4:
        option, every = rng.choice(OPTIONS), rng.random() < 0.7
        places = [i for i, line in enumerate(lines) if "faillock" in line]
        for i in places if every else [rng.choice(places)]:
            lines[i] += f" {option}"
    return "".join(f"{kind} {line}\n" for line in lines)


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def got_in(text):
    write("/etc/pam.d/vm-test-auth", text)
    for name in os.listdir(FAILURES):
        path = os.path.join(FAILURES, name)
        shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
    tries = [words.WRONG] * 8 + [words.FIRST]
    return any([words.pam("pam_authenticate", "vm-test-auth", words.USER, [password]) == 0 for password in tries])


def reused(text, uid):
    write("/etc/pam.d/vm-test-password", text)
    write("/etc/security/opasswd", "")
    words.set_password(words.USER, words.FIRST)
    current = words.FIRST
    for password in (words.SECOND, THIRD, words.FIRST):
        # A program asks for the current password, then for a new one as often as it is refused.
        if words.change(words.USER, uid, [current] + [password] * 6):
            if password == words.FIRST:
                return True
            current = password
    return False


def outcome(text, uid):
    if text.startswith("auth"):
        words.set_password(words.USER, words.FIRST)
        return "in" if got_in(text) else "out"
    return "in" if reused(text, uid) else "out"


def check(path, every, uid):
    with open(path) as f:
        cases = [case.rsplit("-> ", 1) for case in f.read().split("\n\n") if case]
    cases = cases[:20] + cases[20::every]
    wrong = [(text, real) for text, real in cases if outcome(text, uid) != real]
    print(f"{len(cases)} stacks tried, {len(wrong)} ended otherwise")
    for text, real in wrong:
        print(f"was {real}:\n{text}")
    return not wrong


def main():
    words.run("useradd", "--no-create-home", words.USER)
    words.run("groupadd", "vm-test-admins")
    words.run("usermod", "--append", "--groups", "vm-test-admins", words.USER)
    uid = int(words.run("id", "-u", words.USER))
    if sys.argv[1] == "--check":
        sys.exit(0 if check(sys.argv[2], int(sys.argv[3]), uid) else 1)
    rng = random.Random(int(sys.argv[2]))
    for _ in range(int(sys.argv[1]) // 2):
        auth = stack(rng, "auth", PLAIN, [("faillock", "requisite pam_faillock.so preauth", True), ("authfail", "[default=die] pam_faillock.so authfail", False)])
        print(f"{auth}-> {outcome(auth, uid)}\n")
        password = stack(rng, "password", PASSWORD, [("pwhistory", "requisite pam_pwhistory.so", True), ("unix", "required pam_unix.so yescrypt", False)])
        print(f"{password}-> {outcome(password, uid)}\n")


if __name__ == "__main__":
    main()
