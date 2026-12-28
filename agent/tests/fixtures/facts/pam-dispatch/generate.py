#!/usr/bin/env python3
"""Writes `cases`: random PAM stacks, and what libpam answers for each (CIS-AUTH, #564).

Run as root on a throwaway machine, or in a mount namespace with a copy of /etc:
    generate.py CASES SEED > cases
Every module is pam_debug.so, told what to return. `facts/pam_stack.rs` must end each stack the same way.
"""
import ctypes
import os
import random
import sys

CODES = ["success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err",
         "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired",
         "session_err", "cred_unavail", "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err",
         "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again", "ignore", "abort",
         "authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete"]
COMMON = ["success", "success", "success", "auth_err", "auth_err", "user_unknown", "ignore", "new_authtok_reqd", "maxtries"]
WORDS = ["required", "requisite", "sufficient", "optional"]

lib = ctypes.CDLL("libpam.so.0")
CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
DELAY = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)


class Conversation(ctypes.Structure):
    _fields_ = [("conv", CONV), ("data", ctypes.c_void_p)]


conversation = Conversation(CONV(lambda *_: 19), None)
no_delay = DELAY(lambda *_: None)


def answer(service):
    handle = ctypes.c_void_p()
    if lib.pam_start(service.encode(), b"root", ctypes.byref(conversation), ctypes.byref(handle)) != 0:
        return None
    lib.pam_set_item(handle, 10, no_delay)
    code = lib.pam_authenticate(handle, 0)
    lib.pam_end(handle, code)
    return code


def control(rng):
    if rng.random() < 0.4:
        return rng.choice(WORDS)
    entries = []
    for code in rng.sample(CODES, rng.randint(0, 2)) + rng.sample(COMMON, rng.randint(1, 3)):
        entries.append(code)
    if rng.random() < 0.8:
        entries.insert(rng.randint(0, len(entries)), "default")
    actions = ["ignore", "ok", "done", "bad", "die", "reset", "1", "1", "2", "3"]
    return "[" + " ".join(f"{entry}={rng.choice(actions)}" for entry in entries) + "]"


def lines(rng, files, depth):
    out = []
    for _ in range(rng.randint(1, 6 if depth == 0 else 3)):
        if depth < 3 and rng.random() < 0.2:
            name = f"f{len(files)}"
            files[name] = None
            files[name] = lines(rng, files, depth + 1)
            out.append(rng.choice([f"@include {name}", f"auth include {name}", f"auth substack {name}", f"auth substack {name}"]))
        else:
            code = rng.choice(COMMON) if rng.random() < 0.8 else rng.choice(CODES)
            out.append(f"auth {control(rng)} pam_debug.so auth={code}")
    return out


def main():
    rng = random.Random(int(sys.argv[2]))
    for _ in range(int(sys.argv[1])):
        files = {}
        files = {"main": lines(rng, files, 0), **files}
        for name, content in files.items():
            with open(f"/etc/pam.d/{'pam-dispatch' if name == 'main' else name}", "w") as f:
                f.write("\n".join(content) + "\n")
        code = answer("pam-dispatch")
        for name in files:
            os.remove(f"/etc/pam.d/{'pam-dispatch' if name == 'main' else name}")
        if code is None:
            raise SystemExit("libpam refused a stack")
        print("\n".join(f"== {name}\n" + "\n".join(content) for name, content in files.items()) + f"\n-> {code}\n")


main()
