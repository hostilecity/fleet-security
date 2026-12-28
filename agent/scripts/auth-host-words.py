#!/usr/bin/env python3
"""What this host's own PAM and sudo do, in the words of the agent's `pam.*` and `sudo.*` facts, for scripts/vm-test.sh (CIS-AUTH).

    auth-host-words.py SUDOERS_GENERATOR

Run as root in a VM that is thrown away: it makes accounts, tries passwords with libpam through common-auth and common-password, and
asks cvtsudoers what the sudoers files say. It prints "key value" lines, only for what it can observe:
- pam.faillock.deny: after how many wrong passwords the right one is refused; `none` when it never is.
- pam.unix.hash: how the hash of a changed password starts.
The password it uses is made up and never printed.
"""
import ctypes
import importlib.util
import json
import os
import subprocess
import sys

FIRST, SECOND, WRONG = b"Vm-test-first-1", b"Vm-test-second-2", b"wrong"
USER, OPEN = "vmt-user", "vmt-open"
HASHES = {"$y$": "yescrypt", "$6$": "sha512", "$5$": "sha256", "$1$": "md5"}
MOST = 12

lib = ctypes.CDLL("libpam.so.0")
libc = ctypes.CDLL("libc.so.6")
libc.calloc.restype = ctypes.c_void_p
libc.strdup.restype = ctypes.c_void_p
libc.strdup.argtypes = [ctypes.c_char_p]


class Message(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]


class Response(ctypes.Structure):
    _fields_ = [("text", ctypes.c_void_p), ("code", ctypes.c_int)]


CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)), ctypes.POINTER(ctypes.POINTER(Response)),
                        ctypes.c_void_p)
DELAY = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)


class Conversation(ctypes.Structure):
    _fields_ = [("conv", CONV), ("data", ctypes.c_void_p)]


no_delay = DELAY(lambda *_: None)


def pam(call, service, user, answers):
    """The code libpam gives when each question gets the next of `answers`."""
    answers = list(answers)

    def talk(count, messages, responses, _):
        made = ctypes.cast(libc.calloc(count, ctypes.sizeof(Response)), ctypes.POINTER(Response))
        for i in range(count):
            if messages[i].contents.style in (1, 2):
                made[i].text = libc.strdup(answers.pop(0) if answers else b"")
        responses[0] = made
        return 0

    conversation = Conversation(CONV(talk), None)
    handle = ctypes.c_void_p()
    if lib.pam_start(service.encode(), user.encode(), ctypes.byref(conversation), ctypes.byref(handle)) != 0:
        raise SystemExit("pam_start failed")
    lib.pam_set_item(handle, 10, no_delay)
    code = getattr(lib, call)(handle, 0)
    lib.pam_end(handle, code)
    return code


def run(*command, text=None):
    return subprocess.run(command, input=text, capture_output=True, text=True, check=True).stdout


def set_password(user, password):
    run("chpasswd", "--crypt-method", "SHA512", text=f"{user}:{password.decode()}\n")


def locked_after(user):
    """How many wrong passwords it takes until the right one is refused."""
    for wrong in range(1, MOST + 1):
        run("faillock", "--user", user, "--reset")
        for _ in range(wrong):
            assert pam("pam_authenticate", "vm-test-auth", user, [WRONG]) != 0
        if pam("pam_authenticate", "vm-test-auth", user, [FIRST]) != 0:
            run("faillock", "--user", user, "--reset")
            assert pam("pam_authenticate", "vm-test-auth", user, [FIRST]) == 0, "refused without a failure too"
            return str(wrong)
    run("faillock", "--user", user, "--reset")
    return "none"


def stored(user):
    return run("getent", "shadow", user).split(":")[1]


def change(user, caller, answers):
    """Changes a password as `caller` would with a set-user-ID program; whether it was stored."""
    before = stored(user)
    child = os.fork()
    if child == 0:
        os.setresuid(caller, 0, 0)
        pam("pam_chauthtok", "vm-test-password", user, answers)
        os._exit(0)
    os.waitpid(child, 0)
    return stored(user) != before


def reuse(user, caller):
    """Whether a password can be set again after another one, and how the new one was hashed."""
    opasswd = "/etc/security/opasswd"
    open(opasswd, "w").close()
    set_password(user, FIRST)
    current = [FIRST] if caller else []
    assert change(user, caller, current + [SECOND] * 6), "no password can be changed"
    hashed = next((name for start, name in HASHES.items() if stored(user).startswith(start)), "not_set")
    current = [SECOND] if caller else []
    return change(user, caller, current + [FIRST] * 6), hashed


def main():
    spec = importlib.util.spec_from_file_location("generate", sys.argv[1])
    generate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generate)
    for user in (USER, OPEN):
        if subprocess.run(["id", user], capture_output=True, check=False).returncode:
            run("useradd", "--no-create-home", user)
    for service, included in (("vm-test-auth", "common-auth"), ("vm-test-password", "common-password")):
        with open(f"/etc/pam.d/{service}", "w") as f:
            f.write(f"@include {included}\n")
    set_password(USER, FIRST)
    set_password("root", FIRST)
    run("passwd", "--delete", OPEN)
    print("pam.faillock.deny", locked_after(USER))
    print("root_locked_after", locked_after("root"))
    print("pam.unix.nullok", "set" if pam("pam_authenticate", "vm-test-auth", OPEN, [b""]) == 0 else "not_set")
    uid = int(run("id", "-u", USER))
    reused, hashed = reuse(USER, uid)
    print("pam.pwhistory.state", "reused" if reused else "enforced")
    print("reused_by_root", reuse(USER, 0)[0])
    print("pam.unix.hash", hashed)
    run("passwd", "--lock", "root")
    for name in ("cvtsudoers", "cvtsudoers.ws"):
        if any(os.access(os.path.join(path, name), os.X_OK) for path in ("/usr/bin", "/usr/sbin")):
            words = generate.words(json.loads(run(name, "-f", "json", "/etc/sudoers") or "{}")).split(" ")
            for key, word in zip(("use_pty", "logfile", "timestamp_timeout", "nopasswd_rules", "no_authenticate_lines"), words):
                print(f"sudo.{key}", word)
            break
    else:
        print("no cvtsudoers")


if __name__ == "__main__":
    main()
