#!/usr/bin/env python3
"""Writes `cases`: random sudoers files, and what sudo's own cvtsudoers makes of each (CIS-AUTH, #564).

    generate.py CASES SEED > cases
A case is the file, then a line "-> " with the words of `facts/sudo.rs`, then "=". A file that cvtsudoers or `visudo -c` refuses is
left out: sudo then goes on without some of its lines, and which ones they do not say.
"""
import json
import os
import random
import subprocess
import sys
import tempfile

# Each with what sudo refuses after it, which is picked less often.
SETTINGS = (["use_pty", "!use_pty", "use_pty", "! use_pty", "logfile=/var/log/sudo.log", 'logfile="/var/log/s u.log"',
             "!logfile", "logfile = /x", "logfile=/a#b", "timestamp_timeout=5", "timestamp_timeout=-1", "timestamp_timeout = 30",
             'timestamp_timeout="60"', "timestamp_timeout=2.5", "!timestamp_timeout", "!authenticate", "authenticate", "env_reset",
             "mail_badpass", 'secure_path="/a:/b"', 'env_keep += "A use_pty B"', "passwd_tries=2", "!env_reset",
             'badpass_message="x, !use_pty"', 'badpass_message="a \\" # b"'],
            ["logfile", "logfile=rel", "timestamp_timeout", "timestamp_timeout=5m", "timestamp_timeout+=5", "use_pty=1", "use_pty x", "",
             "logfile=/a\"b", 'badpass_message="use_pty'])
SCOPES = (["", "", "", "", ":bob", ":bob, al", ": bob", ":!bob", ':"a b"', "@h1", ">root", "!/bin/ls", "!!/bin/ls", ":%g", ":#1000"], [" :bob"])
TAGS = (["", "", "NOPASSWD:", "NOPASSWD: ", "NOPASSWD : ", "PASSWD:", "SETENV:NOPASSWD:", "NOPASSWD:SETENV: ", "NOEXEC: "], ["nopasswd:"])
COMMANDS = (["ALL", "/bin/ls", "/bin/cat /etc/x", "/bin/echo NOPASSWD\\: x", '/bin/sh -c "a # b"', "/bin/a*", '/bin/x "a', "sudoedit /etc/x",
             "/bin/grep ^a.*b$", "/bin/a \\# b"], ["bad"])
USERS = (["bob", "%admin", "#1000", "%#27", '"a b"', "ALL", "bob, al", "+net", "Defaultsx", "!bob"], ["a b"])
COMMENTS = ["", "", "", "", " # note", "#note", " # NOPASSWD: was here", " # \\"]


def pick(rng, lists):
    return rng.choice(lists[rng.random() < 0.04])


def spec(rng):
    parts = [f"{rng.choice(['', '(ALL) ', '(root:adm)'])}{pick(rng, TAGS)}{pick(rng, COMMANDS)}" for _ in range(rng.randint(1, 3))]
    return f"{pick(rng, USERS)} {rng.choice(['ALL', 'h1'])} = {', '.join(parts)}"


def line(rng):
    kind = rng.random()
    if kind < 0.5:
        out = f"Defaults{pick(rng, SCOPES)} " + rng.choice([", ", ","]).join(pick(rng, SETTINGS) for _ in range(rng.choice([1, 1, 1, 2, 3])))
    elif kind < 0.85:
        out = spec(rng)
    else:
        out = pick(rng, (["User_Alias NOPASSWD = bob", "Cmnd_Alias X = /bin/ls, /bin/cat", "# comment \\", "#Defaults use_pty", "", "  ",
                          "# 1000 ALL=NOPASSWD: ALL", "Host_Alias H = h1 : I = h2"], ["this is bad", "defaults use_pty"]))
    out += rng.choice(COMMENTS)
    if rng.random() < 0.15 and " " in out:
        at = rng.choice([i for i, c in enumerate(out) if c == " "])
        out = out[:at] + rng.choice([" \\\n", "\\\n ", " \\ \n", "\\\n"]) + out[at + 1:]
    elif rng.random() < 0.03 and len(out) > 4:
        at = rng.randint(1, len(out) - 1)
        out = out[:at] + "\\\n" + out[at:]
    return rng.choice(["", "", "", "  ", "\t"]) + out + rng.choice(["", "", "", " ", "\r"])


def words(tree):
    everybody, some, timeout, timeouts, off = {}, set(), None, [], 0
    for entry in tree.get("Defaults", []):
        for option in entry["Options"]:
            for name, value in option.items():
                if name in ("use_pty", "logfile"):
                    if "Binding" not in entry:
                        everybody[name] = value is not False
                    elif value is False:
                        some.add(name)
                elif name == "timestamp_timeout":
                    minutes = 0.0 if value is False else float(value)
                    if "Binding" in entry:
                        timeouts.append(minutes)
                    else:
                        timeout = minutes
                elif name == "authenticate" and value is False:
                    off += 1

    def switch(name):
        on = everybody.get(name)
        if on is False:
            return "off"
        return "exceptions" if name in some else "set" if on else "not_set"

    longest = max(float("inf") if m < 0 else m for m in timeouts + [15.0 if timeout is None else timeout])
    if longest == float("inf"):
        minutes = "never"
    elif timeout is None and longest <= 15:
        minutes = "default"
    else:
        minutes = f"{longest:g}"
    free = any({"authenticate": False} in command.get("Options", []) for user in tree.get("User_Specs", []) for command in user["Cmnd_Specs"])
    return f"{switch('use_pty')} {switch('logfile')} {minutes} {'some' if free else 'none'} {off}"


def main():
    rng = random.Random(int(sys.argv[2]))
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "sudoers")
        left = int(sys.argv[1])
        while left:
            text = "\n".join(line(rng) for _ in range(rng.randint(1, 4))) + "\n"
            with open(path, "w", newline="") as f:
                f.write(text)
            os.chmod(path, 0o440)
            made = subprocess.run(["cvtsudoers", "-f", "json", path], capture_output=True, text=True, check=False)
            checked = subprocess.run(["visudo", "-c", "-f", path], capture_output=True, text=True, check=False)
            if made.returncode == 0 and checked.returncode == 0:
                left -= 1
                print(f"{text}-> {words(json.loads(made.stdout or '{}'))}\n=")


if __name__ == "__main__":
    main()
