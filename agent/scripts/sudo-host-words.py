#!/usr/bin/env python3
"""What cvtsudoers says of this host's sudoers files, in the words of the agent's `sudo.*` facts, for scripts/vm-test.sh (CIS-AUTH).

    sudo-host-words.py SUDOERS_GENERATOR

Prints "key value" lines; the rules themselves are not printed.
"""
import importlib.util
import json
import shutil
import subprocess
import sys

spec = importlib.util.spec_from_file_location("generate", sys.argv[1])
generate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generate)
# On Ubuntu classic sudo's tools can have a name of their own beside sudo-rs.
program = shutil.which("cvtsudoers") or shutil.which("cvtsudoers.ws") or sys.exit("no cvtsudoers")
made = subprocess.run([program, "-f", "json", "/etc/sudoers"], capture_output=True, text=True, check=True)
words = generate.words(json.loads(made.stdout or "{}")).split(" ")
for key, word in zip(("use_pty", "logfile", "timestamp_timeout", "nopasswd_rules", "no_authenticate_lines"), words):
    print(f"sudo.{key}", word)
