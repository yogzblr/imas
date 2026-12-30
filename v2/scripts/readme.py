#!/usr/bin/env python3
"""Print the commands of v2/README.md as one script, so CI runs what it says.

    scripts/readme.py bash | bash
    scripts/readme.py powershell > readme.ps1; pwsh -File readme.ps1

A fence tagged "```bash if=NAME" is left out unless the environment variable
NAME is set; "```bash manual" is always left out.
"""

import os
import pathlib
import re
import sys

PREAMBLE = {
    "bash": "set -euxo pipefail\n",
    "powershell": "$ErrorActionPreference = 'Stop'\n"
    "$PSNativeCommandUseErrorActionPreference = $true\n"
    "Set-PSDebug -Trace 1\n",
}


def blocks(text, lang):
    for info, body in re.findall(r"^```(\S+[^\n]*)\n(.*?)^```$", text, re.M | re.S):
        name, *tags = info.split()
        if name != lang or "manual" in tags:
            continue
        needs = [t[3:] for t in tags if t.startswith("if=")]
        if all(os.environ.get(n) for n in needs):
            yield body


def main():
    lang = sys.argv[1]
    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    sys.stdout.write(PREAMBLE[lang] + "\n".join(blocks(readme.read_text("utf-8"), lang)))


if __name__ == "__main__":
    main()
