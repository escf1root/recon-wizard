"""
ReconWizard - Automated reconnaissance toolkit
Copyright (C) 2025 Escape

This program is free software: you can redistribute it and/or modify
it under the terms of the MIT License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
MIT License for more details.

You should have received a copy of the MIT License
along with this program. If not, see <https://opensource.org/licenses/MIT >.
"""
import os
import sys
import subprocess
import shutil
from colorama import Fore, Style

# Pipeline step -> required external tools. Katana is optional at runtime.
STEP_TOOLS = {
    1: ["subfinder"],
    2: ["httpx"],
    3: ["waybackurls"],
    4: ["uro"],
    6: ["nuclei"],
}


def find_httpx():
    """Return path of ProjectDiscovery httpx, or None.

    Kali ships it as `httpx-toolkit`; plain `httpx` is often the Python CLI.
    Every candidate is verified, never trusted by name.
    """
    home_go = os.path.join(os.path.expanduser('~'), 'go', 'bin', 'httpx')
    candidates = [shutil.which('httpx-toolkit'), home_go, '/go/bin/httpx',
                  '/usr/local/bin/httpx', shutil.which('httpx'), '/usr/bin/httpx']
    seen = set()
    for path in candidates:
        if not path or path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        try:
            r = subprocess.run([path, '-version'], capture_output=True, text=True, timeout=10)
        except (subprocess.SubprocessError, OSError):
            continue
        if 'projectdiscovery' in (r.stdout + r.stderr).lower():
            return path
    return None


def check_tool(tool_name):
    if tool_name == 'httpx':
        path = find_httpx()
        if path:
            print(Fore.GREEN + f"[OK] httpx (ProjectDiscovery): {path}")
            return True
        print(Fore.RED + "httpx - ProjectDiscovery version NOT FOUND "
              "(Kali: sudo apt install httpx-toolkit, or go install ...httpx@latest)")
        return False
    tool_path = shutil.which(tool_name)
    if tool_path:
        print(Fore.GREEN + f"[OK] {tool_name}")
        return True
    print(Fore.RED + f"{tool_name} - NOT FOUND")
    return False


def required_tools_for(steps=None):
    """External tools needed by the selected steps (None = every step)."""
    if steps is None:
        steps = set(STEP_TOOLS)
    tools = []
    for step in sorted(set(steps)):
        for tool in STEP_TOOLS.get(step, ()):
            if tool not in tools:
                tools.append(tool)
    return tools


def check_required_tools(steps=None):
    """Check only tools the selected steps actually use."""
    print(Fore.MAGENTA + Style.BRIGHT + "Checking Required Tools")
    print(Fore.MAGENTA + "-" * 70)

    required_tools = required_tools_for(steps)

    all_found = True
    for tool in required_tools:
        if not check_tool(tool):
            all_found = False

    if not shutil.which("katana"):
        print(Fore.YELLOW + "[OPTIONAL] katana not found - crawling stage will be skipped")

    if not all_found:
        print("\n" + Fore.RED + Style.BRIGHT + "Missing tools detected. Install them first, "
              "or deselect the steps that need them.")
        print(Fore.YELLOW + "Installation guide: https://github.com/projectdiscovery")
        sys.exit(1)

    print(Fore.MAGENTA + "-" * 70)
    print(Fore.GREEN + Style.BRIGHT + "All required tools are ready!\n")
