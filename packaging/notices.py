#!/usr/bin/env python3
# Passwordkept - password manager
# Original project by Thomas Stocco
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Writes THIRD-PARTY-NOTICES.md from the packages the app and the server ship (after a restore/build): for each one its
# version, licence and copyright from its nuspec, the licence file it carries, then the full licence texts.
# Run again when a package changes: python3 packaging/notices.py
import glob, html, json, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NUGET = os.path.expanduser("~/.nuget/packages")
SKIP = ("Microsoft.NET.ILLink.Tasks", "Avalonia.BuildServices", ".WebAssembly")  # build-time only, not shipped

def packages(project):
    assets = json.load(open(os.path.join(ROOT, project, "obj", "project.assets.json")))
    return sorted(k for k, v in assets["libraries"].items() if v["type"] == "package" and not any(s in k for s in SKIP))

def nuspec(name, ver):
    folder = os.path.join(NUGET, name.lower(), ver)
    text = open(glob.glob(folder + "/*.nuspec")[0], encoding="utf-8", errors="ignore").read()
    get = lambda tag: (re.search(f"<{tag}[^>]*>([^<]+)</{tag}>", text) or [None, ""])[1].strip()
    files = [f for f in sorted(os.listdir(folder)) if re.match(r"(?i)(license|licence|thirdpartynotices)", f)]
    return get("license") or get("licenseUrl"), get("copyright") or get("authors"), get("projectUrl"), folder, files

out = ["# Third-party notices", "",
       "Passwordkept is licensed under the GNU GPL v3 or later (see `LICENSE` and `LICENSE-ADDITIONAL-TERMS.md`).",
       "It ships the components below, each under its own licence; the full texts follow the list.", ""]
seen, carried = set(), []
for title, project in (("Desktop app", "src/Vault.App"), ("Server", "src/Vault.Server")):
    out += [f"## {title}", ""]
    for key in packages(project):
        name, ver = key.split("/")
        lic, copy, url, folder, files = nuspec(name, ver)
        if "deprecateLicenseUrl" in lic or lic == "LICENSE": lic = "BSD-3-Clause, see its licence file below"
        url = re.sub(r"[?].*$", "", html.unescape(url))
        copy = html.unescape(copy).rstrip(".")
        out.append(f"- **{name}** {ver}: {lic}. {copy}." + (f" {url}" if url else ""))
        for f in files:
            if (name.split(".NativeAssets")[0], f) in seen: continue
            seen.add((name.split(".NativeAssets")[0], f))
            carried.append((f"{name} {ver}: {f}", open(os.path.join(folder, f), encoding="utf-8", errors="ignore").read().strip()))
    out.append("")

out += ["## Inside the packages and the program", "",
        "- **Inter** font, embedded by Avalonia.Fonts.Inter: SIL Open Font License 1.1, copyright The Inter Project Authors, https://github.com/rsms/inter.",
        "- **.NET runtime**, included in the self-contained programs: MIT, copyright .NET Foundation and Contributors; its own third-party notices are below.",
        "- **Public Suffix List** (src/Vault.Core/Browser/public_suffix_list.dat), Mozilla Public License 2.0, https://publicsuffix.org/list/public_suffix_list.dat.",
        "- **Word lists of the password generator** (from Passwordlisted, https://github.com/stoccothomas/passwordlisted):",
        "  EFF large wordlist by Joseph Bonneau for the EFF, CC BY 3.0 US (https://creativecommons.org/licenses/by/3.0/us/);",
        "  Italian list from the diceware project by victordargallo, CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), selected with Morph-it! by Marco Baroni and Eros Zanchetta;",
        "  Serbian list from srLex 1.3 by Nikola Ljubešić (CLARIN.SI, http://hdl.handle.net/11356/1233), CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/).",
        "  Details and changes: https://github.com/stoccothomas/passwordlisted/blob/main/src/Passwordlisted.App/Words/README.md",
        "- **Leaked password data**, downloaded by the user, not shipped: Pwned Passwords by Have I Been Pwned, https://haveibeenpwned.com/Passwords.",
        "",
        "## MIT License (the packages marked MIT, with their copyright line above)", "",
        "```", "Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated",
        "documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the",
        "rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit",
        "persons to whom the Software is furnished to do so, subject to the following conditions:", "",
        "The above copyright notice and this permission notice shall be included in all copies or substantial portions of the",
        "Software.", "",
        "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE",
        "WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR",
        "COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR",
        "OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.", "```", ""]
for heading, text in carried:
    out += [f"## {heading}", "", "```", text, "```", ""]
for f, heading in (("Apache-2.0.txt", "Apache License 2.0 (ZXing.Net, SQLitePCLRaw)"), ("PostgreSQL-Npgsql.txt", "PostgreSQL License (Npgsql)"),
                   ("OFL-1.1-Inter.txt", "SIL Open Font License 1.1 (Inter)"), ("MPL-2.0.txt", "Mozilla Public License 2.0 (Public Suffix List)"),
                   ("DotNet-THIRD-PARTY-NOTICES.txt", ".NET runtime third-party notices")):
    out += [f"## {heading}", "", "```", open(os.path.join(ROOT, "packaging", "licenses", f), encoding="utf-8").read().strip(), "```", ""]
open(os.path.join(ROOT, "THIRD-PARTY-NOTICES.md"), "w", encoding="utf-8").write("\n".join(out))
print("THIRD-PARTY-NOTICES.md:", len(out), "lines")
