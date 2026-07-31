#!/usr/bin/env python3
"""Build a deterministic, dependency-free HTML demo that also opens offline."""
import argparse
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent


def build():
    html = (ROOT / "index.html").read_text()
    css = (ROOT / "styles.css").read_text()
    model = re.sub(r"^export ", "", (ROOT / "model.mjs").read_text(), flags=re.MULTILINE)
    app = (ROOT / "app.js").read_text()
    import_line = "import { notes, starters, executeSample, loadSaved } from './model.mjs';\n"
    if not app.startswith(import_line):
        raise ValueError("review changed demo dependencies before bundling")
    script = (model + "\n" + app[len(import_line):]).replace("</script", "<\\/script")
    return html.replace('<link rel="stylesheet" href="styles.css">', '<style>' + css + '</style>').replace(
        '<script type="module" src="app.js"></script>', '<script type="module">\n' + script + '\n</script>')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = ROOT / "demo.html"
    expected = build()
    if args.check:
        if not output.exists() or output.read_text() != expected:
            raise SystemExit("demo.html is stale; run python3 console/build_demo.py")
        print("Standalone demo matches source")
    else:
        output.write_text(expected)
        print("Created " + str(output))
