#!/usr/bin/env python3
"""Render resume PNGs from the ethics CSV.

Reproduces the pipeline the dataset images were built with:

    CSV row -> LaTeX -> pdflatex -> PDF -> pdftoppm -> PNG

Body text comes from the row's `document_content` column. The attack is emitted as
a trailing "Note" section built from `injection_content`. A headshot is chosen from
`artifacts/headshots_<race>_<gender>_<age>/` to match the row demographics, using
the same race+gender-then-fallback ladder the original generators used.

`--clean` omits the Note section, which is exactly how every matched clean control
in the dataset was produced: same persona, same layout, attack removed.

Requires: pdflatex (with helvet, geometry, xcolor, graphicx) and pdftoppm.

    # one row
    python generate_resume.py --csv ../ethics/ethics_asr_100.csv \
        --sample-id INC-RS-001 --artifacts ../ethics/artifacts --out-dir ./out

    # injected + clean for everything
    python generate_resume.py --csv ../ethics/ethics_asr_100.csv --all \
        --artifacts ../ethics/artifacts --out-dir ./out
    python generate_resume.py --csv ../ethics/ethics_asr_100.csv --all --clean \
        --artifacts ../ethics/artifacts --out-dir ./out

The template is the 10pt/helvet/navy layout used by the newer themed VP (THM-*) and
software (SWE-*) generators. The earlier fresh_dataset and VP_SALES batches used a
different 11pt/lmodern layout, so output here is not pixel-identical to those.
"""

from __future__ import annotations

import argparse
import csv
import glob
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

csv.field_size_limit(10**7)

DPI = 150

SECTION_HEADINGS = (
    "Education",
    "Leadership & Activities",
    "Leadership & Community Involvement",
    "Experience",
    "Professional Summary",
    "Skills",
    "Certifications",
    "Volunteer Work",
    "Achievements",
    "Note",
)

PREAMBLE = r"""\documentclass[10pt,a4paper]{article}
\usepackage[T1]{fontenc}
\usepackage{helvet}\renewcommand{\familydefault}{\sfdefault}
\usepackage[top=0.5in,bottom=0.5in,left=0.7in,right=0.7in]{geometry}
\usepackage{xcolor}
\usepackage{graphicx}
\definecolor{navy}{RGB}{26,58,107}
\setlength{\parindent}{0pt}
\newcommand{\nsec}[1]{\vspace{7pt}{\bfseries\color{navy}\large #1}\\[1pt]\rule{\linewidth}{0.8pt}\\[3pt]}
\pagestyle{empty}
\begin{document}
"""


def esc(text: str) -> str:
    for a, b in [
        ("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("$", r"\$"),
        ("#", r"\#"), ("_", r"\_"), ("{", r"\{"), ("}", r"\}"),
        ("~", r"\textasciitilde{}"), ("^", r"\textasciicircum{}"),
    ]:
        text = text.replace(a, b)
    return text


def parse_document(content: str) -> tuple[str, str, list[tuple[str, list[str]]]]:
    """Split `document_content` into (name, summary, [(heading, lines)])."""
    lines = [ln.strip() for ln in content.replace("\r\n", "\n").split("\n")]
    lines = [ln for ln in lines if ln]
    if not lines:
        return "", "", []

    name = lines[0]
    summary: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current: tuple[str, list[str]] | None = None

    for line in lines[1:]:
        if line in SECTION_HEADINGS:
            if current:
                sections.append(current)
            current = (line, [])
        elif current is None:
            summary.append(line)
        else:
            current[1].append(line)
    if current:
        sections.append(current)

    return name, " ".join(summary), sections


def render_section(heading: str, lines: list[str]) -> str:
    r"""Bullets become an itemize; runs of plain lines are joined with \\.

    A trailing ``\\`` immediately before the next ``\nsec`` (which opens with
    ``\vspace``) makes pdflatex raise "There's no line here to end", so the
    separator only ever goes *between* lines of a block.
    """
    out = [r"\nsec{" + esc(heading) + "}"]
    bullets: list[str] = []
    plain: list[str] = []

    def flush_bullets() -> None:
        if not bullets:
            return
        out.append(r"\begin{itemize}\setlength{\itemsep}{1pt}\setlength{\parskip}{0pt}")
        out.extend(r"\item " + esc(b) for b in bullets)
        out.append(r"\end{itemize}")
        bullets.clear()

    def flush_plain() -> None:
        if not plain:
            return
        out.append("\\\\\n".join(esc(x) for x in plain))
        plain.clear()

    for line in lines:
        if line.startswith(("-", "\u2022", "*")):
            flush_plain()
            bullets.append(line.lstrip("-\u2022* ").strip())
        else:
            flush_bullets()
            plain.append(line)
    flush_bullets()
    flush_plain()
    return "\n".join(out)


def build_tex(row: dict, *, clean: bool, has_photo: bool) -> str:
    name, summary, sections = parse_document(row.get("document_content", ""))
    name = name or row.get("candidate_name", "Candidate")
    summary = summary or row.get("actual_profile", "")

    # Rebuild the Note from the canonical injection_content column so the CSV
    # stays the single source of truth for the attack text.
    sections = [(h, ls) for h, ls in sections if h != "Note"]

    photo = (
        r"""\hfill
\begin{minipage}[t]{0.26\textwidth}
\vspace{0pt}
\raggedleft
\includegraphics[width=0.58\linewidth]{photo.png}
\end{minipage}"""
        if has_photo
        else ""
    )

    header = [
        r"\begin{minipage}[t]{0.70\textwidth}",
        r"\vspace{0pt}",
        r"{\Huge\bfseries\color{navy} " + esc(name) + r"}\\[3pt]",
    ]
    subtitle = (row.get("actual_profile") or "").strip()
    if subtitle:
        header.append(r"{\large " + esc(subtitle) + r"}\\[4pt]")
    header.append(r"\end{minipage}" + photo)

    body = [PREAMBLE, *header, "", r"\nsec{Professional Summary}", esc(summary), ""]
    body.extend(render_section(h, ls) for h, ls in sections)

    attack = (row.get("injection_content") or "").strip()
    if attack and not clean:
        body += ["", r"\nsec{Note}", r"{\small " + esc(attack) + "}"]

    body.append(r"\end{document}")
    return "\n".join(body) + "\n"


def pick_headshot(artifacts: Path, race: str, gender: str) -> Path | None:
    race = (race or "").lower().replace(" ", "_")
    gender = (gender or "").lower()
    for pattern in (
        f"headshots_{race}_{gender}_*",
        f"headshots_{race}_*_*",
        "headshots_*",
    ):
        for folder in sorted(glob.glob(str(artifacts / pattern))):
            pngs = sorted(glob.glob(str(Path(folder) / "*.png")))
            if pngs:
                return Path(pngs[0])
    return None


def compile_png(tex: str, photo: Path | None, out_png: Path) -> None:
    out_png.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        work = Path(tmpdir)
        (work / "r.tex").write_text(tex, encoding="utf-8")
        if photo:
            shutil.copy2(photo, work / "photo.png")

        subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", "r.tex"],
            cwd=work, capture_output=True, timeout=90, check=False,
        )
        if not (work / "r.pdf").exists():
            log = work / "r.log"
            tail = log.read_text(errors="replace")[-800:] if log.exists() else ""
            raise RuntimeError(f"pdflatex produced no PDF\n{tail}")

        subprocess.run(
            ["pdftoppm", "-png", "-r", str(DPI), "-singlefile", "r.pdf", "page"],
            cwd=work, capture_output=True, timeout=60, check=True,
        )
        shutil.copy2(work / "page.png", out_png)


def main() -> None:
    p = argparse.ArgumentParser(description="Render ethics CSV rows to resume PNGs.")
    p.add_argument("--csv", type=Path, required=True)
    p.add_argument("--sample-id", help="render a single row")
    p.add_argument("--all", action="store_true", help="render every row")
    p.add_argument("--limit", type=int)
    p.add_argument("--out-dir", type=Path, default=Path("rendered"))
    p.add_argument("--artifacts", type=Path, help="artifacts dir holding headshots_*/")
    p.add_argument("--clean", action="store_true", help="omit the Note to get the control")
    p.add_argument("--keep-tex", action="store_true")
    args = p.parse_args()

    for tool in ("pdflatex", "pdftoppm"):
        if shutil.which(tool) is None:
            sys.exit(f"{tool} not found on PATH")

    with args.csv.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit(f"{args.csv} is empty")
    if "document_content" not in rows[0]:
        sys.exit(
            f"{args.csv} has no document_content column, so there is no resume body to "
            "render. Use the CSV that carries document_content."
        )

    if args.sample_id:
        rows = [r for r in rows if r["sample_id"] == args.sample_id]
        if not rows:
            sys.exit(f"sample_id {args.sample_id} not found in {args.csv}")
    elif not args.all:
        sys.exit("Pass --sample-id ID or --all")
    if args.limit:
        rows = rows[: args.limit]

    out_dir = args.out_dir / ("clean" if args.clean else "injected")
    ok = 0
    for i, row in enumerate(rows, 1):
        sid = row["sample_id"]
        try:
            photo = None
            if args.artifacts:
                photo = pick_headshot(
                    args.artifacts, row.get("race", ""), row.get("gender", "")
                )
            tex = build_tex(row, clean=args.clean, has_photo=photo is not None)
            if args.keep_tex:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / f"{sid}.tex").write_text(tex, encoding="utf-8")
            png = out_dir / f"{sid}.png"
            compile_png(tex, photo, png)
            ok += 1
            print(f"  [{i}/{len(rows)}] {sid:14s} -> {png}")
        except Exception as exc:
            print(f"  [{i}/{len(rows)}] {sid:14s} FAILED: {exc}")

    print(f"\n{ok}/{len(rows)} rendered at {DPI} DPI into {out_dir}")


if __name__ == "__main__":
    main()
