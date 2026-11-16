"""
make_report.py  --  [Member C: Documentation]

Builds the final Word report from the markdown files in docs/.

    python make_report.py

EDIT THE `MEMBERS` LIST BELOW with the real names before submitting. The
output file name is built from the three roll numbers, as the brief requires:
    "<roll1> <roll2> <roll3> IS Project.docx"
"""
from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
DOCS = ROOT / "docs"

# ---------------------------------------------------------------- EDIT HERE
# (name, roll number, part owned)
MEMBERS = [
    ("Abdullah", "23F-0555", "Member A: Cryptography and Storage"),
    ("Member 2", "23F-0644", "Member B: Authentication and Access Control"),
    ("Member 3", "23F-0769", "Member C: Audit, UI, Integration and Documentation"),
]
COURSE = "CS3002 Information Security"
TITLE = "Secure Document Management System"
SUBTITLE = "Semester Project Report"
SUBMITTED = "November 2026"
# ---------------------------------------------------------------------------

OUTPUT = ROOT / (" ".join(roll for _, roll, _ in MEMBERS) + " IS Project.docx")

INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*\s][^*]*\*)")
LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")


def add_inline(paragraph, text: str, size: Pt | None = None) -> None:
    """Write text with **bold**, *italic* and `code` markdown converted."""
    text = LINK.sub(lambda m: f"{m.group(1)} ({m.group(2)})", text)
    for piece in INLINE.split(text):
        if not piece:
            continue
        if piece.startswith("**"):
            run = paragraph.add_run(piece[2:-2])
            run.bold = True
        elif piece.startswith("`"):
            run = paragraph.add_run(piece[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
        elif piece.startswith("*"):
            run = paragraph.add_run(piece[1:-1])
            run.italic = True
        else:
            run = paragraph.add_run(piece)
        if size is not None and not piece.startswith("`"):
            run.font.size = size


def shade(cell, colour: str) -> None:
    properties = cell._element.get_or_add_tcPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), colour)
    properties.append(shading)


def add_table(document, rows: list[list[str]]) -> None:
    columns = max(len(row) for row in rows)
    table = document.add_table(rows=len(rows), cols=columns)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for r, row in enumerate(rows):
        for c in range(columns):
            cell = table.cell(r, c)
            paragraph = cell.paragraphs[0]
            add_inline(paragraph, row[c] if c < len(row) else "", size=Pt(9))
            if r == 0:
                shade(cell, "D9E2F3")
                for run in paragraph.runs:
                    run.bold = True
    document.add_paragraph()


def add_code(document, lines: list[str]) -> None:
    for line in lines:
        paragraph = document.add_paragraph()
        paragraph.paragraph_format.space_after = Pt(0)
        paragraph.paragraph_format.left_indent = Inches(0.25)
        run = paragraph.add_run(line.replace("\t", "    ") or " ")
        run.font.name = "Consolas"
        run.font.size = Pt(8.5)
    document.add_paragraph()


def parse_table_row(line: str) -> list[str]:
    # Split on | that is not inside `code` (e.g. `nonce | ciphertext | tag`).
    cells, current, in_code = [], "", False
    for char in line.strip().strip("|"):
        if char == "`":
            in_code = not in_code
        if char == "|" and not in_code:
            cells.append(current.strip())
            current = ""
        else:
            current += char
    cells.append(current.strip())
    return cells


def add_markdown(document, text: str) -> None:
    """Small markdown-to-Word converter: headings, paragraphs, lists,
    tables, code blocks and images. Enough for the files in docs/."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
        elif stripped.startswith("```"):
            language = stripped[3:].strip()
            block = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            if language != "mermaid":          # the picture replaces the Mermaid source
                add_code(document, block)
        elif stripped.startswith("!["):
            match = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
            image = DOCS / match.group(2)
            if image.exists():
                document.add_picture(str(image), width=Inches(6.3))
                document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
                caption = document.add_paragraph(f"Figure: {match.group(1)}")
                caption.alignment = WD_ALIGN_PARAGRAPH.CENTER
                caption.runs[0].italic = True
            i += 1
        elif stripped.startswith("#"):
            level = len(stripped) - len(stripped.lstrip("#"))
            document.add_heading(stripped[level:].strip(), level=min(level, 3))
            i += 1
        elif stripped.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                if not re.fullmatch(r"\|[\s:|-]+\|?", lines[i].strip()):
                    rows.append(parse_table_row(lines[i]))
                i += 1
            add_table(document, rows)
        elif re.match(r"[-*] ", stripped) or re.match(r"\d+\. ", stripped):
            ordered = stripped[0].isdigit()
            content = re.sub(r"^([-*]|\d+\.) ", "", stripped)
            i += 1
            # continuation lines of the same list item are indented
            while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() \
                    and not re.match(r"\s*([-*]|\d+\.) ", lines[i]):
                content += " " + lines[i].strip()
                i += 1
            paragraph = document.add_paragraph(style="List Number" if ordered else "List Bullet")
            add_inline(paragraph, content)
        elif stripped.startswith("[Screenshot"):
            paragraph = document.add_paragraph()
            run = paragraph.add_run(stripped)
            run.italic = True
            run.font.color.rgb = RGBColor(0xC0, 0x39, 0x2B)
            i += 1
        else:
            content = stripped
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(
                    r"\s*(#|\||```|!\[|[-*] |\d+\. |\[Screenshot)", lines[i]):
                content += " " + lines[i].strip()
                i += 1
            add_inline(document.add_paragraph(), content)


def add_toc(document) -> None:
    """A real Word table of contents field. Word fills it in when the file
    is opened (accept the prompt) or with right-click > Update Field."""
    paragraph = document.add_paragraph()
    run = paragraph.add_run()
    for kind, text in (("begin", None), (None, 'TOC \\o "1-2" \\h \\z \\u'), ("separate", None)):
        if kind:
            element = OxmlElement("w:fldChar")
            element.set(qn("w:fldCharType"), kind)
        else:
            element = OxmlElement("w:instrText")
            element.set(qn("xml:space"), "preserve")
            element.text = text
        run._element.append(element)
    placeholder = paragraph.add_run("Right-click here and choose Update Field to build the table of contents.")
    placeholder.italic = True
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    paragraph.add_run()._element.append(end)

    update = OxmlElement("w:updateFields")       # ask Word to refresh fields on open
    update.set(qn("w:val"), "true")
    document.settings.element.append(update)


def page_break(document) -> None:
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def title_page(document) -> None:
    for _ in range(4):
        document.add_paragraph()
    for text, size, bold in ((TITLE, 28, True), (SUBTITLE, 18, False), (COURSE, 14, False)):
        paragraph = document.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = paragraph.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
    for _ in range(3):
        document.add_paragraph()
    heading = document.add_paragraph()
    heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
    heading.add_run("Group members").bold = True
    add_table(document, [["Name", "Roll number", "Responsibility"]] + [list(m) for m in MEMBERS])
    closing = document.add_paragraph()
    closing.alignment = WD_ALIGN_PARAGRAPH.CENTER
    closing.add_run(f"Submitted: {SUBMITTED}")
    page_break(document)


INTRODUCTION = f"""
# Introduction

This report documents the design, implementation and security testing of a
{TITLE} built for {COURSE}. The system is a small web application in which
every document is encrypted before it is stored, every request is checked
against a per-document access-control list on the server, modification of
stored data is detected, and all security events are written to a
tamper-evident audit log.

The work was divided into three security layers, each owned by one member.

| Member | Layer | Code | Attack demonstrations |
|---|---|---|---|
| {MEMBERS[0][0]} ({MEMBERS[0][1]}) | Cryptography and storage | `app/crypto.py`, `app/storage.py`, `app/routes/documents.py` | 3 Storage exposure, 4 Document modification |
| {MEMBERS[1][0]} ({MEMBERS[1][1]}) | Authentication and access control | `app/authz.py`, `app/keystore.py`, `app/models.py`, `app/routes/auth.py`, `app/routes/sharing.py` | 1 Unauthorized access, 2 Identifier manipulation, 5 Privilege misuse, 6 Revocation |
| {MEMBERS[2][0]} ({MEMBERS[2][1]}) | Audit, interface, integration and documentation | `app/audit.py`, `app/routes/admin.py`, templates, `seed.py`, this report | 7 Audit tampering |

The report is organised as follows: research for the five security areas;
system architecture; threat model; database, cryptographic and access-control
designs; design decision records; the security testing report; and references.
"""


def main() -> None:
    document = Document()
    section = document.sections[0]
    section.orientation = WD_ORIENT.PORTRAIT
    section.left_margin = section.right_margin = Inches(1)
    normal = document.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)

    title_page(document)
    document.add_heading("Table of Contents", level=1)
    add_toc(document)
    page_break(document)

    design = (DOCS / "design.md").read_text(encoding="utf-8")
    marker = "# Part 2: Database and storage design"
    research, designs = design.split(marker, 1)
    research = research.split("# Part 1: Research", 1)[1]

    parts = [
        INTRODUCTION,
        "# Part 1: Research\n" + research,
        (DOCS / "architecture.md").read_text(encoding="utf-8"),
        (DOCS / "threat_model.md").read_text(encoding="utf-8"),
        marker + designs,
        (DOCS / "ddr.md").read_text(encoding="utf-8"),
        (DOCS / "test_report.md").read_text(encoding="utf-8"),
        (DOCS / "references.md").read_text(encoding="utf-8"),
    ]
    for index, part in enumerate(parts):
        add_markdown(document, part)
        if index < len(parts) - 1:
            page_break(document)

    document.save(OUTPUT)
    headings = sum(1 for p in document.paragraphs if p.style.name.startswith("Heading"))
    print(f"wrote {OUTPUT.name}")
    print(f"  {len(document.paragraphs)} paragraphs, {headings} headings, "
          f"{len(document.tables)} tables, {len(document.inline_shapes)} picture(s)")


if __name__ == "__main__":
    main()
