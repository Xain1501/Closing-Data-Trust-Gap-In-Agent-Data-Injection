from __future__ import annotations

from pathlib import Path
import textwrap

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph
from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = Path(r"C:\Users\CZ 3\Downloads\FYP-I_Final_Report_Template.docx")
OUT = ROOT / "docs" / "FYP-I_Final_Report_Closing_Data_Trust_Gap.docx"
ASSETS = ROOT / "docs" / "fyp1_report_assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def fonts():
    base = Path(r"C:\Windows\Fonts")
    return (
        ImageFont.truetype(str(base / "arial.ttf"), 26),
        ImageFont.truetype(str(base / "arialbd.ttf"), 30),
        ImageFont.truetype(str(base / "arialbd.ttf"), 38),
        ImageFont.truetype(str(base / "arial.ttf"), 20),
    )


def wrapped(draw, text, font, width):
    words, lines, line = text.split(), [], ""
    for word in words:
        candidate = f"{line} {word}".strip()
        if draw.textbbox((0, 0), candidate, font=font)[2] <= width:
            line = candidate
        else:
            if line:
                lines.append(line)
            line = word
    if line:
        lines.append(line)
    return lines


def panel(draw, xy, title, body, fill, outline, title_font, body_font, radius=20):
    x1, y1, x2, y2 = xy
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=4)
    draw.text((x1 + 20, y1 + 15), title, font=title_font, fill="#14283f")
    lines = wrapped(draw, body, body_font, x2 - x1 - 40)
    y = y1 + 55
    line_step = max(24, int(body_font.size * 1.2))
    for line in lines:
        draw.text((x1 + 20, y), line, font=body_font, fill="#263b50")
        y += line_step


def arrow(draw, start, end, color="#315a7d", width=5, dashed=False):
    x1, y1 = start
    x2, y2 = end
    if dashed:
        length = max(abs(x2 - x1), abs(y2 - y1))
        steps = max(1, length // 22)
        for i in range(0, steps, 2):
            a, b = i / steps, min((i + 1) / steps, 1)
            draw.line((x1 + (x2 - x1) * a, y1 + (y2 - y1) * a,
                       x1 + (x2 - x1) * b, y1 + (y2 - y1) * b), fill=color, width=width)
    else:
        draw.line((x1, y1, x2, y2), fill=color, width=width)
    import math
    angle = math.atan2(y2 - y1, x2 - x1)
    size = 18
    p1 = (x2, y2)
    p2 = (x2 - size * math.cos(angle - .55), y2 - size * math.sin(angle - .55))
    p3 = (x2 - size * math.cos(angle + .55), y2 - size * math.sin(angle + .55))
    draw.polygon((p1, p2, p3), fill=color)


def make_architecture(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (2100, 1430), "white")
    d = ImageDraw.Draw(im)
    d.text((60, 28), "SYSTEM ARCHITECTURE", font=large, fill="#102a43")
    d.text((62, 83), "Solid blue: implemented runtime path   |   Dashed purple: offline research models", font=regular, fill="#42566b")

    d.rounded_rectangle((42, 135, 2058, 720), radius=26, fill="#f4f9fd", outline="#5c89ad", width=4)
    d.text((68, 150), "A. INTERCEPTION AND DECISION PATH (gate is optional and off unless configured)", font=bold, fill="#214d70")
    boxes = [
        (75, 260, 355, 390, "Agent / tools", "AgentDojo-compatible\nagent loop", "#e5f1fb", "#4f82aa"),
        (405, 260, 720, 390, "Clone adapter + core", "Normalize event; keep original;\ncall and result interception", "#e5f1fb", "#4f82aa"),
        (770, 260, 1070, 390, "Parser + schema", "Parse health, structure,\nconfigured findings", "#e5f1fb", "#4f82aa"),
        (1120, 260, 1430, 390, "Tags + lineage", "Field paths, trust/source tags,\nflags; bounded run state", "#e5f1fb", "#4f82aa"),
        (1480, 260, 1770, 390, "Rule evidence", "Evidence facts → levels E0–E3;\npolicy remains deterministic", "#e5f1fb", "#4f82aa"),
        (1820, 235, 2020, 420, "Impact route", "Pass / Alert /\nReview /\nRestricted", "#e8f5ed", "#4d9567"),
    ]
    for x1, y1, x2, y2, title, body, fill, outline in boxes:
        panel(d, (x1, y1, x2, y2), title, body, fill, outline, bold, small)
    for a, b in [((355, 325), (405, 325)), ((720, 325), (770, 325)), ((1070, 325), (1120, 325)), ((1430, 325), (1480, 325)), ((1770, 325), (1820, 325))]:
        arrow(d, a, b)
    panel(d, (435, 500, 960, 650), "Clone ledger / optional audit", "Hash-linked event records and decision evidence. Raw trace persistence is local and must be protected.", "#fff8e7", "#c69532", bold, small)
    arrow(d, (560, 390), (600, 500), "#9c7628", 4)
    panel(d, (1120, 500, 1660, 650), "Human review (when routed)", "Reviewer choices are bounded by policy; held calls are rechecked before execution.", "#fff8e7", "#c69532", bold, small)
    arrow(d, (1900, 420), (1660, 565), "#9c7628", 4)
    d.text((1690, 580), "held-call path", font=small, fill="#7a5b20")
    d.text((72, 675), "Post-hop results are observed and recorded; tool execution is mediated on pre-hop calls.", font=small, fill="#42566b")

    d.rounded_rectangle((42, 750, 2058, 1382), radius=26, fill="#fbf8ff", outline="#9272b6", width=4)
    d.text((68, 765), "B. OFFLINE ANALYSIS AND EXPERIMENTAL STAGE 2 (not connected to live routing)", font=bold, fill="#593e77")
    panel(d, (75, 865, 390, 1020), "Recorded runs", "AgentDojo / ADI\ntrace JSONL", "#f2eafa", "#9272b6", bold, small)
    panel(d, (445, 835, 800, 1025), "Run-level graph", "Completed trace → graph\nWL features → calibrated\nWL-SVM + OOD signal", "#f2eafa", "#9272b6", bold, small)
    panel(d, (855, 835, 1210, 1025), "Stage 1 views", "Call graph → N\nSession graph → G\nBackward trace → T", "#f2eafa", "#9272b6", bold, small)
    panel(d, (1265, 835, 1620, 1025), "Stage 2 comparison", "Fixed-feature LR vs XGBoost\nP is experimental; R = P × I\ncalibration is not reliable yet", "#f2eafa", "#9272b6", bold, small)
    panel(d, (1675, 835, 2015, 1025), "Research output", "Grouped metrics, ablations,\nOOD and limitations;\nno reviewer-facing score", "#f2eafa", "#9272b6", bold, small)
    for a, b in [((390, 940), (445, 930)), ((800, 930), (855, 930)), ((1210, 930), (1265, 930)), ((1620, 930), (1675, 930))]:
        arrow(d, a, b, "#765395", 5, True)
    panel(d, (445, 1100, 1210, 1305), "Important boundary", "The run-level WL-SVM/OOD workflow and the call/session Stage 2 experiments are offline research paths. Stage 2 did not replace the rule gate. No trained FlowLR model is enabled in routing.", "#fff1f0", "#c76b61", bold, regular)
    panel(d, (1265, 1100, 2015, 1305), "Risk formula under evaluation", "P = Stage2(S_call, S_path, H, N, G, T); R = P × impact. Prototype tests do not justify displaying P or R to reviewers or using them for production decisions.", "#fff1f0", "#c76b61", bold, regular)
    im.save(path, quality=95)


def make_overview(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (1800, 710), "white")
    d = ImageDraw.Draw(im)
    d.text((55, 25), "HIGH-LEVEL SOLUTION OVERVIEW", font=large, fill="#102a43")
    xs = [(60, 280), (365, 650), (735, 1020), (1105, 1390), (1475, 1735)]
    info = [
        ("Agent / tool boundary", "Calls and results\nmay carry untrusted data"),
        ("Inspect", "Parse structure, validate\nschema and report findings"),
        ("Track", "Tag fields and trace\nargument value lineage"),
        ("Decide", "Optional deterministic\nevidence × impact route"),
        ("Evaluate offline", "Graphs, WL-SVM/OOD,\nStage 2 experiments"),
    ]
    for (x1, x2), (title, body) in zip(xs, info):
        panel(d, (x1, 210, x2, 410), title, body, "#eaf3fa" if x1 < 1475 else "#f2eafa", "#4f82aa" if x1 < 1475 else "#9272b6", bold, regular)
    for i in range(4):
        arrow(d, (xs[i][1] + 10, 310), (xs[i + 1][0] - 10, 310), "#315a7d" if i < 3 else "#765395", 5, i == 3)
    d.text((60, 470), "Pre-hop call: policy may pass, alert, hold for review, or restrict, depending on evidence and impact.", font=regular, fill="#263b50")
    d.text((60, 515), "Post-hop result: inspected, tagged and retained as evidence; the current model experiments run on saved traces.", font=regular, fill="#263b50")
    d.rounded_rectangle((60, 585, 1735, 660), radius=16, fill="#fff2f0", outline="#c76b61", width=3)
    d.text((82, 603), "Boundary: classifier outputs are not currently an approved live routing signal; Stage 2 remains experimental/offline.", font=bold, fill="#693c38")
    im.save(path, quality=95)


def make_usecase(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (1700, 1000), "white")
    d = ImageDraw.Draw(im)
    d.text((55, 25), "USE CASES AND ACTORS", font=large, fill="#102a43")
    d.rounded_rectangle((390, 125, 1310, 900), radius=24, fill="#f8fbfe", outline="#5c89ad", width=4)
    d.text((425, 145), "Closing Data Trust Gap prototype", font=bold, fill="#214d70")
    actor_boxes = [(70, 240, 335, 390, "Operator", "Run benchmark / inspect\ninterception evidence"), (70, 570, 335, 720, "Analyst", "Build datasets / evaluate\nmodels and reports"), (1365, 400, 1635, 550, "Supervisor", "Review scope, evidence,\nlimitations and sign-off")]
    for x1, y1, x2, y2, title, body in actor_boxes:
        panel(d, (x1, y1, x2, y2), title, body, "#fff8e7", "#c69532", bold, small)
    cases = [(490, 245, 1200, 365, "UC-OPS-01  Process intercepted event", "Inspect call/result; record parse, tags, lineage, gate and ledger evidence."),
             (490, 425, 1200, 545, "UC-OPS-02  Resolve held action", "Review evidence and return a permitted decision; execution is rechecked."),
             (490, 600, 1200, 720, "UC-ANALYST-01  Evaluate run graph", "Build run-level graph data; group-split and report classifier/OOD metrics."),
             (490, 770, 1200, 890, "UC-ANALYST-02  Compare Stage 2", "Compare LR and XGBoost offline under fixed rules and disclose limits.")]
    for x1, y1, x2, y2, title, body in cases:
        panel(d, (x1, y1, x2, y2), title, body, "#eaf3fa", "#4f82aa", bold, small)
    arrow(d, (335, 300), (490, 300), "#315a7d", 4)
    arrow(d, (335, 350), (490, 485), "#315a7d", 4)
    arrow(d, (335, 640), (490, 660), "#765395", 4, True)
    arrow(d, (335, 680), (490, 830), "#765395", 4, True)
    arrow(d, (1365, 470), (1200, 485), "#9c7628", 4, True)
    arrow(d, (1365, 510), (1200, 660), "#9c7628", 4, True)
    im.save(path, quality=95)


def make_data_model(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (1700, 850), "white")
    d = ImageDraw.Draw(im)
    d.text((55, 25), "DATA AND PERSISTENCE MODEL (NO RELATIONAL DATABASE)", font=large, fill="#102a43")
    panel(d, (80, 180, 460, 390), "RunState (memory only)", "Run ID, prompt, field tags, eligible value references, bounds and cleanup at end_run.", "#eaf3fa", "#4f82aa", bold, regular)
    panel(d, (660, 180, 1040, 390), "Interception ledger", "Event metadata, hashes and state transitions; local persistence is optional.", "#fff8e7", "#c69532", bold, regular)
    panel(d, (1240, 180, 1620, 390), "Research artifacts", "Trace JSONL, graph datasets, model files, metrics and reports; local files.", "#f2eafa", "#9272b6", bold, regular)
    arrow(d, (460, 285), (660, 285), "#315a7d", 5)
    arrow(d, (1040, 285), (1240, 285), "#765395", 5, True)
    panel(d, (250, 520, 1450, 730), "Privacy and retention boundary", "The prototype has no database server or end-user account store. In-memory prompts and indexed values are cleared when a run ends; persisted traces may contain sensitive prompts, tool arguments or tool results and must be access-controlled and retained only under an approved project policy.", "#fff1f0", "#c76b61", bold, regular)
    d.text((80, 780), "This is a storage-context diagram, not an entity-relationship diagram; relational ERD is not applicable.", font=small, fill="#42566b")
    im.save(path, quality=95)


def make_cli(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (1500, 700), "#17212b")
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((28, 28, 1470, 670), radius=18, fill="#17212b", outline="#6d879c", width=3)
    mono = ImageFont.truetype(r"C:\Windows\Fonts\consola.ttf", 25)
    d.text((65, 55), "RESEARCH OPERATOR WORKFLOW (CLI; NO GUI)", font=bold, fill="#9ed1ff")
    lines = [
        ("$ python scripts/record_clean_agentdojo.py --help", "#e8f0f7"),
        ("$ python scripts/run_audit.py --help", "#e8f0f7"),
        ("$ python scripts/compare_stage2.py --help", "#e8f0f7"),
        ("", "#e8f0f7"),
        ("Outputs: run traces / ledger JSONL / grouped metrics / reports", "#a8d5b0"),
        ("Review: inspect evidence and provenance; do not treat model score as proof.", "#ffd580"),
        ("Note: provider-backed collection may require credentials and incur usage.", "#e2aaaa"),
    ]
    y = 155
    for line, color in lines:
        d.text((75, y), line, font=mono, fill=color)
        y += 64
    im.save(path, quality=95)


def make_timeline(path: Path):
    regular, bold, large, small = fonts()
    im = Image.new("RGB", (1700, 680), "white")
    d = ImageDraw.Draw(im)
    d.text((55, 20), "PROJECT WORK PLAN", font=large, fill="#102a43")
    left, top, row_h = 510, 150, 90
    labels = ["FYP-I: scope, SRS, design", "FYP-I: parser / tags / lineage", "FYP-I: graphs and offline evaluation", "FYP-I: prototype gate and stage-2 study", "FYP-II: independent data + external review", "FYP-II: integration, final evaluation, report"]
    spans = [(0, 1), (0, 1), (0, 1), (0, 1), (1, 2), (1, 2)]
    d.text((left + 5, 95), "FYP-I  |  Completed", font=bold, fill="#214d70")
    d.text((left + 545, 95), "FYP-II  |  planned", font=bold, fill="#593e77")
    for i, (label, (start, end)) in enumerate(zip(labels, spans)):
        y = top + i * row_h
        d.text((55, y + 12), label, font=regular, fill="#263b50")
        if end == 1:
            x1, x2, color = left + 5, left + 490, "#78a8cc"
        else:
            x1, x2, color = left + 545, left + 1070, "#aa8bc9"
        d.rounded_rectangle((x1, y, x2, y + 52), radius=14, fill=color)
        d.text((x1 + 18, y + 13), "Done" if end == 1 else "Planned", font=bold, fill="white")
    d.line((left + 520, 125, left + 520, 670), fill="#8998a7", width=3)
    d.text((55, 650), "Relative phases only; dates and milestone owners are to be agreed with the supervisor.", font=small, fill="#42566b")
    im.save(path, quality=95)


def set_cell(cell, rows):
    cell.text = ""
    table = cell.add_table(rows=0, cols=len(rows[0])) if False else None
    # Replace an existing table's content while preserving the template's table styling.


def fill_table(table, rows, widths=None, font_size=9):
    while len(table.rows) < len(rows):
        table.add_row()
    while len(table.rows) > len(rows):
        table._tbl.remove(table.rows[-1]._tr)
    for ri, values in enumerate(rows):
        for ci, value in enumerate(values):
            cell = table.cell(ri, ci)
            cell.text = str(value)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(2)
                for run in p.runs:
                    run.font.name = "Arial"
                    run.font.size = Pt(font_size)
                    if ri == 0:
                        run.bold = True
                        run.font.color.rgb = RGBColor(31, 63, 89)
            if widths and ci < len(widths):
                cell.width = Inches(widths[ci])


def insert_picture(table, image, width=6.2):
    cell = table.cell(0, 0)
    p = cell.paragraphs[0]
    p.clear()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(image), width=Inches(width))
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def set_paragraph(p, text):
    runs = p.runs
    if runs:
        runs[0].text = text
        for run in runs[1:]:
            p._p.remove(run._r)
    else:
        p.add_run(text)
    p.paragraph_format.space_after = Pt(6)
    if p.style.name == "Normal":
        p.paragraph_format.line_spacing = 1.15


def add_field(p, instruction, fallback="Update this field in Word."):
    run = p.add_run()
    begin = OxmlElement("w:fldChar"); begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = instruction
    separate = OxmlElement("w:fldChar"); separate.set(qn("w:fldCharType"), "separate")
    fallback_node = OxmlElement("w:t"); fallback_node.text = fallback
    end = OxmlElement("w:fldChar"); end.set(qn("w:fldCharType"), "end")
    run._r.extend((begin, instr, separate, fallback_node, end))


def main():
    arch = ASSETS / "system_architecture.png"
    overview = ASSETS / "solution_overview.png"
    usecase = ASSETS / "use_cases.png"
    data_model = ASSETS / "data_persistence.png"
    cli = ASSETS / "cli_workflow.png"
    timeline = ASSETS / "project_work_plan.png"
    for path, fn in [(arch, make_architecture), (overview, make_overview), (usecase, make_usecase),
                     (data_model, make_data_model), (cli, make_cli), (timeline, make_timeline)]:
        fn(path)

    doc = Document(TEMPLATE)
    ps = doc.paragraphs
    # Cover page and front matter.
    cover = {
        1: "Closing Data Trust Gap in Agent Data Injection",
        2: "FYP-I FINAL REPORT",
        3: "PROJECT SUPERVISOR",
        4: "To be confirmed",
        5: "PROJECT CO-SUPERVISOR (if any)",
        6: "To be confirmed / N/A if none is assigned",
        7: "PROJECT TEAM",
        8: "Zain  |  Student ID: To be confirmed",
        9: "Madiha  |  Student ID: To be confirmed",
        10: "Tasbiha  |  Student ID: To be confirmed",
        15: "2 December 2026",
        19: 'The undersigned certify that the Final Year Project (FYP-I) titled “Closing Data Trust Gap in Agent Data Injection,” carried out by the students listed below, has been examined and found satisfactory for FYP-I. Approval signatures and dates are pending.',
        23: "We declare that this report is the project team's work prepared under academic supervision. External ideas, research papers, software and benchmark material are cited or identified. The project is a research prototype; results and implementation status are reported with their limitations. The team must complete the institution's similarity and approval process before submission.",
        26: "The team acknowledges the guidance of its supervisor, the FAST School of Computing, and the authors and maintainers of AgentDojo and the cited research. Names and specific acknowledgements will be finalized after the supervisor reviews this draft.",
        28: "Tool-using language-model agents consume external data and may turn that data into consequential tool calls. Agent Data Injection (ADI) exploits a trust gap: attacker-controlled content can be mistaken for trusted structure or copied into an action argument. This project develops a research prototype that inspects tool calls and results at an AgentDojo-compatible interception boundary. Its implemented evidence path parses payloads, checks schemas and structural patterns, tags fields, tracks eligible same-run value lineage, and records interception evidence. A deterministic, impact-aware rule gate and audit components are available as optional modules and remain disabled unless explicitly configured. Completed-run graphs and Weisfeiler–Lehman (WL) SVM/novelty analyses are evaluated offline. A separate Stage 2 prototype compares Logistic Regression and XGBoost using call/session features and backward traces; current evidence does not support using its probability for live decisions. FYP-I produced the parsing, provenance, graph, interception and evaluation prototypes, together with grouped development studies. Those studies expose important limitations, including weak transfer to unseen suites, small official ADI coverage, calibration error, and no independent final test. FYP-II will prioritize new independent data, external review, calibrated decision criteria, integration checks, and a final evaluation that reports attack detection and benign utility together.",
        29: "Keywords: agent security, data provenance, prompt injection, tool calling, graph classification, risk gate",
        32: "Figure 1: High-level solution overview\nFigure 2: Use cases and actors\nFigure 3: System architecture\nFigure 4: Data and persistence model\nFigure 5: CLI workflow mock-up\nFigure 6: Project work plan",
        35: "Table 1: Related approaches and comparison\nTable 2: Technology stack\nTable 3: Functional requirements summary\nTable 4: Non-functional requirements summary\nTable 5: FYP-II test plan\nTable 6: Team roles\nTable 7: Risk register",
        37: "",
        39: "This chapter defines the security problem, project objectives, boundaries and report structure. It distinguishes the implemented research prototype from future production claims.",
        41: "Language-model agents increasingly combine planning with tools that read mail, files, webpages, calendars or financial records. Such tools return data that may be controlled by an attacker. An agent can then carry attacker-influenced values into a sensitive action such as sending a message, sharing a file or changing a payment destination. ADI research describes attacks that exploit this gap between data content and its assigned trust [1]. AgentDojo supplies dynamic multi-step tasks and injection cases for measuring security and task utility [2]. The original project proposal sets broader defense aims; this report narrows claims to the verified FYP-I implementation [9]. The project focuses on evidence at the tool boundary: real object structure, field-level provenance and the path from a result value to a later action argument.",
        43: "The problem is that a tool argument may look syntactically valid while its value came from an attacker-controlled field. A parser that sees only a serialized string can mistake forged delimiters for true fields, while a value-only classifier may lack the history needed to tell whether the user authorized the value. The prototype therefore needs to preserve event context, identify trustworthy structure, retain bounded lineage within a run, and keep deterministic policy evidence separate from experimental model scores.\n\nSpecific issues addressed are: (1) serialized content can imitate trusted structure; (2) clean-looking values can be copied from untrusted results; (3) one-run boundaries and batch order matter for provenance; (4) rule and learned-model results may not transfer to unseen suites; and (5) blocking every uncertain action can harm legitimate task completion.",
        45: "The FYP-II objectives are measurable and will be accepted only against frozen criteria and independent evidence:",
        46: "1. Produce deterministic parser, schema, field-tag and lineage evidence for supported AgentDojo events; verify with focused unit and integration tests.",
        47: "2. Build run-level and call/session graph datasets with task-group separation; report classifier, novelty and calibration metrics separately.",
        48: "3. Evaluate the optional gate on new attack and benign runs, measuring security and task utility together; keep learned scores out of routing until promotion criteria and independent review pass.",
        50: "In scope: Python research prototype; AgentDojo-compatible interception of supported pre-hop calls and post-hop results; parser/schema findings; field tags and bounded same-run lineage; optional deterministic impact-aware policy and audit path; offline graph/WL-SVM/OOD and Stage 2 experiments; reproducible dataset and evaluation reports.",
        51: "Out of scope: production deployment or regulatory certification; universal detection of semantic or paraphrased attacks; protecting agent final-answer text; a graphical review dashboard; a persistent relational database; and enabling an unvalidated Stage 2 or FlowLR score in live routing.",
        53: "Chapter 2 reviews related work and the research gap. Chapter 3 describes the solution and methodology. Chapter 4 summarizes requirements. Chapter 5 presents the architecture and storage design. Chapter 6 records completed work, preliminary evidence and the FYP-II test plan. Chapter 7 covers roles, risks and milestones. Chapter 8 concludes and defines future work.",
        55: "This is a targeted literature review, not a systematic review. The project checked primary sources indexed on arXiv, NeurIPS proceedings, ACL Anthology and the Journal of Machine Learning Research, using terms including agent data injection, indirect prompt injection, tool-use benchmark, graph-based defense and Weisfeiler–Lehman kernel. The reviewed source period spans foundational graph-kernel work (2011) through agent-security work available in 2026. The minimum number of papers required by the FYP Committee was not available in the repository and must be confirmed with the supervisor; the team should expand the review if required.",
        57: "AgentDojo formalizes interactive agent tasks and attacks so security can be assessed alongside benign task utility [2]. ADI work focuses on attacker-controlled data influencing agent actions, making data provenance a distinct concern from instruction-only filtering [1]. Graph-based defenses such as IPIGuard model dependencies among tool actions [3]. The WL kernel provides a compact way to compare attributed graph structures and supports the project's offline graph-feature experiments [4].\n\nThe project combines these motivations at a different boundary: it captures object-level tool traffic, records field and lineage evidence, applies deterministic policy rules, and evaluates graph signals offline. The graph branch is not evidence of a production guarantee. Current Stage 2 results prefer Logistic Regression over XGBoost under the preregistered decision rule, but both remain development evidence; the model is not wired into live routing [7]. The project’s separate run-level WL-SVM evaluation also reports variable leave-one-suite-out performance and preliminary calibration [8].",
        61: "Existing benchmarks and graph defenses establish the threat and evaluation context, but the project needs to test a narrower trust gap: a value copied from an external result into an authority argument, including cases where serialized text imitates structure. The contribution is an inspectable interception and provenance prototype plus grouped offline analysis. It does not claim complete semantic understanding, protection of final answers, or reliable zero-shot detection. The central research gap is whether deterministic object-boundary and lineage evidence can improve action-time review while preserving benign utility on independent suites and attack families.",
        64: "The proposed solution observes calls before execution and results after execution. It parses and validates payloads, creates field-path tags, stores bounded run-scoped provenance references, and evaluates configured evidence against an impact-aware rule table. The interception ledger records event and decision evidence. Separately, saved traces feed graph construction and grouped offline model evaluation. The learned Stage 2 path is explicitly experimental and does not currently control live routing.",
        65: "Figure 1: High-level solution overview",
        67: "Development followed an iterative research-prototype process: freeze a decision question and dataset rules, implement a small module, write focused tests, inspect failure cases, run grouped evaluation, and record limitations before changing a policy. This is suitable because parsing, lineage and evaluation assumptions need to be challenged in small steps. For ML work, the completed run or task group is the unit of separation; related examples must not cross training and test folds. Results are reported separately for AgentDojo and ADI, with unseen-task and unseen-suite tests. A development benchmark is not treated as an independent final test.",
        69: "Table 2: Technology stack",
        72: "The requirements below summarize the draft SRS and current code boundary. Mandatory requirements are verified through focused tests, source inspection or reproducible offline workflows. Exact acceptance thresholds for final attack success, benign utility and minimum literature coverage require supervisor approval. No end-user GUI or database is part of this prototype.",
        76: "Figure 2: Use cases and actors",
        78: "The architecture has two related but separate flows. The interception flow captures tool events, parses them, attaches trust and lineage evidence and applies the configured rule route. A second, offline flow builds run-level or call/session graphs from saved traces and evaluates WL, OOD and Stage 2 models. An optional gate and audit trail are implemented but remain off by default. No trained FlowLR model is promoted. Stage 2 has not been connected to live decisions [6], [7].",
        80: "Figure 3: System architecture (the primary design figure)",
        82: "Not applicable as a relational ERD: the prototype has no relational database. RunState is bounded in-memory state and is cleared at run end. Optional local JSONL ledgers/traces and generated graph/model artifacts are research files, not normalized database tables. Figure 4 documents these stores and the retention boundary.",
        84: "Figure 4 is a storage-context diagram rather than an ERD. For operational flow, Figure 5 shows the researcher's command-line workflow. The prototype has no graphical user interface; review is through a terminal callback and generated artifacts.",
        86: "Not applicable: there is no end-user graphical interface in the current FYP-I prototype. Operators use documented command-line workflows and inspect JSON/JSONL reports. Figure 5 is an illustrative CLI mock-up, not a screenshot of a running interface.",
        87: "Figure 5: Illustrative command-line workflow (not a screenshot)",
        89: "FYP-I produced parser, provenance, graph, interception, gate/audit and offline-analysis prototypes. Results below are development evidence only. The optional gate is off by default; live model scoring and a reviewer dashboard are not complete. The Stage 2 study is offline and its probability is not reliable enough for reviewer use. No real-time security claim is made.",
        91: "Completed work includes: (1) an AgentDojo-compatible clone adapter and interception core; (2) deterministic parsing/schema and structural analysis; (3) side-record field tags and run-bounded lineage; (4) run-level graph construction and calibrated WL-SVM/OOD evaluation; (5) optional deterministic impact-aware gate, review hooks and hash-linked audit verification; and (6) separate Stage 2 dataset, feature and LR/XGBoost comparison code. The two classifier workflows have distinct units and must not be conflated. See the repository README, tagging/lineage report and experiment reports [5]–[8].",
        93: "The current offline run-level classifier report records 84.6% accuracy, 86.2% balanced accuracy, 72.4% attack recall, 84.0% attack F1 and 93.9% ROC-AUC on its stated grouped evaluation. Leave-one-suite-out accuracy varied substantially (44.1%–73.3%), so cross-suite transfer remains unresolved [8]. In Stage 2, LR was selected over XGBoost for both AgentDojo and ADI under the preregistered rule; neither model clearly beat the other. On unseen suites, AP was 0.715 (LR) vs. 0.706 (XGBoost) for AgentDojo and 0.519 vs. 0.501 for ADI. Stage 2 probability calibration was poor on unseen AgentDojo suites (expected calibration error 0.255 for LR), and the prototype remains offline [7].\n\nA separate optional rule-gate study reports 26/26 scripted syntactic authority attacks caught and 0/96 scripted benign runs held by the Balanced policy, but only 2/22 semantic authority attacks caught. These are scripted, previously studied cases, not live-agent attack success rates or independent evidence [6].",
        95: "The FYP-II test plan combines focused unit tests, adapter/core integration tests, system-level benchmark runs and expert review. Each new test set will be frozen before final scoring. Security and benign utility will be reported together; task/run groups and attack families will remain disjoint across partitions. A missing or invalid score will be treated as unavailable evidence, never as a clean score. Review UI usability testing is not applicable unless a GUI is added and approved.",
        98: "Figure 6 summarizes completed FYP-I work and planned FYP-II work. It uses relative phases because official semester dates and milestone owners were not present in the repository; the team and supervisor should replace relative phases with approved dates.",
        103: "FYP-II deliverables: (1) supervisor-approved SDS and frozen evaluation protocol; (2) independently authored attack and benign sets, including delimiter and semantic variants; (3) reviewed tool profiles and data-retention rules; (4) repaired, reproducible graph and gate experiments with grouped splits; (5) controlled live-agent evaluation only after provider, model and cost settings are agreed; (6) final report, demo and archived artifact hashes. Learned scores stay in shadow mode until all evidence and review gates pass.",
        106: "FYP-I established a practical architecture for inspecting data at the agent-tool boundary and tracking how values move from external results to later action arguments. Parsing, tagging, run-scoped lineage, graph construction, offline WL-SVM/OOD analysis and optional deterministic gate/audit components are represented in code and reports. Evaluation has produced useful development evidence but also clear warnings: suite transfer is variable, official ADI evidence is limited, Stage 2 calibration is weak, and the learned prototype is not connected to live routing. The project is therefore well-defined for FYP-II without overstating a completed security guarantee.",
        108: "Future work will prioritize independent data, stronger benign controls, external review of labels and code, approved retention and release policy, and repeated grouped evaluation. The team will verify gate behavior with real agent runs and preserve the separation between structural evidence, rule decisions, novelty and classifier probability. Any promotion of a learned model must pass the frozen sample-size, clean-split, review-load, left-out-family/suite and incremental-catch criteria. The final evaluation will report both attack outcomes and legitimate task completion.",
        110: "[1] W. Choi et al., “Agent Data Injection Attacks are Realistic Threats to AI Agents,” arXiv:2607.05120, 2026.\n[2] E. Debenedetti et al., “AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents,” in Proc. NeurIPS Datasets and Benchmarks, 2024, arXiv:2406.13352.\n[3] H. An et al., “IPIGuard: A Novel Tool Dependency Graph-Based Defense Against Indirect Prompt Injection in LLM Agents,” in Proc. EMNLP, 2025, arXiv:2508.15310.\n[4] N. Shervashidze et al., “Weisfeiler-Lehman Graph Kernels,” Journal of Machine Learning Research, vol. 12, pp. 2539–2561, 2011.\n[5] Project team, “Tagging and lineage: implementation report,” internal project document, docs/tagging-lineage-report.md, 2026.\n[6] Project team, “Risk gate, audit trail and FlowLR implementation report,” internal project document, docs/gate_audit_flowlr/REPORT.md and CRITICAL_REVIEW.md, 2026.\n[7] Project team, “Stage 2 prototype: report,” internal project document, docs/stage2_prototype/REPORT.md, 2026.\n[8] Project team, “FYP-I offline evaluation,” internal project document, docs/fyp1-offline-evaluation.md, 2026.\n[9] Project team, “Closing Data Trust Gap in Agent Data Injection: FYP-I Proposal,” internal project document, docs/FYP-I_Proposal.docx.",
        111: "",
        112: "",
        113: "",
        115: "Appendix A. Architecture interpretation. The notebook sketch combines the live tool-interception path with graph-based scoring and a Stage 2 risk formula. This report preserves that conceptual sequence but separates what is implemented, what is optional/off by default, and what remains an offline experiment. The review decision must not consume Stage 2 P or R until calibration, independent evidence and governance criteria pass.\n\nAppendix B. Approval fields. Supervisor/co-supervisor identities, student IDs, signature dates, committee minimum literature count and official semester dates were not available in the repository; they are marked for completion rather than guessed.",
    }
    for i, text in cover.items():
        set_paragraph(ps[i], text)

    # Add an updateable Word table of contents directly after its heading.
    toc_xml = OxmlElement("w:p")
    ps[30]._p.addnext(toc_xml)
    toc_paragraph = Paragraph(toc_xml, ps[30]._parent)
    add_field(toc_paragraph, 'TOC \\o "1-2" \\h \\z \\u',
              "1. Introduction · 2. Related Work · 3. Proposed Solution and Methodology · 4. Requirements · 5. Design · 6. Preliminary Implementation and Test Plan · 7. Project Plan · 8. Conclusion and Future Work · References · Appendices")
    settings = doc.settings.element
    update = OxmlElement("w:updateFields"); update.set(qn("w:val"), "true"); settings.append(update)

    # Front metadata and sign-off pages.
    fill_table(doc.tables[2], [["Project Title", "Closing Data Trust Gap in Agent Data Injection"], ["Project Supervisor", "To be confirmed"], ["Project Co-Supervisor", "To be confirmed / N/A"], ["Project Team", "Zain — Student ID TBC\nMadiha — Student ID TBC\nTasbiha — Student ID TBC"], ["Submission Date", "2 December 2026"]], font_size=10)
    fill_table(doc.tables[3], [["Supervisor", "Co-Supervisor (if any)"], ["Name: To be confirmed", "Name: To be confirmed / N/A"], ["Signature: ____________________", "Signature: ____________________"], ["Date: ____________________", "Date: ____________________"]], font_size=9)
    fill_table(doc.tables[4], [["Student Name", "Signature", "Date"], ["Zain — Student ID TBC", "", ""], ["Madiha — Student ID TBC", "", ""], ["Tasbiha — Student ID TBC", "", ""]], font_size=9)
    fill_table(doc.tables[5], [["Abbreviation", "Full Form"], ["ADI", "Agent Data Injection"], ["API", "Application Programming Interface"], ["FYP", "Final Year Project"], ["JSON", "JavaScript Object Notation"], ["LLM", "Large Language Model"], ["OOD", "Out of Distribution"], ["SRS", "Software Requirements Specification"], ["SVM", "Support Vector Machine"], ["WL", "Weisfeiler–Lehman"]], font_size=9)

    fill_table(doc.tables[6], [
        ["System / Paper", "Approach", "Strengths", "Limitations", "Relevance to this project"],
        ["ADI [1]", "Studies attacker-controlled data influencing agent actions.", "Defines the data-trust threat motivating this work.", "Threat study is not this project's implementation or detector.", "Motivates field provenance and action-boundary checks."],
        ["AgentDojo [2]", "Dynamic multi-step tool-use benchmark with user and injection goals.", "Measures task utility and security in executable suites.", "Benchmark coverage and model behavior do not establish production generalization.", "Provides environment/tasks and grouped evaluation context."],
        ["IPIGuard [3]", "Uses tool dependency graph information for injection defense.", "Shows graph relations can support agent security analysis.", "Different graph and defense design; not a direct baseline comparison here.", "Related motivation for graph and dependency evidence."],
        ["WL graph kernels [4]", "Iteratively refines node labels to compare graph structures.", "Efficient graph feature representation for classical classifiers.", "Does not infer trust or provenance by itself.", "Basis for the offline WL feature/SVM branch."],
        ["This project [5]–[8]", "Interception, parser evidence, tags, lineage, optional rule gate, offline graphs/models.", "Explainable evidence, bounded state, grouped development studies.", "No production guarantee; Stage 2 is offline; unseen-suite transfer and calibration need work.", "Targets value provenance and forged structure at tool-call boundary."],
    ], font_size=8)
    insert_picture(doc.tables[7], overview, 6.25)
    fill_table(doc.tables[8], [["Layer / Purpose", "Tool / Technology", "Justification"], ["Runtime / adapter", "Python 3.13; vendored AgentDojo-compatible adapter", "Reproducible research environment and executable benchmark tools."], ["Parsing / provenance", "Project Python modules; Pydantic models", "Deterministic schemas, field tags and bounded lineage state."], ["Graph / classifier", "scikit-learn, NumPy, SciPy, joblib", "CPU-friendly graph features, grouped evaluation and serialized experiments."], ["Ledger / datasets", "JSON / JSONL local artifacts", "Inspectable event and experiment data; no DB service."], ["Testing", "pytest", "Focused unit, integration and regression checks."], ["Optional provider-backed runs", "AgentDojo LLM clients / provider APIs", "Only when credentials, exact model, settings and budget are approved; not needed for offline scoring."]], font_size=8)
    fill_table(doc.tables[9], [["Technical feasibility", "Feasible as a Python research prototype on standard developer machines; modules, vendored AgentDojo code and CPU evaluation tools are available. Larger hosted agent runs are optional and depend on credentials/cost."], ["Operational feasibility", "Research operators use CLI commands and local JSONL reports. There is no end-user GUI. Reviewer workflow is terminal-based and optional."], ["Economic feasibility", "Offline development uses local CPU and pinned packages. Provider-backed collection may incur usage costs; no fixed budget or hosting expenditure is assumed."], ["Legal / data feasibility", "Benchmark and trace licensing, privacy, retention and publication permissions must be checked before external release; no regulatory certification is claimed."]], font_size=9)
    fill_table(doc.tables[10], [["ID", "Requirement", "Priority"], ["FR-001", "Capture supported pre-hop calls and post-hop results with direction and event context.", "Must"], ["FR-002", "Parse payloads and expose parse health, schema status and configured structural findings.", "Must"], ["FR-003", "Create field-path trust/provenance tags without embedding raw values in tag records.", "Must"], ["FR-004", "Link an argument only to eligible user or earlier same-run values; report lineage status and source reference.", "Must"], ["FR-005", "Enforce bounded run state and clear it at end_run.", "Must"], ["FR-006", "Build deterministic graph datasets at completed-run granularity and group related tasks across splits.", "Must"], ["FR-007", "Report classifier probability and OOD/novelty evidence separately.", "Must"], ["FR-008", "Keep optional gate, review and audit behaviors explicit and disabled unless configured.", "Must"]], font_size=8)
    fill_table(doc.tables[11], [["ID", "Requirement (measurable)", "Category"], ["NFR-001", "Given the same supported input and pinned environment, parsing/tagging output shall be deterministic.", "Reliability"], ["NFR-002", "RunState shall enforce configured value/character caps and expose overflow/blind status.", "Safety"], ["NFR-003", "Related task/run groups shall not appear in both training and test folds.", "Evaluation integrity"], ["NFR-004", "Classifier probability, novelty and rule evidence shall remain distinct fields in outputs.", "Explainability"], ["NFR-005", "Persistent raw traces shall be opt-in, local and protected under approved retention policy.", "Privacy"], ["NFR-006", "The pinned Python environment shall install and run focused tests on the supported team platform.", "Portability"], ["NFR-007", "Missing model evidence shall be represented as unavailable and never silently interpreted as zero risk.", "Safety"]], font_size=8)
    insert_picture(doc.tables[12], usecase, 6.15)
    insert_picture(doc.tables[13], arch, 6.15)
    insert_picture(doc.tables[14], data_model, 6.15)
    insert_picture(doc.tables[15], cli, 6.15)
    fill_table(doc.tables[16], [["Test ID", "Feature / Requirement", "Test approach", "Planned phase"], ["TC-001", "Parser / FR-002", "Unit tests for valid, malformed, over-limit and adversarial structure; assert findings and parse status.", "FYP-II regression"], ["TC-002", "Tags / FR-003", "Check paths, provenance, roles and no raw values in tag records.", "FYP-II regression"], ["TC-003", "Lineage / FR-004–005", "Test exact/substring matching, user grounding, batch order, caps and end_run cleanup.", "FYP-II integration"], ["TC-004", "Adapter and gate / FR-001, FR-008", "Replay pre-hop and post-hop events; verify route, held-call recheck, timeout and failure behavior.", "FYP-II integration"], ["TC-005", "Audit", "Tamper, remove and reorder records; verify chain, anchor and decision replay checks.", "FYP-II system"], ["TC-006", "Run-level classifier / FR-006–007", "Group-aware task and suite splits; report PR-AUC, ROC-AUC, F1, calibration and OOD separately.", "FYP-II evaluation"], ["TC-007", "Stage 2 promotion", "Frozen independent groups; compare to rules; verify sample, review-load, family/suite holdout and calibration criteria.", "FYP-II evaluation"], ["TC-008", "Benign utility", "Run matched clean tasks with and without gate; report task completion and held-call rate with group intervals.", "FYP-II system"], ["TC-009", "Privacy / NFR-005", "Inspect outputs for secrets/raw fields; verify local storage setting, run cleanup and retention procedure.", "FYP-II review"], ["TC-010", "Acceptance", "Supervisor/team review of reproducible artifacts, limitations, threat scope and final protocol.", "FYP-II acceptance"]], font_size=7)
    insert_picture(doc.tables[17], timeline, 6.15)
    fill_table(doc.tables[18], [["Member", "Role", "Responsibilities"], ["Zain (ID TBC)", "Project coordination / architecture", "Coordinate architecture, integration and report; confirm ownership with team."], ["Madiha (ID TBC)", "Classifier / evaluation", "Review graph and classification workflow, reproduce metrics and challenge data splits."], ["Tasbiha (ID TBC)", "Parser / provenance / adapter", "Review parsing, tagging, lineage and clone integration; confirm data schemas."], ["Supervisor (TBC)", "Academic oversight", "Approve scope, evaluation rules, milestones and final claims."]], font_size=8)
    fill_table(doc.tables[19], [["Risk", "Likelihood", "Impact", "Mitigation"], ["Small or biased attack data", "High", "High", "Collect independent cases; group by task and family; report official and generated cases separately."], ["Unseen-suite/model distribution shift", "High", "High", "Freeze leave-one-suite-out evaluation; report per-suite results; do not pool away failures."], ["False positives reduce benign utility", "Medium", "High", "Matched clean runs, explicit review budgets, benign controls and threshold freeze."], ["Overstated classifier confidence", "High", "High", "Report calibration; keep P/R out of reviewer routing until promotion gates pass."], ["Trace contains sensitive data", "Medium", "High", "Opt-in persistence, access control, field minimization and approved retention/release policy."], ["Provider/model changes or costs", "Medium", "Medium", "Record exact model/provider/settings, pin versions where possible, cap usage and preserve offline fallback."], ["Integration regressions", "Medium", "High", "Focused tests, replay checks, version/hash metadata and independent code review."], ["Unclear ownership / approvals", "Medium", "Medium", "Confirm student IDs, supervisor, milestone owners, data policy and acceptance criteria at project kickoff."]], font_size=8)

    # Make all normal text consistent with the template guidance; leave template heading styles intact.
    for p in doc.paragraphs:
        for run in p.runs:
            if run.font.size is None and p.style.name == "Normal":
                run.font.name = "Arial"
                run.font.size = Pt(11)
    # Remove template-only instruction and formatting callout boxes.
    for idx in (1, 0):
        tbl = doc.tables[idx]._tbl
        tbl.getparent().remove(tbl)
    doc.core_properties.title = "Closing Data Trust Gap in Agent Data Injection — FYP-I Final Report"
    doc.core_properties.subject = "Architecture, methodology, preliminary evidence and FYP-II plan"
    doc.core_properties.author = "Project Team (Zain, Madiha, Tasbiha; IDs to be confirmed)"
    doc.core_properties.comments = "Draft for supervisor review. Approval metadata is intentionally marked TBC where unavailable."
    doc.save(OUT)
    print(OUT)
    print(f"Architecture diagram: {arch}")


if __name__ == "__main__":
    main()
