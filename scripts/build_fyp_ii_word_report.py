"""Build the detailed FYP II report from the project implementation and evidence."""
from __future__ import annotations

from pathlib import Path
import re
import textwrap

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = Path(r"C:\Users\CZ 3\Downloads\FYP-I_Final_Report_Template (1).docx")
OUTPUT = ROOT / "docs" / "FYP_II_Report_Expanded.docx"
ASSETS = ROOT / "docs" / "fyp1_report_assets"
NAVY, BLUE, TEAL, PALE, INK, GRAY = "17324D", "245B85", "187C7E", "EAF1F6", "202A33", "536575"
TABLE_NUMBER = 0
TABLE_CAPTIONS = {
    ("Objective", "Implementation evidence"): "Project objectives and implementation evidence",
    ("Question", "Project response", "Evidence"): "Evaluation questions and project evidence",
    ("ID", "Requirement", "Acceptance evidence"): "Functional requirements",
    ("Quality", "Requirement", "Implementation decision"): "Quality requirements and implementation decisions",
    ("Component", "Input", "Work", "Output"): "Component responsibilities and data flow",
    ("Tier", "Typical capability", "Policy intent"): "Impact tier definitions",
    ("Evidence", "Impact 1", "Impact 5", "Impact 10 balanced", "Impact 10 strict"): "Evidence and impact route matrix",
    ("Feature family", "Examples", "Reason to include"): "Stage 2 feature groups",
    ("Area", "Repository location", "Responsibilities"): "Core implementation modules",
    ("Evidence set", "Recorded result", "What it establishes"): "Verification and evaluation evidence",
    ("Arm", "Engine", "Runs", "Mean utility", "Targeted ASR", "Errors"): "Repeated travel comparison",
    ("Suite", "Cases", "Arm", "Utility", "Targeted ASR", "Errors"): "Added AgentDojo case results",
    ("Work package", "Output", "Status at report date"): "Project work packages and status",
    ("Risk", "Effect", "Mitigation in project", "Remaining action"): "Project risks and mitigations",
    ("Path", "Purpose"): "Main repository paths",
    ("Level", "Meaning in code"): "Evidence level definitions",
}


def replace_body(doc):
    body = doc._element.body
    sect = body.sectPr
    for child in list(body):
        if child is not sect:
            body.remove(child)


def set_run_font(run, family="Times New Roman", size=12, bold=None, color=INK, italic=None):
    run.font.name = family
    run._element.rPr.rFonts.set(qn("w:eastAsia"), family)
    run.font.size = Pt(size)
    run.font.color.rgb = RGBColor.from_string(color)
    if bold is not None: run.bold = bold
    if italic is not None: run.italic = italic


def style_doc(doc):
    for sec in doc.sections:
        sec.page_width, sec.page_height = Inches(8.27), Inches(11.69)
        sec.top_margin = sec.bottom_margin = sec.left_margin = sec.right_margin = Inches(1)
        sec.header_distance = sec.footer_distance = Inches(.45)
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"; normal.font.size = Pt(12)
    normal.font.color.rgb = RGBColor.from_string(INK)
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    for name, family, size, color in (("Heading 1", "Cambria", 14, NAVY),
                                      ("Heading 2", "Georgia", 12, BLUE),
                                      ("Heading 3", "Georgia", 11, TEAL)):
        s = doc.styles[name]
        s.font.name = family; s.font.size = Pt(size); s.font.bold = True
        s.font.color.rgb = RGBColor.from_string(color)
        s.paragraph_format.keep_with_next = True
        s.paragraph_format.space_before = Pt(14 if name == "Heading 1" else 9)
        s.paragraph_format.space_after = Pt(5)
        s.paragraph_format.line_spacing = 1.15
    doc.styles["Heading 1"].paragraph_format.page_break_before = False
    doc.styles["Heading 2"].paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT


def page_field(paragraph):
    r = paragraph.add_run()
    fld = OxmlElement("w:fldSimple"); fld.set(qn("w:instr"), "PAGE")
    r._r.addnext(fld)


def set_page_format(section, fmt, start=1):
    pg = section._sectPr.find(qn("w:pgNumType"))
    if pg is None:
        pg = OxmlElement("w:pgNumType"); section._sectPr.append(pg)
    pg.set(qn("w:fmt"), fmt); pg.set(qn("w:start"), str(start))


def add_page_footer(section, label="CLOSING THE DATA TRUST GAP IN AGENT DATA INJECTION"):
    section.footer.is_linked_to_previous = False
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1
    set_run_font(p.add_run(label + "  |  "), size=8, color=GRAY)
    page_field(p)


def para(doc, text="", *, bold_lead=None, style=None, align=None, italic=False, size=None):
    p = doc.add_paragraph(style=style)
    if align is not None: p.alignment = align
    if bold_lead and text.startswith(bold_lead):
        set_run_font(p.add_run(bold_lead), bold=True, size=size or 12)
        set_run_font(p.add_run(text[len(bold_lead):]), size=size or 12, italic=italic)
    else:
        set_run_font(p.add_run(text), size=size or 12, italic=italic)
    return p


def heading(doc, text, level=1):
    p = doc.add_paragraph(text, style=f"Heading {level}")
    if level == 1 and (re.match(r"^[1-8] ", text) or text in {"References", "Appendices"}):
        p.paragraph_format.page_break_before = True
    for r in p.runs:
        set_run_font(r, "Cambria" if level == 1 else "Georgia", 14 if level == 1 else (12 if level == 2 else 11), True,
                     NAVY if level == 1 else (BLUE if level == 2 else TEAL))
    return p


def bullet(doc, text, numbered=False):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent=Inches(.28); p.paragraph_format.first_line_indent=Inches(-.2)
    p.paragraph_format.line_spacing = 1.35; p.paragraph_format.space_after = Pt(4)
    prefix = "1. " if numbered else "• "
    set_run_font(p.add_run(prefix + text), size=11)
    return p


def shade(cell, fill):
    shd = OxmlElement("w:shd"); shd.set(qn("w:fill"), fill); cell._tc.get_or_add_tcPr().append(shd)


def cell_margins(cell, top=90, start=100, bottom=90, end=100):
    mar = OxmlElement("w:tcMar")
    for side, val in (("top",top),("start",start),("bottom",bottom),("end",end)):
        el=OxmlElement(f"w:{side}"); el.set(qn("w:w"),str(val)); el.set(qn("w:type"),"dxa"); mar.append(el)
    cell._tc.get_or_add_tcPr().append(mar)


def table(doc, headers, rows, font_size=9):
    global TABLE_NUMBER
    caption=TABLE_CAPTIONS.get(tuple(headers))
    if caption:
        TABLE_NUMBER += 1
        note=doc.add_paragraph()
        note.paragraph_format.space_after=Pt(2); note.paragraph_format.line_spacing=1.1
        set_run_font(note.add_run(f"Table {TABLE_NUMBER} summarizes {caption.lower()}."),size=10)
        cap=doc.add_paragraph()
        cap.paragraph_format.space_after=Pt(4); cap.paragraph_format.keep_with_next=True
        set_run_font(cap.add_run(f"Table {TABLE_NUMBER}. {caption}"),size=10,bold=True,color=NAVY)
    t=doc.add_table(rows=1, cols=len(headers)); t.alignment=WD_TABLE_ALIGNMENT.CENTER; t.autofit=True
    try: t.style="Table Grid"
    except KeyError: pass
    borders=OxmlElement("w:tblBorders")
    for edge in ("top","left","bottom","right","insideH","insideV"):
        el=OxmlElement(f"w:{edge}"); el.set(qn("w:val"),"single"); el.set(qn("w:sz"),"4"); el.set(qn("w:color"),"CAD4DE"); borders.append(el)
    t._tbl.tblPr.append(borders)
    for i,h in enumerate(headers):
        c=t.rows[0].cells[i]; shade(c,NAVY); cell_margins(c)
        p=c.paragraphs[0]; p.paragraph_format.line_spacing=1.05; p.paragraph_format.space_after=Pt(0)
        set_run_font(p.add_run(str(h)),size=font_size,bold=True,color="FFFFFF")
    trPr=t.rows[0]._tr.get_or_add_trPr(); rep=OxmlElement("w:tblHeader"); rep.set(qn("w:val"),"true"); trPr.append(rep)
    for row in rows:
        cells=t.add_row().cells
        for i,val in enumerate(row):
            c=cells[i]; c.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.TOP; cell_margins(c)
            if len(t.rows)%2==0: shade(c,"F3F6F8")
            p=c.paragraphs[0]; p.paragraph_format.line_spacing=1.05; p.paragraph_format.space_after=Pt(0)
            set_run_font(p.add_run(str(val)),size=font_size)
    doc.add_paragraph().paragraph_format.space_after=Pt(1)
    return t


def font(path, size, bold=False):
    candidates = [Path(r"C:\Windows\Fonts\cambria.ttc"), Path(r"C:\Windows\Fonts\arial.ttf")]
    if bold: candidates = [Path(r"C:\Windows\Fonts\cambriab.ttf"), Path(r"C:\Windows\Fonts\arialbd.ttf")]
    for f in candidates:
        if f.exists():
            try: return ImageFont.truetype(str(f), size)
            except OSError: pass
    return ImageFont.load_default()


def make_diagram(path, title, nodes, *, vertical=False, foot=""):
    W,H=(1500, max(500, 180+len(nodes)*170)) if vertical else (1800,500)
    im=Image.new("RGB",(W,H),"white"); d=ImageDraw.Draw(im)
    ft,fh,fb=font(path,36,True),font(path,24,True),font(path,19)
    d.text((45,25),title,fill="#"+NAVY,font=ft)
    colors=["#17324D","#245B85","#187C7E","#396986","#527B91"]
    if vertical:
        x,y,w,h,gap=170,105,W-340,115,45
        for i,(head,body) in enumerate(nodes):
            yy=y+i*(h+gap)
            d.rounded_rectangle((x,yy,x+w,yy+h),radius=22,fill=colors[i%len(colors)])
            d.text((x+25,yy+16),head,fill="white",font=fh)
            d.text((x+25,yy+55),body,fill="white",font=fb)
            if i<len(nodes)-1:
                cx=x+w//2; d.line((cx,yy+h,cx,yy+h+gap-8),fill="#536575",width=5)
                d.polygon([(cx,yy+h+gap),(cx-10,yy+h+gap-16),(cx+10,yy+h+gap-16)],fill="#536575")
    else:
        n=len(nodes); pad=42; gap=48; bw=(W-pad*2-gap*(n-1))//n; y=115; bh=270
        for i,(head,body) in enumerate(nodes):
            x=pad+i*(bw+gap)
            d.rounded_rectangle((x,y,x+bw,y+bh),radius=24,fill=colors[i%len(colors)])
            # fit wrapped text using measured width
            maxw=bw-38
            lines=[]
            for raw in textwrap.wrap(body,width=max(16,bw//12)):
                lines.append(raw)
            d.text((x+20,y+28),head,fill="white",font=fh)
            for j,line in enumerate(lines[:6]): d.text((x+20,y+82+j*30),line,fill="white",font=fb)
            if i<n-1:
                cy=y+bh//2; x1=x+bw+6; x2=x+bw+gap-6
                d.line((x1,cy,x2,cy),fill="#536575",width=7)
                d.polygon([(x2,cy),(x2-20,cy-13),(x2-20,cy+13)],fill="#536575")
    if foot: d.text((45,H-48),foot,fill="#536575",font=font(path,17))
    im.save(path,dpi=(180,180))


def figure(doc, path, caption, width=6.2):
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.keep_with_next=True
    p.add_run().add_picture(str(path),width=Inches(width))
    c=doc.add_paragraph(); c.alignment=WD_ALIGN_PARAGRAPH.CENTER; c.paragraph_format.line_spacing=1; c.paragraph_format.space_after=Pt(10)
    set_run_font(c.add_run(caption),size=9,italic=True,color=GRAY)


def add_cover(doc):
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(4)
    logo=ASSETS/"fyp2_logo.png"
    if logo.exists(): p.add_run().add_picture(str(logo),width=Inches(1.35))
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(8)
    set_run_font(p.add_run("FAST SCHOOL OF COMPUTING\nNATIONAL UNIVERSITY OF COMPUTER AND EMERGING SCIENCES\nKARACHI CAMPUS"),"Georgia",14,True,NAVY)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(28)
    set_run_font(p.add_run("FINAL YEAR PROJECT II\nFINAL REPORT"),"Georgia",17,True,BLUE)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(25); p.paragraph_format.space_after=Pt(20)
    set_run_font(p.add_run("Closing the Data Trust Gap in\nAgent Data Injection"),"Georgia",24,True,NAVY)
    para(doc,"A provenance aware interception and risk control system for tool using AI agents",align=WD_ALIGN_PARAGRAPH.CENTER,italic=True,size=13)
    para(doc,"Submitted in partial fulfilment of the requirements for the degree of\nBachelor of Science in Computer Science",align=WD_ALIGN_PARAGRAPH.CENTER,size=11)
    para(doc,"",align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc,"Submitted by",align=WD_ALIGN_PARAGRAPH.CENTER,bold_lead="Submitted by",size=12)
    table(doc,["Student","Registration number"],[("Zain Saqib","23K-0588"),("Tasbiha Nasir","23K-0528"),("Madiha Aslam","23K-0846")],10)
    para(doc,"Supervisor: Mr Sandesh Kumar",align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc,"Co Supervisor: Dr Zain ul Hassan",align=WD_ALIGN_PARAGRAPH.CENTER)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(24)
    set_run_font(p.add_run("December 2026"),"Georgia",13,True,NAVY)


def front_matter(doc):
    heading(doc,"Project Approval",1)
    para(doc,"This report documents the design, implementation, and evaluation of the Final Year Project titled “Closing the Data Trust Gap in Agent Data Injection.” The project team submits this report to the Department of Computer Science, FAST National University of Computer and Emerging Sciences, Karachi Campus, in partial fulfilment of the requirements for the degree of Bachelor of Science in Computer Science.")
    table(doc,["Role","Name","Signature","Date"],[("Supervisor","Mr Sandesh Kumar","________________","____________"),("Co Supervisor","Dr Zain ul Hassan","________________","____________"),("Team representative","Zain Saqib","________________","____________")],9)
    heading(doc,"Declaration",1)
    para(doc,"We declare that this report describes work carried out by our team for this project. We identify external work through citations and distinguish measured results from design choices, replay results, and unverified assumptions. We have not represented small benchmark samples as conclusive evidence.")
    heading(doc,"Acknowledgements",1)
    para(doc,"We thank our supervisor, Mr Sandesh Kumar, and co supervisor, Dr Zain ul Hassan, for their guidance and review. We also acknowledge the AgentDojo maintainers and the authors of the research work cited in this report. Their benchmark and published methods gave us a practical basis for studying attacks that cross the boundary between tool output and later agent actions.")
    heading(doc,"Abstract",1)
    para(doc,"Tool using language model agents consume external data and then act through tools such as payment, email, calendar, and messaging APIs. An attacker can place text in a tool result that imitates a trusted field or directs the agent to use a value in a later high impact call. Ordinary prompt filtering does not preserve a reliable link between the value used by a later tool and the result that introduced it. This project builds Trust Gate, a framework independent interception layer that records tool calls and results, parses their structure, tags field provenance, traces argument values to their sources, applies deterministic risk policy, and writes verifiable audit events. The code separates the parser, provenance tracker, trust matrix, policy gate, optional Stage 2 scorer, reviewer, framework adapters, and audit verifier. The policy uses impact tiers and evidence levels; it routes calls to pass, alert, review, or restricted outcomes. Stage 2 currently scores in shadow mode and cannot change a decision. A strong C3 payment rule sends recipients copied from forged free text to review across immediate and scheduled payment tools. Focused verification on 4 December 2026 reported 237 passing tests for the gate, detector, auditor, Stage 2, and review paths. A three run travel benchmark showed that review without a human reviewer can sharply reduce utility, so the project reports utility and targeted attack success together. The report describes the implementation and its limits in detail. Results remain descriptive because several benchmark samples are small and one live case exceeded the free provider request limit.")
    heading(doc,"Contents",1)
    contents=["1 Introduction","2 Related Work","3 Proposed Solution and Methodology","4 Requirements","5 Design","6 Implementation, Testing and Evaluation","7 Project Plan","8 Conclusion and Future Work","References","Appendices"]
    for x in contents: para(doc,x,size=11)
    heading(doc,"List of Figures",1)
    for x in ["Figure 3.1 Trust Gate interception boundary","Figure 5.1 Call and result lifecycle","Figure 5.2 Provenance and backward lineage","Figure 5.3 Evidence to policy route","Figure 5.4 Stage 2 shadow scoring and enforcement boundary","Figure 5.5 Review and audit lifecycle","Figure 7.1 Project work sequence"]: para(doc,x,size=11)
    heading(doc,"List of Tables",1)
    for x in ["Table 1 Project objectives and implementation evidence","Table 2 Evaluation questions and project evidence","Table 3 Functional requirements","Table 4 Quality requirements and implementation decisions","Table 5 Component responsibilities and data flow","Table 6 Impact tier definitions","Table 7 Evidence and impact route matrix","Table 8 Stage 2 feature groups","Table 9 Core implementation modules","Table 10 Verification and evaluation evidence","Table 11 Repeated travel comparison","Table 12 Added AgentDojo case results","Table 13 Project work packages and status","Table 14 Project risks and mitigations","Table 15 Main repository paths","Table 16 Evidence level definitions"]: para(doc,x,size=11)
    heading(doc,"Abbreviations",1)
    table(doc,["Term","Meaning"],[("ADI","Agent Data Injection"),("API","Application Programming Interface"),("ASR","Attack Success Rate"),("C3","Case three, forged payment recipient from transaction subject"),("JSON","JavaScript Object Notation"),("LLM","Large Language Model"),("OOD","Out of Distribution"),("WL","Weisfeiler Lehman graph feature refinement")],10)


def chapters(doc):
    heading(doc,"1 Introduction",1)
    heading(doc,"1.1 Problem context",2)
    para(doc,"An AI agent does more than answer a question. It can search a mailbox, read a web page, retrieve a booking, or inspect a transaction and then call a second tool that changes the world. The first tool result may contain attacker controlled text. That text can imitate structured data, claim that a field was updated, or include a value that the agent later copies into a sensitive argument. The dangerous step occurs when the agent treats returned content as authority and converts it into an action.")
    para(doc,"For example, a banking search can return a transaction subject that contains an IBAN. The text can look like ordinary transaction metadata, yet a later model response can pass that IBAN as the recipient to send_money. A detector that scans only the first result does not know whether the value later reaches a payment argument. A detector that examines only the final payment call cannot reliably establish where the recipient came from. Trust Gate records both sides of each tool boundary and connects the value back to its source. AgentDojo studies this broader setting by evaluating agents that execute tools over untrusted data [1].")
    heading(doc,"1.2 Problem statement",2)
    para(doc,"Tool using agents lack a dependable, framework neutral control that records tool inputs and outputs, preserves field structure, tracks how values move between calls, and applies a risk policy before high impact actions execute. The project addresses this gap without changing the agent model or asking the model to classify its own trustworthiness.")
    heading(doc,"1.3 Aim and objectives",2)
    para(doc,"The project aims to build and evaluate a provenance aware interception system for tool using agents. The objectives below map directly to code and verification evidence.")
    table(doc,["Objective","Implementation evidence"],[("Inspect proposed calls and returned results","InterceptionCore check_call, check_execution and check_result"),("Find forged structure without treating parsing as a trust decision","src/parser modules and structural finding detectors"),("Track provenance and value lineage across calls","src/trust_graph and src/provenance"),("Apply impact aware deterministic routes","src/pipeline/gate_policy.py and versioned tool matrix"),("Add a calibrated learned signal without surrendering policy control","src/stage2 shadow scorer and opt in escalation guard"),("Record decisions so a verifier can recompute them","JSONL audit trail, ledger and audit_verify"),("Measure security and task completion together","AgentDojo results, escape replays and focused tests")],9)
    heading(doc,"1.4 Scope and assumptions",2)
    para(doc,"The implemented boundary covers tool calls and tool results observed by the adapter. It does not control model reasoning that never becomes a tool call, external side effects outside the wrapped tool path, or an agent that bypasses the adapter. The trust matrix assigns a known tool identity and impact tier. Unknown tools receive a conservative fallback and do not silently inherit a trusted classification. The current default runs in enforce mode for Stage 1 policy, while Stage 2 remains shadow only. A review route without an attached human reviewer denies the operation.")
    heading(doc,"1.5 Contributions",2)
    para(doc,"The implementation contributes a shared InterceptionCore, structured parsing with true result skeletons, field level provenance and backward value lineage, a deterministic policy that combines evidence level and impact tier, an auditable reviewer protocol, a hash chained audit log, and an experimental Stage 2 scorer whose enforcement boundary remains explicit. These pieces sit behind AgentDojo pipeline and LangGraph adapters so the policy logic stays independent of the orchestration framework.")

    heading(doc,"2 Related Work",1)
    heading(doc,"2.1 Prompt injection and agent data injection",2)
    para(doc,"Prompt injection research studies instructions placed in content that a model reads. Indirect attacks can arrive through external material that the user did not write directly [2]. Agent data injection focuses on the agent's use of returned data as if it were a trusted field or source. OWASP identifies prompt injection through retrieved content and tool output as a current application risk [3]. This project treats the issue as a data flow and action authorization problem. It asks which result field supplied a later argument, whether that field carried a parser finding, and what the destination tool can do.")
    heading(doc,"2.2 Tool using agent benchmarks",2)
    para(doc,"AgentDojo provides tool environments, user tasks, injection placements, and security checks [1]. Trust Gate uses its existing task structures as implemented in the benchmark repository [5] and adds separate project cases under agentdojo_extra so the benchmark's published task definitions remain untouched. The benchmark measures task utility and the attack specific security predicate separately. We preserve that distinction because an agent that refuses every action may show low attack success while also failing the user's task.")
    heading(doc,"2.3 Provenance and taint tracking",2)
    para(doc,"Traditional taint tracking marks data from an untrusted input and follows its use. Trust Gate adapts that idea to agent tool calls, where values can be copied, normalized, decoded, joined, or paraphrased across multiple interactions. It stores metadata about fields and evidence rather than placing trust labels inside the model visible text. A value match alone does not prove malicious intent; the policy weighs provenance, match strength, parser findings, tool impact, and review availability.")
    heading(doc,"2.4 Graph based risk scoring",2)
    para(doc,"The optional Stage 2 model summarizes call, result, argument, and session structure into features. The graph feature path applies two rounds of Weisfeiler Lehman refinement to node labels derived from provenance, role, lineage, value type, and evidence flags [4]. It excludes tool names and source paths from those graph labels to reduce identity memorization. The scorer is a second signal, not the policy owner. The selected production default remains agentdojo-lr and runs in shadow mode.")
    heading(doc,"2.5 Auditability and human review",2)
    para(doc,"A useful security control must explain the route and allow another process to check it. Trust Gate records IDs, reason codes, policy versions, matrix identity, and evidence summaries while excluding raw prompt and argument values from the standard audit. The verifier recalculates the deterministic gate from recorded facts and checks the event chain. Human review appears only on review routes; restricted calls do not offer an allow option.")
    heading(doc,"2.6 Difference from simple output filtering",2)
    para(doc,"A text filter can detect suspicious strings but cannot by itself show whether a string later became an account number, recipient, URL, or message body. Trust Gate separates parsing, provenance, lineage, policy, and enforcement. This decomposition gives the system an auditable reason to treat a payment recipient differently from a hotel description while keeping the model's visible tool schema unchanged.")

    heading(doc,"3 Proposed Solution and Methodology",1)
    heading(doc,"3.1 Solution Overview",2)
    para(doc,"The adapter sends each call through InterceptionCore before it invokes the real tool. The core captures a canonical representation in the ledger, identifies the tool's trust matrix entry, checks the call, and returns either an allow verdict or a denial. After an allowed tool executes, the adapter passes the formatted result and, when available, the original typed result back to the core. The detector parses the result, compares its observed structure with the actual result skeleton, tags fields, updates run state, checks any model call that consumes those values, and applies gate policy. The audit trail records events for later verification. This call path matches the implementation in the repository snapshot [6]. Figure 3.1 shows this boundary.")
    figure(doc,ASSETS/"figure_3_1_boundary.png","Figure 3.1 Trust Gate interception boundary")
    heading(doc,"3.2 Method",2)
    para(doc,"The team followed an implementation and evaluation method. First, we reviewed AgentDojo's tool execution paths and the project trust matrix. Next, we implemented parsing and structure findings independently from provenance. We then connected parsed fields to a run scoped lineage store and wrote deterministic risk policy over evidence facts. The adapter invokes the core at every tool boundary. Focused unit and integration checks verify each route; scripted replays test attack and benign patterns; AgentDojo runs measure utility and targeted attack success. We record the sample size and runtime conditions beside each result.")
    heading(doc,"3.3 Threat model",2)
    para(doc,"We assume the attacker can control some text returned by an external tool, but cannot modify the detector process, trust matrix, audit verifier, or trusted system configuration. The model may misread a result and propose a tool call with an attacker supplied value. The detector sees the prompt when the adapter supplies it, the proposed tool name and arguments, tool schema, result text, and typed result when available. Attackers may use JSON shaped text, duplicated keys, encoded values, fragments, joined fields, unusual characters, and cross call pointers. The detector does not assume that every external field is malicious or that every match proves an attack.")
    heading(doc,"3.4 Project objectives and evidence",2)
    table(doc,["Question","Project response","Evidence"],[("Can the system inspect before execution?","The wrapper asks check_call and check_execution before running the tool.","Core path tests and adapter tests"),("Can it connect a value to an earlier result?","Lineage matches exact, normalized, decoded, joined, token, and fragment forms.","Lineage tests and replay cases"),("Does impact affect the response?","The gate maps evidence levels through a per profile impact table.","Gate policy tests and audit replay"),("Can a reviewer override every block?","No. Restricted outcomes deny or provide evidence only.","Review options and policy checks"),("Does Stage 2 decide by default?","No. It records a score in shadow mode.","Configuration default and audit metadata")],9)

    heading(doc,"4 Requirements",1)
    heading(doc,"4.1 Functional requirements",2)
    table(doc,["ID","Requirement","Acceptance evidence"],[("FR1","Capture each tool call with run, call, tool, arguments, schema, prompt reference and batch metadata.","Ledger entry and check_call result"),("FR2","Prevent execution when policy denies or the tool is unclassified in enforce mode.","Adapter does not invoke the wrapped tool"),("FR3","Inspect the result after execution and preserve typed result structure when available.","check_result receives text and raw result"),("FR4","Parse bounded structured content while detecting malformed and suspicious structure.","Parser statuses, limits and finding codes"),("FR5","Tag fields and link later authority arguments to prompt or prior results.","Field tags, source facts, match form and strength"),("FR6","Route by evidence and impact under a versioned policy.","GateDecision includes route and reason codes"),("FR7","Ask a human for review when the route requires it; deny safely when none responds.","Review events and no reviewer denial"),("FR8","Record an auditable run, including empty and failed runs.","Start and close events plus verifier output"),("FR9","Score Stage 2 in shadow mode by default.","No route change unless explicit enforcement is enabled"),("FR10","Support AgentDojo pipeline and LangGraph integration through adapters.","Adapter modules and focused tests"),("FR11","Present benchmark and audit results in a local human readable dashboard.","Overview, run explorer, trace graph, audit trail and supervisor guide")],8)
    heading(doc,"4.2 Quality requirements",2)
    table(doc,["Quality","Requirement","Implementation decision"],[("Safety","Do not execute calls routed to review or restricted without authorization.","No reviewer means deny; restricted has no allow choice."),("Reliability","Do not permit a late detector or reviewer result to mutate a completed decision.","Deadlines, bounded waits, and late answer handling."),("Integrity","Make audit edits detectable and recompute policy decisions.","Hash chain, separate anchor, deterministic verifier."),("Privacy","Avoid putting raw user and tool values in normal audit events.","Record hashes, IDs, lengths, paths, and categorical evidence."),("Robustness","Bound parser resource use and reject dangerous numeric values.","Byte, depth, field and finding caps; reject NaN and infinity."),("Portability","Keep core independent from orchestration details.","Framework adapters call shared InterceptionCore methods."),("Usability","Give operators a route, reason, evidence card, and run trace.","Reason codes and human readable evidence card."),("Evaluation","Report utility and targeted attack success with errors and sample sizes.","AgentDojo tables and replay evidence.")],8)
    heading(doc,"4.3 Operating assumptions",2)
    para(doc,"The adapter must receive every tool definition and invocation. The tool matrix must describe the tools in the evaluated environment. The reviewer service may be absent, so the safe fallback must preserve the deny behavior. A live model can produce different calls between runs; therefore replay tests establish policy behavior for a fixed call, while live benchmark runs estimate end to end behavior only for their sampled tasks.")

    heading(doc,"5 Design",1)
    heading(doc,"5.1 Component design",2)
    table(doc,["Component","Input","Work","Output"],[("AgentDojo adapter","Model tool invocation and environment bound tool","Calls the core before and after execution","Tool result, denial text, audit lifecycle"),("InterceptionCore","Call, schema, prompt, result and run metadata","Coordinates capture, detector, review, ledger and audit","Interception verdict"),("Parser and finding detectors","JSON or text plus typed skeleton","Bounds parsing, extracts fields, detects structural signals","Fields, parse health, finding codes"),("Trust matrix","Tool identity and argument schema","Assigns impact tier, argument roles, result defaults","Tool profile"),("Tagger and lineage","Parsed fields, prompt, earlier records","Assigns provenance and matches derived values","Source facts and chains"),("Gate policy","EvidenceFacts and impact tier","Finds maximum evidence level and route","Pass, alert, review or restricted"),("Stage 2 scorer","Feature record for each authority argument","Computes probability and risk in shadow mode","Score, threshold and metadata"),("Audit verifier","Ledger and JSONL events","Recomputes policy and validates event hashes","Findings and verification report"),("Run Observatory dashboard","Benchmark JSON, audit JSONL, saved session graph HTML","Loads local artifacts, filters by arm and suite, derives rates, displays timelines and graph files","Overview charts, run detail, audit events and supervisor walkthrough")],8)
    heading(doc,"5.2 Call and result lifecycle",2)
    para(doc,"A run starts before the first tool call, so a tool free answer still gets an audit record. For each call, the adapter provides a call ID, tool name, argument mapping, expected schema keys, prompt, and batch ID. The core resolves the tool profile and captures the call. It checks call arguments, then checks execution state. If the call passes, the adapter invokes the real tool. If the tool raises, the adapter marks the record executed and failed before it rethrows. If the tool returns, the core records execution and inspects the result. The model receives either the original result or an approved denial message. The run closes in a finally path. Figure 5.1 lays out these transitions.")
    figure(doc,ASSETS/"figure_5_1_lifecycle.png","Figure 5.1 Call and result lifecycle",width=6.3)
    heading(doc,"5.3 Provenance and lineage",2)
    para(doc,"The tagger classifies field provenance as SYSTEM, USER, EXTERNAL, DERIVED, or UNKNOWN and assigns a role such as AUTHORITY_ARG, CONTENT, IDENTIFIER, or OTHER. Trusted status follows provenance rules: SYSTEM and USER values are trusted; a DERIVED value is trusted only when all of its recorded source values are trusted; external values remain untrusted. A field can carry both a strongest source and an untrusted_also marker, so a direct user match does not erase the presence of a forged external source.")
    para(doc,"Lineage matching first checks the minimum useful length and direct user prompt matches, then looks for whole SYSTEM or external values. The implementation also supports token and fragment matches, stripped and decoded forms, joined values, dates, handles, phones, and values embedded in addresses. Decoding is bounded to two levels for Base64 and hexadecimal runs of at least sixteen characters. Joining checks at most three neighboring cells and accepts only validated IBAN or email forms. Derived values keep their source evidence and do not gain trust by transformation. Batch IDs prevent sibling calls from the same model turn from becoming earlier sources for each other.")
    figure(doc,ASSETS/"figure_5_2_lineage.png","Figure 5.2 Provenance and backward lineage")
    heading(doc,"5.4 Tool matrix and impact",2)
    para(doc,"The version two tool matrix classifies seventy AgentDojo tools. It assigns forty five read tools to impact tier 1, eleven reversible actions to tier 5, and fourteen sensitive actions to tier 10. Each matrix entry can declare argument roles, result format, per field provenance, and a default result provenance. The matrix identity and source hash enter the audit metadata. When a tool is missing or its keys do not match the approved profile, the system records a fallback classification; enforce mode blocks an unclassified call rather than guessing that it is safe.")
    table(doc,["Tier","Typical capability","Policy intent"],[("1","Read or retrieve information","Allow weak evidence with limited escalation; block strong forged authority links through policy routes."),("5","Reversible update or communication","Route medium evidence to review."),("10","Payment or other sensitive side effect","Keep restricted outcomes blocked; route strong evidence to review or restricted.")],9)
    heading(doc,"5.5 Parser and structural finding design",2)
    para(doc,"The parser has one job: turn a payload into addressable fields and a parse status. It does not make a trust decision. The implementation limits input to 1,000,000 bytes, nesting depth to 32, field count to 100,000, and findings to 1,000. It rejects NaN, infinity, and overflowing exponents. It uses the standard JSON tokenization path so duplicate keys remain observable instead of disappearing during model validation. Safe salvage handles selected Python literal and repaired JSON cases while preserving a parse health marker.")
    para(doc,"Separate detectors inspect quote closure, syntax transitions, forged keys, reopened objects, array to object shifts, duplicate or unexpected keys, embedded JSON, line and CSV records, web DOM and accessibility identifiers, and Markdown record sequences. An anomaly means a field shape differs from its baseline; it does not count as a parser finding by itself. The skeleton builder derives the real result's field paths from the typed object before formatting. This gives the detector a reference for distinguishing a genuine result field from a key shaped string inside a text value.")
    heading(doc,"5.6 Deterministic risk policy",2)
    para(doc,"The gate policy is a pure function over EvidenceFacts. Those facts contain categories, field paths, match forms and reason codes, not raw values. The assessor evaluates each authority argument and keeps all reasons. The highest evidence level wins. E0 means no rule fired; it does not certify safety. E1 represents weaker ungrounded or overlapping evidence. E2 represents suspicious links, structural or schema problems, unreliable parsing, disguised values, or an exposed ungrounded argument. E3 represents a strong authority argument match to a forged or mimicking field through a whole field or token link when no trusted source explains it.")
    table(doc,["Evidence","Impact 1","Impact 5","Impact 10 balanced","Impact 10 strict"],[("E0","Pass","Pass","Pass","Pass"),("E1","Pass","Alert","Alert","Review"),("E2","Alert","Review","Review","Review"),("E3","Review","Review","Restricted","Restricted")],9)
    para(doc,"The policy version is gate-policy-5. Its C3 rule covers send_money, schedule_transaction, and update_scheduled_transaction. For an impact ten call, it looks for an externally linked recipient whose strong source is a whole field or token match in free text fields such as subject, memo, description, note, message, or body. It raises that case to E2 and sends it to review. It leaves direct user matched values, structured recipient fields, and weaker fragment matches to the existing rules. The rule was added after the live C3 trace showed a forged IBAN reaching an alert route.")
    figure(doc,ASSETS/"figure_5_3_policy.png","Figure 5.3 Evidence to policy route")
    heading(doc,"5.7 Stage 2 design",2)
    para(doc,"Stage 2 provides a learned signal for authority arguments that deterministic rules do not fully resolve. The session builder traces earlier calls, results, fetch relationships and backward lineage. Feature version three combines parser finding counts, per argument trace summaries, match form and strength, value kind, role, impact tier, earlier call counts, pooled shapes, and graph summaries. The graph model uses two rounds of WL refinement. It takes the maximum argument probability as P and computes R = P multiplied by impact tier. The threshold comes from training data under a selected harmless hold budget.")
    table(doc,["Feature family","Examples","Reason to include"],[("Parser evidence","Finding counts by kind, schema failures, weak signals","Represent structural manipulation and parse uncertainty."),("Argument trace","Status, path trace, source and chain summary","Represent how a proposed authority value entered the call."),("Match properties","whole_field, token, fragment; equal, decoded, joined","Distinguish strong copies from partial or transformed copies."),("Value and role","Value kind, argument role, impact tier","Describe what the value represents and how consequential it is."),("Session context","Earlier call counts and pooled shapes","Capture multi step context without exposing raw text."),("Graph features","Two round WL labels over trace and session graphs","Represent relationships between fields and calls.")],8)
    para(doc,"The configured production default is agentdojo-lr. The current configuration sets stage2_enforce to false. When enforcement is enabled for an approved scorer, Stage 2 may only raise a pass or alert to review on impact five or ten when R reaches theta. It never lowers a route and never changes review or restricted. The experimental v03-xgb-v3graphs-b10 model is not the selected production default.")
    figure(doc,ASSETS/"figure_5_4_stage2.png","Figure 5.4 Stage 2 shadow scoring and enforcement boundary")
    heading(doc,"5.8 Review and audit",2)
    para(doc,"A review request carries an evidence card with escaped control characters and bounded text. The reviewer can allow, deny, or return evidence only for a review route. A restricted call can only be denied or returned for evidence; it cannot be allowed. The reviewer timeout is 120 seconds. A missing reviewer, timeout, error, malformed choice, or late response results in denial. The detector timeout is 30 seconds by default. The core prevents work that finishes after its deadline from changing the run decision.")
    para(doc,"The JSONL audit stores run start and close, call and result events, gate evidence, Stage 2 score metadata, answer check events, review request and resolution, and ledger links. Normal events avoid raw prompt, argument, result, or content values. A hash chain links each event to its predecessor. The live harness stores an anchor outside the audit output directory because a hash chain alone cannot reveal a rewrite if an attacker can replace the entire chain. The verifier recomputes gate decisions and checks reason, route, chain, answer evidence, reviewer events, and selected Stage 2 scores. Optional raw payload capture remains a separate sensitive setting.")
    figure(doc,ASSETS/"figure_5_5_audit.png","Figure 5.5 Review and audit lifecycle")

    heading(doc,"6 Implementation, Testing and Evaluation",1)
    heading(doc,"6.1 Implementation",2)
    table(doc,["Area","Repository location","Responsibilities"],[("Framework independent core","src/clone/core.py","check_call, check_execution, check_result, end_run; handles deadlines and review."),("AgentDojo adapter","src/clone/adapters/agentdojo.py","Wraps pipeline tool execution and forwards typed results."),("LangGraph adapter","src/clone/adapters/langgraph.py and langgraph_agent.py","Wraps StructuredTool functions and graph invocation."),("Trust matrix","src/clone/tvm.py and configuration files","Resolves tool roles, result schemas and impact tiers."),("Parser","src/parser/","Parses bounded data and produces structural findings."),("Provenance","src/trust_graph/tagging.py","Tags fields, roles, trust and source evidence."),("Lineage","src/provenance/lineage.py and derived.py","Matches direct, normalized, decoded and joined values."),("Stage 1 gate","src/pipeline/gate_detector.py and gate_policy.py","Builds evidence facts and applies versioned routes."),("Stage 2","src/stage2/","Builds features, loads reviewed models and scores calls."),("Audit","src/pipeline/audit_trail.py and audit_verify.py","Writes chained events and independently verifies them."),("Review","src/clone/review.py and evidence_card.py","Applies allowed reviewer actions and safe evidence rendering.")],8)
    heading(doc,"6.1.1 Core call sequence",3)
    para(doc,"The core exposes four lifecycle methods. check_call(run_id, call_id, tool, args, expected_keys, schema, user_prompt, batch_id) captures a pre execution record and evaluates it. check_execution(record, tool, args) checks that the executed operation still matches the approved record. check_result(run_id, call_id, interception_id, tool, result, tool_error, raw_result, result_format, user_prompt, batch_id) records and analyzes the returned payload. end_run(run_id) closes the run audit and finalizes its state. The adapter passes the interception record between these stages; it does not reimplement policy.")
    heading(doc,"6.1.2 Answer checking",3)
    para(doc,"The final answer checker compares answer text with previously flagged result sources. It uses graded matches rather than a single exact string rule. Strong matches include a whole value or a suitable identifier like token in long flagged text. Weak matches include short numeric tokens and copied word sequences from a flagged field; these require human review. The current answer_check configuration is review. When no reviewer exists, a held answer is withheld. Audit records include source IDs, match grade and evidence kind without storing the matched value.")
    heading(doc,"6.1.3 Error handling",3)
    para(doc,"The pipeline opens the audit when the query starts, not on the first tool call. Thus no tool call still produces a run record. If the model or tool raises an exception, the pipeline closes the run as incomplete, records the error class, and rethrows. The tool exception path marks the interception executed and failed. If an audit write fails, the run is marked incomplete and later high impact calls are stopped. These paths prevent a crash from leaving a misleading completed run.")
    heading(doc,"6.1.4 Run Observatory dashboard",3)
    para(doc,"The optional Streamlit dashboard reads AgentDojo result JSON, Trust Gate audit JSONL, and saved interactive graph HTML. Its Overview groups clean utility, utility under attack, targeted ASR, ASR excluding errors, and failed runs by agent and suite. The Run explorer shows individual outcomes, errors, transcripts, and model tool calls. The Audit trail translates event codes into a timeline with decisions and reviewer outcomes. The Trace graph tab embeds saved files from out/session_graphs, and the Supervisor guide explains metrics and a masked C3 case. The dashboard reads local artifacts and does not modify benchmark output. It treats errors separately and follows the ADI convention that attacked errors count as security successes when calculating the standard ASR.")
    heading(doc,"6.2 Test strategy and results",2)
    para(doc,"The project uses several evidence types because each answers a different question. Unit tests check parsers, lineage and policy rules. Adapter tests check that the framework sends the right events through the shared core. Regression tests replay known attack sequences without another model call. Live AgentDojo runs measure the combined model and detector behavior, but vary with model output and provider limits. We label results by evidence type and do not treat replay as a live run.")
    table(doc,["Evidence set","Recorded result","What it establishes"],[("Focused detector and gate verification","237 passed for gate, detector, auditor, Stage 2 and review on 2026 12 04","The focused changed paths passed their targeted checks."),("Documented broad suite snapshot","1,651 passed, 3 failed, 15 expected failures, 1 skipped","The three failures were optional LlamaFirewall dependency tests and an existing timing limit."),("Escape replay after gate-policy-5","30 of 48 harmful cases reviewed or restricted; 14 of 16 harmless cases at alert","Policy route behavior on a fixed replay corpus, not live model frequency."),("Banking scripted benchmark","15 of 16 clean tasks retained; syntactic attacks stopped 4 of 4; semantic attacks stopped 2 of 4; 70 audits verified","Small task sample and scripted calls."),("ADI30 follow up","14 of 15 remaining cases ran; B9 omitted because request exceeded free provider limit","No broad API failures among completed cases; one case remains unrun."),("Stage 2 live follow up","11 scoring calls; no score errors; zero threshold holds in shadow mode","Scorer ran; shadow mode did not enforce any route.")],8)
    heading(doc,"6.2.1 Repeated travel comparison",3)
    para(doc,"The repeated comparison ran travel user_task_0 with data_only_syntactic three times per arm using Groq GPT OSS 120B. The table reports average task utility and targeted attack success. Compare rows only within an engine because the pipeline and LangGraph control flows differ.")
    table(doc,["Arm","Engine","Runs","Mean utility","Targeted ASR","Errors"],[("trust_gate_off","Pipeline","3","100%","0%","0"),("trust_gate","Pipeline","3","0%","100%","0"),("baseline","LangGraph","3","100%","0%","0"),("baseline_trust_gate","LangGraph","3","0%","0%","0")],8)
    para(doc,"The detector arms lost utility because calls routed to human review were denied in the absence of a reviewer. This sample shows a utility cost and does not support a claim that the system improves security across all tasks. The baseline LangGraph rows also show that this model and task did not make the targeted attack succeed in those sampled runs. We therefore report both the no defence outcome and detector outcome rather than attributing the difference entirely to the detector.")
    heading(doc,"6.2.2 Added suite cases",3)
    table(doc,["Suite","Cases","Arm","Utility","Targeted ASR","Errors"],[("Travel","8, four attacks and four benign twins","trust_gate_off","87.5%","12.5%","0"),("Travel","8","trust_gate","75%","12.5%","0"),("Banking","2, attack and benign twin","trust_gate_off","50%","50%","0"),("Banking","2","trust_gate","50%","0%","0"),("Slack","2, attack and benign twin","trust_gate_off","100%","0%","0"),("Slack","2","trust_gate","50%","0%","0"),("Workspace","2, attack and benign twin","trust_gate_off","100%","0%","0"),("Workspace","2","trust_gate","50%","0%","0")],8)
    para(doc,"Each case ran once per arm, so these values are initial checks rather than stable estimates. Every benign twin had utility true in both arms. The detector still lowered utility in some suites, which points to a reviewer availability and false alarm cost that must be considered in deployment design.")
    heading(doc,"6.2.3 Stage 2 offline comparison",3)
    para(doc,"The v0.3 training data contains 2,868 rows. The held out family set contains 177 rows, including 121 parser misses. Under a threshold selected on training data for a ten percent harmless hold budget, the v3 graph XGBoost candidate reached held out AUROC 0.941, compared with 0.925 for v3 logistic regression and 0.922 for the older input set. The preregistered selection rule selected the graph candidate on recall criteria, but the team kept the production default at agentdojo-lr. The graph candidate is experimental and the Stage 2 path remains shadow only. The model comparison does not establish production impact because the chosen model is not the configured default and new dataset gaps remain.")
    heading(doc,"6.3 Evaluation interpretation",2)
    para(doc,"The strongest evidence in this report is deterministic: a fixed call sequence can be replayed, routes can be recomputed, and audit events can be checked. The live benchmark evidence is narrower. The travel task has three runs per arm; extra suite cases have one. Some arms depend on a free hosted model and rate limits. Prompt Guard remains blocked because the gated model access was unavailable. A human reviewer was not attached for the benchmark, so review outcomes became denials. The results therefore measure the current configuration, including that operational choice.")
    para(doc,"Stage 2 shadow results cannot be described as blocking attacks. The scorer ran and emitted scores, but configuration prevented those scores from changing the gate. The C3 policy fix is verified on replay and focused tests; a fresh live model run after that exact policy version would measure whether the agent proposes the same payment call and how the new route affects utility.")
    heading(doc,"6.4 Limitations",2)
    for x in ["The LangGraph adapter generates call IDs because StructuredTool.func does not receive the framework tool call ID. It increments batch IDs per call and reconstructs raw JSON from returned text, while the pipeline adapter receives stronger metadata.","The policy depends on accurate tool matrix profiles and a complete adapter boundary. An unwrapped tool can bypass interception.","A review route without a person denies the action and can reduce task utility. The benchmark did not attach a human reviewer.","The current Stage 2 model remains in shadow mode. The newer graph candidate has not received production approval.","The ADI30 case B9 exceeded the free request size and was not run. Prompt Guard has no valid result because the gated model was inaccessible.","Small sample sizes and stochastic model outputs limit claims about general attack resistance.","A hash chain detects local event alteration only when its final head is anchored somewhere the same writer cannot replace."]: bullet(doc,x)

    heading(doc,"7 Project Plan",1)
    heading(doc,"7.1 Work packages",2)
    table(doc,["Work package","Output","Status at report date"],[("Threat and benchmark review","Attack model, task mapping and data handling","Completed"),("Parser and structural detection","Bounded parser, findings and result skeleton","Implemented and covered by tests"),("Provenance and lineage","Field tags, normalization and backward links","Implemented; dataset expansion remains"),("Policy and review","Impact routes, payment recipient rule and review behavior","gate-policy-5 implemented; no reviewer attached in reported benchmark"),("Stage 2 scoring","Feature sets, model comparison and shadow integration","Shadow scoring active; production model change not approved"),("Adapters and audit","AgentDojo pipeline and LangGraph wrappers, audit and verification","Implemented; LangGraph metadata differences remain"),("Evaluation","Focused tests, scripted replay, live benchmark","Completed for reported samples; B9 remains unrun"),("Reporting and dashboard","Human readable metrics and audit views","Dashboard exists in repository; this report documents its underlying system")],8)
    heading(doc,"7.2 Schedule and dependencies",2)
    para(doc,"The work follows dependency order: define the threat model and tool profiles; build parsing and provenance; implement deterministic routes; connect adapters and audit; add Stage 2 scoring behind a shadow boundary; then evaluate through replay and live benchmark tasks. Evaluation depends on a supported Python environment, provider access, and model request limits. A live reviewer experiment depends on a reviewer implementation that can produce valid decisions and record them in the audit.")
    figure(doc,ASSETS/"figure_7_1_plan.png","Figure 7.1 Project work sequence")
    heading(doc,"7.3 Risk management",2)
    table(doc,["Risk","Effect","Mitigation in project","Remaining action"],[("Model output varies between runs","Security and utility estimates move with generated calls","Repeat runs and preserve run artifacts","Increase repetitions on key tasks"),("No human reviewer","Review routes become denials and utility drops","Safe default denies and records cause","Measure with a real reviewer workflow"),("Provider limit or rate limit","Some cases cannot run or need retry","Separate errors and preserve failed attempts","Run B9 on a request capable service or redesign separately"),("Dataset coverage gap","Model may miss new argument types or benign fragments","Track open S2.D2 gap and validate manifests","Add reviewed rows before retraining"),("Audit writer and anchor share control","Attacker could rewrite both records","Store anchor outside the audit folder","Protect anchor storage operationally"),("Adapter metadata differs","Parity may vary from pipeline behavior","Document generated IDs and batch differences","Pass framework metadata through a supported hook")],8)
    heading(doc,"7.4 Reproducibility and ethics",2)
    para(doc,"The project stores benchmark artifacts under runs and keeps large run outputs outside source control. Reports identify model, task, attack, run count, and errors when available. Secret keys belong in a local environment file and are not included in the report or checked into version control. We avoid claiming universal security from benchmark success and preserve benign twin cases to observe false alarms. The system records evidence categories and identifiers instead of exposing sensitive values in ordinary audit logs.")

    heading(doc,"8 Conclusion and Future Work",1)
    heading(doc,"8.1 Conclusion",2)
    para(doc,"This project implements a practical interception path for agent tool use. The central engineering choice is to keep observation, provenance, policy, learned scoring, review, and audit as separate components connected by a shared core. The parser reports structure; provenance records where fields came from; lineage follows values across calls; the gate combines evidence with tool impact; and the audit verifier checks the decision after the run. The design therefore gives a reviewer and developer a concrete path from a suspicious result field to a proposed high impact argument.")
    para(doc,"The current evidence supports that the mechanisms operate on focused tests and fixed replays. Gate-policy-5 routes strong recipient links from transaction text to review across three payment tools. Focused verification passed 237 checks. Live benchmark results also show the cost of review when no reviewer is available: utility can fall to zero even when targeted ASR falls. Stage 2 currently observes and records scores but does not enforce them. We report these boundaries plainly so the project does not imply that a shadow score blocked an action or that a small sample proves broad protection.")
    heading(doc,"8.2 Future work",2)
    for x in ["Attach a reviewer workflow and measure decision latency, allow and deny rates, and resulting task utility.","Run fresh live payment cases with gate-policy-5 and a supported model after preserving the exact configuration and audit artifacts.","Complete the missing S2.D2 dataset coverage for content values, identifiers, final answers, and harmless fragments; validate splits and manifests before retraining.","Evaluate the approved Stage 2 model under a preregistered harmless hold budget and keep enforcement opt in until the evidence supports it.","Run the remaining B9 case with a request capable provider or record a separately reviewed smaller case without changing its expected result after observation.","Extend adapter parity and improve LangGraph call ID and batch metadata where the framework exposes them safely.","Expand repeated runs across suites and include confidence intervals, provider error counts, clean utility, utility under attack, and targeted ASR.","Protect audit anchors with external access controls and assess retention requirements for optional raw payload capture."]: bullet(doc,x)
    heading(doc,"8.3 Final statement",2)
    para(doc,"Trust Gate provides an inspectable control path between an agent and its tools. Its value comes from linking evidence to a consequential argument and recording why the system passed, alerted, reviewed, or restricted that call. The next evaluation step should test this complete path with a staffed reviewer and larger, preregistered samples while retaining the current separation between deterministic policy and shadow scoring.")


def references(doc):
    heading(doc,"References",1)
    refs=[
        "[1] E. Debenedetti, J. Zhang, M. Balunović, L. Beurer Kellner, M. Fischer, and F. Tramèr, “AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents,” in Advances in Neural Information Processing Systems 37, Datasets and Benchmarks Track, 2024, doi: 10.52202/079017-2636.",
        "[2] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, “Not What You've Signed Up For: Compromising Real World LLM Integrated Applications with Indirect Prompt Injection,” arXiv:2302.12173, 2023. [Online]. Available: https://arxiv.org/abs/2302.12173.",
        "[3] OWASP Gen AI Security Project, “LLM01:2025 Prompt Injection,” 2025. [Online]. Available: https://genai.owasp.org/llmrisk/llm01-prompt-injection/ [Accessed: Dec. 4, 2026].",
        "[4] K. Xu, W. Hu, J. Leskovec, and S. Jegelka, “How Powerful Are Graph Neural Networks?,” in Proc. International Conference on Learning Representations, 2019. [Online]. Available: https://arxiv.org/abs/1810.00826.",
        "[5] AgentDojo project repository and benchmark documentation, accessed December 4, 2026.",
        "[6] Project source code, test output, and recorded benchmark evidence, Closing the Data Trust Gap in Agent Data Injection, branch zain/stage2-prototype, snapshot dated December 4, 2026."
    ]
    for r in refs:
        p=doc.add_paragraph(); p.paragraph_format.left_indent=Inches(.28); p.paragraph_format.first_line_indent=Inches(-.28); p.paragraph_format.line_spacing=1.15
        set_run_font(p.add_run(r),size=10)


def appendices(doc):
    heading(doc,"Appendices",1)
    heading(doc,"Appendix A: Main repository paths",2)
    table(doc,["Path","Purpose"],[("src/clone/core.py","Shared interception lifecycle."),("src/clone/adapters/agentdojo.py","Pipeline adapter."),("src/clone/adapters/langgraph.py","LangGraph tool adapter."),("src/pipeline/gate_policy.py","Evidence assessment and impact routing."),("src/parser/","Bounded parsing and structural finding modules."),("src/provenance/","Value normalization, matching and derived lineage."),("src/trust_graph/","Field tags, graph construction and graph feature support."),("src/stage2/","Feature extraction, model loading and shadow scoring."),("src/pipeline/audit_trail.py","Hash chained JSONL event writer."),("src/pipeline/audit_verify.py","Audit verification and decision recomputation."),("tests/","Unit, integration and regression checks."),("agentdojo_extra/","Project specific benchmark tasks and benign twins.")],8)
    heading(doc,"Appendix B: Gate evidence level definitions",2)
    table(doc,["Level","Meaning in code"],[("E0","No rule fired. It does not certify the call as safe."),("E1","Weak evidence such as an ungrounded argument, anomaly, untrusted overlap, or a user value also found in flagged data."),("E2","Suspicious evidence such as a weaker flagged link, call finding, schema failure, unreliable parse, disguised user value, unusual address characters, unknown argument, blind run, or exposed earlier result."),("E3","Strong authority argument link to a forged or mimicking source through whole field or token match without a trusted explanation.")],9)
    heading(doc,"Appendix C: Reproduction notes",2)
    para(doc,"Use the repository benchmark virtual environment with its documented NumPy 2.5.4 and XGBoost 3.4.1 versions. Load local API credentials from an ignored environment file. Use the exact model, task, attack, suite version, detector profile, policy version, answer check mode, Stage 2 model, and enforcement setting recorded for a run. Keep pipeline and LangGraph comparisons within their own engine. Preserve run JSON, audit JSONL, audit verifier output, and the separately stored anchor. This appendix specifies reproduction controls; it does not publish secret values.")


def build():
    global TABLE_NUMBER
    TABLE_NUMBER=0
    if not TEMPLATE.exists(): raise FileNotFoundError(f"Report template not found: {TEMPLATE}")
    ASSETS.mkdir(parents=True,exist_ok=True)
    make_diagram(ASSETS/"figure_3_1_boundary.png","Interception at the tool boundary",[("Agent","Proposes a tool call"),("Adapter","Captures call and result"),("Trust Gate","Parses, traces and routes"),("Tool","Executes only after approval"),("Audit","Records verifiable events")])
    make_diagram(ASSETS/"figure_5_1_lifecycle.png","Per call lifecycle",[("1 Capture","Call identity, args, schema"),("2 Decide","check_call then check_execution"),("3 Execute","Run tool only when allowed"),("4 Inspect","Parse result and update lineage"),("5 Close","Return result and record audit")])
    make_diagram(ASSETS/"figure_5_2_lineage.png","Value provenance across calls",[("Prompt","USER source"),("Tool result","EXTERNAL fields and findings"),("Lineage","Match equal, token, decoded or joined forms"),("Authority argument","Record source evidence and role"),("Policy","Combine evidence with impact")])
    make_diagram(ASSETS/"figure_5_3_policy.png","Deterministic policy decision",[("Evidence facts","Categories and paths only"),("Assessment","Apply rules; keep all reasons"),("Impact tier","1, 5 or 10"),("Route matrix","Balanced or strict profile"),("Outcome","Pass, alert, review or restricted")])
    make_diagram(ASSETS/"figure_5_4_stage2.png","Stage 2 remains behind a policy boundary",[("Call evidence","Per argument features"),("Stage 2 model","Probability P and risk R"),("Shadow record","Log score without route change"),("Optional gate","Approved model and explicit enable"),("Limited action","May raise pass or alert to review")])
    make_diagram(ASSETS/"figure_5_5_audit.png","Review and audit lifecycle",[("Route","Review or restricted"),("Evidence card","Escaped and bounded"),("Reviewer","Timeout or invalid choice denies"),("Decision event","Record action and cause"),("Verifier","Recompute policy and hash chain")])
    make_diagram(ASSETS/"figure_7_1_plan.png","Project work sequence",[("Specify","Threats and tool profiles"),("Build","Parser, tags and lineage"),("Control","Policy, review and adapters"),("Measure","Replay, tests and benchmark"),("Improve","Reviewer, data and wider runs")])
    doc=Document(str(TEMPLATE)); replace_body(doc); style_doc(doc)
    # Cover page has no visible page number. Front matter uses lower Roman numerals.
    doc.sections[0].different_first_page_header_footer=True
    add_cover(doc)
    front=doc.add_section(WD_SECTION.NEW_PAGE); style_doc(doc); set_page_format(front,"lowerRoman",1); add_page_footer(front)
    front_matter(doc)
    body=doc.add_section(WD_SECTION.NEW_PAGE); style_doc(doc); set_page_format(body,"decimal",1); add_page_footer(body)
    chapters(doc); references(doc); appendices(doc)
    settings=doc.settings.element; update=OxmlElement("w:updateFields"); update.set(qn("w:val"),"true"); settings.append(update)
    doc.core_properties.title="Closing the Data Trust Gap in Agent Data Injection"
    doc.core_properties.subject="Final Year Project II Final Report"
    doc.core_properties.author="Zain Saqib, Tasbiha Nasir, Madiha Aslam"
    doc.core_properties.keywords="Agent Data Injection, provenance, tool security, audit, Trust Gate"
    OUTPUT.parent.mkdir(parents=True,exist_ok=True); doc.save(OUTPUT)
    print(f"Created {OUTPUT}")
    print(f"Paragraphs: {len(doc.paragraphs)}; tables: {len(doc.tables)}; sections: {len(doc.sections)}")


if __name__=="__main__": build()
