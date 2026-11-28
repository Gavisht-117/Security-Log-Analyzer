r"""Build the Machine Learning project report (.docx) in the department's chapter format.

Run from ml-hybrid after report\make_figures.py:
    ..\.venv\Scripts\python.exe report\build_report.py
Then report\finalize_report.py updates the TOC/figure lists in Word and exports the PDF.
"""
import json
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "report" / "figures"
OUT = ROOT.parent / "outputs" / "ML_Hybrid" / "ML_Project_Report.docx"
N = json.loads((FIG / "numbers.json").read_text(encoding="utf-8"))
FD = json.loads((ROOT / "artifacts" / "full_day.json").read_text(encoding="utf-8"))

FONT = "Times New Roman"
FAM = {"apache_access": "Apache web", "linux_auth": "Linux auth", "linux_syslog": "Linux syslog"}
MOD = {"random_forest": "Random Forest", "extra_trees": "Extra Trees", "xgboost": "XGBoost"}

FIGURES = ["splits", "tactics", "features", "arch", "cli", "walk", "cv", "shortcut", "web", "thresholds", "fnr",
           "tactic_cm", "model_f1"]
TABLES = ["lit", "sources", "splits", "hyper", "metrics", "results", "signif", "ablation", "web", "fullday", "fnr",
          "iforest", "loto", "tactic"]
F = {k: i + 1 for i, k in enumerate(FIGURES)}
T = {k: i + 1 for i, k in enumerate(TABLES)}
placed = {"Figure": [], "Table": []}

doc = Document()

# ------------------------------------------------------------------ page and styles
section = doc.sections[0]
section.page_width, section.page_height = Mm(210), Mm(297)
for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
    setattr(section, side, Inches(1))


def set_font(style_or_run, size=None, bold=None, italic=None, color=RGBColor(0, 0, 0)):
    font = style_or_run.font
    font.name = FONT
    rpr = style_or_run.element.get_or_add_rPr() if hasattr(style_or_run.element, "get_or_add_rPr") else style_or_run.element.rPr
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = OxmlElement("w:rFonts")
        rpr.append(fonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(attr), FONT)
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
        if fonts.get(qn(attr)) is not None:
            del fonts.attrib[qn(attr)]
    if size:
        font.size = Pt(size)
    if bold is not None:
        font.bold = bold
    if italic is not None:
        font.italic = italic
    if color is not None:
        font.color.rgb = color


normal = doc.styles["Normal"]
set_font(normal, 12)
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
normal.paragraph_format.space_after = Pt(6)
for name, size in (("Heading 1", 16), ("Heading 2", 14), ("Heading 3", 12)):
    st = doc.styles[name]
    set_font(st, size, bold=True, italic=False)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    st.paragraph_format.space_before = Pt(12 if size < 16 else 0)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.line_spacing = 1.15
    st.paragraph_format.keep_with_next = True
caption = doc.styles["Caption"]
set_font(caption, 11, bold=False, italic=True)
caption.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
caption.paragraph_format.space_after = Pt(10)
caption.paragraph_format.line_spacing = 1.15
for name in ("List Bullet", "List Number"):
    st = doc.styles[name]
    set_font(st, 12)
    st.paragraph_format.line_spacing = 1.5
    st.paragraph_format.space_after = Pt(3)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY


# ------------------------------------------------------------------ helpers
def field(paragraph, instruction, placeholder=""):
    """Insert a Word field (TOC, SEQ, PAGE); finalize_report.py makes Word compute it."""
    def char(kind):
        run = paragraph.add_run()
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        run._r.append(el)
        return run
    char("begin")
    run = paragraph.add_run()
    text = OxmlElement("w:instrText")
    text.set(qn("xml:space"), "preserve")
    text.text = f" {instruction} "
    run._r.append(text)
    char("separate")
    shown = paragraph.add_run(placeholder)
    char("end")
    return shown


def para(text="", style=None, align=None, bold_lead=None, size=None, space_after=None, keep=False):
    p = doc.add_paragraph(style=style)
    if bold_lead:
        r = p.add_run(bold_lead)
        r.bold = True
    if text:
        add_rich(p, text)
    if align is not None:
        p.alignment = align
    if size:
        for r in p.runs:
            r.font.size = Pt(size)
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    if keep:
        p.paragraph_format.keep_with_next = True
    return p


def add_rich(p, text):
    """**bold** and `code` spans inside a paragraph."""
    import re
    for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text):
        if not part:
            continue
        if part.startswith("**"):
            p.add_run(part[2:-2]).bold = True
        elif part.startswith("`"):
            r = p.add_run(part[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(10.5)
        else:
            p.add_run(part)


def bullets(items, numbered=False):
    for number, item in enumerate(items, start=1):
        if numbered:
            # Manual numbers: Word's shared "List Number" list would continue counting across separate lists.
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.35)
            p.paragraph_format.first_line_indent = Inches(-0.3)
            p.paragraph_format.space_after = Pt(3)
            p.add_run(f"{number}.\t")
        else:
            p = doc.add_paragraph(style="List Bullet")
        if isinstance(item, tuple):
            p.add_run(item[0]).bold = True
            add_rich(p, item[1])
        else:
            add_rich(p, item)


def chapter(title):
    h = doc.add_heading(title, level=1)
    h.paragraph_format.page_break_before = True
    return h


def caption_par(kind, key, text):
    number = (F if kind == "Figure" else T)[key]
    assert len(placed[kind]) + 1 == number, f"{kind} {key} placed out of order"
    placed[kind].append(key)
    p = doc.add_paragraph(style="Caption")
    p.add_run(f"{kind} ")
    field(p, f"SEQ {kind} \\* ARABIC", str(number))
    p.add_run(f": {text}")
    if kind == "Table":
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(4)
    return p


def figure(key, filename, text, width=6.2):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.line_spacing = 1.0
    p.add_run().add_picture(str(FIG / filename), width=Inches(width))
    caption_par("Figure", key, text)


def shade(cell, hex_fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def table(key, text, headers, rows, widths, size=10, align_first_left=True):
    caption_par("Table", key, text)
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        shade(cell, "DCE6F2")
    data = [headers] + [[str(v) for v in r] for r in rows]
    for r_index, values in enumerate(data):
        cells = t.rows[0].cells if r_index == 0 else t.add_row().cells
        for c_index, value in enumerate(values):
            cell = cells[c_index]
            cell.width = Inches(widths[c_index])
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.0
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.space_before = Pt(1)
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT if (c_index == 0 and align_first_left) or len(value) > 28 else WD_ALIGN_PARAGRAPH.CENTER
            add_rich(p, value)
            for run in p.runs:
                run.font.size = Pt(size)
                if r_index == 0:
                    run.bold = True
    # repeat header row on page breaks
    tr_pr = t.rows[0]._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    tr_pr.append(header)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def pct(x, digits=1):
    return f"{x * 100:.{digits}f}%"


def f3(x):
    return f"{x:.3f}"


# ------------------------------------------------------------------ cover page
mc = N["model_comparison"]
sig = N["significance"]
ws = N["web_system"]
op = N["operating_points"]
st = N["attack_steps"]
ds = N["dataset"]
labelled = sum(ds[f][s]["lines"] for f in ds for s in ds[f])
captures_total = 72

for _ in range(2):
    para("")
para("Thapar Institute of Engineering and Technology, Patiala", align=WD_ALIGN_PARAGRAPH.CENTER, size=14).runs[0].bold = True
para("Department of Computer Engineering (COE)", align=WD_ALIGN_PARAGRAPH.CENTER, size=13)
para("")
para("Machine Learning Project Report", align=WD_ALIGN_PARAGRAPH.CENTER, size=14)
title = para("Security Log Analyzer: Detecting Attacks in Web and Linux Logs with Machine Learning",
             align=WD_ALIGN_PARAGRAPH.CENTER, size=20)
title.runs[0].bold = True
para("")
para("Submitted by", align=WD_ALIGN_PARAGRAPH.CENTER, size=12).runs[0].italic = True
members = [("Gavisht Singh", "1024030358"), ("Kartikeya Khullar", "1024030355"),
           ("Nishant Bimra", "1024030354"), ("Aarpit Kumar Roul", "1024030360")]
cover = doc.add_table(rows=1, cols=2)
cover.alignment = WD_TABLE_ALIGNMENT.CENTER
cover.style = "Table Grid"
for i, h in enumerate(("Student Name", "Roll Number")):
    cover.rows[0].cells[i].text = h
    shade(cover.rows[0].cells[i], "DCE6F2")
for name, roll in members:
    cells = cover.add_row().cells
    cells[0].text, cells[1].text = name, roll
for row in cover.rows:
    for i, cell in enumerate(row.cells):
        cell.width = Inches(2.6)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_after = Pt(2)
        for r in p.runs:
            r.font.size = Pt(12)
            r.bold = row is cover.rows[0]
para("")
para("Under the supervision of", align=WD_ALIGN_PARAGRAPH.CENTER).runs[0].italic = True
para("Mahak Gambhir", align=WD_ALIGN_PARAGRAPH.CENTER, size=14).runs[0].bold = True
para("")
para("Department of Computer Engineering (COE)", align=WD_ALIGN_PARAGRAPH.CENTER)
para("Thapar Institute of Engineering and Technology, Patiala, Punjab, India", align=WD_ALIGN_PARAGRAPH.CENTER)
para("November 2026", align=WD_ALIGN_PARAGRAPH.CENTER)

# ------------------------------------------------------------------ abstract
h = doc.add_paragraph()
h.paragraph_format.page_break_before = True
h.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = h.add_run("Abstract")
r.bold, r.font.size = True, Pt(16)
para(
    "This project builds a security log "
    "analyzer that reads Apache web access logs, Linux authentication logs and Linux syslog, decides whether each event "
    f"is attack-related and names its MITRE ATT&CK tactic. Using {labelled:,} labelled events from three public datasets "
    f"(CAM-LDS, AIT-LDS v2.1 and Organization X web logs), each event is turned into 281 numeric features. Random "
    "Forest, Extra Trees and XGBoost were compared with capture-grouped splits, bootstrap confidence intervals, McNemar "
    "tests and a corrected repeated cross-validation t-test; the three are statistically equivalent, so Extra Trees was "
    "kept. A feature ablation and a counterfactual flip test showed that the first web model had learned the shortcut "
    "\"HTTP 404 = attack\"; hiding response fields and adding request-payload features removed it (flip rate 25.8% to "
    "0%). With a 404-burst rule for directory scans, the web detector reaches precision "
    f"{f3(ws['model_plus_rule']['precision'])} and recall {f3(ws['model_plus_rule']['recall'])} on a balanced held-out sample; "
    f"on two complete held-out days of real traffic it catches {pct(FD['total']['recall'])} of attacks with a "
    f"{pct(FD['total']['false_positive_rate'])} false-positive rate. On Linux logs every held-out attack step raised at "
    "least one alert. An Isolation Forest stage was evaluated and removed."
)
para("Keywords: log analysis, intrusion detection, Extra Trees, shortcut learning, MITRE ATT&CK, statistical model comparison",
     bold_lead=None).runs[0].italic = True

# ------------------------------------------------------------------ table of contents and lists
for name in ("TOC 1", "TOC 2", "Table of Figures"):
    try:
        st_toc = doc.styles[name]
    except KeyError:
        from docx.enum.style import WD_STYLE_TYPE
        st_toc = doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
    set_font(st_toc, 12)
    st_toc.paragraph_format.line_spacing = 1.15
    st_toc.paragraph_format.space_after = Pt(2)
    st_toc.paragraph_format.space_before = Pt(0)
for title_text, instruction, new_page in (("Table of Contents", 'TOC \\o "1-2" \\h \\z \\u', True),
                                          ("List of Figures", 'TOC \\h \\z \\c "Figure"', False),
                                          ("List of Tables", 'TOC \\h \\z \\c "Table"', False)):
    h = doc.add_paragraph()
    h.paragraph_format.page_break_before = new_page
    h.paragraph_format.space_before = Pt(0 if new_page else 18)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = h.add_run(title_text)
    r.bold, r.font.size = True, Pt(16)
    p = doc.add_paragraph()
    p.paragraph_format.line_spacing = 1.15
    field(p, instruction, "Right-click and choose Update Field.")

# ================================================================== Chapter 1
chapter("Chapter 1: Introduction")
doc.add_heading("1.1 Background and Overview of the Project", level=2)
para("Every server records what happens to it in log files. A web server writes one line per HTTP request; a Linux "
     "machine records logins, `sudo` commands and service activity in `auth.log` and `syslog`. When an attacker probes "
     "a website, guesses passwords or plants a backdoor, the evidence is in these logs, but it is buried among "
     "thousands of ordinary lines. Security teams (Security Operations Centres, SOCs) rely on hand-written rules to "
     "surface it, which misses anything the rule authors did not anticipate.")
para("This project, the Security Log Analyzer, uses machine learning to read three log types (Apache access logs, Linux "
     "auth logs and Linux syslog), flag attack-related events, and attach the attack stage from the MITRE ATT&CK "
     "framework [1]. Machine learning for log analysis is well studied [2], but applying it to security is known to be "
     "hard, because attacks are rare, varied and easy to model incorrectly [3]. Beyond reaching good scores, the project "
     "therefore focuses on whether those scores can be trusted: models are "
     "compared statistically, and the final model is checked for shortcuts, i.e. patterns that look predictive in the "
     "dataset but would fail on a real server.")
doc.add_heading("1.2 Problem Statement", level=2)
para("Given a raw log line from an Apache web server or a Linux host, together with the lines that came before it in "
     "the same file, decide whether the event is part of an attack and, if so, which ATT&CK tactic it most likely "
     "belongs to. The decision must generalise to recording sessions (captures) the model has never seen, must not "
     "depend on artefacts of the dataset, and must keep both false alarms and missed attacks low.")
doc.add_heading("1.3 Objectives of the Project", level=2)
bullets([
    "Build a parser and feature extractor that turns three log formats into one numeric feature vector.",
    "Train and compare Random Forest, Extra Trees and XGBoost, and test whether their differences are statistically significant.",
    "Detect and remove shortcut learning, using a feature ablation and a counterfactual flip test.",
    "Evaluate whether an unsupervised anomaly detector (Isolation Forest) improves detection of unseen attacks.",
    "Classify flagged events into ATT&CK tactics and measure false negatives at line level and attack-step level.",
    "Deliver a working command-line scanner and a reproducible Google Colab notebook.",
], numbered=True)
doc.add_heading("1.4 Scope and Applications", level=2)
para("The system covers Apache/Nginx-style combined access logs, Linux `auth.log` (sshd, sudo, su, cron/PAM) and Linux "
     "`syslog`. Windows Event Logs, firewall logs and network packet captures are out of scope. Typical applications are:")
bullets([
    ("Alert triage: ", "pre-filtering logs so analysts only read flagged events, each tagged with an ATT&CK tactic."),
    ("Small deployments: ", "scanning logs of a single server or cloud instance where a full SIEM is not available."),
    ("Teaching and research: ", "a reproducible benchmark showing how dataset artefacts can inflate reported accuracy."),
])

# ================================================================== Chapter 2
chapter("Chapter 2: Literature Review")
doc.add_heading("2.1 Overview of Existing Approaches", level=2)
para("Approaches to finding attacks in logs fall into three families. **Signature and rule-based** detection matches "
     "known patterns, for example Sigma rules for SIEM systems [4] or the OWASP ModSecurity Core Rule Set for web "
     "requests [5]. Rules are precise and explainable but only catch what they describe. **Unsupervised anomaly "
     "detection** learns normal behaviour and flags deviations; log anomaly detection work typically first parses lines "
     "into templates [6] and then applies PCA, invariant mining or deep sequence models such as DeepLog [7], or "
     "isolation-based detectors [8]. **Supervised learning** trains classifiers such as Random Forest [9], Extra "
     "Trees [10] or gradient boosting [11] on labelled attack data, which is accurate on known attack types but depends "
     "heavily on label quality.")
doc.add_heading("2.2 Review of Relevant Research Papers / Existing Solutions", level=2)
para(f"Table {T['lit']} summarises the work that shaped this project's design.")
table("lit", "Summary of reviewed approaches and their relevance to this project",
      ["Work", "Approach", "Relevance to this project"],
      [["He et al. [2]", "Benchmark of log anomaly detectors (PCA, invariant mining, log clustering, supervised models)",
        "Showed supervised models beat unsupervised ones when labels exist; motivated supervised core"],
       ["He et al., Drain [6]", "Online log parsing into templates with a fixed-depth tree",
        "Our normaliser masks IPs, users and IDs, a lightweight form of templating"],
       ["Du et al., DeepLog [7]", "LSTM over log-key sequences, flags unexpected next events",
        "Needs long normal sequences; our labelled data is too small, so tree ensembles were used"],
       ["Liu et al. [8]", "Isolation Forest: anomalies are isolated by fewer random splits",
        "Evaluated as the unsupervised stage of a hybrid; removed after measurement"],
       ["Breiman [9]; Geurts et al. [10]; Chen and Guestrin [11]", "Random Forest, Extra Trees, XGBoost",
        "The three candidate classifiers"],
       ["Landauer et al. [12]", "AIT log datasets: testbed attacks with labelled multi-host logs",
        "Source of labelled Linux auth data (AIT-LDS v2.1)"],
       ["Sommer and Paxson [3]; Arp et al. [13]", "Pitfalls of ML in security: closed-world data, spurious correlations, data snooping",
        "Motivated capture-grouped splits and the shortcut analysis"],
       ["Geirhos et al. [14]", "Shortcut learning: models exploit features that correlate with labels only in the dataset",
        "Framework for the HTTP-404 finding in Chapter 6"],
       ["Dietterich [15]; Nadeau and Bengio [16]", "Statistical tests for comparing classifiers (McNemar, corrected resampled t-test)",
        "Used to decide whether model differences are real"]],
      [1.55, 2.35, 2.55], size=9.5)
para("Sommer and Paxson [3] argued that machine learning for intrusion detection often fails in practice because "
     "attacks are rare, varied and absent from training data, and because evaluations do not reflect operational "
     "conditions. Arp et al. [13] later catalogued ten common pitfalls in security ML papers, including sampling bias, "
     "spurious correlations and data snooping between training and test sets. Geirhos et al. [14] described the same "
     "phenomenon in general machine learning as shortcut learning. These three works directly shaped how this project "
     "splits its data and why it tests its final model for shortcuts.")
doc.add_heading("2.3 Limitations of Existing Approaches", level=2)
bullets([
    ("Rules miss variants: ", "a signature only matches the payload its author wrote; obfuscated or new payloads pass."),
    ("Anomaly detectors raise noise: ", "unusual is not the same as malicious, so rare but benign events trigger alerts."),
    ("Supervised models inherit dataset artefacts: ", "if attacks in a dataset share an incidental property (here, a 404 response), the model learns that property instead of the attack."),
    ("Optimistic evaluation: ", "random row splits let near-identical lines from one session appear in both training and test data, inflating scores."),
    ("Single headline metrics: ", "a small F1 difference between two models is often reported as a win without a significance test."),
])
para("This project addresses the last three points directly: capture-grouped splits, explicit significance testing, and a "
     "shortcut audit of the final model.")

# ================================================================== Chapter 3
chapter("Chapter 3: Dataset Description and Preprocessing")
doc.add_heading("3.1 Dataset Source and Description", level=2)
para(f"Three public datasets from the Zenodo research repository were combined (Table {T['sources']}). Every source file "
     "is verified with a SHA-256 checksum before use.")
table("sources", "Datasets used",
      ["Dataset", "Content", "Logs used"],
      [["CAM-LDS (Cyber Attack Manifestations) [17]", "Scripted multi-step attacks on a lab network, with per-step ATT&CK technique labels",
        "Linux auth, syslog, a few web lines"],
       ["AIT-LDS v2.1 [12], [18]", "Simulated enterprise network with attack scenarios and line-level labels", "Linux auth"],
       ["Organization X Web Server Logs [19]", "Web server logs labelled with the publisher's attack rules (SQLi, XSS, RCE, scans...)",
        "Apache access, some auth"]],
      [2.0, 3.0, 1.45], size=10)
para(f"In total {N['raw_records']:,} raw log lines were parsed. Of these, {labelled:,} are labelled for supervised "
     "learning, with attack and normal lines balanced per log type. The remaining lines (for example "
     f"{N['context_lines']['apache_access']:,} web lines) are kept as context: they are needed to compute history "
     "features and to replay the scan rule over real traffic, but they carry no label used for training.")
doc.add_heading("3.2 Dataset Features and Characteristics", level=2)
para(f"The data is organised in {captures_total} captures. A capture is one recording session, such as one day of web "
     "traffic or one attack run on a host. Captures, not individual lines, are assigned to the train, validation and "
     f"test splits, so no session appears in two splits (Table {T['splits']}, Figure {F['splits']}).")
rows = []
for f in FAM:
    for s in ("train", "validation", "test"):
        d = ds[f][s]
        rows.append([FAM[f], s.capitalize(), d["captures"], d["attack"], d["lines"] - d["attack"], d["lines"]])
table("splits", "Labelled lines per log type and split", ["Log type", "Split", "Captures", "Attack", "Normal", "Total"], rows,
      [1.4, 1.1, 0.95, 0.95, 0.95, 0.95])
figure("splits", "fig_dataset_splits.png", "Labelled lines per log type and split (attack and normal balanced within each)", 5.0)
para("Attack lines carry reference labels: ATT&CK technique IDs (e.g. T1110 brute force) or publisher rule names "
     "(e.g. sql_injection_attempt). For the tactic classifier these were mapped to one primary ATT&CK tactic each; when "
     f"a line has several labels, the later kill-chain stage wins. Figure {F['tactics']} shows the resulting distribution.")
figure("tactics", "fig_tactics.png", "Attack lines per ATT&CK tactic after label mapping (all splits)", 4.8)
doc.add_heading("3.3 Data Preprocessing Techniques", level=2)
bullets([
    ("Parsing: ", "each line is matched against Apache combined, auth and syslog formats and split into fields (timestamp, host, service, PID, IP, user, method, path, query, status, message)."),
    ("Normalisation: ", "IP addresses, user names, ports, PIDs, numbers, hex IDs and host names are replaced by placeholders, so the model learns behaviour rather than specific identities."),
    ("Timestamp alignment: ", "all times are converted to UTC so events from different hosts can be ordered."),
    ("Auth history: ", "for every auth event, counts of earlier events and failures from the same IP or user in the previous 5 and 30 minutes are computed using only past lines (no future leakage)."),
    ("Feature hashing: ", "words in URLs and messages are hashed into 64 and 128 buckets [20], giving a fixed-size vector without a label-dependent vocabulary."),
    ("Payload decoding: ", "URLs are URL-decoded repeatedly (up to 4 layers) before attack markers are counted, defeating simple encoding tricks."),
    ("Deduplication and grouping: ", "identical feature vectors within a split are merged with a count weight, and identical events may not cross splits."),
    ("Class weighting: ", "training weights give each log type equal total weight, so the large syslog set does not dominate."),
])
doc.add_heading("3.4 Exploratory Data Analysis (EDA) and Visualizations", level=2)
para(f"Figure {F['features']} shows how the 281 features are distributed across groups. Hashed tokens form the largest "
     "group, but the hand-crafted payload and Linux message features carry most of the model's importance.")
figure("features", "fig_feature_groups.png", "Composition of the 281-feature vector", 4.6)
para("Exploration revealed three properties that drove later design decisions:")
bullets([
    ("Web attacks mostly receive 404 responses. ", "Attack probes target pages that do not exist, while normal traffic is mostly 200/302. A model can therefore score well by reading the response code instead of the request (Section 6.2.3)."),
    ("All 120 directory-scan lines are in the test captures. ", "Training and validation contain no scan at all, so scans are an unseen attack type for any supervised model."),
    ("Linux labels mark attack steps, not malicious lines. ", "Every line written during an attack step is labelled attack, including routine boot messages; the same messages appear as normal in other captures."),
])

# ================================================================== Chapter 4
chapter("Chapter 4: Proposed Methodology")
doc.add_heading("4.1 Overall System Architecture / Workflow Diagram", level=2)
para(f"Figure {F['arch']} shows the pipeline. Raw lines are parsed and normalised, converted to 281 features and scored "
     "by an Extra Trees classifier that never sees the HTTP status code or response size. Web lines that belong to a "
     "burst of 404 responses from one IP are additionally flagged by a scan rule. Flagged events receive an ATT&CK "
     "tactic from a second Extra Trees model.")
figure("arch", "fig_architecture.png", "System architecture and decision flow of the Security Log Analyzer", 6.3)
doc.add_heading("4.2 Machine Learning Algorithms Used", level=2)
bullets([
    ("Random Forest [9] ", "- candidate binary classifier (attack vs normal)."),
    ("Extra Trees [10] ", "- candidate binary classifier; selected as the final detector; also used for the tactic classifier."),
    ("XGBoost [11] ", "- candidate binary classifier (gradient-boosted trees)."),
    ("Isolation Forest [8] ", "- unsupervised anomaly detector, evaluated as a hybrid stage and then removed."),
])
doc.add_heading("4.3 Brief Explanation of Selected Algorithms", level=2)
para("**Decision trees** split the data with yes/no questions on single features (for example, \"is "
     "payload_sql_tautology = 1?\") until the leaves are mostly one class. A single tree overfits easily, so all three "
     "candidates combine many trees.")
para("**Random Forest** trains each tree on a bootstrap resample of the data and, at every split, considers only a "
     "random subset of features; the forest averages the trees' votes. **Extra Trees** (Extremely Randomised Trees) goes "
     "further: split thresholds are drawn at random instead of optimised, which reduces variance and training time. "
     "**XGBoost** builds trees sequentially, each one fitted to the errors of the trees before it (gradient boosting), "
     "with regularisation to keep trees small.")
para("**Isolation Forest** builds random trees on normal data only. Because unusual points are separated from the rest "
     "in fewer random splits, a short average path length means a high anomaly score. It needs no attack labels, which "
     "makes it a natural candidate for never-seen attacks.")
para("The output of each ensemble is a score between 0 and 1 (the average vote). An event is flagged when its score "
     "reaches a per-log-type threshold chosen on validation data.")
doc.add_heading("4.4 Model Training and Testing Strategy", level=2)
bullets([
    ("Three-way capture split. ", "Models are fitted on train captures. Validation captures are used for every decision: the threshold per log type, the choice between models, and the sensitive operating point. Test captures are used once, to report results."),
    ("Threshold selection. ", "For each log type the threshold with the best validation F1 is chosen from {0.05, 0.1, 0.2, 0.35, 0.5, 0.65, 0.8, 0.9, 0.95} (balanced mode). A sensitive mode uses the lowest Linux threshold whose validation precision stays at or above 0.90."),
    ("Statistical comparison. ", "Paired bootstrap of macro-F1 differences on the test set (2,000 resamples, by record and by whole capture) [21], exact McNemar test on per-record correctness [22], [15], and 5-fold x 5-repeat capture-grouped cross-validation compared with the Nadeau-Bengio corrected resampled t-test [16] and a Friedman test [23]."),
    ("Shortcut audit. ", "Feature ablation (three feature sets) and a counterfactual flip test: each held-out web request is scored twice with only the response swapped between 200 and 404."),
    ("Zero-day simulation. ", "Leave-one-tactic-out: one tactic is removed from training and we measure how much of it is still caught, with and without Isolation Forest."),
    ("System-level web evaluation. ", "The scan rule is replayed in time order over all real traffic of each test day, and the labelled test lines are scored for model, rule and both together."),
    ("Full-day evaluation. ", "Because balanced samples overstate precision, the two held-out web days are also scored in full at their real attack rate."),
])

# ================================================================== Chapter 5
chapter("Chapter 5: Implementation")
doc.add_heading("5.1 Tools, Technologies, and Libraries Used", level=2)
bullets([
    ("Language: ", "Python 3.13 (local) and Python 3 on Google Colab."),
    ("Machine learning: ", "scikit-learn 1.7.2 [24] (Random Forest, Extra Trees, Isolation Forest, metrics, StratifiedGroupKFold), XGBoost 2.1.4."),
    ("Numerical and statistics: ", "NumPy 2.3.5, SciPy 1.16.3 (binomial and t distributions, Friedman test)."),
    ("Persistence and plotting: ", "joblib for saved models, Matplotlib for figures."),
    ("Environment: ", "Windows 11 with a project virtual environment; Google Colab (CPU runtime) for the presentation notebook."),
    ("Testing: ", "Python unittest, 45 automated tests."),
])
doc.add_heading("5.2 Implementation Steps", level=2)
bullets([
    "Wrote the normaliser (`src/normalizer.py`) for the three log formats and the corpus loader with checksum verification (`src/pipeline.py`).",
    "Implemented the 281-feature extractor (`src/features.py`), including 20 request-payload features and prior-only auth history.",
    "Trained and compared the three classifiers (`train.py`) and added the statistical tests (`significance.py`, `src/evaluation.py`).",
    "Ran the feature ablation and flip test (`ablation.py`), then excluded status and size through a feature-subset wrapper (`src/models.py`).",
    "Built the final detector, scan rule, tactic classifier and all experiments (`train_hybrid.py`, `src/hybrid.py`, `src/tactics.py`).",
    "Built the command-line scanner (`analyze.py`), the 45-test suite and the Colab notebook generated by `tools/create_hybrid_notebook.py`.",
], numbered=True)
doc.add_heading("5.3 Model Training and Hyperparameter Settings", level=2)
para(f"Table {T['hyper']} lists the settings. They were fixed before testing; only the thresholds were tuned, and only "
     "on validation data.")
table("hyper", "Model hyperparameters",
      ["Model", "Hyperparameters", "Role"],
      [["Random Forest", "300 trees, max_features = sqrt, min_samples_leaf = 2, random_state = 42", "Candidate"],
       ["Extra Trees", "300 trees, max_features = sqrt, min_samples_leaf = 2, random_state = 42", "Final detector"],
       ["XGBoost", "250 trees, max_depth = 6, learning_rate = 0.06, subsample = 0.8, colsample_bytree = 0.8, min_child_weight = 2, reg_lambda = 1.0, tree_method = hist", "Candidate"],
       ["Extra Trees (tactic)", "300 trees, max_features = sqrt, class_weight = balanced; tactics with < 25 training lines merged into Other", "Tactic stage"],
       ["Isolation Forest", "300 trees, max_samples = 256, fitted on normal training lines; threshold = 99th percentile of normal validation scores", "Experiment (removed)"],
       ["All models", "status_code, response bytes and response-size-missing excluded; per-log-type equal training weight", "-"],
       ["Thresholds", f"balanced: web {N['thresholds']['balanced']['apache_access']}, auth {N['thresholds']['balanced']['linux_auth']}, syslog {N['thresholds']['balanced']['linux_syslog']}; sensitive: auth {N['thresholds']['sensitive']['linux_auth']}, syslog {N['thresholds']['sensitive']['linux_syslog']}", "Decision"],
       ["Scan rule", ">= 10 HTTP 404 responses from one source IP within 60 s (fixed in advance)", "Rule"]],
      [1.35, 3.85, 1.25], size=9.5)
doc.add_heading("5.4 Implementation Screenshots / Outputs", level=2)
para(f"Figure {F['cli']} shows the command-line scanner on the sample logs: SQL injection, path traversal and XSS are "
     "flagged although the server answered 200, a gobuster directory scan is caught by the scan rule, and an SSH brute "
     f"force followed by a root download is flagged. Figure {F['walk']} shows how one line is decided: "
     f"{N['walkthrough']['votes']} of 300 trees vote attack.")
figure("cli", "fig_cli_output.png", "Output of analyze.py on the sample web and auth logs (program output)", 6.4)
figure("walk", "fig_walkthrough.png", "Step-by-step decision for one sudo line, as printed by the notebook", 6.4)

# ================================================================== Chapter 6
chapter("Chapter 6: Results and Performance Evaluation")
doc.add_heading("6.1 Performance Evaluation Metrics", level=2)
table("metrics", "Evaluation metrics",
      ["Metric", "Definition", "Why it matters here"],
      [["Precision", "TP / (TP + FP)", "Share of alerts that are real attacks; low precision causes alert fatigue"],
       ["Recall", "TP / (TP + FN)", "Share of attacks that were caught"],
       ["False negative rate (FNR)", "FN / (TP + FN) = 1 - recall", "Missed attacks; the costliest error in security"],
       ["False positive rate (FPR)", "FP / (FP + TN)", "Share of normal lines wrongly flagged"],
       ["F1 / macro F1", "Harmonic mean of precision and recall; macro = mean over the three log types", "Model selection criterion"],
       ["Average precision (AP)", "Area under the precision-recall curve", "Threshold-free ranking quality"],
       ["Attack-step recall", "Share of attack steps (technique x capture) with at least one alert", "What an analyst actually investigates"],
       ["Flip rate", "Share of web requests whose verdict changes when only the response status is swapped", "Detects the status-code shortcut"]],
      [1.55, 2.4, 2.5], size=9.5)
doc.add_heading("6.2 Experimental Results", level=2)
doc.add_heading("6.2.1 Held-out results of the three classifiers", level=3)
rows = []
for m in MOD:
    for f in FAM:
        r = mc[m]["test"][f]
        tn, fp, fn, tp = (v for row in r["confusion_matrix"] for v in row)
        rows.append([MOD[m], FAM[f], mc[m]["thresholds"][f], f3(r["attack_precision"]), f3(r["attack_recall"]), f3(r["attack_f1"]), f"{tp}/{fp}/{fn}/{tn}"])
table("results", "Held-out test results of the per-line classifiers (TP/FP/FN/TN in the last column)",
      ["Model", "Log type", "Thr.", "Precision", "Recall", "F1", "TP/FP/FN/TN"], rows,
      [1.25, 1.15, 0.5, 0.85, 0.75, 0.65, 1.3], size=9.5)
para(f"Validation macro F1 was {mc['random_forest']['validation_macro_f1']:.4f} (Random Forest), "
     f"{mc['extra_trees']['validation_macro_f1']:.4f} (Extra Trees) and {mc['xgboost']['validation_macro_f1']:.4f} "
     f"(XGBoost); held-out macro F1 was {mc['random_forest']['test_macro_f1']:.4f}, {mc['extra_trees']['test_macro_f1']:.4f} "
     f"and {mc['xgboost']['test_macro_f1']:.4f}. Linux results are strong for all models. Web recall looks low "
     "(about 0.37) for a reason explained in Section 6.2.4: the per-line models cannot see directory scans.")
doc.add_heading("6.2.2 Is one model significantly better?", level=3)
cvm = sig["cv"]
pairs = {(p["a"], p["b"], p["metric"]): p for p in sig["cv_pairs"]}
cap_pairs = {(p["a"], p["b"]): p for p in sig["bootstrap_capture_pairs"]}
rows = []
for a, b in (("random_forest", "extra_trees"), ("random_forest", "xgboost"), ("extra_trees", "xgboost")):
    rows.append([f"{MOD[a]} vs {MOD[b]}", f"{pairs[(a, b, 'macro_f1')]['mean_difference']:+.4f}",
                 f"{pairs[(a, b, 'macro_f1')]['p_value']:.3f}", f"{pairs[(a, b, 'macro_ap')]['p_value']:.3f}",
                 f"{cap_pairs[(a, b)]['mean_difference']:+.4f} [{cap_pairs[(a, b)]['ci95'][0]:+.3f}, {cap_pairs[(a, b)]['ci95'][1]:+.3f}]",
                 f"{cap_pairs[(a, b)]['p_value']:.2f}"])
table("signif", "Pairwise significance tests (CV = 5x5 capture-grouped cross-validation, corrected t-test; bootstrap by capture on the test set)",
      ["Pair", "CV mean diff. (F1)", "CV p (F1)", "CV p (AP)", "Test diff. [95% CI]", "Boot. p"], rows,
      [1.75, 0.95, 0.7, 0.7, 1.65, 0.6], size=9.5)
para(f"Cross-validated macro F1 was {cvm['random_forest']['macro_f1']['mean']:.3f} +/- {cvm['random_forest']['macro_f1']['std']:.3f} "
     f"(Random Forest), {cvm['extra_trees']['macro_f1']['mean']:.3f} +/- {cvm['extra_trees']['macro_f1']['std']:.3f} (Extra Trees) and "
     f"{cvm['xgboost']['macro_f1']['mean']:.3f} +/- {cvm['xgboost']['macro_f1']['std']:.3f} (XGBoost); macro AP was about 0.97 for all "
     f"three. No pairwise difference is significant at p < 0.05 once correlation within captures is accounted for "
     f"(Figure {F['cv']}). Record-level tests (bootstrap by record, McNemar) report some small differences as significant, "
     "but these disappear when whole captures are resampled, which shows why the resampling unit matters. Extra Trees "
     "was kept as the validation winner that ties for best in cross-validation; XGBoost is about 3x faster at inference "
     f"({sig['inference_ms']['xgboost']:.0f} vs {sig['inference_ms']['extra_trees']:.0f} ms per 1,000 lines). The tie was "
     "confirmed in practice: on Google Colab, whose XGBoost version differs, XGBoost won validation by 0.002 instead.")
figure("cv", "fig_cv_boxplot.png", "Macro F1 of each model across 25 capture-grouped cross-validation folds", 5.0)
doc.add_heading("6.2.3 Shortcut audit: the HTTP 404 problem", level=3)
v1 = N["shortcut_probe_v1"]
para(f"The first version of the model reached a web test F1 of 0.99, but a counterfactual probe exposed a shortcut: "
     f"the same request `/about.html` scored {v1['about_200']:.2f} with a 200 response and {v1['about_404']:.2f} with a "
     f"404, while an SQL injection answered with 200 scored only {v1['sqli_200']:.2f}. In this corpus attack probes "
     "mostly hit missing pages, so the response code acted as a proxy for the label, and because the test set shares "
     "the bias, test F1 could not reveal it. The fix had three parts: 20 request-payload features (quotes, SQL keywords "
     "and tautologies, traversal, sensitive file names, script tags, shell and template-injection markers, encoding "
     "layers, entropy), removing the status-derived outcome flags for web events, and excluding status and size from "
     f"every model. Table {T['ablation']} and Figure {F['shortcut']} show the effect.")
ab = N["ablation"]
table("ablation", "Feature ablation (Extra Trees). Flip rate = verdict changes when only the response is swapped 200 <-> 404",
      ["Feature set", "Validation macro F1", "Test macro F1", "Test web F1", "Flip rate"],
      [["No payload features, status visible", f3(ab["v1_features"]["validation_macro_f1"]), f3(ab["v1_features"]["test_macro_f1"]), f3(ab["v1_features"]["test_f1"]["apache_access"]), pct(ab["v1_features"]["apache_flip_rate"])],
       ["Payload features, status visible", f3(ab["payload"]["validation_macro_f1"]), f3(ab["payload"]["test_macro_f1"]), f3(ab["payload"]["test_f1"]["apache_access"]), pct(ab["payload"]["apache_flip_rate"])],
       ["Payload features, status hidden (final)", f3(ab["payload_no_resp"]["validation_macro_f1"]), f3(ab["payload_no_resp"]["test_macro_f1"]), f3(ab["payload_no_resp"]["test_f1"]["apache_access"]), pct(ab["payload_no_resp"]["apache_flip_rate"])]],
      [2.45, 1.05, 0.95, 0.95, 0.9], size=9.5)
figure("shortcut", "fig_shortcut.png", "Left: attack scores for identical requests with a 200 or 404 response. Right: flip rate per feature set", 6.4)
para("Validation F1 is the same for all three variants, so the shortcut is invisible to normal model selection; only "
     "the flip test separates them. The final model's lower web test F1 is entirely due to directory-scan lines, "
     "discussed next.")
doc.add_heading("6.2.4 The complete web detector", level=3)
wb = N["web_breakdown"]["without_directory_scans"]
para(f"All 120 directory-scan lines (requests such as `GET /backup` from gobuster) lie in the test captures; training "
     "and validation contain none, and a single scan request is indistinguishable from a normal missing page. "
     f"Excluding them, the per-line model catches web attacks with precision {f3(wb['precision'])} and recall "
     f"{f3(wb['recall'])} (22/23 SQL injections, 13/13 file reads, 8/8 RCE, 4/4 path traversals). Directory scans are "
     "handled by the 404-burst rule. To evaluate the full system honestly, the rule was replayed over all real traffic "
     f"of each test day (about 14,000 requests on the scan day) and the labelled test lines were scored (Table {T['web']}, "
     f"Figure {F['web']}).")
table("web", "Held-out web test (386 lines, 193 attacks): model, rule and both",
      ["Setup", "Precision", "Recall", "F1", "False alarms"],
      [[name, f3(ws[k]["precision"]), f3(ws[k]["recall"]), f3(ws[k]["f1"]), ws[k]["false_alarms"]] for k, name in
       (("model_only", "Model only"), ("rule_only", "Scan rule only"), ("model_plus_rule", "Model + scan rule (final)"),
        ("model_rule_anomaly", "Model + rule + Isolation Forest"))],
      [2.45, 1.0, 1.0, 0.9, 1.1], size=10)
figure("web", "fig_web_system.png", "Precision, recall and F1 of the web detector on held-out data", 5.0)
para(f"Model and rule are complementary: together they reach precision {f3(ws['model_plus_rule']['precision'])} and recall "
     f"{f3(ws['model_plus_rule']['recall'])} with a single false alarm. The rule's parameters were fixed in advance, not tuned "
     "on test data. Because the Organization X logs anonymise every client to the same IP address, the rule effectively "
     f"counted server-wide 404s here; across all {ws['traffic_lines']:,} web lines it fired on {ws['traffic_lines_flagged_by_rule']:,} "
     f"({ws['traffic_lines_flagged_by_rule'] / ws['traffic_lines'] * 100:.1f}%).")
doc.add_heading("6.2.5 Complete days of real traffic", level=3)
fdt, fk = FD["total"], FD["unlabelled_flags"]["by_kind"]
not_found = FD["unlabelled_flags"]["no_marker_status_codes"].get("404", 0)
normal_reply = fdt["fp"] - fk.get("clear marker", 0) - fk.get("scan rule", 0) - not_found
para("The test sample above is balanced: it holds as many normal lines as attack lines. Precision measured on such a "
     "sample is higher than on a real server, where attacks are rare, because the same false-positive rate is set "
     "against far fewer true attacks. The Organization X publisher labels every line of a day with its pattern rules, so "
     f"both held-out web days were also scored in full, line by line (`full_day.py`, Table {T['fullday']}).")
rows = [[day.replace("web_org_x_", ""), f"{r['lines']:,}", f"{r['attacks']} ({pct(r['attack_share'])})", f3(r["recall"]),
         pct(r["false_positive_rate"]), f3(r["precision_vs_labels"])] for day, r in FD["days"].items()]
rows.append(["Both days", f"{fdt['lines']:,}", f"{fdt['attacks']} ({pct(fdt['attack_share'])})", f3(fdt["recall"]),
             pct(fdt["false_positive_rate"]), f3(fdt["precision_vs_labels"])])
table("fullday", "Final web detector (model + scan rule) on complete held-out days of real traffic",
      ["Day", "Lines", "Labelled attacks", "Recall", "FPR", "Precision vs labels"], rows,
      [1.2, 0.9, 1.35, 0.8, 0.8, 1.4], size=10)
para(f"Recall stays at {f3(fdt['recall'])}, and the false-positive rate is {pct(fdt['false_positive_rate'])}. Measured against "
     f"the dataset's labels, precision falls to {f3(fdt['precision_vs_labels'])}. Inspection of the {fdt['fp']} flags on lines "
     f"the labels call normal shows that most are not ordinary traffic: {fk.get('clear marker', 0)} contain clear attack "
     f"strings (path traversal, /etc/passwd, SQL, shell commands), {fk.get('scan rule', 0)} belong to 404 bursts from "
     f"scanners, and {not_found} request pages that do not exist on the server, mostly probes for known vulnerable "
     f"software (ColdFusion, router admin pages, WordPress plugin files). Only {normal_reply} received a normal response. "
     "The publisher's pattern rules simply do not cover these probes. Precision is still reported against the labels as "
     "they are; a hand-labelled sample of the flags would be needed to state a corrected figure.")
doc.add_heading("6.2.6 Missed attacks on Linux logs", level=3)
rows = []
for mode in ("balanced", "sensitive"):
    for f in ("linux_auth", "linux_syslog"):
        r = op[mode][f]
        rows.append([mode.capitalize(), FAM[f], r["threshold"], f3(r["precision"]), f3(r["recall"]), pct(r["false_negative_rate"]), pct(r["false_positive_rate"])])
table("fnr", "Line-level results on held-out Linux logs for both threshold modes",
      ["Mode", "Log type", "Threshold", "Precision", "Recall", "FNR", "FPR"], rows,
      [1.0, 1.15, 0.9, 0.9, 0.8, 0.75, 0.75], size=10)
para("At line level the final detector misses 12.9% of auth and 17.4% of syslog attack lines. Error analysis on the "
     "validation set showed that most missed lines belong to one tactic, Persistence, and are routine boot messages "
     "(e.g. `systemd: Started Wazuh agent`) written while an attack step rebooted the machine. A \"recently rebooted\" "
     "feature would raise recall, but normal training captures contain no reboots, so it would teach the model "
     "\"reboot = attack\", the same kind of shortcut as the 404 problem; it was deliberately not added. Lowering "
     f"thresholds trades precision for recall (Figure {F['thresholds']}): the sensitive mode lowers auth FNR from 12.9% "
     "to 10.3% at the cost of FPR rising from 2.7% to 7.1%; for syslog no lower threshold keeps validation precision "
     "at 0.90.")
figure("thresholds", "fig_threshold_curves.png", "Validation precision and recall versus threshold for Linux logs", 5.6)
para(f"Measured per attack step (one technique in one capture), every held-out step raised at least one alert: "
     f"{st['balanced']['linux_auth']['detected']}/{st['balanced']['linux_auth']['steps']} auth steps and "
     f"{st['balanced']['linux_syslog']['detected']}/{st['balanced']['linux_syslog']['steps']} syslog steps (Figure {F['fnr']}). "
     f"On validation, {st['balanced_validation']['linux_auth']['detected']}/{st['balanced_validation']['linux_auth']['steps']} auth "
     f"and {st['balanced_validation']['linux_syslog']['detected']}/{st['balanced_validation']['linux_syslog']['steps']} syslog steps "
     "were detected; the one missed step in each was network sniffing / token theft in capture cam_5.")
figure("fnr", "fig_fnr.png", "False negative rate at line level (both modes) and attack-step level on held-out Linux logs", 5.0)
doc.add_heading("6.2.7 Isolation Forest experiment", level=3)
ie = N["isolation_forest"]["held_out"]
table("iforest", "Held-out effect of adding Isolation Forest to the supervised model",
      ["Log type", "Recall without", "Recall with", "FPR without", "FPR with"],
      [[FAM[f], f3(ie[f]["supervised_only"]["recall"]), f3(ie[f]["hybrid"]["recall"]), pct(ie[f]["supervised_only"]["false_positive_rate"]), pct(ie[f]["hybrid"]["false_positive_rate"])] for f in FAM],
      [1.45, 1.2, 1.2, 1.2, 1.2], size=10)
loto = N["isolation_forest"]["leave_one_tactic_out"]
rows = [[FAM[r["family"]], r["held_out_tactic"], r["held_out_records"], f"{r['recall_supervised_trained_on_it']:.2f}",
         f"{r['recall_supervised_blind']:.2f}", f"{r['recall_hybrid_blind']:.2f}"] for r in loto]
table("loto", "Leave-one-tactic-out: recall on a tactic hidden from training (blind), with and without Isolation Forest",
      ["Log type", "Hidden tactic", "Lines", "Trained on it", "Blind", "Blind + IF"], rows,
      [1.2, 1.7, 0.7, 1.05, 0.75, 0.85], size=9.5)
para("Across all log types Isolation Forest caught 7 more attack lines for roughly 30 more false alarms, and on top of "
     "model + scan rule it added no web recall and 15 false alarms. Its one real benefit was on web payloads hidden "
     "from training (Execution: 0.49 to 0.65 recall); on Linux it found almost nothing, because attack lines there look "
     "like ordinary system messages. It was therefore removed from the final detector; the experiment remains "
     "reproducible in the code.")
doc.add_heading("6.2.8 ATT&CK tactic classification", level=3)
tt = N["tactic"]["test"]
rows = [[c, tt["support"][c], f3(tt["per_class_f1"][c])] for c in sorted(tt["support"], key=lambda c: -tt["support"][c])]
table("tactic", "Tactic classifier on held-out attack lines (11 classes)", ["Tactic", "Test lines", "F1"], rows, [2.6, 1.2, 1.0], size=10)
para(f"The tactic classifier reaches {pct(tt['accuracy'])} accuracy and macro F1 {f3(tt['macro_f1_present_classes'])} on "
     f"held-out data, against {pct(tt['baseline_family_majority_accuracy'])} and {f3(tt['baseline_family_majority_macro_f1'])} "
     "for a baseline that always predicts the most common tactic of the log type (validation: "
     f"{pct(N['tactic']['validation']['accuracy'])}). Privilege Escalation, Execution and Reconnaissance are recognised well; "
     f"Credential Access and Command and Control are often confused (Figure {F['tactic_cm']}), because labels describe "
     "whole attack steps and a single line often does not reveal its stage.")
figure("tactic_cm", "fig_tactic_confusion.png", "Confusion matrix of the tactic classifier on held-out attack lines (colour = share of the true class)", 4.7)
doc.add_heading("6.3 Comparison of Different Models", level=2)
para(f"Figure {F['model_f1']} compares the three classifiers per log type on held-out data. Random Forest is slightly "
     "better on web, XGBoost on auth and Extra Trees on syslog, but none of these differences survives the "
     "capture-level significance tests of Section 6.2.2. The decisive improvements in this project came from data "
     "and evaluation decisions (removing the shortcut, adding the scan rule, measuring per attack step), not from the "
     "choice of algorithm.")
figure("model_f1", "fig_model_f1.png", "Held-out F1 per log type for the three classifiers (per-line models, web without scan rule)", 5.0)
doc.add_heading("6.4 Graphical Representation and Discussion of Results", level=2)
bullets([
    ("Model choice matters less than data. ", f"The three ensembles are statistically tied (Figure {F['cv']}), while the shortcut fix and the scan rule changed what the system actually detects (Figures {F['shortcut']} and {F['web']})."),
    ("High validation scores can hide shortcuts. ", "All three feature sets in the ablation had the same validation F1; only the counterfactual flip test exposed the 404 dependence."),
    ("Unseen attack types need a different mechanism. ", "Directory scans never appeared in training; a behavioural rule covered them, which no supervised model could have done."),
    ("Line-level and step-level views differ. ", f"Linux line-level FNR is 13-17%, yet no held-out attack step went unnoticed (Figure {F['fnr']})."),
    ("Balanced test samples flatter precision. ", f"On complete days with {pct(FD['total']['attack_share'])} attacks, recall held at {f3(FD['total']['recall'])} but precision against the labels dropped to {f3(FD['total']['precision_vs_labels'])}, mostly because of attack probes the labels miss."),
    ("An honest negative result. ", "Isolation Forest added noise rather than detection and was removed."),
])

# ================================================================== Chapter 7
chapter("Chapter 7: Conclusion and Future Scope")
doc.add_heading("7.1 Summary of the Project", level=2)
para("The Security Log Analyzer turns Apache, Linux auth and syslog lines into 281 features, classifies them with Extra "
     "Trees plus a 404-burst scan rule, and names the ATT&CK tactic of each alert. It was evaluated on "
     f"{labelled:,} labelled lines with capture-grouped splits and ships as a CLI tool and a Colab notebook.")
doc.add_heading("7.2 Key Findings and Achievements", level=2)
bullets([
    f"Web detection (model + scan rule): precision {f3(ws['model_plus_rule']['precision'])}, recall {f3(ws['model_plus_rule']['recall'])} on a balanced held-out sample; on two complete held-out days of real traffic, recall {f3(FD['total']['recall'])} at a {pct(FD['total']['false_positive_rate'])} false-positive rate.",
    "Every held-out Linux attack step (23/23 auth, 37/37 syslog) raised at least one alert.",
    "Random Forest, Extra Trees and XGBoost are statistically equivalent on this task once capture correlation is respected.",
    "Identified and removed the \"HTTP 404 = attack\" shortcut (flip rate 25.8% to 0%), which ordinary validation could not detect.",
    "Showed experimentally that Isolation Forest does not reduce missed attacks here, and removed it.",
    "Delivered a CLI scanner with a sensitive mode, 45 automated tests and a 40-cell Colab notebook.",
])
doc.add_heading("7.3 Limitations of the Project", level=2)
bullets([
    "Linux labels mark whole attack steps, so harmless lines (boot messages) are labelled attack; line-level metrics are pessimistic and some normal logins score high.",
    "The scan rule was evaluated on anonymised logs where all clients share one IP; with real IPs it acts per client and should be re-validated.",
    "All datasets come from testbeds; performance on a production server is not established.",
    f"Most metrics use balanced test samples. On complete days, precision against the dataset's labels is {f3(FD['total']['precision_vs_labels'])}; the labels miss many probes, so the true figure is higher but has not been measured by hand-labelling.",
    "The tactic classifier is right about half the time, and single lines without history lack the context features used in training.",
])
doc.add_heading("7.4 Future Scope and Improvements", level=2)
bullets([
    "Collect benign Linux logs from busy hosts (including normal reboots) to reduce label bias and false positives.",
    "Add host context to the tactic classifier. In a preliminary experiment (validation data only, not yet part of the delivered system), adding counts of services, event types and message words from the same host in the previous 5 minutes raised Linux tactic accuracy from 48% to 60% per line and from 66% to 75% per attack step (majority vote of the step's lines); smoothing votes over nearby alerts did not help.",
    "Learn scan behaviour from context features (prior 404s per IP) once labelled scans exist in training data.",
    "Add per-alert explanations (feature contributions) to the CLI output.",
    "Deploy on the team's AWS cloud project, scanning ALB access logs and EC2 auth logs.",
])

# ================================================================== References
doc.add_heading("References", level=1).paragraph_format.space_before = Pt(24)
refs = [
    'B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Tech. Rep., 2018.',
    'S. He, J. Zhu, P. He, and M. R. Lyu, "Experience report: System log analysis for anomaly detection," in Proc. IEEE 27th Int. Symp. Software Reliability Engineering (ISSRE), 2016, pp. 207-218.',
    'R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in Proc. IEEE Symp. Security and Privacy, 2010, pp. 305-316.',
    'SigmaHQ, "Sigma: Generic signature format for SIEM systems." [Online]. Available: https://github.com/SigmaHQ/sigma',
    'OWASP Foundation, "OWASP ModSecurity Core Rule Set." [Online]. Available: https://coreruleset.org',
    'P. He, J. Zhu, Z. Zheng, and M. R. Lyu, "Drain: An online log parsing approach with fixed depth tree," in Proc. IEEE Int. Conf. Web Services (ICWS), 2017, pp. 33-40.',
    'M. Du, F. Li, G. Zheng, and V. Srikumar, "DeepLog: Anomaly detection and diagnosis from system logs through deep learning," in Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS), 2017, pp. 1285-1298.',
    'F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation forest," in Proc. 8th IEEE Int. Conf. Data Mining (ICDM), 2008, pp. 413-422.',
    'L. Breiman, "Random forests," Machine Learning, vol. 45, no. 1, pp. 5-32, 2001.',
    'P. Geurts, D. Ernst, and L. Wehenkel, "Extremely randomized trees," Machine Learning, vol. 63, no. 1, pp. 3-42, 2006.',
    'T. Chen and C. Guestrin, "XGBoost: A scalable tree boosting system," in Proc. 22nd ACM SIGKDD Int. Conf. Knowledge Discovery and Data Mining, 2016, pp. 785-794.',
    'M. Landauer, F. Skopik, M. Frank, W. Hotwagner, M. Wurzenberger, and A. Rauber, "Maintainable log datasets for evaluation of intrusion detection systems," IEEE Trans. Dependable and Secure Computing, vol. 20, no. 4, pp. 3466-3482, 2023.',
    'D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, and K. Rieck, "Dos and don\'ts of machine learning in computer security," in Proc. 31st USENIX Security Symp., 2022, pp. 3971-3988.',
    'R. Geirhos, J.-H. Jacobsen, C. Michaelis, R. Zemel, W. Brendel, M. Bethge, and F. A. Wichmann, "Shortcut learning in deep neural networks," Nature Machine Intelligence, vol. 2, no. 11, pp. 665-673, 2020.',
    'T. G. Dietterich, "Approximate statistical tests for comparing supervised classification learning algorithms," Neural Computation, vol. 10, no. 7, pp. 1895-1923, 1998.',
    'C. Nadeau and Y. Bengio, "Inference for the generalization error," Machine Learning, vol. 52, no. 3, pp. 239-281, 2003.',
    'M. Landauer, W. Hotwagner, T. Boenke, F. Skopik, and M. Wurzenberger, "Cyber Attack Manifestations - Log Data Set (CAM-LDS)," Zenodo, 2026, doi: 10.5281/zenodo.18861762.',
    'M. Landauer et al., "AIT log data set v2.1," Zenodo, doi: 10.5281/zenodo.19483937.',
    '"Web server log dataset (Organization X)," Zenodo, 2026, doi: 10.5281/zenodo.20001206.',
    'K. Weinberger, A. Dasgupta, J. Langford, A. Smola, and J. Attenberg, "Feature hashing for large scale multitask learning," in Proc. 26th Int. Conf. Machine Learning (ICML), 2009, pp. 1113-1120.',
    'B. Efron and R. J. Tibshirani, An Introduction to the Bootstrap. New York, NY, USA: Chapman & Hall, 1993.',
    'Q. McNemar, "Note on the sampling error of the difference between correlated proportions or percentages," Psychometrika, vol. 12, no. 2, pp. 153-157, 1947.',
    'M. Friedman, "The use of ranks to avoid the assumption of normality implicit in the analysis of variance," J. American Statistical Association, vol. 32, no. 200, pp. 675-701, 1937.',
    'F. Pedregosa et al., "Scikit-learn: Machine learning in Python," J. Machine Learning Research, vol. 12, pp. 2825-2830, 2011.',
]
for i, ref in enumerate(refs, start=1):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.45)
    p.paragraph_format.first_line_indent = Inches(-0.45)
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.space_after = Pt(5)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.add_run(f"[{i}]\t{ref}")

# ================================================================== Appendix
doc.add_heading("Appendix", level=1).paragraph_format.space_before = Pt(24)
doc.add_heading("A.1 Source Code and Repository", level=2)
para("The complete source code is submitted with this report in the folder `ml-hybrid` and as the Colab package "
     "`Hybrid_Analyzer_Package.zip`; `README.txt` in that folder describes every file. GitHub repository: "
     "https://github.com/GavishtSingh/security-log-analyzer. Main modules: `src/normalizer.py` (parsing), `src/features.py` (281 "
     "features), `src/pipeline.py` (data loading and auth history), `src/hybrid.py` (detector and scan rule), "
     "`src/tactics.py` (ATT&CK mapping), `src/evaluation.py` (statistical tests); scripts `train.py`, "
     "`significance.py`, `ablation.py`, `train_hybrid.py` and `analyze.py`; 45 tests in `tests/`.")
doc.add_heading("A.2 How to Run", level=2)
para("Local (from the ml-hybrid folder, with the project virtual environment):")
for cmd in ("python analyze.py samples/access.log samples/auth.log --all",
            "python -m unittest discover -s tests -p \"test_*.py\""):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.3)
    p.paragraph_format.line_spacing = 1.0
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r = p.add_run(cmd)
    r.font.name, r.font.size = "Consolas", Pt(10)
para("Google Colab: upload `Hybrid_Analyzer.ipynb`, run the first cell, upload `Hybrid_Analyzer_Package.zip` when "
     "prompted, then run the remaining cells in order (about 5-10 minutes on a CPU runtime).")

# ------------------------------------------------------------------ footer page numbers (cover page excluded)
section.different_first_page_header_footer = True
fp = section.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
field(fp, "PAGE", "1")
for r in fp.runs:
    r.font.size = Pt(11)
    r.font.name = FONT

assert placed["Figure"] == FIGURES, placed["Figure"]
assert placed["Table"] == TABLES, placed["Table"]
OUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUT)
print("saved", OUT)
