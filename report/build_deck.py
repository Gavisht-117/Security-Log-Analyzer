r"""Build the Machine Learning presentation (16:9) from the saved results.

    ..\.venv\Scripts\python.exe report\build_deck.py
Output: <workspace>/outputs/ML_Hybrid/ML_Presentation_Security_Log_Analyzer.pptx
"""
import json
import sys
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "report" / "figures"
ART = ROOT / "artifacts"
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT.parent / "outputs" / "ML_Hybrid" / "ML_Presentation_Security_Log_Analyzer.pptx"

N = json.loads((FIG / "numbers.json").read_text(encoding="utf-8"))
FD = json.loads((ART / "full_day.json").read_text(encoding="utf-8"))
HY = json.loads((ART / "hybrid_metrics.json").read_text(encoding="utf-8"))
SIG = json.loads((ART / "significance.json").read_text(encoding="utf-8"))

# Same family of colours as the team's SE deck: white, navy, blue.
NAVY, BLUE, INK, MUTED = "1E3A6E", "0B6FBF", "1D2430", "5B6573"
CARD, BORDER, WHITE = "F3F6FA", "D9E1EA", "FFFFFF"
ATTACK, SCAN, OK = "C2410C", "A16207", "2F7A52"
DARK, DARK_INK, DARK_MUTED, MARK = "171B21", "E6E8EB", "8B93A0", "5A2E1E"
FONT, MONO = "Calibri", "Consolas"
TOTAL = 13

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]


def rgb(hex_):
    return RGBColor.from_string(hex_)


def text(slide, x, y, w, h, runs, size=16, color=INK, bold=False, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         font=FONT, spacing=1.1, name=None):
    """runs: str, or list of paragraphs; a paragraph is str or list of (text, {opts}) pieces."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        box.name = name
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    paragraphs = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paragraphs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        pieces = para if isinstance(para, list) else [(para, {})]
        for piece, opts in pieces:
            r = p.add_run()
            r.text = piece
            f = r.font
            f.name = opts.get("font", font)
            f.size = Pt(opts.get("size", size))
            f.bold = opts.get("bold", bold)
            f.italic = opts.get("italic", False)
            f.color.rgb = rgb(opts.get("color", color))
        if isinstance(para, list) and para and para[0][1].get("space_after"):
            p.space_after = Pt(para[0][1]["space_after"])
    return box


def bullets(slide, x, y, w, h, items, size=17, color=INK, gap=10):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.line_spacing = 1.1
        p.space_after = Pt(gap)
        pPr = p._p.get_or_add_pPr()
        pPr.set("marL", str(Emu(Inches(0.28))))
        pPr.set("indent", str(-Emu(Inches(0.28))))
        bu_clr = etree.SubElement(pPr, qn("a:buClr"))
        etree.SubElement(bu_clr, qn("a:srgbClr")).set("val", BLUE)
        etree.SubElement(pPr, qn("a:buFont")).set("typeface", "Arial")
        etree.SubElement(pPr, qn("a:buChar")).set("char", "•")
        pieces = item if isinstance(item, list) else [(item, {})]
        for piece, opts in pieces:
            r = p.add_run()
            r.text = piece
            r.font.name, r.font.size = FONT, Pt(opts.get("size", size))
            r.font.bold = opts.get("bold", False)
            r.font.color.rgb = rgb(opts.get("color", color))
    return box


def card(slide, x, y, w, h, fill=CARD, line=BORDER, radius=0.06, name=None):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.adjustments[0] = radius
    shape.fill.solid()
    shape.fill.fore_color.rgb = rgb(fill)
    if line:
        shape.line.color.rgb = rgb(line)
        shape.line.width = Pt(0.75)
    else:
        shape.line.fill.background()
    shape.shadow.inherit = False
    if name:
        shape.name = name
    return shape


def picture(slide, path, x, y, w=None, h=None, name=None):
    pic = slide.shapes.add_picture(str(path), Inches(x), Inches(y), Inches(w) if w else None, Inches(h) if h else None)
    if name:
        pic.name = name
    return pic


def stat(slide, x, y, w, value, label, color=NAVY, size=40, label_size=13, h=1.35):
    card(slide, x, y, w, h)
    text(slide, x + 0.25, y + 0.18, w - 0.5, 0.7, value, size=size, bold=True, color=color)
    text(slide, x + 0.25, y + 0.18 + size / 72 + 0.12, w - 0.5, h - 0.9, label, size=label_size, color=MUTED)


def frame(number, title, subtitle=None):
    slide = prs.slides.add_slide(BLANK)
    text(slide, 0.6, 0.38, 12.1, 0.7, title, size=30, bold=True, color=INK, name="Title")
    if subtitle:
        text(slide, 0.6, 1.08, 12.1, 0.4, subtitle, size=15, color=MUTED)
    text(slide, 11.75, 7.02, 1.0, 0.3, str(number), size=10, color=MUTED, align=PP_ALIGN.RIGHT)
    return slide


def log_card(slide, x, y, w, lines, size=12, title=None):
    """Dark terminal-style card; each line is (verdict or None, [(text, highlighted?)...])."""
    h = 0.42 + 0.36 * len(lines) + (0.3 if title else 0)
    card(slide, x, y, w, h, fill=DARK, line=None, radius=0.04)
    top = y + 0.2
    if title:
        text(slide, x + 0.25, top, w - 0.5, 0.3, title, size=11, color=DARK_MUTED, font=MONO)
        top += 0.32
    tag_color = {"ATTACK": ATTACK, "SCAN": "D69E2E", "OK": "4FA374"}
    for i, (verdict, parts) in enumerate(lines):
        yy = top + 0.36 * i
        if verdict:
            text(slide, x + 0.25, yy, 0.9, 0.3, verdict, size=size - 1, bold=True, color=tag_color[verdict], font=MONO)
        runs = [[(t, {"color": "FFB59A" if hi else DARK_INK, "bold": hi, "font": MONO, "size": size}) for t, hi in parts]]
        text(slide, x + (1.15 if verdict else 0.25), yy, w - (1.4 if verdict else 0.5), 0.3, runs, size=size, font=MONO)
    return h


def notes(slide, text_):
    slide.notes_slide.notes_text_frame.text = text_


def native_table(slide, x, y, w, rows, widths, size=13, header_fill=NAVY, bold_row=None):
    shape = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w), Inches(0.4 * len(rows)))
    table = shape.table
    for j, cw in enumerate(widths):
        table.columns[j].width = Inches(cw)
    for i, row in enumerate(rows):
        table.rows[i].height = Inches(0.42)
        for j, value in enumerate(row):
            cell = table.cell(i, j)
            cell.text = str(value)
            cell.margin_left = cell.margin_right = Inches(0.1)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if j == 0 else PP_ALIGN.CENTER
            f = p.runs[0].font
            f.name, f.size = FONT, Pt(size)
            f.bold = i == 0 or (bold_row is not None and i == bold_row)
            f.color.rgb = rgb(WHITE if i == 0 else INK)
            cell.fill.solid()
            cell.fill.fore_color.rgb = rgb(header_fill if i == 0 else (WHITE if i % 2 else CARD))
    return table


pct = lambda x, d=1: f"{x * 100:.{d}f}%"
ws = HY["web_system"]
fdt, fk = FD["total"], FD["unlabelled_flags"]["by_kind"]
not_found = FD["unlabelled_flags"]["no_marker_status_codes"].get("404", 0)
normal_reply = fdt["fp"] - fk.get("clear marker", 0) - fk.get("scan rule", 0) - not_found
mc = {m["name"]: m for m in json.loads((ART / "metrics.json").read_text(encoding="utf-8"))["model_comparison"]}
cv = SIG["cross_validation"]["models"]
steps = HY["attack_steps"]["balanced"]
op = HY["operating_points"]

# ------------------------------------------------------------ 1 title
s = prs.slides.add_slide(BLANK)
text(s, 0.75, 1.45, 6.6, 1.0, "Security Log Analyzer", size=46, bold=True, color=INK)
text(s, 0.75, 2.45, 6.4, 0.9, "Detecting attacks in web and Linux logs with machine learning", size=22, color=NAVY)
card(s, 0.75, 3.75, 5.9, 2.45)
text(s, 1.05, 3.92, 5.4, 0.3, "GROUP MEMBERS", size=11, bold=True, color=BLUE)
members = [("Gavisht Singh", "1024030358"), ("Kartikeya Khullar", "1024030355"),
           ("Nishant Bimra", "1024030354"), ("Aarpit Kumar Roul", "1024030360")]
for i, (name, roll) in enumerate(members):
    text(s, 1.05, 4.3 + 0.4 * i, 3.2, 0.35, name, size=16, color=INK)
    text(s, 4.3, 4.3 + 0.4 * i, 2.1, 0.35, roll, size=16, color=MUTED)
log_card(s, 7.35, 1.55, 5.3, [
    ("OK", [("GET /about.html  200", False)]),
    ("ATTACK", [("GET /item.php?id=1", False), ("%27 OR 1=1--", True)]),
    ("ATTACK", [("GET /index.php?page=", False), ("../../etc/passwd", True)]),
    ("SCAN", [("GET /backup  ", False), ("404", True), ("  (12 in 20 s)", False)]),
    ("ATTACK", [("sshd: ", False), ("Failed password", True), (" for root", False)]),
    ("OK", [("CRON: session opened for root", False)]),
], size=13, title="$ python analyze.py access.log auth.log")
text(s, 7.35, 4.85, 5.3, 1.2, "Reads Apache access logs, Linux auth.log and syslog. Flags attacks, shows why, and names the attack stage.",
     size=15, color=MUTED)
notes(s, "Introduce the team and the one-line idea: a tool that reads server logs and points at the lines that are attacks, "
         "explains why, and suggests which stage of an attack it belongs to. The card on the right is real output from our tool.")

# ------------------------------------------------------------ 2 problem
s = frame(2, "Problem Statement")
bullets(s, 0.6, 1.55, 6.6, 4.5, [
    [("Logs are huge. ", {"bold": True}), ("One web server in our data wrote about 15,000 lines a day.", {})],
    [("Attacks are rare. ", {"bold": True}), ("On our two held-out days, only 0.6% of lines were attacks.", {})],
    [("Rules only catch what they describe. ", {"bold": True}), ("An encoded or new payload slips past a hand-written pattern.", {})],
    [("Goal: ", {"bold": True}), ("flag attack lines in Apache, auth.log and syslog, show why, and name the attack stage (MITRE ATT&CK).", {})],
], size=18, gap=16)
stat(s, 7.75, 1.6, 4.95, f"{fdt['lines']:,}", "lines in two days of real web traffic", size=44, h=1.55)
stat(s, 7.75, 3.4, 4.95, f"{fdt['attacks']}", f"of them were labelled attacks ({pct(fdt['attack_share'])})", color=ATTACK, size=44, h=1.55)
stat(s, 7.75, 5.2, 4.95, "3", "log formats: Apache access, Linux auth.log, Linux syslog", color=BLUE, size=44, h=1.55)
notes(s, "Why the problem matters: volume and rarity. A person cannot read 15,000 lines a day, and signature rules miss variants. "
         "Our goal has three parts: detect, explain, and name the attack stage.")

# ------------------------------------------------------------ 3 data
s = frame(3, "Datasets")
cards = [("CAM-LDS", "Scripted multi-step attacks on a lab network, labelled per ATT&CK technique", "auth, syslog, some web"),
         ("AIT-LDS v2.1", "Simulated company network with attack scenarios, line-level labels", "auth"),
         ("Organization X", "Real web server logs, labelled by the publisher's attack rules", "Apache access")]
for i, (name, desc, logs) in enumerate(cards):
    x = 0.6 + i * 4.1
    card(s, x, 1.45, 3.85, 1.75)
    text(s, x + 0.25, 1.6, 3.4, 0.4, name, size=18, bold=True, color=NAVY)
    text(s, x + 0.25, 2.05, 3.4, 0.8, desc, size=13, color=INK)
    text(s, x + 0.25, 2.78, 3.4, 0.3, logs, size=12, bold=True, color=BLUE)
picture(s, FIG / "fig_dataset_splits.png", 0.6, 3.45, w=6.5)
bullets(s, 7.45, 3.6, 5.3, 3.2, [
    [("9,426 labelled lines, ", {"bold": True}), ("half attack and half normal per log type.", {})],
    [("72 captures ", {"bold": True}), ("(recording sessions). Whole captures go to train, validation or test, so no session is in two splits.", {})],
    [("Validation ", {"bold": True}), ("picks thresholds and the model. ", {}), ("Test ", {"bold": True}), ("is used once, for the results.", {})],
], size=16, gap=12)
notes(s, "Three datasets, three log types. The important design choice: we split by capture, not by line. "
         "Splitting by line would put near-identical lines from one session in both train and test and inflate the scores.")

# ------------------------------------------------------------ 4 pipeline
s = frame(4, "System Pipeline")
picture(s, FIG / "fig_architecture.png", 1.95, 1.2, w=9.4)
for i, (head, body) in enumerate([
        ("Extra Trees", "300 decision trees vote attack or normal; the share of votes is the score."),
        ("404-burst rule", "10+ 'page not found' responses from one IP within 60 s = directory scan."),
        ("Tactic model", "A second Extra Trees suggests the ATT&CK stage of flagged lines.")]):
    x = 0.6 + i * 4.1
    card(s, x, 5.75, 3.85, 1.1)
    text(s, x + 0.25, 5.85, 3.4, 0.35, head, size=15, bold=True, color=NAVY)
    text(s, x + 0.25, 6.2, 3.4, 0.6, body, size=12.5, color=INK)
notes(s, "Walk the pipeline left to right: parse, normalise (mask IPs and user names), build 281 features, then two "
         "detectors. The model handles what a single line shows; the rule handles what only a burst of lines shows.")

# ------------------------------------------------------------ 5 features
s = frame(5, "Feature Extraction")
log_card(s, 0.6, 1.45, 12.1, [(None, [('192.0.2.10 - - [23/Mar/2021:10:30:00] "GET /product.php?id=1', False),
                                      ("%27%20OR%201=1--", True), ('" 200 450 "sqlmap/1.7"', False)])], size=14)
rows = [["Feature that fired", "Value"], ["quote characters", "1"], ["SQL tautology (OR 1=1)", "1"], ["SQL comment (--)", "1"],
        ["layers of URL encoding", "1"], ["share of special characters", "0.22"]]
native_table(s, 0.6, 2.55, 5.4, rows, [3.9, 1.5], size=14)
picture(s, FIG / "fig_feature_groups.png", 6.45, 2.5, w=6.25)
text(s, 0.6, 5.3, 5.6, 1.5, [[("Never given to any model: ", {"bold": True, "color": ATTACK}),
                              ("the HTTP status code and response size. Slide 7 shows why.", {})]], size=15)
notes(s, "Each line becomes 281 numbers. Payload features look for attack markers inside the request itself, after URL-decoding. "
         "Auth lines also get history features: failures from the same IP or user in the previous 5 and 30 minutes.")

# ------------------------------------------------------------ 6 models
s = frame(6, "Model Comparison")
picture(s, FIG / "fig_cv_boxplot.png", 0.6, 1.5, w=6.4)
rows = [["Model", "Validation F1", "Test F1", "CV F1"]]
for key, label in (("random_forest", "Random Forest"), ("extra_trees", "Extra Trees"), ("xgboost", "XGBoost")):
    rows.append([label, f"{mc[key]['validation_macro_f1']:.3f}", f"{mc[key]['test_macro_f1']:.3f}",
                 f"{cv[key]['macro_f1']['mean']:.3f} ± {cv[key]['macro_f1']['std']:.3f}"])
native_table(s, 7.3, 1.55, 5.4, rows, [1.65, 1.25, 1.0, 1.5], size=13, bold_row=2)
bullets(s, 7.3, 3.45, 5.4, 3.3, [
    [("Corrected t-test over 25 grouped CV folds: ", {"bold": True}), ("no pair differs at p < 0.05.", {})],
    [("Bootstrap by whole capture: ", {"bold": True}), ("all differences include zero.", {})],
    [("Kept Extra Trees ", {"bold": True}), ("(best validation F1). On Colab, a different XGBoost version flipped the winner, which shows the tie.", {})],
], size=15, gap=10)
notes(s, "We did not just pick the highest number. Three tests say the models are equivalent once correlation within "
         "recording sessions is respected. Mention that record-level tests looked significant, but capture-level tests did not.")

# ------------------------------------------------------------ 7 shortcut
s = frame(7, "Status-Code Shortcut in the First Model")
picture(s, FIG / "fig_shortcut.png", 0.6, 1.4, w=8.1)
blocks = [("Problem", "Attack probes mostly hit pages that do not exist. The first model judged lines by the 404 response instead of the request. /about.html scored 0.20 with a 200 and 0.88 with a 404."),
          ("How we found it", "Flip test: score every test request twice, changing only the status. 25.8% of verdicts flipped."),
          ("Fix", "Added 20 payload features and hid status and size from the model. Flip rate: 0%.")]
for i, (head, body) in enumerate(blocks):
    y = 1.45 + i * 1.78
    card(s, 8.95, y, 3.75, 1.62)
    text(s, 9.15, y + 0.12, 3.4, 0.35, head, size=15, bold=True, color=ATTACK if i == 0 else NAVY)
    text(s, 9.15, y + 0.48, 3.4, 1.1, body, size=12.5, color=INK)
text(s, 0.6, 5.0, 8.0, 1.6, "Validation F1 was the same with and without the shortcut, so normal model selection could not see it. "
     "Only the counterfactual test exposed it.", size=15, color=MUTED)
notes(s, "This is our most important finding. A high score does not mean the model learned the right thing. "
         "Left chart: the same request with only the status changed. The orange model's score jumps; the final blue model gives the same score.")

# ------------------------------------------------------------ 8 web detection
s = frame(8, "Web Log Results")
picture(s, FIG / "fig_web_system.png", 0.6, 1.45, w=7.0)
mp = ws["model_plus_rule"]
stat(s, 8.0, 1.45, 2.3, pct(mp["precision"]), "precision", size=34, h=1.3)
stat(s, 10.45, 1.45, 2.3, pct(mp["recall"]), "recall", size=34, h=1.3)
bullets(s, 8.0, 3.0, 4.75, 3.8, [
    [("Balanced held-out sample: ", {"bold": True}), (f"{ws['test_attacks']} attack and {ws['test_lines'] - ws['test_attacks']} normal web lines, {mp['false_alarms']} false alarm.", {})],
    [("All 120 directory-scan lines are in the test days only. ", {"bold": True}), ("The model never saw a scan; the rule catches them.", {})],
    [("Payload attacks alone: ", {"bold": True}), ("22/23 SQLi, 13/13 file reads, 8/8 RCE caught by the model.", {})],
], size=15, gap=10)
notes(s, "Model only: recall 0.37 because the 120 scan lines were never in training and look like normal missing pages one line at a time. "
         "The rule covers them. Together: 99.5% precision and 99.0% recall on the balanced test sample. Next slide checks real proportions.")

# ------------------------------------------------------------ 9 full day
s = frame(9, "Results on Full Days of Web Traffic")
stat(s, 0.6, 1.45, 3.0, pct(fdt["recall"]), "attacks caught (recall)", color=OK, size=36, h=1.3)
stat(s, 0.6, 2.9, 3.0, pct(fdt["false_positive_rate"]), "false-positive rate", color=NAVY, size=36, h=1.3)
stat(s, 0.6, 4.35, 3.0, pct(fdt["precision_vs_labels"]), "precision against the dataset's labels", color=ATTACK, size=36, h=1.3)
chart_data = CategoryChartData()
chart_data.categories = ["Normal response (likely false alarms)", "Pages that don't exist (probes)", "Scanner 404 bursts", "Clear attack strings"]
chart_data.add_series("Flags", (normal_reply, not_found, fk.get("scan rule", 0), fk.get("clear marker", 0)))
gf = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(3.95), Inches(1.75), Inches(8.75), Inches(3.9), chart_data)
chart = gf.chart
chart.has_legend = False
chart.has_title = False
plot = chart.plots[0]
plot.gap_width = 60
plot.has_data_labels = True
plot.data_labels.font.size, plot.data_labels.font.name = Pt(13), FONT
plot.data_labels.font.color.rgb = rgb(INK)
plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
series = plot.series[0]
series.format.fill.solid()
series.format.fill.fore_color.rgb = rgb(BLUE)
point = series.points[0]
point.format.fill.solid()
point.format.fill.fore_color.rgb = rgb(ATTACK)
chart.category_axis.tick_labels.font.size, chart.category_axis.tick_labels.font.name = Pt(13), FONT
chart.category_axis.format.line.color.rgb = rgb(BORDER)
chart.value_axis.visible = False
chart.value_axis.has_major_gridlines = False
text(s, 3.95, 1.4, 8.75, 0.35, f"What the {fdt['fp']} flags on lines labelled 'normal' actually were", size=15, bold=True, color=INK)
text(s, 0.6, 5.95, 12.1, 0.9, f"{fdt['lines']:,} lines, {fdt['attacks']} labelled attacks ({pct(fdt['attack_share'])}). The test sample was 50/50, which makes precision look higher than on a real server. "
     "The dataset's pattern rules miss many probes, so the real precision is above 30.6%, but proving it would need hand-labelling.",
     size=13.5, color=MUTED)
notes(s, "Honesty slide. The 99.5% precision is on a balanced sample. On real proportions recall stays at 99%, false-positive rate is 1.3%, "
         "and precision against the labels is 30.6%. But when we read the extra flags, almost all are attack strings, scanner bursts or probes "
         "for software that doesn't exist on the server. Only 13 got a normal response.")

# ------------------------------------------------------------ 10 linux
s = frame(10, "Linux Log Results")
picture(s, FIG / "fig_fnr.png", 0.6, 1.5, w=6.6)
total_steps = sum(v["steps"] for v in steps.values())
stat(s, 7.55, 1.5, 5.15, f"{sum(v['detected'] for v in steps.values())} / {total_steps}",
     "held-out attack steps with at least one alert", color=OK, size=40, h=1.4)
bullets(s, 7.55, 3.15, 5.15, 3.7, [
    [("Per line: ", {"bold": True}), (f"{pct(op['balanced']['linux_auth']['false_negative_rate'])} of auth and {pct(op['balanced']['linux_syslog']['false_negative_rate'])} of syslog attack lines missed.", {})],
    [("Most misses are boot messages ", {"bold": True}), ("written while an attack step rebooted the machine; the same lines are 'normal' elsewhere.", {})],
    [("We did not add a 'just rebooted' feature: ", {"bold": True}), ("it would teach 'reboot = attack', another shortcut.", {})],
    [("Sensitive mode ", {"bold": True}), ("lowers auth misses to 10.3% at 7.1% false alarms.", {})],
], size=14.5, gap=8)
notes(s, "An attack step is one technique in one recording session. An analyst investigates steps, not single lines. "
         "Every one of the 60 test steps produced at least one alert, even though some individual lines were missed.")

# ------------------------------------------------------------ 11 isolation forest
s = frame(11, "Isolation Forest Experiment")
ie = HY["isolation_forest_experiment"]["held_out"]
rows = [["Log type", "Recall without", "Recall with", "False alarms without", "False alarms with"]]
for f, label in (("apache_access", "Web"), ("linux_auth", "Linux auth"), ("linux_syslog", "Linux syslog")):
    rows.append([label, f"{ie[f]['supervised_only']['recall']:.3f}", f"{ie[f]['hybrid']['recall']:.3f}",
                 pct(ie[f]["supervised_only"]["false_positive_rate"]), pct(ie[f]["hybrid"]["false_positive_rate"])])
native_table(s, 0.6, 1.55, 7.3, rows, [1.6, 1.4, 1.3, 1.6, 1.4], size=14)
bullets(s, 0.6, 3.5, 7.3, 3.2, [
    "Learns only what normal lines look like and flags unusual ones, so it needs no attack labels.",
    "Across all logs: about 7 more attacks caught for about 30 more false alarms.",
    "On top of model + scan rule: no extra web recall, 15 more false alarms.",
], size=16, gap=12)
card(s, 8.35, 1.55, 4.35, 4.0)
text(s, 8.6, 1.75, 3.9, 0.4, "Why it did not help", size=17, bold=True, color=NAVY)
text(s, 8.6, 2.25, 3.9, 3.2, "Linux attack lines look like ordinary system messages, so a detector of unusual lines cannot see them. "
     "It only helped on web payloads never seen in training (Execution recall 0.49 to 0.65 when that tactic was hidden).", size=14.5, color=INK)
notes(s, "We expected an anomaly detector to catch unseen attacks. We measured it, including a leave-one-tactic-out test, "
         "and it added noise rather than detection, so it is not in the final tool. A negative result we report on purpose.")

# ------------------------------------------------------------ 12 tactics
s = frame(12, "Attack Stage (Tactic) Prediction")
picture(s, FIG / "fig_tactic_confusion.png", 0.6, 1.35, h=5.5)
tt = HY["tactic"]["test"]
stat(s, 7.45, 1.45, 2.55, pct(tt["accuracy"]), "accuracy, 11 classes", color=NAVY, size=34, h=1.3)
stat(s, 10.15, 1.45, 2.55, pct(tt["baseline_family_majority_accuracy"]), "always-guess-most-common baseline", color=MUTED, size=34, h=1.3)
bullets(s, 7.45, 3.0, 5.25, 3.8, [
    [("Strong: ", {"bold": True}), ("Privilege Escalation, Execution, Reconnaissance.", {})],
    [("Weak: ", {"bold": True}), ("Credential Access, Persistence. The same login line belongs to different stages in different attacks.", {})],
    [("Preliminary test: ", {"bold": True}), ("adding 5 minutes of host context raised it to 75% per attack step (validation only, not in the tool).", {})],
], size=14.5, gap=10)
notes(s, "Tactic = the attacker's goal at that moment, from MITRE ATT&CK. One line rarely shows the stage, so we present it as a hint. "
         "It is still about 4x the baseline.")

# ------------------------------------------------------------ 13 how the tool is used
s = frame(13, "How the Tool Is Used")
flow = [("Log files", "Apache access logs, auth.log and syslog from a server"),
        ("Analyzer", "Run from the command line, the website or the Colab notebook"),
        ("Alert list", "Each flagged line with its score, the suspicious part and a tactic hint"),
        ("Analyst", "Checks the flagged lines instead of reading the whole log")]
for i, (head, body) in enumerate(flow):
    x = 0.6 + i * 3.13
    card(s, x, 1.6, 2.7, 1.65)
    text(s, x + 0.22, 1.78, 2.3, 0.4, head, size=18, bold=True, color=NAVY)
    text(s, x + 0.22, 2.25, 2.3, 1.2, body, size=13.5, color=INK)
    if i < len(flow) - 1:
        text(s, x + 2.72, 2.15, 0.4, 0.5, "→", size=26, bold=True, color=BLUE, align=PP_ALIGN.CENTER)
flagged = fdt["tp"] + fdt["fp"]
text(s, 0.6, 3.75, 12.1, 0.35, "On our two full test days of web traffic", size=15, bold=True, color=MUTED)
for i, (value, label, color) in enumerate([
        (f"{fdt['lines']:,}", "lines went in", NAVY),
        (f"{flagged:,}", f"lines were flagged (about {flagged / fdt['lines'] * 100:.0f} in 100)", ATTACK),
        (f"{fdt['tp']} / {fdt['attacks']}", "labelled attacks were among them", OK)]):
    stat(s, 0.6 + i * 4.13, 4.2, 3.83, value, label, color=color, size=40, label_size=14, h=1.45)
notes(s, "This connects back to the problem on slide 2. Logs go into the analyzer; out comes a short list of alerts, each with the reason "
         "and a tactic hint. On the two full test days, 32,795 lines went in and 631 were flagged, about 2 in 100, with 193 of the 195 "
         "attacks among them. The analyst reads the flagged lines instead of everything.")

# ------------------------------------------------------------ 14 thank you
s = prs.slides.add_slide(BLANK)
text(s, 0.6, 3.05, 12.1, 1.2, "Thank you", size=54, bold=True, color=INK, align=PP_ALIGN.CENTER)
text(s, 11.75, 7.02, 1.0, 0.3, "14", size=10, color=MUTED, align=PP_ALIGN.RIGHT)
OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print("saved", OUT, "slides:", len(prs.slides))
