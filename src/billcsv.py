#!/usr/bin/env python3
"""billcsv - turn a photo of ANY supplier bill into a CSV, keeping every column as printed.

Unlike a fixed-layout parser, nothing here knows the bill's columns in advance:
  1. the photo is enlarged and straightened,
  2. the grid (column and row lines) is detected,
  3. each column is named from the header text printed above it,
  4. each row is anchored on its serial number, so no row can be silently lost,
  5. numbers get light repair (dropped decimal points, o/O for 0, l/I for 1),
  6. consistency checks are reported (serial gaps, qty x rate = gross, gross - discount = net).

Usage:
    python billcsv.py bill.jpg                  # writes bill.csv + bill.report.json
    python billcsv.py bill.jpg -o out.csv --debug

Needs: tesseract (system program), opencv-python, pytesseract, numpy
"""
import argparse
import csv
import json
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path

import os

import cv2
import numpy as np
import pytesseract

if os.name == "nt":  # Windows: default Tesseract install locations
    for cand in (r"C:\Program Files\Tesseract-OCR\tesseract.exe",
                 r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"):
        if os.path.isfile(cand):
            pytesseract.pytesseract.tesseract_cmd = cand
            break


# --------------------------------------------------------------------------- image
def load_and_straighten(path, target_width=2400):
    img = cv2.imread(str(path), cv2.IMREAD_GRAYSCALE)
    if img is None:
        sys.exit(f"Cannot read image: {path}")
    scale = max(1.0, target_width / img.shape[1])
    if scale > 1.0:
        img = cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    h, w = img.shape
    edges = cv2.Canny(img, 50, 150)
    lines = cv2.HoughLinesP(edges, 1, np.pi / 720, threshold=120,
                            minLineLength=w // 3, maxLineGap=25)
    angles = []
    if lines is not None:
        for x1, y1, x2, y2 in lines.reshape(-1, 4):
            a = np.degrees(np.arctan2(y2 - y1, x2 - x1))
            if abs(a) < 10:
                angles.append(a)
    angle = float(np.median(angles)) if angles else 0.0
    if abs(angle) > 0.05:
        M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1.0)
        img = cv2.warpAffine(img, M, (w, h), flags=cv2.INTER_CUBIC,
                             borderMode=cv2.BORDER_REPLICATE)
    return img, angle


def binarize(gray):
    blur = cv2.GaussianBlur(gray, (3, 3), 0)
    return cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                                 cv2.THRESH_BINARY_INV, 41, 14)


def line_masks(bw):
    h, w = bw.shape
    hk = cv2.getStructuringElement(cv2.MORPH_RECT, (max(w // 30, 40), 1))
    vk = cv2.getStructuringElement(cv2.MORPH_RECT, (1, max(h // 30, 40)))
    horiz = cv2.morphologyEx(bw, cv2.MORPH_OPEN, hk)
    vert = cv2.morphologyEx(bw, cv2.MORPH_OPEN, vk)
    return cv2.dilate(horiz, np.ones((3, 3), np.uint8)), cv2.dilate(vert, np.ones((3, 3), np.uint8))


def fit_lines(mask, vertical, keep_ratio=0.35):
    """Return [(a, b)] so that x = a*y + b (vertical) or y = a*x + b (horizontal)."""
    n, labels, stats, _ = cv2.connectedComponentsWithStats(mask, connectivity=8)
    comps = []
    for i in range(1, n):
        x, y, w, h, _a = stats[i]
        length = h if vertical else w
        comps.append((length, i))
    if not comps:
        return []
    longest = max(c[0] for c in comps)
    out = []
    for length, i in comps:
        if length < keep_ratio * longest:
            continue
        ys, xs = np.where(labels == i)
        pts = np.column_stack([xs, ys]).astype(np.float32)
        vx, vy, x0, y0 = cv2.fitLine(pts, cv2.DIST_L2, 0, 0.01, 0.01).ravel()
        if vertical:
            if abs(vy) < 1e-6:
                continue
            a = vx / vy
            b = x0 - a * y0
            out.append((a, b, float(ys.min()), float(ys.max())))
        else:
            if abs(vx) < 1e-6:
                continue
            a = vy / vx
            b = y0 - a * x0
            out.append((a, b, float(xs.min()), float(xs.max())))
    return out


def dedupe_lines(lines, at, tol):
    """lines: (a, b, lo, hi); position at coordinate `at`; merge those closer than tol."""
    lines = sorted(lines, key=lambda l: l[0] * at + l[1])
    merged = []
    for l in lines:
        pos = l[0] * at + l[1]
        if merged and pos - (merged[-1][0] * at + merged[-1][1]) < tol:
            # keep the longer one
            if (l[3] - l[2]) > (merged[-1][3] - merged[-1][2]):
                merged[-1] = l
        else:
            merged.append(l)
    return merged


# --------------------------------------------------------------------------- OCR
def erase_dotted_rows(bw):
    """Row separators printed as dots or dashes are thin horizontal ink bands sitting in
    the blank gap between two text lines. Find those bands and blank them, otherwise OCR
    turns them into junk words and misreads the text next to them."""
    h, w = bw.shape
    prof = bw.sum(axis=1) / 255.0
    out = bw.copy()
    for y in range(8, h - 8):
        if prof[y] < 0.08 * w:
            continue
        if prof[y] < prof[y - 1] or prof[y] < prof[y + 1]:
            continue  # not the top of a peak
        if max(prof[y - 7], prof[y + 7]) < 0.3 * prof[y]:
            out[max(0, y - 3):y + 4, :] = 0
    return out


def ocr_words(gray, bw, hmask, vmask):
    text_only = cv2.bitwise_and(bw, cv2.bitwise_not(cv2.dilate(cv2.bitwise_or(hmask, vmask),
                                                               np.ones((3, 3), np.uint8))))
    text_only = erase_dotted_rows(text_only)
    ocr_img = cv2.bitwise_not(text_only)
    d = pytesseract.image_to_data(ocr_img, config="--psm 11 -c preserve_interword_spaces=1",
                                  output_type=pytesseract.Output.DICT)
    words = []
    for i, t in enumerate(d["text"]):
        t = t.strip()
        if not t or float(d["conf"][i]) < 0:
            continue
        x, y, w, h = d["left"][i], d["top"][i], d["width"][i], d["height"][i]
        words.append({"t": t, "x0": x, "y0": y, "x1": x + w, "y1": y + h,
                      "cx": x + w / 2, "cy": y + h / 2, "conf": float(d["conf"][i])})
    return words, ocr_img


CROP = {"scale": 3, "whitelist": True, "psm": 7, "src": "bin", "otsu": False}


def ocr_crop(img, x0, y0, x1, y1, numeric, scale=None):
    """Read one cell on its own. Returns (text, mean_confidence)."""
    scale = scale or CROP["scale"]
    x0, y0, x1, y1 = (int(max(0, v)) for v in (x0, y0, x1, y1))
    crop = img[y0:y1, x0:x1]
    if crop.shape[0] < 8 or crop.shape[1] < 8:
        return "", 0.0
    crop = cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    if CROP["otsu"]:
        crop = cv2.GaussianBlur(crop, (3, 3), 0)
        _, crop = cv2.threshold(crop, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    crop = cv2.copyMakeBorder(crop, 12, 12, 12, 12, cv2.BORDER_CONSTANT, value=255)
    if numeric:
        cfg = f"--psm {CROP['psm']}" + (" -c tessedit_char_whitelist=0123456789.," if CROP["whitelist"] else "")
    else:
        cfg = "--psm 6"
    d = pytesseract.image_to_data(crop, config=cfg, output_type=pytesseract.Output.DICT)
    toks = [(t.strip(), float(c)) for t, c in zip(d["text"], d["conf"]) if t.strip() and float(c) >= 0]
    if not toks:
        return "", 0.0
    return " ".join(t for t, _ in toks), sum(c for _, c in toks) / len(toks)


# --------------------------------------------------------------------------- helpers
SERIAL_OK = re.compile(r"^[0-9lI|Oo]{1,3}\.?$")


def serial_value(tok):
    t = tok.rstrip(".")
    t = re.sub(r"[lI|]", "1", t)
    t = re.sub(r"[Oo]", "0", t)
    return int(t) if t.isdigit() else None


NUMERIC_LIKE = re.compile(r"^[\d.,lIO|o\u20b9%$\s]+$")


def to_decimal(s):
    try:
        return Decimal(s.replace(",", ""))
    except (InvalidOperation, AttributeError):
        return None


def clean_num(v, mode):
    """Repair one numeric string: l/I/| -> 1, O/o -> 0, drop currency marks and thousands
    spaces, and put back a decimal point the OCR dropped (amounts print a fixed number of decimals)."""
    if not v or not NUMERIC_LIKE.match(v):
        return v
    nv = re.sub(r"[lI|]", "1", v)
    nv = re.sub(r"[Oo]", "0", nv)
    nv = re.sub(r"[\u20b9%$]", "", nv)
    nv = re.sub(r"(?<=\d)\s+(?=\d)", "", nv).strip().strip(".,")
    nv = nv.replace(",", ".") if re.fullmatch(r"\d+,\d{1,3}", nv) else nv.replace(",", "")
    if mode and re.fullmatch(r"\d+", nv):
        if set(nv) == {"0"}:
            nv = "0." + "0" * mode
        elif len(nv) > mode:
            nv = nv[:-mode] + "." + nv[-mode:]
    return nv


def column_modes(header, body):
    """For each numeric-looking column: how many decimals it normally prints (0 = integers)."""
    modes = {}
    for c in range(len(header)):
        vals = [r[c] for r in body if r[c]]
        if len(vals) < 2:
            continue
        numeric = [v for v in vals if NUMERIC_LIKE.match(v)]
        if len(numeric) / len(vals) < 0.6:
            continue
        decs = [len(v.split(".")[1]) for v in numeric if re.fullmatch(r"\d+\.\d+", v)]
        common = max(set(decs), key=decs.count) if decs else 0
        modes[c] = common if decs and decs.count(common) >= 0.5 * len(numeric) else 0
    return modes


def repair_numeric_columns(header, body, modes=None):
    """Apply clean_num to every numeric column. Returns a list of what changed."""
    notes = []
    modes = modes if modes is not None else column_modes(header, body)
    for c, mode in modes.items():
        for r in body:
            v = r[c]
            nv = clean_num(v, mode)
            if nv != v:
                notes.append({"column": header[c], "from": v, "to": nv})
                r[c] = nv
    return notes


def reconcile(header, rows, alts, modes):
    """Each numeric cell may have two readings (whole-page OCR and a cell crop). Pick the
    combination per row that satisfies qty x rate = gross and gross - discount = net."""
    roles = {
        "qty": find_col(header, r"\bqty\b", r"quantity"),
        "rate": find_col(header, r"\brate\b", r"\bptr\b", r"\bprice\b"),
        "gross": find_col(header, r"gross"),
        "dis": find_col(header, r"dis\w*\s*amt", r"disc\w*\s*amt", r"dis\w*\s*amount", r"dis\w*\s*an"),
        "net": find_col(header, r"\bnet\b"),
    }
    roles = {k: v for k, v in roles.items() if v is not None}
    notes = []
    if not {"qty", "rate", "gross"} <= set(roles) and not {"gross", "dis", "net"} <= set(roles):
        return notes

    def options(r, c):
        vals = []
        for v in alts.get((r, c), [rows[r][c]]) + [rows[r][c]]:
            v = clean_num(v, modes.get(c, 0))
            if v and to_decimal(v) is not None and v not in vals:
                vals.append(v)
        return vals or [rows[r][c]]

    import itertools
    tol = Decimal("0.05")
    derived_qty_rows = []
    for r in range(len(rows)):
        keys = list(roles)
        pools = [options(r, roles[k]) for k in keys]
        # the quantity can be worked out from the bill's own arithmetic when it was not read
        if {"qty", "rate", "gross"} <= set(roles):
            qi = keys.index("qty")
            extra = []
            for rv, gv in itertools.product(pools[keys.index("rate")], pools[keys.index("gross")]):
                rd, gd = to_decimal(rv), to_decimal(gv)
                if rd and gd and rd > 0:
                    q = gd / rd
                    qr = q.to_integral_value()
                    if qr >= 1 and abs(q - qr) < Decimal("0.02") * max(Decimal(1), qr) + Decimal("0.01") and str(int(qr)) not in pools[qi] + extra:
                        extra.append(str(int(qr)))
            if extra:
                pools[qi] = pools[qi] + extra
                derived_qty_rows.append(r + 1)
        best, best_score = None, None
        for combo in itertools.product(*pools):
            d = dict(zip(keys, (to_decimal(x) for x in combo)))
            bad = 0
            if all(k in d and d[k] is not None for k in ("qty", "rate", "gross")):
                bad += abs(d["qty"] * d["rate"] - d["gross"]) > tol
            dis = d.get("dis") if d.get("dis") is not None else Decimal(0)
            if all(d.get(k) is not None for k in ("gross", "net")):
                bad += abs(d["gross"] - dis - d["net"]) > tol
            # prefer the cell-crop reading only when it is the cleaner one: fewer changes wins ties
            pref = sum(0 if x == rows[r][roles[k]] else 1 for k, x in zip(keys, combo))
            score = (bad, pref)
            if best_score is None or score < best_score:
                best, best_score = combo, score
        if best and best_score[0] == 0:
            for k, x in zip(keys, best):
                c = roles[k]
                if rows[r][c] != x:
                    notes.append({"column": header[c], "row": r + 1, "from": rows[r][c], "to": x,
                                  "why": "chosen so qty x rate = gross and gross - discount = net"})
                    rows[r][c] = x
    return notes


def best_token(text, want_decimal):
    """Pull the number out of a cell that may carry junk ('neersee 40.00', '"420. 00 x')."""
    if not text:
        return ""
    t = re.sub(r"(?<=\d)\s*([.,])\s+(?=\d)", r"\1", text)      # '420. 00' -> '420.00'
    toks = re.findall(r"[0-9OoIl|]+(?:[.,][0-9OoIl|]+)?", t)
    toks = [x for x in toks if re.search(r"[0-9]", x) or len(x) > 1]
    if not toks:
        return ""
    if want_decimal:
        dec = [x for x in toks if re.search(r"[.,]\d", x)]
        if dec:
            return dec[-1]
    return toks[-1]


def is_junk(w):
    """OCR fragments left over from dotted lines: no letters/digits, or a short low-confidence
    lower-case scrap such as 'eee' or 'wae'."""
    t = w["t"]
    if not re.search(r"[A-Za-z0-9]", t):
        return True
    return w["conf"] < 30 and not re.search(r"\d", t) and len(t) <= 6 and not t.isupper()


def find_col(header, *patterns):
    for i, h in enumerate(header):
        hl = h.lower()
        if any(re.search(p, hl) for p in patterns):
            return i
    return None


def arithmetic_checks(header, rows):
    warnings = []
    qty = find_col(header, r"\bqty\b", r"quantity")
    rate = find_col(header, r"\brate\b", r"\bptr\b", r"\bprice\b")
    gross = find_col(header, r"gross")
    net = find_col(header, r"\bnet\b")
    dis = find_col(header, r"dis\w*\s*amt", r"disc\w*\s*amt", r"dis\w*\s*amount")
    for r in rows:
        sr = r[0]
        if not sr:
            continue
        q = to_decimal(r[qty]) if qty is not None else None
        rt = to_decimal(r[rate]) if rate is not None else None
        g = to_decimal(r[gross]) if gross is not None else None
        n = to_decimal(r[net]) if net is not None else None
        d = to_decimal(r[dis]) if dis is not None else Decimal(0)
        if q is not None and rt is not None and g is not None and abs(q * rt - g) > Decimal("0.05"):
            warnings.append(f"row {sr}: qty x rate = {q * rt} but gross = {g}")
        if g is not None and n is not None and d is not None and abs(g - d - n) > Decimal("0.05"):
            warnings.append(f"row {sr}: gross - discount = {g - d} but net = {n}")
    return warnings


# --------------------------------------------------------------------------- main pipeline
def extract(path, debug_path=None):
    gray, angle = load_and_straighten(path)
    bw = binarize(gray)
    hmask, vmask = line_masks(bw)
    H, W = gray.shape

    vlines = fit_lines(vmask, vertical=True)
    hlines = fit_lines(hmask, vertical=False)
    if len(vlines) < 3 or len(hlines) < 2:
        sys.exit("Could not find a table grid (need visible column and row lines).")

    mid_y = float(np.median([(l[2] + l[3]) / 2 for l in vlines]))
    vlines = dedupe_lines(vlines, mid_y, tol=0.008 * W)
    mid_x = float(np.median([(l[2] + l[3]) / 2 for l in hlines]))
    hlines = dedupe_lines(hlines, mid_x, tol=0.008 * H)

    def vx(l, y):
        return l[0] * y + l[1]

    def hy(l, x):
        return l[0] * x + l[1]

    words, ocr_img = ocr_words(gray, bw, hmask, vmask)
    if not words:
        sys.exit("OCR found no text.")

    # column index of a word = number of vertical lines to its left, minus 1
    def col_of(wd):
        n = sum(1 for l in vlines if vx(l, wd["cy"]) < wd["cx"])
        return n - 1

    def greedy_sequence(cands):
        """Follow 1,2,3,... down the page. One unreadable serial is bridged with a
        virtual anchor so the row it belongs to is never dropped."""
        seq = []
        for w in sorted(cands, key=lambda w: w["cy"]):
            v = serial_value(w["t"])
            if v is None:
                continue
            if not seq:
                if v == 1:
                    seq.append((v, w))
            elif v == seq[-1][0] + 1:
                seq.append((v, w))
            elif v == seq[-1][0] + 2:
                y_mid = (seq[-1][1]["cy"] + w["cy"]) / 2
                seq.append((v - 1, {"cy": y_mid, "t": "?", "virtual": True}))
                seq.append((v, w))
        return seq

    # --- the serial-number column is the band that holds a 1,2,3,... sequence
    best_c, anchors = None, []
    for c in range(len(vlines) - 1):
        cands = [w for w in words if col_of(w) == c and SERIAL_OK.match(w["t"])]
        seq = greedy_sequence(cands)
        if len(seq) > len(anchors):
            best_c, anchors = c, seq
    if len(anchors) < 2:
        sys.exit("No serial-number column found (needs Sr./No. numbering 1,2,3...).")
    # drop everything left of it (page edge, notes in the margin)
    vlines = vlines[best_c:]
    ncols = len(vlines) - 1
    x_left = min(vx(l, mid_y) for l in vlines)
    x_right = max(vx(l, mid_y) for l in vlines)
    in_table = [w for w in words if x_left < w["cx"] < x_right and col_of(w) in range(ncols)]

    ys = [w["cy"] for _, w in anchors]
    spacing = float(np.median(np.diff(ys))) if len(ys) > 1 else 40.0
    ys_serial = ys

    # header = text between the two horizontal lines above the first row
    first_y = ys[0]
    mid_x_line = (x_left + x_right) / 2
    hy_vals = sorted(hy(l, mid_x_line) for l in hlines)
    above = [y for y in hy_vals if y < first_y - 0.15 * spacing]
    if not above:
        sys.exit("Could not locate the header row.")
    header_bottom = above[-1]
    prev = [y for y in above if y < header_bottom - 0.3 * spacing]
    header_top = prev[-1] if prev else header_bottom - 2.5 * spacing

    header_words = [w for w in in_table if header_top < w["cy"] < header_bottom]
    header = []
    for c in range(ncols):
        ws = sorted((w for w in header_words if col_of(w) == c), key=lambda w: (round(w["cy"] / (0.6 * spacing)), w["x0"]))
        header.append(" ".join(w["t"] for w in ws).strip() or f"col{c + 1}")
    # unique names
    seen = {}
    for i, h in enumerate(header):
        seen[h] = seen.get(h, 0) + 1
        if seen[h] > 1:
            header[i] = f"{h} ({seen[h]})"

    # --- header cells: read each one again on its own (stacked headers like DIS / %)
    for c in range(ncols):
        x0 = vx(vlines[c], (header_top + header_bottom) / 2) + 4
        x1 = vx(vlines[c + 1], (header_top + header_bottom) / 2) - 4
        txt, conf = ocr_crop(ocr_img, x0, header_top + 4, x1, header_bottom - 3, numeric=False)
        if len(re.findall(r"[A-Za-z0-9]", txt)) >= 2 and conf >= 45:
            header[c] = " ".join(txt.split())
    seen = {}
    for i, h in enumerate(header):
        seen[h] = seen.get(h, 0) + 1
        if seen[h] > 1:
            header[i] = f"{h} ({seen[h]})"

    # --- rows: a row starts on a printed text line that carries several numbers.
    #     Wrapped descriptions and 2-line cells attach to the nearest row start.
    below = [y for y in hy_vals if y > header_bottom + spacing]
    table_bottom = below[-1] if below else float(H)
    body = [w for w in in_table
            if header_bottom < w["cy"] < table_bottom and not is_junk(w)]
    line_h = float(np.median([w["y1"] - w["y0"] for w in body])) if body else 20.0
    body.sort(key=lambda w: w["cy"])
    lines = []
    for w in body:
        if lines and abs(w["cy"] - lines[-1]["cy"]) <= 0.6 * line_h:
            ln = lines[-1]
            ln["words"].append(w)
            ln["cy"] = sum(x["cy"] for x in ln["words"]) / len(ln["words"])
        else:
            lines.append({"cy": w["cy"], "words": [w]})
    for ln in lines:
        ln["cols"] = {col_of(w) for w in ln["words"]} - {0}
        ln["score"] = sum(1 for w in ln["words"] if re.search(r"\d", w["t"]))
    cands = [ln for ln in lines if len(ln["cols"]) >= 3 and ln["score"] >= 3]
    if not cands:
        sys.exit("Could not find any table rows below the header.")
    gap_guess = spacing if len(anchors) >= 3 else float(np.median(np.diff(sorted(l["cy"] for l in cands)))) if len(cands) > 1 else 40.0
    starts = []
    for ln in sorted(cands, key=lambda l: -l["score"]):
        if all(abs(ln["cy"] - s_["cy"]) > 0.6 * gap_guess for s_ in starts):
            starts.append(ln)
    starts.sort(key=lambda l: l["cy"])
    row_gap = float(np.median(np.diff([ln["cy"] for ln in starts]))) if len(starts) > 1 else gap_guess

    # a gap of two or more row heights means a row the OCR could not read: keep its place
    filled = []
    virtual_rows = []
    for i, st in enumerate(starts):
        filled.append(st)
        if i + 1 < len(starts):
            gap = starts[i + 1]["cy"] - st["cy"]
            k = int(round(gap / row_gap)) - 1
            for j in range(1, k + 1):
                v = {"cy": st["cy"] + gap * j / (k + 1), "words": [], "cols": set(), "virtual": True}
                filled.append(v)
                virtual_rows.append(len(filled))
    starts = filled
    nrows = len(starts)

    cells = [[[] for _ in range(ncols)] for _ in range(nrows + 1)]  # last = footer
    for ln in lines:
        d = [abs(ln["cy"] - st["cy"]) for st in starts]
        r = int(np.argmin(d))
        if d[r] > 0.65 * row_gap:
            r = nrows  # beyond the last row: totals / notes
        for w in ln["words"]:
            cells[r][col_of(w)].append(w)
    bounds = [header_bottom] + [st["cy"] for st in starts]

    def cell_text(ws):
        ws = sorted(ws, key=lambda w: (round(w["cy"] / (0.6 * line_h)), w["x0"]))
        return " ".join(w["t"] for w in ws).strip()

    rows = [[cell_text(cells[r][c]) for c in range(ncols)] for r in range(nrows)]
    footer = [cell_text(cells[nrows][c]) for c in range(ncols)]

    # --- numeric columns: read every cell again, digits only. Whole-page OCR skips lone digits.
    NUM_HDR = re.compile(r"qty|quant|rate|mrp|m\.?r\.?p|n\.?rp|amt|amount|hsn|gst|dis|free|net|gross|tax|price|value|sr", re.I)
    alts = {}
    for c in range(0, ncols):
        vals = [r[c] for r in rows if r[c]]
        numericish = len(vals) >= 2 and sum(1 for v in vals if NUMERIC_LIKE.match(v)) / len(vals) >= 0.6
        if not (numericish or NUM_HDR.search(header[c])):
            continue
        toks = [best_token(v, True) for v in vals]
        dec_type = bool(toks) and sum(1 for x in toks if re.search(r"[.,]", x)) / len(toks) >= 0.5
        for r in range(nrows):
            cy = starts[r]["cy"]
            x0 = vx(vlines[c], cy) + 4
            x1 = vx(vlines[c + 1], cy) - 4
            txt, conf = ocr_crop(gray if CROP["src"] == "gray" else ocr_img, x0, cy - 0.45 * row_gap, x1, cy + 0.45 * row_gap, numeric=True)
            txt = txt.replace(" ", "")
            g = best_token(rows[r][c], dec_type)
            t = best_token(txt, dec_type) if conf >= 25 else ""
            alts[(r, c)] = [g, t]
            good_g = bool(re.fullmatch(r"\d+[.,]\d{2,3}", g)) if dec_type else bool(re.fullmatch(r"\d{1,4}", g))
            rows[r][c] = g if good_g else (t or g)
    # serial column: keep what was read when it fits 1,2,3..., otherwise number the rows
    serial_mismatch = []
    serial_read = [r[0] for r in rows]
    for r in range(nrows):
        read = serial_value(rows[r][0]) if SERIAL_OK.match(rows[r][0] or "") else None
        if read != r + 1:
            serial_mismatch.append(r + 1)
        rows[r][0] = str(r + 1)

    # columns with no header and no data at all are page edges / margins
    keep = [c for c in range(ncols) if any(r[c] for r in rows) or not re.fullmatch(r"col\d+", header[c])]
    header = [header[c] for c in keep]
    rows = [[r[c] for c in keep] for r in rows]
    footer = [footer[c] for c in keep]
    ncols = len(keep)

    modes = column_modes(header, rows)
    notes = repair_numeric_columns(header, rows, modes)
    notes += reconcile(header, rows, alts, modes)
    report = {
        "skew_corrected_degrees": round(angle, 2),
        "columns_found": ncols,
        "rows_found": nrows,
        "last_serial": anchors[-1][0],
        "warnings": [],
        "repairs": notes,
    }

    read_serials = [v for v in (serial_value(x) if x and SERIAL_OK.match(x) else None for x in serial_read) if v]
    if read_serials and max(read_serials) > nrows:
        report["warnings"].append(
            f"serial numbers run to {max(read_serials)} but only {nrows} rows were found - rows may be missing")
    if virtual_rows:
        report["warnings"].append(
            f"row(s) {virtual_rows} could not be read from the photo (kept as empty placeholders)")
    if serial_mismatch:
        report["warnings"].append(f"serial number does not match its position for rows {serial_mismatch}")
    report["warnings"] += arithmetic_checks(header, rows)

    if any(footer):
        rows_out = rows + [footer]
    else:
        rows_out = rows

    if debug_path:
        dbg = cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
        for l in vlines:
            cv2.line(dbg, (int(vx(l, 0)), 0), (int(vx(l, H)), H), (0, 0, 255), 2)
        for y in bounds:
            cv2.line(dbg, (int(x_left), int(y)), (int(x_right), int(y)), (255, 0, 0), 1)
        for w in words:
            cv2.rectangle(dbg, (w["x0"], w["y0"]), (w["x1"], w["y1"]), (0, 160, 0), 1)
        cv2.imwrite(str(debug_path), dbg)

    return header, rows_out, report


def main():
    ap = argparse.ArgumentParser(description="Photo of a bill -> CSV, every column kept as printed")
    ap.add_argument("image")
    ap.add_argument("-o", "--output")
    ap.add_argument("--debug", action="store_true", help="write <name>.debug.png")
    args = ap.parse_args()

    src = Path(args.image)
    out = Path(args.output) if args.output else src.with_suffix(".csv")
    dbg = out.with_suffix(".debug.png") if args.debug else None
    header, rows, report = extract(src, dbg)

    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)
    out.with_suffix(".report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"{len(rows)} rows x {len(header)} columns -> {out}")
    for msg in report["warnings"]:
        print("WARNING:", msg)


if __name__ == "__main__":
    main()
