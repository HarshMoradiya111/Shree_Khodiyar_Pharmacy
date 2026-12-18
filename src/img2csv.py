#!/usr/bin/env python3
"""img2csv - convert a picture of a bordered table into a CSV file.

Works on tables with visible grid lines (invoices, bills, reports).
Uses OpenCV to find the cells and Tesseract to read each one.
"""
import argparse
import csv
import os
import re
import sys
from pathlib import Path

import cv2
import numpy as np
import pytesseract

if os.name == "nt":
    for cand in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ):
        if os.path.isfile(cand):
            pytesseract.pytesseract.tesseract_cmd = cand
            break


def find_cells(gray):
    """Return a list of (x, y, w, h) boxes for every cell in the image."""
    bw = cv2.adaptiveThreshold(
        gray, 255, cv2.ADAPTIVE_THRESH_MEAN_C, cv2.THRESH_BINARY_INV, 15, 10
    )
    h, w = bw.shape
    hk = cv2.getStructuringElement(cv2.MORPH_RECT, (max(w // 40, 20), 1))
    vk = cv2.getStructuringElement(cv2.MORPH_RECT, (1, max(h // 40, 20)))
    horiz = cv2.morphologyEx(bw, cv2.MORPH_OPEN, hk)
    vert = cv2.morphologyEx(bw, cv2.MORPH_OPEN, vk)
    horiz = cv2.dilate(horiz, np.ones((3, 3), np.uint8))
    vert = cv2.dilate(vert, np.ones((3, 3), np.uint8))
    grid = cv2.bitwise_or(horiz, vert)

    inv = cv2.bitwise_not(grid)
    contours, _ = cv2.findContours(inv, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    cells = []
    for c in contours:
        x, y, cw, ch = cv2.boundingRect(c)
        if cw < 15 or ch < 10:
            continue
        if cw > 0.98 * w and ch > 0.98 * h:
            continue
        cells.append((x, y, cw, ch))
    return cells


def contains(a, b):
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax <= bx and ay <= by and ax + aw >= bx + bw and ay + ah >= by + bh


def group_tables(cells):
    """Split cells into separate tables (outer box -> its inner cells)."""
    cells = sorted(set(cells), key=lambda c: c[2] * c[3], reverse=True)
    tables = []
    used = set()
    for i, outer in enumerate(cells):
        if i in used:
            continue
        inner = [
            j for j, c in enumerate(cells)
            if j != i and j not in used and contains(outer, c)
        ]
        leaf = [
            j for j in inner
            if not any(k != j and contains(cells[j], cells[k]) for k in inner)
        ]
        if len(leaf) >= 4:
            tables.append([cells[j] for j in leaf])
            used.update(inner)
            used.add(i)
    if not tables and cells:
        tables.append(cells)
    tables.sort(key=lambda t: len(t), reverse=True)
    return tables


def cluster(values, tol):
    """Cluster sorted numbers; return the mean of each cluster."""
    values = sorted(values)
    groups = [[values[0]]]
    for v in values[1:]:
        if v - groups[-1][-1] <= tol:
            groups[-1].append(v)
        else:
            groups.append([v])
    return [sum(g) / len(g) for g in groups]


def nearest(value, centers):
    return min(range(len(centers)), key=lambda i: abs(centers[i] - value))


def ocr_cell(gray, box, lang, scale=3):
    x, y, w, h = box
    pad = 3
    crop = gray[y + pad:y + h - pad, x + pad:x + w - pad]
    if crop.size == 0:
        return ""
    crop = cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    _, crop = cv2.threshold(crop, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    crop = cv2.copyMakeBorder(crop, 10, 10, 10, 10, cv2.BORDER_CONSTANT, value=255)
    text = pytesseract.image_to_string(crop, lang=lang, config="--psm 6")
    return " ".join(text.split())


def table_to_rows(gray, cells, lang):
    heights = [c[3] for c in cells]
    tol_y = max(4, int(np.median(heights) * 0.25))
    tol_x = 6
    row_tops = cluster([c[1] for c in cells], tol_y)
    col_lefts = cluster([c[0] for c in cells], tol_x)

    rows = [[""] * len(col_lefts) for _ in row_tops]
    table_right = max(b[0] + b[2] for b in cells)
    for box in cells:
        r = nearest(box[1], row_tops)
        c = nearest(box[0], col_lefts)
        spans = sum(1 for cl in col_lefts if box[0] - tol_x <= cl < box[0] + box[2] - tol_x)
        if spans > 1 and abs(box[0] + box[2] - table_right) <= tol_x * 2:
            c = len(col_lefts) - 1
        text = ocr_cell(gray, box, lang)
        rows[r][c] = (rows[r][c] + " " + text).strip() if rows[r][c] else text
    rows = [r for r in rows if any(r)]
    keep = [i for i in range(len(rows[0])) if any(r[i] for r in rows)]
    rows = [[r[i] for i in keep] for r in rows]
    return clean(rows)


NUMERIC_LIKE = re.compile(r"^[\d.,lIO|o\u20b9%$\s]+$")


def clean(rows):
    """Fix common OCR slips: l/I/| read for 1, O for 0, stray currency marks,
    thousands spaces ('1 868.00'), and spaces around '/' in dates."""
    if len(rows) < 2:
        return rows
    header, body = rows[0], rows[1:]
    for c in range(len(header)):
        vals = [r[c] for r in body if r[c]]
        if not vals:
            continue
        numeric = sum(1 for v in vals if NUMERIC_LIKE.match(v))
        if numeric / len(vals) >= 0.7:
            for r in body:
                v = r[c]
                if v and NUMERIC_LIKE.match(v):
                    v = re.sub(r"[lI|]", "1", v)
                    v = re.sub(r"[Oo]", "0", v)
                    v = re.sub(r"[\u20b9%$]", "", v)
                    v = re.sub(r"(?<=\d)\s+(?=\d)", "", v).strip()
                    r[c] = v
    for r in body:
        for c, v in enumerate(r):
            if re.fullmatch(r"\d{1,2}\s*/\s*\d{4}", v):
                r[c] = re.sub(r"\s*/\s*", "/", v)
    return rows


def main():
    ap = argparse.ArgumentParser(description="Convert a table image to CSV")
    ap.add_argument("image")
    ap.add_argument("-o", "--output", help="output .csv (default: image name)")
    ap.add_argument("--table", type=int, default=0,
                    help="which table to export, 0 = largest (use --list)")
    ap.add_argument("--list", action="store_true", help="list tables and exit")
    ap.add_argument("--lang", default="eng", help="tesseract language(s)")
    ap.add_argument("--debug", action="store_true", help="save debug_cells.png")
    args = ap.parse_args()

    img = cv2.imread(args.image)
    if img is None:
        sys.exit(f"Cannot read image: {args.image}")
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    tables = group_tables(find_cells(gray))
    if not tables:
        sys.exit("No table grid found. This tool needs visible cell borders.")

    if args.list:
        for i, t in enumerate(tables):
            xs = [c[0] for c in t]; ys = [c[1] for c in t]
            print(f"table {i}: {len(t)} cells, top-left ({min(xs)}, {min(ys)})")
        return

    if args.table >= len(tables):
        sys.exit(f"Only {len(tables)} table(s) found.")
    cells = tables[args.table]

    if args.debug:
        dbg = img.copy()
        for x, y, w, h in cells:
            cv2.rectangle(dbg, (x, y), (x + w, y + h), (0, 0, 255), 2)
        cv2.imwrite("debug_cells.png", dbg)

    rows = table_to_rows(gray, cells, args.lang)
    out = Path(args.output) if args.output else Path(args.image).with_suffix(".csv")
    with open(out, "w", newline="", encoding="utf-8") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)
    print(f"Wrote {len(rows)} rows x {len(rows[0])} cols -> {out}")


if __name__ == "__main__":
    main()
