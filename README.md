# PharmaDesk

Offline pharmacy billing and inventory app for personal use. Node.js + Express + SQLite, keyboard-driven web UI.
All data stays in `data/pharmacy.db` on your own computer.

## Run

### Windows

Run `Start_Pharmacy.bat` from the repository. On first launch, it downloads and caches Node.js in that clone if the computer does not already have a compatible version; this requires an internet connection once for that clone. After setup, the app runs locally and does not need internet access.

### Other platforms / development

    npm install
    npm start

Open http://localhost:3000

## Keyboard shortcuts

- F2 Items, F3 Parties, F4 Import
- `/` focus search, Up/Down move, Enter edit, Delete remove
- Ctrl+N new item, Ctrl+S save, Esc cancel

## Importing medicines

1. Download a CSV, for example the Indian Medicine Dataset on GitHub (junioralive/Indian-Medicine-Dataset).
2. Open Import (F4), choose the file, click Preview, then Import.
3. Discontinued rows and duplicates (same name + company + pack) are skipped.
4. The dataset has no HSN or GST, so every imported item gets the default GST you pick. Correct it per item later.

## Backup

Copy `data/pharmacy.db` regularly (stop the app first, or copy the `.db`, `.db-wal` and `.db-shm` files together).

## Roadmap

1. Done: item and party masters, CSV import
2. Purchase entry with batch and expiry (stock movements table already exists)
3. Sales billing with earliest-expiry batch selection and GST invoice print
4. Returns, ledgers, payments
5. Reports: expiry, low stock, GST, profit
