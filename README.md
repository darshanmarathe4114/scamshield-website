# ScamShield — Fake Message & URL Scanner (Single Folder Edition)

All website source files are placed directly inside this single folder (no subfolders).

## Run the Python Website
```powershell
python app.py
```
Then open `http://127.0.0.1:5000` in your browser.

To allow access from your mobile phone on the same Wi-Fi/hotspot:
```powershell
$env:SCAMSHIELD_HOST = "0.0.0.0"
python app.py
```

## Run Without Python (Offline Single File)
Double-click **`scamshield-offline.html`** in Chrome, Edge, Firefox, or Safari.

## Run Automated Tests
```powershell
python -m unittest test_scanners.py -v
```

## Files in This Folder
- `app.py` — HTTP server & REST API
- `database.py` — SQLite scan history (`scans.db`)
- `common.py` — Risk classification (`FAKE` / `NOT FAKE`) & URL extractor
- `message_scanner.py` — Fake/phishing/spam message scanner
- `url_scanner.py` — Fake/lookalike URL scanner
- `index.html`, `styles.css`, `app.js` — Web frontend
- `scamshield-offline.html` — Standalone single-file HTML version
- `test_scanners.py` — Automated unit & API tests
- `requirements.txt` — Zero required third-party packages
