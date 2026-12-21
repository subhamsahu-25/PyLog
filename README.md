# LogDetective

LogDetective analyzes Apache/Nginx access logs and reports error spikes, slow endpoints, latency drift, suspicious clients, repeated failures, broken links, and the slowest requests. Results can be viewed as an HTML report or downloaded as a PDF.

## Run locally

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python PyLog.py
```

Open http://localhost:5000.

Upload a `.log`, `.txt`, or `.gz` access-log file. Choose the response-time unit used by your log (`s`, `ms`, or `us`). The optional SLO accepts values such as `500ms` or `1.5s`. Under **Output**, pick **HTML** for the on-page report or **PDF** to download a PDF report.

The app accepts uploads up to 25 MB. Decompressed log content is capped at 100 MB. Uploaded files are processed in a temporary file and deleted after analysis; reports are not stored. Use sanitized or synthetic logs for public demos because access logs can contain IP addresses, URLs, and other sensitive information.

## Example files

- `Example/sample_before.log` - synthetic Apache access log with 10,383 lines, including 5xx spikes and SLO pressure.
- `Example/logdetective-report.pdf` - PDF report generated from that log with a `500ms` SLO.

## Deploy on Render

1. Push `PyLog.py` and `requirements.txt` to a public GitHub repository.
2. In Render, choose **New + → Web Service** and connect the repository.
3. Set **Runtime** to Python.
4. Set **Build Command** to `pip install -r requirements.txt`.
5. Set **Start Command** to `gunicorn PyLog:app`.
6. Deploy. Share the public `onrender.com` URL with judges.

Gunicorn is for Linux/macOS hosting. On Windows, use `python PyLog.py` for local development.
