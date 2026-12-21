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

The app accepts uploads up to 25 MB. Uploaded files are processed in a temporary file and deleted after analysis; reports are not stored. Use sanitized or synthetic logs for public demos because access logs can contain IP addresses, URLs, and other sensitive information.

## Try the example

1. Start the app with `python PyLog.py`.
2. Upload `Example/sample_before.log`.
3. Set **Latency SLO** to `500ms`.
4. Choose **HTML** to view the report or **PDF** to download it.

The sample produces SLO pressure, 5xx spikes, slow endpoints, suspicious clients, broken contracts and dead links.

## Screenshot

![LogDetective report on the live site](docs/screenshots/report.png)

Long screenshot of the live report generated from `Example/sample_before.log` with a `500ms` SLO.

## What the report shows

- **Summary and SLO:** request count, skipped lines, traffic rate, busiest minute, sampled SLO attainment and availability.
- **Findings:** plain-language notes for SLO misses, 5xx spikes with a preceding slowdown clue, latency drift, client flags, repeated failures, contract errors and dead links.
- **Endpoints and errors:** slowest endpoints by sampled p50/p95/p99, traffic share, 5xx rate, bad-request rate, bytes sent, status-code breakdown and worst requests.
- **Timeline:** compact traffic and 5xx bars with start time and minutes per character.
- **PDF:** the same summary, findings and sections as a downloadable report.

## Supported inputs and limits

- Apache/Nginx common or combined access logs, JSON-lines logs, and gzip-compressed files.
- Response-time fields such as `rt=`, `request_time=`, `urt=`, `duration=`, or a trailing numeric field; choose `s`, `ms` or `us` for the unit.
- Uploads are capped at 25 MB and decompressed log content at 100 MB.
- Endpoint percentiles use up to 20,000 sampled timings per endpoint; error spikes need at least five active minutes.
- Paths collapse numeric IDs to `:id` and token-like segments to `:key`; query strings are ignored for grouping.

## Example files

- `Example/sample_before.log` - synthetic Apache access log with 10,383 lines, including 5xx spikes and SLO pressure.
- `Example/logdetective-report.pdf` - PDF report generated from that log with a `500ms` SLO.

## Tests

```bash
pip install pytest
python -m pytest tests -q
python sprint_count.py .
```

`PyLog.py` must stay within the 300-line limit reported by `sprint_count.py`; tests and docs do not count toward it.

## AI Usage

I took AI help to add the PDF export feature and to generate test cases for this project.
