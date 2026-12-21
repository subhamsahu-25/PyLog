#!/usr/bin/env python3
import gzip, json, random, re, sys, zlib; from collections import Counter, defaultdict, namedtuple
from datetime import datetime, timezone; from email.utils import parsedate_to_datetime; from functools import lru_cache
from statistics import median; from heapq import heappush, heappop; from math import isfinite; from io import BytesIO
from html import escape; from flask import Flask, request, render_template_string, Response
import os, tempfile; from reportlab.lib.pagesizes import A4; from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
Rec = namedtuple("Rec", "ts ip method path status size secs ua")
LINE = re.compile(r'^(?:\S+ )?(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?(.*)$')
TIMING = re.compile(r'(?:^|\s)(?:rt|request_time|urt|duration)=(\d+(?:\.\d+)?)|"?(\d+(?:\.\d+)?)"?\s*$')
APACHE = re.compile(r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2})(?:\s+([+-]\d{2}:?\d{2}|[Zz]))?$")
TOKEN = re.compile(r"^(?=.*\d.*\d.*\d)(?=.*[A-Za-z])[\w-]{8,}$")
AUTH = re.compile(r"(?<![a-z])(login|signin|sign-in|auth|oauth|token|password|passwd)(?![a-z])", re.I)
PROBE = re.compile(r"\.env|\.git|wp-admin|wp-login|phpmyadmin|xmlrpc|\.php|cgi-bin|etc/passwd|\.\./|\.sql$", re.I)
HINTS = {401: "failed auth", 403: "forbidden", 404: "missing page", 422: "invalid payload", 429: "rate limited",
         499: "client gave up", 500: "app error", 502: "upstream down", 503: "overloaded", 504: "upstream timeout"}
SCALE, RESERVOIR, INF, TOP, MIN_REQS, MAX_LOG = {"s": 1., "ms": 1e-3, "us": 1e-6}, 20000, 1e999, 8, 20, 10**8
@lru_cache(maxsize=8192)
def parse_time(s):
    try:
        s = s.strip()
        if m := APACHE.match(s):
            tz = (m[5] or "+0000").replace(":", ""); tz = "+0000" if tz in ("Z", "z") else tz
            dt = parsedate_to_datetime(f"{int(m[1]):02d} {m[2]} {m[3]} {m[4]} {tz}")
        else:
            try: dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s)
            except ValueError:
                n = float(s)
                if not isfinite(n): return None
                a = abs(n); n /= 1e9 if a >= 1e17 else 1e6 if a >= 1e14 else 1e3 if a >= 1e11 else 1
                dt = datetime.fromtimestamp(n, timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError): return None
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).timestamp()
def from_json(line, scale):
    d = json.loads(line); g = lambda *keys: next((d[k] for k in keys if d.get(k) not in (None, "")), None)
    req = str(g("request") or "-").split() + ["-"]; secs = g("request_time", "duration", "latency", "response_time")
    if secs is not None: secs = float(secs)
    if secs is not None and (not isfinite(secs) or secs < 0): raise ValueError("bad timing")
    size = g("bytes", "body_bytes_sent", "size"); size = max(0, 0 if size in (None, "-") else int(size))
    return Rec(parse_time(str(g("time", "timestamp", "@timestamp", "ts"))), str(g("remote_addr", "ip") or "-"),
               str(g("method", "request_method") or req[0]), str(g("path", "uri", "request_uri", "url") or req[1]),
               int(g("status", "status_code")), size, None if secs is None else secs * scale,
               str(g("http_user_agent", "user_agent", "ua") or ""))
def parse_line(line, scale):
    try:
        if line.startswith("{"):
            rec = from_json(line, scale)
        else:
            ip, ts, req, status, size, ua, rest = LINE.match(line).groups()
            parts, timing = req.split() + ["-", "-"], TIMING.search(rest)
            rec = Rec(parse_time(ts), ip, parts[0], parts[1], int(status), int(size) if size.isdigit() else 0,
                      float(timing.group(1) or timing.group(2)) * scale if timing else None, ua or "")
        return rec if rec.ts is not None and 100<=rec.status<=599 and (rec.secs is None or isfinite(rec.secs)) else None
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError): return None
@lru_cache(maxsize=65536)
def normalize(path):
    out = []
    for s in (s for s in path.split("?")[0].split("#")[0].split("/") if s):
        stem, dot, ext = s.partition("."); base = stem if dot and stem else s
        tag = ":id" if base.isdigit() else ":key" if TOKEN.match(base) else ""
        out.append(tag + ("." + ext if tag and dot and stem else "") if tag else s)
    return ("/" if path.startswith("/") else "") + "/".join(out)
def open_log(path):
    if path == "-": return sys.stdin
    with open(path, "rb") as fh: gzipped = fh.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rt", errors="replace") if gzipped else open(path, "rt", errors="replace")
def lines(fh):
    used, buf = 0, ""
    while chunk := fh.read(65536):
        if (used := used + len(chunk)) > MAX_LOG: raise ValueError(f"log exceeds decompressed size limit ({MAX_LOG})")
        buf += chunk; parts = buf.split("\n"); buf = parts.pop(); yield from parts
    if buf: yield buf
class Acc:
    def __init__(self):
        self.n = self.e5 = self.e4 = self.size = self.tn = 0; self.tsum, self.times, self.tags = 0.0, [], Counter()
    def add(self, r):
        self.n += 1; self.size += r.size; self.e5 += r.status >= 500; self.e4 += r.status in (400, 405, 409, 415, 422)
        if r.secs is not None:
            self.tn += 1; self.tsum += r.secs
            if len(self.times) < RESERVOIR: self.times.append(r.secs)
            elif (j := random.randrange(self.tn)) < RESERVOIR: self.times[j] = r.secs
class Model:
    def __init__(self, slo):
        if slo is not None and (not isfinite(slo) or slo <= 0): raise ValueError("SLO must be positive and finite")
        self.n = self.bad = self.e5 = 0; self.first, self.last = INF, -INF; self.slo = slo if slo is not None else INF
        self.sample = ""; self.ep, self.ip, self.uas = defaultdict(Acc), defaultdict(Acc), defaultdict(set)
        self.cell, self.minute, self.worst = defaultdict(Acc), defaultdict(Acc), []
        self.codes, self.dead, self.storm = Counter(), Counter(), Counter()
    def add(self, r):
        self.n += 1; self.first, self.last = min(self.first, r.ts), max(self.last, r.ts)
        e, mn, ip = normalize(r.path), int(r.ts // 60), self.ip[r.ip]; self.codes[r.status] += 1
        for acc in (self.ep[e], ip, self.cell[(e, mn)], self.minute[mn]): acc.add(r)
        if r.secs is not None:
            heappush(self.worst, (r.secs, r.ts, r.path))
            if len(self.worst) > 5: heappop(self.worst)
        if len(self.uas[r.ip]) < 12: self.uas[r.ip].add(r.ua)
        if AUTH.search(e): ip.tags["auth"] += 1; ip.tags["authfail"] += r.status in (400, 401, 403, 422, 429)
        if r.status in (400, 401, 403, 404, 405) and PROBE.search(r.path): ip.tags["probe"] += 1
        if r.status >= 500: self.e5 += 1; self.storm[(r.ip, e, mn)] += 1
        if r.status == 404 and not PROBE.search(r.path): self.dead[e] += 1
def analyze(path, scale, slo):
    m = Model(slo)
    try:
        with open_log(path) as fh:
            for line in lines(fh):
                line = line.strip(); rec = parse_line(line, scale) if line else None
                if rec: m.add(rec)
                elif line: m.bad += 1; m.sample = m.sample or line[:80]
    except (OSError, EOFError, ValueError, zlib.error) as e:
        sys.exit(f"logdetective: cannot read {path}: {getattr(e, 'strerror', None) or e}")
    return m if m.n else sys.exit(f"logdetective: no usable requests in {path}: {m.sample!r}")
def pct(vals, p):
    s = sorted(vals); return s[max(0, (len(s) * p + 99) // 100 - 1)] if s else None
stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
clock = lambda m, mn: stamp(mn * 60)[11:16] if m.last - m.first < 86400 else stamp(mn * 60)[5:16]
def surges(series, k, floor, ratio=1.0, ok=lambda mn: True):
    vals = [v for _, v in series]
    if len(vals) < 5: return [], 0
    med = median(vals); limit = max(med + k * 1.4826 * median(abs(v-med) for v in vals), med * ratio, floor); runs = []
    for mn in sorted(mn for mn, v in series if v > limit and ok(mn)):
        if runs and mn - runs[-1][-1] <= 2: runs[-1].append(mn)
        else: runs.append([mn])
    return runs, med
def explain(m, run):
    errs, slow = Counter(), defaultdict(list)
    for (e, mn), c in m.cell.items():
        if run[0] <= mn <= run[-1] and c.e5: errs[e] += c.e5
        norm = m.ep[e].tsum / max(m.ep[e].tn, 1)
        if norm > 0 and run[0] - 20 <= mn < run[0] and c.tn >= 3:
            x = c.tsum / c.tn
            if x >= max(2 * norm, norm + 0.05): slow[e].append((mn, x / norm))
    cands = [(max(x for _, x in v), min(v)[0], e) for e, v in slow.items() if e in errs and len(v) >= 2]
    top, cause = [(e, n) for e, n in errs.most_common(3) if n], "unknown"
    if cands:
        x, t, e = max(cands)
        cause = f"{e} slowed to {x:.0f}x its normal latency at {clock(m, t)}, {run[0] - t} min before its errors"
    elif top: cause = f"{top[0][0]} threw {top[0][1] / sum(errs.values()):.0%} of 5xx; no earlier slowdown on it"
    return {"worst": ", ".join(f"{e} ({n})" for e, n in top), "cause": cause}
def error_spikes(m):
    runs, base = surges([(mn, v.e5 / v.n) for mn, v in m.minute.items() if v.n >= 5], 4, 0.01,
                        ok=lambda mn: m.minute[mn].e5 >= 3)
    chosen = sorted(((sum(m.minute[mn].e5 for mn in r), r) for r in runs), key=lambda x: -x[0])[:5]
    return [{"start": clock(m, r[0]), "end": clock(m, r[-1]), "errors": n, "normal": base,
             "rate": max(m.minute[mn].e5 / m.minute[mn].n for mn in r), **explain(m, r)} for n, r in chosen]
def suspects(m):
    out = []
    for ip, s in m.ip.items():
        t, share, agents = s.tags, s.n / m.n, len(m.uas[ip])
        why = [msg for ok, msg in (
            (t["auth"] >= 10 and t["authfail"] >= 0.8 * t["auth"], f"brute-force: {t['authfail']} failed logins"),
            (t["probe"] >= 5, f"scanner: {t['probe']} probes for admin/config files"),
            (agents >= 5 and s.n >= 30, f"rotates {agents}+ user agents"),
            (s.n >= 100 and share >= 0.1 and len(m.ip) > 5, f"heavy client: {share:.0%} of traffic")) if ok]
        if why: out.append({"ip": ip, "reqs": s.n, "sent": s.size, "why": "; ".join(why)})
    return sorted(out, key=lambda x: -x["reqs"])[:TOP]
def drift(m):
    per = defaultdict(list)
    for (e, mn), c in sorted(m.cell.items()):
        if c.tn >= 3: per[e].append(c.tsum / c.tn)
    out = [(b / a - 1, e, a, b) for e, v in per.items() if (k := len(v) // 3) >= 4
           and (a := median(v[:k])) > 0 and (b := median(v[-k:])) >= max(1.4 * a, a + 0.02)]
    return [{"endpoint": e, "early": a, "late": b, "change": x} for x, e, a, b in sorted(out, reverse=True)[:3]]
def timeline(m):
    lo, hi = min(m.minute), max(m.minute); step = -(-(hi - lo + 1) // 60)
    cols = [[0, 0] for _ in range((hi - lo) // step + 1)]
    for mn, v in m.minute.items(): cols[(mn - lo) // step][0] += v.n; cols[(mn - lo) // step][1] += v.e5
    bar = lambda i: "".join(" .:-=+*#@"[round(c[i] / (max(x[i] for x in cols) or 1) * 8)] for c in cols)
    return {"start": clock(m, lo), "step": step, "traffic": bar(0), "errors": bar(1)}
def diagnose(m, min_n):
    timed, total_t = sum(s.tn for s in m.ep.values()), sum(s.tsum for s in m.ep.values()) or 1
    within = sum(s.tn * sum(t<=m.slo for t in s.times) / len(s.times) for s in m.ep.values() if s.times) / (timed or 1)
    rows = [{"endpoint": e, "reqs": s.n, "p50": pct(s.times, 50), "p95": pct(s.times, 95), "p99": pct(s.times, 99),
             "time": s.tsum / total_t, "5xx": s.e5 / s.n, "bad": s.e4 / s.n, "sent": s.size}
            for e, s in m.ep.items() if s.n >= min_n]
    rows.sort(key=lambda r: (r["p95"] or 0, r["reqs"]), reverse=True)
    d = {"summary": {"requests": m.n, "skipped": m.bad, "timed": timed, "from": stamp(m.first), "to": stamp(m.last),
                     "avg_rps": m.n / max(m.last - m.first, 1), "peak": max(v.n for v in m.minute.values())},
         "slo": {"target": m.slo, "within": within, "availability": 1 - m.e5 / m.n} if m.slo < INF and timed else None,
         "endpoints": rows[:TOP], "error_spikes": error_spikes(m), "drift": drift(m), "suspects": suspects(m),
         "timeline": timeline(m), "contract": sorted((r for r in rows if r["bad"]>=0.05), key=lambda r: -r["bad"])[:3],
         "storms": [{"ip": ip, "endpoint": e, "when": clock(m, mn), "errors": n}
                    for (ip, e, mn), n in m.storm.most_common(3) if n >= 10],
         "codes": [{"code": c, "n": n, "meaning": HINTS.get(c, "")} for c, n in m.codes.most_common() if c >= 400][:5],
         "dead_links": [{"endpoint": e, "hits": n} for e, n in m.dead.most_common(TOP) if n >= 3],
         "worst": [{"took": t, "when": stamp(ts), "path": p} for t, ts, p in sorted(m.worst, reverse=True)]}
    d["slo_text"] = "" if not d["slo"] else f"SLO: {within:.1%} within {dur(m.slo)}; availability {1-m.e5/m.n:.2%}"
    d["headlines"] = headlines(d); return d
def headlines(d):
    out = [] if d["summary"]["timed"] else ["no response-time data found, so latency and SLO analysis is skipped"]
    if d["slo"] and (d["slo"]["within"] < 1 or d["slo"]["availability"] < 1):
        s = d["slo"]; out.append(f"SLO miss: {s['within']:.1%} in {dur(s['target'])}, avail {s['availability']:.0%}")
    out += [f"5xx spike {s['start']}-{s['end']}: {s['errors']} errors, peak {s['rate']:.0%} "
            f"(normal {s['normal']:.1%}). Clue: {s['cause']}" for s in d["error_spikes"][:2]]
    out += [f"{s['endpoint']} slowed over the log: median {dur(s['early'])} -> {dur(s['late'])} "
            f"({s['change']:+.0%}); check load, cache or data growth" for s in d["drift"][:1]]
    out += [f"client to inspect {s['ip']}: {s['why']}" for s in d["suspects"][:2]]
    out += [f"repeated failures: {s['ip']} sent {s['errors']} requests to failing {s['endpoint']} "
            f"in one minute at {s['when']}" for s in d["storms"][:1]]
    if d["contract"]: c = d["contract"][0]; out.append(f"contract errors on {c['endpoint']}: {c['bad']:.0%} of reqs")
    if d["dead_links"]: x = d["dead_links"][0]; out.append(f"broken links: {x['endpoint']} ({x['hits']} 404s)")
    return out or ["nothing alarming found"]
dur = lambda x: "-" if x is None else f"{x * 1000:.0f}ms" if x < 1 else f"{x:.2f}s"
def fmt(v, col):
    if v is None: return "-"
    if col in ("p50", "p95", "p99", "took", "early", "late", "target"): return dur(v)
    if col in ("5xx", "bad", "rate"): return f"{v:.1%}"
    if col in ("change", "time"): return f"{v:+.0%}" if col == "change" else f"{v:.0%}"
    if col == "sent":
        n = float(v); i = 0
        while n >= 1024 and i < 3: n /= 1024; i += 1
        u = ("", "K", "M", "G")[i] + "B"; return f"{n:.0f}{u}" if not i else f"{n:.1f}{u}"
    return v
def clean(v): return escape(str(v).encode("ascii", "replace").decode())
def pdf_report(d):
    buf = BytesIO(); ss = getSampleStyleSheet(); s = d["summary"]
    P = lambda x, style=ss["BodyText"]: Paragraph(clean(x), style)
    text = [f"Requests {s['requests']:,}; skipped {s['skipped']:,}; timed {s['timed']:,}",
            f"Range: {s['from']} to {s['to']} UTC; avg {s['avg_rps']:.2f} req/s; peak {s['peak']}/min"] + d["headlines"]
    if d["slo"]: z=d["slo"]; text.insert(0, f"SLO {z['within']:.0%} {dur(z['target'])}; avail {z['availability']:.0%}")
    story = [P("LogDetective", ss["Title"])] + [P(x) for x in text]
    for title, key, cols in SECTIONS:
        if d[key]: story += [Spacer(1, 8), P(title, ss["Heading2"])]
        story += [P(" | ".join(f"{c}: {fmt(row.get(c, ''), c)}" for c in cols)) for row in d[key]]
    SimpleDocTemplate(buf, pagesize=A4, title="LogDetective report").build(story); return buf.getvalue()
app = Flask(__name__); app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
PAGE = """<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogDetective</title><style>
*{box-sizing:border-box}body{margin:0;background:#090611;color:#F4F0FF;font:15px system-ui}
main{max-width:1150px;margin:40px auto;padding:0 20px}h1{font-size:32px;margin:0}.sub{color:#AAA0C5;margin:8px 0 28px}
.panel,.c{background:#151126;border:1px solid #3A2C5A;border-radius:12px;padding:18px;margin:14px 0}
form{display:flex;gap:12px;flex-wrap:wrap;align-items:end}label{display:grid;gap:6px;color:#AAA0C5}
input,select,button{padding:11px;border-radius:8px;border:1px solid #3A2C5A;background:#211A38;color:#F4F0FF}
button{background:#C6FF3D;color:#090611;border:0;font-weight:700;cursor:pointer}button:hover{background:#A78BFA}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.metric{font:700 24px system-ui}
.muted{color:#AAA0C5;font-size:13px}h2{font-size:18px;margin:24px 0 10px}.metric{color:#C6FF3D}.warn{color:#FFB84D}
table{width:100%;border-collapse:collapse;display:block;overflow:auto}th,td{padding:6px;border-bottom:1px solid #3A2C5A}
th{color:#A78BFA;font-size:12px;text-transform:uppercase}
.error{color:#FF4D8D;background:#211A38;padding:12px;border-radius:8px;margin:14px 0}code{color:#A78BFA}
footer{color:#AAA0C5;margin:30px 0;font-size:12px}.ok{color:#53F2C2}</style></head><body><main><h1>LogDetective</h1>
<p class=sub>Turn raw Apache / Nginx access logs into actionable diagnostics.</p>
<div class=panel><form method=post enctype=multipart/form-data>
<label>Access log (.log, .txt, .gz)<input type=file name=log accept=.log,.txt,.gz required></label>
<label>Time unit<select name=unit><option value=s>Seconds<option value=ms>ms<option value=us>us</select></label>
<label>Latency SLO (optional)<input name=slo placeholder=500ms></label>
<label>Output<select name=pdf><option>HTML<option value=1>PDF</select></label><button>Analyze log</button></form></div>
{% if error %}<div class=error>{{error}}</div>{% endif %}{% if d %}{% set s=d.summary %}<div class=grid>
<div class=c><div class=metric>{{"{:,}".format(s.requests)}}</div><div class=muted>Requests analyzed</div></div>
<div class=c><div class=metric>{{"{:,}".format(s.skipped)}}</div><div class=muted>Malformed lines skipped</div></div>
<div class=c><div class=metric>{{"%.2f"|format(s.avg_rps)}}</div><div class=muted>Average requests / sec</div></div>
<div class=c><div class=metric>{{s.peak}}</div><div class=muted>Busiest minute (requests)</div></div></div>
<p>{{s["from"]}} → {{s["to"]}}</p><h2>Findings</h2><div class=c>{% for x in d.headlines %}{{x}}<br>{% endfor %}</div>
{% if d.slo %}<p class={{'warn' if d.slo.within<1 or d.slo.availability<1 else 'ok'}}>{{d.slo_text}}</p>{% endif %}
{% for t,k,cs in secs %}<h2>{{t}}</h2>{% if d[k] %}<div class=c><table><tr>{% for c in cs %}<th>{{c}}{% endfor %}</tr>
{% for r in d[k] %}<tr>{% for c in cs %}<td>{{fmt(r.get(c,""),c)}}</td>{% endfor %}</tr>{% endfor %}
</table></div>{% else %}<p class=muted>No findings.</p>{% endif %}{% endfor %}
<p class=muted>Percentiles use up to 20,000 sampled timings per endpoint. Spikes need 5+ active minutes.</p>
<h2>Timeline</h2><div class=c><p class=muted>From {{d.timeline.start}} UTC · 1 char = {{d.timeline.step}} min</p>
<p class=muted>Traffic</p><code>{{d.timeline.traffic}}</code>
<p class=muted>5xx errors</p><code>{{d.timeline.errors}}</code></div>{% endif %}
<footer>LogDetective · Uploaded logs are processed for this request and not retained.</footer></main></body></html>"""
SECTIONS = [("Error spikes","error_spikes",["start","end","errors","rate","worst","cause"]),
("Endpoints (slowest first)","endpoints",["endpoint","reqs","p50","p95","p99","time","5xx","bad","sent"]),
("Latency drift","drift",["endpoint","early","late","change"]), ("Client flags","suspects",["ip","reqs","sent","why"]),
("Repeated failures","storms",["ip","endpoint","when","errors"]), ("Error codes","codes",["code","n","meaning"]),
("Broken client contracts","contract",["endpoint","reqs","bad"]), ("Broken links","dead_links",["endpoint","hits"]),
("Slowest requests","worst",["took","when","path"])]
def page(report=None, error=None):
    return render_template_string(PAGE, d=report, error=error, secs=SECTIONS, fmt=fmt)
@app.errorhandler(413)
def too_big(_): return page(error="Log file is too large (25 MB maximum)."), 413
@app.route("/", methods=["GET", "POST"])
def home():
    report, error = None, None
    if request.method == "POST":
        upload = request.files.get("log"); unit = request.form.get("unit", "s")
        if not upload or not upload.filename: error = "Choose an access-log file first."
        elif unit not in SCALE: error = "Choose a valid response-time unit."
        else:
            path = None
            try:
                with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as tmp:
                    path = tmp.name; upload.save(tmp)
                slo_text = request.form.get("slo", "").strip(); slo = seconds(slo_text) if slo_text else None
                model = analyze(path, SCALE[unit], slo); minimum = min(MIN_REQS, max(1, model.n // 50))
                report = diagnose(model, minimum)
            except (ValueError, OSError, TypeError, SystemExit) as exc:
                error = str(exc) or "Could not analyze this file. Check its format."
            finally:
                if path and os.path.exists(path): os.unlink(path)
            if report and request.form.get("pdf") == "1":
                return Response(pdf_report(report), mimetype="application/pdf",
                                headers={"Content-Disposition": 'attachment; filename="logdetective-report.pdf"'})
    return page(report, error)
def seconds(value):
    value = value.strip().lower()
    try: n = float(value[:-2]) / 1000 if value.endswith("ms") else float(value.rstrip("s"))
    except ValueError: raise ValueError("SLO must look like 500ms or 1.5s")
    if not isfinite(n) or n <= 0: raise ValueError("SLO must be positive and finite, like 500ms or 1.5s")
    return n
if __name__ == "__main__": app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
