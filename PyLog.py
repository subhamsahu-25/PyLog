#!/usr/bin/env python3
import gzip, json, random, re, sys; from collections import Counter, defaultdict, namedtuple
from datetime import datetime, timezone; from functools import lru_cache; from statistics import median
Rec = namedtuple("Rec", "ts ip method path status size secs ua")  # ts = the log's own wall clock, as a number
LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?(.*)$')
TIMING = re.compile(r'(?:rt|request_time|urt|duration)=(\d+(?:\.\d+)?)|"?(\d+(?:\.\d+)?)"?\s*$')
TOKEN = re.compile(r"^(?=.*\d.*\d.*\d)(?=.*[A-Za-z])[\w-]{8,}$")  # uuid, hash, session key...
AUTH = re.compile(r"(?<![a-z])(login|signin|sign-in|auth|oauth|token|password|passwd)(?![a-z])", re.I)
PROBE = re.compile(r"\.env|\.git|wp-admin|wp-login|phpmyadmin|xmlrpc|\.php|cgi-bin|etc/passwd|\.\./|\.sql$", re.I)
HINTS = {401: "failed auth", 403: "forbidden", 404: "missing page", 422: "invalid payload", 429: "rate limited",
         499: "client gave up", 500: "app error", 502: "upstream down", 503: "overloaded", 504: "upstream timeout"}
SCALE, RESERVOIR, INF, TOP, MIN_REQS = {"s": 1.0, "ms": 1e-3, "us": 1e-6}, 20000, float("inf"), 8, 20
@lru_cache(maxsize=8192)
def parse_time(s):
    for parse in (lambda x: datetime.strptime(x[:20], "%d/%b/%Y:%H:%M:%S"),
                  lambda x: datetime.fromisoformat(x.replace("Z", "+00:00")),
                  lambda x: datetime.fromtimestamp(float(x), timezone.utc)):
        try:
            return parse(s).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, OverflowError, OSError):
            continue
    return None
def from_json(line, scale):
    d = json.loads(line); g = lambda *keys: next((d[k] for k in keys if d.get(k) not in (None, "")), None)
    req, secs = str(g("request") or "-").split() + ["-"], g("request_time", "duration", "latency", "response_time")
    return Rec(parse_time(str(g("time", "timestamp", "@timestamp", "ts"))), str(g("remote_addr", "ip") or "-"),
               str(g("method", "request_method") or req[0]), str(g("path", "uri", "request_uri", "url") or req[1]),
               int(g("status", "status_code")), int(g("bytes", "body_bytes_sent", "size") or 0),
               None if secs is None else float(secs) * scale, str(g("http_user_agent", "user_agent", "ua") or ""))
def parse_line(line, scale):
    try:
        if line.startswith("{"):
            rec = from_json(line, scale)
        else:
            ip, ts, req, status, size, ua, rest = LINE.match(line).groups()
            parts, timing = req.split() + ["-", "-"], TIMING.search(rest)
            rec = Rec(parse_time(ts), ip, parts[0], parts[1], int(status), int(size) if size.isdigit() else 0,
                      float(timing.group(1) or timing.group(2)) * scale if timing else None, ua or "")
        return rec if rec.ts is not None else None
    except (ValueError, TypeError, AttributeError):
        return None
@lru_cache(maxsize=65536)
def normalize(path):
    segs = path.split("?")[0].split("#")[0].split("/")
    return "/".join(":id" if s.isdigit() else ":key" if TOKEN.match(s) else s for s in segs) or "/"
def open_log(path):
    if path == "-":
        return sys.stdin
    with open(path, "rb") as fh:
        gzipped = fh.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rt", errors="replace") if gzipped else open(path, "rt", errors="replace")
class Acc:
    def __init__(self, keep=False):
        self.n = self.e5 = self.e4 = self.size = self.tn = 0
        self.tsum, self.times, self.tags, self.keep, self.worst = 0.0, [], Counter(), keep, (0.0, 0.0, "")
    def add(self, r):
        self.n += 1; self.size += r.size; self.e5 += r.status >= 500
        self.e4 += r.status in (400, 405, 409, 415, 422)  # "your request is wrong": a broken client contract
        if r.secs is not None:
            self.tn += 1; self.tsum += r.secs
            if self.keep:
                self.worst = max(self.worst, (r.secs, r.ts, r.path))
                if len(self.times) < RESERVOIR:
                    self.times.append(r.secs)
                elif (j := random.randrange(self.tn)) < RESERVOIR:  # reservoir sampling: flat memory
                    self.times[j] = r.secs
class Model:
    def __init__(self, slo):
        self.n = self.bad = self.e5 = 0; self.first, self.last, self.slo, self.sample = INF, 0.0, slo or INF, ""
        self.ep, self.ip, self.uas = defaultdict(lambda: Acc(True)), defaultdict(Acc), defaultdict(set)
        self.cell, self.minute = defaultdict(Acc), defaultdict(Acc)  # keyed by (endpoint, minute) and by minute
        self.codes, self.dead, self.storm = Counter(), Counter(), Counter()
    def add(self, r):
        self.n += 1; self.first, self.last = min(self.first, r.ts), max(self.last, r.ts)
        e, mn, ip = normalize(r.path), int(r.ts // 60), self.ip[r.ip]
        for acc in (self.ep[e], ip, self.cell[(e, mn)], self.minute[mn]):
            acc.add(r)
        self.codes[r.status] += 1
        if len(self.uas[r.ip]) < 12:
            self.uas[r.ip].add(r.ua)
        if AUTH.search(e):
            ip.tags["auth"] += 1; ip.tags["authfail"] += r.status in (400, 401, 403, 422, 429)
        if r.status in (400, 401, 403, 404, 405) and PROBE.search(r.path):
            ip.tags["probe"] += 1
        if r.status >= 500:
            self.e5 += 1; self.storm[(r.ip, e)] += 1
        if r.status == 404 and not PROBE.search(r.path):
            self.dead[e] += 1
def analyze(path, scale, slo, window=(-INF, INF)):
    m = Model(slo)
    try:
        with open_log(path) as fh:
            for line in fh:
                line = line.strip(); rec = parse_line(line, scale) if line else None
                if rec and window[0] <= rec.ts <= window[1]:
                    m.add(rec)
                elif line and not rec:
                    m.bad += 1; m.sample = m.sample or line[:80]
    except OSError as e:
        sys.exit(f"logdetective: cannot read {path}: {e.strerror or e}")
    if not m.n:
        sys.exit(f"logdetective: no usable requests in {path} (not a log, or outside --since/--until): {m.sample!r}")
    return m
def pct(vals, p):
    s = sorted(vals)
    return s[min(len(s) - 1, int(len(s) * p / 100))] if s else None
stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
clock = lambda m, mn: stamp(mn * 60)[11:16] if m.last - m.first < 86400 else stamp(mn * 60)[5:16]
def surges(series, k, floor, ratio=1.0, ok=lambda mn: True):
    vals = [v for _, v in series]
    if len(vals) < 5:
        return [], 0
    med = median(vals); limit = max(med + k * 1.4826 * median(abs(v - med) for v in vals), med * ratio, floor)
    runs = []
    for mn in sorted(mn for mn, v in series if v > limit and ok(mn)):
        if runs and mn - runs[-1][-1] <= 2:
            runs[-1].append(mn)
        else:
            runs.append([mn])
    return runs, med
def explain(m, run):
    errs, slow = Counter(), defaultdict(list)
    for (e, mn), c in m.cell.items():
        norm = m.ep[e].tsum / max(m.ep[e].tn, 1)
        if run[0] <= mn <= run[-1]:
            errs[e] += c.e5
        if run[0] - 20 <= mn <= run[-1] and c.tn >= 3 and (x := c.tsum / c.tn) >= max(2 * norm, norm + 0.05):
            slow[e].append((mn, x / norm))
    cands = [(max(x for _, x in v), min(v)[0], e) for e, v in slow.items() if len(v) >= 2 and min(v)[0] <= run[0]]
    top, cause = [(e, n) for e, n in errs.most_common(3) if n], "unknown"
    if cands:
        x, t, e = max(cands)
        cause = f"{e} slowed to {x:.0f}x its normal latency at {clock(m, t)}, {run[0] - t} min before the errors"
    elif top:
        cause = f"{top[0][0]} threw {top[0][1] / sum(errs.values()):.0%} of the 5xx, with no earlier slowdown"
    return {"worst": ", ".join(f"{e} ({n})" for e, n in top), "cause": cause}
def error_spikes(m):
    runs, base = surges([(mn, v.e5 / v.n) for mn, v in m.minute.items() if v.n >= 5], 4, 0.05,
                        ok=lambda mn: m.minute[mn].e5 >= 3)
    out = [{"start": clock(m, r[0]), "end": clock(m, r[-1]), "errors": sum(m.minute[mn].e5 for mn in r),
            "rate": max(m.minute[mn].e5 / m.minute[mn].n for mn in r), "normal": base, **explain(m, r)} for r in runs]
    return sorted(out, key=lambda s: -s["errors"])[:5]
def suspects(m):
    out = []
    for ip, s in m.ip.items():
        t, share, agents = s.tags, s.n / m.n, len(m.uas[ip])
        why = [msg for ok, msg in (
            (t["auth"] >= 10 and t["authfail"] >= 0.8 * t["auth"], f"brute-force: {t['authfail']} failed logins"),
            (t["probe"] >= 5, f"scanner: {t['probe']} probes for admin/config files"),
            (agents >= 5 and s.n >= 30, f"rotates {agents}+ user agents"),
            (s.n >= 100 and share >= 0.1 and len(m.ip) > 5, f"{share:.0%} of all traffic")) if ok]
        if why:
            out.append({"ip": ip, "reqs": s.n, "sent": s.size, "why": "; ".join(why)})
    return sorted(out, key=lambda x: -x["reqs"])[:TOP]
def drift(m):
    per = defaultdict(list)
    for (e, mn), c in sorted(m.cell.items()):
        if c.tn >= 3:
            per[e].append(c.tsum / c.tn)
    out = [(b / a - 1, e, a, b) for e, v in per.items() if (k := len(v) // 3) >= 4
           and (a := median(v[:k])) > 0 and (b := median(v[-k:])) >= max(1.4 * a, a + 0.02)]
    return [{"endpoint": e, "early": a, "late": b, "change": x} for x, e, a, b in sorted(out, reverse=True)[:3]]
def timeline(m):
    lo, hi = min(m.minute), max(m.minute); step = -(-(hi - lo + 1) // 60)
    cols = [[0, 0] for _ in range((hi - lo) // step + 1)]
    for mn, v in m.minute.items():
        cols[(mn - lo) // step][0] += v.n; cols[(mn - lo) // step][1] += v.e5
    bar = lambda i: "".join(" .:-=+*#@"[round(c[i] / (max(x[i] for x in cols) or 1) * 8)] for c in cols)
    return {"start": clock(m, lo), "step": step, "traffic": bar(0), "errors": bar(1)}
def diagnose(m, min_n):
    timed, total_t = sum(s.tn for s in m.ep.values()), sum(s.tsum for s in m.ep.values()) or 1
    within = sum(s.tn * sum(t <= m.slo for t in s.times) / len(s.times)
                 for s in m.ep.values() if s.times) / (timed or 1)
    rows = [{"endpoint": e, "reqs": s.n, "p50": pct(s.times, 50), "p95": pct(s.times, 95), "p99": pct(s.times, 99),
             "time": s.tsum / total_t, "5xx": s.e5 / s.n, "bad": s.e4 / s.n, "sent": s.size}
            for e, s in m.ep.items() if s.n >= min_n]
    rows.sort(key=lambda r: (r["p95"] or 0, r["reqs"]), reverse=True)
    d = {"summary": {"requests": m.n, "skipped": m.bad, "timed": timed, "from": stamp(m.first), "to": stamp(m.last),
                     "avg_rps": m.n / max(m.last - m.first, 1), "peak": max(v.n for v in m.minute.values())},
         "slo": {"target": m.slo, "within": within, "availability": 1 - m.e5 / m.n} if m.slo < INF and timed else None,
         "endpoints": rows[:TOP], "error_spikes": error_spikes(m), "drift": drift(m),
         "suspects": suspects(m), "timeline": timeline(m),
         "contract": sorted((r for r in rows if r["bad"] >= 0.05), key=lambda r: -r["bad"])[:3],
         "storms": [{"ip": ip, "endpoint": e, "errors": n} for (ip, e), n in m.storm.most_common(3) if n >= 10],
         "codes": [{"code": c, "n": n, "meaning": HINTS.get(c, "")} for c, n in m.codes.most_common() if c >= 400][:5],
         "dead_links": [{"endpoint": e, "hits": n} for e, n in m.dead.most_common(TOP) if n >= 3],
         "worst": [{"took": t, "when": stamp(ts), "path": p}
                   for t, ts, p in sorted((s.worst for s in m.ep.values() if s.tn), reverse=True)[:5]]}
    d["headlines"] = headlines(d)
    return d
def headlines(d):
    out = [] if d["summary"]["timed"] else ["no response-time field found, so latency analysis is skipped (try --unit)"]
    out += [f"5xx spike {s['start']}-{s['end']}: {s['errors']} errors, peak {s['rate']:.0%} "
            f"(normal {s['normal']:.1%}). Likely cause: {s['cause']}" for s in d["error_spikes"][:2]]
    out += [f"{s['endpoint']} is creeping slower: median {dur(s['early'])} -> {dur(s['late'])} over the log "
            f"({s['change']:+.0%}), which looks like a leak or a growing table" for s in d["drift"][:1]]
    out += [f"suspicious client {s['ip']}: {s['why']}" for s in d["suspects"][:2]]
    out += [f"retry storm: {s['ip']} sent {s['errors']} requests to failing {s['endpoint']}" for s in d["storms"][:1]]
    return out or ["nothing alarming found"]
dur = lambda x: "-" if x is None else f"{x * 1000:.0f}ms" if x < 1 else f"{x:.2f}s"
from flask import Flask, request, render_template_string; from werkzeug.utils import secure_filename
import os, tempfile; app = Flask(__name__); app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
PAGE = """<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogDetective</title><style>
*{box-sizing:border-box}body{margin:0;background:#101827;color:#e8eef8;font:15px system-ui}
main{max-width:1050px;margin:40px auto;padding:0 20px}h1{font-size:32px;margin:0}
.sub{color:#9eacc2;margin:8px 0 28px}
.panel,.card{background:#192538;border:1px solid #2a3b53;border-radius:12px;padding:18px;margin:14px 0}
form{display:flex;gap:12px;flex-wrap:wrap;align-items:end}label{display:grid;gap:6px;color:#b8c6d9}
input,select,button{padding:11px;border-radius:8px;border:1px solid #40536e;background:#101827;color:#fff}
button{background:#3978e8;border:0;font-weight:700;cursor:pointer}button:hover{background:#2864ca}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.metric{font-size:24px;font-weight:700}.muted{color:#9eacc2;font-size:13px}
h2{font-size:18px;margin:24px 0 10px}table{width:100%;border-collapse:collapse;display:block;overflow:auto}
th,td{text-align:left;padding:9px;border-bottom:1px solid #304158;white-space:nowrap}
th{color:#aebed3;font-size:12px;text-transform:uppercase}.finding{padding:10px 0;border-bottom:1px solid #304158}
.error{color:#ff9b9b;background:#3b2029;padding:12px;border-radius:8px;margin:14px 0}
code{color:#9ec5ff}footer{color:#8192aa;margin:30px 0;font-size:12px}
</style></head><body><main><h1>LogDetective</h1>
<p class="sub">Turn raw Apache / Nginx access logs into actionable diagnostics.</p>
<div class="panel"><form method="post" enctype="multipart/form-data">
<label>Access log (.log, .txt, .gz)<input type="file" name="log" accept=".log,.txt,.gz" required></label>
<label>Response-time unit<select name="unit"><option value="s">Seconds</option>
<option value="ms">Milliseconds</option><option value="us">Microseconds</option></select></label>
<label>Latency SLO (optional)<input name="slo" placeholder="500ms"></label><button>Analyze log</button>
</form></div>
{% if error %}<div class="error">{{error}}</div>{% endif %}
{% if d %}<div class="grid">
<div class="card"><div class="metric">{{"{:,}".format(d.summary.requests)}}</div>
<div class="muted">Requests analyzed</div></div>
<div class="card"><div class="metric">{{"{:,}".format(d.summary.skipped)}}</div>
<div class="muted">Malformed lines skipped</div></div>
<div class="card"><div class="metric">{{"%.2f"|format(d.summary.avg_rps)}}</div>
<div class="muted">Average requests / sec</div></div>
<div class="card"><div class="metric">{{d.summary.peak}}</div><div class="muted">Busiest minute (requests)</div></div>
</div>
<p class="muted">{{d.summary["from"]}} → {{d.summary["to"]}} (log clock)</p>
<h2>Key findings</h2><div class="card">{% for x in d.headlines %}<div class="finding">{{x}}</div>{% endfor %}</div>
{% if d.slo %}<p class="muted">SLO: {{ "%.1f"|format(d.slo.within*100) }}% within {{d.slo.target}}s
· Availability {{ "%.2f"|format(d.slo.availability*100) }}%</p>{% endif %}
{% for title,key,cols in sections %}<h2>{{title}}</h2>{% if d[key] %}
<div class="card"><table><tr>{% for c in cols %}<th>{{c}}</th>{% endfor %}</tr>
{% for row in d[key] %}<tr>{% for c in cols %}<td>{{row.get(c,"")}}</td>{% endfor %}</tr>{% endfor %}</table></div>
{% else %}<p class="muted">No findings.</p>{% endif %}{% endfor %}
<h2>Traffic timeline</h2><div class="card"><p class="muted">Traffic</p>
<code>{{d.timeline.traffic}}</code><p class="muted">5xx errors</p><code>{{d.timeline.errors}}</code></div>
{% endif %}<footer>LogDetective · Uploaded logs are processed for this request
and not retained.</footer></main></body></html>"""
SECTIONS = [
("Error spikes","error_spikes",["start","end","errors","rate","worst","cause"]),
("Endpoints (slowest first)","endpoints",["endpoint","reqs","p50","p95","p99","5xx","bad"]),
("Latency drift","drift",["endpoint","early","late","change"]),
("Suspicious clients","suspects",["ip","reqs","why"]),
("Retry storms","storms",["ip","endpoint","errors"]),
("Broken client contracts","contract",["endpoint","reqs","bad"]),
("Error codes","codes",["code","n","meaning"]),
("Broken links","dead_links",["endpoint","hits"]),
("Slowest requests","worst",["took","when","path"])]
@app.route("/", methods=["GET", "POST"])
def home():
    report, error = None, None
    if request.method == "POST":
        upload = request.files.get("log"); unit = request.form.get("unit", "s")
        if not upload or not upload.filename:
            error = "Choose an access-log file first."
        elif unit not in SCALE:
            error = "Choose a valid response-time unit."
        else:
            name = secure_filename(upload.filename); suffix = ".gz" if name.lower().endswith(".gz") else ".log"
            path = None
            try:
                with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
                    upload.save(tmp); path = tmp.name
                slo_text = request.form.get("slo", "").strip(); slo = seconds(slo_text) if slo_text else None
                model = analyze(path, SCALE[unit], slo); minimum = min(MIN_REQS, max(1, model.n // 50))
                report = diagnose(model, minimum)
            except (ValueError, OSError, TypeError, SystemExit) as exc:
                error = str(exc) or "Could not analyze this file. Check its format."
            finally:
                if path and os.path.exists(path):
                    os.unlink(path)
    return render_template_string(PAGE, d=report, error=error, sections=SECTIONS)
def seconds(value):
    value = value.strip().lower()
    return float(value[:-2]) / 1000 if value.endswith("ms") else float(value.rstrip("s"))
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
