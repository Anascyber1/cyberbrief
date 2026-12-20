"""
CyberBrief - morning cybersecurity news digest.

Pulls RSS feeds from major security outlets + CISA's Known Exploited
Vulnerabilities catalog, scores stories for importance, keeps only the top
ones, writes a short summary for each and builds a static website:

    site/index.html            today's brief (open this in the morning)
    site/archive/YYYY-MM-DD.html

Standard library only. If ANTHROPIC_API_KEY is set, Claude writes the
summaries; otherwise the article's own lead text is trimmed to 2 sentences.

Usage:  python cyberbrief.py [--top 10] [--hours 30] [--no-open]
"""
from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import html
import json
import os
import re
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SITE = ROOT / "site"
UA = "Mozilla/5.0 (CyberBrief news digest)"

FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "The Record": "https://therecord.media/feed",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "Help Net Security": "https://www.helpnetsecurity.com/feed/",
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Importance signals: (regex, weight)
SIGNALS = [
    (r"zero[- ]day|0-day", 6),
    (r"actively exploited|exploited in the wild|under (active )?attack|in-the-wild", 6),
    (r"emergency (patch|update)|out-of-band|patch now|urgent", 4),
    (r"ransomware", 4),
    (r"data breach|breach(ed)?|leak(ed)?|stolen data|exposed", 3),
    (r"supply[- ]chain|backdoor(ed)?|malicious (package|update)|npm|pypi", 4),
    (r"critical|cvss (9|10)|rce|remote code execution", 3),
    (r"nation[- ]state|apt\d*|china|russia|north korea|iran|lazarus|volt typhoon|salt typhoon", 3),
    (r"cisa|kev|fbi|europol|arrest(ed)?|takedown|seized|indict", 2),
    (r"\bcve-\d{4}-\d+", 2),
    (r"microsoft|windows|exchange|chrome|apple|ios|fortinet|ivanti|cisco|citrix|palo alto|vmware|linux kernel|openssh|aws|azure|okta", 2),
    (r"millions?|billion|hospital|healthcare|bank|airline|government|critical infrastructure", 2),
    (r"botnet|wiper|infostealer|phishing campaign|ddos", 1),
]
NOISE = [
    (r"webinar|sponsored|deal|discount|% off|podcast|how to |tips|guide|review:|best .* for|week in review|in other news|roundup|funding|raises \$|acquires|appoint|hires|named (ceo|ciso)|survey|report finds|study|launches|unveils|introduces|announces|now available|detects .* before|amid ", -6),
]

STOPWORDS = set("""a an the and or of to in on for with by from at as is are was were be been new
its it this that after over into via how why what who hackers hacker attack attacks says said""".split())
GENERIC = set("""flaw flaws bug bugs vulnerability vulnerabilities exploit exploited exploits critical
security patch patches update updates attackers active under zero-day cisa warns users data breach
code execution remote access gain allows enable could including""".split())


# ---------------------------------------------------------------- fetching
def fetch(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def strip_html(s: str) -> str:
    s = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", s or "", flags=re.S | re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    # drop "The post X appeared first on Y." boilerplate
    return re.sub(r"(The post .*? appeared first on .*?\.|Read more.*|Continue reading.*)$", "", s).strip()


def parse_date(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc)


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_feed(source: str, data: bytes) -> list[dict]:
    root = ET.fromstring(data)
    items = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        f = {}
        link = None
        for c in el:
            name = local(c.tag)
            if name == "link":
                link = c.get("href") or (c.text or "").strip() or link
            elif name in ("title", "description", "summary", "encoded", "content",
                          "pubDate", "published", "updated", "date"):
                f.setdefault(name, c.text or "")
        title = strip_html(f.get("title", ""))
        if not title or not link:
            continue
        body = strip_html(f.get("description") or f.get("summary") or f.get("encoded") or f.get("content") or "")
        date = parse_date(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date"))
        items.append({"source": source, "title": title, "link": link.strip(), "text": body, "date": date})
    return items


def get_all(hours: int) -> tuple[list[dict], list[str]]:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    out, errors = [], []

    def one(kv):
        name, url = kv
        try:
            return name, parse_feed(name, fetch(url)), None
        except Exception as e:  # noqa: BLE001 - one bad feed must not kill the brief
            return name, [], f"{name}: {type(e).__name__}"

    with ThreadPoolExecutor(8) as pool:
        for name, items, err in pool.map(one, FEEDS.items()):
            if err:
                errors.append(err)
            out += [i for i in items if i["date"] is None or i["date"] >= cutoff]
    return out, errors


def get_kev(hours: int) -> list[dict]:
    try:
        data = json.loads(fetch(KEV_URL, 30))
    except Exception:  # noqa: BLE001
        return []
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=max(hours, 48))).date()
    new = [v for v in data.get("vulnerabilities", [])
           if dt.date.fromisoformat(v["dateAdded"]) >= since]
    return sorted(new, key=lambda v: v["dateAdded"], reverse=True)


# ---------------------------------------------------------------- ranking
def tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-]+", title.lower())
    return {w for w in words if w not in STOPWORDS and len(w) > 2}


def cluster(items: list[dict]) -> list[list[dict]]:
    """Group the same story covered by several outlets (title similarity / shared CVE)."""
    groups: list[list[dict]] = []
    for it in items:
        t = tokens(it["title"])
        cves = set(re.findall(r"cve-\d{4}-\d+", (it["title"] + " " + it["text"]).lower()))
        it["_t"], it["_cve"] = t, cves
        for g in groups:
            h = g[0]
            jac = len(t & h["_t"]) / max(1, len(t | h["_t"]))
            specific = (t & h["_t"]) - GENERIC
            if jac >= 0.34 or len(specific) >= 2 or (cves and cves & h["_cve"]):
                g.append(it)
                break
        else:
            groups.append([it])
    return groups


def score(group: list[dict], kev_ids: set[str]) -> float:
    blob = " ".join(i["title"] + " " + i["title"] + " " + i["text"][:400] for i in group).lower()
    title_blob = " ".join(i["title"] for i in group).lower()
    s = 0.0
    for pat, w in SIGNALS:
        if re.search(pat, blob):
            s += w
    for pat, w in NOISE:
        if re.search(pat, title_blob):
            s += w
    s += 3 * (len({i["source"] for i in group}) - 1)          # covered by multiple outlets
    if any(c.upper() in kev_ids for i in group for c in i["_cve"]):
        s += 5                                                  # on CISA's exploited list
    if any(i["source"] == "CISA Advisories" for i in group):
        s += 1
    newest = max((i["date"] for i in group if i["date"]), default=None)
    if newest:
        age_h = (dt.datetime.now(dt.timezone.utc) - newest).total_seconds() / 3600
        s += max(0, 2 - age_h / 12)                             # freshness bonus
    return s


def tag_for(blob: str) -> str:
    b = blob.lower()
    for pat, tag in [
        (r"zero[- ]day|exploited|exploitation|in the wild|under (active )?attack", "Exploited"),
        (r"ransomware", "Ransomware"),
        (r"sentenced|arrest|takedown|seized|indict|sanction|extradit", "Law enforcement"),
        (r"nation[- ]state|apt\d*|typhoon|lazarus|espionage|iranian|chinese|russian|north korean", "Nation-state"),
        (r"supply[- ]chain|malicious (package|update)|npm|pypi", "Supply chain"),
        (r"breach|leak|stolen|cyberattack", "Breach / attack"),
        (r"cve-|vulnerab|patch|flaw|update", "Vulnerability"),
    ]:
        if re.search(pat, b):
            return tag
    return "News"


# ---------------------------------------------------------------- summaries
def first_sentences(text: str, n: int = 2, limit: int = 320) -> str:
    parts = re.split(r"(?<=[.!?])\s+", text)
    s = " ".join(parts[:n]).strip()
    return (s[:limit].rsplit(" ", 1)[0] + "…") if len(s) > limit else s


def claude_summaries(stories: list[dict]) -> tuple[str, list[dict]] | None:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    listing = "\n\n".join(
        f"[{n}] {s['title']}\nSources: {', '.join(s['sources'])}\n{s['text'][:1200]}"
        for n, s in enumerate(stories))
    prompt = (
        "You are writing a morning cybersecurity brief for a busy reader. For each numbered story "
        "below write a 2-sentence plain-English summary and a one-line 'why it matters / what to do'. "
        "Then write a 2-3 sentence TL;DR of the whole morning. Use only facts in the text.\n"
        'Reply with JSON only: {"tldr": str, "stories": [{"i": int, "summary": str, "action": str}]}\n\n'
        + listing)
    body = json.dumps({
        "model": os.environ.get("CYBERBRIEF_MODEL", "claude-haiku-5-5"),
        "max_tokens": 3000,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=body, method="POST",
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            text = "".join(b.get("text", "") for b in json.loads(r.read())["content"])
        data = json.loads(text[text.index("{"): text.rindex("}") + 1])
        return data.get("tldr", ""), data.get("stories", [])
    except Exception as e:  # noqa: BLE001
        print(f"Claude summary failed ({e}); using extractive summaries.")
        return None


# ---------------------------------------------------------------- site
CSS = """
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--fg:#e6edf3;--mut:#8b949e;--acc:#58a6ff;--hot:#f85149;--warm:#d29922}
@media (prefers-color-scheme:light){:root{--bg:#f6f8fa;--card:#fff;--line:#d0d7de;--fg:#1f2328;--mut:#59636e;--acc:#0969da;--hot:#cf222e;--warm:#9a6700}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:780px;margin:0 auto;padding:32px 20px 64px}
header h1{margin:0;font-size:28px;letter-spacing:-.02em}header p{margin:4px 0 0;color:var(--mut)}
.tldr{margin:24px 0;padding:16px 18px;border-left:3px solid var(--acc);background:var(--card);border-radius:6px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:32px 0 12px}
.story{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 12px}
.story h3{margin:0 0 6px;font-size:18px;line-height:1.35}.story h3 a{color:var(--fg);text-decoration:none}.story h3 a:hover{color:var(--acc)}
.meta{font-size:13px;color:var(--mut);display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px}
.tag{font-size:11px;font-weight:600;padding:2px 8px;border-radius:99px;border:1px solid currentColor}
.t-Exploited,.t-Ransomware{color:var(--hot)}.t-Supply.chain,.t-Breach,.t-Nation-state{color:var(--warm)}
.tag.hot{color:var(--hot)}.tag.warm{color:var(--warm)}.tag.cool{color:var(--acc)}
.story p{margin:0}.action{margin-top:8px!important;font-size:14px;color:var(--mut)}.action b{color:var(--fg)}
.also{font-size:13px;color:var(--mut);margin-top:8px!important}.also a{color:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:14px;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
td:nth-child(n+3){white-space:nowrap}td,th{padding:8px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--mut);font-weight:600}
code{font-size:13px}footer{margin-top:40px;font-size:13px;color:var(--mut)}footer a{color:var(--mut)}
"""


def tag_class(tag: str) -> str:
    return {"Exploited": "hot", "Ransomware": "hot", "Supply chain": "warm", "Breach / attack": "warm",
            "Nation-state": "warm"}.get(tag, "cool")


def render(stories, kev, tldr, errors, generated: dt.datetime) -> str:
    e = html.escape
    cards = []
    for s in stories:
        also = ""
        if len(s["links"]) > 1:
            also = '<p class="also">Also covered by: ' + ", ".join(
                f'<a href="{e(l)}">{e(src)}</a>' for src, l in s["links"][1:]) + "</p>"
        action = f'<p class="action"><b>Why it matters:</b> {e(s["action"])}</p>' if s.get("action") else ""
        when = s["date"].astimezone().strftime("%a %H:%M") if s["date"] else ""
        cards.append(f"""<article class="story">
<div class="meta"><span class="tag {tag_class(s['tag'])}">{e(s['tag'])}</span><span>{e(s['links'][0][0])}</span><span>{when}</span></div>
<h3><a href="{e(s['links'][0][1])}" target="_blank" rel="noopener">{e(s['title'])}</a></h3>
<p>{e(s['summary'])}</p>{action}{also}</article>""")

    kev_html = ""
    if kev:
        rows = "".join(
            f"<tr><td><a href=\"https://nvd.nist.gov/vuln/detail/{e(v['cveID'])}\" target=\"_blank\"><code>{e(v['cveID'])}</code></a></td>"
            f"<td>{e(v['vendorProject'])} {e(v['product'])}<br><span style=\"color:var(--mut)\">{e(v['vulnerabilityName'])}</span></td>"
            f"<td>{e(v['dateAdded'])}</td><td>{e(v['dueDate'])}</td></tr>" for v in kev[:15])
        kev_html = f"""<h2>Newly exploited vulnerabilities (CISA KEV)</h2>
<table><tr><th>CVE</th><th>Product</th><th>Added</th><th>Fed patch due</th></tr>{rows}</table>"""

    tl = f'<div class="tldr"><b>TL;DR</b> — {e(tldr)}</div>' if tldr else ""
    err = f"<br>Unreachable feeds: {e(', '.join(errors))}" if errors else ""
    day = generated.astimezone()
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberBrief — {day:%b %d, %Y}</title><style>{CSS}</style></head><body><main>
<header><h1>🛡️ CyberBrief</h1><p>{day:%A, %B %d, %Y} · {len(stories)} stories that matter · ~{max(2, len(stories)//2)} min read</p></header>
{tl}<h2>Top stories</h2>{''.join(cards) or '<p>Nothing important in the last window. Quiet morning.</p>'}
{kev_html}
<footer>Generated {day:%H:%M} from {len(FEEDS)} sources + CISA KEV. <a href="archive/">Archive</a>{err}</footer>
</main></body></html>"""


def write_archive_index():
    pages = sorted((SITE / "archive").glob("????-??-??.html"), reverse=True)
    links = "".join(f'<li><a href="{p.name}">{p.stem}</a></li>' for p in pages)
    (SITE / "archive" / "index.html").write_text(
        f'<!DOCTYPE html><meta charset="utf-8"><title>CyberBrief archive</title><style>{CSS}</style>'
        f'<main><h1>Archive</h1><p><a href="../index.html">← Today</a></p><ul>{links}</ul></main>',
        encoding="utf-8")


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--hours", type=int, default=None,
                    help="look-back window (default: 72h Sun/Mon, 48h Sat, else 30h)")
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()
    if args.hours is None:
        args.hours = {0: 72, 5: 48, 6: 72}.get(dt.date.today().weekday(), 30)  # Mon/Sun cover the weekend

    items, errors = get_all(args.hours)
    kev = get_kev(args.hours)
    kev_ids = {v["cveID"] for v in kev}
    print(f"Fetched {len(items)} articles, {len(kev)} new KEV entries, {len(errors)} feed errors")

    groups = sorted(cluster(items), key=lambda g: score(g, kev_ids), reverse=True)
    stories = []
    for g in groups:
        if score(g, kev_ids) < 5 or len(stories) >= args.top:   # importance threshold
            break
        g.sort(key=lambda i: (i["source"] != "CISA Advisories", len(i["text"])), reverse=True)
        lead = g[0]
        stories.append({
            "title": lead["title"], "text": lead["text"], "date": lead["date"],
            "sources": sorted({i["source"] for i in g}),
            "links": list(dict.fromkeys((i["source"], i["link"]) for i in g)),
            "tag": tag_for(" ".join(i["title"] for i in g) + " " + lead["text"][:300]),
            "summary": first_sentences(lead["text"]) or lead["title"], "action": "",
        })

    tldr = ""
    ai = claude_summaries(stories) if stories else None
    if ai:
        tldr, rows = ai
        for r in rows:
            if isinstance(r, dict) and 0 <= r.get("i", -1) < len(stories):
                stories[r["i"]]["summary"] = r.get("summary") or stories[r["i"]]["summary"]
                stories[r["i"]]["action"] = r.get("action", "")
    elif stories:
        tags = {}
        for s in stories:
            tags[s["tag"]] = tags.get(s["tag"], 0) + 1
        tldr = (f"{len(stories)} important stories overnight — "
                + ", ".join(f"{n} {t.lower()}" for t, n in sorted(tags.items(), key=lambda x: -x[1]))
                + (f"; {len(kev)} vulnerabilities newly added to CISA's exploited list." if kev else "."))

    now = dt.datetime.now(dt.timezone.utc)
    page = render(stories, kev, tldr, errors, now)
    (SITE / "archive").mkdir(parents=True, exist_ok=True)
    (SITE / "index.html").write_text(page, encoding="utf-8")
    (SITE / "archive" / f"{now.astimezone():%Y-%m-%d}.html").write_text(
        page.replace('href="archive/"', 'href="./"'), encoding="utf-8")
    write_archive_index()
    print(f"Wrote {SITE / 'index.html'} with {len(stories)} stories")
    if not args.no_open:
        webbrowser.open((SITE / "index.html").as_uri())


if __name__ == "__main__":
    main()
