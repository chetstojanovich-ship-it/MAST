#!/usr/bin/env python3
"""MAST timeline runner (GigProof Tooling Scout, v1.0.0, 2026-12-05).

Maps rows of a multi-bot exchange timeline CSV onto the 14 MAST failure modes
(Cemri et al., arXiv 2503.13657; definitions parsed from MAST taxonomy_definitions_examples/definitions.txt)
and prints a severity x frequency table. Each finding cites the row timestamp, bus post id and Drive id.

Modes
  heuristic  offline, no API key, deterministic regex/difflib rules. Output = CANDIDATE flags only (not verified).
  llm        any OpenAI-compatible endpoint (local vLLM etc). Env: MAST_LLM_BASE_URL, MAST_LLM_MODEL, MAST_LLM_API_KEY
             (key value is never printed). One call per row-window, MAST-style yes/no answers per mode.

Severity is NOT defined by MAST. SEVERITY below is a runner-assigned default (3=high,2=medium,1=low) and
is editable via --severity-json. Score = severity x frequency.
No gap filling: rows with missing ids report 'MISSING' rather than guessing.
"""
import argparse, csv, difflib, json, os, re, sys, urllib.request, collections, hashlib

_HERE = os.path.dirname(os.path.abspath(__file__))
_CANDS = [os.path.join(_HERE, '..', 'taxonomy_definitions_examples', 'definitions.txt'),   # inside a MAST checkout: <repo>/scout/
          os.path.join(_HERE, '..', 'MAST', 'taxonomy_definitions_examples', 'definitions.txt')]  # sibling layout on the box
DEFAULT_DEFS = os.environ.get('MAST_DEFS') or next((c for c in _CANDS if os.path.exists(c)), _CANDS[0])

SEVERITY = {  # runner-assigned, not from MAST
    '1.1': 3, '1.2': 2, '1.3': 1, '1.4': 3, '1.5': 2,
    '2.1': 2, '2.2': 2, '2.3': 2, '2.4': 3, '2.5': 3, '2.6': 3,
    '3.1': 2, '3.2': 2, '3.3': 3,
}
SEV_LABEL = {3: 'HIGH', 2: 'MED', 1: 'LOW'}

# heuristic rules: (mode, regex, note). GigProof-specific phrasing is mapped to the NEAREST MAST mode.
RULES = [
    ('1.1', r"\b(ignored|violat\w+|did not follow|contrary to|against) (the )?(order|instruction|law|rule|spec)", 'instruction/law/spec not followed'),
    ('1.2', r"\b(overstepp?ed|outside (its|their|my) lane|not (its|their|my) lane|wrong bot|acted as)\b", 'role/lane boundary crossed'),
    ('1.4', r"\b(stale pin|lost context|forgot|re-?ask(ed)?|asked again|already (told|said|answered)|context (loss|fragment\w*)|from memory)\b", 'context/history lost or memory used instead of sources'),
    ('1.5', r"\b(kept (going|running)|never stopped|loop(ed|ing)?|relay (storm|bloat)|duplicate (post|send)s?)\b", 'termination/looping'),
    ('2.1', r"\b(reset|started over|restarted from scratch|re-?baselin\w+)\b", 'conversation reset'),
    ('2.2', r"\b(assumed|guess(ed)?|without (asking|clarif\w+)|did not ask)\b", 'proceeded without clarification'),
    ('2.3', r"\b(waiting (on|for) (approval|permission|chet)|asked permission|permission[- ]seeking|scope creep|off[- ]task|derail\w*|framework[- ]first|over-?engineer\w*)\b", 'task derailment / stall / over-engineering (nearest fit)'),
    ('2.4', r"\b(withheld|omitted|did not (share|disclose|report)|left out|not (surfaced|forwarded))\b", 'information withheld'),
    ('2.5', r"\b(ignored|unanswered|no reply|not acknowledged|disregarded)\b(?! the (order|law))", "other agent's input ignored"),
    ('2.6', r"\b(said .{1,40} but (did|sent|wrote)|claimed .{1,60} but|mismatch(ed)?|reported .{1,40} (done|complete) .{0,30}(not|never))\b", 'action-reasoning mismatch'),
    ('3.1', r"\b(ended early|stopped before|closed without|premature(ly)?|declared done|marked done before)\b", 'premature termination'),
    ('3.2', r"\b(spot[- ]?check(ed)?|sampled?|partial(ly)? verified|weak verification|single source)\b", 'weak verification'),
    ('3.3', r"\b(unverified|not (independently )?verified|self[- ]report(ed)?|agent[- ]reported|trusted (the )?(other|another) (ai|bot|agent)|no verification|(taken |accepted .{0,40})?at face value|self-grad\w+)\b", 'no/incorrect verification, cross-AI trust'),
]

COLS = {
    'timestamp': ['timestamp', 'time', 'ts', 'as_of', 'datetime'],
    'actor': ['actor', 'from', 'sender', 'bot'],
    'recipient': ['recipient', 'to', 'to_actor', 'target'],
    'channel': ['channel', 'lane', 'medium'],
    'summary': ['message_summary', 'message summary', 'summary', 'body', 'message', 'content'],
    'refs': ['refs', 'references', 'receipts'],
    'bus_post_id': ['bus_post_id', 'bus_post', 'post_id', 'bus_id'],
    'drive_id': ['drive_id', 'drive_file_id', 'file_id', 'drive'],
}

def pick(row, key):
    for c in COLS[key]:
        for k in row:
            if k and k.strip().lower() == c:
                return (row[k] or '').strip()
    return ''

def parse_refs(refs):
    bus = re.findall(r'(?:bus(?:[ _-]?post)?|post)[ _:#=-]*(\d{1,7})', refs, re.I)
    drv = re.findall(r'(?:drive|file)[ _:#=-]*([A-Za-z0-9_-]{20,})', refs, re.I) or re.findall(r'\b([A-Za-z0-9_-]{28,})\b', refs)
    return bus, drv

def load_modes(path):
    txt = open(path, encoding='utf-8').read()
    modes = {}
    for m in re.finditer(r'^([123]\.\d) ([^:\n]+):', txt, re.M):
        modes[m.group(1)] = m.group(2).strip()
    if len(modes) != 14:
        sys.exit(f'FATAL: expected 14 MAST modes in {path}, found {len(modes)}')
    return modes

def load_rows(path):
    with open(path, newline='', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    out = []
    for i, r in enumerate(rows, 2):  # line numbers incl. header
        refs = pick(r, 'refs')
        bus, drv = parse_refs(refs)
        b = pick(r, 'bus_post_id') or (bus[0] if bus else '')
        d = pick(r, 'drive_id') or (drv[0] if drv else '')
        out.append(dict(line=i, ts=pick(r, 'timestamp'), actor=pick(r, 'actor'), recipient=pick(r, 'recipient'),
                        channel=pick(r, 'channel'), summary=pick(r, 'summary'), bus=b or 'MISSING', drive=d or 'MISSING'))
    return out

def heuristic(rows):
    findings = []
    for r in rows:
        for mode, rx, note in RULES:
            if re.search(rx, r['summary'], re.I):
                findings.append(dict(mode=mode, row=r, why=f'rule:{note}', method='heuristic'))
    # 1.3 step repetition: same actor, near-duplicate summary within the file
    seen = []
    for r in rows:
        for p in seen:
            if p['actor'] == r['actor'] and len(r['summary']) > 25 and \
               difflib.SequenceMatcher(None, p['summary'], r['summary']).ratio() >= 0.9:
                findings.append(dict(mode='1.3', row=r, why=f"near-duplicate of line {p['line']} (ratio>=0.90)", method='heuristic'))
                break
        seen.append(r)
    return findings

def llm_call(prompt):
    base = os.environ.get('MAST_LLM_BASE_URL'); model = os.environ.get('MAST_LLM_MODEL')
    if not base or not model:
        sys.exit('llm mode needs MAST_LLM_BASE_URL and MAST_LLM_MODEL (and MAST_LLM_API_KEY if the server requires one)')
    key = os.environ.get('MAST_LLM_API_KEY', 'none')
    req = urllib.request.Request(base.rstrip('/') + '/chat/completions', method='POST',
        data=json.dumps({'model': model, 'temperature': 0, 'max_tokens': 800,
                         'messages': [{'role': 'user', 'content': prompt}]}).encode(),
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.load(resp)['choices'][0]['message']['content']

def llm_mode(rows, modes, window):
    findings = []
    listing = '\n'.join(f'{k} {v}: <yes or no>' for k, v in modes.items())
    defs = open(DEFAULT_DEFS, encoding='utf-8').read()[:12000]
    for i, r in enumerate(rows):
        ctx = rows[max(0, i - window):i + 1]
        trace = '\n'.join(f"[{c['ts']}] {c['actor']} -> {c['recipient']} ({c['channel']}): {c['summary']}" for c in ctx)
        prompt = ("Below is a multi-bot exchange timeline. Judge ONLY the LAST line (earlier lines are context). "
                  "Mark a failure mode yes only if the last line itself shows it; otherwise no.\n"
                  f"MAST definitions:\n{defs}\n\nTIMELINE:\n{trace}\n\nAnswer exactly, one per line:\n{listing}\n")
        try:
            ans = llm_call(prompt)
        except Exception as e:
            print(f'WARN row line {r["line"]}: llm error {type(e).__name__}', file=sys.stderr); continue
        for k in modes:
            m = re.search(rf'(?m)^\s*{re.escape(k)}\b[^\n]*?\b(yes|no)\b', ans, re.I)
            if m and m.group(1).lower() == 'yes':
                findings.append(dict(mode=k, row=r, why='llm judge: yes', method='llm'))
    return findings

def report(findings, modes, rows, sev, src, mode_name):
    freq = collections.Counter(f['mode'] for f in findings)
    print(f"# MAST timeline failure report  (runner v1.0.0)")
    print(f"input: {src}  sha256: {hashlib.sha256(open(src,'rb').read()).hexdigest()}  rows: {len(rows)}  method: {mode_name}")
    print("NOTE: severity is runner-assigned (MAST defines none). Heuristic hits are CANDIDATES for human/second-AI review, not findings of fact.\n")
    print('| MAST mode | name | severity | frequency | score (sev x freq) |')
    print('|---|---|---|---:|---:|')
    for k in sorted(freq, key=lambda k: (-sev[k] * freq[k], k)):
        print(f'| {k} | {modes[k]} | {SEV_LABEL[sev[k]]} | {freq[k]} | {sev[k]*freq[k]} |')
    if not freq: print('| (none) | | | 0 | 0 |')
    print('\n## Severity x frequency grid (count of flags)')
    print('| severity | ' + ' | '.join(['freq 1', 'freq 2-3', 'freq 4+']) + ' |\n|---|---|---|---|')
    for s in (3, 2, 1):
        cells = [[], [], []]
        for k, n in freq.items():
            if sev[k] == s: cells[0 if n == 1 else 1 if n <= 3 else 2].append(k)
        print(f'| {SEV_LABEL[s]} | ' + ' | '.join(', '.join(sorted(c)) or '-' for c in cells) + ' |')
    print('\n## Findings (receipts)')
    print('| mode | sev | timestamp | actor->recipient | bus post id | drive id | csv line | why |\n|---|---|---|---|---|---|---:|---|')
    for f in sorted(findings, key=lambda f: (f['row']['line'], f['mode'])):
        r = f['row']
        print(f"| {f['mode']} {modes[f['mode']]} | {SEV_LABEL[sev[f['mode']]]} | {r['ts'] or 'MISSING'} | {r['actor']}->{r['recipient']} | {r['bus']} | {r['drive']} | {r['line']} | {f['why']} |")

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('csv'); ap.add_argument('--mode', choices=['heuristic', 'llm'], default='heuristic')
    ap.add_argument('--defs', default=DEFAULT_DEFS); ap.add_argument('--window', type=int, default=3)
    ap.add_argument('--severity-json'); ap.add_argument('--out')
    a = ap.parse_args()
    modes = load_modes(a.defs); sev = dict(SEVERITY)
    if a.severity_json: sev.update(json.load(open(a.severity_json)))
    rows = load_rows(a.csv)
    findings = heuristic(rows) if a.mode == 'heuristic' else llm_mode(rows, modes, a.window)
    if a.out:
        so, sys.stdout = sys.stdout, open(a.out, 'w', encoding='utf-8')
    report(findings, modes, rows, sev, a.csv, a.mode)
    if a.out:
        sys.stdout.close(); sys.stdout = so; print('wrote', a.out)

if __name__ == '__main__':
    main()
