#!/usr/bin/env python3
"""Adapter + GigProof extension codes for mast_timeline_runner.py (v1.0.0 is unchanged; this file is additive).
GigProof Tooling Scout, adapter v1.0.0, 2026-12-05.

What it adds
  * --column-map JSON (or --profile exchange_v1) so any CSV header can be mapped onto the runner schema
  * 'bus event N' / 'bus post N' / 'drive <id>' receipt parsing from a source_ref column
  * GigProof extension codes GP-E1..GP-E7 (runner-assigned; NOT part of MAST) next to the 14 MAST modes
  * scalable near-duplicate detection (normalised text per actor->recipient) for large files
  * per-finding CSV output + markdown report
Offline keyword rules only. Every hit is a CANDIDATE for human / second-AI review, never a finding of fact.
Gaps are reported, never filled (Law 2).
"""
import argparse, csv, collections, hashlib, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mast_timeline_runner as R

PROFILES = {
    'exchange_v1': {  # GIGPROOF_EXCHANGE_TIMELINE__v1.0.0__2026-12-05.csv header
        'rowid': 'row', 'timestamp': 'timestamp_PT', 'actor': 'sender', 'recipient': 'receiver',
        'channel': 'channel', 'summary': 'payload_summary', 'refs': 'source_ref',
        'cost_logged': 'cost_logged'},
}

EXT = {  # runner-assigned extension codes
    'GP-E1': ('Permission-seeking / approval-wait stall (nearest MAST: 2.3)', 2),
    'GP-E2': ('Framework-first / infrastructure-first work (nearest MAST: 2.3)', 2),
    'GP-E3': ('Relay / handoff / heartbeat traffic bloat (nearest MAST: 1.3, 1.5)', 1),
    'GP-E4': ('Memory used instead of sources (nearest MAST: 1.4, 3.3)', 3),
    'GP-E5': ('Repeated startup / laws / notice / memory-sync ritual (nearest MAST: 1.3)', 1),
    'GP-E6': ('Stop / restart / stand-down churn (nearest MAST: 2.1)', 2),
    'GP-E7': ('Cross-AI trust without independent verification (nearest MAST: 3.3)', 3),
}
EXT_RULES = [
    ('GP-E1', r"\b(waiting (on|for)|awaiting (approval|chet|decision|answer|reply)|approval (needed|required|pending)|permission|please confirm|decision request|law 298|default hold)\b"),
    ('GP-E2', r"\b(scaffold\w*|framework|redesign|architecture|onboard\w*|provision\w*|mcp connect\w*|register(ed)?|lane[- ]?min\w+|token)\b"),
    ('GP-E3', r"\b(heartbeat|bus check|relay\w*|hand-?off|ping)\b"),
    ('GP-E4', r"\b(from memory|per memory|memory (says|states|shows)|recalled from|as i recall)\b"),
    ('GP-E5', r"\b(startup|laws-update|laws update|notice|check-in|re-?pin|memory[- ]?sync)\b"),
    ('GP-E6', r"\b(stop|stand[- ]?down|restart\w*|reactivat\w*|resume\w*|halt\w*)\b"),
    ('GP-E7', r"\b(relayed|per (ara|claude|chatgpt|gemini|grok)|agent-reported|unverified|not independently verified|self[- ]verified|cross-check pending)\b"),
]

def norm(t):
    t = re.sub(r'\b\d{1,2}:\d{2}(:\d{2})?\b', '#:#', t.lower())  # mask clock times only; version/date digits kept
    return re.sub(r'\s+', ' ', t).strip()

def parse_ref(ref):
    bus = re.search(r'bus (?:event|post)\s+(\d+)', ref, re.I)
    drv = re.search(r'drive\s+([A-Za-z0-9_-]{20,})', ref, re.I)
    return (bus.group(1) if bus else ''), (drv.group(1) if drv else '')

def load(path, cmap):
    gaps = collections.Counter(); out = []
    with open(path, newline='', encoding='utf-8-sig') as f:
        rd = csv.DictReader(f)
        missing = [v for v in cmap.values() if v not in rd.fieldnames]
        if missing: sys.exit(f'FATAL: mapped columns not in CSV header: {missing}; header={rd.fieldnames}')
        for n, r in enumerate(rd, 2):  # n = file line assuming no embedded newlines
            g = lambda k: (r.get(cmap[k], '') or '').strip() if k in cmap else ''
            bus, drv = parse_ref(g('refs'))
            if not g('timestamp'): gaps['timestamp blank'] += 1
            if not g('summary'): gaps['payload_summary blank'] += 1
            if 'cost_logged' in cmap and not g('cost_logged'): gaps['cost_logged blank'] += 1
            if not bus: gaps['no bus id in source_ref (rows on channel ' + g('channel') + ')'] += 1
            if not drv: gaps['no drive id in source_ref (rows on channel ' + g('channel') + ')'] += 1
            out.append(dict(line=n, rowid=g('rowid') or str(n - 1), ts=g('timestamp'), actor=g('actor'),
                            recipient=g('recipient'), channel=g('channel'), summary=g('summary'),
                            bus=bus or 'MISSING', drive=drv or 'MISSING', ref=g('refs')))
    return out, gaps

def scan(rows):
    F = []
    for r in rows:
        s = r['summary']
        for mode, rx, note in R.RULES:
            if mode == '1.3': continue
            if s and re.search(rx, s, re.I): F.append((mode, r, f'rule:{note}'))
        for code, rx in EXT_RULES:
            if s and re.search(rx, s, re.I): F.append((code, r, 'ext-rule'))
    first = {}
    for r in rows:  # 1.3: same normalised text, same actor->recipient, 2nd+ occurrence
        if len(r['summary']) < 12: continue
        k = (r['actor'], r['recipient'], norm(r['summary']))
        if k in first: F.append(('1.3', r, f"normalised duplicate of row {first[k]} (same actor->recipient)"))
        else: first[k] = r['rowid']
    return F

def bucket(n): return 'freq 1' if n == 1 else 'freq 2-9' if n < 10 else 'freq 10-99' if n < 100 else 'freq 100+'

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('csv'); ap.add_argument('--profile', choices=list(PROFILES)); ap.add_argument('--column-map')
    ap.add_argument('--out-md', required=True); ap.add_argument('--out-csv', required=True)
    ap.add_argument('--label', default='')
    ap.add_argument('--rank-channels', default='bus', help='comma list of channel values used for ranking (others shown separately)')
    a = ap.parse_args()
    cmap = PROFILES[a.profile] if a.profile else json.load(open(a.column_map))
    modes = R.load_modes(R.DEFAULT_DEFS)
    names = {**modes, **{k: v[0] for k, v in EXT.items()}}
    sev = {**R.SEVERITY, **{k: v[1] for k, v in EXT.items()}}
    rows, gaps = load(a.csv, cmap)
    F = scan(rows)
    freq = collections.Counter(c for c, _, _ in F)
    RK = set(a.rank_channels.split(','))
    fb = collections.Counter(c for c, r, _ in F if r['channel'] in RK)
    fd = collections.Counter(c for c, r, _ in F if r['channel'] not in RK)
    rows_hit = len({id(r) for _, r, _ in F})
    sha = hashlib.sha256(open(a.csv, 'rb').read()).hexdigest()
    with open(a.out_csv, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f); w.writerow(['code', 'code_name', 'severity', 'status', 'timestamp_PT', 'actor', 'recipient', 'channel',
                                       'bus_event_or_post_id', 'drive_id', 'csv_row', 'csv_file_line', 'why', 'payload_summary_excerpt'])
        for c, r, why in sorted(F, key=lambda x: (int(x[1]['rowid']) if x[1]['rowid'].isdigit() else 0, x[0])):
            w.writerow([c, names[c], R.SEV_LABEL[sev[c]], 'CANDIDATE', r['ts'], r['actor'], r['recipient'], r['channel'],
                        r['bus'], r['drive'], r['rowid'], r['line'], why, r['summary'][:160]])
    L = []
    P = L.append
    P(f"# MAST offline candidate report ({a.label or os.path.basename(a.csv)})\n")
    P(f"input: `{os.path.basename(a.csv)}` sha256 `{sha}` rows analysed: {len(rows)}; rows with >=1 candidate flag: {rows_hit}; total candidate flags: {len(F)}")
    P("method: OFFLINE keyword/regex rules only (no LLM). Every hit is a CANDIDATE for human or second-AI review, not a finding of fact. Severity is runner-assigned (MAST defines none). Extension codes GP-E1..E7 are GigProof additions, not MAST.")
    P("Rules run on the payload_summary text only (for the exchange timeline: subjects / file names, not message bodies; for artifact lines: the line text).\n")
    P("Scoring: the MAST taxonomy is about agent-to-agent messages, so RANK uses flags on channel(s) {rank} (score_ranked column). Flags on other channels are shown separately and are NOT used for ranking (score_all shown for transparency).\n".replace("{rank}", a.rank_channels))
    P('| rank | code | name | severity | ranked-channel flags | other-channel flags | score_ranked = sev x ranked | score_all |\n|---:|---|---|---|---:|---:|---:|---:|')
    order = sorted(names, key=lambda k: (-sev[k] * fb[k], -sev[k] * fd[k], k))
    order = [k for k in order if freq[k]]
    for i, k in enumerate(order, 1): P(f'| {i} | {k} | {names[k]} | {R.SEV_LABEL[sev[k]]} | {fb[k]} | {fd[k]} | {sev[k]*fb[k]} | {sev[k]*freq[k]} |')
    zero = [k for k in names if k not in freq]
    P(f"\nCodes with zero candidate flags (either channel): {', '.join(zero) or 'none'}")
    P('\n## Severity x frequency grid (ranked-channel flags; other-channel count in brackets)\n| severity | freq 1 | freq 2-9 | freq 10-99 | freq 100+ |\n|---|---|---|---|---|')
    for sv in (3, 2, 1):
        cells = {b_: [] for b_ in ('freq 1', 'freq 2-9', 'freq 10-99', 'freq 100+')}
        for k in freq:
            if sev[k] == sv and fb[k]: cells[bucket(fb[k])].append(f'{k} ({fb[k]}) [{fd[k]}]')
        P(f'| {R.SEV_LABEL[sv]} | ' + ' | '.join(', '.join(sorted(v)) or '-' for v in cells.values()) + ' |')
    P('\n## Top candidates by score_ranked, one receipt each (earliest ranked-channel flagged row)')
    P('| # | code | sev | ranked count | timestamp (PT) | actor -> recipient | bus event/post id | drive id | csv row (file line) | excerpt |\n|---:|---|---|---:|---|---|---|---|---|---|')
    for i, k in enumerate(order[:10], 1):
        c, r, why = next((x for x in F if x[0] == k and x[1]['channel'] in RK), None) or next(x for x in F if x[0] == k)
        ex = r['summary'][:90].replace('|', '/')
        P(f"| {i} | {k} | {R.SEV_LABEL[sev[k]]} | {fb[k]} | {r['ts']} | {r['actor']} -> {r['recipient']} | {r['bus']} | {r['drive']} | {r['rowid']} ({r['line']}) | {ex} |")
    P('\n## Column map applied (CSV header -> runner field)')
    for k, v in cmap.items(): P(f'- `{v}` -> {k}')
    P('\n## Gaps (counted from the file; nothing filled)')
    for k, v in sorted(gaps.items()):
        if v: P(f'- {k}: {v} rows')
    P(f"\nSee the per-finding CSV for every receipt (csv row, file line, timestamp, actor, recipient, bus id, drive id).")
    open(a.out_md, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print('flags', len(F), 'rows_hit', rows_hit, dict(freq))

if __name__ == '__main__':
    main()
