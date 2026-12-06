#!/usr/bin/env python3
"""Law 288 check: compare timeline 'bus event N' rows with bus ledger events fetched read-only (query_events).
Usage: bus_event_verify.py <timeline.csv> <events.json> <out_match.csv>
events.json = list of {id, ts(UTC ISO), actor, type, payload{subject,to_actor,to_lane,tag}} from query_events.
Compares: timestamp (UTC->PST, to the second), actor==sender, recipient (to_actor or 'lane:'+to_lane), subject text.
GigProof Tooling Scout 2026-12-05. No bus writes; no keys."""
import csv, json, re, sys
from datetime import datetime, timezone, timedelta
PST = timezone(timedelta(hours=-8))  # all bus rows fall 2026-11-13..12-05 (after DST end 2026-11-01)
tl, evf, out = sys.argv[1:4]
ev = {e['id']: e for e in json.load(open(evf))}
rows = [r for r in csv.DictReader(open(tl, encoding='utf-8-sig')) if r['channel'] == 'bus']
ok = 0
with open(out, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f); w.writerow(['bus_event_id', 'csv_row', 'timestamp_match', 'actor_match', 'recipient_match', 'subject_match', 'all_match', 'ledger_ts_UTC', 'ledger_actor', 'ledger_subject_excerpt'])
    for r in rows:
        i = int(re.search(r'bus event\s+(\d+)', r['source_ref']).group(1)); e = ev.get(i)
        if not e: w.writerow([i, r['row'], 'NOT FOUND', '', '', '', False, '', '', '']); continue
        p = e['payload']; s = p.get('subject') or ''
        ts = datetime.strptime(e['ts'][:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).astimezone(PST).strftime('%Y-%m-%d %H:%M:%S')
        rc = p.get('to_actor') or ('lane:' + p['to_lane'] if p.get('to_lane') else '')
        m = [ts == r['timestamp_PT'], e['actor'] == r['sender'], rc == r['receiver'], s[:40] in r['payload_summary'] or r['payload_summary'][:40] in s]
        ok += all(m)
        w.writerow([i, r['row'], *m, all(m), e['ts'], e['actor'], s[:80]])
print(f'{ok}/{len(rows)} bus rows match the ledger on timestamp, actor, recipient and subject')
