#!/usr/bin/env python3
"""Turn downloaded Drive text/markdown artifacts into a runner-schema CSV (one row per non-empty line >= 12 chars).
Usage: build_artifact_rows.py <artifacts_dir> <manifest.json {fileId: title}> <out.csv>
timestamp = first ISO date/time found on the line, else '' (reported as a gap, never filled). refs carry 'drive <id>' and 'bus post N' when the line has 'post N'."""
import sys, os, re, csv, json
d, man, out = sys.argv[1:4]
titles = json.load(open(man))
n = 0
with open(out, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f); w.writerow(['row', 'timestamp_PT', 'channel', 'sender', 'receiver', 'payload_summary', 'cost_logged', 'source_ref', 'waste_tags_observation'])
    for fn in sorted(os.listdir(d)):
        fid = fn.rsplit('.', 1)[0]
        for ln, line in enumerate(open(os.path.join(d, fn), encoding='utf-8', errors='replace'), 1):
            t = line.strip()
            if len(t) < 12 or re.fullmatch(r'[\s|:\-=_*#`~]+', t): continue  # skip rules / table separators
            n += 1
            ts = re.search(r'\d{4}-\d{2}-\d{2}(?:[ T]\d{1,2}:\d{2})?', t)
            bp = re.search(r'\b(?:bus )?post(?:s)? #?(\d{1,6})\b', t, re.I)
            ref = f'drive {fid}' + (f' bus post {bp.group(1)}' if bp else '')
            w.writerow([f'{fid}:L{ln}', ts.group(0) if ts else '', 'drive-doc', titles.get(fid, fid), '(document line)', t[:400], '', ref, ''])
print('rows', n)
