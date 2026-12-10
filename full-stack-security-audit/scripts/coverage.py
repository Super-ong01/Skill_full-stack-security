#!/usr/bin/env python3
"""Validate human/agent control dispositions. Does not certify evidence truthfulness."""
import argparse,collections,json
from pathlib import Path
from audit import load_controls
STATES={'PASS','FAIL','REVIEW','NOT_TESTED','N/A'}
def summarize(rows):
    expected={c['id'] for c in load_controls()}; ids=[r['id'] for r in rows]
    if len(ids)!=len(set(ids)) or set(ids)!=expected: raise ValueError('Exactly one row per catalog control required')
    for r in rows:
        s=r['status']; reason=r.get('reason',''); evidence=r.get('evidence','')
        if s not in STATES: raise ValueError('Invalid control state')
        if s in {'PASS','FAIL'} and (not isinstance(evidence,str) or not evidence.strip()): raise ValueError('PASS/FAIL requires sanitized evidence reference')
        if s in {'N/A','NOT_TESTED','REVIEW'} and (not isinstance(reason,str) or not reason.strip()): raise ValueError('Reason required')
    counts=collections.Counter(r['status'] for r in rows); n=len(rows)-counts['N/A']; verified=counts['PASS']+counts['FAIL']
    return {'total':len(rows),'applicable_or_unresolved':n,'counts':{s:counts[s] for s in sorted(STATES)},'verified':verified,'coverage_percent':round(100*verified/n,2) if n else None,'release_status':'REQUIRES_REVIEW','note':'Counts supplied dispositions, not evidence validity. No automatic release approval.'}
def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('controls',type=Path); a=p.parse_args(); print(json.dumps(summarize(json.loads(a.controls.read_text(encoding='utf-8'))),indent=2))
if __name__=='__main__': main()
