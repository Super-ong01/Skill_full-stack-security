#!/usr/bin/env python3
"""Import reviewed local scanner JSON without copying source snippets or secret values."""
import argparse,json,re
from pathlib import Path
from audit import safe_text

def token(value):
    s=str(value or '')
    return s[:180] if re.fullmatch(r'[A-Za-z0-9_.:/@+-]{1,180}',s) else 'unavailable'
def location(value, root):
    try:
        p=Path(str(value)); p=(p if p.is_absolute() else root/p).resolve()
        return safe_text(p.relative_to(root).as_posix())
    except (ValueError,OSError,RuntimeError): return 'outside-scope-or-unknown'
def line_no(v):
    return v if isinstance(v,int) and not isinstance(v,bool) and 0<v<100000000 else None

def convert(kind, raw, root):
    out=[]
    def add(rule,control,file,line=None,advisory=None):
        f=dict(id=f'I-{len(out)+1:04}',source=kind,rule=token(rule),control=control,severity='UNRATED',confidence='SUSPECTED',status='REVIEW',title='External scanner candidate',file=location(file,root),line=line_no(line),evidence='External rule identifier only; raw evidence withheld.',remediation='Review the original result locally, verify applicability, and record safe evidence.')
        if advisory: f['advisory']=token(advisory)
        out.append(f)
    if kind=='gitleaks':
        if not isinstance(raw,list): raise ValueError('Expected Gitleaks JSON array')
        for x in raw: add(x.get('RuleID'),'SECRET-01',x.get('File',''),x.get('StartLine'))
    elif kind=='semgrep':
        if not isinstance(raw,dict) or not isinstance(raw.get('results'),list): raise ValueError('Expected Semgrep results array')
        for x in raw['results']: add(x.get('check_id'),'TEST-01',x.get('path',''),x.get('start',{}).get('line'))
    else:
        if not isinstance(raw,dict) or not isinstance(raw.get('results'),list): raise ValueError('Expected OSV-Scanner results array')
        for x in raw['results']:
            for pkg in x.get('packages',[]):
                for v in pkg.get('vulnerabilities',[]): add('OSV','SUP-03',x.get('source',{}).get('path',''),advisory=v.get('id'))
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--kind',choices=['gitleaks','semgrep','osv'],required=True); p.add_argument('--input',type=Path,required=True); p.add_argument('--project',type=Path,required=True); p.add_argument('--out',type=Path,required=True); a=p.parse_args()
    if a.input.stat().st_size>32*1024*1024: p.error('Input exceeds 32 MiB.')
    raw=json.loads(a.input.read_text(encoding='utf-8')); results=convert(a.kind,raw,a.project.resolve())
    with a.out.open('x',encoding='utf-8') as f: json.dump({'source':a.kind,'status':'IMPORTED_UNVERIFIED','findings':results,'note':'Scanner execution, version, errors and coverage must be verified separately; no pass inferred.'},f,indent=2,ensure_ascii=False)
    print(f'Imported {len(results)} unverified candidates.')
if __name__=='__main__': main()
