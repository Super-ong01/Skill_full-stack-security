#!/usr/bin/env python3
"""Bounded, local-only security triage. Python 3.9+. No project code execution."""
import argparse, collections, datetime, json, os, re, sys
from pathlib import Path
HOME = Path(__file__).resolve().parents[1]
SKIP={'.git','node_modules','vendor','.venv','venv','__pycache__','.next','dist','build','coverage','.agents','.claude','.security-audit','.cache','.terraform'}
EXT={'.py','.js','.jsx','.ts','.tsx','.vue','.svelte','.php','.rb','.go','.java','.kt','.cs','.rs','.sql','.json','.yaml','.yml','.toml','.ini','.conf','.cfg','.xml','.html','.htm','.tf','.sh','.ps1','.env','.properties','.txt','.lock','.dockerfile','.config','.mjs','.cjs','.prisma','.graphql','.gql','.csproj','.sln'}
MANIFESTS={'package.json':'Node.js','package-lock.json':'npm lockfile','pnpm-lock.yaml':'pnpm','yarn.lock':'Yarn','requirements.txt':'Python','pyproject.toml':'Python','poetry.lock':'Poetry','uv.lock':'uv','Pipfile.lock':'Pipenv','go.mod':'Go','go.sum':'Go checksum','Cargo.toml':'Rust','Cargo.lock':'Cargo','pom.xml':'Maven','build.gradle':'Gradle','build.gradle.kts':'Gradle','composer.json':'PHP','composer.lock':'Composer','Gemfile':'Ruby','Gemfile.lock':'Bundler','Dockerfile':'Docker','compose.yaml':'Compose','docker-compose.yml':'Compose','terraform.tf':'Terraform','config.toml':'TOML config'}
# Every match is a candidate only. Never include matched text in output.
RULES=[
('SEC001','SECRET-01','High','Possible private key material',r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----','Move private key into approved secret storage; rotate if exposure is confirmed.'),
('SEC002','SECRET-01','High','Possible hard-coded credential',r'''(?i)\b(?:api[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|secret[_-]?key)\s*["']?\s*[:=]\s*["'][^"'\s${}]{12,}["']''','Verify whether value is a real credential, not a placeholder; use secret storage and rotate exposed credentials.'),
('SEC003','SECRET-02','High','Possible confidential public environment variable',r'(?i)\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PASSWORD|PRIVATE_KEY|SERVICE_ROLE)[A-Z0-9_]*\b','Keep confidential credentials server-side; distinguish public identifiers from secrets.'),
('SEC004','BE-04','High','Shell execution requires review',r'\bshell\s*=\s*True\b|\bos\.system\s*\(','Avoid shell interpretation of untrusted input; use fixed executables and structured arguments.'),
('SEC005','BE-08','High','Potentially unsafe deserialization',r'\bpickle\.loads?\s*\(|\byaml\.unsafe_load\s*\(','Use safe formats or restrict input to trusted data.'),
('SEC006','FE-02','Medium','Potential unsafe DOM sink',r'\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bv-html\s*=','Trace the input and ensure correct sanitization and output encoding.'),
('SEC007','NET-03','High','Certificate verification may be disabled',r'\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']?0','Enforce TLS certificate verification in deployed environments.'),
('SEC008','DEPLOY-05','Medium','Wildcard CORS configuration',r'''(?i)(?:Access-Control-Allow-Origin|allow_origins|allowedOrigins|cors_origins)\s*["']?\s*[:=]\s*\[?\s*["']\*["']''','Confirm intended public access; restrict credentialed endpoints to trusted origins.'),
('SEC009','DEPLOY-01','Medium','Debug configuration enabled',r'(?i)\b(?:DEBUG|debug)\s*[:=]\s*(?:true|1)\b','Verify that debug output is disabled in production.'),
('SEC010','CONT-02','High','Privileged container configuration',r'(?i)\bprivileged\s*:\s*true\b','Remove privileged runtime or document tightly controlled necessity.'),
('SEC011','CONT-01','Medium','Explicit root container user',r'(?i)^\s*USER\s+(?:root|0)(?:\s|$)','Prefer a non-root runtime; inspect final image stage and actual deployment.'),
('SEC012','CI-01','High','Broad CI workflow token permission',r'(?i)\bpermissions\s*:\s*write-all\b','Grant only required workflow permissions.'),
('SEC013','DB-02','High','RLS disabled in SQL migration',r'(?i)\bdisable\s+row\s+level\s+security\b','Review the final effective policy and required tenant isolation.'),
('SEC014','DEPLOY-04','Medium','Potentially insecure cookie setting',r'(?i)\b(?:httpOnly|secure)\s*:\s*false\b','Check actual production session cookies and security requirements.'),
('SEC015','BE-03','High','Possible dynamically assembled SQL',r'''(?i)\b(?:execute|query)\s*\(\s*(?:f["']|`[^`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+)''','Trace the query inputs and use parameter binding.'),
('SEC016','CONT-05','Low','Container base image uses latest tag',r'(?i)^\s*FROM\s+\S+:latest(?:\s|$)','Pin trusted image versions or digests and manage updates.'),
('SEC017','CI-06','Medium','Workflow uses mutable action ref',r'(?i)^\s*(?:-\s*)?uses\s*:\s*[\w.-]+/[\w./-]+@(?:main|master|latest)\s*(?:#.*)?$','Pin external actions to verified immutable commit IDs.'),
('SEC018','SECRET-07','Medium','Potential local environment file',None,'Review tracking and distribution of environment files; file presence alone is not exposure.'),
]
COMPILED=[(a,b,c,d,re.compile(e) if e else None,f) for a,b,c,d,e,f in RULES]

def load_controls(): return json.loads((HOME/'references/controls.json').read_text(encoding='utf-8'))
def safe_text(s,limit=250):
    return ''.join(c if c.isprintable() else '?' for c in str(s))[:limit]
def is_candidate(p):
    n=p.name.lower()
    return p.suffix.lower() in EXT or n.startswith(('.env','dockerfile')) or p.name in MANIFESTS or n in {'.gitignore','.dockerignore'}
def inside(p, root):
    try: p.resolve().relative_to(root); return True
    except (ValueError,OSError,RuntimeError): return False

def scan(root, mode, max_files, max_bytes, exclude=()):
    findings=[]; stack=set(); counts=collections.Counter(); limit_hit=False; seen=set(); inventory=[]
    def finding(r, rel, line):
        a,b,c,d,_,f=r; key=(a,rel,line)
        if key not in seen and len(findings)<5000:
            seen.add(key); findings.append(dict(id=f'F-{len(findings)+1:04}',rule=a,control=b,severity=c,confidence='SUSPECTED',status='REVIEW',title=d,file=safe_text(rel),line=line,evidence='Rule match; source text withheld.',remediation=f,source='local-heuristic'))
        elif len(findings)>=5000: counts['finding_cap_reached']=1
    for base,dirs,files in os.walk(root,followlinks=False,onerror=lambda e:counts.update(['walk_errors'])):
        bp=Path(base)
        for d in list(dirs):
            q=bp/d
            if d in SKIP or q.is_symlink() or getattr(q,'is_junction',lambda:False)() or not inside(q,root) or q.resolve() in exclude or q.resolve()==HOME:
                dirs.remove(d); counts['excluded_dirs']+=1
        dirs.sort()
        for n in sorted(files):
            if counts['files_considered']>=max_files: limit_hit=True; break
            counts['files_considered']+=1; p=bp/n
            if p.is_symlink() or not inside(p,root): counts['excluded_links']+=1; continue
            if not is_candidate(p): counts['unsupported_files']+=1; continue
            rel=p.relative_to(root).as_posix(); lower=n.lower()
            if n in MANIFESTS: stack.add(MANIFESTS[n]); inventory.append(safe_text(rel))
            if p.suffix=='.tf': stack.add('Terraform')
            if p.suffix=='.csproj': stack.add('.NET')
            if '/.github/workflows/' in '/'+rel: stack.add('GitHub Actions')
            if lower.startswith('.env') and lower not in {'.env.example','.env.sample','.env.template'}: finding(COMPILED[-1],rel,1)
            try:
                if not p.is_file(): counts['unsupported_files']+=1; continue
                if p.stat().st_size>max_bytes: counts['oversize_files']+=1; continue
                with p.open('rb') as fh: raw=fh.read(max_bytes+1)
                if len(raw)>max_bytes: counts['oversize_files']+=1; continue
                if b'\0' in raw: counts['binary_files']+=1; continue
                txt=raw.decode('utf-8'); counts['files_scanned']+=1
            except (OSError,UnicodeError): counts['read_errors']+=1; continue
            for i,line in enumerate(txt.splitlines(),1):
                # Bound expensive input; report skipped coverage rather than hiding it.
                if len(line)>16000: counts['long_lines_skipped']+=1; continue
                for r in COMPILED[:-1]:
                    if mode=='quick' and r[0] not in {'SEC001','SEC002','SEC003','SEC007','SEC009'}: continue
                    if r[1].startswith('CI-') and '/.github/workflows/' not in '/'+rel: continue
                    if r[1].startswith('CONT-') and not (lower.startswith('dockerfile') or p.suffix in {'.yaml','.yml'}): continue
                    if r[1].startswith('DB-') and p.suffix!='.sql': continue
                    if r[4].search(line): finding(r,rel,i)
        if limit_hit: break
    states=[dict(id=c['id'],status='NOT_TESTED',evidence='',reason='Requires control-specific verification.') for c in load_controls()]
    matched={f['control'] for f in findings}
    for s in states:
        if s['id'] in matched: s.update(status='REVIEW',reason='One or more heuristic candidates; manual validation required.')
    return dict(schema_version=2,mode=mode,created=datetime.datetime.now(datetime.timezone.utc).isoformat(),scope={'type':'local-only','network_used':False,'root_name':safe_text(root.name),'limits':{'max_files':max_files,'max_bytes_per_file':max_bytes},'file_limit_reached':limit_hit,'excluded_directory_names':sorted(SKIP)},stack=sorted(stack),manifests=inventory,stats=dict(counts),findings=findings,controls=states,tools=[{'name':'builtin local heuristics','status':'COMPLETED_WITH_LIMITATIONS'},{'name':'external scanners / runtime','status':'NOT_RUN'}])

def md(s):
    # Prevent untrusted file names from becoming Markdown/HTML markup.
    return re.sub(r'([\\`*_{}\[\]()#+.!|<>])',r'\\\1',safe_text(s,1000))
def report(data):
    states=collections.Counter(s['status'] for s in data['controls']); severity=collections.Counter(f['severity'] for f in data['findings']); done=states['PASS']+states['FAIL']; applicable=len(data['controls'])-states['N/A']; cov=100*done/applicable if applicable else 0
    text=['# รายงานตรวจสอบความปลอดภัย / Security audit','',f"- Scope: {md(data['scope']['root_name'])} (local-only)",f"- Mode: {data['mode']}",f"- Technology indicators: {md(', '.join(data['stack']) or 'Unknown')}",f"- Files scanned: {data['stats'].get('files_scanned',0)}",f"- Verification coverage: {done}/{applicable} ({cov:.1f}%)",'- Release decision: NOT ASSESSED — heuristic scan alone cannot approve a release.','- No network calls or project code execution by the built-in runner.','', '## สถานะข้อกำหนด / Control status','', '| Status | Count |','|---|---:|']
    text += [f'| {s} | {states[s]} |' for s in ('PASS','FAIL','REVIEW','NOT_TESTED','N/A')]
    text += ['', '## รายการที่ต้องตรวจยืนยัน / Candidates','', 'Severity is provisional; these are not confirmed vulnerabilities. No matched secrets or source snippets are included.','',f'Counts: {dict(severity)}','']
    for f in data['findings']:
        text += [f"### {f['id']} — {md(f['title'])}",f"- {f['severity']} / {f['status']} / {f['control']}",f"- Location: {md(f['file'])}:{f['line']}",f"- Evidence: {md(f['evidence'])}",f"- Suggested review: {md(f['remediation'])}",'']
    text += ['## Coverage limitations','',f"- Counters: {md(data['stats'])}",f"- File limit reached: {data['scope']['file_limit_reached']}",'- Excludes generated output, dependency directories, VCS history, binary files, symlinks and oversize files; cannot establish deployed behavior.','- External scanner, dependency advisory, database, cloud and runtime results are not included unless separately reviewed.','- An empty findings list is NOT a security pass.','- See controls.json output for every individual requirement.','']
    return '\n'.join(text)

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--project',required=True,type=Path); ap.add_argument('--out',required=True,type=Path,help='New output directory; must not already exist'); ap.add_argument('--mode',choices=['quick','deep','full'],default='full'); ap.add_argument('--max-files',type=int,default=20000); ap.add_argument('--max-bytes',type=int,default=1024*1024); args=ap.parse_args()
    root=args.project.resolve(); out=args.out.resolve()
    if not root.is_dir() or root==Path(root.anchor): ap.error('Choose a specific project directory.')
    if out.exists() or out==root or not out.parent.is_dir(): ap.error('Output must be a new directory with an existing parent.')
    if not 1<=args.max_files<=100000 or not 1024<=args.max_bytes<=4*1024*1024: ap.error('Bounds: 1..100000 files, 1 KiB..4 MiB per file.')
    data=scan(root,args.mode,args.max_files,args.max_bytes,(out,)); out.mkdir(mode=0o700)
    for name,content in [('audit.json',json.dumps(data,ensure_ascii=False,indent=2)),('controls.json',json.dumps(data['controls'],ensure_ascii=False,indent=2)),('SECURITY-REPORT.md',report(data))]:
        with (out/name).open('x',encoding='utf-8') as fh: fh.write(content+'\n')
    print(f"Completed local triage: {len(data['findings'])} candidates; no controls marked PASS. Output: {out}")
    return 0
if __name__=='__main__': sys.exit(main())
