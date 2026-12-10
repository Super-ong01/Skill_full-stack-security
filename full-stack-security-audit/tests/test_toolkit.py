import json,sys,tempfile,unittest,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import audit,coverage,import_results
class Toolkit(unittest.TestCase):
    def test_catalog(self):
        c=audit.load_controls(); self.assertEqual(len(c),312); self.assertEqual(len({x['category'] for x in c}),24); self.assertEqual(len({x['id'] for x in c}),312); self.assertTrue(all(r[1] in {x['id'] for x in c} for r in audit.RULES))
    def test_fixture_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); secret='synthetic_test_credential_123'; (p/'app.py').write_text(f'api_key = "{secret}"\nimport pickle\npickle.loads(data)\n'); (p/'package.json').write_text('{}'); (p/'node_modules').mkdir(); (p/'node_modules'/'ignored.py').write_text('DEBUG=True'); d=audit.scan(p,'full',100,10240)
            self.assertEqual(d['stats']['files_scanned'],2); self.assertEqual(len(d['findings']),2); self.assertIn('Node.js',d['stack']); self.assertNotIn(secret,json.dumps(d)); self.assertNotIn(secret,audit.report(d)); self.assertFalse(any(c['status']=='PASS' for c in d['controls'])); self.assertEqual(coverage.summarize(d['controls'])['coverage_percent'],0)
    def test_safe_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); (p/'app.py').write_text('x = 1\n'); d=audit.scan(p,'quick',100,10240); self.assertEqual(d['findings'],[]); self.assertTrue(all(x['status']=='NOT_TESTED' for x in d['controls']))
    def test_limits(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); (p/'a.py').write_text('a'*3000); (p/'b.py').write_text('DEBUG=True'); d=audit.scan(p,'full',1,1024); self.assertTrue(d['scope']['file_limit_reached']); self.assertEqual(d['stats']['oversize_files'],1)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); root=p/'app'; root.mkdir(); (p/'outside.py').write_text('DEBUG=True');
            try: (root/'external.py').symlink_to(p/'outside.py')
            except OSError: self.skipTest('Symlink unavailable')
            self.assertEqual(audit.scan(root,'full',100,10240)['findings'],[])
    def test_import(self):
        root=Path.cwd(); secret='synthetic_value_should_not_be_copied'; rows=import_results.convert('gitleaks',[{'RuleID':'test-rule','File':'app.py','StartLine':2,'Secret':secret,'Match':secret}],root); self.assertNotIn(secret,json.dumps(rows)); self.assertEqual(rows[0]['status'],'REVIEW'); self.assertEqual(rows[0]['line'],2)
        rows=import_results.convert('semgrep',{'results':[{'check_id':'test','path':'app.py','start':{'line':1},'extra':{'lines':secret}}]},root); self.assertNotIn(secret,json.dumps(rows))
        rows=import_results.convert('osv',{'results':[{'source':{'path':'package-lock.json'},'packages':[{'vulnerabilities':[{'id':'TEST-123'}]}]}]},root); self.assertEqual(rows[0]['advisory'],'TEST-123')
    def test_coverage_validation(self):
        rows=[{'id':c['id'],'status':'NOT_TESTED','reason':'missing'} for c in audit.load_controls()]; rows[0]['status']='PASS'; self.assertRaises(ValueError,coverage.summarize,rows); rows[0]['evidence']='synthetic test result'; self.assertEqual(coverage.summarize(rows)['verified'],1); self.assertRaises(ValueError,coverage.summarize,rows[:-1])
    def test_cli(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td); root=p/'app'; root.mkdir(); (root/'app.py').write_text('DEBUG=True'); out=p/'report'; cmd=[sys.executable,str(audit.HOME/'scripts/audit.py'),'--project',str(root),'--out',str(out)]; r=subprocess.run(cmd,capture_output=True); self.assertEqual(r.returncode,0,r.stderr); self.assertEqual(len(list(out.iterdir())),3); self.assertEqual((root/'app.py').read_text(),'DEBUG=True'); self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
if __name__=='__main__': unittest.main()
