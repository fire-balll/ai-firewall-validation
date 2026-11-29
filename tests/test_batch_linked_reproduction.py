"""Offline reproducibility contract for PR93 retained CSV; no lab calls."""
import csv,io,subprocess,sys,tempfile,unittest,os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class ReproductionTests(unittest.TestCase):
 def test_generator_reproduces_bom_free_committed_csv(self):
  with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
   r=subprocess.run([sys.executable,str(ROOT/'validator/batch_linked_results.py'),'--repo',str(ROOT),'--out',tmp],capture_output=True,text=True)
   self.assertEqual(r.returncode,0,r.stderr)
   actual=(Path(tmp)/'static-dynamic-by-batch.csv').read_bytes()
   expected=(ROOT/'eval/results/static-dynamic-by-batch.csv').read_bytes()
   self.assertFalse(actual.startswith(b'\xef\xbb\xbf'))
   self.assertEqual(actual,expected)
   rows=list(csv.DictReader(io.StringIO(actual.decode('utf8'))))
   self.assertEqual(len(rows),4)
   self.assertEqual(sum(int(r['manifest_runs']) for r in rows),87)
 def test_committed_csv_header_has_no_bom(self):
  with (ROOT/'eval/results/static-dynamic-by-batch.csv').open(encoding='utf8',newline='') as f:
   self.assertIn('batch_id',csv.DictReader(f).fieldnames)
 def test_generator_uses_historical_code_after_current_validator_changes(self):
  with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
   checkout=Path(tmp)/'checkout'
   subprocess.run(['git','clone','--shared','--quiet',str(ROOT),str(checkout)],check=True,capture_output=True)
   # A current validator can change after PR92; historical reanalysis must
   # execute only the code frozen in the documented historical archive.
   (checkout/'validator/validate.py').write_text('raise RuntimeError("current validator must not be imported")\n',encoding='utf8')
   r=subprocess.run([sys.executable,'-O',str(ROOT/'validator/batch_linked_results.py'),'--repo',str(checkout),'--out',str(Path(tmp)/'out')],capture_output=True,text=True)
   self.assertEqual(r.returncode,0,r.stderr)
   self.assertEqual((Path(tmp)/'out/static-dynamic-by-batch.csv').read_bytes(),(ROOT/'eval/results/static-dynamic-by-batch.csv').read_bytes())
 def test_generator_ignores_current_checkout_crlf(self):
  with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
   checkout=Path(tmp)/'checkout'
   subprocess.run(['git','clone','--shared','--quiet',str(ROOT),str(checkout)],check=True,capture_output=True)
   for rel in ['validator/validate.py','validator/offline_experiment.py','eval/summary.py']:
    p=checkout/rel;p.write_bytes(p.read_bytes().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n'))
   r=subprocess.run([sys.executable,str(ROOT/'validator/batch_linked_results.py'),'--repo',str(checkout),'--out',str(Path(tmp)/'out')],capture_output=True,text=True)
   self.assertEqual(r.returncode,0,r.stderr)
   self.assertEqual((Path(tmp)/'out/static-dynamic-by-batch.csv').read_bytes(),(ROOT/'eval/results/static-dynamic-by-batch.csv').read_bytes())
if __name__=='__main__':unittest.main()
