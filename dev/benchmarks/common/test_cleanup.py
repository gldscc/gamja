import importlib.util,pathlib,unittest
s=importlib.util.spec_from_file_location('cleanup',pathlib.Path(__file__).with_name('cleanup.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Checks(unittest.TestCase):
 def test_rejects_unrelated_project_before_docker(self):
  called=[];original=m.docker;m.docker=lambda *a:called.append(a)
  try:
   with self.assertRaises(ValueError):m.plan('test','production')
   self.assertEqual(called,[])
  finally:m.docker=original
 def test_active_project_is_never_removed(self):
  original=m.docker
  def fake(context,*args):
   if args[0]=='ps':return 'abc\n'
   return '[{"Config":{"Labels":{"com.docker.compose.project":"gamja-load-test"}},"State":{"Running":true}}]'
  m.docker=fake
  try:
   with self.assertRaisesRegex(ValueError,'Active'):m.plan('test','gamja-load-test')
  finally:m.docker=original
 def test_finished_empty_project_is_safe_plan(self):
  original=m.docker;m.docker=lambda *_a:''
  try:self.assertEqual(m.plan('test','gamja-load-test'),{'project':'gamja-load-test','containers':[],'volumes':[],'networks':[]})
  finally:m.docker=original
if __name__=='__main__':unittest.main()
