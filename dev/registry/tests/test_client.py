import argparse,importlib.util,json,os,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).parent))
spec=importlib.util.spec_from_file_location('registry_client',pathlib.Path(__file__).with_name('client.py'));client=importlib.util.module_from_spec(spec);spec.loader.exec_module(client)
class DockerClient(unittest.TestCase):
 def test_private_config_uses_explicit_socket_and_never_inherits_context(self):
  with tempfile.TemporaryDirectory()as temporary:
   root=pathlib.Path(temporary);args=argparse.Namespace(docker_host='unix:///tmp/explicit.sock',docker_context=None,username='writer',repository='test/a',docker_repository='test/b');calls=[]
   def execute(command,**options):
    calls.append((command,options));data=json.dumps(['sha256:fixture']).encode()if'inspect'in command else b'completed';return subprocess.CompletedProcess(command,0,data,b'')
   with patch.dict(os.environ,{'DOCKER_CONTEXT':'do-not-use','DOCKER_HOST':'tcp://do-not-use:2375'}),patch.object(subprocess,'run',side_effect=execute):client.docker_check(args,root,{'local_tag':'gamja-registry-fixture:test','diff_id':'sha256:fixture'},'localhost:9445',root,'dummy-jwt-fixture')
   self.assertEqual(len(calls),6)
   for command,options in calls:self.assertIn('--host',command);self.assertEqual(command[command.index('--host')+1],args.docker_host);self.assertNotIn('DOCKER_CONTEXT',options['env']);self.assertNotIn('DOCKER_HOST',options['env']);self.assertNotIn('dummy-jwt-fixture',command)
   login=calls[0][0];pull=calls[1][0];push=calls[-1][0]
   self.assertEqual(login[login.index('login')+1],'localhost:9445')
   self.assertEqual(pull[pull.index('pull')+1],'localhost:9445/test/a:smoke')
   self.assertEqual(push[push.index('push')+1],'localhost:9445/test/b:smoke')
   self.assertEqual(calls[0][1]['input'],b'dummy-jwt-fixture\n');self.assertIn('--password-stdin',calls[0][0]);self.assertEqual((root/'docker-config').stat().st_mode&0o777,0o700)
if __name__=='__main__':unittest.main()
