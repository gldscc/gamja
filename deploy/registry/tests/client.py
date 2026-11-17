#!/usr/bin/env python3
"""Explicit HTTPS registry checks; optional Docker CLI pull/load/push. Never manages services/VMs."""
import argparse,base64,hashlib,http.client,json,os,pathlib,re,ssl,subprocess,time,urllib.parse
import make_fixture
MAX_RESPONSE=8*1024*1024
class Failure(Exception):pass
def require(value,message):
 if not value:raise Failure(message)
class Client:
 def __init__(self,endpoint,ca,username,password):
  self.origin=urllib.parse.urlsplit(endpoint)
  require(self.origin.scheme=='https'and self.origin.hostname and self.origin.path in ('','/')and not self.origin.username and not self.origin.query and not self.origin.fragment,'explicit clean HTTPS endpoint required')
  self.context=ssl.create_default_context(cafile=str(ca));self.authorization='Basic '+base64.b64encode((username+':'+password).encode()).decode();self.calls=[]
 def call(self,method,target,body=b'',headers=None):
  parsed=urllib.parse.urlsplit(urllib.parse.urljoin(urllib.parse.urlunsplit(self.origin),target))
  require(parsed.scheme==self.origin.scheme and parsed.netloc==self.origin.netloc,'test client refuses off-origin upload locations')
  connection=http.client.HTTPSConnection(self.origin.hostname,self.origin.port or 443,context=self.context,timeout=30)
  fields={'Authorization':self.authorization,'Accept-Encoding':'identity','Content-Length':str(len(body))};fields.update(headers or{})
  connection.request(method,urllib.parse.urlunsplit(('','',parsed.path,parsed.query,'')),body,fields);response=connection.getresponse();data=response.read(MAX_RESPONSE+1);require(len(data)<=MAX_RESPONSE,'response exceeds test bound');status=response.status;result={k.lower():v for k,v in response.getheaders()};connection.close();self.calls.append({'method':method,'path':parsed.path,'status':status});return status,result,data
 def status(self,method,target,expected,body=b'',headers=None):
  status,fields,data=self.call(method,target,body,headers)
  if status!=expected:
   code='unknown'
   try:
    raw=json.loads(data)['errors'][0]['code'];code=raw if isinstance(raw,str)and re.fullmatch('[A-Z_]{1,64}',raw)else'unknown'
   except (ValueError,KeyError,IndexError,TypeError):pass
   raise Failure(f'{method} failed: status={status}, code={code}')
  return fields,data
 def blob(self,repository,data):
  fields,_=self.status('POST',f'/v2/{repository}/blobs/uploads/',202)
  location=fields['location'];split=max(1,len(data)//2)
  if split<len(data):
   fields,_=self.status('PATCH',location,202,data[:split],{'Content-Type':'application/octet-stream','Content-Range':f'0-{split-1}'})
   require(fields.get('range')==f'0-{split-1}','PATCH Range is not inclusive');location=fields['location'];remaining=data[split:];start=split
  else:remaining=data;start=0
  query='&'if'?'in location else'?';digest=make_fixture.digest(data)
  fields,_=self.status('PUT',location+query+urllib.parse.urlencode({'digest':digest}),201,remaining,{'Content-Type':'application/octet-stream','Content-Range':f'{start}-{len(data)-1}'})
  fetched,payload=self.status('GET',fields['location'],200)
  require(payload==data,'blob bytes changed');require(fetched.get('docker-content-digest')==digest,'blob digest header differs')
  return digest
 def manifest(self,repository,reference,data):
  fields,_=self.status('PUT',f'/v2/{repository}/manifests/{reference}',201,data,{'Content-Type':make_fixture.IMAGE})
  require(fields.get('docker-content-digest')==make_fixture.digest(data),'manifest digest header differs');return fields

def docker_check(args,fixture,expected,registry_host,output,password):
 config=output/'docker-config';config.mkdir(mode=0o700)
 environment=dict(os.environ);environment.pop('DOCKER_CONTEXT',None);environment.pop('DOCKER_HOST',None)
 daemon_host=args.docker_host
 if args.docker_context:
  resolved=subprocess.run(['docker','context','inspect','--format','{{.Endpoints.docker.Host}}',args.docker_context],env=environment,capture_output=True,timeout=10)
  require(resolved.returncode==0,'Docker context metadata could not be resolved');daemon_host=resolved.stdout.decode().strip()
 require(daemon_host and daemon_host.startswith('unix:///'),'explicit Unix Docker socket or Unix-socket context required')
 command=['docker','--config',str(config),'--host',daemon_host]
 def run(arguments,input=None):
  result=subprocess.run(command+arguments,input=input,env=environment,capture_output=True,timeout=90)
  require(result.returncode==0,'Docker '+arguments[0]+' failed; verify scoped daemon CA trust and repository grants')
  return result.stdout
 run(['login',registry_host,'--username',args.username,'--password-stdin'],(password+'\n').encode())
 source=registry_host+'/'+args.repository+':smoke';run(['pull',source])
 layers=json.loads(run(['image','inspect','--format','{{json .RootFS.Layers}}',source]))
 require(layers==[expected['diff_id']],'Docker pull rootfs diffID differs')
 run(['load','--input',str(fixture/'docker-archive.tar')]);destination=registry_host+'/'+args.docker_repository+':smoke'
 run(['tag',expected['local_tag'],destination]);run(['push',destination])
 return {'pulled':source,'pushed':destination,'rootfs_diff_ids':layers,'private_docker_config':str(config),'images_left_for_explicit_operator_cleanup':True}

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--endpoint',required=True);parser.add_argument('--ca-file',required=True,type=pathlib.Path);parser.add_argument('--username',required=True);parser.add_argument('--password-file',required=True,type=pathlib.Path,help='short-lived external OIDC JWT, not local admin/STS credentials');parser.add_argument('--repository',required=True);parser.add_argument('--new-output',required=True,type=pathlib.Path);parser.add_argument('--architecture',choices=['arm64','amd64'],default='arm64');parser.add_argument('--docker',action='store_true');connection=parser.add_mutually_exclusive_group();connection.add_argument('--docker-host',help='explicit Unix socket URI; recommended with private Docker config');connection.add_argument('--docker-context',help='resolve only its Unix socket metadata, never copy credentials');parser.add_argument('--docker-repository');args=parser.parse_args()
 require(re.fullmatch('[a-z0-9]+(?:[._/-][a-z0-9]+)*',args.repository)and len(args.repository)<=200,'simple isolated test repository required')
 require(args.username and ':'not in args.username and args.username.isascii(),'colon-free role alias required')
 require(not args.docker or args.docker_repository,'--docker-repository is required for explicit Docker push')
 require(not args.docker or args.docker_host or args.docker_context,'--docker requires --docker-host or --docker-context')
 if args.docker_repository:require(re.fullmatch('[a-z0-9]+(?:[._/-][a-z0-9]+)*',args.docker_repository)and args.docker_repository!=args.repository,'distinct simple Docker test repository required')
 with args.password_file.open()as source:password=source.read(16385).removesuffix('\n').removesuffix('\r')
 require(0<len(password)<=16384 and '\n'not in password and '\r'not in password,'bounded single-line OIDC JWT file required')
 os.umask(0o077);args.new_output.mkdir(mode=0o700,parents=False,exist_ok=False);stamp=str(time.time_ns());fixture=args.new_output/'fixture';expected=make_fixture.create(fixture,args.architecture,'Gamja OCI registry fixture '+stamp+'\n','gamja-registry-fixture:'+stamp)
 client=Client(args.endpoint,args.ca_file,args.username,password);client.status('GET','/v2/',200)
 manifest=(fixture/'blobs/sha256'/expected['manifest_digest'].split(':')[1]).read_bytes();document=json.loads(manifest)
 for descriptor in [document['config'],*document['layers']]:client.blob(args.repository,(fixture/'blobs/sha256'/descriptor['digest'].split(':')[1]).read_bytes())
 client.manifest(args.repository,'smoke',manifest);headers,fetched=client.status('GET',f'/v2/{args.repository}/manifests/smoke',200,headers={'Accept':make_fixture.IMAGE});require(fetched==manifest,'manifest bytes were reserialized')
 client.status('HEAD',f'/v2/{args.repository}/manifests/{expected["manifest_digest"]}',200)
 empty=b'{}';empty_digest=client.blob(args.repository,empty)
 artifact=make_fixture.encode({'schemaVersion':2,'mediaType':make_fixture.IMAGE,'artifactType':'application/vnd.gamja.registry.fixture','config':{'mediaType':'application/vnd.oci.empty.v1+json','digest':empty_digest,'size':2},'layers':[],'subject':{'mediaType':make_fixture.IMAGE,'digest':expected['manifest_digest'],'size':len(manifest)}})
 fields=client.manifest(args.repository,'fixture-artifact',artifact);require(fields.get('oci-subject')==expected['manifest_digest'],'native referrers support lacks OCI-Subject')
 _,referrers=client.status('GET',f'/v2/{args.repository}/referrers/{expected["manifest_digest"]}',200);require(any(row['digest']==make_fixture.digest(artifact)for row in json.loads(referrers)['manifests']),'artifact absent from referrers index')
 report={'ok':True,'endpoint':args.endpoint,'repository':args.repository,'fixture':expected,'protocol_calls':client.calls,'scope':'targeted push/pull/referrers plus optional real Docker client; not official OCI certification'}
 if args.docker:report['docker']=docker_check(args,fixture,expected,client.origin.netloc,args.new_output,password)
 (args.new_output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({key:value for key,value in report.items()if key not in ('protocol_calls','fixture')},indent=2))
if __name__=='__main__':
 try:main()
 except Exception as error:
  print(json.dumps({'ok':False,'error':str(error)if isinstance(error,Failure)else type(error).__name__}));raise SystemExit(1)
