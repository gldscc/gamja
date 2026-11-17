#!/usr/bin/env python3
"""Write a new deterministic tiny OCI layout and Docker-load archive; no daemon/network access."""
import argparse,gzip,hashlib,io,json,pathlib,tarfile
IMAGE='application/vnd.oci.image.manifest.v1+json'
CONFIG='application/vnd.oci.image.config.v1+json'
LAYER='application/vnd.oci.image.layer.v1.tar+gzip'
def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def digest(value):return 'sha256:'+hashlib.sha256(value).hexdigest()
def member(archive,name,data):
 info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644;info.uid=info.gid=0;info.mtime=0;info.uname=info.gname='';archive.addfile(info,io.BytesIO(data))
def create(directory,architecture='arm64',marker='gamja OCI registry marker\n',local_tag='gamja-registry-fixture:smoke'):
 directory=pathlib.Path(directory);directory.mkdir(mode=0o700,parents=False,exist_ok=False)
 data=io.BytesIO()
 with tarfile.open(fileobj=data,mode='w',format=tarfile.USTAR_FORMAT)as archive:member(archive,'marker.txt',marker.encode())
 layer_tar=data.getvalue();layer=gzip.compress(layer_tar,mtime=0)
 config=encode({'created':'1970-01-01T00:00:00Z','architecture':architecture,'os':'linux','config':{'Labels':{'org.opencontainers.image.title':'Gamja registry fixture'}},'rootfs':{'type':'layers','diff_ids':[digest(layer_tar)]},'history':[{'created_by':'gamja-registry-fixture'}]})
 manifest=encode({'schemaVersion':2,'mediaType':IMAGE,'config':{'mediaType':CONFIG,'digest':digest(config),'size':len(config)},'layers':[{'mediaType':LAYER,'digest':digest(layer),'size':len(layer)}]})
 blobs=directory/'blobs/sha256';blobs.mkdir(parents=True)
 for value in [config,layer,manifest]:(blobs/digest(value).split(':')[1]).write_bytes(value)
 (directory/'oci-layout').write_bytes(encode({'imageLayoutVersion':'1.0.0'}))
 (directory/'index.json').write_bytes(encode({'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[{'mediaType':IMAGE,'digest':digest(manifest),'size':len(manifest),'platform':{'architecture':architecture,'os':'linux'},'annotations':{'org.opencontainers.image.ref.name':'smoke'}}]}))
 config_name=digest(config).split(':')[1]+'.json';layer_name=digest(layer_tar).split(':')[1]+'/layer.tar'
 with tarfile.open(directory/'docker-archive.tar',mode='w',format=tarfile.USTAR_FORMAT)as archive:
  member(archive,config_name,config);member(archive,layer_name,layer_tar)
  member(archive,'manifest.json',encode([{'Config':config_name,'RepoTags':[local_tag],'Layers':[layer_name]}]))
 expected={'manifest_digest':digest(manifest),'manifest_bytes':len(manifest),'config_digest':digest(config),'layer_digest':digest(layer),'diff_id':digest(layer_tar),'architecture':architecture,'local_tag':local_tag,'marker':marker,'runnable':False}
 (directory/'expected.json').write_bytes(encode(expected)+b'\n');return expected
if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('new_directory',type=pathlib.Path);parser.add_argument('--architecture',choices=['arm64','amd64'],default='arm64');parser.add_argument('--marker',default='gamja OCI registry marker\n');parser.add_argument('--local-tag',default='gamja-registry-fixture:smoke');args=parser.parse_args();print(json.dumps(create(args.new_directory,args.architecture,args.marker,args.local_tag),indent=2))
