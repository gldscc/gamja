#!/usr/bin/env python3
"""Remove only explicitly selected, stopped Gamja test resources after preserving results."""
import argparse,json,re,subprocess

TEST_PROJECT=re.compile(r'gamja-(?:load|runtime|nfs-runtime)-[a-z0-9][a-z0-9-]*\Z')

def docker(context,*arguments):
    result=subprocess.run(['docker','--context',context,*arguments],text=True,capture_output=True)
    if result.returncode:raise RuntimeError(result.stderr.strip() or 'Docker cleanup failed')
    return result.stdout

def plan(context,project):
    if not TEST_PROJECT.fullmatch(project):raise ValueError('Only an explicitly named Gamja test project may be cleaned')
    ids=docker(context,'ps','-aq','--filter','label=com.docker.compose.project='+project).split()
    containers=[]
    if ids:containers=json.loads(docker(context,'inspect',*ids))
    for container in containers:
        if container.get('Config',{}).get('Labels',{}).get('com.docker.compose.project')!=project:raise ValueError('Container label mismatch')
        if container['State']['Running'] or container['State'].get('Paused',False):raise ValueError('Active test project; drain and stop it before cleanup')
    volumes=docker(context,'volume','ls','-q','--filter','label=com.docker.compose.project='+project).split()
    for name in volumes:
        detail=json.loads(docker(context,'volume','inspect',name))[0]
        if detail.get('Labels',{}).get('com.docker.compose.project')!=project:raise ValueError('Volume label mismatch')
        references=docker(context,'ps','-aq','--filter','volume='+name).split()
        if any(reference not in ids for reference in references):raise ValueError('Volume is referenced outside the selected stopped test project')
    networks=docker(context,'network','ls','-q','--filter','label=com.docker.compose.project='+project).split()
    for name in networks:
        detail=json.loads(docker(context,'network','inspect',name))[0]
        if detail.get('Labels',{}).get('com.docker.compose.project')!=project:raise ValueError('Network label mismatch')
        if detail.get('Containers'):raise ValueError('Network still has attached endpoints; use project-specific Compose down first')
    return {'project':project,'containers':ids,'volumes':volumes,'networks':networks}

def main():
    p=argparse.ArgumentParser();p.add_argument('--context',required=True);p.add_argument('--project',action='append',required=True);p.add_argument('--apply',action='store_true');a=p.parse_args()
    plans=[plan(a.context,project) for project in a.project]
    if a.apply:
        for item in plans:
            if item['containers']:docker(a.context,'rm',*item['containers'])
            if item['volumes']:docker(a.context,'volume','rm',*item['volumes'])
            if item['networks']:docker(a.context,'network','rm',*item['networks'])
    print(json.dumps({'applied':a.apply,'context':a.context,'projects':plans},indent=2))
if __name__=='__main__':main()
