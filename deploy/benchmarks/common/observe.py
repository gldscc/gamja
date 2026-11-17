#!/usr/bin/env python3
"""Read one explicit Linux process/cgroup, without storage RPC or cache manipulation."""
import argparse,json,os,pathlib,time,sys

TCP_FIELDS={'Tcp':('RetransSegs',),'TcpExt':('TCPLossProbes','TCPLossProbeRecovery','TCPTimeouts','TCPFastRetrans','TCPSynRetrans','RcvPruned','OfoPruned','PruneCalled','TCPRcvQDrop','TCPBacklogDrop','TCPMemoryPressures','TCPMemoryPressuresChrono')}

def env_default(flag,name,default,cast):
    if any(value==flag or value.startswith(flag+'=') for value in sys.argv[1:]):return default
    try:return cast(os.environ.get(name,default))
    except (ValueError,TypeError):raise SystemExit('Invalid numeric observer environment: '+name) from None

def numbers(path):
    result={}
    for line in path.read_text().splitlines():
        fields=line.split()
        if len(fields)==2:
            try:result[fields[0].rstrip(':')]=int(fields[1])
            except ValueError:pass
    return result

def pressure_totals(path):
    result={}
    for line in path.read_text().splitlines():
        fields=line.split()
        if not fields or fields[0] not in ('some','full'):continue
        for field in fields[1:]:
            if field.startswith('total='):
                try:value=int(field.split('=',1)[1])
                except ValueError:continue
                if value>=0:result[fields[0]]=value
    return result

def tcp_counters(path):
    lines=path.read_text().splitlines();result={}
    for header,values in zip(lines[::2],lines[1::2]):
        names=header.split();counts=values.split()
        if not names or not counts or names[0]!=counts[0] or len(names)!=len(counts):continue
        group=names[0].rstrip(':')
        if group not in TCP_FIELDS:continue
        selected={}
        for name,value in zip(names[1:],counts[1:]):
            if name not in TCP_FIELDS[group]:continue
            try:count=int(value)
            except ValueError:continue
            if count>=0:selected[name]=count
        if selected:result[group]=selected
    return result

def namespace_counters(proc):
    result={}
    try:result['identity']=os.readlink(proc/'ns/net')
    except OSError:pass
    for name in ('snmp','netstat'):
        try:result.update(tcp_counters(proc/'net'/name))
        except OSError:pass
    return result

def sample(pid,cgroup):
    proc=pathlib.Path('/proc')/str(pid)
    status={}
    for line in (proc/'status').read_text().splitlines():
        fields=line.split()
        if fields and fields[0].rstrip(':') in ('VmRSS','VmHWM','RssAnon','RssFile','RssShmem','Threads'):
            status[fields[0].rstrip(':')]=int(fields[1])*(1024 if len(fields)>2 and fields[2]=='kB' else 1)
    result={'wall_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),'pid':pid,'process':status}
    for name,field in [('memory.current','memory_current'),('memory.peak','memory_peak')]:
        try:result[field]=int((cgroup/name).read_text())
        except (FileNotFoundError,ValueError):pass
    for name,field in [('memory.stat','memory_stat'),('memory.events','memory_events'),('cpu.stat','cpu_stat')]:
        try:result[field]=numbers(cgroup/name)
        except FileNotFoundError:pass
    io={}
    for line in (cgroup/'io.stat').read_text().splitlines():
        fields=line.split();io[fields[0]]={k:int(v) for k,v in (field.split('=',1) for field in fields[1:])}
    result['block_io']=io
    result['process_io']=numbers(proc/'io')
    pressure={}
    for scope,base,suffix in [('cgroup',cgroup,'.pressure'),('guest',pathlib.Path('/proc/pressure'),'')]:
        totals={}
        for kind in ('memory','io','cpu'):
            try:values=pressure_totals(base/(kind+suffix))
            except OSError:continue
            if values:totals[kind]=values
        if totals:pressure[scope]=totals
    result['pressure_totals_us']=pressure
    result['tcp_namespace_counters']={'vm':namespace_counters(pathlib.Path('/proc/self')),'server':namespace_counters(proc)}
    disk=pathlib.Path('/sys/block/vdb/stat')
    if disk.exists():
        fields=[int(value) for value in disk.read_text().split()]
        result['guest_data_disk']={'read_ops':fields[0],'read_bytes':fields[2]*512,'write_ops':fields[4],'write_bytes':fields[6]*512,'io_ms':fields[9],'weighted_io_ms':fields[10]}
        if len(fields)>=17:result['guest_data_disk'].update(flush_ops=fields[15],flush_ms=fields[16])
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--pid',type=int,required=True);p.add_argument('--interval',type=float,default=env_default('--interval','GAMJA_BENCH_OBSERVER_INTERVAL_SECONDS',.1,float));p.add_argument('--duration',type=float,default=env_default('--duration','GAMJA_BENCH_OBSERVER_DURATION_SECONDS',60,float));p.add_argument('--stop-file',type=pathlib.Path)
    a=p.parse_args()
    if not pathlib.Path('/proc/self/status').exists() or a.pid<=1 or not .05<=a.interval<=5 or not 0<a.duration<=14400:raise SystemExit('requires Linux, explicit host PID>1 and bounded sampling')
    proc=pathlib.Path('/proc')/str(a.pid)
    command=(proc/'cmdline').read_bytes().split(b'\0')[0]
    if pathlib.PurePosixPath(os.fsdecode(command)).name!='gamja':raise SystemExit('PID must identify gamja')
    membership=(proc/'cgroup').read_text().strip().splitlines()
    relative=next((line[3:] for line in membership if line.startswith('0::')),None)
    if relative is None or '..' in pathlib.PurePosixPath(relative).parts:raise SystemExit('requires cgroup v2 membership')
    cgroup=pathlib.Path('/sys/fs/cgroup')/relative.lstrip('/')
    print(json.dumps({'kind':'header','pid':a.pid,'interval_seconds':a.interval,'cgroup':relative,'measurement':'process RSS bytes; container cgroup v2 memory/CPU/guest block IO; not host NVMe IO','pressure_units':'cumulative total microseconds; missing fields are unavailable, not zero','tcp_counter_scope':'cumulative VM observer/server network-namespace counters with netns identity; not NFS-socket-exclusive; namespace changes/reset require separate deltas'}),flush=True)
    deadline=time.monotonic()+a.duration
    while time.monotonic()<deadline:
        if a.stop_file and a.stop_file.exists():break
        try:print(json.dumps(sample(a.pid,cgroup),separators=(',',':')),flush=True)
        except (FileNotFoundError,ProcessLookupError):break
        time.sleep(a.interval)
if __name__=='__main__':main()
