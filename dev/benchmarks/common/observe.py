#!/usr/bin/env python3
"""Read one explicit Linux process/cgroup, without storage RPC or cache manipulation."""
import argparse,json,os,pathlib,stat,time,sys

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

def disk_for_data_path(path, sys_devices=pathlib.Path('/sys/dev/block')):
    info = path.stat()
    dev = info.st_rdev if stat.S_ISBLK(info.st_mode) else info.st_dev
    disk = (sys_devices / f'{os.major(dev)}:{os.minor(dev)}').resolve(strict=True)
    # Linux only reports flush requests for the whole disk.
    if (disk / 'partition').is_file():
        disk = disk.parent
    return disk

def disk_counters(disk):
    values = [int(value) for value in (disk / 'stat').read_text().split()]
    counters = dict(read_ops=values[0], read_bytes=values[2] * 512,
                    write_ops=values[4], write_bytes=values[6] * 512,
                    io_ms=values[9], weighted_io_ms=values[10])
    if len(values) >= 17:
        counters.update(flush_ops=values[15], flush_ms=values[16])
    return counters

def disk_identity(disk):
    return None if disk is None else dict(name=disk.name, major_minor=(disk/'dev').read_text().strip())

def sample(pid,cgroup,data_disk=None):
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
    if data_disk is not None:
        result['guest_data_disk'] = disk_counters(data_disk)
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--pid',type=int,required=True);p.add_argument('--interval',type=float,default=env_default('--interval','GAMJA_BENCH_OBSERVER_INTERVAL_SECONDS',.1,float));p.add_argument('--duration',type=float,default=env_default('--duration','GAMJA_BENCH_OBSERVER_DURATION_SECONDS',60,float));p.add_argument('--stop-file',type=pathlib.Path)
    p.add_argument('--data-path', type=pathlib.Path, help='guest Pool block device or path on its filesystem')
    a=p.parse_args()
    if not pathlib.Path('/proc/self/status').exists() or a.pid<=1 or not .05<=a.interval<=5 or not 0<a.duration<=14400:raise SystemExit('requires Linux, explicit host PID>1 and bounded sampling')
    proc=pathlib.Path('/proc')/str(a.pid)
    command=(proc/'cmdline').read_bytes().split(b'\0')[0]
    if pathlib.PurePosixPath(os.fsdecode(command)).name!='gamja':raise SystemExit('PID must identify gamja')
    membership=(proc/'cgroup').read_text().strip().splitlines()
    relative=next((line[3:] for line in membership if line.startswith('0::')),None)
    if relative is None or '..' in pathlib.PurePosixPath(relative).parts:raise SystemExit('requires cgroup v2 membership')
    cgroup=pathlib.Path('/sys/fs/cgroup')/relative.lstrip('/')
    data_disk = disk_for_data_path(a.data_path) if a.data_path is not None else None
    device = disk_identity(data_disk)
    print(json.dumps({'kind':'header','pid':a.pid,'interval_seconds':a.interval,'cgroup':relative,'guest_data_device':device,'measurement':'process RSS bytes; container cgroup v2 memory/CPU/guest block IO; not host NVMe IO','pressure_units':'cumulative total microseconds; missing fields are unavailable, not zero','tcp_counter_scope':'cumulative VM observer/server network-namespace counters with netns identity; not NFS-socket-exclusive; namespace changes/reset require separate deltas'}),flush=True)
    deadline=time.monotonic()+a.duration
    while time.monotonic()<deadline:
        if a.stop_file and a.stop_file.exists():break
        try:print(json.dumps(sample(a.pid,cgroup,data_disk),separators=(',',':')),flush=True)
        except (FileNotFoundError,ProcessLookupError):break
        time.sleep(a.interval)
if __name__=='__main__':main()
