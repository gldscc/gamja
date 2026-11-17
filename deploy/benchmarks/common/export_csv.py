#!/usr/bin/env python3
"""Export explicit, already-validated merged results. No benchmark execution or implicit retries."""
import argparse,csv,json,pathlib

def rows(path,stage,protocol,corpus,successes=None):
    report=json.loads(path.read_text())
    for r in report['rows']:
        server=r['server']
        if protocol=='s3':
            allq=r['latency_all_attempts'];okq=r.get('latency_successful_only') or successes[r['case_id']]['latency_successful_only']
            attempts,ok,error=r['attempted_api_ops'],r['successful_api_ops'],sum(r['errors'].values())
            rate,attempt_rate=r['successful_ops_per_second'],r['api_ops_per_second'];size=r['object_bytes'];op=r['phase'];factor=1e6;key99='p99_ns';key50='p50_ns';small=r['small_sample'];clientcpu=r['client_cpu_one_core_percent']
        else:
            allq,okq=r['latency_all_attempts'],r['latency_successes'];attempts,ok,error=r['attempts'],r['successes'],r['errors'];rate,attempt_rate=r['successful_iops'],r['attempt_iops'];size=r['io_bytes'];op=r['operation'];factor=1;key99='p99_ms';key50='p50_ms';small=r['small_n'];clientcpu=r['client_cpu_percent']
        q=lambda d,k:None if d.get(k) is None else d[k]/factor
        yield {'stage':stage,'protocol':protocol,'profile_source':r.get('profile_source','primary'),'nconnect':len(r.get('mountstats_after',{}).get('transports',[])) if protocol=='nfs' else '', 'corpus_bytes':corpus,'operation':op,'io_bytes':size,'concurrency':r['concurrency'],'attempts':attempts,'successes':ok,'errors':error,'error_percent':100*error/attempts if attempts else None,'success_iops':rate,'attempt_iops':attempt_rate,'p50_success_ms':q(okq,key50),'p99_success_ms':q(okq,key99),'p99_all_ms':q(allq,key99),'small_sample':small,'server_rss_peak_bytes':server['rss_peak_bytes'],'server_cgroup_memory_max_bytes':server['cgroup_memory_peak_current_bytes'],'server_anon_peak_bytes':server['cgroup_anon_peak_bytes'],'server_file_cache_peak_bytes':server['cgroup_file_peak_bytes'],'server_cpu_one_core_percent':server['cpu_one_core_percent'],'guest_block_iops':server['guest_data_disk_iops'],'guest_flush_ops_per_second':server['guest_flush_ops_per_second'],'cgroup_block_iops':server['cgroup_block_iops'],'client_cpu_one_core_percent':clientcpu,'oom_kills':server['cgroup_oom_kill_delta'],'case_id':r['case_id']}

def main():
    p=argparse.ArgumentParser();p.add_argument('--baseline',type=pathlib.Path,required=True);p.add_argument('--optimized',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--allow-partial',action='store_true');a=p.parse_args()
    out=[]
    for stage,root in [('baseline',a.baseline),('optimized',a.optimized)]:
        files=[('s3-128m-merged.json','s3',134217728),('s3-1g-valid-merged.json','s3',1073741824),('nfs-128m-merged.json','nfs',134217728),('nfs-512m-merged.json','nfs',536870912)]
        successfile=root/'s3-128m-success-distributions.json';success=None
        if successfile.exists():success={r['case_id']:r for r in json.loads(successfile.read_text())['rows']}
        for name,protocol,corpus in files:
            path=root/name
            if not path.exists():
                if a.allow_partial:continue
                raise SystemExit('Missing validated result: '+str(path))
            out.extend(rows(path,stage,protocol,corpus,success))
    if not out:raise SystemExit('No rows')
    with a.output.open('x',newline='') as output:
        writer=csv.DictWriter(output,fieldnames=list(out[0]));writer.writeheader();writer.writerows(out)
    print(json.dumps({'rows':len(out),'output':str(a.output)}))
if __name__=='__main__':main()
