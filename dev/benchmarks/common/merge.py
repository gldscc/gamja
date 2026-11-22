#!/usr/bin/env python3
"""Join explicit protocol case windows with Linux process/cgroup samples; never infer SSD IOPS."""
import argparse,bisect,json,pathlib,statistics

def join(rows,samples,device):
    samples=sorted((s for s in samples if 'process' in s),key=lambda s:s['wall_ns']);times=[s['wall_ns'] for s in samples]
    merged=[]
    for row in rows:
        row=dict(row)
        if 'started_unix_ns' not in row:
            row['started_unix_ns']=row['begin_time_ns'];row['ended_unix_ns']=row['end_time_ns']
        start,end=row['started_unix_ns'],row['ended_unix_ns']
        lo=max(0,bisect.bisect_right(times,start)-1);hi=min(len(samples)-1,bisect.bisect_left(times,end))
        window=samples[lo:hi+1]
        if len(window)<2:raise ValueError('insufficient observer samples for case')
        before, after = window[0], window[-1]
        elapsed = (after['wall_ns'] - before['wall_ns']) / 1e9
        if elapsed <= 0:
            raise ValueError('observer window has no elapsed time')
        missing_start = max(0, before['wall_ns'] - start)
        missing_end = max(0, end - after['wall_ns'])
        def delta(a,b):return {k:b[k]-a.get(k,0) for k in b if isinstance(b[k],int)}
        observed_device = after['block_io'].get(device)
        io = delta(before['block_io'].get(device, {}), observed_device) if observed_device is not None else None
        guest = (delta(before['guest_data_disk'], after['guest_data_disk'])
                 if 'guest_data_disk' in before and 'guest_data_disk' in after else {})
        cpu=delta(before.get('cpu_stat',{}),after.get('cpu_stat',{}))
        result=dict(row);result['server']={'observer_samples':len(window),'window_seconds':elapsed,'rss_peak_bytes':max(s['process']['VmRSS'] for s in window),'rss_mean_bytes':statistics.mean(s['process']['VmRSS'] for s in window),'rss_end_bytes':after['process']['VmRSS'],'cgroup_memory_peak_current_bytes':max(s.get('memory_current',0) for s in window),'cgroup_anon_peak_bytes':max(s.get('memory_stat',{}).get('anon',0) for s in window),'cgroup_file_peak_bytes':max(s.get('memory_stat',{}).get('file',0) for s in window),'cpu_one_core_percent':cpu.get('usage_usec',0)/elapsed/10000,'cgroup_io_device':device,'cgroup_io_delta':io,'cgroup_block_iops':(io.get('rios',0)+io.get('wios',0))/elapsed if io is not None else None,'guest_data_disk_delta':guest,'cgroup_oom_kill_delta':after.get('memory_events',{}).get('oom_kill',0)-before.get('memory_events',{}).get('oom_kill',0),'process_io_delta':delta(before.get('process_io',{}),after.get('process_io',{}))}
        result['server'].update(
            guest_data_disk_iops=(guest['read_ops'] + guest['write_ops']) / elapsed if guest else None,
            guest_flush_ops_per_second=guest['flush_ops'] / elapsed if 'flush_ops' in guest else None,
            cgroup_device_observed=observed_device is not None,
            observer_covers_case=missing_start == 0 and missing_end == 0,
            unobserved_start_ns=missing_start,
            unobserved_end_ns=missing_end,
        )
        merged.append(result)
    return merged

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--results', type=pathlib.Path, required=True)
    parser.add_argument('--samples', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--device', required=True, metavar='MAJOR:MINOR')
    a = parser.parse_args()
    report = json.loads(a.results.read_text())
    if 'rows' not in report and 'cells' not in report:
        parser.error("results must contain measurement rows or cells")
    rows = report['rows'] if 'rows' in report else report['cells']
    samples = [json.loads(line) for line in a.samples.read_text().splitlines()]
    report['rows'] = join(rows, samples, a.device)
    report['observer_guest_data_device'] = next(
        (sample.get('guest_data_device') for sample in samples if sample.get('kind') == 'header'), None)
    report['server_observer_note']='RSS is process bytes; cgroup includes kernel/pagecache. Guest data-disk IOPS come from the device selected by the observer. Window endpoints are sampled approximately 100 ms around client boundaries.'
    with a.output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
if __name__=='__main__':main()
