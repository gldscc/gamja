#!/usr/bin/env python3
"""Derive both all-attempt and successful-only latencies from grouped raw observations."""
import argparse
import collections
import importlib.util
import json
import pathlib

spec = importlib.util.spec_from_file_location('s3_load', pathlib.Path(__file__).with_name('run.py'))
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)

def summarize(path):
    summaries = []
    current, all_values, successes, statuses = None, [], [], collections.Counter()
    seen = set()
    def finish():
        if current is not None:
            summaries.append({'case_id': current, 'latency_all_attempts': load.quantiles(all_values), 'latency_successful_only': load.quantiles(successes), 'http_status_counts': dict(statuses), 'errors': len(all_values) - len(successes)})
    with path.open() as source:
        while True:
            line=source.readline(16385)
            if not line:
                break
            if len(line) > 16384:
                raise ValueError('oversized latency row')
            row = json.loads(line)
            case = row['case_id']
            if case != current:
                finish()
                if case in seen or len(seen) >= 128:
                    raise ValueError('raw cases must be grouped and bounded')
                seen.add(case)
                current, all_values, successes, statuses = case, [], [], collections.Counter()
            if len(all_values) >= load.MAX_SAMPLES:
                raise ValueError('raw latency sample cap exceeded')
            value = row['latency_ns']
            if not isinstance(value, int) or value < 0:
                raise ValueError('invalid raw latency')
            all_values.append(value)
            statuses[str(row['status'])] += 1
            if row['success'] is True:
                successes.append(value)
    finish()
    return {'quantile_method': 'exact nearest-rank ceil(p*n); all errors retained in authoritative all-attempt population', 'rows': summaries}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw', type=pathlib.Path)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        result = summarize(args.raw)
        with args.output.open('x') as output:
            json.dump(result, output, indent=2)
            output.write('\n')
    except Exception as error:
        print(json.dumps({'ok': False, 'error_type': type(error).__name__}))
        raise SystemExit(1)
