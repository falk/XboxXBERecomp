#!/usr/bin/env python3
"""Read complete interval or legacy cumulative snapshots; report dominant targets."""
import argparse
import json
from pathlib import Path
import re

BEGIN = re.compile(r'begin thread=([0-9A-Fa-f]+) snapshot=(\d+) pairs=(\d+) dropped=(\d+) rows=(\d+)(?: start=(\d+))?')
ROW = re.compile(r'row thread=([0-9A-Fa-f]+) snapshot=(\d+) pc=([0-9A-Fa-f]+) target=([0-9A-Fa-f]+) count=(\d+) site_total=(\d+)')
END = re.compile(r'end thread=([0-9A-Fa-f]+) snapshot=(\d+)')


def snapshots(lines, history=False):
    """Latest complete snapshot per thread; never sum repeated cumulative dumps."""
    pending, complete, archive = {}, {}, {}
    for line in lines:
        if 'icall-profile: ' not in line:
            continue
        text = line.split('icall-profile: ', 1)[1].strip()
        if m := BEGIN.fullmatch(text):
            thread, serial, pairs, dropped, expected, start = m.groups()
            key = (thread.upper(), int(serial))
            if 0 <= int(expected) <= int(pairs) <= 65536:
                pending[key] = dict(thread=key[0], snapshot=key[1], pairs=int(pairs), dropped=int(dropped),
                                    expected=int(expected), rows={}, valid=True)
                if start is not None:
                    pending[key]['interval_start'] = int(start)
                    pending[key]['valid'] = 0 <= int(start) < key[1]
        elif m := ROW.fullmatch(text):
            thread, serial, pc, target, count, total = m.groups()
            state = pending.get((thread.upper(), int(serial)))
            if state is None:
                continue
            pc, target, count, total = int(pc, 16), int(target, 16), int(count), int(total)
            row = dict(pc=pc, target=target, count=count, site_total=total)
            key = (pc, target)
            if (not 0 <= pc <= 0xFFFFFFFF or not 0 <= target <= 0xFFFFFFFF or
                    not 0 < count <= total <= state['snapshot'] - state.get('interval_start', 0) or
                    (key in state['rows'] and state['rows'][key] != row)):
                state['valid'] = False
            else:
                state['rows'][key] = row
        elif m := END.fullmatch(text):
            thread, serial = m.groups()
            state = pending.pop((thread.upper(), int(serial)), None)
            if state is None or not state['valid'] or len(state['rows']) != state['expected']:
                continue
            totals, retained = {}, {}
            for row in state['rows'].values():
                if row['pc'] in totals and totals[row['pc']] != row['site_total']:
                    state['valid'] = False
                totals[row['pc']] = row['site_total']
                retained[row['pc']] = retained.get(row['pc'], 0) + row['count']
            if any(count > totals[pc] for pc, count in retained.items()):
                state['valid'] = False
            if not state['valid'] or sum(row['count'] for row in state['rows'].values()) > state['snapshot'] - state.get('interval_start', 0):
                continue
            previous = complete.get(state['thread'])
            state['rows'] = list(state['rows'].values())
            del state['valid'], state['expected']
            existing = archive.get((state['thread'], state['snapshot']))
            if existing is not None:
                before = {key: value for key, value in existing.items() if key != 'rows'}
                after = {key: value for key, value in state.items() if key != 'rows'}
                if before != after or sorted(existing['rows'], key=lambda r: (r['pc'], r['target'])) != sorted(state['rows'], key=lambda r: (r['pc'], r['target'])):
                    raise ValueError('conflicting duplicate snapshot; separate process logs')
            elif previous is not None and state['snapshot'] < previous['snapshot']:
                raise ValueError('decreasing snapshot ID; separate process logs')
            archive[(state['thread'], state['snapshot'])] = state
            if previous is None or state['snapshot'] >= previous['snapshot']:
                complete[state['thread']] = state
    if history:
        result = {}
        for _, state in sorted(archive.items()):
            result.setdefault(state['thread'], []).append(state)
        return result
    return complete


def window(before, after):
    """Only subtract pairs seen in both top lists; an absent row is not zero."""
    if 'interval_start' in before or 'interval_start' in after:
        raise ValueError('interval snapshots must be combined, not subtracted')
    old = {(r['pc'], r['target']): r for r in before['rows']}
    totals = {r['pc']: r['site_total'] for r in before['rows']}
    rows = []
    for row in after['rows']:
        previous = old.get((row['pc'], row['target']))
        if previous is None:
            continue
        count = row['count'] - previous['count']
        total = row['site_total'] - totals[row['pc']]
        if 0 < count <= total:
            rows.append(dict(pc=row['pc'], target=row['target'], count=count, site_total=total))
    return {**after, 'snapshot': after['snapshot'] - before['snapshot'], 'start': before['snapshot'],
            'end': after['snapshot'], 'dropped': max(before['dropped'], after['dropped']), 'rows': rows}


def intervals(reports):
    """Combine contiguous periods, retaining only pairs reported in every period."""
    if not reports or any('interval_start' not in report for report in reports):
        raise ValueError('expected interval reports')
    for previous, current in zip(reports, reports[1:]):
        if previous['thread'] != current['thread'] or previous['snapshot'] != current['interval_start']:
            raise ValueError('missing/noncontiguous interval report')
    tables = [{(row['pc'], row['target']): row for row in report['rows']} for report in reports]
    common = set.intersection(*(set(table) for table in tables))
    rows = [dict(pc=pc, target=target, count=sum(table[pc, target]['count'] for table in tables),
                 site_total=sum(table[pc, target]['site_total'] for table in tables)) for pc, target in sorted(common)]
    start, end = reports[0]['interval_start'], reports[-1]['snapshot']
    return dict(thread=reports[-1]['thread'], snapshot=end-start, start=start, end=end,
                pairs=sum(report['pairs'] for report in reports), dropped=sum(report['dropped'] for report in reports),
                rows=rows, periods=len(reports), pairs_definition='sum of per-period distinct pair counts')


def candidates(snapshot, min_count=1000, min_share=0.9):
    if snapshot['dropped']:
        return []  # missing pairs make target fractions incomplete
    best = {}
    for row in snapshot['rows']:
        pc = row['pc']
        if pc not in best or (row['count'], -row['target']) > (best[pc]['count'], -best[pc]['target']):
            best[pc] = row
    result = []
    for row in best.values():
        share = row['count'] / row['site_total']
        if row['count'] >= min_count and share >= min_share:
            result.append({**row, 'share': share})
    return sorted(result, key=lambda row: (-row['count'], row['pc']))


def callable_sites(gen):
    """Filter tail jumps and catch continuations before writing CALL hints."""
    sites = set()
    for path in gen.glob('x86_recomp.*.cpp'):
        for pc, operand in re.findall(r'^\s*// ([0-9A-Fa-f]{8}) call (.*)$', path.read_text(), re.M):
            if not operand.startswith('0x'):
                sites.add(int(pc, 16))
    targets = {int(v, 16) for v in re.findall(r'X86_EXTERN_FUNC\(sub_([0-9A-Fa-f]{8})\)', (gen/'x86_recomp_shared.h').read_text())}
    mapping = (gen/'x86_func_mapping.cpp').read_text()
    if m := re.search(r'X86Continuations\[\] = \{(.*?)\};', mapping, re.S):
        targets -= {int(v, 16) for v in re.findall(r'0x([0-9A-Fa-f]+)', m[1])}
    return sites, targets


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('log', type=Path)
    p.add_argument('--thread', help='thread token from the log; default: the thread with most recorded calls')
    p.add_argument('--min-count', type=int, default=1000)
    p.add_argument('--min-share', type=float, default=0.9)
    p.add_argument('--last-snapshots', type=int, default=0, help='combine this many intervals; for legacy cumulative reports, subtract endpoints this many reports apart')
    p.add_argument('--json', type=Path)
    p.add_argument('--generated', type=Path, help='matching generated tree; filter to CALL sites and non-continuation targets')
    p.add_argument('--hints', type=Path, help='write [[icall_target]] TOML entries (requires --generated)')
    a = p.parse_args()
    if a.min_count < 1 or not 0 <= a.min_share <= 1 or a.last_snapshots < 0:
        p.error('min-count must be positive, min-share in 0..1, and last-snapshots nonnegative')
    if a.hints and not a.generated:
        p.error('--hints requires --generated to filter CALL sites and targets')
    try:
        with a.log.open(errors='replace') as f:
            history = snapshots(f, history=True)
    except ValueError as error:
        p.error(str(error))
    data = {thread: reports[-1] for thread, reports in history.items()}
    if not data:
        p.error('no complete icall-profile snapshots')
    if a.thread:
        token = a.thread.upper().removeprefix('0X')
        if token not in data:
            p.error(f'no complete snapshot for thread {token}')
        snapshot = data[token]
    else:
        snapshot = max(data.values(), key=lambda s: (s['snapshot'], s['thread']))
    if 'interval_start' in snapshot:
        reports = history[snapshot['thread']]
        count = a.last_snapshots or 1
        if len(reports) < count:
            p.error('not enough complete snapshots for that window')
        try:
            snapshot = intervals(reports[-count:])
        except ValueError as error:
            p.error(str(error))
    elif a.last_snapshots:
        reports = history[snapshot['thread']]
        if len(reports) <= a.last_snapshots:
            p.error('not enough complete snapshots for that window')
        snapshot = window(reports[-1 - a.last_snapshots], reports[-1])
    rows = candidates(snapshot, a.min_count, a.min_share)
    if a.generated:
        sites, targets = callable_sites(a.generated)
        rows = [row for row in rows if row['pc'] in sites and row['target'] in targets]
    pair_label = 'pair appearances across periods' if 'periods' in snapshot else 'pairs'
    print(f"thread {snapshot['thread']}: {snapshot['snapshot']} calls, {snapshot['pairs']} {pair_label}, {snapshot['dropped']} dropped")
    if 'start' in snapshot:
        presence = 'in every period' if 'periods' in snapshot else 'at both endpoints'
        print(f"window: calls {snapshot['start']}..{snapshot['end']}; only pairs reported {presence}")
    print('callsite  target    target calls / site calls    observed share')
    for row in rows:
        print(f"{row['pc']:08X}  {row['target']:08X}  {row['count']:12d} / {row['site_total']:<12d} {row['share']:8.2%}")
    if a.json:
        a.json.write_text(json.dumps(dict(snapshot=snapshot, candidates=rows), indent=2) + '\n')
    if a.hints:
        text = '# Observed targets only: generated code checks each target and retains normal dispatch on a miss.\n'
        for row in rows:
            text += (f"\n# {row['count']} / {row['site_total']} calls ({row['share']:.2%})\n"
                     f"[[icall_target]]\nat = 0x{row['pc']:08X}\ntarget = 0x{row['target']:08X}\n")
        a.hints.write_text(text)


if __name__ == '__main__':
    main()
