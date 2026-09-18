"""Synthetic smoke experiment. No real model or network performance claims."""
import argparse
import csv
import hashlib
import json
import math
import platform
import random
import subprocess
import time
from dataclasses import asdict, replace
from pathlib import Path

from .codec import decode, encode
from .evidence import Capsule, Gate, quorum, witness
from .recovery import Ledger, digest


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def experiment(seed, clients, scenario, mode, budget):
    if clients < 3 or mode not in ('full', 'fp16', 'coupled') or scenario not in ('healthy', 'threshold', 'stale', 'witness_fault', 'replay', 'dropout'):
        raise ValueError('invalid experiment configuration')
    if type(budget) is not int or budget < 0:
        raise ValueError('invalid budget')
    start = time.perf_counter()
    rng = random.Random(seed)
    threshold = 0.49999
    losses = [50.0+rng.uniform(-0.004, 0.004) for _ in range(clients)] if scenario == 'threshold' else [rng.uniform(20, 70) for _ in range(clients)]
    if scenario == 'threshold':
        shift = sum(losses)/clients-49.998
        losses = [x-shift for x in losses]
    groups = [str(i%2) for i in range(clients)]
    model, config = digest('synthetic-operator-v1'), digest({'threshold':threshold})
    challenge = digest({'seed':seed, 'round':1})
    reference = witness(seed)
    gate = Gate(1, challenge, model, config, reference)
    admitted, packets = [], {}
    report_count = clients-1 if scenario == 'dropout' else clients
    reports = [Capsule(str(i), 1, 1, challenge, model, config, 10.0, 100, 1.0, groups[i], reference, True) for i in range(report_count)]
    if scenario == 'stale':
        reports[0] = replace(reports[0], model=digest('old-model'))
    if scenario == 'witness_fault':
        reports[0] = replace(reports[0], witness=tuple(v+0.1 for v in reference))
    if scenario == 'replay':
        reports.append(reports[0])
    initial = clients*len(wire({'challenge':challenge, 'seed':seed, 'model':model, 'config':config}))
    sent = initial if initial <= budget else 0
    exhausted = initial > budget
    rejected = 0
    for c in reports:
        packet = encode([losses[int(c.node)]], 'f64' if mode == 'full' else 'f16')
        # Actual JSON transport contains hex-encoded binary blocks, including bound.
        size = len(wire({'capsule':asdict(c), 'loss':packet.wire.hex(), 'count':encode([100], 'count').wire.hex()}))
        if exhausted or sent+size > budget:
            exhausted = True
            break
        sent += size
        if gate.admit(c, 10):
            admitted.append(c)
            packets[c.node] = packet
        else:
            rejected += 1
    initial = sent
    ledger = Ledger({k:p.wire.hex() for k,p in packets.items()})
    result = quorum(admitted)
    total_n = sum(c.support for c in admitted)
    oracle = sum(losses[int(c.node)] for c in admitted)/total_n if total_n else None
    reference_decision = 'accept' if oracle is not None and oracle <= threshold else 'reject' if oracle is not None else 'abstain'
    recovery_bytes, actions = 0, 0

    def estimate():
        mean = math.fsum(decode(p)[0] for p in packets.values())/total_n
        # Add a conservative floating-point accumulation allowance to codec error.
        error = math.fsum(p.error for p in packets.values())/total_n + 8*math.ulp(mean)*len(packets)
        return mean, error

    decision, reason, mean = 'abstain', result['reason'], None
    if exhausted:
        reason = 'budget'
    elif result['decision'] == 'accept':
        mean, bound = estimate()
        if mode == 'coupled':
            # Only the loss field contributes to this demonstration's decision.
            for node in sorted(packets, key=lambda k:(-packets[k].error, k)):
                if mean+bound <= threshold or mean-bound > threshold:
                    break
                new = encode([losses[int(node)]], 'f64')
                request = {'node':node, 'round':1, 'field':'loss', 'precision':'f64', 'challenge':challenge}
                response = {'node':node, 'round':1, 'field':'loss', 'payload':new.wire.hex()}
                size = len(wire(request))+len(wire(response))
                if sent+size > budget:
                    exhausted = True
                    break
                sent += size
                recovery_bytes += size
                actions += 1
                ledger.apply(node, new.wire.hex(), 'A1-'+node)
                packets[node] = new
                mean, bound = estimate()
            if exhausted:
                reason = 'budget'
            elif mean+bound <= threshold:
                decision, reason = 'accept', 'bounded_interval'
            elif mean-bound > threshold:
                decision, reason = 'reject', 'bounded_interval'
            else:
                reason = 'unresolved_interval'
        else:
            decision, reason = ('accept' if mean <= threshold else 'reject'), 'point_estimate'
    row = dict(seed=seed, clients=clients, scenario=scenario, mode=mode,
               admitted=len(admitted), rejected_reports=rejected, decision=decision,
               reason=reason, reference_decision=reference_decision,
               decision_flip=int(decision != 'abstain' and decision != reference_decision),
               abstained=int(decision == 'abstain'), metric_error=abs(mean-oracle) if mean is not None else None,
               population_mean=sum(losses)/(clients*100), admitted_reference_mean=oracle,
               initial_bytes=initial, recovery_bytes=recovery_bytes, total_bytes=sent,
               actions=actions, recovered_fraction=actions/max(1,len(admitted)),
               elapsed_ms=(time.perf_counter()-start)*1000)
    return row, ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    if args.out.exists():
        parser.error('output already exists; choose a new run directory')
    rows, ledgers = [], []
    for seed in cfg['seeds']:
        for scenario in cfg['scenarios']:
            for mode in cfg['modes']:
                row, ledger = experiment(seed, cfg['clients'], scenario, mode, cfg['budget_bytes'])
                rows.append(row)
                ledgers.append({'seed':seed, 'scenario':scenario, 'mode':mode, 'entries':ledger.entries, 'verified':ledger.verify()})
    args.out.mkdir(parents=True)
    with (args.out/'metrics.csv').open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)
    try:
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True, stderr=subprocess.DEVNULL).strip()
        dirty = bool(subprocess.check_output(['git', 'status', '--porcelain'], text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        commit, dirty = 'unavailable', True
    sources = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(__file__).parent.glob('*.py')}
    summary = {mode:{'runs':sum(r['mode']==mode for r in rows), 'decision_flips':sum(r['decision_flip'] for r in rows if r['mode']==mode), 'abstentions':sum(r['abstained'] for r in rows if r['mode']==mode), 'actions':sum(r['actions'] for r in rows if r['mode']==mode)} for mode in cfg['modes']}
    for name, value in {'config':cfg, 'summary':summary, 'ledgers':ledgers, 'manifest':{'commit':commit, 'dirty':dirty, 'python':platform.python_version(), 'platform':platform.platform(), 'sources_sha256':sources, 'config_sha256':digest(cfg), 'scope':'synthetic smoke; application bytes; no network or trained model'}}.items():
        (args.out/(name+'.json')).write_text(json.dumps(value, indent=2, allow_nan=False)+'\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
