"""Signed 100-client laboratory recovery, not a real-data or Flower benchmark."""
import argparse
import base64
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from eqee.adapters import state_from_predictions
from eqee.contracts import ClientSupport, DecisionContract
from eqee.evidence import Capsule, witness
from eqee.orchestrator import DurableRound, canonical, decode_submission, encode_submission
from eqee.pipeline import Submission
from eqee.round_store import RoundStore
from eqee.schema import payload_digest, state_to_payload
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule


def registry_from_fixture(fixture):
    registry=KeyRegistry()
    for node,public in fixture['public_keys'].items():
        registry.add(node,Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)),node=node,group=str(int(node)%2))
    return registry


def runner(store,fixture):
    return DurableRound(store,DecisionContract.from_dict(fixture['contract']),
        key_registry=registry_from_fixture(fixture),round_number=1,challenge='recovery-lab',reference_witness=witness(42))


def worker(fixture_path,db_path,stage):
    fixture=json.loads(Path(fixture_path).read_text())
    class CrashStore(RoundStore):
        def checkpoint(self,current):
            if current==stage: os._exit(23)
    with CrashStore(db_path) as store:
        lab=runner(store,fixture)
        lab.ingest(decode_submission(fixture['reports'][0].encode()),now=10)
    raise RuntimeError('requested crash boundary was not reached')


def fixture(clients):
    contract=DecisionContract(tenant_id='recovery-lab',round_id='signed-100',coordinator_epoch=1,
        model_digest=hashlib.sha256(b'synthetic-frozen-predictions').hexdigest(),
        dataset_manifest_digest=hashlib.sha256(b'synthetic-labels-v1').hexdigest(),
        preprocessing_digest=hashlib.sha256(b'identity').hexdigest(),schema_digest=hashlib.sha256(b'state-v1').hexdigest(),
        metric='accuracy',comparator='ge',threshold=.7,population='registered',
        expected_support=tuple(ClientSupport(str(i),str(i%2),16) for i in range(clients)),
        missingness_policy='worst_case',trust_policy='synthetic_honest_source',deadline=100.,
        byte_limit=clients*10000,cpu_limit_seconds=30.,value_range=(0.,1.))
    labels=[i%2 for i in range(16)]
    predictions=[([.9,.1] if (label if i%4 else 1-label)==0 else [.1,.9]) for i,label in enumerate(labels)]
    state=state_from_predictions(labels,predictions,[.2]*16)
    assert state.accuracy==.75
    payload=state_to_payload(state)
    publics={}; reports=[]
    for i in range(clients):
        node=str(i); key=generate_private_key()
        publics[node]=key.public_key().public_bytes_raw().hex()
        capsule=Capsule(node,1,1,'recovery-lab',contract.model_digest,contract.contract_hash,
            10.,16,1.,str(i%2),witness(42),True,payload_digest(payload))
        reports.append(encode_submission(Submission(sign_capsule(capsule,key,node),payload)).decode())
    return {'contract':contract.to_dict(),'public_keys':publics,'reports':reports}


def study(output,clients):
    if type(clients) is not int or not 3<=clients<=1000: raise ValueError('clients must be 3..1000')
    output=Path(output); output.mkdir(parents=True,exist_ok=False)
    data=fixture(clients)
    fixture_path=output/'fixture.json'; fixture_path.write_bytes(canonical(data))
    results=[]
    for stage in ('reserved','versioned','outbox','committed'):
        database=output/(stage+'.db')
        started=time.perf_counter()
        process=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--worker',str(fixture_path),str(database),stage],
            cwd=ROOT,timeout=30,capture_output=True,text=True)
        if process.returncode!=23: raise RuntimeError(process.stderr or process.stdout)
        with RoundStore(database) as store:
            lab=runner(store,data)
            before=store.snapshot(lab.contract.contract_hash)['spent']
            expected=len(data['reports'][0].encode()) if stage=='committed' else 0
            assert before==expected
            for report in data['reports']: lab.ingest(decode_submission(report.encode()),now=10)
            assert store.pending(lab.contract.contract_hash)==[]
            receipt=lab.finish(now=11)
            assert receipt.decision=='accept'
            assert receipt.actual_bytes==sum(len(r.encode()) for r in data['reports'])
        with RoundStore(database) as store:
            restored=runner(store,data).finish(now=999)
            assert restored.to_dict()==receipt.to_dict()
        results.append({'boundary':stage,'child_exit_code':process.returncode,'committed_bytes_before_retry':before,
            'clients':clients,'decision':receipt.decision,'actual_application_bytes':receipt.actual_bytes,
            'restart_receipt_identical':True,'elapsed_seconds':time.perf_counter()-started})
        (output/(stage+'-receipt.json')).write_bytes(canonical(receipt.to_dict()))
    source={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in list((ROOT/'eqee').glob('*.py'))+[Path(__file__).resolve()]}
    summary={'scope':'Synthetic signed logical clients; actual child-process crashes and SQLite restart. No Flower, real dataset, network, or statistical reliability claim.',
        'python':platform.python_version(),'platform':platform.platform(),'source_sha256':source,
        'fixture_sha256':hashlib.sha256(fixture_path.read_bytes()).hexdigest(),'results':results}
    (output/'summary.json').write_bytes(canonical(summary))
    return summary


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':
        worker(*sys.argv[2:])
    else:
        parser=argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--out',required=True)
        parser.add_argument('--clients',type=int,default=100)
        args=parser.parse_args()
        print(json.dumps(study(args.out,args.clients),indent=2))
