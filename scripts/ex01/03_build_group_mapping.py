"""EX01 group builder. Real execution requires a reviewed audit digest."""
import argparse
import hashlib
import itertools
import json
import math
import os
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

IDS = {f'P{i:03d}' for i in range(1, 131)}
GUARD = '30edacf757566414eded66a329fe9782a2f759aaed7d48b7b34fa34b7f421035'
AUDITOR = 'cd6ae8f8e46edede6da096ce3965bfe095deb68797555a24699a94cf7e160f0f'
VERIFIER = 'e37a4dfa29cb9f7a240c5e16f1d00301792f73c64f923b86c91b932cf16ba1b0'
HIST = '81ee15cf59a95d79d49f0b4e5cf564480185a6e75edb1f3982459ae0cc668565'

def require(ok, message):
    if not ok:
        raise ValueError(message)

def safe(path, directory=False):
    for p in (path, *path.parents):
        s = p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not getattr(s, 'st_file_attributes', 0) & 1024, f'Unsafe path: {p}')
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1, f'Unsafe type: {path}')
    return path

def sha(path):
    return hashlib.sha256(safe(path).read_bytes()).hexdigest()

def read(path, expected):
    data = safe(path).read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, f'Checksum mismatch: {path}')
    return json.loads(data)

def build(r, ids):
    require(set(r['cases']) == ids, 'Case inventory mismatch')
    require(r['near_screen_threshold_hu'] == 50 and not r['near_candidates'], 'Unresolved near duplicates or threshold mismatch')
    parent = {x:x for x in ids}
    def root(x):
        while parent[x] != x:
            x = parent[x]
        return x
    def pair(row):
        a,b = row['a'],row['b']
        require(a in ids and b in ids and a != b, 'Invalid pair')
        return tuple(sorted((a,b)))
    edges, screened = set(), set()
    for row in r['confirmed_pairs']:
        a,b = pair(row)
        require((a,b) not in edges, 'Repeated confirmed pair')
        require(bool(row.get('ct_matching_flip_axes')), 'Mask-only pair requires review')
        require(r['cases'][a]['ct_flip'] == r['cases'][b]['ct_flip'], 'CT signature mismatch')
        edges.add((a,b))
        u,v = root(a),root(b)
        parent[max(u,v)] = min(u,v)
    for row in r['all_non_ct_duplicate_pair_scores']:
        a,b = pair(row)
        require((a,b) not in screened, 'Repeated screened pair')
        score = row['mae_hu']
        require(math.isfinite(score) and score > 50 and row['mask_flip_match'] is False, 'Unresolved screening result')
        require(r['cases'][a]['ct_flip'] != r['cases'][b]['ct_flip'], 'Screened CT signature collision')
        screened.add((a,b))
    expected = set(itertools.combinations(sorted(ids),2))
    require(not edges & screened and edges | screened == expected and r['total_pairs'] == len(expected), 'Invalid pair coverage')
    components = {}
    for x in sorted(ids):
        components.setdefault(root(x), []).append(x)
    groups = {f'G{i:03d}': members for i,members in enumerate(sorted(components.values()),1)}
    mapping = {x:g for g,members in groups.items() for x in members}
    require(set(mapping)==ids and sum(map(len,groups.values()))==len(ids), 'Invalid partition')
    require(all(mapping[a]==mapping[b] for a,b in edges), 'Separated duplicate')
    require(all(mapping[a]!=mapping[b] for a,b in screened), 'Inconsistent equivalence relation')
    return dict(groups=groups, case_to_group=mapping, group_size_counts={str(k):v for k,v in Counter(map(len,groups.values())).items()}, confirmed_ct_pairs=[list(p) for p in sorted(edges)])

def self_test():
    ids = set('ABCD')
    r = dict(cases={x:{'ct_flip': 'same' if x!='D' else 'different'} for x in ids}, near_candidates=[], near_screen_threshold_hu=50,total_pairs=6,confirmed_pairs=[dict(a=a,b=b,ct_matching_flip_axes=[[]]) for a,b in itertools.combinations('ABC',2)],all_non_ct_duplicate_pair_scores=[dict(a=x,b='D',mae_hu=100,mask_flip_match=False) for x in 'ABC'])
    result = build(r,ids)
    require(result['groups']=={'G001':['A','B','C'],'G002':['D']}, 'Grouping failed')
    print('PASS: Complete duplicate component and singleton')
    import copy
    for name, mutate in [
        ('missing pair',lambda x:x['confirmed_pairs'].pop()),
        ('repeated pair',lambda x:x['confirmed_pairs'].append(x['confirmed_pairs'][0])),
        ('mask-only pair',lambda x:x['confirmed_pairs'][0].update(ct_matching_flip_axes=[])),
        ('near candidate',lambda x:x['near_candidates'].append({})),
        ('low MAE',lambda x:x['all_non_ct_duplicate_pair_scores'][0].update(mae_hu=50)),
        ('signature mismatch',lambda x:x['cases']['A'].update(ct_flip='other')),
        ('missing case',lambda x:x['cases'].pop('D')),
    ]:
        bad=copy.deepcopy(r); mutate(bad)
        try: build(bad,ids)
        except ValueError: print('PASS: Rejected',name)
        else: raise RuntimeError('Accepted '+name)
    print('SELF TEST PASS (group logic only)')

def main(args):
    root = Path('C:/NasalSeg-nnUNet-EX01' if os.name=='nt' else '/workspace/NasalSeg-nnUNet-EX01').resolve()
    require(Path.cwd().resolve()==root and Path(__file__).resolve()==root/'scripts/ex01/03_build_group_mapping.py', 'Wrong workspace')
    guard=root/'scripts/ex01/00_verify_workspace.py'
    require(sha(guard)==GUARD,'Guard checksum mismatch')
    subprocess.run([sys.executable,str(guard),'--phase','runtime'],check=True)
    require(args.audit_report is not None and args.audit_sha256 is not None,'Reviewed audit path and SHA256 required')
    report=args.audit_report.absolute()
    require(report.parent==root/'reports/EX01/raw_duplicate_audit','Wrong audit report path')
    r=read(report,args.audit_sha256)
    require(r['status']=='AUDIT_COMPLETE_REVIEW_REQUIRED','Wrong audit status')
    require(sha(root/'scripts/ex01/02_audit_raw_duplicates.py')==r['script_sha256']==AUDITOR,'Audit script mismatch')
    source=Path(r['source_report'])
    require(source.parent==root/'reports/EX01/dataset_integrity','Wrong source report path')
    s=read(source,r['source_report_sha256'])
    require(s['status']=='PASS_SOURCE_INTEGRITY_ONLY' and s['verifier_sha256']==VERIFIER==sha(root/'scripts/ex01/01_verify_dataset_integrity.py'),'Source verifier mismatch')
    result=build(r,IDS)
    historical=root/'experiments/EX01/duplicate_groups.json'
    old=read(historical,HIST)
    require(all(result[k]==old[k] for k in result),'Historical mapping mismatch; review required')
    require(sha(report)==args.audit_sha256 and sha(source)==r['source_report_sha256'],'Input changed')
    out=safe(root/'experiments/EX01',True)/'duplicate_groups_reproduced.json'
    payload=dict(schema_version=1,audit_report_sha256=args.audit_sha256,builder_sha256=sha(Path(__file__).resolve()),historical_mapping_sha256=HIST,historical_comparison='MATCH',**result)
    with out.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(payload,f,indent=2,allow_nan=False); f.write('\n')
    print('Cases:',len(result['case_to_group']),'Groups:',len(result['groups']))
    print('Output:',out,'SHA256:',sha(out))
    print('GROUP MAPPING PASS; SPLIT AND TRAINING NOT AUTHORIZED')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--audit-report',type=Path)
    p.add_argument('--audit-sha256')
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    try:
        if a.self_test: self_test()
        else: main(a)
    except Exception as e:
        print('FAIL:',e); sys.exit(1)
