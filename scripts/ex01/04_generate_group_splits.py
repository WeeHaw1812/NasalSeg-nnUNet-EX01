"""EX01 deterministic candidate split generation; never activates a split."""
import argparse, hashlib, json, random, os, stat, subprocess, sys, copy
from collections import Counter
from pathlib import Path
from itertools import combinations
IDS = {f'P{i:03d}' for i in range(1,131)}
SEED = 12345
GUARD = '30edacf757566414eded66a329fe9782a2f759aaed7d48b7b34fa34b7f421035'
BUILDER = 'a1d56fb0be6b1c0daf5898c7fe2233a7ecacdf9ef9c4b945ba085d4f8982c136'
HIST = '81ee15cf59a95d79d49f0b4e5cf564480185a6e75edb1f3982459ae0cc668565'
CANDIDATE = '583f19870f46eff3b5942c29240e1296616c66328adbce8483465789adaeff14'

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

def generate(groups):
    rng = random.Random(SEED)
    items = sorted(groups.items())
    rng.shuffle(items)
    items.sort(key=lambda x: -len(x[1]))
    bins = [[] for _ in range(5)]
    for gid, members in items:
        eligible = [i for i in range(5) if len(bins[i])+len(members)<=26]
        require(eligible, 'Cannot assign group without exceeding capacity')
        m = min(len(bins[i]) for i in eligible)
        i = rng.choice([i for i in eligible if len(bins[i])==m])
        bins[i].extend(members)
    return [{'train':sorted(IDS-set(v)), 'val':sorted(v)} for v in bins]

def validate(splits, mapping):
    require(len(splits)==5, 'Wrong fold count')
    vc,tc=Counter(),Counter()
    for i,s in enumerate(splits):
        t,v=set(s['train']),set(s['val'])
        require(len(s['train'])==len(t)==104 and len(s['val'])==len(v)==26, 'Wrong size or repeated ID')
        require(not t&v and t|v==IDS, 'Case overlap or missing case')
        require(not {mapping[x] for x in t}&{mapping[x] for x in v}, 'Group overlap')
        vc.update(v);tc.update(t)
    require(vc==Counter({x:1 for x in IDS}) and tc==Counter({x:4 for x in IDS}), 'Wrong case frequency')

def validate_mapping(r):
    groups, mapping = r['groups'], r['case_to_group']
    flat = [x for m in groups.values() for x in m]
    require(len(flat)==130 and set(flat)==IDS, 'Invalid group coverage')
    counts = Counter(map(len,groups.values()))
    require(len(groups)==107 and counts=={1:88,2:16,3:2,4:1}, 'Invalid group sizes')
    require(r['group_size_counts']=={str(k):v for k,v in counts.items()}, 'Invalid size metadata')
    require(mapping=={x:g for g,m in groups.items() for x in m}, 'Invalid reverse mapping')
    pairs = [tuple(sorted(p)) for p in r['confirmed_ct_pairs']]
    require(len(pairs)==28 and set(pairs)=={p for m in groups.values() for p in combinations(sorted(m),2)}, 'Invalid duplicate pairs')
    return groups,mapping

def self_test():
    ids=sorted(IDS); groups={}; offset=0
    for i,n in enumerate([4,3,3]+[2]*16+[1]*88):
        groups[f'G{i+1:03d}']=ids[offset:offset+n]; offset+=n
    mapping={x:g for g,m in groups.items() for x in m}
    r=dict(groups=groups,case_to_group=mapping,group_size_counts={'1':88,'2':16,'3':2,'4':1},confirmed_ct_pairs=[list(p) for m in groups.values() for p in combinations(m,2)])
    validate_mapping(r)
    s=generate(groups); validate(s,mapping)
    require(s==generate(dict(reversed(list(groups.items())))), 'Non-deterministic split')
    print('PASS: Balanced deterministic group split')
    def reject(fn,name):
        try: fn()
        except ValueError: print('PASS: Rejected',name)
        else: raise RuntimeError('Accepted '+name)
    for name,mutate in [('missing case',lambda x:x['groups']['G001'].pop()),('wrong reverse mapping',lambda x:x['case_to_group'].update(P001='G999')),('missing pair',lambda x:x['confirmed_ct_pairs'].pop()),('repeated pair',lambda x:x['confirmed_ct_pairs'].__setitem__(0,x['confirmed_ct_pairs'][1]))]:
        bad=copy.deepcopy(r); mutate(bad); reject(lambda:validate_mapping(bad),name)
    bad=copy.deepcopy(s); bad[0]['val'][0]=bad[0]['train'][0]
    reject(lambda:validate(bad,mapping),'case overlap')
    bad=copy.deepcopy(s); bad[0]['val'].pop()
    reject(lambda:validate(bad,mapping),'wrong fold size')
    bad=copy.deepcopy(s); f=next(f for f in bad if 'P001' in f['val']); a='P001'; b=f['train'][0]; f['val'].remove(a); f['val'].append(b); f['train'].remove(b); f['train'].append(a)
    reject(lambda:validate(bad,mapping),'group overlap')
    bad=copy.deepcopy(s); bad[1]=copy.deepcopy(bad[0]); reject(lambda:validate(bad,mapping),'wrong validation frequency')
    print('SELF TEST PASS (split logic only)')

def main(a):
    root=Path('C:/NasalSeg-nnUNet-EX01' if os.name=='nt' else '/workspace/NasalSeg-nnUNet-EX01').resolve()
    require(Path.cwd().resolve()==root and Path(__file__).resolve()==root/'scripts/ex01/04_generate_group_splits.py','Wrong workspace')
    guard=root/'scripts/ex01/00_verify_workspace.py'
    require(sha(guard)==GUARD,'Guard checksum mismatch')
    subprocess.run([sys.executable,str(guard),'--phase','runtime'],check=True)
    require(a.mapping_sha256 is not None,'Reviewed mapping SHA256 required')
    src=root/'experiments/EX01/duplicate_groups_reproduced.json'
    r=read(src,a.mapping_sha256)
    require(r['schema_version']==1 and r['historical_comparison']=='MATCH' and r['historical_mapping_sha256']==HIST,'Mapping provenance mismatch')
    require(r['builder_sha256']==BUILDER==sha(root/'scripts/ex01/03_build_group_mapping.py'),'Builder mismatch')
    old=read(root/'experiments/EX01/duplicate_groups.json',HIST)
    groups,mapping=validate_mapping(r)
    require(all(r[k]==old[k] for k in ('groups','case_to_group','group_size_counts','confirmed_ct_pairs')),'Historical mapping mismatch')
    splits=generate(groups); validate(splits,mapping)
    expected=read(root/'experiments/EX01/splits_candidate.json',CANDIDATE)
    require(splits==expected,'Historical candidate mismatch')
    data=(json.dumps(splits,indent=2)+'\n').encode('utf-8')
    require(hashlib.sha256(data).hexdigest()==CANDIDATE,'Candidate byte mismatch')
    require(sha(src)==a.mapping_sha256,'Mapping changed')
    out=safe(root/'experiments/EX01',True)/'splits_candidate_reproduced.json'
    for i,f in enumerate(splits):
        vg={mapping[x] for x in f['val']}
        print(f'Fold {i}: train={len(f["train"])} val={len(f["val"])} val_groups={len(vg)} duplicate_groups={sum(len(groups[g])>1 for g in vg)} group_overlap=0')
    with out.open('xb') as f: f.write(data)
    require(sha(out)==CANDIDATE,'Output checksum mismatch')
    print('Output:',out,'SHA256:',sha(out))
    print('CANDIDATE SPLIT CREATED; SPLIT ACTIVATION AND TRAINING NOT AUTHORIZED')

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--mapping-sha256'); p.add_argument('--self-test',action='store_true'); a=p.parse_args()
    try:
        if a.self_test: self_test()
        else: main(a)
    except Exception as e:
        print('FAIL:',e); sys.exit(1)
