"""Independent raw duplicate split verifier. Does not activate splits."""
import argparse, hashlib, json, math, os, stat, subprocess, sys, copy
from pathlib import Path
from collections import Counter
from itertools import combinations
from datetime import datetime, timezone
IDS={f'P{i:03d}' for i in range(1,131)}
GUARD='30edacf757566414eded66a329fe9782a2f759aaed7d48b7b34fa34b7f421035'
VERIFIER='e37a4dfa29cb9f7a240c5e16f1d00301792f73c64f923b86c91b932cf16ba1b0'
AUDITOR='cd6ae8f8e46edede6da096ce3965bfe095deb68797555a24699a94cf7e160f0f'
BUILDER='a1d56fb0be6b1c0daf5898c7fe2233a7ecacdf9ef9c4b945ba085d4f8982c136'
GENERATOR='2502909fa8f78f3c70875a9e766f007cad70adbc7b3ffbb986f1b97cc3101f55'
HIST='81ee15cf59a95d79d49f0b4e5cf564480185a6e75edb1f3982459ae0cc668565'
CANDIDATE='583f19870f46eff3b5942c29240e1296616c66328adbce8483465789adaeff14'
OLD='1fc8892673722adf2959b05802ee48ca232c4465b0ec4ac4c17e45586736cda8'
AUDIT_HIST='1daee132a2fc3bb83664d675447ffc2922317a4b5a9ea8464c5dbeae0b2107a9'

def require(ok,msg):
    if not ok: raise ValueError(msg)

def safe(p,directory=False):
    for q in (p,*p.parents):
        s=q.lstat(); require(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&1024,f'Unsafe path: {q}')
    s=p.lstat(); require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1,f'Unsafe type: {p}')
    return p

def sha(p): return hashlib.sha256(safe(p).read_bytes()).hexdigest()
def unique(items):
    d={}
    for k,v in items:
        require(k not in d,'Duplicate JSON key: '+k); d[k]=v
    return d

def read(p,h):
    b=safe(p).read_bytes(); require(hashlib.sha256(b).hexdigest()==h,f'Checksum mismatch: {p}')
    return json.loads(b,object_pairs_hook=unique)

def pair(a,b):
    require(a!=b and {a,b}<=IDS,'Invalid pair'); return tuple(sorted((a,b)))

def audit_edges(r):
    require(set(r['cases'])==IDS and r['near_candidates']==[] and r['total_pairs']==8385 and r['near_screen_threshold_hu']==50,'Invalid audit coverage or unresolved candidates')
    rows=r['cases']; edges=[]
    for x in r['confirmed_pairs']:
        e=pair(x['a'],x['b']); a,b=e
        require(x.get('ct_matching_flip_axes') and x.get('mask_matching_flip_axes'),'Unresolved CT/mask pair')
        require([] in x['ct_matching_flip_axes'] and [] in x['mask_matching_flip_axes'],'Expected exact voxel match')
        require(all(rows[a][k]==rows[b][k] for k in ('ct_exact','ct_flip','mask_exact','mask_flip')),'Signature mismatch')
        edges.append(e)
    require(len(edges)==len(set(edges))==28,'Invalid duplicate pair count')
    scores=[]
    for x in r['all_non_ct_duplicate_pair_scores']:
        scores.append(pair(x['a'],x['b']))
        require(type(x['mae_hu']) in (int,float) and math.isfinite(x['mae_hu']) and x['mae_hu']>50 and x['mask_flip_match'] is False,'Unresolved screening score')
    require(len(scores)==len(set(scores))==8357 and not set(edges)&set(scores) and set(edges)|set(scores)==set(combinations(sorted(IDS),2)),'Invalid pair coverage')
    for k in ('ct_exact','ct_flip','mask_exact','mask_flip'):
        require({(a,b) for a,b in combinations(sorted(IDS),2) if rows[a][k]==rows[b][k]}==set(edges),'Signature pair coverage mismatch')
    return set(edges)

def mapping_check(g,edges):
    groups=g['groups']; flat=[x for m in groups.values() for x in m]
    require(len(flat)==130 and set(flat)==IDS and Counter(map(len,groups.values()))=={1:88,2:16,3:2,4:1},'Invalid group coverage')
    require(g['group_size_counts']=={'1':88,'2':16,'3':2,'4':1},'Invalid group sizes')
    require(g['case_to_group']=={x:k for k,m in groups.items() for x in m},'Invalid reverse mapping')
    pairs=[pair(*e) for e in g['confirmed_ct_pairs']]
    require(len(pairs)==28 and set(pairs)==edges,'Mapping edges mismatch')
    require({e for m in groups.values() for e in combinations(sorted(m),2)}==edges,'Group membership mismatch')
    return groups

def verify(splits,edges,groups=None):
    require(isinstance(splits,list) and len(splits)==5,'Expected five folds')
    tc,vc,gc=Counter(),Counter(),Counter(); crossing=set(); affected=set(); details=[]
    for i,f in enumerate(splits):
        require(isinstance(f,dict) and set(f)=={'train','val'},'Invalid fold keys')
        a,b=f['train'],f['val']; require(isinstance(a,list) and isinstance(b,list),'Invalid lists')
        t,v=set(a),set(b)
        require(len(a)==len(t)==104 and len(b)==len(v)==26 and not t&v and t|v==IDS,'Invalid case partition')
        bad={e for e in edges if (e[0] in t and e[1] in v) or (e[1] in t and e[0] in v)}
        crossing.update(bad); affected.update(x for e in bad for x in e if x in v)
        if groups is not None:
            require(not bad,'Duplicate leakage in fold '+str(i))
            for k,m in groups.items():
                require(set(m)<=t or set(m)<=v,'Group overlap')
                if set(m)<=v: gc[k]+=1
        tc.update(t); vc.update(v)
        details.append(dict(fold=i,train=104,val=26,crossing_pairs=len(bad)))
    require(tc==Counter({x:4 for x in IDS}) and vc==Counter({x:1 for x in IDS}),'Invalid cross-fold frequency')
    if groups is not None: require(gc==Counter({k:1 for k in groups}),'Invalid group frequency')
    return dict(folds=details,unique_crossing_pairs=len(crossing),affected_cases=len(affected),crossing_pairs=sorted(crossing),affected_case_ids=sorted(affected))

def self_test():
    ids=sorted(IDS); bins=[ids[i:i+26] for i in range(0,130,26)]
    s=[dict(train=sorted(IDS-set(v)),val=v) for v in bins]
    require(verify(s,{('P001','P002')})['unique_crossing_pairs']==0,'Clean test failed'); print('PASS: Clean split')
    e={('P001','P027')}; r=verify(s,e)
    require(r['unique_crossing_pairs']==1 and r['affected_cases']==2 and sum(x['crossing_pairs'] for x in r['folds'])==2,'Positive control failed'); print('PASS: Synthetic positive control')
    def reject(fn,name):
        try: fn()
        except ValueError: print('PASS: Rejected',name)
        else: raise RuntimeError('Accepted '+name)
    reject(lambda:verify(s,e,{}),'duplicate crossing')
    for name,mut in [('missing case',lambda x:x[0]['val'].pop()),('repeated case',lambda x:x[0]['val'].__setitem__(0,x[0]['val'][1])),('case overlap',lambda x:x[0]['val'].__setitem__(0,x[0]['train'][0])),('wrong frequency',lambda x:x.__setitem__(1,copy.deepcopy(x[0])))]:
        bad=copy.deepcopy(s); mut(bad); reject(lambda:verify(bad,set()),name)
    reject(lambda:json.loads('{"a":1,"a":2}',object_pairs_hook=unique),'duplicate JSON key')
    print('SELF TEST PASS (structural and crossing logic only)')

def main(a):
    root=Path('C:/NasalSeg-nnUNet-EX01' if os.name=='nt' else '/workspace/NasalSeg-nnUNet-EX01').resolve()
    require(Path.cwd().resolve()==root and Path(__file__).resolve()==root/'scripts/ex01/05_verify_group_splits.py','Wrong workspace')
    guard=root/'scripts/ex01/00_verify_workspace.py'; require(sha(guard)==GUARD,'Guard checksum mismatch')
    subprocess.run([sys.executable,str(guard),'--phase','runtime'],check=True)
    require(a.audit_report and a.audit_sha256 and a.mapping_sha256,'Reviewed audit path and hashes required')
    inputs={}
    def load(p,h):
        obj=read(p,h); inputs[p]=h; return obj
    for name,h in [('00_verify_workspace.py',GUARD),('01_verify_dataset_integrity.py',VERIFIER),('02_audit_raw_duplicates.py',AUDITOR),('03_build_group_mapping.py',BUILDER),('04_generate_group_splits.py',GENERATOR)]:
        p=root/'scripts/ex01'/name; require(sha(p)==h,'Script checksum mismatch'); inputs[p]=h
    report=a.audit_report.absolute(); require(report.parent==root/'reports/EX01/raw_duplicate_audit','Wrong audit report path')
    r=load(report,a.audit_sha256)
    require(r['status']=='AUDIT_COMPLETE_REVIEW_REQUIRED' and r['script_sha256']==AUDITOR and r['historical_report_sha256']==AUDIT_HIST,'Audit provenance mismatch')
    source=Path(r['source_report']); require(source.parent==root/'reports/EX01/dataset_integrity','Wrong source report path')
    src=load(source,r['source_report_sha256']); require(src['status']=='PASS_SOURCE_INTEGRITY_ONLY' and src['verifier_sha256']==VERIFIER,'Source provenance mismatch')
    historical=load(root/'evidence/migration/original_reports/raw_duplicate_audit/20261216T085754531099Z.json',AUDIT_HIST)
    edges=audit_edges(r); require(r['confirmed_pairs']==historical['confirmed_pairs'],'Historical pair mismatch')
    base=root/'experiments/EX01'; g=load(base/'duplicate_groups_reproduced.json',a.mapping_sha256)
    require(g['schema_version']==1 and g['audit_report_sha256']==a.audit_sha256 and g['builder_sha256']==BUILDER and g['historical_mapping_sha256']==HIST and g['historical_comparison']=='MATCH','Mapping provenance mismatch')
    groups=mapping_check(g,edges); hg=load(base/'duplicate_groups.json',HIST)
    require(all(g[k]==hg[k] for k in ('groups','case_to_group','group_size_counts','confirmed_ct_pairs')),'Historical mapping mismatch')
    s=load(base/'splits_candidate_reproduced.json',CANDIDATE); hs=load(base/'splits_candidate.json',CANDIDATE); require(s==hs,'Historical split mismatch')
    old=load(root/'reference/EXP00/configuration/splits_final.json',OLD)
    control=verify(old,edges); result=verify(s,edges,groups)
    require(control['unique_crossing_pairs']==27 and control['affected_cases']==40 and [x['crossing_pairs'] for x in control['folds']]==[10,12,11,10,11],'EXP00 positive control mismatch')
    require(result['unique_crossing_pairs']==result['affected_cases']==0,'EX01 leakage')
    for p,h in inputs.items(): require(sha(p)==h,'Input changed: '+str(p))
    out=safe(root/'reports/EX01',True)/'independent_split_verification'; out.mkdir(exist_ok=True); safe(out,True)
    path=out/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    payload=dict(status='PASS_CONFIRMED_RAW_DUPLICATE_SPLIT_ONLY',script_sha256=sha(Path(__file__).resolve()),inputs={str(p):h for p,h in inputs.items()},confirmed_pairs=sorted(edges),EXP00=control,EX01=result,split_activation_authorized=False,training_authorized=False)
    with path.open('x',encoding='utf-8',newline='\n') as f: json.dump(payload,f,indent=2,allow_nan=False); f.write('\n')
    print('EXP00:',control); print('EX01:',result); print('Report:',path,'SHA256:',sha(path)); print('FINAL: INDEPENDENT RAW SPLIT PASS; TRAINING NOT AUTHORIZED')

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--audit-report',type=Path); p.add_argument('--audit-sha256'); p.add_argument('--mapping-sha256'); p.add_argument('--self-test',action='store_true'); a=p.parse_args()
    try:
        if a.self_test: self_test()
        else: main(a)
    except Exception as e: print('FAIL:',e,file=sys.stderr); sys.exit(1)
