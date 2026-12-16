"""Read-only raw audit; candidate screening is not patient identity verification."""
import argparse, hashlib, itertools, json, subprocess, os, stat, sys, csv, math
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict
import numpy as np

ROOT = Path('C:/NasalSeg-nnUNet-EX01') if os.name == 'nt' else Path('/workspace/NasalSeg-nnUNet-EX01')
STORAGE = ROOT if os.name == 'nt' else Path('/workspace/ex01')
GUARD_SHA = '30edacf757566414eded66a329fe9782a2f759aaed7d48b7b34fa34b7f421035'
VERIFIER_SHA = 'e37a4dfa29cb9f7a240c5e16f1d00301792f73c64f923b86c91b932cf16ba1b0'
CSV_SHA = '3b5c9d04e628450c789ca4fb40dad4becddc8f2fad9894349a0340acf3804136'
JSON_SHA = '9d7b950665a98223921274b339770981249fc5b4f3c0281d2b8b1cee6c3076fc'
MD5 = 'ba83df47974d907798542101fa43ac7d'
HIST_SHA = '1daee132a2fc3bb83664d675447ffc2922317a4b5a9ea8464c5dbeae0b2107a9' 
IDS = [f'P{i:03d}' for i in range(1,131)]
FLIPS = list(itertools.chain.from_iterable(itertools.combinations(range(3), n) for n in range(4)))

def require(ok, msg):
    if not ok: raise ValueError(msg)

def safe(p, directory=False):
    for q in (p, *p.parents):
        info=q.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not (getattr(info,'st_file_attributes',0)&1024), f'Unsafe link: {q}')
    info=p.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1, f'Unsafe type: {p}')
    return p

def sha(p):
    with safe(p).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def digest(a):
    a = np.ascontiguousarray(a, dtype='<f8')
    h = hashlib.sha256(str(a.shape).encode()); h.update(a); return h.hexdigest()

def signatures(a):
    return digest(a), min(digest(np.flip(a, axes)) for axes in FLIPS)

def sample(a):
    return a[np.ix_(*(np.rint(np.linspace(0,n-1,24)).astype(int) for n in a.shape))].astype(np.float32)

def groups(rows, key):
    d=defaultdict(list)
    for k,v in rows.items(): d[v[key]].append(k)
    return [v for v in d.values() if len(v)>1]

def equal(a,b):
    return [list(f) for f in FLIPS if np.array_equal(a,np.flip(b,f))]

def screen(a,b):
    # Normalized-grid screening, including reflections. Not registration.
    return min(float(np.mean(np.abs(a-np.flip(b,f)))) for f in FLIPS)

def self_test():
    a=np.arange(60).reshape(3,4,5); b=np.flip(a,1); c=a.copy(); c[0,0,0]+=1
    require(signatures(a)[0]!=signatures(b)[0],'flip test')
    require(signatures(a)[1]==signatures(b)[1],'canonical flip test')
    require(equal(a,b)==[[1]],'direct comparison test')
    require(signatures(a)[1]!=signatures(c)[1],'changed voxel test')
    require(signatures(a)==signatures(a.astype(np.float32)),'dtype test')
    require(screen(sample(a),sample(b))==0,'screen flip test')
    ids=['A','B','C']; pairs=[{'a':'A','b':'B','ct_matching_flip_axes':[[]]}]; near=[{'a':'A','b':'C','mae_hu':100},{'a':'B','b':'C','mae_hu':100}]
    require(validate_coverage(ids,pairs,near)==3,'Coverage positive test')
    for invalid in (near[:-1],near+near[:1]):
        try: validate_coverage(ids,pairs,invalid)
        except ValueError: pass
        else: raise ValueError('Invalid coverage accepted')
    print('SELF TEST PASS (array logic and pair coverage only)')

def validate_coverage(ids, pairs, near):
    expected=set(itertools.combinations(ids,2))
    confirmed=[(x['a'],x['b']) for x in pairs if 'ct_matching_flip_axes' in x]
    screened=[(x['a'],x['b']) for x in near]
    require(len(confirmed)==len(set(confirmed)) and len(screened)==len(set(screened)), 'Repeated pair')
    require(not set(confirmed)&set(screened) and set(confirmed)|set(screened)==expected, 'Pair coverage mismatch')
    require(all(math.isfinite(x['mae_hu']) and x['mae_hu']>=0 for x in near), 'Invalid MAE')
    return len(expected)

def main(report):
    require(Path.cwd()==ROOT and Path(__file__).absolute().parent==ROOT/'scripts/ex01','Wrong workspace')
    guard=ROOT/'scripts/ex01/00_verify_workspace.py'
    require(sha(guard)==GUARD_SHA,'Guard checksum mismatch')
    subprocess.run([sys.executable,str(guard),'--phase','runtime'],check=True)
    require(sha(ROOT/'scripts/ex01/01_verify_dataset_integrity.py')==VERIFIER_SHA,'Verifier checksum mismatch')
    import SimpleITK as sitk
    raw=STORAGE/'nnUNet_raw/Dataset502_NasalSegOriginal'
    report=report.absolute()
    require(report.parent==ROOT/'reports/EX01/dataset_integrity','Wrong report path')
    safe(report)
    report_hash=sha(report)
    r=json.loads(report.read_text(encoding='utf-8'))
    require(r['status']=='PASS_SOURCE_INTEGRITY_ONLY' and r['verifier_sha256']==VERIFIER_SHA and r['manifest_sha256']==CSV_SHA and r['dataset_json_sha256']==JSON_SHA and r['archive_md5']==MD5,'Source gate mismatch')
    require(Path(r['raw_dataset'])==raw and Path(r['archive'])==ROOT/'dataset/NasalSeg.zip','Source path mismatch')
    require(sha(raw/'dataset.json')==JSON_SHA,'dataset.json changed')
    mapping={src:dst for i in IDS for src,dst in [(f'images/{i}_img.nrrd',f'imagesTr/{i}_0000.nrrd'),(f'labels/{i}_seg.nrrd',f'labelsTr/{i}.nrrd')]}
    frozen=ROOT/'reference/EXP00/configuration/dataset_sha256_manifest.csv'
    require(sha(frozen)==CSV_SHA,'Frozen CSV mismatch')
    with frozen.open(encoding='utf-8',newline='') as f:
        records=list(csv.DictReader(f))
    require(len(records)==260 and {x['source'] for x in records}==set(mapping),'Frozen coverage mismatch')
    require(all(x['destination']==mapping[x['source']] and x['status']=='PASS' and x['source_sha256']==x['destination_sha256'] for x in records),'Frozen row mismatch')
    expected_rows={x['source']:(x['destination'],x['source_sha256']) for x in records}
    require(len(r['files'])==260 and {x['source']:(x['destination'],x['sha256']) for x in r['files']}==expected_rows,'Report manifest mismatch')
    manifest={dst:h for dst,h in expected_rows.values()}
    require({p.name for p in safe(raw,True).iterdir()}=={'imagesTr','labelsTr','dataset.json'},'Raw root inventory mismatch')
    actual={p.relative_to(raw).as_posix() for folder in ('imagesTr','labelsTr') for p in safe(raw/folder,True).iterdir() if safe(p)}
    require(actual==set(manifest),'Raw inventory mismatch')
    def load(i,kind):
        rel=f'imagesTr/{i}_0000.nrrd' if kind=='ct' else f'labelsTr/{i}.nrrd'
        p=raw/rel; require(sha(p)==manifest[rel],f'checksum mismatch {rel}')
        im=sitk.ReadImage(str(p)); a=sitk.GetArrayFromImage(im)
        require(a.ndim==3 and np.isfinite(a).all(),f'invalid volume {rel}')
        return a,dict(size=im.GetSize(),spacing=im.GetSpacing(),origin=im.GetOrigin(),direction=im.GetDirection())
    rows={}; samples={}
    for i in IDS:
        a,g=load(i,'ct'); b,h=load(i,'mask'); require(a.shape==b.shape,f'shape mismatch {i}')
        labels=np.unique(b).tolist(); require(set(labels)<=set(range(6)),f'invalid labels {i}')
        x,y=signatures(a); u,v=signatures(b)
        rows[i]=dict(ct_exact=x,ct_flip=y,mask_exact=u,mask_flip=v,ct_geometry=g,mask_geometry=h,labels=labels,geometry_match=all(np.allclose(g[k],h[k],rtol=0,atol=1e-6) for k in g))
        samples[i]=sample(np.clip(a,-1024,2000)); print('Scanned',i,flush=True)
    grouped={k:groups(rows,k) for k in ('ct_exact','ct_flip','mask_exact','mask_flip')}
    pairs=[]; near=[]
    for i,j in itertools.combinations(IDS,2):
        ct=rows[i]['ct_flip']==rows[j]['ct_flip']; mask=rows[i]['mask_flip']==rows[j]['mask_flip']
        if ct or mask:
            item={'a':i,'b':j}
            for kind,hit in [('ct',ct),('mask',mask)]:
                if hit:
                    a,_=load(i,kind); b,_=load(j,kind); matches=equal(a,b)
                    require(bool(matches),f'hash/direct mismatch {i} {j} {kind}'); item[kind+'_matching_flip_axes']=matches
            pairs.append(item)
        if not ct:
            score=screen(samples[i],samples[j]); near.append({'a':i,'b':j,'mae_hu':score,'mask_flip_match':mask})
    near.sort(key=lambda x:x['mae_hu'])
    # Save every score, not only threshold hits. Threshold is provisional.
    candidates=[x for x in near if x['mae_hu']<=50 or x['mask_flip_match']]
    total=validate_coverage(IDS,pairs,near)
    require(total==8385,'Wrong pair count')
    require(sha(report)==report_hash,'Source report changed')
    for rel,h in manifest.items(): require(sha(raw/rel)==h,f'Raw changed: {rel}')
    historical=ROOT/'evidence/migration/original_reports/raw_duplicate_audit/20261216T085754531099Z.json'
    require(sha(historical)==HIST_SHA,'Historical report mismatch')
    old=json.loads(historical.read_text(encoding='utf-8'))
    normalized=lambda g: {k:sorted(sorted(v) for v in groups_) for k,groups_ in g.items()}
    comparison={'groups_match':normalized(grouped)==normalized(old['groups']), 'confirmed_pairs_match':pairs==old['confirmed_pairs'], 'geometry_mismatches_match':[i for i in IDS if not rows[i]['geometry_match']]==[i for i in IDS if not old['cases'][i]['geometry_match']], 'near_candidates_match':candidates==old['near_candidates']}
    out=safe(ROOT/'reports/EX01',True)/'raw_duplicate_audit'; out.mkdir(exist_ok=True); safe(out,True)
    path=out/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    result=dict(status='AUDIT_COMPLETE_REVIEW_REQUIRED',source_report=str(report),source_report_sha256=sha(report),script_sha256=sha(Path(__file__)),cases=rows,groups=grouped,confirmed_pairs=pairs,near_screen_threshold_hu=50,near_candidates=candidates,all_non_ct_duplicate_pair_scores=near,total_pairs=total,historical_comparison=comparison,historical_report_sha256=HIST_SHA)
    with path.open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,allow_nan=False)
    for k,v in grouped.items(): print(k,len(v),v)
    print('Historical comparison:',comparison)
    print('Geometry mismatches:',[i for i in IDS if not rows[i]['geometry_match']]); print('Near candidates:',len(candidates)); print('Top 10:',near[:10]); print('Report:',path); print('AUDIT COMPLETE; SPLIT AND TRAINING NOT AUTHORIZED')

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--integrity-report',type=Path); p.add_argument('--self-test',action='store_true'); args=p.parse_args()
    try:
        if args.self_test: self_test()
        else:
            require(args.integrity_report is not None,'--integrity-report required'); main(args.integrity_report)
    except Exception as e:
        print('FAIL:',e); raise SystemExit(1)
