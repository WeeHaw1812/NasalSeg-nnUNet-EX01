"""EX01 raw integrity verifier. Runtime only; no dataset modifications."""
import argparse
import csv
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

MD5 = 'ba83df47974d907798542101fa43ac7d'
JSON_SHA = '9d7b950665a98223921274b339770981249fc5b4f3c0281d2b8b1cee6c3076fc'
CSV_SHA = '3b5c9d04e628450c789ca4fb40dad4becddc8f2fad9894349a0340acf3804136'
GUARD_SHA = '30edacf757566414eded66a329fe9782a2f759aaed7d48b7b34fa34b7f421035'

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def safe(path, directory=False):
    for p in (path, *path.parents):
        s = p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s, 'st_file_attributes', 0) & 1024), f'Unsafe link: {p}')
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1, f'Unsafe type/link count: {path}')
    return path

def digest(stream, algorithm='sha256'):
    h = hashlib.new(algorithm)
    for chunk in iter(lambda: stream.read(1048576), b''):
        h.update(chunk)
    return h.hexdigest()

def sha(path, algorithm='sha256'):
    with safe(path).open('rb') as f:
        return digest(f, algorithm)

def mapping_for(n):
    return {src: dst for i in range(1,n+1) for src,dst in [(f'images/P{i:03d}_img.nrrd',f'imagesTr/P{i:03d}_0000.nrrd'),(f'labels/P{i:03d}_seg.nrrd',f'labelsTr/P{i:03d}.nrrd')]}

def verify_data(archive, raw, manifest, config, mapping, md5, csv_sha, json_sha):
    require(sha(archive,'md5') == md5, 'Archive MD5 mismatch')
    require(sha(manifest) == csv_sha, 'Frozen CSV mismatch')
    require(sha(config) == json_sha, 'Frozen JSON mismatch')
    safe(raw, True)
    require({p.name for p in raw.iterdir()} == {'imagesTr','labelsTr','dataset.json'}, 'Raw root inventory mismatch')
    require(sha(raw/'dataset.json') == json_sha, 'Raw JSON byte mismatch')
    actual = set()
    for folder in ('imagesTr','labelsTr'):
        for p in safe(raw/folder,True).iterdir():
            safe(p)
            actual.add(p.relative_to(raw).as_posix())
    require(actual == set(mapping.values()), 'Raw inventory mismatch')
    expected = {}
    with manifest.open(newline='',encoding='utf-8') as f:
        reader = csv.DictReader(f)
        require(reader.fieldnames == ['source','destination','source_sha256','destination_sha256','status'], 'CSV header mismatch')
        for r in reader:
            src = r['source']
            require(None not in r and src in mapping and src not in expected and r['destination']==mapping[src] and r['status']=='PASS', 'CSV row mismatch')
            h = r['source_sha256']
            require(len(h)==64 and all(c in '0123456789abcdef' for c in h) and h==r['destination_sha256'], 'CSV digest mismatch')
            expected[src]=h
    require(set(expected)==set(mapping), 'CSV coverage mismatch')
    rows=[]
    with ZipFile(archive) as z:
        names=[x.filename for x in z.infolist() if not x.is_dir()]
        require(len(names)==len(mapping) and set(names)==set(mapping), 'Archive inventory mismatch')
        require(z.testzip() is None,'Archive CRC failure')
        for src,dst in sorted(mapping.items()):
            with z.open(src) as f:
                a=digest(f)
            b=sha(raw/dst)
            require(a==b==expected[src],f'Three-way SHA256 mismatch: {dst}')
            rows.append({'source':src,'destination':dst,'sha256':b})
    return rows

def self_test():
    with tempfile.TemporaryDirectory(prefix='ex01_synthetic_') as tmp:
        root=Path(tmp).resolve(); raw=root/'raw'; raw.mkdir()
        for d in ('imagesTr','labelsTr'): (raw/d).mkdir()
        mapping=mapping_for(2); archive=root/'test.zip'; manifest=root/'manifest.csv'; config=root/'dataset.json'
        config.write_bytes(b'{}'); (raw/'dataset.json').write_bytes(b'{}')
        with ZipFile(archive,'w') as z, manifest.open('w',newline='') as f:
            w=csv.writer(f); w.writerow(['source','destination','source_sha256','destination_sha256','status'])
            for src,dst in mapping.items():
                data=src.encode(); z.writestr(src,data); (raw/dst).write_bytes(data); h=hashlib.sha256(data).hexdigest(); w.writerow([src,dst,h,h,'PASS'])
        args=(archive,raw,manifest,config,mapping,sha(archive,'md5'),sha(manifest),sha(config))
        require(len(verify_data(*args))==4,'Positive test failed'); print('PASS: Synthetic valid data')
        p=raw/next(iter(mapping.values())); original=p.read_bytes()
        for label,change,restore in [('corruption',lambda:p.write_bytes(b'bad'),lambda:p.write_bytes(original)),('missing file',p.unlink,lambda:p.write_bytes(original)),('extra file',lambda:(raw/'imagesTr/extra').touch(),lambda:(raw/'imagesTr/extra').unlink())]:
            change()
            try: verify_data(*args)
            except RuntimeError as e: print(f'PASS: Rejected {label}: {e}')
            else: raise RuntimeError(f'Accepted {label}')
            finally: restore()
        require(len(verify_data(*args))==4,'Final positive failed')
    print('FINAL: SYNTHETIC SELF-TEST PASS; TRAINING NOT AUTHORIZED')

def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--self-test',action='store_true'); args=parser.parse_args()
    if args.self_test: self_test(); return
    root=Path('C:/NasalSeg-nnUNet-EX01') if os.name=='nt' else Path('/workspace/NasalSeg-nnUNet-EX01')
    require(Path.cwd()==root and Path(__file__).absolute().parent==root/'scripts/ex01','Wrong workspace')
    guard=root/'scripts/ex01/00_verify_workspace.py'
    require(sha(guard)==GUARD_SHA,'Guard checksum mismatch')
    subprocess.run([sys.executable,str(guard),'--phase','runtime'],check=True)
    storage=root if os.name=='nt' else Path('/workspace/ex01')
    frozen=root/'reference/EXP00/configuration'; archive=root/'dataset/NasalSeg.zip'; raw=storage/'nnUNet_raw/Dataset502_NasalSegOriginal'
    rows=verify_data(archive,raw,frozen/'dataset_sha256_manifest.csv',frozen/'dataset.json',mapping_for(130),MD5,CSV_SHA,JSON_SHA)
    out=safe(root/'reports/EX01',True)/'dataset_integrity'
    out.mkdir(exist_ok=True); safe(out,True)
    dest=out/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    report={'status':'PASS_SOURCE_INTEGRITY_ONLY','archive':str(archive),'archive_md5':MD5,'raw_dataset':str(raw),'dataset_json_sha256':JSON_SHA,'manifest_sha256':CSV_SHA,'verifier_sha256':sha(Path(__file__).absolute()),'files':rows}
    with dest.open('x',encoding='utf-8') as f: json.dump(report,f,indent=2)
    print('PASS: 260/260 three-way SHA256 matches'); print('Report:',dest); print('FINAL: SOURCE INTEGRITY PASS; TRAINING NOT AUTHORIZED')

if __name__=='__main__':
    try: main()
    except Exception as exc: print(f'FAIL: {exc}',file=sys.stderr); sys.exit(1)
