"""Read-only EX01 workspace guard. Does not authorize training."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

TREE = 'a5d96e3cf4d01ff89acd0e2fc2834c0b731ee784'
MANIFEST = '809781b18cc4392e9d6a4544504fe691dd9d26ac069283c5247984d58920b336'
PINS = {
    'evidence/migration/SHA256SUMS': 'a38115129389e5c464a7df7a07a6e1ada5687af4e5c5d6c6b16b27dc2bda7e26',
    'documentation/source_import_acceptance.md': 'fc19b67ac00eb59c14d0681593aa2e71f210f15fdb4fc6bb2780fcc72c30ac26',
    'experiments/EX01/duplicate_groups.json': '81ee15cf59a95d79d49f0b4e5cf564480185a6e75edb1f3982459ae0cc668565',
    'experiments/EX01/splits_candidate.json': '583f19870f46eff3b5942c29240e1296616c66328adbce8483465789adaeff14',
    'reference/EXP00/provenance/nnunet_git_tree_manifest.txt': MANIFEST,
}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def safe_path(path, regular=False):
    for p in (path, *path.parents):
        info = p.lstat()
        require(not stat.S_ISLNK(info.st_mode), f'Symlink: {p}')
        require(not (getattr(info, 'st_file_attributes', 0) & 1024), f'Reparse point: {p}')
    if regular:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f'Unsafe file: {path}')
    return path

def verify(root, storage, phase):
    require(Path.cwd() == root, 'Run from approved EX01 repository root')
    require(Path(__file__).absolute().parent == root / 'scripts/ex01', 'Script outside approved location')
    safe_path(root)
    require(root.resolve() == root, 'Noncanonical root')
    for key in os.environ:
        require(not key.startswith('GIT_'), f'Unexpected Git environment override: {key}')
    def git(*args):
        return subprocess.check_output(['git', '--no-optional-locks', '-C', str(root), *args])
    require(Path(git('rev-parse', '--show-toplevel').decode().strip()) == root, 'Wrong Git root')
    require(git('branch', '--show-current').strip() == b'main', 'Wrong branch')
    for name in ('nnUNet_raw', 'nnUNet_preprocessed', 'nnUNet_results'):
        target = storage / name
        safe_path(target)
        require(target.is_dir() and target.resolve() == target, f'Unsafe storage: {target}')
        value = os.environ.get(name)
        if phase == 'bootstrap':
            require(value is None, f'{name} must be unset')
            require(not any(target.iterdir()), f'Nonempty bootstrap storage: {target}')
        else:
            require(value is not None and Path(value) == target, f'Wrong {name}')
    if phase == 'bootstrap':
        require(sys.prefix == sys.base_prefix and not os.environ.get('VIRTUAL_ENV'), 'Unexpected virtual environment')
    else:
        expected = root / '.venv' if os.name == 'nt' else Path('/venv/nasalseg_ex01')
        require(Path(sys.prefix) == expected, 'Wrong Python environment')
    print('PASS: Workspace, storage and Python policy')
    for name, digest in PINS.items():
        p = safe_path(root / name, regular=True)
        require(hashlib.sha256(p.read_bytes()).hexdigest() == digest, f'Checksum mismatch: {name}')
    master = root / 'evidence/migration/SHA256SUMS'
    lines = master.read_text(encoding='utf-8').splitlines()
    require(len(lines) == 32, 'Wrong evidence count')
    seen = set()
    for line in lines:
        digest, name = line.split('  ', 1) if '  ' in line else line.split(' *', 1)
        rel = Path(name)
        require(not rel.is_absolute() and not rel.drive and '..' not in rel.parts and name not in seen, 'Unsafe evidence entry')
        seen.add(name)
        p = safe_path(root / rel, regular=True)
        require(p.resolve().is_relative_to(root), 'Evidence escapes root')
        require(hashlib.sha256(p.read_bytes()).hexdigest() == digest, f'Evidence mismatch: {name}')
    print('PASS: Frozen evidence 32/32 and pinned references')
    expected = {}
    for line in (root / 'reference/EXP00/provenance/nnunet_git_tree_manifest.txt').read_text(encoding='utf-8').splitlines():
        meta, name = line.split('\t', 1)
        mode, kind, oid = meta.split()
        require(mode == '100644' and kind == 'blob' and name not in expected, 'Invalid source manifest')
        expected[name] = oid
    require(len(expected) == 281, 'Wrong source count')
    source = root / 'nnUNet'
    actual = set()
    pending = [source]
    while pending:
        p = safe_path(pending.pop())
        if p.is_dir():
            pending.extend(p.iterdir())
        else:
            safe_path(p, regular=True)
            name = p.relative_to(source).as_posix()
            require(name in expected, f'Extra source: {name}')
            data = p.read_bytes()
            oid = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
            require(oid == expected[name], f'Source mismatch: {name}')
            actual.add(name)
    require(actual == set(expected), 'Missing source files')
    staged = git('ls-files', '--stage', '-z', '--', 'nnUNet/').split(b'\0')
    index = {}
    for entry in filter(None, staged):
        meta, name = entry.decode().split('\t', 1)
        mode, oid, stage = meta.split()
        require(mode == '100644' and stage == '0', 'Invalid index mode/stage')
        index[name.removeprefix('nnUNet/')] = oid
    require(index == expected, 'Source index differs from manifest')
    print('PASS: Source files and index 281/281')
    print('FINAL: WORKSPACE SAFETY PASS')
    print('TRAINING NOT AUTHORIZED')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=['bootstrap', 'runtime'], default='bootstrap')
    args = parser.parse_args()
    if os.name == 'nt':
        root = Path('C:/NasalSeg-nnUNet-EX01')
        storage = root
    elif sys.platform.startswith('linux'):
        root = Path('/workspace/NasalSeg-nnUNet-EX01')
        storage = Path('/workspace/ex01')
        require(args.phase == 'runtime', 'Linux bootstrap not supported')
    else:
        raise RuntimeError('Unsupported platform')
    verify(root, storage, args.phase)

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
