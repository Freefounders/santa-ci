#!/usr/bin/env python3
"""Encrypted blob helper (stdlib only).
  ci_blob.py unpack <blob_file> <dest_dir>   - decrypt .blob.txt (encrypted tar.gz of repo payload) and extract
  ci_blob.py pack <repo_dir> <out_file>      - collect grind results from repo_dir into encrypted out_file
KEY comes from env DATA_KEY (hex)."""
import sys, os, io, json, glob, gzip, base64, hashlib, tarfile

def _key():
    return bytes.fromhex(os.environ['DATA_KEY'].strip())

def _ks(key, n):
    out = b''; i = 0
    while len(out) < n:
        out += hashlib.sha256(key + i.to_bytes(4, 'big')).digest(); i += 1
    return out[:n]

def _xor(data, key):
    k = _ks(key, len(data))
    return (int.from_bytes(data, 'big') ^ int.from_bytes(k, 'big')).to_bytes(len(data), 'big')

def unpack(blob_file, dest):
    key = _key()
    raw = open(blob_file, 'rb').read().strip()
    tar = gzip.decompress(_xor(base64.b64decode(raw), key))
    os.makedirs(dest, exist_ok=True)
    tarfile.open(fileobj=io.BytesIO(tar)).extractall(dest)

def pack(repo_dir, out_file):
    key = _key()
    obj = {'wins': {}, 'results': [], 'log_tail': ''}
    for f in glob.glob(repo_dir + '/tri/reganneal_out/*.json'):
        try: obj['wins'][os.path.basename(f)[:-5]] = json.load(open(f))
        except Exception: pass
    for f in (repo_dir + '/tri/exp/grind_hunter/res/wins.jsonl', repo_dir + '/tri/exp/grind_hunter/res/results.jsonl'):
        if os.path.exists(f):
            for l in open(f):
                try: obj['results'].append(json.loads(l))
                except Exception: pass
    try: obj['log_tail'] = open('/tmp/grind.log').read()[-2000:]
    except Exception: pass
    data = json.dumps(obj).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        ti = tarfile.TarInfo('res.json'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    enc = base64.b64encode(_xor(buf.getvalue(), key)) + b'\n'
    open(out_file, 'wb').write(enc)
    print('packed', out_file, 'wins', len(obj['wins']), 'rows', len(obj['results']))

if __name__ == '__main__':
    m = sys.argv[1]
    if m == 'unpack': unpack(sys.argv[2], sys.argv[3])
    elif m == 'pack': pack(sys.argv[2], sys.argv[3])
    else: raise SystemExit('usage: unpack|pack ...')
