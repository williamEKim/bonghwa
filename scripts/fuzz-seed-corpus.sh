#!/usr/bin/env bash
# Seeds the fuzz corpora from spec/test-vectors so fuzzing starts from valid
# and near-valid inputs instead of random bytes.
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'PY'
import json, pathlib

root = pathlib.Path("spec/test-vectors")
corpus = pathlib.Path("core/fuzz/corpus")

def write(target, name, data):
    d = corpus / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)

TYPES = {"hello": 1, "sos": 2, "sos_cancel": 3, "status": 4, "ack": 5}

for v in json.loads((root / "frames.json").read_text())["vectors"]:
    raw = bytes.fromhex(v["hex"])
    write("frame_decode", v["name"], raw)
    ok = v["expect"].get("ok")
    if ok is not None:
        # payload_decode input: type byte + payload bytes
        key = 32 if int(ok["flags"], 16) & 1 else 0
        payload_len = int.from_bytes(raw[25:27], "big")
        payload = raw[27 + key : 27 + key + payload_len]
        write("payload_decode", v["name"], bytes([TYPES[ok["type"]]]) + payload)

for v in json.loads((root / "link_pdus.json").read_text())["vectors"]:
    write("link_pdu_decode", v["name"], bytes.fromhex(v["hex"]))
PY
echo "seeded corpora under core/fuzz/corpus/"
