#!/usr/bin/env python3
"""Trusted-local synthetic demo. No network services; no cryptographic plane changes."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
MODEL_SHA256 = "96247e03951436f45ce4a6e7075ffe57fbe29149cd3417ad872b6dd473ba26c4"

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def model_at(path):
    if digest(path) != MODEL_SHA256:
        raise ValueError("original model SHA-256 mismatch")
    m = json.loads(Path(path).read_text())
    if m["feature_count"] != 433 or len(m["weights"]) != 433 or m["scale_factor"] != 1000:
        raise ValueError("model dimensions/scale")
    if any(type(v) is not int for v in [m["bias"], *m["weights"]]):
        raise ValueError("integer model required")
    return m

def oracle(x, m):
    if len(x) != 433 or any(type(v) is not int or not -8192 <= v <= 8192 for v in x):
        raise ValueError("feature dimensions/type/bounds")
    if abs(m["bias"]) + sum(abs(v*w) for v,w in zip(x,m["weights"])) > 2**31-1:
        raise ValueError("unsafe signed-32 accumulation")
    return m["bias"] + sum(v*w for v,w in zip(x,m["weights"]))

def recommendation(raw, peer):
    if type(raw) is not int or type(peer) is not bool:
        raise ValueError("both validated outputs required")
    return {(False,False):"no-demonstration-escalation", (False,True):"corroboration-led-human-review",
            (True,False):"model-signal-human-review", (True,True):"prioritised-human-review"}[(raw>0,peer)]

def strict_json(text):
    def pairs(items):
        result = {}
        for k,v in items:
            if k in result: raise ValueError("duplicate JSON key")
            result[k] = v
        return result
    def invalid(value): raise ValueError("nonfinite JSON")
    result = json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)
    if type(result) is not dict: raise ValueError("object required")
    return result

def checked_output(text, run_id, kind):
    d = strict_json(text)
    if type(d.get("schema")) is not int or d["schema"] != 1 or d.get("run_id") != run_id:
        raise ValueError("output schema/run mismatch")
    if kind == "tfhe":
        if type(d.get("raw")) is not int or not -(2**31) <= d["raw"] < 2**31:
            raise ValueError("invalid raw integer")
        logit = d["raw"] / 1_000_000
        expected = 1/(1+math.exp(-logit)) if logit >= 0 else math.exp(logit)/(1+math.exp(logit))
        for field,value in [("logit",logit),("sigmoid",expected)]:
            if type(d.get(field)) not in (float,int) or not math.isfinite(d[field]) or not math.isclose(d[field],value,rel_tol=1e-12,abs_tol=1e-12):
                raise ValueError("invalid scaled result")
    else:
        if type(d.get("corroborated")) is not bool: raise ValueError("invalid OR")
        for field in ("session_seconds","provisioning_seconds"):
            if type(d.get(field)) not in (int,float) or not math.isfinite(d[field]) or d[field] < 0:
                raise ValueError("invalid timing")
    return d

def invoke(command, cwd, log, timeout=7200, env=None):
    start = time.perf_counter()
    try:
        p = subprocess.run([str(v) for v in command],cwd=cwd,env=env,text=True,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    except subprocess.TimeoutExpired as e:
        log.write_text("TIMEOUT\n")
        raise RuntimeError("subprocess timeout; no recommendation") from e
    elapsed = time.perf_counter()-start
    log.write_text(p.stdout + "\n--- STDERR ---\n" + p.stderr)
    if p.returncode: raise RuntimeError(f"process exit {p.returncode}; see {log}")
    return p.stdout,elapsed

def run(output, repetitions):
    if repetitions < 1: raise ValueError("positive repetition count required")
    model_path = ROOT/"integration/model/LR_weights_quantized.json"
    m = model_at(model_path)
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    logs=output/"logs"; logs.mkdir()
    runtime=output/"private-runtime"; runtime.mkdir(mode=0o700)
    modeldir=runtime/"data"; modeldir.mkdir()
    shutil.copyfile(model_path,modeldir/"LR_weights_quantized.json")
    tb=ROOT/"tfhe/target/release"
    mb=ROOT/"mpc/target/release/stage06_mpc"
    for name in ("network_genesis","client_encrypt","server_compute","stage06_tfhe_io"):
        if not (tb/name).is_file(): raise ValueError("build release binaries first")
    if not mb.is_file(): raise ValueError("build MPC driver first")
    _,genesis=invoke([tb/"network_genesis"],runtime,logs/"genesis.log")
    report={"schema":1,"status":"RUNNING","model_sha256":digest(model_path),
            "genesis_seconds":genesis,"repetitions":repetitions,"cases":[],
            "limitations":["synthetic data","uncalibrated score","trusted single-host bank threads",
                "semi-honest OT","Stage04/05 acceptance open","no cross-plane cryptographic binding",
                "TFHE timing includes loading/proofs/I-O; OT subphases and bytes not instrumented"]}
    # Dense deterministic synthetic rows exercise every nonzero weight, without retraining.
    for rep in range(repetitions):
        for sign in (-1,1):
            x=[sign*((i*37)%2001-1000) for i in range(433)]
            # Ensure both policy bands without approaching i32 overflow.
            if (oracle(x,m)>0) != (sign>0):
                x=[sign*(1000 if w>0 else -1000 if w<0 else 0) for w in m["weights"]]
            raw=oracle(x,m)
            run_id=uuid.uuid4().hex
            fixture=output/(run_id+".json"); fixture.write_text(json.dumps(x))
            start=time.perf_counter()
            _,prepare=invoke([tb/"stage06_tfhe_io","prepare",fixture,runtime/"features.parquet"],runtime,logs/(run_id+"-prepare.log"))
            env=dict(os.environ,FEATURES_PATH=str(runtime/"features.parquet"))
            _,encrypt=invoke([tb/"client_encrypt"],runtime,logs/(run_id+"-encrypt.log"),env=env)
            _,server=invoke([tb/"server_compute"],runtime,logs/(run_id+"-server.log"))
            text,decrypt=invoke([tb/"stage06_tfhe_io","decrypt",run_id],runtime,logs/(run_id+"-decrypt.log"))
            fhe=checked_output(text,run_id,"tfhe")
            if fhe["raw"] != raw: raise ValueError("exact TFHE parity failed")
            # A real freshly executed MPC query completes the primary end-to-end case.
            # Other truth-table rows reuse this FHE result and are labelled accordingly.
            for case,(b,c) in enumerate(((0,0),(0,1),(1,0),(1,1))):
                entity=hashlib.sha256(f"{run_id}-{case}".encode()).hexdigest()
                text,mpc=invoke([mb,runtime/"banks",run_id,entity,b,c,"ok","synthetic-v1"],runtime,logs/(run_id+f"-mpc-{case}.log"),timeout=120)
                peer=checked_output(text,run_id,"mpc")
                if peer["corroborated"] != bool(b or c): raise ValueError("OR mismatch")
                fusion_start=time.perf_counter()
                tier=recommendation(fhe["raw"],peer["corroborated"])
                fusion=time.perf_counter()-fusion_start
                report["cases"].append({"run_id":run_id,"case_id":case,"raw":raw,
                    "logit":fhe["logit"],"sigmoid_uncalibrated":fhe["sigmoid"],
                    "corroborated":peer["corroborated"],"recommendation":tier,"exact_parity":True,
                    "fhe_result_reused":case>0,"fixture_sha256":digest(fixture),
                    "seconds":{"prepare":prepare,"encrypt_including_crs":encrypt,"server":server,
                        "decrypt":decrypt,"tfhe_process_sum":encrypt+server+decrypt,
                        "mpc_process":mpc,"mpc_session":peer["session_seconds"],
                        "mpc_provisioning":peer["provisioning_seconds"],"fusion":fusion,
                        "combined_wall" :time.perf_counter()-start if case==0 else None}})
    report["artifact_sizes"]={p.name:p.stat().st_size for p in runtime.iterdir() if p.is_file()}
    report["status"]="PASS"
    (output/"results.json").write_text(json.dumps(report,indent=2,allow_nan=False))
    return report

if __name__ == "__main__":
    p=argparse.ArgumentParser(); p.add_argument("--output",type=Path,required=True)
    p.add_argument("--repetitions",type=int,default=1); args=p.parse_args()
    os.umask(0o077)
    if args.output.exists():
        raise SystemExit("output already exists; choose a fresh directory (nothing overwritten)")
    try:
        result=run(args.output.resolve(),args.repetitions)
        print("PASS: exact arithmetic, real-OT OR and fusion; see results.json")
    except Exception as e:
        # Never publish partial successful rows as a complete run.
        if args.output.is_dir():
            (args.output/"failure.json").write_text(json.dumps({"status":"INCOMPLETE","error":str(e),"recommendation":None}))
        raise
