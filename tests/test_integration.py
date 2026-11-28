import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import shutil
from unittest.mock import patch
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("integration",ROOT/"integration/run_stage06.py")
s=importlib.util.module_from_spec(spec); spec.loader.exec_module(s)

class IntegrationTests(unittest.TestCase):
    def setUp(self): self.m=s.model_at(ROOT/"integration/model/LR_weights_quantized.json")
    def test_original_model(self): self.assertEqual(len(self.m["weights"]),433)
    def test_bias_included(self): self.assertEqual(s.oracle([0]*433,self.m),-2)
    def test_first_weight(self): self.assertEqual(s.oracle([1000]+[0]*432,self.m),36998)
    def test_last_weight_zero(self): self.assertEqual(s.oracle([0]*432+[8192],self.m),-2)
    def test_bounds(self):
        for x in ([0]*432,[8193]+[0]*432,[-8193]+[0]*432,[True]+[0]*432):
            with self.assertRaises(ValueError): s.oracle(x,self.m)
    def test_i32_bound(self):
        self.assertLess(abs(self.m["bias"])+8192*sum(map(abs,self.m["weights"])),2**31)
    def test_overflow_rejected(self):
        with self.assertRaises(ValueError): s.oracle([8192]*433,{"bias":0,"weights":[2**31]*433})
    def test_fusion_truth_table(self):
        for raw in (-1,0,1):
            for peer in (False,True):
                expected={(False,False):"no-demonstration-escalation",(False,True):"corroboration-led-human-review",
                    (True,False):"model-signal-human-review",(True,True):"prioritised-human-review"}[(raw>0,peer)]
                self.assertEqual(s.recommendation(raw,peer),expected)
    def test_fusion_missing(self):
        for raw,peer in ((None,False),(0,None),(True,False),(0,1)):
            with self.assertRaises(ValueError): s.recommendation(raw,peer)
    def test_valid_tfhe(self):
        self.assertEqual(s.checked_output(json.dumps(dict(schema=1,run_id="r",raw=0,logit=0,sigmoid=0.5)),"r","tfhe")["raw"],0)
    def test_bad_outputs(self):
        for text in ('{}','[]','{"schema":1,"schema":1}','{"raw":NaN}','junk'):
            with self.assertRaises(ValueError): s.checked_output(text,"r","tfhe")
    def test_mismatched_run(self):
        with self.assertRaises(ValueError): s.checked_output('{"schema":1,"run_id":"old"}',"r","tfhe")
    def test_rounded_or_boolean_raw_rejected(self):
        for raw in (True,1.0):
            with self.assertRaises(ValueError): s.checked_output(json.dumps(dict(schema=1,run_id="r",raw=raw,logit=0,sigmoid=.5)),"r","tfhe")
    def test_wrong_scaling(self):
        with self.assertRaises(ValueError): s.checked_output('{"schema":1,"run_id":"r","raw":0,"logit":1,"sigmoid":0.5}',"r","tfhe")
    def test_invalid_peer(self):
        for peer in (None,0,"false"):
            with self.assertRaises(ValueError): s.checked_output(json.dumps(dict(schema=1,run_id="r",corroborated=peer)),"r","mpc")
    def test_model_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"m.json"; p.write_text('{}')
            with self.assertRaises(ValueError): s.model_at(p)
    def test_process_nonzero_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(s.subprocess,"run",return_value=subprocess.CompletedProcess([],1,"{}","failure")):
                with self.assertRaises(RuntimeError): s.invoke(["fake"],d,Path(d)/"log")
    def test_process_timeout_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(s.subprocess,"run",side_effect=subprocess.TimeoutExpired("fake",1)):
                with self.assertRaises(RuntimeError): s.invoke(["fake"],d,Path(d)/"log",timeout=1)
    def test_valid_peer(self):
        data=dict(schema=1,run_id="r",corroborated=False,session_seconds=.1,provisioning_seconds=.2)
        self.assertIs(s.checked_output(json.dumps(data),"r","mpc")["corroborated"],False)
    def test_negative_timing_rejected(self):
        with self.assertRaises(ValueError): s.checked_output(json.dumps(dict(schema=1,run_id="r",corroborated=True,session_seconds=-1,provisioning_seconds=0)),"r","mpc")
    def test_mocked_orchestration_not_crypto_execution(self):
        # Tests wiring/counts with explicit fake executables; not native/FHE/OT evidence.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"impl"; (root/"integration/model").mkdir(parents=True)
            shutil.copyfile(ROOT/"integration/model/LR_weights_quantized.json",root/"integration/model/LR_weights_quantized.json")
            for relative in ("tfhe/target/release/network_genesis","tfhe/target/release/client_encrypt",
                             "tfhe/target/release/server_compute","tfhe/target/release/stage06_tfhe_io","mpc/target/release/stage06_mpc"):
                p=root/relative; p.parent.mkdir(parents=True,exist_ok=True); p.touch()
            active=[]
            def fake(cmd,cwd,log,**kwargs):
                name=Path(cmd[0]).name
                if name == "stage06_tfhe_io" and cmd[1] == "prepare": active[:]=json.loads(Path(cmd[2]).read_text())
                if name == "stage06_tfhe_io" and cmd[1] == "decrypt":
                    raw=s.oracle(active,self.m); logit=raw/1_000_000
                    return json.dumps(dict(schema=1,run_id=cmd[2],raw=raw,logit=logit,sigmoid=1/(1+s.math.exp(-logit)))),.01
                if name == "stage06_mpc":
                    return json.dumps(dict(schema=1,run_id=cmd[2],corroborated=bool(cmd[4] or cmd[5]),session_seconds=.005,provisioning_seconds=.005)),.01
                return '{}',.01
            with patch.object(s,"ROOT",root),patch.object(s,"invoke",side_effect=fake):
                result=s.run(Path(d)/"results",1)
            self.assertEqual(result["status"],"PASS")
            self.assertEqual(len(result["cases"]),8)
            fresh=[r for r in result["cases"] if not r["fhe_result_reused"]]
            self.assertEqual(len(fresh),2)
            self.assertTrue(fresh[0]["raw"] < 0 < fresh[1]["raw"])

if __name__ == "__main__": unittest.main()
