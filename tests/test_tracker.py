import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest

from tracker import AN_BRIDGE, CHAIN, EVM_BRIDGE, EVM_DEPLOY, SENTINEL, TOPIC, Invalid, validated_url

SCRIPT = Path(__file__).resolve().parents[1] / "tracker.py"
SOURCE, FORWARD, BRIDGE, EVENT, BLOCK = [c*64 for c in "12345"]
PAYOUT, EVM_BLOCK, NULLIFIER, RECIPIENT = "0x"+"6"*64,"0x"+"7"*64,"0x"+"8"*64,"0x"+"9"*40
MARKER = b"\xb5\xee\x9c\x72synthetic_header_only"
N = EVM_DEPLOY+100


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, code, body=None):
        self.send_response(code)
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        srv=self.server
        obj=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        srv.calls.append(obj)
        if "query" in obj:
            if srv.fail:
                self.send(403)
                return
            k, val = re.search(r'(transaction|message)\(hash:"([a-f0-9]{64})"\)',obj["query"]).groups()
            result=srv.shell.get(val)
            self.send(200, {"data":{"blockchain":{k:result}}})
            return
        method=obj["method"]
        if method=="eth_chainId":
            result=hex(srv.chain)
        elif method=="eth_getLogs":
            result=srv.lookup
        elif method=="eth_getTransactionReceipt":
            result=srv.receipt
        elif method=="eth_getBlockByNumber":
            tag=obj["params"][0]
            if tag=="finalized":
                result={"number":hex(srv.final_height)}
            else:
                result={"number":hex(N),"hash":srv.canonical}
        else:
            self.send(418)
            return
        self.send(200,{"jsonrpc":"2.0","id":1,"result":result})


def graph():
    return {
        SOURCE:{"id":SOURCE,"aborted":False,"out_messages":[{"id":FORWARD,"dst":AN_BRIDGE}]},
        FORWARD:{"id":FORWARD,"dst":AN_BRIDGE,"dst_transaction":{"id":BRIDGE}},
        BRIDGE:{"id":BRIDGE,"aborted":False,"out_messages":[{"id":EVENT,"dst":SENTINEL}]},
        EVENT:{"id":EVENT,"boc":base64.b64encode(MARKER).decode(),"dst":SENTINEL,
               "block_id":None,"src_transaction":{"id":BRIDGE,"block_id":BLOCK}},
    }


def receipt():
    return {"transactionHash":PAYOUT,"status":"0x1","blockNumber":hex(N),"blockHash":EVM_BLOCK,
            "logs":[{"address":EVM_BRIDGE,"removed":False,"transactionHash":PAYOUT,"blockNumber":hex(N),
                     "blockHash":EVM_BLOCK,"topics":[TOPIC,NULLIFIER,"0x"+"0"*24+RECIPIENT[2:],
                                                    "0x"+f"{3:064x}"],
                     "data":"0x"+f"{123:064x}"+"0"*24+"b"*40}]}


class CLI(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.binding=Path(t.name)/"binding.json"
        s=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        s.url=f"http://127.0.0.1:{s.server_port}"
        self.node=s
        s.shell,s.receipt,s.fail,s.calls=graph(),receipt(),False,[]
        s.final_height,s.canonical,s.chain=N,EVM_BLOCK,CHAIN
        s.lookup=s.receipt["logs"]
        thr=threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.03},daemon=True)
        thr.start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)

    def cli(self, *args, status=0):
        proc=subprocess.run([sys.executable,str(SCRIPT),SOURCE,"--fixture",
             "--shellnet",self.node.url+"/graphql","--rpc",self.node.url+"/rpc",*args],
             text=True,capture_output=True,timeout=10)
        self.assertEqual(proc.returncode,status,proc.stderr+proc.stdout)
        return json.loads(proc.stdout)

    def opts(self, **overrides):
        data={"schema":1,"chain_id":CHAIN,"dst_bridge":EVM_BRIDGE,"source_tx":SOURCE,"bridge_tx":BRIDGE,
              "withdrawal_message":EVENT,"block_hash":BLOCK,"boc_sha256":hashlib.sha256(MARKER).hexdigest(),
              "nullifier":NULLIFIER,"recipient":RECIPIENT,"token_id":3,"amount_raw":"123"}
        data.update(overrides)
        raw=json.dumps(data).encode()
        self.binding.write_bytes(raw)
        return ["--binding",str(self.binding),"--binding-sha256",hashlib.sha256(raw).hexdigest(),"--payout-tx",PAYOUT]

    def test_exact_shellnet_causal_path(self):
        x=self.cli()
        self.assertEqual(x["status"],"withdrawal_candidate_observed")
        self.assertEqual(x["evidence"]["block_hash"],BLOCK)
        self.assertEqual(len(self.node.calls),4)
        self.assertTrue(all("query" in z for z in self.node.calls))
        self.assertNotIn("payout",x["evidence"])

    def test_not_visible_is_not_failed(self):
        self.node.shell.pop(SOURCE)
        self.assertEqual(self.cli()["status"],"source_transaction_not_observed")

    def test_second_block_wrong_source(self):
        self.node.shell[EVENT]["src_transaction"]["id"]=SOURCE
        self.assertIn("source mismatch",self.cli(status=2)["reason"])

    def test_aborted_source_and_bridge_are_distinct(self):
        self.node.shell[SOURCE]["aborted"]=True
        self.assertEqual(self.cli()["status"],"source_transaction_aborted")
        self.node.shell[SOURCE]["aborted"]=False
        self.node.shell[BRIDGE]["aborted"]=True
        self.assertEqual(self.cli()["status"],"bridge_transaction_aborted")

    def test_ambiguous_forward_never_guesses(self):
        self.node.shell[SOURCE]["out_messages"].append({"id":"a"*64,"dst":AN_BRIDGE})
        self.assertIn("ambiguous",self.cli(status=2)["reason"])

    def test_matching_payout_still_depends_on_binding(self):
        r=self.cli(*self.opts())
        self.assertEqual(r["status"],"payout_matches_supplied_binding")
        self.assertEqual(r["evidence"]["payout"]["finality"],"reported_finalized_by_rpc")
        self.assertFalse(r["evidence"]["payout"]["binding_verified_by_tracker"])
        self.assertIsNone(r["evidence"]["payout"]["explorer"])

    def test_missing_receipt_and_failed_receipt(self):
        self.node.receipt=None
        self.assertEqual(self.cli(*self.opts())["status"],"payout_receipt_not_observed")
        self.node.receipt=receipt()|{"status":"0x0"}
        self.assertEqual(self.cli(*self.opts())["status"],"supplied_payout_transaction_reverted")

    def test_amount_match_alone_is_not_link(self):
        self.node.receipt["logs"][0]["topics"][1]="0x"+"a"*64
        r=self.cli(*self.opts())
        self.assertEqual(r["status"],"matching_payout_not_observed_in_receipt")
        self.assertNotIn("payout",r["evidence"])

    def test_wrong_recipient_or_value_rejected(self):
        self.assertIn("payout fields",self.cli(*self.opts(amount_raw="124"),status=2)["reason"])

    def test_unfinalized_and_noncanonical(self):
        self.node.final_height=N-1
        self.assertEqual(self.cli(*self.opts())["evidence"]["payout"]["finality"],"unverified")
        self.node.canonical="0x"+"a"*64
        self.assertEqual(self.cli(*self.opts())["status"],"payout_block_not_canonical_at_rpc")

    def test_wrong_binding_origin_and_wrong_digest(self):
        self.assertIn("withdrawal_message mismatch",self.cli(*self.opts(withdrawal_message="b"*64),status=2)["reason"])
        opts=self.opts()
        opts[3]="0"*64
        self.assertIn("SHA-256 mismatch",self.cli(*opts,status=2)["reason"])

    def test_wrong_chain_rpc_is_refused_before_receipt(self):
        self.node.chain=42161
        self.assertIn("does not report Arbitrum Sepolia",self.cli(*self.opts(),status=2)["reason"])
        self.assertEqual([x.get("method") for x in self.node.calls if "method" in x],["eth_chainId"])

    def test_bound_range_discovers_receipt_but_empty_is_not_failure(self):
        opts=self.opts()[:-2]+["--payout-range",str(N-1),str(N)]
        self.assertEqual(self.cli(*opts)["status"],"payout_matches_supplied_binding")
        filters=next(x["params"][0] for x in self.node.calls if x.get("method")=="eth_getLogs")
        self.assertEqual(filters["topics"],[TOPIC,NULLIFIER])
        self.assertEqual(filters["address"],EVM_BRIDGE)
        self.node.lookup=[]
        self.assertEqual(self.cli(*opts)["status"],"payout_not_observed_in_supplied_range")
        opts[-2]=str(N-256)
        self.assertIn("256 block",self.cli(*opts,status=2)["reason"])

    def test_http_refusal_not_labeled_not_found(self):
        self.node.fail=True
        self.assertEqual(self.cli(status=2)["reason"],"HTTP 403")
        self.assertEqual(len(self.node.calls),1)


class Policy(unittest.TestCase):
    def test_default_and_fixture_constraints(self):
        with self.assertRaises(Invalid):
            validated_url("https://mainnet.ackinacki.org/graphql","https://shellnet.ackinacki.org/graphql",False)
        with self.assertRaises(Invalid):
            validated_url("http://example.org:8080/graphql","",True)
