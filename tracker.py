#!/usr/bin/env python3
"""Read-only tracker for bridge v0.10.0, Shellnet to Arbitrum Sepolia."""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

CHAIN = 421614
SHELL = "https://shellnet.ackinacki.org/graphql"
RPC = "https://arbitrum-sepolia-rpc.publicnode.com"
AN_BRIDGE = "0:" + "1a"*32
EVM_BRIDGE = "0xbd444f65e30a85bcd13cc4f6331efe3bd242cd55"
EVM_DEPLOY = 334946818
SENTINEL = ":" + f"{618:064x}"
TOPIC = "0x88738ab1295650557339cebd9882c9db35ae232be3a8fcb180054213fe0dad92"
HEX = re.compile(r"[a-fA-F0-9]+")
LIMIT = 2*1024*1024
SCOPE = "read-only indexed/RPC evidence; no BOC decoding, proof verification or independent nullifier derivation"


class Invalid(ValueError):
    pass


class Unavailable(RuntimeError):
    pass


def require(ok, why):
    if not ok:
        raise Invalid(why)


def hx(v, width, label, prefix=False):
    require(isinstance(v, str), f"invalid {label}")
    if v.startswith("0x"):
        v = v[2:]
    require(len(v) == width and HEX.fullmatch(v), f"invalid {label}")
    return ("0x" if prefix else "") + v.lower()


def quantity(v, name):
    require(isinstance(v,str) and re.fullmatch(r"0x(?:0|[1-9a-fA-F][a-fA-F0-9]{0,63})",v), f"invalid {name}")
    return int(v,16)


def pair(rows):
    obj = {}
    for k,v in rows:
        require(k not in obj, "duplicate JSON key")
        obj[k] = v
    return obj


def decode(raw):
    def invalid(_):
        raise Invalid("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=pair, parse_constant=invalid)


def validated_url(url, default, fixture):
    if not fixture:
        require(url == default, "only the documented testnet endpoint is allowed without --fixture")
        return url
    u = urllib.parse.urlsplit(url)
    require(u.scheme=="http" and u.hostname and u.port and u.path.startswith("/")
            and u.username is None and u.password is None and not u.query and not u.fragment,
            "fixture URL needs a loopback IP, port and path")
    try:
        require(ipaddress.ip_address(u.hostname).is_loopback, "fixture endpoint is not loopback")
    except ValueError as exc:
        raise Invalid("fixture endpoint must be a loopback IP literal") from exc
    return url


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def post(url, data, fixture):
    handlers = [NoRedirect()]
    if fixture:
        handlers.append(urllib.request.ProxyHandler({}))
    client = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=json.dumps(data).encode(), method="POST",
                                 headers={"Content-Type":"application/json"})
    try:
        with client.open(req, timeout=8) as response:
            raw=response.read(LIMIT+1)
    except urllib.error.HTTPError as error:
        raise Unavailable(f"HTTP {error.code}") from error
    except (urllib.error.URLError, OSError, TimeoutError) as error:
        raise Unavailable("connection unavailable") from error
    require(len(raw)<=LIMIT,"response exceeded size limit")
    answer=decode(raw)
    require(isinstance(answer,dict),"invalid response")
    return answer


def gql(url, field, key, selection, fixture):
    tx=hx(key,64,"lookup hash")
    query=f'{{blockchain{{{field}(hash:"{tx}"){{{selection}}}}}}}'
    result=post(url,{"query":query},fixture)
    require(not result.get("errors"),"GraphQL refused the query or returned an unsupported shape")
    return result["data"]["blockchain"][field]


def rpc(url, method, params, fixture):
    require(method in {"eth_chainId","eth_getTransactionReceipt","eth_getBlockByNumber","eth_getLogs"},
            "unsupported or mutating RPC method")
    out = post(url,{"jsonrpc":"2.0","id":1,"method":method,"params":params},fixture)
    require(out.get("jsonrpc")=="2.0" and type(out.get("id")) is int and out["id"]==1
            and not out.get("error") and "result" in out,"RPC refused the query or returned an unsupported shape")
    return out["result"]


def find_dest(rows,destination):
    require(isinstance(rows,list) and len(rows)<=256,"invalid outbound list")
    matches=[hx(m["id"],64,"message ID") for m in rows
             if isinstance(m.get("dst"),str) and m["dst"].lower()==destination]
    require(len(matches)<=1,"multiple messages fit this stage; refusing ambiguous attribution")
    return matches[0] if matches else None


def shellnet(url, source_tx, fixture, proof):
    tx=gql(url,"transaction",source_tx,"id aborted out_messages {id dst}",fixture)
    if tx is None:
        return "source_transaction_not_observed"
    require(hx(tx["id"],64,"source transaction ID")==source_tx and type(tx["aborted"]) is bool,
            "source transaction response identity or status mismatch")
    proof["source_tx"]=source_tx
    if tx["aborted"]:
        return "source_transaction_aborted"
    msg_id=find_dest(tx["out_messages"],AN_BRIDGE)
    if not msg_id:
        return "bridge_forward_not_observed"
    proof["bridge_forward_message"]=msg_id
    msg=gql(url,"message",msg_id,"id dst dst_transaction {id}",fixture)
    if msg is None:
        return "bridge_transaction_not_observed"
    require(hx(msg["id"],64,"bridge message ID")==msg_id and msg["dst"].lower()==AN_BRIDGE,
            "bridge message identity or destination mismatch")
    if msg["dst_transaction"] is None:
        return "bridge_transaction_not_observed"
    bridge_tx=hx(msg["dst_transaction"]["id"],64,"bridge transaction ID")
    tx=gql(url,"transaction",bridge_tx,"id aborted out_messages {id dst}",fixture)
    if tx is None:
        return "bridge_transaction_not_observed"
    require(hx(tx["id"],64,"bridge transaction ID")==bridge_tx and type(tx["aborted"]) is bool,
            "bridge transaction response identity or status mismatch")
    proof["bridge_tx"]=bridge_tx
    if tx["aborted"]:
        return "bridge_transaction_aborted"
    msg_id=find_dest(tx["out_messages"],SENTINEL)
    if not msg_id:
        return "withdrawal_message_not_observed"
    msg=gql(url,"message",msg_id,"id boc dst block_id src_transaction {id block_id}",fixture)
    if msg is None:
        return "withdrawal_message_not_observed"
    require(hx(msg["id"],64,"event message ID")==msg_id and msg["dst"].lower()==SENTINEL
            and hx(msg["src_transaction"]["id"],64,"event source transaction")==bridge_tx,
            "withdrawal candidate identity or source mismatch")
    block_id=hx(msg["block_id"] or msg["src_transaction"]["block_id"],64,"source block hash")
    require(isinstance(msg["boc"],str) and len(msg["boc"])<=128*1024,"invalid candidate BOC")
    data=base64.b64decode(msg["boc"],validate=True)
    require(data.startswith(b"\xb5\xee\x9c\x72") and len(data)>4,"candidate BOC header failed validation")
    proof.update(withdrawal_message=msg_id,block_hash=block_id,boc_sha256=hashlib.sha256(data).hexdigest())
    return "withdrawal_candidate_observed"


def binding(path, digest, evidence):
    with path.open("rb") as f:
        raw = f.read(65537)
    require(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==hx(digest,64,"trusted binding SHA-256"),
            "binding SHA-256 mismatch; use the independently trusted pin")
    doc=decode(raw)
    keys={"schema","chain_id","dst_bridge","source_tx","bridge_tx","withdrawal_message","block_hash",
          "boc_sha256","nullifier","recipient","token_id","amount_raw"}
    require(isinstance(doc,dict) and set(doc)==keys and type(doc["schema"]) is int and doc["schema"]==1,
            "invalid binding envelope")
    require(type(doc["chain_id"]) is int and doc["chain_id"]==CHAIN
            and hx(doc["dst_bridge"],40,"destination bridge",True)==EVM_BRIDGE,
            "binding is not for the supported Sepolia deployment")
    for key in ("source_tx","bridge_tx","withdrawal_message","block_hash","boc_sha256"):
        require(hx(doc[key],64,key)==evidence[key],f"binding {key} mismatch")
    require(type(doc["token_id"]) is int and doc["token_id"] in (1,3),"binding token not supported")
    require(isinstance(doc["amount_raw"],str) and re.fullmatch(r"[1-9][0-9]{0,38}",doc["amount_raw"])
            and int(doc["amount_raw"])<2**128,"invalid binding amount")
    return {"nullifier":hx(doc["nullifier"],64,"withdrawal nullifier",True),
            "recipient":hx(doc["recipient"],40,"recipient",True),"token_id":doc["token_id"],
            "amount_raw":int(doc["amount_raw"])}


def check_chain(url, fixture):
    require(quantity(rpc(url,"eth_chainId",[],fixture),"EVM chain ID")==CHAIN,
            "RPC does not report Arbitrum Sepolia")


def find_payout(url, range_, bound, fixture):
    start,end=range_
    require(EVM_DEPLOY <= start <= end < start+256 and end < 2**64, "use a bounded 1–256 block range after deploy")
    check_chain(url,fixture)
    logs=rpc(url,"eth_getLogs",[{"address":EVM_BRIDGE,"topics":[TOPIC,bound["nullifier"]],
                                "fromBlock":hex(start),"toBlock":hex(end)}],fixture)
    require(isinstance(logs,list) and len(logs)<=1,"ambiguous or invalid payout lookup")
    if not logs:
        return None
    row=logs[0]
    require(hx(row["address"],40,"lookup bridge",True)==EVM_BRIDGE and len(row["topics"])==4
            and hx(row["topics"][0],64,"lookup topic",True)==TOPIC
            and hx(row["topics"][1],64,"lookup nullifier",True)==bound["nullifier"]
            and row.get("removed") in (False,None)
            and start<=quantity(row["blockNumber"],"lookup block")<=end,"RPC lookup returned an out-of-scope log")
    return hx(row["transactionHash"],64,"lookup payout transaction",True)


def check_payout(url, tx, bound, fixture, evidence, chain_checked=False):
    if not chain_checked:
        check_chain(url,fixture)
    result=rpc(url,"eth_getTransactionReceipt",[tx],fixture)
    if result is None:
        return "payout_receipt_not_observed"
    require(hx(result["transactionHash"],64,"receipt transaction hash",True)==tx,"receipt hash mismatch")
    if quantity(result["status"],"receipt status") != 1:
        return "supplied_payout_transaction_reverted"
    number=quantity(result["blockNumber"],"receipt block number")
    require(number>=EVM_DEPLOY,"receipt predates supported deployment")
    block=hx(result["blockHash"],64,"receipt block hash",True)
    require(isinstance(result["logs"],list) and len(result["logs"])<=512,"invalid receipt logs")
    candidates=[]
    for log in result["logs"]:
        if not isinstance(log.get("address"),str) or log["address"].lower()!=EVM_BRIDGE:
            continue
        topics=log.get("topics")
        if not isinstance(topics,list) or not topics or topics[0].lower()!=TOPIC:
            continue
        require(log.get("removed") in (None,False) and len(topics)==4
                and hx(log["transactionHash"],64,"log transaction hash",True)==tx
                and hx(log["blockHash"],64,"log block hash",True)==block
                and quantity(log["blockNumber"],"log block number")==number,"payout log ancestry mismatch")
        if hx(topics[1],64,"log nullifier",True)!=bound["nullifier"]:
            continue
        rec=hx(topics[2],64,"recipient topic")
        token=int(hx(topics[3],64,"token topic"),16)
        body=hx(log["data"],128,"event data")
        require(rec[:24]=="0"*24 and body[64:88]=="0"*24,"invalid padded EVM address")
        require("0x"+rec[24:]==bound["recipient"] and token==bound["token_id"]
                and int(body[:64],16)==bound["amount_raw"],"payout fields do not match bound withdrawal")
        candidates.append(log)
    if not candidates:
        return "matching_payout_not_observed_in_receipt"
    require(len(candidates)==1,"ambiguous matching payout logs")
    evidence["payout"]={"tx":tx,"block":block,"number":number,"binding_verified_by_tracker":False,
                        "explorer":"https://sepolia.arbiscan.io/tx/"+tx if not fixture else None,
                        "finality":"unverified"}
    canonical = rpc(url,"eth_getBlockByNumber",[hex(number),False],fixture)
    if canonical is None or hx(canonical["hash"],64,"canonical block hash",True)!=block:
        return "payout_block_not_canonical_at_rpc"
    require(quantity(canonical["number"],"canonical block number")==number,"canonical block tag mismatch")
    try:
        final = rpc(url,"eth_getBlockByNumber",["finalized",False],fixture)
    except (Unavailable, Invalid, KeyError, TypeError):
        return "payout_matches_supplied_binding"
    if final is not None and quantity(final["number"],"finalized number")>=number:
        evidence["payout"]["finality"]="reported_finalized_by_rpc"
    return "payout_matches_supplied_binding"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tx")
    parser.add_argument("--shellnet",default=SHELL)
    parser.add_argument("--rpc",default=RPC)
    parser.add_argument("--fixture",action="store_true")
    parser.add_argument("--binding",type=Path)
    parser.add_argument("--binding-sha256")
    payout=parser.add_mutually_exclusive_group()
    payout.add_argument("--payout-tx")
    payout.add_argument("--payout-range",nargs=2,type=int,metavar=("START_BLOCK","END_BLOCK"))
    args=parser.parse_args()
    evidence={}
    report={"scope":SCOPE,"mode":"synthetic_loopback" if args.fixture else "testnet_rpc_read_only",
            "evidence":evidence}
    try:
        source=hx(args.tx,64,"source transaction")
        payout_option=args.payout_tx or args.payout_range
        require(sum(x is not None for x in (args.binding,args.binding_sha256,payout_option)) in (0,3),
                "payout checking requires --binding, --binding-sha256 and a payout transaction or range")
        validated_url(args.shellnet,SHELL,args.fixture)
        if payout_option:
            validated_url(args.rpc,RPC,args.fixture)
        stage=shellnet(args.shellnet,source,args.fixture,evidence)
        report["last_shellnet_stage"]=stage
        if stage=="withdrawal_candidate_observed" and args.binding:
            bound=binding(args.binding,args.binding_sha256,evidence)
            if args.payout_tx:
                tx=hx(args.payout_tx,64,"payout transaction",True)
            else:
                tx=find_payout(args.rpc,args.payout_range,bound,args.fixture)
            stage=(check_payout(args.rpc,tx,bound,args.fixture,evidence,chain_checked=bool(args.payout_range))
                   if tx else "payout_not_observed_in_supplied_range")
        report["status"]=stage
    except (ValueError, KeyError, TypeError, AttributeError, OSError, Unavailable) as error:
        report.update(status="INCONCLUSIVE",reason=str(error))
    print(json.dumps(report,indent=2,sort_keys=True))
    return 2 if report["status"]=="INCONCLUSIVE" else 0


if __name__=="__main__":
    sys.exit(main())
