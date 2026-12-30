#!/usr/bin/env python3
"""Mainnet experiment: deploy the thesis' index contracts, register and move real C2PA manifests,
and race registrations in the public mempool.

Everything that spends ETH asks first and shows the estimated cost. Private keys are made here,
stored encrypted with a password you choose (keys/), and never leave this computer.

  python kit.py setup      make the two research accounts (registrant and attacker)
  python kit.py status     balances, current fees, estimated cost of the remaining steps
  python kit.py run        do every step in order (can be stopped and run again; done steps are skipped)
  python kit.py report     summarise run/ into run/summary.json
  python kit.py withdraw ADDRESS   after the experiment, send what is left in both accounts to ADDRESS
                           (for example your exchange's deposit address); asks before sending
  python kit.py verify     publish the source code of the three contracts on Etherscan (needs your
                           own free Etherscan API key; it is asked for and not stored)

Steps of `run`:
  1 deploy     ManifestIndex, ManifestIndexLog, ManifestCommit
  2 register   8 samples x 3 contracts, storage location v1 (checked to be online and to hash right)
  3 update     move every sample to storage location v2 (version 2)
  4 fund       send a little ETH from the registrant to the attacker account
  5 race       the attacker tries to take the victim's key while the victim's registration is pending
  After each step, it waits until the blocks of that step are finalized and records when.

Records (all in run/): txs.jsonl (one line per transaction), deployments.json, race.jsonl,
finality.jsonl, entries/ (registrant-signed entries for ManifestCommit), summary.json.

Options: --config FILE (default config.json), --dev (Anvil's test accounts instead of keys/, for a
dry run on a local fork), --yes (do not ask; only with --dev).
Needs: web3 7 or later (pip install -r ../requirements-mainnet.txt).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address
from web3 import Web3

HERE = Path(__file__).resolve().parent
RUN = HERE / "run"
KEYS = HERE / "keys"
GWEI = 10 ** 9
STEPS = ["deploy", "register", "update", "fund", "race"]
GAS = {"deploy:ManifestIndex": 500_000, "deploy:ManifestIndexLog": 350_000, "deploy:ManifestCommit": 250_000,
       "register:ManifestIndex": 230_000, "register:ManifestIndexLog": 120_000, "commit": 120_000,
       "update:ManifestIndex": 120_000, "update:ManifestIndexLog": 80_000, "transfer": 21_000}
FUND_ATTACKER_ETH = 0.002
RACES = ([("index_high", 0.5)] * 6 + [("index_high", 3.0)] * 6 + [("index_low", 0.5)] * 4
         + [("commit", 0.5)] * 3)


# ------------------------------------------------------------------ helpers
def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def jdump(path: Path, obj):
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def append(path: Path, row: dict):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def artifact(name: str) -> dict:
    return json.loads((HERE / "artifacts" / f"{name}.json").read_text(encoding="utf-8"))


def fetch(url: str, timeout=20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "c2pa-manifest-index-eval/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def make_body(owner: str, salt: bytes, version: int, urls, manifest_hash: bytes) -> bytes:
    """The registrant-signed entry of the thesis (py/signed_entry.py), byte for byte."""
    key = keccak(b"\x00" * 12 + bytes.fromhex(owner[2:]) + salt)
    obj = {"key": key.hex(), "owner": to_checksum_address(owner), "salt": salt.hex(),
           "version": version, "urls": list(urls), "manifest_hash": manifest_hash.hex()}
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def salt_of(name: str) -> bytes:
    return keccak(text="c2pa-manifest-index-eval:" + name)


# ------------------------------------------------------------------ chain access
class Net:
    def __init__(self, cfg: dict, dev: bool):
        self.cfg = cfg
        self.w3 = Web3(Web3.HTTPProvider(cfg["rpc_send"], request_kwargs={"timeout": 30}))
        self.w3_alt = Web3(Web3.HTTPProvider(cfg.get("rpc_attacker", cfg["rpc_send"]), request_kwargs={"timeout": 30}))
        cid = self.w3.eth.chain_id
        if cid != cfg["chain_id"]:
            sys.exit(f"chain id {cid} is not the configured {cfg['chain_id']}")
        self.dev = dev

    def fees(self, tip_gwei: float):
        base = self.w3.eth.get_block("latest")["baseFeePerGas"]
        tip = int(tip_gwei * GWEI)
        cap = int(self.cfg["max_fee_gwei"] * GWEI)
        # the limit applies to the network's base fee; the priority fee (tip) is set by the experiment
        if base > cap:
            raise RuntimeError(f"base fee {base / GWEI:.3f} gwei is above the limit max_fee_gwei="
                               f"{self.cfg['max_fee_gwei']}; wait and run again")
        return base, tip, 2 * base + tip

    def build(self, acct, tx: dict, gas: int, tip_gwei: float, nonce=None) -> tuple:
        base, tip, maxfee = self.fees(tip_gwei)
        tx = dict(tx)
        tx.update({"from": acct.address, "chainId": self.cfg["chain_id"], "gas": gas, "type": 2,
                   "maxPriorityFeePerGas": tip, "maxFeePerGas": maxfee,
                   "nonce": self.w3.eth.get_transaction_count(acct.address, "pending") if nonce is None else nonce})
        return acct.sign_transaction(tx), dict(base_fee=base, tip=tip, max_fee=maxfee, gas_limit=gas,
                                               nonce=tx["nonce"])

    def send(self, signed, w3=None) -> tuple:
        w3 = w3 or self.w3
        t0 = time.time()
        h = w3.eth.send_raw_transaction(signed.raw_transaction)
        return "0x" + bytes(h).hex().removeprefix("0x"), t0, time.time()

    def wait(self, txh: str, timeout=900) -> tuple:
        t_end = time.time() + timeout
        while time.time() < t_end:
            try:
                r = self.w3.eth.get_transaction_receipt(txh)
                if r is not None:
                    return r, time.time()
            except Exception:  # not yet known, or a transient RPC error
                pass
            time.sleep(1.0)
        raise TimeoutError(f"{txh} was not included within {timeout} s")

    def record(self, step: str, label: str, signed, meta: dict, w3=None, extra=None) -> dict:
        txh, t_send0, t_send1 = self.send(signed, w3)
        log(f"  sent {label} {txh}")
        r, t_receipt = self.wait(txh)
        blk = self.w3.eth.get_block(r["blockNumber"])
        row = dict(step=step, label=label, tx=txh, sender=r["from"], to=r.get("to"),
                   contract=r.get("contractAddress"), t_send0=t_send0, t_send1=t_send1, t_receipt=t_receipt,
                   block=r["blockNumber"], block_ts=blk["timestamp"], tx_index=r["transactionIndex"],
                   gas_used=r["gasUsed"], effective_gas_price=r["effectiveGasPrice"], status=r["status"], **meta)
        if extra:
            row.update(extra)
        append(RUN / "txs.jsonl", row)
        log(f"  included in block {row['block']} (status {row['status']}, gas {row['gas_used']})")
        return row

    def wait_finalized(self, step: str):
        rows = [r for r in read_jsonl(RUN / "txs.jsonl") if r["step"] == step]
        if not rows:
            return
        done = {r["block"] for r in read_jsonl(RUN / "finality.jsonl")}
        todo = sorted({r["block"] for r in rows} - done)
        if not todo:
            return
        log(f"waiting until blocks {todo[0]}..{todo[-1]} are finalized (usually 13 to 20 minutes)")
        while todo:
            try:
                fin = self.w3.eth.get_block("finalized")["number"]
            except Exception:
                time.sleep(6)
                continue
            now = time.time()
            for b in [b for b in todo if b <= fin]:
                append(RUN / "finality.jsonl", dict(step=step, block=b, finalized_seen=now, finalized_head=fin))
                todo.remove(b)
            if todo:
                time.sleep(6)
        log("  finalized")


# ------------------------------------------------------------------ accounts
def accounts(args) -> tuple:
    if args.dev:
        Account.enable_unaudited_hdwallet_features()
        m = "test test test test test test test test test test test junk"
        return (Account.from_mnemonic(m, account_path="m/44'/60'/0'/0/0"),
                Account.from_mnemonic(m, account_path="m/44'/60'/0'/0/1"))
    files = [KEYS / "registrant.json", KEYS / "attacker.json"]
    if not all(f.exists() for f in files):
        sys.exit("no accounts yet: run  python kit.py setup  first")
    pw = os.environ.get("KIT_PASSWORD") or getpass.getpass("password of the research accounts: ")
    try:
        return tuple(Account.from_key(Account.decrypt(json.loads(f.read_text()), pw)) for f in files)
    except ValueError:
        sys.exit("wrong password")


def cmd_setup(args):
    KEYS.mkdir(exist_ok=True)
    files = [KEYS / "registrant.json", KEYS / "attacker.json"]
    if any(f.exists() for f in files):
        sys.exit("keys/ already has accounts; they are kept as they are")
    print("Choose a password for the two research accounts (at least 10 characters).")
    print("It encrypts the keys in keys/. Without it the keys cannot be used, and nobody can restore it.")
    pw = getpass.getpass("password: ")
    if len(pw) < 10 or pw != getpass.getpass("again: "):
        sys.exit("the passwords differ or are shorter than 10 characters")
    for f, role in zip(files, ("registrant", "attacker")):
        a = Account.create()
        f.write_text(json.dumps(Account.encrypt(a.key, pw)))
        print(f"{role:10s} {a.address}")
    print("\nSend the ETH to the registrant address only. Keep keys/ and the password; never share them.")


# ------------------------------------------------------------------ steps
def plan_gas(step: str) -> int:
    n = len(json.loads((HERE / "samples" / "samples.json").read_text()))
    if step == "deploy":
        return GAS["deploy:ManifestIndex"] + GAS["deploy:ManifestIndexLog"] + GAS["deploy:ManifestCommit"]
    if step == "register":
        return n * (GAS["register:ManifestIndex"] + GAS["register:ManifestIndexLog"] + GAS["commit"])
    if step == "update":
        return n * (GAS["update:ManifestIndex"] + GAS["update:ManifestIndexLog"] + GAS["commit"])
    if step == "fund":
        return GAS["transfer"]
    if step == "race":
        return sum(2 * (GAS["commit"] if k == "commit" else GAS["register:ManifestIndex"]) for k, _ in RACES)
    return 0


def done_steps() -> set:
    st = RUN / "state.json"
    return set(json.loads(st.read_text())["done"]) if st.exists() else set()


def mark_done(step: str):
    d = done_steps() | {step}
    jdump(RUN / "state.json", {"done": sorted(d, key=STEPS.index)})


def contracts(net: Net) -> dict:
    dep = json.loads((RUN / "deployments.json").read_text())
    return {n: net.w3.eth.contract(address=dep[n]["address"], abi=artifact(n)["abi"]) for n in dep}


def step_deploy(net: Net, reg, cfg):
    dep = json.loads((RUN / "deployments.json").read_text()) if (RUN / "deployments.json").exists() else {}
    for name in ("ManifestIndex", "ManifestIndexLog", "ManifestCommit"):
        if name in dep:
            continue
        a = artifact(name)
        c = net.w3.eth.contract(abi=a["abi"], bytecode=a["bytecode"])
        tx = c.constructor().build_transaction({"from": reg.address, "gas": GAS[f"deploy:{name}"],
                                                "maxFeePerGas": 1, "maxPriorityFeePerGas": 1, "nonce": 0})
        signed, meta = net.build(reg, {"data": tx["data"]}, GAS[f"deploy:{name}"], cfg["tip_gwei"])
        row = net.record("deploy", f"deploy {name}", signed, meta, extra=dict(contract_name=name))
        if row["status"] != 1:
            sys.exit(f"deploying {name} failed; see run/txs.jsonl")
        code = net.w3.eth.get_code(row["contract"])
        if "0x" + bytes(code).hex().removeprefix("0x") != a["deployedBytecode"]:
            sys.exit(f"{name}: the code on chain differs from artifacts/{name}.json")
        dep[name] = dict(address=row["contract"], tx=row["tx"], block=row["block"], compiler=a["compiler"],
                         optimizer_runs=a["optimizer"]["runs"], evm_version=a["evmVersion"])
        jdump(RUN / "deployments.json", dep)


def sample_rows(cfg) -> list:
    rows = json.loads((HERE / "samples" / "samples.json").read_text())
    for r in rows:
        r["url_v1"] = f"{cfg['raw_base']}/v1/{r['name']}.c2pa"
        r["url_v2"] = f"{cfg['raw_base']}/v2/{r['name']}.c2pa"
    return rows


def check_online(rows, which: str):
    """The URLs go on chain for good, so they must work before they are registered."""
    for r in rows:
        url = r[f"url_{which}"]
        try:
            b = fetch(url)
        except Exception as e:
            sys.exit(f"cannot fetch {url} ({type(e).__name__}). Upload the repository to GitHub first "
                     f"and check raw_base in config.json.")
        if "0x" + keccak(b).hex() != r["manifest_keccak"]:
            sys.exit(f"{url} does not have the expected content")
    log(f"all {len(rows)} manifests at {which} are online and hash right")


def write_entry(reg, r: dict, version: int, url: str) -> bytes:
    salt = salt_of(r["name"])
    body = make_body(reg.address, salt, version, [url], bytes.fromhex(r["manifest_keccak"][2:]))
    sig = reg.sign_message(encode_defunct(keccak(body))).signature
    d = RUN / "entries"
    d.mkdir(exist_ok=True)
    jdump(d / f"{r['name']}.v{version}.json", {"body": body.decode(), "signature": "0x" + bytes(sig).hex().removeprefix("0x"),
                                                 "key": "0x" + keccak(b"\x00" * 12 + bytes.fromhex(reg.address[2:]) + salt).hex()})
    return body


def step_register(net: Net, reg, cfg, version: int):
    step = "register" if version == 1 else "update"
    rows = sample_rows(cfg)
    which = "v1" if version == 1 else "v2"
    check_online(rows, which)
    c = contracts(net)
    done = {(t["label"]) for t in read_jsonl(RUN / "txs.jsonl") if t["step"] == step and t["status"] == 1}
    for r in rows:
        key, mh, url = bytes.fromhex(r["key"][2:]), bytes.fromhex(r["manifest_keccak"][2:]), r[f"url_{which}"]
        for name in ("ManifestIndex", "ManifestIndexLog"):
            label = f"{step} {name} {r['name']}"
            if label in done:
                continue
            # a run stopped after sending may have left the write on chain without a record
            got = (c[name].functions.get(key).call() if name == "ManifestIndex" else c[name].functions.head(key).call())
            if got[1] == reg.address and got[2] >= version:
                log(f"  {label}: already on chain, skipped")
                continue
            fn = (c[name].functions.register(key, mh, url) if version == 1
                  else c[name].functions.update(key, mh, url, version))
            gas = GAS[f"{step}:{name}"]
            tx = fn.build_transaction({"from": reg.address, "gas": gas, "maxFeePerGas": 1,
                                       "maxPriorityFeePerGas": 1, "nonce": 0})
            signed, meta = net.build(reg, {"to": c[name].address, "data": tx["data"]}, gas, cfg["tip_gwei"])
            net.record(step, label, signed, meta, extra=dict(contract_name=name, sample=r["name"], version=version))
        label = f"{step} ManifestCommit {r['name']}"
        if label not in done:
            body = write_entry(reg, r, version, url)
            ckey = keccak(b"\x00" * 12 + bytes.fromhex(reg.address[2:]) + salt_of(r["name"]))
            if bytes(c["ManifestCommit"].functions.commitmentOf(ckey).call()) == keccak(body):
                log(f"  {label}: already on chain, skipped")
                continue
            tx = c["ManifestCommit"].functions.commit(salt_of(r["name"]), body).build_transaction(
                {"from": reg.address, "gas": GAS["commit"], "maxFeePerGas": 1, "maxPriorityFeePerGas": 1, "nonce": 0})
            signed, meta = net.build(reg, {"to": c["ManifestCommit"].address, "data": tx["data"]}, GAS["commit"],
                                     cfg["tip_gwei"])
            net.record(step, label, signed, meta, extra=dict(contract_name="ManifestCommit", sample=r["name"],
                                                             version=version, body_bytes=len(body)))


def step_fund(net: Net, reg, att, cfg):
    if net.w3.eth.get_balance(att.address) >= Web3.to_wei(FUND_ATTACKER_ETH / 2, "ether"):
        return
    signed, meta = net.build(reg, {"to": att.address, "value": Web3.to_wei(FUND_ATTACKER_ETH, "ether")},
                             GAS["transfer"], cfg["tip_gwei"])
    net.record("fund", "fund attacker", signed, meta)


def step_race(net: Net, reg, att, cfg):
    c = contracts(net)
    done = {r["trial"] for r in read_jsonl(RUN / "race.jsonl")}
    for i, (kind, delay) in enumerate(RACES):
        if i in done:
            continue
        # keep enough in the attacker account for its next transaction even if fees rise
        if net.w3.eth.get_balance(att.address) < Web3.to_wei(0.0008, "ether"):
            signed, meta = net.build(reg, {"to": att.address, "value": Web3.to_wei(0.001, "ether")},
                                     GAS["transfer"], cfg["tip_gwei"])
            net.record("race", "top up attacker", signed, meta)
        log(f"race {i + 1}/{len(RACES)}: {kind}, attacker sends {delay} s after the victim")
        tag = f"race:{i}:{int(time.time())}"
        v_tip = cfg["tip_gwei"]
        a_tip = v_tip * (10 if kind in ("index_high", "commit") else 0.2)
        if kind.startswith("index"):
            key = keccak(text=tag)
            v_url, a_url = f"urn:c2pa-manifest-index-eval:{tag}:victim", f"urn:c2pa-manifest-index-eval:{tag}:attacker"
            gas = GAS["register:ManifestIndex"]
            mk = lambda acct, url: c["ManifestIndex"].functions.register(key, keccak(text=url), url).build_transaction(
                {"from": acct.address, "gas": gas, "maxFeePerGas": 1, "maxPriorityFeePerGas": 1, "nonce": 0})["data"]
            v_data, a_data, to = mk(reg, v_url), mk(att, a_url), c["ManifestIndex"].address
        else:
            salt = keccak(text=tag)
            v_body = make_body(reg.address, salt, 1, [f"urn:c2pa-manifest-index-eval:{tag}:victim"], keccak(text=tag))
            # the attacker copies the victim's salt; the contract derives the key from the sender
            a_body = make_body(att.address, salt, 1, [f"urn:c2pa-manifest-index-eval:{tag}:attacker"], keccak(text=tag + "a"))
            gas = GAS["commit"]
            v_data = c["ManifestCommit"].functions.commit(salt, v_body).build_transaction(
                {"from": reg.address, "gas": gas, "maxFeePerGas": 1, "maxPriorityFeePerGas": 1, "nonce": 0})["data"]
            a_data = c["ManifestCommit"].functions.commit(salt, a_body).build_transaction(
                {"from": att.address, "gas": gas, "maxFeePerGas": 1, "maxPriorityFeePerGas": 1, "nonce": 0})["data"]
            key, to = keccak(b"\x00" * 12 + bytes.fromhex(reg.address[2:]) + salt), c["ManifestCommit"].address
        v_signed, v_meta = net.build(reg, {"to": to, "data": v_data}, gas, v_tip)
        a_signed, a_meta = net.build(att, {"to": to, "data": a_data}, gas, a_tip)
        v_tx, v_t0, _ = net.send(v_signed)
        time.sleep(delay)
        a_tx, a_t0, _ = net.send(a_signed, net.w3_alt)
        out = {}
        for who, txh, t0, meta, signer in (("victim", v_tx, v_t0, v_meta, reg), ("attacker", a_tx, a_t0, a_meta, att)):
            r, tr = net.wait(txh)
            blk = net.w3.eth.get_block(r["blockNumber"])
            row = dict(step="race", label=f"race {i} {who}", tx=txh, sender=signer.address, to=to, contract=None,
                       t_send0=t0, t_send1=t0, t_receipt=tr, block=r["blockNumber"], block_ts=blk["timestamp"],
                       tx_index=r["transactionIndex"], gas_used=r["gasUsed"], effective_gas_price=r["effectiveGasPrice"],
                       status=r["status"], trial=i, kind=kind, delay=delay, **meta)
            append(RUN / "txs.jsonl", row)
            out[who] = row
        if kind.startswith("index"):
            owner = c["ManifestIndex"].functions.get(key).call(
                block_identifier=max(out["victim"]["block"], out["attacker"]["block"]))[1]
            winner = "victim" if owner == reg.address else "attacker" if owner == att.address else "none"
        else:
            cm = c["ManifestCommit"].functions.commitmentOf(key).call(
                block_identifier=max(out["victim"]["block"], out["attacker"]["block"]))
            winner = "victim" if bytes(cm) == keccak(v_body) else "attacker"
        same_block = out["victim"]["block"] == out["attacker"]["block"]
        append(RUN / "race.jsonl", dict(trial=i, kind=kind, delay=delay, key="0x" + key.hex(), winner=winner,
                                        same_block=same_block, victim_tip=v_meta["tip"], attacker_tip=a_meta["tip"],
                                        victim_block=out["victim"]["block"], victim_index=out["victim"]["tx_index"],
                                        attacker_block=out["attacker"]["block"], attacker_index=out["attacker"]["tx_index"],
                                        victim_status=out["victim"]["status"], attacker_status=out["attacker"]["status"]))
        log(f"  winner: {winner} ({'same block' if same_block else 'different blocks'})")


def estimate(net: Net, cfg, steps) -> float:
    base, tip, maxfee = net.fees(cfg["tip_gwei"])
    gas = sum(plan_gas(s) for s in steps)
    return gas, gas * (base + tip) / 1e18, gas * maxfee / 1e18, base


def cmd_status(args, cfg):
    net = Net(cfg, args.dev)
    reg, att = accounts(args)
    todo = [s for s in STEPS if s not in done_steps()]
    gas, now, worst, base = estimate(net, cfg, todo)
    print(f"network chain id {cfg['chain_id']}, base fee {base / GWEI:.4f} gwei, limit {cfg['max_fee_gwei']} gwei")
    print(f"registrant {reg.address}  {Web3.from_wei(net.w3.eth.get_balance(reg.address), 'ether')} ETH")
    print(f"attacker   {att.address}  {Web3.from_wei(net.w3.eth.get_balance(att.address), 'ether')} ETH")
    print(f"steps left: {', '.join(todo) or 'none'}")
    print(f"gas limit of the steps left {gas:,}; cost at the current fee about {now:.6f} ETH, "
          f"at most {worst:.6f} ETH (gas actually used is lower)")


def cmd_run(args, cfg):
    RUN.mkdir(exist_ok=True)
    net = Net(cfg, args.dev)
    reg, att = accounts(args)
    todo = [s for s in STEPS if s not in done_steps()]
    if not todo:
        log("all steps are done; run  python kit.py report")
        return
    gas, now, worst, base = estimate(net, cfg, todo)
    bal = net.w3.eth.get_balance(reg.address) / 1e18
    print(f"chain id {cfg['chain_id']}  base fee {base / GWEI:.4f} gwei  registrant balance {bal:.6f} ETH")
    print(f"steps: {', '.join(todo)}")
    print(f"estimated cost about {now:.6f} ETH (at most {worst:.6f} ETH, plus {FUND_ATTACKER_ETH} ETH moved to the attacker)")
    if bal < worst + FUND_ATTACKER_ETH:
        print("warning: the balance may not be enough if fees rise to the limit")
    if not (args.yes and args.dev):
        if input("type yes to send the transactions: ").strip() != "yes":
            sys.exit("stopped; nothing was sent")
    jdump(RUN / "config_used.json", cfg)
    for s in todo:
        log(f"step {s}")
        if s == "deploy":
            step_deploy(net, reg, cfg)
        elif s == "register":
            step_register(net, reg, cfg, 1)
        elif s == "update":
            step_register(net, reg, cfg, 2)
        elif s == "fund":
            step_fund(net, reg, att, cfg)
        elif s == "race":
            step_race(net, reg, att, cfg)
        net.wait_finalized(s)
        mark_done(s)
    cmd_report(args, cfg)


def cmd_report(args, cfg):
    import statistics as st
    txs = read_jsonl(RUN / "txs.jsonl")
    fin = {r["block"]: r["finalized_seen"] for r in read_jsonl(RUN / "finality.jsonl")}
    out = {"steps": {}, "operations": {}, "race": {}}
    for step in STEPS:
        rows = [t for t in txs if t["step"] == step]
        if not rows:
            continue
        incl = [t["block_ts"] - t["t_send0"] for t in rows]
        rcpt = [t["t_receipt"] - t["t_send0"] for t in rows]
        finl = [fin[t["block"]] - t["block_ts"] for t in rows if t["block"] in fin]
        fee = sum(t["gas_used"] * t["effective_gas_price"] for t in rows) / 1e18
        q = lambda v: dict(n=len(v), min=round(min(v), 1), median=round(st.median(v), 1), max=round(max(v), 1)) if v else None
        out["steps"][step] = dict(txs=len(rows), failed=sum(t["status"] != 1 for t in rows),
                                  send_to_block_s=q(incl), send_to_receipt_s=q(rcpt), block_to_finalized_s=q(finl),
                                  fee_eth=round(fee, 9))
    for t in txs:
        if t["step"] in ("deploy", "register", "update") and t["status"] == 1:
            k = f"{t['step']} {t.get('contract_name')}"
            out["operations"].setdefault(k, []).append(t["gas_used"])
    out["operations"] = {k: dict(n=len(v), median=st.median(v), min=min(v), max=max(v)) for k, v in out["operations"].items()}
    races = read_jsonl(RUN / "race.jsonl")
    for kind in sorted({r["kind"] for r in races}):
        for d in sorted({r["delay"] for r in races if r["kind"] == kind}):
            rs = [r for r in races if r["kind"] == kind and r["delay"] == d]
            out["race"][f"{kind} delay={d}s"] = dict(trials=len(rs), attacker_won=sum(r["winner"] == "attacker" for r in rs),
                                                     same_block=sum(r["same_block"] for r in rs))
    out["total_fee_eth"] = round(sum(t["gas_used"] * t["effective_gas_price"] for t in txs) / 1e18, 9)
    jdump(RUN / "summary.json", out)
    print(json.dumps(out, indent=1, ensure_ascii=False))


def cmd_withdraw(args, cfg):
    net = Net(cfg, args.dev)
    reg, att = accounts(args)
    to = to_checksum_address(args.address)
    for who, acct in (("attacker", att), ("registrant", reg)):
        bal = net.w3.eth.get_balance(acct.address)
        base, tip, maxfee = net.fees(cfg["tip_gwei"])
        value = bal - 21_000 * maxfee
        if value <= 0:
            print(f"{who}: nothing to send")
            continue
        print(f"{who} {acct.address}: send {value / 1e18:.8f} ETH to {to}")
        if input("type yes to send: ").strip() != "yes":
            continue
        signed, meta = net.build(acct, {"to": to, "value": value}, 21_000, cfg["tip_gwei"])
        net.record("withdraw", f"withdraw {who}", signed, meta)


def cmd_verify(args, cfg):
    """Etherscan API V2: verifysourcecode with the Standard JSON input the contracts were compiled from."""
    import urllib.parse
    dep = json.loads((RUN / "deployments.json").read_text())
    key = os.environ.get("ETHERSCAN_API_KEY") or getpass.getpass("Etherscan API key (input is hidden): ")
    base = f"https://api.etherscan.io/v2/api?chainid={cfg['chain_id']}"
    for name, d in dep.items():
        a = artifact(name)
        form = {"apikey": key, "module": "contract", "action": "verifysourcecode", "contractaddress": d["address"],
                "sourceCode": (HERE / "verify" / f"{name}.standard-input.json").read_text(),
                "codeformat": "solidity-standard-json-input", "contractname": f"{a['sourceFile']}:{name}",
                "compilerversion": a["compiler"], "licenseType": "3"}
        req = urllib.request.Request(base, data=urllib.parse.urlencode(form).encode(),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        res = json.loads(urllib.request.urlopen(req, timeout=60).read())
        if res.get("status") != "1":
            print(f"{name}: {res.get('result')}")
            continue
        guid = res["result"]
        for _ in range(30):
            time.sleep(5)
            q = urllib.parse.urlencode({"module": "contract", "action": "checkverifystatus", "guid": guid, "apikey": key})
            st = json.loads(urllib.request.urlopen(f"{base}&{q}", timeout=60).read())
            if "Pending" not in str(st.get("result")):
                break
        print(f"{name} {d['address']}: {st.get('result')}")
        print(f"  https://etherscan.io/address/{d['address']}#code")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["setup", "status", "run", "report", "verify", "withdraw"])
    ap.add_argument("address", nargs="?")
    ap.add_argument("--config", default=str(HERE / "config.json"))
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()
    if args.command == "setup":
        return cmd_setup(args)
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    if "USERNAME" in cfg.get("raw_base", ""):
        sys.exit("set raw_base in config.json to your GitHub repository first")
    if args.command == "withdraw" and not args.address:
        sys.exit("usage: python kit.py withdraw ADDRESS")
    {"status": cmd_status, "run": cmd_run, "report": cmd_report, "verify": cmd_verify,
     "withdraw": cmd_withdraw}[args.command](args, cfg)


if __name__ == "__main__":
    main()
