"""Fixed local ephemeral EVM fixture. No RPC, real chain, or customer source."""
import json
import pathlib
import re
import sys
from eth_tester import EthereumTester, PyEVMBackend
from eth_utils import keccak

def main():
    code = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
    if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){1,24576}", code):
        raise ValueError("invalid enrolled bytecode")
    evm = EthereumTester(backend=PyEVMBackend())
    account = evm.get_accounts()[0]
    tx = evm.send_transaction({"from": account, "gas": 2000000, "data": "0x"+code})
    receipt = evm.get_transaction_receipt(tx)
    if receipt["status"] != 1 or not receipt["contract_address"]:
        raise ValueError("local creation failed")
    data = keccak(text="probe(uint256,uint256)")[:4] + (7).to_bytes(32,"big") + (3).to_bytes(32,"big")
    raw = evm.call({"from": account, "to": receipt["contract_address"], "gas": 100000, "data": "0x"+data.hex()})
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", raw):
        raise ValueError("unexpected ABI result")
    print(json.dumps({"observed": int(raw,16), "receiptStatus": receipt["status"], "realChainUsed": False}))

if __name__ == "__main__":
    main()
