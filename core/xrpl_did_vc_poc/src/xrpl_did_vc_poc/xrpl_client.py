import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from xrpl.clients import JsonRpcClient
from xrpl.transaction import submit_and_wait
from xrpl.wallet import Wallet, generate_faucet_wallet

from .config import AppConfig, read_seed_file, write_seed_file

MAINNET_HOST_MARKERS = ("xrplcluster.com", "s1.ripple.com", "s2.ripple.com")


@dataclass
class XrplContext:
    client: JsonRpcClient
    issuer_wallet: Wallet
    holder_wallet: Wallet


def make_client(url: str) -> JsonRpcClient:
    client = JsonRpcClient(url)
    setattr(client, "_poc_json_rpc_url", url)
    return client


def is_mainnet_url(url: str) -> bool:
    lowered = url.lower()
    return any(marker in lowered for marker in MAINNET_HOST_MARKERS)


def enforce_mainnet_policy(url: str, allow_mainnet_env: bool, allow_mainnet_flag: bool) -> None:
    if not is_mainnet_url(url):
        return
    if not allow_mainnet_env:
        raise SystemExit("Refusing to connect to XRPL Mainnet. Set ALLOW_MAINNET=1 only if you understand the risk.")
    if not allow_mainnet_flag:
        raise SystemExit("Mainnet URL configured. Re-run with --allow-mainnet to acknowledge the risk.")
    print("WARNING: XRPL Mainnet access was explicitly enabled. Real funds and persistent state may be affected.")


def _wallet_from_seed(seed: str) -> Wallet:
    return Wallet.from_seed(seed)


def _wallet_seed(wallet: Wallet) -> str:
    seed = getattr(wallet, "seed", None) or getattr(wallet, "private_key", None)
    if not seed:
        raise RuntimeError("xrpl-py Wallet did not expose a seed for persistence")
    return str(seed)


def load_or_create_wallets(
    client: JsonRpcClient,
    config: AppConfig,
    *,
    use_existing_seeds: bool = True,
    reset_seeds: bool = False,
) -> tuple[Wallet, Wallet]:
    seed_file = Path(config.seeds_path)
    if reset_seeds and seed_file.exists():
        seed_file.unlink()

    if config.issuer_seed and config.holder_seed:
        issuer = _wallet_from_seed(config.issuer_seed)
        holder = _wallet_from_seed(config.holder_seed)
    elif use_existing_seeds and (saved := read_seed_file(seed_file)):
        issuer = _wallet_from_seed(saved["issuer_seed"])
        holder = _wallet_from_seed(saved["holder_seed"])
    else:
        faucet_kwargs: dict[str, Any] = {}
        if config.faucet_host:
            faucet_kwargs["faucet_host"] = config.faucet_host
        print("Generating and funding Devnet/Testnet wallets with the faucet...")
        issuer = generate_faucet_wallet(client, **faucet_kwargs)
        holder = generate_faucet_wallet(client, **faucet_kwargs)
        write_seed_file(seed_file, _wallet_seed(issuer), _wallet_seed(holder))
        print(f"Saved generated test/devnet seeds to {seed_file}. Keep this file out of git.")

    print(f"Issuer XRPL address: {issuer.address}")
    print(f"Holder XRPL address: {holder.address}")
    return issuer, holder


def _response_to_dict(response: Any) -> dict[str, Any]:
    if isinstance(response, dict):
        return response
    result = getattr(response, "result", None)
    if isinstance(result, dict):
        return result
    to_dict = getattr(response, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, dict):
            return data.get("result", data)
    return {"raw_response": repr(response)}


def get_tx_result(response: Any) -> str:
    data = _response_to_dict(response)
    meta = data.get("meta") or data.get("metaData") or {}
    return str(
        meta.get("TransactionResult")
        or data.get("engine_result")
        or data.get("engineResult")
        or data.get("transaction_result")
        or ""
    )


def detect_tem_disabled(response: Any) -> bool:
    blob = json.dumps(_response_to_dict(response), default=str)
    return "temDISABLED" in blob


def _print_tem_guidance(label: str) -> None:
    if label == "DIDSet":
        print("The selected XRPL network does not have the required DID amendment enabled.")
    elif label in {"CredentialCreate", "CredentialAccept", "CredentialDelete"}:
        print(
            "The selected XRPL network does not have the required Credentials amendment enabled. "
            "Try Devnet or another network where Credentials is enabled."
        )


def assert_tes_success(response: Any, label: str) -> dict[str, Any]:
    data = _response_to_dict(response)
    result = get_tx_result(data)
    if result == "tesSUCCESS":
        return data
    if detect_tem_disabled(data):
        _print_tem_guidance(label)
        raise SystemExit(2)
    raise RuntimeError(f"{label} failed with result={result or 'unknown'} response={json.dumps(data, indent=2, default=str)}")


def submit_tx(client: JsonRpcClient, tx: Any, wallet: Wallet, label: str) -> dict[str, Any]:
    try:
        response = submit_and_wait(tx, client, wallet)
    except Exception as exc:
        if "temDISABLED" in str(exc):
            _print_tem_guidance(label)
            raise SystemExit(2) from exc
        raise
    return assert_tes_success(response, label)


def tx_hash(response: dict[str, Any]) -> str:
    return str(response.get("hash") or response.get("tx_json", {}).get("hash") or response.get("transaction", {}).get("hash") or "")
