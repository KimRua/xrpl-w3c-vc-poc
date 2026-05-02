import json
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_DEVNET_URL = "https://s.devnet.rippletest.net:51234"
TESTNET_URL = "https://s.altnet.rippletest.net:51234"
DEFAULT_DID_DOC_BASE_URL = "http://127.0.0.1:8765"


@dataclass(frozen=True)
class AppConfig:
    json_rpc_url: str = DEFAULT_DEVNET_URL
    network_name: str = "devnet"
    issuer_seed: str | None = None
    holder_seed: str | None = None
    did_doc_base_url: str = DEFAULT_DID_DOC_BASE_URL
    allow_mainnet_env: bool = False
    faucet_host: str | None = None
    seeds_path: Path = Path(".poc-seeds.json")


def load_config(
    *,
    json_rpc_url: str | None = None,
    network_name: str | None = None,
    did_doc_base_url: str | None = None,
) -> AppConfig:
    load_dotenv()
    selected_network = network_name or os.getenv("XRPL_NETWORK_NAME", "devnet")
    default_url = TESTNET_URL if selected_network == "testnet" else DEFAULT_DEVNET_URL
    return AppConfig(
        json_rpc_url=json_rpc_url or os.getenv("XRPL_JSON_RPC_URL", default_url),
        network_name=selected_network,
        issuer_seed=os.getenv("XRPL_ISSUER_SEED"),
        holder_seed=os.getenv("XRPL_HOLDER_SEED"),
        did_doc_base_url=did_doc_base_url or os.getenv("DID_DOC_BASE_URL", DEFAULT_DID_DOC_BASE_URL),
        allow_mainnet_env=os.getenv("ALLOW_MAINNET") == "1",
        faucet_host=os.getenv("XRPL_FAUCET_HOST"),
    )


def read_seed_file(path: Path) -> dict[str, str] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def write_seed_file(path: Path, issuer_seed: str, holder_seed: str) -> None:
    path.write_text(
        json.dumps({"issuer_seed": issuer_seed, "holder_seed": holder_seed}, indent=2),
        encoding="utf-8",
    )
