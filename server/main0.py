from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Set
import time, base64, uuid, secrets

app = FastAPI(title="Federated Temp Server (UUID + SecureAgg + DP)")

# -----------------------------
# Config do "modelo toy"
# -----------------------------
GRID_W = 10
GRID_H = 10
MODEL_SIZE = GRID_W * GRID_H

global_weights: List[float] = [0.0] * MODEL_SIZE
global_version: int = 0

# -----------------------------
# Rondas: round_id e participantes
# -----------------------------
# Quantos dispositivos queremos na ronda (no teu caso: 3 telemóveis)
REQUIRED_CLIENTS = 3

current_round_id: str = uuid.uuid4().hex
current_round_clients: List[str] = []  # congelado no início da ronda

# -----------------------------
# Registos e segurança básica
# -----------------------------
# client_id(UUID) -> pubkey_b64 (X25519 public key)
clients_pubkeys: Dict[str, str] = {}

# client_id -> token (auth simples)
clients_tokens: Dict[str, str] = {}

# Anti-replay por ronda: round_id -> set(nonces)
round_nonces_used: Dict[str, Set[str]] = {}

# Updates por ronda: round_id -> client_id -> masked_delta
updates_buffer: Dict[str, Dict[str, List[float]]] = {}


# -----------------------------
# Payloads
# -----------------------------
class RegisterPayload(BaseModel):
    client_id: str = Field(..., description="UUID do dispositivo (gerado no cliente e guardado localmente).")
    pubkey_b64: str = Field(..., description="X25519 public key (32 bytes) em base64.")

class RegisterResponse(BaseModel):
    ok: bool
    token: Optional[str] = None
    error: Optional[str] = None

class UpdatePayload(BaseModel):
    client_id: str
    base_version: int
    base_round_id: str
    nonce: str
    masked_delta: List[float]

class AggregateResponse(BaseModel):
    ok: bool
    new_version: Optional[int] = None
    new_round_id: Optional[str] = None
    round_clients: Optional[List[str]] = None
    error: Optional[str] = None
    have: Optional[int] = None
    need: Optional[int] = None
    missing: Optional[List[str]] = None


# -----------------------------
# Helpers
# -----------------------------
def _validate_pubkey_b64(pubkey_b64: str) -> None:
    """Valida formato da public key (X25519 = 32 bytes)."""
    try:
        raw = base64.b64decode(pubkey_b64)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid base64")

    if len(raw) != 32:
        raise HTTPException(status_code=400, detail="pubkey must be 32 bytes (X25519) base64")


def _require_auth(client_id: str, authorization: Optional[str]) -> None:
    """Evita spoofing: exige Bearer token emitido em /register."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")

    token = authorization.replace("Bearer ", "", 1).strip()
    expected = clients_tokens.get(client_id)
    if not expected or token != expected:
        raise HTTPException(status_code=401, detail="invalid token")


def _round_state(round_id: str) -> Dict[str, List[float]]:
    return updates_buffer.setdefault(round_id, {})


def _nonce_set(round_id: str) -> Set[str]:
    return round_nonces_used.setdefault(round_id, set())


def _freeze_round_clients_if_needed() -> None:
    """
    Congela a lista de participantes da ronda.

    Secure Aggregation só funciona se TODOS os clientes usarem a MESMA lista.
    Então nós congelamos uma lista (sorted) de clients registados.
    Quem se registar depois entra só na próxima ronda.
    """
    global current_round_clients
    if current_round_clients:
        return

    # Congela os registados neste momento
    current_round_clients = sorted(list(clients_pubkeys.keys()))


def _start_new_round() -> None:
    """Inicia nova ronda: novo round_id e nova lista de round_clients congelada."""
    global current_round_id, current_round_clients
    current_round_id = uuid.uuid4().hex
    current_round_clients = []  # será congelada quando alguém pedir /model


# -----------------------------
# Endpoints
# -----------------------------
@app.get("/model")
def get_model():
    """
    Devolve:
    - modelo global + versão
    - round_id
    - round_clients (congelados)
    """
    _freeze_round_clients_if_needed()

    return {
        "version": global_version,
        "round_id": current_round_id,
        "round_clients": current_round_clients,
        "required_clients": REQUIRED_CLIENTS,
        "registered_clients": len(clients_pubkeys),
        "grid_w": GRID_W,
        "grid_h": GRID_H,
        "weights": global_weights,
        "ts": int(time.time()),
    }


@app.post("/register", response_model=RegisterResponse)
def register(payload: RegisterPayload):
    """
    Regista public key e emite token.

    Nota:
    - Permitimos UUIDs arbitrários (mais privacidade).
    - Não incluímos automaticamente numa ronda já congelada.
      O novo cliente entra na próxima ronda.
    """
    if not payload.client_id or len(payload.client_id) < 8:
        raise HTTPException(status_code=400, detail="client_id invalid")

    _validate_pubkey_b64(payload.pubkey_b64)

    clients_pubkeys[payload.client_id] = payload.pubkey_b64

    token = clients_tokens.get(payload.client_id)
    if not token:
        token = secrets.token_urlsafe(24)
        clients_tokens[payload.client_id] = token

    return RegisterResponse(ok=True, token=token)


@app.get("/clients")
def get_clients():
    """Lista public keys registadas (para clientes calcularem masks)."""
    return {"ok": True, "clients": clients_pubkeys}


@app.get("/status")
def status():
    """
    Observabilidade: mostra o que o servidor sabe.
    Útil para não adivinhar se faltam updates.
    """
    _freeze_round_clients_if_needed()

    vb = updates_buffer.get(current_round_id, {})
    have = len(vb)
    need = len(current_round_clients)

    missing = sorted(list(set(current_round_clients) - set(vb.keys())))

    return {
        "ok": True,
        "version": global_version,
        "round_id": current_round_id,
        "required_clients": REQUIRED_CLIENTS,
        "round_clients": current_round_clients,
        "registered_clients": sorted(list(clients_pubkeys.keys())),
        "updates_received": sorted(list(vb.keys())),
        "have": have,
        "need": need,
        "missing": missing,
    }


@app.post("/update")
def post_update(payload: UpdatePayload, authorization: Optional[str] = Header(default=None)):
    """
    Recebe masked_delta do cliente.

    Proteções:
    - token (anti-spoofing)
    - base_version e base_round_id (anti-stale)
    - nonce único por ronda (anti-replay)
    - recusa update duplicado do mesmo client na ronda
    - recusa se client não fizer parte de round_clients congelados
    """
    _freeze_round_clients_if_needed()

    # cliente tem de estar registado e autenticado
    if payload.client_id not in clients_pubkeys:
        raise HTTPException(status_code=403, detail="client_id not registered")

    _require_auth(payload.client_id, authorization)

    if payload.base_version != global_version:
        return {"ok": False, "error": "stale_model", "server_version": global_version}

    if payload.base_round_id != current_round_id:
        return {"ok": False, "error": "stale_round", "server_round_id": current_round_id}

    if payload.client_id not in current_round_clients:
        return {"ok": False, "error": "not_in_round_clients"}

    if len(payload.masked_delta) != MODEL_SIZE:
        raise HTTPException(status_code=400, detail=f"masked_delta must have length {MODEL_SIZE}")

    # anti-replay
    nonces = _nonce_set(current_round_id)
    if payload.nonce in nonces:
        return {"ok": False, "error": "replay_detected"}
    nonces.add(payload.nonce)

    vb = _round_state(current_round_id)

    # evita sobrescrever / double-submit
    if payload.client_id in vb:
        return {"ok": False, "error": "duplicate_update"}

    vb[payload.client_id] = payload.masked_delta

    return {
        "ok": True,
        "received": len(vb),
        "need": len(current_round_clients),
        "round_id": current_round_id,
    }


@app.post("/aggregate", response_model=AggregateResponse)
def aggregate():
    """
    Agrega a ronda atual.

    Regras:
    - round_clients deve ter exatamente REQUIRED_CLIENTS (ex: 3)
      porque o teu setup está a usar 3 telemóveis.
    - só agrega quando TODOS os round_clients enviaram.
    """
    global global_weights, global_version

    _freeze_round_clients_if_needed()

    if len(current_round_clients) != REQUIRED_CLIENTS:
        return AggregateResponse(
            ok=False,
            error="not_enough_registered_clients_for_round",
            have=len(current_round_clients),
            need=REQUIRED_CLIENTS,
            missing=[],
            round_clients=current_round_clients,
        )

    vb = updates_buffer.get(current_round_id, {})
    have = len(vb)
    need = len(current_round_clients)

    missing = sorted(list(set(current_round_clients) - set(vb.keys())))
    if have < need:
        return AggregateResponse(ok=False, error="not_enough_updates", have=have, need=need, missing=missing)

    # soma dos deltas (já masked, mas as masks cancelam porque round_clients é comum a todos)
    deltas = [vb[cid] for cid in current_round_clients]
    sum_delta = [0.0] * MODEL_SIZE
    for i in range(MODEL_SIZE):
        sum_delta[i] = sum(d[i] for d in deltas)

    mean_delta = [x / need for x in sum_delta]
    global_weights = [global_weights[i] + mean_delta[i] for i in range(MODEL_SIZE)]

    global_version += 1

    # nova ronda
    old_round_id = current_round_id
    _start_new_round()

    # limpa buffers antigos
    updates_buffer.pop(old_round_id, None)
    round_nonces_used.pop(old_round_id, None)

    # devolve info para facilitar debug
    _freeze_round_clients_if_needed()

    return AggregateResponse(
        ok=True,
        new_version=global_version,
        new_round_id=current_round_id,
        round_clients=current_round_clients,
    )