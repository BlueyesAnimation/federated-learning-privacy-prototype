from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Set
import time, base64, uuid, secrets, math

app = FastAPI(title="Federated Temp Server (UUID + SecureAgg + DP)")

# -----------------------------
# Config do "modelo toy"
# -----------------------------
GRID_W = 10
GRID_H = 10
MODEL_SIZE = GRID_W * GRID_H

global_weights: List[float] = [0.0] * MODEL_SIZE
global_version: int = 0

metrics_history: List[dict] = []  # [{ts, version, accuracy, logloss}]

import os, json

STATE_PATH = os.environ.get("FL_STATE_PATH", "fl_state.json")
MIN_UPDATES = int(os.environ.get("FL_MIN_UPDATES", "2"))  # tolera dropout (>=2 para manter SecureAgg útil)

def _load_state():
    global global_weights, global_version, metrics_history
    if not os.path.exists(STATE_PATH):
        return
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        w = data.get("weights")
        v = data.get("version")
        if isinstance(w, list) and len(w) == MODEL_SIZE and isinstance(v, int):
            global_weights = [float(x) for x in w]
            global_version = int(v)

        h = data.get("metrics_history", [])
        if isinstance(h, list):
            # mantém apenas entradas válidas
            cleaned = []
            for item in h:
                if isinstance(item, dict) and "version" in item and "accuracy" in item and "logloss" in item:
                    cleaned.append({
                        "ts": float(item.get("ts", time.time())),
                        "version": int(item.get("version")),
                        "accuracy": float(item.get("accuracy")),
                        "logloss": float(item.get("logloss")),
                    })
            metrics_history = cleaned[-500:]
    except Exception:
        # Se falhar, arrancamos com default (demo-friendly)
        pass

def _save_state():
    try:
        with open(STATE_PATH, "w", encoding="utf-8") as f:
            json.dump({"version": global_version, "weights": global_weights, "metrics_history": metrics_history[-500:]}, f)
    except Exception:
        pass

_load_state()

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
# Revelação de masks para tolerância a dropout (round_id -> revealer_id -> missing_id -> mask_vector)
reveal_buffer: Dict[str, Dict[str, Dict[str, List[float]]]] = {}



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



class RevealMasksPayload(BaseModel):
    client_id: str
    base_round_id: str
    # missing_id -> mask vector (length MODEL_SIZE)
    masks: Dict[str, List[float]]

class RevealMasksResponse(BaseModel):
    ok: bool
    error: Optional[str] = None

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

    # Só congelamos quando houver clientes suficientes.
    # Isto evita congelar com 1-2 clientes e ficar preso.
    if len(clients_pubkeys) < REQUIRED_CLIENTS:
        current_round_clients = []
        return

    # Congela exatamente REQUIRED_CLIENTS (primeiros ordenados) para manter determinismo
    current_round_clients = sorted(list(clients_pubkeys.keys()))[:REQUIRED_CLIENTS]


def _start_new_round() -> None:
    """Inicia nova ronda: novo round_id e reinicia participantes.

    Nota (privacidade 2.2):
    - Para reduzir linkage, os clientes usam IDs efémeros por ronda.
      Por isso limpamos registos a cada ronda e forçamos re-register.
    """
    global current_round_id, current_round_clients, clients_pubkeys, clients_tokens
    current_round_id = uuid.uuid4().hex
    current_round_clients = []  # será congelada quando alguém pedir /model

    # Limpa registos por ronda (IDs efémeros)
    clients_pubkeys = {}
    clients_tokens = {}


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



def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + (2.718281828459045 ** (-x)))

def _true_label(x: int, y: int) -> int:
    # Mesmo "shape" do cliente: um quadrado central positivo
    return 1 if (x >= 3 and x <= 6 and y >= 3 and y <= 6) else 0

def _make_validation(seed: int = 1337, n: int = 400) -> List[int]:
    # dataset simples: pares (x,y) achatados para idx
    rng = secrets.SystemRandom(seed)
    idxs = []
    for _ in range(n):
        x = rng.randrange(0, GRID_W)
        y = rng.randrange(0, GRID_H)
        idxs.append(y * GRID_W + x)
    return idxs

VAL_IDXS = _make_validation()


def _evaluate_metrics():
    """Retorna métricas determinísticas no validation set (accuracy + logloss)."""
    correct = 0
    loss = 0.0
    for idx in VAL_IDXS:
        x = idx % GRID_W
        y = idx // GRID_W
        y_true = _true_label(x, y)
        p = _sigmoid(global_weights[idx])
        y_hat = 1 if p >= 0.5 else 0
        if y_hat == y_true:
            correct += 1
        eps = 1e-9
        p2 = min(max(p, eps), 1 - eps)
        loss += -(y_true * (math.log(p2)) + (1 - y_true) * (math.log(1 - p2)))
    n = len(VAL_IDXS)
    return {"accuracy": correct / n, "logloss": loss / n}


@app.get("/evaluate")
def evaluate():
    """Avalia o modelo global num validation set fixo (para provar melhoria round-a-round)."""
    met = _evaluate_metrics()
    return {"ok": True, "version": global_version, **met}



@app.get("/metrics/history")
def metrics_history_api():
    """Histórico das métricas (para gráficos e prova de convergência)."""
    return {"ok": True, "items": metrics_history[-500:]}

@app.get("/metrics/plot.png")
def metrics_plot_png():
    """Gráfico PNG (accuracy + logloss) usando matplotlib, se disponível."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from io import BytesIO
        from fastapi.responses import Response
    except Exception:
        raise HTTPException(status_code=503, detail="matplotlib_not_available")

    items = metrics_history[-500:]
    if not items:
        raise HTTPException(status_code=404, detail="no_metrics")

    xs = [it["version"] for it in items]
    acc = [it["accuracy"] for it in items]
    loss = [it["logloss"] for it in items]

    fig1 = plt.figure()
    plt.plot(xs, acc)
    plt.xlabel("Global version")
    plt.ylabel("Accuracy")
    buf = BytesIO()
    fig1.savefig(buf, format="png", bbox_inches="tight", dpi=160)
    plt.close(fig1)
    png1 = buf.getvalue()

    # se quiseres os dois num só, basta concatenar? aqui devolvemos só accuracy para simplicidade
    return Response(content=png1, media_type="image/png")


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



@app.post("/reveal_masks", response_model=RevealMasksResponse)
def reveal_masks(payload: RevealMasksPayload, authorization: Optional[str] = Header(default=None)):
    """Clientes sobreviventes revelam masks relativas a clientes em falta (dropout recovery simplificado)."""
    _freeze_round_clients_if_needed()

    if payload.client_id not in clients_pubkeys:
        raise HTTPException(status_code=403, detail="client_id not registered")
    _require_auth(payload.client_id, authorization)

    if payload.base_round_id != current_round_id:
        return RevealMasksResponse(ok=False, error="stale_round")

    vb = updates_buffer.get(current_round_id, {})
    if payload.client_id not in vb:
        return RevealMasksResponse(ok=False, error="must_submit_update_first")

    # valida masks
    for mid, vec in payload.masks.items():
        if len(vec) != MODEL_SIZE:
            raise HTTPException(status_code=400, detail=f"mask for {mid} must have length {MODEL_SIZE}")

    rb = reveal_buffer.setdefault(current_round_id, {})
    per_client = rb.setdefault(payload.client_id, {})
    per_client.update(payload.masks)

    return RevealMasksResponse(ok=True)


@app.post("/aggregate", response_model=AggregateResponse)
def aggregate():
    """
    Agrega a ronda atual com tolerância a dropout (2.1) e persistência (3.3).

    Fluxo:
    1) Espera pelo menos MIN_UPDATES updates.
    2) Se houver clientes em falta, pede aos sobreviventes que revelem as masks relativas aos missing
       via /reveal_masks (dropout recovery simplificado).
    3) Quando as revelações forem suficientes, remove as masks extra, agrega, salva estado e abre nova ronda.
    """
    global global_weights, global_version, metrics_history

    _freeze_round_clients_if_needed()

    if len(current_round_clients) != REQUIRED_CLIENTS:
        return AggregateResponse(
            ok=False,
            error="not_ready_round_clients",
            have=len(current_round_clients),
            need=REQUIRED_CLIENTS,
            missing=[],
            round_clients=current_round_clients,
        )

    vb = updates_buffer.get(current_round_id, {})
    have = len(vb)
    need = len(current_round_clients)

    missing = sorted(list(set(current_round_clients) - set(vb.keys())))

    if have < MIN_UPDATES:
        return AggregateResponse(ok=False, error="not_enough_updates", have=have, need=MIN_UPDATES, missing=missing)

    # soma inicial dos masked deltas recebidos
    received_clients = sorted(list(vb.keys()))
    sum_masked = [0.0] * MODEL_SIZE
    for cid in received_clients:
        d = vb[cid]
        for i in range(MODEL_SIZE):
            sum_masked[i] += d[i]

    # Se há missing, precisamos de revelações de masks de TODOS os recebidos para CADA missing
    if missing:
        rb = reveal_buffer.get(current_round_id, {})
        # verificar completude
        for revealer in received_clients:
            per = rb.get(revealer, {})
            for mid in missing:
                if mid not in per:
                    return AggregateResponse(
                        ok=False,
                        error="need_mask_reveals",
                        have=have,
                        need=len(received_clients),
                        missing=missing,
                        round_clients=current_round_clients,
                    )

        # remover masks extra que não cancelaram por causa dos dropouts
        for revealer in received_clients:
            per = rb[revealer]
            for mid in missing:
                mask = per[mid]
                # sinal igual ao cliente (mesma regra do Flutter)
                sign = 1.0 if (revealer < mid) else -1.0
                for i in range(MODEL_SIZE):
                    sum_masked[i] -= sign * mask[i]

    # agora as masks restantes (entre recebidos) cancelam, logo sum_masked = soma dos deltas reais dos recebidos
    denom = float(len(received_clients))
    mean_delta = [x / denom for x in sum_masked]
    global_weights = [global_weights[i] + mean_delta[i] for i in range(MODEL_SIZE)]
    global_version += 1
    met = _evaluate_metrics()
    metrics_history.append({"ts": time.time(), "version": global_version, **met})
    _save_state()

    # nova ronda (privacidade 2.2: limpa registos)
    old_round_id = current_round_id
    _start_new_round()

    # limpa buffers antigos
    updates_buffer.pop(old_round_id, None)
    reveal_buffer.pop(old_round_id, None)
    round_nonces_used.pop(old_round_id, None)

    _freeze_round_clients_if_needed()

    return AggregateResponse(
        ok=True,
        new_version=global_version,
        new_round_id=current_round_id,
        round_clients=current_round_clients,
    )
