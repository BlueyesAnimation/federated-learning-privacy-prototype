# Federated Learning Privacy Prototype

A laboratory prototype for collaborative training on synthetic data. Three Flutter clients train a small temperature-classification model on locally generated samples. A FastAPI server coordinates rounds and updates the global model.

- [Technical report in English](docs/Federated_Learning_Report_EN.docx)
- [Relatório técnico em português](docs/FedAvg_Report_PT.docx)

## How it works

The client clips its local model delta, adds noise and applies pairwise masks derived using X25519 and HKDF. The server averages the participating clients' deltas with equal weight. The implementation includes mask disclosure for a missing participant and records accuracy and log loss on synthetic validation inputs.

The client displays an experimental RDP-based epsilon estimate. The prototype has no validated end-to-end privacy guarantee. Its simplified registration, HTTP transport and mask-disclosure design are intended for an isolated development environment. The reports describe experimental observations, with no supplied server metrics archive for independently reproducing their learning curves.

## Run the server

In PowerShell, from the repository root:

```powershell
cd server
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open [the API documentation](http://127.0.0.1:8000/docs) to check that the server is running. For the optional accuracy plot, install Matplotlib into the same environment. The API exposes evaluation at `/evaluate`, history at `/metrics/history`, and the accuracy plot at `/metrics/plot.png` after rounds have been recorded.

## Run the Flutter client

In a second PowerShell window at the repository root:

```powershell
cd flutter/federated_temp_client
Copy-Item .env.example .env
flutter pub get
flutter run
```

Set `SERVER_URL` in the local `.env` before running. The app bundles this file as an asset, so its values must be suitable for distribution with a development build. Keep credentials out of it.

| Client setup | Server URL |
| --- | --- |
| Desktop client on the same machine | `http://localhost:8000` |
| Android Studio emulator on the server machine | `http://10.0.2.2:8000` |
| Physical Android device on the same lab network | `http://<server-lan-ip>:8000`. Run Uvicorn with `--host 0.0.0.0` for this setup. |

Run three independent client instances, for example on separate Android emulators or devices. The app registers on launch. Once all three clients are registered, select **Buscar modelo** on each, then **Treinar + DP + Secure + Enviar** on each. Select **Agregar (server)** on one client and confirm that the global model version advances. The server saves local experiment state to `fl_state.json` by default.

The active entry points are `server/main.py` and `flutter/federated_temp_client/lib/main.dart`. The numbered variants are retained as development history.
