# noise-tdx-example

Minimal client/server demo of a Noise_XX handshake with an attestation payload
in the server's first handshake response. This mirrors the basic flow used by
confer-proxy, but runs over a simple TCP framing layer.

This example optionally generates a TDX quote via the TSM configfs interface
and can call Intel Trust Authority (ITA) if credentials are provided.

## Requirements

- Python 3.11+

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Terminal 1
python server.py --host 127.0.0.1 --port 9000

# Terminal 2
python client.py --host 127.0.0.1 --port 9000 --message "hello"
```

## Optional: TDX + ITA

If running inside a TDX guest with TSM configfs, set:

```bash
export USE_TDX=1
export ITA_URL="https://<ita-host>"
export ITA_API_KEY="..."
```

If `USE_TDX=1` is set but ITA credentials are missing, the server will embed the
base64 quote as `attestation` with a `quote:` prefix for demo purposes.

## Files

- `server.py`: Noise responder that sends attestation payload in handshake msg2
- `client.py`: Noise initiator that prints the attestation payload
- `requirements.txt`: Python dependencies
