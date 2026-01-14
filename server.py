import argparse
import asyncio
import base64
import json
import logging
import os
import secrets
import struct
from typing import Dict

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from noise.connection import NoiseConnection, Keypair


LOG = logging.getLogger("noise-tdx-server")


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return "{}"


def _x25519_private_bytes() -> bytes:
    key = X25519PrivateKey.generate()
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _x25519_public_bytes(private_bytes: bytes) -> bytes:
    key = X25519PrivateKey.from_private_bytes(private_bytes)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _tdx_quote(report_data: bytes) -> bytes:
    report_data = report_data.ljust(64, b"\x00")
    entry = f"/sys/kernel/config/tsm/report/entry{secrets.randbelow(1 << 31)}"
    os.mkdir(entry)
    try:
        with open(f"{entry}/inblob", "wb") as handle:
            handle.write(report_data)
        with open(f"{entry}/outblob", "rb") as handle:
            return handle.read()
    finally:
        try:
            os.rmdir(entry)
        except OSError:
            pass


def _ita_attest(quote: bytes, ita_url: str, ita_api_key: str) -> str:
    payload = {"quote": base64.b64encode(quote).decode("ascii")}
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "x-api-key": ita_api_key,
    }
    response = httpx.post(
        f"{ita_url.rstrip('/')}/appraisal/v1/attest",
        json=payload,
        headers=headers,
        timeout=10.0,
    )
    response.raise_for_status()
    return response.json()["token"]


def build_attestation_payload(public_key: bytes) -> Dict[str, str]:
    use_tdx = os.environ.get("USE_TDX") == "1"
    ita_url = os.environ.get("ITA_URL")
    ita_api_key = os.environ.get("ITA_API_KEY")

    manifest = _read_text("/run/confer/manifest.json")
    manifest_bundle = _read_text("/run/confer/manifest.bundle.json")

    if use_tdx and os.path.exists("/sys/kernel/config/tsm/report/"):
        try:
            quote = _tdx_quote(public_key + b"\x00" * 32)
            if ita_url and ita_api_key:
                attestation = _ita_attest(quote, ita_url, ita_api_key)
            else:
                attestation = "quote:" + base64.b64encode(quote).decode("ascii")
            platform = "TDX"
        except Exception as exc:  # pragma: no cover - demo fallback
            LOG.warning("TDX attestation failed, falling back: %s", exc)
            platform = "MOCK"
            attestation = "mock"
    else:
        platform = "MOCK"
        attestation = "mock"

    return {
        "platform": platform,
        "attestation": attestation,
        "manifest": manifest,
        "manifestBundle": manifest_bundle,
    }


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = struct.unpack(">I", header)[0]
    return await reader.readexactly(length)


async def _write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


def _make_noise_responder(static_private: bytes) -> NoiseConnection:
    noise = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
    noise.set_as_responder()
    noise.set_keypair_from_private_bytes(Keypair.STATIC, static_private)
    noise.start_handshake()
    return noise


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, static_private: bytes) -> None:
    peer = writer.get_extra_info("peername")
    LOG.info("Connection from %s", peer)
    noise = _make_noise_responder(static_private)
    public_key = _x25519_public_bytes(static_private)
    attestation_payload = build_attestation_payload(public_key)

    try:
        msg1 = await _read_frame(reader)
        noise.read_message(msg1)

        msg2 = noise.write_message(json.dumps(attestation_payload).encode("utf-8"))
        await _write_frame(writer, msg2)

        msg3 = await _read_frame(reader)
        noise.read_message(msg3)

        if not noise.handshake_finished:
            raise RuntimeError("Noise handshake did not finish")

        ciphertext = await _read_frame(reader)
        plaintext = noise.read_message(ciphertext)
        LOG.info("Received: %s", plaintext.decode("utf-8", errors="replace"))

        response = f"echo: {plaintext.decode('utf-8', errors='replace')}".encode("utf-8")
        await _write_frame(writer, noise.write_message(response))
    except asyncio.IncompleteReadError:
        LOG.info("Client closed connection")
    except Exception as exc:  # pragma: no cover - demo logging
        LOG.warning("Connection error: %s", exc)
    finally:
        writer.close()
        await writer.wait_closed()
        LOG.info("Connection closed")


async def run_server(host: str, port: int) -> None:
    static_private = _x25519_private_bytes()
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, static_private), host, port
    )
    addr = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    LOG.info("Listening on %s", addr)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="Noise TDX demo server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(run_server(args.host, args.port))
    except KeyboardInterrupt:
        LOG.info("Server stopped")


if __name__ == "__main__":
    main()
