import argparse
import asyncio
import json
import logging
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from noise.connection import NoiseConnection, Keypair


LOG = logging.getLogger("noise-tdx-client")


def _x25519_private_bytes() -> bytes:
    key = X25519PrivateKey.generate()
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _make_noise_initiator(static_private: bytes) -> NoiseConnection:
    noise = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
    noise.set_as_initiator()
    noise.set_keypair_from_private_bytes(Keypair.STATIC, static_private)
    noise.start_handshake()
    return noise


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = struct.unpack(">I", header)[0]
    return await reader.readexactly(length)


async def _write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


async def run_client(host: str, port: int, message: str) -> None:
    reader, writer = await asyncio.open_connection(host, port)
    noise = _make_noise_initiator(_x25519_private_bytes())

    try:
        msg1 = noise.write_message(b"")
        await _write_frame(writer, msg1)

        msg2 = await _read_frame(reader)
        payload = noise.read_message(msg2)
        attestation = json.loads(payload.decode("utf-8"))
        LOG.info("Attestation payload: %s", attestation)

        msg3 = noise.write_message(b"")
        await _write_frame(writer, msg3)

        ciphertext = noise.write_message(message.encode("utf-8"))
        await _write_frame(writer, ciphertext)

        response_ciphertext = await _read_frame(reader)
        response_plaintext = noise.read_message(response_ciphertext)
        LOG.info("Response: %s", response_plaintext.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


def main() -> None:
    parser = argparse.ArgumentParser(description="Noise TDX demo client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--message", default="hello")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(run_client(args.host, args.port, args.message))


if __name__ == "__main__":
    main()
