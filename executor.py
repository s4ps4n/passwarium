"""Isolated Streamable HTTP MCP executor. No vault or owner credentials."""

import asyncio
import base64
import codecs
import hashlib
import hmac
import json
import logging
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import asyncssh
import httpx
from jwcrypto import jwe, jwk
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP


def public(key):
    return "".join(key.export_to_pem().decode().splitlines()[1:-1])


def keygen(path):
    key = jwk.JWK.generate(kty="RSA", size=3072)
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
    ) as f:
        f.write(key.export_to_pem(private_key=True, password=None))
    print("PW_HERMES_SPKI=" + public(key))
    print("SHA256:", hashlib.sha256(public(key).encode()).hexdigest())


class Agents:
    async def verify_token(self, token):
        for name, value in agents.items():
            if hmac.compare_digest(token.encode(), value.encode()):
                return AccessToken(token=token, client_id=name, scopes=["ssh"])
        return None


class StrictMCP(FastMCP):
    async def call_tool(self, name, arguments):
        # FastMCP otherwise silently drops unrecognised destination overrides.
        schemas = await self.list_tools()
        schema = next((t.inputSchema for t in schemas if t.name == name), {})
        if arguments.keys() - schema.get("properties", {}).keys():
            raise ValueError("Unexpected argument")
        return await super().call_tool(name, arguments)


mcp = StrictMCP(
    "Passwarium",
    stateless_http=True,
    json_response=True,
    log_level="WARNING",
    token_verifier=Agents(),
    auth=AuthSettings(
        validate_token_resource=False,
        resource_server_url="http://127.0.0.1:8000/mcp",
        issuer_url="https://localhost",
        required_scopes=["ssh"],
    ),
)
sessions = {}
opening = {}


async def api(op, **payload):
    try:
        async with asyncio.timeout(4):
            async with httpx.AsyncClient(trust_env=False) as client:
                response = await client.post(
                    url + "/" + op,
                    json=payload,
                    headers={"Authorization": "Bearer " + token},
                )
                response.raise_for_status()
                return response.json()
    except Exception:
        raise ValueError("Resource unavailable or access denied") from None


def agent():
    return get_access_token().client_id


class Pinned(asyncssh.SSHClient):
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint

    def validate_host_public_key(self, host, addr, port, key):
        return hmac.compare_digest(key.get_fingerprint("sha256"), self.fingerprint)


class Reader:
    """Hold only a possible password prefix across successive reads."""

    def __init__(self, stream, secret):
        self.stream, self.secret, self.tail = stream, secret, b""
        self.lock = asyncio.Lock()
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    async def read(self, wait):
        async with self.lock:
            try:
                chunk = await asyncio.wait_for(self.stream.read(32768), wait)
            except TimeoutError:
                return "", False
            data = (self.tail + chunk).replace(self.secret, b"***")
            self.tail = b""
            if chunk:
                for n in range(min(len(self.secret) - 1, len(data)), 0, -1):
                    if data.endswith(self.secret[:n]):
                        data, self.tail = data[:-n], data[-n:]
                        break
            return self.decoder.decode(data, final=not chunk), not chunk


class Session:
    def __init__(self, rid, owner, conn, password, ttl):
        self.id, self.owner, self.conn = rid, owner, conn
        self.secret = password.encode()
        self.until = time.monotonic() + ttl
        self.channels = {}
        self.sftp = None
        self.lock = asyncio.Lock()

    def attach(self, proc):
        number = len(self.channels)
        self.channels[number] = (
            proc,
            Reader(proc.stdout, self.secret),
            Reader(proc.stderr, self.secret),
        )
        return number

    async def files(self):
        async with self.lock:
            if self.sftp is None:
                self.sftp = await self.conn.start_sftp_client()
            return self.sftp

    async def finish(self, reason):
        if sessions.pop(self.id, None) is None:
            return
        self.conn.abort()
        try:
            await api("close", id=self.id, agent=self.owner, reason=reason)
        except ValueError:
            pass

    async def watch(self):
        reason = "disconnected"
        try:
            async with asyncio.timeout_at(
                asyncio.get_running_loop().time()
                + max(0, self.until - time.monotonic())
            ):
                while self.id in sessions:
                    try:
                        await asyncio.wait_for(self.conn.wait_closed(), 10)
                        break
                    except TimeoutError:
                        await api("check", id=self.id, agent=self.owner)
        except TimeoutError:
            reason = "expired"
        except ValueError:
            pass
        finally:
            await self.finish(reason)


async def connect(rid, owner):
    args = dict(id=rid, agent=owner)
    conn = None
    try:
        grant = await api("claim", **args)
    except ValueError:
        return
    try:
        envelope = jwe.JWE(algs=["RSA-OAEP-256", "A256GCM"])
        envelope.deserialize(grant["box"], key=private)
        target = json.loads(envelope.payload)
        once = grant["mode"] == "ask"
        if (
            target["vault"],
            target["entry"],
            target["version"],
            target["request"],
            target["agent"],
            target["ttl"],
        ) != (
            vault,
            grant["entry"],
            grant["version"],
            rid if once else None,
            owner if once else None,
            grant["ttl"],
        ):
            raise ValueError
        async with asyncio.timeout(15):
            conn = await asyncssh.connect(
                target["host"],
                target["port"],
                config=None,
                username=target["login"],
                password=target["password"],
                known_hosts=([], [], []),
                client_factory=lambda: Pinned(target["fingerprint"]),
                client_keys=None,
                agent_path=None,
                preferred_auth="password",
                kbdint_auth=False,
                public_key_auth=False,
                encoding=None,
                keepalive_interval=5,
                keepalive_count_max=2,
            )
            session = Session(rid, owner, conn, target["password"], grant["ttl"])
            session.attach(
                await conn.create_process(term_type="xterm", term_size=(120, 40))
            )
            await api("started", **args)
            sessions[rid] = session
            session.watcher = asyncio.create_task(session.watch())
    except (Exception, asyncio.CancelledError):
        if conn:
            conn.abort()
        try:
            await api("close", **args, reason="failed")
        except ValueError:
            pass


def get(rid):
    s = sessions.get(rid)
    if not s or s.owner != agent() or s.until <= time.monotonic() or s.conn.is_closed():
        raise ValueError("Session unavailable")
    return s


@mcp.tool()
async def resources() -> dict:
    """List visible SSH resources."""
    return await api("list")


@mcp.tool()
async def open_session(entry: str, task: str) -> dict:
    """Request a session. Poll status using the returned id."""
    return await api("open", entry=entry, task=task, agent=agent())


@mcp.tool()
async def status(id: str) -> dict:
    """Begin an approved connection once. Wait for active before using channel 0."""
    owner = agent()
    result = await api("status", id=id, agent=owner)
    if result["status"] == "approved" and id not in opening:
        opening[id] = asyncio.create_task(connect(id, owner))
        opening[id].add_done_callback(lambda _: opening.pop(id, None))
        result["status"] = "connecting"
    return result


@mcp.tool()
async def close_session(id: str) -> dict:
    """Cancel request or terminate SSH session and all its channels."""
    if id in sessions and sessions[id].owner == agent():
        await sessions[id].finish("closed")
        return {"status": "closed"}
    return await api("close", id=id, agent=agent())


@mcp.tool()
async def execute(id: str, command: str) -> dict:
    """Start an independent remote exec channel. For stateful commands use input_text on channel 0."""
    s = get(id)
    try:
        return {"channel": s.attach(await s.conn.create_process(command))}
    except Exception:
        raise ValueError("SSH exec failed") from None


@mcp.tool()
async def input_text(id: str, text: str, channel: int = 0, eof: bool = False) -> dict:
    """Write UTF-8 input including any desired newline. Channel 0 is the persistent PTY.
    Password injection into sudo prompts is unsupported. Use sudo -n if authorized.
    """
    proc = get(id).channels[channel][0]
    proc.stdin.write(text.encode())
    if eof:
        proc.stdin.write_eof()
    return {"ok": True}


@mcp.tool()
async def interrupt(id: str, channel: int = 0) -> dict:
    """Send Ctrl-C to the PTY or INT to an exec channel."""
    proc = get(id).channels[channel][0]
    if channel:
        proc.send_signal("INT")
    else:
        proc.stdin.write(b"\x03")
    return {"ok": True}


@mcp.tool()
async def read_output(id: str, channel: int = 0, wait_seconds: float = 0.2) -> dict:
    """Read bounded stdout/stderr chunks. A timeout leaves the remote process running."""
    proc, stdout, stderr = get(id).channels[channel]
    wait = min(3, max(0.01, wait_seconds))
    try:
        (out, a), (err, b) = await asyncio.gather(stdout.read(wait), stderr.read(wait))
        return dict(stdout=out, stderr=err, eof=a and b, exit_code=proc.exit_status)
    except Exception:
        raise ValueError("SSH read failed") from None


@mcp.tool()
async def upload(id: str, path: str, data_b64: str, offset: int = 0) -> dict:
    """Write a base64 chunk via SFTP. Offset zero creates/truncates the remote file."""
    s = get(id)
    try:
        data = base64.b64decode(data_b64, validate=True)
        async with (await s.files()).open(path, "wb" if offset == 0 else "r+b") as f:
            return {"written": await f.write(data, offset)}
    except Exception:
        raise ValueError("SFTP write failed") from None


@mcp.tool()
async def download(id: str, path: str, offset: int = 0, size: int = 65536) -> dict:
    """Read a base64 SFTP chunk. Advance by returned byte count. Login password is masked."""
    s = get(id)
    try:
        if offset < 0 or not 1 <= size <= 262144:
            raise ValueError
        start = max(0, offset - len(s.secret))
        async with (await s.files()).open(path, "rb") as f:
            data = await f.read(offset - start + size + len(s.secret), start)
        data = data.replace(s.secret, b"*" * len(s.secret))[
            offset - start : offset - start + size
        ]
        return {"data_b64": base64.b64encode(data).decode(), "count": len(data)}
    except Exception:
        raise ValueError("SFTP read failed") from None


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "keygen":
        keygen(sys.argv[2])
        sys.exit()
    private = jwk.JWK.from_pem(Path(os.environ["HERMES_PRIVATE"]).read_bytes())
    vault = os.environ["PW_HERMES_VAULT"]
    token = os.environ["PW_HERMES_TOKEN"]
    agents = json.loads(os.environ["HERMES_AGENTS"])
    url = os.environ["PASSWARIUM_URL"].rstrip("/") + "/hermes/" + vault
    endpoint = urlparse(url)
    if endpoint.scheme != "https" and endpoint.hostname not in (
        "127.0.0.1",
        "localhost",
        "::1",
    ):
        sys.exit("HTTPS required")
    if (
        len(token) < 32
        or len(set([token, *agents.values()])) != len(agents) + 1
        or any(len(v) < 32 for v in agents.values())
    ):
        sys.exit("Use distinct tokens of at least 32 characters")
    logging.getLogger("asyncssh").setLevel(logging.CRITICAL + 1)
    mcp.run(transport="streamable-http")
