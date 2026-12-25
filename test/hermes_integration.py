"""Loopback-only acceptance. Run from repository root with a disposable user."""

import asyncio
import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path

import asyncssh
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from playwright.async_api import async_playwright

VID = "HermesTestVault"
PASSWORD = secrets.token_hex(18)
NEW = secrets.token_hex(18)
MASTER = secrets.token_hex(18)
AGENT = secrets.token_hex(24)
OTHER = secrets.token_hex(24)
TOKEN = secrets.token_hex(24)
attempts = []
connections = set()


class Target(asyncssh.SSHServer):
    password = PASSWORD

    def connection_made(self, conn):
        self.conn = conn
        connections.add(conn)

    def connection_lost(self, exc):
        connections.discard(self.conn)

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        attempts.append(password)
        return username == "fixture" and password == self.password


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def until(check, timeout=16):
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.1)


@asynccontextmanager
async def client(token):
    async with httpx.AsyncClient(
        headers={"Authorization": "Bearer " + token}, trust_env=False
    ) as http:
        async with streamable_http_client(
            "http://127.0.0.1:8000/mcp", http_client=http
        ) as (rx, tx, _):
            async with ClientSession(rx, tx) as mcp:
                await mcp.initialize()

                async def invoke(name, error=False, **kwargs):
                    result = await mcp.call_tool(name, kwargs)
                    assert PASSWORD not in str(result) and NEW not in str(result)
                    assert result.isError == error, (
                        name,
                        result.content if result.isError else "unexpected success",
                    )
                    if not error:
                        return result.structuredContent or json.loads(
                            result.content[0].text
                        )

                yield invoke


async def run(tmp, stack):
    home = tmp / "remote"
    (home / "work").mkdir(parents=True)
    (home / "secret").write_text(PASSWORD)
    service = home / "service"
    service.write_text("""#!/bin/sh
set -e
if [ "$1" = restart ]; then
  if test -f pid; then kill "$(cat pid)"; fi
  sleep 120 </dev/null >/dev/null 2>&1 &
  echo $! >pid
fi
kill -0 "$(cat pid)" && echo running
""")
    service.chmod(0o700)

    async def remote(proc):
        # Only the disposable SSH target runs shell commands.
        child = await asyncio.create_subprocess_exec(
            "/bin/sh",
            *(["-c", proc.command] if proc.command else []),
            cwd=home,
            env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
            stdin=-1,
            stdout=-1,
            stderr=-1,
        )
        await proc.redirect(stdin=child.stdin, stdout=child.stdout, stderr=child.stderr)
        proc.exit(await child.wait())
        await proc.wait_closed()

    hostkey = asyncssh.generate_private_key("ssh-ed25519")
    ssh = await asyncssh.listen(
        "127.0.0.1",
        0,
        server_factory=Target,
        server_host_keys=[hostkey],
        process_factory=remote,
        encoding=None,
        line_editor=False,
        sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(home)),
    )
    stack.callback(ssh.close)
    spki, pin = subprocess.check_output(
        [sys.executable, "executor.py", "keygen", str(tmp / "key")], text=True
    ).splitlines()
    base = "http://127.0.0.1:" + str(port())
    env = {"PATH": os.environ["PATH"], "PW_HERMES_VAULT": VID, "PW_HERMES_TOKEN": TOKEN}
    log = stack.enter_context((tmp / "log").open("w"))

    def start(args, **extra):
        p = subprocess.Popen(
            [sys.executable, *args], env={**env, **extra}, stdout=log, stderr=log
        )
        stack.callback(p.wait)
        stack.callback(p.terminate)
        return p

    server = start(
        ["server.py", "--port", base.split(":")[-1]],
        PASSWARIUM_DATA=str(tmp),
        PW_HERMES_SPKI=spki.split("=", 1)[1],
    )
    executor = start(
        ["executor.py"],
        PASSWARIUM_URL=base,
        HERMES_PRIVATE=str(tmp / "key"),
        HERMES_AGENTS=json.dumps({"Hermes": AGENT, "Other": OTHER}),
    )
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=shutil.which("chromium"))
        page = await browser.new_page(service_workers="block")
        page.on("pageerror", lambda e: print("JS", e))
        page.on("dialog", lambda d: d.accept(pin.split()[-1]))
        page.set_default_timeout(6000)
        await page.goto(base)
        await page.evaluate(
            """async ([id,mp,pw])=>{
          const kdf = {...KDF_V3,salt:b64u8(rand(16))};
          const d = await deriveV3(mp,kdf);
          Object.assign(state,d,{vaultId:id});
          state.entries.set('oldentry',{id:'oldentry',label:'Fixture',login:'fixture',
              url:'127.0.0.1',password:pw,updatedAt:Date.now()});
          if(await createRemoteVault(id,d.asha,await encryptStateV3(),'')!==200) throw Error();
        }""",
            [VID, MASTER, PASSWORD],
        )

        async def unlock(p):
            await p.goto(base + "/#/v/" + VID)
            await p.reload()
            await p.fill("#mp", MASTER)
            await p.click("#btn-unlock")
            await p.wait_for_selector("#h-panel", state="attached")
            await p.wait_for_selector("#h-panel:not([hidden])", state="attached")

        await unlock(page)

        async def edit(mode, key=hostkey, password=None):
            await page.evaluate("openEntrySheet('oldentry')")
            await page.select_option("#h-mode", mode)
            if password:
                await page.fill("#sheet-pw", password)
            if mode != "off":
                await page.fill("#h-port", str(ssh.get_port()))
                await page.fill("#h-hostkey", key.get_fingerprint())
            await page.click("#sheet-ok")
            await page.wait_for_selector("#sheet", state="hidden")
            assert await page.evaluate(
                "async ()=>{clearTimeout(state.pushTimer);return await pushVault()}"
            )
            await page.evaluate("delegation.poll()")

        assert executor.poll() is None
        async with client(AGENT) as call, client(OTHER) as other:

            async def request():
                return await call("open_session", entry="oldentry", task="test SSH")

            async def wait_status(rid, wanted):
                async with asyncio.timeout(10):
                    while True:
                        s = (await call("status", id=rid))["status"]
                        if s == wanted:
                            return rid
                        assert s in ("approved", "connecting", "pending"), s
                        await asyncio.sleep(0.1)

            async def connect():
                return await wait_status((await request())["id"], "active")

            async def invisible():
                assert (await call("resources"))["resources"] == []
                for entry in ("oldentry", "unknown"):
                    await call("open_session", error=True, entry=entry, task="test")

            await invisible()
            assert (
                await page.evaluate("state.entries.get('oldentry').password")
                == PASSWORD
            )
            print("1 legacy entry hidden", flush=True)
            await edit("ask")
            r = await request()
            assert r["status"] == "pending"
            await page.evaluate("delegation.poll()")
            await page.get_by_text("Разрешить сессию").click()
            rid = await wait_status(r["id"], "active")
            await wait_status(rid, "active")
            await other("status", error=True, id=rid)
            await other("input_text", error=True, id=rid, text="no")
            await call("input_text", id=rid, text="cd work; export MSG=hello\n")
            await call(
                "upload",
                id=rid,
                path="/work/run",
                data_b64=base64.b64encode(b'echo "$MSG" > result\n').decode(),
            )
            await call(
                "input_text",
                id=rid,
                text="sed -i 's/result/edited/' run; sh run; echo done\n",
            )
            assert (
                "done" in (await call("read_output", id=rid, wait_seconds=2))["stdout"]
            )
            assert (
                base64.b64decode(
                    (await call("download", id=rid, path="/work/edited"))["data_b64"]
                )
                == b"hello\n"
            )
            ch = (
                await call(
                    "execute", id=rid, command="cat secret; echo error >&2; exit 7"
                )
            )["channel"]
            await asyncio.sleep(0.3)
            out = await call("read_output", id=rid, channel=ch)
            assert (
                "***" in out["stdout"]
                and "error" in out["stderr"]
                and out["exit_code"] == 7
            ), out
            assert len(attempts) == 1
            await call("close_session", id=rid)
            await wait_status(rid, "closed")
            async with httpx.AsyncClient() as http:
                assert (
                    await http.post(
                        base + "/hermes/" + VID + "/claim",
                        headers={"Authorization": "Bearer " + TOKEN},
                        json={"id": rid, "agent": "Hermes"},
                    )
                ).status_code == 404
            r = await request()
            assert r["status"] == "pending"
            await page.evaluate("delegation.poll()")
            await page.get_by_text("Отклонить").click()
            await wait_status(r["id"], "denied")
            sys.path.insert(0, str(Path.cwd()))
            import hermes

            h = hermes.empty()
            h["requests"]["old"] = dict(
                id="old",
                status="approved",
                expires=time.time() - 1,
                box="dummy",
                agent="test",
                name="fixture",
                key=hermes.KEY,
            )
            from unittest.mock import patch

            with patch.object(hermes, "enabled", return_value=True):
                hermes.sweep(h)
            assert (
                h["requests"]["old"]["status"] == "expired"
                and "box" not in h["requests"]["old"]
            )
            print(
                "2 one-shot SSH, PTY, SFTP, exec, deny, expiry and replay", flush=True
            )
            await edit("always", asyncssh.generate_private_key("ssh-ed25519"))
            await wait_status((await request())["id"], "failed")
            assert len(attempts) == 1
            await edit("always")
            await page.click("#btn-lock")
            await call(
                "open_session", error=True, entry="oldentry", task="test", host="other"
            )
            for n in range(2):
                rid = await connect()
                await call(
                    "input_text", id=rid, text="./service restart && ./service status\n"
                )
                assert (
                    "running"
                    in (await call("read_output", id=rid, wait_seconds=2))["stdout"]
                )
                if not n:
                    await call("close_session", id=rid)
            await unlock(page)
            await page.get_by_text("Завершить", exact=True).click()
            await wait_status(rid, "stopped")
            await until(lambda: not connections)
            os.kill(int((home / "pid").read_text()), 15)
            print("3 locked vault, service restart, target and key checks", flush=True)
            Target.password = NEW
            await edit("always", password=NEW)
            rid = await connect()
            assert attempts[-1] == NEW
            second = await browser.new_page(service_workers="block")
            await unlock(second)
            backup = await page.evaluate("encryptStateV3()")
            late = await browser.new_page(service_workers="block")
            await unlock(late)
            await second.context.set_offline(True)
            await second.evaluate("lock()")
            await second.fill("#mp", MASTER)
            await second.click("#btn-unlock")
            await second.wait_for_selector("#screen-main")
            await edit("off")
            await invisible()
            await until(lambda: not connections)
            assert not await second.evaluate(
                "async ()=>{state.dirty=true;return await pushVault()}"
            )
            assert not await late.evaluate(
                "async ()=>{state.dirty=true;return await pushVault()}"
            )
            await late.close()
            await second.context.set_offline(False)
            await second.evaluate("delegation.poll()")
            await second.evaluate(
                "async ()=>{clearTimeout(state.pushTimer); if(state.dirty) await pushVault()}"
            )
            await invisible()
            await second.close()
            await page.evaluate("refreshFromServer()")
            await page.evaluate("delegation.poll()")
            await page.evaluate(
                "async blob=>await importBackup(new File([JSON.stringify(blob)],'backup.json'))",
                backup,
            )
            assert not await page.evaluate("!!state.entries.get('oldentry').hermes")
            await invisible()
            await edit("always")
            await page.evaluate("setTab('vault')")
            await page.click("#h-disable")
            await page.get_by_text("Доступ Гермеса отозван").wait_for()
            await invisible()
            await page.evaluate("delegation.poll()")
            await edit("always")
            await page.evaluate("""async ()=>{const e=state.entries.get('oldentry');e.deleted=true;delete e.hermes;
               await markDirty();clearTimeout(state.pushTimer);await pushVault()}""")
            await invisible()
            await page.evaluate(
                "state.entries.get('oldentry').deleted=false;delegation.poll()"
            )
            await edit("always")
            print(
                "4 rotation, live revoke, stale client, disable and deletion",
                flush=True,
            )
            rid = await connect()
            server.terminate()
            server.wait()
            start_time = time.monotonic()
            await call("open_session", error=True, entry="oldentry", task="test")
            await until(lambda: not connections, 30)
            await call("read_output", error=True, id=rid)
            for filename in (tmp / "log", tmp / ("vault-" + VID + ".json")):
                assert all(x not in filename.read_text() for x in (PASSWORD, NEW))
            print(
                "5 outage closed in %.1fs, no login secrets"
                % (time.monotonic() - start_time),
                flush=True,
            )
        await browser.close()


with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
    try:
        asyncio.run(run(Path(temp), stack))
    except BaseException:
        log = Path(temp) / "log"
        if log.exists():
            print(log.read_text()[-1600:].replace(PASSWORD, "***").replace(NEW, "***"))
        raise
