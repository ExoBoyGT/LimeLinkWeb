"""LimeLink: сервер-посредник. Отдаёт сайт и пересылает зашифрованные сообщения
между браузером и ПК. Пароль сюда не передаётся, содержимое сервер не читает."""
import itertools
import json
import os
import re
from pathlib import Path

from aiohttp import web, WSMsgType

STATIC = Path(__file__).parent / "static"
NAME_RE = re.compile(r"^[\w\- ]{3,32}$")
MAX_MSG = 8 * 1024 * 1024
MAX_CLIENTS_PER_PC = 5

hosts = {}  # имя ПК -> {"ws": ws, "clients": {cid: ws}}
ids = itertools.count(1)


async def host_ws(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=MAX_MSG)
    await ws.prepare(request)
    name = request.query.get("name", "").strip().lower()
    if not NAME_RE.match(name) or name in hosts:
        await ws.send_str(json.dumps({"event": "error", "reason": "name"}))
        await ws.close()
        return ws
    room = hosts[name] = {"ws": ws, "clients": {}}
    await ws.send_str(json.dumps({"event": "registered"}))
    try:
        async for msg in ws:
            # от ПК: 8 байт номер клиента + данные
            if msg.type == WSMsgType.BINARY and len(msg.data) >= 8:
                client = room["clients"].get(int.from_bytes(msg.data[:8], "big"))
                if client is None or client.closed:
                    continue
                try:
                    if len(msg.data) == 8:  # пустое тело = отключить клиента
                        await client.close()
                    else:
                        await client.send_bytes(msg.data[8:])
                except ConnectionError:
                    pass
    finally:
        hosts.pop(name, None)
        for client in list(room["clients"].values()):
            await client.close()
    return ws


async def client_ws(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=64 * 1024)
    await ws.prepare(request)
    room = hosts.get(request.query.get("name", "").strip().lower())
    if room is None or len(room["clients"]) >= MAX_CLIENTS_PER_PC:
        await ws.send_str(json.dumps({"event": "offline"}))
        await ws.close()
        return ws
    cid = next(ids)
    head = cid.to_bytes(8, "big")
    room["clients"][cid] = ws
    try:
        await room["ws"].send_str(json.dumps({"event": "join", "cid": cid}))
        async for msg in ws:
            if msg.type == WSMsgType.BINARY:
                await room["ws"].send_bytes(head + msg.data)
    except ConnectionError:
        pass
    finally:
        room["clients"].pop(cid, None)
        if not room["ws"].closed:
            await room["ws"].send_str(json.dumps({"event": "leave", "cid": cid}))
    return ws


async def index(_):
    return web.FileResponse(STATIC / "index.html")


def make_app():
    app = web.Application()
    app.add_routes([web.get("/", index), web.get("/ws/host", host_ws),
                    web.get("/ws/client", client_ws), web.static("/static", STATIC)])
    return app


if __name__ == "__main__":
    web.run_app(make_app(), port=int(os.environ.get("PORT", 8080)))
