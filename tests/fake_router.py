"""Tiny fake RouterOS SSH server for end-to-end tests (answers canned outputs)."""
import socket, sys, threading
import paramiko

OUT = {
    "/system resource print": "                   uptime: 3d4h\n                  version: 7.16.1 (stable)\n               board-name: hAP ax3",
    "/system identity print": "  name: fake-main",
    "/export": "# fake export\n/user add name=x password=hunter2\n/ip address add address=192.168.88.1/24 interface=bridge",
    "/ip firewall export": "/ip firewall filter add chain=input action=drop",
    "/log print terse": "2026-12-18 10:00:01 system,error,critical login failure for user admin from 1.2.3.4 via ssh\n2026-12-18 10:00:02 interface,info ether1 link down",
    "/ip service print terse": ' 0   name=telnet port=23 address=""\n 1   name=ssh port=22 address=""',
    "/ip address print": " 0 192.168.88.1/24 192.168.88.0 bridge",
}
KEY = paramiko.RSAKey.generate(2048)

class Srv(paramiko.ServerInterface):
    def __init__(self): self.cmd = None; self.ev = threading.Event()
    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL if u == "mcp-ro+ct400w" and p == "pw" else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd):
        self.cmd = cmd.decode(); self.ev.set(); return True

def handle(conn):
    t = paramiko.Transport(conn); t.add_server_key(KEY)
    srv = Srv(); t.start_server(server=srv)
    while t.is_active():
        ch = t.accept(5)
        if ch is None: break
        srv.ev.wait(5); srv.ev.clear()
        out = OUT.get(srv.cmd, "bad command name " + srv.cmd.split()[0].lstrip("/") + " (line 1 column 2)")
        print("EXEC", srv.cmd, flush=True)
        ch.sendall(out.replace("\n", "\r\n").encode()); ch.send_exit_status(0); ch.close()

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 2222)); s.listen(5)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
