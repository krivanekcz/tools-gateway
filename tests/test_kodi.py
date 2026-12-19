import json
from pathlib import Path

import anyio
import httpx
import pytest
from mcp.server.fastmcp import FastMCP

from gateway.servers import kodi as kodi_mod
from gateway.servers.kodi import guard, system


# ------------------------------------------------------------------ guard

@pytest.mark.parametrize("cmd", [
    "df -h",
    "free -m",
    "uptime",
    "uname -a",
    "top -b -n 1",
    "vcgencmd measure_temp",
    "vcgencmd measure_clock arm",
    "vcgencmd get_throttled",
    "cat /proc/cpuinfo",
    "cat /flash/config.txt",
    "tail -n 50 /storage/.kodi/temp/kodi.log",
    "head -n50 /storage/.kodi/temp/kodi_crashlog_20240101.log",
    "ls -la /storage/.kodi/addons",
    "du -sh /storage/.kodi/userdata/Thumbnails",
    "systemctl status kodi",
    "systemctl list-units --failed",
    "journalctl -u kodi -n 100",
    "journalctl -p err -b",
    "ip -br addr",
    "ip route get 1.1.1.1",
    "ip -s link show eth0",
    "connmanctl services",
    "dmesg -T --level=err,warn",
    "ping -c 3 192.168.5.1",
    "ss -tlnp",
])
def test_command_allowed(cmd):
    assert guard.check_command(cmd).startswith(cmd.split()[0])


@pytest.mark.parametrize("cmd", [
    "reboot",
    "rm -rf /storage",
    "cat /storage/.kodi/userdata/passwords.xml",
    "cat /storage/.kodi/userdata/sources.xml",
    "cat /proc/../storage/.kodi/userdata/passwords.xml",
    "cat /etc/shadow",
    "tail -f /storage/.kodi/temp/kodi.log",
    "tail -fn 10 /storage/.kodi/temp/kodi.log",
    "journalctl -f",
    "journalctl -xf",
    "journalctl --vacuum-size=1M",
    "journalctl --rotate",
    "systemctl restart kodi",
    "systemctl stop kodi",
    "ip netns exec x reboot",
    "ip addr add 1.2.3.4/24 dev eth0",
    "ip link set eth0 down",
    "date -s12:00",
    "date -s 12:00",
    "hostname evil",
    "ss -K",
    "vcgencmd display_power 0",
    "vcgencmd set_backlight 0",
    "connmanctl disable wifi",
    "dmesg -C",
    "ping 1.1.1.1",
    "ping -c 1000 1.1.1.1",
    "ping -f -c 1 1.1.1.1",
    "cat /proc/cpuinfo; reboot",
    "cat /proc/cpuinfo && reboot",
    "cat $(echo /etc/shadow)",
    "ls /storage/*",
    "mount -o remount,rw /flash",
    "top",
    "ls /root",
])
def test_command_rejected(cmd):
    with pytest.raises(guard.CommandRejected):
        guard.check_command(cmd)


def test_journalctl_gets_no_pager():
    assert guard.check_command("journalctl -u kodi") == "journalctl -u kodi --no-pager"


@pytest.mark.parametrize("m", ["VideoLibrary.GetMovies", "Player.GetActivePlayers",
                               "Settings.GetSettingValue", "JSONRPC.Introspect", "PVR.GetChannels"])
def test_read_methods_allowed(m):
    assert guard.check_read_method(m) == m


@pytest.mark.parametrize("m", ["Player.Open", "System.Shutdown", "System.Reboot", "Addons.ExecuteAddon",
                               "Settings.SetSettingValue", "Files.PrepareDownload", "VideoLibrary.RemoveMovie",
                               "XBMC.GetInfoLabels; System.Reboot"])
def test_write_methods_rejected(m):
    with pytest.raises(guard.CommandRejected):
        guard.check_read_method(m)


def test_redact():
    data = {
        "sources": [{"file": "smb://jk:hunter2@nas/movies/", "label": "Movies"}],
        "settings": [{"id": "services.webserverpassword", "value": "s3cret"},
                     {"id": "services.webserverport", "value": 8080}],
        "password": "x",
    }
    out = guard.redact(data)
    assert out["sources"][0]["file"] == "smb://jk:***@nas/movies/"
    assert out["settings"][0]["value"] == "***"
    assert out["settings"][1]["value"] == 8080
    assert out["password"] == "***"


# ------------------------------------------------------------------ parsing

KODI_LOG = """\
2024-05-01 10:00:00.100 T:1001     info <general>: -----------------------------------------------------------------------
2024-05-01 10:00:00.101 T:1001     info <general>: Starting Kodi (21.0 (21.0.0) Git:20240407-abc). Platform: Linux ARM 32-bit
2024-05-01 10:00:05.000 T:1002  warning <general>: CPythonInvoker(3): Script invoked without an addon
2024-05-01 10:00:06.000 T:1003    error <general>: CCurlFile::Open - <smb://jk:hunter2@nas/movies/a.mkv> Failed with code 404
2024-05-01 10:00:07.000 T:1003    error <general>: CCurlFile::Open - <smb://jk:hunter2@nas/movies/b.mkv> Failed with code 404
2024-05-01 10:00:08.000 T:1004    error <general>: EXCEPTION Thrown (PythonToCppException) : -->Python callback/script returned the following error<--
                                                   Traceback (most recent call last):
                                                     File "x.py", line 1
"""


def test_parse_and_analyze_kodi_log():
    entries = system.parse_kodi_log(KODI_LOG)
    assert len(entries) == 6
    assert "hunter2" not in json.dumps(entries)
    assert "Traceback" in entries[-1]["message"]
    a = system.analyze_kodi_log(entries)
    assert a["by_level"] == {"info": 2, "warning": 1, "error": 3}
    assert a["kodi_starts"] == ["2024-05-01 10:00:00.101"]
    top = a["top_problems"][0]
    assert top["count"] == 2 and top["level"] == "error"


HEALTH_RAW = {
    "os_release": 'NAME="LibreELEC"\nVERSION="12.0.1"\nPRETTY_NAME="LibreELEC (official): 12.0.1"\nLIBREELEC_DEVICE="RPi4"',
    "model": "Raspberry Pi 4 Model B Rev 1.4\x00",
    "uname": "Linux anaxes 6.6.31 #1 SMP aarch64 GNU/Linux",
    "uptime": "93784.12 300000.00",
    "loadavg": "0.52 0.40 0.31 1/180 1234",
    "temp": "temp=82.3'C",
    "throttled": "throttled=0x50005",
    "arm_clock": "frequency(48)=1500000000",
    "core_volts": "volt=0.8500V",
    "meminfo": "MemTotal:        3884000 kB\nMemFree:          100000 kB\nMemAvailable:    2000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB",
    "df": ("Filesystem 1024-blocks Used Available Capacity Mounted on\n"
           "/dev/mmcblk0p1 523248 400000 123248 77% /flash\n"
           "/dev/mmcblk0p2 30000000 28500000 1500000 95% /storage\n"
           "/dev/loop0 136192 136192 0 100% /\n"
           "devtmpfs 1000 0 1000 0% /dev"),
    "failed_units": "smbd.service loaded failed failed Samba",
    "kodi_active": "active",
    "crashlogs": "kodi.log\nkodi.old.log\nkodi_crashlog_20231017134934.log\nkodi_crashlog_20240425221000.log",
    "now": "20240501120000",
    "ip": ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
           "2: eth0    inet 192.168.5.11/24 brd 192.168.5.255 scope global eth0\n"
           "2: eth0    inet6 fe80::dea6:32ff:fe76:31be/64 scope link\n"
           "2: eth0    inet6 2001:db8::11/64 scope global dynamic"),
}


def test_health():
    h = system.health(HEALTH_RAW)
    assert h["model"] == "Raspberry Pi 4 Model B Rev 1.4"
    assert h["libreelec_version"] == "12.0.1"
    assert h["uptime"] == "1d 2h 3m"
    assert h["arm_clock_mhz"] == 1500
    assert "under-voltage now" in h["throttled"]["flags"]
    assert [d["mount"] for d in h["disks"]] == ["/flash", "/storage"]
    sevs = [(f["severity"], f["finding"]) for f in h["findings"]]
    assert sevs[0][0] == "high"
    text = " ".join(f for _, f in sevs)
    assert h["crashlogs"]["count"] == 2 and h["crashlogs"]["recent"] == ["kodi_crashlog_20240425221000.log"]
    for needle in ["Under-voltage", "82.3", "/storage is 95.0% full", "smbd.service", "crashed 1x"]:
        assert needle in text
    assert "/ is" not in text  # squashfs root is always full
    assert h["addresses"] == [
        {"interface": "eth0", "family": "inet", "address": "192.168.5.11/24"},
        {"interface": "eth0", "family": "inet6", "address": "2001:db8::11/64"},
    ]


# ------------------------------------------------------------------ tools vs mock Kodi

class FakeKodi:
    def __init__(self):
        self.calls = []
        self.settings = {"videoplayer.adjustrefreshrate": 0}

    def _set(self, p):
        self.settings[p["setting"]] = p["value"]
        return True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"].startswith("Basic ")
        body = json.loads(request.content)
        m, p = body["method"], body.get("params", {})
        self.calls.append((m, p))
        result = {
            "Application.GetProperties": {"name": "Kodi", "version": {"major": 21, "minor": 0, "tag": "stable"},
                                          "volume": 80, "muted": False},
            "XBMC.GetInfoLabels": {"System.BuildVersion": "21.0"},
            "Player.GetActivePlayers": [{"playerid": 1, "type": "video"}],
            "Player.GetItem": {"item": {"title": "Dune", "year": 2021, "file": "smb://jk:pw@nas/dune.mkv",
                                        "showtitle": "", "type": "movie"}},
            "Player.GetProperties": {"time": {"hours": 0, "minutes": 5, "seconds": 7},
                                     "totaltime": {"hours": 2, "minutes": 35, "seconds": 0},
                                     "percentage": 3.27, "speed": 1, "subtitleenabled": False},
            "VideoLibrary.GetMovies": {"limits": {"total": 1}, "movies": [
                {"movieid": 7, "label": "Dune", "title": "Dune", "runtime": 9300,
                 "resume": {"position": 0, "total": 0}}]},
            "Player.Open": "OK",
            "VideoLibrary.SetMovieDetails": "OK",
            "VideoLibrary.SetEpisodeDetails": "OK",
            "VideoLibrary.RemoveMovie": "OK",
            "VideoLibrary.GetMovieDetails": {"moviedetails": {"movieid": p.get("movieid"), "label": "Dune",
                                                              "title": "Dune"}},
            "VideoLibrary.GetEpisodes": {"episodes": [{"episodeid": 101, "label": "a"},
                                                      {"episodeid": 102, "label": "b"}]},
            "Settings.GetSettingValue": {"value": self.settings.get(p.get("setting"), False)},
            "Settings.SetSettingValue": self._set(p) if m == "Settings.SetSettingValue" else None,
            "Settings.GetSettings": {"settings": [
                {"id": "subtitles.languages", "label": "Preferred subtitle language", "type": "list",
                 "value": ["English"], "default": ["English"], "level": "standard", "enabled": True},
                {"id": "services.webserverpassword", "label": "Password", "type": "string",
                 "value": "s3cret", "default": "", "level": "standard", "enabled": True},
                {"id": "system.reset", "label": "Reset", "type": "action", "value": None}]},
            "Player.PlayPause": {"speed": 0},
        }.get(m)
        if result is None:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"],
                                             "error": {"code": -32601, "message": "Method not found."}})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})


def make(tmp_path: Path, allow_control: bool, allow_modify: bool = False):
    fake = FakeKodi()
    mcp = FastMCP("t")
    kodi_mod.register(mcp, {"devices": {"tv": {"host": "10.0.0.5", "http_password": "x",
                                                "allow_control": allow_control,
                                                "allow_modify": allow_modify}}},
                      tmp_path, transport=httpx.MockTransport(fake))
    return mcp, fake


def call(mcp, name, args):
    async def go():
        _, structured = await mcp.call_tool(name, args)
        return structured.get("result", structured) if isinstance(structured, dict) else structured
    return anyio.run(go)


def test_status(tmp_path):
    mcp, _ = make(tmp_path, False)
    st = call(mcp, "kodi_status", {"device": "tv"})
    assert st["version"] == "21.0" and st["volume"] == 80
    p = st["players"][0]
    assert p["item"]["title"] == "Dune" and "showtitle" not in p["item"]
    assert p["item"]["file"] == "smb://jk:***@nas/dune.mkv"
    assert p["position"] == "0:05:07" and p["duration"] == "2:35:00" and p["state"] == "playing"


def test_library_search_builds_filter(tmp_path):
    mcp, fake = make(tmp_path, False)
    res = call(mcp, "kodi_library_search", {"device": "tv", "query": "dune", "unwatched_only": True,
                                            "sort": "dateadded", "limit": 5})
    assert res["items"][0] == {"movieid": 7, "title": "Dune", "runtime": "2:35:00", "resume": None}
    _, params = fake.calls[-1]
    assert params["filter"] == {"and": [{"field": "title", "operator": "contains", "value": "dune"},
                                        {"field": "playcount", "operator": "is", "value": "0"}]}
    assert params["sort"]["method"] == "dateadded" and params["sort"]["order"] == "descending"
    assert params["limits"] == {"start": 0, "end": 5}


def test_control_needs_permission(tmp_path):
    mcp, fake = make(tmp_path, False)
    with pytest.raises(Exception, match="control is disabled"):
        call(mcp, "kodi_play", {"device": "tv", "kind": "movie", "id": 7})
    assert not any(m == "Player.Open" for m, _ in fake.calls)


def test_control_allowed(tmp_path):
    mcp, fake = make(tmp_path, True)
    call(mcp, "kodi_play", {"device": "tv", "kind": "movie", "id": 7})
    assert ("Player.Open", {"item": {"movieid": 7}, "options": {"resume": True}}) in fake.calls
    assert call(mcp, "kodi_player_control", {"device": "tv", "action": "play_pause"}) == {"state": "paused"}


def test_jsonrpc_tool_rejects_writes(tmp_path):
    mcp, fake = make(tmp_path, True)
    with pytest.raises(Exception, match="not a read-only method"):
        call(mcp, "kodi_jsonrpc", {"device": "tv", "method": "System.Reboot"})
    assert not fake.calls


def test_system_tools_need_ssh(tmp_path):
    mcp, _ = make(tmp_path, False)
    with pytest.raises(Exception, match="no 'ssh' section"):
        call(mcp, "kodi_system_health", {"device": "tv"})


def test_modify_needs_permission(tmp_path):
    mcp, fake = make(tmp_path, allow_control=True, allow_modify=False)
    for name, args in [
        ("kodi_set_watched", {"device": "tv", "kind": "movie", "ids": [7]}),
        ("kodi_update_item", {"device": "tv", "kind": "movie", "id": 7, "fields": {"userrating": 9}}),
        ("kodi_remove_item", {"device": "tv", "kind": "movie", "id": 7}),
        ("kodi_set_setting", {"device": "tv", "setting": "videoplayer.adjustrefreshrate", "value": 2}),
    ]:
        with pytest.raises(Exception, match="allow_modify"):
            call(mcp, name, args)
    assert not fake.calls


def test_set_watched_movies_and_show(tmp_path):
    mcp, fake = make(tmp_path, False, allow_modify=True)
    res = call(mcp, "kodi_set_watched", {"device": "tv", "kind": "movie", "ids": [7, 8]})
    assert res["updated"] == 2
    assert ("VideoLibrary.SetMovieDetails",
            {"movieid": 8, "playcount": 1, "resume": {"position": 0, "total": 0}}) in fake.calls
    res = call(mcp, "kodi_set_watched", {"device": "tv", "kind": "tvshow", "ids": [3], "season": 2,
                                         "watched": False})
    assert res["kind"] == "episode" and res["ids"] == [101, 102]
    assert ("VideoLibrary.GetEpisodes", {"tvshowid": 3, "properties": ["playcount"], "season": 2}) in fake.calls
    assert ("VideoLibrary.SetEpisodeDetails",
            {"episodeid": 102, "playcount": 0, "resume": {"position": 0, "total": 0}}) in fake.calls


def test_update_and_remove_item(tmp_path):
    mcp, fake = make(tmp_path, False, allow_modify=True)
    res = call(mcp, "kodi_update_item", {"device": "tv", "kind": "movie", "id": 7,
                                         "fields": {"userrating": 9, "tag": ["favourite"]}})
    assert res == {"updated": "movie", "id": 7, "title": "Dune", "fields": ["tag", "userrating"]}
    assert ("VideoLibrary.SetMovieDetails", {"movieid": 7, "userrating": 9, "tag": ["favourite"]}) in fake.calls
    with pytest.raises(Exception, match="inside fields"):
        call(mcp, "kodi_update_item", {"device": "tv", "kind": "movie", "id": 7, "fields": {"movieid": 1}})
    assert "Dune" in call(mcp, "kodi_remove_item", {"device": "tv", "kind": "movie", "id": 7})


def test_settings(tmp_path):
    mcp, fake = make(tmp_path, False, allow_modify=True)
    got = call(mcp, "kodi_get_settings", {"device": "tv", "query": "pass"})
    assert got["total"] == 1
    assert got["settings"][0]["value"] == "***" and "protected" in got["settings"][0]
    assert call(mcp, "kodi_get_settings", {"device": "tv"})["total"] == 2  # action settings hidden
    res = call(mcp, "kodi_set_setting", {"device": "tv", "setting": "videoplayer.adjustrefreshrate", "value": 2})
    assert res == {"setting": "videoplayer.adjustrefreshrate", "old": 0, "new": 2}
    for protected in ["services.webserver", "services.webserverpassword", "addons.unknownsources"]:
        with pytest.raises(Exception, match="protected"):
            call(mcp, "kodi_set_setting", {"device": "tv", "setting": protected, "value": False})
    assert not any(m == "Settings.SetSettingValue" and p["setting"].startswith(("services", "addons"))
                   for m, p in fake.calls)


# ------------------------------------------------------------------ SSH tools vs fake LibreELEC

@pytest.fixture
def fake_libreelec():
    """Paramiko SSH server on a random port answering canned LibreELEC outputs."""
    import socket
    import threading

    import paramiko

    outputs = {cmd: HEALTH_RAW[key] for key, cmd in system.HEALTH_COMMANDS.items()}
    outputs["tail -n 20000 /storage/.kodi/temp/kodi.log"] = KODI_LOG
    outputs["vcgencmd measure_temp"] = HEALTH_RAW["temp"]
    seen: list[str] = []
    host_key = paramiko.RSAKey.generate(2048)

    class Srv(paramiko.ServerInterface):
        def __init__(self):
            self.cmd = None
            self.ev = threading.Event()

        def check_auth_password(self, u, p):
            return paramiko.AUTH_SUCCESSFUL if (u, p) == ("root", "libreelec") else paramiko.AUTH_FAILED

        def get_allowed_auths(self, u):
            return "password"

        def check_channel_request(self, kind, cid):
            return paramiko.OPEN_SUCCEEDED

        def check_channel_exec_request(self, ch, cmd):
            self.cmd = cmd.decode()
            self.ev.set()
            return True

    def handle(conn):
        t = paramiko.Transport(conn)
        t.add_server_key(host_key)
        srv = Srv()
        t.start_server(server=srv)
        while t.is_active():
            ch = t.accept(5)
            if ch is None:
                break
            srv.ev.wait(5)
            srv.ev.clear()
            seen.append(srv.cmd)
            ch.sendall(outputs.get(srv.cmd, f"sh: {srv.cmd}: not found").encode())
            ch.send_exit_status(0)
            ch.close()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)

    def serve():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], seen
    sock.close()


def make_ssh(tmp_path, port):
    mcp = FastMCP("t")
    kodi_mod.register(mcp, {"devices": {"tv": {
        "host": "127.0.0.1", "http_password": "x",
        "ssh": {"port": port, "username": "root", "password": "libreelec"},
    }}}, tmp_path, transport=httpx.MockTransport(FakeKodi()))
    return mcp


def test_ssh_health_log_and_command(tmp_path, fake_libreelec):
    port, seen = fake_libreelec
    mcp = make_ssh(tmp_path, port)
    h = call(mcp, "kodi_system_health", {"device": "tv"})
    assert h["model"].startswith("Raspberry Pi 4") and h["findings"]
    log = call(mcp, "kodi_log", {"device": "tv", "level": "error"})
    assert len(log) == 3 and all(e["level"] == "error" for e in log)
    out = call(mcp, "kodi_run_command", {"device": "tv", "command": "vcgencmd measure_temp"})
    assert out == "temp=82.3'C"
    with pytest.raises(Exception, match="not allowed"):
        call(mcp, "kodi_run_command", {"device": "tv", "command": "reboot"})
    assert "reboot" not in seen
    # host key pinned on first use
    assert "127.0.0.1" in (tmp_path / "known_hosts").read_text()
