"""Kodi (JSON-RPC over HTTP) and LibreELEC (SSH) integration.

Reading is always allowed. Playback/library/UI control is only allowed for devices
with ``allow_control: true``. LibreELEC system tools need an ``ssh`` section; they
run fixed or allowlisted read-only commands only (see guard.py).
"""

from __future__ import annotations

import logging
import shlex
from pathlib import Path
from typing import Any, Literal

import anyio
from mcp.server.fastmcp import FastMCP

# The MikroTik SSH runner is generic enough: no login suffix, same host-key pinning.
from ..mikrotik.ssh import Router as SSHTarget
from ..mikrotik.ssh import Settings as SSHSettings
from ..mikrotik.ssh import SSHRunner
from . import guard, system
from .rpc import Device, KodiClient, KodiError, Settings, fmt_seconds, fmt_time

log = logging.getLogger("gateway.kodi")

# media -> (method, result key, id key, filter field, properties)
LIBRARY = {
    "movies": ("VideoLibrary.GetMovies", "movies", "movieid", "title",
               ["title", "year", "rating", "genre", "runtime", "playcount", "lastplayed", "resume", "file"]),
    "tvshows": ("VideoLibrary.GetTVShows", "tvshows", "tvshowid", "title",
                ["title", "year", "rating", "genre", "season", "episode", "watchedepisodes", "lastplayed"]),
    "episodes": ("VideoLibrary.GetEpisodes", "episodes", "episodeid", "title",
                 ["title", "showtitle", "season", "episode", "firstaired", "runtime", "playcount", "resume", "tvshowid"]),
    "musicvideos": ("VideoLibrary.GetMusicVideos", "musicvideos", "musicvideoid", "title",
                    ["title", "artist", "year", "playcount", "runtime"]),
    "artists": ("AudioLibrary.GetArtists", "artists", "artistid", "artist", ["genre"]),
    "albums": ("AudioLibrary.GetAlbums", "albums", "albumid", "album", ["title", "artist", "year", "genre", "playcount"]),
    "songs": ("AudioLibrary.GetSongs", "songs", "songid", "title", ["title", "artist", "album", "duration", "year", "playcount"]),
}
VIDEO_MEDIA = {"movies", "tvshows", "episodes", "musicvideos"}
PLAYABLE = {"movie": "movieid", "episode": "episodeid", "musicvideo": "musicvideoid",
            "song": "songid", "album": "albumid", "artist": "artistid"}

Media = Literal["movies", "tvshows", "episodes", "musicvideos", "artists", "albums", "songs"]
Sort = Literal["title", "dateadded", "lastplayed", "year", "rating", "random"]
PlayerAction = Literal["play_pause", "stop", "next", "previous", "seek", "toggle_subtitles",
                       "next_subtitle", "next_audio_stream"]
NavAction = Literal["up", "down", "left", "right", "select", "back", "home", "info",
                    "context_menu", "show_osd", "show_codec"]

NAV_METHODS = {
    "up": "Input.Up", "down": "Input.Down", "left": "Input.Left", "right": "Input.Right",
    "select": "Input.Select", "back": "Input.Back", "home": "Input.Home", "info": "Input.Info",
    "context_menu": "Input.ContextMenu", "show_osd": "Input.ShowOSD", "show_codec": "Input.ShowCodec",
}

# System.Uptime is left out: it is often "Busy"; kodi_system_health reports uptime.
INFO_LABELS = ["System.BuildVersion", "System.CPUTemperature", "System.FreeMemory",
               "System.ScreenResolution", "Network.IPAddress", "System.KernelVersion"]


def register(mcp: FastMCP, config: dict[str, Any], data_dir: Path, transport=None) -> None:
    settings = Settings.from_dict(config.get("settings"))
    devices = {n: Device.from_dict(n, d or {}) for n, d in (config.get("devices") or {}).items()}
    if not devices:
        log.warning("kodi: no devices configured")
    ssh_runner = SSHRunner(
        SSHSettings(host_key_policy=settings.host_key_policy, connect_timeout=settings.connect_timeout,
                    command_timeout=settings.command_timeout, login_suffix=""),
        data_dir / "known_hosts",
    )

    def get(name: str) -> Device:
        try:
            return devices[name]
        except KeyError:
            raise ValueError(f"Unknown Kodi device '{name}'. Configured: {', '.join(devices)}") from None

    def kodi(name: str) -> KodiClient:
        return KodiClient(get(name), settings.http_timeout, transport)

    def controllable(name: str) -> KodiClient:
        dev = get(name)
        if not dev.allow_control:
            raise PermissionError(f"{name}: control is disabled (set allow_control: true in the gateway config)")
        return KodiClient(dev, settings.http_timeout, transport)

    def ssh_target(name: str) -> SSHTarget:
        dev = get(name)
        if not dev.ssh:
            raise ValueError(f"{name}: no 'ssh' section configured, LibreELEC system tools are unavailable")
        return SSHTarget(name=dev.name, host=dev.host, port=dev.ssh.port, username=dev.ssh.username,
                         password=dev.ssh.password, key_file=dev.ssh.key_file)

    async def ssh(name: str, commands: list[str]) -> list[str]:
        target = ssh_target(name)
        return await anyio.to_thread.run_sync(ssh_runner.run, target, commands)

    async def active_player(c: KodiClient) -> dict[str, Any] | None:
        players = await c.call("Player.GetActivePlayers") or []
        # prefer video over audio over pictures
        rank = {"video": 0, "audio": 1, "picture": 2}
        return min(players, key=lambda p: rank.get(p.get("type"), 9)) if players else None

    # ----------------------------------------------------------- read tools

    @mcp.tool()
    def kodi_list_devices() -> list[dict[str, Any]]:
        """List the Kodi / LibreELEC devices this gateway knows, and what each allows."""
        return [
            {"name": d.name, "host": d.host, "description": d.description,
             "control_allowed": d.allow_control, "system_tools": d.ssh is not None}
            for d in devices.values()
        ]

    @mcp.tool()
    async def kodi_status(device: str) -> dict[str, Any]:
        """What Kodi is doing now: version, volume/mute, system info labels and, for each
        active player, the playing item with position, duration, speed, audio and subtitles."""
        c = kodi(device)
        app = await c.call("Application.GetProperties", {"properties": ["name", "version", "volume", "muted"]})
        labels = await c.call("XBMC.GetInfoLabels", {"labels": INFO_LABELS}) or {}
        if "Busy" in labels.values():
            # Kodi computes some labels asynchronously and answers "Busy" until ready.
            await anyio.sleep(0.5)
            labels = await c.call("XBMC.GetInfoLabels", {"labels": INFO_LABELS}) or {}
        labels = {k: v for k, v in labels.items() if v not in ("Busy", "")}
        players_out = []
        for p in await c.call("Player.GetActivePlayers") or []:
            pid = p["playerid"]
            item = (await c.call("Player.GetItem", {
                "playerid": pid,
                "properties": ["title", "showtitle", "season", "episode", "year", "artist", "album",
                               "file", "streamdetails"],
            }) or {}).get("item", {})
            props = await c.call("Player.GetProperties", {
                "playerid": pid,
                "properties": ["time", "totaltime", "percentage", "speed", "repeat", "shuffled",
                               "subtitleenabled", "currentsubtitle", "currentaudiostream", "playlistid"],
            }) or {}
            players_out.append({
                "playerid": pid,
                "type": p.get("type"),
                "state": "paused" if props.get("speed") == 0 else "playing",
                "item": {k: v for k, v in item.items() if v not in ("", [], -1, None)},
                "position": fmt_time(props.get("time")),
                "duration": fmt_time(props.get("totaltime")),
                "percentage": round(props.get("percentage", 0), 1),
                "speed": props.get("speed"),
                "audio": (props.get("currentaudiostream") or {}).get("name"),
                "subtitles": (props.get("currentsubtitle") or {}).get("name") if props.get("subtitleenabled") else None,
                "repeat": props.get("repeat"),
                "shuffled": props.get("shuffled"),
            })
        v = app.get("version", {})
        return guard.redact({
            "name": app.get("name"),
            "version": f"{v.get('major')}.{v.get('minor')}" + (f"-{v['tag']}" if v.get("tag") not in (None, "stable") else ""),
            "volume": app.get("volume"),
            "muted": app.get("muted"),
            "system": labels,
            "players": players_out,
        })

    @mcp.tool()
    async def kodi_library_search(
        device: str,
        media: Media = "movies",
        query: str = "",
        sort: Sort = "title",
        unwatched_only: bool = False,
        tvshowid: int | None = None,
        season: int | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Search or browse the Kodi library.

        media: movies, tvshows, episodes, musicvideos, artists, albums or songs.
        query: text the title (artist/album name for those) must contain; empty = all.
        sort: title, dateadded (newest first = "recently added"), lastplayed, year, rating, random.
        unwatched_only: video only.
        tvshowid / season: for episodes of one show (ids come from a tvshows search).
        Returns items with their library id, usable with kodi_play.
        """
        method, key, id_key, field_name, props = LIBRARY[media]
        params: dict[str, Any] = {
            "properties": props,
            "limits": {"start": 0, "end": max(1, min(int(limit), 500))},
        }
        order = "descending" if sort in {"dateadded", "lastplayed", "rating", "year"} else "ascending"
        method_name = {"artists": "artist", "albums": "album"}.get(media, "title") if sort == "title" else sort
        params["sort"] = {"method": method_name, "order": order, "ignorearticle": True}
        filters = []
        if query:
            filters.append({"field": field_name, "operator": "contains", "value": query})
        if unwatched_only and media in VIDEO_MEDIA:
            filters.append({"field": "playcount", "operator": "is", "value": "0"})
        if filters:
            params["filter"] = filters[0] if len(filters) == 1 else {"and": filters}
        if media == "episodes":
            if tvshowid is not None:
                params["tvshowid"] = int(tvshowid)
            if season is not None:
                if tvshowid is None:
                    raise ValueError("season needs tvshowid")
                params["season"] = int(season)
        res = await kodi(device).call(method, params) or {}
        items = res.get(key, [])
        for it in items:
            if "title" in it:
                it.pop("label", None)
            if "runtime" in it:
                it["runtime"] = fmt_seconds(it["runtime"])
            if "duration" in it:
                it["duration"] = fmt_seconds(it["duration"])
            r = it.get("resume")
            if isinstance(r, dict):
                it["resume"] = fmt_seconds(r.get("position")) if r.get("position") else None
        return guard.redact({"total": (res.get("limits") or {}).get("total", len(items)),
                             "id_field": id_key, "items": items})

    @mcp.tool()
    async def kodi_addons(device: str, enabled_only: bool = False) -> list[dict[str, Any]]:
        """Installed Kodi add-ons with version, type and whether each is enabled."""
        res = await kodi(device).call("Addons.GetAddons", {
            "properties": ["name", "version", "enabled", "broken"],
            **({"enabled": True} if enabled_only else {}),
        }) or {}
        return [
            {"id": a["addonid"], "name": a.get("name"), "type": a.get("type"),
             "version": a.get("version"), "enabled": a.get("enabled"),
             **({"broken": a["broken"]} if a.get("broken") else {})}
            for a in res.get("addons", [])
        ]

    @mcp.tool()
    async def kodi_jsonrpc(device: str, method: str, params: dict[str, Any] | None = None) -> Any:
        """Call one read-only Kodi JSON-RPC method (any *.Get* method, JSONRPC.Ping,
        JSONRPC.Version, JSONRPC.Introspect) and return its raw result, with credentials
        masked. Examples: "Settings.GetSettingValue" {"setting": "audiooutput.audiodevice"},
        "Files.GetSources" {"media": "video"}, "PVR.GetChannels" {"channelgroupid": "alltv"},
        "Playlist.GetItems" {"playlistid": 1}, "JSONRPC.Introspect" {"filter": {"id":
        "Player.Open", "type": "method"}}. Use the dedicated tools for anything that changes state."""
        m = guard.check_read_method(method)
        return guard.redact(await kodi(device).call(m, params))

    # -------------------------------------------------------- control tools

    @mcp.tool()
    async def kodi_play(
        device: str,
        kind: Literal["movie", "episode", "musicvideo", "song", "album", "artist", "file"],
        id: int | None = None,
        file: str = "",
        resume: bool = True,
    ) -> str:
        """Start playback (needs allow_control). Either a library item (kind + id from
        kodi_library_search) or kind="file" with a path/URL (smb://, nfs://, /storage/...,
        http(s)://, plugin://...). resume: continue from the saved position if any."""
        c = controllable(device)
        if kind == "file":
            if not file:
                raise ValueError("kind=file needs 'file'")
            item: dict[str, Any] = {"file": file}
        else:
            if id is None:
                raise ValueError(f"kind={kind} needs 'id'")
            item = {PLAYABLE[kind]: int(id)}
        opts = {"resume": True} if resume and kind in {"movie", "episode", "musicvideo", "file"} else {}
        await c.call("Player.Open", {"item": item, **({"options": opts} if opts else {})})
        return f"started {kind} {id if kind != 'file' else guard.redact_text(file)}"

    @mcp.tool()
    async def kodi_player_control(
        device: str,
        action: PlayerAction,
        seek_seconds: int | None = None,
        seek_percent: float | None = None,
    ) -> dict[str, Any]:
        """Control the active player (needs allow_control).

        action: play_pause, stop, next, previous, seek, toggle_subtitles, next_subtitle,
                next_audio_stream.
        seek: relative with seek_seconds (e.g. 30 or -10), or absolute with seek_percent (0-100).
        """
        c = controllable(device)
        p = await active_player(c)
        if not p:
            raise KodiError(f"{device}: nothing is playing")
        pid = p["playerid"]
        if action == "play_pause":
            res = await c.call("Player.PlayPause", {"playerid": pid, "play": "toggle"})
            return {"state": "playing" if (res or {}).get("speed") else "paused"}
        if action == "stop":
            await c.call("Player.Stop", {"playerid": pid})
        elif action in {"next", "previous"}:
            await c.call("Player.GoTo", {"playerid": pid, "to": action})
        elif action == "seek":
            if seek_percent is not None:
                value: Any = {"percentage": max(0.0, min(100.0, float(seek_percent)))}
            elif seek_seconds is not None:
                value = {"seconds": int(seek_seconds)}
            else:
                raise ValueError("seek needs seek_seconds or seek_percent")
            res = await c.call("Player.Seek", {"playerid": pid, "value": value}) or {}
            return {"position": fmt_time(res.get("time")), "duration": fmt_time(res.get("totaltime"))}
        elif action == "toggle_subtitles":
            props = await c.call("Player.GetProperties", {"playerid": pid, "properties": ["subtitleenabled"]}) or {}
            on = not props.get("subtitleenabled")
            await c.call("Player.SetSubtitle", {"playerid": pid, "subtitle": "on" if on else "off"})
            return {"subtitles": "on" if on else "off"}
        elif action == "next_subtitle":
            await c.call("Player.SetSubtitle", {"playerid": pid, "subtitle": "next", "enable": True})
        elif action == "next_audio_stream":
            await c.call("Player.SetAudioStream", {"playerid": pid, "stream": "next"})
        return {"ok": True, "action": action}

    @mcp.tool()
    async def kodi_set_volume(device: str, volume: int | None = None, mute: bool | None = None) -> dict[str, Any]:
        """Set the volume (0-100) and/or mute state (needs allow_control)."""
        c = controllable(device)
        if volume is None and mute is None:
            raise ValueError("give volume and/or mute")
        if volume is not None:
            await c.call("Application.SetVolume", {"volume": max(0, min(100, int(volume)))})
        if mute is not None:
            await c.call("Application.SetMute", {"mute": bool(mute)})
        return await c.call("Application.GetProperties", {"properties": ["volume", "muted"]})

    @mcp.tool()
    async def kodi_navigate(device: str, action: NavAction | None = None, text: str = "") -> str:
        """Remote-control style navigation (needs allow_control): up, down, left, right,
        select, back, home, info, context_menu, show_osd, show_codec. Or send `text` to
        an open on-screen keyboard (e.g. a search box)."""
        c = controllable(device)
        if text:
            await c.call("Input.SendText", {"text": text, "done": True})
            return "text sent"
        if not action:
            raise ValueError("give action or text")
        await c.call(NAV_METHODS[action])
        return f"{action} sent"

    @mcp.tool()
    async def kodi_notify(device: str, title: str, message: str, seconds: int = 5) -> str:
        """Show a notification on the TV (needs allow_control)."""
        c = controllable(device)
        await c.call("GUI.ShowNotification", {
            "title": title[:100], "message": message[:300],
            "displaytime": max(1, min(int(seconds), 30)) * 1000,
        })
        return "shown"

    @mcp.tool()
    async def kodi_library_update(device: str, library: Literal["video", "audio"] = "video",
                                  clean: bool = False) -> str:
        """Scan sources for new media, or with clean=true remove entries whose files are
        gone (needs allow_control). Runs in the background on Kodi."""
        c = controllable(device)
        ns = "VideoLibrary" if library == "video" else "AudioLibrary"
        await c.call(f"{ns}.{'Clean' if clean else 'Scan'}", {"showdialogs": False})
        return f"{library} library {'clean' if clean else 'scan'} started"

    # -------------------------------------------------- LibreELEC (SSH) tools

    @mcp.tool()
    async def kodi_system_health(device: str) -> dict[str, Any]:
        """LibreELEC system health over SSH: version, Pi model, uptime, load, CPU temperature,
        clock/voltage, throttling and under-voltage flags (decoded), memory, /flash and
        /storage usage, Kodi service state, failed systemd units, Kodi crash logs.
        Returns findings with a severity and suggested fix."""
        outs = await ssh(device, list(system.HEALTH_COMMANDS.values()))
        raw = dict(zip(system.HEALTH_COMMANDS, outs))
        return system.health(raw)

    @mcp.tool()
    async def kodi_log(
        device: str,
        level: Literal["", "debug", "info", "warning", "error"] = "",
        contains: str = "",
        previous: bool = False,
        limit: int = 200,
    ) -> list[dict[str, str]]:
        """Read kodi.log (or kodi.old.log with previous=true: the run before the last
        restart, useful after a crash). Newest last.

        level: only entries at this level or worse. contains: case-insensitive text filter.
        limit: newest N matching entries (max 2000). Credentials in URLs are masked.
        """
        path = system.KODI_OLD_LOG if previous else system.KODI_LOG
        (text,) = await ssh(device, [f"tail -n 20000 {path}"])
        entries = system.parse_kodi_log(text)
        if level:
            floor = system.LEVELS.index(level)
            entries = [e for e in entries if e["level"] in system.LEVELS and system.LEVELS.index(e["level"]) >= floor]
        if contains:
            c = contains.lower()
            entries = [e for e in entries if c in e["message"].lower() or c in e["component"].lower()]
        return entries[-max(1, min(int(limit), 2000)):]

    @mcp.tool()
    async def kodi_analyze_log(device: str, previous: bool = False) -> dict[str, Any]:
        """Summarise kodi.log (or kodi.old.log): entries by level, Kodi start times, the most
        frequent warning/error patterns and the latest errors."""
        path = system.KODI_OLD_LOG if previous else system.KODI_LOG
        (text,) = await ssh(device, [f"tail -n 20000 {path}"])
        return system.analyze_kodi_log(system.parse_kodi_log(text))

    @mcp.tool()
    async def kodi_journal(device: str, unit: str = "", priority: Literal["", "err", "warning", "notice", "info"] = "",
                           since: str = "", lines: int = 200) -> str:
        """Read the LibreELEC systemd journal. unit: e.g. "kodi", "connman", "smbd",
        "docker"; priority: err/warning/...; since: e.g. "-1h", "today", "2024-05-01 10:00";
        lines: newest N (max 2000)."""
        argv = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(max(1, min(int(lines), 2000)))]
        if unit:
            if not guard.WORD_RE.match(unit):
                raise guard.CommandRejected(f"invalid unit name: {unit!r}")
            argv += ["-u", unit]
        if priority:
            argv += ["-p", priority]
        if since:
            if not all(ch.isalnum() or ch in " -:+" for ch in since):
                raise guard.CommandRejected(f"invalid since: {since!r}")
            argv += ["--since", since]
        (text,) = await ssh(device, [shlex.join(argv)])
        return guard.redact_text(text)

    @mcp.tool()
    async def kodi_run_command(device: str, command: str) -> str:
        """Run one allowlisted read-only command on LibreELEC over SSH and return its output.

        Allowed: cat/head/tail of /proc, /sys, the Kodi logs, /etc/os-release, /flash/*.txt;
        ls/du under /storage, /flash, /var/media, /media; df, free, uptime, uname, date, ps,
        top -b -n 1, lsusb, lsblk, mount, findmnt, ss, netstat, lscpu, dmesg, ip (show only),
        connmanctl state/technologies/services, vcgencmd (measure_temp, get_throttled,
        measure_clock arm, get_config int, codec_enabled HEVC, ...), systemctl (status,
        list-units, ...), journalctl (no follow), ping -c 1..10. No shell syntax.
        """
        cmd = guard.check_command(command)
        (text,) = await ssh(device, [cmd])
        return guard.redact_text(text)

