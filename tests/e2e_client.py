import asyncio, json, os, sys
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main(url, token):
    async with streamablehttp_client(url, headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = await s.list_tools()
            print("TOOLS:", [t.name for t in tools.tools])
            for name, args in [
                ("mikrotik_list_routers", {}),
                ("mikrotik_export_config", {"router": "main"}),
                ("mikrotik_export_config", {"router": "main", "section": "ip firewall"}),
                ("mikrotik_analyze_logs", {"router": "main"}),
                ("mikrotik_run_command", {"router": "main", "command": "/ip address print"}),
                ("mikrotik_run_command", {"router": "main", "command": "/system reboot"}),
                ("mikrotik_security_audit", {"router": "main"}),
            ]:
                res = await s.call_tool(name, args)
                txt = " ".join(c.text for c in res.content if hasattr(c, "text"))
                print(f"--- {name} {args} error={res.isError}\n{txt[:700]}")

asyncio.run(main(sys.argv[1], sys.argv[2]))
