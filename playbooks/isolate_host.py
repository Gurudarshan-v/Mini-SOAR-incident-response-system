import ipaddress
import platform
import subprocess
import app.config as config

SOC_MANAGEMENT_IP = "10.0.0.1"


def _build_isolate_commands(os_name: str) -> list[list[str]]:
    if os_name == "Windows":
        return [
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=MiniSOAR_Quarantine_AllowSOC_In", "dir=in", "action=allow",
                f"remoteip={SOC_MANAGEMENT_IP}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=MiniSOAR_Quarantine_AllowSOC_Out", "dir=out", "action=allow",
                f"remoteip={SOC_MANAGEMENT_IP}",
            ],
            [
                "netsh", "advfirewall", "set", "allprofiles",
                "firewallpolicy", "blockinbound,blockoutbound",
            ],
        ]
    return [
        ["iptables", "-P", "INPUT", "DROP"],
        ["iptables", "-P", "OUTPUT", "DROP"],
        ["iptables", "-A", "INPUT", "-s", SOC_MANAGEMENT_IP, "-j", "ACCEPT"],
        ["iptables", "-A", "OUTPUT", "-d", SOC_MANAGEMENT_IP, "-j", "ACCEPT"],
    ]


def _build_unisolate_commands(os_name: str) -> list[list[str]]:
    if os_name == "Windows":
        return [
            [
                "netsh", "advfirewall", "set", "allprofiles",
                "firewallpolicy", "blockinbound,allowoutbound",
            ],
            [
                "netsh", "advfirewall", "firewall", "delete", "rule",
                "name=MiniSOAR_Quarantine_AllowSOC_In",
            ],
            [
                "netsh", "advfirewall", "firewall", "delete", "rule",
                "name=MiniSOAR_Quarantine_AllowSOC_Out",
            ],
        ]
    return [
        ["iptables", "-P", "INPUT", "ACCEPT"],
        ["iptables", "-P", "OUTPUT", "ACCEPT"],
        ["iptables", "-D", "INPUT", "-s", SOC_MANAGEMENT_IP, "-j", "ACCEPT"],
        ["iptables", "-D", "OUTPUT", "-d", SOC_MANAGEMENT_IP, "-j", "ACCEPT"],
    ]


def run_isolate_host(agent_ip: str, reason: str) -> dict:
    """Quarantines an infected endpoint while keeping SOC management access open."""
    try:
        ip_obj = ipaddress.ip_address(agent_ip)
    except ValueError:
        return {"status": "failed", "detail": f"Invalid agent IP: {agent_ip}"}

    os_name = platform.system()
    ip_str = str(ip_obj)
    commands = _build_isolate_commands(os_name)
    formatted_cmds = [" ".join(cmd) for cmd in commands]

    if config.DRY_RUN:
        return {
            "status": "simulated",
            "playbook": "isolate_host",
            "os": os_name,
            "target_host": ip_str,
            "allowed_soc_ip": SOC_MANAGEMENT_IP,
            "commands": formatted_cmds,
            "reason": reason,
        }

    try:
        for cmd in commands:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        return {
            "status": "executed",
            "playbook": "isolate_host",
            "os": os_name,
            "target_host": ip_str,
            "commands": formatted_cmds,
            "reason": reason,
        }
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        return {
            "status": "failed",
            "playbook": "isolate_host",
            "os": os_name,
            "detail": f"Host isolation failed (run as Admin/root): {err}",
        }


def run_unisolate_host(agent_ip: str, reason: str) -> dict:
    """Restores normal firewall policies on a previously quarantined host."""
    try:
        ip_obj = ipaddress.ip_address(agent_ip)
    except ValueError:
        return {"status": "failed", "detail": f"Invalid agent IP: {agent_ip}"}

    os_name = platform.system()
    ip_str = str(ip_obj)
    commands = _build_unisolate_commands(os_name)
    formatted_cmds = [" ".join(cmd) for cmd in commands]

    if config.DRY_RUN:
        return {
            "status": "simulated",
            "playbook": "unisolate_host",
            "os": os_name,
            "target_host": ip_str,
            "commands": formatted_cmds,
            "reason": reason,
        }

    try:
        for cmd in commands:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        return {
            "status": "executed",
            "playbook": "unisolate_host",
            "os": os_name,
            "target_host": ip_str,
            "commands": formatted_cmds,
            "reason": reason,
        }
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        return {
            "status": "failed",
            "playbook": "unisolate_host",
            "os": os_name,
            "detail": f"Host un-isolation failed: {err}",
        }