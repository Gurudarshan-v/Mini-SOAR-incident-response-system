import ipaddress
import platform
import subprocess
import app.config as config


def _build_block_commands(ip_str: str, os_name: str) -> list[list[str]]:
    if os_name == "Windows":
        rule_name = f"MiniSOAR_Block_{ip_str}"
        return [
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip_str}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=out", "action=block", f"remoteip={ip_str}",
            ],
        ]
    return [
        ["iptables", "-I", "INPUT", "1", "-s", ip_str, "-j", "DROP"],
    ]


def _build_unblock_commands(ip_str: str, os_name: str) -> list[list[str]]:
    if os_name == "Windows":
        rule_name = f"MiniSOAR_Block_{ip_str}"
        return [
            [
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name}",
            ],
        ]
    return [
        ["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"],
    ]


def run_block_ip(src_ip: str, reason: str) -> dict:
    """Blocks a malicious source IP using Windows Firewall (netsh) or Linux iptables."""
    try:
        ip_obj = ipaddress.ip_address(src_ip)
    except ValueError:
        return {"status": "failed", "detail": f"Invalid IP address: {src_ip}"}

    if ip_obj.version != 4:
        return {"status": "skipped", "detail": "IPv6 firewall rules not configured in MVP"}

    os_name = platform.system()
    ip_str = str(ip_obj)
    commands = _build_block_commands(ip_str, os_name)
    formatted_cmds = [" ".join(cmd) for cmd in commands]

    if config.DRY_RUN:
        return {
            "status": "simulated",
            "playbook": "block_ip",
            "os": os_name,
            "command": " ; ".join(formatted_cmds),
            "commands": formatted_cmds,
            "target": ip_str,
            "reason": reason,
        }

    try:
        for cmd in commands:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        return {
            "status": "executed",
            "playbook": "block_ip",
            "os": os_name,
            "command": " ; ".join(formatted_cmds),
            "commands": formatted_cmds,
            "target": ip_str,
            "reason": reason,
        }
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        return {
            "status": "failed",
            "playbook": "block_ip",
            "os": os_name,
            "detail": f"Firewall command failed (run as Admin/root): {err}",
        }


def run_unblock_ip(src_ip: str, reason: str) -> dict:
    """Removes an existing Windows Firewall or Linux iptables block for the target IP."""
    try:
        ip_obj = ipaddress.ip_address(src_ip)
    except ValueError:
        return {"status": "failed", "detail": f"Invalid IP address: {src_ip}"}

    os_name = platform.system()
    ip_str = str(ip_obj)
    commands = _build_unblock_commands(ip_str, os_name)
    formatted_cmds = [" ".join(cmd) for cmd in commands]

    if config.DRY_RUN:
        return {
            "status": "simulated",
            "playbook": "unblock_ip",
            "os": os_name,
            "command": " ; ".join(formatted_cmds),
            "commands": formatted_cmds,
            "target": ip_str,
            "reason": reason,
        }

    try:
        for cmd in commands:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        return {
            "status": "executed",
            "playbook": "unblock_ip",
            "os": os_name,
            "command": " ; ".join(formatted_cmds),
            "commands": formatted_cmds,
            "target": ip_str,
            "reason": reason,
        }
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        return {
            "status": "failed",
            "playbook": "unblock_ip",
            "os": os_name,
            "detail": f"Firewall rollback failed: {err}",
        }