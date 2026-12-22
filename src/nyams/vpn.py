import ipaddress
import re
import subprocess

import requests
from rich.console import Console
from rich.markup import escape

console: Console = Console()

IP_ENDPOINTS: list[str] = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://ident.me",
    "https://checkip.amazonaws.com",
]


def _valid_ipv4(text: str) -> str | None:
    """Return the normalized IPv4 address, or None (rejects 999.999...)."""
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return str(addr) if isinstance(addr, ipaddress.IPv4Address) else None


def get_ip_with_retries(context: str = "local") -> str | None:
    """Get public IPv4 address, either locally or from within qBittorrent."""
    for endpoint in IP_ENDPOINTS:
        try:
            if context == "local":
                response = requests.get(endpoint, timeout=5)
                if response.status_code == 200:
                    ip = _valid_ipv4(response.text)
                    if ip:
                        return ip
            else:
                for cmd in (
                    ["curl", "-s", "--connect-timeout", "5"],
                    ["wget", "-qO-", "--timeout=5"],
                ):
                    try:
                        result = subprocess.run(
                            ["podman", "exec", "qbittorrent", *cmd, endpoint],
                            capture_output=True,
                            text=True,
                            timeout=7,
                        )
                    except (OSError, subprocess.TimeoutExpired):
                        continue
                    if result.returncode == 0:
                        ip = _valid_ipv4(result.stdout)
                        if ip:
                            return ip
        except requests.RequestException:
            continue
    return None


def get_country(ip: str, context: str = "local") -> str:
    """Get country code for an IP address (best effort)."""
    if _valid_ipv4(ip) is None:
        return "Unknown"
    url = f"https://ipinfo.io/{ip}/country"
    try:
        if context == "local":
            response = requests.get(url, timeout=5)
            if response.status_code == 200:
                country = response.text.strip()
                return country if re.fullmatch(r"[A-Z]{2}", country) else "Unknown"
        else:
            result = subprocess.run(
                [
                    "podman",
                    "exec",
                    "qbittorrent",
                    "curl",
                    "-s",
                    "--connect-timeout",
                    "5",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=7,
            )
            if result.returncode == 0:
                country = result.stdout.strip()
                return country if re.fullmatch(r"[A-Z]{2}", country) else "Unknown"
    except (requests.RequestException, OSError, subprocess.TimeoutExpired):
        pass
    return "Unknown"


def _container_state(name: str) -> str | None:
    """Exact-name container state, or None if podman cannot be queried."""
    try:
        result = subprocess.run(
            [
                "podman",
                "ps",
                "-a",
                "--filter",
                f"name=^{name}$",
                "--format",
                "{{.State}}",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except FileNotFoundError:
        console.print("[red]podman not found in PATH.[/red]")
        return None
    except (OSError, subprocess.TimeoutExpired) as e:
        console.print(f"[red]Could not query podman: {escape(str(e))}[/red]")
        return None
    if result.returncode != 0:
        console.print(
            f"[red]podman ps failed (exit {result.returncode}): "
            f"{escape((result.stderr or '').strip())}[/red]"
        )
        return None
    return result.stdout.strip().lower()


def check_vpn() -> bool:
    """Compare local vs qBittorrent public IPv4.

    Honest limits: this checks IPv4 only (IPv6/DNS leaks are NOT
    checked), different IPs are consistent with masking but not proof
    of a VPN (a proxy/CGNAT would also differ), and both IPs are sent
    to public IP-echo services and ipinfo.io. Returns False on a leak
    or when the check cannot be completed.
    """
    console.print(
        "[dim]Note: this sends your local and qBittorrent public IPv4 "
        "addresses to public IP-echo services and ipinfo.io. It checks "
        "IPv4 only — IPv6 and DNS leaks are not checked.[/dim]"
    )
    console.print("[bold blue]Getting your local IP...[/bold blue]")
    local_ip = get_ip_with_retries("local")
    if not local_ip:
        console.print(
            "[bold red]Failed to get your local IP address from any endpoint.[/bold red]"
        )
        return False

    local_country = get_country(local_ip, "local")
    console.print(
        f"Your Local IP: [cyan]{escape(local_ip)}[/cyan] ({escape(local_country)})"
    )

    console.print("\n[bold blue]Getting your qBittorrent IP...[/bold blue]")
    state = _container_state("qbittorrent")
    if state is None:
        return False
    if state != "running":
        gluetun_state = _container_state("gluetun")
        console.print(
            "[bold yellow]qBittorrent container is not running"
            f"{f' (state: {escape(state)})' if state else ' (not found)'}. "
            "Cannot verify VPN masking.[/bold yellow]"
        )
        if gluetun_state == "running":
            console.print(
                "[dim]Gluetun is running while qBittorrent is down; that "
                "can be the killswitch working as intended, not a leak.[/dim]"
            )
        return False

    qbit_ip = get_ip_with_retries("qbittorrent")
    if not qbit_ip:
        console.print(
            "[bold red]Failed to get qBittorrent IP from any endpoint. "
            "If the VPN tunnel is down this may be the killswitch "
            "blocking traffic — check Gluetun logs.[/bold red]"
        )
        return False

    qbit_country = get_country(qbit_ip, "qbittorrent")
    console.print(
        f"qBittorrent IP: [cyan]{escape(qbit_ip)}[/cyan] ({escape(qbit_country)})"
    )

    console.print("\n" + "=" * 40)
    if local_ip == qbit_ip:
        console.print(
            "[bold red]WARNING: Your IPv4 addresses are the same! "
            "qBittorrent is exposing your IP![/bold red]"
        )
        console.print("=" * 40 + "\n")
        return False
    console.print(
        "[bold green]IPv4 addresses differ — consistent with VPN "
        "masking, but not proof (IPv6/DNS not checked; a proxy would "
        "also differ).[/bold green]"
    )
    console.print("=" * 40 + "\n")
    return True
