from __future__ import annotations

"""mihomo/clash runtime: spin up local HTTP proxies bound to selected outbound nodes."""

import copy
import io
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

import httpx
import yaml


RUNTIME_MIHOmo_DIR = Path(__file__).resolve().parent / "runtime" / "mihomo"
RUNTIME_MIHOmo_BIN = RUNTIME_MIHOmo_DIR / "mihomo.exe"
RUNTIME_MIHOmo_GEOIP = RUNTIME_MIHOmo_DIR / "geoip.metadb"
RUNTIME_MIHOmo_GEOIP_DAT = RUNTIME_MIHOmo_DIR / "GeoIP.dat"
RUNTIME_MIHOmo_COUNTRY_MMDB = RUNTIME_MIHOmo_DIR / "country.mmdb"

DEFAULT_MIHOmo_DOWNLOAD_URL = "https://github.com/MetaCubeX/mihomo/releases/latest/download/mihomo-windows-amd64-compatible.zip"
DEFAULT_GEOIP_METADB_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
DEFAULT_GEOIP_DAT_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
DEFAULT_COUNTRY_MMDB_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb"


@dataclass(frozen=True)
class ProxyEndpoint:
    name: str
    group_name: str


@dataclass
class ProxyProcess:
    node: ProxyEndpoint
    mixed_port: int
    controller_port: int
    socks_port: int
    redir_port: int
    config_path: Path
    log_path: Path
    process: subprocess.Popen

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.mixed_port}"

    @property
    def controller_url(self) -> str:
        return f"http://127.0.0.1:{self.controller_port}"


def resolve_mihomo_binary(explicit_path: str = "") -> Path:
    if explicit_path:
        path = Path(explicit_path).expanduser().resolve()
        if path.exists():
            return path
        raise RuntimeError(f"mihomo 可执行文件不存在: {path}")
    if RUNTIME_MIHOmo_BIN.exists():
        return RUNTIME_MIHOmo_BIN
    raise RuntimeError("未找到 mihomo 可执行文件，请显式传入 --mihomo-bin")


def ensure_runtime_mihomo(explicit_path: str = "") -> Path:
    RUNTIME_MIHOmo_DIR.mkdir(parents=True, exist_ok=True)
    ensure_runtime_geodata()
    if RUNTIME_MIHOmo_BIN.exists():
        return RUNTIME_MIHOmo_BIN
    if explicit_path:
        source = resolve_mihomo_binary(explicit_path)
        if source.resolve() == RUNTIME_MIHOmo_BIN.resolve():
            return RUNTIME_MIHOmo_BIN
        shutil.copy2(source, RUNTIME_MIHOmo_BIN)
        return RUNTIME_MIHOmo_BIN
    try:
        source = resolve_mihomo_binary("")
        if source.resolve() == RUNTIME_MIHOmo_BIN.resolve():
            return RUNTIME_MIHOmo_BIN
        shutil.copy2(source, RUNTIME_MIHOmo_BIN)
        return RUNTIME_MIHOmo_BIN
    except Exception:
        pass
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        response = client.get(DEFAULT_MIHOmo_DOWNLOAD_URL)
        response.raise_for_status()
        content = response.content
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        exe_names = [name for name in archive.namelist() if name.lower().endswith('.exe')]
        if not exe_names:
            raise RuntimeError("下载的 mihomo 压缩包中未找到 exe")
        with archive.open(exe_names[0]) as src, RUNTIME_MIHOmo_BIN.open('wb') as dst:
            shutil.copyfileobj(src, dst)
    return RUNTIME_MIHOmo_BIN


def _download_binary_file(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        response = client.get(url)
        response.raise_for_status()
        target.write_bytes(response.content)


def ensure_runtime_geodata() -> None:
    downloads = [
        (RUNTIME_MIHOmo_GEOIP, DEFAULT_GEOIP_METADB_URL),
        (RUNTIME_MIHOmo_GEOIP_DAT, DEFAULT_GEOIP_DAT_URL),
        (RUNTIME_MIHOmo_COUNTRY_MMDB, DEFAULT_COUNTRY_MMDB_URL),
    ]
    for target, url in downloads:
        if target.exists() and target.stat().st_size > 0:
            continue
        _download_binary_file(url, target)


def _safe_copy_file(src: Path, dst: Path) -> None:
    if not src.exists():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    shutil.copyfile(src, dst)
    shutil.copystat(src, dst)


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(sock.getsockname()[1])


def _is_info_proxy_name(name: str) -> bool:
    text = str(name or "").strip().lower()
    return text.startswith("traffic:") or text.startswith("expire:") or text.startswith("remaining:") or text.startswith("到期") or text.startswith("剩余流量")


def load_group_entries(config_path: str | Path, group_name: str = "US") -> tuple[list[ProxyEndpoint], list[str]]:
    data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    groups = data.get("proxy-groups") or []
    proxy_names = {str(item.get("name") or "").strip() for item in (data.get("proxies") or []) if str(item.get("name") or "").strip()}
    group_map = {str(group.get("name") or "").strip(): group for group in groups if str(group.get("name") or "").strip()}
    if group_name not in group_map:
        raise RuntimeError(f"代理配置中不存在分组: {group_name}")

    resolved: list[str] = []
    info_nodes: list[str] = []
    seen_groups: set[str] = set()
    seen_nodes: set[str] = set()
    seen_info_nodes: set[str] = set()

    def visit(name: str) -> None:
        item = str(name or "").strip()
        if not item or item.upper() in {"DIRECT", "REJECT"}:
            return
        if item in proxy_names:
            if _is_info_proxy_name(item):
                if item not in seen_info_nodes:
                    seen_info_nodes.add(item)
                    info_nodes.append(item)
                return
            if item not in seen_nodes:
                seen_nodes.add(item)
                resolved.append(item)
            return
        group = group_map.get(item)
        if group is None or item in seen_groups:
            return
        seen_groups.add(item)
        for child in group.get("proxies") or []:
            visit(str(child or ""))

    visit(group_name)
    nodes = [ProxyEndpoint(name=name, group_name=group_name) for name in resolved]
    if not nodes:
        raise RuntimeError(f"分组 {group_name} 中未解析到可用节点")
    return nodes, info_nodes


def load_group_display_entries(config_path: str | Path, group_name: str = "US") -> tuple[list[ProxyEndpoint], list[str]]:
    data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    groups = data.get("proxy-groups") or []
    proxy_names = {str(item.get("name") or "").strip() for item in (data.get("proxies") or []) if str(item.get("name") or "").strip()}
    group_map = {str(group.get("name") or "").strip(): group for group in groups if str(group.get("name") or "").strip()}
    if group_name not in group_map:
        raise RuntimeError(f"代理配置中不存在分组: {group_name}")

    direct_entries = [str(item or "").strip() for item in (group_map[group_name].get("proxies") or [])]
    usable_entries = [item for item in direct_entries if item and item.upper() not in {"DIRECT", "REJECT"}]
    has_explicit_groups = any(item in group_map and item not in {"Proxies", "Final"} for item in usable_entries)
    skip_groups = {"Proxies", "Final"} if has_explicit_groups else set()

    resolved: list[str] = []
    info_nodes = [item for item in usable_entries if item not in skip_groups and item in proxy_names and _is_info_proxy_name(item)]
    seen_groups: set[str] = set()
    seen_nodes: set[str] = set()

    def visit(name: str) -> None:
        item = str(name or "").strip()
        if not item or item.upper() in {"DIRECT", "REJECT"} or item in skip_groups:
            return
        if item in proxy_names:
            if _is_info_proxy_name(item):
                return
            if item not in seen_nodes:
                seen_nodes.add(item)
                resolved.append(item)
            return
        group = group_map.get(item)
        if group is None or item in seen_groups:
            return
        seen_groups.add(item)
        for child in group.get("proxies") or []:
            visit(str(child or ""))

    for entry in usable_entries:
        visit(entry)
    nodes = [ProxyEndpoint(name=name, group_name=group_name) for name in resolved]
    if not nodes:
        raise RuntimeError(f"分组 {group_name} 中未解析到可用展示节点")
    return nodes, info_nodes


def load_group_nodes(config_path: str | Path, group_name: str = "US") -> list[ProxyEndpoint]:
    nodes, _info_nodes = load_group_entries(config_path, group_name)
    return nodes


def _build_instance_config(base_config_path: str | Path, node: ProxyEndpoint, port_seed: int) -> tuple[dict, Path]:
    data = yaml.safe_load(Path(base_config_path).read_text(encoding="utf-8")) or {}
    conf = copy.deepcopy(data)
    mixed_port = port_seed
    socks_port = port_seed + 1
    redir_port = port_seed + 2
    http_port = port_seed + 3
    controller_port = port_seed + 10
    conf["mixed-port"] = mixed_port
    conf["socks-port"] = socks_port
    conf["redir-port"] = redir_port
    conf["port"] = http_port
    conf["external-controller"] = f"127.0.0.1:{controller_port}"
    conf["geo-auto-update"] = False
    conf["geodata-mode"] = False
    if "geox-url" in conf:
        geox_url = conf.get("geox-url") or {}
        if isinstance(geox_url, dict):
            geox_url.pop("mmdb", None)
            if geox_url:
                conf["geox-url"] = geox_url
            else:
                conf.pop("geox-url", None)
    if "secret" in conf:
        conf["secret"] = ""

    groups = conf.get("proxy-groups") or []
    for group in groups:
        group_name = str(group.get("name") or "").strip()
        if group_name == node.group_name:
            group["proxies"] = [node.name]
        elif group_name == "OpenAI":
            group["proxies"] = [node.name]

    temp_dir = Path(tempfile.mkdtemp(prefix="mihomo_instance_"))
    config_path = temp_dir / f"{node.name.replace(' ', '_')}.yaml"
    config_path.write_text(yaml.safe_dump(conf, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return conf, config_path


def _launch_mihomo(binary_path: Path, config_path: Path, log_path: Path) -> subprocess.Popen:
    log_file = log_path.open("ab")
    candidates = [
        [str(binary_path), "-f", str(config_path)],
        [str(binary_path), "-d", str(config_path.parent), "-f", str(config_path)],
    ]
    last_process = None
    for command in candidates:
        startupinfo = None
        creationflags = 0
        if hasattr(subprocess, 'CREATE_NO_WINDOW'):
            creationflags = subprocess.CREATE_NO_WINDOW
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
        process = subprocess.Popen(
            command, stdout=log_file, stderr=log_file, cwd=str(config_path.parent),
            startupinfo=startupinfo, creationflags=creationflags,
        )
        time.sleep(1.0)
        if process.poll() is None:
            return process
        last_process = process
    raise RuntimeError(f"mihomo 启动失败，请检查日志: {log_path}; exit={last_process.poll() if last_process else 'unknown'}")


def _wait_controller_ready(controller_url: str, timeout_seconds: int = 20) -> None:
    deadline = time.time() + timeout_seconds
    last_error = ""
    while time.time() < deadline:
        try:
            with httpx.Client(timeout=2.0) as client:
                response = client.get(f"{controller_url}/version")
                if response.status_code == 200:
                    return
        except Exception as exc:
            last_error = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"mihomo 控制器未就绪: {controller_url}; last_error={last_error}")


class ProxyPool:
    def __init__(
        self,
        mihomo_bin: str,
        proxy_config: str,
        *,
        proxy_group: str = "US",
        workers: int = 1,
        base_port: int = 24000,
        selected_node_names: list[str] | None = None,
    ) -> None:
        self._mihomo_bin = ensure_runtime_mihomo(mihomo_bin)
        self._proxy_config = str(Path(proxy_config).resolve())
        self._proxy_group = proxy_group
        self._workers = max(1, workers)
        self._base_port = max(10000, base_port)
        self._selected_node_names = [str(name).strip() for name in (selected_node_names or []) if str(name).strip()]
        self._instances: list[ProxyProcess] = []
        self._available: list[ProxyProcess] = []
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

    def start(self) -> None:
        nodes = load_group_nodes(self._proxy_config, self._proxy_group)
        if self._selected_node_names:
            selected_map = {node.name: node for node in nodes}
            selected = []
            for name in self._selected_node_names:
                node = selected_map.get(name)
                if node is None:
                    raise RuntimeError(f"选中的代理节点不存在: {name}")
                selected.append(node)
        else:
            selected = nodes[: self._workers]
        if self._workers > len(selected):
            raise RuntimeError(f"worker 数 {self._workers} 超过可用节点数 {len(selected)}")
        selected = selected[: self._workers]
        try:
            for idx, node in enumerate(selected):
                port_seed = self._base_port + idx * 20
                worker_dir = RUNTIME_MIHOmo_DIR / f"worker_{idx:02d}"
                worker_dir.mkdir(parents=True, exist_ok=True)
                _safe_copy_file(RUNTIME_MIHOmo_GEOIP, worker_dir / RUNTIME_MIHOmo_GEOIP.name)
                _safe_copy_file(RUNTIME_MIHOmo_GEOIP_DAT, worker_dir / RUNTIME_MIHOmo_GEOIP_DAT.name)
                _safe_copy_file(RUNTIME_MIHOmo_COUNTRY_MMDB, worker_dir / RUNTIME_MIHOmo_COUNTRY_MMDB.name)
                _conf, generated_config_path = _build_instance_config(self._proxy_config, node, port_seed)
                config_path = worker_dir / generated_config_path.name
                _safe_copy_file(generated_config_path, config_path)
                log_path = config_path.parent / "mihomo.log"
                process = _launch_mihomo(self._mihomo_bin, config_path, log_path)
                instance = ProxyProcess(
                    node=node,
                    mixed_port=port_seed,
                    controller_port=port_seed + 10,
                    socks_port=port_seed + 1,
                    redir_port=port_seed + 2,
                    config_path=config_path,
                    log_path=log_path,
                    process=process,
                )
                try:
                    _wait_controller_ready(instance.controller_url)
                except Exception:
                    try:
                        process.kill()
                    except Exception:
                        pass
                    detail = ""
                    try:
                        detail = instance.log_path.read_text(encoding="utf-8", errors="ignore")[-2000:]
                    except Exception:
                        pass
                    raise RuntimeError(f"mihomo 控制器未就绪: {instance.controller_url}; log={detail}")
                self._instances.append(instance)
        except Exception:
            self.shutdown()
            raise
        with self._cond:
            self._available = list(self._instances)
            self._cond.notify_all()

    def acquire(self) -> ProxyProcess:
        with self._cond:
            while not self._available:
                self._cond.wait()
            return self._available.pop(0)

    def release(self, instance: ProxyProcess) -> None:
        with self._cond:
            if instance not in self._available:
                self._available.append(instance)
                self._cond.notify()

    def shutdown(self) -> None:
        for instance in self._instances:
            try:
                instance.process.terminate()
                instance.process.wait(timeout=5)
            except Exception:
                try:
                    instance.process.kill()
                except Exception:
                    pass
        self._instances = []
        with self._cond:
            self._available = []
