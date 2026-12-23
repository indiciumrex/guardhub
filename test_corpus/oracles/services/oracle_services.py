"""Independent ground truth for exposed_services (Gate L, CI header-truth). Lab origins only.

    python3 oracle_services.py ORIGIN [ORIGIN ...] > services.json

Not the scanner's method: the scanner sends one harmless message and judges the shape of the answer.
This asks the real question with each product's own client library and no credentials: can an anonymous
client READ from it?

    redis-py    INFO and DBSIZE                  -> redis_open
    PyMongo     the list of database names       -> mongodb_open
    pymemcache  the server's statistics          -> memcached_open
    docker-py   version and list of containers   -> docker_api_open
    REST        the list of indexes (_cat)       -> elasticsearch_open
    REST        the node's configuration          -> couchdb_open (an administrator's read)
    REST        the catalog of repositories       -> docker_registry_open
    DataStax    connect, SELECT release_version   -> cassandra_open

Any error (login required, refused, other protocol, timeout) means not open. A port the origin itself
uses is skipped, as the check declares. service-ports.txt names the lab services that must be up: their
ports are waited for, so a slow start cannot pass for "not open".

Output (merged by oracles/headers/compare.py): {origin: {"service_keys": ["<key>:<host:port>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import docker
from cassandra.cluster import Cluster
from cassandra.io.asyncioreactor import AsyncioConnection
import pymongo
import redis
from pymemcache.client.base import Client as Memcache

T = 5  # seconds
PORTS_FILE = "/o/service-ports.txt"


def read_redis(host: str, port: int) -> str:
    r = redis.Redis(host=host, port=port, socket_timeout=T, socket_connect_timeout=T)
    return f"redis {r.info('server')['redis_version']}, {r.dbsize()} keys"


def read_mongo(host: str, port: int) -> str:
    c = pymongo.MongoClient(host, port, serverSelectionTimeoutMS=T * 1000, socketTimeoutMS=T * 1000)
    return f"mongodb databases: {', '.join(c.list_database_names())}"


def read_memcached(host: str, port: int) -> str:
    version = Memcache((host, port), connect_timeout=T, timeout=T).stats()[b"version"]
    return f"memcached {version!r}"


def read_docker(host: str, port: int) -> str:
    c = docker.DockerClient(base_url=f"tcp://{host}:{port}", version="auto", timeout=T)
    return f"docker API {c.version()['ApiVersion']}, {len(c.containers.list(all=True))} containers"


def read_search(host: str, port: int) -> str:
    with urllib.request.urlopen(f"http://{host}:{port}/_cat/indices?format=json", timeout=T) as r:  # noqa: S310
        rows = json.load(r)
    if not isinstance(rows, list):
        raise ValueError("not a list of indexes")
    return f"elasticsearch, {len(rows)} indexes"


def get_json(url: str):
    with urllib.request.urlopen(url, timeout=T) as r:  # noqa: S310 (lab origins only)
        return json.load(r)


def read_couch(host: str, port: int) -> str:
    node = get_json(f"http://{host}:{port}/_membership")["all_nodes"][0]
    config = get_json(f"http://{host}:{port}/_node/{node}/_config")
    if "couchdb" not in config:
        raise ValueError("not CouchDB's configuration")
    return f"couchdb node {node}: configuration readable, {len(config)} sections"


def read_registry(host: str, port: int) -> str:
    rows = get_json(f"http://{host}:{port}/v2/_catalog")["repositories"]
    if not isinstance(rows, list):
        raise ValueError("not a list of repositories")
    return f"registry catalog, {len(rows)} repositories"


def read_cassandra(host: str, port: int) -> str:
    cluster = Cluster(
        [host], port=port, connection_class=AsyncioConnection, connect_timeout=T, protocol_version=4
    )
    try:
        row = cluster.connect().execute("SELECT release_version FROM system.local", timeout=T).one()
        return f"cassandra {row.release_version}"
    finally:
        cluster.shutdown()


SERVICES = [
    ("docker_api_open", 2375, read_docker),
    ("redis_open", 6379, read_redis),
    ("mongodb_open", 27017, read_mongo),
    ("elasticsearch_open", 9200, read_search),
    ("memcached_open", 11211, read_memcached),
    ("couchdb_open", 5984, read_couch),
    ("docker_registry_open", 5000, read_registry),
    ("cassandra_open", 9042, read_cassandra),
]


def connects(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=T).close()
    except OSError:
        return False
    return True


def wait_for_services() -> dict[str, list[int]]:
    """host -> the ports service-ports.txt says the lab runs there."""
    out: dict[str, list[int]] = {}
    if os.path.exists(PORTS_FILE):
        with open(PORTS_FILE, encoding="utf-8") as f:
            for ln in f:
                if ln.strip() and not ln.startswith("#"):
                    target, *ports = ln.split()
                    out[f"{target}.lab.test"] = [int(p) for p in ports]
    return out


def judge(origin: str, declared: dict[str, list[int]]) -> dict:
    u = urlparse(origin)
    host = u.hostname or ""
    keys: list[str] = []
    notes: list[str] = []
    for port in declared.get(host, []):
        deadline = time.time() + 180
        while not connects(host, port):
            if time.time() > deadline:
                notes.append(f"fetch failed (services oracle): {host}:{port} never answered")
                return {"service_keys": [], "notes": notes}
            time.sleep(2)
    for key, port, read in SERVICES:
        if port == u.port or not connects(host, port):
            continue
        try:
            notes.append(f":{port} anonymous read OK: {read(host, port)}")
            keys.append(f"{key}:{host}:{port}")
        except Exception as e:  # noqa: BLE001 (any failure to read is the same fact: not open)
            notes.append(f":{port} no anonymous read: {type(e).__name__}: {' '.join(str(e).split())[:120]}")
    return {"service_keys": sorted(keys), "notes": notes}


if __name__ == "__main__":
    origins, declared = sys.argv[1:], wait_for_services()
    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(lambda o: judge(o, declared), origins))
    json.dump(dict(zip(origins, results, strict=True)), sys.stdout, indent=1)
