#!/usr/bin/env python3
"""Download and ingest CVE + ATT&CK data into a local knowledge graph.

Sources:
- MITRE CVE database (JSON feeds)
- MITRE ATT&CK STIX 2.1 bundles (enterprise-attack.json)

Output: SQLite database with nodes (CVEs, techniques, services) and edges
(affects, exploited-by, detected-by).
"""
import json
import sqlite3
import sys
import zipfile
import io
from pathlib import Path
from typing import Optional

import requests

DATA_DIR = Path(__file__).parent.parent.parent / "data"
DB_PATH = DATA_DIR / "knowledge_graph.db"

# MITRE ATT&CK STIX bundle (updated regularly)
ATTACK_STIX_URL = "https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json"

# NVD CVE feed (2.0 format) — recent CVEs (small feed, refreshed daily)
NVD_RECENT_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.zip"


def init_db(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Create the knowledge graph schema."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cves (
            id TEXT PRIMARY KEY,
            description TEXT,
            cvss_v3_score REAL,
            cvss_v3_severity TEXT,
            published TEXT,
            modified TEXT
        );

        CREATE TABLE IF NOT EXISTS cve_affected (
            cve_id TEXT,
            vendor TEXT,
            product TEXT,
            version TEXT,
            FOREIGN KEY (cve_id) REFERENCES cves(id)
        );

        CREATE TABLE IF NOT EXISTS attack_techniques (
            id TEXT PRIMARY KEY,
            name TEXT,
            description TEXT,
            tactics TEXT,       -- JSON array
            platforms TEXT,     -- JSON array
            detection TEXT
        );

        CREATE TABLE IF NOT EXISTS cve_technique_map (
            cve_id TEXT,
            technique_id TEXT,
            confidence TEXT,   -- 'high', 'medium', 'low'
            FOREIGN KEY (cve_id) REFERENCES cves(id),
            FOREIGN KEY (technique_id) REFERENCES attack_techniques(id)
        );

        CREATE INDEX IF NOT EXISTS idx_cve_affected_product ON cve_affected(product, vendor);
        CREATE INDEX IF NOT EXISTS idx_cve_cvss ON cves(cvss_v3_score DESC);
    """)
    conn.commit()
    return conn


def download_attack_stix(url: str = ATTACK_STIX_URL) -> Optional[dict]:
    """Download MITRE ATT&CK STIX bundle."""
    print(f"[kb] downloading ATT&CK STIX bundle from {url}")
    try:
        resp = requests.get(url, timeout=120, stream=True)
        resp.raise_for_status()
        data = resp.json()
        print(f"[kb] loaded {len(data.get('objects', []))} STIX objects")
        return data
    except requests.RequestException as e:
        print(f"[kb] download failed: {e}")
        return None


def ingest_attack_stix(conn: sqlite3.Connection, stix_data: dict) -> int:
    """Ingest ATT&CK STIX objects into the techniques table."""
    count = 0
    for obj in stix_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        technique_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break
        if not technique_id:
            continue

        # Extract tactics from kill chain phases
        tactics = json.dumps([
            p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])
        ])

        platforms = json.dumps(obj.get("x_mitre_platforms", []))

        conn.execute(
            "INSERT OR REPLACE INTO attack_techniques (id, name, description, tactics, platforms, detection) VALUES (?, ?, ?, ?, ?, ?)",
            (
                technique_id,
                obj.get("name", ""),
                obj.get("description", "")[:2000],
                tactics,
                platforms,
                json.dumps(obj.get("x_mitre_detection", ""))[:500],
            ),
        )
        count += 1
    conn.commit()
    print(f"[kb] ingested {count} ATT&CK techniques")
    return count


def download_nvd_recent(url: str = NVD_RECENT_URL) -> Optional[dict]:
    """Download the NVD 'recent' CVE feed (2.0 JSON in a zip)."""
    print(f"[kb] downloading NVD recent CVE feed from {url}")
    try:
        resp = requests.get(url, timeout=180, stream=True)
        resp.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            names = zf.namelist()
            if not names:
                print("[kb] empty zip from NVD")
                return None
            with zf.open(names[0]) as f:
                data = json.load(f)
        print(f"[kb] loaded NVD feed with {len(data.get('vulnerabilities', []))} CVE entries")
        return data
    except (requests.RequestException, zipfile.BadZipFile, json.JSONDecodeError) as e:
        print(f"[kb] NVD download failed: {e}")
        return None


def ingest_nvd_recent(conn: sqlite3.Connection, nvd_data: dict) -> int:
    """Ingest NVD 2.0 feed entries into cves + cve_affected tables."""
    count = 0
    for vuln in nvd_data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue

        # Description (en)
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        # CVSS v3 (prefer 3.1, fall back to 3.0)
        metrics = cve.get("metrics", {})
        cvss_score, cvss_severity = None, None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if metrics.get(key):
                m = metrics[key][0].get("cvssData", {})
                cvss_score = m.get("baseScore")
                cvss_severity = m.get("baseSeverity")
                break

        published = cve.get("published", "")
        modified = cve.get("lastModified", "")

        conn.execute(
            "INSERT OR REPLACE INTO cves (id, description, cvss_v3_score, cvss_v3_severity, published, modified) VALUES (?, ?, ?, ?, ?, ?)",
            (cve_id, desc[:4000], cvss_score, cvss_severity, published, modified),
        )

        # Affected products from CPE configurations
        configs = cve.get("configurations", [])
        for cfg in configs:
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")  # cpe:2.3:a:vendor:product:version:...
                    parts = criteria.split(":")
                    if len(parts) >= 6:
                        vendor, product, version = parts[3], parts[4], parts[5]
                        conn.execute(
                            "INSERT INTO cve_affected (cve_id, vendor, product, version) VALUES (?, ?, ?, ?)",
                            (cve_id, vendor, product, version),
                        )
        count += 1
    conn.commit()
    print(f"[kb] ingested {count} CVEs with affected-product records")
    return count


def query_exploits_for_service(
    conn: sqlite3.Connection,
    product: str,
    vendor: str = "",
) -> list:
    """Given a discovered service (product name), return ranked applicable CVEs."""
    query = """
        SELECT c.id, c.description, c.cvss_v3_score, c.cvss_v3_severity
        FROM cves c
        JOIN cve_affected a ON c.id = a.cve_id
        WHERE LOWER(a.product) LIKE LOWER(?)
    """
    params = [f"%{product}%"]
    if vendor:
        query += " AND LOWER(a.vendor) LIKE LOWER(?)"
        params.append(f"%{vendor}%")
    query += " ORDER BY c.cvss_v3_score DESC LIMIT 20"

    cursor = conn.execute(query, params)
    return [
        {"cve_id": row[0], "description": row[1], "cvss": row[2], "severity": row[3]}
        for row in cursor.fetchall()
    ]


def main():
    print("[kb] Phase 1 knowledge graph builder")
    conn = init_db()
    print(f"[kb] database initialized at {DB_PATH}")

    # Download and ingest ATT&CK
    stix = download_attack_stix()
    if stix:
        ingest_attack_stix(conn, stix)

    # Download and ingest NVD recent CVEs
    nvd = download_nvd_recent()
    if nvd:
        ingest_nvd_recent(conn, nvd)

    # TODO: CVE-to-technique mapping (manual curation + heuristics)

    for tbl in ("cves", "cve_affected", "attack_techniques"):
        n = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
        print(f"[kb] table {tbl}: {n} rows")

    print("[kb] done — ATT&CK techniques and NVD CVEs loaded.")
    conn.close()


if __name__ == "__main__":
    main()
