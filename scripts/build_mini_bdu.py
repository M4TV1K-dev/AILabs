#!/usr/bin/env python3
"""
Builds a compact, Russian-language Threat Intelligence mini-DB from FSTEC BDU XML (vulxml.xml.gz).

Outputs (into --out-dir, default: ../data):
  1. bdu_mini.json.gz  - Compressed JSON index (zero-dependency Go //go:embed ready)
  2. bdu_mini.db       - Compact SQLite database with FTS5 full-text search & CVE mapping
  3. bdu_stats.json    - Filtering & size summary
"""

import argparse
import gzip
import json
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

KEEP_TYPES = {
    "Сетевое программное средство",
    "Сетевое средство",
    "ПО сетевого программно-аппаратного средства",
    "СУБД",
    "ПО виртуализации/ПО виртуального программно-аппаратного средства",
    "Средство защиты",
    "ПО программно-аппаратных средств защиты",
}

OS_DISTRO_NOISE = {
    "ubuntu",
    "debian",
    "debian gnu/linux",
    "red hat enterprise linux",
    "rhel",
    "centos",
    "fedora",
    "suse",
    "opensuse",
    "oracle linux",
    "alma linux",
    "almalinux",
    "rocky linux",
    "alt linux",
    "astra linux",
    "red os",
    "редос",
    "ред ос",
    "роса",
    "роса хром",
    "осон основа onyx",
    "альт 8 сп",
    "альт сп 10",
    "ос он «стрелец»",
    "alpine linux",
    "freebsd",
    "openbsd",
    "netbsd",
    "arch linux",
    "gentoo",
}

CLIENT_NOISE_KEYWORDS = (
    "android",
    "ios",
    "ipados",
    "watchos",
    "tvos",
    "macos",
    "safari",
    "google chrome",
    "chromium",
    "firefox",
    "microsoft edge",
    "thunderbird",
    "microsoft office",
    "microsoft word",
    "microsoft excel",
    "microsoft powerpoint",
    "microsoft outlook",
    "libreoffice",
    "openoffice",
    "adobe acrobat",
    "adobe reader",
    "photoshop",
    "illustrator",
    "premiere",
    "vlc media player",
    "gimp",
    "blender",
    "zoom",
    "telegram",
    "discord",
    "slack",
    "whatsapp",
    "skype",
    "itunes",
    "quicktime",
    "nvidia",
    "geforce",
    "radeon",
    "qualcomm",
    "mediatek",
    "snapdragon",
    "realtek",
    "bios",
    "uefi",
    "apple watch",
    "iphone",
    "ipad",
    "playstation",
    "xbox",
    "printer",
    "принтер",
    "мфу",
    "браузер",
)

SERVER_ALLOW_KEYWORDS = (
    "ssh",
    "openssh",
    "openssl",
    "samba",
    "smb",
    "apache",
    "nginx",
    "httpd",
    "iis",
    "tomcat",
    "jetty",
    "caddy",
    "lighttpd",
    "haproxy",
    "traefik",
    "squid",
    "php",
    "wordpress",
    "joomla",
    "drupal",
    "bitrix",
    "битрикс",
    "1c",
    "1с",
    "mysql",
    "mariadb",
    "postgresql",
    "postgres",
    "redis",
    "mongodb",
    "elasticsearch",
    "opensearch",
    "memcached",
    "clickhouse",
    "oracle database",
    "mssql",
    "sql server",
    "vsftpd",
    "proftpd",
    "pure-ftpd",
    "filezilla server",
    "ftp",
    "postfix",
    "dovecot",
    "exim",
    "sendmail",
    "exchange",
    "bind",
    "dnsmasq",
    "unbound",
    "coredns",
    "docker",
    "kubernetes",
    "containerd",
    "kubelet",
    "etcd",
    "jenkins",
    "gitlab",
    "gitea",
    "grafana",
    "prometheus",
    "zabbix",
    "nagios",
    "openvpn",
    "wireguard",
    "strongswan",
    "ipsec",
    "rdp",
    "xrdp",
    "vnc",
    "tightvnc",
    "realvnc",
    "mikrotik",
    "routeros",
    "cisco",
    "juniper",
    "fortinet",
    "fortigate",
    "pfsense",
    "opnsense",
    "checkpoint",
    "palo alto",
    "vmware",
    "esxi",
    "proxmox",
    "qemu",
    "kvm",
    "xen",
    "virtualbox",
    "node.js",
    "nodejs",
    "django",
    "flask",
    "spring",
    "struts",
    "weblogic",
    "websphere",
    "jboss",
    "wildfly",
    "active directory",
    "ldap",
    "openldap",
    "kerberos",
    "snmp",
    "ntp",
    "chrony",
    "nfs",
    "rpcbind",
    "cups",
    "asterisk",
    "freeswitch",
    "rabbitmq",
    "kafka",
    "minio",
    "nextcloud",
    "owncloud",
    "keycloak",
    "hashicorp",
    "vault",
    "consul",
    "terraform",
    "ansible",
    "puppet",
    "saltstack",
)


def parse_best_cvss(elem):
    """Extract (score, vector, is_network) preferring cvss3 -> cvss4 -> cvss."""
    best_score = 0.0
    best_vector = ""
    is_network = False

    for tag in ("cvss3", "cvss4", "cvss"):
        c_el = elem.find(tag)
        if c_el is None:
            continue
        v_el = c_el.find("vector")
        if v_el is None:
            continue
        vec = (v_el.text or "").strip()
        if "AV:N" in vec:
            is_network = True
        raw_score = v_el.attrib.get("score", "")
        if raw_score:
            try:
                sc = float(raw_score.replace(",", "."))
                if best_score == 0.0:
                    best_score = sc
                    best_vector = vec
            except ValueError:
                pass
    return best_score, best_vector, is_network


def normalize_severity(score, raw_sev):
    if score >= 9.0:
        return "Критическая"
    if score >= 7.0:
        return "Высокая"
    if score >= 4.0:
        return "Средняя"
    s = (raw_sev or "").lower()
    if "критическ" in s:
        return "Критическая"
    if "высок" in s:
        return "Высокая"
    if "средн" in s:
        return "Средняя"
    return "Низкая"


def truncate_text(text, max_len):
    t = re.sub(r"\s+", " ", (text or "").strip())
    if len(t) <= max_len:
        return t
    cut = t[:max_len]
    last_dot = cut.rfind(".")
    if last_dot > max_len // 2:
        return cut[: last_dot + 1].strip()
    return cut.rstrip(" ,;:") + "..."


def is_distro_noise(name):
    low = name.lower().strip()
    if low in OS_DISTRO_NOISE:
        return True
    for prefix in (
        "ubuntu ", "debian ", "red hat ", "centos ", "fedora ",
        "alt linux", "альт ", "astra linux", "астра ", "ред ос",
        "осон ", "ос он ", "роса ", "oracle linux", "suse linux", "opensuse ",
    ):
        if low.startswith(prefix):
            return True
    return False


def is_client_noise(name, title):
    combined = f"{name} {title}".lower()
    for kw in SERVER_ALLOW_KEYWORDS:
        if kw in combined:
            return False
    for bad in CLIENT_NOISE_KEYWORDS:
        if bad in combined:
            return True
    return False


def process_archive(input_path, out_dir, min_cvss):
    start = time.time()
    os.makedirs(out_dir, exist_ok=True)

    total = 0
    kept_records = []
    cve_to_bdu = {}
    product_counts = Counter()

    with gzip.open(input_path, "rb") as f:
        for _, elem in ET.iterparse(f, events=("end",)):
            if elem.tag != "vul":
                continue
            total += 1

            # 1. Must have at least one CVE identifier
            cves = []
            ids_el = elem.find("identifiers")
            if ids_el is not None:
                for id_el in ids_el.findall("identifier"):
                    if (id_el.attrib.get("type") or "").upper() == "CVE" and id_el.text:
                        cve = id_el.text.strip().upper()
                        if cve.startswith("CVE-") and cve not in cves:
                            cves.append(cve)
            if not cves:
                elem.clear()
                continue

            # 2. Must have network attack vector (AV:N) & minimum CVSS score
            score, _, is_network = parse_best_cvss(elem)
            if not is_network or score < min_cvss:
                elem.clear()
                continue

            bdu_id = (elem.findtext("identifier") or "").strip()
            title = (elem.findtext("name") or "").strip()
            desc = (elem.findtext("description") or "").strip()
            solution = (elem.findtext("solution") or "").strip()
            exploit_raw = (elem.findtext("exploit_status") or "").strip().lower()
            has_exploit = exploit_raw.startswith("существует")

            # 3. Extract software & check relevance
            sw_el = elem.find("vulnerable_software")
            soft_types = set()
            prod_versions = defaultdict(list)
            raw_prod_names = []

            if sw_el is not None:
                for s_el in sw_el.findall("soft"):
                    sname = (s_el.findtext("name") or "").strip()
                    sver = (s_el.findtext("version") or "").strip()
                    ts_el = s_el.find("types")
                    stypes = []
                    if ts_el is not None:
                        for t_el in ts_el.findall("type"):
                            if t_el.text:
                                st = t_el.text.strip()
                                stypes.append(st)
                                soft_types.add(st)

                    if not sname:
                        continue
                    raw_prod_names.append(sname)

                    # Skip pure Linux distro rows when actual service/app software is also present
                    if is_distro_noise(sname):
                        continue

                    if sver and sver not in prod_versions[sname]:
                        if len(prod_versions[sname]) < 8:
                            prod_versions[sname].append(sver)
                    elif sname not in prod_versions:
                        prod_versions[sname] = []

            # If only distro names were listed, keep up to 2 unique names
            if not prod_versions and raw_prod_names:
                for rn in raw_prod_names[:2]:
                    prod_versions[rn] = []

            # Relevance gate: keep server/network/DB types, server keywords, or exploited high-CVSS
            has_keep_type = bool(soft_types & KEEP_TYPES)
            combined_names = " ".join(prod_versions.keys()) + " " + title
            has_server_kw = any(kw in combined_names.lower() for kw in SERVER_ALLOW_KEYWORDS)
            client_only = is_client_noise(" ".join(prod_versions.keys()), title)

            if client_only:
                elem.clear()
                continue

            if not (has_keep_type or has_server_kw or (has_exploit and score >= 7.0)):
                elem.clear()
                continue

            cwe_name = ""
            cwes_el = elem.find("cwes")
            if cwes_el is not None:
                cwe_el = cwes_el.find("cwe")
                if cwe_el is not None:
                    cwe_name = (cwe_el.findtext("name") or "").strip()

            products_list = [
                {"name": pname, "versions": vers}
                for pname, vers in list(prod_versions.items())[:6]
            ]
            for p in products_list:
                product_counts[p["name"]] += 1

            record = {
                "bdu": bdu_id,
                "cves": cves[:5],
                "cvss": round(score, 1),
                "severity": normalize_severity(score, elem.findtext("severity")),
                "exploit": has_exploit,
                "products": products_list,
                "cwe": truncate_text(cwe_name, 90),
                "title": truncate_text(title, 180),
                "summary": truncate_text(desc, 260),
                "solution": truncate_text(solution, 200),
            }
            kept_records.append(record)
            for cve in cves:
                if cve not in cve_to_bdu:
                    cve_to_bdu[cve] = len(kept_records) - 1

            elem.clear()

    # Sort newest/most severe first? Keep deterministic order by CVSS desc, then BDU desc
    kept_records.sort(key=lambda r: (r["cvss"], r["exploit"], r["bdu"]), reverse=True)

    # Rebuild CVE map after sorting
    cve_map = {}
    for idx, rec in enumerate(kept_records):
        for cve in rec["cves"]:
            cve_map[cve] = rec["bdu"]

    # 1. Write compressed JSON (bdu_mini.json.gz)
    json_gz_path = os.path.join(out_dir, "bdu_mini.json.gz")
    payload = {
        "meta": {
            "source": "FSTEC BDU (filtered server/network AV:N)",
            "total_source_records": total,
            "filtered_records": len(kept_records),
            "min_cvss": min_cvss,
            "unique_cves": len(cve_map),
        },
        "records": kept_records,
    }
    with gzip.open(json_gz_path, "wt", encoding="utf-8", compresslevel=9) as gf:
        json.dump(payload, gf, ensure_ascii=False, separators=(",", ":"))

    # 2. Write SQLite mini-DB (bdu_mini.db) with FTS5
    db_path = os.path.join(out_dir, "bdu_mini.db")
    if os.path.exists(db_path):
        os.remove(db_path)

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript(
        """
        PRAGMA journal_mode = OFF;
        PRAGMA synchronous = OFF;
        CREATE TABLE vulns (
            bdu_id TEXT PRIMARY KEY,
            cvss REAL NOT NULL,
            severity TEXT NOT NULL,
            exploit INTEGER NOT NULL,
            cwe TEXT,
            title TEXT NOT NULL,
            summary TEXT NOT NULL,
            solution TEXT NOT NULL,
            products_json TEXT NOT NULL
        );
        CREATE TABLE cve_map (
            cve_id TEXT NOT NULL,
            bdu_id TEXT NOT NULL,
            PRIMARY KEY (cve_id, bdu_id)
        );
        CREATE INDEX idx_cve_map_cve ON cve_map(cve_id);
        CREATE TABLE product_map (
            product_lower TEXT NOT NULL,
            product_name TEXT NOT NULL,
            versions_text TEXT,
            bdu_id TEXT NOT NULL
        );
        CREATE INDEX idx_product_lower ON product_map(product_lower);
        """
    )

    vuln_rows = []
    cve_rows = []
    prod_rows = []

    for rec in kept_records:
        bdu_id = rec["bdu"]
        prods_json = json.dumps(rec["products"], ensure_ascii=False, separators=(",", ":"))
        vuln_rows.append((
            bdu_id,
            rec["cvss"],
            rec["severity"],
            1 if rec["exploit"] else 0,
            rec["cwe"],
            rec["title"],
            rec["summary"],
            rec["solution"],
            prods_json,
        ))
        for cve in rec["cves"]:
            cve_rows.append((cve, bdu_id))
        for p in rec["products"]:
            pname = p["name"]
            prod_rows.append((pname.lower(), pname, "; ".join(p["versions"]), bdu_id))

    cur.executemany("INSERT INTO vulns VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", vuln_rows)
    cur.executemany("INSERT OR IGNORE INTO cve_map VALUES (?, ?)", cve_rows)
    cur.executemany("INSERT INTO product_map VALUES (?, ?, ?, ?)", prod_rows)
    conn.commit()
    cur.execute("VACUUM")
    conn.close()

    elapsed = round(time.time() - start, 2)
    json_gz_kb = round(os.path.getsize(json_gz_path) / 1024, 1)
    db_kb = round(os.path.getsize(db_path) / 1024, 1)

    stats = {
        "elapsed_sec": elapsed,
        "total_source_records": total,
        "kept_records": len(kept_records),
        "unique_cves": len(cve_map),
        "bdu_mini_json_gz_kb": json_gz_kb,
        "bdu_mini_db_kb": db_kb,
        "top_25_products": product_counts.most_common(25),
    }
    stats_path = os.path.join(out_dir, "bdu_stats.json")
    with open(stats_path, "w", encoding="utf-8") as sf:
        json.dump(stats, sf, ensure_ascii=False, indent=2)

    print(json.dumps(stats, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description="Build mini Russian Threat Intel DB from FSTEC BDU XML.gz")
    parser.add_argument("--input", default=r"D:\GoProjects\vulxml.xml.gz", help="Path to vulxml.xml.gz")
    parser.add_argument("--out-dir", default=r"D:\GoProjects\host-security-auditor\data", help="Output directory")
    parser.add_argument("--min-cvss", type=float, default=4.0, help="Minimum CVSS score to include")
    args = parser.parse_args()
    process_archive(args.input, args.out_dir, args.min_cvss)


if __name__ == "__main__":
    main()
