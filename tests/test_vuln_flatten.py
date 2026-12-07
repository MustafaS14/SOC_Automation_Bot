"""The Trivy report flattener that runs on the victim (infra/vuln/flatten.py), and the files that ship its output."""

import importlib.util
import json
from pathlib import Path

import pytest

VULN = Path(__file__).resolve().parent.parent / "infra" / "vuln"
INFRA = VULN.parent

spec = importlib.util.spec_from_file_location("flatten", VULN / "flatten.py")
flatten_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flatten_mod)
flatten = flatten_mod.flatten

REPORT = {"Results": [{"Target": "ubuntu", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2021-4034", "PkgName": "policykit-1", "InstalledVersion": "0.105",
     "FixedVersion": "0.105-1", "Severity": "HIGH", "Title": "pkexec local privilege escalation",
     "CVSS": {"redhat": {"V3Score": 7.8}, "nvd": {"V3Score": 7.8, "V2Score": 7.2}}},
    {"VulnerabilityID": "CVE-2021-4034", "PkgName": "policykit-1", "InstalledVersion": "0.105", "Severity": "HIGH"},
    {"VulnerabilityID": "CVE-2020-0001", "PkgName": "libfoo", "InstalledVersion": "1.0", "Severity": "low",
     "CVSS": {"nvd": {"V2Score": 2.1}}},
    {"VulnerabilityID": "DLA-1234-1", "PkgName": "libbar", "InstalledVersion": "2", "Severity": "HIGH"},
    {"VulnerabilityID": "CVE-2019-0002", "PkgName": "libbaz", "InstalledVersion": "3", "Severity": "weird"},
]}]}


def test_only_fixable_findings_are_lines_but_the_summary_counts_everything():
    lines = flatten(REPORT, "soc-victim", 1700000000)
    assert [x["cve"] for x in lines[:-1]] == ["CVE-2021-4034"]
    summary = lines[-1]
    assert (summary["total"], summary["fixable"], summary["unfixed"]) == (3, 1, 2)


def test_one_line_per_finding_and_a_summary():
    lines = flatten(REPORT, "soc-victim", 1700000000, only_fixable=False)
    findings, summary = lines[:-1], lines[-1]
    assert [f["cve"] for f in findings] == ["CVE-2021-4034", "CVE-2020-0001", "CVE-2019-0002"]  # dup and DLA dropped
    assert all(f["type"] == "finding" and f["host"] == "soc-victim" and f["scan_id"] == "1700000000" for f in findings)
    assert summary["type"] == "summary" and summary["total"] == 3
    assert (summary["high"], summary["low"], summary["unknown"], summary["critical"], summary["fixable"]) == (1, 1, 1, 0, 1)


def test_cvss_prefers_nvd_v3_then_falls_back():
    first, second = flatten(REPORT, "h", 1, only_fixable=False)[:2]
    assert first["cvss"] == 7.8 and first["fixed"] == "0.105-1"
    assert second["cvss"] == 2.1 and second["fixed"] is None and second["severity"] == "LOW"


@pytest.mark.parametrize("report", [{}, {"Results": None}, {"Results": [{"Vulnerabilities": None}]}, [], None, "x"])
def test_clean_or_odd_reports_still_give_a_summary(report):
    lines = flatten(report, "soc-victim", 5)
    assert len(lines) == 1 and lines[0]["type"] == "summary" and lines[0]["total"] == 0


def test_output_lines_are_compact_json(tmp_path, capsys):
    path = tmp_path / "r.json"
    path.write_text(json.dumps(REPORT))
    assert flatten_mod.main(["flatten.py", str(path), "soc-victim", "1700000000"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 2 and all(json.loads(line) for line in out) and " " not in out[0].split('"title"')[0]


@pytest.mark.parametrize("path", [VULN / "soc-vuln-scan", VULN / "soc-vuln-scan.cron", VULN / "soc-vuln-scan-siem.cron",
                                  VULN / "flatten.py", INFRA / "filebeat" / "filebeat.yml",
                                  INFRA / "siem" / "logstash" / "pipeline" / "soc.conf", INFRA / "siem" / "docker-compose.yml"])
def test_shipped_files_use_lf_endings(path):
    assert b"\r" not in path.read_bytes(), f"{path.name} has CRLF line endings"


def test_pipeline_routes_findings_to_the_vulns_index():
    filebeat = (INFRA / "filebeat" / "filebeat.yml").read_text()
    conf = (INFRA / "siem" / "logstash" / "pipeline" / "soc.conf").read_text()
    assert "/var/log/soc-vulns/findings.ndjson" in filebeat
    assert '"vulns"' in conf and "trivy:vuln" in conf and '"%{[@metadata][index]}"' in conf
    assert '"[@metadata][index]" => "linux"' in conf  # the default for everything else is unchanged
    # Setting the index with add_field would turn the default into a list and Splunk would reject the event.
    assert 'update => { "[@metadata][index]" => "vulns" }' in conf
    assert '"[@metadata][index]" => "vulns"' not in conf.replace('update => { "[@metadata][index]" => "vulns" }', "")


def test_the_siem_reads_its_own_scan_file_through_logstash():
    """soc-siem has no Filebeat: Logstash tails the scan file itself, labels it with the scanned host and keeps its
    read position in a volume (a recreated container must not read old scans again)."""
    conf = (INFRA / "siem" / "logstash" / "pipeline" / "soc.conf").read_text()
    compose = (INFRA / "siem" / "docker-compose.yml").read_text()
    assert 'path => "/var/log/soc-vulns/findings.ndjson"' in conf and 'ecs_compatibility => "v8"' in conf
    assert "sincedb_path" in conf and "/usr/share/logstash/data/" in conf
    assert '"[host][name]" => "%{[@metadata][v][host]}"' in conf  # not the container name
    assert "/var/log/soc-vulns:/var/log/soc-vulns:ro" in compose  # read-only: Logstash never writes scan data
    assert "logstash-data:/usr/share/logstash/data" in compose and compose.count("logstash-data:") == 2


def test_the_siem_scan_runs_at_low_priority_in_its_own_hour():
    siem = (VULN / "soc-vuln-scan-siem.cron").read_text()
    victim = (VULN / "soc-vuln-scan.cron").read_text()
    job = [line for line in siem.splitlines() if line and not line.startswith("#")]
    assert len(job) == 1 and "nice -n 19" in job[0] and "ionice -c 3" in job[0] and "/usr/local/bin/soc-vuln-scan" in job[0]
    assert job[0].split()[:2] != [line for line in victim.splitlines() if line and not line.startswith("#")][0].split()[:2]
