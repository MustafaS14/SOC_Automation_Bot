# Vulnerability scan of the lab hosts (Trivy)

Trivy reads the packages installed on a host and lists the known CVEs they carry. The scan runs on the victim, writes one JSON line per finding, and Filebeat and Logstash ship the lines to Splunk index `vulns`. The bot and the console then read that index (`/vulns <host>`, alert cards, Vulnerabilities page).

A finding says that an installed package version is listed as affected. It does not say that the CVE can be exploited on that host (a service may not run, or a distribution may have backported the fix).

## Files

| File | What it does |
|---|---|
| `soc-vuln-scan` | Runs Trivy, flattens the report and appends it to `/var/log/soc-vulns/findings.ndjson` |
| `flatten.py` | Standard-library script: Trivy JSON to one line per finding, plus one summary line per scan |
| `soc-vuln-scan.cron` | Nightly run at 03:15 (victim) |
| `soc-vuln-scan-siem.cron` | Nightly run at 04:45 for `soc-siem`, at the lowest CPU and disk priority |

## Install on soc-victim

1. Install Trivy (needs internet on the victim once, and again whenever the database is refreshed; Trivy updates it on each scan): follow the "Debian/Ubuntu" steps on <https://trivy.dev/latest/getting-started/installation/>, then check `trivy --version`.
2. Copy the files (from the repository folder, as root):

   ```
   sudo install -m 755 infra/vuln/soc-vuln-scan /usr/local/bin/soc-vuln-scan
   sudo install -D -m 644 infra/vuln/flatten.py /usr/local/lib/soc-vuln/flatten.py
   sudo cp infra/vuln/soc-vuln-scan.cron /etc/cron.d/soc-vuln-scan && sudo chmod 644 /etc/cron.d/soc-vuln-scan
   ```

3. Add the Filebeat input from `infra/filebeat/filebeat.yml` (`soc-vulns`) and restart Filebeat: `sudo filebeat test config && sudo systemctl restart filebeat`.
4. Run a first scan by hand: `sudo soc-vuln-scan`. The last line it prints is the summary (totals by severity).

## Install on soc-siem

1. In Splunk Web create the index `vulns` (Settings, Indexes, New Index) and add it to the allowed indexes of the HEC token that Logstash uses.
2. Replace `~/siem/logstash/pipeline/soc.conf` with `infra/siem/logstash/pipeline/soc.conf` and restart Logstash: `docker compose restart logstash`.
3. Check in Splunk: `index=vulns type=summary | table _time host total critical high medium low fixable`.

## Scanning soc-siem as well

`soc-siem` has no Filebeat, so Logstash (already running there in Docker) reads the scan file itself. It is the VM with the least spare memory, so the job runs at the lowest priority at 04:45, and you should watch the first run.

1. Check the memory first: `free -m` (the `available` column should show 1000 or more) and `docker ps` (Splunk `healthy`).
2. Install Trivy as on the victim and copy the files (from `~/SOC_Automation_Bot`, as root):

   ```
   sudo install -m 755 infra/vuln/soc-vuln-scan /usr/local/bin/soc-vuln-scan
   sudo install -D -m 644 infra/vuln/flatten.py /usr/local/lib/soc-vuln/flatten.py
   sudo mkdir -p /var/log/soc-vulns && sudo chmod 755 /var/log/soc-vulns
   sudo cp infra/vuln/soc-vuln-scan-siem.cron /etc/cron.d/soc-vuln-scan && sudo chmod 644 /etc/cron.d/soc-vuln-scan
   ```

   Create `/var/log/soc-vulns` before the next step: if it does not exist, Docker creates it as root and the scan job still works, but create it yourself to be sure of the permissions.
3. Update the SIEM stack from the repository files and recreate Logstash so it gets the new mount and input:

   ```
   cp infra/siem/docker-compose.yml ~/siem/docker-compose.yml
   cp infra/siem/logstash/pipeline/soc.conf ~/siem/logstash/pipeline/soc.conf
   cd ~/siem && docker compose up -d logstash
   docker logs --tail 30 logstash
   ```

   Keep only `soc.conf` in that pipeline folder. Compare the compose file with your own first (`diff`) if you changed passwords or ports there.
4. Run a first scan by hand, at low priority, in a second window with `free -m` repeating (`watch -n 5 free -m`): `sudo nice -n 19 ionice -c 3 soc-vuln-scan`. The last line it prints is the summary.
5. In Discord run `/vulns soc-siem`, or open the Vulnerabilities page and enter `soc-siem`.

If memory gets tight or Splunk slows down during the scan, stop it (`Ctrl+C`) and move the nightly job to a different hour; nothing else depends on it.

The log only grows by one scan per night (a few hundred lines). Add a logrotate rule for `/var/log/soc-vulns/*.ndjson` if the host is kept for months.
