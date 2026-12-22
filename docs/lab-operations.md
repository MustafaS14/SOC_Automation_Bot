# Running the lab day to day

How to start, use and stop the lab. For how it was built, see [lab-build-log.md](lab-build-log.md); for problems, see [troubleshooting.md](troubleshooting.md).

## Quick reference

| Machine | Address | What runs there | How to reach it |
|---|---|---|---|
| Windows host | 192.168.56.1 | VirtualBox, PowerShell, browser | local |
| `soc-attacker` | 192.168.56.30 | MITRE Caldera on port 8888 | `ssh <your-user>@192.168.56.30`, web UI at `http://192.168.56.30:8888` |
| `soc-victim` | 192.168.56.20 | Sandcat agent, auditd | `ssh <your-user>@192.168.56.20` |
| `soc-siem` | 192.168.56.10 | Splunk, Logstash, the bot | `ssh <your-user>@192.168.56.10` |

`<your-user>` is the user you created during each VM's install.

## Quick start with the scripts

One command per machine does most of the manual steps below. Each script is safe to run again: it checks what is already running and only fixes the rest. Start the VMs in VirtualBox first (SIEM, then victim, then attacker), log in to each over SSH, then:

```bash
# soc-siem: clock, Splunk + Logstash, alert definitions, the bot (as the soc-bot-lab service, or in tmux until it is installed)
cd ~/SOC_Automation_Bot && git pull && bash scripts/lab/start-siem.sh

# soc-attacker: Caldera in tmux and the SOC profiles
cd ~/SOC_Automation_Bot && git pull && bash scripts/lab/start-attacker.sh

# soc-victim: clock, auditd rules, Filebeat, and the Caldera agent (it must run here, not on the attacker)
bash ~/lab/start-victim.sh
```

The victim has no git and no clone of the repository. Copy the scripts to it from the PC whenever they change: `scp -r scripts/lab mus@192.168.56.20:~/` from the project folder; the folder arrives as `~/lab`. Start the attacker before the victim, because the agent downloads from Caldera. Keep all three VMs on UTC (`sudo timedatectl set-timezone Etc/UTC`): a victim left on a local zone shows log and card times an hour off the others, even though its clock is correct.

On the PC, `.\scripts\lab\start-tunnels.ps1` opens the three SSH tunnels (bot API, Splunk REST, Splunk HEC), then start the console with your launcher (set `SPLUNK_URL` and `SPLUNK_VERIFY_TLS` first, see [live-lab.md](live-lab.md)).

If Caldera cannot read its saved state (the log says "Failed to decrypt saved Caldera state") the attacker script restarts it with `--fresh`. Old operations are dropped; the SOC abilities and adversary are plain files and stay. Log in to Caldera as `red` with the password `admin`, typing it by hand: a browser autofill leaves the Log In button disabled.

To shut down cleanly, run `bash scripts/lab/stop-attacker.sh` on soc-attacker, `bash ~/lab/stop-victim.sh` on soc-victim and `bash scripts/lab/stop-siem.sh` on soc-siem, then `sudo poweroff` on each.

The manual steps follow for when something needs doing by hand.

## Keeping the incident list readable

Repeated alerts fold into the open incident (see `WEBHOOK_DEDUP_SECONDS` in `.env.example`), so running the Caldera operation again inside the hour adds a comment and a repeat count instead of a new card. To clear out old test incidents, run this on soc-siem, from the bot's folder, in the bot's virtual environment:

```bash
cd ~/SOC_Automation_Bot && source .venv/bin/activate
python -m soc_bot close-stale --older-than 24h --dry-run    # only lists what it would close
python -m soc_bot close-stale --older-than 24h              # closes them as benign
```

It leaves incidents an analyst has acknowledged unless you add `--include-active`, and each run is written to the audit log. The console is read-only by design, so this is done on the bot's VM. Restart the bot after pulling this change so it uses the new setting.

## Starting the lab

1. **Plug the laptop in.** The Windows hypervisor can stay on `Auto` (needed for WSL) as long as `soc-siem` has 4 CPUs. If freezes with *soft lockup* messages return, see the hypervisor fallback in [troubleshooting.md](troubleshooting.md).
2. **Start the VMs** in VirtualBox, the SIEM first, then the victim, then the attacker. A normal start is fine. **Splunk needs 10 to 15 minutes to become healthy after a cold boot**, so check `docker ps` on `soc-siem` for `(healthy)` before opening the web page; a VM resumed from a saved state is ready much sooner. to run without a window, right-click the VM and choose a headless start. Give each VM a minute or two to finish booting. If a guest freezes with kernel stack traces, power it off, set it to 1 CPU and try again.
3. **Open one PowerShell window per VM** and connect:
   ```powershell
   ssh <your-user>@192.168.56.30
   ```
   The first time, SSH asks you to confirm the host's fingerprint; type `yes`. If you later rebuild a VM and SSH warns that the host key changed, remove the old entry with `ssh-keygen -R 192.168.56.30` and connect again.
4. **Start Caldera on the attacker.** It runs inside tmux so it keeps running if the SSH window closes:
   ```bash
   cd ~/caldera
   source venv/bin/activate
   tmux new -s caldera          # or: tmux attach -t caldera, if the session already exists
   python3 server.py            # no --build after the first run
   ```
   Detach from tmux with `Ctrl+b` then `d`; the server keeps running. Check what is running with `tmux ls`. If Caldera reports `[Errno 98] address already in use`, a server is already running: attach to it instead of starting another.
5. **Open the Caldera web UI** at `http://192.168.56.30:8888` and sign in as `red`. The password was printed when Caldera first started; see "Credentials" below.
6. **Start the Sandcat agent on the victim.** In Caldera go to *Agents → Deploy an agent → Sandcat → linux*, check that `app.contact.http` is `http://192.168.56.30:8888` (not `0.0.0.0`), copy the command and run it in the victim's terminal. Unless you set the agent up as a service, it does not start by itself after a reboot, so repeat this step each time. The agent shows up in the *Agents* page within about 30 seconds.

   Check that the `app.contact.http` field says port **8888** (a typo such as `:888` makes the agent never connect). To keep the agent running when the SSH window closes, start it in the background from the home folder instead of pasting the foreground command:
   ```bash
   cd ~
   nohup ./splunkd -server http://192.168.56.30:8888 -group red -v > ~/agent.log 2>&1 &
   pgrep -a splunkd        # exactly one line
   tail -5 ~/agent.log     # should say Beacon (HTTP): ALIVE
   ```
   Stop it with `pkill -f "splunkd -server"`. Never run two agents: every step of an operation then runs twice.
7. **Check that auditd is recording** on the victim:
   ```bash
   sudo auditctl -l
   sudo ausearch -k exec_cmd -i --start recent | grep proctitle | tail
   ```

Then run an operation. The first one is described in [../attack-scenarios/01-discovery.md](../attack-scenarios/01-discovery.md).

## Starting and stopping the bot

The bot can run as a systemd service (`soc-bot-lab`), so it starts at boot and comes back after a crash. Install it once on `soc-siem`:

```
cd ~/SOC_Automation_Bot && git pull
pkill -f "python -m soc_bot"
sudo cp infra/systemd/soc-bot-lab.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now soc-bot-lab
systemctl status soc-bot-lab --no-pager
```

Logs: `journalctl -u soc-bot-lab -f`. Restart after a code change: `sudo systemctl restart soc-bot-lab`. `start-siem.sh` and `stop-siem.sh` use the service when it is installed. Until then (or to run it by hand), the bot starts like this after each boot of `soc-siem` (the Splunk containers start on their own):

```
ssh soc-siem@192.168.56.10
cd ~/SOC_Automation_Bot && source .venv/bin/activate
python -m soc_bot
```

It runs in the foreground; use a second SSH window for anything else and `Ctrl+C` to stop it. If it reports `address already in use`, an old copy is still running: `pkill -f "python -m soc_bot"`. Plain `python` outside the virtual environment fails. Setup is in [discord-setup.md](discord-setup.md); making it a systemd service is on the to-do list.

## Host isolation: the responder account

Isolating a host cuts it off from everything except `soc-siem`, so the bot can still release it and Filebeat keeps shipping logs. The bot does it over SSH as a restricted `responder` account on the victim. The files and the full install are in [`infra/responder/`](../infra/responder/README.md). In short:

1. **Snapshot the victim first** (VirtualBox, `before-isolation-test`).
2. **Copy and install** the four files on the victim. If they come from Windows, strip CRLF first: `sed -i 's/\r$//' soc-isolate soc-unisolate soc-gate responder.sudoers`, then check `sudo visudo -cf /etc/sudoers.d/responder` says `parsed OK`.
3. **Make the bot's key** on `soc-siem` (`ssh-keygen -t ed25519 -N "" -f ~/.ssh/soc_bot_responder -C soc-bot`) and put its public line in `/home/responder/.ssh/authorized_keys` as `restrict,from="192.168.56.10",command="/usr/local/sbin/soc-gate" <key>`. If you ever regenerate the key, replace that line too.
4. **Test from `soc-siem`:** `ssh -i ~/.ssh/soc_bot_responder responder@192.168.56.20 "sudo -n /usr/local/sbin/soc-unisolate"` prints `released`; the same key running `id`, or asking for a shell, prints `denied`.
5. **Tell the bot** in `~/SOC_Automation_Bot/.env` on `soc-siem`: `RESPONDER_HOSTS=soc-victim=192.168.56.20`, `RESPONDER_USER=responder`, `RESPONDER_SSH_KEY=/home/soc-siem/.ssh/soc_bot_responder`, `RESPONDER_KNOWN_HOSTS=/home/soc-siem/.ssh/known_hosts`. Restart the bot (`pkill -f "python -m soc_bot"; bash scripts/lab/start-siem.sh`).
6. **Use it:** the **Isolate host** button on a card, or `/isolate host:soc-victim reason:... incident:N`. Release with `/unisolate host:soc-victim reason:... incident:N`. The host name must match the inventory exactly, and both commands need an incident number. Both are written to the audit channel.

To check the result, use a TCP connection, not ping: from `soc-attacker`, `nc -zv -w 3 192.168.56.20 22` times out while the victim is isolated and succeeds after release. Ping still gets through an isolated host, because UFW accepts ICMP echo by default. Your own SSH session to the victim will freeze while it is isolated; that is expected. If the bot is unavailable, release it by hand from `soc-siem` with the `soc-unisolate` command in step 4.

## Stopping the lab

1. Stop the Sandcat agent on the victim (`Ctrl+C` in the terminal where it runs).
2. Stop Caldera: `tmux attach -t caldera`, press `Ctrl+C`, then `exit` to close the tmux session.
3. Shut `soc-attacker` and `soc-victim` down from inside with `sudo poweroff` and wait for the window to close. For `soc-siem`, prefer **Close, Save the machine state** in VirtualBox: it resumes in seconds with Splunk already running, instead of the 10 to 15 minute cold start. Make sure the host disk has about 20 GB free.
4. Unplugging or sleeping the laptop with VMs running can corrupt a guest; shut down first.

## Vulnerability scans

`soc-victim` runs Trivy every night at 03:15 (`/etc/cron.d/soc-vuln-scan`). The scan takes a few minutes and writes one line per fixable CVE plus one summary line to `/var/log/soc-vulns/findings.ndjson`; Filebeat and Logstash ship it to Splunk index `vulns`. Install steps are in [infra/vuln/README.md](../infra/vuln/README.md).

- **`soc-siem` too (optional):** it scans itself at 04:45 at the lowest priority, and Logstash reads the file directly because that VM has no Filebeat. Setup and the memory check are in [infra/vuln/README.md](../infra/vuln/README.md). `soc-attacker` is deliberately not scanned: nothing defends it and no alert fires on it.
- **Run one now:** `sudo soc-vuln-scan` on the victim. The last line it prints is the summary (total CVEs, how many have a fix, how many do not).
- **Check the result:** `/vulns soc-victim` in Discord, or the Vulnerabilities page in the console. Both read the newest scan only; a scan older than three days is marked old, which usually means the nightly job or Filebeat stopped.
- **Index size:** every scan adds a full copy of the findings (about 900 lines for the stock Ubuntu 24.04 victim), so the index grows slowly. Searches always use the latest scan per host. Add a logrotate rule for the file on the victim if the lab runs for months.
- **Patching shows up on the next scan.** After `sudo apt upgrade` on the victim, run `sudo soc-vuln-scan` and the fixable count drops. A reboot is needed for a new kernel to count.

## Snapshots

A snapshot is a saved state of a VM that you can return to. Take one before anything risky: a fresh install, a large package install, or a containment test that cuts the host off from the network.

- **Take one:** in VirtualBox select the VM, open its **Snapshots** tab (called *Instantanés* in the French interface), click *Take*, and give it a clear name.
- **Restore one:** select the snapshot and choose *Restore*. Anything done after that snapshot is lost, so shut the VM down first and take a new snapshot if you want to keep the current state.
- **Current chain:** attacker `clean base` → `caldera installed`; victim `clean base` → `network ready` → `agent working` → `pipeline tuned`; SIEM `splunk running` (if taken) → `pipeline tuned`.

## Credentials and secrets

- Caldera creates the `red` and `blue` passwords at first start, prints them once, and then stores them hashed. Save the password from that first start in a password manager. If it is lost, see the Caldera entries in [troubleshooting.md](troubleshooting.md).
- Change the default operating-system passwords with `passwd` on each VM, and use a different password for each.
- Never commit tokens, API keys, SSH keys, `.env` files or passwords. The repository is private, but treat everything in it as if it were public. The bot reads its secrets from a local `.env` file, which is in `.gitignore`.

## Resource tips

- The three VMs need 4 + 4 + 8 = 16 GB of RAM. Close other heavy programs while the lab runs.
- If the attacker or victim becomes slow or freezes, lower it to 1 or 2 CPUs and check the laptop is plugged in. `soc-siem` is the opposite: it needs **4 CPUs** (2 caused freezes).
- You do not need every VM for every task: for attack tests only the attacker and victim are needed; the SIEM is needed once logs flow into Splunk.
- After `soc-siem` boots, Splunk starts by itself (`restart: unless-stopped`). Check with `docker ps` in `~/siem`: it should say `healthy` after 10 to 15 minutes from a cold boot; Logstash starts after Splunk is healthy. The web UI is at `http://192.168.56.10:8000`. Use *Save the machine state* or `sudo poweroff` so the Splunk data is written cleanly. On the victim, auditd and Filebeat start by themselves; check Filebeat with `sudo systemctl status filebeat`. A quick end-to-end test: run `whoami` on the victim, then search `index=linux sourcetype=linux:audit earliest=-5m type=EXECVE | table _time a0 a1` in Splunk.

## After resuming a saved VM

- **Fix the clock first.** A VM resumed from a saved state keeps the old time until it re-syncs, and Splunk then stamps and searches events wrongly. On `soc-siem` run `sudo timedatectl set-ntp true`, `sudo systemctl restart systemd-timesyncd`, then `timedatectl` and check *System clock synchronized: yes*. Compare `date` with the victim.
- **Check the clock on every VM, not only `soc-siem`.** After a resume the victim and attacker can still show the date of the last session. `timedatectl` may even say *synchronized: yes* while the date is two days old, because the host-only network has no NTP server. Compare `date -u` with `soc-siem` (your PC's time minus one hour in winter). If a VM is wrong, shut it down cleanly and start it cold: a cold boot takes its time from the host.
- **An old bot comes back with a saved `soc-siem`.** If `python -m soc_bot` says `address already in use`, a copy is already running (it was running when the VM was saved). Check with `pgrep -af soc_bot`; one line plus a working `/soc-help` means it is fine and you must not start a second one. Otherwise `pkill -f "python -m soc_bot"` and start it again.
- **Do not start Caldera twice.** If `tmux ls` shows a `caldera` session, attach to it (`tmux attach -t caldera`) instead of running `python3 server.py` again.
- **Login names.** `soc-siem` logs in as `soc-siem` (`ssh soc-siem@192.168.56.10`); `soc-attacker` and `soc-victim` both use `mus` (`ssh mus@192.168.56.30`, `ssh mus@192.168.56.20`). Passwords are never written in the repository.
- **A VM that shows *Méditation profonde* (Guru Meditation) has crashed.** Power it off, start it again and wait for Splunk to be `healthy`. After a crash this can take 15 to 25 minutes, and Docker may show `starting` and then `unhealthy` before it settles. If the Splunk page says *Connection refused*, run `docker restart splunk` and wait. See [troubleshooting.md](troubleshooting.md).
- **Prefer a clean shutdown at the end of a session** (*Machine, ACPI Shutdown*, or `sudo poweroff`) over saving the machine state; resumed VMs came back with a stale clock.
- **Inspecting Splunk from the VM.** Run `docker exec -u splunk splunk ...` (the `-u splunk` matters), and test the web page with `curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/en-GB/account/login`.
- **Memory.** The three VMs reserve about 16 GB. Keep the Windows page file large (initial 32768 MB, maximum 65536 MB) and run `wsl --shutdown` first if a VM will not start (see [troubleshooting.md](troubleshooting.md)). Start `soc-siem` first and let it settle before the others.
- **Running an attack test.** Start one agent on the victim from the home folder (`./splunkd -server http://192.168.56.30:8888 -group red -v`) and leave that window alone (use a second SSH window for anything else). Run an operation in Caldera, then stop the agent with `Ctrl+C`. Alerts run every 5 minutes, so allow up to 6 minutes. Check *Activity, Triggered Alerts* in Splunk.

## When a card appears

Cards come from two Splunk searches that run every 5 minutes and look back 15 minutes. Nothing on the attack side repeats on a timer: Caldera only runs commands when an operation runs, and the agent otherwise just checks in with the server.

- **After a burst of commands** the first card arrives within about 6 minutes (one search interval plus a minute).
- **Throttle.** Each alert fires at most once per host in its suppress period (`alert.suppress.period`, 30 minutes in the repository copy). While the period runs, new matches are hidden.
- **Repeat folding.** Even when the alert fires, a repeat with the same rule, host and source address as an *open* incident, inside the folding window (`WEBHOOK_DEDUP_SECONDS`, one hour by default) is added to that incident as a comment and a repeat count. It does not post a new card, and the incident's "updated" time moves.
- **Masquerading and shell history come from starting the agent.** The Masquerading rule matches the agent *starting* (`./splunkd` launched from the home directory), so running another operation does not raise it again; restarting the agent does. The shell-history rule is also raised by the agent's own start.
- **Fresh cards for a demo or a rehearsal.** (1) Close the open incidents for the rules you want to see again (`/close`, or `python -m soc_bot close-stale --older-than 24h`). (2) Wait until the throttle of those rules has ended, 30 minutes after they last fired. (3) Restart the agent on the victim (`sudo pkill -x splunkd`, then `bash ~/lab/start-victim.sh`) and run the operation. The cards follow within about 10 minutes.
- **Why a card did not come.** In Splunk Web run `index=_internal sourcetype=scheduler savedsearch_name="<rule name>" | table _time status result_count alert_actions suppressed`. `result_count` of 0 means the rule saw nothing; a count above 0 with `suppressed` of 1 means the throttle held it back; `alert_actions` showing `soc_bot_webhook` means Splunk sent it to the bot, and the bot's incident list shows whether it became a new incident or a repeat.
- **Card order.** The bot posts one alert at a time, in the order the alerts arrived: the alert card, then its First response card (and the AI note, if it is switched on), then the next alert. A follow-up that takes more than 90 seconds is skipped so it cannot hold up the alerts behind it.
- **The Demo page does this for you.** With the console started as `.\scripts\start-console.ps1 -Demo -StartLab`, the "Start the lab and run everything" button starts the lab's services, sets the alert throttle to 15 minutes, creates a fresh agent and runs all the attacks. For every run to make a new card, set `WEBHOOK_DEDUP_SECONDS=0` in the bot's `.env` on `soc-siem` (restart `soc-bot-lab`); the default of 3600 folds repeats into the open incident. Put it back to 3600 after demos. See [demo-mode.md](demo-mode.md).
- **Repeats.** If the period is shorter than the 15-minute lookback (for example 5 minutes during a demo), the same burst can post up to three cards, 5 minutes apart, until its events leave the window. With a period of 15 minutes or more there is one card per burst.
- **Masquerading** fires when `./splunkd` is started (a new agent start); **Discovery burst** fires when three different recon techniques fall inside one 10-minute block (a Caldera operation with the [demo profile](../attack-scenarios/02-soc-demo-discovery.md), or hand-typed `whoami`, `id`, `uname -a`, `hostname`, `ip a`).
- **Enrich IP** only works on cards with a source IP. The Masquerading card has one; the Discovery card shows `n/a`.
- To change the period in the lab: edit `alert.suppress.period` in `/opt/splunk/etc/apps/search/local/savedsearches.conf` inside the container (`docker exec -u splunk splunk sed -i ...`), then open `/en-GB/debug/refresh` in the Splunk web page and click *Refresh*. Do not use the alert editor for this: it does not know the custom action.

## Ports used in the lab

| Port | Used by | Machine |
|---|---|---|
| 22 | SSH | all VMs |
| 5044 | Logstash (Filebeat sends logs here) | `soc-siem` |
| 8000 | Splunk Web | `soc-siem` |
| 8088 | Splunk HEC (Logstash sends logs here) | `soc-siem` |
| 8089 | Splunk REST API (hunts, AI lookups) | `soc-siem` |
| 8765 | Bot webhook (Splunk alerts arrive here); the bot listens on the Docker gateway `172.18.0.1` only | `soc-siem` |
| 8080 | Web console | where the console runs |
| 8888 | Caldera web interface | `soc-attacker` |
| 7010, 7011, 7012 | Caldera agent contact ports | `soc-attacker` |
