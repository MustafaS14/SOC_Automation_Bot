# Demo mode: run the attack from the console

The console is read-only everywhere except this page. The **Demo** page (admin only, off by default) runs the lab's detection story with one click, and explains each step as it happens:

0. (full run only) start the lab: Splunk and the bot, Caldera, the victim's audit services
1. wait for a safe point in the ten-minute detection slot
2. create a fresh Caldera agent on the victim
3. Caldera runs the `SOC demo discovery` operation
4. the victim's audit system records the commands
5. the commands show up in Splunk
6. the Splunk alert fires (it checks every five minutes)
7. the bot opens an incident and posts the card to Discord

There are four buttons:

- **Start the lab and run everything** first runs the start script on `soc-siem`, `soc-attacker` and `soc-victim`, waits until Splunk and the bot, Caldera and the victim's audit services all answer (a cold Splunk takes up to 15 minutes), then runs the full operation (the `SOC full coverage` adversary, 16 steps). It is step 0 added in front of the list. The VMs must already be powered on in VirtualBox.
- **Run all attacks** does the seven steps above with the `SOC full coverage` adversary: reconnaissance, history off, cron persistence, a new local user, a root shell through sudo, an SSH brute force, and nine more (password and key hunting, login persistence, log and date tampering, data staging, a CVE check). The operation takes 15 to 20 minutes and the page waits up to thirty. About 14 incidents follow, one per alert (including one the agent's own start raises), and the page lists them as they arrive. For when the lab is already running.
- **Run the recon attack only** is the same with the small `SOC demo discovery` adversary: one Discovery incident, and a shorter wait.
- **Run the fixed commands** skips the Caldera steps and sends five reconnaissance commands (`whoami`, `id`, `uname -a`, `hostname`, `ip a`) straight over SSH. Use it as the fallback if Caldera misbehaves.

## What it can and cannot do

- Nothing you type is ever sent. The console starts fixed scripts only.
- The victim limits the demo SSH key to one script (`/usr/local/sbin/soc-demo-run`), so a stolen key cannot open a shell.
- The Caldera call is built in code: one named adversary, one group. The page cannot change it.
- It is off unless the console is started with `-Demo`, only for admins, and only when the console listens on `127.0.0.1`.
- Every click is written to the audit log (`demo.start` and, when the run ends, `demo.run`).
- It does **not** power on the VMs; start them in VirtualBox. The full run does the rest (Splunk, the bot, Caldera, the victim's services), by running the lab's own start scripts.
- The start scripts need `sudo`. Each VM gets one small sudoers file that allows exactly the few commands the scripts need without a password (see setup step 9). Nothing else becomes passwordless, and no password is stored anywhere.
- The agent the button creates runs as `mus`, not root. The attack is reconnaissance, which needs no root; auditd records it either way.

## One-time setup

**1. Make the demo key on your PC** (press Enter twice for no passphrase):

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\soc_demo" -C soc-demo
```

**2. Copy the script to the victim, and also to the SIEM and attacker if you use the full run:**

```powershell
scp ".\infra\demo\soc-demo-run" mus@192.168.56.20:/tmp/soc-demo-run
```

**3. On the victim, install it as root-owned:**

```bash
sudo install -m 755 -o root -g root /tmp/soc-demo-run /usr/local/sbin/soc-demo-run
```

**4. Show the public key on your PC and copy the whole line:**

```powershell
Get-Content "$env:USERPROFILE\.ssh\soc_demo.pub"
```

**5. On the victim, edit `~/.ssh/authorized_keys` and add this one line**, with your public key pasted at the end:

```text
command="/usr/local/sbin/soc-demo-run",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding ssh-ed25519 AAAA... soc-demo
```

**6. Test it from your PC.** It should print the command output (the five commands run once):

```powershell
ssh -i "$env:USERPROFILE\.ssh\soc_demo" mus@192.168.56.20
```

**7. Caldera's red API key.** Caldera stores its API keys as hashes (`$argon2id$...`), so the existing key cannot be read back, and the lab starts Caldera with `--insecure`, which makes it read `conf/default.yml`, not `local.yml`. Set a fresh key once. On `soc-attacker`, stop Caldera:

```bash
tmux kill-session -t caldera
```

Back up the file, then set a new random key and print it (copy it, and keep it out of chats and the repo):

```bash
cp ~/caldera/conf/default.yml ~/caldera/conf/default.yml.bak
```

```bash
KEY=$(openssl rand -hex 24); sed -i "s|^api_key_red:.*|api_key_red: $KEY|" ~/caldera/conf/default.yml; echo "$KEY"
```

Start Caldera again with `bash ~/SOC_Automation_Bot/scripts/lab/start-attacker.sh`. Caldera hashes the new value when it starts. The console asks for the key at a hidden prompt and keeps it only in memory. Lose it and you repeat this step.

**8. Check that Caldera has the adversary** `SOC demo discovery` (see [scenario 02](../attack-scenarios/02-soc-demo-discovery.md)).

**9. Only for "Start the lab and run everything": repeat the install on `soc-siem` and `soc-attacker`, and add the sudoers files.** The same script and the same public key go on all three VMs, each with the same one-line `authorized_keys` entry as in step 5. On each VM, also install its sudoers file. Copy it first, from your PC (use `soc-siem@192.168.56.10` and `soc-demo-siem` for the SIEM, `mus@192.168.56.30` and `soc-demo-attacker` for the attacker, `mus@192.168.56.20` and `soc-demo-victim` for the victim):

```powershell
scp ".\infra\demo\sudoers\soc-demo-victim" mus@192.168.56.20:/tmp/soc-demo
```

Then on that VM, check the file for mistakes (a broken sudoers file can lock `sudo` out, so never skip this):

```bash
sudo visudo -cf /tmp/soc-demo
```

If it says `parsed OK`, install it:

```bash
sudo install -m 440 -o root -g root /tmp/soc-demo /etc/sudoers.d/soc-demo
```

The victim's start script must be in `~/SOC_Automation_Bot/scripts/lab/` or `~/lab/`; the one-line script finds it there and runs it in the background. Pull this repo on the victim first (`git pull`) so it has the `SOC_SKIP_AGENT` change.

## Run it

Start the VMs, Splunk, Caldera and the bot, open the tunnels, then:

```powershell
.\scripts\start-console.ps1 -Demo -StartLab
```

Leave out `-StartLab` if you only want the two attack buttons. Sign in as an admin, open **Demo**, tick the box, click a button. For the full run, give the page the time it needs: on a cold start the lab step alone can take 15 minutes, so press it well before you need the demo.

## Timing

- Caldera needs a minute or more to deliver the commands, so the Caldera button waits for a safe point with 150 seconds left in the slot; the fixed commands need 45.
- The incident appears up to about six minutes after the commands. Splunk throttles the alert to one card per host per 30 minutes; for repeated demos run `install_alerts.sh 5m` on `soc-siem`, and put it back to 30 minutes afterwards.
- A second run in the same ten-minute slot is refused.

## Getting a new incident on every run

Two settings decide whether a run produces a *new* incident number and card:

- **The alert throttle.** After the alert fires for a host it stays quiet for a while. The demo button's lab start-up installs the alerts with a **15-minute** throttle (the length of the alert's look-back, so one burst gives exactly one card). Runs need to be at least 15 minutes apart. Splunk reads the change after one click on **Refresh** at `http://192.168.56.10:8000/en-GB/debug/refresh`, the first time only.
- **The bot's repeat folding.** An alert with the same rule, host and source address as an incident that is still open and was touched in the last hour is added to it as a comment, with no new number or card. For demos, turn folding off by putting `WEBHOOK_DEDUP_SECONDS=0` in the bot's `.env` on `soc-siem` and restarting `soc-bot-lab`. Put it back to `3600` afterwards if you want the one-hour folding for real use.

## If something fails

| Step shows "Needs a look" | What to check |
|---|---|
| Lab | The VM is powered on; the demo key is installed on it (step 9); `~/demo-prepare.log` on that VM shows what its start script did; the sudoers file is installed. |
| Agent | The demo key test in step 6; Caldera running on port 8888; `~/agent.log` on the victim. An agent started as root by `start-victim.sh` is reused, not replaced. |
| Operation | The Caldera key; the adversary name; that exactly one agent is alive in group `red`. "Caldera has no adversary named ..." means the profiles are not loaded: run `bash ~/SOC_Automation_Bot/attack-scenarios/caldera/install.sh` on the attacker and restart Caldera. A start with `--fresh` deletes them, so run `install.sh` after it and restart without `--fresh`. |
| Fewer incidents than expected | New local user or Risky sudo missing: the victim's sudoers file is not installed (`sudo -n -l` on the victim should list `useradd`, `userdel` and `/bin/sh -c true`), or Caldera still runs an old copy of the ability (copy the repo's abilities with `install.sh`, restart Caldera). A repeat run shows no new cards when an alert is inside its throttle or the bot folds it into an open incident (`WEBHOOK_DEDUP_SECONDS=0` for demos). |
| Cards mixed up or out of order | The bot on `soc-siem` is on the old code: `git pull` and `sudo systemctl restart soc-bot-lab`. |
| Alert | The per-host alert throttle (15 minutes when the lab is started from the page), the alert enabled in Splunk, the bot running. |

## The full demo needs extra sudo commands on the victim

The new-user and sudo attacks run as `mus`, so the victim's sudoers file (`infra/demo/sudoers/soc-demo-victim`) also allows exactly `useradd -M -s /usr/sbin/nologin soctest`, `userdel soctest` and `/bin/sh -c true` without a password. They are fixed, argument for argument; nothing wider is granted. Reinstall the file after pulling (scp it, `sudo visudo -cf` it, then `sudo install -m 440 -o root -g root`), as in setup step 9. On the attacker, `git pull` and restart Caldera (or run `start-attacker.sh`) so the changed `SOC new local user` ability is installed.
