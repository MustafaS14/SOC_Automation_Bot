# Scenario 04: nine more attacks in SOC full coverage

The **SOC full coverage** adversary now holds fifteen abilities: the original six and nine new ones. Every command is harmless and undoes itself. All six new alerts start as **Built**, not Tested, on the Coverage page: change a row to Tested only after you have seen its card from a real run.

| Tactic | Ability | Technique | Alert it should raise |
|---|---|---|---|
| Credential access | SOC credential hunt | T1552.004 | Credential hunting: private keys or password files searched for |
| Credential access | SOC shadow read | T1003.008 | Password file read: /etc/shadow opened by a login session |
| Persistence | SOC SSH key persistence | T1098.004 | Login persistence: SSH key or shell startup file changed |
| Persistence | SOC shell profile persistence | T1546.004 | (same alert as the row above) |
| Defense evasion | SOC timestomp | T1070.006 | Timestomping: file dates changed with touch |
| Defense evasion | SOC log clear | T1070.002 | Log tampering: a system log was deleted or emptied |
| Collection | SOC archive staging | T1560.001 | Data staging and transfer: archive, upload or download in ten minutes |
| Exfiltration | SOC upload to server | T1041 | (same alert) |
| Command and control | SOC tool download | T1105 | (same alert) |

A full run now raises 14 cards: the original seven, these six and the CVE one below. The Demo page waits for 14.

## Why they are safe

- **No secret leaves the host.** The shadow read sends its output to `/dev/null`; the key hunt prints file names only.
- **Files are restored from a copy.** `authorized_keys` and `.bashrc` are backed up first and put back byte for byte. The key line added is a fake that cannot log in.
- **Logs:** only `/var/log/soc-test.log`, a file the ability creates itself.
- **Transfers** go to the Caldera server on the host-only network (an error page comes back) and the files are deleted afterwards.
- **Sudo:** four exact commands are added to the victim's sudoers file (cat of `/etc/shadow`, and touch, truncate and rm of the test log). The `cat /etc/shadow` entry is a lab-only convenience; remove the extra four commands when you are done testing if you want the narrower file back.

## Install (once)

1. **Pull the merged code** on soc-siem and the PC (after the pull request is merged).
2. **soc-victim, auditd rules.** The rules cover `/home/mus`; edit the file first if your user differs.
   ```
   touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
   sudo cp infra/auditd/soc-extended.rules /etc/audit/rules.d/soc-extended.rules && sudo augenrules --load
   sudo auditctl -l | grep -c -E "shadow_read|ssh_key_change|shell_profile_change|log_tamper"
   ```
   The last command should print 4.
3. **soc-victim, sudoers** (the same file as before, now with four more commands). Check it first with `sudo visudo -cf`:
   ```
   sudo visudo -cf infra/demo/sudoers/soc-demo-victim && sudo install -m 440 -o root -g root infra/demo/sudoers/soc-demo-victim /etc/sudoers.d/soc-demo
   ```
4. **soc-siem, alerts:** `bash ~/SOC_Automation_Bot/infra/siem/splunk/install_alerts.sh 15m`, then open `http://192.168.56.10:8000/en-GB/debug/refresh` and click Refresh.
5. **soc-attacker, Caldera:** `bash ~/SOC_Automation_Bot/attack-scenarios/caldera/install.sh`, then restart Caldera **without** `--fresh` (activate the venv first).
6. Restart the console on the PC so the Demo page picks up the new count.

## Run

The Demo page's "Run all attacks" now runs all sixteen abilities, and "Start the lab and run everything" does too. Allow 15 to 20 minutes for the operation (Caldera runs one step at a time) and a few more for the 14 cards. The first full run on 2026-12-22 raised all 14 (#235 to #248).

## Known limits

- One card per rule per host: the alerts are throttled per host, so the two persistence abilities share one card, and so do the three transfer abilities.
- The data-theft alert needs at least two kinds of activity in ten minutes (archive, upload, download), so one `tar` on its own stays quiet.
- The file watches name `/home/mus`. Other users' files are not covered.
- The transfer and credential-hunt rules read command text, so a determined attacker could avoid them; the file-watch rules (shadow, authorized_keys, .bashrc, logs) are harder to avoid.

## The CVE step

The sixteenth ability, **SOC vulnerability check** (T1518), names CVE-2021-44228 (Log4Shell) in a command and looks for Log4j jar files. The alert **Vulnerability hunting** puts the CVE ID in its description, so the bot's first response looks it up in NVD (severity), the CISA exploited list and FIRST EPSS, and the first-response card shows the result: priority, CVSS, EPSS and whether CISA lists it. Nothing is exploited: the ability only prints file names. Install it the same way as the others (`install_alerts.sh`, then `install.sh` on soc-attacker and a Caldera restart without `--fresh`).
