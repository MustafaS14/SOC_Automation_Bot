# OpenCTI threat intelligence

OpenCTI runs on its own VM, `soc-cti`, and the bot and the web console read from it. The lookup answers one question: **does the lab's threat-intelligence platform know this IP, domain, file hash or CVE?** It is read-only and it never changes anything in OpenCTI.

## What it does

| Where | How |
|---|---|
| Discord | `/intel <value> [incident]` (READ tier). If an incident is given, the verdict is added as a comment (`OpenCTI lookup <value>: <summary>`). Audited as `enrich.intel` with the kind of value, the verdict and the incident |
| Web console | Enrich page, "Threat intel" box (`POST /enrich/intel`, READ tier, audited the same way) |

The value is checked before anything is sent: an IPv4 or IPv6 address, a domain, an MD5, SHA-1 or SHA-256 hash, or a CVE ID. Anything else is refused. Private addresses and lab host names are not special-cased here; they simply have no match.

OpenCTI is asked through its GraphQL API (`/graphql`, `Authorization: Bearer <token>`): observables and indicators for IPs, domains and hashes, vulnerabilities for CVEs. Results are filtered locally for an exact match, so a search for `1.2.3.4` never reports `11.2.3.45`.

### Verdicts

| Verdict | Meaning |
|---|---|
| Likely malicious | an observable or indicator with a score of 70 or more |
| Known to the platform | OpenCTI has the value but with a lower score |
| Known exploited | a CVE that CISA lists as exploited (needs the CISA feed, see below) |
| Known | a CVE that OpenCTI has, without the exploited flag |
| Only revoked entries | every match is revoked or expired |
| No match | OpenCTI has nothing on it. **This never means the value is safe** |
| Incomplete | the lookup failed (wrong token, OpenCTI down, a bad answer). It is never shown as "No match", and failures are not cached |

Answers are cached for 10 minutes (up to 200 values), so a repeat lookup is instant and OpenCTI is not hammered. After changing something in OpenCTI, wait that long or restart the console.

## Settings

| Setting | Purpose |
|---|---|
| `OPENCTI_URL` | address of the platform, for the lab `http://192.168.56.40:8080` |
| `OPENCTI_TOKEN` | API token of the read-only `soc-bot` account. A secret: never in the repo, never in a log |

Both or neither: setting one without the other stops the program at start-up with a clear message, and mock mode cannot be combined with real settings. Without them, `/intel` and the Threat intel box say OpenCTI is not configured.

For the console, `scripts/start-console.ps1` asks for the token at a hidden prompt (Enter skips it) and sets `OPENCTI_URL` itself. The token lives in that process only. For the bot on `soc-siem`, put both in its `.env` and restart `soc-bot-lab`; `soc-siem` must be able to reach `192.168.56.40:8080`.

## The platform (soc-cti)

- Ubuntu 24.04 VM, 192.168.56.40, 10 GB RAM (OpenCTI's Elasticsearch needs it), Docker from the Ubuntu repository plus the compose plugin.
- `vm.max_map_count` raised in `/etc/sysctl.d/99-opencti.conf`, which Elasticsearch requires.
- A lean compose file in `~/opencti`: Redis, Elasticsearch (2 GB heap), MinIO, RabbitMQ, the platform on `192.168.56.40:8080` and two workers. Secrets are generated into `~/opencti/.env` on that VM and nowhere else.
- First data: the MITRE ATT&CK connector, which creates its own service account (`CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=true`; without it the Integrations page shows "User is not a service account"). The import is about 26,000 bundles and takes a while.
- Docker Hub dropped connections during the first pull; limiting parallel downloads in `/etc/docker/daemon.json` (`max-concurrent-downloads: 2`, `max-download-attempts: 10`) fixed it.
- A VirtualBox snapshot ("clean base") was taken before the stack was installed.

## The read-only account

The bot must only read, and only what is safe to show. In OpenCTI (Settings, Security):

1. **Role** `soc-bot-readonly` with two capabilities only: **Access knowledge** and **Allow token usage** (shown under "API usage with authorization header").
2. **Group** `soc-bot` with that role and allowed markings **TLP:GREEN** and **TLP:CLEAR** only.
3. **User** `soc-bot`, account type **service account**, a member of that group only (not of the Default group), with one API token. The token is shown once at creation: copy it with the copy icon and keep it out of chat, files and the repo.

Check it without printing the token (on `soc-cti`, paste at the hidden prompt):

```
read -rs -p "token: " T; echo
curl -s -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d '{"query":"{ me { name } }"}' http://192.168.56.40:8080/graphql
unset T
```

The answer should name `soc-bot`.

## Lessons from the first live test (2026-12-15)

- **"You must be logged in to do this" with a valid token.** The role lacked **Allow token usage**. OpenCTI answers a perfectly good token with `AUTH_REQUIRED` until the role has that capability. The token table's "Last Used: Never used" column was the clue.
- **Token shape.** This version issues long tokens that start with `flgrn_octi_tkn_`, not the old 36-character UUID, so a length check against 36 is wrong. The admin token in `~/opencti/.env` is still a UUID.
- **A test object that stayed invisible.** An observable created with the marking **PAP:CLEAR** returned nothing for `soc-bot`, while admin saw it. PAP and TLP are separate marking families with similar names; the group allowed only TLP:GREEN and TLP:CLEAR, so OpenCTI correctly hid it. Re-marked as TLP:CLEAR it appeared. The restriction is enforced by OpenCTI, not by the bot.
- **Live result.** `198.51.100.7` (a documentation address): No match. A test observable `203.0.113.9` (score 80, label `test`, TLP:CLEAR): Likely malicious, shown with its score and label. The test observable was deleted afterwards.

![The Threat intel box showing a Likely malicious verdict](screenshots/console-threat-intel.png)

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Incomplete, "OpenCTI: You must be logged in to do this." | Token wrong, cut short, replaced, or the role lacks **Allow token usage** | Run the `me` check above. Add the capability, or renew the token and copy it with the copy icon |
| No match for something that exists | The object carries a marking the group does not allow (for example PAP) | Check the marking with an admin query; allow it only if it is safe to show the bot |
| Incomplete, a connection error | `soc-cti` is off, or the URL is wrong | Start the VM and check `docker compose ps` in `~/opencti` |
| The platform is slow or containers restart | Not enough RAM | The VM needs about 10 GB |
| Still the old answer after a change | The 10-minute cache | Wait, or restart the console |

## Not done yet

- `/intel` in Discord is built and tested, but not yet run live from `soc-siem`.
- The first-response card does not use OpenCTI yet.
- More feeds: the CISA exploited list and a community feed (AlienVault OTX) are planned. Their keys, if any, go only in `~/opencti/.env` on `soc-cti`.
