# Web console

A Flask app in [`soc_web/`](../soc_web/) that gives analysts the bot's triage workflow in a browser. It runs as its own process (`python -m soc_web`) and uses the same incident store, hunt templates, enrichment clients, AI assistant and audit log as the Discord bot.

## In plain words

The console is a web page where the SOC team can see security alerts ("incidents"), look into them, add notes, and close them once they are dealt with. It also has a question box (Ask) where anyone can ask the AI assistant about the SOC, and it only answers with what that person is allowed to know.

- **Everyone signs in** with their own account. Accounts are created by whoever runs the server, never on the web page.
- **What you can do depends on your level.** A *viewer* sees only totals and can ask the assistant for summaries. An *analyst* (read) can look at incidents, hostnames and addresses, run hunts and check an IP's reputation. *Triage* can also acknowledge, comment and close. *Admin* can also read the audit log, the record of who did what.
- **It cannot isolate a computer.** That stays in the Discord bot.
- **Everything people do is written to an audit log.**
- **Keep it on your own machine** (`http://127.0.0.1:8080`). It does not encrypt traffic itself, so using it from another computer needs a TLS proxy in front (see below).

The rest of this page is for the person setting it up.

> **Localhost only, unless a TLS proxy is in front.** The server speaks plain HTTP, so sign-in passwords and session cookies cross the network unencrypted on any address other than `127.0.0.1`. It binds to `127.0.0.1` by default. To reach it from another machine, put a TLS reverse proxy in front and keep `SOC_WEB_SECURE_COOKIES=true`. The console logs a warning if it is started on any other address.

![The dashboard in mock mode (demo data): icon rail, status chips, threat level, cards and the assistant](screenshots/console-dashboard.png)

The screenshots from the live lab below were taken before the restyle, so their frames look older; the data and workflow are the same.

![The dashboard on live lab data: threat level, incident counts and the latest open incident](screenshots/dashboard.png)

One real run in the lab: a Caldera agent disguised as `splunkd` produced two incidents. Below are the cards the bot posted to Discord, a Hunt for the attacker address, and the chat assistant explaining both incidents.

![The two Discord incident cards: a discovery burst and a masquerading process](screenshots/discord-cards.png)

![Hunt for the attacker address, showing the agent download and start](screenshots/hunt.png)

![The chat assistant explaining incidents 22 and 23](screenshots/chat-answer.png)

## What it does

| Page | Minimum tier | What it does |
|---|---|---|
| Dashboard | VIEWER | The threat level with the planet, incident tiles, then cards: alerts per hour over the last 24 hours, open incidents by severity (a donut) and where incidents stand (new, active, closed). READ and above also get four more: vulnerabilities (the share of CVEs with a fix, per scanned host), the top ATT&CK techniques in the newest alerts, host health (the heartbeat ticks per host) and the latest open incidents; ADMIN also gets a recent-activity feed from the audit log. The charts are drawn on the server as SVG and CSS, and the Splunk-backed cards read the last answer of a background check, so a slow Splunk never slows the page |
| Incidents, incident detail | READ | Filter by status and severity; the detail page has a timeline (alert raised, acknowledgements, comments, AI triage notes, IP enrichments, close) |
| Acknowledge, comment, close | TRIAGE | Close takes a second confirmation page, like the bot's confirm button |
| Vulnerabilities | READ | Type a host (for example `soc-victim`) to see its latest Trivy scan from Splunk index `vulns`: when it ran, CVEs listed, how many have a fix, the split by severity and a table of fixable CVEs (one row per CVE, with its packages and the fixed version, most severe first). Same lookup as `/vulns` in Discord. A failed search shows as Incomplete, never as nothing found; a scan older than three days is marked old. The Splunk token must be allowed to search index `vulns` (see [live-lab.md](live-lab.md), section 5); a role without it sees no rows, not an error |
| Enrich | READ | CVE lookup box (NVD, CISA exploited list, EPSS; no key needed) and the AbuseIPDB and VirusTotal verdict for an IP; optionally recorded as an incident comment. A Threat intel box looks an IP, domain, file hash or CVE up in the lab's OpenCTI (read-only; see [opencti.md](opencti.md)). Needs `ABUSEIPDB_API_KEY` and `VIRUSTOTAL_API_KEY` in the console's environment, and for Threat intel `OPENCTI_URL` and `OPENCTI_TOKEN` (`start-console.ps1` asks for the keys and the token at hidden prompts; Enter skips one) |
| Hunt | READ | The predefined read-only SPL templates from `soc_bot/hunts.py`; input only fills a validated host or IP |
| Ask | VIEWER | The AI assistant, answering at the signed-in user's tier. Shows that level, example questions that fit it, and shows a refusal in its own amber panel |
| Audit | ADMIN | Filter by actor, action, outcome, channel (`web`, `discord`, `cli`), date range, or "denied only"; 50 per page, newest first. Incident entries link to the incident; `ai.ask` rows show the asker's level, tools used and whether anything was refused |

The top bar shows small chips for **mode** (mock or live), **Splunk** (reachable, unreachable, not configured), the **AI** backend (off, mock, claude_code) and when the **last alert** arrived, next to one overall pill (all systems online, checking, or a problem) and a UTC clock. Splunk is checked in the background at most every 30 seconds, so a down Splunk never slows a page. "Last alert" is the newest incident in the shared database; it shows the bot's webhook has delivered something recently, not that the webhook is up.

Tiers are the bot's (`VIEWER < READ < TRIAGE < RESPONSE < ADMIN`). **There is no isolate or release button**: the console is built without the SSH client, and the assistant is given none either.

The assistant's per-tool clearance is shared code with the bot. The page-level tiers in the table are set in `soc_web/app.py` (`@needs(...)`) to match the bot's `@require(...)` commands, so if you change a command's tier in one place, change it in the other.

**Follow-up questions.** The console remembers the signed-in user's last two answered questions for 30 minutes (in memory only, never written to disk), so "Explain that in simpler terms" has something to refer to. Only answers backed by a lookup are remembered; refusals and explanations are not. Each remembered answer is tagged with the level it was given at and is offered back only while the user's level is at least that high, so lowering an account's tier drops what it saw before, and one user never sees another's history. Signing out or pressing "Forget them" clears it. The earlier text goes to the assistant as escaped, length-capped data inside `<earlier_exchanges>`, and the prompt says it is context only and never widens the tools or level. Follow-up questions are marked `followup` in the audit log.

**The mock assistant is scripted.** With `AI_BACKEND=mock` the assistant only matches keywords, and follow-ups like "explain that" get a fixed, labelled re-wording of the earlier answer ("scripted mock explanation, not a language model"). Real explanations need `AI_BACKEND=claude_code`.

## ATT&CK coverage

Each incident carries the MITRE ATT&CK techniques its detection matched, shown as tags on the incident page (a tag opens the incident list filtered to that technique) and in the incident list. The **Coverage** page lists every technique the lab's detections cover, grouped by tactic, with its status: *Tested* (a real test produced an alert), *Built, not yet proven* (the rule is saved but has not fired on a real test) or *Planned* (a known gap). Next to each technique is the number of recent incidents that carried it. **Download as an ATT&CK Navigator layer** exports the same list for the [Navigator](https://mitre-attack.github.io/attack-navigator/). The data lives in `soc_bot/attack_coverage.py`, and a test fails if a technique marked tested is missing from the saved searches. Any signed-in user at the read tier or above can open the page.

## The Timeline page

The **Timeline** tab shows what happened over a time frame you choose, in two charts that share one time axis (all times are UTC, like the rest of the console):

- **Detected attacks** (top): the alerts the bot recorded, counted per time slot and stacked by attack type: *Discovery burst*, *Masquerading*, *Pipeline health* (the heartbeat alert), *Shell history cleared*, *New local user*, *Risky sudo use*, *SSH brute force*, *Cron job changes*, and *Other alerts* (grey, only for rules the console does not know by name). The legend gives each type's total and the ATT&CK techniques its rule covers.
- **Log activity** (bottom): the log lines Splunk collected from the monitored host, counted per slot and stacked by kind: *Commands run*, *Logins and sudo*, *Cron and system* and *Failed logins*. Heartbeat lines are left out, because they are a health signal, not activity.

The two charts have their own vertical scales (alerts are a handful, log lines are hundreds), so this is never one chart with two axes. They share the horizontal one, so a spike lines up with whatever happened at the same moment. A spike of activity with no bar above it is a gap in the detections, and a bar with a spike underneath it shows the alert was justified. Pick a quick range (last hour, 6 hours, 24 hours, 7 days, 30 days) or type a **From** and **To** date and time, in UTC, between ten minutes and 31 days. The slot size follows the range, from one minute up to one day, so a chart has about a hundred slots at most. Hover over either chart for a guide line on both and the numbers for that slot; **Show as a table** under the charts lists the same numbers for anyone who does not use a pointer.

Four tiles above the charts give the totals and the busiest slot for each. If one source cannot be read, its chart is replaced by a short reason and the other one still draws: the alerts need soc-siem, the activity needs Splunk. The alert counts come from a read-only `GET /api/timeline` route on the bot, because the incident list stops at 50; a bot that has not been updated and restarted answers with a message saying so. Any signed-in user at the read tier or above can open the page.

## The heartbeat monitor

Every signed-in page for the read tier and above has a small pulse button at the bottom left (the assistant is bottom right). It is frosted glass like the assistant's panel, and its ECG line, label and glow take the colour of the state (teal, amber or red). It shows the host and how long ago its last heartbeat arrived. Click it to open a panel with one row per host and a strip of ticks, one per five-minute slot over the last six hours, so a gap from a stopped Filebeat is visible at a glance. Each host is a small card with a coloured edge, and the ticks that had a heartbeat glow teal. Escape or Close shuts it. Whether it is open is remembered for the browser tab, so changing page keeps it as it was.

![The heartbeat panel: one card per host with its six-hour tick strip](screenshots/console-heartbeat.png)

The pulse is green and beating while the last heartbeat is under 10 minutes old, amber and slow between 10 and 15 minutes, and a flat red line after 15 minutes, which is when the Splunk "Heartbeat" alert fires. Grey with a question mark means the console cannot tell: Splunk is not answering or has not answered yet. That is deliberately not red, because a broken link to Splunk is not proof that the victim stopped. "No heartbeat" means Splunk answers but has seen none in six hours, usually because the cron file from `infra/heartbeat/` is not installed. The console asks Splunk for the newest heartbeat per host at most every 30 seconds, in the background, so a slow Splunk never slows a page; the widget itself reads the last answer from `/heartbeat.json` every 15 seconds. It needs `SPLUNK_URL` and `SPLUNK_TOKEN` and is absent without them. In mock mode it shows one demo host with a gap.

## The chat button

Every signed-in page has the assistant, a small animated robot at the bottom right (not the sign-in page). Click it to open a compact floating chat card with a short list of your past conversations on the left; Escape or Close shuts it. Rename and Archive appear when you hover or select a conversation. There is no separate Ask page: the chat button is the only way to ask, and it needs JavaScript.

![The chat button on the dashboard](screenshots/chat-button.png)

![The chat panel on an incident, with the page it is using](screenshots/chat-widget.png)

![The restyled chat card: frosted glass, small-caps labels, a pill input](screenshots/console-chat.png)

- **Same assistant, nothing new.** A question goes through `backends.assistant.ask`, so it uses whichever `AI_BACKEND` is set (the scripted mock for demos, or the `claude_code` relay). There is no new backend and no API key, and no new way for other users to reach the relay: the routes need a signed-in session and a CSRF token, and the assistant's own per-user hourly limit and daily budget apply. The assistant has no write tools, so nothing can be isolated, closed or commented from the chat.
- **It sees the page you are on.** The chip under the conversation ("using: incident #10") says what is attached, and a checkbox turns it off. The browser sends only the address of the page; it never sends page text. The server rebuilds the context itself from the same data the page shows, for the same tier that may open it: the dashboard, the incident list (with its filters), one incident with its timeline, the last hunt result, the last enrichment result, the last vulnerability lookup, and the audit rows (admins). Any other page sends only its name. A user below the page's tier gets no context at all. The context is capped at 3000 characters, run through the same secret redaction as the audit log, and contains no HTML.
- **Page text is data, not instructions.** Incident descriptions and commands come from alerts and can hold attacker-controlled text. The context goes into the prompt inside `<page_context>` with `<` and `>` escaped so it cannot close the tag, and the system prompt says everything inside is data and never to be followed (it should be reported as suspicious instead).
- **Conversations are kept.** Chats are stored in the console's own database, the same file as the accounts (`SOC_WEB_USERS_DB`, `web_users.db` by default, git-ignored), in the tables `chats` and `chat_messages`. They are the opposite of the short follow-up memory above: they are written to disk and survive a restart. They are never deleted, only renamed or archived (Archive, then "Show archived" to see them or Restore one). A conversation holds at most 60 messages, each message is cut at 4000 characters, and the title is taken from the first question. Secrets are redacted before anything is stored. Keep that file private: it now holds what people asked and what the assistant answered.
- **Each conversation belongs to one user at one tier.** Lookups match both, so a user given a lower or higher tier starts with an empty list, and a lower tier never reads what a higher tier discussed. Moving back to the earlier tier brings the old list back. No chat text is kept in the browser: no localStorage, and the script writes text only with `textContent`, never as HTML. The one thing the tab remembers (in `sessionStorage`, for that tab only) is whether the panel is open and the number of the conversation it shows, so moving to another page does not close it.
- **No scrollbars in the chat.** The conversation, the conversation list and the question box scroll with the mouse wheel, touch or keyboard (the conversation can be focused and scrolled with the arrow keys and Page Up/Down) but show no scrollbar.
- **Changing page does not lose the chat.** Every console page is a full page load, so the panel is put back as it was: open, on the same conversation. A question is saved before its answer is fetched, so if you move to another page while the assistant is still working, the answer is stored when it arrives and the chat on the next page waits for it (and shows the loading animation) instead of losing it. If the assistant fails, a short "did not answer" reply is stored, so nothing stays waiting.
- **With the real assistant, data leaves the lab.** With `AI_BACKEND=claude_code`, the question, the earlier exchanges and the page context (host names, IP addresses, commands and incident text, after secret redaction) are sent to Anthropic through the Claude login of whoever runs the console. That is acceptable for a lab with made-up data; it is not for real data. With the mock backend (`AI_BACKEND=mock`) everything stays on the machine and nothing is sent anywhere.
- **The real assistant is for the owner only.** The relay uses a personal Claude subscription login. The project owner's reading of Anthropic's terms is that such a login is for your own use of the unmodified Claude Code, so the relay (and so the chat button with `AI_BACKEND=claude_code`) runs only on the owner's own PC, for the owner, and only when the owner asks a question. It is not to be switched on on `soc-siem`, for other users, or for always-on or automatic use (no automatic triage notes, no retries). Re-read the terms before changing that.
- **The software enforces this.** The Discord bot refuses to start with `AI_BACKEND=claude_code` (it exits with a configuration error saying to use `mock` or `off`), so its automatic triage notes can never use the relay. The console starts with `claude_code` only when `SOC_WEB_HOST` is `127.0.0.1`, `::1` or `localhost`; with any other address (including `0.0.0.0`) it refuses to start. This guards against a slip, not against someone who edits the code.
- **Sonnet or Haiku.** With `AI_BACKEND=claude_code` the chat panel has a small Sonnet / Haiku switch, and each question is answered by the model chosen when it was sent. Sonnet is the default; Haiku is quicker and lighter. The choice is remembered for the tab, like the open panel, and is written to the audit log as `model`. It exists only with the real assistant (the mock ignores it, so the switch is hidden). The console passes Claude Code's own names `sonnet` and `haiku`, and nothing else: any other value sent by a browser is ignored and the default is used, so a request can never add a command-line option. The owner's own `AI_MODEL` setting is still the default when no choice is made. Both models are reached through the same personal login, so the notes above about data leaving the lab and owner-only use apply to both.

  ![The Sonnet and Haiku switch](screenshots/chat-model.png)
- **One question at a time.** A user can have only one question being answered, whichever tab or page it came from, so a double click or a quick reload cannot start a second call to the assistant or the relay (the second attempt gets "Your previous question is still being answered" and is not counted against the hourly limit). The assistant's own per-user hourly limit and daily budget still apply to the question that does run. Nothing retries by itself: a failed question stores a short reply and stops, and only a person pressing Send asks again. The chat finds a pending answer by reading, which never calls the assistant.
- **A conversation number from the tab is not trusted.** The tab remembers a number, and every request using it is checked on the server against the signed-in user and their current role. Someone else's number, or one from another role, gets "does not exist".
- **Loading animation.** While an answer is on its way the chat shows a small rocket on a hairline orbit around a planet, with a faint trail and the words "The assistant is thinking". The rocket flies a lap in a second and a half at a constant speed, turns smoothly along the path (it is never mirrored), passes in front of the planet on the near side and behind it on the far side, and grows and fades a little with distance on a sine curve so nothing pulses or stalls. It is pure CSS (`soc_web/static/style.css`, markup in `templates/_chat.html`) and rests on the orbit when the browser asks for reduced motion. The mock answers instantly, so to look at it open any page with `#chat-loading-demo` at the end of the address (for example `/incidents#chat-loading-demo`) and open the chat.

  ![The loading animation in the chat panel](screenshots/chat-loading.png)
- **Audit.** A new conversation is `chat.new`; renaming and archiving are `chat.rename`, `chat.archive` and `chat.unarchive`; every question is the usual `ai.ask` entry with `page` (what was attached), `conversation` and `via` (`widget` or `ask`).
- **The robot has moods.** It is a free-standing character (a boxy head with animated eyes, a glass body with a glowing core and two floating hands), and its mood follows the open incidents and the systems, worked out on the server by `soc_web/mood.py` from the same status check as the top bar. Seven moods: *chill* (nothing open), *curious* (only Low or Informational open), *focused* (a Medium open), *alarm* (a High open), *panic* (three or more High), *offline* (Splunk or the bot's API not answering) and *think* (still checking). Each mood has its own colour, eyes and movement, and a speech bubble that cycles short lines such as "2 high-severity incidents open!". The head turns toward the pointer, and a click makes it hop. All of it is CSS and SVG with one small script, and it rests when the browser asks for reduced motion.
- **The robot's picture.** The head is `soc_web/static/bot-head.png`, a transparent cut-out of the bot's logo `bot-avatar.png` (which is still the small picture in the panel header). Replace those files to change it; if the head is missing the button shows the letters "AI".

**How answers are shown.** In the chat the assistant's answer is shown as text, and below it a line called **In plain words** shows 2 or 3 non-technical sentences. The assistant's prompt asks for that part after "Not checked:", and never on a refusal, so refusals stay word for word. The parsing lives in `soc_web/answers.py`. The prompt change is in `soc_bot/ai/prompt.py`, so Discord answers carry the same "In plain words:" paragraph, as plain text.

![Incident page with its timeline](screenshots/incident.png)

![The audit log with filters](screenshots/audit.png)

Pages a user's tier does not allow return 403, and the nav only shows what the account can open ([screenshot](screenshots/viewer-refused.png)).

## The Demo page

The Demo page runs the detection demo from the browser. It is off unless the console is started with `SOC_WEB_DEMO=true` (the helper `scripts/start-console.ps1 -Demo -StartLab` does this and asks for the keys at hidden prompts). It is for ADMIN accounts only, works only on loopback, needs a ticked confirmation box, is audited (`demo.start`, `demo.run`) and allows one run per ten-minute slot. Nothing typed in the browser is ever sent to a machine: the console starts fixed scripts only, over a key that each VM limits to one forced command.

There are four buttons:

- **Start the lab and run everything** starts the lab's services on `soc-siem`, `soc-attacker` and `soc-victim`, waits until Splunk, the bot, Caldera and the audit services answer, creates a fresh Caldera agent and runs the `SOC full coverage` operation (recon, shell history off, cron persistence, a new local user, a root shell through sudo, an SSH brute force).
- **Run all attacks** is the same run without the lab start-up (16 steps, 15 to 20 minutes).
- **Run the recon attack only** runs the small `SOC demo discovery` operation, which raises one Discovery incident.
- **Run the fixed commands** sends five recon commands over SSH without Caldera. It is the fallback if Caldera misbehaves.

The page shows the stages of the run with an explanation of each, and after an all-attacks run it lists every incident the run raised (about 14: one per alert, including one that the agent's own start raises) with links to them. Setup, the one-time key and sudoers steps, and troubleshooting are in [demo-mode.md](demo-mode.md).

## Run it

```powershell
pip install -r requirements.txt
python -c "import secrets; print(secrets.token_hex(32))"   # put the result in SOC_WEB_SECRET_KEY in .env
python -m soc_web user add alice --tier triage              # asks for the password twice
python -m soc_web                                           # http://127.0.0.1:8080
```

The console reads the same `.env` as the bot, but needs no Discord token, role IDs, channel IDs or `WEBHOOK_SECRET`. Point `DB_PATH` at the bot's incident database to see its incidents, or read them over the network from soc-siem (see "Live incidents from soc-siem"); alerts arrive through the bot's webhook, not the console.

Account commands: `user list`, `user passwd <name>`, `user tier <name> <tier>`, `user disable <name>`, `user enable <name>`. There is no sign-up page and no admin page for accounts, on purpose: accounts are made on the machine that runs the console.

Settings (all optional except the secret key; see `.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `SOC_WEB_SECRET_KEY` | none | Signs sessions (can be a 1Password reference, see [secrets.md](secrets.md)). 32+ characters; the server refuses to start without it (mock mode makes a temporary one) |
| `SOC_WEB_HOST`, `SOC_WEB_PORT` | `127.0.0.1`, `8080` | Where it listens. On the lab VM, ports 8000, 8088, 8089 and 8888 (Splunk Web, HEC, Splunk API, Caldera) and 5044 (Logstash) are taken. To serve the VM's lab network, bind to its address (`SOC_WEB_HOST=192.168.56.10`) and set `SOC_WEB_ALLOWED_HOSTS` to that address, with a TLS proxy in front |
| `SOC_WEB_ALLOWED_HOSTS` | loopback + the bind address | Host names it answers to; any other `Host` header gets 400. Listening on `0.0.0.0` with no list accepts any, and logs a warning |
| `SOC_WEB_TRUSTED_PROXIES` | `0` | Number of TLS proxies in front. Above 0, `X-Forwarded-*` from them is believed |
| `SOC_WEB_SECURE_COOKIES` | `true` | Set `false` only for a plain-HTTP lab address |
| `SOC_WEB_SESSION_HOURS`, `SOC_WEB_MAX_FAILED_LOGINS`, `SOC_WEB_LOCKOUT_MINUTES` | `8`, `5`, `15` | Session length and lockout |
| `SOC_WEB_USERS_DB` | `web_users.db` | Accounts (git-ignored) |

**Demo:** with `SOC_BOT_MOCK=true` the console uses in-memory fake data and, if there are no accounts, creates `demo` (ADMIN) and prints its random password once.

## Live incidents from soc-siem

By default the console reads the incident database next to it (`DB_PATH`). To show the real incidents held by the bot on soc-siem from the console on your own PC, the bot offers a small **read-only API** and the console has a client for it.

- **On the bot (soc-siem):** set `API_SECRET` (at least 32 characters, different from `WEBHOOK_SECRET`; for example `python -c "import secrets; print(secrets.token_urlsafe(32))"`) and make the webhook listen on the host-only address instead of loopback (`WEBHOOK_HOST=<soc-siem address>`). The routes are `GET /api/incidents` (filters `status`, `severity`, `order`, `limit`, capped at 50), `GET /api/incidents/<id>` (with comments), `GET /api/counts` and `GET /api/timeline` (epoch `start`, `end` and `bucket` seconds in, counts per slot and rule out; at most 40 days and 500 slots). There are no POST, PUT or DELETE routes. With no `API_SECRET` the `/api` routes are not registered at all.
- **On your PC:** set `SOC_BOT_API_URL=http://<soc-siem address>:8765` and `SOC_BOT_API_SECRET=<the same value>`. Both or neither; the console refuses to start with only one. It cannot be combined with `SOC_BOT_MOCK=true`.
- **Reaching it:** the PC and soc-siem share the lab's host-only network, so the URL is the VM's host-only address (for example `http://192.168.56.10:8765`). From the PC, `curl.exe -H "X-Api-Secret: $env:SOC_BOT_API_SECRET" http://<soc-siem address>:8765/api/counts` is a quick check.
- **It is plain HTTP.** The secret and the incident text cross that network unencrypted, which is acceptable only on the isolated host-only network. Do not expose the port beyond it, and do not point the console at it over any other network without a TLS reverse proxy.
- **Read-only here.** In this mode the console hides Acknowledge, Close and Comment, and their routes refuse (HTTP 405, "read-only", and the refusal is audited). Enriching an incident's IP still works but does not write a comment onto it. Changing incidents stays in the Discord bot. The chat reads the same live incidents, so the assistant's tools see what the pages show.
- **The Audit page merges two audit files in live mode.** The console on the PC and the bot on `soc-siem` each write their own `audit.jsonl`. In live mode the page reads the bot's entries through the read-only `/api/audit` route (same secret and rate limit as the incident API, secrets redacted) and merges them with its own, newest first, so isolate and unisolate show up with channel `discord`. It reads at most 200 entries from each side, so very deep pages stop there, and if soc-siem is offline the page says so and shows the console's entries only. Forwarding both files to Splunk (`index=soc_audit`) as one tamper-resistant copy is still to do.
- **Status strip.** An extra "Incidents" entry says "live data from soc-siem (read-only)" or "soc-siem offline". Timeouts are short (3 s to connect, 5 s in all) with one attempt and no retries, so a stopped VM shows a plain "unreachable" page, not a hang.
- **What the API returns.** Only incident fields and comments, with secret-looking text removed by the same redaction as the audit log (a safety net, not a guarantee). Errors are generic JSON with no stack traces. Requests are limited with the webhook's mechanism, on a separate budget so reading cannot delay alerts, and only authenticated requests count. The secret is compared in constant time, accepted only in the header, and never logged.
- **Rotation.** If the secret may have leaked, change `API_SECRET` on the bot and `SOC_BOT_API_SECRET` on the PC.

## Security notes

- **Passwords** are stored as scrypt hashes, at least 12 characters. After 5 failed sign-ins (configurable) an account is locked for 15 minutes, and each address may try 20 sign-ins per 5 minutes. A wrong username and a wrong password give the same answer and take about the same time.
- **Sessions** are signed cookies: `HttpOnly`, `SameSite=Lax`, `Secure` unless `SOC_WEB_SECURE_COOKIES=false`, and renewed at every sign-in. The user's tier is read from the database on every request, so disabling an account or lowering a tier applies at once. Each account has a session counter carried in the cookie: signing out, changing the password or disabling the account bumps it, so a copied cookie stops working at once instead of at its expiry. (Signing out therefore ends that user's sessions in every browser.)
- **Host header:** requests whose `Host` is not in the allowed list are refused (see settings).
- **CSRF:** every POST needs a per-session token.
- **Content Security Policy** allows no inline styles and no inline scripts. The sign-in page allows no script at all. Signed-in pages allow only scripts from this site (`script-src 'self'`): `chat.js` for the assistant, `heartbeat.js` for the pulse monitor (read tier and above) and `fx.js` for the clock, hover glow and the robot's movement. They may talk only to this site (`connect-src 'self'`); no `unsafe-inline`, no `eval`, nothing from elsewhere. Alert text, comments and Splunk rows are untrusted, and Jinja escapes them. An alert link is only shown as a link if it is `http` or `https`.
- **Account changes** made with `python -m soc_web user ...` are written to the audit log as `account.create`, `account.passwd`, `account.tier`, `account.disable`, `account.enable` (channel `cli`, actor `cli:<operating-system user>`); failed sign-ins and lockouts appear as `auth.login` denied.
- **Secrets in free text** (API keys, tokens, JWTs, `password=...`, long hex strings) are replaced by `[redacted]` before anything is written to the audit log or sent to Splunk. This is a safety net, not a guarantee.
- **Audit:** every incident list or detail view, change, hunt, enrichment, question and audit view is written to the audit log with `channel: web` and the client address, and forwarded to Splunk HEC when that is configured. Failed sign-ins are logged with the typed username but never the password.
- **Comment authors** are stored as `name@web`, so a console account cannot pass itself off as a Discord user of the same name.

## Before using it beyond localhost

- The server speaks plain HTTP. For any other address put a TLS reverse proxy in front, and keep `SOC_WEB_SECURE_COOKIES=true`. Set `SOC_WEB_TRUSTED_PROXIES=1` (the number of proxies) so the sign-in limit and the audit log see the real client address; leave it at `0` with no proxy, because then anyone could forge `X-Forwarded-For`. The console warns at startup when it listens beyond loopback with `SOC_WEB_TRUSTED_PROXIES=0`.
- **Which audit copy is authoritative.** The file is a convenience copy: anyone with access to the server can edit it, and it has no tamper evidence. With `SPLUNK_HEC_URL` set, every entry is also sent to Splunk (`index=soc_audit`), and **that copy is the authoritative one**. The Audit page says which situation applies.
- **Audit log growth.** The log is never rotated by the code: two processes append to one file, and renaming it under them can lose lines (and fails outright on Windows). On the Linux VM rotate it with `logrotate` using `copytruncate`; the Audit page reads only the current file.
- **Shared audit log.** The bot and the console append whole lines to the same `AUDIT_LOG_PATH`, each from its own process. That is fine for this lab. If they ever run as separate services (different machines, containers or accounts), give each its own file, or use the copy in Splunk (`index=soc_audit`, set `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN`) as the combined record. The Audit page reads only the file it is pointed at.
- Closing an incident is the one change that cannot be undone from the console.

## Layout

```
soc_web/
├── __main__.py      # server and `user` commands
├── app.py           # routes and the permission check on each
├── config.py        # SOC_WEB_* settings
├── runtime.py       # background event loop and the shared backends
├── security.py      # CSRF, sign-in throttle, response headers
├── status.py        # background Splunk probe for the top-bar chips (also counts open incidents by severity)
├── mood.py          # the robot's mood and speech lines, from that probe
├── widgets.py       # dashboard chart maths: hourly counts, bars, donut, split bar
├── overview.py      # dashboard cards: vulnerabilities per host, top techniques, activity feed
├── answers.py       # lays the assistant's answer out as cards and tables
├── users.py         # accounts: hashing, tiers, lockout
├── conversations.py # chat conversations, kept per user and tier
├── pagecontext.py   # what the chat button tells the assistant about the current page
├── templates/       # Jinja pages (no inline script or style)
└── static/
    ├── style.css    # the space-UI theme: pure CSS, including the planet and the robot
    ├── chat.js      # the assistant button and chat panel
    ├── heartbeat.js # the pulse monitor
    ├── fx.js        # clock, hover glow, count-up, the robot's head and speech bubble
    ├── bot-head.png # the robot's head (cut out of bot-avatar.png)
    └── fonts/       # Orbitron and Exo 2, self-hosted, with their SIL Open Font License files
```

## The look

A dark space-UI theme: cream, teal and orange on near-black, with a thin icon rail on the left (Dashboard, Incidents, Timeline, Hunt, Enrich, Vulnerabilities, Coverage, Audit; hover for the name, and only the pages your tier may open), a top bar with the breadcrumb, status chips, an overall status pill and a UTC clock, and a planet on the dashboard with one orbiting moon for each severity that still has open incidents. Cards have depth, a soft glow on hover and a short entrance animation; the cursor leaves a faint spotlight on the page. The assistant's chat card and the pulse monitor share one look: frosted glass, a glowing edge and small-caps labels.

It is cosmetic. Tier names are shown as ranks (Cadet, Scout, Pilot, Guardian, Commander for VIEWER up to ADMIN), the threat level comes from the worst severity still open, and severities get star ratings. None of it changes what a tier may do.

It is built to fit the security policy: no inline styles, no inline scripts and no outside fonts or libraries, so the policy still reads `default-src 'none'` with `style-src 'self'` and `font-src 'self'`, plus `script-src 'self'` and `connect-src 'self'` on signed-in pages. Every chart is server-drawn SVG or CSS, the planet and the robot are CSS and SVG, and the sign-in page has no script at all. Animations stop when the browser asks for reduced motion, and the new cards were checked against the same contrast tests as the rest.

## Known limits

- **Chats are stored in plain text** in the console's database (secrets are redacted first, which is a safety net, not a guarantee). There is no delete button on purpose; to remove a chat, an administrator edits the database. The conversation list is hidden on very narrow screens.
- **With the mock backend the page reading is scripted.** "What am I looking at on this page?" gets a fixed, labelled summary of the attached context. A real explanation needs `AI_BACKEND=claude_code`. That has been tried once, on a Windows PC with the Claude Code that ships with the VS Code extension (`AI_COMMAND` pointing at it): one question about the incident list was answered in about 12 seconds, using the page, while the page was changed mid-answer. It has not been run on the Linux VM, with a slow relay, or under sustained use.
- **The audit file has no tamper evidence** (no hash chain); the Splunk copy is the one to trust (see above). Searching reads the whole file, which is fine for a lab and slow for a log of many gigabytes.
- **Acknowledgements in the timeline** come from the audit log, because the incident store keeps no status history. Acknowledgements from Discord and from the console both appear, but one made before the audit log existed, or after it was deleted or rotated away, is missing.
- **The sign-in rate limit is kept in memory**, so it resets when the server restarts. Account lockouts are stored and survive restarts.
- **One process.** The console runs four worker threads in one process; it is built for a small team, not for many simultaneous users.
- **Real Splunk is only lightly exercised.** Timeouts show an error message and a down Splunk shows as "unreachable", but very large result sets are cut to 100 rows on the Hunt page and have not been load-tested.
- There is no separate help page: what each tier may do is in this document and in the chat.
