# s1-privacy-gateway

An MCP relay that runs on your machine, between a cloud model (Claude) and `s1-secops-mcp`. Results are
masked before they leave; handles the model sends back are turned into real values before the query runs.

```
Claude  <-- handles --  s1-privacy-gateway  <-- real data --  s1-secops-mcp (node or OrbStack)  <->  SentinelOne
        -- handles -->   rules + local model  -- real data -->
```

```
SentinelOne returns   ACME\j.hartley on FIN-LT-0042
Claude sees           [[DV:DOM:x6xwva]]\[[DV:ACC:ocfn2a]] on [[DV:HOST:lsai2a]]
Claude asks           src.process.user contains '[[DV:ACC:ocfn2a]]'
SentinelOne receives  src.process.user contains 'j.hartley'
```

It has no npm dependencies; the local model needs Python. It is built on [DataVault](https://github.com/vvorth/datavault-kit): same handle format,
same on-disk case, and adapted detection rules (MIT, Copyright (c) 2026 igrbtn).

## Quick start (macOS, Claude Code)

Run everything in your own terminal, from the root of this repository, not in a chat. You need Node 24 or later and Python 3.12 or later.

**1. Install the local model.** It downloads about 1.5 GB and uses 2.3 GB in `~/DataVault/tagger`. Versions and
checksums are pinned.

```bash
node mcp/s1-privacy-gateway/index.js setup
```

**2. Store the SentinelOne credentials.** In the console, go to **Settings > Users > Service Users > Create Service User**.
Give it the Viewer role, one account or site if possible, and a short expiry, and copy the API token. Then store the
token and your console URL in the keychain (press Enter to skip the optional values) and check the result:

```bash
node mcp/s1-secops-mcp/index.js setup
```
```bash
node mcp/s1-secops-mcp/index.js status
```

The server is read-only unless you change that. More: [credentials](../../plugins/s1-secops-skills/docs/credentials.md).

**3. Connect Claude Code.** If `claude mcp list` shows an `s1-secops-mcp` entry, remove it: it bypasses the gateway.

```bash
claude mcp add -s user sentinelone -- node "$PWD/mcp/s1-privacy-gateway/index.js" run -- node "$PWD/mcp/s1-secops-mcp/index.js"
```

**4. Make a folder for triage** and always work from it:

```bash
node mcp/s1-privacy-gateway/index.js triage ~/s1-triage
```

Its settings show you real names in Claude's answers, stop prompts that contain known names, and switch the shell off.
**Do not triage from this repository:** it holds scripts that read the token from the keychain and query the tenant
without masking, and Claude Code could run them.

**5. Turn on the log for the first days:** create `~/DataVault/siem-gateway.json` with

```json
{ "logSent": true }
```

**6. Check it.** Every line should be fine and the model should say `ok`:

```bash
node mcp/s1-privacy-gateway/index.js doctor
```

**7. Try it.** Open `~/s1-triage` in Claude Code (Code tab of the desktop app, or `claude` in a terminal), start a new
session and ask:

> Check the SentinelOne privacy gateway status.

> Using SentinelOne, list the 5 newest alerts from the last 3 weeks.

Then look at [what was sent](#checking-what-was-sent).

## Daily use

Ask in plain language, with a time range and a number:

> List the open high and critical alerts from the last 3 weeks and triage the most serious one.

> What else ran on that host in the hour before and after?

> Write this up as a report I can read with real names.

- **You see names, Claude sees handles.** Claude cannot tell you who a handle is, and may tell you that data is masked. That
  is correct.
- **Do not type real names.** A prompt with a known name is stopped, and you get the same prompt with handles to send. A
  name the gateway has never seen is not stopped.
- **If Claude asks for an account or site**, give the ID, not the name.
- **Reports** go to `~/DataVault/cases/siem/out/`; Claude only gets the path.
- **What you copy from the screen can contain real names.** Check before you paste it elsewhere.
- **Reconnect after changing `siem-gateway.json`:** start a new session, or use `/mcp` in a terminal.

| | Claude Code | Regular Claude Desktop chat |
|---|---|---|
| Results are masked | yes | yes |
| Real names on your screen | yes | no, use reports |
| Known names in prompts are stopped | yes | no |

## Troubleshooting

| What you see | What to do |
|---|---|
| Anything unclear | Run `doctor` first |
| Codes instead of names | Only Claude's written answers are filled in, not tool results or regular chats. Passwords and cards always stay codes. Otherwise check that `doctor` reports valid Claude Code settings and start a new session. To read a text now, copy it and run `pbpaste \| node mcp/s1-privacy-gateway/index.js reveal` |
| Rules or hooks do nothing | `~/.claude/settings.json` is not valid JSON, so all of it is ignored: remove `//` comments and any comma after a last item |
| `withheld by the privacy gateway` | The local model could not check that text. Run `doctor`; ask for fewer rows |
| Every prompt is stopped | An ordinary word is also a user name in your tenant, or the gateway's settings are broken (run `doctor`). Otherwise remove the `UserPromptSubmit` block from the settings |
| Claude asks for a scope | The token reaches several accounts: give an account or site ID |
| Harmless words shown to Claude as `UNK` | Add them to `allow` |
| The log looks empty | Every session has its own log: `log --list` |

## What is masked

| Layer | Finds |
|---|---|
| Field names | users, hosts, domains, people, sites and accounts in EDR, OCSF, management API and Windows fields, including columns a query renamed |
| Rules | passwords, keys and tokens on command lines, cards, IBANs, IDs, phones, emails, IPs, MACs, SIDs, home folders, internal host names; `-EncodedCommand` is decoded first |
| Passive discovery | anything seen in a typed field is masked everywhere else from then on, parts included: `dana.whitfield@corp.acme.com` also teaches `Whitfield` and `acme`. The gateway never sends queries of its own |
| Strict mode | in paths, file names and command lines, every word that is not known to be harmless becomes a reversible `UNK` handle |
| Local model | names, companies, logins, addresses and passwords in free text |

Kept readable: hashes, CVE, KB and ATT&CK numbers, well-known malware and tool names (`lib/evidence.txt`), process names, system paths, public domains and URLs, SID endings (`-500`), built-in accounts.

- The same value always gets the same handle, in every session.
- **Secrets and card numbers are one-way.** Only a keyed digest is stored, so they cannot be restored or searched for.
- **Threat-intel tools** (VirusTotal, Shodan) accept only public IP handles, so internal names never go there.
- `outputFile` is refused by default: it writes unmasked data where an agent might read it.
- If the local model is down or out of time, the free text it did not review is withheld, not sent.

## What it does not cover

- **What you type.** An MCP server never sees your prompt. In Claude Code, the
  `hook-prompt` hook ([below](#the-two-hooks)) stops prompts that contain known values.
  Claude Desktop has no such hook, so do not paste raw data there.
- **Other tools.** Only the server behind the gateway is masked. Remove a direct `s1-secops-mcp` entry, and keep the shell
  off where Claude works with the tenant (`triage` does).
- **Everything, always.** In paths and command lines, strict mode alone masked 545 of 575 planted names; the rest were
  ordinary words (Hall, Green, Wood) or two letters long. Names in prose, such as ticket notes, depend on the local
  model until they have been seen in a field (see [Local model](#local-model)).
- This is pseudonymisation. Under GDPR the masked data is still personal data while the store exists.

## Other clients

**Claude Desktop** (`~/Library/Application Support/Claude/claude_desktop_config.json`) and **LM Studio**
(`~/.lmstudio/mcp.json`) use the same entry. Give the full path of `node` if the app cannot find it:

```json
{
  "mcpServers": {
    "sentinelone": {
      "command": "node",
      "args": ["/ABS/mcp/s1-privacy-gateway/index.js", "run", "--",
               "node", "/ABS/mcp/s1-secops-mcp/index.js"]
    }
  }
}
```

With OrbStack or Docker, put the launcher after `--` instead: `"/ABS/mcp/docker/s1-secops-mcp-launch.sh"`.
Run the gateway itself on the Mac, not in a container: the sandbox around the local model is a macOS feature.

## The two hooks

`triage` writes them for one folder. To have them in every session, copy them and the two `Read` and `Edit` rules from
`~/s1-triage/.claude/settings.json` into `~/.claude/settings.json`, and add `"Bash(*DataVault*)"` to `deny`.

- `hook-display` changes only what is drawn: the transcript and the model keep the handles. Values that could turn into a
  link or markup stay handles.
- `hook-prompt` belongs with it, because someone who reads names will type names. If its own settings or store are broken it stops every
  prompt; if Node or this folder is gone, it cannot run and nothing is stopped.

## Reading reports

`pbpaste | node mcp/s1-privacy-gateway/index.js reveal` fills in the names of any text you copied. `mask` does the
opposite: it shows what Claude would see for a file you pipe in.

## Checking what was sent

With `"logSent": true`, every message to and from the client is also written, byte for byte, to
`~/DataVault/cases/siem/log/`, one file per session, readable only by you.

```bash
node mcp/s1-privacy-gateway/index.js log             # the last session that called a tool
node mcp/s1-privacy-gateway/index.js log --list      # all sessions
node mcp/s1-privacy-gateway/index.js log --check     # known values that were sent in clear, in all sessions
```

`--check` finds a name that went out before it was first seen in a field. It prints only handles, so its output is safe to
share; add `| node mcp/s1-privacy-gateway/index.js reveal` to see the values. It cannot find values the gateway never
recognised, names only the local model found, or secrets, which are not stored: for those, read the log.

The log holds in clear whatever was missed. Do not open it with Claude, and turn it off after testing. `purge --days N`
deletes logs that old, and also forgets names not seen since then.

## Settings

In `~/DataVault/siem-gateway.json`. None are required: names are learned as results pass through. Your own names cover the
time before that: `{ "internalDomains": ["acme.com"], "alwaysMask": [{ "type": "ORG", "value": "Acme" }] }`.

| Key | Default | |
|---|---|---|
| `internalDomains`, `alwaysMask`, `allow` | `[]` | your names; `allow` lists exact values never masked |
| `fields` | `{}` | type for a custom field: `{"unmapped.badge": "ID"}`; also `SAFE`, `TEXT` |
| `strict` | `true` | `false` turns strict mode off. Words masked for no reason go in `allow` |
| `publicIps` | `mask` | `keep` shows public addresses |
| `allowOutputFiles` | `false` | |
| `logSent` | `false` | see above |
| `externalTools`, `staticTools` | see `lib/config.js` | |
| `llm.mode` | `required` | `best_effort` sends unreviewed text after the rules, `off` uses rules only |
| `llm.engine` | `gliner` | `openai` uses a chat model on a local server instead |
| `llm.threshold` | `0.3` | lower finds more and masks more by mistake |
| `llm.idleMs` | `600000` | unload the model after this long without work |
| `llm.model`, `llm.baseUrl` | `google/gemma-3-4b`, LM Studio | for `openai`: any loopback OpenAI-compatible server |
| `llm.deadlineMs`, `llm.maxChars` | `45000`, `100000` | per result; reviewed text is remembered, so a repeated call continues |

The store (`~/DataVault/cases/siem/vault.sqlite`, mode 0600) maps handles to real values: treat it like the logs
themselves and keep FileVault on. `purge --days 30` forgets values not seen for 30 days.

## Local model

The default is [GLiNER2-PII](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi) (0.3B, Apache-2.0). It
labels words in the text and writes none of its own. It is started on first use (about 6 s), stops after ten idle
minutes, and peaked at 2.9 GB of memory. It talks over a pipe, gets no credentials, and on macOS a sandbox blocks its
network access and file writes.

Whole gateway on 140 short lines written for this test, in ten languages: 80 of 81 planted values masked. Of the clean
lines, 1 of 66 was touched, after the word lists were extended with threat names those lines had shown to be missing.
Before that, 10 of 15 lines with less common malware or product names were touched. Such names are masked reversibly;
add the ones you need to `allow`. 1,000 rows with 1,000 different notes took 24 s, 300 took 10 s.

To use a chat model in LM Studio instead, download `google/gemma-3-4b`, start the server and set
`"llm": { "engine": "openai" }`. It found 32 of 41 values where GLiNER2-PII found 40. If the server requires a token:

```bash
security add-generic-password -s s1-privacy-gateway -a lmstudio -w
```

## Word list

`lib/vocab.txt` holds the harmless words, generated by `scripts/build-vocab.mjs` from this repository's public content
plus `scripts/vocab-extra.txt`. On macOS the system dictionary is used as well.
On 14 fresh command lines, 11 of 115 words were masked needlessly, mostly rare tool names, which have since been added. A process
name that is in the same result stays readable.

## Tests

```bash
npm --prefix mcp/s1-privacy-gateway test
```
