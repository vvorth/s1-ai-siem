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

- **What you type.** An MCP server never sees your prompt. In Claude Code, install the
  `hook-prompt` hook ([below](#real-names-on-your-screen-claude-code)), which blocks prompts that contain known values.
  Claude Desktop has no such hook, so do not paste raw data there.
- **Other tools.** Only the server behind the gateway is masked. Remove the direct `s1-secops-mcp` entry.
- **Everything, always.** In paths and command lines, strict mode alone masked 545 of 575 planted names; the rest were
  ordinary words (Hall, Green, Wood) or two letters long. Names in prose, such as ticket notes, depend on the local
  model until they have been seen in a field (see [Local model](#local-model)).
- This is pseudonymisation. Under GDPR the masked data is still personal data while the store exists.

## Setup

Needs Node 24 or later and a configured `s1-secops-mcp`.

1. Install the local model. It needs Python 3.12 or later, downloads about 1.5 GB and uses 2.3 GB in
   `~/DataVault/tagger`. Versions and model checksums are pinned:
   ```bash
   node mcp/s1-privacy-gateway/index.js setup
   ```
2. Optional: create `~/DataVault/siem-gateway.json`. Names are learned as results pass through, so this only covers the
   time before a name is first seen in a field:
   ```json
   {
     "internalDomains": ["acme.com", "acme.local"],
     "alwaysMask": [{ "type": "DOM", "value": "ACME" }, { "type": "ORG", "value": "Acme Corporation" }]
   }
   ```
3. Check it:
   ```bash
   node mcp/s1-privacy-gateway/index.js doctor
   ```
4. Point the MCP client at the gateway. Use the same entry in Claude Desktop (`claude_desktop_config.json`) and
   LM Studio (`~/.lmstudio/mcp.json`):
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
5. In Claude Code, also deny access to `~/DataVault` (see DataVault's `examples/claude-settings.json`).

## Real names on your screen (Claude Code)

Two hooks for `~/.claude/settings.json` let you read names while the model still gets handles. Merge them into an existing
`hooks` block and start a new session:

```json
{
  "hooks": {
    "MessageDisplay": [{ "hooks": [{ "type": "command", "command": "node '/ABS/mcp/s1-privacy-gateway/index.js' hook-display" }] }],
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "node '/ABS/mcp/s1-privacy-gateway/index.js' hook-prompt" }] }]
  }
}
```

- `hook-display` changes only what is drawn: the transcript and the model keep the handles. It covers Claude's messages, not
  tool results. Passwords and cards stay handles, and so do values that could turn into a link or markup.
- `hook-prompt` belongs with it, because someone who reads names will type names. It stops a prompt that contains a known
  value and offers the same prompt with handles. It runs in every session and only knows values the gateway has seen.

Regular Claude Desktop chats have no such hooks; use the ways below.

## Reading reports

Ask Claude for a readable copy: `privacy_reveal` writes it to `~/DataVault/cases/siem/out/` and returns only the path. Or:

```bash
pbpaste | node mcp/s1-privacy-gateway/index.js reveal
```

`mask` does the opposite: it shows what Claude would see for a file you pipe in.

## Checking what was sent

For a test, set `"logSent": true` in `siem-gateway.json` and restart the MCP client. Every message to and from the client
is then also written, byte for byte, to `~/DataVault/cases/siem/log/` (one file per run, mode 0600).

```bash
node mcp/s1-privacy-gateway/index.js log             # the newest log, readable
node mcp/s1-privacy-gateway/index.js log --check     # values the gateway knows now that were sent in clear
```

`--check` finds a name that went out before it was first seen in a field, and prints its handle; add `| node
mcp/s1-privacy-gateway/index.js reveal` to see the value. It cannot find values the gateway never recognised, names only
the local model found, or secrets, which are not stored. For those, read the log.

The log holds whatever was missed in clear, so turn it off after testing. `purge --days N` also deletes logs that old.

## Settings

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
