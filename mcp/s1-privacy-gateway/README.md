# s1-privacy-gateway

An MCP relay that runs on your machine, between a cloud model (Claude) and `s1-secops-mcp`. Results are
masked before they leave; handles the model sends back are turned into real values before the query runs.

```
Claude  <-- handles --  s1-privacy-gateway  <-- real data --  s1-secops-mcp (node or OrbStack)  <->  SentinelOne
        -- handles -->   rules + LM Studio    -- real data -->
```

```
SentinelOne returns   ACME\j.hartley on FIN-LT-0042
Claude sees           [[DV:DOM:x6xwva]]\[[DV:ACC:ocfn2a]] on [[DV:HOST:lsai2a]]
Claude asks           src.process.user contains '[[DV:ACC:ocfn2a]]'
SentinelOne receives  src.process.user contains 'j.hartley'
```

It has no npm dependencies. It is built on [DataVault](https://github.com/vvorth/datavault-kit): same handle format,
same on-disk case, and adapted detection rules (MIT, Copyright (c) 2026 igrbtn).

## What is masked

| Layer | Finds |
|---|---|
| Field names | users, hosts, domains, people, sites and accounts in EDR, OCSF, management API and Windows fields, including columns a query renamed |
| Rules | passwords, keys and tokens on command lines, cards, IBANs, IDs, phones, emails, IPs, MACs, SIDs, home folders, internal host names; `-EncodedCommand` is decoded first |
| Passive discovery | anything seen in a typed field is masked everywhere else from then on, parts included: `dana.whitfield@corp.acme.com` also teaches `Whitfield` and `acme`. The gateway never sends queries of its own |
| Strict mode | in paths, file names and command lines, every word that is not known to be harmless becomes a reversible `UNK` handle |
| Local model | names, companies and addresses in free text |

Kept readable: hashes, process names, system paths, public domains and URLs, SID endings (`-500`), built-in accounts.

- The same value always gets the same handle, in every session.
- **Secrets and card numbers are one-way.** Only a keyed digest is stored, so they cannot be restored or searched for.
- **Threat-intel tools** (VirusTotal, Shodan) accept only public IP handles, so internal names never go there.
- `outputFile` is refused by default: it writes unmasked data where an agent might read it.
- If the local model is down or out of time, the free text it did not review is withheld, not sent.

## What it does not cover

- **What you type.** An MCP server never sees your prompt. In Claude Code, install DataVault's `hook-prompt` hook: it
  reads this gateway's store and blocks prompts that contain known values, offering the same text with handles.
  Claude Desktop has no such hook, so do not paste raw data there.
- **Other tools.** Only the server behind the gateway is masked. Remove the direct `s1-secops-mcp` entry.
- **Everything, always.** In paths and command lines, strict mode alone masked 545 of 575 planted names; the rest were
  ordinary words (Hall, Green, Wood) or two letters long. Names in prose, such as ticket notes, depend on a small model
  until they have been seen in a field: on 14 new lines Gemma 3 4B found 10 of 12 values.
- This is pseudonymisation. Under GDPR the masked data is still personal data while the store exists.

## Setup

Needs Node 24 or later and a configured `s1-secops-mcp`.

1. In LM Studio, download `google/gemma-3-4b` (3 GB) and start the server.
2. If its server requires an API token, create one and store it in the keychain (you are asked for the value):
   ```bash
   security add-generic-password -s s1-privacy-gateway -a lmstudio -w
   ```
3. Optional: create `~/DataVault/siem-gateway.json`. Names are learned as results pass through, so this only covers the
   time before a name is first seen in a field:
   ```json
   {
     "internalDomains": ["acme.com", "acme.local"],
     "alwaysMask": [{ "type": "DOM", "value": "ACME" }, { "type": "ORG", "value": "Acme Corporation" }]
   }
   ```
4. Check it:
   ```bash
   node mcp/s1-privacy-gateway/index.js doctor
   ```
5. Point the MCP client at the gateway. Use the same entry in Claude Desktop (`claude_desktop_config.json`) and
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
   Run the gateway itself on the Mac, not in a container: containers have no GPU, and only a loopback model is accepted.
6. In Claude Code, also deny access to `~/DataVault` (see DataVault's `examples/claude-settings.json`).

## Reading reports

Ask Claude for a readable copy: `privacy_reveal` writes it to `~/DataVault/cases/siem/out/` and returns only the path. Or:

```bash
pbpaste | node mcp/s1-privacy-gateway/index.js reveal
```

`mask` does the opposite: it shows what Claude would see for a file you pipe in.

## Settings

| Key | Default | |
|---|---|---|
| `internalDomains`, `alwaysMask`, `allow` | `[]` | your names; `allow` lists exact values never masked |
| `fields` | `{}` | type for a custom field: `{"unmapped.badge": "ID"}`; also `SAFE`, `TEXT` |
| `strict` | `true` | `false` turns strict mode off. Words masked for no reason go in `allow` |
| `publicIps` | `mask` | `keep` shows public addresses |
| `allowOutputFiles` | `false` | |
| `externalTools`, `staticTools` | see `lib/config.js` | |
| `llm.mode` | `required` | `best_effort` sends unreviewed text after the rules, `off` uses rules only |
| `llm.model`, `llm.baseUrl` | `google/gemma-3-4b`, LM Studio | any loopback OpenAI-compatible server |
| `llm.deadlineMs`, `llm.maxChars` | `45000`, `40000` | per result; reviewed text is remembered, so a repeated call continues |

The store (`~/DataVault/cases/siem/vault.sqlite`, mode 0600) maps handles to real values: treat it like the logs
themselves and keep FileVault on. `purge --days 30` forgets values not seen for 30 days.

## Word list

`lib/vocab.txt` holds the harmless words, generated by `scripts/build-vocab.mjs` from this repository's public content
plus `scripts/vocab-extra.txt`. On macOS the system dictionary is used as well.
On 14 fresh command lines, 11 of 115 words were masked needlessly, mostly rare tool names (`esentutl`, `choco`). A process
name that is in the same result stays readable.

## Tests

```bash
npm --prefix mcp/s1-privacy-gateway test
```
