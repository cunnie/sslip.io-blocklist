# Takedown notice processor (Google Apps Script)

`takedown.js` runs in Google Apps Script with access to the abuse mailbox. It
finds unread takedown notices from PhishLabs, Netcraft, Doppel, ZeroFox, Hispasec, ChainPatrol and the Dutch NCSC,
pulls out the offending IP addresses and target brand, and sends a `repository_dispatch`
event to GitHub Actions [takedown workflow](../../.github/workflows/README.md) then
adds the IP address to `blocklist.txt`.

## How it works

1. Searches Gmail once per source in `CONFIG.SOURCES`, up to 50 threads each.
   Notices arrive through the `abuse@nono.io` Google Group. Each query matches the group (`list:abuse.nono.io`), and
   the script keeps only threads whose original sender (`X-Original-Sender`) matches the source's `sender` pattern:
   - **PhishLabs:** `soc@phishlabs.com`. Sends the latest
     message's subject and body to Gemini to extract `ip` and `target`.
   - **Netcraft:** any `@netcraft.com` address, with an `xarf.json` attachment. Parses the
     attached `xarf.json`: `ip` is `Report.SourceIp`, and `target` is
     `OnBehalfOf.ComplainantOrg` + " " + `OnBehalfOf.ComplainantOrgDomain`
     (for example `Apple Support Scams www.apple.com`).
   - **NCSC:** `reports@ncsc.nl`. Reads the CSV between the
     `#####################################` lines and takes every IP address
     in the `source.ip` column (normally the 2nd), changing underscores to dots
     (`201_34_147_209` → `201.34.147.209`) and dropping duplicates. `target` is
     always `Dutch HTTP vulnerability`. IPv4 only.
   - **Doppel:** `takedowns@doppel.com`. Handles both kinds of
     Doppel notice:
     - Trademark: the site is on an `Infringing Site:` line, and `target` is
       the rights holder + " " + `Official Site:` (for example
       `Amazon.com, Inc amazon.co`).
     - Phishing: the sites are on a `Phishing Site(s):` line, and `target` is
       `Impersonated Organization:` + " " + `Legitimate Site:` (for example
       `Coinbase Inc. deribit.com`).

     Each site is refanged (`deribit[.]65[.]109[.]236[.]128[.]nip[.]io/login`
     → `deribit.65.109.236.128.nip.io`), and the IP address embedded in the
     sslip.io/nip.io hostname is used.
   - **ZeroFox:** any `@zerofoxtakedowns.com` address (they send from
     tagged addresses such as `disruption+WHOOP-T7974648@zerofoxtakedowns.com`).
     Takes every URL after `Offending URL(s):` (refanged if needed) and uses
     the IP address embedded in each sslip.io/nip.io hostname, ignoring the
     `Resolved IP address:` line. `target` is the brand from "is authorized by
     WHOOP to pursue…" (for example `WHOOP`), or failing that the tag in the
     `Reply-To:` address.
   - **Hispasec:** `abuse-team@hispasec.com`. Takes every `* ` bullet after
     `URLs:` (refanged, e.g. `hxxps://lp4-153-79-250-183[.]sslip[.]io/`) and
     uses the IP address embedded in each sslip.io/nip.io hostname, ignoring
     the `IP address:` line. The notice names no brand, so `target` is the
     bulleted site(s) after `The official site(s) is(are):` (for example
     `www.bancodevenezuela.com`).
   - **ChainPatrol:** any `@chainpatrol.io` address (they send from
     `takedowns@chainpatrol.email.chainpatrol.io`). Takes the `Domain:` and
     `Phishing URL:` lines (refanged, e.g.
     `hxxps[://]trustwallet[.]security[.]31[.]70[.]151[.]166[.]nip[.]io`) and
     uses the IP address embedded in each sslip.io/nip.io hostname, ignoring
     the `Hosting / IP:` line. `target` is `Target brand:` + " " +
     `Legitimate URL:` (for example `Trust Wallet trustwallet.com`).

2. Uses the latest matching message's subject and original sender as
   `subject` and `from`.
3. POSTs to `https://api.github.com/repos/nip-io/blocklist/dispatches`
   with `event_type: takedown` and a `client_payload` of `ip`, `target`,
   `subject` and `from`. An email with several IP addresses (NCSC) sends one
   dispatch with them space-separated in `ip`, so none are lost to the
   workflow's concurrency limit.
4. When GitHub returns 204, marks the thread read. Threads that fail extraction
   or dispatch stay unread and are retried on the next run.

Because "unread" means "not yet processed", **don't open these notices in Gmail
before the script has run**, or mark them unread again if you do.

## Setup

1. Create an Apps Script project at <https://script.google.com> while signed in
   as the account that receives the notices.
2. Paste `takedown.js` into the project (for example as `Code.gs`),
3. Add a trigger: **Triggers** (clock icon) → **Add Trigger** → function
   `processTakedownNotices`, event source **Time-driven**, for example every
   15 minutes.
4. Run `processTakedownNotices` once by hand to approve the Gmail and external
   request permissions.

**Don't deploy it.** **Deploy** is only for scripts called from outside. Instead, **Run** it.

## Secrets

Add these under **Project Settings** (gear icon) → **Script Properties**. Never
put them in the source code.

| Property         | What it is                                                                                                                                                     |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GITHUB_TOKEN`   | A GitHub fine-grained personal access token limited to `nip-io/blocklist`, with **Contents: Read and write**. A classic token needs the `repo` scope.          |
| `GEMINI_API_KEY` | A Gemini API key from <https://aistudio.google.com/apikey>. Use whatever property name your `extractDetailsWithGemini` reads.                                  |

Create the GitHub token at
<https://github.com/settings/personal-access-tokens>. Set its **Resource
owner** to `nip-io`, not your personal account: a token owned by a personal
account gets a 403 ("Resource not accessible by personal access token"), and
the owner can't be changed after the token is created.
