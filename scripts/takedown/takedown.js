const CONFIG = {
  // Notices reach Gmail through the abuse@nono.io Google Group, which rewrites
  // From: to "soc via abuse <abuse@nono.io>". The real sender survives
  // in X-Original-Sender and Reply-To. So each source searches the group's
  // unread mail (or mail sent to us directly) and keeps only the threads
  // whose original sender matches `sender`, then extracts { ips: [...], target }.
  SOURCES: [
    {
      name: 'PhishLabs',
      sender: /^soc@phishlabs\.com$/i,
      query: '{from:soc@phishlabs.com list:abuse.nono.io} is:unread',
      extract: (msg) => {
        const result = extractDetailsWithGemini(msg.getSubject(), msg.getPlainBody());
        return result && { ips: [result.ip], target: result.target };
      },
    },
    {
      name: 'Netcraft',
      sender: /@(?:[\w-]+\.)*netcraft\.com$/i,
      query: '{from:netcraft.com list:abuse.nono.io} filename:xarf.json is:unread',
      extract: (msg, messages) => {
        const result = extractDetailsFromXarf(messages);
        // The body lists each site with its IP in brackets: use those if the
        // xarf.json yielded none.
        if (result && result.ips.filter(Boolean).length === 0) {
          result.ips = extractBracketedIps(msg.getPlainBody());
        }
        return result;
      },
    },
    {
      name: 'NCSC',
      sender: /^reports@ncsc\.nl$/i,
      query: '{from:reports@ncsc.nl list:abuse.nono.io} is:unread',
      extract: (msg) => extractDetailsFromNcsc(msg.getPlainBody()),
    },
    {
      name: 'Doppel',
      sender: /^takedowns@doppel\.com$/i,
      query: '{from:takedowns@doppel.com list:abuse.nono.io} is:unread',
      extract: (msg) => extractDetailsFromDoppel(msg.getPlainBody()),
    },
    {
      name: 'ZeroFox',
      sender: /@zerofoxtakedowns\.com$/i,
      query: '{from:zerofoxtakedowns.com list:abuse.nono.io} is:unread',
      extract: (msg) => extractDetailsFromZeroFox(msg.getPlainBody(), msg.getReplyTo()),
    },
    {
      name: 'Hispasec',
      sender: /^abuse-team@hispasec\.com$/i,
      query: '{from:abuse-team@hispasec.com list:abuse.nono.io} is:unread',
      extract: (msg) => extractDetailsFromHispasec(msg.getPlainBody()),
    },
    {
      name: 'ChainPatrol',
      // They send from takedowns@chainpatrol.email.chainpatrol.io.
      sender: /@(?:[\w-]+\.)*chainpatrol\.io$/i,
      query: '{from:chainpatrol.io list:abuse.nono.io} is:unread',
      extract: (msg) => extractDetailsFromChainPatrol(msg.getPlainBody()),
    },
  ],
  // The group's other unread mail also matches each query, so look at more
  // threads than we expect notices. Gmail returns newest first.
  SEARCH_LIMIT: 50,
  GITHUB_OWNER: 'cunnie',
  GITHUB_REPO: 'sslip.io-blocklist',
};

function processTakedownNotices() {
  for (const source of CONFIG.SOURCES) {
    const threads = GmailApp.search(source.query, 0, CONFIG.SEARCH_LIMIT);

    for (const thread of threads) {
      const messages = thread.getMessages();
      const fromSender = messages.filter((m) => source.sender.test(originalSender(m)));
      if (fromSender.length === 0) continue; // someone else's mail to the group

      const latestMsg = fromSender[fromSender.length - 1];
      const subject = latestMsg.getSubject();
      const from = originalSender(latestMsg);

      try {
        const extracted = source.extract(latestMsg, fromSender);
        const ips = (extracted?.ips || []).filter(Boolean).map((ip) => ip.trim());
        const validIps = ips.filter(isValidIp);

        if (validIps.length < ips.length) {
          const invalid = ips.filter((ip) => !isValidIp(ip));
          console.warn(`${source.name}: ignoring invalid IP(s) ${invalid.join(', ')} in thread: ${subject}`);
        }
        if (validIps.length === 0 || !extracted.target) {
          console.warn(`${source.name}: could not confidently extract data for thread: ${subject}`);
          continue;
        }

        // One dispatch per email, with the IPs space-separated, so a burst of
        // IPs can't be lost to the workflow's one-pending-run concurrency limit.
        triggerGitHubTakedown(validIps.join(' '), extracted.target, subject, from);

        thread.markRead();
      } catch (err) {
        console.error(`${source.name}: failed processing "${subject}": ${err.message}`);
      }
    }
  }
}

// The address that actually sent a message, e.g. soc@phishlabs.com, even when
// a Google Group has rewritten From: to "soc via abuse <abuse@nono.io>".
function originalSender(msg) {
  const raw = msg.getHeader('X-Original-Sender') || msg.getHeader('X-Original-From') || msg.getFrom();
  const addr = raw.match(/<([^>]+)>/)?.[1] || raw;
  return addr.trim().toLowerCase();
}

// Netcraft attaches an X-ARF report (xarf.json) to each takedown notice.
// Use the newest message in the thread that has one, in case a later reply
// in the same thread has no attachment.
function extractDetailsFromXarf(messages) {
  const attachment = messages
    .slice()
    .reverse()
    .flatMap((m) => m.getAttachments())
    .find((a) => /xarf\.json$/i.test(a.getName()));
  if (!attachment) {
    return null;
  }

  const xarf = JSON.parse(attachment.getDataAsString());

  // X-ARF v4 (flat), e.g. {"xarf_version":"4.2.0",
  // "source_identifier":"64.227.101.113.nip.io",
  // "reporter":{"org":"Microsoft (Support Scams)","domain":"www.microsoft.com"}}.
  // source_identifier may be an IP or an sslip.io/nip.io hostname.
  if (xarf.xarf_version || xarf.source_identifier) {
    const ips = new Set();
    const candidates = [xarf.source_identifier, xarf.domain, xarf.url].filter(Boolean);
    for (const c of candidates) {
      const s = String(c).trim();
      if (isValidIp(s)) {
        ips.add(s);
      } else {
        const ip = ipFromSslipHostname(hostnameFromDefangedUrl(s));
        if (ip) ips.add(ip);
      }
    }
    const org = xarf.reporter?.org || xarf.claimed_entity;
    const domain = xarf.reporter?.domain;
    const target = [org, domain].filter(Boolean).join(' ');
    return { ips: [...ips], target };
  }

  // X-ARF v3: {"Report":{"SourceIp":...},"OnBehalfOf":{"ComplainantOrg":...}}
  const ip = xarf.Report?.SourceIp;
  const org = xarf.OnBehalfOf?.ComplainantOrg;
  const domain = xarf.OnBehalfOf?.ComplainantOrgDomain;
  const target = [org, domain].filter(Boolean).join(' ');

  return { ips: [ip], target };
}

// Netcraft's body lists each site as "hxxps://host/path [23.26.237.223]".
function extractBracketedIps(body) {
  const ips = new Set();
  for (const m of body.matchAll(/^\s*hxxps?\S*\s+\[([0-9a-fA-F:.]+)\]\s*$/gm)) {
    if (isValidIp(m[1])) ips.add(m[1]);
  }
  return [...ips];
}

// NCSC reports list affected hosts in a CSV between two lines of #####...
// The source.ip column (normally the 2nd) holds IPv4 addresses with
// underscores instead of dots, e.g. 201_34_147_209.
function extractDetailsFromNcsc(body) {
  const blocks = body.split(/^\s*#{10,}\s*$/m);
  const ips = new Set();

  // Text between demarcation lines sits at the odd indexes.
  for (let i = 1; i < blocks.length; i += 2) {
    const rows = parseCsv(blocks[i]);
    if (rows.length === 0) continue;

    let ipColumn = rows[0].indexOf('source.ip');
    if (ipColumn === -1) ipColumn = 1;

    for (const row of rows.slice(1)) {
      const field = row[ipColumn];
      if (field) ips.add(field.trim().replace(/_/g, '.'));
    }
  }

  return { ips: [...ips], target: 'Dutch HTTP vulnerability' };
}

// Doppel sends two kinds of notice:
// - Trademark: the site is on an "Infringing Site:" line, the brand is in
//   "on behalf of X, the trademark..." and its site is "Official Site:".
// - Phishing: the site(s) are on a "Phishing Site(s):" line, the brand is
//   "Impersonated Organization:" and its site is "Legitimate Site:".
// Sites are defanged, with or without a scheme, e.g.
// hxxp[://]72[.]60[.]112[.]232[.]sslip[.]io or deribit[.]65[.]109[.]236[.]128[.]nip[.]io/login.
// The IP to block is the one embedded in the hostname. Ignore the
// "Domain IP Address:" line: that's the address of our own nameserver/web
// server. target is the brand plus its site, e.g. "Amazon.com, Inc amazon.co"
// or "Coinbase Inc. deribit.com".
function extractDetailsFromDoppel(body) {
  const ips = new Set();
  for (const m of body.matchAll(/^[ \t]*(?:Infringing|Phishing) Site(?:\(s\))?:[ \t]*(.+)$/gim)) {
    for (const site of m[1].split(/[\s,]+/).filter(Boolean)) {
      const ip = ipFromSslipHostname(hostnameFromDefangedUrl(site));
      if (ip) ips.add(ip);
    }
  }

  const official = body.match(/^\s*(?:Official|Legitimate) Site:\s*(\S+)/im)?.[1];
  const owner = (
    body.match(/^[ \t]*Impersonated Organization:[ \t]*(.+?)[ \t]*$/im) ||
    body.match(/on behalf of\s+(.+?)\s*,\s*the trademark/i) ||
    body.match(/is using\s+(.+?)\s+trademark/i)
  )?.[1].replace(/\s+/g, ' ');
  const target = [owner, official].filter(Boolean).join(' ');

  return { ips: [...ips], target };
}

// ZeroFox notices list the site(s) after "Offending URL(s):", e.g.
// http://whoop-private.137.74.40.27.sslip.io, possibly defanged, several
// per line or one per line until a blank line. The IP to block is the one
// embedded in the hostname; the "Resolved IP address:" line isn't used,
// for the same reason as Doppel's "Domain IP Address:". target is the brand
// in "is authorized by WHOOP to pursue...", falling back to the tag in the
// Reply-To address, e.g. disruption+WHOOP-T7974648@zerofoxtakedowns.com.
function extractDetailsFromZeroFox(body, replyTo) {
  const ips = new Set();
  const list = body.match(/^[ \t]*Offending URLs?(?:\(s\))?:[ \t]*([\s\S]*?)(?:\r?\n[ \t]*\r?\n|(?![\s\S]))/im)?.[1] || '';
  for (const site of list.split(/[\s,]+/).filter(Boolean)) {
    const ip = ipFromSslipHostname(hostnameFromDefangedUrl(site));
    if (ip) ips.add(ip);
  }

  const target =
    body.match(/is authorized by\s+(.+?)\s+to pursue/i)?.[1].replace(/\s+/g, ' ') ||
    (replyTo || '').match(/\+([^@>]+?)(?:-T\d+)?@zerofoxtakedowns\.com/i)?.[1] ||
    '';

  return { ips: [...ips], target };
}

// Hispasec notices list the site(s) as "* " bullets after "URLs:", e.g.
// "* hxxps://lp4-153-79-250-183[.]sslip[.]io/", and the impersonated site(s)
// as bullets after "The official site(s) is(are):", e.g.
// "* www.bancodevenezuela.com". The IP to block is the one embedded in each
// hostname; the "IP address:" line isn't used, for the same reason as
// Doppel's "Domain IP Address:". The notice names no brand, so target is the
// official site(s), space-separated.
function extractDetailsFromHispasec(body) {
  const ips = new Set();
  for (const site of bulletsAfter(body, /^[ \t]*URLs:[ \t]*$/im)) {
    const ip = ipFromSslipHostname(hostnameFromDefangedUrl(site));
    if (ip) ips.add(ip);
  }

  const official = bulletsAfter(body, /^[ \t]*The official site\(s\) is\(are\):[ \t]*$/im)
    .map((site) => hostnameFromDefangedUrl(site));
  return { ips: [...ips], target: [...new Set(official)].join(' ') };
}

// The "* item" lines that follow the line matching `heading`, skipping blank
// lines before the first item and stopping at the first other line.
function bulletsAfter(body, heading) {
  const m = heading.exec(body);
  if (!m) return [];
  const items = [];
  for (const line of body.slice(m.index + m[0].length).split(/\r?\n/)) {
    const item = line.match(/^[ \t]*[*\-•][ \t]+(\S+)/);
    if (item) items.push(item[1]);
    else if (line.trim() !== '' || items.length > 0) break;
  }
  return items;
}

// ChainPatrol notices are a table of "Label: value" lines, e.g.
// "Domain: trustwallet[.]security[.]31[.]70[.]151[.]166[.]nip[.]io",
// "Phishing URL: hxxps[://]trustwallet[.]security[.]31[.]70[.]151[.]166[.]nip[.]io",
// "Target brand: Trust Wallet" and "Legitimate URL: trustwallet.com".
// The IP to block is the one embedded in each Domain / Phishing URL
// hostname; the "Hosting / IP:" line isn't used, for the same reason as
// Doppel's "Domain IP Address:". target is the brand plus its legitimate
// site, e.g. "Trust Wallet trustwallet.com".
function extractDetailsFromChainPatrol(body) {
  const ips = new Set();
  for (const m of body.matchAll(/^[ \t]*(?:Domain|Phishing URL)s?:[ \t]*(.+)$/gim)) {
    for (const site of m[1].split(/[\s,]+/).filter(Boolean)) {
      const ip = ipFromSslipHostname(hostnameFromDefangedUrl(site));
      if (ip) ips.add(ip);
    }
  }

  const brand = body.match(/^[ \t]*Target brand:[ \t]*(.+?)[ \t]*$/im)?.[1];
  const legit = body.match(/^[ \t]*Legitimate URL:[ \t]*(\S+)/im)?.[1];
  const target = [brand, legit && hostnameFromDefangedUrl(legit)].filter(Boolean).join(' ');

  return { ips: [...ips], target };
}

// hxxp[://]72[.]60[.]112[.]232[.]sslip[.]io/path → 72.60.112.232.sslip.io
function hostnameFromDefangedUrl(url) {
  const refanged = url
    .replace(/\[(\.|:\/\/|:)\]/g, '$1')
    .replace(/\(\.\)/g, '.')
    .replace(/^hxxp/i, 'http');
  return refanged
    .replace(/^[a-z]+:\/\//i, '')
    .split(/[\/?#:]/)[0]
    .toLowerCase()
    .replace(/\.$/, '');
}

// Pulls the embedded IP from an sslip.io/nip.io hostname, e.g.
// 1.2.3.4.sslip.io, www.1-2-3-4.sslip.io, foo-1.2.3.4.nip.io,
// g.642b336ba50306edfe.171aeddf.nip.io (hex: 0x17.0x1a.0xed.0xdf =
// 23.26.237.223), 2001-db8--1.sslip.io. Returns null if there isn't one.
function ipFromSslipHostname(hostname) {
  const ipv4 = hostname.match(/(?:^|[.-])(\d{1,3}(?:[.-]\d{1,3}){3})\.(?:sslip|nip)\.io$/);
  if (ipv4) {
    return ipv4[1].replace(/-/g, '.');
  }
  const hex = hostname.match(/(?:^|[.-])([0-9a-f]{8})\.(?:sslip|nip)\.io$/);
  if (hex) {
    return hex[1].match(/../g).map((b) => parseInt(b, 16)).join('.');
  }
  const ipv6 = hostname.match(/(?:^|\.)([0-9a-f]*-[0-9a-f-]*)\.sslip\.io$/);
  if (ipv6) {
    const ip = ipv6[1].replace(/-/g, ':');
    if (isValidIp(ip)) return ip;
  }
  return null;
}

// Parses CSV text into rows of fields. Quoted fields may contain commas, ""
// and line breaks: NCSC's plain-text emails are wrapped at about 76
// characters, which can put a line break inside a quoted field, e.g.
// "2026-11-15<newline>20:54:34.161000". Blank lines are skipped.
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  const endRow = () => {
    row.push(field.trim());
    if (row.length > 1 || row[0] !== '') rows.push(row);
    row = [];
    field = '';
  };

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (c === '"') {
        inQuotes = false;
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n') {
      endRow();
    } else if (c !== '\r') {
      field += c;
    }
  }
  endRow();
  return rows;
}

function isValidIp(ip) {
  const ipv4 = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
  const ipv6 = /^[0-9a-fA-F:]+$/;
  return ipv4.test(ip) || (ip.includes(':') && ipv6.test(ip));
}

function extractDetailsWithGemini(subject, emailBody) {
  const apiKey = PropertiesService.getScriptProperties().getProperty('GEMINI_API_KEY');
  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent`;

  const prompt = `Extract the offending IP address and the exact "Client/Brand Targeted" value from this PhishLabs takedown notice.

Rules:
1. "target": Extract the exact string from "Client/Brand Targeted:" (e.g., "JPMorgan Chase / Chase.com"). Do not shorten or alter it unless that line is missing.
2. "ip": Extract the IP address from "Associated IP Addresses:" (or embedded in the nip.io/sslip.io URL if missing). Normalize to standard IPv4 or IPv6 format.

Subject: ${subject}

Body:
${emailBody}`;

  const payload = {
    contents: [{ parts: [{ text: prompt }] }],
    generationConfig: {
      responseMimeType: 'application/json',
      responseSchema: {
        type: 'OBJECT',
        properties: {
          ip: {
            type: 'STRING',
            description: 'The offending IPv4 or IPv6 address (e.g., 143.246.222.130).',
          },
          target: {
            type: 'STRING',
            description: 'Exact Client/Brand Targeted string (e.g., JPMorgan Chase / Chase.com).',
          },
        },
        required: ['ip', 'target'],
      },
    },
  };

  const response = UrlFetchApp.fetch(url, {
    method: 'post',
    headers: { 'x-goog-api-key': apiKey },
    contentType: 'application/json',
    payload: JSON.stringify(payload),
  });

  const result = JSON.parse(response.getContentText());
  const jsonText = result.candidates?.[0]?.content?.parts?.[0]?.text;
  return jsonText ? JSON.parse(jsonText) : null;
}

function triggerGitHubTakedown(ip, target, subject, from) {
  const token = PropertiesService.getScriptProperties().getProperty('GITHUB_TOKEN');
  const url = `https://api.github.com/repos/${CONFIG.GITHUB_OWNER}/${CONFIG.GITHUB_REPO}/dispatches`;

  const payload = {
    event_type: 'takedown',
    client_payload: {
      ip: ip.trim(),
      target: target.trim(),
      subject: subject.trim(),
      from: from.trim(),
    },
  };

  const response = UrlFetchApp.fetch(url, {
    method: 'post',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
    contentType: 'application/json',
    payload: JSON.stringify(payload),
  });

  if (response.getResponseCode() !== 204) {
    throw new Error(`GitHub dispatch failed (${response.getResponseCode()}): ${response.getContentText()}`);
  }
}