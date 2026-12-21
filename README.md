# Phoswire
A lightweight Windows 11 firewall coded in rust.

Currently usable only via the terminal. Has a learning mode for easy deployment.

## What is Phoswire for?

Most successful malware these days will expressly target the standard Windows security suite in some fashion or another. Phoswire is intended as a failsafe in the event that those systems are somehow compromised, ideally buying time for an attack to be recognized and mitigated. It also provides a relatively simple way for users to exert control over which applications can or cannot access the internet.

## Is there an installer?

Check the releases page: https://github.com/FlashFennec22/Phoswire/releases

## What does the learning mode do?

Learning Mode is intended to be engaged once and never again; preferably on a clean system during setup. It automatically whitelists outbound traffic for any application attempting to access the internet while it's on. Once it's turned off, a user should manually whitelist any new applications they want to add. **For this reason, Phoswire works best for relatively static deployments. Users who add new software frequently may find it inconvenient.**

## What does paranoid mode do?

A few programs that come with Windows are what attackers use most once they are in: PowerShell (including PowerShell 7), `rundll32`, `regsvr32`, `mshta`, `wscript`/`cscript`, `certutil`, `bitsadmin`, `msiexec`, `curl`, `ssh` and a dozen others. They are on every machine and trusted by default, so code that gets past Windows Security uses them to download and run more. Learning mode treats them like any other program, so anything that uses one in the background gets it whitelisted for good.

Paranoid mode, off by default, keeps these tools off the network unless you allow them by hand. Switch it on with `phoswire paranoid on`, or with *Paranoid mode* in the tray menu (after a UAC prompt). While it is on:

- **They are blocked while learning, too,** so malware already running cannot use them to phone home while learning is on.
- **Learning never whitelists them.**
- **Rules learning made for them are suspended, not deleted.** `phoswire list` and the whitelist window mark them `suspended by paranoid mode`, and switching paranoid mode off brings them back as they were.
- **Rules you added by hand stay in force.** If you use one of these tools yourself, `phoswire allow <path>` (or *Add entry…* in the whitelist window) lets it connect; allowing a suspended rule makes it one you added.
- **Windows services cannot connect on your behalf,** so Windows Update and Microsoft account sign-in may fail (see *Will it block Windows Update?*).

Some software uses these tools quietly to update itself or fetch something, and stops working in paranoid mode until the tool is allowed; `phoswire blocked` shows what was stopped. Copies of these tools elsewhere in the Windows folder (`WinSxS`) are not blocked while learning, although learning still leaves them out.

## Will it block Windows Update?

Not in normal mode. The services that find and download updates (`wuauserv`, `UsoSvc` and `DoSvc`) may always connect to TCP ports 80 and 443, in every mode and without a whitelist entry, so a machine set up without learning mode still gets its security updates. These permits are built in: they are not shown by `phoswire list`, and removing a whitelist entry for one of these services does not block updates. To stop updates, pause them in Windows Settings. `DoSvc` (Delivery Optimization) can also download for other programs that ask it to.

That alone is not enough, though. Windows Update, BITS (background downloads), Microsoft account sign-in and some other Windows services make part of their connections with the identity of the signed-in user. Windows then tells Phoswire only that `svchost.exe` is connecting as that user, not which service it is, so a whitelist rule for the service does not match and learning mode cannot fix it.

Phoswire therefore lets `svchost.exe` connect to TCP ports 80 and 443 while it acts as a signed-in user. **This is broader than Windows Update, and it is a real loosening:**

- It covers every Windows service that acts as a user. That includes BITS, which downloads (and uploads) files for any program that asks, whether or not that program is whitelisted.
- Malware running as you could start `svchost.exe` itself and connect through it.

Blocklists still apply to these connections.

**Paranoid mode blocks these connections,** because BITS would be a way round its block on `bitsadmin`. Windows Update may then fail, sometimes while still saying that you are up to date, and the tray shows a notification when such a connection is blocked. To install updates, switch paranoid mode off and back on afterwards. While learning mode is on, these connections are open even in paranoid mode.

`phoswire blocked` marks connections of this kind `acting as a signed-in user`.

## Why did everything stop working after I installed it?

If you run a DNS ad blocker, an encrypted-DNS program or certain VPNs, Windows sends its name lookups to that program instead of to your router. Until the program is whitelisted it cannot look anything up, so almost every connection fails, even for whitelisted programs. Learning mode normally whitelists it for you.

Phoswire notices this in normal mode: `phoswire status`, `phoswire blocked` and a tray notification name the program and say how to allow it. It is never allowed automatically, because malware can redirect name lookups to itself in the same way. **If you do not recognise the program, do not allow it.**

## Is it very heavy on system resources?

Phoswire barely exists from a system resources perspective, taking up just over 2 MB of RAM on a typical system.

## Is this a graphical application?

Some aspects of the application are still controlled from the command line at this time.

To change the whitelist without a terminal, right-click the tray icon and choose *Manage whitelist…*. Windows asks for administrator rights (UAC) and then opens a window listing every entry:

- *Add entry…* opens the usual Windows file dialog, limited to programs (`.exe`). Several can be picked at once. A program in a folder that ordinary users can write to gets a warning first (see *Rules trust a path, not a file* below).
- *Delete entry* (or the Delete key) removes the selected entries after asking.

IP blocklists (see *Can it block known-bad IP addresses?* below) have a window of their own: *Manage blocklists…* in the same menu, again after a UAC prompt. It lists every blocklist with its size, source, age and when it is next downloaded:

- *Add list…* offers the built-in Spamhaus DROP list, a list to download from an `https://` address and keep up to date, or a file to import once. A download takes a few seconds.
- *Update now* downloads the selected lists straight away. A new copy that is less than half or more than three times the size of the list in force is held back, and the window asks whether to accept it anyway.
- *Remove* (or the Delete key) removes the selected lists after asking.
- A list whose last download failed is shown in red, with the reason. Double-click a list, or press Enter, to see everything about it, including the copyright notice that came with the data.

The same menu can also start and stop the firewall and switch learning mode, each after a UAC prompt:

- *Start Phoswire* and *Stop Phoswire* start and stop the service, like `phoswire start` and `phoswire stop`. While it is stopped, only Windows Firewall applies.
- *Learning mode* is checked while learning is on. Clicking it switches learning on, or back to normal mode. Unlike `phoswire mode learning --hours N`, learning switched on here has no end time, so remember to switch it off.
- *Paranoid mode* is checked while paranoid mode is on (see *What does paranoid mode do?*). Clicking it switches paranoid mode on or off.

## How do I use it?

Type **phoswire** into an elevated terminal after installing for a list of commands. If you don't know what this means, I would advise against using it for now. The tray icon does expose some functionality graphically.

## Can it block known-bad IP addresses?

Yes. The whitelist decides which programs may connect; a blocklist decides where nobody may connect, whitelisted programs included. Malware that gets past Windows Security usually works through programs that are already trusted (PowerShell, `curl`, a browser, code injected into a service), and a blocklist stops those from reaching known command-and-control servers.

Right-click the tray icon and choose *Manage blocklists…* (see above), or from an elevated terminal:

```
phoswire blocklist add spamhaus_drop
phoswire blocklist list
phoswire blocklist hits
```

- **`spamhaus_drop` is built in and kept up to date.** It is the [Spamhaus DROP list](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (IPv4 and IPv6): address ranges hijacked or run by criminals, which no legitimate traffic should go to. The service downloads it once a day, and `phoswire blocklist update` downloads it on demand. Spamhaus asks for at least an hour between downloads, so updates within an hour of the last one are refused.
- **Other lists.** `phoswire blocklist add <name> --url https://...` downloads a list of addresses and CIDRs (one per line, as in FireHOL's `.netset`/`.ipset` files) and keeps it up to date the same way. `phoswire blocklist add <name> <file>` imports a file once. Running `add` again with the same name replaces the list. Lists of scanners and brute-force attackers mostly cover inbound attacks, which NAT already keeps out, and they block more harmless sites.
- **Downloads are checked before they replace anything.** Only `https://` is used and redirects are not followed. A download that fails, takes longer than a minute, is incomplete, or is less than half or more than three times the size of the list in force is not used, and the list in force stays. `phoswire status` says so. `phoswire blocklist update --force <name>` accepts a copy that changed size that much.
- **The firewall opens only for the download.** While a download runs, Phoswire allows itself (`phoswire.exe`, running as the service account) to make HTTPS connections, and removes that permission straight afterwards. It never connects anywhere unless you have added a list to download. Downloads go direct: through a proxy on a port other than 443, they are blocked.
- **Private and reserved ranges are dropped on import.** Many lists, FireHOL level 1 among them, include `10.0.0.0/8`, `192.168.0.0/16` and the like, and blocking those would cut you off from your own network. Entries broader than `/8` (IPv6: `/16`) are refused too.
- **Hits are logged.** A blocked attempt is stronger evidence of infection than anything else Phoswire sees. `phoswire blocklist hits` shows which program tried to reach which address, and the first attempt by each program at each address is written to `phoswire.log`. The tray icon shows a notification within a few seconds when a program tries a listed address it has not tried before; clicking it, or *Blocklist hits…* in the tray menu, lists them. Focus Assist and Do Not Disturb can hold notifications back.
- **It cannot catch everything.** A lot of malware talks to its operators through Cloudflare, AWS, Azure, GitHub, Discord or Telegram, which cannot be blocked by address. Lists also go stale, and a shared hosting address can block an innocent site along with a bad one.
- **Blocklists apply in learning mode.** A program cannot be learned from a connection to a listed address. `phoswire mode disabled` removes the blocklist filters too.
- **Up to 50,000 entries in total, after merging.** Each entry becomes a filter in the Windows Filtering Platform.

The Spamhaus DROP list is provided free of charge by [The Spamhaus Project](https://www.spamhaus.org/) under [its terms of use](https://www.spamhaus.org/drop/terms/). Phoswire is not affiliated with Spamhaus. Each copy downloaded keeps its copyright and date, and `phoswire blocklist list` shows them.

## Is there an updater function?

No updater for Phoswire itself is planned. Blocklists you add for download are kept up to date (see above).

## What it does and does not protect against

Phoswire blocks every connection unless the program making it is on the whitelist. It sits alongside Windows Firewall: traffic has to be accepted by both.

Things worth knowing before relying on it:

- **It stops filtering when its service is not running.** The filters are removed when the service stops, so a stopped service can never lock you out of the network. The price is that nothing is filtered early in boot, during an upgrade, or after `phoswire stop`. The service restarts itself after a crash.
- **Rules trust a path, not a file.** Whatever is at a whitelisted path may connect. A rule for a program outside `Program Files`, `Windows` and `ProgramData`, or in a folder there that ordinary users may write to, can be defeated by replacing that file, which needs no administrator rights. `phoswire list` marks these rules as `unprotected path`.
- **Rules follow programs that install each update into a new folder.** Windows Defender (`...\Platform\4.18.26080.4-0\MsMpEng.exe`), WebView2, Store apps and many updaters do this, which used to leave the old rule pointing at a folder no longer in use. A rule for such a program now has the version replaced by `*` (`...\Platform\*\MsMpEng.exe`) and allows every version found there. This only happens where only administrators can add folders; elsewhere the rule stays tied to the one version. `phoswire allow --exact` keeps a rule to the version given. Existing rules are converted when the service starts.
- **Updated programs are picked up within a minute.** Rules are checked against the disk every 60 seconds, and within about 10 seconds when a whitelisted program is blocked. A rule whose file is briefly missing during an update keeps its filter rather than being dropped.
- **Learning mode trusts all outbound connections and permanently whitelists programs making them**, including anything unwanted that is already running. Use it briefly, on a machine you believe is clean: `phoswire mode learning --hours 8` switches back to normal by itself. Learning switched on by the installer ends after 24 hours; from then on anything not yet whitelisted is blocked, and `phoswire blocked` shows what to allow. `phoswire list` and the whitelist window mark rules for built-in tools attackers often use `often abused`; paranoid mode keeps those tools off the network (see *What does paranoid mode do?*).
- **`System`, the Windows kernel, may only reach the local network.** Its traffic is file sharing and name broadcasts (SMB, NetBIOS). Any program, even one without administrator rights, can make the kernel connect to an address of its choosing by opening a `\\host\share` path, and Windows then offers your password hash to whoever answers. So a rule for `System` (learned or added) allows only private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local addresses, broadcast, multicast, IPv6 unique-local addresses, and the networks the computer is itself connected to. Those connected networks are rechecked every minute. This applies to existing rules too, and in learning mode as well: there, `System` is kept on the local network even before learning has made its rule. `phoswire list` marks such rules `local network only`, and `phoswire blocked` marks connections stopped by the limit `outside the local network`. If you do reach file shares across the internet (Azure Files, or a VPN whose addresses fall outside these ranges), lift the limit with `phoswire allow System --anywhere`, and put it back with `--local`. `--local` works on any rule.
- **Windows Update's own services may always use TCP ports 80 and 443** (`wuauserv`, `UsoSvc`, `DoSvc`), without a whitelist entry.
- **The Windows Time service may always sync the clock** (`W32Time`, UDP port 123 only), without a whitelist entry. A clock that is far enough off makes secure connections fail.
- **Windows services acting as a signed-in user may use TCP ports 80 and 443,** except in paranoid mode. This keeps Windows Update working, but it also covers BITS and any other service that does the same (see *Will it block Windows Update?*).
- **Local connections are always allowed.** A program that is not whitelisted can still talk to a whitelisted one on the same machine, so a whitelisted local proxy or VPN client lets everything through.
- **Name lookups are always allowed** through the Windows DNS Client, for every program. Data can be smuggled out inside DNS queries.
- **Anyone signed in at the computer can read the whitelist, the connections of whitelisted apps, and the connections Phoswire or a blocklist stopped** (which program tried which address) through the tray's read-only pipe. That includes other users of the same machine. They cannot change anything through it, and cannot see where blocklists come from.
- **Virtual machines and WSL 2 are probably not covered.** Their traffic does not pass through the part of Windows that Phoswire filters. This has not been tested.

## Files

Configuration and the log live in `%ProgramData%\Phoswire`, which only SYSTEM and Administrators can read or change. If the service finds a file there that was not created by an administrator, it does not use it and renames it to `*.untrusted`. If the folder itself cannot be made safe, the service runs with an empty whitelist, saves nothing, and says so in `phoswire status`.
