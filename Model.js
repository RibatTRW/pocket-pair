// Pure helpers for Pocket Pair: parsing what the machine tells us, deciding the
// next step, and shaping the few strings the shell hands to other programs.
// Nothing here touches the shell, a process or the clock, so node can test it.
//
// The pairing link that `moshi-hook host setup --json` prints is an access
// token. Nothing in this file stores, logs or returns it except
// parseSetupLine, whose caller hands it straight to qrencode.

var GLYPHS = {
  phone: "",
  // Nerd Font icons for the panel's status chips, step titles and Details.
  check: "\u{f012c}",
  cross: "\u{f0159}",
  circle: "\u{f0766}",
  next: "\u{f0142}",
  back: "\u{f0141}",
  lock: "\u{f023}",
  key: "\u{f0306}",
  wifi: "\u{f05a9}",
  globe: "\u{f059f}",
  qr: "\u{f0432}",
  alert: "\u{f0026}",
  download: "\u{f0b8f}",
  console: "\u{f018d}"
}

var PAIR_SECONDS = 300
var CHECK_KEYS = ["hook_path", "hook_version", "daemon", "mosh", "sshd", "ts_bin", "ts_status", "ts_prefs",
  "ufw", "lan_routes", "lan_addrs", "lan_subnets", "ssh_conf", "auth_keys"]

// How the phone reaches this machine: over a tailnet (recommended), or over
// the home network when the phone is on the same Wi-Fi.
var MODES = ["tailscale", "lan"]
var MODE_TAILSCALE = "tailscale"
var MODE_LAN = "lan"

// The ports Moshi needs open on the home network: SSH, and Mosh's UDP range.
var SSH_PORT = "22"
var MOSH_PORTS = "60000:61000"
// The record of what this plugin opened (no root needed to read it back,
// unlike the firewall's own rules). One entry per line:
//   <subnet> ssh    Pocket Pair added (or is adding) the SSH rule for it
//   <subnet> mosh   the same for the Mosh rule
//   <subnet> open   the firewall step finished for it: both rules are there,
//                   Pocket Pair's or ones that were there before
//   <subnet>        written before 1.2.3: the step finished; it does not
//                   say whether Pocket Pair added either rule, so they are
//                   removed only when the user chooses that for the subnet
// A rule's line is written before the rule itself, so whatever this plugin
// adds is always on record, even when the terminal is closed midway.
var LAN_SUBNETS = "~/.local/state/pocket-pair/lan-subnets"
// Where ufw keeps the rules it was asked to add, one `### tuple ###` line each.
// Only root can be relied on to read it, so it is read in the terminal steps.
var UFW_RULES = "/etc/ufw/user.rules"

// The one file Pocket Pair adds to the SSH server's configuration, only in
// home-network mode. It sorts ahead of the packaged drop-ins, and sshd keeps
// the first value it reads, so it wins over them. The main sshd_config is never
// edited.
var SSH_DROPIN = "/etc/ssh/sshd_config.d/10-pocket-pair-keyonly.conf"

function normalizeMode(value) {
  return String(value || "") === MODE_LAN ? MODE_LAN : MODE_TAILSCALE
}

// "moshi-hook version 0.4.15", "v0.4.20" and "0.4.20\n" all mean a version.
function parseVersion(text) {
  var match = /(\d+)\.(\d+)\.(\d+)/.exec(String(text || ""))
  return match ? match[1] + "." + match[2] + "." + match[3] : ""
}

// -1, 0 or 1; an unparseable side compares equal so a failed lookup never
// nags the user to update.
function compareVersions(a, b) {
  var left = parseVersion(a).split(".")
  var right = parseVersion(b).split(".")
  if (left[0] === "" || right[0] === "") return 0
  for (var i = 0; i < 3; i++) {
    var x = parseInt(left[i], 10)
    var y = parseInt(right[i], 10)
    if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

// The check script prints one `key=value` per line. Unknown keys are dropped
// so a stray line from a profile script cannot leak into the model.
function parseCheckOutput(text) {
  var raw = {}
  String(text || "").split(/\r?\n/).forEach(function(line) {
    var at = line.indexOf("=")
    if (at <= 0) return
    var key = line.slice(0, at)
    if (CHECK_KEYS.indexOf(key) >= 0) raw[key] = line.slice(at + 1).trim()
  })
  return raw
}

function parseJson(text) {
  try { return JSON.parse(String(text || "")) } catch (e) { return null }
}

// ssh is null when the prefs could not be read; the pairing step then lets
// moshi-hook's own prerequisite check have the final word.
// installed is "yes" when the tailscale binary exists, so a stopped daemon
// reads as "not connected" rather than "not installed".
function parseTailscale(statusText, prefsText, installed) {
  var status = parseJson(statusText)
  var prefs = parseJson(prefsText)
  var result = { state: installed === "yes" ? "down" : "missing", ip: "", ssh: null }
  if (!status) return result
  var backend = String(status.BackendState || "")
  result.state = backend === "Running" ? "running" : "down"
  var ips = status.Self && status.Self.TailscaleIPs ? status.Self.TailscaleIPs : status.TailscaleIPs || []
  for (var i = 0; i < ips.length; i++) {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(ips[i])) { result.ip = ips[i]; break }
  }
  if (result.state === "running" && result.ip === "") result.state = "down"
  if (prefs && typeof prefs.RunSSH === "boolean") result.ssh = prefs.RunSSH
  return result
}

function ipv4ToInt(text) {
  var match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(text || ""))
  if (!match) return -1
  var value = 0
  for (var i = 1; i <= 4; i++) {
    var octet = parseInt(match[i], 10)
    if (octet > 255) return -1
    value = value * 256 + octet
  }
  return value
}

function intToIpv4(value) {
  return [Math.floor(value / 16777216) % 256, Math.floor(value / 65536) % 256,
    Math.floor(value / 256) % 256, value % 256].join(".")
}

// RFC 1918, and no wider than the private block itself, so a /7 that happens
// to contain 10.x is never accepted as "your home network".
function isPrivateSubnet(base, prefix) {
  var blocks = [[ipv4ToInt("10.0.0.0"), 8], [ipv4ToInt("172.16.0.0"), 12], [ipv4ToInt("192.168.0.0"), 16]]
  for (var i = 0; i < blocks.length; i++) {
    var size = Math.pow(2, 32 - blocks[i][1])
    if (prefix >= blocks[i][1] && base >= blocks[i][0] && base < blocks[i][0] + size) return true
  }
  return false
}

// Finds the home-network address from the default route's interface:
// `ip -j route show default` and `ip -j -4 addr show`. ok is true only with a
// private address in a subnet that can be named; otherwise error says why.
function parseLan(routesText, addrsText) {
  var none = { ok: false, ip: "", subnet: "", prefix: 0, dev: "", error: "" }
  var routes = parseJson(routesText)
  var addrs = parseJson(addrsText)
  if (!Array.isArray(routes) || routes.length === 0 || !Array.isArray(addrs)) {
    none.error = "No home network found. Connect to Wi-Fi or Ethernet and this continues by itself."
    return none
  }
  var best = null
  routes.forEach(function(route) {
    var dev = String(route.dev || "")
    if (dev === "" || /^(tailscale|tun|tap|wg|ppp)/.test(dev)) return
    var metric = typeof route.metric === "number" ? route.metric : 0
    if (!best || metric < best.metric) best = { dev: dev, metric: metric }
  })
  if (!best) {
    none.error = "No home network found. Connect to Wi-Fi or Ethernet and this continues by itself."
    return none
  }
  none.dev = best.dev
  var info = null
  addrs.forEach(function(iface) {
    if (iface.ifname !== best.dev || info) return
    ;(iface.addr_info || []).forEach(function(a) {
      if (!info && a.family === "inet" && a.scope === "global" && typeof a.prefixlen === "number") info = a
    })
  })
  var ip = info ? ipv4ToInt(info.local) : -1
  if (ip < 0) {
    none.error = "No home-network address found on " + best.dev + "."
    return none
  }
  var prefix = info.prefixlen
  var size = Math.pow(2, 32 - prefix)
  var base = Math.floor(ip / size) * size
  var subnet = intToIpv4(base) + "/" + prefix
  var result = { ok: false, ip: info.local, subnet: subnet, prefix: prefix, dev: best.dev, error: "" }
  if (!isPrivateSubnet(ip, prefix)) {
    result.error = "This connection (" + info.local + ") is not a home network address, so Pocket Pair will not open the firewall for it. Use Tailscale instead."
    return result
  }
  if (prefix > 30) {
    result.error = "Could not work out the subnet of " + info.local + ". Use Tailscale instead."
    return result
  }
  result.ok = true
  return result
}

// The record (LAN_SUBNETS) arrives with its lines comma-joined. Each subnet
// ends up inside a shell command, so only a canonical private IPv4 subnet is
// kept. One entry per subnet, in the order first seen: `ssh` and `mosh` say
// which rules are Pocket Pair's to close, `open` that the firewall step
// finished there, `legacy` that a line from before 1.2.3 is on record.
function parseRecord(text) {
  var list = []
  String(text || "").split(",").forEach(function(item) {
    var match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})(?: (ssh|mosh|open))?$/.exec(item.trim())
    if (!match) return
    var base = ipv4ToInt(match[1])
    var prefix = parseInt(match[2], 10)
    if (base < 0 || prefix > 30 || !isPrivateSubnet(base, prefix)) return
    var size = Math.pow(2, 32 - prefix)
    if (base % size !== 0) return
    var subnet = intToIpv4(base) + "/" + prefix
    var entry = list.filter(function(e) { return e.subnet === subnet })[0]
    if (!entry) {
      entry = { subnet: subnet, ssh: false, mosh: false, open: false, legacy: false }
      list.push(entry)
    }
    if (match[3]) entry[match[3]] = true
    else entry.legacy = true
  })
  return list
}

// Whether an entry records a rule as Pocket Pair's, so the close deletes one.
function ownsRules(entry) {
  return entry.ssh || entry.mosh
}

// What the readable SSH server configuration says about signing in. `text` is
// scripts/read-sshd-config.sh's output (Include lines already expanded in
// place), its lines joined with U+001F so it fits on one check line.
//
// Returns "keyonly" only when it can be proven from that text; "password" when
// password or keyboard-interactive login is provably on; "unknown" for
// everything else (an unreadable file, an Include that points somewhere this
// user cannot look, an AuthenticationMethods that is not plain publickey, an
// odd value); "match" when a Match block touches sign-in, which sshd -T does
// not evaluate, so only the user can review it. Only "password" is a state
// Pocket Pair offers to fix. "unknown" and "match" stop it before it starts or
// reloads SSH, because a file it cannot read could hold a Match block that
// allows passwords. The authoritative answer is `sshd -T` plus a scan of every
// included file as root, which the terminal steps run.
//
// sshd keeps the first value it reads for these keywords, defaults to
// passwords on, and treats ChallengeResponseAuthentication as another name for
// KbdInteractiveAuthentication.
var SSH_AUTH_KEYWORDS = {
  passwordauthentication: "password",
  kbdinteractiveauthentication: "kbd",
  challengeresponseauthentication: "kbd",
  authenticationmethods: "methods",
  pubkeyauthentication: "pubkey"
}

// What the user should look at: file paths and Match lines from the reader,
// cut to printable ASCII and a short length before they reach the panel.
function reviewNote(text) {
  return String(text).replace(/[^\x20-\x7e]/g, "?").replace(/\s+/g, " ").trim().slice(0, 120)
}

// policy plus `review`, a short list of the files or Match blocks that need a
// manual look (empty when there is nothing specific to point at).
function analyzeSshConfig(text) {
  var lines = String(text || "").split(/[\u001f\r\n]/)
  var first = {}
  var review = []
  var blocks = []
  var block = null
  var touchedInMatch = false
  var unresolved = lines.every(function(l) { return l.trim() === "" })
  var addReview = function(note) {
    var clean = reviewNote(note)
    if (clean !== "" && review.indexOf(clean) < 0 && review.length < 5) review.push(clean)
  }
  var flag = function(note) { unresolved = true; addReview(note) }
  if (unresolved) flag("No SSH configuration could be read.")
  lines.forEach(function(raw) {
    var line = raw.trim()
    if (line === "" || line.charAt(0) === "#") return
    var parsed = /^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$/.exec(line)
    if (!parsed) { flag("A line in the SSH configuration was not understood."); return }
    var keyword = parsed[1].toLowerCase()
    if (keyword === "pocketpairat") {
      if (block) block.at = parsed[2].trim()
      return
    }
    if (keyword === "pocketpairunresolved") {
      var detail = /^(\S+)\s*(.*)$/.exec(parsed[2].trim()) || ["", "", ""]
      var where = detail[2] !== "" ? detail[2] : "a file that sshd reads"
      flag(detail[1] === "unreadable" ? where + " cannot be read without root."
        : detail[1] === "hidden" ? "An Include points at " + where + ", which this user cannot look inside."
        : detail[1] === "depth" ? "Includes nest too deeply in " + where + "."
        : detail[1] === "quoting" ? where + " has a quoted Include."
        : "Part of the SSH configuration could not be read.")
      return
    }
    var words = parsed[2].split(/\s+/)
    var cut = words.findIndex(function(w) { return w.charAt(0) === "#" })
    if (cut >= 0) words = words.slice(0, cut)
    var value = words.join(" ").replace(/^"(.*)"$/, "$1").toLowerCase()
    if (keyword === "match") {
      block = { line: line, at: "", touches: false }
      blocks.push(block)
      return
    }
    if (keyword === "include") { flag("An Include line was not expanded."); return }
    var slot = SSH_AUTH_KEYWORDS[keyword]
    if (!slot) return
    if (block) {
      block.touches = true
      touchedInMatch = true
      return
    }
    if (first[slot] === undefined) first[slot] = value
  })
  blocks.forEach(function(b) {
    if (b.touches) addReview(b.line + (b.at !== "" ? " (in " + b.at + ")" : "") + " changes how sign-in works.")
  })
  var policy = verdict(first, unresolved, touchedInMatch)
  if (policy !== "keyonly" && policy !== "password" && review.length === 0) {
    review.push("The sign-in settings could not be proven to allow keys only.")
  }
  return { policy: policy, review: review }
}

function verdict(first, unresolved, touchedInMatch) {
  if (unresolved) return "unknown"
  if (touchedInMatch) return "match"
  var password = first.password === undefined ? "yes" : first.password
  var kbd = first.kbd === undefined ? "yes" : first.kbd
  if (password === "yes" || kbd === "yes") return "password"
  if (password !== "no" || kbd !== "no") return "unknown"
  if (first.pubkey !== undefined && first.pubkey !== "yes") return "unknown"
  var methods = first.methods === undefined ? "any" : first.methods
  if (methods === "any" || methods === "publickey") return "keyonly"
  return /password|keyboard-interactive/.test(methods) ? "password" : "unknown"
}

function parseSshPolicy(text) {
  return analyzeSshConfig(text).policy
}

// auth_keys is a count, or "unknown" when ~/.ssh/authorized_keys exists but
// cannot be read. -1 means unknown. Never keys themselves.
function parseKeyCount(value) {
  var text = String(value === undefined ? "" : value).trim()
  return /^\d{1,6}$/.test(text) ? parseInt(text, 10) : -1
}

function parseUfw(text) {
  var state = String(text || "").trim()
  return state === "active" ? "active" : state === "" || state === "missing" ? "missing" : "inactive"
}

function buildChecks(raw, latestText) {
  raw = raw || {}
  var version = parseVersion(raw.hook_version)
  var latest = parseVersion(latestText)
  var present = !!raw.hook_path && version !== ""
  var lan = parseLan(raw.lan_routes, raw.lan_addrs)
  var record = parseRecord(raw.lan_subnets)
  var here = record.filter(function(e) { return lan.ok && e.subnet === lan.subnet })[0]
  var sshConf = analyzeSshConfig(raw.ssh_conf)
  var policy = sshConf.policy
  return {
    hook: {
      present: present,
      path: present ? raw.hook_path : "",
      version: version,
      latest: latest,
      outdated: present && compareVersions(version, latest) < 0
    },
    daemon: raw.daemon === "active",
    mosh: raw.mosh === "yes",
    sshd: raw.sshd === "active",
    ssh: { policy: policy, keyOnly: policy === "keyonly", keys: parseKeyCount(raw.auth_keys), review: sshConf.review },
    tailscale: parseTailscale(raw.ts_status, raw.ts_prefs, raw.ts_bin),
    lan: lan,
    ufw: parseUfw(raw.ufw),
    // Everything on record, a lone "open" mark included: what closing the
    // firewall again removes or forgets, and the lines from before 1.2.3 the
    // user is asked about.
    firewallRecord: record,
    openSubnets: record.map(function(e) { return e.subnet }),
    // The rules are "open" once the firewall step finished for this subnet.
    firewallOpen: !!here && (here.open || here.legacy)
  }
}

// The commands that need root, in the order a first pairing needs them.
// Fixed strings: the terminal shows these exact words and nothing is built
// from machine output, except the firewall rules, whose only variable part is
// a subnet that parseLan has already checked is a private IPv4 range.
var FIXES = {
  mosh: { cmd: "sudo pacman -S mosh", why: "mosh-server, so the phone can use Mosh" },
  sshd: { cmd: "sudo systemctl enable --now sshd", why: "the SSH server Moshi connects to" },
  tsssh: { cmd: "sudo tailscale set --ssh=false", why: "so port 22 reaches sshd, not Tailscale" }
}

// Tailscale itself: install if missing, start the service, sign in.
var TAILSCALE_INSTALL = { id: "ts-install", cmd: "sudo pacman -S tailscale", why: "Tailscale, the recommended way to reach this machine" }
var TAILSCALE_ENABLE = { id: "ts-enable", cmd: "sudo systemctl enable --now tailscaled", why: "the Tailscale service" }
var TAILSCALE_UP = { id: "ts-up", cmd: "sudo tailscale up", why: "sign in to your tailnet" }

function tailscaleFixes(tailscale) {
  var list = []
  if (tailscale.state === "missing") list.push(TAILSCALE_INSTALL)
  list.push(TAILSCALE_ENABLE)
  list.push(TAILSCALE_UP)
  return list
}

// "Key-only" as sshd itself reports it: `sshd -T` prints the effective
// configuration (needs root, so it runs in the terminal step). All four lines
// must be there; a missing or different line fails the check.
//
// `sshd -T` without -C reports the global values only, and a Match block
// overrides them for the connections it matches. So the check also reads every
// file sshd reads, as root: sshd_config and each Include, recursively and in
// place (an Include inside a Match block stays inside it), and fails on
// anything it cannot verify: a Match block with a sign-in keyword in it
// (PasswordAuthentication, KbdInteractiveAuthentication,
// ChallengeResponseAuthentication, AuthenticationMethods, PubkeyAuthentication),
// a quoted Include, Includes nested past sshd's limit of 16, or a file it cannot
// read. It prints the file or line to review. Nothing is edited. The path of the
// SSH directory is its first argument so the tests can point it elsewhere.
var SSH_MATCH = "sudo bash -c 'shopt -s nocasematch nullglob; r=$1; bad=0; m=0; q=$(printf \"\\47\");"
  + " no() { bad=1; echo \"Needs a manual look: $1\"; };"
  + " scan() { local l w f rest; local -a ws;"
  + " [ \"$2\" -ge 16 ] && { no \"$1 (Includes nested too deeply)\"; return; };"
  + " [ -r \"$1\" ] || { no \"$1 (cannot be read)\"; return; };"
  + " while IFS= read -r l || [ -n \"$l\" ]; do"
  + " if [[ $l =~ ^[[:space:]]*include([[:space:]]+|[[:space:]]*=[[:space:]]*)(.*)$ ]]; then"
  + " rest=${BASH_REMATCH[2]};"
  + " case $rest in *\\\"*|*\"$q\"*) no \"$1 (quoted Include: ${l:0:80})\"; continue;; esac;"
  + " read -ra ws <<<\"$rest\";"
  + " for w in \"${ws[@]}\"; do [[ $w == \\#* ]] && break; case $w in /*) f=$w;; *) f=$r/$w;; esac;"
  + " for f in $f; do [ -f \"$f\" ] && scan \"$f\" $(($2 + 1)); done; done;"
  + " elif [[ $l =~ ^[[:space:]]*match([[:space:]=]|$) ]]; then m=1;"
  + " elif [ $m = 1 ] && [[ $l =~ ^[[:space:]]*(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|authenticationmethods|pubkeyauthentication)([[:space:]=]|$) ]];"
  + " then no \"$1 (sign-in rule inside a Match block: ${l:0:80})\"; fi;"
  + " done <\"$1\"; };"
  + " scan \"$r/sshd_config\" 0; [ $bad = 0 ]' pocket-pair /etc/ssh"
var SSH_VERIFY = "[ \"$(sudo sshd -T | grep -ixcE \"(passwordauthentication|kbdinteractiveauthentication) no"
  + "|pubkeyauthentication yes|authenticationmethods (any|publickey)\")\" = 4 ] && " + SSH_MATCH

// What the panel and the terminal say about a step whose command is too long to
// read (the sshd -T count plus the root scan above). Plain words only: the
// command itself is unchanged and is what runs.
var SHOW_VERIFY = "Check sshd -T says keys only, and scan every file sshd includes (as root)"

// Every command is fixed text. A failing check removes only Pocket Pair's own
// file again, says why, and stops the chain (the `false`), so nothing after it
// runs. Existing SSH sessions are not cut: the reload only applies to new ones.
function keyOnlyFixes() {
  var remove = "sudo rm -f " + SSH_DROPIN
  return [
    {
      id: "ssh-conf",
      cmd: "printf \"%s\\n\" \"# Written by Pocket Pair: SSH accepts keys only. Delete this file and run"
        + " sudo systemctl reload sshd to allow passwords again.\" \"PasswordAuthentication no\""
        + " \"KbdInteractiveAuthentication no\" | sudo install -Dm644 /dev/stdin " + SSH_DROPIN,
      why: "turn off password sign-in for SSH (keys only)",
      show: "Write " + SSH_DROPIN + " (passwords off)"
    },
    {
      id: "ssh-test",
      cmd: "sudo sshd -t || { " + remove + "; echo \"sshd rejected its configuration. Pocket Pair removed"
        + " its file and changed nothing else.\"; false; }",
      why: "check sshd accepts its configuration",
      show: "Check sshd accepts it (sudo sshd -t); if not, remove the file and stop"
    },
    {
      id: "ssh-verify",
      cmd: SSH_VERIFY + " || { " + remove + "; echo \"sshd is not keys only after all: an earlier rule overrides the"
        + " Pocket Pair file, AuthenticationMethods allows more, an included file could not be read, or a Match block touches sign-in."
        + " The file was removed and SSH was not started or reloaded. Review that yourself, or use Tailscale.\"; false; }",
      why: "confirm sshd really is keys only now",
      show: SHOW_VERIFY + "; if not, remove the file and stop"
    },
    {
      id: "ssh-reload",
      cmd: "{ ! systemctl is-active --quiet sshd || sudo systemctl reload sshd; }",
      why: "apply it to new connections (open sessions stay)",
      show: "Reload sshd, if it is running (open sessions stay)"
    }
  ]
}

// For SSH that already reads as keys only: the same root check, run before a
// stopped sshd is started, so the panel's reading is never the last word.
function sshCheckFix() {
  return {
    id: "ssh-check",
    cmd: SSH_VERIFY + " || { echo \"SSH could not be verified as keys only (a file it could not read, or a Match block"
      + " that touches sign-in), so it was not started.\"; false; }",
    why: "make sure SSH accepts keys only before starting it",
    show: SHOW_VERIFY + "; if not, stop before SSH is started"
  }
}

// Words for the panel and for the terminal, shown before anything runs. Counts
// only: the keys themselves are never read into the panel.
function keyOnlyNotes(checks) {
  var ssh = checks.ssh
  var notes = ["SSH on this machine still accepts passwords. Pocket Pair turns password and keyboard-interactive sign-in off before it opens SSH to your network."
    + " It then reads every file sshd includes, as root, and stops without starting or reloading SSH if a Match block or a file it cannot read could still allow passwords."]
  if (ssh.keys > 0) {
    notes.push(ssh.keys + (ssh.keys === 1 ? " key is" : " keys are") + " already in ~/.ssh/authorized_keys and keep working.")
  } else if (ssh.keys === 0) {
    notes.push("No keys were found in ~/.ssh/authorized_keys. Unless keys come from elsewhere (AuthorizedKeysFile, AuthorizedKeysCommand),"
      + " nobody can sign in over SSH until your phone pairs."
      + (checks.sshd ? " Anyone who signs in with a password today will stop being able to." : ""))
  } else {
    notes.push("~/.ssh/authorized_keys could not be read, so its keys were not counted.")
  }
  notes.push("Sessions already open stay connected.")
  return notes
}

// The firewall rules for the home network. Every rule says `from <subnet>`;
// there is deliberately no variant without it.
var LAN_RULES = {
  ssh: { name: "SSH", port: SSH_PORT, proto: "tcp" },
  mosh: { name: "Mosh", port: MOSH_PORTS, proto: "udp" }
}

function lanRule(subnet, kind) {
  return "from " + subnet + " to any port " + LAN_RULES[kind].port + " proto " + LAN_RULES[kind].proto
}

function lanRules(subnet) {
  return {
    ssh: "sudo ufw allow " + lanRule(subnet, "ssh"),
    mosh: "sudo ufw allow " + lanRule(subnet, "mosh"),
    sshDelete: "sudo ufw delete allow " + lanRule(subnet, "ssh"),
    moshDelete: "sudo ufw delete allow " + lanRule(subnet, "mosh")
  }
}

// Adds one line to the record, once, and removes exactly that line. No root.
function rememberLine(line) {
  return "mkdir -p ~/.local/state/pocket-pair && { grep -qxF '" + line + "' " + LAN_SUBNETS + " 2>/dev/null || echo '" + line + "' >> " + LAN_SUBNETS + "; }"
}

function forgetLine(line) {
  return "sed -i \"\\|^" + line.replace(/\./g, "\\.") + "\\$|d\" " + LAN_SUBNETS
}

// ufw's own line for a rule like this one in UFW_RULES: this port, protocol and
// subnet, inbound on no particular interface, with or without a comment.
// `action` is a pattern: "allow" finds the rule Pocket Pair adds; ANY_ACTION
// also finds a deny, reject or limit, with or without logging, because ufw
// treats a rule that differs only in those as the same rule and replaces it.
var ANY_ACTION = "[a-z_-]+"
var PASSING_ACTION = "(allow|limit)(_log|_log-all)?"

function ufwTuple(subnet, kind, action) {
  var rule = LAN_RULES[kind]
  return "^### tuple ### " + action + " " + rule.proto + " " + rule.port + " 0\\.0\\.0\\.0/0 any "
    + subnet.replace(/\./g, "\\.") + " in( |$)"
}

// Shell tests, run as root, on UFW_RULES. `has` holds only when such a rule is
// there; `hasNot` only when the file was read and none is. A failed sudo or an
// unreadable file makes both fail, so it is never taken for "not there".
function ruleTests(subnet, kind, action) {
  var pattern = "'" + ufwTuple(subnet, kind, action) + "' " + UFW_RULES
  return {
    has: "sudo grep -qE " + pattern,
    hasNot: "[ \"$(sudo grep -cE " + pattern + ")\" = 0 ]"
  }
}

// Opens one rule. A rule for this subnet, port and protocol that is already
// there and not on record as Pocket Pair's (any action: ufw would replace it)
// is left exactly as it is and never recorded; unless it is an allow or limit,
// it blocks the phone, so the chain stops. Otherwise the rule is recorded
// first and then added, so it is never in the firewall without being on
// record; if adding it fails, the record is taken back only when the rule is
// provably not there. The rule must then show up in UFW_RULES. When the rules
// cannot be read, nothing is added and the chain stops.
function openRuleFix(subnet, kind) {
  var rule = LAN_RULES[kind]
  var line = subnet + " " + kind
  var any = ruleTests(subnet, kind, ANY_ACTION)
  var ours = ruleTests(subnet, kind, "allow")
  var passes = ruleTests(subnet, kind, PASSING_ACTION)
  var add = lanRules(subnet)[kind]
  return {
    id: "fw-" + kind,
    cmd: "{ if " + any.hasNot + "; then"
      + " { " + rememberLine(line) + " || { echo \"Could not write " + LAN_SUBNETS + ", so the " + rule.name + " rule was not added.\"; false; }; }"
      + " && { " + add + " || { " + any.hasNot + " && " + forgetLine(line) + "; echo \"Adding the " + rule.name + " rule failed, so Pocket Pair stopped."
      + " If it went in anyway, it stays recorded and closing the firewall again removes it.\"; false; }; }"
      + " && { " + ours.has + " || { echo \"The " + rule.name + " rule is not in " + UFW_RULES + " after adding it, so Pocket Pair stopped."
      + " It stays recorded, so closing the firewall again can remove it.\"; false; }; };"
      + " elif " + any.has + "; then if " + passes.has + "; then grep -qxF '" + line + "' " + LAN_SUBNETS + " 2>/dev/null"
      + " || echo \"A firewall rule of your own for " + rule.name + " from " + subnet + " is already there. Pocket Pair leaves it as it is,"
      + " does not record it, and closing the firewall again will not remove it.\";"
      + " else echo \"Your own firewall rule for " + rule.name + " from " + subnet + " blocks it, so Pocket Pair stopped and did not mark the firewall open."
      + " Pocket Pair does not change rules it did not add. Remove or change that rule yourself, or use Tailscale mode.\"; false; fi;"
      + " else echo \"Could not read the firewall rules in " + UFW_RULES + ", so " + rule.name + " was not opened for " + subnet + ".\"; false; fi; }",
    why: rule.name + " from your home network only",
    show: rule.name + ": unless a rule for it is already there (read as root), record it, then " + add
  }
}

function firewallFixes(subnet) {
  return [
    {
      id: "fw-check",
      cmd: SSH_VERIFY + " || { echo \"SSH does not accept keys only (or a file could not be read, or a Match block touches sign-in), so the firewall was not opened.\"; false; }",
      why: "make sure SSH accepts keys only before opening it",
      show: SHOW_VERIFY + "; if not, stop before the firewall is opened"
    },
    openRuleFix(subnet, "ssh"),
    openRuleFix(subnet, "mosh"),
    { id: "fw-note", cmd: rememberLine(subnet + " open"), why: "remember it is open (no root)",
      show: "Record \"" + subnet + " open\" in " + LAN_SUBNETS + " (no root)" }
  ]
}

// Closes one rule Pocket Pair recorded: deletes it if it is there, and passes
// only once UFW_RULES was read and it is gone, so a record line that follows
// it is forgotten only then. A rule already gone (setup stopped before adding
// it, or it was removed by hand) passes as it is.
function closeRuleCmd(subnet, kind) {
  var rule = LAN_RULES[kind]
  var ours = ruleTests(subnet, kind, "allow")
  return "{ if " + ours.has + "; then " + lanRules(subnet)[kind + "Delete"]
    + " && { " + ours.hasNot + " || { echo \"The " + rule.name + " rule for " + subnet + " is still there, so it stays recorded.\"; false; }; };"
    + " elif ! " + ours.hasNot + "; then echo \"Could not read the firewall rules in " + UFW_RULES + ", so " + rule.name + " for " + subnet
    + " was not closed and stays recorded.\"; false; fi; }"
}

function closeRuleFix(subnet, kind, forget) {
  var rule = LAN_RULES[kind]
  return { id: "fw-" + kind + "-close", cmd: closeRuleCmd(subnet, kind) + (forget ? " && " + forgetLine(subnet + " " + kind) : ""),
    why: "close " + rule.name + " again for " + subnet,
    show: "Close " + rule.name + " if it is there (read as root): " + lanRules(subnet)[kind + "Delete"] + (forget ? ", then forget it" : "") }
}

// Closes every rule on record as Pocket Pair's (entries from parseRecord); a
// lone "open" mark is only forgotten. Each record line is forgotten only once
// its rule is gone. The "open" mark goes right after the subnet's first rule is
// verified gone, so the panel reads open until a rule was removed and not after.
// A line from before 1.2.3 is left alone: it does not say whether Pocket Pair
// added either rule, so only the user's explicit choice (legacyRemoveFixes or
// legacyKeepScript) closes or forgets it.
function closeFixes(entries) {
  var list = []
  entries.forEach(function(entry) {
    var subnet = entry.subnet
    var first = list.length
    ;["ssh", "mosh"].forEach(function(kind) {
      if (entry[kind]) list.push(closeRuleFix(subnet, kind, true))
    })
    if (entry.open) {
      var forgetOpen = "Forget \"" + subnet + " open\" in " + LAN_SUBNETS + " (no root)"
      list.splice(ownsRules(entry) ? first + 1 : first, 0, { id: "fw-open-close", cmd: forgetLine(subnet + " open"),
        why: "mark " + subnet + " as no longer open (no root)",
        show: ownsRules(entry) ? forgetOpen
          : forgetOpen + (entry.legacy ? "; no rule is removed" : "; no rule is removed, none was Pocket Pair's") })
    }
  })
  return list
}

// The subnets with a line from before 1.2.3, which wait for the user's choice.
function legacySubnets(entries) {
  return entries.filter(function(entry) { return entry.legacy }).map(function(entry) { return entry.subnet })
}

// What the panel says about a line from before 1.2.3, and its two choices.
// `rules` are the two exact rules, as ufw takes them.
function legacyChoice(subnet) {
  var rules = lanRules(subnet)
  return {
    notice: "An earlier version of Pocket Pair recorded " + subnet
      + " without noting whether it added these two firewall rules or found them already there:",
    rules: [rules.ssh.replace(/^sudo /, ""), rules.mosh.replace(/^sudo /, "")],
    remove: "Remove both rules\u2026",
    keep: "Keep both rules, forget the record",
    confirm: "Remove both rules for " + subnet + " from the firewall, even if you added them yourself?",
    confirmYes: "Yes, remove both rules",
    cancel: "Cancel"
  }
}

// The user chose to remove both rules of a line from before 1.2.3: each is
// deleted if it is there, and the line is forgotten only once both are gone.
// A remove that stops halfway keeps the line, so the choice stays offered.
function legacyRemoveFixes(subnet) {
  return [
    closeRuleFix(subnet, "ssh", false),
    closeRuleFix(subnet, "mosh", false),
    { id: "fw-note-close", cmd: forgetLine(subnet), why: "forget " + subnet + " (no root)",
      show: "Forget " + subnet + " in " + LAN_SUBNETS + " (no root)" }
  ]
}

function legacyRemoveHeading(subnet) {
  return "Pocket Pair will remove both firewall rules for " + subnet + ", as you chose:"
}

// The user chose to keep both rules of a line from before 1.2.3: the line is
// forgotten, with no root and no ufw command, and the terminal says how to
// remove the rules by hand later.
function legacyKeepScript(subnet) {
  var rules = lanRules(subnet)
  var forget = { id: "fw-note-keep", cmd: forgetLine(subnet), why: "forget " + subnet + " (no root)",
    show: "Forget " + subnet + " in " + LAN_SUBNETS + " (no root); no firewall rule is changed" }
  return fixScript([forget], "Pocket Pair will keep both firewall rules for " + subnet + " and forget its record:") + " && "
    + [
      "Both rules stay in the firewall, and Pocket Pair will not remove them.",
      "To remove them later by hand:",
      "  " + rules.sshDelete,
      "  " + rules.moshDelete
    ].map(echoLine).join(" && ")
}

function pendingFixes(checks, mode) {
  var lan = normalizeMode(mode) === MODE_LAN
  var list = []
  if (!checks.mosh) list.push({ id: "mosh", cmd: FIXES.mosh.cmd, why: FIXES.mosh.why })
  // Key-only goes in before sshd is started or opened: the drop-in is only a
  // file, so a server that is off never listens with passwords on. Only a
  // provable "passwords on" is fixed this way. When the configuration cannot be
  // read in full, or a Match block touches sign-in, SSH is neither started nor
  // reloaded: it could be a Match block, in a file only root can read, that
  // allows passwords, and the drop-in cannot override that.
  var unverified = lan && (checks.ssh.policy === "match" || checks.ssh.policy === "unknown")
  if (lan && checks.ssh.policy === "password") list = list.concat(keyOnlyFixes())
  else if (lan && checks.ssh.keyOnly && !checks.sshd) list.push(sshCheckFix())
  if (!checks.sshd && !unverified) list.push({ id: "sshd", cmd: FIXES.sshd.cmd, why: FIXES.sshd.why })
  if (lan) {
    if (checks.ssh.keyOnly && checks.ufw === "active" && checks.lan.ok && !checks.firewallOpen) {
      list = list.concat(firewallFixes(checks.lan.subnet))
    }
  } else if (checks.tailscale.ssh === true) {
    list.push({ id: "tsssh", cmd: FIXES.tsssh.cmd, why: FIXES.tsssh.why })
  }
  return list
}

function sshAuthDetail(ssh) {
  return ssh.keyOnly ? "keys only"
    : ssh.policy === "password" ? "passwords on"
    : ssh.policy === "match" ? "Match block: review by hand" : "not verified: review by hand"
}

// The checklist behind the panel's status chips, shown while something is
// still missing. `chip` is the row's short label on its chip.
function checklist(checks, mode) {
  var rows = [{
    id: "hook", label: "moshi-hook",
    state: checks.hook.present ? "ok" : "todo",
    detail: checks.hook.present ? checks.hook.version : "not installed",
    chip: "helper"
  }]
  if (normalizeMode(mode) === MODE_LAN) {
    rows.push({
      id: "lan", label: "Home network",
      state: checks.lan.ok ? "ok" : "wait",
      detail: checks.lan.ok ? checks.lan.subnet : "not found",
      chip: "home network"
    })
  } else {
    var ts = checks.tailscale
    rows.push({
      id: "tailscale", label: "Tailscale",
      state: ts.state === "running" ? "ok" : "wait",
      detail: ts.state === "running" ? ts.ip : ts.state === "missing" ? "not installed" : "not connected",
      chip: "Tailscale"
    })
  }
  rows.push({
    id: "mosh", label: "mosh-server",
    state: checks.mosh ? "ok" : "todo",
    detail: checks.mosh ? "installed" : "missing",
    chip: "mosh"
  })
  rows.push({
    id: "sshd", label: "SSH server",
    state: checks.sshd ? "ok" : "todo",
    detail: checks.sshd ? "running" : "not running",
    chip: "sshd"
  })
  if (normalizeMode(mode) === MODE_LAN) {
    rows.push({
      id: "sshauth", label: "SSH sign-in",
      state: checks.ssh.keyOnly ? "ok" : checks.ssh.policy === "password" ? "todo" : "wait",
      detail: sshAuthDetail(checks.ssh),
      chip: sshAuthDetail(checks.ssh)
    })
    rows.push({
      id: "sshkeys", label: "Authorized keys",
      state: "ok",
      detail: checks.ssh.keys > 0 ? checks.ssh.keys + " already" : checks.ssh.keys === 0 ? "none yet" : "not counted",
      chip: checks.ssh.keys > 0 ? checks.ssh.keys + (checks.ssh.keys === 1 ? " key" : " keys")
        : checks.ssh.keys === 0 ? "no keys yet" : "keys not counted"
    })
    rows.push({
      id: "firewall", label: "Firewall",
      state: checks.ufw !== "active" || checks.firewallOpen ? "ok" : checks.lan.ok && checks.ssh.keyOnly ? "todo" : "wait",
      detail: checks.ufw !== "active" ? "not in use" : checks.firewallOpen ? "open to your network" : "closed",
      chip: checks.ufw !== "active" ? "no firewall" : checks.firewallOpen ? "firewall open" : "firewall closed"
    })
  } else {
    rows.push({
      id: "tsssh", label: "Tailscale SSH",
      state: checks.tailscale.ssh === true ? "todo" : "ok",
      detail: checks.tailscale.ssh === true ? "on" : "off",
      chip: checks.tailscale.ssh === true ? "Tailscale SSH on" : "Tailscale SSH off"
    })
  }
  return rows
}

// The address the phone is paired against.
function pairHost(checks, mode) {
  if (normalizeMode(mode) === MODE_LAN) return checks.lan.ok ? checks.lan.ip : ""
  return checks.tailscale.state === "running" ? checks.tailscale.ip : ""
}

// Whether a pairing session may start. The home network also needs SSH to
// accept keys only, whatever the next step says.
function canPair(checks, mode) {
  if (pairHost(checks, mode) === "") return false
  return normalizeMode(mode) !== MODE_LAN || checks.ssh.keyOnly
}

// One primary action at a time. kind: install, fix, wait, pair, done.
// A fix step carries `alt` when the other network option is worth offering.
function nextStep(checks, hosts, mode) {
  mode = normalizeMode(mode)
  if (!checks.hook.present) return { kind: "install", label: "Install helper" }
  if (mode === MODE_LAN) {
    if (!checks.lan.ok) return { kind: "wait", label: "Check again", hint: checks.lan.error }
  } else if (checks.tailscale.state !== "running") {
    return {
      kind: "fix", label: "Set up Tailscale", recommended: true,
      hint: "Recommended: reach this machine from anywhere, with no firewall changes.",
      fixes: tailscaleFixes(checks.tailscale),
      alt: { mode: MODE_LAN, label: "Use my home network instead" }
    }
  }
  if (mode === MODE_LAN && (checks.ssh.policy === "match" || checks.ssh.policy === "unknown")) {
    var look = checks.ssh.review.length > 0 ? " Needs a look: " + checks.ssh.review.join(" ") : ""
    return {
      kind: "wait", label: "Check again",
      hint: checks.ssh.policy === "match"
        ? "A Match block in your SSH configuration touches sign-in (passwords, keys or AuthenticationMethods), which Pocket Pair cannot verify."
          + " It will not start or reload SSH." + look
          + " Review it yourself so it allows keys only, or use Tailscale. Pocket Pair never edits it."
        : "Pocket Pair cannot read or verify all of your SSH sign-in configuration, and a file it cannot read could allow passwords."
          + " It will not start or reload SSH." + look
          + " Review it yourself so it can be read and allows keys only, or use Tailscale. Pocket Pair never edits it."
    }
  }
  var fixes = pendingFixes(checks, mode)
  if (fixes.length > 0) {
    var ids = fixes.map(function(fix) { return fix.id })
    var firewallOnly = ids.every(function(id) { return id.indexOf("fw-") === 0 })
    var keyOnlyOnly = ids.every(function(id) { return id.indexOf("ssh-") === 0 })
    var step = {
      kind: "fix",
      label: firewallOnly ? "Open firewall for your home network"
        : keyOnlyOnly ? "Make SSH keys-only"
        : fixes.length === 1 ? "Fix in a terminal" : "Set up in a terminal",
      fixes: fixes
    }
    if (ids.indexOf("ssh-conf") >= 0) {
      step.notes = keyOnlyNotes(checks)
      step.hint = step.notes.join(" ")
    }
    return step
  }
  if (hosts && hosts.length > 0) return { kind: "done", label: "Pair another phone" }
  return { kind: "pair", label: "Show QR" }
}

// One line of the preview of a step, for the panel and the terminal. A short
// command is shown as is. A step with a `show` text (its command is a long
// script) is shown as that sentence instead, never as the script.
function fixPreview(fix) {
  return fix.show !== undefined ? "- " + fix.show : "$ " + fix.cmd
}

// Shell text that prints `text` exactly, quotes included.
function echoLine(text) {
  return "echo '" + String(text).replace(/'/g, "'\\''") + "'"
}

// A one-line script for the floating terminal: it prints every step before
// running any of them, then stops at the first failure. `notes` are printed
// first, for what the user should know before the password prompt.
function fixScript(fixes, heading, notes) {
  var parts = [echoLine(heading || "Pocket Pair will run:")]
  ;(notes || []).forEach(function(note) { parts.push(echoLine(note)) })
  fixes.forEach(function(fix) { parts.push(echoLine("  " + fixPreview(fix))) })
  parts.push("echo")
  parts.push(fixes.map(function(fix) { return fix.cmd }).join(" && "))
  return parts.join("; ")
}

// The panel's main page says each step in a short title and one sentence;
// everything longer (the steps that run, the step's own note, the home-network
// note) is on its Details page, word for word. `glyph` heads the title.
function stepSummary(step, checks, mode) {
  var lan = normalizeMode(mode) === MODE_LAN
  var ids = (step.fixes || []).map(function(fix) { return fix.id })
  var has = function(id) { return ids.indexOf(id) >= 0 }
  var others = ids.some(function(id) { return id.indexOf("ssh-") !== 0 })
  if (step.kind === "install") {
    return { title: "Install the Moshi helper", glyph: GLYPHS.download,
      line: "Downloads moshi-hook, checks its SHA-256 and starts it. No password needed." }
  }
  if (has("ts-up")) {
    return { title: "Connect with Tailscale", glyph: GLYPHS.globe,
      line: "Reach this computer from anywhere, with no firewall changes." }
  }
  if (has("ssh-conf")) {
    var keys = checks.ssh.keys
    return { title: "SSH still accepts passwords", glyph: GLYPHS.key,
      line: "Turn them off so only keys can sign in."
        + (keys > 0 ? " Your " + keys + (keys === 1 ? " existing key keeps" : " existing keys keep") + " working." : "")
        + (others ? " The same terminal sets up what else is missing." : "") }
  }
  if (step.kind === "fix" && ids.every(function(id) { return id.indexOf("fw-") === 0 })) {
    return { title: "Open SSH to this Wi-Fi", glyph: GLYPHS.wifi,
      line: "Only devices on " + checks.lan.subnet + " can reach SSH and Mosh, and only with a key." }
  }
  if (step.kind === "fix") {
    return { title: "Finish setup", glyph: GLYPHS.console,
      line: "One terminal sets up what is missing, then asks for your password." }
  }
  if (step.kind === "wait" && lan && !checks.lan.ok) {
    return { title: "Waiting for a home network", glyph: GLYPHS.wifi, line: step.hint || "" }
  }
  if (step.kind === "wait" && lan) {
    return { title: "SSH needs a look by hand", glyph: GLYPHS.alert,
      line: "A setting Pocket Pair cannot verify could allow passwords, so it will not start or reload SSH." }
  }
  if (step.kind === "pair") {
    return { title: "Ready to pair", glyph: GLYPHS.qr,
      line: lan ? "SSH accepts keys only. Put your phone on this Wi-Fi, open Moshi, then show the code."
        : "Open Moshi on your phone, then show the code." }
  }
  if (step.kind === "done") return { title: "Paired", glyph: GLYPHS.phone, line: "" }
  return { title: "Checking this computer", glyph: GLYPHS.circle, line: step.hint || "" }
}

// The hero's subtitle: which network the phone pairs over, and its address.
function networkLine(checks, mode) {
  if (normalizeMode(mode) === MODE_LAN) return "Home network \u00b7 " + (checks.lan.ok ? checks.lan.subnet : "not found")
  var ts = checks.tailscale
  return "Tailscale \u00b7 " + (ts.state === "running" ? ts.ip : ts.state === "missing" ? "not installed" : "not connected")
}

// What the home-network mode does and refuses to do, shown with every
// home-network step.
function homeNetworkNote(checks) {
  return "Home network works on the same Wi-Fi only. It opens SSH to your local network only"
    + (checks.lan.ok ? " (" + checks.lan.subnet + ")" : "")
    + ", never to everyone, and only once SSH is verified to accept keys only (never passwords). If Pocket Pair cannot read or verify all of your SSH configuration, it stops and does not start or reload SSH. For access from anywhere, use Tailscale."
}

// The Details page. `runs` are the same preview lines the terminal prints
// before the password prompt; `why` is the step's own note, plus the
// home-network note while that mode is being set up; `undo` says how to take the key-only file
// back out. Nothing here is shortened: the main page carries the short words.
function stepDetails(step, checks, mode) {
  var lan = normalizeMode(mode) === MODE_LAN
  var fixes = step.fixes || []
  var keyOnly = fixes.some(function(fix) { return fix.id === "ssh-conf" })
  // Waiting for a home network already shows its hint as the main sentence.
  var hint = step.hint !== undefined && step.hint !== "" && !(step.kind === "wait" && lan && !checks.lan.ok)
  var why = hint ? [step.hint] : []
  if (lan && step.kind !== "pair" && step.kind !== "done") why.push(homeNetworkNote(checks))
  return {
    runs: fixes.map(fixPreview),
    sudo: fixes.some(function(fix) { return /(^|[^a-z])sudo /.test(fix.cmd) }),
    whyTitle: keyOnly ? "WHY KEYS ONLY" : hint && step.kind === "wait" ? "WHAT TO CHECK" : lan ? "HOME NETWORK" : "WHY",
    why: why,
    undo: keyOnly ? "To undo it: sudo rm " + SSH_DROPIN + " && sudo systemctl reload sshd" : ""
  }
}

function localMinute(date) {
  function two(n) { return (n < 10 ? "0" : "") + n }
  return date.getFullYear() + "-" + two(date.getMonth() + 1) + "-" + two(date.getDate())
    + " " + two(date.getHours()) + ":" + two(date.getMinutes())
}

// `moshi-hook host list`, columns separated by runs of spaces. Up to 0.4.28:
// id, user@host:port, SHA256 fingerprint, status; `host revoke` keeps the
// pairing in the list as "revoked", so only the rest are paired phones.
// 0.4.82 lists authorized_keys instead: id, SHA256 fingerprint, "paired" and
// the time, with no user@host:port; a revoked key leaves the list.
// `label` is what the panel shows for the row.
function parseHostList(text) {
  var hosts = []
  String(text || "").split(/\r?\n/).forEach(function(line) {
    var cols = line.trim().split(/\s+/)
    if (cols.length < 3 || !isHostId(cols[0])) return
    if (/^SHA256:/.test(cols[1])) {
      var at = new Date(cols[3] || "")
      var suffix = "\u2026" + cols[1].slice(-6)
      hosts.push({ id: cols[0], fingerprint: cols[1], status: cols[2],
        label: isNaN(at.getTime()) ? suffix : "Paired " + localMinute(at) + " \u00b7 " + suffix })
      return
    }
    if (String(cols[3] || "").toLowerCase() === "revoked") return
    hosts.push({ id: cols[0], fingerprint: cols[2], status: cols[3] || "", label: cols[1] })
  })
  return hosts
}

// Ids go to `host revoke` as an argv element, never through a shell, but an
// odd id is still not worth passing on.
function isHostId(id) {
  return /^host_[A-Za-z0-9_+\/=.:-]{1,200}$/.test(String(id || ""))
}

// One JSON object per line from `host setup --json`.
function parseSetupLine(line) {
  var data = parseJson(String(line || "").trim())
  if (!data || typeof data !== "object") return null
  return {
    status: String(data.status || ""),
    deepLink: typeof data.deepLink === "string" ? data.deepLink : "",
    error: typeof data.error === "string" ? data.error : ""
  }
}

// qrencode -t ASCII draws every module as two characters ("##" dark, spaces
// light) and every row as one line. A malformed matrix returns empty rather
// than a code that cannot scan.
function parseQrAscii(text) {
  var lines = String(text || "").split(/\r?\n/)
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop()
  if (lines.length === 0) return { rows: [], size: 0 }
  var rows = []
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i]
    if (line.length === 0 || line.length % 2 !== 0 || !/^[# ]+$/.test(line)) return { rows: [], size: 0 }
    var row = ""
    for (var j = 0; j < line.length; j += 2) row += line.substr(j, 2) === "##" ? "1" : "0"
    rows.push(row)
  }
  var size = rows[0].length
  if (rows.length !== size) return { rows: [], size: 0 }
  for (var k = 0; k < rows.length; k++) if (rows[k].length !== size) return { rows: [], size: 0 }
  return { rows: rows, size: size }
}

function formatCountdown(seconds) {
  var s = Math.max(0, Math.floor(seconds))
  var m = Math.floor(s / 60)
  var rest = s % 60
  return m + ":" + (rest < 10 ? "0" : "") + rest
}

// Error text can come from a child process; keep it short, one line, and free
// of any link that could be a pairing token.
function scrub(text) {
  var lines = String(text || "").split(/\r?\n/).filter(function(l) { return l.trim() !== "" })
  var line = lines.slice(0, 2).join(" ")
  return line.replace(/[a-z][a-z0-9+.-]*:\/\/\S*/gi, "[link hidden]").trim().slice(0, 160)
}

if (typeof module !== "undefined") {
  module.exports = {
    GLYPHS: GLYPHS, PAIR_SECONDS: PAIR_SECONDS, FIXES: FIXES, MODES: MODES,
    normalizeMode: normalizeMode, parseLan: parseLan, parseRecord: parseRecord, parseUfw: parseUfw,
    parseSshPolicy: parseSshPolicy, analyzeSshConfig: analyzeSshConfig, sshCheckFix: sshCheckFix, parseKeyCount: parseKeyCount, keyOnlyFixes: keyOnlyFixes,
    keyOnlyNotes: keyOnlyNotes, fixPreview: fixPreview, canPair: canPair, SSH_DROPIN: SSH_DROPIN, SSH_VERIFY: SSH_VERIFY, SSH_MATCH: SSH_MATCH,
    lanRules: lanRules, firewallFixes: firewallFixes, closeFixes: closeFixes, rememberLine: rememberLine, forgetLine: forgetLine,
    legacySubnets: legacySubnets, legacyChoice: legacyChoice, legacyRemoveFixes: legacyRemoveFixes,
    legacyRemoveHeading: legacyRemoveHeading, legacyKeepScript: legacyKeepScript,
    LAN_SUBNETS: LAN_SUBNETS, UFW_RULES: UFW_RULES,
    tailscaleFixes: tailscaleFixes, pairHost: pairHost,
    parseVersion: parseVersion, compareVersions: compareVersions,
    parseCheckOutput: parseCheckOutput, parseTailscale: parseTailscale,
    buildChecks: buildChecks, pendingFixes: pendingFixes, checklist: checklist,
    nextStep: nextStep, fixScript: fixScript, parseHostList: parseHostList,
    isHostId: isHostId, parseSetupLine: parseSetupLine, parseQrAscii: parseQrAscii,
    formatCountdown: formatCountdown, scrub: scrub,
    stepSummary: stepSummary, stepDetails: stepDetails, networkLine: networkLine, homeNetworkNote: homeNetworkNote
  }
}
