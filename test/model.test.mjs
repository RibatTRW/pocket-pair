import { test } from "node:test"
import assert from "node:assert/strict"
import { createRequire } from "node:module"
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const M = createRequire(import.meta.url)("../Model.js")

const status = (backend, ips = ["100.64.0.1", "fd7a::1"]) =>
  JSON.stringify({ BackendState: backend, Self: { TailscaleIPs: ips } })

const ROUTES = JSON.stringify([{ dst: "default", dev: "wlan0", metric: 600 }])
const addrs = (dev, ip, prefixlen) => JSON.stringify([
  { ifname: "lo", addr_info: [{ family: "inet", local: "127.0.0.1", prefixlen: 8, scope: "host" }] },
  { ifname: dev, addr_info: [{ family: "inet", local: ip, prefixlen, scope: "global" }] }
])

const ready = {
  hook_path: "/h/moshi-hook", hook_version: "moshi-hook version 0.4.20", daemon: "active",
  mosh: "yes", sshd: "active", ts_bin: "yes", ts_status: status("Running"), ts_prefs: '{"RunSSH": false}',
  ufw: "active", lan_routes: ROUTES, lan_addrs: addrs("wlan0", "192.168.1.16", 24), lan_subnets: "",
  ssh_conf: "PasswordAuthentication no\u001fKbdInteractiveAuthentication no", auth_keys: "2"
}

// The exact effective-policy check, written out so a change to it shows up here.
const VERIFY = '[ "$(sudo sshd -T | grep -ixcE "(passwordauthentication|kbdinteractiveauthentication) no'
  + '|pubkeyauthentication yes|authenticationmethods (any|publickey)")" = 4 ] && ' + M.SSH_MATCH
const VERIFY_FW = VERIFY + ' || { echo "SSH does not accept keys only (or a file could not be read, or a Match block touches sign-in), so the firewall was not opened."; false; }'
const VERIFY_START = VERIFY + ' || { echo "SSH could not be verified as keys only (a file it could not read, or a Match block that touches sign-in), so it was not started."; false; }'
const DROPIN = "/etc/ssh/sshd_config.d/10-pocket-pair-keyonly.conf"

// Every ufw command inside a step's shell text, one per line.
const ufwCommands = cmd => (cmd.match(/\bufw (delete )?allow from \S+ to any port \S+ proto (tcp|udp)/g) || []).join("\n")

// A stand-in ufw with ufw 0.36's own rules (backend_iptables.set_rule,
// UFWRule.match): it keeps `### tuple ###` lines in $FAKE_UFW_RULES; a rule
// equal in all but action, logging or comment is replaced ("Rule updated"),
// an exact one is skipped, and deleting one that is not there exits 0. Every
// call is logged to $FAKE_UFW_CALLS. FAKE_UFW_FAIL fails a call without
// writing; FAKE_UFW_CRASH fails after writing; FAKE_UFW_HUP hangs up the
// terminal (the calling shell) before, or with " after", after writing.
const FAKE_UFW = `#!/usr/bin/env node
const fs = require("fs")
const file = process.env.FAKE_UFW_RULES
const args = process.argv.slice(2)
fs.appendFileSync(process.env.FAKE_UFW_CALLS, "ufw " + args.join(" ") + "\\n")
const del = args[0] === "delete"
const m = /^(allow|deny|reject|limit) from (\\S+) to any port (\\S+) proto (tcp|udp)$/.exec((del ? args.slice(1) : args).join(" "))
if (!m) { console.error("fake ufw: unexpected " + args.join(" ")); process.exit(98) }
const [, action, src, port, proto] = m
const op = (del ? "delete " : "allow ") + port
const has = name => (process.env[name] || "").split(",").includes(op)
const hup = () => { process.kill(process.ppid, "SIGHUP"); process.exit(1) }
if (has("FAKE_UFW_FAIL")) { console.error("ERROR: simulated ufw failure"); process.exit(1) }
if (has("FAKE_UFW_HUP")) hup()
const lines = fs.readFileSync(file, "utf8").split("\\n")
const key = [proto, port, "0.0.0.0/0", "any", src, "in"].join(" ")
const idx = lines.findIndex(l => { const f = l.split(" "); return l.startsWith("### tuple ### ") && !f[3].includes(":") && f.slice(4, 10).join(" ") === key && (f.length === 10 || f[10].startsWith("comment=")) })
const ours = "### tuple ### " + action + " " + key
if (del) {
  if (idx < 0 || lines[idx].split(" ")[3] !== action) { console.log("Could not delete non-existent rule"); process.exit(0) }
  lines.splice(idx, 1); console.log("Rule deleted")
} else if (idx >= 0) {
  if (lines[idx] === ours) { console.log("Skipping adding existing rule"); process.exit(0) }
  lines[idx] = ours; console.log("Rule updated")
} else { lines.push(ours); console.log("Rule added") }
fs.writeFileSync(file, lines.join("\\n"))
if ((process.env.FAKE_UFW_HUP || "").split(",").includes(op + " after")) hup()
if (has("FAKE_UFW_CRASH")) { console.error("ERROR: simulated failure after writing"); process.exit(1) }
`

test("versions parse and compare", () => {
  assert.equal(M.parseVersion("moshi-hook version 0.4.15"), "0.4.15")
  assert.equal(M.parseVersion("v0.4.20\n"), "0.4.20")
  assert.equal(M.compareVersions("0.4.15", "v0.4.20"), -1)
  assert.equal(M.compareVersions("0.10.0", "0.9.9"), 1)
  assert.equal(M.compareVersions("0.4.15", ""), 0)
})

test("check output keeps only known keys", () => {
  const raw = M.parseCheckOutput("mosh=yes\nevil=1\nnoise\nsshd=inactive")
  assert.deepEqual(raw, { mosh: "yes", sshd: "inactive" })
})

test("tailscale: running, down, missing, unknown ssh", () => {
  assert.deepEqual(M.parseTailscale(status("Running"), '{"RunSSH": true}'), { state: "running", ip: "100.64.0.1", ssh: true })
  assert.equal(M.parseTailscale(status("Stopped"), "").state, "down")
  assert.equal(M.parseTailscale(status("Running", []), "").state, "down")
  assert.equal(M.parseTailscale("", "").state, "missing")
  assert.equal(M.parseTailscale(status("Running"), "").ssh, null)
})

test("next step walks install, wait, fix, pair, done", () => {
  const build = (over) => M.buildChecks({ ...ready, ...over }, "v0.4.20")
  assert.equal(M.nextStep(build({ hook_path: "", hook_version: "" }), []).kind, "install")
  assert.equal(M.nextStep(build({ ts_status: "", ts_bin: "" }), []).kind, "fix")
  assert.equal(M.nextStep(build({ ts_status: status("Stopped") }), []).kind, "fix")
  const fix = M.nextStep(build({ mosh: "no", sshd: "inactive", ts_prefs: '{"RunSSH": true}' }), [])
  assert.equal(fix.kind, "fix")
  assert.deepEqual(fix.fixes.map(f => f.cmd), [
    "sudo pacman -S mosh", "sudo systemctl enable --now sshd", "sudo tailscale set --ssh=false"
  ])
  assert.equal(M.nextStep(build({}), []).kind, "pair")
  assert.equal(M.nextStep(build({}), [{ id: "host_x" }]).kind, "done")
})

test("unknown tailscale ssh state does not block pairing", () => {
  assert.equal(M.nextStep(M.buildChecks({ ...ready, ts_prefs: "" }, ""), []).kind, "pair")
})

test("outdated helper is flagged but never blocks", () => {
  const checks = M.buildChecks({ ...ready, hook_version: "0.4.15" }, "0.4.20")
  assert.equal(checks.hook.outdated, true)
  assert.equal(M.nextStep(checks, []).kind, "pair")
})

test("fix script shows every command before running them, stopping on failure", () => {
  const script = M.fixScript(M.pendingFixes(M.buildChecks({ ...ready, mosh: "no", sshd: "inactive" }, "")))
  assert.match(script, /echo '  \$ sudo pacman -S mosh'/)
  assert.ok(script.endsWith("sudo pacman -S mosh && sudo systemctl enable --now sshd"))
  assert.ok(script.indexOf("echo '  $ sudo systemctl") < script.indexOf("sudo pacman -S mosh &&"))
})

test("no fix command touches the firewall or sudoers", () => {
  const all = Object.values(M.FIXES).map(f => f.cmd).join("\n")
  assert.doesNotMatch(all, /ufw|sudoers|sshd_config/)
})

test("host list parses and rejects odd ids", () => {
  const text = "host_99e8:F+wP  me@box.ts.net:22  SHA256:F+wP  active\nbogus line\n"
  const hosts = M.parseHostList(text)
  assert.equal(hosts.length, 1)
  assert.equal(hosts[0].id, "host_99e8:F+wP")
  assert.equal(M.isHostId("host_a; rm -rf ~"), false)
  assert.equal(M.isHostId("host_a b"), false)
})

// `host revoke` keeps the pairing in `host list` with the status "revoked", so
// a revoked row must leave the list (and the paired count) once it is revoked.
test("revoked pairings are not paired phones", () => {
  const row = (id, target, status) => `host_0f1e:${id}  ${target}  SHA256:FAKE${id}  ${status}`
  const before = [
    row("Ab3d", "demo@omarchy-demo.ts.net:22", "revoked"),
    row("Kq7R", "demo@omarchy-demo.ts.net:22", "active"),
    row("Wx5Y", "demo@100.64.0.7:22", "active")
  ]
  assert.deepEqual(M.parseHostList(before.join("\n")).map(h => h.id), ["host_0f1e:Kq7R", "host_0f1e:Wx5Y"])
  assert.ok(M.isHostId("host_0f1e:Kq7R"))

  const after = before.map(line => line.includes(":Kq7R ") ? line.replace(/active$/, "revoked") : line)
  assert.deepEqual(M.parseHostList(after.join("\n")).map(h => h.id), ["host_0f1e:Wx5Y"])
  assert.deepEqual(M.parseHostList(after.map(line => line.replace(/active$/, "Revoked")).join("\n")), [])
  // An older list without the status column still counts as paired.
  assert.equal(M.parseHostList("host_0f1e:Ab3d  demo@box:22  SHA256:FAKE").length, 1)
})

// moshi-hook 0.4.82 lists the keys in authorized_keys instead: id, SHA256
// fingerprint, "paired" and when. There is no user@host:port, and a revoked key
// is gone rather than marked, so each row is a paired phone.
test("host list from moshi-hook 0.4.82 labels each row by local pairing time and fingerprint", t => {
  const zone = process.env.TZ
  t.after(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone })
  process.env.TZ = "Asia/Singapore"
  const row = (id, rest) => `host_0f1e:${id}  SHA256:FAKEFAKE${id}  ${rest}`
  const text = [
    row("Kq7R", "paired 2026-12-01T01:00:00Z"),
    row("Wx5Y", "paired 2026-12-01T01:00:00Z")
  ].join("\n")
  assert.deepEqual(M.parseHostList(text), [
    { id: "host_0f1e:Kq7R", fingerprint: "SHA256:FAKEFAKEKq7R", status: "paired",
      label: "Paired 2026-12-01 09:00 · …KEKq7R" },
    { id: "host_0f1e:Wx5Y", fingerprint: "SHA256:FAKEFAKEWx5Y", status: "paired",
      label: "Paired 2026-12-01 09:00 · …KEWx5Y" }
  ])
  // 16:05 UTC is already the next day in UTC+8.
  assert.equal(M.parseHostList(row("Kq7R", "paired 2026-12-12T16:05:00Z"))[0].label,
    "Paired 2026-12-13 00:05 · …KEKq7R")
  assert.equal(M.parseHostList(row("Kq7R", "paired yesterday"))[0].label, "…KEKq7R")
  assert.equal(M.parseHostList(row("Kq7R", "paired"))[0].label, "…KEKq7R")
  assert.deepEqual(M.parseHostList("No host pairings.\n"), [])
  // The older list keeps user@host:port as the row's label.
  assert.equal(M.parseHostList("host_0f1e:Ab3d  demo@box:22  SHA256:FAKE  active")[0].label, "demo@box:22")
})

test("setup lines", () => {
  assert.equal(M.parseSetupLine("not json"), null)
  const pending = M.parseSetupLine('{"status":"pending","deepLink":"moshi://x"}')
  assert.equal(pending.status, "pending")
  assert.equal(pending.deepLink, "moshi://x")
  assert.equal(M.parseSetupLine('{"status":"ready"}').status, "ready")
})

test("qr ascii becomes a square matrix; malformed is empty", () => {
  const ok = M.parseQrAscii("##  \n  ##\n")
  assert.deepEqual(ok, { rows: ["10", "01"], size: 2 })
  assert.equal(M.parseQrAscii("##  \n").size, 0)
  assert.equal(M.parseQrAscii("###\n###\n").size, 0)
  assert.equal(M.parseQrAscii("").size, 0)
})

test("countdown formats", () => {
  assert.equal(M.formatCountdown(300), "5:00")
  assert.equal(M.formatCountdown(61), "1:01")
  assert.equal(M.formatCountdown(-3), "0:00")
})

test("scrub hides links and keeps text short", () => {
  assert.equal(M.scrub("failed: moshi://pair?t=SECRET now"), "failed: [link hidden] now")
  assert.ok(M.scrub("x".repeat(500)).length <= 160)
})

const build = (over) => M.buildChecks({ ...ready, ...over }, "v0.4.20")

test("mode defaults to tailscale and only accepts known values", () => {
  assert.equal(M.normalizeMode(undefined), "tailscale")
  assert.equal(M.normalizeMode("lan"), "lan")
  assert.equal(M.normalizeMode("anything else"), "tailscale")
})

test("tailscale missing: Set up Tailscale is primary, with the exact commands and a quiet home-network option", () => {
  const step = M.nextStep(build({ ts_status: "", ts_bin: "" }), [], "tailscale")
  assert.equal(step.label, "Set up Tailscale")
  assert.equal(step.recommended, true)
  assert.deepEqual(step.fixes.map(f => f.cmd), [
    "sudo pacman -S tailscale", "sudo systemctl enable --now tailscaled", "sudo tailscale up"
  ])
  assert.deepEqual(step.alt, { mode: "lan", label: "Use my home network instead" })
})

test("tailscale installed but signed out skips the install command", () => {
  const step = M.nextStep(build({ ts_status: status("NeedsLogin", []) }), [], "tailscale")
  assert.deepEqual(step.fixes.map(f => f.cmd), ["sudo systemctl enable --now tailscaled", "sudo tailscale up"])
  const stopped = M.nextStep(build({ ts_status: "" }), [], "tailscale")
  assert.equal(stopped.fixes[0].cmd, "sudo systemctl enable --now tailscaled")
})

test("tailscale running: no alternative is pushed", () => {
  assert.equal(M.nextStep(build({}), [], "tailscale").alt, undefined)
})

test("lan subnet comes from the default route's interface", () => {
  const lan = M.parseLan(ROUTES, addrs("wlan0", "192.168.1.16", 24))
  assert.deepEqual(lan, { ok: true, ip: "192.168.1.16", subnet: "192.168.1.0/24", prefix: 24, dev: "wlan0", error: "" })
  assert.equal(M.parseLan(ROUTES, addrs("wlan0", "10.20.30.200", 22)).subnet, "10.20.28.0/22")
  assert.equal(M.parseLan(ROUTES, addrs("wlan0", "172.16.5.9", 12)).subnet, "172.16.0.0/12")
})

test("lan picks the lowest-metric default route and ignores tunnels", () => {
  const routes = JSON.stringify([
    { dst: "default", dev: "tailscale0", metric: 1 },
    { dst: "default", dev: "wlan0", metric: 600 },
    { dst: "default", dev: "eth0", metric: 100 }
  ])
  const all = JSON.stringify([
    { ifname: "wlan0", addr_info: [{ family: "inet", local: "192.168.1.16", prefixlen: 24, scope: "global" }] },
    { ifname: "eth0", addr_info: [{ family: "inet", local: "192.168.7.5", prefixlen: 24, scope: "global" }] }
  ])
  assert.equal(M.parseLan(routes, all).subnet, "192.168.7.0/24")
})

test("lan refuses public addresses, tiny subnets and missing detection", () => {
  for (const [ip, prefix] of [["8.8.8.8", 24], ["100.64.0.7", 10], ["172.32.0.4", 16], ["192.169.1.2", 24], ["11.0.0.5", 8]]) {
    const lan = M.parseLan(ROUTES, addrs("wlan0", ip, prefix))
    assert.equal(lan.ok, false, ip)
    assert.match(lan.error, /not a home network address/)
  }
  assert.equal(M.parseLan(ROUTES, addrs("wlan0", "192.168.1.2", 32)).ok, false)
  assert.equal(M.parseLan(ROUTES, addrs("wlan0", "10.1.1.1", 7)).ok, false)
  assert.equal(M.parseLan("", "").ok, false)
  assert.equal(M.parseLan("[]", "[]").ok, false)
  assert.equal(M.parseLan(ROUTES, addrs("eth9", "192.168.1.2", 24)).ok, false)
  assert.match(M.parseLan("", "").error, /No home network found/)
})

test("lan mode waits with a clear message when the address is refused", () => {
  const checks = build({ lan_addrs: addrs("wlan0", "8.8.8.8", 24) })
  const step = M.nextStep(checks, [], "lan")
  assert.equal(step.kind, "wait")
  assert.match(step.hint, /not a home network address/)
  assert.equal(M.pairHost(checks, "lan"), "")
})

test("lan mode skips Tailscale entirely, including Tailscale SSH", () => {
  const checks = build({ ts_status: "", ts_bin: "", lan_subnets: "192.168.1.0/24", ts_prefs: '{"RunSSH": true}' })
  assert.equal(M.nextStep(checks, [], "lan").kind, "pair")
  assert.equal(M.pairHost(checks, "lan"), "192.168.1.16")
  assert.equal(M.pairHost(build({}), "tailscale"), "100.64.0.1")
  assert.ok(!M.checklist(checks, "lan").some(row => /tailscale/i.test(row.label)))
})

test("lan mode: the firewall step has the exact scoped commands", () => {
  const step = M.nextStep(build({}), [], "lan")
  assert.equal(step.kind, "fix")
  assert.equal(step.label, "Open firewall for your home network")
  assert.deepEqual(step.fixes.map(f => f.id), ["fw-check", "fw-ssh", "fw-mosh", "fw-note"])
  assert.equal(step.fixes[0].cmd, VERIFY_FW)
  assert.equal(ufwCommands(step.fixes[1].cmd), "ufw allow from 192.168.1.0/24 to any port 22 proto tcp")
  assert.equal(ufwCommands(step.fixes[2].cmd), "ufw allow from 192.168.1.0/24 to any port 60000:61000 proto udp")
  assert.equal(step.fixes[3].cmd,
    "mkdir -p ~/.local/state/pocket-pair && { grep -qxF '192.168.1.0/24 open' ~/.local/state/pocket-pair/lan-subnets 2>/dev/null || echo '192.168.1.0/24 open' >> ~/.local/state/pocket-pair/lan-subnets; }")
})

test("lan mode: fix steps come before the firewall rules, and only what is missing", () => {
  const step = M.nextStep(build({ mosh: "no", sshd: "inactive" }), [], "lan")
  assert.deepEqual(step.fixes.map(f => f.cmd).slice(0, 4), [
    "sudo pacman -S mosh", VERIFY_START, "sudo systemctl enable --now sshd", VERIFY_FW
  ])
  assert.equal(step.label, "Set up in a terminal")
})

test("lan firewall: already opened for this subnet, ufw off, or ufw missing needs no step", () => {
  assert.equal(M.nextStep(build({ lan_subnets: "192.168.1.0/24" }), [], "lan").kind, "pair")
  assert.equal(M.nextStep(build({ lan_subnets: "192.168.1.0/24 open" }), [], "lan").kind, "pair")
  assert.equal(M.nextStep(build({ ufw: "inactive" }), [], "lan").kind, "pair")
  assert.equal(M.nextStep(build({ ufw: "missing" }), [], "lan").kind, "pair")
  // A note for a different network does not count.
  assert.equal(M.nextStep(build({ lan_subnets: "10.0.0.0/24" }), [], "lan").kind, "fix")
  // Rules on record without the "open" mark: the step stopped midway, so it is offered again.
  assert.equal(M.nextStep(build({ lan_subnets: "192.168.1.0/24 ssh,192.168.1.0/24 mosh" }), [], "lan").kind, "fix")
})

test("every ufw command is scoped to a subnet; none opens to everyone or forwards ports", () => {
  const rules = M.lanRules("192.168.1.0/24")
  const all = [rules.ssh, rules.mosh, rules.sshDelete, rules.moshDelete]
  for (const cmd of all) assert.match(cmd, /^sudo ufw (delete )?allow from 192\.168\.1\.0\/24 to any port /)
  const fixes = [
    ...M.firewallFixes("192.168.1.0/24"), ...M.closeFixes(M.parseRecord("192.168.1.0/24,192.168.1.0/24 ssh,192.168.1.0/24 mosh")),
    ...M.tailscaleFixes({ state: "missing" })
  ]
  const ufw = fixes.map(f => ufwCommands(f.cmd)).filter(Boolean).join("\n").split("\n")
  assert.equal(ufw.length, 4)
  for (const cmd of ufw) assert.match(cmd, /^ufw (delete )?allow from 192\.168\.1\.0\/24 to any port (22 proto tcp|60000:61000 proto udp)$/)
  const everything = fixes.map(f => f.cmd).join("\n")
  assert.doesNotMatch(everything.replace(M.SSH_MATCH, ""), /upnp|forward|iptables|sshd_config|sudoers|ufw (disable|reset)/i)
  assert.doesNotMatch(everything, /ufw allow (22|60000)/)
})

test("close the firewall again: each recorded rule, each forgotten after it, the open mark after the first", () => {
  const record = M.parseRecord("192.168.1.0/24 ssh,192.168.1.0/24 mosh,192.168.1.0/24 open,192.168.50.0/24")
  const fixes = M.closeFixes(record)
  assert.deepEqual(fixes.map(f => f.id), ["fw-ssh-close", "fw-open-close", "fw-mosh-close"])
  assert.equal(fixes[1].cmd, 'sed -i "\\|^192\\.168\\.1\\.0/24 open\\$|d" ~/.local/state/pocket-pair/lan-subnets')
  assert.ok(fixes[0].cmd.endsWith(' && sed -i "\\|^192\\.168\\.1\\.0/24 ssh\\$|d" ~/.local/state/pocket-pair/lan-subnets'))
  assert.ok(fixes[2].cmd.endsWith(' && sed -i "\\|^192\\.168\\.1\\.0/24 mosh\\$|d" ~/.local/state/pocket-pair/lan-subnets'))
  assert.deepEqual(fixes.map(f => ufwCommands(f.cmd)).filter(Boolean), [
    "ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp",
    "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp"
  ])
  // A line from before 1.2.3 is not closed here: it waits for the user's choice.
  assert.deepEqual(M.legacySubnets(record), ["192.168.50.0/24"])
  const remove = M.legacyRemoveFixes("192.168.50.0/24")
  assert.deepEqual(remove.map(f => f.id), ["fw-ssh-close", "fw-mosh-close", "fw-note-close"])
  assert.doesNotMatch(remove[0].cmd + remove[1].cmd, /sed -i/)
  assert.equal(remove[2].cmd, 'sed -i "\\|^192\\.168\\.50\\.0/24\\$|d" ~/.local/state/pocket-pair/lan-subnets')
  assert.deepEqual(remove.map(f => ufwCommands(f.cmd)).filter(Boolean), [
    "ufw delete allow from 192.168.50.0/24 to any port 22 proto tcp",
    "ufw delete allow from 192.168.50.0/24 to any port 60000:61000 proto udp"
  ])
  const script = M.fixScript(fixes, "Pocket Pair will close the firewall again:")
  assert.match(script, /^echo 'Pocket Pair will close the firewall again:'/)
  assert.ok(script.endsWith(fixes.map(f => f.cmd).join(" && ")))
})

test("the record is a real list: remember appends once, forget removes only that line", () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-"))
  const run = cmd => execFileSync("bash", ["-c", cmd], { env: { ...process.env, HOME: dir } })
  const read = () => readFileSync(join(dir, ".local/state/pocket-pair/lan-subnets"), "utf8")
  try {
    mkdirSync(join(dir, ".local/state/pocket-pair"), { recursive: true })
    writeFileSync(join(dir, ".local/state/pocket-pair/lan-subnets"), "192.168.1.0/24\n")
    for (const line of ["192.168.1.0/24 ssh", "192.168.50.0/24 mosh", "192.168.1.0/24 ssh", "192.168.1.0/24 open"]) run(M.rememberLine(line))
    assert.equal(read(), "192.168.1.0/24\n192.168.1.0/24 ssh\n192.168.50.0/24 mosh\n192.168.1.0/24 open\n")
    run(M.forgetLine("192.168.1.0/24"))
    assert.equal(read(), "192.168.1.0/24 ssh\n192.168.50.0/24 mosh\n192.168.1.0/24 open\n")
    run(M.forgetLine("192.168.1.0/24 ssh"))
    assert.equal(read(), "192.168.50.0/24 mosh\n192.168.1.0/24 open\n")
    run(M.forgetLine("192.168.50.0/24 mosh"))
    run(M.forgetLine("192.168.1.0/24 open"))
    assert.equal(read(), "")
  } finally { rmSync(dir, { recursive: true }) }
})

test("open, then switch to Tailscale: the record still offers closing it", () => {
  const checks = build({ lan_subnets: "192.168.1.0/24" })
  assert.deepEqual(checks.openSubnets, ["192.168.1.0/24"])
  assert.equal(M.nextStep(checks, [], "tailscale").kind, "pair")
  // A record from before 1.2.3 is not closed by the ordinary close; it is offered as a choice.
  assert.deepEqual(M.closeFixes(checks.firewallRecord), [])
  assert.deepEqual(M.legacySubnets(checks.firewallRecord), ["192.168.1.0/24"])
})

test("open, then change network: the old subnet stays recorded and the new one is opened too", () => {
  const other = { lan_subnets: "192.168.1.0/24", lan_addrs: addrs("wlan0", "192.168.50.7", 24) }
  const checks = build(other)
  assert.equal(checks.firewallOpen, false)
  assert.deepEqual(checks.openSubnets, ["192.168.1.0/24"])
  const step = M.nextStep(checks, [], "lan")
  assert.equal(step.kind, "fix")
  assert.match(step.fixes[1].cmd, /from 192\.168\.50\.0\/24/)
  assert.match(step.fixes[3].cmd, />> /)
  assert.deepEqual(build({ ...other, lan_subnets: "192.168.1.0/24,192.168.50.0/24 ssh,192.168.50.0/24 open" }).openSubnets,
    ["192.168.1.0/24", "192.168.50.0/24"])
})

test("the record: lines that are not a canonical private subnet, or an unknown word, are dropped", () => {
  assert.deepEqual(M.parseRecord("192.168.1.0/24,8.8.8.0/24,192.168.1.5/24,0.0.0.0/0,10.0.0.0/8,10.0.0.0/24;rm,x,10.0.0.0/8 all,8.8.8.0/24 ssh")
    .map(e => e.subnet), ["192.168.1.0/24", "10.0.0.0/8"])
  assert.deepEqual(M.parseRecord(""), [])
  assert.deepEqual(M.parseRecord("192.168.1.0/24 mosh,192.168.1.0/24 open"),
    [{ subnet: "192.168.1.0/24", ssh: false, mosh: true, open: true, legacy: false }])
})

test("firewall command text for a firewall step is shown before it runs", () => {
  const script = M.fixScript(M.nextStep(build({}), [], "lan").fixes)
  const shown = "echo '  - SSH: unless a rule for it is already there (read as root), record it, then sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp'"
  assert.ok(script.includes(shown))
  assert.ok(script.indexOf(shown) < script.indexOf(" && { if "))
})

// The firewall steps run for real against a stand-in ufw (FAKE_UFW) and sudo
// in a throwaway directory: /etc paths map under it and HOME is it, so the
// record is its own. `fail`, `hup` and `crash` pick an "allow 22", "delete
// 60000:61000" and so on for the stand-in ufw to fail, to hang up the terminal
// on, or to fail after writing the rule. `sudoDeny` makes sudo refuse.
function firewallRig({ rules = [], record } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "pp-ufw-"))
  const bin = join(dir, "bin")
  mkdirSync(bin)
  mkdirSync(join(dir, "etc/ufw"), { recursive: true })
  writeFileSync(join(dir, "etc/ufw/user.rules"), "*filter\n### RULES ###\n" + rules.map(r => "\n### tuple ### " + r + "\n").join(""))
  writeFileSync(join(bin, "ufw"), FAKE_UFW, { mode: 0o755 })
  writeFileSync(join(bin, "sudo"), `#!/bin/bash\necho "sudo $*" >> "${dir}/sudo-calls"\n[ -n "$FAKE_SUDO_DENY" ] && { echo "sudo: a password is required" >&2; exit 1; }\n`
    + `args=(); for a in "$@"; do case $a in /etc/*) args+=("${dir}$a");; *) args+=("$a");; esac; done\n`
    + `case \${args[0]} in grep|ufw) exec "\${args[@]}";; *) echo "unexpected sudo $*" >&2; exit 99;; esac\n`, { mode: 0o755 })
  const recordFile = join(dir, ".local/state/pocket-pair/lan-subnets")
  if (record !== undefined) {
    mkdirSync(join(dir, ".local/state/pocket-pair"), { recursive: true })
    writeFileSync(recordFile, record)
  }
  const env = { ...process.env, HOME: dir, PATH: bin + ":" + process.env.PATH, FAKE_UFW_RULES: join(dir, "etc/ufw/user.rules"), FAKE_UFW_CALLS: join(dir, "calls") }
  const rig = {
    dir,
    run(fixes, { fail = "", hup = "", crash = "", sudoDeny = false } = {}) {
      try {
        execFileSync("rm", ["-f", join(dir, "calls"), join(dir, "sudo-calls")])
        const out = execFileSync("bash", ["-c", typeof fixes === "string" ? fixes : M.fixScript(fixes)], {
          env: { ...env, FAKE_UFW_FAIL: fail, FAKE_UFW_HUP: hup, FAKE_UFW_CRASH: crash, FAKE_SUDO_DENY: sudoDeny ? "1" : "" }, stdio: ["ignore", "pipe", "pipe"] })
        return { rc: 0, out: out.toString(), calls: rig.calls() }
      } catch (e) { return { rc: e.status, signal: e.signal, out: e.stdout.toString() + e.stderr.toString(), calls: rig.calls() } }
    },
    rules: () => readFileSync(join(dir, "etc/ufw/user.rules"), "utf8").split("\n").filter(l => l.startsWith("### tuple ### ")).map(l => l.slice(14)),
    record: () => existsSync(recordFile) ? readFileSync(recordFile, "utf8").split("\n").filter(Boolean) : [],
    calls: () => existsSync(join(dir, "calls")) ? readFileSync(join(dir, "calls"), "utf8") : "",
    sudoCalls: () => existsSync(join(dir, "sudo-calls")) ? readFileSync(join(dir, "sudo-calls"), "utf8") : "",
    // What the panel reads back: the check script's own line for the record.
    checks: () => build({ lan_subnets: execFileSync("bash", ["-c", 'paste -sd, "$HOME/.local/state/pocket-pair/lan-subnets" 2>/dev/null || true'], { env }).toString().trim() }),
    open: (subnet = "192.168.1.0/24", opts) => rig.run(M.firewallFixes(subnet).slice(1), opts),
    close: (opts) => rig.run(M.closeFixes(rig.checks().firewallRecord), opts),
    // The two choices for a subnet recorded before 1.2.3.
    removeLegacy: (subnet = "192.168.1.0/24", opts) => rig.run(M.legacyRemoveFixes(subnet), opts),
    keepLegacy: (subnet = "192.168.1.0/24", opts) => rig.run(M.legacyKeepScript(subnet), opts),
    done: () => rmSync(dir, { recursive: true })
  }
  return rig
}

const SSH_RULE = "allow tcp 22 0.0.0.0/0 any 192.168.1.0/24 in"
const MOSH_RULE = "allow udp 60000:61000 0.0.0.0/0 any 192.168.1.0/24 in"

test("firewall: the normal path adds both rules, records each, then marks the subnet open; a rerun changes nothing", () => {
  const r = firewallRig()
  try {
    const first = r.open()
    assert.equal(first.rc, 0, first.out)
    assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open"])
    assert.equal(r.checks().firewallOpen, true)
    assert.equal(M.nextStep(r.checks(), [], "lan").kind, "pair")
    const again = r.open()
    assert.equal(again.rc, 0, again.out)
    assert.equal(again.calls, "")
    assert.doesNotMatch(again.out, /of your own/)
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open"])
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
    assert.equal(r.checks().firewallOpen, false)
    assert.deepEqual(r.checks().openSubnets, [])
  } finally { r.done() }
})

test("firewall: the second rule fails after the first went in; the first stays on record and close removes it", () => {
  const r = firewallRig()
  try {
    const res = r.open(undefined, { fail: "allow 60000:61000" })
    assert.notEqual(res.rc, 0)
    assert.match(res.out, /Adding the Mosh rule failed, so Pocket Pair stopped/)
    assert.deepEqual(r.rules(), [SSH_RULE])
    // The Mosh line was taken back (its rule is provably not there); the SSH one stays.
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh"])
    const checks = r.checks()
    assert.equal(checks.firewallOpen, false)
    assert.deepEqual(checks.openSubnets, ["192.168.1.0/24"])
    assert.equal(M.nextStep(checks, [], "lan").label, "Open firewall for your home network")
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.equal(closed.calls, "ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp\n")
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("firewall: a ufw that fails after writing the rule keeps it on record", () => {
  const r = firewallRig()
  try {
    const res = r.open(undefined, { crash: "allow 22" })
    assert.notEqual(res.rc, 0)
    assert.deepEqual(r.rules(), [SSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh"])
    assert.equal(r.close().rc, 0)
    assert.deepEqual(r.rules(), [])
  } finally { r.done() }
})

test("firewall: when the record cannot be written, no rule is added", () => {
  const r = firewallRig()
  try {
    mkdirSync(join(r.dir, ".local/state/pocket-pair/lan-subnets"), { recursive: true })
    const res = r.open()
    assert.notEqual(res.rc, 0)
    assert.match(res.out, /Could not write ~\/\.local\/state\/pocket-pair\/lan-subnets, so the SSH rule was not added/)
    assert.equal(res.calls, "")
    assert.deepEqual(r.rules(), [])
  } finally { r.done() }
})

test("firewall: the terminal closed midway leaves every rule Pocket Pair may have added on record", () => {
  for (const [hup, rules] of [["allow 22", []], ["allow 22 after", [SSH_RULE]], ["allow 60000:61000 after", [SSH_RULE, MOSH_RULE]]]) {
    const r = firewallRig()
    try {
      const res = r.open(undefined, { hup })
      assert.equal(res.signal, "SIGHUP", hup)
      assert.deepEqual(r.rules(), rules, hup)
      const owned = r.checks().firewallRecord
      assert.equal(owned.length, 1, hup)
      for (const rule of rules) assert.ok(owned[0][rule.startsWith("allow tcp") ? "ssh" : "mosh"], hup + ": " + rule + " is on record")
      assert.equal(r.checks().firewallOpen, false, hup)
      // Close tolerates a recorded rule that never went in, and forgets it.
      const closed = r.close()
      assert.equal(closed.rc, 0, closed.out)
      assert.deepEqual(r.rules(), [], hup)
      assert.deepEqual(r.record(), [], hup)
    } finally { r.done() }
  }
  // Or the step is simply run again: what is on record is kept, the rest added.
  const r = firewallRig()
  try {
    r.open(undefined, { hup: "allow 22" })
    const again = r.open()
    assert.equal(again.rc, 0, again.out)
    assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open"])
  } finally { r.done() }
})

test("firewall: a rule of the user's own for the same subnet and port is never recorded, changed, or removed", () => {
  for (const mine of [SSH_RULE, SSH_RULE + " comment=6d696e65", "limit tcp 22 0.0.0.0/0 any 192.168.1.0/24 in",
    "allow_log tcp 22 0.0.0.0/0 any 192.168.1.0/24 in", "limit_log-all tcp 22 0.0.0.0/0 any 192.168.1.0/24 in"]) {
    const r = firewallRig({ rules: [mine] })
    try {
      const res = r.open()
      assert.equal(res.rc, 0, res.out)
      assert.match(res.out, /A firewall rule of your own for SSH from 192\.168\.1\.0\/24 is already there/, mine)
      assert.equal(res.calls, "ufw allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n", mine)
      assert.deepEqual(r.rules(), [mine, MOSH_RULE], mine)
      assert.deepEqual(r.record(), ["192.168.1.0/24 mosh", "192.168.1.0/24 open"], mine)
      assert.equal(r.checks().firewallOpen, true, mine)
      const closed = r.close()
      assert.equal(closed.rc, 0, closed.out)
      assert.equal(closed.calls, "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n", mine)
      assert.deepEqual(r.rules(), [mine], mine)
      assert.deepEqual(r.record(), [], mine)
    } finally { r.done() }
  }
  // A similar rule that ufw keeps apart (another interface, another subnet) is not the user's copy of this one.
  const r = firewallRig({ rules: ["allow tcp 22 0.0.0.0/0 any 192.168.1.0/24 in_wlan0", "allow tcp 22 0.0.0.0/0 any 192.168.10.0/24 in"] })
  try {
    assert.equal(r.open().rc, 0)
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open"])
  } finally { r.done() }
})

test("firewall: a user's rule that blocks SSH stops the step, with nothing added, recorded or marked", () => {
  for (const action of ["deny", "reject", "deny_log", "reject_log-all", "drop"]) {
    const mine = action + " tcp 22 0.0.0.0/0 any 192.168.1.0/24 in"
    const r = firewallRig({ rules: [mine] })
    try {
      const res = r.open()
      assert.notEqual(res.rc, 0, action)
      assert.match(res.out, /Your own firewall rule for SSH from 192\.168\.1\.0\/24 blocks it/, action)
      assert.equal(res.calls, "", action)
      assert.deepEqual(r.rules(), [mine], action)
      assert.deepEqual(r.record(), [], action)
      assert.equal(r.checks().firewallOpen, false, action)
    } finally { r.done() }
  }
})

test("firewall: a user's reject rule on Mosh leaves the added SSH rule recorded and closable, not marked open", () => {
  const mine = "reject udp 60000:61000 0.0.0.0/0 any 192.168.1.0/24 in"
  const r = firewallRig({ rules: [mine] })
  try {
    const res = r.open()
    assert.notEqual(res.rc, 0)
    assert.match(res.out, /Your own firewall rule for Mosh from 192\.168\.1\.0\/24 blocks it/)
    assert.deepEqual(r.rules(), [mine, SSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh"])
    assert.equal(r.checks().firewallOpen, false)
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"])
    assert.equal(r.close().rc, 0)
    assert.deepEqual(r.rules(), [mine])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("firewall: with both rules the user's own, closing only forgets the open mark and the step is offered again", () => {
  const r = firewallRig({ rules: [SSH_RULE, MOSH_RULE] })
  try {
    assert.equal(r.open().rc, 0)
    assert.deepEqual(r.record(), ["192.168.1.0/24 open"])
    assert.equal(r.checks().firewallOpen, true)
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"])
    const closed = r.close({ sudoDeny: true })
    assert.equal(closed.rc, 0, closed.out)
    assert.match(closed.out, /no rule is removed, none was Pocket Pair's/)
    assert.equal(closed.calls, "")
    assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE])
    assert.deepEqual(r.record(), [])
    assert.equal(M.nextStep(r.checks(), [], "lan").label, "Open firewall for your home network")
  } finally { r.done() }
})

test("firewall: rules that cannot be read stop the step before anything is added or recorded", () => {
  for (const how of ["missing", "sudo"]) {
    const r = firewallRig()
    try {
      if (how === "missing") rmSync(join(r.dir, "etc/ufw/user.rules"))
      const res = r.open(undefined, { sudoDeny: how === "sudo" })
      assert.notEqual(res.rc, 0, how)
      assert.match(res.out, /Could not read the firewall rules in \/etc\/ufw\/user\.rules, so SSH was not opened for 192\.168\.1\.0\/24/, how)
      assert.equal(res.calls, "", how)
      assert.deepEqual(r.record(), [], how)
    } finally { r.done() }
  }
})

test("firewall: a close stopped before any rule is removed keeps the open mark", () => {
  for (const stop of [{ sudoDeny: true }, { fail: "delete 22" }, { hup: "delete 22" }]) {
    const how = JSON.stringify(stop)
    const r = firewallRig()
    try {
      assert.equal(r.open().rc, 0)
      assert.notEqual(r.close(stop).rc, 0, how)
      assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE], how)
      assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open"], how)
      assert.equal(r.checks().firewallOpen, true, how)
      assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"], how)
    } finally { r.done() }
  }
})

test("firewall: when one delete fails, that rule stays on record and is offered again", () => {
  const r = firewallRig()
  try {
    assert.equal(r.open().rc, 0)
    const failed = r.close({ fail: "delete 60000:61000" })
    assert.notEqual(failed.rc, 0)
    assert.deepEqual(r.rules(), [MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24 mosh"])
    const checks = r.checks()
    assert.equal(checks.firewallOpen, false)
    assert.deepEqual(checks.openSubnets, ["192.168.1.0/24"])
    assert.deepEqual(M.closeFixes(checks.firewallRecord).map(f => f.id), ["fw-mosh-close"])
    // Unreadable rules: nothing is closed or forgotten.
    const blind = r.close({ sudoDeny: true })
    assert.notEqual(blind.rc, 0)
    assert.match(blind.out, /so Mosh for 192\.168\.1\.0\/24 was not closed and stays recorded/)
    assert.deepEqual(r.record(), ["192.168.1.0/24 mosh"])
    assert.equal(r.close().rc, 0)
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("firewall: two subnets are recorded side by side and both are closed", () => {
  const r = firewallRig({ rules: ["allow tcp 22 0.0.0.0/0 any 10.0.0.0/24 in"] })
  try {
    assert.equal(r.open("192.168.1.0/24").rc, 0)
    assert.equal(r.open("10.0.0.0/24").rc, 0)
    assert.deepEqual(r.record(), ["192.168.1.0/24 ssh", "192.168.1.0/24 mosh", "192.168.1.0/24 open", "10.0.0.0/24 mosh", "10.0.0.0/24 open"])
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24", "10.0.0.0/24"])
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.deepEqual(r.rules(), ["allow tcp 22 0.0.0.0/0 any 10.0.0.0/24 in"])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

// A record from before 1.2.3 is a bare subnet: it does not say whether Pocket
// Pair added either rule. Here the user's own SSH rule (with a comment) sits
// next to the Mosh rule.
const MINE_SSH = SSH_RULE + " comment=6d696e65"

test("firewall: closing a record from before 1.2.3 deletes nothing and keeps the record", () => {
  const r = firewallRig({ rules: [MINE_SSH, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    assert.deepEqual(M.closeFixes(r.checks().firewallRecord), [])
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.equal(closed.calls, "")
    assert.equal(r.sudoCalls(), "")
    assert.deepEqual(r.rules(), [MINE_SSH, MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24"])
    // What the panel reports is unchanged: open, and the close (with its choice) still offered.
    assert.equal(r.checks().firewallOpen, true)
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"])
    assert.deepEqual(M.legacySubnets(r.checks().firewallRecord), ["192.168.1.0/24"])
  } finally { r.done() }
})

test("firewall: a record from before 1.2.3, removed by choice: both rules go, then the record", () => {
  const r = firewallRig({ rules: [MINE_SSH, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    const script = M.fixScript(M.legacyRemoveFixes("192.168.1.0/24"), M.legacyRemoveHeading("192.168.1.0/24"))
    // The exact ufw delete commands are printed before anything asks for a password.
    for (const cmd of ["sudo ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp",
      "sudo ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp"]) {
      assert.ok(script.indexOf(cmd) >= 0 && script.indexOf(cmd) < script.indexOf("sudo grep"), cmd)
    }
    assert.match(script, /^echo 'Pocket Pair will remove both firewall rules for 192\.168\.1\.0\/24, as you chose:'/)
    const removed = r.removeLegacy()
    assert.equal(removed.rc, 0, removed.out)
    assert.equal(removed.calls, "ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp\n"
      + "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n")
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
    assert.deepEqual(r.checks().openSubnets, [])
    assert.equal(r.checks().firewallOpen, false)
  } finally { r.done() }
  // Only what is there is deleted: a rule already gone is skipped.
  const gone = firewallRig({ rules: [MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    const removed = gone.removeLegacy()
    assert.equal(removed.rc, 0, removed.out)
    assert.equal(removed.calls, "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n")
    assert.deepEqual(gone.record(), [])
  } finally { gone.done() }
})

test("firewall: a record from before 1.2.3, kept by choice: only the record goes, with no root and no ufw", () => {
  const r = firewallRig({ rules: [MINE_SSH, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    const kept = r.keepLegacy("192.168.1.0/24", { sudoDeny: true })
    assert.equal(kept.rc, 0, kept.out)
    assert.equal(kept.calls, "")
    assert.equal(r.sudoCalls(), "")
    assert.doesNotMatch(M.legacyKeepScript("192.168.1.0/24").replace(/echo '[^']*'/g, ""), /sudo|ufw/)
    assert.deepEqual(r.rules(), [MINE_SSH, MOSH_RULE])
    assert.deepEqual(r.record(), [])
    assert.match(kept.out, /Both rules stay in the firewall, and Pocket Pair will not remove them\./)
    assert.ok(kept.out.includes("To remove them later by hand:\n"
      + "  sudo ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp\n"
      + "  sudo ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n"), kept.out)
    // Nothing is left on record, so nothing is offered to close.
    assert.deepEqual(r.checks().openSubnets, [])
  } finally { r.done() }
})

test("firewall: after keeping, the firewall step finds both rules as the user's own and leaves them", () => {
  const r = firewallRig({ rules: [MINE_SSH, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    assert.equal(r.keepLegacy().rc, 0)
    const checks = r.checks()
    assert.equal(checks.firewallOpen, false)
    assert.equal(M.nextStep(checks, [], "lan").label, "Open firewall for your home network")
    const opened = r.run(M.nextStep(checks, [], "lan").fixes.slice(1))
    assert.equal(opened.rc, 0, opened.out)
    assert.equal(opened.calls, "")
    assert.match(opened.out, /A firewall rule of your own for SSH from 192\.168\.1\.0\/24 is already there/)
    assert.match(opened.out, /A firewall rule of your own for Mosh from 192\.168\.1\.0\/24 is already there/)
    assert.deepEqual(r.record(), ["192.168.1.0/24 open"])
    assert.equal(r.checks().firewallOpen, true)
    // Closing now only forgets the open mark; both rules stay.
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.equal(closed.calls, "")
    assert.deepEqual(r.rules(), [MINE_SSH, MOSH_RULE])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("firewall: switching to Tailscale and closing first leaves a record from before 1.2.3 to the user's choice", () => {
  const r = firewallRig({ rules: [SSH_RULE, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    const checks = r.checks()
    // The panel asks before switching whenever anything is on record ...
    assert.deepEqual(checks.openSubnets, ["192.168.1.0/24"])
    // ... and "Close the firewall, then switch" runs the ordinary close, which has nothing to delete.
    assert.deepEqual(M.closeFixes(checks.firewallRecord), [])
    assert.equal(r.close().calls, "")
    assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE])
    // In Tailscale mode the record is still there, with the choice offered.
    assert.equal(M.nextStep(r.checks(), [], "tailscale").kind, "pair")
    assert.deepEqual(M.legacySubnets(r.checks().firewallRecord), ["192.168.1.0/24"])
    assert.equal(r.removeLegacy().rc, 0)
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("firewall: a subnet with lines from before and after 1.2.3: the newer ones close as before, the older one waits", () => {
  // Pocket Pair 1.2.3 recorded the SSH rule as its own; the Mosh rule is the user's.
  const r = firewallRig({ rules: [SSH_RULE, MOSH_RULE], record: "192.168.1.0/24\n192.168.1.0/24 ssh\n192.168.1.0/24 open\n" })
  try {
    assert.deepEqual(M.closeFixes(r.checks().firewallRecord).map(f => f.id), ["fw-ssh-close", "fw-open-close"])
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.equal(closed.calls, "ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp\n")
    assert.deepEqual(r.rules(), [MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24"])
    assert.deepEqual(M.legacySubnets(r.checks().firewallRecord), ["192.168.1.0/24"])
    assert.equal(r.keepLegacy().rc, 0)
    assert.deepEqual(r.rules(), [MOSH_RULE])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
  // Keeping first forgets only the older line: what the newer lines hold as Pocket Pair's still closes.
  const k = firewallRig({ rules: [SSH_RULE, MOSH_RULE], record: "192.168.1.0/24\n192.168.1.0/24 mosh\n" })
  try {
    assert.equal(k.keepLegacy().rc, 0)
    assert.deepEqual(k.record(), ["192.168.1.0/24 mosh"])
    const closed = k.close()
    assert.equal(closed.calls, "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n")
    assert.deepEqual(k.rules(), [SSH_RULE])
    assert.deepEqual(k.record(), [])
  } finally { k.done() }
  // An older line next to a lone open mark: the mark is forgotten, no rule is removed.
  const fixes = M.closeFixes(M.parseRecord("192.168.1.0/24,192.168.1.0/24 open"))
  assert.deepEqual(fixes.map(f => f.id), ["fw-open-close"])
  assert.equal(M.fixPreview(fixes[0]), "- Forget \"192.168.1.0/24 open\" in ~/.local/state/pocket-pair/lan-subnets (no root); no rule is removed")
})

test("firewall: two subnets, one recorded before 1.2.3 and one after: only the newer one is closed", () => {
  const r = firewallRig({ rules: [SSH_RULE, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    assert.equal(r.open("10.0.0.0/24").rc, 0)
    assert.deepEqual(r.record(), ["192.168.1.0/24", "10.0.0.0/24 ssh", "10.0.0.0/24 mosh", "10.0.0.0/24 open"])
    const closed = r.close()
    assert.equal(closed.rc, 0, closed.out)
    assert.equal(closed.calls, "ufw delete allow from 10.0.0.0/24 to any port 22 proto tcp\n"
      + "ufw delete allow from 10.0.0.0/24 to any port 60000:61000 proto udp\n")
    assert.deepEqual(r.rules(), [SSH_RULE, MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24"])
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"])
  } finally { r.done() }
})

test("firewall: a remove that fails halfway keeps the older record, and the choice finishes it when repeated", () => {
  const r = firewallRig({ rules: [SSH_RULE, MOSH_RULE], record: "192.168.1.0/24\n" })
  try {
    const failed = r.removeLegacy("192.168.1.0/24", { fail: "delete 60000:61000" })
    assert.notEqual(failed.rc, 0)
    assert.deepEqual(r.rules(), [MOSH_RULE])
    assert.deepEqual(r.record(), ["192.168.1.0/24"])
    assert.equal(r.checks().firewallOpen, true)
    assert.deepEqual(r.checks().openSubnets, ["192.168.1.0/24"])
    assert.deepEqual(M.legacySubnets(r.checks().firewallRecord), ["192.168.1.0/24"])
    // Unreadable rules: nothing is removed or forgotten.
    const blind = r.removeLegacy("192.168.1.0/24", { sudoDeny: true })
    assert.notEqual(blind.rc, 0)
    assert.match(blind.out, /so SSH for 192\.168\.1\.0\/24 was not closed and stays recorded/)
    assert.deepEqual(r.record(), ["192.168.1.0/24"])
    // Removing again skips the SSH rule that is already gone.
    const again = r.removeLegacy()
    assert.equal(again.rc, 0, again.out)
    assert.equal(again.calls, "ufw delete allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n")
    assert.deepEqual(r.rules(), [])
    assert.deepEqual(r.record(), [])
  } finally { r.done() }
})

test("the choice for a record from before 1.2.3 says what is unknown, shows both rules, and names them to confirm", () => {
  const c = M.legacyChoice("192.168.1.0/24")
  assert.equal(c.notice, "An earlier version of Pocket Pair recorded 192.168.1.0/24 without noting whether it added"
    + " these two firewall rules or found them already there:")
  assert.deepEqual(c.rules, ["ufw allow from 192.168.1.0/24 to any port 22 proto tcp",
    "ufw allow from 192.168.1.0/24 to any port 60000:61000 proto udp"])
  assert.equal(c.remove, "Remove both rules…")
  assert.equal(c.keep, "Keep both rules, forget the record")
  assert.match(c.confirm, /^Remove both rules for 192\.168\.1\.0\/24 from the firewall/)
  assert.equal(c.confirmYes, "Yes, remove both rules")
  assert.notEqual(c.remove, c.confirmYes)
})

test("tailscale mode never asks for firewall changes", () => {
  const fixes = M.pendingFixes(build({ mosh: "no" }), "tailscale")
  assert.ok(!fixes.some(f => /ufw/.test(f.cmd)))
})

// ---------------------------------------------------------------- ssh gate

const conf = (...lines) => lines.join("\u001f")
const KEYONLY = conf("PasswordAuthentication no", "KbdInteractiveAuthentication no")
// Readable and complete, and provably passwords on (sshd's defaults).
const PASSWORDS = conf("Port 22", "UsePAM yes")

test("ssh policy: key-only is proven only by both password methods off", () => {
  assert.equal(M.parseSshPolicy(KEYONLY), "keyonly")
  assert.equal(M.parseSshPolicy(conf("kbdinteractiveauthentication=no", "PASSWORDAUTHENTICATION   No")), "keyonly")
  assert.equal(M.parseSshPolicy(conf("ChallengeResponseAuthentication no", "PasswordAuthentication no")), "keyonly")
  assert.equal(M.parseSshPolicy(conf("PasswordAuthentication no # no passwords", "KbdInteractiveAuthentication no")), "keyonly")
  assert.equal(M.parseSshPolicy(conf(KEYONLY, "AuthenticationMethods publickey", "PubkeyAuthentication yes")), "keyonly")
})

test("ssh policy: stock Arch/Omarchy with no hardening has passwords on", () => {
  // Defaults: PasswordAuthentication yes. Arch's 99-archlinux.conf only turns keyboard-interactive off.
  assert.equal(M.parseSshPolicy(conf("AuthorizedKeysFile .ssh/authorized_keys", "KbdInteractiveAuthentication no", "UsePAM yes")), "password")
  assert.equal(M.parseSshPolicy(conf("PasswordAuthentication yes", "KbdInteractiveAuthentication no")), "password")
  assert.equal(M.parseSshPolicy(conf("PasswordAuthentication no")), "password")
  assert.equal(M.parseSshPolicy(conf("KbdInteractiveAuthentication no")), "password")
})

test("ssh policy: the first value wins, as in sshd", () => {
  assert.equal(M.parseSshPolicy(conf("PasswordAuthentication yes", KEYONLY)), "password")
  assert.equal(M.parseSshPolicy(conf(KEYONLY, "PasswordAuthentication yes")), "keyonly")
  assert.equal(M.parseSshPolicy(conf("ChallengeResponseAuthentication yes", "KbdInteractiveAuthentication no", "PasswordAuthentication no")), "password")
})

test("ssh policy: anything it cannot prove is not key-only", () => {
  for (const text of [
    "", undefined, "   ",
    conf(KEYONLY, "PocketPairUnresolved unreadable"),
    conf(KEYONLY, "Include /etc/ssh/more.conf"),
    conf(KEYONLY, "Match Address 192.168.0.0/16", "PasswordAuthentication yes"),
    conf(KEYONLY, "Match User bob", "AuthenticationMethods password"),
    conf(KEYONLY, "AuthenticationMethods publickey,password"),
    conf(KEYONLY, "AuthenticationMethods publickey keyboard-interactive"),
    conf(KEYONLY, "AuthenticationMethods publickey:bsdauth"),
    conf(KEYONLY, "PubkeyAuthentication no"),
    conf("PasswordAuthentication maybe", "KbdInteractiveAuthentication no"),
    conf("PasswordAuthentication", "KbdInteractiveAuthentication no"),
    conf("PasswordAuthentication no extra", "KbdInteractiveAuthentication no"),
    conf("???", KEYONLY)
  ]) assert.notEqual(M.parseSshPolicy(text), "keyonly", String(text))
  // A Match block that does not touch sign-in is harmless.
  assert.equal(M.parseSshPolicy(conf(KEYONLY, "Match User git", "AllowTcpForwarding no")), "keyonly")
})

test("ssh policy: a password method named in AuthenticationMethods reads as passwords", () => {
  assert.equal(M.parseSshPolicy(conf(KEYONLY, "AuthenticationMethods password")), "password")
})

test("authorized key counts are counts or unknown, never text", () => {
  assert.equal(M.parseKeyCount("3"), 3)
  assert.equal(M.parseKeyCount("0"), 0)
  for (const v of ["unknown", "", undefined, "-1", "ssh-ed25519 AAAA", "3 keys"]) assert.equal(M.parseKeyCount(v), -1)
})

test("check output carries the ssh keys", () => {
  const raw = M.parseCheckOutput("ssh_conf=" + KEYONLY + "\nauth_keys=2\nssh_secret=x")
  assert.deepEqual(Object.keys(raw), ["ssh_conf", "auth_keys"])
  const checks = M.buildChecks({ ...ready, ...raw }, "")
  assert.deepEqual(checks.ssh, { policy: "keyonly", keyOnly: true, keys: 2, review: [] })
})

test("gate: provable passwords locks the firewall and the QR behind the key-only step", () => {
  for (const ssh_conf of [conf("KbdInteractiveAuthentication no"), conf("Port 22", "PasswordAuthentication yes"), conf("UsePAM yes")]) {
    const checks = build({ ssh_conf })
    assert.equal(checks.ssh.policy, "password")
    const step = M.nextStep(checks, [], "lan")
    assert.equal(step.kind, "fix")
    assert.equal(step.label, "Make SSH keys-only")
    assert.deepEqual(step.fixes.map(f => f.id), ["ssh-conf", "ssh-test", "ssh-verify", "ssh-reload"])
    assert.ok(!step.fixes.some(f => /ufw/.test(f.cmd)), "no firewall rule before the gate passes")
    assert.equal(M.canPair(checks, "lan"), false)
    assert.equal(M.checklist(checks, "lan").find(r => r.id === "firewall").state, "wait")
    assert.equal(M.checklist(checks, "lan").find(r => r.id === "sshauth").state, "todo")
    // Already paired phones do not skip the gate either.
    assert.equal(M.nextStep(checks, [{ id: "host_x" }], "lan").kind, "fix")
  }
})

test("gate: a Match block touching sign-in is not re-offered the same step; it asks for a manual review", () => {
  const checks = build({ ssh_conf: conf(KEYONLY, "Match Address 192.168.0.0/16", "PasswordAuthentication yes") })
  assert.equal(checks.ssh.policy, "match")
  const step = M.nextStep(checks, [], "lan")
  assert.equal(step.kind, "wait")
  assert.match(step.hint, /Match block.*never edits it/)
  assert.equal(step.fixes, undefined)
  assert.equal(M.canPair(checks, "lan"), false)
  assert.equal(M.nextStep(checks, [{ id: "host_x" }], "lan").kind, "wait")
  assert.equal(M.checklist(checks, "lan").find(r => r.id === "sshauth").detail, "Match block: review by hand")
  assert.equal(M.checklist(checks, "lan").find(r => r.id === "firewall").state, "wait")
  assert.equal(M.nextStep(checks, [], "tailscale").kind, "pair")
})

test("gate: stock defaults plus a Match block touching sign-in also ask for a manual review", () => {
  const checks = build({ ssh_conf: conf("Port 22", "Match User bob", "PasswordAuthentication yes") })
  assert.equal(checks.ssh.policy, "match")
  const step = M.nextStep(checks, [], "lan")
  assert.equal(step.kind, "wait")
  assert.equal(step.fixes, undefined)
  assert.equal(M.canPair(checks, "lan"), false)
})

test("gate: an unresolved configuration never schedules key-only setup or starting SSH", () => {
  const unresolved = {
    "nothing came back": "",
    "an unreadable Include": conf(KEYONLY, "PocketPairUnresolved unreadable /etc/ssh/extra/pp.conf"),
    "an unreadable Include, passwords on otherwise": conf(PASSWORDS, "PocketPairUnresolved unreadable /etc/ssh/extra/pp.conf"),
    "an Include into a directory this user cannot list": conf(KEYONLY, "PocketPairUnresolved hidden /etc/ssh/private/*.conf"),
    "a quoted Include": conf(KEYONLY, "PocketPairUnresolved quoting /etc/ssh/sshd_config"),
    "Includes nested too deeply": conf(KEYONLY, "PocketPairUnresolved depth /etc/ssh/sshd_config"),
    "an Include left as it was": conf(KEYONLY, "Include /etc/ssh/more.conf"),
    "an odd value": conf("PasswordAuthentication maybe", "KbdInteractiveAuthentication no")
  }
  for (const [what, ssh_conf] of Object.entries(unresolved)) {
    for (const sshd of ["inactive", "active"]) {
      const checks = build({ ssh_conf, sshd, mosh: "no" })
      assert.equal(checks.ssh.policy, "unknown", what)
      const step = M.nextStep(checks, [], "lan")
      assert.equal(step.kind, "wait", what)
      assert.equal(step.fixes, undefined, what)
      assert.match(step.hint, /will not start or reload SSH/, what)
      assert.equal(M.canPair(checks, "lan"), false, what)
      // Even asked directly, nothing starts, reloads or rewrites SSH; the unrelated mosh install may stay.
      const ids = M.pendingFixes(checks, "lan").map(f => f.id)
      assert.deepEqual(ids, ["mosh"], what)
      const row = M.checklist(checks, "lan").find(r => r.id === "sshauth")
      assert.deepEqual([row.state, row.detail], ["wait", "not verified: review by hand"], what)
      assert.equal(M.checklist(checks, "lan").find(r => r.id === "firewall").state, "wait", what)
    }
  }
  // Tailscale mode is untouched by all of this.
  assert.equal(M.nextStep(build({ ssh_conf: "" }), [], "tailscale").kind, "pair")
})

test("gate: the panel names the file or Match block to review", () => {
  const hidden = build({ ssh_conf: conf(KEYONLY, "PocketPairUnresolved unreadable /etc/ssh/extra/pp.conf") })
  assert.deepEqual(hidden.ssh.review, ["/etc/ssh/extra/pp.conf cannot be read without root."])
  assert.match(M.nextStep(hidden, [], "lan").hint, /Needs a look: \/etc\/ssh\/extra\/pp\.conf cannot be read without root\./)
  assert.match(M.nextStep(hidden, [], "lan").hint, /never edits it/)
  const dir = build({ ssh_conf: conf(KEYONLY, "PocketPairUnresolved hidden /etc/ssh/private/*.conf") })
  assert.match(dir.ssh.review[0], /\/etc\/ssh\/private\/\*\.conf, which this user cannot look inside/)
  const match = build({ ssh_conf: conf(KEYONLY, "Match Address 192.168.0.0/16", "PocketPairAt /etc/ssh/extra/pp.conf", "PasswordAuthentication yes") })
  assert.equal(match.ssh.policy, "match")
  assert.deepEqual(match.ssh.review, ["Match Address 192.168.0.0/16 (in /etc/ssh/extra/pp.conf) changes how sign-in works."])
  assert.match(M.nextStep(match, [], "lan").hint, /Needs a look: Match Address 192\.168\.0\.0\/16 \(in \/etc\/ssh\/extra\/pp\.conf\)/)
  assert.match(M.nextStep(match, [], "lan").hint, /will not start or reload SSH/)
  // A Match block that does not touch sign-in is not mentioned; control characters never reach the panel.
  assert.deepEqual(build({ ssh_conf: conf(KEYONLY, "Match User git", "AllowTcpForwarding no") }).ssh.review, [])
  const odd = M.analyzeSshConfig(conf(KEYONLY, "PocketPairUnresolved unreadable /etc/ssh/a\u001b[2Jb.conf"))
  assert.doesNotMatch(odd.review.join(""), /[^\x20-\x7e]/)
  assert.ok(M.analyzeSshConfig(conf(KEYONLY, "PocketPairUnresolved unreadable /" + "x".repeat(500))).review[0].length <= 120)
})

test("gate: key-only already proven still gets the root check before a stopped sshd is started", () => {
  const stopped = M.pendingFixes(build({ sshd: "inactive", ufw: "inactive" }), "lan")
  assert.deepEqual(stopped.map(f => f.id), ["ssh-check", "sshd"])
  assert.equal(stopped[0].cmd, VERIFY_START)
  assert.equal(M.nextStep(build({ sshd: "inactive", ufw: "inactive" }), [], "lan").label, "Set up in a terminal")
  // Nothing to start, nothing to check.
  assert.deepEqual(M.pendingFixes(build({ ufw: "inactive" }), "lan").map(f => f.id), [])
  // Tailscale mode never adds it.
  assert.ok(!M.pendingFixes(build({ sshd: "inactive" }), "tailscale").some(f => f.id === "ssh-check"))
})

test("gate: verified key-only opens the firewall step, then the QR", () => {
  const checks = build({})
  assert.equal(checks.ssh.keyOnly, true)
  assert.equal(M.nextStep(checks, [], "lan").label, "Open firewall for your home network")
  assert.equal(M.canPair(checks, "lan"), true)
  assert.equal(M.nextStep(build({ lan_subnets: "192.168.1.0/24" }), [], "lan").kind, "pair")
  assert.deepEqual(M.checklist(checks, "lan").find(r => r.id === "sshauth"), { id: "sshauth", label: "SSH sign-in", state: "ok", detail: "keys only", chip: "keys only" })
})

test("gate: ufw off still needs key-only before the QR", () => {
  const checks = build({ ufw: "inactive", ssh_conf: conf("KbdInteractiveAuthentication no") })
  assert.equal(M.nextStep(checks, [], "lan").kind, "fix")
  assert.equal(M.canPair(checks, "lan"), false)
})

test("gate: Tailscale mode is untouched", () => {
  const checks = build({ ssh_conf: "" })
  assert.equal(M.nextStep(checks, [], "tailscale").kind, "pair")
  assert.equal(M.canPair(checks, "tailscale"), true)
  assert.ok(!M.checklist(checks, "tailscale").some(r => /ssh sign-in|authorized/i.test(r.label)))
  assert.ok(!M.pendingFixes(checks, "tailscale").some(f => f.id.startsWith("ssh-")))
})

test("key-only step: exact commands, in order, and before sshd is started", () => {
  const checks = build({ ssh_conf: PASSWORDS, sshd: "inactive", mosh: "no" })
  const step = M.nextStep(checks, [], "lan")
  assert.equal(step.label, "Set up in a terminal")
  assert.deepEqual(step.fixes.map(f => f.cmd), [
    "sudo pacman -S mosh",
    'printf "%s\\n" "# Written by Pocket Pair: SSH accepts keys only. Delete this file and run sudo systemctl reload sshd to allow passwords again."'
      + ' "PasswordAuthentication no" "KbdInteractiveAuthentication no" | sudo install -Dm644 /dev/stdin ' + DROPIN,
    "sudo sshd -t || { sudo rm -f " + DROPIN + '; echo "sshd rejected its configuration. Pocket Pair removed its file and changed nothing else."; false; }',
    VERIFY + " || { sudo rm -f " + DROPIN + '; echo "sshd is not keys only after all: an earlier rule overrides the Pocket Pair file,'
      + ' AuthenticationMethods allows more, an included file could not be read, or a Match block touches sign-in.'
      + ' The file was removed and SSH was not started or reloaded. Review that yourself, or use Tailscale."; false; }',
    "{ ! systemctl is-active --quiet sshd || sudo systemctl reload sshd; }",
    "sudo systemctl enable --now sshd"
  ])
  const only = M.nextStep(build({ ssh_conf: PASSWORDS }), [], "lan")
  assert.equal(only.fixes.length, 4)
  assert.ok(only.fixes.findIndex(f => f.id === "ssh-test") < only.fixes.findIndex(f => f.id === "ssh-reload"), "validate before reload")
})

test("key-only step never edits the main sshd_config, sudoers, or limits/opens the firewall", () => {
  const all = [...M.keyOnlyFixes(), ...M.firewallFixes("192.168.1.0/24")].map(f => f.cmd).join("\n")
  assert.doesNotMatch(all.replaceAll(M.SSH_MATCH, ""), /sshd_config(?!\.d\/10-pocket-pair-keyonly\.conf)/)
  assert.doesNotMatch(all, /sudoers|ufw limit|ufw allow 22|ufw allow ssh/)
  for (const cmd of M.firewallFixes("192.168.1.0/24").map(f => f.cmd).filter(c => /ufw/.test(c))) assert.match(cmd, / from 192\.168\.1\.0\/24 /)
  assert.equal(M.SSH_DROPIN, DROPIN)
})

test("the firewall step checks sshd -T first, so stale panel state cannot open it", () => {
  const fixes = M.firewallFixes("192.168.1.0/24")
  assert.equal(fixes[0].cmd, VERIFY_FW)
  const script = M.fixScript(fixes)
  assert.ok(script.indexOf(VERIFY_FW + " && { if ") > 0)
})

test("missing authorized keys: the step says nobody can sign in until the phone pairs; counts never show keys", () => {
  const none = M.nextStep(build({ ssh_conf: PASSWORDS, auth_keys: "0" }), [], "lan")
  assert.match(none.hint, /No keys were found in ~\/\.ssh\/authorized_keys\. Unless keys come from elsewhere \(AuthorizedKeysFile, AuthorizedKeysCommand\), nobody can sign in over SSH until your phone pairs\./)
  assert.match(none.hint, /Anyone who signs in with a password today will stop being able to\./)
  assert.match(none.hint, /Sessions already open stay connected\./)
  assert.match(M.nextStep(build({ ssh_conf: PASSWORDS, auth_keys: "1" }), [], "lan").hint, /1 key is already in ~\/\.ssh\/authorized_keys and keep working\./)
  assert.match(M.nextStep(build({ ssh_conf: PASSWORDS, auth_keys: "4" }), [], "lan").hint, /4 keys are already in/)
  assert.match(M.nextStep(build({ ssh_conf: PASSWORDS, auth_keys: "unknown" }), [], "lan").hint, /could not be read/)
  // sshd is off, so no one signs in with a password today.
  assert.doesNotMatch(M.nextStep(build({ ssh_conf: PASSWORDS, auth_keys: "0", sshd: "inactive" }), [], "lan").hint, /stop being able to/)
  const rows = key => M.checklist(build({ auth_keys: key }), "lan").find(r => r.id === "sshkeys").detail
  assert.deepEqual([rows("0"), rows("3"), rows("unknown")], ["none yet", "3 already", "not counted"])
})

test("with key-only on and no authorized keys the flow goes on to pair, which adds the phone's key", () => {
  const checks = build({ auth_keys: "0", lan_subnets: "192.168.1.0/24" })
  assert.equal(M.nextStep(checks, [], "lan").kind, "pair")
})

test("fix script prints notes first and escapes quotes in what it echoes", () => {
  const script = M.fixScript([{ cmd: 'echo "it\'s"' }], "Heading", ["A note"])
  assert.match(script, /^echo 'Heading'; echo 'A note'; echo '  \$ echo "it'\\''s"'; echo; echo "it's"$/)
  const out = execFileSync("bash", ["-c", script]).toString()
  assert.equal(out, "Heading\nA note\n  $ echo \"it's\"\n\nit's\n")
})

// ------------------------------------------------- the scripts, run for real

const FAKE_BIN_SSHD_T = `#!/bin/bash
case "$1" in
  -t) exit "\${FAKE_SSHD_T_RC:-0}" ;;
  -T) cat "$FAKE_SSHD_T_OUT" ;;
esac
`

// Runs the exact key-only commands (or any chain of fixes) with a stand-in sudo
// (no privilege, paths mapped under a throwaway directory), sshd, systemctl and
// ufw. `files` are extra files under the fake /etc/ssh, `calls` is what
// systemctl and ufw were asked to do. HOME is the throwaway directory too.
function runKeyOnlyFix({ effective, testRc = 0, active = true, preexisting = false, sshdConfig = "", files = {}, fixes = M.keyOnlyFixes() }) {
  const dir = mkdtempSync(join(tmpdir(), "pp-fix-"))
  const bin = join(dir, "bin")
  const write = (name, body) => { writeFileSync(join(bin, name), body, { mode: 0o755 }) }
  try {
    mkdirSync(bin)
    mkdirSync(join(dir, "etc/ssh/sshd_config.d"), { recursive: true })
    mkdirSync(join(dir, "etc/ufw"))
    writeFileSync(join(dir, "etc/ufw/user.rules"), "*filter\n### RULES ###\n")
    writeFileSync(join(dir, "effective"), effective)
    writeFileSync(join(dir, "etc/ssh/sshd_config"), sshdConfig)
    for (const [name, body] of Object.entries(files)) {
      mkdirSync(join(dir, "etc/ssh", name, ".."), { recursive: true })
      writeFileSync(join(dir, "etc/ssh", name), body)
    }
    if (preexisting) writeFileSync(join(dir, "etc/ssh/sshd_config.d/10-pocket-pair-keyonly.conf"), "old\n")
    write("sudo", `#!/bin/bash\nshopt -s nullglob\nargs=(); for a in "$@"; do case "$a" in /etc/*) for m in ${dir}$a; do [ -e "$m" ] || [ "\${args[0]:-}" != awk ] && args+=("$m"); done;; *) args+=("$a");; esac; done\n`
      + `case "\${args[0]}" in install|rm|sshd|systemctl|ufw|bash|grep) exec "\${args[@]}";; *) echo "unexpected sudo $*" >&2; exit 99;; esac\n`)
    write("sshd", FAKE_BIN_SSHD_T)
    write("ufw", FAKE_UFW)
    write("systemctl", `#!/bin/bash\necho "systemctl $*" >> "${dir}/calls"\n`
      + `[ "$1" = is-active ] && exit ${active ? 0 : 3}\nexit 0\n`)
    const script = M.fixScript(fixes)
    let rc = 0, out = ""
    try {
      out = execFileSync("bash", ["-c", script], {
        env: { ...process.env, HOME: dir, PATH: bin + ":" + process.env.PATH, FAKE_SSHD_T_OUT: join(dir, "effective"), FAKE_SSHD_T_RC: String(testRc),
          FAKE_UFW_RULES: join(dir, "etc/ufw/user.rules"), FAKE_UFW_CALLS: join(dir, "calls") },
        stdio: ["ignore", "pipe", "pipe"]
      }).toString()
    } catch (e) { rc = e.status; out = e.stdout.toString() + e.stderr.toString() }
    const file = join(dir, "etc/ssh/sshd_config.d/10-pocket-pair-keyonly.conf")
    return {
      rc, out, exists: existsSync(file), content: existsSync(file) ? readFileSync(file, "utf8") : "",
      calls: existsSync(join(dir, "calls")) ? readFileSync(join(dir, "calls"), "utf8") : ""
    }
  } finally { rmSync(dir, { recursive: true }) }
}

const KEYONLY_T = "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods any\nport 22\n"

test("key-only fix: a Match block touching sign-in fails the check, removes only Pocket Pair's file and stops", () => {
  for (const match of ["Match Address 192.168.0.0/16\n  PasswordAuthentication yes\n", "match user bob\n  AuthenticationMethods=password\n"]) {
    const r = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig: "Port 22\n" + match })
    assert.notEqual(r.rc, 0)
    assert.match(r.out, /Match block touches sign-in/)
    assert.equal(r.exists, false)
    assert.equal(r.calls, "")
  }
  const harmless = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig: "Match User git\n  AllowTcpForwarding no\n" })
  assert.equal(harmless.rc, 0, harmless.out)
})

test("key-only fix: writes the drop-in, verifies with sshd -T, then reloads a running sshd", () => {
  const r = runKeyOnlyFix({ effective: KEYONLY_T })
  assert.equal(r.rc, 0, r.out)
  assert.match(r.content, /^# Written by Pocket Pair.*\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n$/)
  assert.equal(r.calls, "systemctl is-active --quiet sshd\nsystemctl reload sshd\n")
  assert.match(r.out, /^Pocket Pair will run:\n {2}- Write \/etc\/ssh\/sshd_config\.d\/10-pocket-pair-keyonly\.conf/)
  assert.doesNotMatch(r.out, /shopt|bash -c|printf|PocketPair/)
})

// What the panel and the terminal show before anything runs is a short list of
// steps, never the script that follows: the sshd Include/Match scan is far
// longer than the panel is wide.
const everyFix = () => {
  const checks = build({ ssh_conf: PASSWORDS, sshd: "inactive", mosh: "no" })
  const sets = [
    M.pendingFixes(checks, "lan"), M.keyOnlyFixes(), [M.sshCheckFix()], M.firewallFixes("192.168.1.0/24"),
    M.closeFixes(M.parseRecord("192.168.1.0/24 ssh,192.168.1.0/24 mosh,192.168.1.0/24 open,10.0.0.0/8")), M.tailscaleFixes({ state: "missing" }),
    M.closeFixes(M.parseRecord("192.168.100.0/24 open")),
    M.pendingFixes(build({ tailscale: "x", ts_prefs: '{"RunSSH": true}' }), "tailscale")
  ]
  return sets.flat()
}

test("preview: the key-only steps read as plain sentences, not as shell", () => {
  const lines = [...M.keyOnlyFixes(), M.sshCheckFix(), M.firewallFixes("192.168.1.0/24")[0]].map(M.fixPreview)
  assert.equal(lines.length, 6)
  for (const line of lines) {
    assert.match(line, /^- [A-Z]/)
    assert.doesNotMatch(line, /shopt|bash -c|\$\(|\[\[|\{ |\|\||&&|printf|install -D/)
  }
  assert.equal(M.fixPreview(M.keyOnlyFixes()[1]), "- Check sshd accepts it (sudo sshd -t); if not, remove the file and stop")
  assert.match(M.fixPreview(M.keyOnlyFixes()[2]), /sshd -T says keys only.*scan every file sshd includes \(as root\).*remove the file and stop/)
  assert.match(M.fixPreview(M.sshCheckFix()), /stop before SSH is started/)
  assert.match(M.fixPreview(M.firewallFixes("192.168.1.0/24")[0]), /stop before the firewall is opened/)
})

test("preview: a step without a sentence shows its short command; no line is longer than 160 characters", () => {
  assert.equal(M.fixPreview({ cmd: "sudo pacman -S mosh" }), "$ sudo pacman -S mosh")
  const fixes = everyFix()
  assert.ok(fixes.length > 15)
  for (const fix of fixes) assert.ok(M.fixPreview(fix).length <= 160, M.fixPreview(fix))
})

test("preview: the terminal prints the short steps, then runs the unchanged commands", () => {
  const fixes = M.nextStep(build({ ssh_conf: PASSWORDS }), [], "lan").fixes
  const script = M.fixScript(fixes, undefined, M.keyOnlyNotes(build({ ssh_conf: PASSWORDS })))
  const [shown, ran] = script.split("; echo; ")
  assert.ok(shown.length < 1500, "the echoed preview stays small: " + shown.length)
  assert.doesNotMatch(shown, /shopt|bash -c/)
  assert.equal(ran, fixes.map(f => f.cmd).join(" && "))
  assert.ok(ran.includes(M.SSH_MATCH), "the root scan still runs inline, from this file's fixed text")
})

test("key-only fix: a stopped sshd is not reloaded (it starts with the file later)", () => {
  const r = runKeyOnlyFix({ effective: KEYONLY_T, active: false })
  assert.equal(r.rc, 0, r.out)
  assert.equal(r.calls, "systemctl is-active --quiet sshd\n")
  assert.equal(r.exists, true)
})

test("key-only fix: an effective policy that still allows passwords removes the file, says why and never reloads", () => {
  for (const effective of [
    "passwordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods any\n",
    "passwordauthentication no\nkbdinteractiveauthentication yes\npubkeyauthentication yes\nauthenticationmethods any\n",
    "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods publickey,password\n",
    "passwordauthentication no\nkbdinteractiveauthentication no\n",
    ""
  ]) {
    const r = runKeyOnlyFix({ effective, preexisting: true })
    assert.notEqual(r.rc, 0, effective)
    assert.equal(r.exists, false)
    assert.equal(r.calls, "", "no reload")
    assert.match(r.out, /sshd is not keys only after all/)
  }
})

test("key-only fix: sshd -t failing removes the file and stops before verify and reload", () => {
  const r = runKeyOnlyFix({ effective: KEYONLY_T, testRc: 1 })
  assert.notEqual(r.rc, 0)
  assert.equal(r.exists, false)
  assert.equal(r.calls, "")
  assert.match(r.out, /sshd rejected its configuration/)
})

// The maintainer's case: the panel (a user, not root) cannot read an Include
// outside sshd_config.d, so its reading may be stale or wrong. The fix chain
// below is what it would still schedule from a stale "passwords on" reading;
// the terminal, as root, must stop before sshd is started or reloaded.
const STALE_PASSWORDS = build({ ssh_conf: PASSWORDS, sshd: "inactive", ufw: "active" })
const STALE_KEYONLY = build({ sshd: "inactive", ufw: "active" })
const PP_MATCH = "# only root can read this\nMatch Address 192.168.0.0/16\n  PasswordAuthentication yes\n"
const MAIN_WITH_EXTRA = "Include sshd_config.d/*.conf\nInclude extra/*.conf\nPort 22\n"

test("terminal: an Include outside sshd_config.d with a Match password exception stops SSH from starting or reloading", () => {
  for (const [name, fixes] of [["key-only setup", M.pendingFixes(STALE_PASSWORDS, "lan")],
      ["start only", M.pendingFixes(STALE_KEYONLY, "lan")], ["firewall only", M.firewallFixes("192.168.1.0/24")]]) {
    for (const active of [false, true]) {
      const r = runKeyOnlyFix({ effective: KEYONLY_T, active, fixes, sshdConfig: MAIN_WITH_EXTRA, files: { "extra/pp.conf": PP_MATCH, "sshd_config.d/10-pocket-pair-keyonly.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n" } })
      assert.notEqual(r.rc, 0, name)
      assert.match(r.out, /Needs a manual look: \S+\/etc\/ssh\/extra\/pp\.conf \(sign-in rule inside a Match block:\s+PasswordAuthentication yes\)/, name)
      assert.equal(r.calls, "", name + ": sshd was neither started nor reloaded, no firewall rule was added")
      assert.doesNotMatch(r.out, /unexpected sudo/, name)
    }
  }
  // Only Pocket Pair's own file is removed again; the other file stays as it was.
  const r = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig: MAIN_WITH_EXTRA, files: { "extra/pp.conf": PP_MATCH } })
  assert.equal(r.exists, false)
  assert.match(r.out, /SSH was not started or reloaded/)
})

test("terminal: a nested Include, however deep, is followed and a Match password exception is caught", () => {
  const nested = {
    "sshd_config.d/20-x.conf": "Include nested/a.conf\n",
    "nested/a.conf": "# fine so far\nInclude nested/b.conf\n",
    "nested/b.conf": "Port 22\nMATCH   address 192.168.0.0/16\n\tpasswordauthentication=yes\n"
  }
  const r = runKeyOnlyFix({ effective: KEYONLY_T, active: false, sshdConfig: "Include sshd_config.d/*.conf\n", files: nested })
  assert.notEqual(r.rc, 0)
  assert.match(r.out, /Needs a manual look: \S+\/nested\/b\.conf \(sign-in rule inside a Match block/)
  assert.equal(r.calls, "")
  // An Include inside a Match block keeps what it brings in inside that block.
  const conditional = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig: "Match User bob\n  Include extra/x.conf\n",
    files: { "extra/x.conf": "AuthenticationMethods password\n" } })
  assert.notEqual(conditional.rc, 0)
  assert.match(conditional.out, /extra\/x\.conf \(sign-in rule inside a Match block/)
  assert.equal(conditional.calls, "")
})

test("terminal: includes that cannot be followed fail closed instead of passing", () => {
  const chain = {}
  for (let i = 0; i < 18; i++) chain[`deep/${i}.conf`] = `Include deep/${i + 1}.conf\n`
  const cases = {
    "nested past sshd's limit": [{ "sshd_config": "Include deep/0.conf\n", ...chain }, /Includes nested too deeply/],
    "a quoted Include": [{ "sshd_config": 'Include "extra/pp.conf"\n' }, /quoted Include/]
  }
  for (const [what, [files, message]] of Object.entries(cases)) {
    const { sshd_config, ...rest } = files
    const r = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig: sshd_config, files: rest })
    assert.notEqual(r.rc, 0, what)
    assert.match(r.out, message, what)
    assert.equal(r.calls, "", what)
  }
})

test("terminal: a clean tree, nested includes and harmless Match blocks still pass, reload, and start a stopped sshd", () => {
  const files = {
    "sshd_config.d/10-omarchy.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
    "extra/a.conf": "Include extra/b.conf # nested\n",
    "extra/b.conf": "Match User git\n  AllowTcpForwarding no\n  ForceCommand git-shell\n",
    "extra/notes.txt": "Match all\nPasswordAuthentication yes\n"
  }
  const sshdConfig = "Include sshd_config.d/*.conf\nInclude extra/a.conf /nonexistent/*.conf\nPort 22\n"
  const reload = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig, files })
  assert.equal(reload.rc, 0, reload.out)
  assert.equal(reload.calls, "systemctl is-active --quiet sshd\nsystemctl reload sshd\n")
  // A stopped sshd whose panel reading was already key-only: checked as root, then started.
  const start = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig, files, fixes: M.pendingFixes(build({ sshd: "inactive", ufw: "inactive" }), "lan") })
  assert.equal(start.rc, 0, start.out)
  assert.equal(start.calls, "systemctl enable --now sshd\n")
  // With ufw active the whole first-run chain goes through, in order.
  const full = runKeyOnlyFix({ effective: KEYONLY_T, sshdConfig, files, fixes: M.pendingFixes(build({ sshd: "inactive" }), "lan") })
  assert.equal(full.rc, 0, full.out)
  assert.equal(full.calls, "systemctl enable --now sshd\nufw allow from 192.168.1.0/24 to any port 22 proto tcp\nufw allow from 192.168.1.0/24 to any port 60000:61000 proto udp\n")
})

test("firewall check passes only for a key-only sshd -T", () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-fw-"))
  const bin = join(dir, "bin")
  try {
    mkdirSync(bin)
    // Stand-in sudo: /etc paths map under the throwaway directory (the real host files are skipped).
    mkdirSync(join(dir, "etc/ssh/sshd_config.d"), { recursive: true })
    writeFileSync(join(dir, "etc/ssh/sshd_config"), "Port 22\n")
    writeFileSync(join(bin, "sudo"), `#!/bin/bash\nshopt -s nullglob\nargs=(); for a in "$@"; do case "$a" in /etc/*) for m in ${dir}$a; do [ -e "$m" ] && args+=("$m"); done;; *) args+=("$a");; esac; done\nexec "\${args[@]}"\n`, { mode: 0o755 })
    writeFileSync(join(bin, "sshd"), FAKE_BIN_SSHD_T, { mode: 0o755 })
    const run = effective => {
      writeFileSync(join(dir, "eff"), effective)
      try {
        // Only the first command: the ufw rules after it are never run.
        return { rc: 0, out: execFileSync("bash", ["-c", M.firewallFixes("192.168.1.0/24")[0].cmd], {
          env: { ...process.env, PATH: bin + ":" + process.env.PATH, FAKE_SSHD_T_OUT: join(dir, "eff") }, stdio: ["ignore", "pipe", "pipe"] }).toString() }
      } catch (e) { return { rc: e.status, out: e.stdout.toString() } }
    }
    assert.equal(run(KEYONLY_T).rc, 0)
    const bad = run(KEYONLY_T.replace("passwordauthentication no", "passwordauthentication yes"))
    assert.notEqual(bad.rc, 0)
    assert.match(bad.out, /firewall was not opened/)
  } finally { rmSync(dir, { recursive: true }) }
})

// scripts/read-sshd-config.sh against throwaway config trees.
function readConfig(files) {
  const dir = mkdtempSync(join(tmpdir(), "pp-ssh-"))
  try {
    for (const [name, body] of Object.entries(files)) {
      mkdirSync(join(dir, name, ".."), { recursive: true })
      writeFileSync(join(dir, name), body)
    }
    return execFileSync("bash", [join(import.meta.dirname, "../scripts/read-sshd-config.sh")], {
      env: { ...process.env, POCKET_PAIR_SSH_DIR: dir }
    }).toString().trim().split("\n").join("\u001f").replaceAll(dir, "<root>")
  } finally { rmSync(dir, { recursive: true }) }
}

test("sshd config reader expands Include in place, in sorted order, without comments", () => {
  const text = readConfig({
    "sshd_config": "# header\nInclude sshd_config.d/*.conf\n\nAuthorizedKeysFile .ssh/authorized_keys\nPasswordAuthentication yes\n",
    "sshd_config.d/99-archlinux.conf": "# arch\nKbdInteractiveAuthentication no\nUsePAM yes\n",
    "sshd_config.d/10-x.conf": "PasswordAuthentication no\n",
    "sshd_config.d/notes.txt": "PasswordAuthentication yes\n"
  })
  assert.equal(text, conf("PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM yes",
    "AuthorizedKeysFile .ssh/authorized_keys", "PasswordAuthentication yes"))
  assert.equal(M.parseSshPolicy(text), "keyonly")
})

test("sshd config reader + parser: stock Omarchy is passwords-on, hardened is key-only, odd trees are unknown", () => {
  const stock = { "sshd_config": "Include sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\n",
    "sshd_config.d/99-archlinux.conf": "KbdInteractiveAuthentication no\nUsePAM yes\n" }
  assert.equal(M.parseSshPolicy(readConfig(stock)), "password")
  assert.equal(M.parseSshPolicy(readConfig({ ...stock,
    "sshd_config.d/10-omarchy-hardening.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n" })), "keyonly")
  assert.equal(M.parseSshPolicy(readConfig({ ...stock,
    "sshd_config.d/10-pocket-pair-keyonly.conf": "# c\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n" })), "keyonly")
  // An earlier administrator rule wins over the drop-in.
  assert.equal(M.parseSshPolicy(readConfig({ ...stock,
    "sshd_config": "PasswordAuthentication yes\nInclude sshd_config.d/*.conf\n",
    "sshd_config.d/10-pocket-pair-keyonly.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n" })), "password")
  // A config without the Include never reads the drop-in.
  assert.equal(M.parseSshPolicy(readConfig({ "sshd_config": "UsePAM yes\n",
    "sshd_config.d/10-pocket-pair-keyonly.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n" })), "password")
  // No config at all, or nested includes past the limit: cannot prove anything.
  assert.equal(M.parseSshPolicy(readConfig({})), "unknown")
  assert.equal(M.parseSshPolicy(readConfig({ "sshd_config": "Include loop.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
    "loop.conf": "Include loop.conf\n" })), "unknown")
  assert.equal(M.parseSshPolicy(readConfig({ "sshd_config": 'Include "a b.conf"\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' })), "unknown")
})

test("sshd config reader leaves an unreadable include unresolved", { skip: process.getuid && process.getuid() === 0 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-ssh-"))
  try {
    writeFileSync(join(dir, "sshd_config"), "Include a.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
    writeFileSync(join(dir, "a.conf"), "x\n", { mode: 0o000 })
    const out = execFileSync("bash", [join(import.meta.dirname, "../scripts/read-sshd-config.sh")],
      { env: { ...process.env, POCKET_PAIR_SSH_DIR: dir } }).toString()
    assert.match(out, /^PocketPairUnresolved unreadable \S+\/a\.conf$/m)
    assert.equal(M.parseSshPolicy(out.split("\n").join("\u001f")), "unknown")
  } finally { rmSync(dir, { recursive: true }) }
})

// Reads a throwaway tree as this user, after `prepare(dir)` changed its modes.
function readTree(files, modes = {}) {
  const dir = mkdtempSync(join(tmpdir(), "pp-ssh-"))
  try {
    for (const [name, body] of Object.entries(files)) {
      mkdirSync(join(dir, name, ".."), { recursive: true })
      writeFileSync(join(dir, name), body)
    }
    for (const [name, mode] of Object.entries(modes)) chmodSync(join(dir, name), mode)
    return execFileSync("bash", [join(import.meta.dirname, "../scripts/read-sshd-config.sh")],
      { env: { ...process.env, POCKET_PAIR_SSH_DIR: dir } }).toString().trim().split("\n").join("\u001f").replaceAll(dir, "<root>")
  } finally {
    for (const name of Object.keys(modes)) try { chmodSync(join(dir, name), 0o755) } catch (e) { /* already gone */ }
    rmSync(dir, { recursive: true })
  }
}

const NOT_ROOT = { skip: process.getuid && process.getuid() === 0 }
const EXTRA_MAIN = "Include sshd_config.d/*.conf\nInclude extra/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"

test("sshd config reader: a Match block in an Include outside sshd_config.d is named, with its file", () => {
  const text = readTree({ "sshd_config": EXTRA_MAIN, "extra/pp.conf": PP_MATCH })
  assert.match(text, /Match Address 192\.168\.0\.0\/16\u001fPocketPairAt <root>\/extra\/pp\.conf\u001f {2}PasswordAuthentication yes/)
  const checks = build({ ssh_conf: text })
  assert.equal(checks.ssh.policy, "match")
  assert.deepEqual(checks.ssh.review, ["Match Address 192.168.0.0/16 (in <root>/extra/pp.conf) changes how sign-in works."])
  assert.equal(M.nextStep(checks, [], "lan").kind, "wait")
})

test("sshd config reader: an unreadable Include outside sshd_config.d holding a Match password exception stops the flow", NOT_ROOT, () => {
  const text = readTree({ "sshd_config": EXTRA_MAIN, "sshd_config.d/10-x.conf": "Port 22\n", "extra/pp.conf": PP_MATCH }, { "extra/pp.conf": 0o000 })
  assert.match(text, /PocketPairUnresolved unreadable <root>\/extra\/pp\.conf/)
  for (const sshd of ["inactive", "active"]) {
    const checks = build({ ssh_conf: text, sshd, ufw: "inactive" })
    assert.equal(checks.ssh.policy, "unknown")
    const step = M.nextStep(checks, [], "lan")
    assert.equal(step.kind, "wait")
    assert.match(step.hint, /<root>\/extra\/pp\.conf cannot be read without root/)
    assert.deepEqual(M.pendingFixes(checks, "lan"), [])
  }
})

test("sshd config reader: an Include into a directory this user cannot list is unresolved, not empty", NOT_ROOT, () => {
  const tree = { "sshd_config": EXTRA_MAIN, "extra/pp.conf": PP_MATCH }
  const text = readTree(tree, { "extra": 0o000 })
  assert.match(text, /PocketPairUnresolved hidden <root>\/extra\/\*\.conf/)
  assert.equal(build({ ssh_conf: text }).ssh.policy, "unknown")
  const noList = readTree(tree, { "extra": 0o311 })
  assert.match(noList, /PocketPairUnresolved hidden/)
  assert.equal(build({ ssh_conf: noList }).ssh.policy, "unknown")
  // A directory the pattern names that is behind an unsearchable parent is hidden too.
  const parent = readTree({ "sshd_config": "Include deep/extra/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", "deep/extra/pp.conf": PP_MATCH }, { "deep": 0o000 })
  assert.match(parent, /PocketPairUnresolved hidden <root>\/deep\/extra\/\*\.conf/)
})

test("sshd config reader: an Include whose directory is simply absent or empty stays resolved", () => {
  const main = "Include sshd_config.d/*.conf\nInclude extra/*.conf missing/one.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
  for (const files of [{ "sshd_config": main }, { "sshd_config": main, "sshd_config.d/notes.txt": "x\n", "extra/.keep": "" }]) {
    const text = readTree(files)
    assert.equal(text, KEYONLY, "no unresolved lines")
    assert.equal(build({ ssh_conf: text }).ssh.policy, "keyonly")
  }
})

// Where the machine has a real sshd, its own -T must agree with the panel's reading.
let realSshd = false
try { execFileSync("sshd", ["-V"], { stdio: "ignore" }); realSshd = true } catch (e) { realSshd = e.code !== "ENOENT" }

test("a real sshd -T agrees: the drop-in's contents give exactly the four lines the check counts", { skip: !realSshd }, () => {
  const dir = mkdtempSync(join(tmpdir(), "pp-real-"))
  try {
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "hostkey")])
    mkdirSync(join(dir, "d"))
    const dropin = execFileSync("bash", ["-c", M.keyOnlyFixes()[0].cmd.replace(/^(.*?) \| sudo install.*$/, "$1")]).toString()
    const effective = d => {
      writeFileSync(join(dir, "sshd_config"), `HostKey ${dir}/hostkey\nInclude ${dir}/d/*.conf\n`)
      return execFileSync("sshd", ["-T", "-f", join(dir, "sshd_config")]).toString()
    }
    const count = out => out.split("\n").filter(l => /^((passwordauthentication|kbdinteractiveauthentication) no|pubkeyauthentication yes|authenticationmethods (any|publickey))$/i.test(l)).length
    assert.notEqual(count(effective()), 4, "stock sshd allows passwords")
    writeFileSync(join(dir, "d/10-pocket-pair-keyonly.conf"), dropin)
    assert.equal(count(effective()), 4)
  } finally { rmSync(dir, { recursive: true }) }
})

// ---------------------------------------------------------------- panel words

// The home-network note exactly as the panel showed it before it moved to the
// Details page, written out so the move cannot change a word of it.
const HOME_NOTE = "Home network works on the same Wi-Fi only. It opens SSH to your local network only (192.168.1.0/24),"
  + " never to everyone, and only once SSH is verified to accept keys only (never passwords). If Pocket Pair cannot read or"
  + " verify all of your SSH configuration, it stops and does not start or reload SSH. For access from anywhere, use Tailscale."
const MATCH_PASSWORDS = conf("Port 22", "Match Address 192.168.1.0/24", "PasswordAuthentication yes")
const view = (checks, mode, hosts = []) => {
  const step = M.nextStep(checks, hosts, mode)
  return { step, summary: M.stepSummary(step, checks, mode), details: M.stepDetails(step, checks, mode) }
}

test("summary: every step is a short title and one sentence", () => {
  const cases = [
    [build({ hook_path: "" }), "tailscale", "Install the Moshi helper"],
    [build({ ts_status: "", ts_bin: "" }), "tailscale", "Connect with Tailscale"],
    [build({ ssh_conf: PASSWORDS }), "lan", "SSH still accepts passwords"],
    [build({}), "lan", "Open SSH to this Wi-Fi"],
    [build({ mosh: "no" }), "tailscale", "Finish setup"],
    [build({ lan_routes: "[]" }), "lan", "Waiting for a home network"],
    [build({ ssh_conf: MATCH_PASSWORDS }), "lan", "SSH needs a look by hand"],
    [build({}), "tailscale", "Ready to pair"],
    [build({ lan_subnets: "192.168.1.0/24" }), "lan", "Ready to pair"]
  ]
  for (const [checks, mode, title] of cases) {
    const { summary } = view(checks, mode)
    assert.equal(summary.title, title)
    assert.ok(summary.glyph.length > 0, title)
    assert.ok(summary.line.length > 0 && summary.line.length <= 130, summary.line)
  }
  assert.equal(view(build({}), "tailscale", [{ id: "host_a" }]).summary.title, "Paired")
})

test("summary: the key-only sentence counts existing keys and says when the terminal does more", () => {
  const line = over => view(build({ ssh_conf: PASSWORDS, ...over }), "lan").summary.line
  assert.equal(line({}), "Turn them off so only keys can sign in. Your 2 existing keys keep working.")
  assert.equal(line({ auth_keys: "1" }), "Turn them off so only keys can sign in. Your 1 existing key keeps working.")
  assert.equal(line({ auth_keys: "0" }), "Turn them off so only keys can sign in.")
  assert.match(line({ mosh: "no", sshd: "inactive" }), /The same terminal sets up what else is missing\.$/)
  assert.match(view(build({}), "lan").summary.line, /^Only devices on 192\.168\.1\.0\/24 can reach SSH and Mosh/)
})

test("details: the key-only step keeps its notes, the home-network note and the terminal's lines word for word", () => {
  const checks = build({ ssh_conf: PASSWORDS })
  const { step, details } = view(checks, "lan")
  assert.equal(step.label, "Make SSH keys-only")
  assert.deepEqual(details.runs, step.fixes.map(M.fixPreview))
  assert.deepEqual(details.why, [step.notes.join(" "), HOME_NOTE])
  assert.equal(details.whyTitle, "WHY KEYS ONLY")
  assert.equal(details.sudo, true)
  assert.equal(details.undo, "To undo it: sudo rm " + DROPIN + " && sudo systemctl reload sshd")
  // The terminal prints the same lines before it asks for the password.
  const script = M.fixScript(step.fixes, "Pocket Pair will run:", step.notes)
  for (const line of details.runs) assert.ok(script.includes("echo '  " + line + "'"), line)
})

test("details: firewall, Tailscale and review steps say what runs and why", () => {
  const firewall = view(build({}), "lan")
  assert.equal(firewall.step.label, "Open firewall for your home network")
  assert.deepEqual(firewall.details.runs, firewall.step.fixes.map(M.fixPreview))
  assert.deepEqual(firewall.details.why, [HOME_NOTE])
  assert.equal(firewall.details.whyTitle, "HOME NETWORK")
  assert.equal(firewall.details.sudo, true)
  assert.equal(firewall.details.undo, "")

  const tailscale = view(build({ ts_status: "", ts_bin: "" }), "tailscale")
  assert.deepEqual(tailscale.details.runs, [
    "$ sudo pacman -S tailscale", "$ sudo systemctl enable --now tailscaled", "$ sudo tailscale up"
  ])
  assert.deepEqual(tailscale.details.why, ["Recommended: reach this machine from anywhere, with no firewall changes."])
  assert.equal(tailscale.details.whyTitle, "WHY")

  const review = view(build({ ssh_conf: MATCH_PASSWORDS }), "lan")
  assert.equal(review.step.kind, "wait")
  assert.deepEqual(review.details.runs, [])
  assert.equal(review.details.sudo, false)
  assert.deepEqual(review.details.why, [review.step.hint, HOME_NOTE])
  assert.match(review.details.why[0], /Needs a look: Match Address 192\.168\.1\.0\/24/)
  assert.equal(review.details.whyTitle, "WHAT TO CHECK")
})

test("details: no network yet shows its message once; install, ready and paired have nothing to add", () => {
  const waiting = view(build({ lan_routes: "[]" }), "lan")
  assert.equal(waiting.summary.line, waiting.step.hint)
  assert.deepEqual(waiting.details.why, [M.homeNetworkNote(build({ lan_routes: "[]" }))])
  assert.match(waiting.details.why[0], /your local network only, never to everyone/)
  const empty = { runs: [], sudo: false, whyTitle: "WHY", why: [], undo: "" }
  assert.deepEqual(view(build({ hook_path: "" }), "tailscale").details, empty)
  assert.deepEqual(view(build({}), "tailscale").details, empty)
  assert.deepEqual(view(build({}), "tailscale", [{ id: "host_a" }]).details, empty)
  assert.deepEqual(view(build({ lan_subnets: "192.168.1.0/24" }), "lan").details, { ...empty, whyTitle: "HOME NETWORK" })
})

test("home-network note and network line", () => {
  assert.equal(M.homeNetworkNote(build({})), HOME_NOTE)
  assert.equal(M.networkLine(build({}), "lan"), "Home network · 192.168.1.0/24")
  assert.equal(M.networkLine(build({ lan_routes: "[]" }), "lan"), "Home network · not found")
  assert.equal(M.networkLine(build({}), "tailscale"), "Tailscale · 100.64.0.1")
  assert.equal(M.networkLine(build({ ts_status: "", ts_bin: "" }), "tailscale"), "Tailscale · not installed")
  assert.equal(M.networkLine(build({ ts_status: status("Stopped") }), "tailscale"), "Tailscale · not connected")
})

test("chips: every check has a short label; SSH sign-in keeps the words the README quotes", () => {
  for (const mode of ["tailscale", "lan"]) {
    for (const over of [{}, { hook_path: "", mosh: "no", sshd: "inactive" }, { ssh_conf: PASSWORDS, auth_keys: "0" }]) {
      for (const row of M.checklist(build(over), mode)) {
        assert.equal(typeof row.chip, "string", row.id)
        assert.ok(row.chip.length > 0 && row.chip.length <= 28, row.chip)
      }
    }
  }
  const chip = (id, over, mode = "lan") => M.checklist(build(over), mode).find(r => r.id === id).chip
  assert.deepEqual(
    [chip("sshauth", {}), chip("sshauth", { ssh_conf: PASSWORDS }), chip("sshauth", { ssh_conf: MATCH_PASSWORDS }), chip("sshauth", { ssh_conf: "" })],
    ["keys only", "passwords on", "Match block: review by hand", "not verified: review by hand"])
  assert.deepEqual([chip("sshkeys", { auth_keys: "1" }), chip("sshkeys", { auth_keys: "3" }), chip("sshkeys", { auth_keys: "0" }), chip("sshkeys", { auth_keys: "unknown" })],
    ["1 key", "3 keys", "no keys yet", "keys not counted"])
  assert.deepEqual([chip("firewall", {}), chip("firewall", { lan_subnets: "192.168.1.0/24" }), chip("firewall", { ufw: "inactive" })],
    ["firewall closed", "firewall open", "no firewall"])
  assert.deepEqual([chip("tsssh", {}, "tailscale"), chip("tsssh", { ts_prefs: '{"RunSSH": true}' }, "tailscale")],
    ["Tailscale SSH off", "Tailscale SSH on"])
})

