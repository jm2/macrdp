# jm2/macrdp — login-window (CRD-equivalent) access for macrdp

Handoff plan for coding-agent sessions working in **jm2/macrdp**, a development fork of
[clintcan/macrdp](https://github.com/clintcan/macrdp). Read this whole file, then upstream's
`CLAUDE.md`, `docs/architecture.md`, `docs/conventions.md` and `docs/macos-gotchas.md`, before
writing code.

This replaces the earlier from-scratch `macrdp-PLAN.md`.

> Fork-only file: `docs/fork/` and `spikes/` live on the fork's `feat/*` branches and are
> never part of an upstream PR.
>
> **Target platform (decided 2026-11-24):** macOS **27.2.1 on Apple silicon** (mbp16-m1max)
> is the real-world target. Spikes and live verification run there; behaviour on macOS 26
> and 15 is *inferred* from it (API availability, Apple's release notes), not tested, unless
> a spike turns up a version-specific dependency. Where this plan says "macOS 15 and 26",
> read "macOS 27, with 26/15 inferred".

---

## 0. Handoff prompt (paste into the first session)

> You are working in `~/macrdp`, a fork of clintcan/macrdp (a Rust + IronRDP RDP server for
> macOS). The goal is **Chrome Remote Desktop-equivalent access**: an RDP client can reach the
> Mac at the **login window after a reboot or logout**, and the user authenticates to macOS
> **only through Apple's own login window and lock screen**, never through a macrdp password
> prompt. The fork is a **staging area for upstream PRs, not a hard fork**: every change must
> be opt-in, byte-identical when off, and follow upstream's `docs/conventions.md`. Start at
> the first unchecked item in §6. Phase 0 is a feasibility gate: do not start Phase 2 until
> Phase 0's results are written up and discussed upstream on issue #237. Update §11 at the
> end of each session.

---

## 1. Goals and non-goals

**Goals, in priority order**
1. **No macOS account password stored or prompted for by macrdp.** NLA gates the network with
   a separate RDP access credential, and macOS authentication happens only in Apple's UI.
2. **Login-window access:** connect after a reboot (once FileVault is unlocked) or logout,
   see the real login window, and log in from the client.
3. **Follow the console:** login, logout and fast user switching move the client to the
   right session with at most a quick automatic reconnect.
4. *(Lower priority)* **Multi-monitor**, by fixing IronRDP upstream.

**Non-goals**
- Pre-boot FileVault access *from macrdp itself*: nothing of macrdp runs before the data
  volume is unlocked. Reboots with FileVault on are handled by the paths in §3a (Apple's SSH
  unlock on macOS 26 + Apple silicon; `authrestart` elsewhere), never by macrdp handling
  the FileVault password.
- Separate concurrent GUI sessions (a macOS limit, as upstream already notes).
- Replacing upstream's default "authenticate against your Mac account" mode. The new mode
  is an alternative alongside it.

## 2. What upstream does today (verified 2026-11-24, upstream f46bfd9 / v0.10.10)

| Area | Current behaviour | Where |
|---|---|---|
| Auth | PAM `checkpw` validates the Mac password at startup; that same password becomes IronRDP's static `Credentials`, which every client must match through CredSSP/NLA | `src/auth.rs` |
| Password prompt | The tray app prompts for the macOS account password in its own dialog and stores it in the login Keychain | `gui/Sources/macrdptray/main.swift` (`promptAndStorePassword`), `gui/README.md` |
| Auto-unlock | `--auto-unlock` types the stored password into the lock screen as per-keycode events | `src/main.rs` (`attempt_auto_unlock`), `docs/known-quirks.md` |
| Lock screen input | **Works:** the in-session lock screen accepts `CGEventPost` from a process holding the Accessibility grant (live-verified upstream) | `docs/known-quirks.md` |
| Login window input | **Documented as blocked**, but only from a *user-session* process: "no Accessibility grant exists yet to attach to" | `docs/macos-gotchas.md`, `docs/known-quirks.md` |
| Process model | Single process; one user LaunchAgent; `--fork-workers` was removed | `docs/architecture.md` |
| Reconnect | Server Auto-Reconnect Cookie is sent, and mstsc auto-reconnects | IronRDP divergence (13), upstreamed |

Two consequences:
- **Goal 1 is mostly achievable inside the user session today.** Lock screen typing already
  works, so a remote user can type their own password at the real lock screen. The stored
  password exists only because CredSSP needs a known credential, and for auto-unlock.
- **Goal 2 needs a process in the LoginWindow context.** Upstream's "blocked" finding doesn't
  cover that case, and that's what Phase 0 tests.

**Upstream since then (checked 2026-11-25, upstream 132ebdf / v0.11.2):** multi-monitor
sessions (`--multi-monitor`, experimental: one virtual display and one H.264 stream per client
monitor; refused with the headless modes, `VD_HIDPI` and `--no-client-resolution`), network
auto-detect on by default, `--restore-windows-on-disconnect` in plain `--virtual-display` mode,
a USB redirection fix, and an IronRDP fork pin of `f2c42733` (multi-monitor and USB commits
only; nothing in credentials, NLA or takeover). The table above still holds. Upstream's agreed
next steps (TODO, 2026-11-26) include making the virtual display main only while a client is
connected (a per-session `--make-primary`); see §10a for why that matters here.

## 3. Target UX: the "front door" model

1. **Network gate:** the client authenticates with NLA using an **RDP access credential**: a
   username plus a random secret generated by `macrdp credential rotate`, shown once, stored
   in a dedicated Keychain item. It is never the Mac password, so leaking it gives an attacker
   a lock screen, not your account.
2. **macOS authentication:** the client then sees whatever the console shows, and macOS's own
   UI does the authentication:
   - **Logged in:** the desktop.
   - **Locked:** the real lock screen; the remote user types their password.
   - **Logged out or rebooted:** the real login window.
3. **Never:** a macrdp dialog asking for the Mac password, a stored Mac password, or
   auto-unlock. `--auto-unlock` refuses to start in this mode.

This mirrors CRD on macOS (a PIN, then the OS's own login).

## 3a. Reboots and FileVault

The RDP session itself never survives a reboot; the client reconnects to the login window
afterwards, as with Windows.

| Setup | After a reboot | How |
|---|---|---|
| FileVault off | RDP straight to the login window, nobody logged in | The broker (LaunchDaemon) and the LoginWindow instance start at boot (Phase 2) |
| **FileVault on, macOS 26+, Apple silicon** | **Two steps, fully remote** | (1) SSH in and unlock FileVault with Apple's built-in pre-boot SSH unlock (System Settings › General › Sharing › Remote Login on); (2) the Mac finishes booting, the broker and LoginWindow instance start, and you RDP to the login window and log in |
| FileVault on, macOS 15 or Intel | Planned reboots only | `sudo fdesetup authrestart` before rebooting; after an unplanned reboot (power loss) someone must unlock at the Mac |

Rules for the macOS 26 path:
- **The Mac password still goes only to Apple:** to Apple's SSH unlock, then to Apple's
  login window (typed over RDP). macrdp must not automate, script or store either step.
  At most, docs and `macrdp doctor` explain the flow.
- **Network before unlock:** Apple supports Ethernet, or Wi-Fi only on a previously joined
  open or WPA2-Personal (PSK) network. Recommend Ethernet for headless Macs; WPA2/3-Enterprise
  and WPA3-only networks won't work pre-unlock.
- **Remote Login stays on** after unlock. It's an Apple service and has its own attack
  surface, so document reaching both SSH and RDP only over a VPN or Tailscale.
- **Known risk to check:** some users report Tahoe with FileVault not bringing the network up
  until a user logs in. Phase 0 must confirm the network stays up between the SSH unlock and
  the login window, so the broker can accept the RDP connection.
- **Unknown to check:** whether the SSH unlock lands at the login window or logs the
  unlocking user straight in. Either is fine (the broker routes to whichever instance owns
  the console), but the docs must say which.

## 4. Architecture: two options, light preferred

### Option L (preferred): a root broker that hands over connections, plus macrdp instances per session

```
client ──TCP──▶ macrdp-broker (root LaunchDaemon; accept() only, never parses RDP)
                   │ hands over the accepted socket (SCM_RIGHTS) to the console owner's instance
     ┌─────────────┴──────────────┐
     ▼                            ▼
 macrdp (LoginWindow context)   macrdp (user Aqua session — today's process)
 /Library/LaunchAgents plist    same plist, LimitLoadToSessionType = [LoginWindow, Aqua]
```

- **Broker:** watches `State:/Users/ConsoleUser` and passes each accepted TCP connection to
  the registered instance for the current console session.
- **Console switch (login, logout, fast user switch):** the broker tells the old instance to
  end its session with a reconnect-friendly disconnect. The client auto-reconnects and the new
  connection goes to the new session's instance. That's one brief reconnect, the same UX CRD has.
- **The root process never parses untrusted input.** It only accepts connections and passes
  them on. TLS, CredSSP and RDP stay in the unprivileged instances.
- **Each instance stays single-process,** matching upstream's architecture.

**Upstream changes Option L needs (each a small, opt-in PR):**
1. `--auth access-credential` (Phase 1; useful without the broker).
2. `--listen-from-broker <socket>`: receive accepted sockets from the broker instead of binding
   a port. Similar in spirit to launchd socket activation.
3. `--loginwindow-mode`: no tray app, no login Keychain, no PAM; capture and input paths that
   work in the LoginWindow context (whatever Phase 0 proves).
4. "Session moving": a graceful disconnect that clients treat as a reconnect.

**Finding (2026-11-24): IronRDP already has the seams for hooks 2 and 4.** Upstream
`ironrdp-server` (and the clintcan fork macrdp pins) has `RdpServer::serve(&mut impl
ConnectionSource)`, documented for "an embedder that accepts connections itself … sockets
handed over by the service manager"; `run` is just `serve` over a bound TCP socket. So
`--listen-from-broker` is a macrdp-only `ConnectionSource` that receives fds over a Unix
socket (SCM_RIGHTS), with no IronRDP divergence. It also has `ServerRedirectionHandle::redirect
(ServerRedirectionPdu)` ("the client reconnects to the target the PDU describes, as it would for
an RD Connection Broker"), plus `ErrorInfoDisconnectHandle`. Session moving can therefore try a
Server Redirection PDU pointing back at the broker's address before falling back to a plain
disconnect + auto-reconnect. Spike C should measure both with each client. macrdp uses none of
these today.

The broker, its launchd plists and the installer changes are a separate package: either
`packaging/system-mode/` upstream, or a companion repo `jm2/macrdp-system` if upstream
prefers to keep root code out of tree.

### Option H (not recommended): the broker owns the RDP connection

The broker keeps the client connection across switches and the instances become media/input
providers; my earlier from-scratch design. It avoids the reconnect, but it reverses upstream's
single-process model and puts protocol parsing in a root process. It would likely be rejected
upstream and turn into a hard fork. Consider it only if Option L's reconnect proves unusable
with real clients.

## 5. Security requirements

- **Broker:** no TLS, no PDU parsing, no Keychain access. It accepts only from configured bind
  addresses, keeps a per-IP connection rate limit, and passes sockets only to instances whose
  audit token matches macrdp's code-signing requirement.
- **Access credential:** generated with ≥128 bits of entropy, stored so both instances can
  read it (Phase 0 decides how: a System-keychain item, or a root-owned file whose contents the
  broker hands over at instance registration). Rotatable; old one invalid immediately.
- **Upstream protections stay on:** the existing `auth_guard` (rate limit, lockout, audit log)
  applies to access-credential failures too.
- **Passwords typed at the lock screen or login window are never logged.** Input logging must
  stay off for those surfaces. Audit `RUST_LOG=debug` paths.
- **The access credential plus a console that's left logged in** means the desktop is
  reachable without the Mac password, exactly as in upstream's default mode. Document that
  `--lock-on-disconnect` is the recommended pairing.

## 6. Phases

### Phase 0 — Fork setup and feasibility gate (≈1–1.5 weeks)
- [x] Fork to `jm2/macrdp`; `upstream` remote; keep `main` == upstream `main`; work on
      `feat/*` branches rebased on upstream at least weekly. CI as upstream.
      *(2026-11-24: fork and `upstream` remote in place, `main` == upstream f46bfd9, Actions
      enabled on the fork with upstream's workflows unchanged.)*
- [ ] **Spike B1 — LoginWindow capture:** a minimal signed binary launched by a
      `/Library/LaunchAgents` plist with `LimitLoadToSessionType = LoginWindow`, on macOS 27
      (26/15 inferred). Which capture path works there: ScreenCaptureKit, `CGDisplayStream`, or
      `CGWindowListCreateImage`? Record the running uid and how TCC treats it.
      *(Probe built: `spikes/loginwindow-probe/`. Not yet run in a login-window session.)*
- [ ] **Spike B2 — LoginWindow input:** from the same agent, can `CGEventPost` type into the
      login window's username/password fields and press Return? Also test after a fast user
      switch to the login window.
      *(Same probe: automatic net-zero type/erase per tap, plus `ctl.sh` for Return.)*
- [ ] **Spike B3 — fallback input,** only if B2 fails: a virtual HID keyboard (the
      Karabiner-DriverKit-VirtualHIDDevice approach). Does it reach the login window? Record
      the entitlement and distribution implications. Its own DriverKit extension needs an Apple
      entitlement; reusing pqrs's signed one means users install it separately.
- [ ] **Spike C — handover and reconnect:** a root daemon passes an accepted socket to the user
      instance and to the LoginWindow instance. Measure the server-initiated reconnect on a
      console switch with mstsc (antec-win), Windows App (macOS), FreeRDP 3, and Transom.
      *(In progress: branch `spike/broker-handover` (24c5719), see its
      `spikes/broker-handover/README.md`. User-space prototype: `--listen-from-broker` over
      `serve(ConnectionSource)` with no IronRDP change, a toy stdlib broker, two instances
      sharing one access credential. FreeRDP 3.33.1, 2026-11-26: a Server Redirection PDU
      (target address only) moved the session to the new instance in 17 ms, re-authenticated
      with the client's own credentials; a plain drop moved it in 32 ms via auto-reconnect;
      Set Error Info ended it with no reconnect. The 2026-11-25 numbers (4.25 s, "stalls
      while locked") were the `replayd` eviction in §10a, not the lock. Next: mstsc, Windows
      App and Transom through the broker; locked-Mac re-run.)*
- [ ] **Spike D — FileVault on macOS 27 (Apple silicon):** on mbp16-m1max (FileVault on,
      Remote Login on) or a FileVault-on guest, reboot, then SSH-unlock. Record: (1) whether the network
      stays up after unlock with nobody logged in, on Ethernet and on WPA2-Personal Wi-Fi;
      (2) whether the Mac lands at the login window or logs the unlocking user in; (3) whether
      the LoginWindow agent starts and can capture and inject input; (4) time from SSH unlock
      to "broker accepting connections". Note: Virtualization.framework guests may not support
      the pre-boot SSH unlock; confirm, and fall back to real hardware if not.
- [ ] **Spike E — permissions across reboots:** do the LoginWindow binary's Screen Recording and
      Accessibility grants survive reboots and a macOS point update? Does macOS 15+'s periodic
      screen-recording re-approval prompt apply to it? Nobody can click that prompt at the login
      window. If it applies, document the MDM `forceBypassScreenCaptureAlert` key as a
      requirement for headless use, and make `macrdp doctor` warn about it.
- [ ] Write `docs/fork/0001-loginwindow-feasibility.md` with results, the exact plists and
      install paths, and per-macOS-version notes.
- [ ] **Talk to upstream:** post the results and Option L on issue #237 (or a discussion) and
      get the maintainer's view before Phase 2.
- **Go/no-go:** Phase 2 proceeds only if B1 works and either B2 or B3 works. If neither, the
  login window really is out of reach: stop after Phase 1 and say so on #237.

### Phase 1 — Access-credential mode (≈1–2 weeks; independent of Phase 0's outcome)
- [x] `--auth access-credential` (config `AUTH_MODE=access-credential`): skip the PAM check;
      IronRDP `Credentials` come from the access credential. Default stays `account`.
      *(Branch `feat/access-credential` e3ecc4e: bd122dc, rebased 2026-12-09 onto upstream
      762d4c1 (v0.17.0), plus lock at sign-in; earlier 7938703 on f5ffcb3, e461812 on 132ebdf, first cut 033b5ad off
      f46bfd9. Plus a
      `CredentialValidator` against the current secret: see §11, session 2.)*
- [x] `macrdp credential rotate|show-username|status`; random secret shown once; Keychain item
      separate from anything the account-password flow uses. *(Service `macrdp-access`;
      140-bit secret; stored via `security -i` on stdin; rotation applies within ~2 s through
      a stamp file, no restart.)*
- [x] Tray: in this mode, replace "Set Account Password…" with "Access credential…" (rotate,
      copy once). No Mac-password prompt anywhere in this mode. *(Builds with Xcode 27.2
      (2026-11-26), with the same two warnings as upstream `main`; not yet clicked through,
      which needs an install of the fork build.)*
- [x] `--auto-unlock` hard-errors in this mode, with a message explaining why.
- [x] Lock at sign-in: the validator locks the Mac and waits for macOS to confirm before
      accepting the right secret; `--virtual-display` refused in this mode (§10a, "The access
      credential reached the desktop"). *(e3ecc4e, 2026-12-09; tests against a stand-in Mac,
      mutation-checked; not yet live.)*
- [ ] Live-verify: lock, reconnect, and type the password at the lock screen from mstsc and
      Transom (non-US layout too, given upstream's keymap notes).
      *(2026-11-26: fork build e461812 installed as the LaunchAgent on port 3389, mirror-primary.
      First real-client sign-in with the access credential: Windows App for Android (build
      79461) over the LAN, NLA, a 10-minute session on the legacy bitmap path at 1080×2240.
      Locked during a session and unlocked at the real lock screen from the phone, twice. The
      phone's keyboard offered autocomplete in the password field (§10a). Still to do:
      lock at sign-in on the installed build (an unlocked Mac locks before the session shows;
      time to confirm), whether the clipboard or audio reach a client at the lock screen,
      mstsc and Transom, rotation while connected, non-US layout. Lock-on-disconnect is out:
      it needs a virtual-display mode, now refused in this mode.)*
- [x] Docs: README section, `docs/configuration.md`, security trade-offs; the README "Recent
      releases" convention from upstream's `CLAUDE.md`. *(README, configuration, cli,
      features, architecture, gotchas, known-quirks, config.env.example. "Recent releases" is
      updated at a release cut, so not in this PR.)*
- [ ] Open the upstream issue first: upstream's CONTRIBUTING.md (2026-12-04) asks for an issue
      describing the approach before any feature PR. Draft:
      `docs/fork/upstream-issue-access-credential.md`, posted only once John-Michael approves it.
- [ ] Open the upstream PR. *(Only after John-Michael reviews and approves it. CI runs on a
      fork-internal draft, jm2/macrdp#1 (base `jm2:main` == upstream `main`), opened
      2026-11-27; it is not for merging. The fork's Actions have never run: workflows need
      enabling once at github.com/jm2/macrdp/actions. CONTRIBUTING.md also wants the PR
      description as Issue / Steps / Expected / Actual / Fix / Testing, naming untested clients,
      and the checks run with `--locked`.)*
- **DoD:** a fresh install in this mode never asks for or stores the Mac password, and a remote
  user unlocks via the real lock screen.

### Phase 2 — Broker and LoginWindow instance (≈3–5 weeks; after the go decision)
- [ ] `macrdp-broker`: a small binary that accepts connections and hands them over with
      audit-token validation; console tracking; instance registry.
- [ ] Upstream hooks: `--listen-from-broker`, `--loginwindow-mode`, and the session-moving
      disconnect, each a separate PR.
- [ ] Packaging: a signed `.pkg` "system mode" that installs the LaunchDaemon and the
      `/Library/LaunchAgents` plist (LoginWindow + Aqua), migrates from the existing per-user
      LaunchAgent install, and ships an uninstaller. TCC onboarding for the LoginWindow binary.
- [ ] Scenario test: reboot (FileVault off, or `authrestart`) → connect → log in at the login
      window → land in the user session after one reconnect → lock → unlock at the lock screen
      → log out → back at the login window. All from the client.
- [ ] Scenario test, **FileVault on (macOS 26, Apple silicon):** cold reboot (also simulate
      power loss) → SSH-unlock FileVault → RDP to the login window (or the user session, per
      Spike D) → continue as in the scenario above. Run on Ethernet and on WPA2-Personal Wi-Fi.
- [ ] `macrdp doctor` (system mode) reports FileVault state, Remote Login state, the network
      type (with a warning for unsupported pre-unlock Wi-Fi), and the screen-recording approval
      state. Docs: a "Headless Macs and reboots" page covering §3a.
- **DoD:** both scenarios pass with mstsc and Transom, with nobody at the Mac, on macOS 27
  Apple silicon (26/15 inferred; see the target note at the top).

### Phase 3 — Console following and polish (≈1–2 weeks)
- [ ] Fast user switching (user A → login window → user B), each with its own instance.
- [ ] Interplay with `--lock-on-disconnect`, `--virtual-display` / `--shield-primary` (the
      login window must be visible; see upstream's capture-primary lock caveat).
- [ ] Health and watchdog integration for the LoginWindow instance; logs in a root-readable
      location.

### Phase 4 — Multi-monitor (lower priority)
*Rewritten 2026-11-25: upstream built this itself.* v0.11.0 shipped multi-monitor sessions
(`--multi-monitor`): one virtual display per client monitor, one EGFX surface and encoder per
monitor, live layout changes on mstsc and Windows App for Windows. The acceptor change is
clintcan/IronRDP divergence (8) plus server (36), marked as a candidate for Devolutions; that
PR is the maintainer's to send, not ours. Design: upstream `docs/multi-monitor-design.md`.
What's left is testing and filling upstream's own gaps, coordinated with the maintainer:
- [ ] Live-test `--multi-monitor` with Transom (the reference client here) and Windows App for
      macOS, which upstream hasn't covered; report results upstream.
- [ ] Headless modes with multi-monitor, `--shield-primary` first (the lockable one): upstream
      lists it as unsupported for now and not planned soon. Only if the maintainer wants it.
- [ ] The login-window instance (Phase 2) serves one monitor; check that a multi-monitor client
      falls back cleanly when its connection lands there.

## 7. Upstreaming rules (from upstream `docs/conventions.md`)
- One concern per module, gated behind a flag; byte-identical when off.
- `ironrdp` is the only code that touches the RDP wire format.
- Private or undocumented APIs and new FFI go behind one boundary file.
- Prefer landing reusable seams upstream (in IronRDP or macrdp) over fork-only code.
- Every PR includes live-test evidence (client, macOS version, scenario) and updated docs.
- Don't refactor working hot paths for style.

## 8. Test setup
- **Server:** mbp16-m1max (macOS 26) for daily work, plus macOS 15 and 26 guests via
  Virtualization.framework (UTM or tart) for login-window and reboot testing without
  rebooting the main machine. Confirm in Phase 0 that capture and input behave the same in a
  VM guest. macmini-m1 runs Fedora, so it's not a server target. The FileVault-on macOS 26
  path may need real Apple silicon hardware if guests can't do the pre-boot SSH unlock
  (Spike D); re-imaging macmini-m1 to macOS 26 is one option.
  *(2026-11-24: mbp16-m1max actually runs **macOS 27.2.1** (build 26B131), with FileVault on
  and Remote Login + Screen Sharing enabled, and that is now the target (see the note at the
  top). No VM tooling (UTM, tart) is installed and there is no code-signing identity in the
  keychain, so the probe is ad-hoc signed. `xcode-select` points at the Command Line Tools,
  which lack SwiftUI's macro plugins, so build the GUI with
  `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift build` (Xcode 27.2's
  license accepted 2026-11-26; `xcode-select` left as it is). The local Rust is 1.98;
  CI pins 1.95.0 (installed via rustup for parity: run fmt/clippy with `+1.95.0`).)*
- **Clients:** Transom and FreeRDP 3 on antec; mstsc on antec-win; Windows App on macOS;
  Windows App for Android on a Pixel 10 Pro XL.

## 9. Fallbacks if upstream says no
1. **Phase 1 rejected:** keep it as a small fork patch; it's isolated and cheap to rebase.
2. **The broker or system mode rejected, but the hooks accepted:** ship `jm2/macrdp-system`
   (broker + plists + installer) that runs unmodified upstream macrdp binaries.
3. **The hooks rejected too:** only then consider a hard fork. Weigh it against upstream's pace
   (releases every few days): a hard fork falls behind within weeks, so prefer (2) even at some
   cost.

## 10. Open decisions (for John-Michael)
1. Where the access credential lives so both instances can read it (decided by Phase 0).
2. Whether to accept a virtual-HID dependency if Spike B2 fails.
3. Developer ID / notarization for fork builds before upstream releases them.
4. Whether system mode should also be offered for the default account mode (it can't
   auto-unlock at the login window either way).

## 10a. Findings worth carrying forward

- **macrdp can't start while the Mac is locked with its displays asleep** (mirror-primary
  mode). `capture::primary_display_size` asks ScreenCaptureKit for the display size at startup
  even with `--width`/`--height`, SCK lists no displays then (as upstream's #231 note says),
  and startup fails with `no displays available`. Under launchd that's a KeepAlive restart
  loop until the display wakes. The LoginWindow instance (Phase 2) will start at boot with the
  display possibly asleep, so it needs the size query to tolerate this (fall back to
  `--width/--height`, or wake the display first as `display_awake.rs` does for clients). Found
  2026-11-24 while live-testing Phase 1; worth an upstream issue. **Still present in v0.11.2**
  (2026-11-25): #232 wakes the displays when a client authenticates and at capture start, both
  after startup's size query.
- **IronRDP authenticates takeover candidates against the credentials captured when the live
  session began** (`RdpServerHandle::set_credentials` docs; its own comment says "UNTESTED").
  After a credential change the old password can still evict the session unless a
  `CredentialValidator` checks the current one, and the new password can't take it over until
  it ends. Pinned in `src/conn_test.rs` on `feat/access-credential`. This matters again in
  Phase 2: a console switch is exactly a "credential context changed under a live session"
  event. Possibly worth an upstream IronRDP test/doc PR.
- **The validator needs delegated credentials.** With a validator set, IronRDP refuses a client
  that completes NLA without delegating credentials (Restricted Admin / Remote Credential
  Guard). FreeRDP 3.33, Windows App for Android (build 79461), mstsc on Windows 11 (build
  26100) and the yoga9i client (reports a UNIX platform; presumably Transom) delegate; Windows
  App on macOS and Windows is still to be checked.
- **What the remote client sees of the lock screen depends on the display arrangement.**
  `loginwindow` draws the lock screen on the main display. Upstream's notes on `--shield-primary`
  (default keep-physical-main) record two different outcomes: locked *during* a session, the
  client kept showing the virtual display's desktop while its keystrokes went to the (unseen)
  password field; locked by `--lock-on-disconnect` and then *reconnected*, the client saw the
  login screen and unlocked by typing. Phase 1's DoD ("a remote user unlocks via the real lock
  screen") needs both cases checked live, per primary mode. Upstream has since shipped
  `--main-display-while-connected` (#304, v0.12.0), which makes the virtual display main while
  a client is connected; with it the lock screen should draw on the display the client sees
  (upstream's `config.env.example`, v0.17.0: "a lock started at the Mac draws on the virtual
  display"). Check that live: it would be the cleanest unlock path for access-credential mode.
- **Rebasing onto upstream can merge new password uses silently.** v0.11.x added a fourth
  `spawn_primary_overlay_watcher` call taking `Arc::clone(&password)`; git merged it cleanly,
  but in access-credential mode that value is the access secret. Fixed in e461812 (it takes
  `unlock_password`, empty in this mode). After each rebase, grep upstream's diff for new
  `password`/`Credentials` uses.
- **Two macrdp processes with the same code identity in one user's GUI session break each
  other's capture** (macOS 27.2.1). Both then log `RPDaemonProxy: connection INTERRUPTED`
  1,400–2,400 times a second: `replayd` keeps dropping one for the other, and `SCStream`
  `startCapture` never returns, so a session stops at "Starting client loop" with nothing
  sent. A copy re-signed with another ad-hoc identifier doesn't conflict. Phase 2 must never
  overlap two capturing instances of one build in one GUI session (a hand-off, a restart);
  the B1/B2 probe run should show whether the LoginWindow instance gets its own `replayd`.
  Possibly worth an upstream note: two copies of the same macrdp build under one user (not a
  dev build next to the signed app, whose identities differ) would hit it. Found 2026-11-26 in
  Spike C.
- **Upstream's default port 3390 rests on a wrong premise.** `docs/macos-gotchas.md` says
  3389 "is privileged" and needs elevated rights; only ports below 1024 are, and a normal
  user process binds `0.0.0.0:3389` fine on macOS 27.2.1 (tested 2026-11-26). Clients assume
  3389, so a bare IP misses macrdp. The fork's test install uses 3389. John-Michael wants to
  argue for 3389 as the upstream default, after Phase 1 works.
- **Upstream ships H.264 off, and the bitmap default is laggy on Wi-Fi.** With the default
  bitmap path, Wi-Fi clients requesting their own resolution (2880×1800, 2748×1584) forced
  full frames every tick (non-native size), and sessions were really laggy; with
  `ENABLE_H264=1` + `ADAPTIVE_BITRATE=1` they were "much better" (2026-11-27). Upstream's
  own README calls H.264 "crisper AND lighter than the default bitmaps" and gives no reason
  for the default. Likely history: the flag was added opt-in (2026-05-20), and most H.264
  problems since were client-specific (the mstsc reconnect blank, Windows 10 mstsc black or
  frozen starts, Windows App failing to connect, Android declining AVC), now fixed or
  auto-healed. Clients without AVC already fall back to bitmaps per connection. Upstream
  flipped network auto-detect to default-on in #293 (2026-11-25), so a default-on H.264
  proposal is plausible; another item for John-Michael's upstream list, with the 3389 one.
  **Done upstream:** v0.15.0 serves H.264 by default (#353, 2026-12-05, by rophy); `--no-h264`
  opts out.
- **The macOS Application Firewall holds a new ad-hoc macrdp's connections until someone
  answers its prompt.** With the firewall on, the first inbound connection to a freshly
  installed ad-hoc `macrdp.app` raised "accept incoming network connections?", and the
  firewall queued every flow while the prompt waited (unified log, subsystem
  `com.apple.ALF.ApplicationFirewall`: `Enqueuing new inbound flow for macrdp`). Clients just
  hang: mstsc at "Configuring remote session", Transom at "Contacting the remote computer".
  macrdp logs nothing, because nothing reaches it. `socketfilterfw --getappblocked` reported
  the app as permitted throughout; `--listapps` showed no rule until the prompt was answered.
  Fix: click Allow, or `sudo socketfilterfw --add` then `--unblockapp` on the app. An ad-hoc
  rebuild probably needs this again, as the TCC grants do (unverified). Upstream's docs don't
  mention the firewall at all; a troubleshooting note is worth an upstream PR. For Phase 2, the
  installer should add the rule for the broker, the process that listens. Found 2026-11-26.
- **A phone's soft keyboard treats the Mac password as ordinary text.** Typing at the lock
  screen from Windows App for Android (Gboard), the keyboard offered autocomplete, so it may
  also learn the password. The client picks its keyboard mode, and RDP gives the server no way
  to say "this is a password field": the only server-to-client keyboard-state message, Set
  Keyboard IME Status, carries IME open/conversion state and, per MS-RDPBCGR, only RDP
  5.0–7.1 servers send it. macOS knows when a password field has focus
  (`IsSecureEventInputEnabled`), so a signal would be easy to drive if a client ever honoured
  one. John-Michael would rather the client treat all session input as private than none;
  that's a Windows App feature request (an incognito keyboard for the whole session). For the
  access-credential docs: on a phone, use a keyboard in incognito mode or a hardware keyboard
  for the Mac password. Found 2026-11-27.
- **Upstream's `--relay-socket` (v0.17.0, #364–#366) uses the same seam as our broker hook.**
  It serves a custom `ConnectionSource` (TCP plus a private Unix socket, `relay.sock` next to
  config.env, where each connection starts with a PROXY v2 header naming the client) through
  `server.serve(&mut source)`, at the spot in `main.rs` where `spike/broker-handover` starts
  `--listen-from-broker`. Consequences for Phase 2: (1) our hook should extend that source
  rather than add a parallel one; (2) an alternative to handing the accepted socket over: the
  broker relays bytes into each instance's relay socket, keeping the client's address for the
  lockout and audit log, at the cost of the broker staying in every session's data path (TLS
  is still end to end); (3) `local_socket::peer_allowed(stream, allow_root)` already exists
  (the smart-card daemon uses `allow_root`), which answers the spike README's broker peer-check
  item; (4) `relay_limit` caps refused relayed logons across addresses, which a broker would
  also need. Relayed connections carry no kernel RTT sample either, the same gap the spike found
  for brokered ones.
- **LaunchAgents need `ProcessType = Interactive`** (upstream #331, v0.13.0): without it launchd
  treats macrdp as a background daemon and macOS caps its thread priority. The Phase 2
  `/Library/LaunchAgents` plist for the login-window instance needs it too.
- **Upstream reworked the login lockout** (v0.16.0 security release, GHSA-hj29-c88f-pgxc): a
  refused CredSSP logon is a strike, an accepted one the only reset, reported by a new
  `on_authenticated_from` hook (IronRDP fork divergence 38). Our `CredentialValidator` runs
  inside the CredSSP step (`ServerCredentialsHandler::handle_credentials`, called from
  `perform_credssp_step` for HYBRID_EX), so a rotated-out secret counts as a strike. For a
  client negotiating plain HYBRID the validator runs later, after the verdict is reported.
  Side effect, now in the docs: a new secret trying to take over a session from before the
  rotation is a refused logon too, so five tries lock that address out.
- **FreeRDP `/auth-only`** is a good scripted NLA probe, but `sdl-freerdp` exits 1 even on
  success: read its `Authentication only, ERRBASE_SUCCESS` log line instead.

- **The access credential reached the desktop whenever the Mac was unlocked (fixed 2026-12-09,
  e3ecc4e).** Our docs and the issue draft said the credential "gets as far as the lock screen",
  but nothing locked the Mac at connect: a Mac in use or left unlocked, a restart (lock-on-disconnect
  never fires on one), mirror mode (lock-on-disconnect needs a headless mode, so the test install
  never locked), and a takeover of a live session all handed the credential the desktop. Fix: the
  `AccessCredentialValidator` locks before it accepts the right secret (`LockAtSignIn`:
  `ScreenSaverEngine.app` via the shared `lock_session`, then polls `screen_is_locked()` until
  `Some(true)`, 5 s cap, `None` counts as unlocked, one sign-in at a time). It is the right seam
  because IronRDP runs the validator inside the CredSSP step, before any channel, display update
  or input starts; the hooks after it (`on_authenticated_from`, `on_connection_info`) are sync.
  The wait fits IronRDP's budgets (`NEGOTIATION_TIMEOUT` 60 s, `CANDIDATE_NEGOTIATION_TIMEOUT`
  10 s, both covering the validator). A Mac that won't lock is a validator error, so
  `accept_credssp_with` fails and `on_authenticated_from(false)` counts a lockout strike (upstream
  server.rs ~3558): five refused sign-ins on a misconfigured Mac lock that address out for a while.
  ConnectionBinder (post-auth, before channels, async) was the other candidate, but it must return
  the display and input handlers, which macrdp builds once. **Why virtual-display modes are
  refused:** the client must see the lock screen to unlock it. Evidence: in upstream's 2026-07-20
  live test (plain vd and shield with physical main) a lock during a session drew on the Mac's own
  panel while the client kept a frozen view of the desktop; upstream's 2026-08-21 test (shield,
  lock-on-disconnect, reconnect) did show the login screen to the reconnecting client, which is
  the lock-before-session order we'd have, but a takeover locks during a live session, the
  07-20 order. `--main-display-while-connected` moves the main display only once the session is
  counted, after our lock, and upstream's "a lock draws on the virtual display" is about locks
  while it's on. So only mirror mode is allowed until each mode is live-tested; shield is the
  first candidate. **Open:** whether the clipboard (CLIPRDR advertises the Mac's clipboard on
  connect), audio or redirected devices still work for a client sitting at the lock screen; if
  they do, the credential also reaches those, and they should wait for the unlock.

## 11. Progress log

| Date | Session | Phase | Summary | Next |
|---|---|---|---|---|
| 2026-11-24 | 1 | 0 | Fork setup done (`upstream` remote added; `main` == upstream f46bfd9; branch `feat/loginwindow-phase0`). Built the B1/B2 probe (`spikes/loginwindow-probe/`): a Swift LaunchAgent that records uid, security session, CGSession, TCC preflights and code signature, tries six capture paths (SCK content/screenshot/stream, CGDisplayStream, CGDisplayCreateImage, CGWindowListCreateImage, `screencapture`), runs a net-zero type/erase per event tap at the login window, and exposes a token-gated loopback command socket (`ctl.sh`). Smoke-tested from the user session while the Mac was locked with its display asleep: SCK lists no displays, and the CoreGraphics paths return black frames (as upstream's #231 note says), so the capture code is only validated end to end once it runs against an awake screen. Found that upstream IronRDP already provides `ConnectionSource`/`serve` and `ServerRedirectionHandle` (see §4), which shrinks Option L's hooks 2 and 4. | User: `build.sh`, `sudo install.sh`, grant Screen Recording + Accessibility, Fast-User-Switch to the login window for ≥60 s, log back in. Then analyse `latest-loginwindow/`, drive Return with a throwaway test account, and write up B1/B2. |
| 2026-11-24 | 2 | 1 | Target set to macOS 27.2.1 (26/15 inferred). Phase 1 implemented on `feat/access-credential` (033b5ad, off upstream f46bfd9, pushed to the fork): `--auth access-credential` / `AUTH_MODE`, `macrdp credential rotate\|status\|show-username`, Keychain item `macrdp-access` written through `security -i` on stdin, stamp-file rotation with no restart and no Keychain polling, a validator against the current secret (closes the takeover gap in §10a), `--auto-unlock`/`--password`/`--password-file`/`--skip-auth` refused, the new `no-access-credential` status, controller sign-in picker + show-once dialog, and docs. 459 tests pass, including NLA rotation/takeover tests (mutation-checked); fmt + clippy clean on 1.95.0. Live on this Mac with FreeRDP 3.33 over NLA: the current secret is accepted; wrong, rotated-out and removed ones are refused; rotation applies within 3 s via `config.env`. | User: accept the Xcode license (`sudo xcodebuild -license`) so the controller can be built and clicked through; live-verify with mstsc, Windows App and Transom (sign in, lock, unlock at the lock screen, rotate); decide on a fork-internal draft PR to run CI (Linux job included). Then open the upstream PR. Phase 0 B1/B2 still waits on the probe run (`sudo spikes/loginwindow-probe/install.sh`, grant, Fast-User-Switch). |
| 2026-11-25 | 3 | 1, 4 | Checked upstream: 12 commits to v0.11.2, then 3 TODO-only commits (132ebdf). Multi-monitor shipped upstream, so Phase 4 is rewritten around testing it. Fast-forwarded the fork's `main` to 132ebdf; rebased `feat/access-credential` onto it (two keep-both conflicts in `conn_test.rs` and `SettingsModel.swift`, plus a silent merge of upstream's new watcher call that received the secret, fixed) and force-pushed it as e461812; 483 tests pass, fmt + clippy clean on 1.95.0, the controller type-check matches upstream's (11 diagnostics, all missing SwiftUI macros). Rebased this branch onto 132ebdf too. The startup display-asleep bug is still present upstream. #237 has a new maintainer comment (multi-user sessions are out of scope); login-screen support is still an open enhancement with no timeline. Then started Spike C on `spike/broker-handover` (72bf255): handover works, FreeRDP reconnects in 4.25 s after a drop, redirect not yet measured (sessions stall while the Mac is locked); four Phase 2 findings in that README (brokered connections lose the RTT that gates blank recovery, close-on-exec, AF_UNIX path length, broker peer checks). | Same as session 2 (Xcode license, live client tests, probe run for B1/B2). Spike C: re-run `spikes/broker-handover/run-local.sh` with the Mac unlocked, then the real clients. |
| 2026-11-26 | 3 (cont.) | 0 | Spike C measured with the Mac unlocked. The capture stall seen on 2026-11-25 wasn't the lock: two macrdp processes with the same code identity evict each other from `replayd` and `startCapture` never returns (new §10a finding); instance b now runs from a re-signed copy. FreeRDP 3.33.1: redirect moves the session in 17 ms, drop + auto-reconnect in 32 ms, Set Error Info disconnects without a reconnect. README and `run-local.sh` updated (24c5719, pushed). Xcode 27.2's license accepted; the controller on `feat/access-credential` builds (release, Xcode toolchain via `DEVELOPER_DIR`) with the same two Combine-import warnings as upstream `main`. | Spike C with mstsc, Windows App and Transom through the broker (needs the user at those clients), and a locked-Mac re-run. Install the fork build to click through the controller and run the Phase 1 live client tests. Probe run for B1/B2. |
| 2026-11-26 | 3 (cont.) | 1 | Installed the fork build (e461812: `make-app.sh`, the controller, the LaunchAgent) with `AUTH_MODE=access-credential`, mirror-primary; Screen Recording and Accessibility granted, credential created by John-Michael. Moved the test install to port 3389 (upstream's 3390 rests on a wrong premise, §10a). LAN clients first hung because the Application Firewall held their connections behind an unanswered prompt (§10a); after Allow, Windows App for Android signed in with the access credential and ran a 10-minute session. 2026-11-27: John-Michael locked the Mac during a session and unlocked it at the real lock screen from the phone, twice; the phone's keyboard offered autocomplete in the password field, which RDP gives the server no way to prevent (§10a). mstsc on Windows 11 and the yoga9i client (presumably Transom) signed in too. Wi-Fi sessions were laggy on the bitmap path, so the test install now runs `ENABLE_H264=1` + `ADAPTIVE_BITRATE=1`, which John-Michael called much better (§10a). | Phase 1 live tests from mstsc and Transom on antec-win: sign in, lock during a session and unlock at the lock screen, lock-on-disconnect + reconnect (needs a shield mode), rotate while connected, non-US layout; click through the controller. Then Spike C with real clients and the probe run for B1/B2. |
| 2026-11-27 | 4 | 1 | Upstream released v0.12.0 (14 commits, f5ffcb3). Fast-forwarded the fork's `main` to it and rebased `feat/access-credential` (now 7938703). Two conflicts: `docs/cli.md`, and `src/main.rs`, where upstream split the plain-mode window watcher call in two for `--main-display-while-connected`; both new calls passed `password` and now take `unlock_password` (no other new `password`/`Credentials` uses in upstream's diff). Upstream also bumped IronRDP (takeover candidates negotiated concurrently, #307) and refunds authenticated connections in the rate limiter (#311); the rotation and takeover tests pass on the new pin. Rust 1.95.0 (CI's version): fmt + clippy clean, 501 tests pass; the controller builds with Xcode 27.2 (the same two warnings as upstream). Added a docs commit: phone keyboards (incognito or a hardware keyboard) and the clients now verified to delegate. Opened jm2/macrdp#1, a fork-internal draft, to run CI (Linux included). Rebased this branch onto f5ffcb3; `spike/broker-handover` left on the old base. No `macrdp-dev` signing identity exists, so reinstalling the test install drops its TCC grants. | John-Michael: review jm2/macrdp#1. Reinstall the rebased build (re-grant Screen Recording + Accessibility, maybe the firewall; or create `macrdp-dev` first), then the live tests: mstsc lock/unlock, rotate while connected, controller click-through, Windows App (macOS/Windows) delegation; optionally lock-on-disconnect + reconnect under `--shield-primary`, and the lock screen with `--main-display-while-connected`. Then the upstream PR, only with his approval. |
| 2026-12-09 | 5 | 1 | Upstream went v0.12.0 → v0.17.0 (94 commits). Rebased `feat/access-credential` onto 762d4c1 (now bd122dc): four mechanical conflicts (`main.rs` config parsing next to the H.264 default flip, both sides' tests appended to `conn_test.rs`, `features.md`, `macos-gotchas.md`); no new upstream code passes the password. Rust 1.95.0 with `--locked`: fmt + clippy clean, 627 tests pass; the controller builds. Checked upstream's lockout rework against our validator (§10a). New docs commit: a user-manual section and the regenerated Connection screenshot (only that image; the Status pane renders this Mac's live state), the lockout side effect, and that this mode stores no Mac password for a same-user process to read (configuration, SECURITY.md, gotchas). Force-pushed; jm2/macrdp#1 updated (fork CI still never ran). Drafted the upstream issue that CONTRIBUTING.md now requires (`docs/fork/upstream-issue-access-credential.md`, not posted). Recorded upstream's `--relay-socket` and `ProcessType` as Phase 2 inputs (§10a); H.264 is upstream's default now. Still open upstream: the 3389 premise, a firewall note, the startup display-asleep failure. #237 unchanged since 11-25. This branch rebased onto 762d4c1; `spike/broker-handover` left on its old base. | John-Michael: review and approve the issue draft; enable the fork's Actions. Reinstall the rebased build (re-grant TCC, maybe the firewall; or create `macrdp-dev` first), then the live tests: mstsc lock/unlock, rotate while connected, controller click-through (including choosing Access credential before the first Start), Windows App (macOS/Windows) delegation; optionally lock-on-disconnect + reconnect under Blank (lockable), and the lock screen with `--main-display-while-connected`. Then the upstream PR, only with his approval. |
| 2026-12-09 | 5 (cont.) | 1 | John-Michael asked whether a lock could be forced before any RDP sign-in. It exposed a gap: nothing locked the Mac at connect, so the access credential reached the desktop whenever the Mac was unlocked (§10a). With his OK: `feat/access-credential` e3ecc4e locks the Mac in the validator before accepting the right secret and holds the connection until macOS confirms (5 s cap, fail closed, counts as a lockout strike), refuses `--virtual-display` in this mode (evidence in §10a), warns at startup when the password delay isn't Immediately; the controller turns the virtual display off and disables it, the preset and Lock while away; docs updated. 634 tests pass with `--locked` on 1.95.0 (7 new, against a stand-in Mac; mutation-checked); fmt + clippy clean; controller builds; manual screenshots unchanged (only the sidebar icons render differently on this macOS). Pushed; jm2/macrdp#1 updated. Issue draft revised to match (still not posted). | John-Michael: review the revised issue draft; enable the fork's Actions. Reinstall the build (re-grant TCC; or create `macrdp-dev` first), then live: lock at sign-in from an unlocked Mac (does it lock before the session shows, how long), the clipboard/audio at the lock screen, mstsc lock/unlock, rotate while connected, controller click-through, Windows App (macOS/Windows) delegation. Later: where the lock screen draws under shield and main-display-while-connected, to lift the refusal mode by mode. |
