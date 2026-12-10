# Draft: upstream issue proposing access-credential sign-in

Not posted. CONTRIBUTING.md asks for an issue describing the approach before a feature PR.
John-Michael reviews and approves this text before it goes to clintcan/macrdp. Everything below
the line is the issue.

---

**Title:** Proposal: let RDP clients sign in with a separate access credential instead of the Mac password

**Problem.** RDP clients log in with the Mac account password, so macrdp has to keep it: in the
login Keychain, where any process running as the user can read it without a prompt (as
SECURITY.md says), and in the client, often saved, on a PC or a phone. Whoever gets it from any
of those places has the Mac account itself, not only remote access. Some users would rather macrdp
never had their Mac password at all.

**Proposal.** An opt-in sign-in mode, `--auth access-credential` (config
`AUTH_MODE=access-credential`). The default stays `account`, unchanged.

- macrdp generates a random secret (140 bits), shows it once, and keeps it in its own Keychain
  item (`macrdp-access`), written and read through `/usr/bin/security` like the password item. NLA
  checks it.
- In this mode macrdp never asks for, stores or checks the Mac password. Every sign-in locks the
  Mac first, and the user unlocks it at the real lock screen from the client. Someone who learns
  the access credential gets as far as the lock screen, not into the account.
- Lock at sign-in: once the secret checks out, the validator starts the lock screen
  (`ScreenSaverEngine.app`, as `--lock-on-disconnect` does) and holds the connection until macOS
  reports the screen locked, so nothing of the desktop reaches the client first. That covers a Mac
  left unlocked, a restart, and a takeover of a live session. A Mac not confirmed locked within
  5 s refuses the connection; a wrong secret never locks anything.
- `macrdp credential rotate|status|show-username`. A rotation applies within about 2 s with no
  restart (the server watches a stamp file; it never polls the Keychain), and a
  `CredentialValidator` stops a rotated-out secret from taking over a live session.
- `--auto-unlock`, `--password`, `--password-file`, `--skip-auth` and `--virtual-display` (with the
  modes built on it) are refused in this mode, with an error naming the setting. Auto-unlock needs
  the Mac password; with a virtual display the lock screen can stay on the Mac's own screen, out
  of the client's sight.
- Controller: Connection gets a "RDP clients sign in with" picker. In this mode the first Start
  creates the credential instead of asking for the password, and "New Access Credential…" shows a
  new one once.
- Docs: configuration, cli, features, architecture, the gotchas and quirks notes, SECURITY.md, and
  a user-manual section with the regenerated Connection screenshot.

**How it fits.** Off by default, and unchanged when off. One new module
(`src/access_credential.rs`), using IronRDP's existing `CredentialValidator`, so no IronRDP change.
Locking reuses the `--lock-on-disconnect` helper and the existing lock-state check. Related to
#237, but it stands on its own.

**Trade-offs, stated in the docs.**
- The Mac password is typed at the lock screen on every new connection, and the Mac must require
  it immediately after the screen saver begins; otherwise sign-ins are refused (startup warns).
- Virtual-display modes aren't available yet, so neither is `--lock-on-disconnect`. They could be
  allowed mode by mode once the lock screen is shown to reach the client in each.
- Clients must delegate credentials, as standard CredSSP does. A client in Restricted Admin or
  Remote Credential Guard mode is refused.
- After a rotation, the new secret can't take over a session that began before it until that
  session ends: IronRDP checks a takeover against the credentials captured when the session began.
  Each such try is a refused logon, so it counts toward the lockout.
- A phone's on-screen keyboard may suggest and learn the Mac password typed at the lock screen
  (RDP has no way to mark that field as a password). The docs suggest incognito mode or a hardware
  keyboard.

**Where it stands.** Implemented on a branch, rebased on v0.17.0: fmt, clippy and tests pass
(`--locked`), including NLA rotation and takeover tests and the lock gate against a stand-in
Mac. Tested live on macOS 27.2.1 (Apple
silicon), from a client on the LAN: signing in with FreeRDP 3.33, mstsc on Windows 11 and Windows
App for Android; locking during a session and unlocking at the real lock screen from Windows App
for Android. Not yet tested: lock at sign-in on a real Mac (it was added after those tests), Windows App
on macOS and Windows, mstsc at the lock screen, and macOS versions before 27.

**Questions.**
1. Is this something you'd take?
2. Are the names right (`--auth access-credential`, "access credential")?
3. One PR (server, controller and docs together), or split?
