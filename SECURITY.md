# Rootless — safety and threat model

This document is for **people deciding whether to trust Rootless with a
sensitive conversation**. It explains, in plain language, what Rootless
protects, what it deliberately does *not* protect, and what you should do to
stay safe. Read it before relying on Rootless for anything where being
overheard would genuinely harm you.

If you want the engineering-level detail behind any claim here, see
[`CLAUDE.md`](CLAUDE.md) — but everything you need as a *user* is in this
file.

## Read this first

**Rootless is beta software and has not had an independent security audit.**
The cryptography is built from well-established primitives (libsodium,
ML-KEM/liboqs) and the design is deliberately conservative, but "carefully
built" is not the same as "audited and battle-tested." Treat it accordingly:
good for raising the cost of mass, dragnet surveillance; **not** something to
bet your physical safety on against a targeted, well-resourced adversary who
is specifically after *you*.

No chat tool can protect you if the device you are typing on is already
compromised. Everything below assumes your own computer is trustworthy. If it
is not, none of it holds.

## What Rootless protects

- **There is no server, so there is nothing to seize or subpoena.** Peers
  connect directly to each other. There is no company, no account database,
  no central log — nobody to compel into handing over your messages, because
  nobody but the people in the conversation ever has them.

- **Your network identity is hidden.** All traffic runs over Tor onion
  services, so the person you are talking to never learns your IP address,
  and a network observer cannot link "this conversation" to "this house."

- **Only the two of you can read your messages ("end-to-end encryption").**
  Messages are encrypted on your device and decrypted only on your peer's.
  Not the developer, not an ISP, not whoever runs the network in between can
  read them — there is no key escrow and no recovery backdoor, by design.

- **Recorded traffic stays safe even against future quantum computers.** The
  key exchange combines classical (X25519) and post-quantum (ML-KEM-1024)
  cryptography. An adversary who records your encrypted traffic today, hoping
  to decrypt it years from now with a quantum computer ("harvest now, decrypt
  later"), still cannot — a realistic concern against a state-level opponent.

- **Nothing is written to disk by default.** Messages, keys, and identities
  live only in memory and are wiped when the app closes. Close Rootless and
  the conversation is genuinely gone — there is no history file to recover or
  be forced to hand over. (Two features let you *opt in* to storing some
  things on disk — see the persistence and file-transfer notes below.)

- **The wire reveals as little as possible about your messages.** Every
  message is padded to one fixed size before encryption, so an observer
  watching the encrypted stream cannot tell how long your messages are, or
  even tell a file transfer apart from ordinary chat *by size*. (See the
  important limit on this under "traffic patterns" below.)

- **You can detect impersonation — if you check.** Rootless can show a
  60-digit **safety number** derived from both people's identities. See the
  guidance below: checking it once, out of band, is what closes the one gap
  the encryption alone can't.

## What Rootless does NOT protect against

These are real limits, stated honestly rather than buried.

- **A compromised device.** Malware, spyware, a keylogger, or someone with
  physical access to your unlocked computer sees your messages *before* they
  are encrypted and *after* they are decrypted. This is true of every secure
  messenger in existence; Rootless is no exception. Keep your device secure
  and updated first — it is the foundation everything else stands on.

- **Impersonation on first contact, unless you verify the safety number.**
  The encryption guarantees you are talking to *someone* securely, but not
  *who*. An attacker positioned between you could, in principle, pose as your
  friend. The **safety number** defeats this: compare it with your contact
  over a separate trusted channel (say it aloud on a phone call, check in
  person). If both of you see the same number, no one is in the middle. If
  you never check, you are trusting that first connection blindly.

- **Traffic patterns — how much you send and when.** Uniform message sizing
  hides *what* you send, but not *how much* or *when*. A large file transfer
  is still a visible burst of many messages, so an observer can tell "a big
  transfer is happening" even though they can't see its contents or exact
  size. More broadly, Tor itself does not defend against a powerful adversary
  who can watch the network at both ends at once and correlate timing. Hiding
  volume and timing entirely would require constant "cover" traffic, which
  Rootless does not do.

- **The fact that you are using Tor at all.** Your internet provider can
  generally see that you are connecting to the Tor network (not what you do
  on it). Rootless does not configure Tor bridges or pluggable transports, so
  in a place where using Tor is itself dangerous or blocked, Rootless alone
  does not hide that. Combine it with your own Tor bridge configuration if
  that is part of your threat model.

- **A seized device, if you opted into persistence.** By default Rootless
  keeps nothing on disk and generates a brand-new identity and address every
  run. You may *opt in* to a persistent identity and a saved contact list so
  friends can reliably reach you again — but then those durable records exist
  on your disk, encrypted with your password. If your device is seized *and*
  your password is obtained or guessed, they can be read. This is why
  persistence is off by default and re-offered as a choice every run, and why
  a **strong password** matters if you use it. Your message *content* and
  *history* are never stored either way.

- **Downloading Tor reveals you are about to use it.** If you let Rootless
  fetch Tor for you (an explicit, one-time opt-in shown only if no Tor is
  installed), that download happens over the normal internet — because there
  is no Tor yet to route it through — and so briefly signals to your network
  that this device is about to run Tor. Installing Tor yourself through your
  OS beforehand avoids this.

- **"Host a room" lets the host read the room.** Normal 1:1 chats are only
  ever readable by the two of you. But if you join a *room* that someone
  hosts, that host relays messages between guests and therefore can read
  every message in the room — exactly like the operator of an IRC server or
  group chat. Rootless warns you when a peer you are talking to has room-relay
  turned on. A room is only as private as the person hosting it; for a truly
  private conversation, talk 1:1.

- **That you are running Rootless at all.** A persistent connection and a Tor
  process are a fairly distinctive footprint on a device. Rootless does not
  try to disguise its own presence. If "no one can tell I even have this
  installed" is part of what you need, Rootless does not provide it.

## Practical guidance

1. **Secure your device first.** Everything else depends on it. Keep your
   system updated and free of malware; lock your screen.
2. **Verify safety numbers out of band** the first time you talk to someone
   important — a quick check over a phone call or in person. It is the single
   most valuable thing you can do, and it takes seconds.
3. **If you enable a persistent identity or contacts, use a strong, unique
   password.** That password is the only thing protecting those on-disk
   records. If you don't need reachability across restarts, leave persistence
   off (the default) and enjoy having nothing on disk at all.
4. **Understand relay mode.** In a hosted room, assume the host can read
   everything. For genuinely private exchanges, use a direct 1:1
   conversation.
5. **Treat Rootless as beta.** It is not audited. Use it where it raises the
   cost of surveillance, not where a single failure would put you in danger.

## Reporting a vulnerability

If you find a security problem, please report it **privately** rather than
opening a public issue, so it can be fixed before it is publicised:

- Use GitHub's private vulnerability reporting for this repository:
  <https://github.com/Karadiinar/Rootless/security/advisories/new>

Please include what you found, how to reproduce it, and what an attacker
could do with it. This is a small, volunteer-run project, so please allow
reasonable time for a fix before any public disclosure. There is no bug
bounty, but credit is gladly given to reporters who want it.
