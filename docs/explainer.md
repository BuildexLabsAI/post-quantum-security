# Two kinds of locks

Encryption on the internet works like locks. There are two kinds, and a large enough quantum computer could break only one of them.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/locks-dark.svg">
  <img alt="Two boxes show key-pair locks that break and single-key locks that hold, unless their key travels through a key-pair lock." src="images/locks-light.svg" width="840">
</picture>

## Key-pair locks could break

A key-pair lock lets two strangers agree on a secret over the internet. It also lets one party prove who it is with a signature.

This kind of lock is called public-key cryptography. Common examples are RSA and elliptic curves.

It sits behind the browser padlock (HTTPS), login signatures and app update signatures. Crypto-wallet keys also use it.

A large enough quantum computer could break these locks.

## Single-key locks hold today

A single-key lock uses the same key to lock and unlock information. Database encryption can use this kind of lock.

This is called symmetric encryption. AES is an example.

Related tools protect passwords and make file fingerprints. These tools use hashing, including bcrypt and SHA-256.

No quantum break is known for this kind today. The US standards body NIST says the known quantum speed-up is likely to offer little or no practical advantage against AES, provided nobody finds a new weakness in AES itself.

There is one caveat. A single-key lock is only as strong as the way its key was delivered. When the key travels through a key-pair lock and that lock breaks, the data behind the single-key lock is exposed.

## Why timing matters

Someone can record encrypted traffic today without being able to read it. If a large enough quantum computer exists later, they could use it to open that traffic.

This is called “harvest now, decrypt later”. The first part needs no quantum computer.

This matters for information that must stay secret for years, such as personal data, health records and contracts. It does not hurt a pizza order.

## Why there is no promise

Nobody can prove that a system will resist a quantum computer. New discoveries can change what people know about security.

On 2 December 2026, three US government offices said that American companies building the most advanced AI models had disclosed discoveries affecting the security of “some cryptography currently in use”. Their [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) reported no immediate and widespread threat and named no algorithm or product. It shows why security claims need care.

## What ready means

Ready means switching on the new locks wherever they are available today. Everything else should be possible to swap later with a setting, without rewriting the code.

## What the skill checks

The `post-quantum-security` skill reads your code. It does not change it.

It looks at:

- Connections between browsers, servers and databases.
- Logins and signatures.
- Stored data and the keys used to encrypt it.
- Old encryption that is already broken today.

The skill gives you a list of findings, with a file and line for each. It assigns each finding one of five urgency classes:

- **Tier 0: Broken today.** Fix first.
- **Tier 1: Exposed to record-now, decrypt-later.** Urgent.
- **Tier 2: Blocks migration.** Makes the later change slow.
- **Tier 3: Track and prepare.** Follow the vendors.
- **Tier 4: No known quantum exposure.** Fine as it is.

It also proposes a fix plan. First, repair weaknesses that exist today and switch on the new key exchange where both ends support it. Next, remove blockers and plan for long-lived keys and stored data. Finally, use its questions to talk to outside vendors your code depends on.

## What “crypto” means here

Crypto means cryptography, not cryptocurrency. Any app with a login, an encrypted connection or a database is in scope. Crypto wallets are one case among many.

## When to run it

Run the skill when you have chosen your login and database, and before launch. Also run it whenever a project holds wallets or data that must stay secret for years.
