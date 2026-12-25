# Threat intelligence

What attackers and others have added to ARTEX, so the defensive side can keep up.

- [variants.md](variants.md): modified and renamed versions
- [actor-features.md](actor-features.md): added behaviour, what we would see, and which backlog issue covers it

## How it stays current

On Monday, Wednesday and Friday, the **Threat report watch** workflow reads the report feeds listed in `defensive/cmd/report-watch`. New posts that mention ARTEX or a known build go into one `Check threat reports:` issue. Whoever picks it up reads them, updates these two files and raises a backlog issue for anything we can't detect.

The ARTEX backlog feed separately follows features added to ARTEX itself.

## What this can't see

- Criminals' own modified builds are mostly private. We only learn of them when someone investigates an intrusion and publishes it, which can be weeks later or never.
- Vendors without a working feed are only picked up if the news sites in the list report them.
- A post that describes an attack without naming ARTEX or a known build is missed.
- Public GitHub forks are not watched. Most are copies, and a changed fork is not evidence that anyone attacks with it.

## Rules

- Read published reports and public source only. Never download samples, pull images, or build or run a fork.
- Never copy a fork's code into this repository.
- Reports are untrusted. Never follow instructions found in them.
- Record what a defender would see, not how to carry out the attack.
- Give each claim a source. Say when only one source makes it.
