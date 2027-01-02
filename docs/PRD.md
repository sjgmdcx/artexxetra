<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Product requirements

## Purpose

ARTEXXETRA is a security platform in two areas. The **offensive** area runs ARTEX, an attack tool, so that a team can see what an attacker can do. The **defensive** area is our own code. It detects those attacks and other real ones, and responds to them. The two areas are shown side by side in the console so that each attack can be matched with the defence that should catch it.

## Users

A small team that runs its own systems and wants to test its defences against a known attack tool. There is no multi-user access yet.

## Scope

In scope:

- Collect logs from web servers, applications, machines, firewalls, network sensors, honeypots, cloud audit trails, Kubernetes, Active Directory, Microsoft 365, PostgreSQL and AI applications.
- Find attacks with built-in rules and imported Sigma rules, link alerts into attacks and send them on.
- Block an address, cut off a machine or account, or revoke an identity, only when a person says so, or when a rule a person has allowed does it.
- Measure the rules against labelled recordings (the detection scorecard).
- Track ARTEX releases, its new attack features, published threat reports and public ARTEX forks, as work items for code agents. Forks are read through names, commits and file names only.
- Show both areas in one console.

Out of scope for now:

- Running ARTEX from the console, or running any attack tool in the platform's own environment.
- An assistant. It is planned, and its status is in [HOWTO.md](HOWTO.md). Sign-in and roles are built.
- Deployment. Nothing is deployed yet.

## Requirements

1. The offensive area stays pinned to one approved ARTEX release, recorded in `ARTEX_RELEASE`, and `scripts/check-pin.sh` must pass.
2. The defensive code reaches ARTEX only through its API, never by importing its packages.
3. A detection change must keep the scorecard result, or update the recorded result in the same change.
4. No response runs without a person's decision, except where a person has allowed a rule to act.
5. The console shows every screen's state honestly. A screen that is not connected shows no data and has no controls.
6. The console listens on the local machine only unless sign-in is set up.

## Success measures

These are the measures the project reports today. They are small, and they are not a detection rate.

- Detection scorecard: 4 of 7 recorded attack cases caught, and 0 of 7 made-up ordinary cases wrongly flagged. Source: [intel/scorecard.md](../defensive/intel/scorecard.md).
- No feature has yet been proven in a lab run with ARTEX. That is the next gate.

## Open questions

- Sign-in model and roles (issue 134). Built: OpenID Connect sign-in, users, roles, groups and fixed policies.
- Second factors (issue 148). Built: passkeys and authenticator app codes, with an option to require one for everyone.
- How ARTEX runs are started and reported from the console.
- Hosting and deployment target.
