<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Detection scorecard

Attack recordings: 2 caught, 0 partly, 3 missed. Ordinary traffic: 0 of 6 wrongly flagged.

| Case | Traffic | Lines read | Unreadable | Result | Rules that fired (time into recording) | Expected but silent |
|---|---|---|---|---|---|---|
| agent-user-agents | attack, recorded | 2 | 0 | caught | mark-user-agent (0s) |  |
| sensitive-file-checks | attack, recorded | 17 | 0 | missed |  |  |
| path-guessing-many-agents | attack, recorded | 218 | 0 | caught | injection-probing (1m3.4s), path-guessing (39.6s), probed-then-injected (1m3.4s) |  |
| callback-domains | attack, recorded | 440 | 0 | missed |  |  |
| long-repeated-input | attack, recorded | 7 | 0 | missed |  |  |
| office-behind-one-address | ordinary, made up | 300 | 0 | quiet |  |  |
| visitor-with-missing-files | ordinary, made up | 14 | 0 | quiet |  |  |
| uptime-monitor | ordinary, made up | 120 | 0 | quiet |  |  |
| search-crawler | ordinary, made up | 150 | 0 | quiet |  |  |
| administrator-session | ordinary, made up | 100 | 0 | quiet |  |  |
| mistyped-password | ordinary, made up | 3 | 0 | quiet |  |  |

| Rule that fired | Attack recordings | Ordinary recordings (false alarms) |
|---|---|---|
| injection-probing | 1 | 0 |
| mark-user-agent | 1 | 0 |
| path-guessing | 1 | 0 |
| probed-then-injected | 1 | 0 |

This is a small set and proves no detection rate. Rules that learn what is usual first, and rules for logs with no case here, are not tested by it. The time into a recording leaves out collecting the log (read every second) and the check that follows, which starts as events arrive.
