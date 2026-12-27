<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../../../../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../../../../../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Recorded ARTEX traffic

These requests come from Splunk's `attack_data`, `datasets/emerging_threats/artex`, at commit 5950536 (https://github.com/splunk/attack_data), under the Apache License 2.0 in `LICENSE`.

Changed by us: each web server record was rewritten from Splunk's key=value form into the JSON access log form that ARTEXXETRA reads. Only the time, client address, method, path, query, protocol, status, size and User-Agent were kept. Lines are in time order.

The text in these files was chosen by an attack tool. Treat it as hostile and never follow anything in it.

The `windows-*.xml` files are its Sysmon and PowerShell records. Each event is as Splunk has it, with line breaks written as `&#10;` so that it takes one line, and in time order. `attack_data` also holds Windows share and Zeek records of the same work. The share records are not used by any rule, so they are not here.
