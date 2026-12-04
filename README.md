# ASP.NET Security Review Notes

Review notes for ASP.NET applications â€” WebForms legacy and modern ASP.NET â€” with the assessment checks that find real issues in .NET estates.

## ViewState discipline
- MAC validation alone is not encryption â€” signed ViewState can still be read. Check `viewStateEncryptionMode` reality, not config claims
- machineKey leakage = RCE: hardcoded keys in repos, shared keys across farms, keys in decompiled assemblies. The deserialization gadget risk makes this the top-severity ASP.NET finding
- The dual-parser legacy: WebForms vs MVC routing differences that create auth bypass seams in mixed applications

## Modern ASP.NET checks
- Exception handling: customErrors/YSoSilly-free error pages, but also middleware that leaks stack traces via API error envelopes
- AntiForgeryToken usage: actual verification, not just token presence in forms
- Config files as attack surface: connection strings and appSettings in repo, transform files with prod secrets
- Deserialization: BinaryFormatter and friends â€” still alive in internal tooling

## IIS/app-pool review
- App pool identity privilege review
- requestFiltering bypass potential via URL encoding differences
- Trace.axd/elmah.axd and other diagnostic endpoints â€” check the whole diagnostic surface

## Reporting notes
.NET estates often have the same finding class across dozens of apps â€” score the class once, enumerate instances, and give the fix once. Report per-app only where context changes severity.

