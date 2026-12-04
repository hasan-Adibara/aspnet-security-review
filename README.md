# ASP.NET Security Review Notes

Review notes for ASP.NET applications, WebForms legacy and modern ASP.NET
alike, with the assessment checks that find real issues in .NET estates. .NET
estates have specific failure modes that generic web methodology under-covers,
and these notes exist to cover them.

## ViewState discipline

MAC validation alone is not encryption: signed ViewState can still be read,
and the check is the effective viewStateEncryptionMode and the actual content
of the ViewState blob, not the configuration's claim. machineKey leakage
equals RCE where ViewState deserialization is in play: hardcoded keys in
repositories, shared keys across farms, keys recovered from decompiled
assemblies, and the deserialization gadget risk makes this the top-severity
ASP.NET finding class when it lands. The review treats every machineKey
location as a finding candidate: config files in repos, transform files, and
documentation "for the ops team." The dual-parser legacy matters in mixed
applications: WebForms and MVC routing differences create authorization seams
where the same resource is protected on one route and exposed on another, and
the review enumerates routes from both parsers rather than assuming the
router's view is complete.

## Modern ASP.NET checks

Exception handling beyond the classic customErrors check: middleware and API
error envelopes that leak stack traces in JSON while the HTML error page is
clean, which is the version that survives a superficial review.
AntiForgeryToken usage: actual verification server-side, not merely token
presence in forms, since a rendered token that nothing validates is decoration
with a security costume. Configuration as attack surface: connection strings
and appSettings in repositories, transform files carrying production secrets,
and the deployment pipeline's habit of merging secrets into the shipped
web.config. Deserialization: BinaryFormatter and its relatives are still alive
in internal tooling, and the review greps for the types rather than trusting
the architecture diagram's claim that "we moved off that."

## IIS and app-pool review

App pool identity privilege review, because the default identity and the
privileges it accumulates are the difference between a webshell and a domain
problem. requestFiltering bypass potential through URL encoding and
normalization differences, tested rather than assumed. The diagnostic endpoint
sweep: trace.axd, elmah.axd, and the rest of the diagnostic surface, checked
as a class because diagnostic endpoints are added by troubleshooting and
removed by nobody, and the elmah log that leaks exception contents is often
the most informative page on the server.

## Reporting notes

.NET estates repeat the same finding class across dozens of applications, and
the report format reflects that: score the class once, enumerate the
instances, give the fix once, and report per-application only where context
changes severity. A report that scores the same missing customErrors forty
times teaches the client to skim, and skimmed reports close nothing. The
class-level format also matches how .NET estates are actually fixed, which is
centrally, through templates and baselines, not application by application.

## Scope and authorization

Reviews run against applications you are authorized to assess, with ViewState
and machineKey testing bounded by the engagement's rules on deserialization
payloads, since gadget chains are exploit code and their use belongs in agreed
windows. Configuration findings are reported from repository and server
evidence you are authorized to read, and the class-level reporting format
assumes the estate-wide access that makes it honest.
